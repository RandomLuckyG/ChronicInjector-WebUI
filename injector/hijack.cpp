// mapverse-native - Load an .sprx into a running game: find it, attach, make it load the module.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/hijack.hpp"
#include "injector/load_transaction.hpp"
#include "injector/profiles.h"
#include "injector/remote_frame.hpp"
#include "injector/ownership.hpp"
#if defined(MAPVERSE_PAYLOAD)
#include "injector/plugin_file.hpp"
#elif defined(MOCK_PS5)
#include "tests/mock_ps5.h"
#endif

#include <algorithm>
#include <cstring>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <chrono>
#include <mutex>
#include <string>

#if defined(MAPVERSE_PAYLOAD)
#include <ps5/kernel.h>
#include <signal.h>

#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <machine/reg.h>
#include <machine/ptrace.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <unistd.h>

#endif

namespace mapverse::inject
{
// Defined at namespace scope (not in the anonymous namespace) so the frame
// validator in remote_frame.hpp can reference it.
StepTrace g_last_step;

namespace
{
OwnershipLedger g_unresolved;
std::mutex g_injection_mutex;
}

#if defined(MAPVERSE_PAYLOAD)

namespace
{

// The game process runs eboot.bin from its sandbox; the sandbox path carries
// the title id (…/<TITLE>_NNN/… or …/<TITLE>-app0…).
std::string title_in_path(const std::string &path)
{
    for (std::size_t i = 0; i + 9 <= path.size(); ++i)
    {
        bool letters = true;
        for (int j = 0; j < 4; ++j)
            letters = letters && std::isalpha(static_cast<unsigned char>(path[i + j]));
        bool digits = true;
        for (int j = 4; j < 9; ++j)
            digits = digits && std::isdigit(static_cast<unsigned char>(path[i + j]));
        if (letters && digits && (i == 0 || path[i - 1] == '/') &&
            (i + 9 == path.size() || path[i + 9] == '_' || path[i + 9] == '-' || path[i + 9] == '/'))
            return path.substr(i, 9);
    }
    return {};
}

struct Ps5AppInfo
{
    std::uint32_t app_id;
    std::uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
};
static_assert(offsetof(Ps5AppInfo, title_id) == 16, "Ps5AppInfo title_id offset mismatch");

extern "C" int sceKernelGetAppInfo(pid_t pid, Ps5AppInfo *info);

std::string normalize_valid_title(const char *raw, std::size_t max_len)
{
    if (!raw || max_len < 9)
        return {};
    const std::size_t n = ::strnlen(raw, max_len);
    if (n < 9)
        return {};
    char buf[16] = {};
    const std::size_t copy_n = n < 15 ? n : 15;
    for (std::size_t i = 0; i < copy_n; ++i)
        buf[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(raw[i])));
    buf[copy_n] = '\0';
    if (profile_valid_title_id(buf))
        return std::string(buf);
    // Tolerate trailing suffix after 9-char title ID (e.g. "PPSA12345_00")
    buf[9] = '\0';
    if (profile_valid_title_id(buf))
        return std::string(buf);
    return {};
}

std::string proc_pathname(int pid)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid};
    char buffer[1024];
    std::size_t size = sizeof buffer;
    if (::sysctl(mib, 4, buffer, &size, nullptr, 0) != 0 || size == 0)
        return {};
    return std::string(buffer, strnlen(buffer, size));
}

// Resolve a process's Title ID (e.g. "PPSA23226" / "CUSA00001").
// On PS5 FW 13.60+, KERN_PROC_PATHNAME returns empty for game processes, so we
// query sceKernelGetAppInfo() first (same ABI as ps5-payload-dev/sdk & pldmgr)
// and fall back to parsing the sandbox pathname.
std::string proc_title_id(int pid, int *app_id_out = nullptr)
{
    if (pid <= 1)
        return {};
    Ps5AppInfo info{};
    if (sceKernelGetAppInfo(pid, &info) == 0)
    {
        if (app_id_out != nullptr && info.app_id != 0)
            *app_id_out = static_cast<int>(info.app_id);
        std::string tid = normalize_valid_title(info.title_id, sizeof(info.title_id));
        if (!tid.empty())
            return tid;
        // Defensive fallback if a firmware ever shifts title_id by +4 bytes
        tid = normalize_valid_title(info.title_id + 4, sizeof(info.title_id) - 4);
        if (!tid.empty())
            return tid;
    }
    return title_in_path(proc_pathname(pid));
}

// Every process whose comm is exactly "eboot.bin", excluding this payload.
// KERN_PROC_PATHNAME returns nothing on some firmware (observed on 13.60), so
// the title id cannot always be read back from the process path. Callers must
// treat an empty title as "not verifiable on this firmware", never as a match.
std::vector<int> eboot_pids()
{
    std::vector<int> pids;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    std::size_t size = 0;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0)
        return pids;
    size += size / 2;
    std::string buffer(size, '\0');
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0)
        return pids;
    for (std::size_t at = 0; at + sizeof(int) <= size;)
    {
        const auto *p = reinterpret_cast<const kinfo_proc *>(buffer.data() + at);
        const std::size_t need = offsetof(kinfo_proc, ki_comm) + sizeof(p->ki_comm);
        if (p->ki_structsize < static_cast<int>(need) ||
            static_cast<std::size_t>(p->ki_structsize) > size - at)
            break;
        at += static_cast<std::size_t>(p->ki_structsize);
        if (p->ki_pid <= 1 || p->ki_pid == ::getpid())
            continue;
        if (std::strncmp(p->ki_comm, "eboot.bin", sizeof p->ki_comm) == 0)
            pids.push_back(p->ki_pid);
    }
    return pids;
}


// ---------------------------------------------------------------------------
// Remote-process primitives, ported from John Toernblom's ps5-payload-dev
// pt.c (GPL-3.0-or-later) and the OnionHEN SPRX runtime, which is exactly how
// HyperHEN's Toolbox loads a plugin into a game. mmap/mprotect/munmap run as
// real syscalls in the target; a call single-steps to the function's own ret;
// and the plugin is loaded by a dedicated thread (scePthreadCreate), never by
// borrowing one of the game's own threads.
// ---------------------------------------------------------------------------

long sys_ptrace(int request, pid_t pid, caddr_t addr, int data)
{
    return ::syscall(SYS_ptrace, request, pid, addr, data);
}

bool pt_getregs(int pid, reg &r)
{
    return sys_ptrace(PT_GETREGS, pid, reinterpret_cast<caddr_t>(&r), 0) == 0;
}
bool pt_setregs(int pid, const reg &r)
{
    return sys_ptrace(PT_SETREGS, pid, reinterpret_cast<caddr_t>(const_cast<reg *>(&r)), 0) == 0;
}
// Serialized by inject_sprx. False means ownership of a changed register
// frame has not been resolved; never use another remote syscall on that frame.
bool g_frame_clean = true;
std::string g_transport_error;
bool transport_failure(const char *operation)
{
    g_transport_error = std::string(operation) + " errno=" + std::to_string(errno);
    return false;
}
bool wait_for_stop(int pid, int *status, int timeout_ms)
{
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    do
    {
        const auto got = ::waitpid(pid, status, WNOHANG | WUNTRACED);
        if (got == pid)
            return WIFSTOPPED(*status);
        if (got < 0 && errno != EINTR)
            return transport_failure("waitpid");
        ::usleep(50);
    } while (std::chrono::steady_clock::now() < until);
    errno = ETIMEDOUT;
    return transport_failure("waitpid deadline");
}


bool pt_step(int pid, lwpid_t expected_lwp)
{
    g_last_step = StepTrace{};
    if (sys_ptrace(PT_STEP, pid, reinterpret_cast<caddr_t>(1), 0) != 0)
        return false;
    g_last_step.stepped = true;
    int status = 0;
    if (!wait_for_stop(pid, &status, 3000))
        return false;
    g_last_step.stopped = true;
    g_last_step.status = status;
    g_last_step.stopsig = WSTOPSIG(status);
    g_last_step.sigtrap = g_last_step.stopsig == SIGTRAP;
    reg after{};
    if (pt_getregs(pid, after))
    {
        g_last_step.regs_ok = true;
        g_last_step.rip = static_cast<std::uint64_t>(after.r_rip);
        g_last_step.rsp = static_cast<std::uint64_t>(after.r_rsp);
    }
    if (!g_last_step.sigtrap)
        return false;
    // expected_lwp == 0 means "the caller does not care which thread reported";
    // the diagnostic walk uses that. A real frame call always passes its own.
    if (expected_lwp == 0)
        return true;
    ptrace_lwpinfo info{};
    return sys_ptrace(PT_LWPINFO, pid, reinterpret_cast<caddr_t>(&info), sizeof info) == 0 &&
           info.pl_lwpid == expected_lwp;
}
int pt_copyin(int pid, const void *buf, std::intptr_t addr, std::size_t len)
{
    ptrace_io_desc iod{};
    iod.piod_op = PIOD_WRITE_D;
    iod.piod_offs = reinterpret_cast<void *>(addr);
    iod.piod_addr = const_cast<void *>(buf);
    iod.piod_len = len;
    return sys_ptrace(PT_IO, pid, reinterpret_cast<caddr_t>(&iod), 0) == 0 &&
                   iod.piod_len == len ? 0 : -1;
}
int pt_copyout(int pid, std::intptr_t addr, void *buf, std::size_t len)
{
    ptrace_io_desc iod{};
    iod.piod_op = PIOD_READ_D;
    iod.piod_offs = reinterpret_cast<void *>(addr);
    iod.piod_addr = buf;
    iod.piod_len = len;
    return sys_ptrace(PT_IO, pid, reinterpret_cast<caddr_t>(&iod), 0) == 0 &&
                   iod.piod_len == len ? 0 : -1;
}

// A symbol by NID, from the game's executable (0x1) or its libkernel (0x2001).
std::intptr_t pt_resolve(int pid, const char *nid)
{
    if (std::intptr_t addr = kernel_dynlib_resolve(pid, 0x1, nid))
        return addr;
    return kernel_dynlib_resolve(pid, 0x2001, nid);
}

// Snapshots and scratch ownership survive every failed/incomplete remote call.
RemoteFrame<reg> g_remote_frame;
struct CallStack
{
    std::intptr_t base = 0;
    std::size_t length = 0;
    std::uint64_t entry = 0;
} g_call_stack;

// Read real public-SDK VM records, checking each variable record boundary.
// An unsupported/short/ambiguous VM query refuses execution, never guesses.
bool vm_range(int pid, std::uint64_t address, std::uint64_t length,
              int required, int forbidden = 0)
{
    if (!user_address(address) || length == 0 || !user_address(address + length - 1) ||
        address + length < address)
        return false;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
    std::size_t size = 0;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0 || size > (16u << 20))
        return false;
    std::vector<unsigned char> buffer(size);
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0 || size > buffer.size())
        return false;
    constexpr auto need = offsetof(kinfo_vmentry, kve_protection) + sizeof(kinfo_vmentry::kve_protection);
    for (std::size_t at = 0; at + sizeof(int) <= size;)
    {
        int record_size = 0;
        std::memcpy(&record_size, buffer.data() + at, sizeof record_size);
        if (record_size < static_cast<int>(need) || static_cast<std::size_t>(record_size) > size - at)
            return false;
        kinfo_vmentry record{};
        std::memcpy(&record, buffer.data() + at,
                    std::min(sizeof record, static_cast<std::size_t>(record_size)));
        if (record.kve_start <= address && address + length <= record.kve_end)
            return (record.kve_protection & required) == required &&
                   (record.kve_protection & forbidden) == 0;
        at += static_cast<std::size_t>(record_size);
    }
    return false;
}

struct NativeFrameOps
{
    int pid;
    bool fail(const char *why) const { return transport_failure(why); }
    bool snapshot(reg &original, std::vector<unsigned char> &xsave, int &lwp) const
    {
        ptrace_xstate_info info{};
        ptrace_lwpinfo stopped{};
        if (sys_ptrace(PT_GETXSTATE_INFO, pid, reinterpret_cast<caddr_t>(&info), sizeof info) != 0 ||
            info.xsave_len < 512 || info.xsave_len > 65536)
            return false;
        xsave.resize(info.xsave_len);
        if (!pt_getregs(pid, original) ||
            sys_ptrace(PT_GETXSTATE, pid, reinterpret_cast<caddr_t>(xsave.data()),
                       static_cast<int>(xsave.size())) != 0 ||
            sys_ptrace(PT_LWPINFO, pid, reinterpret_cast<caddr_t>(&stopped), sizeof stopped) != 0 ||
            stopped.pl_lwpid <= 0)
            return false;
        lwp = stopped.pl_lwpid;
        return true;
    }
    bool executable(std::uint64_t address) const
    { return vm_range(pid, address, 1, KVME_PROT_EXEC); }
    // True when `address` is the `syscall` instruction to enter at.
    // If the page is readable the opcode is verified directly. If the page is
    // execute-only (PS5 can map kernel-side text that way) the read is not
    // permitted; the caller's post-step check that rip == address + 2 and rsp is
    // unchanged proves the same boundary without reading any code.
    bool syscall_opcode(std::uint64_t address) const
    {
        if (!vm_range(pid, address, 2, KVME_PROT_EXEC))
            return false;
        std::array<unsigned char, 2> bytes{};
        if (vm_range(pid, address, bytes.size(), KVME_PROT_EXEC | KVME_PROT_READ) &&
            pt_copyout(pid, static_cast<std::intptr_t>(address), bytes.data(), bytes.size()) == 0)
            return bytes[0] == 0x0f && bytes[1] == 0x05;
        return true; // execute-only: verified by the step boundary instead
    }
    bool writable(std::uint64_t address, std::uint64_t length) const
    {
        return g_call_stack.base != 0 &&
               vm_range(pid, address, length, KVME_PROT_READ | KVME_PROT_WRITE, KVME_PROT_EXEC);
    }
    bool write_return(std::uint64_t entry, std::uint64_t return_ip) const
    { return pt_copyin(pid, &return_ip, static_cast<std::intptr_t>(entry), sizeof return_ip) == 0; }
    bool setregs(const reg &registers) const { return pt_setregs(pid, registers); }
    bool getregs(reg &registers) const { return pt_getregs(pid, registers); }
    bool step(int lwp) const { return pt_step(pid, static_cast<lwpid_t>(lwp)); }
    std::int64_t now_ms() const
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    bool restore(const reg &original, const std::vector<unsigned char> &xsave) const
    {
        if (sys_ptrace(PT_SETXSTATE, pid,
                       reinterpret_cast<caddr_t>(const_cast<unsigned char *>(xsave.data())),
                       static_cast<int>(xsave.size())) != 0 || !pt_setregs(pid, original))
            return false;
        reg actual{};
        std::vector<unsigned char> actual_xsave(xsave.size());
        return pt_getregs(pid, actual) &&
               sys_ptrace(PT_GETXSTATE, pid, reinterpret_cast<caddr_t>(actual_xsave.data()),
                          static_cast<int>(actual_xsave.size())) == 0 &&
               std::memcmp(&actual, &original, sizeof original) == 0 && actual_xsave == xsave;
    }
};

// The HYPERHEN NID/syscall/pthread mechanism is retained. Safety boundary:
// bootstrap syscalls execute only 0f05, not a RET through unknown game bytes;
// the libc pthread-create call uses a private initialized guarded stack.
bool pt_enter(int pid, std::intptr_t fn, const std::uint64_t args[6],
              bool is_syscall, int sysno, std::uint64_t *rax)
{
    if (!g_frame_clean)
        return transport_failure("unresolved remote frame");
    NativeFrameOps ops{pid};
    const bool complete = execute_remote_frame(ops, g_remote_frame, static_cast<std::uint64_t>(fn),
        args, is_syscall, sysno, is_syscall ? 0 : g_call_stack.entry, rax);
    g_frame_clean = !g_remote_frame.dirty;
    return complete;
}
// Diagnostic: last remote syscall number, raw rax and whether the frame
// transport itself succeeded. Lets a caller tell "syscall returned -1" from
// "the remote frame never ran".
struct SyscallTrace
{
    int sysno = -1;
    std::uint64_t rax = 0;
    bool transport_ok = false;
};
SyscallTrace g_last_syscall;


// Walk the target's getpid wrapper instruction by instruction and record each
// advance. Used to discover where the `syscall` really is when the code page is
// execute-only and cannot be read. Bounded and fully restored afterwards.
std::string describe_getpid_wrapper(int pid)
{
    const auto fn = pt_resolve(pid, "HoLVWNanBBc");
    if (fn == 0)
        return "getpid export unresolved";
    reg original{};
    if (!pt_getregs(pid, original))
        return "cannot read target registers";
    reg probe = original;
    probe.r_rip = static_cast<decltype(probe.r_rip)>(fn);
    const auto entry_rsp = static_cast<std::uint64_t>(probe.r_rsp);
    if (!pt_setregs(pid, probe))
        return "cannot set target registers";

    char line[192];
    std::string out;
    std::snprintf(line, sizeof line, "walk fn=0x%llx rsp=0x%llx\n",
                  static_cast<unsigned long long>(fn),
                  static_cast<unsigned long long>(entry_rsp));
    out += line;

    // Report the mapping and whether the first byte is readable, so a failed
    // first step is attributable rather than mysterious.
    NativeFrameOps probe_ops{pid};
    std::snprintf(line, sizeof line, "  exec=%d readable=%d\n",
                  probe_ops.executable(static_cast<std::uint64_t>(fn)) ? 1 : 0,
                  vm_range(pid, static_cast<std::uint64_t>(fn), 1,
                           KVME_PROT_EXEC | KVME_PROT_READ) ? 1 : 0);
    out += line;

    for (int i = 0; i < 10; ++i)
    {
        const auto before = static_cast<std::uint64_t>(probe.r_rip);
        const auto rax_before = static_cast<std::uint64_t>(probe.r_rax);
        if (!pt_step(pid, 0) || !pt_getregs(pid, probe))
        {
            std::snprintf(line, sizeof line,
                          "  step %d FAILED at 0x%llx stepped=%d stopped=%d status=0x%x sig=%d\n",
                          i, static_cast<unsigned long long>(before),
                          g_last_step.stepped ? 1 : 0, g_last_step.stopped ? 1 : 0,
                          static_cast<unsigned>(g_last_step.status), g_last_step.stopsig);
            out += line;
            break;
        }
        const auto after = static_cast<std::uint64_t>(probe.r_rip);
        const auto rsp_after = static_cast<std::uint64_t>(probe.r_rsp);
        std::snprintf(line, sizeof line,
                      "  +0x%02llx -> +0x%02llx (adv=%lld) rax=0x%llx->0x%llx rsp%s\n",
                      static_cast<unsigned long long>(before - fn),
                      static_cast<unsigned long long>(after - fn),
                      static_cast<long long>(after - before),
                      static_cast<unsigned long long>(rax_before),
                      static_cast<unsigned long long>(probe.r_rax),
                      rsp_after == entry_rsp ? "=" : " MOVED");
        out += line;
        if (rsp_after != entry_rsp || after <= before)
            break;
    }
    (void)pt_setregs(pid, original);
    return out;
}

long pt_syscall(int pid, int sysno, std::uint64_t a0, std::uint64_t a1, std::uint64_t a2,
                std::uint64_t a3, std::uint64_t a4, std::uint64_t a5)
{
    g_last_syscall = SyscallTrace{sysno, 0, false};
    // HoLVWNanBBc = getpid. Its body contains a `syscall`; entering at +0xa with
    // rax set to sysno performs an arbitrary syscall and stops at the opcode.
    // Preferred over an opcode scan: the wrapper is a known libkernel export.
    // Locate the `syscall` inside the target's getpid wrapper by stepping, not
    // by reading: libkernel text can be execute-only, and the upstream +0xa
    // offset lands on the wrapper's `mov eax, SYS_getpid`, not the syscall.
    // Measured by single-stepping the target's getpid wrapper (WALK):
    //   +0x00 -> +0x07  sets rax = 0x14 (SYS_getpid)
    //   +0x07 -> +0x0a  rax unchanged
    //   +0x0a -> +0x0c  rax 0x14 -> 0x5b   <- the syscall (2 bytes), returns 91
    //   +0x0c -> +0x0e  rax unchanged
    //   +0x0e -> ...    ret (rsp moves)
    // So the `syscall` is at +0x0a and executes correctly; 91 is the game's pid.
    auto stub = static_cast<std::intptr_t>(pt_resolve(pid, "HoLVWNanBBc"));
    if (stub == 0)
    {
        g_transport_error = "getpid export not resolvable in target";
        return -1;
    }
    stub = static_cast<std::intptr_t>(static_cast<std::uint64_t>(stub) + 0xa);
    const std::uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
    std::uint64_t result = static_cast<std::uint64_t>(-1);
    const bool ran = pt_enter(pid, stub, args, true, sysno, &result);
    g_last_syscall.rax = result;
    g_last_syscall.transport_ok = ran;
    return ran ? static_cast<long>(result) : -1;
}

std::intptr_t pt_mmap(int pid, std::size_t len, int prot)
{
    const auto at = static_cast<std::intptr_t>(
        pt_syscall(pid, SYS_mmap, 0, len, static_cast<std::uint64_t>(prot),
                   MAP_PRIVATE | MAP_ANONYMOUS, static_cast<std::uint64_t>(-1), 0));
    // A real mapping is a user address. Anything tiny (or unaligned) means the
    // syscall did not return an address, whatever its value looks like, so
    // treat it as failure and keep the trace for the caller.
    const bool plausible = at != -1 &&
        static_cast<std::uint64_t>(at) >= 0x10000 &&
        (static_cast<std::uint64_t>(at) & 0xfff) == 0;
    if (!plausible)
    {
        char detail[256];
        std::snprintf(detail, sizeof detail,
                      "mmap sysno=%d len=0x%zx prot=0x%x ran=%d rax=0x%llx prev=[%s]",
                      g_last_syscall.sysno, len, static_cast<unsigned>(prot),
                      g_last_syscall.transport_ok ? 1 : 0,
                      static_cast<unsigned long long>(g_last_syscall.rax),
                      g_transport_error.c_str());
        g_transport_error = detail;
        return -1;
    }
    return at;
}
int pt_mprotect(int pid, std::intptr_t addr, std::size_t len, int prot)
{
    return static_cast<int>(pt_syscall(pid, SYS_mprotect, static_cast<std::uint64_t>(addr), len,
                                       static_cast<std::uint64_t>(prot), 0, 0, 0));
}
int pt_munmap(int pid, std::intptr_t addr, std::size_t len)
{
    return static_cast<int>(
        pt_syscall(pid, SYS_munmap, static_cast<std::uint64_t>(addr), len, 0, 0, 0, 0));
}

// Guard sizes are deliberately multiples of both the 4K API unit and PS5's
// 16K pages. Only the interior is RW; neither guard may become executable.
bool pt_call(int pid, std::intptr_t fn, const std::uint64_t args[6], std::uint64_t *result)
{
    if (!g_frame_clean || g_call_stack.base != 0)
        return transport_failure("unresolved private stack");
    constexpr std::size_t guard = 0x10000;
    constexpr std::size_t interior = kCallStackBytes + guard;
    constexpr std::size_t total = interior + 2 * guard;
    // Reserve readable/writable: an all-PROT_NONE mapping is refused by some
    // firmware. The guards are then closed down to PROT_NONE explicitly.
    const auto base = pt_mmap(pid, total, PROT_READ | PROT_WRITE);
    if (base == -1)
        return false;
    g_call_stack = {base, total, static_cast<std::uint64_t>(base) + guard + interior - 8};
    bool complete = false;
    if (user_address(static_cast<std::uint64_t>(base)) &&
        pt_mprotect(pid, base, guard, PROT_NONE) == 0 &&
        pt_mprotect(pid, base + guard + interior, guard, PROT_NONE) == 0 &&
        pt_mprotect(pid, base + guard, interior, PROT_READ | PROT_WRITE) == 0 &&
        vm_range(pid, static_cast<std::uint64_t>(base), guard, 0,
                 KVME_PROT_READ | KVME_PROT_WRITE | KVME_PROT_EXEC) &&
        vm_range(pid, static_cast<std::uint64_t>(base) + guard + interior, guard, 0,
                 KVME_PROT_READ | KVME_PROT_WRITE | KVME_PROT_EXEC))
        complete = pt_enter(pid, fn, args, false, 0, result);
    // No partial-call unwind. Dirty frames retain both snapshot and stack.
    if (!g_frame_clean)
        return false;
    if (pt_munmap(pid, g_call_stack.base, g_call_stack.length) != 0)
    {
        g_frame_clean = false;
        return transport_failure("release private call stack");
    }
    g_call_stack = {};
    return complete;
}

// Generation comes from the public kernel process record, not an allocation
// pointer alone. Failed/short/multiple observations are Unknown, never Exit.
bool process_record(int pid, kinfo_proc &record)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    std::size_t size = 0;
    constexpr auto need_start = offsetof(kinfo_proc, ki_start) + sizeof(kinfo_proc::ki_start);
    constexpr auto need_comm = offsetof(kinfo_proc, ki_comm) + sizeof(kinfo_proc::ki_comm);
    constexpr auto need = need_start > need_comm ? need_start : need_comm;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size < need || size > (1u << 20))
        return false;
    std::vector<unsigned char> buffer(size);
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0 ||
        size < need || size > buffer.size())
        return false;
    record = {};
    std::memcpy(&record, buffer.data(), std::min(sizeof record, size));
    return record.ki_structsize > 0 && static_cast<std::size_t>(record.ki_structsize) == size &&
           record.ki_pid == pid && std::strncmp(record.ki_comm, "eboot.bin", sizeof record.ki_comm) == 0;
}
ProcessIdentity observe_identity(int pid, const std::string &title)
{
    kinfo_proc before{}, after{};
    if (!process_record(pid, before))
        return {};
    ProcessIdentity identity{pid, before.ki_start.tv_sec, before.ki_start.tv_usec,
                             kernel_get_proc(pid), title};
    if (!identity.valid() || proc_title_id(pid) != title ||
        !process_record(pid, after) || before.ki_start.tv_sec != after.ki_start.tv_sec ||
        before.ki_start.tv_usec != after.ki_start.tv_usec || kernel_get_proc(pid) != identity.kernel_object)
        return {};
    return identity;
}

bool proc_alive(int pid)
{
    return kernel_get_proc(pid) != 0;
}
} // namespace

std::string process_table()
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    std::size_t size = 0;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0)
        return "error process scan failed\n";
    size += size / 2;
    std::string buffer(size, '\0');
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0)
        return "error process scan failed\n";
    std::string out;
    for (std::size_t at = 0; at + sizeof(int) <= size;)
    {
        const auto *p = reinterpret_cast<const kinfo_proc *>(buffer.data() + at);
        const std::size_t need = offsetof(kinfo_proc, ki_comm) + sizeof(p->ki_comm);
        if (p->ki_structsize < static_cast<int>(need) ||
            static_cast<std::size_t>(p->ki_structsize) > size - at)
            break;
        at += static_cast<std::size_t>(p->ki_structsize);
        if (p->ki_pid <= 1)
            continue;
        const std::string path = proc_pathname(p->ki_pid);
        const std::string tid = proc_title_id(p->ki_pid);
        const std::string comm(p->ki_comm, ::strnlen(p->ki_comm, sizeof p->ki_comm));
        out += std::to_string(p->ki_pid) + "\t" + comm + "\t" + tid + "\t" + path + "\n";
    }
    return out.empty() ? std::string("(no processes)\n") : out;
}

std::pair<std::string, int> running_game(int *app_id)
{
    if (app_id != nullptr)
        *app_id = -1;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    std::size_t size = 0;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0)
        return {std::string(), -1};
    size += size / 2;
    std::string buffer(size, '\0');
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0)
        return {std::string(), -1};
    int found = -1;
    int matches = 0;
    for (std::size_t at = 0; at + sizeof(int) <= size;)
    {
        const auto *p = reinterpret_cast<const kinfo_proc *>(buffer.data() + at);
        const std::size_t need = offsetof(kinfo_proc, ki_comm) + sizeof(p->ki_comm);
        if (p->ki_structsize < static_cast<int>(need) ||
            static_cast<std::size_t>(p->ki_structsize) > size - at)
            break;
        at += static_cast<std::size_t>(p->ki_structsize);
        if (p->ki_pid <= 1 || p->ki_pid == ::getpid() ||
            std::strncmp(p->ki_comm, "eboot.bin", sizeof(p->ki_comm)) != 0)
            continue;
        int aid = -1;
        const auto title = proc_title_id(p->ki_pid, &aid);
        if (title.starts_with("CUSA") || title.starts_with("PPSA"))
        {
            if (app_id != nullptr)
                *app_id = aid;
            return {title, p->ki_pid};
        }
        // Only treat eboot.bin with an unreadable title as an unknown candidate
        // (never misclassify known system/webapp titles such as NPXS or CHRN).
        if (title.empty())
        {
            found = p->ki_pid;
            ++matches;
        }
    }
    // Exactly one eboot.bin is unambiguous even when its path cannot be read.
    if (matches == 1)
        return {std::string(), found};
    return {std::string(), -1};
}

int pid_of_title(const std::string &title)
{
    if (title.empty())
        return -1;
    // The kernel's kinfo_proc may be a different size than the compiled one, so
    // each record is walked by its own ki_structsize, never sizeof() (the same
    // way the service's process scan does it).
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    std::size_t size = 0;
    if (::sysctl(mib, 4, nullptr, &size, nullptr, 0) != 0 || size == 0)
        return -1;
    size += size / 2;
    std::string buffer(size, '\0');
    if (::sysctl(mib, 4, buffer.data(), &size, nullptr, 0) != 0)
        return -1;
    // Never fall back to an unrelated eboot.bin when the requested title is absent.
    int fallback = -1;
    int others = 0;
    for (std::size_t at = 0; at + sizeof(int) <= size;)
    {
        const auto *p = reinterpret_cast<const kinfo_proc *>(buffer.data() + at);
        const std::size_t need = offsetof(kinfo_proc, ki_comm) + sizeof(p->ki_comm);
        if (p->ki_structsize < static_cast<int>(need) ||
            static_cast<std::size_t>(p->ki_structsize) > size - at)
            break;
        at += static_cast<std::size_t>(p->ki_structsize);
        const int pid = p->ki_pid;
        if (pid <= 1 || pid == ::getpid() || std::strncmp(p->ki_comm, "eboot.bin", sizeof p->ki_comm) != 0)
            continue;
        const std::string tid = proc_title_id(pid);
        if (tid == title)
            return pid;
        if (tid.empty())
        {
            fallback = pid; // comm matched but the title is unreadable on this fw
            ++others;
        }
    }
    // Firmware where KERN_PROC_PATHNAME returns nothing: accept the only
    // eboot.bin there is, and only when it is the sole candidate.
    if (others == 1)
        return fallback;
    return -1;
}

namespace
{
struct ManualLoadedEntry
{
    int pid;
    std::intptr_t identity;
    std::string basename;
    std::uint32_t handle;
};
std::mutex g_manual_loaded_mutex;
std::vector<ManualLoadedEntry> g_manual_loaded;
std::uint32_t g_next_manual_handle = 0x80000001u;

std::uint32_t find_manual_loaded(int pid, std::intptr_t identity, const std::string &basename)
{
    if (pid <= 1 || identity == 0 || basename.empty())
        return 0;
    std::lock_guard<std::mutex> lock(g_manual_loaded_mutex);
    for (auto it = g_manual_loaded.begin(); it != g_manual_loaded.end();)
    {
        if (kernel_get_proc(it->pid) != it->identity)
        {
            it = g_manual_loaded.erase(it);
            continue;
        }
        if (it->pid == pid && it->identity == identity && it->basename == basename)
            return it->handle;
        ++it;
    }
    return 0;
}

std::uint32_t record_manual_loaded(int pid, std::intptr_t identity, const std::string &basename)
{
    std::lock_guard<std::mutex> lock(g_manual_loaded_mutex);
    for (const auto &e : g_manual_loaded)
    {
        if (e.pid == pid && e.identity == identity && e.basename == basename)
            return e.handle;
    }
    const std::uint32_t h = g_next_manual_handle++;
    if (g_next_manual_handle < 0x80000001u)
        g_next_manual_handle = 0x80000001u;
    g_manual_loaded.push_back({pid, identity, basename, h});
    return h;
}

// Forward declaration for automatic fallback when sceKernelLoadStartModule refuses an FSELF/OELF.
InjectResult manual_map_sprx_fallback(int pid, std::intptr_t identity, const std::string &host_path);

class NativeLoadRuntime
{
  public:
    NativeLoadRuntime(int pid, std::intptr_t identity, std::string title)
        : pid_(pid), identity_(identity), title_(std::move(title)) {}
    bool alive() const
    {
        if (kernel_get_proc(pid_) != identity_)
            return false;
        const std::string cur_title = proc_title_id(pid_);
        // An unreadable title cannot confirm or refute the title; the process
        // generation check above already ties this to the exact process.
        if (cur_title.empty())
            return true;
        return cur_title == title_;
    }
    bool frame_clean() const { return g_frame_clean; }
    std::uint32_t find_loaded(const std::string &name) const
    {
        std::uint32_t handle = 0;
        if (kernel_dynlib_handle(pid_, name.c_str(), &handle) == 0 && handle != 0)
            return handle;
        return find_manual_loaded(pid_, identity_, name);
    }
    bool attach()
    {
        if (!alive())
            return false;
        if (sys_ptrace(PT_ATTACH, pid_, nullptr, 0) != 0)
            return false;
        int status = 0;
        if (!wait_for_stop(pid_, &status, 3000))
        {
            // No register mutation occurred, but failure to release attach is
            // unresolved ownership. Record it rather than calling success.
            g_frame_clean = sys_ptrace(PT_DETACH, pid_, nullptr, 0) == 0;
            return false;
        }
        if (!alive())
        {
            g_frame_clean = sys_ptrace(PT_DETACH, pid_, nullptr, 0) == 0;
            return false;
        }
        return true;
    }
    bool detach() { return sys_ptrace(PT_DETACH, pid_, nullptr, 0) == 0; }
    std::intptr_t resolve(const char *nid) { return pt_resolve(pid_, nid); }
    std::intptr_t map() { return pt_mmap(pid_, kLoadPageSize, PROT_READ | PROT_WRITE); }
    bool unmap(std::intptr_t page) { return pt_munmap(pid_, page, kLoadPageSize) == 0; }
    bool write(std::intptr_t addr, const void *data, std::size_t len)
    { return pt_copyin(pid_, data, addr, len) == 0; }
    bool executable(std::intptr_t addr)
    { return pt_mprotect(pid_, addr, kLoadPageSize, PROT_READ | PROT_EXEC) == 0; }
    bool create(std::intptr_t fn, std::intptr_t thread, std::intptr_t code,
                std::intptr_t context, std::uint64_t *result)
    {
        const std::uint64_t args[6] = {static_cast<std::uint64_t>(thread), 0,
            static_cast<std::uint64_t>(code), static_cast<std::uint64_t>(context), 0, 0};
        return pt_call(pid_, fn, args, result);
    }
    bool read_result(std::intptr_t addr, std::int64_t *value)
    { return kernel_proc_copyout(pid_, addr, value, sizeof *value) == 0; }
    std::int64_t now_ms() const
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    void pause_ms(int ms) { ::usleep(static_cast<useconds_t>(ms * 1000)); }
  private:
    int pid_;
    std::intptr_t identity_;
    std::string title_;
};

// Mirror OnionHEN PreparedTargetAccess: stage a plugin into an exec-capable
// directory inside a sandboxed game's own container (NEVER swap fd_rdir/fd_jdir
// on a live game and NEVER stage into download0 which is mounted MNT_NOEXEC).
bool find_sandbox_slot(const std::string &title, std::string *slot_out)
{
    if (!slot_out || title.empty())
        return false;
    std::string best;
    time_t best_mtime = 0;
    for (int slot = 0; slot <= 50; ++slot)
    {
        char buf[128] = {};
        std::snprintf(buf, sizeof buf, "/mnt/sandbox/%s_%03d", title.c_str(), slot);
        struct stat st{};
        if (::stat(buf, &st) == 0 && S_ISDIR(st.st_mode))
        {
            if (best.empty() || st.st_mtime >= best_mtime)
            {
                best = buf;
                best_mtime = st.st_mtime;
            }
        }
    }
    if (best.empty())
        return false;
    *slot_out = std::move(best);
    return true;
}

bool copy_file_exec_atomic(const std::string &src_path, const std::string &dst_dir,
                           const std::string &dst_path)
{
    if (::mkdir(dst_dir.c_str(), 0755) != 0 && errno != EEXIST)
        return false;
    (void)::chmod(dst_dir.c_str(), 0755);

    const int src_fd = ::open(src_path.c_str(), O_RDONLY);
    if (src_fd < 0)
        return false;

    const std::string tmp_path = dst_path + ".tmp";
    const int dst_fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (dst_fd < 0)
    {
        ::close(src_fd);
        return false;
    }

    unsigned char buf[16384];
    bool ok = true;
    while (true)
    {
        const ssize_t n = ::read(src_fd, buf, sizeof buf);
        if (n == 0)
            break;
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        ssize_t written = 0;
        while (written < n)
        {
            const ssize_t w = ::write(dst_fd, buf + written, static_cast<std::size_t>(n - written));
            if (w < 0)
            {
                if (errno == EINTR)
                    continue;
                ok = false;
                break;
            }
            written += w;
        }
        if (!ok)
            break;
    }

    if (::close(dst_fd) != 0)
        ok = false;
    ::close(src_fd);

    if (!ok)
    {
        (void)::unlink(tmp_path.c_str());
        return false;
    }
    (void)::chmod(tmp_path.c_str(), 0755);
    if (::rename(tmp_path.c_str(), dst_path.c_str()) != 0)
    {
        (void)::unlink(tmp_path.c_str());
        return false;
    }
    (void)::chmod(dst_path.c_str(), 0755);
    return true;
}

std::string prepare_guest_plugin_path(int pid, const std::string &title,
                                      const std::string &host_path)
{
    (void)::chmod(host_path.c_str(), 0755);
    const std::intptr_t root_vnode = kernel_get_root_vnode();
    const std::intptr_t rootdir = kernel_get_proc_rootdir(pid);
    const bool sandboxed = (root_vnode != 0 && rootdir != 0 && rootdir != root_vnode);
    if (!sandboxed)
        return host_path;

    std::string slot_path;
    if (!find_sandbox_slot(title, &slot_path))
        return host_path;

    // If the file is already mounted directly inside the sandbox (e.g. /data/...),
    // use it directly after ensuring +x permissions.
    const std::string direct_in_sandbox = slot_path + host_path;
    struct stat st{};
    if (::stat(direct_in_sandbox.c_str(), &st) == 0 && S_ISREG(st.st_mode))
    {
        (void)::chmod(direct_in_sandbox.c_str(), 0755);
        return host_path;
    }

    // Stage into an exec-capable directory inside the sandbox (avoid download0: MNT_NOEXEC).
    constexpr const char *kExecSubdirs[] = {"data", "system_tmp", "temp0"};
    std::string host_stage_dir;
    std::string guest_stage_dir;
    for (const char *sub : kExecSubdirs)
    {
        const std::string candidate = slot_path + "/" + sub;
        if (::stat(candidate.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
        {
            host_stage_dir = candidate + "/.chronic_sprx";
            guest_stage_dir = std::string("/") + sub + "/.chronic_sprx";
            break;
        }
    }
    if (host_stage_dir.empty())
    {
        host_stage_dir = slot_path + "/.chronic_sprx";
        guest_stage_dir = "/.chronic_sprx";
    }

    const std::size_t slash = host_path.find_last_of('/');
    const std::string base = (slash == std::string::npos) ? host_path : host_path.substr(slash + 1);
    const std::string host_stage_path = host_stage_dir + "/" + base;
    if (copy_file_exec_atomic(host_path, host_stage_dir, host_stage_path))
        return guest_stage_dir + "/" + base;

    return host_path;
}

// Transiently elevate target game ucred (mirroring OnionHEN PreparedTargetAccess)
// so sceKernelLoadStartModule can load homebrew/FSELF .sprx modules, then always
// restore the exact saved ucred snapshot upon scope exit.
class ScopedTargetCredElevation
{
  public:
    ScopedTargetCredElevation(int pid, std::intptr_t identity, bool enable)
        : pid_(pid), identity_(identity)
    {
        if (!enable || pid_ <= 1 || identity_ == 0 || kernel_get_proc(pid_) != identity_)
            return;

        saved_uid_ = kernel_get_ucred_uid(pid_);
        saved_ruid_ = kernel_get_ucred_ruid(pid_);
        saved_svuid_ = kernel_get_ucred_svuid(pid_);
        saved_rgid_ = kernel_get_ucred_rgid(pid_);
        saved_svgid_ = kernel_get_ucred_svgid(pid_);
        saved_authid_ = kernel_get_ucred_authid(pid_);
        if (saved_authid_ == 0 ||
            kernel_get_ucred_caps(pid_, saved_caps_) != 0 ||
            kernel_get_ucred_attrs(pid_, saved_attrs_) != 0)
            return;

        static constexpr std::uint8_t kFullCaps[16] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        };
        static constexpr std::uint64_t kJbAuthId = 0x4801000000000013ull;

        std::uint8_t elev_attrs[32];
        std::memcpy(elev_attrs, saved_attrs_, sizeof elev_attrs);
        elev_attrs[3] |= 0x80;

        if (kernel_set_ucred_uid(pid_, 0) != 0)
            return;
        (void)kernel_set_ucred_ruid(pid_, 0);
        (void)kernel_set_ucred_svuid(pid_, 0);
        (void)kernel_set_ucred_rgid(pid_, 0);
        (void)kernel_set_ucred_svgid(pid_, 0);
        (void)kernel_set_ucred_authid(pid_, kJbAuthId);
        (void)kernel_set_ucred_caps(pid_, kFullCaps);
        (void)kernel_set_ucred_attrs(pid_, elev_attrs);
        elevated_ = true;
    }

    ~ScopedTargetCredElevation()
    {
        if (!elevated_ || pid_ <= 1 || kernel_get_proc(pid_) != identity_)
            return;
        (void)kernel_set_ucred_attrs(pid_, saved_attrs_);
        (void)kernel_set_ucred_caps(pid_, saved_caps_);
        (void)kernel_set_ucred_authid(pid_, saved_authid_);
        (void)kernel_set_ucred_svgid(pid_, saved_svgid_);
        (void)kernel_set_ucred_rgid(pid_, saved_rgid_);
        (void)kernel_set_ucred_svuid(pid_, saved_svuid_);
        (void)kernel_set_ucred_ruid(pid_, saved_ruid_);
        (void)kernel_set_ucred_uid(pid_, saved_uid_);
    }

    ScopedTargetCredElevation(const ScopedTargetCredElevation &) = delete;
    ScopedTargetCredElevation &operator=(const ScopedTargetCredElevation &) = delete;

  private:
    int pid_;
    std::intptr_t identity_;
    bool elevated_ = false;
    uid_t saved_uid_ = 0;
    uid_t saved_ruid_ = 0;
    uid_t saved_svuid_ = 0;
    gid_t saved_rgid_ = 0;
    gid_t saved_svgid_ = 0;
    std::uint64_t saved_authid_ = 0;
    std::uint8_t saved_caps_[16] = {};
    std::uint8_t saved_attrs_[32] = {};
};
} // namespace

InjectResult inject_sprx(int pid, const std::string &sprx_path, bool dry_run,
                         const std::string &expected_title)
{
    std::lock_guard<std::mutex> guard(g_injection_mutex);
    const auto identity = kernel_get_proc(pid);
    const auto observed = observe_identity(pid, expected_title);
    // Fail closed: a retained attempt for this exact process blocks every retry,
    // because a missing PID or reused identity cannot prove safe recovery.
    if (g_unresolved.unresolved())
    {
        const auto &held = g_unresolved.attempt()->process;
        if (held.pid == pid && held.kernel_object == identity && identity != 0)
        {
            InjectResult out;
            out.uncertain = true;
            out.error = "previous injection has unresolved ownership; restart game before retry";
            return out;
        }
    }
    if (pid <= 1 || identity == 0 || !profile_valid_title_id(expected_title.c_str()))
    {
        InjectResult out;
        out.error = "the exact game process is not running";
        return out;
    }
    // Identity gate. Resolve via sceKernelGetAppInfo() / KERN_PROC_PATHNAME.
    // Only if neither yields a title ID on a given firmware do we fall back to
    // requiring a unique eboot.bin candidate.
    {
        const std::string actual_title = proc_title_id(pid);
        if (!actual_title.empty())
        {
            if (actual_title != expected_title)
            {
                InjectResult out;
                out.error = "the exact game process is not running";
                return out;
            }
        }
        else
        {
            const auto candidates = eboot_pids();
            if (candidates.size() != 1 || candidates.front() != pid)
            {
                InjectResult out;
                out.error = "process title is unreadable on this firmware and the "
                            "eboot.bin candidate is not unique; refusing";
                return out;
            }
        }
    }
    std::string canonical;
    if (!canonical_plugin_file(sprx_path, &canonical))
    {
        InjectResult out;
        out.error = "plugin must resolve to an existing nonempty regular .sprx/.prx file";
        return out;
    }
    const std::string guest_path = dry_run
        ? canonical
        : prepare_guest_plugin_path(pid, expected_title, canonical);
    ScopedTargetCredElevation cred_guard(pid, identity, !dry_run);
    g_frame_clean = true;
    g_transport_error.clear();
    NativeLoadRuntime runtime(pid, identity, expected_title);
    InjectResult result = load_transaction(runtime, guest_path, dry_run);
    if (!g_frame_clean)
        result.uncertain = true;
    // Automatic Manual-Map fallback (with in-memory FSELF unwrapping + JMP_SLOT
    // relocation) when sceKernelLoadStartModule refuses an unsigned/FSELF module
    // on FW 13.60 (ENOEXEC / ESDKVERSION / EACCES / ENOENT).
    if (!dry_run && !result.ok && !result.uncertain && g_frame_clean)
    {
        const auto sce_rc = static_cast<std::uint32_t>(static_cast<std::int32_t>(result.raw));
        if (sce_rc == 0x80020008u || sce_rc == 0x80020063u ||
            sce_rc == 0x8002000Du || sce_rc == 0x80020002u)
        {
            InjectResult mm = manual_map_sprx_fallback(pid, identity, canonical);
            if (mm.ok || !mm.error.empty())
            {
                if (!mm.ok)
                    mm.error = result.error + "; " + mm.error;
                result = std::move(mm);
            }
            if (!g_frame_clean)
                result.uncertain = true;
        }
    }
    if (result.uncertain)
    {
        // Retain the full generation-bound identity so a reused PID or a
        // restarted process is distinguishable from this attempt.
        ProcessIdentity held = observed;
        if (!held.valid())
        {
            held = ProcessIdentity{};
            held.pid = pid;
            held.kernel_object = identity;
            held.title = expected_title;
        }
        g_unresolved.hold(held, {}, result.thread_started);
    }
    if (!result.ok && !g_transport_error.empty())
        result.error += " [" + g_transport_error + "]";
    return result;
}

bool eject_module(int pid, std::uint32_t handle, std::string *error)
{
    // Unloading needs its own in-game thread the same way loading does; left
    // for when a plugin needs removing without restarting the game.
    (void)pid;
    (void)handle;
    if (error != nullptr)
        *error = "ejecting is not implemented yet; restart the game to unload";
    return false;
}


std::int64_t game_load_path(const std::string &path, std::string *error)
{
    const int pid = running_game().second;
    if (pid <= 1)
    {
        if (error) *error = "no game running";
        return 0;
    }
    if (path.empty() || path.size() + 1 > 0x3000 || path.find('\0') != std::string::npos)
    {
        if (error) *error = "invalid path";
        return 0;
    }
    if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
    {
        if (error) *error = "attach failed";
        return 0;
    }
    int status = 0;
    if (!wait_for_stop(pid, &status, 3000))
    {
        (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
        if (error) *error = "no stop after attach";
        return 0;
    }
    std::int64_t result = 0;
    const auto load_fn = pt_resolve(pid, "wzvqT4UqKX8"); // sceKernelLoadStartModule
    if (load_fn == 0)
    {
        if (error) *error = "LoadStartModule NID unresolved";
    }
    else
    {
        const auto page = pt_mmap(pid, kLoadPageSize, PROT_READ | PROT_WRITE);
        if (page == -1)
        {
            if (error) *error = "mmap failed: " + g_transport_error;
        }
        else if (pt_copyin(pid, path.c_str(), page, path.size() + 1) != 0)
        {
            if (error) *error = "copyin path failed";
        }
        else
        {
            const std::uint64_t args[6] = {static_cast<std::uint64_t>(page), 0, 0, 0, 0, 0};
            std::uint64_t raw = 0;
            if (pt_call(pid, load_fn, args, &raw))
                result = static_cast<std::int64_t>(static_cast<std::int32_t>(raw));
            else if (error)
                *error = "remote call failed: " + g_transport_error;
        }
    }
    (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
    return result;
}


// ---------------------------------------------------------------------------
// Manual module mapping: map a module's PT_LOAD segments into the game and call
// its entry, without going through the filesystem or sceKernelLoadStartModule.
// This is the route for a module the game's sandbox cannot see (its whole view
// is the streamed fake PKG). Stage 1 handles PT_LOAD + R_X86_64_RELATIVE only.
// ---------------------------------------------------------------------------
namespace
{
struct Elf64EhdrMini
{
    unsigned char ident[16];
    std::uint16_t type, machine;
    std::uint32_t version;
    std::uint64_t entry, phoff, shoff;
    std::uint32_t flags;
    std::uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct Elf64PhdrMini
{
    std::uint32_t type, flags;
    std::uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
struct Elf64RelaMini
{
    std::uint64_t offset, info;
    std::int64_t addend;
};
constexpr std::uint32_t kPtLoad = 1, kPtDynamic = 2, kPtSceDynlibData = 0x61000000u;
constexpr std::uint64_t kDtNull = 0, kDtPltRelSz = 2, kDtStrTab = 5, kDtSymTab = 6,
                        kDtRela = 7, kDtRelaSz = 8, kDtInit = 12, kDtJmpRel = 23,
                        kDtInitArray = 25, kDtInitArraySz = 27;
constexpr std::uint64_t kDtSceJmpRel = 0x61000029ull, kDtScePltRelSz = 0x6100002dull,
                        kDtSceRela = 0x6100002full, kDtSceRelaSz = 0x61000031ull,
                        kDtSceStrTab = 0x61000035ull, kDtSceSymTab = 0x61000039ull,
                        kDtSceSymTabSz = 0x6100003full;
constexpr std::uint32_t kRel64 = 1, kRelGlobDat = 6, kRelJmpSlot = 7, kRelRelative = 8;

std::uint64_t align_up(std::uint64_t v, std::uint64_t a)
{ return a ? (v + a - 1) / a * a : v; }

std::uint64_t align_down(std::uint64_t v, std::uint64_t a)
{ return a ? (v & ~(a - 1)) : v; }

// Unwrap an uncompressed PS5/PS4 FSELF (54 14 F5 EE / 4F 15 3D 1D) into a flat
// ELF64 image in memory; pass raw \x7fELF files through unchanged.
bool unwrap_fself_to_elf(const std::vector<unsigned char> &raw,
                         std::vector<unsigned char> &elf_out,
                         std::string *why)
{
    if (raw.size() < sizeof(Elf64EhdrMini))
    {
        if (why) *why = "file too small";
        return false;
    }
    if (std::memcmp(raw.data(), "\x7f""ELF", 4) == 0)
    {
        elf_out = raw;
        return true;
    }
    const bool is_ps5_self = (raw[0] == 0x54 && raw[1] == 0x14 && raw[2] == 0xF5 && raw[3] == 0xEE);
    const bool is_ps4_self = (raw[0] == 0x4F && raw[1] == 0x15 && raw[2] == 0x3D && raw[3] == 0x1D);
    if (!is_ps5_self && !is_ps4_self)
    {
        if (why) *why = "not an ELF or SELF/FSELF container";
        return false;
    }
    std::uint16_t num_entries = 0;
    std::memcpy(&num_entries, raw.data() + 24, sizeof num_entries);
    const std::size_t elf_off = 32u + static_cast<std::size_t>(num_entries) * 32u;
    if (num_entries == 0 || num_entries > 128 || elf_off + sizeof(Elf64EhdrMini) > raw.size())
    {
        if (why) *why = "invalid SELF entry table";
        return false;
    }
    if (std::memcmp(raw.data() + elf_off, "\x7f""ELF", 4) != 0)
    {
        if (why) *why = "embedded ELF header missing in SELF";
        return false;
    }
    Elf64EhdrMini eh{};
    std::memcpy(&eh, raw.data() + elf_off, sizeof eh);
    if (eh.phentsize != sizeof(Elf64PhdrMini) || eh.phnum == 0 || eh.phnum > 64 ||
        eh.phoff + static_cast<std::uint64_t>(eh.phnum) * eh.phentsize > raw.size() - elf_off)
    {
        if (why) *why = "invalid embedded ELF program headers";
        return false;
    }

    std::vector<Elf64PhdrMini> phdrs(eh.phnum);
    std::uint64_t out_size = eh.phoff + static_cast<std::uint64_t>(eh.phnum) * eh.phentsize;
    for (unsigned i = 0; i < eh.phnum; ++i)
    {
        std::memcpy(&phdrs[i], raw.data() + elf_off + eh.phoff + static_cast<std::size_t>(i) * eh.phentsize,
                    sizeof(Elf64PhdrMini));
        if (phdrs[i].filesz > 0 && phdrs[i].offset + phdrs[i].filesz > out_size)
            out_size = phdrs[i].offset + phdrs[i].filesz;
    }
    if (out_size == 0 || out_size > (64u << 20))
    {
        if (why) *why = "unwrapped ELF size out of bounds";
        return false;
    }

    elf_out.assign(static_cast<std::size_t>(out_size), 0);
    const std::size_t hdr_copy = static_cast<std::size_t>(eh.phoff + static_cast<std::uint64_t>(eh.phnum) * eh.phentsize);
    std::memcpy(elf_out.data(), raw.data() + elf_off, hdr_copy);

    unsigned copied_segs = 0;
    for (unsigned i = 0; i < num_entries; ++i)
    {
        const std::size_t eoff = 32u + static_cast<std::size_t>(i) * 32u;
        std::uint64_t props = 0, seg_off = 0, seg_fsz = 0, seg_msz = 0;
        std::memcpy(&props, raw.data() + eoff + 0, 8);
        std::memcpy(&seg_off, raw.data() + eoff + 8, 8);
        std::memcpy(&seg_fsz, raw.data() + eoff + 16, 8);
        std::memcpy(&seg_msz, raw.data() + eoff + 24, 8);
        (void)seg_msz;
        // Data blocks have has_blocks (bit 11). Refuse encrypted (bit 1) or compressed (bit 3).
        if ((props & (1ull << 11)) == 0)
            continue;
        if ((props & ((1ull << 1) | (1ull << 3))) != 0)
        {
            if (why) *why = "encrypted or compressed SELF cannot be manual-mapped";
            return false;
        }
        const unsigned ph_idx = static_cast<unsigned>((props >> 20) & 0xFFFu);
        if (ph_idx >= phdrs.size())
            continue;
        const auto &ph = phdrs[ph_idx];
        const std::uint64_t n = std::min<std::uint64_t>(seg_fsz, ph.filesz);
        if (n == 0)
            continue;
        if (seg_off + n > raw.size() || ph.offset + n > elf_out.size())
        {
            if (why) *why = "SELF segment bounds overflow";
            return false;
        }
        std::memcpy(elf_out.data() + ph.offset, raw.data() + seg_off, static_cast<std::size_t>(n));
        ++copied_segs;
    }
    if (copied_segs == 0)
    {
        if (why) *why = "SELF contained no unencrypted data segments";
        return false;
    }
    return true;
}

struct ManualMapOutcome
{
    bool ok = false;
    bool thread_started = false;
    std::intptr_t ctx_page = 0;
    std::uint64_t entry_addr = 0;
    std::string trace;
    std::string error;
};

// Core manual mapper (requires caller to hold PT_ATTACH on pid).
// Supports raw ELF64/OELF as well as uncompressed PS5/PS4 FSELF containers,
// both DT_RELA and DT_JMPREL (including R_X86_64_JMP_SLOT), and SCE dynamic tags.
ManualMapOutcome manual_map_attached(int pid, const std::string &path)
{
    ManualMapOutcome res;
    char line[220];
    FILE *fp = std::fopen(path.c_str(), "rb");
    if (!fp)
    {
        res.error = "cannot open " + path;
        res.trace = "error " + res.error + "\n";
        return res;
    }
    std::fseek(fp, 0, SEEK_END);
    const long size = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (size <= 0 || size > (32 << 20))
    {
        std::fclose(fp);
        res.error = "implausible module size";
        res.trace = "error " + res.error + "\n";
        return res;
    }
    std::vector<unsigned char> raw(static_cast<std::size_t>(size));
    const bool read_ok = std::fread(raw.data(), 1, raw.size(), fp) == raw.size();
    std::fclose(fp);
    if (!read_ok)
    {
        res.error = "short read";
        res.trace = "error " + res.error + "\n";
        return res;
    }

    std::vector<unsigned char> image;
    std::string unwrap_err;
    if (!unwrap_fself_to_elf(raw, image, &unwrap_err))
    {
        res.error = unwrap_err;
        res.trace = "error " + unwrap_err + "\n";
        return res;
    }

    const auto *eh = reinterpret_cast<const Elf64EhdrMini *>(image.data());
    std::snprintf(line, sizeof line, "elf entry=0x%llx phnum=%u phentsize=%u\n",
                  static_cast<unsigned long long>(eh->entry),
                  static_cast<unsigned>(eh->phnum), static_cast<unsigned>(eh->phentsize));
    res.trace += line;
    if (eh->phoff + static_cast<std::uint64_t>(eh->phnum) * eh->phentsize > image.size())
    {
        res.error = "phdr table outside image";
        res.trace += "error " + res.error + "\n";
        return res;
    }

    std::uint64_t span = 0;
    std::uint64_t dynlib_data_off = 0, dynlib_data_sz = 0;
    for (unsigned i = 0; i < eh->phnum; ++i)
    {
        const auto *ph = reinterpret_cast<const Elf64PhdrMini *>(
            image.data() + eh->phoff + static_cast<std::uint64_t>(i) * eh->phentsize);
        if (ph->type == kPtSceDynlibData)
        {
            dynlib_data_off = ph->offset;
            dynlib_data_sz = ph->filesz;
        }
        if (ph->type != kPtLoad || ph->memsz == 0) continue;
        span = std::max(span, ph->vaddr + ph->memsz);
    }
    if (span == 0)
    {
        res.error = "no PT_LOAD segments";
        res.trace += "error " + res.error + "\n";
        return res;
    }
    span = align_up(span, 0x4000);

    const auto base = pt_mmap(pid, static_cast<std::size_t>(span), PROT_READ | PROT_WRITE);
    if (base == -1)
    {
        res.error = "mmap failed: " + g_transport_error;
        res.trace += "error " + res.error + "\n";
        return res;
    }
    const auto cleanup_base = [&]()
    {
        if (g_frame_clean)
            (void)pt_munmap(pid, base, static_cast<std::size_t>(span));
    };

    std::snprintf(line, sizeof line, "mapped base=0x%llx span=0x%llx\n",
                  static_cast<unsigned long long>(base),
                  static_cast<unsigned long long>(span));
    res.trace += line;
    const auto B = static_cast<std::uint64_t>(base);

    // 1. Copy all PT_LOAD segments while mapping is RW.
    for (unsigned i = 0; i < eh->phnum; ++i)
    {
        const auto *ph = reinterpret_cast<const Elf64PhdrMini *>(
            image.data() + eh->phoff + static_cast<std::uint64_t>(i) * eh->phentsize);
        if (ph->type != kPtLoad || ph->memsz == 0) continue;
        if (ph->filesz > 0)
        {
            if (ph->offset + ph->filesz > image.size() ||
                pt_copyin(pid, image.data() + ph->offset,
                          static_cast<std::intptr_t>(B + ph->vaddr),
                          static_cast<std::size_t>(ph->filesz)) != 0)
            {
                cleanup_base();
                res.error = "segment copy failed";
                res.trace += "error " + res.error + "\n";
                return res;
            }
        }
    }

    // 2. Parse PT_DYNAMIC (supports standard ELF tags + Sony DT_SCE_* tags).
    std::uint64_t strtab_va = 0, symtab_va = 0, symtab_sz = 0, rela_va = 0, rela_sz = 0,
                  jmprel_va = 0, pltrel_sz = 0, init_va = 0, init_arr_va = 0, init_arr_sz = 0;
    bool sce_dyn_offsets = false;
    for (unsigned i = 0; i < eh->phnum; ++i)
    {
        const auto *ph = reinterpret_cast<const Elf64PhdrMini *>(
            image.data() + eh->phoff + static_cast<std::uint64_t>(i) * eh->phentsize);
        if (ph->type != kPtDynamic) continue;
        for (std::uint64_t o = 0; o + 16 <= ph->filesz && ph->offset + o + 16 <= image.size(); o += 16)
        {
            std::uint64_t tag = 0, val = 0;
            std::memcpy(&tag, image.data() + ph->offset + o, 8);
            std::memcpy(&val, image.data() + ph->offset + o + 8, 8);
            if (tag == kDtNull) break;
            if (tag == kDtStrTab) strtab_va = val;
            else if (tag == kDtSymTab) symtab_va = val;
            else if (tag == kDtRela) rela_va = val;
            else if (tag == kDtRelaSz) rela_sz = val;
            else if (tag == kDtJmpRel) jmprel_va = val;
            else if (tag == kDtPltRelSz) pltrel_sz = val;
            else if (tag == kDtInit) init_va = val;
            else if (tag == kDtInitArray) init_arr_va = val;
            else if (tag == kDtInitArraySz) init_arr_sz = val;
            else if (tag == kDtSceStrTab && strtab_va == 0) { strtab_va = val; sce_dyn_offsets = true; }
            else if (tag == kDtSceSymTab && symtab_va == 0) { symtab_va = val; sce_dyn_offsets = true; }
            else if (tag == kDtSceSymTabSz && symtab_sz == 0) { symtab_sz = val; }
            else if (tag == kDtSceRela && rela_va == 0) { rela_va = val; sce_dyn_offsets = true; }
            else if (tag == kDtSceRelaSz && rela_sz == 0) { rela_sz = val; }
            else if (tag == kDtSceJmpRel && jmprel_va == 0) { jmprel_va = val; sce_dyn_offsets = true; }
            else if (tag == kDtScePltRelSz && pltrel_sz == 0) { pltrel_sz = val; }
        }
    }

    const auto dyn_to_file_off = [&](std::uint64_t addr, bool *ok_out = nullptr) -> std::uint64_t
    {
        if (ok_out) *ok_out = false;
        if (sce_dyn_offsets && dynlib_data_sz > 0 && addr < dynlib_data_sz &&
            dynlib_data_off + addr < image.size())
        {
            if (ok_out) *ok_out = true;
            return dynlib_data_off + addr;
        }
        for (unsigned i = 0; i < eh->phnum; ++i)
        {
            const auto *ph = reinterpret_cast<const Elf64PhdrMini *>(
                image.data() + eh->phoff + static_cast<std::uint64_t>(i) * eh->phentsize);
            if (ph->type == kPtLoad && addr >= ph->vaddr && addr < ph->vaddr + ph->filesz)
            {
                const std::uint64_t fo = ph->offset + (addr - ph->vaddr);
                if (fo < image.size())
                {
                    if (ok_out) *ok_out = true;
                    return fo;
                }
            }
        }
        return 0;
    };

    bool str_ok = false, sym_ok = false;
    const std::uint64_t str_base = dyn_to_file_off(strtab_va, &str_ok);
    const std::uint64_t sym_off = dyn_to_file_off(symtab_va, &sym_ok);

    const auto read_nid = [&](std::uint64_t name_off) -> std::string
    {
        if (!str_ok) return {};
        std::uint64_t so = str_base + name_off;
        if (so >= image.size()) return {};
        std::string s;
        while (so < image.size() && image[so] && s.size() < 64)
            s.push_back(static_cast<char>(image[so++]));
        const auto hash = s.find('#');
        return hash == std::string::npos ? s : s.substr(0, hash);
    };

    const auto resolve_nid = [&](const std::string &nid) -> std::uint64_t
    {
        if (nid.empty()) return 0;
        if (const auto at = kernel_dynlib_resolve(pid, 0x2001, nid.c_str()))
            return static_cast<std::uint64_t>(at);
        for (std::uint32_t h = 1; h <= 0x400; ++h)
            if (const auto at = kernel_dynlib_resolve(pid, h, nid.c_str()))
                return static_cast<std::uint64_t>(at);
        return 0;
    };

    const auto load_module_in_game = [&](const char *name) -> bool
    {
        const auto fn = pt_resolve(pid, "wzvqT4UqKX8"); // sceKernelLoadStartModule
        if (fn == 0) return false;
        const auto page = pt_mmap(pid, kLoadPageSize, PROT_READ | PROT_WRITE);
        if (page == -1) return false;
        if (pt_copyin(pid, name, page, std::strlen(name) + 1) != 0) return false;
        const std::uint64_t args[6] = {static_cast<std::uint64_t>(page), 0, 0, 0, 0, 0};
        std::uint64_t raw_rc = 0;
        const bool ok = pt_call(pid, fn, args, &raw_rc) &&
                        static_cast<std::int64_t>(static_cast<std::int32_t>(raw_rc)) > 0;
        if (g_frame_clean)
            (void)pt_munmap(pid, page, kLoadPageSize);
        return ok;
    };
    const char *kProviderModules[] = {
        "/system/common/lib/libSceNpManager.prx",
        "/app0/sce_module/libSceNpManager.prx",
        "/system/common/lib/libSceNpCommon.prx",
    };
    bool tried_providers = false;

    // 3. Apply BOTH DT_RELA and DT_JMPREL relocations while segments are RW.
    unsigned relocs = 0, skipped = 0, imports = 0, unresolved = 0;
    const auto apply_rela_table = [&](std::uint64_t tbl_va, std::uint64_t tbl_sz) -> bool
    {
        if (tbl_sz == 0)
            return true;
        bool off_ok = false;
        const std::uint64_t tbl_off = dyn_to_file_off(tbl_va, &off_ok);
        if (!off_ok || tbl_off + tbl_sz > image.size())
        {
            res.error = "RELA/JMPREL table outside image";
            res.trace += "error " + res.error + "\n";
            return false;
        }
        for (std::uint64_t o = 0; o + sizeof(Elf64RelaMini) <= tbl_sz; o += sizeof(Elf64RelaMini))
        {
            const auto *r = reinterpret_cast<const Elf64RelaMini *>(image.data() + tbl_off + o);
            const auto type = static_cast<std::uint32_t>(r->info);
            if (type == kRelRelative)
            {
                const std::uint64_t value = B + static_cast<std::uint64_t>(r->addend);
                if (pt_copyin(pid, &value, static_cast<std::intptr_t>(B + r->offset), 8) != 0)
                {
                    res.error = "relative relocation write failed";
                    res.trace += "error " + res.error + "\n";
                    return false;
                }
                ++relocs;
                continue;
            }
            if (type == kRel64 || type == kRelGlobDat || type == kRelJmpSlot)
            {
                const std::uint64_t sym_index = r->info >> 32;
                std::uint32_t name_off = 0;
                if (sym_ok && sym_off + sym_index * 24 + 4 <= image.size())
                    std::memcpy(&name_off, image.data() + sym_off + sym_index * 24, 4);
                const std::string nid = read_nid(name_off);
                std::uint64_t at = resolve_nid(nid);
                if (at == 0 && !tried_providers)
                {
                    tried_providers = true;
                    for (const char *provider : kProviderModules)
                        (void)load_module_in_game(provider);
                    at = resolve_nid(nid);
                }
                if (at == 0)
                {
                    ++unresolved;
                    std::snprintf(line, sizeof line, "  UNRESOLVED %s (type=%u off=0x%llx)\n",
                                  nid.c_str(), static_cast<unsigned>(type),
                                  static_cast<unsigned long long>(r->offset));
                    res.trace += line;
                    continue;
                }
                const std::uint64_t value = (type == kRel64)
                    ? at + static_cast<std::uint64_t>(r->addend) : at;
                if (pt_copyin(pid, &value, static_cast<std::intptr_t>(B + r->offset), 8) != 0)
                {
                    res.error = "import relocation write failed";
                    res.trace += "error " + res.error + "\n";
                    return false;
                }
                ++imports;
                continue;
            }
            ++skipped;
        }
        return true;
    };

    if (!apply_rela_table(rela_va, rela_sz) || !apply_rela_table(jmprel_va, pltrel_sz))
    {
        cleanup_base();
        return res;
    }

    std::snprintf(line, sizeof line,
                  "relocs relative=%u imports=%u unresolved=%u skipped=%u init=0x%llx\n",
                  relocs, imports, unresolved, skipped,
                  static_cast<unsigned long long>(init_va));
    res.trace += line;

    if (unresolved != 0)
    {
        cleanup_base();
        res.error = "manual-map refused: " + std::to_string(unresolved) + " unresolved import(s)";
        res.trace += res.error + "\n";
        return res;
    }

    std::uint64_t entry_va = eh->entry ? eh->entry : init_va;
    // Fallback for Sony PRXs that export module_start (NID "BaOKcng8g88") via
    // DT_SYMTAB or initialize via DT_INIT_ARRAY rather than e_entry / DT_INIT.
    if (entry_va == 0 && sym_ok && str_ok)
    {
        const std::uint64_t max_sym_bytes = symtab_sz > 0 ? symtab_sz : 65536ull;
        for (std::uint64_t o = 24; o + 24 <= max_sym_bytes && sym_off + o + 24 <= image.size(); o += 24)
        {
            std::uint32_t st_name = 0;
            std::uint64_t st_value = 0;
            std::memcpy(&st_name, image.data() + sym_off + o, 4);
            std::memcpy(&st_value, image.data() + sym_off + o + 8, 8);
            if (st_value == 0 || st_value >= span)
                continue;
            const std::string sym_nid = read_nid(st_name);
            if (sym_nid == "BaOKcng8g88" || sym_nid == "module_start" || sym_nid == "gAjvCUHeAbE")
            {
                entry_va = st_value;
                break;
            }
        }
    }
    if (entry_va == 0 && init_arr_va != 0 && init_arr_sz >= 8)
    {
        std::uint64_t first_fn = 0;
        if (pt_copyout(pid, static_cast<std::intptr_t>(B + init_arr_va), &first_fn, 8) == 0 &&
            first_fn >= B && first_fn < B + span)
            entry_va = first_fn - B;
    }
    if (entry_va == 0)
    {
        cleanup_base();
        res.error = "no entry, DT_INIT, module_start export, or DT_INIT_ARRAY";
        res.trace += "error " + res.error + "\n";
        return res;
    }

    // 4. Apply final per-segment page protections (properly page-aligned down).
    for (unsigned i = 0; i < eh->phnum; ++i)
    {
        const auto *ph = reinterpret_cast<const Elf64PhdrMini *>(
            image.data() + eh->phoff + static_cast<std::uint64_t>(i) * eh->phentsize);
        if (ph->type != kPtLoad || ph->memsz == 0) continue;
        int prot = 0;
        if (ph->flags & 4) prot |= PROT_READ;
        if (ph->flags & 2) prot |= PROT_WRITE;
        if (ph->flags & 1) prot |= PROT_EXEC;
        if (prot == 0) prot = PROT_READ;
        const std::uint64_t va_lo = align_down(ph->vaddr, 0x4000);
        const std::uint64_t len = align_up((ph->vaddr - va_lo) + ph->memsz, 0x4000);
        if (pt_mprotect(pid, static_cast<std::intptr_t>(B + va_lo),
                        static_cast<std::size_t>(len), prot) != 0)
        {
            cleanup_base();
            res.error = "mprotect failed";
            res.trace += "error " + res.error + "\n";
            return res;
        }
        std::snprintf(line, sizeof line, "  seg va=0x%llx fsz=0x%llx prot=0x%x\n",
                      static_cast<unsigned long long>(ph->vaddr),
                      static_cast<unsigned long long>(ph->filesz), prot);
        res.trace += line;
    }

    // 5. Launch entry on a new thread inside the game process via pthread_create.
    const auto create_fn = pt_resolve(pid, "OxhIB8LB-PQ"); // pthread_create
    if (create_fn == 0)
    {
        cleanup_base();
        res.error = "pthread_create NID unresolved";
        res.trace += "error " + res.error + "\n";
        return res;
    }
    const auto ctx_page = pt_mmap(pid, kLoadPageSize, PROT_READ | PROT_WRITE);
    const auto code_page = pt_mmap(pid, kLoadPageSize, PROT_READ | PROT_WRITE);
    const auto out_page = pt_mmap(pid, kLoadPageSize, PROT_READ | PROT_WRITE);
    if (ctx_page == -1 || code_page == -1 || out_page == -1)
    {
        if (ctx_page > 0 && g_frame_clean) (void)pt_munmap(pid, ctx_page, kLoadPageSize);
        if (code_page > 0 && g_frame_clean) (void)pt_munmap(pid, code_page, kLoadPageSize);
        if (out_page > 0 && g_frame_clean) (void)pt_munmap(pid, out_page, kLoadPageSize);
        cleanup_base();
        res.error = "cannot allocate loader thread pages";
        res.trace += "error " + res.error + "\n";
        return res;
    }

    RemoteLoadContext ctx{B + entry_va, 0, kLoadPending};
    if (pt_copyin(pid, &ctx, ctx_page, sizeof ctx) != 0 ||
        pt_copyin(pid, kLoadThreadStub.data(), code_page, kLoadThreadStub.size()) != 0 ||
        pt_mprotect(pid, code_page, kLoadPageSize, PROT_READ | PROT_EXEC) != 0)
    {
        if (g_frame_clean)
        {
            (void)pt_munmap(pid, ctx_page, kLoadPageSize);
            (void)pt_munmap(pid, code_page, kLoadPageSize);
            (void)pt_munmap(pid, out_page, kLoadPageSize);
        }
        cleanup_base();
        res.error = "cannot stage loader thread";
        res.trace += "error " + res.error + "\n";
        return res;
    }

    std::uint64_t rc = 0;
    const std::uint64_t cargs[6] = {
        static_cast<std::uint64_t>(out_page), 0,
        static_cast<std::uint64_t>(code_page), static_cast<std::uint64_t>(ctx_page), 0, 0};
    res.thread_started = true;
    if (!pt_call(pid, create_fn, cargs, &rc))
    {
        res.error = "pthread_create call failed: " + g_transport_error;
        res.trace += res.error + "\n";
        return res;
    }
    if (rc != 0)
    {
        res.thread_started = false;
        if (g_frame_clean)
        {
            (void)pt_munmap(pid, ctx_page, kLoadPageSize);
            (void)pt_munmap(pid, code_page, kLoadPageSize);
            (void)pt_munmap(pid, out_page, kLoadPageSize);
        }
        cleanup_base();
        res.error = "pthread_create returned " + std::to_string(rc);
        res.trace += "error " + res.error + "\n";
        return res;
    }

    res.ok = true;
    res.ctx_page = ctx_page;
    res.entry_addr = B + entry_va;
    std::snprintf(line, sizeof line,
                  "entry=0x%llx started on new thread (create_rc=0x%llx ctx=0x%llx)\n",
                  static_cast<unsigned long long>(B + entry_va),
                  static_cast<unsigned long long>(rc),
                  static_cast<unsigned long long>(ctx_page));
    res.trace += line;
    return res;
}

InjectResult manual_map_sprx_fallback(int pid, std::intptr_t identity, const std::string &host_path)
{
    InjectResult out;
    const std::string base = host_path.substr(host_path.find_last_of('/') + 1);
    if (const auto existing = find_manual_loaded(pid, identity, base))
    {
        out.ok = true;
        out.handle = existing;
        return out;
    }
    if (kernel_get_proc(pid) != identity)
    {
        out.error = "target process changed before manual-map";
        return out;
    }
    if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
    {
        out.error = "manual-map ptrace attach failed";
        return out;
    }
    int status = 0;
    if (!wait_for_stop(pid, &status, 3000))
    {
        g_frame_clean = sys_ptrace(PT_DETACH, pid, nullptr, 0) == 0;
        out.uncertain = !g_frame_clean;
        out.error = "manual-map wait_for_stop failed";
        return out;
    }
    ManualMapOutcome mm = manual_map_attached(pid, host_path);
    const bool detached = g_frame_clean ? (sys_ptrace(PT_DETACH, pid, nullptr, 0) == 0) : false;
    if (!detached)
    {
        g_frame_clean = false;
        out.uncertain = true;
        out.thread_started = mm.thread_started;
        out.error = mm.error.empty() ? "manual-map detach failed" : mm.error;
        return out;
    }
    if (!mm.ok)
    {
        out.thread_started = mm.thread_started;
        out.uncertain = mm.thread_started || !g_frame_clean;
        out.error = mm.error;
        return out;
    }

    // Poll module_start return value briefly so plugins that intentionally return
    // an error (< 0) trigger smart skip-on-error cleanly, while persistent/blocking
    // mod-menu threads still succeed once confirmed alive.
    std::int64_t remote = kLoadPending;
    for (int waited = 0; waited < 1500; waited += 50)
    {
        if (kernel_get_proc(pid) != identity)
        {
            out.uncertain = true;
            out.thread_started = true;
            out.error = "game exited during manual-map module_start";
            return out;
        }
        if (kernel_proc_copyout(pid, mm.ctx_page + offsetof(RemoteLoadContext, result),
                                &remote, sizeof remote) == 0 &&
            remote != kLoadPending)
        {
            const auto ret32 = static_cast<std::int32_t>(remote);
            out.raw = ret32;
            if (ret32 < 0)
            {
                out.error = "manual-map module_start returned error (" + std::to_string(ret32) + ")";
                return out;
            }
            break;
        }
        ::usleep(50000);
    }

    out.ok = true;
    out.handle = record_manual_loaded(pid, identity, base);
    return out;
}
} // namespace

std::string manual_map_module(int pid, const std::string &path)
{
    return manual_map_attached(pid, path).trace;
}



bool kill_game(int pid, std::string *error)
{
    if (pid <= 1)
    {
        if (error) *error = "no process";
        return false;
    }
    // Prefer direct root SIGKILL first (avoids leaving a game stopped under ptrace).
    if (::kill(pid, SIGKILL) == 0)
        return true;
    if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
    {
        if (error) *error = "attach failed";
        return false;
    }
    int status = 0;
    (void)wait_for_stop(pid, &status, 2000);
    // A tracer ends its tracee by detaching with a fatal signal.
    const bool ok = sys_ptrace(PT_DETACH, pid, nullptr, SIGKILL) == 0;
    if (!ok && error) *error = "detach(SIGKILL) failed";
    return ok;
}

namespace
{
struct GameAttach
{
    int pid = -1;
    bool ok = false;
    explicit GameAttach(int p) : pid(p)
    {
        if (pid <= 1) return;
        if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0) return;
        int status = 0;
        ok = wait_for_stop(pid, &status, 3000);
        if (!ok) (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
    }
    ~GameAttach() { if (ok) (void)sys_ptrace(PT_DETACH, pid, nullptr, 0); }
};
}

std::string read_game_memory(std::uint64_t addr, std::size_t len, std::string *error)
{
    const int pid = running_game().second;
    if (pid <= 1) { if (error) *error = "no game running"; return {}; }
    GameAttach attach(pid);
    if (!attach.ok) { if (error) *error = "attach failed"; return {}; }
    if (len == 0 || len > 0x10000) { if (error) *error = "len must be 1..0x10000"; return {}; }
    std::vector<unsigned char> buf(len);
    if (pt_copyout(pid, static_cast<std::intptr_t>(addr), buf.data(), len) != 0)
    {
        if (error) *error = "read failed";
        return {};
    }
    std::string out;
    char line[160];
    for (std::size_t i = 0; i < len; i += 16)
    {
        std::snprintf(line, sizeof line, "0x%010llx  ",
                      static_cast<unsigned long long>(addr + i));
        out += line;
        for (std::size_t j = 0; j < 16 && i + j < len; ++j)
        {
            std::snprintf(line, sizeof line, "%02x ", buf[i + j]);
            out += line;
        }
        out += "\n";
    }
    return out;
}

std::string verify_game_gate(std::string *error)
{
    const int pid = running_game().second;
    if (pid <= 1) { if (error) *error = "no game running"; return {}; }
    std::string out;
    char line[220];

    // The menu's own constant implies the image runs 0x400000..0xebc8000, so
    // that is the base to verify against. Confirm it really holds an ELF header
    // before trusting anything read relative to it.
    std::uint64_t base = 0x400000ull;
    const std::uint64_t size = 0xebc8000ull - 0x400000ull;
    const std::uint64_t end = base + size;
    unsigned char magic[4] = {0};
    if (kernel_proc_copyout(pid, static_cast<std::intptr_t>(base), magic, sizeof magic) != 0 ||
        magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F')
    {
        if (error) *error = "no ELF header at 0x400000; image base differs on this build";
        return {};
    }
    std::snprintf(line, sizeof line, "image base=0x%llx end=0x%llx size=0x%llx expected=0x%llx %s\n",
                  (unsigned long long)base, (unsigned long long)end,
                  (unsigned long long)size, (unsigned long long)(0xebc8000ull - 0x400000ull),
                  size == (0xebc8000ull - 0x400000ull) ? "MATCH" : "MISMATCH");
    out += line;

    // The menu's cheat table check.
    const std::uint64_t table = base + 0x9ECE1D0ull;
    std::uint64_t t[8] = {0};
    if (kernel_proc_copyout(pid, static_cast<std::intptr_t>(table), t, sizeof t) != 0)
    {
        out += "cheat table UNREADABLE\n";
        return out;
    }
    const std::uint64_t want[4] = {0x53775C0ull, 0x5377AC0ull, 0x5377D50ull, 0x53780C0ull};
    const int idx[4] = {2, 3, 4, 6};
    int ok = 0;
    for (int i = 0; i < 4; ++i)
    {
        const bool hit = t[idx[i]] == base + want[i];
        if (hit) ++ok;
        std::snprintf(line, sizeof line, "  t[%d]=0x%llx want=0x%llx %s\n", idx[i],
                      (unsigned long long)t[idx[i]], (unsigned long long)(base + want[i]),
                      hit ? "OK" : "MISMATCH");
        out += line;
    }
    std::snprintf(line, sizeof line, "gate %s (%d/4)\n", ok == 4 ? "PASS" : "FAIL", ok);
    out += line;
    return out;
}

std::string find_image_and_gate(std::string *error)
{
    const int pid = running_game().second;
    if (pid <= 1) { if (error) *error = "no game running"; return {}; }
    std::string out;
    char line[220];
    GameAttach attach(pid);
    if (!attach.ok) { if (error) *error = "attach failed"; return {}; }
    std::uint64_t found = 0;
    for (std::uint64_t a = 0x10000ull; a < 0x4000000000ull; a += 0x100000ull)
    {
        unsigned char m[4] = {0};
        if (pt_copyout(pid, static_cast<std::intptr_t>(a), m, sizeof m) == 0 &&
            m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F')
        {
            std::uint64_t phoff = 0;
            if (pt_copyout(pid, static_cast<std::intptr_t>(a + 0x20), &phoff, 8) == 0 &&
                phoff >= 0x40ull && phoff < 0x1000ull)
            {
                found = a;
                break;
            }
        }
    }
    if (!found) { if (error) *error = "no ELF image found in the target"; return {}; }
    std::snprintf(line, sizeof line, "image base=0x%llx\n", (unsigned long long)found);
    out += line;

    const std::uint64_t table = found + 0x9ECE1D0ull;
    std::uint64_t t[8] = {0};
    if (pt_copyout(pid, static_cast<std::intptr_t>(table), t, sizeof t) != 0)
        return out + "cheat table UNREADABLE\n";
    const std::uint64_t want2[4] = {0x53775C0ull, 0x5377AC0ull, 0x5377D50ull, 0x53780C0ull};
    const int idx[4] = {2, 3, 4, 6};
    int ok = 0;
    for (int i = 0; i < 4; ++i)
    {
        const bool hit = t[idx[i]] == found + want2[i];
        if (hit) ++ok;
        std::snprintf(line, sizeof line, "  t[%d]=0x%llx want=0x%llx %s\n", idx[i],
                      (unsigned long long)t[idx[i]], (unsigned long long)(found + want2[i]),
                      hit ? "OK" : "MISMATCH");
        out += line;
    }
    std::snprintf(line, sizeof line, "gate %s (%d/4)\n", ok == 4 ? "PASS" : "FAIL", ok);
    out += line;
    return out;
}

std::string manual_map(const std::string &path, std::string *error)
{
    const int pid = running_game().second;
    if (pid <= 1)
    {
        if (error) *error = "no game running";
        return {};
    }
    if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
    {
        if (error) *error = "attach failed";
        return {};
    }
    int status = 0;
    if (!wait_for_stop(pid, &status, 3000))
    {
        (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
        if (error) *error = "no stop after attach";
        return {};
    }
    std::string out = manual_map_module(pid, path);
    (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
    return out;
}

std::string describe_wrapper(const std::string &title)
{
    const int pid = pid_of_title(title);
    if (pid <= 1)
        return "error game not found\n";
    return describe_wrapper_pid(pid);
}

std::string describe_wrapper_pid(int pid)
{
    if (pid <= 1)
        return "error invalid pid\n";
    // Attach, walk, detach. Read-only: registers are restored by the walk.
    if (sys_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
        return "error ptrace attach failed\n";
    int status = 0;
    if (!wait_for_stop(pid, &status, 3000))
    {
        (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
        return "error no stop after attach\n";
    }
    const std::string out = describe_getpid_wrapper(pid);
    (void)sys_ptrace(PT_DETACH, pid, nullptr, 0);
    return out;
}

std::uint32_t loaded_module_handle(int pid, const std::string &path)
{
    if (pid <= 1 || !proc_alive(pid))
        return 0;
    const auto name = path.substr(path.find_last_of('/') + 1);
    std::uint32_t handle = 0;
    if (kernel_dynlib_handle(pid, name.c_str(), &handle) == 0 && handle != 0)
        return handle;
    return find_manual_loaded(pid, kernel_get_proc(pid), name);
}
bool game_loader_ready(int pid)
{
    if (pid <= 1 || !proc_alive(pid))
        return false;
    return pt_resolve(pid, "wzvqT4UqKX8") != 0 && pt_resolve(pid, "OxhIB8LB-PQ") != 0;
}
std::string probe_game_state(int pid)
{
    if (pid <= 1)
        return "pid=-1\n";
    std::string out;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    kinfo_proc kp{};
    std::size_t sz = sizeof(kp);
    if (::sysctl(mib, 4, &kp, &sz, nullptr, 0) == 0 && sz >= offsetof(kinfo_proc, ki_comm))
    {
        char line[192];
        std::snprintf(line, sizeof(line),
                      "kinfo pid=%d stat=%d flag=0x%llx kiflag=0x%llx tdflags=0x%llx\n",
                      kp.ki_pid, static_cast<int>(kp.ki_stat),
                      static_cast<unsigned long long>(kp.ki_flag),
                      static_cast<unsigned long long>(kp.ki_kiflag),
                      static_cast<unsigned long long>(kp.ki_tdflags));
        out += line;
    }
    Ps5AppInfo info{};
    const int arc = sceKernelGetAppInfo(pid, &info);
    char hdr[96];
    std::snprintf(hdr, sizeof(hdr), "appinfo rc=0x%08x app_id=0x%x tid=%.14s\nhex=",
                  static_cast<unsigned>(arc), static_cast<unsigned>(info.app_id), info.title_id);
    out += hdr;
    const auto *raw_b = reinterpret_cast<const std::uint8_t *>(&info);
    for (std::size_t i = 0; i < sizeof(info); ++i)
    {
        char b[4];
        std::snprintf(b, sizeof(b), "%02x", raw_b[i]);
        out += b;
    }
    out += "\n";
    return out;
}
bool injection_unresolved()
{
    std::lock_guard<std::mutex> guard(g_injection_mutex);
    if (!g_unresolved.unresolved())
        return false;
    const auto &held = g_unresolved.attempt()->process;
    return held.kernel_object != 0 && kernel_get_proc(held.pid) == held.kernel_object;
}

#elif defined(MOCK_PS5) // host test harness build using tests/mock_ps5.h

extern "C" {
MockRuntimeState g_mock_ps5_state = {
    PTHREAD_MUTEX_INITIALIZER, false, "", -1, 5000, 100, {{0, ""}}, 0, true
};
}

std::string process_table()
{
    char title[32] = "";
    int pid = mock_ps5_running_game(title, sizeof(title));
    if (pid <= 1)
        return "\n";
    return std::to_string(pid) + "\teboot.bin\t" + std::string(title) + "\t/mnt/sandbox/" +
           std::string(title) + "_000/app0/eboot.bin\n";
}
std::string describe_wrapper(const std::string &)
{
    return "mock console\n";
}
std::string describe_wrapper_pid(int)
{
    return "mock console\n";
}
std::int64_t game_load_path(const std::string &, std::string *error)
{
    if (error) *error = "mock console";
    return 0;
}
std::string manual_map(const std::string &, std::string *error)
{
    if (error) *error = "mock console";
    return {};
}
std::string read_game_memory(std::uint64_t, std::size_t, std::string *error)
{
    if (error) *error = "mock console";
    return {};
}
std::string verify_game_gate(std::string *error)
{
    if (error) *error = "mock console";
    return {};
}
std::string find_image_and_gate(std::string *error)
{
    if (error) *error = "mock console";
    return {};
}
std::pair<std::string, int> running_game(int *app_id)
{
    if (app_id != nullptr)
        *app_id = -1;
    char title[32] = "";
    int pid = mock_ps5_running_game(title, sizeof(title));
    return {std::string(title), pid};
}
int pid_of_title(const std::string &title)
{
    return mock_ps5_pid_of_title(title.c_str());
}
InjectResult inject_sprx(int pid, const std::string &sprx_path, bool dry_run,
                         const std::string &expected_title)
{
    InjectResult result;
    uint32_t handle = 0;
    char err[256] = "";
    result.ok = mock_ps5_inject_sprx(pid, sprx_path.c_str(), dry_run,
                                     expected_title.c_str(), &handle, err, sizeof(err));
    result.handle = handle;
    result.error = err;
    return result;
}
bool eject_module(int pid, std::uint32_t handle, std::string *error)
{
    char err[256] = "";
    bool ok = mock_ps5_eject_module(pid, handle, err, sizeof(err));
    if (!ok && error)
        *error = err;
    return ok;
}
bool kill_game(int pid, std::string *error)
{
    char err[256] = "";
    bool ok = mock_ps5_kill_game(pid, err, sizeof(err));
    if (!ok && error)
        *error = err;
    return ok;
}
std::uint32_t loaded_module_handle(int pid, const std::string &path)
{
    return mock_ps5_loaded_handle(pid, path.c_str());
}
bool game_loader_ready(int pid) { return pid > 1; }
std::string probe_game_state(int pid) { return "mock pid=" + std::to_string(pid) + "\n"; }
bool injection_unresolved() { return false; }

#else // host build: no console, so the control path and catalogue still work.

std::string process_table()
{
    return "console only\n";
}
std::string describe_wrapper(const std::string &)
{
    return "console only\n";
}
std::string describe_wrapper_pid(int)
{
    return "console only\n";
}
std::int64_t game_load_path(const std::string &, std::string *error)
{
    if (error) *error = "console only";
    return 0;
}
std::string manual_map(const std::string &, std::string *error)
{
    if (error) *error = "console only";
    return {};
}
std::string read_game_memory(std::uint64_t, std::size_t, std::string *error)
{
    if (error) *error = "console only";
    return {};
}
std::string verify_game_gate(std::string *error)
{
    if (error) *error = "console only";
    return {};
}
std::string find_image_and_gate(std::string *error)
{
    if (error) *error = "console only";
    return {};
}
std::pair<std::string, int> running_game(int *app_id)
{
    if (app_id != nullptr)
        *app_id = -1;
    return {std::string(), -1};
}
int pid_of_title(const std::string &)
{
    return -1;
}
InjectResult inject_sprx(int, const std::string &, bool, const std::string &)
{
    InjectResult result;
    result.error = "injecting needs the console";
    return result;
}
bool eject_module(int, std::uint32_t, std::string *error)
{
    if (error)
        *error = "ejecting needs the console";
    return false;
}
bool kill_game(int, std::string *error)
{
    if (error)
        *error = "killing game needs the console";
    return false;
}
std::uint32_t loaded_module_handle(int, const std::string &) { return 0; }
bool game_loader_ready(int) { return false; }
std::string probe_game_state(int) { return "console only\n"; }
bool injection_unresolved() { return false; }

#endif

} // namespace mapverse::inject
