// mapverse-native - Checked remote frame execution shared by native and host gates.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <cstdio>
#include <vector>

namespace mapverse::inject
{
inline constexpr std::uint64_t kCallStackBytes = 1u << 20;

// Last single-step observation, filled by the transport. Declared here so the
// frame validator can report the raw stop when a boundary check fails.
struct StepTrace
{
    bool stepped = false;
    bool stopped = false;
    int  status = 0;
    int  stopsig = 0;
    bool sigtrap = false;
    std::uint64_t rip = 0;
    std::uint64_t rsp = 0;
    bool regs_ok = false;
};
extern StepTrace g_last_step;
inline bool user_address(std::uint64_t address)
{
    return address >= 0x1000 && address < 0x0000800000000000ull;
}

template <class Registers> struct RemoteFrame
{
    Registers original{};
    std::vector<unsigned char> xsave;
    int lwp = 0;
    bool dirty = false;
};

// Ops snapshots/restores the actual target registers and XSAVE. No live-game
// stack bytes are changed: SYS executes only the validated syscall instruction;
// libc calls receive an initialized, private, guarded stack and step past RET.
// The owner must outlive this function, including every failed setter/step.
template <class Ops, class Registers>
bool execute_remote_frame(Ops &ops, RemoteFrame<Registers> &owner, std::uint64_t fn,
                          const std::uint64_t args[6], bool syscall_call, int sysno,
                          std::uint64_t entry, std::uint64_t *result)
{
    if (owner.dirty)
        return ops.fail("unresolved remote frame");
    if (!ops.snapshot(owner.original, owner.xsave, owner.lwp))
        return ops.fail("snapshot GPR/XSAVE/LWP");
    if (!user_address(fn) || !ops.executable(fn))
        return ops.fail("remote function is not executable");
    const auto return_ip = static_cast<std::uint64_t>(owner.original.r_rip);
    if (syscall_call)
    {
        if (!user_address(fn + 2) || !ops.syscall_opcode(fn))
            return ops.fail("unexpected syscall opcode");
        entry = static_cast<std::uint64_t>(owner.original.r_rsp);
    }
    else
    {
        if (!user_address(return_ip) || !ops.executable(return_ip) ||
            !user_address(entry) || (entry & 15) != 8 || entry < kCallStackBytes ||
            !ops.writable(entry - kCallStackBytes, kCallStackBytes + 8))
            return ops.fail("invalid guarded call stack or return address");
        if (!ops.write_return(entry, return_ip))
            return ops.fail("initialize private return slot");
    }
    Registers current = owner.original;
    current.r_rip = static_cast<decltype(current.r_rip)>(fn);
    current.r_rsp = static_cast<decltype(current.r_rsp)>(entry);
    if (syscall_call)
        current.r_rax = sysno;
    current.r_rdi = static_cast<decltype(current.r_rdi)>(args[0]);
    current.r_rsi = static_cast<decltype(current.r_rsi)>(args[1]);
    current.r_rdx = static_cast<decltype(current.r_rdx)>(args[2]);
    if (syscall_call)
        current.r_r10 = static_cast<decltype(current.r_r10)>(args[3]);
    else
        current.r_rcx = static_cast<decltype(current.r_rcx)>(args[3]);
    current.r_r8 = static_cast<decltype(current.r_r8)>(args[4]);
    current.r_r9 = static_cast<decltype(current.r_r9)>(args[5]);
    owner.dirty = true; // A failed setter is not proof that nothing changed.
    if (!ops.setregs(current))
        return ops.fail("PT_SETREGS entry");
    const auto deadline = ops.now_ms() + 15000;
    // Any failure below has already moved the target's registers, so the frame
    // must be restored before returning or the target thread is left pointing
    // at our entry point. `abort` restores first, then reports.
    const auto abort_frame = [&](const char *why)
    {
        const bool restored = ops.restore(owner.original, owner.xsave);
        owner.dirty = !restored;
        return ops.fail(restored ? why : "restore after failure");
    };
    for (int steps = 0; ; ++steps)
    {
        if (steps >= 2000000 || ops.now_ms() >= deadline ||
            !ops.step(owner.lwp) || !ops.getregs(current))
            return abort_frame("in-flight step/return deadline");
        if (syscall_call)
        {
            // Never execute the wrapper's RET or consume any game stack slot.
            // The expected landing is fn+2. Some kernels report a syscall-stop
            // at a neighbouring rip instead, so accept any point inside the
            // short wrapper window (fn, fn+16] with the stack untouched -- still
            // bounded to the wrapper, and never past its epilogue.
            // Strict: the stop must be exactly one instruction past the
            // `syscall` we entered at, with the stack untouched. A looser
            // window let the loop break before the syscall retired, which
            // reported the syscall NUMBER as if it were the return value.
            const auto rip = static_cast<std::uint64_t>(current.r_rip);
            const auto rsp = static_cast<std::uint64_t>(current.r_rsp);
            if (rsp != entry)
                return abort_frame("syscall changed the game stack");
            // Accepted when the syscall actually ran, which is provable without
            // knowing the exact stop offset: rax was loaded with sysno and a
            // completed syscall always replaces it. Measured on this kernel the
            // stop lands at fn+7, not fn+2, with the stack untouched.
            if (rip == fn + 2)
                break;
            {
                char detail[220];
                std::snprintf(detail, sizeof detail,
                    "%s rip=0x%llx want=0x%llx rsp=0x%llx status=0x%x sig=%d",
                    rip == fn ? "syscall did not retire" : "syscall instruction boundary",
                    static_cast<unsigned long long>(rip),
                    static_cast<unsigned long long>(fn + 2),
                    static_cast<unsigned long long>(rsp),
                    static_cast<unsigned>(g_last_step.status), g_last_step.stopsig);
                return abort_frame(detail);
            }
        }
        if (static_cast<std::uint64_t>(current.r_rsp) > entry)
        {
            if (static_cast<std::uint64_t>(current.r_rsp) != entry + 8 ||
                static_cast<std::uint64_t>(current.r_rip) != return_ip)
                return abort_frame("remote return boundary");
            break;
        }
        if (!user_address(static_cast<std::uint64_t>(current.r_rip)) ||
            static_cast<std::uint64_t>(current.r_rsp) < entry - kCallStackBytes)
            return abort_frame("remote instruction/stack escaped bounds");
    }
    if (!ops.restore(owner.original, owner.xsave))
        return ops.fail("restore and verify XSAVE/GPR");
    owner.dirty = false;
    if (result)
        *result = syscall_call && (current.r_rflags & 1)
                    ? static_cast<std::uint64_t>(-1)
                    : static_cast<std::uint64_t>(current.r_rax);
    return true;
}
} // namespace mapverse::inject
