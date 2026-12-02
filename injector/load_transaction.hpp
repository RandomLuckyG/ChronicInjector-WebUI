// mapverse-native - HYPERHEN-shaped SPRX load orchestration, transport-independent.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
// Derived from OnionHEN / LightningMods ptrace_sprx_runtime.cpp (2026).
#pragma once
#include "injector/hijack.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <cstdio>

namespace mapverse::inject
{
// PS5 pages are 16K. mmap/mprotect lengths below are page-aligned to this.
inline constexpr std::size_t kLoadPageSize = 0x4000;
inline constexpr std::size_t kLoadPathOffset = 0x100;
inline constexpr std::int64_t kLoadPending = std::numeric_limits<std::int64_t>::min();
inline constexpr std::array<std::uint8_t, 59> kLoadThreadStub = {
    0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x30,
    0x48, 0x89, 0x7C, 0x24, 0x20, 0x48, 0x8B, 0x07, 0x48, 0x8B, 0x4F, 0x08,
    0x48, 0x89, 0xCF, 0x31, 0xF6, 0x31, 0xD2, 0x31, 0xC9, 0x45, 0x31, 0xC0,
    0x45, 0x31, 0xC9, 0xFF, 0xD0, 0x48, 0x8B, 0x54, 0x24, 0x20, 0x48, 0x89,
    0x42, 0x10, 0x48, 0x89, 0xEC, 0x5D, 0xC3};
inline std::string hexstr(std::intptr_t v)
{
    char b[24];
    std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
    return std::string(b);
}
struct RemoteLoadContext
{
    std::uint64_t load_start_module;
    std::uint64_t path;
    std::int64_t result;
};
static_assert(sizeof(RemoteLoadContext) == 24);

// Transport is real ptrace on the console, a named fake in host fault tests.
// Post-create mappings are deliberately retained until game exit: publication
// of result does not prove the new thread has left the stub's epilogue. This
// is a lifetime-safety difference from upstream, not a different load mechanism.
template <class Runtime>
InjectResult load_transaction(Runtime &rt, const std::string &path, bool dry)
{
    InjectResult out;
    const auto fail = [&](const std::string &message)
    {
        out.error = message;
        return out;
    };
    if (path.empty() || path.size() + 1 > kLoadPageSize - kLoadPathOffset ||
        path.find('\0') != std::string::npos)
        return fail("invalid plugin path");
    if (!rt.alive())
        return fail("the game is not running");
    const std::string basename = path.substr(path.find_last_of('/') + 1);
    if (const auto handle = rt.find_loaded(basename))
    {
        out.ok = true;
        out.handle = handle;
        return out;
    }
    if (!rt.attach())
        return fail("could not attach to the exact game process");
    std::array<std::intptr_t, 3> pages{};
    const auto rollback = [&](const std::string &why)
    {
        bool ok = rt.frame_clean();
        // Never make another remote call through a dirty or unknown frame.
        for (const auto page : pages)
        {
            if (page > 0 && rt.frame_clean())
                ok = rt.unmap(page) && ok;
        }
        if (rt.frame_clean())
            ok = rt.detach() && ok;
        out.uncertain = !ok;
        return fail(why + (ok ? "" : "; recovery required, no further injection"));
    };
    const auto load_fn = rt.resolve("wzvqT4UqKX8");
    // pthread_create. NID verified against aerolib.csv (the database the
    // payload SDK's own genstub.py builds stubs from) and ps4libdoc.
    // NB: prospero-nid "scePthreadCreate" hashes a DIFFERENT string; the real
    // export name is "pthread_create". Do not "fix" this from a name guess.
    const auto create_fn = rt.resolve("OxhIB8LB-PQ");
    if (!load_fn || !create_fn)
        return rollback("the game's module-loader NIDs could not be resolved");
    for (auto &page : pages)
    {
        page = rt.map();
        if (page <= 0)
            return rollback("could not allocate loader pages in the game");
    }
    RemoteLoadContext context{static_cast<std::uint64_t>(load_fn),
                              static_cast<std::uint64_t>(pages[0] + kLoadPathOffset),
                              kLoadPending};
    // Each step is checked separately so a failure names the exact write.
    if (!rt.write(pages[0], &context, sizeof context))
        return rollback("staging context failed at page0=0x" + hexstr(pages[0]));
    if (!rt.write(static_cast<std::intptr_t>(context.path), path.c_str(), path.size() + 1))
        return rollback("staging path failed at 0x" + hexstr(context.path));
    if (!rt.write(pages[1], kLoadThreadStub.data(), kLoadThreadStub.size()))
        return rollback("staging thread stub failed at page1=0x" + hexstr(pages[1]));
    if (!rt.executable(pages[1]))
        return rollback("could not make the loader thread runnable");
    if (dry)
    {
        out = rollback("");
        out.ok = !out.uncertain;
        out.error = out.ok ? "dry run: staged HYPERHEN loader, no thread started" : out.error;
        return out;
    }
    std::uint64_t rc = 0;
    // From here a remote thread may exist, so failures become blocking.
    out.thread_started = true;
    if (!rt.create(create_fn, pages[2], pages[1], pages[0], &rc))
    {
        // A failed remote call can have created a thread before losing its
        // return boundary. Do not unmap memory it might still be using.
        out.uncertain = true;
        return fail("loader-thread call did not complete safely; recovery required");
    }
    if (rc != 0)
        return rollback("scePthreadCreate failed (" + std::to_string(rc) + ")");
    if (!rt.detach())
    {
        out.uncertain = true;
        return fail("detach failed after loader-thread creation; recovery required");
    }
    const auto deadline = rt.now_ms() + 10000;
    std::int64_t remote = kLoadPending;
    std::uint32_t verified_handle = 0;
    while (rt.now_ms() < deadline)
    {
        if (!rt.alive())
        {
            // Missing or changed discovery is not proof that the owned worker
            // exited. Keep its mappings and block retry/shutdown conservatively.
            out.uncertain = true;
            return fail("lost exact game identity after loader-thread creation; recovery required");
        }
        // HYPERHEN's target module-table lookup is the identity authority;
        // a nonnegative LoadStartModule return alone never means success.
        verified_handle = rt.find_loaded(basename);
        if (rt.read_result(pages[0] + offsetof(RemoteLoadContext, result), &remote) &&
            remote != kLoadPending)
        {
            out.raw = static_cast<std::int32_t>(remote);
            if (out.raw < 0)
            {
                char eb[128];
                std::snprintf(eb, sizeof eb,
                              "sceKernelLoadStartModule refused the plugin (0x%08x / %lld)",
                              static_cast<unsigned>(static_cast<std::uint32_t>(out.raw)),
                              static_cast<long long>(out.raw));
                return fail(eb);
            }
            if (verified_handle != 0)
            {
                out.ok = true;
                out.handle = verified_handle;
                return out;
            }
        }
        rt.pause_ms(50);
    }
    out.uncertain = true; // Loader may still be running; never start a duplicate.
    return fail("timeout waiting for plugin return and target module identity; restart game before retry");
}
} // namespace mapverse::inject
