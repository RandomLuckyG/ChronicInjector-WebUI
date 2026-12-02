// mapverse-native - Load an .sprx into a running game: find it, attach, make it load the module.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The mechanism HyperHEN's Toolbox uses, without HyperHEN. The game loads its
// own plugins: the injector attaches to the game process (ptrace), resolves
// the game's own sceKernelLoadStartModule through the jailbreak's kernel R/W
// (kernel_dynlib_resolve). It stages HYPERHEN's exact 59-byte thunk in private
// pages and calls scePthreadCreate; module_start runs on that new thread. No
// game's code is patched. Result publication is not thread-exit proof, so
// post-create pages remain owned until the game exits.
//
// It is generic: nothing here knows about any game. The caller passes a pid
// and a path. Finding the game by title id is pid_of_title(); which plugins a
// title gets is the catalogue's business, not this file's.
//
// Console only (MAPVERSE_PAYLOAD). On a PC the calls return a clear "needs the
// console" error so the control protocol and the catalogue can be tested.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace mapverse::inject
{

struct InjectResult
{
    bool ok = false;
    bool uncertain = false; // in-flight ownership/restore failure: do not retry this process
    // True once a remote thread was actually requested in the target. Only then
    // can work still be running there; a failure before this point is inert.
    bool thread_started = false;
    std::uint32_t handle = 0; // the loaded module's handle, when ok
    std::int64_t raw = 0;     // sceKernelLoadStartModule's return value
    std::string error;
};

// A loaded game title and its pid, or {"", -1}. This is not a foreground or
// suspension oracle. app_id is unavailable and remains -1.
std::pair<std::string, int> running_game(int *app_id = nullptr);

// The pid of a running title, or -1. Matches the process running eboot.bin
// from that title's sandbox; no per-game knowledge.
int pid_of_title(const std::string &title);

// Loads `sprx_path` into process `pid` and starts it. dry_run does everything
// up to the call (attach, resolve the loader, stage the path) and then backs
// out without running anything: a safe check that the target can be hijacked.
InjectResult inject_sprx(int pid, const std::string &sprx_path, bool dry_run = false,
                         const std::string &expected_title = {});

// Stops and unloads a module by handle (sceKernelStopUnloadModule in the
// target). Best-effort.
bool eject_module(int pid, std::uint32_t handle, std::string *error = nullptr);

// Terminates the target process. Attaches, then detaches with SIGKILL, which is
// how a tracer ends its tracee. Used to clear a title so the next launch starts
// with a clean address space; deliberately not a substitute for the system's
// own "close game" when a human is present.
bool kill_game(int pid, std::string *error = nullptr);

// Target module-table query, matching HYPERHEN basename identity (not a path hash).
std::uint32_t loaded_module_handle(int pid, const std::string &path);
// Non-intrusive readiness probe: true once the target process has mapped its
// libkernel module-loader exports (sceKernelLoadStartModule + pthread_create).
bool game_loader_ready(int pid);
// Refuse service takeover while an in-flight game call has unresolved ownership.
bool injection_unresolved();

// Read-only diagnostic: every process the kernel scan sees, one per line as
// "pid<TAB>comm<TAB>title<TAB>path". Used to discover what a running game
// actually looks like on hardware before trusting the discovery rule.
std::string process_table();

// Read-only diagnostic: dump kinfo_proc flags + raw Ps5AppInfo bytes for pid.
std::string probe_game_state(int pid);

// Read-only diagnostic: single-step the running game's getpid wrapper and
// report each instruction advance, so the syscall site can be located when the
// code page is execute-only.
std::string describe_wrapper(const std::string &title);
// Same walk, addressed by pid, for firmware where the title is unreadable.
std::string describe_wrapper_pid(int pid);

// Diagnostic: ask the running game to load `path` itself and report the raw
// result. Used to find a path the game's sandbox can actually see.
std::int64_t game_load_path(const std::string &path, std::string *error);

// Map a module file from the payload's own filesystem into the running game and
// call its entry, bypassing sceKernelLoadStartModule and the game's sandbox.
std::string manual_map(const std::string &path, std::string *error);

// Read `len` bytes of the running game's memory at `addr`; returns hex lines.
std::string read_game_memory(std::uint64_t addr, std::size_t len, std::string *error);

// Replicate the menu's version gate against the live game: image range plus the
// cheat table entries it compares. Reports the verdict values, not a guess.
std::string verify_game_gate(std::string *error);

// Find the running game's image base by scanning for its ELF header, then
// verify the menu's version gate against it.
std::string find_image_and_gate(std::string *error);

} // namespace mapverse::inject
