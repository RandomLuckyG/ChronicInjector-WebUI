// mapverse-native - Generation-bound fail-closed ownership of uncertain native work.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace mapverse::inject
{
struct ProcessIdentity
{
    int pid = -1;
    std::int64_t start_seconds = 0;
    std::int64_t start_microseconds = 0;
    std::intptr_t kernel_object = 0;
    std::string title;
    bool valid() const
    {
        return pid > 1 && start_seconds > 0 && start_microseconds >= 0 &&
               start_microseconds < 1000000 && kernel_object != 0 && !title.empty();
    }
    bool operator==(const ProcessIdentity &) const = default;
};
struct OwnedMapping
{
    std::intptr_t address;
    std::uint64_t length;
};
struct UnresolvedAttempt
{
    ProcessIdentity process;
    std::vector<OwnedMapping> mappings;
    // False when the failure happened before any remote thread was requested
    // (for example a page could not be mapped). Nothing then runs in the target,
    // so the attempt blocks neither a retry nor a shutdown.
    bool thread_may_exist = true;
};
// There is deliberately no observation-based release operation. A missing PID,
// changed pointer, reused PID/title or failed sysctl cannot prove safe recovery.
// Until a positive generation-bound recovery protocol is implemented, retain
// the first owner and refuse ALL retry/QUIT, even after the title disappears.
class OwnershipLedger
{
  public:
    void hold(const ProcessIdentity &process, const std::vector<OwnedMapping> &mappings,
              bool thread_may_exist = true)
    {
        if (!attempt_)
            attempt_ = UnresolvedAttempt{process, mappings, thread_may_exist};
    }
    // "Unresolved" means work may still be running in the target. An attempt
    // that never reached thread creation is recorded but not blocking.
    bool unresolved() const { return attempt_.has_value() && attempt_->thread_may_exist; }
    const std::optional<UnresolvedAttempt> &attempt() const { return attempt_; }
  private:
    std::optional<UnresolvedAttempt> attempt_;
};
} // namespace mapverse::inject
