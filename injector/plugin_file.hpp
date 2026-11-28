// mapverse-native - HYPERHEN-style canonical, existing regular plugin validation.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "injector/catalog.hpp"
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace mapverse::inject
{
inline bool canonical_plugin_file(const std::string &path, std::string *canonical)
{
    if (path.empty() || path.front() != '/' || !Catalog::valid_plugin(path))
        return false;
    char *resolved = ::realpath(path.c_str(), nullptr);
    if (resolved == nullptr)
        return false;
    std::string name(resolved);
    std::free(resolved);
    if (!Catalog::valid_plugin(name) || name.substr(name.find_last_of('/') + 1).size() > 255)
        return false;
    const int fd = ::open(name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct stat info{};
    const bool ok = ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size > 0;
    ::close(fd);
    if (ok && canonical != nullptr)
        *canonical = std::move(name);
    return ok;
}
} // namespace mapverse::inject
