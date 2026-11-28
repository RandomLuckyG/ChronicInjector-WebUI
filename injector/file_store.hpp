// mapverse-native - Checked atomic settings/catalogue publication.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdio>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace mapverse::inject
{
inline bool save_text_atomic(const std::string &path, const std::string &text)
{
    std::vector<char> name(path.begin(), path.end());
    const char suffix[] = ".tmp.XXXXXX";
    name.insert(name.end(), suffix, suffix + sizeof suffix);
    const int fd = ::mkstemp(name.data());
    if (fd < 0)
        return false;
    FILE *file = ::fdopen(fd, "wb");
    if (file == nullptr)
    {
        ::close(fd);
        ::unlink(name.data());
        return false;
    }
    bool ok = ::fchmod(fd, 0666) == 0;
    ok = std::fwrite(text.data(), 1, text.size(), file) == text.size() && ok;
    ok = std::fflush(file) == 0 && ok;
    ok = ::fsync(fd) == 0 && ok;
    ok = std::fclose(file) == 0 && ok;
    if (ok)
        ok = std::rename(name.data(), path.c_str()) == 0;
    if (!ok)
        ::unlink(name.data());
    return ok;
}
inline std::string read_setting(const std::string &path)
{
    char buffer[64] = {};
    FILE *file = std::fopen(path.c_str(), "rb");
    if (file == nullptr)
        return {};
    const auto count = std::fread(buffer, 1, sizeof buffer, file);
    std::fclose(file);
    return std::string(buffer, count);
}
} // namespace mapverse::inject
