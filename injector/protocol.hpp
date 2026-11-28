// mapverse-native - Control line between the Mapverse app and sprxinj, the SPRX injector payload.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// sprxinj is a standalone payload for the jailbreak's ELF loader
// (127.0.0.1:9021), the same way mapversed is. It loads an .sprx plugin into
// a running game's process and starts it, by the same libhijacker mechanism
// HyperHEN's Toolbox uses (attach, resolve the game's own module loader,
// call it, detach) but with no HEN, Toolbox or automount around it. It is
// generic: nothing in it knows about any one game. Which plugins go with
// which title is a catalogue the app edits (catalog.hpp), the same shape as
// HyperHEN's sprx/catalog.ini (TITLEID = a.sprx, b.sprx).
//
// It listens on 127.0.0.1:kInjectorPort for one text command per connection,
// and answers "ok ...", "error <reason>" or key=value / tab lines:
//
//   PING                       pong sprxinj <version> <build>
//   STATUS                     key=value lines (InjectorStatus)
//   CATALOG                    one line per mapping: TITLEID \t a.sprx \t b.sprx ...
//   ADD <TITLE> <file.sprx>    ok     add a plugin to a title (saved to the catalogue)
//   REMOVE <TITLE> [<file>]    ok     drop one plugin, or the whole title
//   INJECT <TITLE>|now         ok <n> inject a title's plugins now (into it, if it is running);
//                                     "now" injects the catalogue for whatever game is running
//   LIST [<TITLE>]             one line per plugin loaded into the running game: handle \t path
//   WATCH on|off               ok     inject a game's plugins automatically when it starts
//   EJECT <TITLE> <handle>     ok     stop and unload a plugin by its handle
//   QUIT                       ok
//
// Only for hardware you own. A plugin is ordinary code the game then runs, so
// the injector treats the .sprx path as opaque: it loads what the catalogue
// names and nothing else, and it never reaches off the console.

#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

namespace mapverse::inject
{

constexpr int kInjectorPort = 9188;      // loopback control
constexpr int kLoaderPort = 9021;        // the jailbreak's ELF loader
constexpr const char *kDataRoot = "/data/sprx-inject";
constexpr const char *kCatalogName = "catalog.ini";
constexpr const char *kPluginDir = "plugins"; // bare names in the catalogue resolve here

// One plugin loaded into a running game right now.
struct LoadedModule
{
    std::uint32_t handle = 0;
    std::string path;
};

struct InjectorStatus
{
    bool reachable = false;
    std::string version;
    std::string build;
    bool watching = false;           // inject automatically on launch
    std::string game;                // title id of the running game, "" if none
    int game_pid = -1;               // its process id, -1 if none/unknown
    int catalog_titles = 0;          // how many titles the catalogue maps
    int catalog_plugins = 0;         // plugins across all of them
    std::string last_note;           // the last injection, for people
    std::int64_t last_at = 0;        // unix seconds of the last injection
    std::vector<LoadedModule> loaded; // what is loaded into the running game now
};

inline std::string escape_value(std::string_view text)
{
    std::string out;
    for (const char c : text)
        out.push_back(c == '\n' || c == '\r' ? ' ' : c);
    return out;
}

inline std::string serialize(const InjectorStatus &s)
{
    std::string out;
    auto line = [&out](const char *key, const std::string &value)
    {
        out += key;
        out += '=';
        out += escape_value(value);
        out += '\n';
    };
    line("version", s.version);
    line("build", s.build);
    line("watching", s.watching ? "1" : "0");
    line("game", s.game);
    line("game_pid", std::to_string(s.game_pid));
    line("catalog_titles", std::to_string(s.catalog_titles));
    line("catalog_plugins", std::to_string(s.catalog_plugins));
    line("last_note", s.last_note);
    line("last_at", std::to_string(s.last_at));
    line("loaded", std::to_string(s.loaded.size()));
    for (const LoadedModule &module : s.loaded)
        line("module", std::to_string(module.handle) + " " + module.path);
    return out;
}

inline InjectorStatus parse_status(std::string_view text)
{
    InjectorStatus s;
    s.reachable = true;
    std::size_t at = 0;
    while (at < text.size())
    {
        std::size_t end = text.find('\n', at);
        if (end == std::string_view::npos)
            end = text.size();
        const std::string_view whole = text.substr(at, end - at);
        at = end + 1;
        const std::size_t eq = whole.find('=');
        if (eq == std::string_view::npos)
            continue;
        const std::string_view key = whole.substr(0, eq);
        const std::string value(whole.substr(eq + 1));
        const long long number = std::strtoll(value.c_str(), nullptr, 10);
        if (key == "version")
            s.version = value;
        else if (key == "build")
            s.build = value;
        else if (key == "watching")
            s.watching = number != 0;
        else if (key == "game")
            s.game = value;
        else if (key == "game_pid")
            s.game_pid = static_cast<int>(number);
        else if (key == "catalog_titles")
            s.catalog_titles = static_cast<int>(number);
        else if (key == "catalog_plugins")
            s.catalog_plugins = static_cast<int>(number);
        else if (key == "last_note")
            s.last_note = value;
        else if (key == "last_at")
            s.last_at = number;
        else if (key == "module")
        {
            LoadedModule module;
            const std::size_t space = value.find(' ');
            module.handle = static_cast<std::uint32_t>(std::strtoul(value.c_str(), nullptr, 10));
            module.path = space == std::string::npos ? std::string() : value.substr(space + 1);
            s.loaded.push_back(std::move(module));
        }
    }
    return s;
}

} // namespace mapverse::inject
