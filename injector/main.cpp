// mapverse-native - sprxinj: a standalone SPRX injector payload for jailbroken PS5s you own.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// A payload for the jailbreak's ELF loader (127.0.0.1:9021), the same way
// mapversed is. It loads .sprx plugins into a running game by the libhijacker
// mechanism (hijack.cpp), driven by a catalogue the Mapverse app edits
// (catalog.cpp). It needs no HyperHEN, HEN or Toolbox: just elfldr, which the
// console already has. It is generic - nothing in it is specific to any game.
//
// The app talks to it over 127.0.0.1:9188 (injector/protocol.hpp). With
// <data>/dev-remote present it also answers on the LAN (port 9189) for
// development, exactly like mapversed's dev port.
//
// Builds on a PC too (no MAPVERSE_PAYLOAD) so the catalogue and the control
// protocol can be exercised; the actual injection then reports "needs the
// console".

#include "injector/catalog.hpp"
#include "injector/hijack.hpp"
#include "injector/file_store.hpp"
#include <dirent.h>
#include <pthread.h>
#include "injector/protocol.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(MAPVERSE_PAYLOAD)
#include <ps5/kernel.h>
#endif

#ifndef SPRXINJ_BUILD
#define SPRXINJ_BUILD "dev"
#endif

namespace
{
using namespace mapverse::inject;

const char kBuildMarker[] = "SPRXINJ_BUILD=" SPRXINJ_BUILD;
constexpr const char *kVersion = "1.0";
std::atomic<bool> g_quit{false};

std::string build_id()
{
    return std::string(kBuildMarker + 14);
}

std::string data_root()
{
#if defined(MAPVERSE_PAYLOAD)
    return kDataRoot;
#else
    const char *env = std::getenv("SPRXINJ_DATA");
    return env != nullptr && *env != '\0' ? env : "./sprx-inject-data";
#endif
}

std::string log_path()
{
    return data_root() + "/sprxinj.log";
}

std::mutex g_log_mutex;
void logf(const char *format, ...)
{
    std::lock_guard<std::mutex> lock(g_log_mutex);
    FILE *file = std::fopen(log_path().c_str(), "a");
    if (file == nullptr)
        return;
    std::time_t now = std::time(nullptr);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S ", std::localtime(&now));
    std::fputs(stamp, file);
    va_list args;
    va_start(args, format);
    std::vfprintf(file, format, args);
    va_end(args);
    std::fputc('\n', file);
    std::fclose(file);
}

void notify(const std::string &text)
{
#if defined(MAPVERSE_PAYLOAD)
    struct
    {
        char use_icon_image_uri;
        char message[1024];
        int unk3;
        int use_icon;
        char uri[1024];
        char unk[1024];
    } request{};
    std::strncpy(request.message, text.c_str(), sizeof(request.message) - 1);
    std::uint32_t module = 0;
    if (kernel_dynlib_handle(::getpid(), "libSceSystemService.sprx", &module) == 0)
    {
        using SendNotification = int (*)(int, void *, std::size_t, int);
        const auto send = reinterpret_cast<SendNotification>(
            kernel_dynlib_dlsym(::getpid(), module, "sceKernelSendNotificationRequest"));
        if (send != nullptr)
            send(0, &request, sizeof request, 0);
    }
#endif
    logf("notify: %s", text.c_str());
}

bool make_dirs(const std::string &path)
{
    std::string partial;
    for (std::size_t i = 0; i <= path.size(); ++i)
    {
        if (i == path.size() || path[i] == '/')
        {
            if (!partial.empty() && ::mkdir(partial.c_str(), 0777) != 0 && errno != EEXIST)
                return false;
        }
        if (i < path.size())
            partial.push_back(path[i]);
    }
    return true;
}

std::string catalog_path()
{
    return data_root() + "/" + kCatalogName;
}

// What sprxinj has loaded this session, per title, so LIST/EJECT/STATUS can
// answer and a plugin is not loaded twice.
class State
{
  public:
    State() : catalog_(Catalog::load(catalog_path())),
              watching_(read_setting(data_root() + "/watch.conf") == "on\n")
    {
    }

    std::string run_command(const std::string &line);
    std::string apply_if_running(const std::string &title, const std::string &why, bool dry = false);
    void watch_loop();
    void set_quit()
    {
        quit_ = true;
    }
    bool watching() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return watching_;
    }

  private:
    InjectorStatus status_locked() const;
    std::vector<LoadedModule> loaded_for(int pid) const;

    mutable std::mutex mutex_;
    Catalog catalog_;
    bool watching_ = false;
    unsigned catalog_revision_ = 0;
    std::atomic<bool> quit_{false};
    std::string last_note_;
    std::int64_t last_at_ = 0;
    std::vector<std::string> known_paths_; // candidates only; handles always queried live
};

std::vector<LoadedModule> State::loaded_for(int pid) const
{
    std::vector<std::string> paths = known_paths_;
    // Include disabled mappings: disabling autoload does not unload a module.
    for (const auto &title : catalog_.titles())
        for (const auto &plugin : title.plugins)
            paths.push_back(plugin.front() == '/' ? plugin : data_root() + "/" + kPluginDir + "/" + plugin);
    std::sort(paths.begin(), paths.end());
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    std::vector<LoadedModule> out;
    for (const auto &path : paths)
        if (const auto handle = loaded_module_handle(pid, path))
            if (std::none_of(out.begin(), out.end(), [handle](const LoadedModule &m) { return m.handle == handle; }))
                out.push_back({handle, path});
    return out;
}

InjectorStatus State::status_locked() const
{
    InjectorStatus status;
    status.version = kVersion;
    status.build = build_id();
    status.watching = watching_;
    int app_id = -1;
    const auto [game, pid] = running_game(&app_id);
    status.game = game;
    status.game_pid = pid;
    status.catalog_titles = static_cast<int>(catalog_.titles().size());
    status.catalog_plugins = catalog_.plugin_count();
    status.last_note = last_note_;
    status.last_at = last_at_;
    status.loaded = loaded_for(pid);
    return status;
}

// Injects a title's catalogue into it when it is the running game. Records
// what loaded; skips a plugin already loaded this session.
std::string State::apply_if_running(const std::string &title, const std::string &why, bool dry)
{
    std::lock_guard<std::mutex> lock(mutex_);
    const int pid = pid_of_title(title);
    if (pid <= 0)
        return "error " + title + " is not running\n";
    const std::vector<std::string> plugins = catalog_.resolved(title, data_root());
    if (plugins.empty())
        return "error no enabled plugins configured for " + title + "\n";
    int done = 0;
    std::string failure;
    for (const std::string &path : plugins)
    {
        const InjectResult result = inject_sprx(pid, path, dry, title);
        if (result.ok && dry)
        {
            ++done;
            logf("dry run ok for %s into %s (pid %d): %s", path.c_str(), title.c_str(), pid,
                 result.error.c_str());
        }
        else if (result.ok)
        {
            if (std::find(known_paths_.begin(), known_paths_.end(), path) == known_paths_.end())
                known_paths_.push_back(path);
            ++done;
            logf("injected %s into %s (pid %d) handle %u", path.c_str(), title.c_str(), pid,
                 result.handle);
        }
        else
        {
            failure = result.error;
            logf("could not %s %s into %s: %s", dry ? "dry-run" : "inject", path.c_str(),
                 title.c_str(), result.error.c_str());
            break; // Never issue another remote call after an uncertain failure.
        }
    }
    if (done > 0 && dry)
    {
        last_note_ = "Dry run: " + title + " can be hijacked (" + std::to_string(done) + " plugin" +
                     (done == 1 ? "" : "s") + " staged, nothing run)";
        last_at_ = std::time(nullptr);
        logf("%s", last_note_.c_str());
    }
    else if (done > 0)
    {
        last_note_ = "Loaded " + std::to_string(done) + " plugin" + (done == 1 ? "" : "s") +
                     " into " + title;
        last_at_ = std::time(nullptr);
        notify("Mapverse: " + last_note_ + " (" + why + ")");
    }
    if (!failure.empty())
    {
        last_note_ = "Failed: " + failure;
        last_at_ = std::time(nullptr);
        return "error " + escape_value(failure) + " (loaded " + std::to_string(done) + ")\n";
    }
    return dry ? "ok dry run " + std::to_string(done) + "\n"
               : "ok " + std::to_string(done) + "\n";
}

void State::watch_loop()
{
    std::pair<std::string, int> last_game;
    unsigned last_revision = 0;
    while (!quit_.load())
    {
        bool watching = false;
        unsigned revision = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            watching = watching_;
            revision = catalog_revision_;
        }
        if (watching)
        {
            const auto game = running_game();
            if (!game.first.empty() && game.second > 1 &&
                (game != last_game || revision != last_revision))
            {
                // One attempt per process/configuration. Never flood a failed
                // or uncertain remote call with automatic retries.
                const auto answer = apply_if_running(game.first, "watch");
                logf("watch %s pid=%d: %s", game.first.c_str(), game.second, answer.c_str());
                last_game = game;
                last_revision = revision;
            }
            if (game.second <= 1)
                last_game = {};
        }
        else
            last_game = {};
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

std::string State::run_command(const std::string &line)
{
    if (line.empty() || line.size() > 8192 ||
        line.find_first_of("\r\n\t") != std::string::npos ||
        line.find('\0') != std::string::npos)
        return "error malformed command\n";
    std::string command = line, argument;
    const std::size_t space = line.find(' ');
    if (space != std::string::npos)
    {
        command = line.substr(0, space);
        argument = line.substr(space + 1);
    }
    auto next = [](std::string &rest) -> std::string
    {
        const std::size_t at = rest.find(' ');
        std::string token = rest.substr(0, at);
        rest = at == std::string::npos ? std::string() : rest.substr(at + 1);
        return token;
    };

    if (command == "EXPECT")
    {
        const auto expected = next(argument);
        if (expected != build_id())
            return "error service build mismatch; command not executed\n";
        if (argument.empty() || argument == "EXPECT" || argument.starts_with("EXPECT "))
            return "error malformed identity envelope\n";
        return run_command(argument); // Same process/connection, checked before any mutation.
    }
    if ((command == "PING" || command == "STATUS" || command == "CATALOG" ||
         command == "PLUGINS" || command == "LIST" || command == "QUIT" ||
         command == "PROCS") && !argument.empty())
        return "error unexpected arguments\n";
    if (command == "PING")
        return std::string("pong sprxinj ") + kVersion + " " + build_id() + "\n";
    if (command == "PROCS")
        return process_table();
    if (command == "GATE")
    {
        std::string why;
        std::string out = find_image_and_gate(&why);
        if (out.empty()) return "error " + (why.empty() ? std::string("gate check failed") : why) + "\n";
        return out;
    }
    if (command == "GATEOLD")
    {
        std::string why;
        std::string out = verify_game_gate(&why);
        if (out.empty()) return "error " + (why.empty() ? std::string("gate check failed") : why) + "\n";
        return out;
    }
    if (command == "READ")
    {
        std::string rest = argument;
        const std::string a = next(rest);
        const std::string l = next(rest);
        if (a.empty() || l.empty() || !rest.empty())
            return "error expected READ <hexaddr> <hexlen>\n";
        std::string why;
        std::string out = read_game_memory(std::strtoull(a.c_str(), nullptr, 16),
                                           static_cast<std::size_t>(std::strtoull(l.c_str(), nullptr, 16)), &why);
        if (out.empty()) return "error " + (why.empty() ? std::string("read failed") : why) + "\n";
        return out;
    }
    if (command == "MANUALMAP")
    {
        std::string rest = argument;
        const std::string path = next(rest);
        if (path.empty() || !rest.empty())
            return "error expected MANUALMAP <path>\n";
        std::string why;
        std::string out = manual_map(path, &why);
        if (out.empty())
            return "error " + (why.empty() ? std::string("manual map failed") : why) + "\n";
        return out;
    }
    if (command == "GAMELOAD")
    {
        std::string rest = argument;
        const std::string path = next(rest);
        if (path.empty() || !rest.empty())
            return "error expected GAMELOAD <path>\n";
        std::string why;
        const auto raw = game_load_path(path, &why);
        std::string out = path + "\t" + std::to_string(raw);
        char hex[24];
        std::snprintf(hex, sizeof hex, " 0x%08x", static_cast<unsigned>(raw));
        out += hex;
        if (!why.empty())
            out += "\t" + why;
        return out + "\n";
    }
    if (command == "WALK")
    {
        std::string rest = argument;
        const std::string target = next(rest);
        // Address the running game directly: on firmware where the process path
        // is unreadable the title id is empty, but the pid is still known.
        const auto [game, pid] = running_game();
        if (target == "now" || target.empty() || target == game)
        {
            if (pid <= 1)
                return "error no game is running\n";
            return describe_wrapper_pid(pid);
        }
        if (!Catalog::valid_title(target))
            return "error invalid or unknown title\n";
        return describe_wrapper(target);
    }
    if (command == "KILLGAME")
    {
        const auto [game, pid] = running_game();
        if (pid <= 1) return "error no game is running\n";
        std::string why;
        if (!kill_game(pid, &why))
            return "error kill failed: " + (why.empty() ? std::string("unknown") : why) + "\n";
        return "ok killed " + game + " pid " + std::to_string(pid) + "\n";
    }
    if (command == "STATUS")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return serialize(status_locked());
    }
    if (command == "CATALOG")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::string out;
        for (const TitlePlugins &title : catalog_.titles())
        {
            out += title.title;
            if (!title.enabled)
                out += "\t(disabled)";
            for (const std::string &plugin : title.plugins)
                out += "\t" + plugin;
            out += "\n";
        }
        return out.empty() ? "\n" : out;
    }
    if (command == "PLUGINS")
    {
        std::vector<std::string> names;
        const std::string directory = data_root() + "/" + kPluginDir;
        DIR *dir = ::opendir(directory.c_str());
        if (dir == nullptr)
            return "error cannot read plugin directory\n";
        while (dirent *entry = ::readdir(dir))
        {
            const std::string name(entry->d_name);
            struct stat info{};
            if (Catalog::valid_plugin(name) && name.find('/') == std::string::npos &&
                ::lstat((directory + "/" + name).c_str(), &info) == 0 && S_ISREG(info.st_mode))
                names.push_back(name);
        }
        ::closedir(dir);
        std::sort(names.begin(), names.end());
        std::string out;
        for (const auto &name : names)
            out += name + "\n";
        return out.empty() ? "\n" : out;
    }
    if (command == "ADD" || command == "REMOVE" || command == "ENABLE")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::string rest = argument;
        const std::string title = next(rest);
        const std::string value = next(rest);
        if (!Catalog::valid_title(title) || !rest.empty())
            return "error invalid title or extra arguments\n";
        Catalog candidate = catalog_;
        if (command == "ADD" && !candidate.add(title, value))
            return "error not added (bad plugin name or already there)\n";
        if (command == "REMOVE" && !candidate.remove(title, value))
            return "error nothing to remove\n";
        if (command == "ENABLE")
        {
            if (!candidate.has(title) || (value != "on" && value != "off"))
                return "error expected ENABLE <configured title> on|off\n";
            candidate.set_enabled(title, value == "on");
        }
        if (!candidate.save(catalog_path()))
            return "error could not save catalogue; unchanged\n";
        catalog_ = std::move(candidate);
        ++catalog_revision_;
        return "ok\n";
    }
    if (command == "INJECT")
    {
        std::string rest = argument;
        std::string title = next(rest);
        const std::string mode = next(rest);
        const bool dry = mode == "dry";
        if ((!mode.empty() && !dry) || !rest.empty())
            return "error expected INJECT <title>|now [dry]\n";
        if (title == "now" || title.empty())
        {
            const auto [game, pid] = running_game();
            if (game.empty())
                return "error no game is running\n";
            title = game;
        }
        if (!Catalog::valid_title(title))
            return "error invalid title\n";
        return apply_if_running(title, "asked", dry);
    }
    if (command == "LIST")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto [game, pid] = running_game();
        std::string out;
        for (const LoadedModule &module : loaded_for(pid))
            out += std::to_string(module.handle) + "\t" + module.path + "\n";
        return out.empty() ? "\n" : out;
    }
    if (command == "EJECT")
    {
        std::string rest = argument;
        const std::string title = next(rest);
        const std::uint32_t handle =
            static_cast<std::uint32_t>(std::strtoul(next(rest).c_str(), nullptr, 10));
        const int pid = pid_of_title(title);
        if (pid <= 0)
            return "error that game is not running\n";
        std::string why;
        if (!eject_module(pid, handle, &why))
            return "error " + why + "\n";
        return "ok\n";
    }
    if (command == "WATCH")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (argument != "on" && argument != "off")
            return "error expected WATCH on|off\n";
        if (!save_text_atomic(data_root() + "/watch.conf", argument + "\n"))
            return "error could not save watch setting; unchanged\n";
        watching_ = argument == "on";
        ++catalog_revision_;
        return "ok\n";
    }
    if (command == "QUIT")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (injection_unresolved())
            return "error unresolved game call; restart the game before replacing injector\n";
        g_quit = true;
        quit_ = true;
        return "ok\n";
    }
    return "error unknown command\n";
}

int listen_on(std::uint32_t host_address, int port)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int on = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    address.sin_addr.s_addr = htonl(host_address);
    if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof address) != 0 ||
        ::listen(fd, 8) != 0)
    {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::string read_line(int fd, int timeout_ms = 5000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::string line;
    bool carriage = false;
    while (line.size() < 8192)
    {
        const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0)
            return {};
        timeval tv{};
        tv.tv_sec = static_cast<decltype(tv.tv_sec)>(remaining / 1000000);
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>(remaining % 1000000);
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0)
            return {};
        char c = 0;
        if (::recv(fd, &c, 1, 0) != 1)
            return {};
        if (c == '\n')
            return line;
        if (carriage || c == '\0')
            return {}; // CR is only accepted immediately before the final LF.
        if (c == '\r')
            carriage = true;
        else
            line.push_back(c);
    }
    return {}; // EOF/timeout/oversize never accepts a partial command.
}

void send_text(int fd, const std::string &text)
{
    std::size_t at = 0;
    while (at < text.size())
    {
        const ssize_t n = ::send(fd, text.data() + at, text.size() - at, 0);
        if (n <= 0)
            break;
        at += static_cast<std::size_t>(n);
    }
}

std::atomic<int> g_clients{0};
struct ClientTask
{
    State *state;
    int fd;
};
bool start_worker(pthread_t *thread, void *(*entry)(void *), void *arg, bool detached)
{
    pthread_attr_t attributes;
    if (::pthread_attr_init(&attributes) != 0)
        return false;
    bool ok = ::pthread_attr_setstacksize(&attributes, 2u << 20) == 0;
    if (detached)
        ok = ::pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) == 0 && ok;
    if (ok)
        ok = ::pthread_create(thread, &attributes, entry, arg) == 0;
    ::pthread_attr_destroy(&attributes);
    return ok;
}
void *serve_client(void *opaque)
{
    auto *task = static_cast<ClientTask *>(opaque);
    const auto line = read_line(task->fd);
    send_text(task->fd, line.empty() ? "error incomplete command\n" : task->state->run_command(line));
    ::close(task->fd);
    delete task;
    --g_clients;
    return nullptr;
}

// One request to the loopback control port; its whole reply ("" on failure).
std::string ask_self(const std::string &line, int timeout_ms)
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return {};
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(kInjectorPort));
    address.sin_addr.s_addr = htonl(0x7f000001);
    std::string reply;
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof address) == 0)
    {
        const std::string text = line + "\n";
        send_text(fd, text);
        char c = 0;
        while (reply.size() < 65536 && ::recv(fd, &c, 1, 0) == 1)
            reply.push_back(c);
    }
    ::close(fd);
    return reply;
}

// An earlier sprxinj may hold the port. If it is this build, leave it be and
// let this copy exit; otherwise ask it to quit and take over. A new copy runs
// on the console, so it can reach the old one on loopback even though the app
// cannot.
bool take_over()
{
    const std::string pong = ask_self("PING", 800);
    if (pong.empty())
        return true; // nothing there; bind ourselves
    if (pong.find(build_id()) != std::string::npos)
    {
        logf("an sprxinj of this build is already running; leaving");
        return false;
    }
    logf("replacing an older sprxinj: %s", pong.substr(0, pong.find('\n')).c_str());
    const auto released = ask_self("QUIT", 800);
    if (!released.starts_with("ok\n"))
    {
        logf("predecessor refused takeover; leaving it untouched");
        return false;
    }
    for (int i = 0; i < 50; ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (ask_self("PING", 300).empty())
            return true;
    }
    logf("predecessor did not release the control port; refusing takeover");
    return false;
}

} // namespace

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    make_dirs(data_root());
    make_dirs(data_root() + "/" + kPluginDir);
#if defined(MAPVERSE_PAYLOAD)
    // Match mapversed: full access so it can attach to a game and read the
    // catalogue the app wrote as another user.
    const pid_t self = ::getpid();
    const bool uid_ok = kernel_set_ucred_uid(self, 0) == 0 &&
                        kernel_set_ucred_ruid(self, 0) == 0 &&
                        kernel_set_ucred_svuid(self, 0) == 0;
    const std::uint8_t caps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (!uid_ok || kernel_set_ucred_authid(self, 0x4800000000010003ull) != 0 ||
        kernel_set_ucred_caps(self, caps) != 0)
    {
        logf("required SDK credential preparation failed; refusing to listen");
        return 1;
    }
#endif

    // A predecessor that still holds the port (for example because it is
    // fail-closed on an unresolved attempt and refuses QUIT) must not make this
    // build unreachable. Take over when possible, otherwise serve on the next
    // free port so a newer build can always be driven.
    int port = kInjectorPort;
    if (!take_over())
    {
        port = kInjectorPort + 2;
        logf("predecessor kept the control port; serving on %d instead", port);
    }
    int listener = listen_on(0x7f000001, port);
    for (int i = 0; i < 30 && listener < 0; ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        listener = listen_on(0x7f000001, port);
    }
    while (listener < 0 && port < kInjectorPort + 8)
    {
        port += 1;
        listener = listen_on(0x7f000001, port);
    }
    if (listener < 0)
    {
        logf("cannot listen on 127.0.0.1:%d (errno %d)", kInjectorPort, errno);
        return 1;
    }
    struct stat dev
    {
    };
    const int remote = ::stat((data_root() + "/dev-remote").c_str(), &dev) == 0
                           ? listen_on(0, port + 1)
                           : -1;
    logf("sprxinj %s (build %s) listening on 127.0.0.1:%d%s", kVersion, build_id().c_str(),
         port, remote >= 0 ? " and the LAN" : "");

    State state;
    pthread_t watcher{};
    if (!start_worker(&watcher, [](void *p) -> void * {
            static_cast<State *>(p)->watch_loop();
            return nullptr;
        }, &state, false))
    {
        ::close(listener);
        if (remote >= 0)
            ::close(remote);
        logf("cannot start watch worker");
        return 1;
    }

    while (!g_quit.load())
    {
        timeval tv{};
        tv.tv_sec = 1;
        fd_set set;
        FD_ZERO(&set);
        FD_SET(listener, &set);
        if (remote >= 0)
            FD_SET(remote, &set);
        const int top = remote > listener ? remote : listener;
        if (::select(top + 1, &set, nullptr, nullptr, &tv) <= 0)
            continue;
        const int from = remote >= 0 && FD_ISSET(remote, &set) ? remote : listener;
        const int client = ::accept(from, nullptr, nullptr);
        if (client < 0)
            continue;
        timeval timeout{};
        timeout.tv_sec = 5;
        if (::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0 ||
            ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) != 0)
        {
            ::close(client);
            continue;
        }
        if (g_clients.load() >= 8)
        {
            send_text(client, "error injector client limit reached\n");
            ::close(client);
            continue;
        }
        auto *task = new ClientTask{&state, client};
        ++g_clients;
        pthread_t worker{};
        if (!start_worker(&worker, serve_client, task, true))
        {
            --g_clients;
            delete task;
            send_text(client, "error cannot start command worker\n");
            ::close(client);
        }
    }
    state.set_quit();
    ::pthread_join(watcher, nullptr);
    while (g_clients.load() != 0)
        ::usleep(10000); // State outlives every accepted command.
    ::close(listener);
    if (remote >= 0)
        ::close(remote);
    logf("sprxinj stopped");
    return 0;
}
