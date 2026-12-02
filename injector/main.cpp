// chronicInjector-webui - Standalone PS5 SPRX Injector Payload with Embedded Web UI Plugin Manager
// Copyright (C) 2026 BlackBearReloaded (upstream sprxinj) & chronicInjector-webui Contributors
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Multiplexes TCP port 9189 on 0.0.0.0:
//   - HTTP (GET/POST/HEAD/OPTIONS) -> Embedded Single-Page Web UI & REST API (/web)
//   - Raw TCP text protocol        -> 100% original ChronicInjector commands
//                                     (PING, STATUS, CATALOG, PLUGINS, ADD, REMOVE,
//                                      ENABLE, INJECT, EJECT, LIST, WATCH, KILLGAME, QUIT, ...)

#include "injector/app_installer.h"
#include "injector/hijack.hpp"
#include "injector/profiles.h"
#include "injector/protocol.hpp"
#include "injector/ps5_platform.h"
#include "injector/webui_server.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <poll.h>
#endif

#if defined(MAPVERSE_PAYLOAD)
#include <dlfcn.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>
extern "C" {
int sceKernelSendNotificationRequest(int device, void *req, std::size_t size, int blocking);
}
#endif

#ifndef SPRXINJ_BUILD
#define SPRXINJ_BUILD "dev"
#endif

// ---------------------------------------------------------------------------
// Thread-safe Session Logger (/data/sprx-inject/session.log)
// Overwritten with "w" mode on every ELF startup; flushed immediately on write.
// ---------------------------------------------------------------------------
namespace
{
std::mutex g_log_mutex;
FILE *g_session_log_fp = nullptr;

void open_session_log_locked(bool truncate)
{
    if (g_session_log_fp != nullptr)
    {
        std::fclose(g_session_log_fp);
        g_session_log_fp = nullptr;
    }
    ps5_mkdirs(CHRONIC_DATA_ROOT);
    g_session_log_fp = ps5_fopen(CHRONIC_SESSION_LOG, truncate ? "w" : "a");
}

void write_log_line_locked(const char *level, const char *message)
{
    if (g_session_log_fp == nullptr)
        open_session_log_locked(false);
    if (g_session_log_fp == nullptr)
        return;
    const auto now_tp = std::chrono::system_clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now_tp.time_since_epoch())
                        .count() %
                    1000;
    const std::time_t now = std::chrono::system_clock::to_time_t(now_tp);
    char stamp[32] = {};
    if (const std::tm *lt = std::localtime(&now))
        std::strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", lt);
    std::fprintf(g_session_log_fp, "%s.%03d [%s] %s\n", stamp, static_cast<int>(ms < 0 ? 0 : ms),
                 level ? level : "INFO", message ? message : "");
    std::fflush(g_session_log_fp);
}

bool reset_session_log(bool is_boot)
{
    std::lock_guard<std::mutex> lock(g_log_mutex);
    open_session_log_locked(true);
    if (g_session_log_fp == nullptr)
        return false;
    write_log_line_locked("INFO", is_boot ? "=== chronicInjector-webui session started ==="
                                          : "Session log cleared via Web UI");
    return true;
}

void close_session_log()
{
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_session_log_fp != nullptr)
    {
        std::fflush(g_session_log_fp);
        std::fclose(g_session_log_fp);
        g_session_log_fp = nullptr;
    }
}
} // namespace

extern "C" void chronic_logf(const char *level, const char *fmt, ...)
{
    char buf[1536];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt ? fmt : "", args);
    va_end(args);
    std::lock_guard<std::mutex> lock(g_log_mutex);
    write_log_line_locked(level ? level : "INFO", buf);
}

namespace
{
using namespace mapverse::inject;

const char kBuildMarker[] = "SPRXINJ_BUILD=" SPRXINJ_BUILD;
constexpr const char *kVersion = "2.0";
std::atomic<bool> g_quit{false};
std::atomic<int> g_clients{0};
#if defined(MAPVERSE_PAYLOAD)
volatile sig_atomic_t g_resume_requested = 0;
#endif

std::string build_id()
{
    return std::string(kBuildMarker + 14);
}

// ---------------------------------------------------------------------------
// Process & Thread Naming ("chronicinjector.elf")
// PS5 kinfo_proc.ki_comm (COMMLEN) allows at most 19 chars + NUL, and PS5
// Payload Manager requires the ".elf" suffix to show it in Active Processes.
// ---------------------------------------------------------------------------
constexpr const char kProcessName[] = "chronicinjector.elf";
static_assert(sizeof(kProcessName) - 1 <= 19,
              "PS5 ki_comm (COMMLEN) allows at most 19 characters plus NUL");

int set_process_and_thread_name()
{
#if defined(MOCK_PS5)
    setproctitle("%s", kProcessName);
    pthread_setname_np(pthread_self(), kProcessName);
    return 0;
#elif defined(MAPVERSE_PAYLOAD)
    // Exact PS5 kernel naming syscall used by elfldr, pldmgr, klogsrv, and ShadowMount+
    return static_cast<int>(::syscall(SYS_thr_set_name, -1, kProcessName));
#elif defined(__linux__)
    pthread_setname_np(pthread_self(), "chronicinjector");
    return 0;
#elif defined(__FreeBSD__)
    setproctitle("%s", kProcessName);
    pthread_setname_np(pthread_self(), kProcessName);
    return 0;
#else
    return 0;
#endif
}

// ---------------------------------------------------------------------------
// Graceful Signal Handlers (SIGTERM/SIGINT/SIGHUP shutdown, SIGCONT Rest Mode)
// ---------------------------------------------------------------------------
void handle_shutdown_signal(int)
{
    g_quit.store(true);
}

#if defined(MAPVERSE_PAYLOAD) && defined(SIGCONT)
void handle_resume_signal(int)
{
    g_resume_requested = 1;
}
#endif

// ---------------------------------------------------------------------------
// PS5 Debug Toast Notifications (native sceKernelSendNotificationRequest)
// ---------------------------------------------------------------------------
// Paced toasts: each PS5 toast stays visible ~5s; the next toast waits until
// the previous disappears (+1s breathing room) so notifications never pile up.
// Every toast logs exact delta-ms and wait-ms for easy timing verification.
std::mutex g_toast_pace_mutex;
std::chrono::steady_clock::time_point g_toast_last_sent{};
std::chrono::steady_clock::time_point g_toast_next_at{};
bool g_toast_has_sent = false;
constexpr int kMinBootDelaySec = 3;
constexpr int kMaxBootDelaySec = 120;
constexpr const char *kSettingsPath = "/data/sprx-inject/settings.ini";
std::atomic<int> g_boot_delay_sec{5};
std::atomic<int> g_toast_visible_ms{5000};
std::atomic<int> g_toast_gap_ms{1000};
std::atomic<bool> g_toasts_enabled{true};
std::atomic<bool> g_wait_for_foreground{true};
std::atomic<bool> g_stop_on_error{false};

int clamp_boot_delay(int sec)
{
    if (sec < kMinBootDelaySec) return kMinBootDelaySec;
    if (sec > kMaxBootDelaySec) return kMaxBootDelaySec;
    return sec;
}

void load_persistent_settings()
{
    FILE *fp = ps5_fopen(kSettingsPath, "rb");
    if (!fp)
        return;
    char line[256];
    while (std::fgets(line, sizeof(line), fp))
    {
        if (std::strncmp(line, "BOOT_DELAY=", 11) == 0)
            g_boot_delay_sec.store(clamp_boot_delay(std::atoi(line + 11)));
        else if (std::strncmp(line, "TOAST_VISIBLE_MS=", 17) == 0)
            g_toast_visible_ms.store(std::clamp(std::atoi(line + 17), 0, 15000));
        else if (std::strncmp(line, "TOAST_GAP_MS=", 13) == 0)
            g_toast_gap_ms.store(std::clamp(std::atoi(line + 13), 0, 10000));
        else if (std::strncmp(line, "TOASTS_ENABLED=", 15) == 0)
            g_toasts_enabled.store(std::atoi(line + 15) != 0);
        else if (std::strncmp(line, "WAIT_FOR_FOREGROUND=", 20) == 0)
            g_wait_for_foreground.store(std::atoi(line + 20) != 0);
        else if (std::strncmp(line, "STOP_ON_ERROR=", 14) == 0)
            g_stop_on_error.store(std::atoi(line + 14) != 0);
    }
    std::fclose(fp);
    chronic_logf("INFO",
                 "Loaded settings: boot_delay=%ds (min %ds) toasts=%d (%d+%dms) wait_fg=%d stop_err=%d",
                 g_boot_delay_sec.load(), kMinBootDelaySec,
                 g_toasts_enabled.load() ? 1 : 0,
                 g_toast_visible_ms.load(), g_toast_gap_ms.load(),
                 g_wait_for_foreground.load() ? 1 : 0,
                 g_stop_on_error.load() ? 1 : 0);
}

void save_persistent_settings()
{
    ps5_mkdirs(CHRONIC_DATA_ROOT);
    FILE *fp = ps5_fopen(kSettingsPath, "wb");
    if (!fp)
        return;
    std::fprintf(fp,
                 "BOOT_DELAY=%d\nTOAST_VISIBLE_MS=%d\nTOAST_GAP_MS=%d\n"
                 "TOASTS_ENABLED=%d\nWAIT_FOR_FOREGROUND=%d\nSTOP_ON_ERROR=%d\n",
                 g_boot_delay_sec.load(), g_toast_visible_ms.load(),
                 g_toast_gap_ms.load(), g_toasts_enabled.load() ? 1 : 0,
                 g_wait_for_foreground.load() ? 1 : 0,
                 g_stop_on_error.load() ? 1 : 0);
    std::fflush(fp);
    std::fclose(fp);
}

void send_ps5_toast_impl(const std::string &text, long long waited_ms)
{
#if defined(MOCK_PS5)
    sceSysUtilSendSystemNotificationWithText(222, text.c_str());
#elif defined(MAPVERSE_PAYLOAD)
    struct NotifyRequest
    {
        std::int32_t type;
        std::int32_t req_id;
        std::int32_t priority;
        std::int32_t msg_id;
        std::int32_t target_id;
        std::int32_t user_id;
        std::int32_t unk1;
        std::int32_t unk2;
        std::int32_t app_id;
        std::int32_t error_num;
        std::int32_t unk3;
        std::uint8_t use_icon_image_uri;
        char message[1024];
        char icon_uri[1024];
        char unk[1027];
    } req{};
    static_assert(sizeof(NotifyRequest) == 3120, "PS5 SceNotificationRequest must be 3120 bytes");
    std::memset(&req, 0, sizeof(req));
    req.target_id = -1;
    std::snprintf(req.message, sizeof(req.message), "%s", text.c_str());
    (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
#endif
    const auto now = std::chrono::steady_clock::now();
    long long delta_ms = 0;
    if (g_toast_has_sent)
        delta_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_toast_last_sent).count();
    g_toast_last_sent = now;
    g_toast_has_sent = true;
    const int interval_ms = std::max(0, g_toast_visible_ms.load()) + std::max(0, g_toast_gap_ms.load());
    g_toast_next_at = now + std::chrono::milliseconds(interval_ms);

    std::string flat = text;
    for (char &c : flat)
        if (c == '\n') c = ' ';
    chronic_logf("INFO", "Toast notification [+%lldms, waited=%lldms]: %s",
                 delta_ms, waited_ms, flat.c_str());
}

void send_ps5_toast(const std::string &text)
{
    std::lock_guard<std::mutex> lock(g_toast_pace_mutex);
    send_ps5_toast_impl(text, 0);
}

void send_ps5_toast_paced(const std::string &text)
{
    if (!g_toasts_enabled.load())
        return;
    std::lock_guard<std::mutex> lock(g_toast_pace_mutex);
    long long waited_ms = 0;
#if !defined(MOCK_PS5)
    const auto start_wait = std::chrono::steady_clock::now();
    while (g_toast_has_sent && std::chrono::steady_clock::now() < g_toast_next_at && !g_quit.load())
        ps5_sleep_ms(50);
    waited_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start_wait)
                    .count();
#endif
    send_ps5_toast_impl(text, waited_ms);
}

// ---------------------------------------------------------------------------
// PS5 Application Control (exact ps5-payload-dev/websrv ABI:
//   authid 0x4801000000000013, sceSystemServiceKillApp, sceSystemServiceLaunchApp)
// ---------------------------------------------------------------------------
#if defined(MAPVERSE_PAYLOAD)
struct Ps5SystemServiceApi
{
    using UserInitFn = int (*)(void *);
    using GetUserFn = int (*)(std::uint32_t *);
    using GetBigAppFn = int (*)(void);
    using KillAppFn = int (*)(int, int, int, int);
    struct AppLaunchCtx
    {
        std::uint32_t structsize;
        std::uint32_t user_id;
        std::uint32_t app_opt;
        std::uint64_t crash_report;
        std::uint32_t check_flag;
    };
    static_assert(sizeof(AppLaunchCtx) == 32, "PS5 app_launch_ctx_t must be 32 bytes");
    using LaunchAppFn = int (*)(const char *, char **, AppLaunchCtx *);
    using GetFocusedStatusFn = int (*)(void *);
    using GetAppStatusFn = int (*)(int, void *);
    using GetUIStatusFn = int (*)(void *);

    bool initialized = false;
    GetUserFn get_fg_user = nullptr;
    GetUserFn get_init_user = nullptr;
    GetBigAppFn get_big_app = nullptr;
    KillAppFn kill_app = nullptr;
    LaunchAppFn launch_app = nullptr;
    GetFocusedStatusFn get_focused_status = nullptr;
    GetAppStatusFn get_app_status = nullptr;
    GetUIStatusFn get_ui_status = nullptr;
};

class ScopedSystemAuthId
{
  public:
    ScopedSystemAuthId()
    {
        const pid_t self = ::getpid();
        prev_ = kernel_get_ucred_authid(self);
        if (prev_ != 0 && prev_ != 0x4801000000000013ull)
            swapped_ = (kernel_set_ucred_authid(self, 0x4801000000000013ull) == 0);
    }
    ~ScopedSystemAuthId()
    {
        if (swapped_ && prev_ != 0)
            (void)kernel_set_ucred_authid(::getpid(), prev_);
    }
    ScopedSystemAuthId(const ScopedSystemAuthId &) = delete;
    ScopedSystemAuthId &operator=(const ScopedSystemAuthId &) = delete;
  private:
    std::uint64_t prev_ = 0;
    bool swapped_ = false;
};

std::atomic<bool> g_sysservice_ready{false};

Ps5SystemServiceApi &ps5_sysservice_api()
{
    static Ps5SystemServiceApi api;
    static std::mutex mu;
    std::lock_guard<std::mutex> lock(mu);
    if (api.initialized)
        return api;
    api.initialized = true;

    // Preload IPMI & UserService once (mirrors ps5-payload-dev/websrv)
    chronic_logf("INFO", "sysservice: dlopen libSceIpmi");
    (void)::dlopen("libSceIpmi.sprx", RTLD_LAZY | RTLD_GLOBAL);
    chronic_logf("INFO", "sysservice: dlopen libSceUserService");
    void *uh = ::dlopen("libSceUserService.sprx", RTLD_LAZY | RTLD_GLOBAL);
    if (uh != nullptr)
    {
        auto init_fn = reinterpret_cast<Ps5SystemServiceApi::UserInitFn>(
            ::dlsym(uh, "sceUserServiceInitialize"));
        api.get_fg_user = reinterpret_cast<Ps5SystemServiceApi::GetUserFn>(
            ::dlsym(uh, "sceUserServiceGetForegroundUser"));
        api.get_init_user = reinterpret_cast<Ps5SystemServiceApi::GetUserFn>(
            ::dlsym(uh, "sceUserServiceGetInitialUser"));
        if (init_fn)
        {
            chronic_logf("INFO", "sysservice: sceUserServiceInitialize");
            (void)init_fn(nullptr);
        }
    }
    chronic_logf("INFO", "sysservice: dlopen libSceSystemService");

    void *sh = ::dlopen("libSceSystemService.sprx", RTLD_LAZY | RTLD_GLOBAL);
    if (sh != nullptr)
    {
        api.get_big_app = reinterpret_cast<Ps5SystemServiceApi::GetBigAppFn>(
            ::dlsym(sh, "sceSystemServiceGetAppIdOfRunningBigApp"));
        api.kill_app = reinterpret_cast<Ps5SystemServiceApi::KillAppFn>(
            ::dlsym(sh, "sceSystemServiceKillApp"));
        api.launch_app = reinterpret_cast<Ps5SystemServiceApi::LaunchAppFn>(
            ::dlsym(sh, "sceSystemServiceLaunchApp"));
        if (api.launch_app == nullptr)
            api.launch_app = reinterpret_cast<Ps5SystemServiceApi::LaunchAppFn>(
                ::dlsym(sh, "sceLncUtilLaunchApp"));
        api.get_focused_status = reinterpret_cast<Ps5SystemServiceApi::GetFocusedStatusFn>(
            ::dlsym(sh, "sceSystemServiceGetAppFocusedAppStatus"));
        if (api.get_focused_status == nullptr)
            api.get_focused_status = reinterpret_cast<Ps5SystemServiceApi::GetFocusedStatusFn>(
                ::dlsym(sh, "sceLncUtilGetAppFocusedAppStatus"));
        api.get_app_status = reinterpret_cast<Ps5SystemServiceApi::GetAppStatusFn>(
            ::dlsym(sh, "sceSystemServiceGetAppStatus"));
        if (api.get_app_status == nullptr)
            api.get_app_status = reinterpret_cast<Ps5SystemServiceApi::GetAppStatusFn>(
                ::dlsym(sh, "sceLncUtilGetAppStatus"));
        api.get_ui_status = reinterpret_cast<Ps5SystemServiceApi::GetUIStatusFn>(
            ::dlsym(sh, "sceSystemServiceGetUIStatus"));
    }
    chronic_logf("INFO", "sysservice: ready (handle=%p focus=%p appstat=%p ui=%p)",
                 sh, reinterpret_cast<void *>(api.get_focused_status),
                 reinterpret_cast<void *>(api.get_app_status),
                 reinterpret_cast<void *>(api.get_ui_status));
    g_sysservice_ready.store(true);
    return api;
}

bool ps5_kill_running_bigapp(int pid, std::string *error_out)
{
    if (g_sysservice_ready.load())
    {
        ScopedSystemAuthId auth_guard;
        auto &api = ps5_sysservice_api();
        if (api.get_big_app && api.kill_app)
        {
            const int app_id = api.get_big_app();
            if (app_id > 0)
            {
                const int rc = api.kill_app(app_id, -1, 0, 0);
                chronic_logf("INFO", "sceSystemServiceKillApp(app_id=0x%x) -> 0x%08x",
                             static_cast<unsigned>(app_id), static_cast<unsigned>(rc));
                if (rc >= 0)
                    return true;
            }
        }
    }
    return kill_game(pid, error_out);
}
#else
bool ps5_kill_running_bigapp(int pid, std::string *error_out)
{
    return kill_game(pid, error_out);
}
#endif

bool ps5_launch_app(const std::string &title_id, std::string *error_out)
{
    if (!profile_valid_title_id(title_id.c_str()))
    {
        if (error_out) *error_out = "invalid title id";
        return false;
    }
#if defined(MOCK_PS5)
    MockLncAppParam param{};
    param.size = sizeof(param);
    param.user_id = 1;
    const int rc = sceSystemServiceLaunchApp(title_id.c_str(), nullptr, &param);
    if (rc != 0)
    {
        if (error_out) *error_out = "mock sceSystemServiceLaunchApp failed";
        return false;
    }
    return true;
#elif defined(MAPVERSE_PAYLOAD)
    if (!g_sysservice_ready.load())
    {
        if (error_out) *error_out = "system service not ready (still initializing or failed to load)";
        return false;
    }
    ScopedSystemAuthId auth_guard;
    auto &api = ps5_sysservice_api();
    if (api.launch_app == nullptr)
    {
        if (error_out) *error_out = "sceSystemServiceLaunchApp unavailable";
        return false;
    }

    Ps5SystemServiceApi::AppLaunchCtx ctx{}; // structsize = 0 (exact match to websrv)
    if (!api.get_fg_user || api.get_fg_user(&ctx.user_id) != 0 || ctx.user_id == 0)
    {
        if (api.get_init_user)
            (void)api.get_init_user(&ctx.user_id);
    }

    // Close any lingering BigApp cleanly via SystemService before launch
    if (api.get_big_app && api.kill_app)
    {
        const int cur_app = api.get_big_app();
        if (cur_app > 0)
        {
            const int krc = api.kill_app(cur_app, -1, 0, 0);
            chronic_logf("INFO", "Pre-launch sceSystemServiceKillApp(0x%x) -> 0x%08x",
                         static_cast<unsigned>(cur_app), static_cast<unsigned>(krc));
            ps5_sleep_ms(300);
        }
    }

    char *empty_argv[1] = { nullptr };
    const int rc = api.launch_app(title_id.c_str(), empty_argv, &ctx);
    chronic_logf("INFO", "sceSystemServiceLaunchApp(%s, user_id=0x%x) -> 0x%08x",
                 title_id.c_str(), static_cast<unsigned>(ctx.user_id),
                 static_cast<unsigned>(rc));
    if (rc < 0)
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "sceSystemServiceLaunchApp failed (0x%08x)",
                      static_cast<unsigned>(rc));
        if (error_out) *error_out = buf;
        return false;
    }
    return true;
#else
    if (error_out) *error_out = "relaunching games requires PS5 console";
    return false;
#endif
}

bool ps5_is_app_in_foreground(int app_id)
{
#if defined(MOCK_PS5)
    (void)app_id;
    return mock_ps5_is_in_foreground();
#elif defined(MAPVERSE_PAYLOAD)
    if (app_id <= 0 || !g_sysservice_ready.load())
        return true;
    ScopedSystemAuthId auth_guard;
    auto &api = ps5_sysservice_api();
    if (!api.get_focused_status)
        return true;
    std::uint8_t buf[64] = {};
    if (api.get_focused_status(buf) != 0)
        return true;
    std::int32_t focused_app_id = 0;
    std::memcpy(&focused_app_id, buf, sizeof(focused_app_id));
    return focused_app_id == app_id;
#else
    (void)app_id;
    return true;
#endif
}

// ---------------------------------------------------------------------------
// Core Injector State (Per-game Profiles, Auto-Watch, Safe Mode, Raw TCP + WebUI)
// ---------------------------------------------------------------------------
class State
{
  public:
    struct PendingForegroundInject
    {
        std::string title;
        int pid = -1;
        std::string path;
    };

    State()
    {
        // Auto-Watch on Boot: WATCH on is always active on ELF startup.
        watching_ = true;
        std::memset(skip_once_title_, 0, sizeof(skip_once_title_));
    }

    std::string run_command(const std::string &line);
    std::string apply_profile(const std::string &title, const std::string &why,
                              bool dry, bool show_toasts);
    bool inject_single_plugin(const std::string &title, const std::string &path,
                              bool wait_for_foreground, std::uint32_t *handle_out,
                              bool *queued_out, std::string *error_out);
    bool eject_plugin(const std::string &title, std::uint32_t handle, std::string *error_out);
    bool kill_current_game(std::string *killed_title, int *killed_pid, std::string *error_out);
    bool launch_game(const std::string &title, std::string *error_out);
    bool restart_game(const std::string &title, std::string *error_out);
    bool safe_mode_game(const std::string &title, std::string *error_out);
    void watch_loop();

    void set_quit() { quit_ = true; }

    bool watching() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return watching_;
    }

    void set_watching(bool en)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            watching_ = en;
        }
        chronic_logf("INFO", "Auto-Watch set to %s via Web UI API", en ? "on" : "off");
    }

    bool is_plugin_queued(const std::string &title_in, const std::string &path) const
    {
        char norm[PROFILE_MAX_TITLE];
        profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &q : pending_injects_)
        {
            if (q.title == norm && q.path == path)
                return true;
        }
        return false;
    }

    int pending_count() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<int>(pending_injects_.size());
    }

    std::string skip_once_title() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::string(skip_once_title_);
    }

    std::vector<LoadedModule> loaded_for(int pid) const;

  private:
    InjectorStatus status_locked() const;
    void wait_for_game_exit(const std::string &title, int timeout_ms);
    void interruptible_sleep_seconds(int seconds);
    void process_pending_foreground_injects();

    mutable std::mutex mutex_;
    bool watching_ = true;
    std::atomic<bool> quit_{false};
    char skip_once_title_[32]; // Volatile in-memory Safe Mode flag (never persisted to .ini)
    std::string last_note_;
    std::int64_t last_at_ = 0;
    std::vector<std::string> known_paths_;
    std::vector<PendingForegroundInject> pending_injects_;
};

std::vector<LoadedModule> State::loaded_for(int pid) const
{
    std::vector<LoadedModule> out;
    if (pid <= 1)
        return out;

#if defined(MOCK_PS5)
    MockLoadedModule mods[64];
    const int n = mock_ps5_list_loaded(pid, mods, 64);
    for (int i = 0; i < n; ++i)
        out.push_back({mods[i].handle, std::string(mods[i].path)});
    return out;
#else
    std::vector<std::string> paths;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        paths = known_paths_;
    }
    // Collect candidate paths from all per-game profiles
    char **titles = nullptr;
    size_t tcount = 0;
    if (profile_list_titles(&titles, &tcount) == 0)
    {
        for (size_t i = 0; i < tcount; ++i)
        {
            GameProfile p;
            if (profile_load(titles[i], &p) == 0)
            {
                for (size_t j = 0; j < p.count; ++j)
                    paths.emplace_back(p.plugins[j].path);
                profile_free(&p);
            }
        }
        profile_free_title_list(titles, tcount);
    }
    std::sort(paths.begin(), paths.end());
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    for (const auto &path : paths)
    {
        if (const auto handle = loaded_module_handle(pid, path))
        {
            if (std::none_of(out.begin(), out.end(),
                             [handle](const LoadedModule &m) { return m.handle == handle; }))
                out.push_back({handle, path});
        }
    }
    return out;
#endif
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

    char **titles = nullptr;
    size_t tcount = 0;
    int total_plugins = 0;
    if (profile_list_titles(&titles, &tcount) == 0)
    {
        status.catalog_titles = static_cast<int>(tcount);
        for (size_t i = 0; i < tcount; ++i)
        {
            GameProfile p;
            if (profile_load(titles[i], &p) == 0)
            {
                total_plugins += static_cast<int>(p.count);
                profile_free(&p);
            }
        }
        profile_free_title_list(titles, tcount);
    }
    status.catalog_plugins = total_plugins;
    status.last_note = last_note_;
    status.last_at = last_at_;
    return status;
}

void State::interruptible_sleep_seconds(int seconds)
{
    if (seconds <= 0)
        return;
    const int total_ms = seconds * 1000;
    for (int elapsed = 0; elapsed < total_ms && !quit_.load() && !g_quit.load(); elapsed += 100)
        ps5_sleep_ms(100);
}

void State::wait_for_game_exit(const std::string &title, int timeout_ms)
{
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += 100)
    {
        if (title.empty())
        {
            if (running_game().second <= 1)
                return;
        }
        else if (pid_of_title(title) <= 1)
        {
            return;
        }
        ps5_sleep_ms(100);
    }
}

std::string State::apply_profile(const std::string &title_in, const std::string &why,
                                 bool dry, bool show_toasts)
{
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const std::string title(norm);

    const int pid = pid_of_title(title);
    if (pid <= 1)
        return "error " + title + " is not running\n";

    GameProfile prof;
    if (profile_load(title.c_str(), &prof) != 0 || !prof.file_exists || !prof.master)
    {
        const bool disabled = prof.file_exists && !prof.master;
        profile_free(&prof);
        if (disabled)
            chronic_logf("INFO", "Profile %s has MASTER=0; skipping injection (%s)",
                         title.c_str(), why.c_str());
        return "error no enabled plugins configured for " + title + "\n";
    }

    // Collect enabled & existing plugins in strict top-to-bottom order
    struct PendingPlugin
    {
        std::string path;
        int delay_seconds;
    };
    std::vector<PendingPlugin> active;
    for (size_t i = 0; i < prof.count; ++i)
    {
        const ProfilePlugin &pl = prof.plugins[i];
        if (!pl.enabled)
            continue;
        if (ps5_access(pl.path, F_OK) != 0)
        {
            chronic_logf("WARN", "Skipping missing SPRX in %s: %s (File not found)",
                         title.c_str(), pl.path);
            continue;
        }
        active.push_back({std::string(pl.path), pl.delay_seconds});
    }
    profile_free(&prof);

    if (active.empty())
        return "error no enabled existing plugins configured for " + title + "\n";

    int done = 0;
    std::string failure;
    const size_t total = active.size();
    for (size_t i = 0; i < total; ++i)
    {
        const auto &item = active[i];
        const std::string fname = profile_basename(item.path.c_str());
        if (show_toasts && !dry)
        {
            char msg[384];
            std::snprintf(msg, sizeof(msg), "Injecting (%zu/%zu)\n%s",
                          i + 1, total, fname.c_str());
            send_ps5_toast_paced(msg);
        }

        const InjectResult result = inject_sprx(pid, item.path, dry, title);
        if (result.ok && dry)
        {
            ++done;
            chronic_logf("INFO", "Dry run ok for %s into %s (pid %d): %s",
                         item.path.c_str(), title.c_str(), pid, result.error.c_str());
        }
        else if (result.ok)
        {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (std::find(known_paths_.begin(), known_paths_.end(), item.path) == known_paths_.end())
                    known_paths_.push_back(item.path);
            }
            ++done;
            chronic_logf("INFO", "Injected %s into %s (pid %d) handle=%u (%zu/%zu)",
                         item.path.c_str(), title.c_str(), pid, result.handle, i + 1, total);
            if (show_toasts)
            {
                char okm[384];
                std::snprintf(okm, sizeof(okm), "Injected Successfully (%zu/%zu)\n%s",
                              i + 1, total, fname.c_str());
                send_ps5_toast_paced(okm);
            }

            if (item.delay_seconds > 0 && i + 1 < total)
            {
                chronic_logf("INFO", "Waiting %d second(s) after %s before next SPRX",
                             item.delay_seconds, fname.c_str());
                interruptible_sleep_seconds(item.delay_seconds);
                if (quit_.load() || g_quit.load())
                    break;
            }
        }
        else
        {
            if (failure.empty())
                failure = result.error;
            if (show_toasts && !dry)
            {
                char err_msg[384];
                std::snprintf(err_msg, sizeof(err_msg), "Injection Failed (%zu/%zu)\n%s",
                              i + 1, total, fname.c_str());
                send_ps5_toast_paced(err_msg);
            }
            if (result.uncertain)
            {
                chronic_logf("ERROR",
                             "Critical uncertain failure during %s of %s into %s (%s); "
                             "stopping remaining plugins",
                             dry ? "dry-run" : "inject", item.path.c_str(),
                             title.c_str(), result.error.c_str());
                break; // Never issue another remote call after an uncertain failure.
            }
            if (g_stop_on_error.load())
            {
                chronic_logf("ERROR",
                             "Failed to %s %s into %s (%s); stopping sequence (stop_on_error enabled)",
                             dry ? "dry-run" : "inject", item.path.c_str(),
                             title.c_str(), result.error.c_str());
                break;
            }
            chronic_logf("ERROR", "Failed to %s %s into %s (%s); skipping to next SPRX",
                         dry ? "dry-run" : "inject", item.path.c_str(),
                         title.c_str(), result.error.c_str());
        }
    }

    if (done > 0 && !dry)
    {
        char game_name[256] = {};
        webui_resolve_game_title(title.c_str(), game_name, sizeof(game_name));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            last_note_ = "Loaded " + std::to_string(done) + " plugin" + (done == 1 ? "" : "s") +
                         " into " + title;
            last_at_ = std::time(nullptr);
        }
        if (show_toasts)
        {
            char done_msg[384];
            std::snprintf(done_msg, sizeof(done_msg), "SPRX Injection Done\n%s", game_name);
            send_ps5_toast_paced(done_msg);
        }
        chronic_logf("INFO", "SPRX Injection Complete: %s (%d plugin(s) injected via %s)",
                     game_name, done, why.c_str());
    }
    else if (done > 0 && dry)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        last_note_ = "Dry run: " + title + " (" + std::to_string(done) + " staged)";
        last_at_ = std::time(nullptr);
    }

    if (!failure.empty())
    {
        std::lock_guard<std::mutex> lock(mutex_);
        last_note_ = "Failed: " + failure;
        last_at_ = std::time(nullptr);
        return "error " + escape_value(failure) + " (loaded " + std::to_string(done) + ")\n";
    }
    return dry ? "ok dry run " + std::to_string(done) + "\n"
               : "ok " + std::to_string(done) + "\n";
}

bool State::inject_single_plugin(const std::string &title_in, const std::string &path,
                                 bool wait_for_foreground, std::uint32_t *handle_out,
                                 bool *queued_out, std::string *error_out)
{
    if (queued_out) *queued_out = false;
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const std::string title(norm);
    int app_id = -1;
    const auto [run_title, run_pid] = running_game(&app_id);
    const int pid = (run_pid > 1 && run_title == title) ? run_pid : pid_of_title(title);
    if (pid <= 1)
    {
        if (error_out) *error_out = title + " is not running";
        return false;
    }
    if (ps5_access(path.c_str(), F_OK) != 0)
    {
        if (error_out) *error_out = "File not found: " + path;
        chronic_logf("WARN", "Manual inject skipped missing SPRX: %s", path.c_str());
        return false;
    }
    const std::uint32_t existing = loaded_module_handle(pid, path);
    if (existing != 0)
    {
        if (handle_out) *handle_out = existing;
        chronic_logf("INFO", "Live inject idempotent hit for %s in %s (handle=%u)",
                     path.c_str(), title.c_str(), existing);
        return true;
    }

    const std::string fname = profile_basename(path.c_str());
    const bool in_fg = ps5_is_app_in_foreground(app_id);
    if (wait_for_foreground && !in_fg)
    {
        bool already_queued = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &q : pending_injects_)
            {
                if (q.title == title && q.pid == pid && q.path == path)
                {
                    already_queued = true;
                    break;
                }
            }
            if (!already_queued)
                pending_injects_.push_back({title, pid, path});
        }
        if (handle_out) *handle_out = 0;
        if (queued_out) *queued_out = true;
        if (!already_queued)
        {
            char q_msg[384];
            std::snprintf(q_msg, sizeof(q_msg), "Queued \xE2\x80\xA2 Return to Game\n%s", fname.c_str());
            send_ps5_toast_paced(q_msg);
        }
        chronic_logf("INFO",
                     "Queued live inject for foreground: %s -> %s (pid %d, app_id 0x%x, already=%d)",
                     path.c_str(), title.c_str(), pid, static_cast<unsigned>(app_id),
                     already_queued ? 1 : 0);
        return true;
    }

    {
        char msg[384];
        std::snprintf(msg, sizeof(msg), "Injecting\n%s", fname.c_str());
        send_ps5_toast_paced(msg);
    }
    const InjectResult res = inject_sprx(pid, path, false, title);
    if (!res.ok)
    {
        if (error_out) *error_out = res.error;
        {
            char err_msg[384];
            std::snprintf(err_msg, sizeof(err_msg), "Injection Failed\n%s", fname.c_str());
            send_ps5_toast_paced(err_msg);
        }
        chronic_logf("ERROR", "Manual inject failed for %s into %s: %s",
                     path.c_str(), title.c_str(), res.error.c_str());
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (std::find(known_paths_.begin(), known_paths_.end(), path) == known_paths_.end())
            known_paths_.push_back(path);
        last_note_ = "Injected " + fname + " into " + title;
        last_at_ = std::time(nullptr);
    }
    if (handle_out) *handle_out = res.handle;
    {
        char ok_msg[384];
        std::snprintf(ok_msg, sizeof(ok_msg), "Injected Successfully\n%s", fname.c_str());
        send_ps5_toast_paced(ok_msg);
    }
    chronic_logf("INFO", "Live injected %s into %s (pid %d) handle=%u",
                 path.c_str(), title.c_str(), pid, res.handle);
    return true;
}

bool State::launch_game(const std::string &title_in, std::string *error_out)
{
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const std::string title(norm);
    std::string launch_err;
    if (!ps5_launch_app(title, &launch_err))
    {
        if (error_out) *error_out = launch_err;
        chronic_logf("ERROR", "Launch failed for %s: %s", title.c_str(), launch_err.c_str());
        return false;
    }
    chronic_logf("INFO", "Launched game %s via Web UI API", title.c_str());
    return true;
}

void State::process_pending_foreground_injects()
{
    int app_id = -1;
    const auto [run_title, run_pid] = running_game(&app_id);

    std::vector<PendingForegroundInject> due;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_injects_.empty())
            return;
        // Drop entries whose target game exited or changed PID
        pending_injects_.erase(
            std::remove_if(pending_injects_.begin(), pending_injects_.end(),
                           [&](const PendingForegroundInject &q) {
                               return run_pid <= 1 || q.title != run_title || q.pid != run_pid;
                           }),
            pending_injects_.end());
        if (pending_injects_.empty())
            return;
    }

    if (!ps5_is_app_in_foreground(app_id))
        return;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        due.swap(pending_injects_);
    }
    if (due.empty())
        return;

    chronic_logf("INFO",
                 "Foreground detected for %s (pid %d, app_id 0x%x); executing %zu queued injection(s)",
                 run_title.c_str(), run_pid, static_cast<unsigned>(app_id), due.size());
#if defined(MAPVERSE_PAYLOAD)
    interruptible_sleep_seconds(1);
#else
    ps5_sleep_ms(50);
#endif
    if (quit_.load() || g_quit.load() || pid_of_title(run_title) != run_pid)
        return;

    int done = 0;
    const size_t q_total = due.size();
    for (size_t qi = 0; qi < q_total; ++qi)
    {
        const auto &item = due[qi];
        if (quit_.load() || g_quit.load() || pid_of_title(item.title) != item.pid)
            break;
        if (ps5_access(item.path.c_str(), F_OK) != 0)
        {
            chronic_logf("WARN", "Queued inject skipped missing SPRX: %s", item.path.c_str());
            continue;
        }
        const std::string fname = profile_basename(item.path.c_str());
        {
            char msg[384];
            if (q_total > 1)
                std::snprintf(msg, sizeof(msg), "Injecting (%zu/%zu)\n%s", qi + 1, q_total, fname.c_str());
            else
                std::snprintf(msg, sizeof(msg), "Injecting\n%s", fname.c_str());
            send_ps5_toast_paced(msg);
        }
        const InjectResult res = inject_sprx(item.pid, item.path, false, item.title);
        if (res.ok)
        {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (std::find(known_paths_.begin(), known_paths_.end(), item.path) == known_paths_.end())
                    known_paths_.push_back(item.path);
                last_note_ = "Injected " + fname + " into " + item.title;
                last_at_ = std::time(nullptr);
            }
            ++done;
            {
                char ok_msg[384];
                if (q_total > 1)
                    std::snprintf(ok_msg, sizeof(ok_msg), "Injected Successfully (%zu/%zu)\n%s", qi + 1, q_total, fname.c_str());
                else
                    std::snprintf(ok_msg, sizeof(ok_msg), "Injected Successfully\n%s", fname.c_str());
                send_ps5_toast_paced(ok_msg);
            }
            chronic_logf("INFO", "Foreground-queued inject ok: %s into %s (pid %d) handle=%u",
                         item.path.c_str(), item.title.c_str(), item.pid, res.handle);
        }
        else
        {
            {
                char err_msg[384];
                if (q_total > 1)
                    std::snprintf(err_msg, sizeof(err_msg), "Injection Failed (%zu/%zu)\n%s", qi + 1, q_total, fname.c_str());
                else
                    std::snprintf(err_msg, sizeof(err_msg), "Injection Failed\n%s", fname.c_str());
                send_ps5_toast_paced(err_msg);
            }
            chronic_logf("ERROR", "Foreground-queued inject failed for %s into %s: %s",
                         item.path.c_str(), item.title.c_str(), res.error.c_str());
            if (res.uncertain || g_stop_on_error.load())
                break;
        }
    }

    if (done > 0)
    {
        char game_name[256] = {};
        webui_resolve_game_title(run_title.c_str(), game_name, sizeof(game_name));
        char done_msg[384];
        std::snprintf(done_msg, sizeof(done_msg), "SPRX Injection Done\n%s",
                      game_name[0] ? game_name : run_title.c_str());
        send_ps5_toast_paced(done_msg);
        chronic_logf("INFO", "Foreground-queued SPRX Injection Done: %s (%d plugin(s))",
                     game_name[0] ? game_name : run_title.c_str(), done);
    }
}

bool State::eject_plugin(const std::string &title_in, std::uint32_t handle, std::string *error_out)
{
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const int pid = pid_of_title(norm);
    if (pid <= 1)
    {
        if (error_out) *error_out = "that game is not running";
        return false;
    }
    std::string why;
    if (!eject_module(pid, handle, &why))
    {
        if (error_out) *error_out = why.empty() ? "eject failed" : why;
        chronic_logf("ERROR", "EJECT %s handle=%u failed: %s", norm, handle, why.c_str());
        return false;
    }
    chronic_logf("INFO", "Ejected handle %u from %s (pid %d)", handle, norm, pid);
    return true;
}

bool State::kill_current_game(std::string *killed_title, int *killed_pid, std::string *error_out)
{
    const auto [game, pid] = running_game();
    if (pid <= 1)
    {
        if (error_out) *error_out = "no game is running";
        return false;
    }
    std::string why;
    if (!ps5_kill_running_bigapp(pid, &why))
    {
        if (error_out) *error_out = why.empty() ? "kill failed" : why;
        chronic_logf("ERROR", "KILLGAME %s (pid %d) failed: %s", game.c_str(), pid, why.c_str());
        return false;
    }
    if (killed_title) *killed_title = game;
    if (killed_pid) *killed_pid = pid;
    chronic_logf("INFO", "Killed game %s (pid %d)", game.c_str(), pid);
    return true;
}

bool State::restart_game(const std::string &title_in, std::string *error_out)
{
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const std::string title(norm);

    const auto [running, pid] = running_game();
    if (pid > 1)
    {
        std::string why;
        if (!ps5_kill_running_bigapp(pid, &why))
        {
            if (error_out) *error_out = "failed to kill running game: " + why;
            return false;
        }
        chronic_logf("INFO", "Restart: terminated %s (pid %d), waiting before relaunch",
                     running.c_str(), pid);
        wait_for_game_exit(running, 4000);
        ps5_sleep_ms(250);
    }
    std::string launch_err;
    if (!ps5_launch_app(title, &launch_err))
    {
        if (error_out) *error_out = launch_err;
        chronic_logf("ERROR", "Restart relaunch failed for %s: %s",
                     title.c_str(), launch_err.c_str());
        return false;
    }
    chronic_logf("INFO", "Restart: relaunched %s with normal SPRX auto-injection", title.c_str());
    return true;
}

bool State::safe_mode_game(const std::string &title_in, std::string *error_out)
{
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_in.c_str(), norm, sizeof(norm));
    const std::string title(norm);
    if (!profile_valid_title_id(norm))
    {
        if (error_out) *error_out = "invalid title id";
        return false;
    }

    // Set volatile in-memory Safe Mode flag (do NOT touch <TITLE_ID>.ini!)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::snprintf(skip_once_title_, sizeof(skip_once_title_), "%s", norm);
    }
    chronic_logf("INFO", "Safe Mode armed (volatile skip_once_title=%s; profile .ini unchanged)",
                 norm);

    const auto [running, pid] = running_game();
    if (pid > 1)
    {
        std::string why;
        if (!ps5_kill_running_bigapp(pid, &why))
        {
            if (error_out) *error_out = "failed to kill running game: " + why;
            return false;
        }
        wait_for_game_exit(running, 4000);
        ps5_sleep_ms(250);
    }

    std::string launch_err;
    if (!ps5_launch_app(title, &launch_err))
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            skip_once_title_[0] = '\0';
        }
        if (error_out) *error_out = launch_err;
        chronic_logf("ERROR", "Safe Mode relaunch failed for %s: %s",
                     title.c_str(), launch_err.c_str());
        return false;
    }
    chronic_logf("INFO", "Safe Mode: relaunched %s clean (SPRX injection will be skipped once)",
                 title.c_str());
    return true;
}

void State::watch_loop()
{
    std::pair<std::string, int> last_game{"", -1};
    while (!quit_.load() && !g_quit.load())
    {
        // Always check pending foreground-queued manual injections (even if Auto-Watch is off)
        process_pending_foreground_injects();

        bool watching = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            watching = watching_;
        }
        if (watching)
        {
            int app_id = -1;
            const auto game = running_game(&app_id);
            if (!game.first.empty() && game.second > 1 && game != last_game)
            {
                chronic_logf("INFO", "Game boot detected: %s (pid %d, app_id 0x%x)",
                             game.first.c_str(), game.second, static_cast<unsigned>(app_id));

                bool skip_this_boot = false;
                bool still_watching = true;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    still_watching = watching_;
                    if (still_watching && skip_once_title_[0] != '\0' &&
                        std::strcmp(skip_once_title_, game.first.c_str()) == 0)
                    {
                        skip_this_boot = true;
                        skip_once_title_[0] = '\0'; // Clear immediately once game boots
                    }
                }
                if (!still_watching)
                {
                    last_game = {"", -1};
                    continue;
                }

                if (skip_this_boot)
                {
                    chronic_logf("INFO",
                                 "Safe Mode active for %s (pid %d): skipped all SPRX injections "
                                 "and cleared skip_once_title",
                                 game.first.c_str(), game.second);
                    last_game = game;
                }
                else
                {
#if defined(MAPVERSE_PAYLOAD)
                    // Wait for game loader readiness + foreground + 3s boot settle delay so we
                    // never inject in the very first instant of game startup.
                    bool has_active_profile = false;
                    {
                        GameProfile check_prof;
                        if (profile_load(game.first.c_str(), &check_prof) == 0)
                        {
                            has_active_profile = check_prof.file_exists && check_prof.master && check_prof.count > 0;
                            profile_free(&check_prof);
                        }
                    }
                    if (has_active_profile)
                    {
                        bool ready = false;
                        for (int waited = 0; waited < 12000 && !quit_.load() && !g_quit.load(); waited += 150)
                        {
                            if (pid_of_title(game.first) != game.second)
                                break;
                            if (game_loader_ready(game.second))
                            {
                                ready = true;
                                break;
                            }
                            ps5_sleep_ms(150);
                        }
                        if (ready && !quit_.load() && !g_quit.load())
                        {
                            const int delay_s = clamp_boot_delay(g_boot_delay_sec.load());
                            chronic_logf("INFO",
                                         "Boot settle delay: loader ready for %s (pid %d), waiting %ds before injection",
                                         game.first.c_str(), game.second, delay_s);
                            interruptible_sleep_seconds(delay_s);
                        }
                    }
                    if (quit_.load() || g_quit.load() || pid_of_title(game.first) != game.second)
                    {
                        last_game = {"", -1};
                        continue;
                    }
#endif
                    const auto answer = apply_profile(game.first, "auto-watch", false, true);
                    std::string trimmed = answer;
                    while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r'))
                        trimmed.pop_back();
                    chronic_logf("INFO", "Auto-watch result for %s (pid %d): %s",
                                 game.first.c_str(), game.second, trimmed.c_str());
                    last_game = game;
                }
            }
            if (game.second <= 1)
                last_game = {"", -1};
        }
        else
        {
            last_game = {"", -1};
        }
        ps5_sleep_ms(100);
    }
}

// ---------------------------------------------------------------------------
// Original Raw TCP Text Protocol (100% Preserved on Port 9189)
// ---------------------------------------------------------------------------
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
        return run_command(argument);
    }
    if ((command == "PING" || command == "STATUS" || command == "CATALOG" ||
         command == "PLUGINS" || command == "LIST" || command == "QUIT" ||
         command == "PROCS" || command == "KILLGAME") && !argument.empty())
        return "error unexpected arguments\n";

    if (command == "PING")
        return std::string("pong sprxinj ") + kVersion + " " + build_id() + "\n";
    if (command == "PROCS")
        return process_table();
    if (command == "PROBE")
    {
        int aid = -1;
        const auto [game, pid] = running_game(&aid);
        std::string out = "game=" + game + " pid=" + std::to_string(pid) +
                          " app_id=" + std::to_string(aid) + "\n";
        out += probe_game_state(pid);
#if defined(MAPVERSE_PAYLOAD)
        if (g_sysservice_ready.load())
        {
            ScopedSystemAuthId auth_guard;
            auto &api = ps5_sysservice_api();
            if (api.get_big_app)
            {
                char b[64];
                std::snprintf(b, sizeof(b), "bigapp=0x%x\n",
                              static_cast<unsigned>(api.get_big_app()));
                out += b;
            }
            if (argument == "focus" && api.get_focused_status)
            {
                std::uint8_t buf[256] = {};
                const int rc = api.get_focused_status(buf);
                char hdr[64];
                std::snprintf(hdr, sizeof(hdr), "focus rc=0x%08x hex=", static_cast<unsigned>(rc));
                out += hdr;
                for (int i = 0; i < 64; ++i)
                {
                    char hx[4];
                    std::snprintf(hx, sizeof(hx), "%02x", buf[i]);
                    out += hx;
                }
                out += "\n";
            }
            if (argument == "appstatus" && api.get_app_status && aid > 0)
            {
                std::uint8_t buf[256] = {};
                const int rc = api.get_app_status(aid, buf);
                char hdr[64];
                std::snprintf(hdr, sizeof(hdr), "appstatus rc=0x%08x hex=", static_cast<unsigned>(rc));
                out += hdr;
                for (int i = 0; i < 64; ++i)
                {
                    char hx[4];
                    std::snprintf(hx, sizeof(hx), "%02x", buf[i]);
                    out += hx;
                }
                out += "\n";
            }
            if (argument == "uistatus" && api.get_ui_status)
            {
                std::uint8_t buf[256] = {};
                const int rc = api.get_ui_status(buf);
                char hdr[64];
                std::snprintf(hdr, sizeof(hdr), "uistatus rc=0x%08x hex=", static_cast<unsigned>(rc));
                out += hdr;
                for (int i = 0; i < 64; ++i)
                {
                    char hx[4];
                    std::snprintf(hx, sizeof(hx), "%02x", buf[i]);
                    out += hx;
                }
                out += "\n";
            }
        }
#endif
        return out;
    }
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
        const auto [game, pid] = running_game();
        if (target == "now" || target.empty() || target == game)
        {
            if (pid <= 1)
                return "error no game is running\n";
            return describe_wrapper_pid(pid);
        }
        if (!profile_valid_title_id(target.c_str()))
            return "error invalid or unknown title\n";
        return describe_wrapper(target);
    }
    if (command == "KILLGAME")
    {
        std::string game, why;
        int pid = -1;
        if (!kill_current_game(&game, &pid, &why))
            return "error " + why + "\n";
        return "ok killed " + game + " pid " + std::to_string(pid) + "\n";
    }
    if (command == "STATUS")
    {
        InjectorStatus st;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            st = status_locked();
        }
        st.loaded = loaded_for(st.game_pid);
        return serialize(st);
    }
    if (command == "CATALOG")
    {
        char **titles = nullptr;
        size_t tcount = 0;
        profile_list_titles(&titles, &tcount);
        std::string out;
        for (size_t i = 0; i < tcount; ++i)
        {
            GameProfile p;
            if (profile_load(titles[i], &p) == 0)
            {
                out += p.title_id;
                if (!p.master)
                    out += "\t(disabled)";
                for (size_t j = 0; j < p.count; ++j)
                    out += "\t" + std::string(p.plugins[j].path);
                out += "\n";
                profile_free(&p);
            }
        }
        profile_free_title_list(titles, tcount);
        return out.empty() ? "\n" : out;
    }
    if (command == "PLUGINS")
    {
        std::vector<std::string> names;
        const char *dirs[2] = {CHRONIC_PLUGINS_DIR, CHRONIC_UPLOADS_DIR};
        for (const char *d : dirs)
        {
            DIR *dir = ps5_opendir(d);
            if (!dir)
                continue;
            while (dirent *entry = readdir(dir))
            {
                const std::string name(entry->d_name);
                if (profile_has_sprx_extension(name.c_str()))
                    names.push_back(name);
            }
            closedir(dir);
        }
        std::sort(names.begin(), names.end());
        names.erase(std::unique(names.begin(), names.end()), names.end());
        std::string out;
        for (const auto &name : names)
            out += name + "\n";
        return out.empty() ? "\n" : out;
    }
    if (command == "ADD" || command == "REMOVE" || command == "ENABLE")
    {
        std::string rest = argument;
        const std::string raw_title = next(rest);
        const std::string value = next(rest);
        char norm[PROFILE_MAX_TITLE];
        profile_normalize_title(raw_title.c_str(), norm, sizeof(norm));
        if (!profile_valid_title_id(norm) || !rest.empty())
            return "error invalid title or extra arguments\n";

        GameProfile prof;
        profile_load(norm, &prof);

        if (command == "ADD")
        {
            if (value.empty())
            {
                profile_free(&prof);
                return "error missing plugin path\n";
            }
            const std::string full_path =
                value.front() == '/' ? value : std::string(CHRONIC_PLUGINS_DIR) + "/" + value;
            if (profile_add_plugin(&prof, full_path.c_str(), 1, 0) != 0)
            {
                profile_free(&prof);
                return "error not added (bad plugin name or already there)\n";
            }
            if (profile_save(&prof) != 0)
            {
                profile_free(&prof);
                return "error could not save profile; unchanged\n";
            }
            chronic_logf("INFO", "TCP ADD %s -> %s", norm, full_path.c_str());
        }
        else if (command == "REMOVE")
        {
            if (value.empty())
            {
                profile_free(&prof);
                if (profile_delete_file(norm) != 0)
                    return "error nothing to remove\n";
                chronic_logf("INFO", "TCP REMOVE profile %s", norm);
                return "ok\n";
            }
            if (profile_remove_plugin(&prof, value.c_str()) != 0)
            {
                profile_free(&prof);
                return "error nothing to remove\n";
            }
            if (profile_save(&prof) != 0)
            {
                profile_free(&prof);
                return "error could not save profile; unchanged\n";
            }
            chronic_logf("INFO", "TCP REMOVE %s from %s", value.c_str(), norm);
        }
        else if (command == "ENABLE")
        {
            if (!prof.file_exists || (value != "on" && value != "off"))
            {
                profile_free(&prof);
                return "error expected ENABLE <configured title> on|off\n";
            }
            prof.master = (value == "on") ? 1 : 0;
            if (profile_save(&prof) != 0)
            {
                profile_free(&prof);
                return "error could not save profile; unchanged\n";
            }
            chronic_logf("INFO", "TCP ENABLE %s %s", norm, value.c_str());
        }
        profile_free(&prof);
        return "ok\n";
    }
    if (command == "INJECT")
    {
        std::string rest = argument;
        std::string title = next(rest);
        const std::string mode = next(rest);
        const bool dry = (mode == "dry");
        if ((!mode.empty() && !dry) || !rest.empty())
            return "error expected INJECT <title>|now [dry]\n";
        if (title == "now" || title.empty())
        {
            const auto [game, pid] = running_game();
            if (game.empty())
                return "error no game is running\n";
            title = game;
        }
        if (!profile_valid_title_id(title.c_str()))
            return "error invalid title\n";
        return apply_profile(title, "tcp-inject", dry, !dry);
    }
    if (command == "LIST")
    {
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
        std::string why;
        if (!eject_plugin(title, handle, &why))
            return "error " + why + "\n";
        return "ok\n";
    }
    if (command == "WATCH")
    {
        if (argument != "on" && argument != "off")
            return "error expected WATCH on|off\n";
        {
            std::lock_guard<std::mutex> lock(mutex_);
            watching_ = (argument == "on");
        }
        chronic_logf("INFO", "TCP WATCH %s", argument.c_str());
        return "ok\n";
    }
    if (command == "QUIT")
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (injection_unresolved())
            return "error unresolved game call; restart the game before replacing injector\n";
        g_quit = true;
        quit_ = true;
        chronic_logf("INFO", "TCP QUIT received; shutting down");
        return "ok\n";
    }
    return "error unknown command\n";
}

// ---------------------------------------------------------------------------
// WebUIBridge C Callbacks wiring webui_server.c -> State
// ---------------------------------------------------------------------------
int bridge_get_running_game(void *, char *title_out, size_t title_cap)
{
    const auto [game, pid] = running_game();
    if (title_out && title_cap > 0)
    {
        std::snprintf(title_out, title_cap, "%s", game.c_str());
    }
    return pid;
}

bool bridge_is_watching(void *ctx)
{
    return static_cast<State *>(ctx)->watching();
}

void bridge_set_watching(void *ctx, bool enabled)
{
    static_cast<State *>(ctx)->set_watching(enabled);
}

bool bridge_is_in_foreground(void *)
{
    int app_id = -1;
    const auto [game, pid] = running_game(&app_id);
    if (pid <= 1 || game.empty())
        return false;
    return ps5_is_app_in_foreground(app_id);
}

bool bridge_is_plugin_queued(void *ctx, const char *title_id, const char *path)
{
    return static_cast<State *>(ctx)->is_plugin_queued(title_id ? title_id : "",
                                                       path ? path : "");
}

int bridge_pending_count(void *ctx)
{
    return static_cast<State *>(ctx)->pending_count();
}

void bridge_get_skip_once_title(void *ctx, char *out, size_t cap)
{
    const std::string s = static_cast<State *>(ctx)->skip_once_title();
    if (out && cap > 0)
        std::snprintf(out, cap, "%s", s.c_str());
}

int bridge_list_loaded_modules(void *ctx, int pid, WebUILoadedModule *out, int max_out)
{
    const auto mods = static_cast<State *>(ctx)->loaded_for(pid);
    int count = 0;
    for (const auto &m : mods)
    {
        if (count >= max_out)
            break;
        out[count].handle = m.handle;
        std::snprintf(out[count].path, sizeof(out[count].path), "%s", m.path.c_str());
        ++count;
    }
    return count;
}

bool bridge_inject_single(void *ctx, const char *title_id, const char *path,
                          bool wait_for_foreground, uint32_t *handle_out,
                          bool *queued_out, char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->inject_single_plugin(
        title_id, path, wait_for_foreground, handle_out, queued_out, &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

bool bridge_inject_profile(void *ctx, const char *title_id, bool dry,
                           char *reply_out, size_t reply_cap)
{
    std::string ans = static_cast<State *>(ctx)->apply_profile(
        title_id ? title_id : "", "webui-profile", dry, !dry);
    while (!ans.empty() && (ans.back() == '\n' || ans.back() == '\r'))
        ans.pop_back();
    if (reply_out && reply_cap > 0)
        std::snprintf(reply_out, reply_cap, "%s", ans.c_str());
    return ans.starts_with("ok");
}

bool bridge_eject_module(void *ctx, const char *title_id, uint32_t handle,
                         char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->eject_plugin(title_id, handle, &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

bool bridge_kill_running_game(void *ctx, char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->kill_current_game(nullptr, nullptr, &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

bool bridge_launch_game(void *ctx, const char *title_id, char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->launch_game(title_id ? title_id : "", &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

void bridge_get_toast_config(void *, int *visible_ms, int *gap_ms)
{
    if (visible_ms) *visible_ms = g_toast_visible_ms.load();
    if (gap_ms) *gap_ms = g_toast_gap_ms.load();
}

void bridge_set_toast_config(void *, int visible_ms, int gap_ms)
{
    if (visible_ms < 0) visible_ms = 0;
    if (visible_ms > 15000) visible_ms = 15000;
    if (gap_ms < 0) gap_ms = 0;
    if (gap_ms > 10000) gap_ms = 10000;
    g_toast_visible_ms.store(visible_ms);
    g_toast_gap_ms.store(gap_ms);
    save_persistent_settings();
    chronic_logf("INFO", "Toast timing updated: visible_ms=%d gap_ms=%d (step=%dms)",
                 visible_ms, gap_ms, visible_ms + gap_ms);
}

void bridge_get_settings(void *ctx, WebUISettings *out)
{
    if (!out)
        return;
    out->boot_delay_sec = clamp_boot_delay(g_boot_delay_sec.load());
    out->min_boot_delay_sec = kMinBootDelaySec;
    out->toast_visible_ms = g_toast_visible_ms.load();
    out->toast_gap_ms = g_toast_gap_ms.load();
    out->toasts_enabled = g_toasts_enabled.load();
    out->wait_for_foreground = g_wait_for_foreground.load();
    out->stop_on_error = g_stop_on_error.load();
    out->watching = static_cast<State *>(ctx)->watching();
}

void bridge_set_settings(void *ctx, const WebUISettings *in, WebUISettings *out)
{
    if (in)
    {
        g_boot_delay_sec.store(clamp_boot_delay(in->boot_delay_sec));
        g_toast_visible_ms.store(std::clamp(in->toast_visible_ms, 0, 15000));
        g_toast_gap_ms.store(std::clamp(in->toast_gap_ms, 0, 10000));
        g_toasts_enabled.store(in->toasts_enabled);
        g_wait_for_foreground.store(in->wait_for_foreground);
        g_stop_on_error.store(in->stop_on_error);
        static_cast<State *>(ctx)->set_watching(in->watching);
        save_persistent_settings();
        chronic_logf("INFO",
                     "Settings updated: boot_delay=%ds (min %ds) toasts=%d (%d+%dms) wait_fg=%d stop_err=%d watch=%d",
                     g_boot_delay_sec.load(), kMinBootDelaySec,
                     g_toasts_enabled.load() ? 1 : 0,
                     g_toast_visible_ms.load(), g_toast_gap_ms.load(),
                     g_wait_for_foreground.load() ? 1 : 0,
                     g_stop_on_error.load() ? 1 : 0,
                     in->watching ? 1 : 0);
    }
    bridge_get_settings(ctx, out);
}

bool bridge_restart_game(void *ctx, const char *title_id, char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->restart_game(title_id, &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

bool bridge_safe_mode_game(void *ctx, const char *title_id, char *err_out, size_t err_cap)
{
    std::string err;
    const bool ok = static_cast<State *>(ctx)->safe_mode_game(title_id, &err);
    if (!ok && err_out && err_cap > 0)
        std::snprintf(err_out, err_cap, "%s", err.c_str());
    return ok;
}

bool bridge_clear_logs(void *)
{
    return reset_session_log(false);
}

void bridge_terminate(void *ctx)
{
    chronic_logf("INFO", "Terminate requested from Web UI; shutting down chronicinjector.elf");
    static_cast<State *>(ctx)->set_quit();
    g_quit.store(true);
}

// ---------------------------------------------------------------------------
// Networking & Single-Port Multiplexer (Port 9189 on 0.0.0.0)
// ---------------------------------------------------------------------------
int listen_on(std::uint32_t host_address, int port)
{
    const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
    if (fd < 0)
        return -1;
    int on = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&on), sizeof(on));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    address.sin_addr.s_addr = htonl(host_address);
    if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        ::listen(fd, 32) != 0)
    {
        ps5_close_socket(fd);
        return -1;
    }
    return fd;
}

void send_text(int fd, const std::string &text)
{
    std::size_t at = 0;
    while (at < text.size())
    {
        const int n = static_cast<int>(::send(fd, text.data() + at,
                                              static_cast<int>(text.size() - at), 0));
        if (n <= 0)
            break;
        at += static_cast<std::size_t>(n);
    }
}

std::string finish_read_tcp_line(int fd, const char *prefix, std::size_t prefix_len,
                                 int timeout_ms = 5000)
{
    std::string line;
    bool carriage = false;
    for (std::size_t i = 0; i < prefix_len; ++i)
    {
        const char c = prefix[i];
        if (c == '\n')
            return line;
        if (carriage || c == '\0')
            return {};
        if (c == '\r')
            carriage = true;
        else
            line.push_back(c);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (line.size() < 8192)
    {
        const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining_ms <= 0)
            return {};
        ps5_set_rcv_timeout_ms(fd, static_cast<int>(remaining_ms));
        char c = 0;
        if (::recv(fd, &c, 1, 0) != 1)
            return {};
        if (c == '\n')
            return line;
        if (carriage || c == '\0')
            return {};
        if (c == '\r')
            carriage = true;
        else
            line.push_back(c);
    }
    return {};
}

bool is_http_prefix(const char *buf, std::size_t len)
{
    if (len >= 4 && (std::memcmp(buf, "GET ", 4) == 0 || std::memcmp(buf, "PUT ", 4) == 0))
        return true;
    if (len >= 5 && (std::memcmp(buf, "POST ", 5) == 0 || std::memcmp(buf, "HEAD ", 5) == 0))
        return true;
    if (len >= 6 && std::memcmp(buf, "PATCH ", 6) == 0)
        return true;
    if (len >= 7 && std::memcmp(buf, "DELETE ", 7) == 0)
        return true;
    if (len >= 8 && std::memcmp(buf, "OPTIONS ", 8) == 0)
        return true;
    return false;
}

bool could_still_be_http(const char *buf, std::size_t len)
{
    const char *prefixes[] = {"GET ", "POST ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ", "PATCH "};
    for (const char *p : prefixes)
    {
        const std::size_t plen = std::strlen(p);
        if (len < plen && std::memcmp(buf, p, len) == 0)
            return true;
    }
    return false;
}

struct ClientTask
{
    State *state;
    WebUIBridge bridge;
    int fd;
    bool allow_http;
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
    const int fd = task->fd;
    ps5_enable_nosigpipe(fd);
    ps5_set_sock_timeout_ms(fd, 5000);

    if (task->allow_http)
    {
        // Peek/read initial bytes to multiplex HTTP vs raw TCP command protocol
        char init_buf[16] = {};
        std::size_t init_len = 0;
        bool routed_http = false;

        while (init_len < 8)
        {
            const int n = static_cast<int>(::recv(fd, init_buf + init_len,
                                                  static_cast<int>(8 - init_len), 0));
            if (n <= 0)
                break;
            init_len += static_cast<std::size_t>(n);
            if (is_http_prefix(init_buf, init_len))
            {
                routed_http = true;
                break;
            }
            if (std::memchr(init_buf, '\n', init_len) != nullptr ||
                !could_still_be_http(init_buf, init_len))
                break;
        }

        if (routed_http)
        {
            webui_handle_http_client(&task->bridge, fd, init_buf, init_len);
        }
        else if (init_len > 0)
        {
            const std::string line = finish_read_tcp_line(fd, init_buf, init_len);
            send_text(fd, line.empty() ? "error incomplete command\n"
                                       : task->state->run_command(line));
        }
    }
    else
    {
        const std::string line = finish_read_tcp_line(fd, nullptr, 0);
        send_text(fd, line.empty() ? "error incomplete command\n"
                                   : task->state->run_command(line));
    }

    ps5_close_socket(fd);
    delete task;
    --g_clients;
    return nullptr;
}

#if defined(MAPVERSE_PAYLOAD)
std::string ask_self_port(int port, const std::string &line, int timeout_ms)
{
    const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
    if (fd < 0)
        return {};
    ps5_enable_nosigpipe(fd);
    ps5_set_sock_timeout_ms(fd, timeout_ms);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    address.sin_addr.s_addr = htonl(0x7f000001);
    std::string reply;
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
    {
        send_text(fd, line + "\n");
        char c = 0;
        while (reply.size() < 65536 && ::recv(fd, &c, 1, 0) == 1)
            reply.push_back(c);
    }
    ps5_close_socket(fd);
    return reply;
}

enum class TakeOverStatus
{
    Ready,
    SameBuildActive,
    Blocked,
};

TakeOverStatus take_over(int target_port)
{
    const std::string pong = ask_self_port(target_port, "PING", 600);
    if (pong.empty())
        return TakeOverStatus::Ready;
    if (pong.find(build_id()) != std::string::npos)
    {
        chronic_logf("INFO", "chronicInjector-webui of this build is already running on port %d; leaving", target_port);
        return TakeOverStatus::SameBuildActive;
    }
    chronic_logf("INFO", "Replacing an older chronicInjector-webui on port %d: %s", target_port,
                 pong.substr(0, pong.find('\n')).c_str());
    const auto released = ask_self_port(target_port, "QUIT", 800);
    if (!released.starts_with("ok\n"))
    {
        chronic_logf("WARN", "Predecessor refused takeover; leaving it untouched");
        return TakeOverStatus::Blocked;
    }
    for (int i = 0; i < 40; ++i)
    {
        ps5_sleep_ms(100);
        if (ask_self_port(target_port, "PING", 250).empty())
            return TakeOverStatus::Ready;
    }
    return TakeOverStatus::Blocked;
}

// Fallback PID lookup for an unresponsive older chronicinjector.elf (e.g. wedged after Rest Mode).
// Uses the verified PS5 kinfo_proc ABI (ki_pid at offset 72, ki_comm at offset 447).
pid_t find_other_instance_pid(const char *proc_name)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    std::size_t buf_size = 0;
    if (::sysctl(mib, 4, nullptr, &buf_size, nullptr, 0) != 0 || buf_size == 0)
        return -1;
    std::vector<std::uint8_t> buf(buf_size);
    if (::sysctl(mib, 4, buf.data(), &buf_size, nullptr, 0) != 0)
        return -1;

    const pid_t self = ::getpid();
    std::size_t off = 0;
    while (off + sizeof(int) <= buf_size)
    {
        int structsize = 0;
        std::memcpy(&structsize, buf.data() + off, sizeof(structsize));
        if (structsize <= 0 || off + static_cast<std::size_t>(structsize) > buf_size)
            break;
        if (static_cast<std::size_t>(structsize) >= 447 + 20)
        {
            pid_t pid = 0;
            char comm[20] = {};
            std::memcpy(&pid, buf.data() + off + 72, sizeof(pid));
            std::memcpy(comm, buf.data() + off + 447, sizeof(comm));
            comm[sizeof(comm) - 1] = '\0';
            if (pid > 1 && pid != self && std::strcmp(comm, proc_name) == 0)
                return pid;
        }
        off += static_cast<std::size_t>(structsize);
    }
    return -1;
}

bool rebind_listeners(int port, int &main_listener, int &loopback_listener)
{
    if (main_listener >= 0)
    {
        ps5_close_socket(main_listener);
        main_listener = -1;
    }
    if (loopback_listener >= 0)
    {
        ps5_close_socket(loopback_listener);
        loopback_listener = -1;
    }
    for (int i = 0; i < 40 && !g_quit.load(); ++i)
    {
        main_listener = listen_on(INADDR_ANY, port);
        if (main_listener >= 0)
            break;
        ps5_sleep_ms(250);
    }
    if (main_listener < 0)
        return false;
    loopback_listener = listen_on(0x7f000001, kInjectorPort);
    char ip[64] = "127.0.0.1";
    ps5_detect_local_ip(ip, sizeof(ip));
    chronic_logf("INFO", "Listeners rebound after wake/error (WebUI: http://%s:%d)", ip, port);
    klog_printf("[chronicInjector-webui] Listeners rebound (http://%s:%d)\n", ip, port);
    return true;
}

void *shortcut_installer_worker(void *)
{
    (void)chronic_install_shortcut_if_needed();
    return nullptr;
}
#endif

} // namespace

int main()
{
    mock_net_init();
#if defined(SIGPIPE)
    std::signal(SIGPIPE, SIG_IGN);
#endif
#if defined(SIGALRM)
    std::signal(SIGALRM, SIG_IGN);
#endif
    std::signal(SIGTERM, handle_shutdown_signal);
    std::signal(SIGINT, handle_shutdown_signal);
#if defined(SIGHUP)
    std::signal(SIGHUP, handle_shutdown_signal);
#endif
#if defined(MAPVERSE_PAYLOAD) && defined(SIGCONT)
    std::signal(SIGCONT, handle_resume_signal);
#endif

    // 1. Set explicit PS5 kernel process name ("chronicinjector.elf")
    const int procname_rc = set_process_and_thread_name();

#if defined(MAPVERSE_PAYLOAD)
    klog_printf("[chronicInjector-webui] Booting v%s (build %s, pid %d)\n",
                kVersion, build_id().c_str(), static_cast<int>(::getpid()));

    // 2. Escape sandbox (if jailed) & elevate credentials BEFORE touching /data or sockets
    const pid_t self = ::getpid();
    const std::intptr_t root_vnode = kernel_get_root_vnode();
    if (root_vnode != 0)
    {
        (void)kernel_set_proc_rootdir(self, root_vnode);
        (void)kernel_set_proc_jaildir(self, 0);
    }
    (void)::chdir("/");

    const bool uid_ok = kernel_set_ucred_uid(self, 0) == 0 &&
                        kernel_set_ucred_ruid(self, 0) == 0 &&
                        kernel_set_ucred_svuid(self, 0) == 0;
    const std::uint8_t caps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const bool auth_ok = kernel_set_ucred_authid(self, 0x4800000000010003ull) == 0;
    const bool caps_ok = kernel_set_ucred_caps(self, caps) == 0;
#endif

    // 3. Ensure core directories exist and overwrite session.log on every startup
    ps5_mkdirs(CHRONIC_DATA_ROOT);
    ps5_mkdirs(CHRONIC_PROFILES_DIR);
    ps5_mkdirs(CHRONIC_UPLOADS_DIR);
    ps5_mkdirs(CHRONIC_PLUGINS_DIR);
    reset_session_log(true);
    chronic_logf("INFO", "Process name set to %s (rc=%d)", kProcessName, procname_rc);

    char fw_str[16] = "Mock";
#if defined(MAPVERSE_PAYLOAD)
    {
        const std::uint32_t fw = kernel_get_fw_version();
        const unsigned maj_bcd = (fw >> 24) & 0xFFu;
        const unsigned min_bcd = (fw >> 16) & 0xFFu;
        const unsigned maj = ((maj_bcd >> 4) & 0xFu) * 10u + (maj_bcd & 0xFu);
        const unsigned min = ((min_bcd >> 4) & 0xFu) * 10u + (min_bcd & 0xFu);
        if (maj > 0 || min > 0)
            std::snprintf(fw_str, sizeof(fw_str), "%u.%02u", maj, min);
        else
            std::snprintf(fw_str, sizeof(fw_str), "PS5");
        chronic_logf("INFO", "PS5 runtime pid=%d fw=%s uid=%d auth=%d caps=%d",
                     static_cast<int>(self), fw_str, uid_ok ? 1 : 0, auth_ok ? 1 : 0,
                     caps_ok ? 1 : 0);
    }
    if (!uid_ok || !auth_ok || !caps_ok)
    {
        klog_printf("[chronicInjector-webui] ERROR: credential prep failed (uid=%d auth=%d caps=%d)\n",
                    uid_ok ? 1 : 0, auth_ok ? 1 : 0, caps_ok ? 1 : 0);
        chronic_logf("ERROR", "Required SDK credential preparation failed (uid=%d auth=%d caps=%d)",
                     uid_ok ? 1 : 0, auth_ok ? 1 : 0, caps_ok ? 1 : 0);
        send_ps5_toast("ChronicInjector WebUI\nStartup Error \xE2\x80\xA2 Privilege elevation failed");
        close_session_log();
        return 1;
    }
#endif

    // 4. Load persisted settings & boot-time integrity scan of all /data/sprx-inject/profiles/*.ini
    load_persistent_settings();
    profile_scan_integrity_all();

    // 5. Determine primary multiplexed port (default 9189 bound to 0.0.0.0)
    int port = CHRONIC_DEFAULT_PORT;
#if !defined(MAPVERSE_PAYLOAD)
    if (const char *env_port = std::getenv("CHRONIC_PORT"))
    {
        const int parsed = std::atoi(env_port);
        if (parsed > 0 && parsed <= 65535)
            port = parsed;
    }
#endif

    char local_ip[64] = "127.0.0.1";
    ps5_detect_local_ip(local_ip, sizeof(local_ip));

#if defined(MAPVERSE_PAYLOAD)
    // Attempt clean takeover of an older build holding port 9189 or 9188
    const TakeOverStatus s_main = take_over(port);
    if (s_main != TakeOverStatus::Ready)
    {
        if (s_main == TakeOverStatus::SameBuildActive)
        {
            char already_toast[256];
            std::snprintf(already_toast, sizeof(already_toast),
                          "ChronicInjector WebUI\nWebUI Active \xE2\x80\xA2 http://%s:%d",
                          local_ip, port);
            send_ps5_toast(already_toast);
        }
        close_session_log();
        return 0;
    }
    const TakeOverStatus s_legacy = take_over(kInjectorPort);
    if (s_legacy != TakeOverStatus::Ready)
    {
        close_session_log();
        return 0;
    }
#endif

    int main_listener = listen_on(INADDR_ANY, port);
    for (int i = 0; i < 15 && main_listener < 0; ++i)
    {
        ps5_sleep_ms(100);
        main_listener = listen_on(INADDR_ANY, port);
    }
#if defined(MAPVERSE_PAYLOAD)
    // Fallback: if port is still busy after unresponsive TCP PING, recover a wedged prior instance by PID
    if (main_listener < 0)
    {
        const pid_t stale = find_other_instance_pid(kProcessName);
        if (stale > 1)
        {
            chronic_logf("WARN", "Port %d busy with unresponsive %s (pid %d); sending SIGTERM",
                         port, kProcessName, static_cast<int>(stale));
            klog_printf("[chronicInjector-webui] Recovering wedged pid %d via SIGTERM\n",
                        static_cast<int>(stale));
            (void)::kill(stale, SIGTERM);
            for (int i = 0; i < 15 && main_listener < 0; ++i)
            {
                ps5_sleep_ms(100);
                main_listener = listen_on(INADDR_ANY, port);
            }
            if (main_listener < 0)
            {
                chronic_logf("WARN", "Escalating wedged %s (pid %d) recovery to SIGKILL",
                             kProcessName, static_cast<int>(stale));
                (void)::kill(stale, SIGKILL);
                for (int i = 0; i < 30 && main_listener < 0; ++i)
                {
                    ps5_sleep_ms(100);
                    main_listener = listen_on(INADDR_ANY, port);
                }
            }
        }
    }
#endif
    if (main_listener < 0)
    {
#if defined(MAPVERSE_PAYLOAD)
        klog_printf("[chronicInjector-webui] ERROR: bind 0.0.0.0:%d failed (errno %d)\n",
                    port, errno);
#endif
        chronic_logf("ERROR", "Cannot bind multiplexed server on 0.0.0.0:%d (errno %d)",
                     port, errno);
        send_ps5_toast("ChronicInjector WebUI\nStartup Error \xE2\x80\xA2 Port 9189 busy");
        close_session_log();
        return 1;
    }

    // Optional legacy loopback listener on 127.0.0.1:9188 on PS5 hardware
    int loopback_listener = -1;
#if defined(MAPVERSE_PAYLOAD)
    loopback_listener = listen_on(0x7f000001, kInjectorPort);
#endif

    chronic_logf("INFO",
                 "chronicInjector-webui %s (build %s) listening on 0.0.0.0:%d (WebUI: http://%s:%d)",
                 kVersion, build_id().c_str(), port, local_ip, port);
#if defined(MAPVERSE_PAYLOAD)
    klog_printf("[chronicInjector-webui] Ready at http://%s:%d\n", local_ip, port);
#endif

    // 6. Boot Toast #1: announce WebUI URL on PS5 screen immediately once bound
    {
        char boot_toast[256];
        std::snprintf(boot_toast, sizeof(boot_toast),
                      "ChronicInjector WebUI\nWebUI Active \xE2\x80\xA2 http://%s:%d",
                      local_ip, port);
        send_ps5_toast(boot_toast);
    }

    // 7. Install or update PS5 Home Screen WebApp shortcut ("ChronicInjector", CHRN00001)
    //    On PS5, run asynchronously in a background thread with retry so WebUI/Auto-Watch
    //    never wait if ShadowMountPlus is concurrently using AppInstUtil right after boot.
#if defined(MAPVERSE_PAYLOAD)
    pthread_t shortcut_thread{};
    const bool shortcut_started = start_worker(&shortcut_thread, shortcut_installer_worker, nullptr, false);
    if (!shortcut_started)
        (void)chronic_install_shortcut_if_needed();
#else
    (void)chronic_install_shortcut_if_needed();
#endif

    State state;
    WebUIBridge bridge{};
    bridge.ctx = &state;
    bridge.listen_port = port;
    std::snprintf(bridge.fw_version, sizeof(bridge.fw_version), "%s", fw_str);
    std::snprintf(bridge.build_id, sizeof(bridge.build_id), "%s", build_id().c_str());
    bridge.get_running_game = bridge_get_running_game;
    bridge.is_watching = bridge_is_watching;
    bridge.set_watching = bridge_set_watching;
    bridge.is_in_foreground = bridge_is_in_foreground;
    bridge.get_skip_once_title = bridge_get_skip_once_title;
    bridge.list_loaded_modules = bridge_list_loaded_modules;
    bridge.is_plugin_queued = bridge_is_plugin_queued;
    bridge.pending_count = bridge_pending_count;
    bridge.inject_single = bridge_inject_single;
    bridge.inject_profile = bridge_inject_profile;
    bridge.eject_module = bridge_eject_module;
    bridge.kill_running_game = bridge_kill_running_game;
    bridge.launch_game = bridge_launch_game;
    bridge.restart_game = bridge_restart_game;
    bridge.safe_mode_game = bridge_safe_mode_game;
    bridge.get_toast_config = bridge_get_toast_config;
    bridge.set_toast_config = bridge_set_toast_config;
    bridge.get_settings = bridge_get_settings;
    bridge.set_settings = bridge_set_settings;
    bridge.clear_logs = bridge_clear_logs;
    bridge.terminate = bridge_terminate;

#if defined(MAPVERSE_PAYLOAD)
    {
        pthread_t sysinit{};
        (void)start_worker(&sysinit, [](void *) -> void * {
                (void)ps5_sysservice_api();
                return nullptr;
            }, nullptr, true);
    }
#endif
    // 8. Start Auto-Watch thread (always active on startup)
    pthread_t watcher{};
    if (!start_worker(&watcher, [](void *p) -> void * {
            static_cast<State *>(p)->watch_loop();
            return nullptr;
        }, &state, false))
    {
#if defined(MAPVERSE_PAYLOAD)
        if (shortcut_started)
            ::pthread_join(shortcut_thread, nullptr);
#endif
        ps5_close_socket(main_listener);
        if (loopback_listener >= 0)
            ps5_close_socket(loopback_listener);
        chronic_logf("ERROR", "Cannot start auto-watch worker thread");
        close_session_log();
        return 1;
    }

    // 9. Main accept loop (with Rest Mode SIGCONT & poll() socket-death auto-recovery on PS5)
    while (!g_quit.load())
    {
#if defined(MAPVERSE_PAYLOAD)
        if (g_resume_requested)
        {
            g_resume_requested = 0;
            chronic_logf("INFO", "Console resumed from Rest Mode (SIGCONT); refreshing sockets");
            if (!rebind_listeners(port, main_listener, loopback_listener))
            {
                ps5_sleep_ms(1000);
                continue;
            }
        }
#endif
        int ready_fds[2] = {-1, -1};
        bool ready_http[2] = {false, false};
        int ready_count = 0;

#if !defined(_WIN32)
        struct pollfd pfds[2] = {};
        nfds_t nfds = 0;
        if (main_listener >= 0)
        {
            pfds[nfds].fd = main_listener;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (loopback_listener >= 0)
        {
            pfds[nfds].fd = loopback_listener;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        const int pr = ::poll(pfds, nfds, 250);
        if (pr <= 0)
            continue;
        bool need_rebind = false;
        for (nfds_t k = 0; k < nfds; ++k)
        {
            if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL))
            {
                if (pfds[k].fd == main_listener)
                    need_rebind = true;
                continue;
            }
            if (pfds[k].revents & POLLIN)
            {
                ready_fds[ready_count] = pfds[k].fd;
                ready_http[ready_count] = (pfds[k].fd == main_listener);
                ++ready_count;
            }
        }
#if defined(MAPVERSE_PAYLOAD)
        if (need_rebind)
        {
            chronic_logf("WARN", "Main listener reported POLLERR/POLLHUP; rebinding port %d", port);
            (void)rebind_listeners(port, main_listener, loopback_listener);
            continue;
        }
#else
        (void)need_rebind;
#endif
#else
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 250000; // 250ms poll for responsive shutdown
        fd_set set;
        FD_ZERO(&set);
        FD_SET(main_listener, &set);
        int top = main_listener;
        if (loopback_listener >= 0)
        {
            FD_SET(loopback_listener, &set);
            if (loopback_listener > top)
                top = loopback_listener;
        }
        if (::select(top + 1, &set, nullptr, nullptr, &tv) <= 0)
            continue;
        if (FD_ISSET(main_listener, &set))
        {
            ready_fds[ready_count] = main_listener;
            ready_http[ready_count] = true;
            ++ready_count;
        }
        if (loopback_listener >= 0 && FD_ISSET(loopback_listener, &set))
        {
            ready_fds[ready_count] = loopback_listener;
            ready_http[ready_count] = false;
            ++ready_count;
        }
#endif

        for (int i = 0; i < ready_count; ++i)
        {
            const int client = static_cast<int>(::accept(ready_fds[i], nullptr, nullptr));
            if (client < 0)
                continue;
            if (g_clients.load() >= 48)
            {
                send_text(client, "error injector client limit reached\n");
                ps5_close_socket(client);
                continue;
            }
            auto *task = new ClientTask{&state, bridge, client, ready_http[i]};
            ++g_clients;
            pthread_t worker{};
            if (!start_worker(&worker, serve_client, task, true))
            {
                --g_clients;
                delete task;
                send_text(client, "error cannot start client worker\n");
                ps5_close_socket(client);
            }
        }
    }

    state.set_quit();
    ::pthread_join(watcher, nullptr);
#if defined(MAPVERSE_PAYLOAD)
    if (shortcut_started)
        ::pthread_join(shortcut_thread, nullptr);
#endif
    while (g_clients.load() != 0)
        ps5_sleep_ms(10);
    if (main_listener >= 0)
        ps5_close_socket(main_listener);
    if (loopback_listener >= 0)
        ps5_close_socket(loopback_listener);
    chronic_logf("INFO", "chronicInjector-webui stopped cleanly");
    close_session_log();
    return 0;
}
