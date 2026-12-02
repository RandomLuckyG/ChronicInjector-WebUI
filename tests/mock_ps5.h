// chronicInjector-webui - Host/PC Mock PS5 Syscalls & Virtual Filesystem Header
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Provides mock implementations of PS5/FreeBSD syscalls, system services,
// process/module tracking, and virtual path remapping (/user/appmeta/,
// /data/sprx-inject/, /mnt/usb0..7/, /mnt/ext0/) so the production C/C++
// server, profile engine, and protocol handlers can be compiled and tested
// natively on PC (Linux, WSL, or Windows MinGW/UCRT64) end-to-end.

#ifndef CHRONIC_MOCK_PS5_H
#define CHRONIC_MOCK_PS5_H

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <direct.h>
#include <io.h>
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <pthread.h>
#include <dirent.h>
#include <unistd.h>
#ifndef F_OK
#define F_OK 0
#endif
#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif
typedef int socklen_t;
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// PS5 Launch & Notification structures (matching Orbis/Prospero ABI)
// ---------------------------------------------------------------------------
typedef struct MockLncAppParam {
    uint32_t size;
    int32_t  user_id;
    int32_t  app_opt;
    int32_t  crash_report;
    uint64_t check_flag;
} MockLncAppParam;

// ---------------------------------------------------------------------------
// Mock runtime state root directory
// ---------------------------------------------------------------------------
static inline const char *mock_ps5_root(void) {
    const char *env = getenv("CHRONIC_MOCK_ROOT");
    if (env != NULL && env[0] != '\0')
        return env;
    env = getenv("SPRXINJ_MOCK_ROOT");
    if (env != NULL && env[0] != '\0')
        return env;
    return "./mock_ps5_fs";
}

// Map a PS5 absolute virtual path (/user/..., /data/..., /mnt/...) to host FS.
static inline int mock_ps5_map_path(const char *ps5_path, char *out, size_t out_size) {
    if (!ps5_path || !out || out_size == 0)
        return -1;
    const char *root = mock_ps5_root();
    size_t rlen = strlen(root);
    while (rlen > 1 && (root[rlen - 1] == '/' || root[rlen - 1] == '\\'))
        --rlen;

    if (ps5_path[0] == '/') {
        // Avoid double-prefixing if already prefixed with root.
        if (strncmp(ps5_path, root, rlen) == 0 &&
            (ps5_path[rlen] == '/' || ps5_path[rlen] == '\\' || ps5_path[rlen] == '\0')) {
            if (strlen(ps5_path) >= out_size)
                return -1;
            strcpy(out, ps5_path);
            return 0;
        }
        int n = snprintf(out, out_size, "%.*s%s", (int)rlen, root, ps5_path);
        return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
    }
    int n = snprintf(out, out_size, "%.*s/%s", (int)rlen, root, ps5_path);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
}

static inline int mock_ps5_mkdir_one(const char *host_path) {
#if defined(_WIN32)
    return _mkdir(host_path);
#else
    return mkdir(host_path, 0777);
#endif
}

static inline int mock_ps5_mkdirs_host(const char *host_path) {
    char tmp[1024];
    size_t len = strlen(host_path);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, host_path, len + 1);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
#if defined(_WIN32)
            if (i == 2 && tmp[1] == ':')
                continue;
#endif
            char saved = tmp[i];
            tmp[i] = '\0';
            if (mock_ps5_mkdir_one(tmp) != 0 && errno != EEXIST) {
                // Keep going if parent is drive root or already exists
            }
            tmp[i] = saved;
        }
    }
    if (mock_ps5_mkdir_one(tmp) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static inline void mock_ps5_record_event(const char *kind, const char *detail) {
    char path[1024];
    const char *root = mock_ps5_root();
    mock_ps5_mkdirs_host(root);
    snprintf(path, sizeof(path), "%s/mock_events.log", root);
    FILE *fp = fopen(path, "a");
    if (!fp)
        return;
    // Escape newlines for single-line event assertions
    fprintf(fp, "%s|", kind);
    if (detail) {
        for (const char *p = detail; *p; ++p) {
            if (*p == '\n')
                fputs("\\n", fp);
            else if (*p == '\r')
                continue;
            else
                fputc(*p, fp);
        }
    }
    fputc('\n', fp);
    fflush(fp);
    fclose(fp);
}

// ---------------------------------------------------------------------------
// Mock process / thread naming
// ---------------------------------------------------------------------------
static inline void mock_setproctitle(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt ? fmt : "", ap);
    va_end(ap);
    mock_ps5_record_event("SETPROCTITLE", buf);
}

static inline int mock_pthread_setname_np(pthread_t thread, const char *name) {
    (void)thread;
    mock_ps5_record_event("PTHREAD_SETNAME", name ? name : "");
    return 0;
}

#ifdef setproctitle
#undef setproctitle
#endif
#define setproctitle mock_setproctitle

#ifdef pthread_setname_np
#undef pthread_setname_np
#endif
#define pthread_setname_np mock_pthread_setname_np

// ---------------------------------------------------------------------------
// Mock PS5 toast notification API: sceSysUtilSendSystemNotificationWithText
// ---------------------------------------------------------------------------
static inline int sceSysUtilSendSystemNotificationWithText(int messageType, const char *message) {
    char buf[1200];
    snprintf(buf, sizeof(buf), "type=%d|%s", messageType, message ? message : "");
    mock_ps5_record_event("TOAST", buf);
    return 0;
}

// ---------------------------------------------------------------------------
// Mock PS5 process/module state synchronized via <MOCK_ROOT>/mock_state.ini
// ---------------------------------------------------------------------------
typedef struct MockLoadedModule {
    uint32_t handle;
    char path[512];
} MockLoadedModule;

typedef struct MockRuntimeState {
    pthread_mutex_t lock;
    bool initialized;
    char running_title[32];
    int running_pid;
    int next_pid;
    uint32_t next_handle;
    MockLoadedModule modules[64];
    int module_count;
    bool in_foreground;
} MockRuntimeState;

extern MockRuntimeState g_mock_ps5_state;

static inline MockRuntimeState *mock_state_singleton(void) {
    return &g_mock_ps5_state;
}

static inline void mock_state_sync_from_file_locked(MockRuntimeState *st) {
    char state_path[1024];
    snprintf(state_path, sizeof(state_path), "%s/mock_state.ini", mock_ps5_root());
    FILE *fp = fopen(state_path, "rb");
    if (!fp) {
        if (!st->initialized) {
            st->running_title[0] = '\0';
            st->running_pid = -1;
            st->module_count = 0;
            st->in_foreground = true;
            st->initialized = true;
        }
        return;
    }
    char file_title[32] = "";
    int file_pid = -1;
    int file_fg = 1;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (strncmp(line, "running_title=", 14) == 0) {
            snprintf(file_title, sizeof(file_title), "%.*s",
                     (int)(sizeof(file_title) - 1), line + 14);
        } else if (strncmp(line, "running_pid=", 12) == 0) {
            file_pid = atoi(line + 12);
        } else if (strncmp(line, "foreground=", 11) == 0) {
            file_fg = atoi(line + 11);
        }
    }
    fclose(fp);

    st->in_foreground = (file_fg != 0);
    // If PID or title changed externally, reset loaded modules (new process).
    if (file_pid != st->running_pid || strcmp(file_title, st->running_title) != 0) {
        snprintf(st->running_title, sizeof(st->running_title), "%.*s",
                 (int)(sizeof(st->running_title) - 1), file_title);
        st->running_pid = file_pid;
        st->module_count = 0;
    }
    st->initialized = true;
}

static inline void mock_state_write_file_locked(const MockRuntimeState *st) {
    char state_path[1024];
    const char *root = mock_ps5_root();
    mock_ps5_mkdirs_host(root);
    snprintf(state_path, sizeof(state_path), "%s/mock_state.ini", root);
    FILE *fp = fopen(state_path, "wb");
    if (!fp)
        return;
    fprintf(fp, "running_title=%s\nrunning_pid=%d\nforeground=%d\n",
            st->running_title, st->running_pid, st->in_foreground ? 1 : 0);
    fflush(fp);
    fclose(fp);
}

static inline bool mock_ps5_is_in_foreground(void) {
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    bool fg = st->in_foreground;
    pthread_mutex_unlock(&st->lock);
    return fg;
}

static inline int mock_ps5_running_game(char *title_out, size_t title_cap) {
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    if (title_out && title_cap > 0) {
        snprintf(title_out, title_cap, "%.*s", (int)(title_cap - 1), st->running_title);
    }
    int pid = st->running_pid;
    pthread_mutex_unlock(&st->lock);
    return pid;
}

static inline int mock_ps5_pid_of_title(const char *title) {
    if (!title || !title[0])
        return -1;
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    int pid = (st->running_pid > 1 && strcmp(st->running_title, title) == 0) ? st->running_pid : -1;
    pthread_mutex_unlock(&st->lock);
    return pid;
}

static inline bool mock_ps5_kill_game(int pid, char *err_buf, size_t err_cap) {
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    if (pid <= 1 || st->running_pid != pid) {
        pthread_mutex_unlock(&st->lock);
        if (err_buf && err_cap > 0)
            snprintf(err_buf, err_cap, "no matching process");
        return false;
    }
    char detail[128];
    snprintf(detail, sizeof(detail), "%s pid=%d", st->running_title, pid);
    st->running_title[0] = '\0';
    st->running_pid = -1;
    st->module_count = 0;
    mock_state_write_file_locked(st);
    pthread_mutex_unlock(&st->lock);
    mock_ps5_record_event("KILLGAME", detail);
    return true;
}

static inline int sceSystemServiceLaunchApp(const char *title_id, const char *argv[],
                                            MockLncAppParam *param) {
    (void)argv;
    (void)param;
    if (!title_id || !title_id[0])
        return -1;
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    if (st->next_pid < 5000)
        st->next_pid = 5000;
    if (st->running_pid >= st->next_pid)
        st->next_pid = st->running_pid + 1;
    int launched_pid = st->next_pid++;
    snprintf(st->running_title, sizeof(st->running_title), "%.*s",
             (int)(sizeof(st->running_title) - 1), title_id);
    st->running_pid = launched_pid;
    st->module_count = 0;
    mock_state_write_file_locked(st);
    pthread_mutex_unlock(&st->lock);

    char detail[128];
    snprintf(detail, sizeof(detail), "%s pid=%d", title_id, launched_pid);
    mock_ps5_record_event("LAUNCH_APP", detail);
    return 0;
}

static inline uint32_t mock_ps5_loaded_handle(int pid, const char *path) {
    if (pid <= 1 || !path || !path[0])
        return 0;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    uint32_t handle = 0;
    if (st->running_pid == pid) {
        for (int i = 0; i < st->module_count; ++i) {
            const char *mbase = strrchr(st->modules[i].path, '/');
            mbase = mbase ? mbase + 1 : st->modules[i].path;
            if (strcmp(st->modules[i].path, path) == 0 || strcmp(mbase, base) == 0) {
                handle = st->modules[i].handle;
                break;
            }
        }
    }
    pthread_mutex_unlock(&st->lock);
    return handle;
}

static inline int mock_ps5_list_loaded(int pid, MockLoadedModule *out, int max_out) {
    if (pid <= 1 || !out || max_out <= 0)
        return 0;
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    int count = 0;
    if (st->running_pid == pid) {
        for (int i = 0; i < st->module_count && count < max_out; ++i)
            out[count++] = st->modules[i];
    }
    pthread_mutex_unlock(&st->lock);
    return count;
}

static inline bool mock_ps5_inject_sprx(int pid, const char *sprx_path, bool dry_run,
                                        const char *expected_title, uint32_t *handle_out,
                                        char *err_buf, size_t err_cap) {
    if (!sprx_path || !sprx_path[0]) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "empty path");
        return false;
    }
    char host_path[1024];
    if (mock_ps5_map_path(sprx_path, host_path, sizeof(host_path)) != 0 ||
        access(host_path, F_OK) != 0) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "file not found: %s", sprx_path);
        return false;
    }
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    if (pid <= 1 || st->running_pid != pid ||
        (expected_title && expected_title[0] && strcmp(st->running_title, expected_title) != 0)) {
        pthread_mutex_unlock(&st->lock);
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "the exact game process is not running");
        return false;
    }
    if (dry_run) {
        pthread_mutex_unlock(&st->lock);
        if (handle_out) *handle_out = 0;
        mock_ps5_record_event("INJECT_DRY", sprx_path);
        return true;
    }
    // Return existing handle if already loaded
    const char *base = strrchr(sprx_path, '/');
    base = base ? base + 1 : sprx_path;
    if (strcmp(base, "force_fail.sprx") == 0) {
        pthread_mutex_unlock(&st->lock);
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "simulated sceKernelLoadStartModule failure");
        return false;
    }
    for (int i = 0; i < st->module_count; ++i) {
        const char *mbase = strrchr(st->modules[i].path, '/');
        mbase = mbase ? mbase + 1 : st->modules[i].path;
        if (strcmp(st->modules[i].path, sprx_path) == 0 || strcmp(mbase, base) == 0) {
            if (handle_out) *handle_out = st->modules[i].handle;
            pthread_mutex_unlock(&st->lock);
            return true;
        }
    }
    if (st->module_count >= 64) {
        pthread_mutex_unlock(&st->lock);
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "mock module table full");
        return false;
    }
    uint32_t h = ++st->next_handle;
    st->modules[st->module_count].handle = h;
    strncpy(st->modules[st->module_count].path, sprx_path, sizeof(st->modules[0].path) - 1);
    st->modules[st->module_count].path[sizeof(st->modules[0].path) - 1] = '\0';
    st->module_count++;
    pthread_mutex_unlock(&st->lock);

    if (handle_out) *handle_out = h;
    char detail[640];
    snprintf(detail, sizeof(detail), "%s pid=%d handle=%u path=%s",
             expected_title ? expected_title : "", pid, h, sprx_path);
    mock_ps5_record_event("INJECT", detail);
    return true;
}

static inline bool mock_ps5_eject_module(int pid, uint32_t handle, char *err_buf, size_t err_cap) {
    MockRuntimeState *st = mock_state_singleton();
    pthread_mutex_lock(&st->lock);
    mock_state_sync_from_file_locked(st);
    if (pid <= 1 || st->running_pid != pid) {
        pthread_mutex_unlock(&st->lock);
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "game not running");
        return false;
    }
    for (int i = 0; i < st->module_count; ++i) {
        if (st->modules[i].handle == handle) {
            char detail[640];
            snprintf(detail, sizeof(detail), "pid=%d handle=%u path=%s", pid, handle, st->modules[i].path);
            for (int j = i; j + 1 < st->module_count; ++j)
                st->modules[j] = st->modules[j + 1];
            st->module_count--;
            pthread_mutex_unlock(&st->lock);
            mock_ps5_record_event("EJECT", detail);
            return true;
        }
    }
    pthread_mutex_unlock(&st->lock);
    if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "module handle %u not loaded", handle);
    return false;
}

static inline void mock_ps5_get_local_ip(char *out, size_t out_size) {
    const char *env = getenv("CHRONIC_MOCK_IP");
    snprintf(out, out_size, "%s", (env && env[0]) ? env : "127.0.0.1");
}

static inline int mock_ps5_install_shortcut(const char *title_id, const char *parent_dir) {
    char detail[256];
    snprintf(detail, sizeof(detail), "%s|%s",
             title_id ? title_id : "", parent_dir ? parent_dir : "");
    mock_ps5_record_event("APP_INSTALL", detail);
    return 0;
}

// ---------------------------------------------------------------------------
// Portable socket & filesystem helpers for Windows/POSIX mock host builds
// ---------------------------------------------------------------------------
#if defined(_WIN32)
static inline void mock_net_init(void) {
    static bool done = false;
    if (!done) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        done = true;
    }
}
static inline int ps5_close_socket(int fd) { return closesocket((SOCKET)fd); }
static inline int ps5_set_sock_timeout_ms(int fd, int ms) {
    DWORD tv = (DWORD)(ms > 0 ? ms : 1);
    int r1 = setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int r2 = setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    return (r1 == 0 && r2 == 0) ? 0 : -1;
}
static inline int ps5_set_rcv_timeout_ms(int fd, int ms) {
    DWORD tv = (DWORD)(ms > 0 ? ms : 1);
    return setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
}
static inline void ps5_sleep_ms(int ms) { Sleep((DWORD)(ms > 0 ? ms : 0)); }
static inline int ps5_fsync_file(FILE *fp) { return _commit(_fileno(fp)); }
static inline int ps5_rename_replace(const char *old_host, const char *new_host) {
    return MoveFileExA(old_host, new_host, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
}
#else
static inline void mock_net_init(void) {}
static inline int ps5_close_socket(int fd) { return close(fd); }
static inline int ps5_set_sock_timeout_ms(int fd, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    int r1 = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int r2 = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return (r1 == 0 && r2 == 0) ? 0 : -1;
}
static inline int ps5_set_rcv_timeout_ms(int fd, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}
static inline void ps5_sleep_ms(int ms) {
    if (ms > 0) usleep((useconds_t)ms * 1000u);
}
static inline int ps5_fsync_file(FILE *fp) { return fsync(fileno(fp)); }
static inline int ps5_rename_replace(const char *old_host, const char *new_host) {
    return rename(old_host, new_host);
}
#endif

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_MOCK_PS5_H
