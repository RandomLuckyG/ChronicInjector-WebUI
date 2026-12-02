// chronicInjector-webui - Cross-platform PS5 / Host Platform Abstraction
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bridges real PS5 (FreeBSD/Orbis via ps5-payload-sdk), Linux/WSL host builds,
// and MOCK_PS5 test builds cleanly with zero duplicate platform code.

#ifndef CHRONIC_PS5_PLATFORM_H
#define CHRONIC_PS5_PLATFORM_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(MOCK_PS5)
#include "tests/mock_ps5.h"
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#if defined(__FreeBSD__) || defined(MAPVERSE_PAYLOAD)
#if __has_include(<pthread_np.h>)
#include <pthread_np.h>
#endif
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Logical PS5 base directories
#define CHRONIC_DATA_ROOT      "/data/sprx-inject"
#define CHRONIC_PROFILES_DIR   "/data/sprx-inject/profiles"
#define CHRONIC_UPLOADS_DIR    "/data/sprx-inject/uploads"
#define CHRONIC_PLUGINS_DIR    "/data/sprx-inject/plugins"
#define CHRONIC_SESSION_LOG    "/data/sprx-inject/session.log"
#define CHRONIC_APPMETA_DIR    "/user/appmeta"
#define CHRONIC_APP_DB_PATH    "/system_data/priv/mms/app.db"
#define CHRONIC_DEFAULT_PORT   9189

static inline int ps5_map_path(const char *ps5_path, char *out, size_t out_size) {
#if defined(MOCK_PS5)
    return mock_ps5_map_path(ps5_path, out, out_size);
#else
    if (!ps5_path || !out || out_size == 0)
        return -1;
    size_t len = strlen(ps5_path);
    if (len >= out_size)
        return -1;
    memcpy(out, ps5_path, len + 1);
    return 0;
#endif
}

static inline int ps5_access(const char *ps5_path, int mode) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return -1;
    return access(host, mode);
}

static inline int ps5_stat(const char *ps5_path, struct stat *st) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return -1;
    return stat(host, st);
}

static inline FILE *ps5_fopen(const char *ps5_path, const char *mode) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return NULL;
    return fopen(host, mode);
}

static inline DIR *ps5_opendir(const char *ps5_path) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return NULL;
    return opendir(host);
}

static inline int ps5_unlink(const char *ps5_path) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return -1;
    return unlink(host);
}

static inline int ps5_rename(const char *old_ps5, const char *new_ps5) {
    char h_old[1024], h_new[1024];
    if (ps5_map_path(old_ps5, h_old, sizeof(h_old)) != 0 ||
        ps5_map_path(new_ps5, h_new, sizeof(h_new)) != 0)
        return -1;
#if defined(MOCK_PS5)
    return ps5_rename_replace(h_old, h_new);
#else
    return rename(h_old, h_new);
#endif
}

static inline int ps5_mkdirs(const char *ps5_path) {
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return -1;
#if defined(MOCK_PS5)
    return mock_ps5_mkdirs_host(host);
#else
    char tmp[1024];
    size_t len = strlen(host);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, host, len + 1);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
        return -1;
    return 0;
#endif
}

static inline int ps5_write_file_atomic(const char *ps5_path, const void *data, size_t len) {
    char host[1024];
    char tmp_host[1088];
    if (ps5_map_path(ps5_path, host, sizeof(host)) != 0)
        return -1;
    static unsigned long seq = 0;
    unsigned long id = __sync_add_and_fetch(&seq, 1);
    snprintf(tmp_host, sizeof(tmp_host), "%s.tmp.%lu", host, id);
    FILE *fp = fopen(tmp_host, "wb");
    if (!fp)
        return -1;
    bool ok = (len == 0) || (fwrite(data, 1, len, fp) == len);
    if (ok && fflush(fp) != 0)
        ok = false;
#if defined(MOCK_PS5)
    if (ok && ps5_fsync_file(fp) != 0)
        ok = false;
#else
    if (ok && fsync(fileno(fp)) != 0 && errno != EINVAL && errno != EOPNOTSUPP)
        ok = false;
#endif
    if (fclose(fp) != 0)
        ok = false;
    if (!ok) {
        unlink(tmp_host);
        return -1;
    }
#if defined(MOCK_PS5)
    if (ps5_rename_replace(tmp_host, host) != 0) {
        unlink(tmp_host);
        return -1;
    }
#else
    if (rename(tmp_host, host) != 0) {
        unlink(tmp_host);
        return -1;
    }
#endif
    return 0;
}

static inline void ps5_chmod_exec(const char *ps5_path) {
#if !defined(_WIN32)
    char host[1024];
    if (ps5_map_path(ps5_path, host, sizeof(host)) == 0)
        (void)chmod(host, 0755);
#else
    (void)ps5_path;
#endif
}

#if !defined(MOCK_PS5)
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
static inline void ps5_enable_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int on = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#else
    (void)fd;
#endif
}
static inline void ps5_sleep_ms(int ms) {
    if (ms > 0) usleep((useconds_t)ms * 1000u);
}
#else
static inline void ps5_enable_nosigpipe(int fd) { (void)fd; }
#endif

// Local LAN IP detection via getifaddrs (returns "127.0.0.1" if no LAN IP found).
static inline void ps5_detect_local_ip(char *out, size_t out_size) {
    if (!out || out_size == 0)
        return;
#if defined(MOCK_PS5)
    mock_ps5_get_local_ip(out, out_size);
#else
    snprintf(out, out_size, "127.0.0.1");
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr)
        return;
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t addr = ntohl(sin->sin_addr.s_addr);
        // Skip 0.0.0.0, 127.x.x.x (loopback), 169.254.x.x (link-local)
        if (addr == 0 || (addr >> 24) == 127 || (addr >> 16) == 0xA9FE)
            continue;
        char ipbuf[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) {
            snprintf(out, out_size, "%s", ipbuf);
            break;
        }
    }
    freeifaddrs(ifaddr);
#endif
}

// Session logging hook implemented in main.cpp (available to C modules).
void chronic_logf(const char *level, const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_PS5_PLATFORM_H
