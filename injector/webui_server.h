// chronicInjector-webui - Embedded HTTP Server & Web UI API Handler
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CHRONIC_WEBUI_SERVER_H
#define CHRONIC_WEBUI_SERVER_H

#include "injector/profiles.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct WebUILoadedModule {
    uint32_t handle;
    char path[PROFILE_MAX_PATH];
} WebUILoadedModule;

typedef struct WebUISettings {
    int boot_delay_sec;
    int min_boot_delay_sec;
    int toast_visible_ms;
    int toast_gap_ms;
    bool toasts_enabled;
    bool wait_for_foreground;
    bool stop_on_error;
    bool watching;
} WebUISettings;

typedef struct WebUIBridge {
    void *ctx;
    int listen_port;
    char fw_version[16];
    char build_id[64];

    int  (*get_running_game)(void *ctx, char *title_out, size_t title_cap);
    bool (*is_watching)(void *ctx);
    void (*set_watching)(void *ctx, bool enabled);
    bool (*is_in_foreground)(void *ctx);
    void (*get_skip_once_title)(void *ctx, char *out, size_t cap);
    int  (*list_loaded_modules)(void *ctx, int pid, WebUILoadedModule *out, int max_out);
    bool (*is_plugin_queued)(void *ctx, const char *title_id, const char *path);
    int  (*pending_count)(void *ctx);

    bool (*inject_single)(void *ctx, const char *title_id, const char *path,
                          bool wait_for_foreground, uint32_t *handle_out,
                          bool *queued_out, char *err_out, size_t err_cap);
    bool (*inject_profile)(void *ctx, const char *title_id, bool dry,
                           char *reply_out, size_t reply_cap);
    bool (*eject_module)(void *ctx, const char *title_id, uint32_t handle,
                         char *err_out, size_t err_cap);
    bool (*kill_running_game)(void *ctx, char *err_out, size_t err_cap);
    bool (*launch_game)(void *ctx, const char *title_id, char *err_out, size_t err_cap);
    bool (*restart_game)(void *ctx, const char *title_id, char *err_out, size_t err_cap);
    bool (*safe_mode_game)(void *ctx, const char *title_id, char *err_out, size_t err_cap);

    void (*get_toast_config)(void *ctx, int *visible_ms, int *gap_ms);
    void (*set_toast_config)(void *ctx, int visible_ms, int gap_ms);
    void (*get_settings)(void *ctx, WebUISettings *out);
    void (*set_settings)(void *ctx, const WebUISettings *in, WebUISettings *out);

    bool (*clear_logs)(void *ctx);
    void (*terminate)(void *ctx);
} WebUIBridge;

// Handle a single HTTP client connection after protocol multiplexing detected
// an HTTP prefix (initial_buf / initial_len are the already-read bytes).
void webui_handle_http_client(const WebUIBridge *bridge, int fd,
                              const char *initial_buf, size_t initial_len);

// Resolve human-readable titleName from /user/appmeta/<TITLE_ID>/param.json (PS5)
// or param.sfo (PS4). Falls back to title_id if metadata cannot be read.
bool webui_resolve_game_title(const char *title_id, char *name_out, size_t name_cap);

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_WEBUI_SERVER_H
