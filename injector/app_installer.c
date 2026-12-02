// chronicInjector-webui - PS5 Home Screen WebApp Shortcut Installer
// Based on the PS5 AppInstUtil installer pattern from John Tornblom (ps5-payload-sdk)
// and itsPLK (ps5-payload-manager).
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/app_installer.h"
#include "injector/ps5_platform.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(MAPVERSE_PAYLOAD)
#include <dlfcn.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>
#endif

// Embed assets/param.json and assets/icon0.png directly into read-only data so
// replacing assets/icon0.png and rebuilding automatically updates the PS5 icon.
#if defined(_WIN32)
#define CHRONIC_RODATA_BEGIN ".section .rdata,\"dr\"\n"
#define CHRONIC_RODATA_END   ".text\n"
#elif defined(__APPLE__)
#define CHRONIC_RODATA_BEGIN ".const_data\n"
#define CHRONIC_RODATA_END   ".text\n"
#else
#define CHRONIC_RODATA_BEGIN ".section .rodata\n"
#define CHRONIC_RODATA_END   ".previous\n"
#endif

#define CHRONIC_INCASSET(name, file)                                           \
    __asm__(CHRONIC_RODATA_BEGIN                                               \
            ".global " #name "\n"                                              \
            ".global " #name "_end\n"                                          \
            ".global " #name "_size\n"                                         \
            ".align 16\n"                                                      \
            #name ":\n"                                                        \
            ".incbin \"" file "\"\n"                                           \
            #name "_end:\n"                                                    \
            #name "_size:\n"                                                   \
            ".quad " #name "_end - " #name "\n"                                \
            CHRONIC_RODATA_END);                                               \
    extern const uint8_t name[];                                               \
    extern const size_t name##_size

CHRONIC_INCASSET(chronic_shortcut_param_json, "assets/param.json");
CHRONIC_INCASSET(chronic_shortcut_icon0_png, "assets/icon0.png");

const uint8_t *chronic_logo_png_data(size_t *size_out) {
    if (size_out)
        *size_out = chronic_shortcut_icon0_png_size;
    return chronic_shortcut_icon0_png;
}

static int file_needs_update(const char *ps5_path, const uint8_t *expected_data,
                             size_t expected_size) {
    struct stat st;
    if (ps5_stat(ps5_path, &st) != 0)
        return 1;
    if (st.st_size < 0 || (size_t)st.st_size != expected_size)
        return 1;

    FILE *fp = ps5_fopen(ps5_path, "rb");
    if (!fp)
        return 1;

    uint8_t *buf = (uint8_t *)malloc(expected_size);
    if (!buf) {
        fclose(fp);
        return 1;
    }

    size_t got = fread(buf, 1, expected_size, fp);
    fclose(fp);
    int mismatch = (got != expected_size) || (memcmp(buf, expected_data, expected_size) != 0);
    free(buf);
    return mismatch ? 1 : 0;
}

#if defined(MAPVERSE_PAYLOAD)
typedef int (*UserServiceInitFn)(void *);
typedef int (*AppInstInitFn)(void);
typedef int (*AppInstTermFn)(void);
typedef int (*AppInstInstallAllFn)(void *);
typedef int (*AppInstInstallTitleDirFn)(const char *, const char *, void *);

typedef struct {
    void *user_handle;
    void *ipmi_handle;
    void *appinst_handle;
    UserServiceInitFn user_init_fn;
    AppInstInitFn init_fn;
    AppInstTermFn term_fn;
    AppInstInstallAllFn install_all_fn;
} AppInstApi;

static AppInstApi g_appinst_api = {NULL, NULL, NULL, NULL, NULL, NULL, NULL};
static int g_appinst_resolved = 0;

static unsigned int ps5_fw_major_version(void) {
    uint32_t fw = kernel_get_fw_version();
    uint32_t major_bcd = (fw >> 24) & 0xFFu;
    return ((major_bcd >> 4) & 0xFu) * 10u + (major_bcd & 0xFu);
}

// Dynamically load libSceIpmi.sprx strictly before libSceAppInstUtil.sprx
// (see ps5-payload-dev/sdk#26: Sony's rtld fails if AppInstUtil loads without Ipmi).
// Using dlopen/dlsym keeps DT_NEEDED clean so startup never fails across loaders or FWs.
static int ensure_appinst_api(void) {
    if (g_appinst_resolved)
        return (g_appinst_api.init_fn && g_appinst_api.term_fn && g_appinst_api.install_all_fn) ? 0 : -1;
    g_appinst_resolved = 1;

    // Best-effort UserService init (matches ShadowMount+ and Payload Manager startup).
    g_appinst_api.user_handle = dlopen("libSceUserService.sprx", RTLD_LAZY | RTLD_GLOBAL);
    if (g_appinst_api.user_handle) {
        g_appinst_api.user_init_fn =
            (UserServiceInitFn)(uintptr_t)dlsym(g_appinst_api.user_handle, "sceUserServiceInitialize");
        if (g_appinst_api.user_init_fn) {
            int prio = 256;
            (void)g_appinst_api.user_init_fn(&prio);
        }
    }

    g_appinst_api.ipmi_handle = dlopen("libSceIpmi.sprx", RTLD_LAZY | RTLD_GLOBAL);
    if (!g_appinst_api.ipmi_handle) {
        chronic_logf("WARN", "dlopen(libSceIpmi.sprx) failed; skipping Home Screen shortcut");
        klog_puts("[chronicInjector] dlopen(libSceIpmi.sprx) failed");
        return -1;
    }

    g_appinst_api.appinst_handle = dlopen("libSceAppInstUtil.sprx", RTLD_LAZY | RTLD_GLOBAL);
    if (!g_appinst_api.appinst_handle) {
        chronic_logf("WARN", "dlopen(libSceAppInstUtil.sprx) failed; skipping Home Screen shortcut");
        klog_puts("[chronicInjector] dlopen(libSceAppInstUtil.sprx) failed");
        return -1;
    }

    g_appinst_api.init_fn =
        (AppInstInitFn)(uintptr_t)dlsym(g_appinst_api.appinst_handle, "sceAppInstUtilInitialize");
    g_appinst_api.term_fn =
        (AppInstTermFn)(uintptr_t)dlsym(g_appinst_api.appinst_handle, "sceAppInstUtilTerminate");
    g_appinst_api.install_all_fn =
        (AppInstInstallAllFn)(uintptr_t)dlsym(g_appinst_api.appinst_handle, "sceAppInstUtilAppInstallAll");

    if (!g_appinst_api.init_fn || !g_appinst_api.term_fn || !g_appinst_api.install_all_fn) {
        chronic_logf("WARN", "AppInstUtil symbols unavailable; skipping Home Screen shortcut");
        klog_puts("[chronicInjector] AppInstUtil core symbols unavailable");
        return -1;
    }
    return 0;
}

static int register_ps5_title_dir(const char *title_id, const char *parent_dir) {
    // Sony removed sceAppInstUtilAppInstallTitleDir (NID Wudg3Xe3heE) on PS5 FW 12.00+.
    // Only probe it dynamically on FW < 12.00; fall back to sceAppInstUtilAppInstallAll(NULL).
    if (ps5_fw_major_version() < 12u) {
        AppInstInstallTitleDirFn title_dir_fn = NULL;
        uint32_t handle = 0;
        if (kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle) == 0) {
            title_dir_fn = (AppInstInstallTitleDirFn)(uintptr_t)
                kernel_dynlib_resolve(-1, handle, "Wudg3Xe3heE");
        }
        if (!title_dir_fn && g_appinst_api.appinst_handle) {
            title_dir_fn = (AppInstInstallTitleDirFn)(uintptr_t)
                dlsym(g_appinst_api.appinst_handle, "sceAppInstUtilAppInstallTitleDir");
        }
        if (title_dir_fn != NULL)
            return title_dir_fn(title_id, parent_dir, NULL);
    }

    return g_appinst_api.install_all_fn(NULL);
}
#endif

int chronic_install_shortcut_if_needed(void) {
    const char *title_id = CHRONIC_SHORTCUT_TITLE_ID;
    char base_dir[256];
    char sce_sys_dir[256];
    char param_path[256];
    char icon_path[256];

    snprintf(base_dir, sizeof(base_dir), "/user/app/%s", title_id);
    snprintf(sce_sys_dir, sizeof(sce_sys_dir), "/user/app/%s/sce_sys", title_id);
    snprintf(param_path, sizeof(param_path), "/user/app/%s/sce_sys/param.json", title_id);
    snprintf(icon_path, sizeof(icon_path), "/user/app/%s/sce_sys/icon0.png", title_id);

    struct stat st;
    int dir_exists = (ps5_stat(base_dir, &st) == 0);
    int update_needed = !dir_exists ||
                        file_needs_update(param_path, chronic_shortcut_param_json,
                                          chronic_shortcut_param_json_size) ||
                        file_needs_update(icon_path, chronic_shortcut_icon0_png,
                                          chronic_shortcut_icon0_png_size);
    if (!update_needed) {
        chronic_logf("INFO", "Home Screen shortcut (%s) already installed and up to date", title_id);
        return 0;
    }

    chronic_logf("INFO", "%s Home Screen shortcut (%s -> http://127.0.0.1:9189/)",
                 dir_exists ? "Updating" : "Installing", title_id);

    if (ps5_mkdirs(sce_sys_dir) != 0) {
        chronic_logf("WARN", "Failed to create shortcut dir %s (errno %d)", sce_sys_dir, errno);
        return -1;
    }

    if (ps5_write_file_atomic(param_path, chronic_shortcut_param_json,
                              chronic_shortcut_param_json_size) != 0) {
        chronic_logf("WARN", "Failed to write shortcut %s", param_path);
        return -1;
    }

    if (ps5_write_file_atomic(icon_path, chronic_shortcut_icon0_png,
                              chronic_shortcut_icon0_png_size) != 0) {
        chronic_logf("WARN", "Failed to write shortcut %s", icon_path);
        return -1;
    }

#if defined(MAPVERSE_PAYLOAD)
    if (ensure_appinst_api() != 0)
        return -1;

    // Retry up to 3 times (3s apart) so concurrent boot-time AppInstUtil users
    // (such as ShadowMountPlus autoload) do not cause a transient registration failure.
    int reg_ok = 0;
    int last_err = 0;
    for (int attempt = 1; attempt <= 3; ++attempt) {
        int err = g_appinst_api.init_fn();
        if (err == 0) {
            err = register_ps5_title_dir(title_id, "/user/app/");
            g_appinst_api.term_fn();
            // 0x80990002 = SCE_APP_INST_UTIL_ERROR_ALREADY_INSTALLED (expected on icon/param updates)
            if (err == 0 || (uint32_t)err == 0x80990002u) {
                reg_ok = 1;
                break;
            }
        }
        last_err = err;
        chronic_logf("WARN", "Home Screen shortcut attempt %d/3 returned 0x%08x%s",
                     attempt, (unsigned)err, attempt < 3 ? "; retrying in 3s" : "");
        if (attempt < 3)
            ps5_sleep_ms(3000);
    }
    if (!reg_ok) {
        chronic_logf("WARN", "Home Screen shortcut registration failed after 3 attempts (0x%08x)",
                     (unsigned)last_err);
        return -1;
    }
#elif defined(MOCK_PS5)
    mock_ps5_install_shortcut(title_id, "/user/app/");
#endif

    chronic_logf("INFO", "Home Screen shortcut (%s) installed successfully", title_id);
    return 0;
}
