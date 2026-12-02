// chronicInjector-webui - PS5 Home Screen WebApp Shortcut Installer
// Based on the PS5 AppInstUtil installer pattern from John Tornblom (ps5-payload-sdk)
// and itsPLK (ps5-payload-manager).
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CHRONIC_APP_INSTALLER_H
#define CHRONIC_APP_INSTALLER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CHRONIC_SHORTCUT_TITLE_ID "CHRN00001"

// Installs or updates the "ChronicInjector" Home Screen WebApp shortcut
// (/user/app/CHRN00001/sce_sys/param.json + icon0.png -> http://127.0.0.1:9189/)
// when missing or modified. No-op when already installed and byte-identical.
// Returns 0 on success (or already up to date), -1 on failure (non-fatal).
int chronic_install_shortcut_if_needed(void);

// Returns pointer to embedded assets/icon0.png PNG bytes (0 extra binary overhead)
// for serving at GET /web/logo.png and favicon.
const uint8_t *chronic_logo_png_data(size_t *size_out);

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_APP_INSTALLER_H
