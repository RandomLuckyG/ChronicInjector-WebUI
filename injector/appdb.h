// chronicInjector-webui - Read-Only PS5 app.db (tbl_contentinfo) Game Scanner
// Inspired by drakmor/ShadowMountPlus (GPL-3.0) read-only app.db snapshot pattern.
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef CHRONIC_APPDB_H
#define CHRONIC_APPDB_H

#include "injector/profiles.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AppDbGame {
    char title_id[PROFILE_MAX_TITLE]; // normalized uppercase PPSA* / CUSA*
    char title_name[256];             // exact PS5 Home Screen titleName
    char icon_path[512];              // recorded icon0Info (query string stripped)
    char metadata_path[512];          // recorded metaDataPath
} AppDbGame;

typedef struct AppDbGameList {
    AppDbGame *items;
    size_t count;
    size_t capacity;
} AppDbGameList;

void appdb_free_list(AppDbGameList *list);

// Snapshot all installed PS5 (PPSA*) and PS4 (CUSA*) titles from
// /system_data/priv/mms/app.db (tbl_contentinfo) in strict READ-ONLY mode.
// Covers internal SSD, M.2 NVMe (/mnt/ext1), USB extended (/mnt/ext0), PKG/fPKG,
// disc, PSN, and ShadowMountPlus titles without ghost uninstalled folders.
// Returns true if app.db was opened and queried cleanly.
bool appdb_snapshot_games(AppDbGameList *out);

// Lookup a single title_id in app.db (read-only). Returns true if found.
bool appdb_lookup_game(const char *title_id, AppDbGame *out);

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_APPDB_H
