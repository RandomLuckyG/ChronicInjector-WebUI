// chronicInjector-webui - Read-Only PS5 app.db (tbl_contentinfo) Game Scanner
// Inspired by drakmor/ShadowMountPlus (GPL-3.0) read-only app.db snapshot pattern.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/appdb.h"
#include "injector/ps5_platform.h"
#include "third_party/sqlite3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define APPDB_BUSY_TIMEOUT_MS 250
#define APPDB_BUSY_RETRIES    3

void appdb_free_list(AppDbGameList *list) {
    if (!list)
        return;
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static bool is_game_title_id(const char *norm_tid) {
    if (!profile_valid_title_id(norm_tid))
        return false;
    return (strncmp(norm_tid, "PPSA", 4) == 0 || strncmp(norm_tid, "CUSA", 4) == 0);
}

static void copy_col_text(sqlite3_stmt *stmt, int col, char *out, size_t cap) {
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    const unsigned char *txt = sqlite3_column_text(stmt, col);
    if (!txt)
        return;
    snprintf(out, cap, "%s", (const char *)txt);
}

static void copy_col_path_no_query(sqlite3_stmt *stmt, int col, char *out, size_t cap) {
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    const unsigned char *txt = sqlite3_column_text(stmt, col);
    if (!txt || txt[0] == '\0')
        return;
    const char *s = (const char *)txt;
    size_t len = strcspn(s, "?");
    if (len >= cap)
        len = cap - 1;
    memcpy(out, s, len);
    out[len] = '\0';
}

static int open_appdb_ro(const char *host_path, bool immutable_fallback, sqlite3 **db_out) {
    *db_out = NULL;
    if (!immutable_fallback) {
        int rc = sqlite3_open_v2(host_path, db_out, SQLITE_OPEN_READONLY, NULL);
        if (rc == SQLITE_OK && *db_out)
            (void)sqlite3_busy_timeout(*db_out, APPDB_BUSY_TIMEOUT_MS);
        return rc;
    }

    // Fallback URI with immutable=1 avoids WAL/SHM mmap writes on locked DBs.
    char uri[1280];
    size_t pos = 0;
    pos += (size_t)snprintf(uri, sizeof(uri), "file:");
    for (const char *p = host_path; *p && pos + 8 < sizeof(uri); ++p) {
        if (*p == '\\') {
            uri[pos++] = '/';
        } else if (*p == '?') {
            memcpy(uri + pos, "%3F", 3);
            pos += 3;
        } else if (*p == '#') {
            memcpy(uri + pos, "%23", 3);
            pos += 3;
        } else {
            uri[pos++] = *p;
        }
    }
    snprintf(uri + pos, sizeof(uri) - pos, "?mode=ro&immutable=1");
    int rc = sqlite3_open_v2(uri, db_out, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL);
    if (rc == SQLITE_OK && *db_out)
        (void)sqlite3_busy_timeout(*db_out, APPDB_BUSY_TIMEOUT_MS);
    return rc;
}

static bool appdb_append_or_merge(AppDbGameList *list, const AppDbGame *entry) {
    for (size_t i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].title_id, entry->title_id) == 0) {
            if (!list->items[i].title_name[0] && entry->title_name[0])
                snprintf(list->items[i].title_name, sizeof(list->items[i].title_name),
                         "%s", entry->title_name);
            if (!list->items[i].icon_path[0] && entry->icon_path[0])
                snprintf(list->items[i].icon_path, sizeof(list->items[i].icon_path),
                         "%s", entry->icon_path);
            if (!list->items[i].metadata_path[0] && entry->metadata_path[0])
                snprintf(list->items[i].metadata_path, sizeof(list->items[i].metadata_path),
                         "%s", entry->metadata_path);
            return true;
        }
    }
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 64;
        AppDbGame *grown = (AppDbGame *)realloc(list->items, next * sizeof(AppDbGame));
        if (!grown)
            return false;
        list->items = grown;
        list->capacity = next;
    }
    list->items[list->count++] = *entry;
    return true;
}

static bool snapshot_once(const char *host_path, bool immutable, AppDbGameList *out) {
    sqlite3 *db = NULL;
    if (open_appdb_ro(host_path, immutable, &db) != SQLITE_OK || !db) {
        if (db)
            sqlite3_close_v2(db);
        return false;
    }

    static const char sql[] =
        "SELECT titleId, titleName, icon0Info, metaDataPath "
        "FROM tbl_contentinfo "
        "WHERE titleId != '' "
        "ORDER BY titleId COLLATE BINARY;";

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close_v2(db);
        return false;
    }

    bool ok = false;
    int busy_attempts = 0;
    for (;;) {
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            busy_attempts = 0;
            char raw_tid[32] = "";
            copy_col_text(stmt, 0, raw_tid, sizeof(raw_tid));
            char norm[PROFILE_MAX_TITLE];
            profile_normalize_title(raw_tid, norm, sizeof(norm));
            if (!is_game_title_id(norm))
                continue;

            AppDbGame item;
            memset(&item, 0, sizeof(item));
            snprintf(item.title_id, sizeof(item.title_id), "%s", norm);
            copy_col_text(stmt, 1, item.title_name, sizeof(item.title_name));
            copy_col_path_no_query(stmt, 2, item.icon_path, sizeof(item.icon_path));
            copy_col_path_no_query(stmt, 3, item.metadata_path, sizeof(item.metadata_path));
            if (!appdb_append_or_merge(out, &item))
                break;
            continue;
        }
        if (rc == SQLITE_DONE) {
            ok = true;
            break;
        }
        if ((rc == SQLITE_BUSY || rc == SQLITE_LOCKED) && ++busy_attempts < APPDB_BUSY_RETRIES) {
            ps5_sleep_ms(25);
            continue;
        }
        break;
    }

    sqlite3_finalize(stmt);
    sqlite3_close_v2(db);
    return ok;
}

bool appdb_snapshot_games(AppDbGameList *out) {
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));

    char host_path[1024];
    if (ps5_map_path(CHRONIC_APP_DB_PATH, host_path, sizeof(host_path)) != 0)
        return false;
    struct stat st;
    if (stat(host_path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
        return false;

    if (snapshot_once(host_path, false, out))
        return true;

    appdb_free_list(out);
    if (snapshot_once(host_path, true, out))
        return true;

    appdb_free_list(out);
    chronic_logf("WARN", "app.db snapshot unavailable (%s); falling back to filesystem scan",
                 CHRONIC_APP_DB_PATH);
    return false;
}

static bool lookup_once(const char *host_path, bool immutable, const char *norm_tid,
                        AppDbGame *out) {
    sqlite3 *db = NULL;
    if (open_appdb_ro(host_path, immutable, &db) != SQLITE_OK || !db) {
        if (db)
            sqlite3_close_v2(db);
        return false;
    }

    static const char sql[] =
        "SELECT titleId, titleName, icon0Info, metaDataPath "
        "FROM tbl_contentinfo "
        "WHERE UPPER(titleId) = ?1 "
        "LIMIT 1;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_close_v2(db);
        return false;
    }
    sqlite3_bind_text(stmt, 1, norm_tid, -1, SQLITE_STATIC);

    bool found = false;
    int busy_attempts = 0;
    for (;;) {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            memset(out, 0, sizeof(*out));
            snprintf(out->title_id, sizeof(out->title_id), "%s", norm_tid);
            copy_col_text(stmt, 1, out->title_name, sizeof(out->title_name));
            copy_col_path_no_query(stmt, 2, out->icon_path, sizeof(out->icon_path));
            copy_col_path_no_query(stmt, 3, out->metadata_path, sizeof(out->metadata_path));
            found = true;
            break;
        }
        if (rc == SQLITE_DONE)
            break;
        if ((rc == SQLITE_BUSY || rc == SQLITE_LOCKED) && ++busy_attempts < APPDB_BUSY_RETRIES) {
            ps5_sleep_ms(25);
            continue;
        }
        break;
    }

    sqlite3_finalize(stmt);
    sqlite3_close_v2(db);
    return found;
}

bool appdb_lookup_game(const char *title_id, AppDbGame *out) {
    if (!title_id || !out)
        return false;
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_id, norm, sizeof(norm));
    if (!is_game_title_id(norm))
        return false;

    char host_path[1024];
    if (ps5_map_path(CHRONIC_APP_DB_PATH, host_path, sizeof(host_path)) != 0)
        return false;
    struct stat st;
    if (stat(host_path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
        return false;

    if (lookup_once(host_path, false, norm, out))
        return true;
    return lookup_once(host_path, true, norm, out);
}
