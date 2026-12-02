// chronicInjector-webui - Modular Per-Game Profile Storage (/data/sprx-inject/profiles/<TITLE_ID>.ini)
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Profile file schema:
//   Line 1: MASTER=1 or MASTER=0
//   Subsequent lines (ordered top-to-bottom by exact load order):
//     <ENABLED_BIT>|<DELAY_SECONDS>|<FULL_SPRX_PATH>

#ifndef CHRONIC_PROFILES_H
#define CHRONIC_PROFILES_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PROFILE_MAX_PATH    512
#define PROFILE_MAX_TITLE   16
#define PROFILE_MAX_DELAY   3600

typedef struct ProfilePlugin {
    int enabled;                    // 0 or 1
    int delay_seconds;              // post-load delay before next plugin (0..3600)
    char path[PROFILE_MAX_PATH];    // full PS5 filesystem path to .sprx
    bool exists;                    // live access(path, F_OK) == 0 check
} ProfilePlugin;

typedef struct GameProfile {
    char title_id[PROFILE_MAX_TITLE]; // upper-cased e.g. PPSA01234 / CUSA12345
    int master;                       // 0 or 1
    ProfilePlugin *plugins;
    size_t count;
    size_t capacity;
    bool file_exists;                 // true if <TITLE_ID>.ini exists on disk
} GameProfile;

// Validation & path helpers
bool profile_valid_title_id(const char *title_id);
bool profile_valid_sprx_path(const char *path);
bool profile_has_sprx_extension(const char *name);
void profile_normalize_title(const char *in, char *out, size_t out_size);
int  profile_ini_path(const char *title_id, char *out, size_t out_size);
const char *profile_basename(const char *path);

// Lifecycle
void profile_init(GameProfile *p, const char *title_id);
void profile_free(GameProfile *p);

// Parse / serialize in exact schema
int   profile_parse_text(const char *title_id, const char *text, GameProfile *out);
char *profile_serialize_text(const GameProfile *p, size_t *len_out);

// Disk I/O (atomic save)
int profile_load(const char *title_id, GameProfile *out);
int profile_save(const GameProfile *p);
int profile_delete_file(const char *title_id);

// Mutations
int profile_add_plugin(GameProfile *p, const char *full_path, int enabled, int delay_seconds);
int profile_remove_plugin(GameProfile *p, const char *path_or_basename);
int profile_rename_plugin_path(GameProfile *p, const char *old_path, const char *new_path);

// Integrity checks & enumeration
int profile_list_titles(char ***titles_out, size_t *count_out);
void profile_free_title_list(char **titles, size_t count);
int profile_scan_integrity_all(void);
int profile_update_path_across_all(const char *old_path, const char *new_path);

#ifdef __cplusplus
}
#endif

#endif // CHRONIC_PROFILES_H
