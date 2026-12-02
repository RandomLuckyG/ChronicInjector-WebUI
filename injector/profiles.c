// chronicInjector-webui - Modular Per-Game Profile Storage Implementation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/profiles.h"
#include "injector/ps5_platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool has_dotdot_component(const char *path) {
    const char *p = path;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        if (seg_len == 2 && p[0] == '.' && p[1] == '.')
            return true;
        if (!slash)
            break;
        p = slash + 1;
    }
    return false;
}

bool profile_has_sprx_extension(const char *name) {
    if (!name)
        return false;
    size_t len = strlen(name);
    if (len >= 5) {
        const char *ext5 = name + len - 5;
        if (ext5[0] == '.' &&
            tolower((unsigned char)ext5[1]) == 's' &&
            tolower((unsigned char)ext5[2]) == 'p' &&
            tolower((unsigned char)ext5[3]) == 'r' &&
            tolower((unsigned char)ext5[4]) == 'x')
            return true;
    }
    if (len >= 4) {
        const char *ext4 = name + len - 4;
        if (ext4[0] == '.' &&
            tolower((unsigned char)ext4[1]) == 'p' &&
            tolower((unsigned char)ext4[2]) == 'r' &&
            tolower((unsigned char)ext4[3]) == 'x')
            return true;
    }
    return false;
}

bool profile_valid_title_id(const char *title_id) {
    if (!title_id)
        return false;
    size_t len = strlen(title_id);
    if (len != 9)
        return false;
    for (size_t i = 0; i < 4; ++i) {
        if (!isalpha((unsigned char)title_id[i]))
            return false;
    }
    for (size_t i = 4; i < 9; ++i) {
        if (!isdigit((unsigned char)title_id[i]))
            return false;
    }
    return true;
}

bool profile_valid_sprx_path(const char *path) {
    if (!path || path[0] != '/')
        return false;
    size_t len = strlen(path);
    if (len < 6 || len >= PROFILE_MAX_PATH)
        return false;
    if (has_dotdot_component(path))
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f || c == '|' || c == '\\' || c == '[' || c == ']')
            return false;
    }
    return profile_has_sprx_extension(path);
}

void profile_normalize_title(const char *in, char *out, size_t out_size) {
    if (!out || out_size == 0)
        return;
    if (!in) {
        out[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; in[i] && i + 1 < out_size; ++i)
        out[i] = (char)toupper((unsigned char)in[i]);
    out[i] = '\0';
}

int profile_ini_path(const char *title_id, char *out, size_t out_size) {
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_id, norm, sizeof(norm));
    if (!profile_valid_title_id(norm))
        return -1;
    int n = snprintf(out, out_size, "%s/%s.ini", CHRONIC_PROFILES_DIR, norm);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
}

const char *profile_basename(const char *path) {
    if (!path)
        return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

void profile_init(GameProfile *p, const char *title_id) {
    if (!p)
        return;
    memset(p, 0, sizeof(*p));
    if (title_id)
        profile_normalize_title(title_id, p->title_id, sizeof(p->title_id));
    p->master = 0;
    p->file_exists = false;
}

void profile_free(GameProfile *p) {
    if (!p)
        return;
    free(p->plugins);
    p->plugins = NULL;
    p->count = 0;
    p->capacity = 0;
}

static int profile_append_raw(GameProfile *p, int enabled, int delay_seconds, const char *path) {
    if (!p || !path || !profile_valid_sprx_path(path))
        return -1;
    if (delay_seconds < 0)
        delay_seconds = 0;
    if (delay_seconds > PROFILE_MAX_DELAY)
        delay_seconds = PROFILE_MAX_DELAY;
    // Prevent duplicate exact paths
    for (size_t i = 0; i < p->count; ++i) {
        if (strcmp(p->plugins[i].path, path) == 0)
            return -2;
    }
    if (p->count == p->capacity) {
        size_t next_cap = p->capacity ? p->capacity * 2 : 8;
        ProfilePlugin *grown = (ProfilePlugin *)realloc(p->plugins, next_cap * sizeof(ProfilePlugin));
        if (!grown)
            return -1;
        p->plugins = grown;
        p->capacity = next_cap;
    }
    ProfilePlugin *slot = &p->plugins[p->count++];
    memset(slot, 0, sizeof(*slot));
    slot->enabled = enabled ? 1 : 0;
    slot->delay_seconds = delay_seconds;
    snprintf(slot->path, sizeof(slot->path), "%s", path);
    slot->exists = (ps5_access(slot->path, F_OK) == 0);
    return 0;
}

int profile_parse_text(const char *title_id, const char *text, GameProfile *out) {
    if (!out)
        return -1;
    profile_init(out, title_id);
    if (!text)
        return 0;

    const char *cursor = text;
    while (*cursor) {
        const char *nl = strchr(cursor, '\n');
        size_t len = nl ? (size_t)(nl - cursor) : strlen(cursor);
        // Trim CR and leading/trailing spaces
        while (len > 0 && (cursor[len - 1] == '\r' || cursor[len - 1] == ' ' || cursor[len - 1] == '\t'))
            --len;
        const char *start = cursor;
        while (len > 0 && (*start == ' ' || *start == '\t')) {
            ++start;
            --len;
        }
        cursor = nl ? (nl + 1) : (cursor + strlen(cursor));

        if (len == 0 || start[0] == '#' || start[0] == ';')
            continue;

        char line[PROFILE_MAX_PATH + 64];
        if (len >= sizeof(line))
            len = sizeof(line) - 1;
        memcpy(line, start, len);
        line[len] = '\0';

        if (strncmp(line, "MASTER=", 7) == 0) {
            out->master = (atoi(line + 7) != 0) ? 1 : 0;
            continue;
        }

        // Format: <ENABLED_BIT>|<DELAY_SECONDS>|<FULL_SPRX_PATH>
        char *bar1 = strchr(line, '|');
        if (!bar1)
            continue;
        *bar1 = '\0';
        char *bar2 = strchr(bar1 + 1, '|');
        if (!bar2)
            continue;
        *bar2 = '\0';

        int enabled = (atoi(line) != 0) ? 1 : 0;
        int delay = atoi(bar1 + 1);
        const char *sprx_path = bar2 + 1;
        while (*sprx_path == ' ' || *sprx_path == '\t')
            ++sprx_path;
        (void)profile_append_raw(out, enabled, delay, sprx_path);
    }
    return 0;
}

char *profile_serialize_text(const GameProfile *p, size_t *len_out) {
    if (!p)
        return NULL;
    size_t cap = 64 + p->count * (PROFILE_MAX_PATH + 32);
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    size_t pos = 0;
    pos += (size_t)snprintf(buf + pos, cap - pos, "MASTER=%d\n", p->master ? 1 : 0);
    for (size_t i = 0; i < p->count; ++i) {
        int delay = p->plugins[i].delay_seconds;
        if (delay < 0) delay = 0;
        if (delay > PROFILE_MAX_DELAY) delay = PROFILE_MAX_DELAY;
        size_t need = strlen(p->plugins[i].path) + 32;
        if (pos + need >= cap) {
            cap = (pos + need) * 2;
            char *grown = (char *)realloc(buf, cap);
            if (!grown) {
                free(buf);
                return NULL;
            }
            buf = grown;
        }
        pos += (size_t)snprintf(buf + pos, cap - pos, "%d|%d|%s\n",
                                p->plugins[i].enabled ? 1 : 0,
                                delay,
                                p->plugins[i].path);
    }
    if (len_out)
        *len_out = pos;
    return buf;
}

int profile_load(const char *title_id, GameProfile *out) {
    if (!out)
        return -1;
    char ini_path[1024];
    if (profile_ini_path(title_id, ini_path, sizeof(ini_path)) != 0) {
        profile_init(out, title_id);
        return -1;
    }
    FILE *fp = ps5_fopen(ini_path, "rb");
    if (!fp) {
        profile_init(out, title_id);
        out->file_exists = false;
        return 0;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0 || sz > (1 << 20)) {
        fclose(fp);
        profile_init(out, title_id);
        return -1;
    }
    char *text = (char *)malloc((size_t)sz + 1);
    if (!text) {
        fclose(fp);
        profile_init(out, title_id);
        return -1;
    }
    size_t got = (sz > 0) ? fread(text, 1, (size_t)sz, fp) : 0;
    fclose(fp);
    text[got] = '\0';

    int rc = profile_parse_text(title_id, text, out);
    free(text);
    if (rc == 0)
        out->file_exists = true;
    return rc;
}

int profile_save(const GameProfile *p) {
    if (!p || !profile_valid_title_id(p->title_id))
        return -1;
    if (ps5_mkdirs(CHRONIC_PROFILES_DIR) != 0)
        return -1;
    char ini_path[1024];
    if (profile_ini_path(p->title_id, ini_path, sizeof(ini_path)) != 0)
        return -1;
    size_t len = 0;
    char *text = profile_serialize_text(p, &len);
    if (!text)
        return -1;
    int rc = ps5_write_file_atomic(ini_path, text, len);
    free(text);
    return rc;
}

int profile_delete_file(const char *title_id) {
    char ini_path[1024];
    if (profile_ini_path(title_id, ini_path, sizeof(ini_path)) != 0)
        return -1;
    return ps5_unlink(ini_path);
}

int profile_add_plugin(GameProfile *p, const char *full_path, int enabled, int delay_seconds) {
    if (!p || !full_path)
        return -1;
    bool was_unconfigured = (!p->file_exists && p->count == 0);
    int rc = profile_append_raw(p, enabled, delay_seconds, full_path);
    if (rc == 0 && was_unconfigured)
        p->master = 1;
    return rc;
}

int profile_remove_plugin(GameProfile *p, const char *path_or_basename) {
    if (!p || !path_or_basename || !path_or_basename[0])
        return -1;
    for (size_t i = 0; i < p->count; ++i) {
        bool match = (strcmp(p->plugins[i].path, path_or_basename) == 0);
        if (!match && strchr(path_or_basename, '/') == NULL)
            match = (strcmp(profile_basename(p->plugins[i].path), path_or_basename) == 0);
        if (match) {
            for (size_t j = i; j + 1 < p->count; ++j)
                p->plugins[j] = p->plugins[j + 1];
            p->count--;
            return 0;
        }
    }
    return -1;
}

int profile_rename_plugin_path(GameProfile *p, const char *old_path, const char *new_path) {
    if (!p || !old_path || !new_path || !profile_valid_sprx_path(new_path))
        return -1;
    bool updated = false;
    for (size_t i = 0; i < p->count; ++i) {
        if (strcmp(p->plugins[i].path, old_path) == 0) {
            snprintf(p->plugins[i].path, sizeof(p->plugins[i].path), "%s", new_path);
            p->plugins[i].exists = (ps5_access(p->plugins[i].path, F_OK) == 0);
            updated = true;
        }
    }
    return updated ? 0 : -1;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

int profile_list_titles(char ***titles_out, size_t *count_out) {
    if (!titles_out || !count_out)
        return -1;
    *titles_out = NULL;
    *count_out = 0;

    DIR *dir = ps5_opendir(CHRONIC_PROFILES_DIR);
    if (!dir)
        return 0;

    char **list = NULL;
    size_t count = 0, cap = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        size_t len = strlen(name);
        if (len != 13) // 9-char title + ".ini"
            continue;
        if (tolower((unsigned char)name[9]) != '.' ||
            tolower((unsigned char)name[10]) != 'i' ||
            tolower((unsigned char)name[11]) != 'n' ||
            tolower((unsigned char)name[12]) != 'i')
            continue;
        char tid[PROFILE_MAX_TITLE];
        memcpy(tid, name, 9);
        tid[9] = '\0';
        profile_normalize_title(tid, tid, sizeof(tid));
        if (!profile_valid_title_id(tid))
            continue;

        if (count == cap) {
            size_t next = cap ? cap * 2 : 16;
            char **grown = (char **)realloc(list, next * sizeof(char *));
            if (!grown)
                break;
            list = grown;
            cap = next;
        }
        char *copy = (char *)malloc(10);
        if (!copy)
            break;
        memcpy(copy, tid, 10);
        list[count++] = copy;
    }
    closedir(dir);

    if (count > 1)
        qsort(list, count, sizeof(char *), cmp_str_ptr);
    *titles_out = list;
    *count_out = count;
    return 0;
}

void profile_free_title_list(char **titles, size_t count) {
    if (!titles)
        return;
    for (size_t i = 0; i < count; ++i)
        free(titles[i]);
    free(titles);
}

int profile_scan_integrity_all(void) {
    char **titles = NULL;
    size_t count = 0;
    if (profile_list_titles(&titles, &count) != 0)
        return 0;

    int total_plugins = 0;
    int total_missing = 0;
    for (size_t i = 0; i < count; ++i) {
        GameProfile p;
        if (profile_load(titles[i], &p) == 0) {
            for (size_t j = 0; j < p.count; ++j) {
                ++total_plugins;
                if (!p.plugins[j].exists) {
                    ++total_missing;
                    chronic_logf("WARN", "Missing SPRX in profile %s: %s (File not found)",
                                 p.title_id, p.plugins[j].path);
                }
            }
            profile_free(&p);
        }
    }
    chronic_logf("INFO", "Startup integrity scan complete: %zu profile(s), %d plugin(s), %d missing",
                 count, total_plugins, total_missing);
    profile_free_title_list(titles, count);
    return total_missing;
}

int profile_update_path_across_all(const char *old_path, const char *new_path) {
    if (!old_path || !new_path || !profile_valid_sprx_path(new_path))
        return -1;
    char **titles = NULL;
    size_t count = 0;
    if (profile_list_titles(&titles, &count) != 0)
        return -1;
    int updated_profiles = 0;
    for (size_t i = 0; i < count; ++i) {
        GameProfile p;
        if (profile_load(titles[i], &p) == 0) {
            if (profile_rename_plugin_path(&p, old_path, new_path) == 0) {
                if (profile_save(&p) == 0)
                    ++updated_profiles;
            }
            profile_free(&p);
        }
    }
    profile_free_title_list(titles, count);
    return updated_profiles;
}
