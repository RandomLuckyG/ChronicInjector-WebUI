// chronicInjector-webui - Embedded HTTP Server, Game Metadata Scanner & File Browser
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/webui_server.h"
#include "injector/app_installer.h"
#include "injector/appdb.h"
#include "injector/profiles.h"
#include "injector/ps5_platform.h"
#include "injector/webui.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_MAX_HEADER_BYTES  16384
#define HTTP_MAX_BODY_BYTES    (64u * 1024u * 1024u)

// ---------------------------------------------------------------------------
// Dynamic String Buffer
// ---------------------------------------------------------------------------
typedef struct StrBuf {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_free(StrBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static bool sb_reserve(StrBuf *sb, size_t extra) {
    if (sb->len + extra + 1 <= sb->cap)
        return true;
    size_t next = sb->cap ? sb->cap * 2 : 512;
    while (next < sb->len + extra + 1)
        next *= 2;
    char *grown = (char *)realloc(sb->data, next);
    if (!grown)
        return false;
    sb->data = grown;
    sb->cap = next;
    return true;
}

static void sb_append_mem(StrBuf *sb, const void *ptr, size_t n) {
    if (!n || !sb_reserve(sb, n))
        return;
    memcpy(sb->data + sb->len, ptr, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(StrBuf *sb, const char *s) {
    if (s)
        sb_append_mem(sb, s, strlen(s));
}

static void sb_appendf(StrBuf *sb, const char *fmt, ...) {
    char stack[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if ((size_t)n < sizeof(stack)) {
        sb_append_mem(sb, stack, (size_t)n);
        return;
    }
    char *heap = (char *)malloc((size_t)n + 1);
    if (!heap)
        return;
    va_start(ap, fmt);
    vsnprintf(heap, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb_append_mem(sb, heap, (size_t)n);
    free(heap);
}

static void sb_append_json_str(StrBuf *sb, const char *s) {
    sb_append_mem(sb, "\"", 1);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            unsigned char c = *p;
            if (c == '"')       sb_append_mem(sb, "\\\"", 2);
            else if (c == '\\') sb_append_mem(sb, "\\\\", 2);
            else if (c == '\b') sb_append_mem(sb, "\\b", 2);
            else if (c == '\f') sb_append_mem(sb, "\\f", 2);
            else if (c == '\n') sb_append_mem(sb, "\\n", 2);
            else if (c == '\r') sb_append_mem(sb, "\\r", 2);
            else if (c == '\t') sb_append_mem(sb, "\\t", 2);
            else if (c < 0x20)  sb_appendf(sb, "\\u%04x", c);
            else                sb_append_mem(sb, &c, 1);
        }
    }
    sb_append_mem(sb, "\"", 1);
}

// ---------------------------------------------------------------------------
// Low-level Socket Send Helpers
// ---------------------------------------------------------------------------
static bool send_all(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send(fd, p + sent, (int)(len - sent), 0);
        if (n <= 0)
            return false;
        sent += (size_t)n;
    }
    return true;
}

static void send_http_response(int fd, int status, const char *reason,
                               const char *content_type, const char *extra_headers,
                               const void *body, size_t body_len) {
    char hdr[1024];
    int n = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, X-Filename\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        status, reason, content_type, body_len,
        extra_headers ? extra_headers : "");
    if (n > 0)
        send_all(fd, hdr, (size_t)n);
    if (body && body_len > 0)
        send_all(fd, body, body_len);
}

static void send_json(int fd, int status, const char *reason, const char *json) {
    send_http_response(fd, status, reason, "application/json; charset=utf-8",
                       "Cache-Control: no-store\r\n", json, strlen(json));
}

static void send_json_error(int fd, int status, const char *reason, const char *msg) {
    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":false,\"error\":");
    sb_append_json_str(&sb, msg ? msg : "unknown error");
    sb_append(&sb, "}");
    send_json(fd, status, reason, sb.data ? sb.data : "{\"ok\":false}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// String, URL & Case-insensitive Helpers
// ---------------------------------------------------------------------------
static int ci_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0)
            return ca - cb;
    }
    return 0;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static void url_decode(const char *in, size_t in_len, char *out, size_t out_cap) {
    size_t j = 0;
    for (size_t i = 0; i < in_len && j + 1 < out_cap; ++i) {
        if (in[i] == '%' && i + 2 < in_len) {
            int hi = hex_val(in[i + 1]);
            int lo = hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[j++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        } else if (in[i] == '+') {
            out[j++] = ' ';
            continue;
        }
        out[j++] = in[i];
    }
    out[j] = '\0';
}

static bool query_get_param(const char *query, const char *key, char *out, size_t out_cap) {
    if (!query || !key || !out || out_cap == 0)
        return false;
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = (const char *)memchr(p, '=', seg_len);
        if (eq) {
            size_t nk = (size_t)(eq - p);
            if (nk == klen && strncmp(p, key, klen) == 0) {
                url_decode(eq + 1, seg_len - nk - 1, out, out_cap);
                return true;
            }
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Minimal Robust JSON Reader Helpers (for request bodies and param.json)
// ---------------------------------------------------------------------------
static const char *skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        ++p;
    return p;
}

// Parse JSON string literal starting at *pp == '"', advancing *pp past closing '"'.
static bool parse_json_string(const char **pp, char *out, size_t out_cap) {
    const char *p = skip_ws(*pp);
    if (!p || *p != '"')
        return false;
    ++p;
    size_t j = 0;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char esc = *p++;
            switch (esc) {
                case '"':  c = '"'; break;
                case '\\': c = '\\'; break;
                case '/':  c = '/'; break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    unsigned int cp = 0;
                    bool ok = true;
                    for (int k = 0; k < 4; ++k) {
                        int h = p[k] ? hex_val(p[k]) : -1;
                        if (h < 0) { ok = false; break; }
                        cp = (cp << 4) | (unsigned int)h;
                    }
                    if (ok) {
                        p += 4;
                        if (cp < 0x80) {
                            c = (char)cp;
                        } else if (cp < 0x800) {
                            if (out && j + 2 < out_cap) {
                                out[j++] = (char)(0xC0 | (cp >> 6));
                                out[j++] = (char)(0x80 | (cp & 0x3F));
                            }
                            continue;
                        } else {
                            if (out && j + 3 < out_cap) {
                                out[j++] = (char)(0xE0 | (cp >> 12));
                                out[j++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                                out[j++] = (char)(0x80 | (cp & 0x3F));
                            }
                            continue;
                        }
                    } else {
                        c = 'u';
                    }
                    break;
                }
                default: c = esc; break;
            }
        }
        if (out && j + 1 < out_cap)
            out[j++] = c;
    }
    if (*p != '"')
        return false;
    if (out && out_cap > 0)
        out[j] = '\0';
    *pp = p + 1;
    return true;
}

static const char *skip_json_value(const char *p) {
    p = skip_ws(p);
    if (!p || !*p)
        return p;
    if (*p == '"') {
        const char *q = p;
        if (!parse_json_string(&q, NULL, 0))
            return p + strlen(p);
        return q;
    }
    if (*p == '{' || *p == '[') {
        char open = *p, close = (*p == '{') ? '}' : ']';
        int depth = 1;
        ++p;
        while (*p && depth > 0) {
            if (*p == '"') {
                const char *q = p;
                if (!parse_json_string(&q, NULL, 0))
                    return p + strlen(p);
                p = q;
                continue;
            }
            if (*p == open) ++depth;
            else if (*p == close) --depth;
            ++p;
        }
        return p;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        ++p;
    return p;
}

// Find value pointer for a top-level key inside a JSON object starting at obj.
static const char *json_obj_find(const char *obj, const char *target_key) {
    const char *p = skip_ws(obj);
    if (!p || *p != '{')
        return NULL;
    ++p;
    while (*p) {
        p = skip_ws(p);
        if (*p == '}' || !*p)
            return NULL;
        if (*p == ',') { ++p; continue; }
        char key[128];
        if (!parse_json_string(&p, key, sizeof(key)))
            return NULL;
        p = skip_ws(p);
        if (*p != ':')
            return NULL;
        ++p;
        p = skip_ws(p);
        if (strcmp(key, target_key) == 0)
            return p;
        p = skip_json_value(p);
    }
    return NULL;
}

static bool json_get_string(const char *obj, const char *key, char *out, size_t out_cap) {
    const char *v = json_obj_find(obj, key);
    if (!v)
        return false;
    return parse_json_string(&v, out, out_cap);
}

static bool json_get_bool(const char *obj, const char *key, bool *out) {
    const char *v = json_obj_find(obj, key);
    if (!v)
        return false;
    if (strncmp(v, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(v, "false", 5) == 0) { *out = false; return true; }
    if (*v == '1') { *out = true; return true; }
    if (*v == '0') { *out = false; return true; }
    return false;
}

static bool json_get_int(const char *obj, const char *key, int *out) {
    const char *v = json_obj_find(obj, key);
    if (!v)
        return false;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v)
        return false;
    *out = (int)n;
    return true;
}

static bool json_get_uint32(const char *obj, const char *key, uint32_t *out) {
    const char *v = json_obj_find(obj, key);
    if (!v)
        return false;
    char *end = NULL;
    unsigned long n = strtoul(v, &end, 10);
    if (end == v)
        return false;
    *out = (uint32_t)n;
    return true;
}

// ---------------------------------------------------------------------------
// PS5 param.json & PS4 param.sfo Title Metadata Parsers
// ---------------------------------------------------------------------------
static uint32_t read_le32(const unsigned char *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static uint16_t read_le16(const unsigned char *b) {
    return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

static bool parse_ps5_param_json(const char *path, char *title_out, size_t cap) {
    FILE *fp = ps5_fopen(path, "rb");
    if (!fp)
        return false;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > (2 << 20)) {
        fclose(fp);
        return false;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return false;
    }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[got] = '\0';

    bool ok = false;
    // 1. Standard PS5 schema: localizedParameters -> defaultLanguage -> titleName
    const char *lp = json_obj_find(buf, "localizedParameters");
    if (lp && *lp == '{') {
        char lang[32] = "";
        if (json_get_string(lp, "defaultLanguage", lang, sizeof(lang)) && lang[0]) {
            const char *lobj = json_obj_find(lp, lang);
            if (lobj && *lobj == '{' && json_get_string(lobj, "titleName", title_out, cap) && title_out[0])
                ok = true;
        }
        if (!ok) {
            const char *en = json_obj_find(lp, "en-US");
            if (en && *en == '{' && json_get_string(en, "titleName", title_out, cap) && title_out[0])
                ok = true;
        }
    }
    // 2. Top-level titleName
    if (!ok && json_get_string(buf, "titleName", title_out, cap) && title_out[0])
        ok = true;
    // 3. Fallback scan for any "titleName" string in the document
    if (!ok) {
        const char *hit = strstr(buf, "\"titleName\"");
        if (hit) {
            hit += 11;
            hit = skip_ws(hit);
            if (*hit == ':') {
                ++hit;
                if (parse_json_string(&hit, title_out, cap) && title_out[0])
                    ok = true;
            }
        }
    }
    free(buf);
    return ok;
}

static bool parse_ps4_param_sfo(const char *path, char *title_out, size_t cap) {
    FILE *fp = ps5_fopen(path, "rb");
    if (!fp)
        return false;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 20 || sz > (2 << 20)) {
        fclose(fp);
        return false;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return false;
    }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);

    bool ok = false;
    if (got >= 20 && buf[0] == 0x00 && buf[1] == 'P' && buf[2] == 'S' && buf[3] == 'F') {
        uint32_t key_tbl = read_le32(buf + 8);
        uint32_t data_tbl = read_le32(buf + 12);
        uint32_t entries = read_le32(buf + 16);
        if (entries > 512) entries = 512;

        char fallback_title[256] = "";
        for (uint32_t i = 0; i < entries; ++i) {
            size_t idx_off = 20u + (size_t)i * 16u;
            if (idx_off + 16u > got)
                break;
            uint16_t k_off = read_le16(buf + idx_off + 0);
            uint16_t fmt   = read_le16(buf + idx_off + 2);
            uint32_t d_len = read_le32(buf + idx_off + 4);
            uint32_t d_off = read_le32(buf + idx_off + 12);

            size_t k_abs = (size_t)key_tbl + k_off;
            size_t d_abs = (size_t)data_tbl + d_off;
            if (k_abs >= got || d_abs >= got)
                continue;
            size_t k_max = got - k_abs;
            size_t k_len = 0;
            while (k_len < k_max && buf[k_abs + k_len] != '\0')
                ++k_len;
            const char *key = (const char *)(buf + k_abs);

            if ((fmt == 0x0204 || fmt == 0x0004) && d_len > 0) {
                size_t avail = got - d_abs;
                size_t copy_len = d_len < avail ? d_len : avail;
                if (k_len == 5 && memcmp(key, "TITLE", 5) == 0) {
                    size_t n = copy_len < cap - 1 ? copy_len : cap - 1;
                    memcpy(title_out, buf + d_abs, n);
                    title_out[n] = '\0';
                    // Trim embedded NULs or trailing whitespace
                    for (size_t t = strlen(title_out); t > 0 && isspace((unsigned char)title_out[t - 1]); --t)
                        title_out[t - 1] = '\0';
                    if (title_out[0]) {
                        ok = true;
                        break;
                    }
                } else if (!fallback_title[0] && k_len >= 6 && memcmp(key, "TITLE_", 6) == 0) {
                    size_t n = copy_len < sizeof(fallback_title) - 1 ? copy_len : sizeof(fallback_title) - 1;
                    memcpy(fallback_title, buf + d_abs, n);
                    fallback_title[n] = '\0';
                }
            }
        }
        if (!ok && fallback_title[0]) {
            snprintf(title_out, cap, "%s", fallback_title);
            ok = true;
        }
    }
    free(buf);
    return ok;
}

static const char *const kStoragePrefixes[] = {
    "", "/mnt/ext0", "/mnt/ext0/ps5", "/mnt/ext1", "/mnt/ext1/ps5"
};

static const struct {
    const char *base;
    const char *suffix;
} kMetaLayouts[] = {
    {"/user/appmeta", ""},
    {"/user/appmeta/external", ""},
    {"/user/app", "/sce_sys"},
    {"/user/app", ""}
};

static bool is_safe_abs_path(const char *p) {
    return p && p[0] == '/' && strstr(p, "..") == NULL;
}

static bool is_regular_nonempty_file(const char *ps5_path) {
    if (!is_safe_abs_path(ps5_path))
        return false;
    struct stat st;
    return ps5_stat(ps5_path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

static bool resolve_title_from_dir(const char *dir, char *name_out, size_t cap) {
    if (!is_safe_abs_path(dir))
        return false;
    char meta_path[640];
    int n = snprintf(meta_path, sizeof(meta_path), "%s/param.json", dir);
    if (n > 0 && (size_t)n < sizeof(meta_path) && parse_ps5_param_json(meta_path, name_out, cap))
        return true;
    n = snprintf(meta_path, sizeof(meta_path), "%s/param.sfo", dir);
    if (n > 0 && (size_t)n < sizeof(meta_path) && parse_ps4_param_sfo(meta_path, name_out, cap))
        return true;
    n = snprintf(meta_path, sizeof(meta_path), "%s/sce_sys/param.json", dir);
    if (n > 0 && (size_t)n < sizeof(meta_path) && parse_ps5_param_json(meta_path, name_out, cap))
        return true;
    n = snprintf(meta_path, sizeof(meta_path), "%s/sce_sys/param.sfo", dir);
    if (n > 0 && (size_t)n < sizeof(meta_path) && parse_ps4_param_sfo(meta_path, name_out, cap))
        return true;
    return false;
}

static bool resolve_title_from_storage(const char *norm, char *name_out, size_t cap) {
    for (size_t i = 0; i < sizeof(kStoragePrefixes) / sizeof(kStoragePrefixes[0]); ++i) {
        for (size_t j = 0; j < sizeof(kMetaLayouts) / sizeof(kMetaLayouts[0]); ++j) {
            char root[512];
            int n = snprintf(root, sizeof(root), "%s%s/%s%s",
                             kStoragePrefixes[i], kMetaLayouts[j].base,
                             norm, kMetaLayouts[j].suffix);
            if (n > 0 && (size_t)n < sizeof(root) && resolve_title_from_dir(root, name_out, cap))
                return true;
        }
    }
    return false;
}

bool webui_resolve_game_title(const char *title_id, char *name_out, size_t name_cap) {
    if (!title_id || !name_out || name_cap == 0)
        return false;
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_id, norm, sizeof(norm));
    snprintf(name_out, name_cap, "%s", norm);

    AppDbGame db_entry;
    if (appdb_lookup_game(norm, &db_entry)) {
        if (db_entry.title_name[0]) {
            snprintf(name_out, name_cap, "%s", db_entry.title_name);
            return true;
        }
        if (db_entry.metadata_path[0] &&
            resolve_title_from_dir(db_entry.metadata_path, name_out, name_cap))
            return true;
    }

    if (resolve_title_from_storage(norm, name_out, name_cap))
        return true;

    snprintf(name_out, name_cap, "%s", norm);
    return false;
}

static bool resolve_icon_with_hints(const char *title_id, const char *recorded_icon,
                                    const char *metadata_path, char *out, size_t cap) {
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_id, norm, sizeof(norm));
    if (!profile_valid_title_id(norm))
        return false;

    if (recorded_icon && recorded_icon[0] && is_regular_nonempty_file(recorded_icon)) {
        snprintf(out, cap, "%s", recorded_icon);
        return true;
    }
    if (metadata_path && metadata_path[0] && is_safe_abs_path(metadata_path)) {
        int n = snprintf(out, cap, "%s/icon0.png", metadata_path);
        if (n > 0 && (size_t)n < cap && is_regular_nonempty_file(out))
            return true;
        n = snprintf(out, cap, "%s/sce_sys/icon0.png", metadata_path);
        if (n > 0 && (size_t)n < cap && is_regular_nonempty_file(out))
            return true;
    }
    for (size_t i = 0; i < sizeof(kStoragePrefixes) / sizeof(kStoragePrefixes[0]); ++i) {
        for (size_t j = 0; j < sizeof(kMetaLayouts) / sizeof(kMetaLayouts[0]); ++j) {
            int n = snprintf(out, cap, "%s%s/%s%s/icon0.png",
                             kStoragePrefixes[i], kMetaLayouts[j].base,
                             norm, kMetaLayouts[j].suffix);
            if (n > 0 && (size_t)n < cap && is_regular_nonempty_file(out))
                return true;
        }
    }
    return false;
}

static bool game_icon_path(const char *title_id, char *out, size_t cap) {
    AppDbGame db_entry;
    if (appdb_lookup_game(title_id, &db_entry))
        return resolve_icon_with_hints(title_id, db_entry.icon_path,
                                       db_entry.metadata_path, out, cap);
    return resolve_icon_with_hints(title_id, NULL, NULL, out, cap);
}

// ---------------------------------------------------------------------------
// Live Running / Injected Helpers
// ---------------------------------------------------------------------------
static bool is_sprx_injected_in_running(const WebUIBridge *bridge, const char *path,
                                        uint32_t *handle_out) {
    if (handle_out) *handle_out = 0;
    if (!bridge || !bridge->get_running_game || !bridge->list_loaded_modules || !path)
        return false;
    char run_title[32] = "";
    int pid = bridge->get_running_game(bridge->ctx, run_title, sizeof(run_title));
    if (pid <= 1)
        return false;
    WebUILoadedModule mods[64];
    int count = bridge->list_loaded_modules(bridge->ctx, pid, mods, 64);
    const char *base = profile_basename(path);
    for (int i = 0; i < count; ++i) {
        const char *mbase = profile_basename(mods[i].path);
        if (strcmp(mods[i].path, path) == 0 || strcmp(mbase, base) == 0) {
            if (handle_out) *handle_out = mods[i].handle;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Profile JSON Serialization Helper
// ---------------------------------------------------------------------------
static void build_profile_json(const WebUIBridge *bridge, const char *title_id, StrBuf *sb) {
    char norm[PROFILE_MAX_TITLE];
    profile_normalize_title(title_id, norm, sizeof(norm));

    GameProfile prof;
    profile_load(norm, &prof);

    char name[256];
    webui_resolve_game_title(norm, name, sizeof(name));

    char run_title[32] = "";
    int run_pid = (bridge && bridge->get_running_game)
        ? bridge->get_running_game(bridge->ctx, run_title, sizeof(run_title)) : -1;
    bool is_running = (run_pid > 1 && strcmp(run_title, norm) == 0);

    WebUILoadedModule mods[64];
    int mod_count = 0;
    if (is_running && bridge && bridge->list_loaded_modules)
        mod_count = bridge->list_loaded_modules(bridge->ctx, run_pid, mods, 64);

    bool in_fg = (is_running && bridge && bridge->is_in_foreground)
        ? bridge->is_in_foreground(bridge->ctx) : false;

    sb_append(sb, "{\"ok\":true,\"id\":");
    sb_append_json_str(sb, norm);
    sb_append(sb, ",\"name\":");
    sb_append_json_str(sb, name);
    sb_appendf(sb, ",\"platform\":\"%s\",\"running\":%s,\"in_foreground\":%s,\"pid\":%d,\"master\":%s,\"plugins\":[",
               strncmp(norm, "PPSA", 4) == 0 ? "PS5" : "PS4",
               is_running ? "true" : "false",
               in_fg ? "true" : "false",
               is_running ? run_pid : -1,
               prof.master ? "true" : "false");

    for (size_t i = 0; i < prof.count; ++i) {
        if (i > 0) sb_append_mem(sb, ",", 1);
        const ProfilePlugin *pl = &prof.plugins[i];
        const char *fname = profile_basename(pl->path);
        bool injected = false;
        uint32_t handle = 0;
        if (is_running) {
            for (int m = 0; m < mod_count; ++m) {
                const char *mbase = profile_basename(mods[m].path);
                if (strcmp(mods[m].path, pl->path) == 0 || strcmp(mbase, fname) == 0) {
                    injected = true;
                    handle = mods[m].handle;
                    break;
                }
            }
        }
        bool queued = (is_running && !injected && bridge && bridge->is_plugin_queued)
            ? bridge->is_plugin_queued(bridge->ctx, norm, pl->path) : false;
        sb_appendf(sb, "{\"enabled\":%s,\"delay\":%d,\"path\":",
                   pl->enabled ? "true" : "false", pl->delay_seconds);
        sb_append_json_str(sb, pl->path);
        sb_append(sb, ",\"filename\":");
        sb_append_json_str(sb, fname);
        sb_appendf(sb, ",\"exists\":%s,\"injected\":%s,\"queued\":%s,\"handle\":%u}",
                   pl->exists ? "true" : "false",
                   injected ? "true" : "false",
                   queued ? "true" : "false",
                   (unsigned)handle);
    }
    sb_append(sb, "]}");
    profile_free(&prof);
}

// ---------------------------------------------------------------------------
// API Route Handlers
// ---------------------------------------------------------------------------
static void append_game_if_missing(AppDbGameList *list, const char *norm_tid,
                                   const char *metadata_path) {
    for (size_t i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].title_id, norm_tid) == 0)
            return;
    }
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 32;
        AppDbGame *grown = (AppDbGame *)realloc(list->items, next * sizeof(AppDbGame));
        if (!grown)
            return;
        list->items = grown;
        list->capacity = next;
    }
    AppDbGame *slot = &list->items[list->count++];
    memset(slot, 0, sizeof(*slot));
    snprintf(slot->title_id, sizeof(slot->title_id), "%s", norm_tid);
    if (metadata_path && metadata_path[0])
        snprintf(slot->metadata_path, sizeof(slot->metadata_path), "%s", metadata_path);
}

static void scan_games_from_fs(AppDbGameList *list) {
    static const char *const scan_bases[] = {
        "/user/appmeta", "/user/appmeta/external", "/user/app"
    };
    for (size_t i = 0; i < sizeof(kStoragePrefixes) / sizeof(kStoragePrefixes[0]); ++i) {
        for (size_t b = 0; b < sizeof(scan_bases) / sizeof(scan_bases[0]); ++b) {
            char dir_path[512];
            int n = snprintf(dir_path, sizeof(dir_path), "%s%s",
                             kStoragePrefixes[i], scan_bases[b]);
            if (n <= 0 || (size_t)n >= sizeof(dir_path))
                continue;
            DIR *dir = ps5_opendir(dir_path);
            if (!dir)
                continue;
            struct dirent *ent = NULL;
            while ((ent = readdir(dir)) != NULL) {
                const char *dname = ent->d_name;
                if (dname[0] == '.')
                    continue;
                char norm[PROFILE_MAX_TITLE];
                profile_normalize_title(dname, norm, sizeof(norm));
                if (!(strncmp(norm, "PPSA", 4) == 0 || strncmp(norm, "CUSA", 4) == 0))
                    continue;
                if (!profile_valid_title_id(norm))
                    continue;
                char full[640];
                int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, dname);
                if (fn <= 0 || (size_t)fn >= sizeof(full))
                    continue;
                struct stat st;
                if (ps5_stat(full, &st) != 0 || !S_ISDIR(st.st_mode))
                    continue;
                append_game_if_missing(list, norm, full);
            }
            closedir(dir);
        }
    }
}

static void handle_api_games(const WebUIBridge *bridge, int fd) {
    char run_title[32] = "";
    int run_pid = (bridge && bridge->get_running_game)
        ? bridge->get_running_game(bridge->ctx, run_title, sizeof(run_title)) : -1;
    bool watching = (bridge && bridge->is_watching) ? bridge->is_watching(bridge->ctx) : true;
    char skip_title[32] = "";
    if (bridge && bridge->get_skip_once_title)
        bridge->get_skip_once_title(bridge->ctx, skip_title, sizeof(skip_title));
    char ip[64] = "127.0.0.1";
    ps5_detect_local_ip(ip, sizeof(ip));

    // Primary: authoritative read-only snapshot of /system_data/priv/mms/app.db
    // (covers internal SSD, M.2 NVMe /mnt/ext1, USB extended /mnt/ext0, PKG/fPKG,
    // disc, PSN, and ShadowMountPlus titles with zero deleted ghost folders).
    AppDbGameList games;
    memset(&games, 0, sizeof(games));
    bool used_appdb = appdb_snapshot_games(&games) && games.count > 0;
    if (!used_appdb) {
        appdb_free_list(&games);
        scan_games_from_fs(&games);
    }

    // Always include the currently running game if not listed yet
    if (run_pid > 1 && profile_valid_title_id(run_title))
        append_game_if_missing(&games, run_title, NULL);

    bool in_fg = (run_pid > 1 && bridge && bridge->is_in_foreground)
        ? bridge->is_in_foreground(bridge->ctx) : false;
    int pending_cnt = (bridge && bridge->pending_count)
        ? bridge->pending_count(bridge->ctx) : 0;

    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"ip\":");
    sb_append_json_str(&sb, ip);
    sb_appendf(&sb, ",\"port\":%d,\"fw\":",
               bridge ? bridge->listen_port : CHRONIC_DEFAULT_PORT);
    sb_append_json_str(&sb, (bridge && bridge->fw_version[0]) ? bridge->fw_version : "");
    sb_appendf(&sb, ",\"watching\":%s,\"in_foreground\":%s,\"pending_count\":%d,\"source\":\"%s\",\"running_title\":",
               watching ? "true" : "false",
               in_fg ? "true" : "false",
               pending_cnt,
               used_appdb ? "app.db" : "fs");
    sb_append_json_str(&sb, run_pid > 1 ? run_title : "");
    sb_appendf(&sb, ",\"running_pid\":%d,\"skip_once_title\":", run_pid);
    sb_append_json_str(&sb, skip_title);
    sb_append(&sb, ",\"games\":[");

    for (size_t i = 0; i < games.count; ++i) {
        if (i > 0) sb_append_mem(&sb, ",", 1);
        const AppDbGame *g = &games.items[i];
        const char *tid = g->title_id;

        char name[256];
        if (g->title_name[0]) {
            snprintf(name, sizeof(name), "%s", g->title_name);
        } else if (g->metadata_path[0] &&
                   resolve_title_from_dir(g->metadata_path, name, sizeof(name))) {
            // resolved from recorded metadata_path
        } else if (!resolve_title_from_storage(tid, name, sizeof(name))) {
            snprintf(name, sizeof(name), "%s", tid);
        }

        GameProfile prof;
        profile_load(tid, &prof);
        int enabled_cnt = 0, missing_cnt = 0;
        for (size_t j = 0; j < prof.count; ++j) {
            if (prof.plugins[j].enabled) ++enabled_cnt;
            if (!prof.plugins[j].exists) ++missing_cnt;
        }
        bool configured = (prof.count > 0);
        bool running = (run_pid > 1 && strcmp(run_title, tid) == 0);
        char icon_p[512];
        bool has_icon = resolve_icon_with_hints(tid, g->icon_path, g->metadata_path,
                                                icon_p, sizeof(icon_p));

        sb_append(&sb, "{\"id\":");
        sb_append_json_str(&sb, tid);
        sb_append(&sb, ",\"name\":");
        sb_append_json_str(&sb, name);
        sb_appendf(&sb,
                   ",\"platform\":\"%s\",\"running\":%s,\"configured\":%s,\"master\":%s,"
                   "\"plugin_count\":%zu,\"enabled_count\":%d,\"missing_count\":%d,\"has_icon\":%s}",
                   strncmp(tid, "PPSA", 4) == 0 ? "PS5" : "PS4",
                   running ? "true" : "false",
                   configured ? "true" : "false",
                   prof.master ? "true" : "false",
                   prof.count,
                   enabled_cnt,
                   missing_cnt,
                   has_icon ? "true" : "false");
        profile_free(&prof);
    }
    sb_append(&sb, "]}");

    appdb_free_list(&games);

    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true,\"games\":[]}");
    sb_free(&sb);
}

static void handle_api_icon(int fd, const char *query) {
    char tid[32] = "";
    if (!query_get_param(query, "id", tid, sizeof(tid)) || !profile_valid_title_id(tid)) {
        send_http_response(fd, 400, "Bad Request", "text/plain", NULL, "invalid id", 10);
        return;
    }
    char path[512];
    if (!game_icon_path(tid, path, sizeof(path))) {
        send_http_response(fd, 404, "Not Found", "text/plain", NULL, "icon not found", 14);
        return;
    }
    FILE *fp = ps5_fopen(path, "rb");
    if (!fp) {
        send_http_response(fd, 404, "Not Found", "text/plain", NULL, "icon not found", 14);
        return;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > (16 << 20)) {
        fclose(fp);
        send_http_response(fd, 404, "Not Found", "text/plain", NULL, "invalid icon", 12);
        return;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        send_http_response(fd, 500, "Internal Server Error", "text/plain", NULL, "oom", 3);
        return;
    }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    const char *content_type = "image/png";
    if (got >= 12 && memcmp(buf, "RIFF", 4) == 0 && memcmp(buf + 8, "WEBP", 4) == 0)
        content_type = "image/webp";
    else if (got >= 3 && buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF)
        content_type = "image/jpeg";
    send_http_response(fd, 200, "OK", content_type, "Cache-Control: public, max-age=300\r\n", buf, got);
    free(buf);
}

static void handle_api_profile_get(const WebUIBridge *bridge, int fd, const char *query) {
    char tid[32] = "";
    if (!query_get_param(query, "id", tid, sizeof(tid)) || !profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "invalid or missing title id");
        return;
    }
    StrBuf sb;
    sb_init(&sb);
    build_profile_json(bridge, tid, &sb);
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":false}");
    sb_free(&sb);
}

static void handle_api_profile_post(const WebUIBridge *bridge, int fd, const char *body) {
    if (!body || !body[0]) {
        send_json_error(fd, 400, "Bad Request", "empty request body");
        return;
    }
    char tid[32] = "";
    if (!json_get_string(body, "id", tid, sizeof(tid))) {
        send_json_error(fd, 400, "Bad Request", "missing title id");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id");
        return;
    }

    GameProfile prof;
    profile_load(tid, &prof);

    bool master_val = prof.master != 0;
    if (json_get_bool(body, "master", &master_val))
        prof.master = master_val ? 1 : 0;

    const char *plugins_arr = json_obj_find(body, "plugins");
    if (plugins_arr) {
        if (*plugins_arr != '[') {
            profile_free(&prof);
            send_json_error(fd, 400, "Bad Request", "plugins must be a JSON array");
            return;
        }
        GameProfile next;
        profile_init(&next, tid);
        next.master = prof.master;
        next.file_exists = true;

        const char *p = plugins_arr + 1;
        while (*p) {
            p = skip_ws(p);
            if (*p == ']') break;
            if (*p == ',') { ++p; continue; }
            if (*p != '{') break;
            const char *obj_start = p;
            const char *obj_end = skip_json_value(obj_start);

            bool en = true;
            int delay = 0;
            char path[PROFILE_MAX_PATH] = "";
            (void)json_get_bool(obj_start, "enabled", &en);
            (void)json_get_int(obj_start, "delay", &delay);
            if (!json_get_string(obj_start, "path", path, sizeof(path)) ||
                !profile_valid_sprx_path(path)) {
                profile_free(&next);
                profile_free(&prof);
                send_json_error(fd, 400, "Bad Request", "invalid plugin path in profile");
                return;
            }
            (void)profile_add_plugin(&next, path, en ? 1 : 0, delay);
            p = obj_end;
        }
        profile_free(&prof);
        prof = next;
    }

    if (profile_save(&prof) != 0) {
        profile_free(&prof);
        send_json_error(fd, 500, "Internal Server Error", "failed to save profile file");
        return;
    }
    chronic_logf("INFO", "Saved profile %s (MASTER=%d, %zu plugin(s))",
                 prof.title_id, prof.master, prof.count);
    profile_free(&prof);

    StrBuf sb;
    sb_init(&sb);
    build_profile_json(bridge, tid, &sb);
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Multi-Storage File Browser (GET /web/api/browse?dir=<path>)
// ---------------------------------------------------------------------------
typedef struct BrowseEntry {
    char name[256];
    char path[PROFILE_MAX_PATH];
    bool is_dir;
    uint64_t size;
} BrowseEntry;

static int cmp_browse_entry(const void *a, const void *b) {
    const BrowseEntry *ea = (const BrowseEntry *)a;
    const BrowseEntry *eb = (const BrowseEntry *)b;
    if (ea->is_dir != eb->is_dir)
        return ea->is_dir ? -1 : 1;
    return strcmp(ea->name, eb->name);
}

static bool sanitize_browse_dir(const char *in, char *out, size_t cap) {
    if (!in || !in[0]) {
        snprintf(out, cap, "/data");
        return true;
    }
    if (in[0] != '/')
        return false;
    // Reject any ".." segment
    const char *p = in;
    while (*p) {
        const char *sl = strchr(p, '/');
        size_t n = sl ? (size_t)(sl - p) : strlen(p);
        if (n == 2 && p[0] == '.' && p[1] == '.')
            return false;
        if (!sl) break;
        p = sl + 1;
    }
    size_t len = strlen(in);
    while (len > 1 && in[len - 1] == '/')
        --len;
    if (len >= cap)
        return false;
    memcpy(out, in, len);
    out[len] = '\0';
    return true;
}

static void handle_api_browse(int fd, const char *query) {
    char raw_dir[512] = "/data";
    (void)query_get_param(query, "dir", raw_dir, sizeof(raw_dir));
    char dir_path[512];
    if (!sanitize_browse_dir(raw_dir, dir_path, sizeof(dir_path))) {
        send_json_error(fd, 400, "Bad Request", "invalid directory path");
        return;
    }

    // Parent path
    char parent[512];
    snprintf(parent, sizeof(parent), "%s", dir_path);
    char *last_slash = strrchr(parent, '/');
    if (last_slash && last_slash != parent)
        *last_slash = '\0';
    else
        snprintf(parent, sizeof(parent), "/");

    // Dynamic shortcuts: /data + /mnt/usb0..7 + /mnt/ext0 (USB Ext) + /mnt/ext1 (M.2 NVMe)
    const char *candidates[] = {
        "/data",
        "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/mnt/usb3",
        "/mnt/usb4", "/mnt/usb5", "/mnt/usb6", "/mnt/usb7",
        "/mnt/ext0", "/mnt/ext1"
    };

    BrowseEntry *entries = NULL;
    size_t ecount = 0, ecap = 0;

    DIR *dir = ps5_opendir(dir_path);
    if (dir) {
        struct dirent *ent = NULL;
        while ((ent = readdir(dir)) != NULL) {
            const char *name = ent->d_name;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
                continue;
            char full[PROFILE_MAX_PATH];
            int n = snprintf(full, sizeof(full), "%s%s%s",
                             dir_path, (strcmp(dir_path, "/") == 0) ? "" : "/", name);
            if (n < 0 || (size_t)n >= sizeof(full))
                continue;
            struct stat st;
            if (ps5_stat(full, &st) != 0)
                continue;
            bool is_dir = S_ISDIR(st.st_mode);
            if (!is_dir && !(S_ISREG(st.st_mode) && profile_has_sprx_extension(name)))
                continue;

            if (ecount == ecap) {
                size_t next = ecap ? ecap * 2 : 32;
                BrowseEntry *grown = (BrowseEntry *)realloc(entries, next * sizeof(BrowseEntry));
                if (!grown) break;
                entries = grown;
                ecap = next;
            }
            BrowseEntry *slot = &entries[ecount++];
            snprintf(slot->name, sizeof(slot->name), "%.*s", (int)(sizeof(slot->name) - 1), name);
            snprintf(slot->path, sizeof(slot->path), "%.*s", (int)(sizeof(slot->path) - 1), full);
            slot->is_dir = is_dir;
            slot->size = is_dir ? 0 : (uint64_t)(st.st_size > 0 ? st.st_size : 0);
        }
        closedir(dir);
    }

    if (ecount > 1)
        qsort(entries, ecount, sizeof(BrowseEntry), cmp_browse_entry);

    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"dir\":");
    sb_append_json_str(&sb, dir_path);
    sb_append(&sb, ",\"parent\":");
    sb_append_json_str(&sb, parent);
    sb_append(&sb, ",\"shortcuts\":[");
    bool first_sc = true;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (ps5_access(candidates[i], F_OK) == 0) {
            if (!first_sc) sb_append_mem(&sb, ",", 1);
            sb_append_json_str(&sb, candidates[i]);
            first_sc = false;
        }
    }
    sb_append(&sb, "],\"entries\":[");
    for (size_t i = 0; i < ecount; ++i) {
        if (i > 0) sb_append_mem(&sb, ",", 1);
        sb_append(&sb, "{\"name\":");
        sb_append_json_str(&sb, entries[i].name);
        sb_append(&sb, ",\"path\":");
        sb_append_json_str(&sb, entries[i].path);
        sb_appendf(&sb, ",\"type\":\"%s\",\"size\":%llu}",
                   entries[i].is_dir ? "dir" : "file",
                   (unsigned long long)entries[i].size);
    }
    sb_append(&sb, "]}");
    free(entries);

    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true,\"entries\":[]}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Multipart / Raw Payload Extraction Helper (for Browser Uploads)
// ---------------------------------------------------------------------------
static bool extract_multipart_part(const char *content_type,
                                   const unsigned char *body, size_t body_len,
                                   const unsigned char **part_out, size_t *part_len_out,
                                   char *filename_out, size_t fname_cap) {
    if (!content_type || !body || body_len == 0)
        return false;
    const char *bpos = strstr(content_type, "boundary=");
    if (!bpos)
        return false;
    bpos += 9;
    char boundary[160] = "--";
    size_t bi = 2;
    if (*bpos == '"') ++bpos;
    while (*bpos && *bpos != '"' && *bpos != ';' && *bpos != ' ' && bi + 1 < sizeof(boundary))
        boundary[bi++] = *bpos++;
    boundary[bi] = '\0';
    size_t blen = strlen(boundary);
    if (blen <= 2)
        return false;

    // Find first boundary
    const unsigned char *start = NULL;
    for (size_t i = 0; i + blen <= body_len; ++i) {
        if (memcmp(body + i, boundary, blen) == 0) {
            start = body + i + blen;
            break;
        }
    }
    if (!start)
        return false;
    // Find header/body separator \r\n\r\n
    size_t rem = (size_t)((body + body_len) - start);
    const unsigned char *hdr_end = NULL;
    for (size_t i = 0; i + 4 <= rem; ++i) {
        if (start[i] == '\r' && start[i + 1] == '\n' &&
            start[i + 2] == '\r' && start[i + 3] == '\n') {
            hdr_end = start + i;
            break;
        }
    }
    if (!hdr_end)
        return false;

    // Extract filename="..." if requested
    if (filename_out && fname_cap > 0) {
        size_t hlen = (size_t)(hdr_end - start);
        char *hcopy = (char *)malloc(hlen + 1);
        if (hcopy) {
            memcpy(hcopy, start, hlen);
            hcopy[hlen] = '\0';
            const char *fn = strstr(hcopy, "filename=\"");
            if (fn) {
                fn += 10;
                size_t j = 0;
                while (fn[j] && fn[j] != '"' && j + 1 < fname_cap) {
                    filename_out[j] = fn[j];
                    ++j;
                }
                filename_out[j] = '\0';
            }
            free(hcopy);
        }
    }

    const unsigned char *data_start = hdr_end + 4;
    size_t data_rem = (size_t)((body + body_len) - data_start);
    // Find closing boundary
    const unsigned char *data_end = data_start + data_rem;
    for (size_t i = 0; i + blen <= data_rem; ++i) {
        if (memcmp(data_start + i, boundary, blen) == 0) {
            data_end = data_start + i;
            if (data_end >= data_start + 2 && data_end[-2] == '\r' && data_end[-1] == '\n')
                data_end -= 2;
            break;
        }
    }
    *part_out = data_start;
    *part_len_out = (size_t)(data_end - data_start);
    return true;
}

static bool sanitize_filename(const char *raw, char *out, size_t cap) {
    if (!raw || !raw[0] || !out || cap < 8)
        return false;
    // Strip any directory prefix (/ or \)
    const char *base = raw;
    for (const char *p = raw; *p; ++p) {
        if (*p == '/' || *p == '\\')
            base = p + 1;
    }
    if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
        return false;
    size_t j = 0;
    for (const char *p = base; *p && j + 1 < cap; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7f || c == '|' || c == '[' || c == ']' || c == '/' || c == '\\')
            return false;
        out[j++] = (char)c;
    }
    out[j] = '\0';
    if (strstr(out, "..") != NULL)
        return false;
    if (!profile_has_sprx_extension(out)) {
        if (j + 5 >= cap)
            return false;
        strcat(out, ".sprx");
    }
    return true;
}

// ---------------------------------------------------------------------------
// Direct Browser Upload (POST /web/api/upload?id=<TITLE_ID>&filename=<name>)
// ---------------------------------------------------------------------------
static void handle_api_upload(int fd,
                              const char *query, const char *content_type,
                              const char *x_filename,
                              const unsigned char *body, size_t body_len) {
    char tid[32] = "";
    if (!query_get_param(query, "id", tid, sizeof(tid))) {
        send_json_error(fd, 400, "Bad Request", "missing title id");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id");
        return;
    }

    char raw_name[256] = "";
    const unsigned char *file_data = body;
    size_t file_len = body_len;

    if (content_type && strstr(content_type, "multipart/form-data") != NULL) {
        if (!extract_multipart_part(content_type, body, body_len,
                                    &file_data, &file_len, raw_name, sizeof(raw_name))) {
            send_json_error(fd, 400, "Bad Request", "invalid multipart upload");
            return;
        }
    }
    if (!raw_name[0])
        (void)query_get_param(query, "filename", raw_name, sizeof(raw_name));
    if (!raw_name[0] && x_filename && x_filename[0])
        snprintf(raw_name, sizeof(raw_name), "%s", x_filename);

    char safe_name[256];
    if (!sanitize_filename(raw_name, safe_name, sizeof(safe_name))) {
        send_json_error(fd, 400, "Bad Request", "invalid .sprx filename");
        return;
    }
    if (!file_data || file_len == 0) {
        send_json_error(fd, 400, "Bad Request", "empty file upload");
        return;
    }

    if (ps5_mkdirs(CHRONIC_UPLOADS_DIR) != 0) {
        send_json_error(fd, 500, "Internal Server Error", "failed to create uploads directory");
        return;
    }

    char dest_path[PROFILE_MAX_PATH];
    int n = snprintf(dest_path, sizeof(dest_path), "%s/%s", CHRONIC_UPLOADS_DIR, safe_name);
    if (n < 0 || (size_t)n >= sizeof(dest_path)) {
        send_json_error(fd, 400, "Bad Request", "destination path too long");
        return;
    }
    if (ps5_write_file_atomic(dest_path, file_data, file_len) != 0) {
        send_json_error(fd, 500, "Internal Server Error", "failed to save uploaded file");
        return;
    }
    ps5_chmod_exec(dest_path);

    GameProfile prof;
    profile_load(tid, &prof);
    int add_rc = profile_add_plugin(&prof, dest_path, 1, 0);
    if (add_rc == -1) {
        profile_free(&prof);
        send_json_error(fd, 500, "Internal Server Error", "failed to append uploaded plugin to profile");
        return;
    }
    if (profile_save(&prof) != 0) {
        profile_free(&prof);
        send_json_error(fd, 500, "Internal Server Error", "failed to save updated profile");
        return;
    }
    profile_free(&prof);

    chronic_logf("INFO", "Uploaded %s (%zu bytes) and appended to profile %s",
                 dest_path, file_len, tid);

    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"id\":");
    sb_append_json_str(&sb, tid);
    sb_append(&sb, ",\"filename\":");
    sb_append_json_str(&sb, safe_name);
    sb_append(&sb, ",\"path\":");
    sb_append_json_str(&sb, dest_path);
    sb_appendf(&sb, ",\"size\":%zu}", file_len);
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Rename (POST /web/api/rename)
// ---------------------------------------------------------------------------
static void handle_api_rename(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    char old_path[PROFILE_MAX_PATH] = "";
    char new_name_raw[256] = "";
    if (!json_get_string(body, "id", tid, sizeof(tid)) ||
        !json_get_string(body, "old_path", old_path, sizeof(old_path)) ||
        !json_get_string(body, "new_name", new_name_raw, sizeof(new_name_raw))) {
        send_json_error(fd, 400, "Bad Request", "expected id, old_path, and new_name");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid) || !profile_valid_sprx_path(old_path)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id or old_path");
        return;
    }

    // Lock rename if currently injected in running game
    if (is_sprx_injected_in_running(bridge, old_path, NULL)) {
        chronic_logf("WARN", "Blocked rename of actively injected SPRX: %s", old_path);
        send_json_error(fd, 409, "Conflict", "cannot rename an actively injected SPRX");
        return;
    }

    char safe_name[256];
    if (!sanitize_filename(new_name_raw, safe_name, sizeof(safe_name))) {
        send_json_error(fd, 400, "Bad Request", "invalid new filename");
        return;
    }

    // Build new_path in same directory
    char new_path[PROFILE_MAX_PATH];
    const char *slash = strrchr(old_path, '/');
    size_t dir_len = slash ? (size_t)(slash - old_path) : 0;
    int n = snprintf(new_path, sizeof(new_path), "%.*s/%s", (int)dir_len, old_path, safe_name);
    if (n < 0 || (size_t)n >= sizeof(new_path) || !profile_valid_sprx_path(new_path)) {
        send_json_error(fd, 400, "Bad Request", "resulting path is invalid");
        return;
    }
    if (ps5_access(old_path, F_OK) != 0) {
        send_json_error(fd, 404, "Not Found", "source file not found on disk");
        return;
    }
    if (strcmp(old_path, new_path) != 0 && ps5_access(new_path, F_OK) == 0) {
        send_json_error(fd, 409, "Conflict", "destination filename already exists");
        return;
    }
    if (strcmp(old_path, new_path) != 0 && ps5_rename(old_path, new_path) != 0) {
        send_json_error(fd, 500, "Internal Server Error", "failed to rename file on disk");
        return;
    }

    // Update target profile and any other profiles referencing the renamed file
    profile_update_path_across_all(old_path, new_path);

    chronic_logf("INFO", "Renamed SPRX %s -> %s (profile %s)", old_path, new_path, tid);

    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"old_path\":");
    sb_append_json_str(&sb, old_path);
    sb_append(&sb, ",\"new_path\":");
    sb_append_json_str(&sb, new_path);
    sb_append(&sb, ",\"filename\":");
    sb_append_json_str(&sb, safe_name);
    sb_append(&sb, "}");
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Remove from Profile vs Permanent Delete from Disk (POST /web/api/delete)
// ---------------------------------------------------------------------------
static void handle_api_delete(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    char path[PROFILE_MAX_PATH] = "";
    if (!json_get_string(body, "id", tid, sizeof(tid)) ||
        !json_get_string(body, "path", path, sizeof(path))) {
        send_json_error(fd, 400, "Bad Request", "expected id and path");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid) || !profile_valid_sprx_path(path)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id or path");
        return;
    }

    bool delete_disk = false;
    if (!json_get_bool(body, "disk", &delete_disk))
        (void)json_get_bool(body, "delete_disk", &delete_disk);

    if (delete_disk && is_sprx_injected_in_running(bridge, path, NULL)) {
        chronic_logf("WARN", "Blocked disk deletion of actively injected SPRX: %s", path);
        send_json_error(fd, 409, "Conflict", "cannot delete an actively injected SPRX from disk");
        return;
    }

    if (delete_disk) {
        if (ps5_access(path, F_OK) == 0 && ps5_unlink(path) != 0) {
            send_json_error(fd, 500, "Internal Server Error", "failed to delete file from disk");
            return;
        }
    }

    GameProfile prof;
    profile_load(tid, &prof);
    if (profile_remove_plugin(&prof, path) == 0) {
        if (profile_save(&prof) != 0) {
            profile_free(&prof);
            send_json_error(fd, 500, "Internal Server Error", "failed to save profile");
            return;
        }
    }
    profile_free(&prof);

    chronic_logf("INFO", "%s %s from profile %s",
                 delete_disk ? "Permanently deleted" : "Removed", path, tid);

    StrBuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":true,\"deleted_from_disk\":%s,\"path\":",
               delete_disk ? "true" : "false");
    sb_append_json_str(&sb, path);
    sb_append(&sb, "}");
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Live Game Control APIs: Inject / Eject / Kill / Restart / Safe Mode
// ---------------------------------------------------------------------------
static void handle_api_inject(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    char path[PROFILE_MAX_PATH] = "";
    if (!json_get_string(body, "id", tid, sizeof(tid)) ||
        !json_get_string(body, "path", path, sizeof(path))) {
        send_json_error(fd, 400, "Bad Request", "expected id and path");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid) || !profile_valid_sprx_path(path)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id or path");
        return;
    }
    if (!bridge || !bridge->inject_single) {
        send_json_error(fd, 500, "Internal Server Error", "injector bridge unavailable");
        return;
    }
    WebUISettings cur_set = {5, 3, 5000, 1000, true, true, false, true};
    if (bridge && bridge->get_settings)
        bridge->get_settings(bridge->ctx, &cur_set);
    bool wait_for_fg = cur_set.wait_for_foreground;
    (void)json_get_bool(body, "wait_for_foreground", &wait_for_fg);
    uint32_t handle = 0;
    bool queued = false;
    char err[256] = "";
    if (!bridge->inject_single(bridge->ctx, tid, path, wait_for_fg,
                               &handle, &queued, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "injection failed");
        return;
    }
    StrBuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":true,\"handle\":%u,\"queued\":%s,\"waiting_for_foreground\":%s}",
               (unsigned)handle, queued ? "true" : "false", queued ? "true" : "false");
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

static void handle_api_status(const WebUIBridge *bridge, int fd) {
    char run_title[32] = "";
    int run_pid = (bridge && bridge->get_running_game)
        ? bridge->get_running_game(bridge->ctx, run_title, sizeof(run_title)) : -1;
    bool watching = (bridge && bridge->is_watching) ? bridge->is_watching(bridge->ctx) : true;
    bool in_fg = (run_pid > 1 && bridge && bridge->is_in_foreground)
        ? bridge->is_in_foreground(bridge->ctx) : false;
    char skip_title[32] = "";
    if (bridge && bridge->get_skip_once_title)
        bridge->get_skip_once_title(bridge->ctx, skip_title, sizeof(skip_title));
    WebUILoadedModule mods[64];
    int mod_count = (run_pid > 1 && bridge && bridge->list_loaded_modules)
        ? bridge->list_loaded_modules(bridge->ctx, run_pid, mods, 64) : 0;
    int pending_cnt = (bridge && bridge->pending_count)
        ? bridge->pending_count(bridge->ctx) : 0;
    int vis_ms = 5000, gap_ms = 1000;
    WebUISettings st_cfg = {5, 3, 5000, 1000, true, true, false, watching};
    if (bridge && bridge->get_settings) {
        bridge->get_settings(bridge->ctx, &st_cfg);
        vis_ms = st_cfg.toast_visible_ms;
        gap_ms = st_cfg.toast_gap_ms;
    } else if (bridge && bridge->get_toast_config) {
        bridge->get_toast_config(bridge->ctx, &vis_ms, &gap_ms);
    }

    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"version\":\"2.0\",\"build\":");
    sb_append_json_str(&sb, (bridge && bridge->build_id[0]) ? bridge->build_id : "");
    sb_append(&sb, ",\"fw\":");
    sb_append_json_str(&sb, (bridge && bridge->fw_version[0]) ? bridge->fw_version : "");
    sb_appendf(&sb, ",\"watching\":%s,\"game\":", watching ? "true" : "false");
    sb_append_json_str(&sb, run_pid > 1 ? run_title : "");
    sb_appendf(&sb, ",\"game_pid\":%d,\"in_foreground\":%s,\"skip_once_title\":",
               run_pid, in_fg ? "true" : "false");
    sb_append_json_str(&sb, skip_title);
    sb_appendf(&sb, ",\"loaded_count\":%d,\"pending_count\":%d,"
                    "\"boot_delay_sec\":%d,\"min_boot_delay_sec\":%d,"
                    "\"toasts_enabled\":%s,\"wait_for_foreground\":%s,"
                    "\"stop_on_error\":%s,\"toast_visible_ms\":%d,\"toast_gap_ms\":%d}",
               mod_count, pending_cnt, st_cfg.boot_delay_sec, st_cfg.min_boot_delay_sec,
               st_cfg.toasts_enabled ? "true" : "false",
               st_cfg.wait_for_foreground ? "true" : "false",
               st_cfg.stop_on_error ? "true" : "false", vis_ms, gap_ms);
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

static void handle_api_launch(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    if (!body || !json_get_string(body, "id", tid, sizeof(tid))) {
        send_json_error(fd, 400, "Bad Request", "expected id");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "invalid title id");
        return;
    }
    if (!bridge || !bridge->launch_game) {
        send_json_error(fd, 500, "Internal Server Error", "launch bridge unavailable");
        return;
    }
    char err[256] = "";
    if (!bridge->launch_game(bridge->ctx, tid, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "launch failed");
        return;
    }
    send_json(fd, 200, "OK", "{\"ok\":true}");
}

static void handle_api_watch(const WebUIBridge *bridge, int fd, const char *body) {
    bool enabled = true;
    if (!body || !json_get_bool(body, "enabled", &enabled)) {
        send_json_error(fd, 400, "Bad Request", "expected boolean enabled");
        return;
    }
    if (!bridge || !bridge->set_watching) {
        send_json_error(fd, 500, "Internal Server Error", "watch bridge unavailable");
        return;
    }
    bridge->set_watching(bridge->ctx, enabled);
    send_json(fd, 200, "OK", enabled ? "{\"ok\":true,\"watching\":true}"
                                      : "{\"ok\":true,\"watching\":false}");
}

static void handle_api_inject_profile(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    if (body && body[0])
        (void)json_get_string(body, "id", tid, sizeof(tid));
    if (!tid[0] && bridge && bridge->get_running_game)
        (void)bridge->get_running_game(bridge->ctx, tid, sizeof(tid));
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "invalid or missing title id");
        return;
    }
    bool dry = false;
    if (body && body[0])
        (void)json_get_bool(body, "dry", &dry);
    if (!bridge || !bridge->inject_profile) {
        send_json_error(fd, 500, "Internal Server Error", "inject-profile bridge unavailable");
        return;
    }
    char reply[512] = "";
    bool ok = bridge->inject_profile(bridge->ctx, tid, dry, reply, sizeof(reply));
    StrBuf sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":%s,\"result\":", ok ? "true" : "false");
    sb_append_json_str(&sb, reply);
    sb_append(&sb, "}");
    send_json(fd, ok ? 200 : 400, ok ? "OK" : "Bad Request",
              sb.data ? sb.data : "{\"ok\":false}");
    sb_free(&sb);
}

static void send_settings_json(int fd, const WebUISettings *s) {
    char buf[384];
    snprintf(buf, sizeof(buf),
             "{\"ok\":true,\"boot_delay_sec\":%d,\"min_boot_delay_sec\":%d,"
             "\"toast_visible_ms\":%d,\"toast_gap_ms\":%d,"
             "\"toasts_enabled\":%s,\"wait_for_foreground\":%s,"
             "\"stop_on_error\":%s,\"watching\":%s}",
             s->boot_delay_sec, s->min_boot_delay_sec,
             s->toast_visible_ms, s->toast_gap_ms,
             s->toasts_enabled ? "true" : "false",
             s->wait_for_foreground ? "true" : "false",
             s->stop_on_error ? "true" : "false",
             s->watching ? "true" : "false");
    send_json(fd, 200, "OK", buf);
}

static void handle_api_settings_get(const WebUIBridge *bridge, int fd) {
    WebUISettings s = {5, 3, 5000, 1000, true, true, false, true};
    if (bridge && bridge->get_settings)
        bridge->get_settings(bridge->ctx, &s);
    send_settings_json(fd, &s);
}

static void handle_api_settings_post(const WebUIBridge *bridge, int fd, const char *body) {
    WebUISettings s = {5, 3, 5000, 1000, true, true, false, true};
    if (bridge && bridge->get_settings)
        bridge->get_settings(bridge->ctx, &s);
    if (body && body[0]) {
        (void)json_get_int(body, "boot_delay_sec", &s.boot_delay_sec);
        (void)json_get_int(body, "toast_visible_ms", &s.toast_visible_ms);
        (void)json_get_int(body, "toast_gap_ms", &s.toast_gap_ms);
        (void)json_get_bool(body, "toasts_enabled", &s.toasts_enabled);
        (void)json_get_bool(body, "wait_for_foreground", &s.wait_for_foreground);
        (void)json_get_bool(body, "stop_on_error", &s.stop_on_error);
        (void)json_get_bool(body, "watching", &s.watching);
    }
    WebUISettings applied = s;
    if (bridge && bridge->set_settings)
        bridge->set_settings(bridge->ctx, &s, &applied);
    send_settings_json(fd, &applied);
}

static void handle_api_toast_config_get(const WebUIBridge *bridge, int fd) {
    int vis = 5000, gap = 1000;
    if (bridge && bridge->get_toast_config)
        bridge->get_toast_config(bridge->ctx, &vis, &gap);
    char buf[128];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"visible_ms\":%d,\"gap_ms\":%d}", vis, gap);
    send_json(fd, 200, "OK", buf);
}

static void handle_api_toast_config_post(const WebUIBridge *bridge, int fd, const char *body) {
    int vis = 5000, gap = 1000;
    if (bridge && bridge->get_toast_config)
        bridge->get_toast_config(bridge->ctx, &vis, &gap);
    if (body && body[0]) {
        (void)json_get_int(body, "visible_ms", &vis);
        (void)json_get_int(body, "gap_ms", &gap);
    }
    if (bridge && bridge->set_toast_config)
        bridge->set_toast_config(bridge->ctx, vis, gap);
    if (bridge && bridge->get_toast_config)
        bridge->get_toast_config(bridge->ctx, &vis, &gap);
    char buf[128];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"visible_ms\":%d,\"gap_ms\":%d}", vis, gap);
    send_json(fd, 200, "OK", buf);
}

static void handle_api_eject(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    uint32_t handle = 0;
    if (!json_get_string(body, "id", tid, sizeof(tid)) ||
        !json_get_uint32(body, "handle", &handle) || handle == 0) {
        send_json_error(fd, 400, "Bad Request", "expected id and numeric handle");
        return;
    }
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!bridge || !bridge->eject_module) {
        send_json_error(fd, 500, "Internal Server Error", "eject bridge unavailable");
        return;
    }
    char err[256] = "";
    if (!bridge->eject_module(bridge->ctx, tid, handle, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "eject failed");
        return;
    }
    send_json(fd, 200, "OK", "{\"ok\":true}");
}

static void handle_api_kill(const WebUIBridge *bridge, int fd) {
    if (!bridge || !bridge->kill_running_game) {
        send_json_error(fd, 500, "Internal Server Error", "kill bridge unavailable");
        return;
    }
    char err[256] = "";
    if (!bridge->kill_running_game(bridge->ctx, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "kill game failed");
        return;
    }
    send_json(fd, 200, "OK", "{\"ok\":true}");
}

static void handle_api_restart(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    if (body && body[0])
        (void)json_get_string(body, "id", tid, sizeof(tid));
    if (!tid[0] && bridge && bridge->get_running_game)
        (void)bridge->get_running_game(bridge->ctx, tid, sizeof(tid));
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "no valid title id to restart");
        return;
    }
    if (!bridge || !bridge->restart_game) {
        send_json_error(fd, 500, "Internal Server Error", "restart bridge unavailable");
        return;
    }
    char err[256] = "";
    if (!bridge->restart_game(bridge->ctx, tid, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "restart failed");
        return;
    }
    send_json(fd, 200, "OK", "{\"ok\":true}");
}

static void handle_api_safemode(const WebUIBridge *bridge, int fd, const char *body) {
    char tid[32] = "";
    if (body && body[0])
        (void)json_get_string(body, "id", tid, sizeof(tid));
    if (!tid[0] && bridge && bridge->get_running_game)
        (void)bridge->get_running_game(bridge->ctx, tid, sizeof(tid));
    profile_normalize_title(tid, tid, sizeof(tid));
    if (!profile_valid_title_id(tid)) {
        send_json_error(fd, 400, "Bad Request", "no valid title id for Safe Mode");
        return;
    }
    if (!bridge || !bridge->safe_mode_game) {
        send_json_error(fd, 500, "Internal Server Error", "safemode bridge unavailable");
        return;
    }
    char err[256] = "";
    if (!bridge->safe_mode_game(bridge->ctx, tid, err, sizeof(err))) {
        send_json_error(fd, 400, "Bad Request", err[0] ? err : "safe mode relaunch failed");
        return;
    }
    StrBuf sb;
    sb_init(&sb);
    sb_append(&sb, "{\"ok\":true,\"skip_once_title\":");
    sb_append_json_str(&sb, tid);
    sb_append(&sb, "}");
    send_json(fd, 200, "OK", sb.data ? sb.data : "{\"ok\":true}");
    sb_free(&sb);
}

// ---------------------------------------------------------------------------
// Logs Endpoints (GET /web/api/logs, POST /web/api/logs/clear)
// ---------------------------------------------------------------------------
static void handle_api_logs_get(int fd, const char *query) {
    char dl[16] = "";
    bool download = query_get_param(query, "download", dl, sizeof(dl)) && strcmp(dl, "1") == 0;
    const char *extra = download
        ? "Content-Disposition: attachment; filename=\"session.log\"\r\nCache-Control: no-store\r\n"
        : "Cache-Control: no-store\r\n";

    FILE *fp = ps5_fopen(CHRONIC_SESSION_LOG, "rb");
    if (!fp) {
        send_http_response(fd, 200, "OK", "text/plain; charset=utf-8", extra, "", 0);
        return;
    }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) {
        fclose(fp);
        send_http_response(fd, 200, "OK", "text/plain; charset=utf-8", extra, "", 0);
        return;
    }
    if (sz > (8 << 20))
        sz = (8 << 20);
    char *buf = (char *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        send_http_response(fd, 500, "Internal Server Error", "text/plain", NULL, "oom", 3);
        return;
    }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    send_http_response(fd, 200, "OK", "text/plain; charset=utf-8", extra, buf, got);
    free(buf);
}

static void handle_api_terminate(const WebUIBridge *bridge, int fd) {
    if (bridge && bridge->terminate) {
        send_json(fd, 200, "OK", "{\"ok\":true}");
        bridge->terminate(bridge->ctx);
        return;
    }
    send_json_error(fd, 501, "Not Implemented", "terminate unavailable");
}

static void handle_api_logs_clear(const WebUIBridge *bridge, int fd) {
    if (bridge && bridge->clear_logs && bridge->clear_logs(bridge->ctx)) {
        send_json(fd, 200, "OK", "{\"ok\":true}");
        return;
    }
    send_json_error(fd, 500, "Internal Server Error", "failed to clear session log");
}

// ---------------------------------------------------------------------------
// Top-Level HTTP Connection Handler
// ---------------------------------------------------------------------------
void webui_handle_http_client(const WebUIBridge *bridge, int fd,
                              const char *initial_buf, size_t initial_len) {
    // Allow generous timeout for browser uploads/downloads
    ps5_set_sock_timeout_ms(fd, 30000);

    size_t buf_cap = 4096;
    if (initial_len + 1024 > buf_cap)
        buf_cap = initial_len + 1024;
    unsigned char *buf = (unsigned char *)malloc(buf_cap);
    if (!buf)
        return;

    size_t buf_len = 0;
    if (initial_buf && initial_len > 0) {
        memcpy(buf, initial_buf, initial_len);
        buf_len = initial_len;
    }

    // Read until end of HTTP headers (\r\n\r\n)
    ssize_t hdr_end_idx = -1;
    while (hdr_end_idx < 0) {
        for (size_t i = 0; i + 4 <= buf_len; ++i) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' &&
                buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                hdr_end_idx = (ssize_t)i;
                break;
            }
        }
        if (hdr_end_idx >= 0)
            break;
        if (buf_len >= HTTP_MAX_HEADER_BYTES) {
            free(buf);
            send_json_error(fd, 431, "Request Header Fields Too Large", "headers too large");
            return;
        }
        if (buf_len + 1024 > buf_cap) {
            buf_cap *= 2;
            unsigned char *grown = (unsigned char *)realloc(buf, buf_cap);
            if (!grown) { free(buf); return; }
            buf = grown;
        }
        int n = (int)recv(fd, (char *)(buf + buf_len), (int)(buf_cap - buf_len), 0);
        if (n <= 0) {
            free(buf);
            return;
        }
        buf_len += (size_t)n;
    }

    size_t hdr_len = (size_t)hdr_end_idx;
    size_t body_offset = hdr_len + 4;
    buf[hdr_len] = '\0';

    // Parse request line: METHOD TARGET HTTP/1.x
    char method[16] = "";
    char target[1024] = "";
    {
        char *line_end = strstr((char *)buf, "\r\n");
        size_t rl_len = line_end ? (size_t)(line_end - (char *)buf) : hdr_len;
        char rl[1200];
        if (rl_len >= sizeof(rl)) rl_len = sizeof(rl) - 1;
        memcpy(rl, buf, rl_len);
        rl[rl_len] = '\0';
        char *sp1 = strchr(rl, ' ');
        if (!sp1) {
            free(buf);
            send_json_error(fd, 400, "Bad Request", "malformed request line");
            return;
        }
        *sp1 = '\0';
        snprintf(method, sizeof(method), "%.*s", (int)(sizeof(method) - 1), rl);
        char *sp2 = strchr(sp1 + 1, ' ');
        if (sp2) *sp2 = '\0';
        snprintf(target, sizeof(target), "%.*s", (int)(sizeof(target) - 1), sp1 + 1);
    }

    // Parse relevant headers
    size_t content_length = 0;
    char content_type[256] = "";
    char x_filename[256] = "";
    {
        char *cursor = strstr((char *)buf, "\r\n");
        while (cursor) {
            cursor += 2;
            if (*cursor == '\0')
                break;
            char *next = strstr(cursor, "\r\n");
            size_t len = next ? (size_t)(next - cursor) : strlen(cursor);
            if (len > 15 && ci_strncmp(cursor, "Content-Length:", 15) == 0) {
                content_length = (size_t)strtoull(cursor + 15, NULL, 10);
            } else if (len > 13 && ci_strncmp(cursor, "Content-Type:", 13) == 0) {
                const char *v = cursor + 13;
                while (*v == ' ' || *v == '\t') ++v;
                size_t vl = next ? (size_t)(next - v) : strlen(v);
                if (vl >= sizeof(content_type)) vl = sizeof(content_type) - 1;
                memcpy(content_type, v, vl);
                content_type[vl] = '\0';
            } else if (len > 11 && ci_strncmp(cursor, "X-Filename:", 11) == 0) {
                const char *v = cursor + 11;
                while (*v == ' ' || *v == '\t') ++v;
                size_t vl = next ? (size_t)(next - v) : strlen(v);
                if (vl >= sizeof(x_filename)) vl = sizeof(x_filename) - 1;
                memcpy(x_filename, v, vl);
                x_filename[vl] = '\0';
            }
            cursor = next;
        }
    }

    if (content_length > HTTP_MAX_BODY_BYTES) {
        free(buf);
        send_json_error(fd, 413, "Payload Too Large", "request body exceeds 64MB limit");
        return;
    }

    // Read full request body
    unsigned char *body = NULL;
    size_t body_have = (buf_len > body_offset) ? (buf_len - body_offset) : 0;
    if (content_length > 0) {
        body = (unsigned char *)malloc(content_length + 1);
        if (!body) {
            free(buf);
            send_json_error(fd, 500, "Internal Server Error", "out of memory");
            return;
        }
        size_t initial_copy = body_have < content_length ? body_have : content_length;
        if (initial_copy > 0)
            memcpy(body, buf + body_offset, initial_copy);
        size_t got = initial_copy;
        while (got < content_length) {
            size_t chunk = content_length - got;
            if (chunk > 65536) chunk = 65536;
            int n = (int)recv(fd, (char *)(body + got), (int)chunk, 0);
            if (n <= 0) {
                free(body);
                free(buf);
                return;
            }
            got += (size_t)n;
        }
        body[content_length] = '\0';
    }
    free(buf);

    // Split target into path and query
    char path[1024];
    char query[1024] = "";
    char *qmark = strchr(target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, target, plen);
        path[plen] = '\0';
        snprintf(query, sizeof(query), "%s", qmark + 1);
    } else {
        snprintf(path, sizeof(path), "%s", target);
    }

    // Route HTTP request
    if (strcmp(method, "OPTIONS") == 0) {
        send_http_response(fd, 204, "No Content", "text/plain", NULL, NULL, 0);
    } else if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        bool is_head = (strcmp(method, "HEAD") == 0);
        if (strcmp(path, "/") == 0 || strcmp(path, "/web") == 0 || strcmp(path, "/web/") == 0) {
            size_t html_len = strlen(kWebUIHtml);
            send_http_response(fd, 200, "OK", "text/html; charset=utf-8",
                               "Cache-Control: no-cache\r\n",
                               is_head ? NULL : kWebUIHtml,
                               html_len);
        } else if (strcmp(path, "/web/logo.png") == 0 || strcmp(path, "/favicon.ico") == 0) {
            size_t logo_len = 0;
            const uint8_t *logo = chronic_logo_png_data(&logo_len);
            if (logo && logo_len > 0) {
                send_http_response(fd, 200, "OK", "image/png",
                                   "Cache-Control: public, max-age=86400\r\n",
                                   is_head ? NULL : logo, logo_len);
            } else {
                send_http_response(fd, 404, "Not Found", "text/plain", NULL, "logo not found", 14);
            }
        } else if (strcmp(path, "/web/api/status") == 0) {
            handle_api_status(bridge, fd);
        } else if (strcmp(path, "/web/api/settings") == 0) {
            handle_api_settings_get(bridge, fd);
        } else if (strcmp(path, "/web/api/toast-config") == 0) {
            handle_api_toast_config_get(bridge, fd);
        } else if (strcmp(path, "/web/api/games") == 0) {
            handle_api_games(bridge, fd);
        } else if (strcmp(path, "/web/api/icon") == 0) {
            handle_api_icon(fd, query);
        } else if (strcmp(path, "/web/api/profile") == 0) {
            handle_api_profile_get(bridge, fd, query);
        } else if (strcmp(path, "/web/api/browse") == 0) {
            handle_api_browse(fd, query);
        } else if (strcmp(path, "/web/api/logs") == 0) {
            handle_api_logs_get(fd, query);
        } else {
            send_json_error(fd, 404, "Not Found", "route not found");
        }
    } else if (strcmp(method, "POST") == 0) {
        const char *body_str = body ? (const char *)body : "";
        if (strcmp(path, "/web/api/profile") == 0) {
            handle_api_profile_post(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/upload") == 0) {
            handle_api_upload(fd, query, content_type, x_filename, body, content_length);
        } else if (strcmp(path, "/web/api/rename") == 0) {
            handle_api_rename(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/delete") == 0) {
            handle_api_delete(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/inject") == 0) {
            handle_api_inject(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/inject-profile") == 0) {
            handle_api_inject_profile(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/eject") == 0) {
            handle_api_eject(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/kill") == 0) {
            handle_api_kill(bridge, fd);
        } else if (strcmp(path, "/web/api/launch") == 0) {
            handle_api_launch(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/watch") == 0) {
            handle_api_watch(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/settings") == 0) {
            handle_api_settings_post(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/toast-config") == 0) {
            handle_api_toast_config_post(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/restart") == 0) {
            handle_api_restart(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/safemode") == 0) {
            handle_api_safemode(bridge, fd, body_str);
        } else if (strcmp(path, "/web/api/terminate") == 0) {
            handle_api_terminate(bridge, fd);
        } else if (strcmp(path, "/web/api/logs/clear") == 0) {
            handle_api_logs_clear(bridge, fd);
        } else {
            send_json_error(fd, 404, "Not Found", "route not found");
        }
    } else {
        send_json_error(fd, 405, "Method Not Allowed", "only GET and POST are supported");
    }

    free(body);
}
