/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Symlink-safe contrib ledger reads and public JSON responses. */
#include "api_controller_internal.h"
#include "api_controller_contrib_internal.h"

#include "controllers/web_form.h"
#include "json/json.h"
#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#include <windows.h>
#ifndef S_ISREG
#define S_ISREG(mode_) (((mode_) & _S_IFMT) == _S_IFREG)
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#endif

static const char ac_json_400[] =
    "HTTP/1.1 400 Bad Request\r\n"
    "Content-Type: application/json; charset=utf-8\r\n"
    "Access-Control-Allow-Origin: *\r\n"
    "Connection: close\r\n\r\n";


static bool ac_fit(char *dst, size_t cap, const char *fmt, const char *dir)
{
    int n = snprintf(dst, cap, fmt, dir);
    if (n > 0 && (size_t)n < cap) return true;
    if (cap > 0) dst[0] = '\0';
    return false;
}

/* Operator state files sit outside the canonical datadir. An empty
 * value keeps the datadir, XDG, and HOME resolution below. */
static bool ac_env_file(char *dst, size_t cap, const char *name)
{
    const char *env = getenv(name);
    if (!env || !env[0]) return false;
    (void)ac_fit(dst, cap, "%s", env);
    return true;
}

void api_contrib_verdicts_path(char *dst, size_t cap)
{
    const char *dir = g_api_ctx.datadir;
    const char *xdg;
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (ac_env_file(dst, cap, "Z23_CONTRIB_VERDICTS_FILE")) return;
    if (dir && dir[0]) {
        (void)ac_fit(dst, cap, "%s/contrib/verdicts.jsonl", dir);
        return;
    }
    xdg = getenv("XDG_STATE_HOME");
    if (!xdg || !xdg[0]) return;
    (void)ac_fit(dst, cap, "%s/z23/contrib-verdicts.jsonl", xdg);
}

void api_contrib_jobs_path(char *dst, size_t cap)
{
    const char *dir = g_api_ctx.datadir;
    const char *xdg;
    const char *home;
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (ac_env_file(dst, cap, "Z23_CONTRIB_JOBS_FILE")) return;
    if (dir && dir[0]) {
        (void)ac_fit(dst, cap, "%s/contrib/jobs.jsonl", dir);
        return;
    }
    xdg = getenv("XDG_STATE_HOME");
    if (xdg && xdg[0]) {
        (void)ac_fit(dst, cap, "%s/z23/contrib/jobs.jsonl", xdg);
        return;
    }
    home = getenv("HOME");
    if (!home || !home[0]) return;
    (void)ac_fit(dst, cap, "%s/.local/state/z23/contrib/jobs.jsonl", home);
}

#ifdef _WIN32
static bool ac_reparse(const char *file)
{
    DWORD bits = GetFileAttributesA(file);
    if (bits == INVALID_FILE_ATTRIBUTES) return false;
    return (bits & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}
#endif

static bool ac_regular(const char *path, struct stat *st)
{
#ifdef _WIN32
    if (ac_reparse(path)) return false;
    if (stat(path, st) != 0) return false;
#else
    if (lstat(path, st) != 0) return false;
#endif
    if (!S_ISREG(st->st_mode) || st->st_size < 0) return false;
    if ((unsigned long long)st->st_size > (unsigned long long)API_CONTRIB_FILE_MAX)
        return false;
    return true;
}

static enum api_contrib_load_kind ac_slurp(FILE *fp, int64_t bytes, char **text,
                                          size_t *len)
{
    char *buf;
    size_t got = 0;
    buf = zcl_malloc((size_t)bytes + 1, "api.contrib.file");
    if (!buf) {
        fclose(fp);
        return API_CONTRIB_LOAD_OOM;
    }
    if (bytes > 0) got = fread(buf, 1, (size_t)bytes, fp);
    fclose(fp);
    if (got != (size_t)bytes || memchr(buf, '\0', (size_t)bytes) != NULL) {
        free(buf);
        return API_CONTRIB_LOAD_EMPTY;
    }
    buf[bytes] = '\0';
    *text = buf;
    *len = (size_t)bytes;
    return API_CONTRIB_LOAD_OK;
}

#ifndef _WIN32
static bool ac_opened(int fd, int64_t *bytes)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) || st.st_size < 0) return false;
    if ((unsigned long long)st.st_size > (unsigned long long)API_CONTRIB_FILE_MAX)
        return false;
    *bytes = (int64_t)st.st_size;
    return true;
}

static FILE *ac_open(const char *path, int64_t *bytes)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    FILE *fp;
    if (fd < 0) return NULL;
    if (!ac_opened(fd, bytes)) {
        close(fd);
        return NULL;
    }
    fp = fdopen(fd, "rb");
    if (!fp) close(fd);
    return fp;
}
#endif

static enum api_contrib_load_kind ac_read(const char *path, int64_t bytes,
                                         char **text, size_t *len)
{
    FILE *fp;
    if (bytes < 0) return API_CONTRIB_LOAD_EMPTY;
#ifdef _WIN32
    fp = fopen(path, "rb");
#else
    fp = ac_open(path, &bytes);
#endif
    if (!fp) return API_CONTRIB_LOAD_EMPTY;
    return ac_slurp(fp, bytes, text, len);
}

enum api_contrib_load_kind api_contrib_load(const char *path, char **text,
                                            size_t *len)
{
    struct stat st;
    if (!text || !len) return API_CONTRIB_LOAD_EMPTY;
    *text = NULL;
    *len = 0;
    if (!path || !path[0] || !ac_regular(path, &st)) return API_CONTRIB_LOAD_EMPTY;
    return ac_read(path, (int64_t)st.st_size, text, len);
}

static bool ac_pair(const char *start, size_t len, api_contrib_apply_fn apply,
                    void *ctx)
{
    char key[33];
    char value[81];
    const char *eq = memchr(start, '=', len);
    size_t klen, vlen;
    if (!eq || !apply) return false;
    klen = (size_t)(eq - start);
    vlen = len - klen - 1;
    if (!web_form_url_decode(key, sizeof key, start, klen)) return false;
    value[0] = '\0';
    if (vlen > 0 && !web_form_url_decode(value, sizeof value, eq + 1, vlen))
        return false;
    return apply(ctx, key, value);
}

bool api_contrib_limit_1_100(const char *text, int *out)
{
    size_t n = 0;
    int v = 0;
    if (!text || !out || text[0] < '1' || text[0] > '9') return false;
    while (text[n] >= '0' && text[n] <= '9') {
        if (n >= 3) return false;
        v = (v * 10) + (int)(text[n] - '0');
        n++;
    }
    if (text[n] != '\0' || v < 1 || v > 100) return false;
    *out = v;
    return true;
}

bool api_contrib_query_walk(const char *query, api_contrib_apply_fn apply,
                            void *ctx)
{
    const char *p = query ? query : "";
    while (*p) {
        size_t len = strcspn(p, "&");
        if (!ac_pair(p, len, apply, ctx)) return false;
        p += len;
        if (*p) p++;
    }
    return true;
}

size_t api_contrib_reject(uint8_t *response, size_t response_max,
                          const char *message)
{
    return api_json_error(response, response_max, ac_json_400, message);
}

static int ac_headers(char *dst, size_t cap, const char *status, size_t blen,
                      const char *etag)
{
    if (etag && etag[0]) {
        return snprintf(dst, cap,
            "HTTP/1.1 %s\r\n"
            "Content-Type: application/json\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Cache-Control: no-cache\r\n"
            "ETag: %s\r\n"
            "Connection: close\r\n"
            "Content-Length: %zu\r\n\r\n",
            status ? status : "200 OK", etag, blen);
    }
    return snprintf(dst, cap,
        "HTTP/1.1 %s\r\n"
        "Content-Type: application/json\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n"
        "Content-Length: %zu\r\n\r\n",
        status ? status : "200 OK", blen);
}

size_t api_contrib_send(uint8_t *response, size_t response_max,
                        const char *status, const struct json_value *body,
                        const char *etag)
{
    char headers[384];
    size_t blen, hlen;
    int hn;
    if (!response || response_max == 0 || !body) return 0;
    blen = json_write(body, NULL, 0);
    hn = ac_headers(headers, sizeof headers, status, blen, etag);
    if (hn < 0 || (size_t)hn >= sizeof headers) return 0;
    hlen = (size_t)hn;
    if (blen > SIZE_MAX - hlen - 1 || hlen + blen + 1 > response_max) {
        return api_json_error(response, response_max, JSON_500_HEADERS,
            "The requested data could not fit in the response.");
    }
    memcpy(response, headers, hlen);
    json_write(body, (char *)response + hlen, response_max - hlen);
    return hlen + blen;
}


static bool ac_route(const char *path, const char **query, const char *base)
{
    size_t n;
    if (!path || !base || !query) return false;
    n = strlen(base);
    if (strcmp(path, base) == 0) {
        *query = "";
        return true;
    }
    if (strncmp(path, base, n) == 0 && path[n] == '?') {
        *query = path + n + 1;
        return true;
    }
    return false;
}

size_t api_serve_contrib(const char *path, uint8_t *response,
                         size_t response_max)
{
    const char *query = "";
    if (ac_route(path, &query, "/api/contrib/leaderboard"))
        return api_contrib_serve_stats(query, false, response, response_max);
    if (ac_route(path, &query, "/api/contrib/me"))
        return api_contrib_serve_stats(query, true, response, response_max);
    if (ac_route(path, &query, "/api/contrib/jobs"))
        return api_serve_contrib_jobs(query, response, response_max);
    if (ac_route(path, &query, "/api/contrib/missions"))
        return api_serve_contrib_missions(query, response, response_max);
    if (ac_route(path, &query, "/api/contrib/badge.svg"))
        return api_serve_contrib_badge(query, response, response_max);
    return api_json_error(response, response_max, JSON_404_HEADERS,
                          "Unknown API endpoint");
}
