/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Cached read of the contributor verdicts ledger for Agent REST. */
#include "boot_agent_rest_contrib_stats_internal.h"

#include "config/boot_agent_rest.h"
#include "base/safe_alloc.h"
#include "util/sync.h"

#include <errno.h>
#include <stdint.h>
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
#endif

#define CS_FILE_MAX (256 * 1024)

enum cs_kind { CS_BAD = 0, CS_GONE = 1, CS_FILE = 2 };

struct cs_meta {
    int missing;
    int64_t mtime;
    int64_t mtime_ns;
    int64_t bytes;
};

struct cs_cache {
    int ready, missing;
    int64_t mtime, mtime_ns, bytes;
    char path[4096];
    struct zcl_contrib_stats_ledger ledger;
};

static zcl_mutex_t g_mu;
static zcl_once_t g_once = ZCL_ONCE_INIT;
static struct cs_cache g_cache;

static bool cs_fit(char *dst, size_t cap, const char *fmt, const char *dir)
{
    int n = snprintf(dst, cap, fmt, dir);
    return n > 0 && (size_t)n < cap;
}

bool boot_agent_rest_contrib_stats_path(const struct rpc_http_rest_request *req,
                                        char *dst, size_t cap)
{
    const char *env;
    const char *xdg;
    /* Operator override, matching api_controller_contrib.c. An empty
     * value keeps the datadir and XDG resolution below. */
    env = getenv("Z23_CONTRIB_VERDICTS_FILE");
    if (env && env[0])
        return cs_fit(dst, cap, "%s", env);
    if (req->datadir && req->datadir[0])
        return cs_fit(dst, cap, "%s/contrib/verdicts.jsonl", req->datadir);
    xdg = getenv("XDG_STATE_HOME");
    if (!xdg || !xdg[0]) { dst[0] = '\0'; return true; }
    return cs_fit(dst, cap, "%s/z23/contrib-verdicts.jsonl", xdg);
}

static void cs_mu_init(void)
{
    zcl_mutex_init(&g_mu);
}

static bool cs_lock(void)
{
    if (!zcl_once_call(&g_once, cs_mu_init)) return false;
    zcl_mutex_lock(&g_mu);
    return true;
}

static void cs_unlock(void)
{
    zcl_mutex_unlock(&g_mu);
}

static int64_t cs_nsec(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_nsec;
#elif defined(_WIN32)
    (void)st;
    return 0;
#else
    return (int64_t)st->st_mtim.tv_nsec;
#endif
}

#ifdef _WIN32
static bool cs_reparse(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}
#endif

static enum cs_kind cs_kind_of(const char *path, struct stat *st)
{
#ifdef _WIN32
    if (cs_reparse(path)) return CS_BAD;
    if (stat(path, st) != 0) return errno == ENOENT ? CS_GONE : CS_BAD;
#else
    if (lstat(path, st) != 0) return errno == ENOENT ? CS_GONE : CS_BAD;
#endif
    return S_ISREG(st->st_mode) ? CS_FILE : CS_BAD;
}

static bool cs_meta(const char *path, struct cs_meta *meta)
{
    struct stat st;
    enum cs_kind kind;
    memset(meta, 0, sizeof *meta);
    if (!path || !path[0]) { meta->missing = 1; return true; }
    kind = cs_kind_of(path, &st);
    if (kind == CS_GONE) { meta->missing = 1; return true; }
    if (kind != CS_FILE || st.st_size < 0) return false;
    if ((unsigned long long)st.st_size > (unsigned long long)CS_FILE_MAX) return false;
    meta->mtime = (int64_t)st.st_mtime;
    meta->mtime_ns = cs_nsec(&st);
    meta->bytes = (int64_t)st.st_size;
    return true;
}

static bool cs_read(const char *path, int64_t bytes, char **out, size_t *len)
{
    FILE *fp;
    char *buf;
    size_t got = 0;
    *out = NULL;
    *len = 0;
    if (bytes < 0) return false;
    fp = fopen(path, "rb");
    if (!fp) return false;
    buf = zcl_malloc((size_t)bytes + 1, "contrib.rest.file");
    if (!buf) { fclose(fp); return false; }
    if (bytes > 0) got = fread(buf, 1, (size_t)bytes, fp);
    fclose(fp);
    if (got != (size_t)bytes) { free(buf); return false; }
    buf[bytes] = '\0';
    *out = buf;
    *len = (size_t)bytes;
    return true;
}

static bool cs_store(const char *path, const struct cs_meta *meta, const char *text, size_t len)
{
    struct zcl_contrib_stats_ledger *ledger = &g_cache.ledger;
    size_t n;
    g_cache.ready = 0;
    zcl_contrib_stats_ledger_reset(ledger);
    if (!meta->missing && !zcl_contrib_stats_ingest_jsonl(ledger, text, len)) return false;
    if (!zcl_contrib_stats_finalize(ledger)) return false;
    n = strlen(path);
    if (n >= sizeof g_cache.path) return false;
    memcpy(g_cache.path, path, n + 1);
    g_cache.mtime = meta->mtime;
    g_cache.mtime_ns = meta->mtime_ns;
    g_cache.bytes = meta->bytes;
    g_cache.missing = meta->missing;
    g_cache.ready = 1;
    return true;
}

static bool cs_same(const struct cs_meta *meta)
{
    if (g_cache.missing != meta->missing) return false;
    if (meta->missing) return true;
    return g_cache.mtime == meta->mtime && g_cache.mtime_ns == meta->mtime_ns &&
           g_cache.bytes == meta->bytes;
}

static bool cs_copy_hit(const char *path, const struct cs_meta *meta,
                        struct zcl_contrib_stats_ledger *out)
{
    if (!g_cache.ready || strcmp(g_cache.path, path) != 0 || !cs_same(meta)) return false;
    *out = g_cache.ledger;
    return true;
}

static bool cs_load_locked(const char *path, const struct cs_meta *meta, const char *text,
                           size_t len, struct zcl_contrib_stats_ledger *out)
{
    if (cs_copy_hit(path, meta, out)) return true;
    if (!cs_store(path, meta, text, len)) return false;
    *out = g_cache.ledger;
    return true;
}

bool boot_agent_rest_contrib_stats_load(const struct rpc_http_rest_request *req,
                                        struct zcl_contrib_stats_ledger *out)
{
    char path[4096];
    if (!req || !out) return false;
    path[0] = '\0';
    if (!boot_agent_rest_contrib_stats_path(req, path, sizeof path)) return false;
    return boot_agent_rest_contrib_stats_snapshot(path, out);
}

bool boot_agent_rest_contrib_stats_snapshot(const char *path,
                                            struct zcl_contrib_stats_ledger *out)
{
    struct cs_meta meta;
    char *text = NULL;
    size_t len = 0;
    bool hit, ok;
    if (!cs_meta(path, &meta)) return false;
    if (!cs_lock()) return false;
    hit = cs_copy_hit(path, &meta, out);
    cs_unlock();
    if (hit) return true;
    if (!meta.missing && !cs_read(path, meta.bytes, &text, &len)) return false;
    if (!cs_lock()) { free(text); return false; }
    ok = cs_load_locked(path, &meta, text, len, out);
    cs_unlock();
    free(text);
    return ok;
}
