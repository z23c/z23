/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Symlink-safe cached read of contrib/jobs.jsonl for Agent REST. */
#include "boot_agent_rest_contrib_jobs_internal.h"

#include "config/boot_agent_rest.h"
#include "base/safe_alloc.h"
#include "json/json.h"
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

#define CJ_FILE_MAX (256 * 1024)
#define CJ_JOBS_MAX 256

enum cj_kind { CJ_BAD = 0, CJ_GONE = 1, CJ_FILE = 2 };

struct cj_meta {
    int missing;
    int64_t mtime;
    int64_t mtime_ns;
    int64_t bytes;
    uint64_t ino;
    uint64_t dev;
};

struct cj_cache {
    int ready;
    int missing;
    int64_t mtime, mtime_ns, bytes;
    uint64_t ino, dev;
    size_t count;
    char path[4096];
    struct zcl_contrib_job *jobs;
};

static zcl_mutex_t g_mu;
static zcl_once_t g_once = ZCL_ONCE_INIT;
static struct cj_cache g_cache;

static bool cj_fit(char *dst, size_t cap, const char *fmt, const char *dir)
{
    int n = snprintf(dst, cap, fmt, dir);
    return n > 0 && (size_t)n < cap;
}

bool boot_agent_rest_contrib_jobs_path(const struct rpc_http_rest_request *req,
                                      char *dst, size_t cap)
{
    const char *env;
    const char *xdg;
    const char *home;
    /* Operator override, matching api_controller_contrib.c. An empty
     * value keeps the datadir, XDG, and HOME resolution below. */
    env = getenv("Z23_CONTRIB_JOBS_FILE");
    if (env && env[0])
        return cj_fit(dst, cap, "%s", env);
    if (req->datadir && req->datadir[0])
        return cj_fit(dst, cap, "%s/contrib/jobs.jsonl", req->datadir);
    xdg = getenv("XDG_STATE_HOME");
    if (xdg && xdg[0])
        return cj_fit(dst, cap, "%s/z23/contrib/jobs.jsonl", xdg);
    home = getenv("HOME");
    if (!home || !home[0]) {
        dst[0] = '\0';
        return true;
    }
    return cj_fit(dst, cap, "%s/.local/state/z23/contrib/jobs.jsonl", home);
}

static void cj_mu_init(void)
{
    zcl_mutex_init(&g_mu);
}

static bool cj_lock(void)
{
    if (!zcl_once_call(&g_once, cj_mu_init)) return false;
    zcl_mutex_lock(&g_mu);
    return true;
}

static void cj_unlock(void)
{
    zcl_mutex_unlock(&g_mu);
}

static int64_t cj_nsec(const struct stat *st)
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
static bool cj_reparse(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}
#endif

static enum cj_kind cj_kind_of(const char *path, struct stat *st)
{
#ifdef _WIN32
    if (cj_reparse(path)) return CJ_BAD;
    if (stat(path, st) != 0) return errno == ENOENT ? CJ_GONE : CJ_BAD;
#else
    if (lstat(path, st) != 0) return errno == ENOENT ? CJ_GONE : CJ_BAD;
#endif
    return S_ISREG(st->st_mode) ? CJ_FILE : CJ_BAD;
}

static bool cj_meta(const char *path, struct cj_meta *meta)
{
    struct stat st;
    enum cj_kind kind;
    memset(meta, 0, sizeof *meta);
    if (!path || !path[0]) {
        meta->missing = 1;
        return true;
    }
    kind = cj_kind_of(path, &st);
    if (kind == CJ_GONE) {
        meta->missing = 1;
        return true;
    }
    if (kind != CJ_FILE || st.st_size < 0) return false;
    if ((unsigned long long)st.st_size > (unsigned long long)CJ_FILE_MAX)
        return false;
    meta->mtime = (int64_t)st.st_mtime;
    meta->mtime_ns = cj_nsec(&st);
    meta->bytes = (int64_t)st.st_size;
    meta->ino = (uint64_t)st.st_ino;
    meta->dev = (uint64_t)st.st_dev;
    return true;
}

static bool cj_read(const char *path, int64_t bytes, char **out, size_t *len)
{
    FILE *fp;
    char *buf;
    size_t got = 0;
    *out = NULL;
    *len = 0;
    if (bytes < 0) return false;
    fp = fopen(path, "rb");
    if (!fp) return false;
    buf = zcl_malloc((size_t)bytes + 1, "contrib.jobs.file");
    if (!buf) {
        fclose(fp);
        return false;
    }
    if (bytes > 0) got = fread(buf, 1, (size_t)bytes, fp);
    fclose(fp);
    if (got != (size_t)bytes || memchr(buf, '\0', (size_t)bytes)) {
        free(buf);
        return false;
    }
    buf[bytes] = '\0';
    *out = buf;
    *len = (size_t)bytes;
    return true;
}

static bool cj_slots(void)
{
    if (g_cache.jobs) return true;
    g_cache.jobs = zcl_malloc(CJ_JOBS_MAX * sizeof *g_cache.jobs, "contrib.jobs.cache");
    return g_cache.jobs != NULL;
}

static int cj_find(const struct zcl_contrib_job *jobs, size_t n, const char *id)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(jobs[i].card_id, id) == 0) return (int)i;
    return -1;
}

static bool cj_line(const char *p, size_t n, struct zcl_contrib_job *job)
{
    struct json_value obj;
    char err[64];
    bool ok;
    json_init(&obj);
    ok = json_read(&obj, p, n) && obj.type == JSON_OBJ &&
         zcl_contrib_job_parse(&obj, job, err, sizeof err);
    json_free(&obj);
    return ok;
}

static bool cj_take(struct zcl_contrib_job *jobs, size_t *n,
                    const char *p, size_t len)
{
    struct zcl_contrib_job job;
    int at;
    memset(&job, 0, sizeof job);
    if (!len || !cj_line(p, len, &job)) return true;
    at = cj_find(jobs, *n, job.card_id);
    if (at >= 0) {
        jobs[at] = job;
        return true;
    }
    if (*n >= CJ_JOBS_MAX) return false;
    jobs[*n] = job;
    (*n)++;
    return true;
}

static int cj_cmp(const void *va, const void *vb)
{
    const struct zcl_contrib_job *a = va;
    const struct zcl_contrib_job *b = vb;
    if ((int)a->difficulty != (int)b->difficulty)
        return (int)a->difficulty < (int)b->difficulty ? -1 : 1;
    if (a->est_tokens != b->est_tokens)
        return a->est_tokens < b->est_tokens ? -1 : 1;
    return strcmp(a->card_id, b->card_id);
}

static bool cj_ingest(struct zcl_contrib_job *jobs, size_t *n,
                      const char *text, size_t len)
{
    size_t i = 0;
    *n = 0;
    while (i < len) {
        size_t start = i;
        size_t nlen;
        while (i < len && text[i] != '\n') i++;
        nlen = i - start;
        if (nlen && text[start + nlen - 1] == '\r') nlen--;
        if (!cj_take(jobs, n, text + start, nlen)) return false;
        if (i < len) i++;
    }
    if (*n > 1) qsort(jobs, *n, sizeof *jobs, cj_cmp);
    return true;
}

static bool cj_store(const char *path, const struct cj_meta *meta,
                     const char *text, size_t len)
{
    size_t n = 0;
    size_t pn;
    g_cache.ready = 0;
    if (!cj_slots()) return false;
    if (!meta->missing && !cj_ingest(g_cache.jobs, &n, text, len)) return false;
    pn = strlen(path);
    if (pn >= sizeof g_cache.path) return false;
    memcpy(g_cache.path, path, pn + 1);
    g_cache.mtime = meta->mtime;
    g_cache.mtime_ns = meta->mtime_ns;
    g_cache.bytes = meta->bytes;
    g_cache.ino = meta->ino;
    g_cache.dev = meta->dev;
    g_cache.missing = meta->missing;
    g_cache.count = meta->missing ? 0 : n;
    g_cache.ready = 1;
    return true;
}

static bool cj_same(const struct cj_meta *meta)
{
    if (g_cache.missing != meta->missing) return false;
    if (meta->missing) return true;
    return g_cache.mtime == meta->mtime && g_cache.mtime_ns == meta->mtime_ns &&
           g_cache.bytes == meta->bytes && g_cache.ino == meta->ino &&
           g_cache.dev == meta->dev;
}

static bool cj_export(struct zcl_contrib_job **out, size_t *count)
{
    size_t n = g_cache.count;
    struct zcl_contrib_job *copy = NULL;
    if (!g_cache.ready) return false;
    if (n > 0) {
        copy = zcl_malloc(n * sizeof *copy, "contrib.jobs.copy");
        if (!copy) return false;
        memcpy(copy, g_cache.jobs, n * sizeof *copy);
    }
    *out = copy;
    *count = n;
    return true;
}

static bool cj_copy_hit(const char *path, const struct cj_meta *meta,
                        struct zcl_contrib_job **out, size_t *count)
{
    if (!g_cache.ready || strcmp(g_cache.path, path) != 0 || !cj_same(meta))
        return false;
    return cj_export(out, count);
}

static bool cj_load_locked(const char *path, const struct cj_meta *meta,
                           const char *text, size_t len,
                           struct zcl_contrib_job **out, size_t *count)
{
    if (cj_copy_hit(path, meta, out, count)) return true;
    if (!cj_store(path, meta, text, len)) return false;
    return cj_export(out, count);
}

bool boot_agent_rest_contrib_jobs_snapshot(const char *path,
                                          struct zcl_contrib_job **out,
                                          size_t *count)
{
    struct cj_meta meta;
    char *text = NULL;
    size_t len = 0;
    bool hit, ok;
    *out = NULL;
    *count = 0;
    if (!cj_meta(path, &meta)) return false;
    if (!cj_lock()) return false;
    hit = cj_copy_hit(path, &meta, out, count);
    cj_unlock();
    if (hit) return true;
    if (!meta.missing && !cj_read(path, meta.bytes, &text, &len)) return false;
    if (!cj_lock()) {
        free(text);
        return false;
    }
    ok = cj_load_locked(path, &meta, text, len, out, count);
    cj_unlock();
    free(text);
    return ok;
}
