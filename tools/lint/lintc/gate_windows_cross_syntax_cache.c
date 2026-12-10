/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: sha256 and the per-TRANSLATION-UNIT result cache for the
 * check-windows-cross-syntax gate, ported from tools/lint/tu_result_cache.sh
 * (deleted). Each entry is <cache>/<gate>/<salt>/<src>.<sha>: line 1 is
 * "<rc> <haslog>", the byte-exact compiler log follows. The salt folds the
 * gate identity, the production source files, the compiler version line, the sha256 of
 * the compiler binary itself (realpath), the flag list and the include-set digest of the whole tree, so a hit replays
 * exactly what a fresh compile would have written. Fail-safe, not
 * fail-open: every failure mode disables the cache with a reason; none can
 * turn a red gate green.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utime.h>
#include "lintc.h"
#include "base/hex.h"
#include "zsha256/zsha256.h"
#include "gate_windows_cross_syntax_priv.h"

/* ── mkdir -p ───────────────────────────────────────────────────────── */

static int wcs_mkdir_one(const char *path)
{
    if (mkdir(path, 0755) == 0) return 0;
    if (errno != EEXIST) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) return 0;
    errno = ENOTDIR;
    return -1;
}

int wcs_mkdirs_p(const char *path)
{
    char tmp[WCS_PATH];
    size_t n = strlen(path);
    if (n >= sizeof tmp) return -1;
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) return 0;
        errno = ENOTDIR;
        return -1;
    }
    if (errno != ENOENT) return -1;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (wcs_mkdir_one(tmp) != 0) return -1;
            tmp[i] = '/';
        }
    }
    if (wcs_mkdir_one(tmp) != 0) return -1;
    return 0;
}

/* ── cache state ────────────────────────────────────────────────────── */

static int c_on;
static char c_reason[256];
static char c_dir[WCS_PATH];
static int c_generation_lock = -1;
static char c_stats[WCS_PATH];
static unsigned c_tmp_seq;

static void c_off(const char *reason)
{
    if (wcs_copy(c_reason, sizeof c_reason, reason))
        (void)wcs_copy(c_reason, sizeof c_reason, "cache disabled: reason "
                       "exceeds the state buffer");
    c_on = 0;
}

/* Formats a disable reason; a too-long reason still disables the cache. */
static void c_off_fmt(const char *fmt, const char *arg)
{
    char why[WCS_PATH + 128];
    if (ovf(snprintf(why, sizeof why, fmt, arg), sizeof why))
        c_off("cache disabled: reason exceeds the state buffer");
    else
        c_off(why);
}

int wcs_cache_on(void) { return c_on; }
const char *wcs_cache_off_reason(void) { return c_reason[0] ? c_reason : "not enabled"; }

static int env_eq(const char *name, const char *val)
{
    const char *v = getenv(name);
    return v && strcmp(v, val) == 0;
}

static int cc_version_line(const char *cc, const char *scratch, char *out,
                           size_t cap)
{
    char path[WCS_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/ccver.txt", scratch),
            sizeof path))
        return -1;
    char *argv[3] = { (char *)cc, (char *)"--version", NULL };
    wcs_run_capture(path, "/dev/null", argv);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int ok = fgets(out, (int)cap, f) != NULL;
    fclose(f);
    if (ok) {
        size_t n = strlen(out);
        while (n && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    }
    return ok && out[0] ? 0 : -1;
}

/* Resolves cc (a path, or a bare name searched on PATH) to its realpath and
 * writes the sha256 of the binary's bytes. -1 when it cannot be found or
 * read, so a compiler the cache cannot identify turns the cache off. */
static int cc_hash_real(const char *real, char out[WCS_SHA])
{
    return wcs_sha_file(real, out) == 0 && strcmp(out, "absent") != 0 ? 0 : -1;
}

static int cc_binary_sha(const char *cc, char out[WCS_SHA])
{
    char cand[WCS_PATH], real[PATH_MAX];
    if (strchr(cc, '/'))
        return realpath(cc, real) ? cc_hash_real(real, out) : -1;
    const char *path = getenv("PATH");
    for (const char *p = path ? path : ""; *p;) {
        size_t n = strcspn(p, ":");
        if (n > 0 && n < sizeof cand &&
            !ovf(snprintf(cand, sizeof cand, "%.*s/%s", (int)n, p, cc),
                 sizeof cand) &&
            access(cand, X_OK) == 0 && realpath(cand, real))
            return cc_hash_real(real, out);
        p += n + (p[n] == ':');
    }
    return -1;
}

struct gen_ent { char name[256]; long mtime; bool selected; };

static int gen_cmp(const void *a, const void *b)
{
    const struct gen_ent *x = a, *y = b;
    if (x->selected != y->selected) return x->selected ? -1 : 1;
    if (x->mtime != y->mtime) return x->mtime > y->mtime ? -1 : 1;
    return strcmp(x->name, y->name);
}

/* 0 on success; -1 when the table of generations is full (readdir would
 * otherwise stop early and leave stale generations unpruned). */
static int prune_generations(const char *gate_root, const char *selected, int keep)
{
    static struct gen_ent ents[128];
    DIR *d = opendir(gate_root);
    if (!d) return 0;
    if (keep < 1) keep = 1;
    int n = 0, rc = 0;
    struct dirent *de;
    while (rc == 0 && (de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char p[WCS_PATH];
        if (ovf(snprintf(p, sizeof p, "%s/%s", gate_root, de->d_name),
                sizeof p)) {
            rc = -1;
            break;
        }
        if (!lintc_is_dir(p)) continue;
        if (n >= 128) {
            fprintf(stderr, "%s: more than 128 cached generations under %s\n",
                    k_wcs_gate, gate_root);
            rc = -1;
            break;
        }
        struct stat st;
        if (stat(p, &st) != 0) continue;
        if (wcs_copy(ents[n].name, sizeof ents[0].name, de->d_name)) {
            rc = -1;
            break;
        }
        ents[n].mtime = (long)st.st_mtime;
        /* Reserve one existing slot for this sweep, regardless of clock skew
         * or equal-second timestamp ties. Other generations remain LRU. */
        ents[n].selected = strcmp(de->d_name, selected) == 0;
        n++;
    }
    closedir(d);
    if (rc != 0) return -1;
    qsort(ents, (size_t)n, sizeof ents[0], gen_cmp);
    for (int i = keep; i < n; i++) {
        char p[WCS_PATH];
        if (ovf(snprintf(p, sizeof p, "%s/%s", gate_root, ents[i].name),
                sizeof p))
            return -1;
        rap_rm_rf(p);
    }
    return 0;
}

static int cache_gate_root(const char *gate, const char *cachedir, char *out,
                           size_t cap)
{
    const char *ov = getenv("ZCL_LINT_TU_CACHE_DIR");
    if (cachedir)
        return ovf(snprintf(out, cap, "%s/%s", cachedir, gate), cap);
    if (ov && ov[0])
        return ovf(snprintf(out, cap, "%s/%s", ov, gate), cap);
    /* Default: one store per host user, shared by every worktree, so a fresh
     * worktree with the same bytes hits. The key (salt + source sha) holds
     * no worktree path: sources and -I roots are repo-relative. */
    const char *xdg = getenv("XDG_CACHE_HOME");
    const char *home = getenv("HOME");
    if (xdg && xdg[0] == '/')
        return ovf(snprintf(out, cap, "%s/z23/lint-tu/%s", xdg, gate), cap);
    if (home && home[0] == '/')
        return ovf(snprintf(out, cap, "%s/.cache/z23/lint-tu/%s", home, gate),
                   cap);
    return ovf(snprintf(out, cap, ".cache/lint-tu/%s", gate), cap);
}

static int generations_to_keep(void)
{
    int keep = 6;
    const char *kg = getenv("ZCL_LINT_TU_CACHE_GENERATIONS");
    if (kg && kg[0]) {
        keep = atoi(kg);
        if (keep < 1) keep = 1;
    }
    return keep;
}

/* The stable gate lock is outside pruned generations. Active sweeps share it;
 * only an idle gate can take it exclusively and prune. */
void wcs_cache_release(void)
{
    if (c_generation_lock >= 0) close(c_generation_lock);
    c_generation_lock = -1;
    c_on = 0;
}

static int cache_generation_lock(const char *root, bool *exclusive)
{
    char path[WCS_PATH];
    struct stat st;
    if (wcs_mkdirs_p(root) != 0 ||
        ovf(snprintf(path, sizeof path, "%s/.generation.lock", root), sizeof path)) return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    int rc;
    do { rc = flock(fd, LOCK_EX | LOCK_NB); } while (rc != 0 && errno == EINTR);
    *exclusive = rc == 0;
    if (!*exclusive && errno != EWOULDBLOCK && errno != EAGAIN) { close(fd); return -1; }
    return fd;
}


static int cache_generation_acquire(const char *root, const char *dir,
                                    const char *salt)
{
    bool exclusive = false;
    int fd = cache_generation_lock(root, &exclusive), rc;
    struct stat st;
    if (fd < 0) return -1;
    if (exclusive && wcs_mkdirs_p(dir) != 0) { close(fd); return -1; }
    if (exclusive && prune_generations(root, salt, generations_to_keep()) != 0) {
        close(fd);
        return -2;
    }
    do { rc = flock(fd, LOCK_SH | LOCK_NB); } while (rc != 0 && errno == EINTR);
    /* A busy gate never creates another generation. A downgrade may also
     * lose the just-created directory to a peer before shared lock acquisition. */
    if (rc != 0 || stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) { close(fd); return -1; }
    c_generation_lock = fd;
    return 0;
}


static int cache_env_off(const char *cachedir)
{
    if ((!cachedir || !env_eq("ZCL_TU_CACHE_SELFTEST_FORCE", "1")) &&
        env_eq("ZCL_LINT_TU_CACHE", "0")) {
        c_off("ZCL_LINT_TU_CACHE=0");
        return 1;
    }
    return 0;
}

static int cache_producer_sha(char out[WCS_SHA])
{
    static const char *const files[] = {
        "tools/lint/lintc/gate_windows_cross_syntax_cache.c",
        "tools/lint/lintc/gate_windows_cross_syntax_digest.c",
        "tools/lint/lintc/gate_windows_cross_syntax_sweep.c",
        "tools/lint/lintc/gate_windows_cross_syntax_clang.c"
    };
    char hashes[(sizeof files / sizeof files[0]) * 64], sha[WCS_SHA];
    size_t used = 0;
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        if (wcs_sha_file(files[i], sha) != 0 || strcmp(sha, "absent") == 0)
            return -1;
        memcpy(hashes + used, sha, 64);
        used += 64;
    }
    wcs_sha_str(hashes, used, out);
    return 0;
}

/* Bind the producer implementation, gate entry point and effective flags. */
static bool cache_input_identity(const char *script_path, const char *flags_nul,
                                 char libsha[WCS_SHA], char gsha[WCS_SHA],
                                 char fsha[WCS_SHA])
{
    if (cache_producer_sha(libsha) != 0 || wcs_sha_file(script_path, gsha) != 0 ||
        strcmp(gsha, "absent") == 0 || wcs_sha_file(flags_nul, fsha) != 0 ||
        strcmp(fsha, "absent") == 0) {
        c_off("producer or flags cannot be hashed");
        return false;
    }
    return true;
}

int wcs_cache_setup(const char *gate, const char *script_path,
                    const char *cc, const char *flags_nul,
                    const char *scratch, const char *root,
                    const char *cachedir)
{
    char ccid[WCS_LINE], dg[WCS_SHA], libsha[WCS_SHA], gsha[WCS_SHA];
    char fsha[WCS_SHA], salt[WCS_SHA], input[WCS_LINE * 2], ccbin[WCS_SHA];
    char gate_root[WCS_PATH], dir[WCS_PATH];
    wcs_cache_release();
    c_dir[0] = c_stats[0] = '\0';
    if (cache_env_off(cachedir)) return 0;
    if (cc_version_line(cc, scratch, ccid, sizeof ccid) != 0) {
        c_off_fmt("'%s' printed no version line", cc);
        return 0;
    }
    if (cc_binary_sha(cc, ccbin) != 0) {
        c_off_fmt("could not hash the compiler binary '%s'", cc);
        return 0;
    }
    if (wcs_include_digest(root, dg) != 0) {
        c_off_fmt("could not digest the include set under '%s'", root);
        return 0;
    }
    if (!cache_input_identity(script_path, flags_nul, libsha, gsha, fsha)) return 0;
    if (ovf(snprintf(input, sizeof input,
                     "tu-result-cache/v3\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
                     gate, libsha, gsha, ccid, ccbin, fsha, dg),
            sizeof input)) {
        c_off("salt derivation produced no digest");
        return 0;
    }
    wcs_sha_str(input, strlen(input), salt);
    if (cache_gate_root(gate, cachedir, gate_root, sizeof gate_root))
        return 0;
    if (ovf(snprintf(dir, sizeof dir, "%s/%s", gate_root, salt), sizeof dir))
        return 0;
    int lock_result = cache_generation_acquire(gate_root, dir, salt);
    if (lock_result != 0) {
        c_off("cache generation unavailable or in use");
        return lock_result == -2 ? 2 : 0;
    }
    utime(dir, NULL);
    if (ovf(snprintf(c_stats, sizeof c_stats, "%s/tu-cache.events", scratch),
            sizeof c_stats)) { wcs_cache_release(); return 0; }
    FILE *f = fopen(c_stats, "w");
    if (!f) {
        c_off_fmt("cannot write '%s'", c_stats);
        wcs_cache_release();
        return 0;
    }
    fclose(f);
    if (wcs_copy(c_dir, sizeof c_dir, dir)) { wcs_cache_release(); return 0; }
    c_on = 1;
    return 0;
}

/* ── plan ───────────────────────────────────────────────────────────── */

static void flat_name(const char *src, char *out, size_t cap)
{
    size_t o = 0;
    for (const char *p = src; *p && o + 1 < cap; p++)
        out[o++] = isalnum((unsigned char)*p) ? *p : '_';
    out[o] = '\0';
}

int wcs_paths_for(const char *src, const char *out_dir, char *log,
                  size_t lcap, char *rc, size_t rcap)
{
    if (ovf(snprintf(log, lcap, "%s/%s.log", out_dir, src), lcap))
        return 2;
    if (ovf(snprintf(rc, rcap, "%s/%s.rc", out_dir, src), rcap))
        return 2;
    return 0;
}

int wcs_cache_entry_path(const char *src, const char *sha, char *out, size_t cap)
{
    if (ovf(snprintf(out, cap, "%s/%s.%s", c_dir, src, sha), cap))
        return 2;
    return 0;
}

static int replay_log(FILE *in, const char *log)
{
    FILE *out = fopen(log, "wb");
    if (!out) return 1;
    char buf[4096];
    size_t n;
    int failed = 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { failed = 1; break; }
    }
    if (ferror(in)) failed = 1;
    if (fclose(out) != 0) failed = 1;
    return failed;
}

static int replay_entry(FILE *in, const char *log, const char *rc,
                        int erc, int haslog)
{
    FILE *out = fopen(rc, "w");
    if (!out) return 1;
    int failed = fprintf(out, "%d\n", erc) < 0;
    if (fclose(out) != 0) failed = 1;
    if (failed) return 1;
    if (haslog) return replay_log(in, log);
    out = fopen(log, "w");
    if (!out) return 1;
    return fclose(out) != 0;
}

static bool entry_header(FILE *in, int *erc, int *haslog)
{
    char line[64];
    if (!fgets(line, sizeof line, in)) return false;
    char *sp = strchr(line, ' ');
    if (!sp) return false;
    *sp = '\0';
    const char *hl = sp + 1;
    if (!line[0]) return false;
    for (const char *c = line; *c; c++)
        if (*c < '0' || *c > '9') return false;
    errno = 0;
    char *end = NULL;
    unsigned long status = strtoul(line, &end, 10);
    if (errno == ERANGE || !end || *end || status > 255) return false;
    *erc = (int)status;
    if (!(hl[0] == '0' || hl[0] == '1') || hl[1] != '\n' || hl[2] != '\0') return false;
    *haslog = hl[0] - '0';
    return true;
}

/* 0 is a validated open stream, 1 a malformed or absent entry, 2 an I/O error. */
static int entry_open(const char *ent, FILE **stream, int *erc, int *haslog)
{
    FILE *in = fopen(ent, "rb");
    if (!in) return errno == ENOENT ? 1 : 2;
    bool valid = entry_header(in, erc, haslog);
    int ch = valid ? fgetc(in) : EOF;
    int error = ferror(in);
    if (valid && !error) {
        valid = *haslog ? ch != EOF : ch == EOF;
        if (valid && ch != EOF && ungetc(ch, in) == EOF) error = 1;
    }
    if (valid && !error) { *stream = in; return 0; }
    if (fclose(in) != 0) error = 1;
    return error ? 2 : 1;
}

static int read_list_file(const char *path, char rows[][WCS_PATH], int max)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int n = 0;
    static char line[WCS_PATH + 8];
    while (n < max && fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        if (l && line[l - 1] == '\n') line[--l] = '\0';
        if (!l) continue;
        memcpy(rows[n], line, l + 1);
        n++;
    }
    fclose(f);
    return n;
}

static int write_list_file(const char *path, char rows[][WCS_PATH], int n)
{
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    for (int i = 0; i < n; i++)
        fprintf(f, "%s\n", rows[i]);
    fclose(f);
    return 0;
}

/* Hashes every row; returns how many were present on disk. */
static int plan_hash_rows(char rows[][WCS_PATH], int n, char shas[][WCS_SHA])
{
    int hashed = 0;
    for (int i = 0; i < n; i++) {
        wcs_sha_file(rows[i], shas[i]);
        if (strcmp(shas[i], "absent") != 0) hashed++;
    }
    return hashed;
}

/* Turns the cache off for this run (every row misses) and writes the list. */
static int plan_disable(char rows[][WCS_PATH], int n, const char *miss_list,
                        int hashed)
{
    char why[128];
    if (ovf(snprintf(why, sizeof why, "hashed %d of %d source(s)", hashed, n),
            sizeof why))
        c_off("cache disabled: hash count exceeds the state buffer");
    else
        c_off(why);
    return write_list_file(miss_list, rows, n) == 0 ? 0 : 2;
}

/* Replays one row on a hit (returns 0) or appends it to the miss list
 * (returns 1). Returns 2 on overflow or a bad copy. */
static int plan_row(const char *row, const char *sha, const char *out_dir,
                    int flat, char miss[][WCS_PATH], int *nmiss)
{
    char ent[WCS_PATH], log[WCS_PATH], rc[WCS_PATH], name[WCS_PATH];
    if (wcs_cache_entry_path(row, sha, ent, sizeof ent) != 0) return 2;
    int erc = 0, haslog = 0;
    FILE *in = NULL;
    int opened = entry_open(ent, &in, &erc, &haslog);
    if (opened == 2) return 2;
    if (opened == 1) {
        if (*nmiss >= WCS_TUS || wcs_copy(miss[*nmiss], WCS_PATH, row)) {
            fprintf(stderr, "%s: miss list exceeds %d rows\n", k_wcs_gate,
                    WCS_TUS);
            return 2;
        }
        (*nmiss)++;
        return 1;
    }
    if (flat) flat_name(row, name, sizeof name);
    else if (wcs_copy(name, sizeof name, row)) { fclose(in); return 2; }
    int failed = wcs_paths_for(name, out_dir, log, sizeof log, rc, sizeof rc) != 0;
    if (!failed) failed = replay_entry(in, log, rc, erc, haslog);
    if (fclose(in) != 0) failed = 1;
    if (failed) {
        fprintf(stderr, "%s: cannot replay cache entry for %s\n", k_wcs_gate, row);
        return 2;
    }
    return 0;
}

/* Creates the cache directory that a miss will later store into. */
static int plan_mkdir_for(const char *path)
{
    char d[WCS_PATH], ent[WCS_PATH];
    const char *sl = strrchr(path, '/');
    if (!sl) return 0;
    if (ovf(snprintf(d, sizeof d, "%.*s", (int)(sl - path), path), sizeof d))
        return 2;
    if (wcs_cache_entry_path(d, "x", ent, sizeof ent) != 0) return 2;
    char *pe = strrchr(ent, '/');
    if (pe) {
        *pe = '\0';
        if (wcs_mkdirs_p(ent) != 0) return 2;
    }
    return 0;
}

static int plan_replay(char rows[][WCS_PATH], int n, const char *miss_list,
                       const char *out_dir, int flat)
{
    static char shas[WCS_TUS][WCS_SHA];
    int hashed = plan_hash_rows(rows, n, shas);
    if (hashed != n) return plan_disable(rows, n, miss_list, hashed);
    static char miss[WCS_TUS][WCS_PATH];
    int nmiss = 0, hits = 0;
    for (int i = 0; i < n; i++) {
        int r = plan_row(rows[i], shas[i], out_dir, flat, miss, &nmiss);
        if (r == 2) return 2;
        if (r == 0) hits++;
    }
    for (int i = 0; i < nmiss; i++)
        if (plan_mkdir_for(miss[i]) != 0) return 2;
    if (write_list_file(miss_list, miss, nmiss) != 0) return 2;
    FILE *f = fopen(c_stats, "a");
    if (f) { fprintf(f, "H %d\nM %d\n", hits, nmiss); fclose(f); }
    return 0;
}

int wcs_cache_plan(const char *src_list, const char *miss_list,
                   const char *out_dir, int flat)
{
    static char rows[WCS_TUS][WCS_PATH];
    int n = read_list_file(src_list, rows, WCS_TUS);
    if (n < 0) return 2;
    if (!c_on) return write_list_file(miss_list, rows, n) == 0 ? 0 : 2;
    return plan_replay(rows, n, miss_list, out_dir, flat);
}

/* ── worker side ────────────────────────────────────────────────────── */

static void cache_event(const char *e)
{
    if (!c_stats[0]) return;
    FILE *f = fopen(c_stats, "a");
    if (f) { fprintf(f, "%s\n", e); fclose(f); }
}

static int cache_copy_log(FILE *out, const char *log)
{
    FILE *in = fopen(log, "rb");
    if (!in) return 1;
    char buf[4096];
    size_t n;
    int failed = 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { failed = 1; break; }
    }
    if (ferror(in)) failed = 1;
    if (fclose(in) != 0) failed = 1;
    return failed;
}


int wcs_cache_store(const char *src, int rc, const char *log)
{
    char sha[WCS_SHA], ent[WCS_PATH], tmp[WCS_PATH];
    wcs_sha_file(src, sha);
    if (strlen(sha) != 64) return 1;
    if (wcs_cache_entry_path(src, sha, ent, sizeof ent) != 0) return 1;
    char *sl = strrchr(ent, '/');
    if (sl) { *sl = '\0'; wcs_mkdirs_p(ent); *sl = '/'; }
    struct stat st;
    if (stat(log, &st) != 0 || !S_ISREG(st.st_mode)) return 1;
    int haslog = st.st_size > 0;
    if (ovf(snprintf(tmp, sizeof tmp, "%s/.tmp.%d.%u", c_dir, (int)getpid(),
                     ++c_tmp_seq), sizeof tmp))
        return 1;
    FILE *o = fopen(tmp, "wb");
    if (!o) return 1;
    int failed = fprintf(o, "%d %d\n", rc, haslog) < 0;
    if (haslog && !failed) failed = cache_copy_log(o, log);
    if (fclose(o) != 0) failed = 1;
    if (failed) { remove(tmp); return 1; }
    if (rename(tmp, ent) != 0) { remove(tmp); return 1; }
    return 0;
}

static int cache_wait_compiler(pid_t pid)
{
    int status;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    if (got != pid) return 127;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 127;
}

/* The compiler's stdout and stderr share one file offset, as they do with
 * wcs_run_capture. Spawn directly from the sweep worker for each TU. */
static int cache_spawn_compiler(const char *log, char *const argv[])
{
    extern char **environ;
    int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return 126;
    posix_spawn_file_actions_t actions;
    int err = posix_spawn_file_actions_init(&actions);
    if (err) {
        close(fd);
        return 127;
    }
    err = posix_spawn_file_actions_adddup2(&actions, fd, STDOUT_FILENO);
    if (!err) err = posix_spawn_file_actions_adddup2(&actions, fd, STDERR_FILENO);
    pid_t pid;
    if (!err) err = posix_spawnp(&pid, argv[0], &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fd);
    /* Retain execvp's fallback for executable scripts without shebangs. */
    if (err == ENOEXEC) return wcs_run_capture(log, log, argv);
    return err ? 127 : cache_wait_compiler(pid);
}

int wcs_cache_compile(const char *log, const char *rcf, const char *cc,
                      char *const cargv[], const char *src)
{
    int rc = cache_spawn_compiler(log, cargv);
    (void)cc;
    FILE *f = fopen(rcf, "w");
    if (f) { fprintf(f, "%d\n", rc); fclose(f); }
    if (c_on && wcs_cache_store(src, rc, log) == 0) cache_event("s");
    return 0;
}

int wcs_cache_counts(int *h, int *m, int *s)
{
    *h = *m = *s = 0;
    if (!c_stats[0]) return 0;
    FILE *f = fopen(c_stats, "r");
    if (!f) return 0;
    static char line[64];
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "H ", 2) == 0) *h += atoi(line + 2);
        else if (strncmp(line, "M ", 2) == 0) *m += atoi(line + 2);
        else if (strcmp(line, "s\n") == 0) (*s)++;
    }
    fclose(f);
    return 0;
}

void wcs_cache_summary(void)
{
    if (!c_on) {
        printf("  tu-cache: 0 hit, 0 miss, 0 stored (off: %s)\n",
               wcs_cache_off_reason());
        return;
    }
    int h, m, s;
    wcs_cache_counts(&h, &m, &s);
    printf("  tu-cache: %d hit, %d miss, %d stored\n", h, m, s);
}
