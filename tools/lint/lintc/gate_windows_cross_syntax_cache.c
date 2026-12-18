/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: per-TU dependency-closure result cache (tu-result-cache/v4) for the
 * check-windows-cross-syntax gate. Each entry is <cache>/<gate>/<salt>/<src>.<sha>
 * storing a versioned v4 header, exit status 0, haslog flag, the exact sorted
 * (dep_sha256, dep_path) closure captured via -MD -MF on a clean compile, and
 * the byte-exact compiler log. The salt folds gate identity, producer sources,
 * compiler version line, compiler binary sha256, exact flag list, and a
 * path-only header-layout digest (no file-content reads). On replay, every
 * recorded dependency must exist and match its exact sha256 (via an in-process
 * memo table); any mismatch, missing dep, corrupt entry, or rc != 0 fails
 * closed as a cache miss.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "lintc_storage.h"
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
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utime.h>
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "lintc.h"
#include "zsha256/zsha256.h"
#include "gate_windows_cross_syntax_priv.h"
int wcs_package_flags(const char *path, char out[WCS_SHA]);

static const char k_entry_magic[] = "tu-result-cache-entry/v4\n";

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
static char c_scratch[WCS_PATH];
static char c_root_real[PATH_MAX];
static int c_generation_lock = -1;
static char c_stats[WCS_PATH];
static unsigned c_tmp_seq;
static struct wcs_sha_memo c_worker_memo;
static int c_worker_memo_on;

static void c_off(const char *reason)
{
    if (wcs_copy(c_reason, sizeof c_reason, reason))
        (void)wcs_copy(c_reason, sizeof c_reason, "cache disabled: reason "
                       "exceeds the state buffer");
    c_on = 0;
}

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

void wcs_cache_worker_memo_begin(void)
{
    wcs_cache_worker_memo_end();
    if (wcs_sha_memo_init(&c_worker_memo, 4096) == 0) c_worker_memo_on = 1;
}

void wcs_cache_worker_memo_end(void)
{
    if (c_worker_memo_on) {
        wcs_sha_memo_free(&c_worker_memo);
        c_worker_memo_on = 0;
    }
}

static int env_eq(const char *name, const char *val)
{
    const char *v = getenv(name);
    return v && strcmp(v, val) == 0;
}

static int cc_version_line(const char *cc, const char *scratch, char *out,
                           size_t cap)
{
    char path[WCS_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/ccver.txt", scratch), sizeof path))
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
                sizeof p)) { rc = -1; break; }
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

void wcs_cache_release(void)
{
    wcs_cache_worker_memo_end();
    wcs_package_flags(NULL, NULL);
    if (c_generation_lock >= 0) close(c_generation_lock);
    c_generation_lock = -1;
    c_scratch[0] = '\0';
    c_root_real[0] = '\0';
    c_on = 0;
}

static int cache_generation_lock(const char *root, bool *exclusive)
{
    char path[WCS_PATH];
    struct stat st;
    if (wcs_mkdirs_p(root) != 0 ||
        ovf(snprintf(path, sizeof path, "%s/.generation.lock", root), sizeof path))
        return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    int rc;
    do { rc = flock(fd, LOCK_EX | LOCK_NB); } while (rc != 0 && errno == EINTR);
    *exclusive = rc == 0;
    if (!*exclusive && errno != EWOULDBLOCK && errno != EAGAIN) {
        close(fd);
        return -1;
    }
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
    if (rc != 0 || stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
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
        "tools/lint/lintc/tu_package_layout.h",
        "tools/lint/lintc/tu_package_flags.h",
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

static bool cache_input_identity(const char *script_path, const char *flags_nul,
                                 char libsha[WCS_SHA], char gsha[WCS_SHA],
                                 char fsha[WCS_SHA])
{
    if (cache_producer_sha(libsha) != 0 || wcs_sha_file(script_path, gsha) != 0 ||
        strcmp(gsha, "absent") == 0 || wcs_package_flags(flags_nul, fsha) != 0 ||
        strcmp(fsha, "absent") == 0) {
        c_off("producer or flags cannot be hashed");
        return false;
    }
    return true;
}

static bool cache_derive_salt(const char *gate, const char *script_path,
                              const char *cc, const char *flags_nul,
                              const char *scratch, const char *root,
                              char salt[WCS_SHA])
{
    char ccid[WCS_LINE], ldg[WCS_SHA], libsha[WCS_SHA], gsha[WCS_SHA];
    char fsha[WCS_SHA], ccbin[WCS_SHA], input[WCS_LINE * 2];
    if (cc_version_line(cc, scratch, ccid, sizeof ccid) != 0) {
        c_off_fmt("'%s' printed no version line", cc);
        return false;
    }
    if (cc_binary_sha(cc, ccbin) != 0) {
        c_off_fmt("could not hash the compiler binary '%s'", cc);
        return false;
    }
    if (!cache_input_identity(script_path, flags_nul, libsha, gsha, fsha))
        return false;
    if (wcs_include_layout_digest(root, ldg) != 0) {
        c_off_fmt("could not digest the include layout under '%s'", root);
        return false;
    }
    if (ovf(snprintf(input, sizeof input,
                     "tu-result-cache/v4\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
                     gate, libsha, gsha, ccid, ccbin, fsha, ldg),
            sizeof input)) {
        c_off("salt derivation produced no digest");
        return false;
    }
    wcs_sha_str(input, strlen(input), salt);
    return true;
}

static bool cache_open_stats(const char *scratch, const char *dir)
{
    if (ovf(snprintf(c_stats, sizeof c_stats, "%s/tu-cache.events", scratch),
            sizeof c_stats))
        return false;
    FILE *f = fopen(c_stats, "w");
    if (!f) {
        c_off_fmt("cannot write '%s'", c_stats);
        return false;
    }
    fclose(f);
    return wcs_copy(c_dir, sizeof c_dir, dir) == 0;
}

static bool cache_prepare_paths(const char *scratch, const char *root)
{
    if (!scratch || !scratch[0] || wcs_copy(c_scratch, sizeof c_scratch, scratch)) {
        c_off("scratch path invalid or exceeds buffer");
        return false;
    }
    if (!root || !root[0] || !realpath(root, c_root_real)) {
        c_off("cannot canonicalize cache root");
        return false;
    }
    return true;
}

int wcs_cache_setup(const char *gate, const char *script_path,
                    const char *cc, const char *flags_nul,
                    const char *scratch, const char *root,
                    const char *cachedir)
{
    char salt[WCS_SHA], gate_root[WCS_PATH], dir[WCS_PATH];
    wcs_cache_release();
    c_dir[0] = c_stats[0] = '\0';
    if (cache_env_off(cachedir) || !cache_prepare_paths(scratch, root)) return 0;
    if (!cache_derive_salt(gate, script_path, cc, flags_nul, scratch, root, salt))
        return 0;
    if (cache_gate_root(gate, cachedir, gate_root, sizeof gate_root) ||
        ovf(snprintf(dir, sizeof dir, "%s/%s", gate_root, salt), sizeof dir))
        return 0;
    int lock_result = cache_generation_acquire(gate_root, dir, salt);
    if (lock_result != 0) {
        c_off("cache generation unavailable or in use");
        return lock_result == -2 ? 2 : 0;
    }
    utime(dir, NULL);
    if (!cache_open_stats(scratch, dir)) { wcs_cache_release(); return 0; }
    c_on = 1;
    return 0;
}

/* ── plan & v4 entry verification ───────────────────────────────────── */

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
    if (ovf(snprintf(log, lcap, "%s/%s.log", out_dir, src), lcap)) return 2;
    if (ovf(snprintf(rc, rcap, "%s/%s.rc", out_dir, src), rcap)) return 2;
    return 0;
}

int wcs_cache_entry_path(const char *src, const char *sha, char *out, size_t cap)
{
    if (ovf(snprintf(out, cap, "%s/%s.%s", c_dir, src, sha), cap)) return 2;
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

static bool parse_u64_strict(const char *s, size_t *out)
{
    if (!s[0] || (s[0] == '0' && s[1] != '\0')) return false;
    size_t v = 0;
    for (const char *c = s; *c; c++) {
        if (*c < '0' || *c > '9') return false;
        size_t d = (size_t)(*c - '0');
        if (v > (SIZE_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

static bool entry_v4_header(FILE *in, int *erc, int *haslog, size_t *ndep)
{
    char line[96];
    if (!fgets(line, sizeof line, in) || strcmp(line, k_entry_magic) != 0)
        return false;
    if (!fgets(line, sizeof line, in)) return false;
    /* Require strictly "0 <0|1> <1..WCS_MAX_DEPS>\n". */
    if (line[0] != '0' || line[1] != ' ' ||
        (line[2] != '0' && line[2] != '1') || line[3] != ' ')
        return false;
    char *nl = strchr(line + 4, '\n');
    if (!nl || nl[1] != '\0') return false;
    *nl = '\0';
    size_t n = 0;
    if (!parse_u64_strict(line + 4, &n) || n < 1 || n > WCS_MAX_DEPS)
        return false;
    *erc = 0;
    *haslog = line[2] - '0';
    *ndep = n;
    return true;
}

static bool entry_read_len(FILE *in, size_t *out)
{
    char lbuf[16];
    size_t li = 0;
    int ch;
    while ((ch = fgetc(in)) != EOF && ch != ' ') {
        if (li + 1 >= sizeof lbuf || ch < '0' || ch > '9') return false;
        lbuf[li++] = (char)ch;
    }
    if (ch != ' ' || li == 0) return false;
    lbuf[li] = '\0';
    return parse_u64_strict(lbuf, out) && *out >= 1 && *out < WCS_PATH;
}

static bool entry_read_path(FILE *in, size_t plen, char path[WCS_PATH])
{
    if (fread(path, 1, plen, in) != plen) return false;
    path[plen] = '\0';
    if (memchr(path, '\0', plen) || memchr(path, '\n', plen) ||
        memchr(path, '\r', plen))
        return false;
    return fgetc(in) == '\n';
}

/* Read one "<64-hex> <R|A> <len> <path>\n" row from a v4 entry. */
static bool entry_read_dep(FILE *in, char sha[WCS_SHA], char *tag_out,
                           char path[WCS_PATH])
{
    uint8_t raw[32];
    if (fread(sha, 1, 64, in) != 64) return false;
    sha[64] = '\0';
    if (!zcl_hex_decode_lower(sha, raw, sizeof raw) || fgetc(in) != ' ')
        return false;
    int tag = fgetc(in);
    if ((tag != 'R' && tag != 'A') || fgetc(in) != ' ') return false;
    *tag_out = (char)tag;
    size_t plen = 0;
    return entry_read_len(in, &plen) && entry_read_path(in, plen, path);
}

static bool entry_order_ok(size_t i, char prev_tag, const char *prev_path,
                           char tag, const char *path)
{
    if (i == 0) return true;
    if (tag != prev_tag) return prev_tag < tag;
    return strcmp(prev_path, path) < 0;
}

/* 0 all deps verified, 1 mismatch/missing/corrupt (miss), 2 OOM/IO error. */
static int entry_verify_deps(FILE *in, size_t ndep, const char *row,
                             const char *row_sha, struct wcs_sha_memo *memo)
{
    char row_tag = 0, row_norm[WCS_PATH];
    if (wcs_dep_canonicalize(row, c_root_real, &row_tag, row_norm) != 0)
        return 1;
    char prev[WCS_PATH], dep_path[WCS_PATH], resolved[WCS_PATH];
    char dep_sha[WCS_SHA], actual_sha[WCS_SHA];
    char prev_tag = 0, dep_tag = 0;
    bool seen_self = false;
    prev[0] = '\0';
    for (size_t i = 0; i < ndep; i++) {
        if (!entry_read_dep(in, dep_sha, &dep_tag, dep_path) ||
            !entry_order_ok(i, prev_tag, prev, dep_tag, dep_path) ||
            wcs_dep_resolve(dep_tag, dep_path, c_root_real, resolved) != 0)
            return 1;
        prev_tag = dep_tag;
        memcpy(prev, dep_path, strlen(dep_path) + 1);
        int mrc = wcs_sha_memo_get(memo, resolved, actual_sha);
        if (mrc < 0) return 2;
        if (mrc != 0 || memcmp(actual_sha, dep_sha, 64) != 0) return 1;
        if (dep_tag == row_tag && strcmp(dep_path, row_norm) == 0 &&
            memcmp(dep_sha, row_sha, 64) == 0)
            seen_self = true;
    }
    return seen_self ? 0 : 1;
}

/* 0 valid tail, 1 miss/corrupt, 2 I/O error. */
static int entry_check_tail(FILE *in, int haslog)
{
    int ch = fgetc(in);
    if (ferror(in)) return 2;
    if (haslog ? ch == EOF : ch != EOF) return 1;
    if (ch != EOF && ungetc(ch, in) == EOF) return 2;
    return 0;
}

/* 0 validated hit stream, 1 miss/corrupt/stale, 2 I/O or OOM error. */
static int entry_open(const char *ent, const char *row, const char *row_sha,
                      struct wcs_sha_memo *memo, FILE **stream, int *erc,
                      int *haslog)
{
    FILE *in = fopen(ent, "rb");
    if (!in) return errno == ENOENT ? 1 : 2;
    size_t ndep = 0;
    int status = entry_v4_header(in, erc, haslog, &ndep) ? 0 : 1;
    if (status == 0) status = entry_verify_deps(in, ndep, row, row_sha, memo);
    if (status == 0) status = entry_check_tail(in, *haslog);
    if (status == 0) { *stream = in; return 0; }
    int err = (status == 2) || ferror(in);
    if (fclose(in) != 0) err = 1;
    return err ? 2 : 1;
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

static int plan_hash_rows(char rows[][WCS_PATH], int n, char shas[][WCS_SHA],
                          struct wcs_sha_memo *memo)
{
    int hashed = 0;
    for (int i = 0; i < n; i++) {
        int r = wcs_sha_memo_get(memo, rows[i], shas[i]);
        if (r < 0) return -1;
        if (r == 0) hashed++;
    }
    return hashed;
}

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

static int plan_row(const char *row, const char *sha, const char *out_dir,
                    int flat, struct wcs_sha_memo *memo,
                    char miss[][WCS_PATH], int *nmiss)
{
    char ent[WCS_PATH], log[WCS_PATH], rc[WCS_PATH], name[WCS_PATH];
    if (wcs_cache_entry_path(row, sha, ent, sizeof ent) != 0) return 2;
    int erc = 0, haslog = 0;
    FILE *in = NULL;
    int opened = entry_open(ent, row, sha, memo, &in, &erc, &haslog);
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
    LINT_ARRAY(shas, char, WCS_TUS, [WCS_SHA]);
    LINT_ARRAY(miss, char, WCS_TUS, [WCS_PATH]);
    struct wcs_sha_memo memo = {0};
    if (wcs_sha_memo_init(&memo, 16384) != 0) return 2;
    int hashed = plan_hash_rows(rows, n, shas, &memo);
    if (hashed < 0) { wcs_sha_memo_free(&memo); return 2; }
    if (hashed != n) {
        wcs_sha_memo_free(&memo);
        return plan_disable(rows, n, miss_list, hashed);
    }
    int nmiss = 0, hits = 0;
    for (int i = 0; i < n; i++) {
        int r = plan_row(rows[i], shas[i], out_dir, flat, &memo, miss, &nmiss);
        if (r == 2) { wcs_sha_memo_free(&memo); return 2; }
        if (r == 0) hits++;
    }
    wcs_sha_memo_free(&memo);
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
    LINT_ARRAY(rows, char, WCS_TUS, [WCS_PATH]);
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

struct wcs_canon_dep {
    char tag;
    char path[WCS_PATH];
    char sha[WCS_SHA];
};

static int canon_dep_cmp(const void *a, const void *b)
{
    const struct wcs_canon_dep *x = a, *y = b;
    if (x->tag != y->tag) return x->tag < y->tag ? -1 : 1;
    return strcmp(x->path, y->path);
}

static int store_build_canon(const struct wcs_dep_list *raw,
                             struct wcs_canon_dep *cdeps, size_t *nc_out)
{
    for (size_t i = 0; i < raw->count; i++) {
        if (wcs_dep_canonicalize(raw->paths[i], c_root_real,
                                 &cdeps[i].tag, cdeps[i].path) != 0)
            return 1;
    }
    qsort(cdeps, raw->count, sizeof *cdeps, canon_dep_cmp);
    size_t u = 0;
    for (size_t i = 0; i < raw->count; i++) {
        if (u > 0 && cdeps[u - 1].tag == cdeps[i].tag &&
            strcmp(cdeps[u - 1].path, cdeps[i].path) == 0)
            continue;
        if (u != i) cdeps[u] = cdeps[i];
        u++;
    }
    *nc_out = u;
    return u > 0 ? 0 : 1;
}

static int store_hash_canon(struct wcs_canon_dep *cdeps, size_t nc,
                            const char *src, const char *src_sha)
{
    char src_tag = 0, src_norm[WCS_PATH], resolved[WCS_PATH];
    if (wcs_dep_canonicalize(src, c_root_real, &src_tag, src_norm) != 0)
        return 1;
    struct wcs_sha_memo *memo = c_worker_memo_on ? &c_worker_memo : NULL;
    bool seen_self = false;
    for (size_t i = 0; i < nc; i++) {
        if (wcs_dep_resolve(cdeps[i].tag, cdeps[i].path, c_root_real, resolved) != 0 ||
            wcs_sha_memo_get(memo, resolved, cdeps[i].sha) != 0)
            return 1;
        if (cdeps[i].tag == src_tag && strcmp(cdeps[i].path, src_norm) == 0 &&
            memcmp(cdeps[i].sha, src_sha, 64) == 0)
            seen_self = true;
    }
    return seen_self ? 0 : 1;
}

static int store_write_entry(const char *tmp, int haslog,
                             const struct wcs_canon_dep *cdeps, size_t nc,
                             const char *log)
{
    FILE *o = fopen(tmp, "wb");
    if (!o) return 1;
    int failed = fputs(k_entry_magic, o) == EOF ||
                 fprintf(o, "0 %d %zu\n", haslog, nc) < 0;
    for (size_t i = 0; !failed && i < nc; i++) {
        if (fprintf(o, "%s %c %zu %s\n", cdeps[i].sha, cdeps[i].tag,
                    strlen(cdeps[i].path), cdeps[i].path) < 0)
            failed = 1;
    }
    if (haslog && !failed) failed = cache_copy_log(o, log);
    if (fclose(o) != 0) failed = 1;
    return failed;
}

static int store_publish_atomic(const char *ent, int haslog,
                                const struct wcs_canon_dep *cdeps, size_t nc,
                                const char *log)
{
    char dir_ent[WCS_PATH], tmp[WCS_PATH];
    if (wcs_copy(dir_ent, sizeof dir_ent, ent)) return 1;
    char *sl = strrchr(dir_ent, '/');
    if (sl) { *sl = '\0'; wcs_mkdirs_p(dir_ent); }
    if (ovf(snprintf(tmp, sizeof tmp, "%s/.tmp.%d.%u", c_dir,
                     (int)getpid(), ++c_tmp_seq), sizeof tmp))
        return 1;
    if (store_write_entry(tmp, haslog, cdeps, nc, log) != 0 ||
        rename(tmp, ent) != 0) {
        remove(tmp);
        return 1;
    }
    return 0;
}

static int store_deps_inner(const char *src, const char *log, int haslog,
                            const struct wcs_dep_list *raw)
{
    struct wcs_sha_memo *memo = c_worker_memo_on ? &c_worker_memo : NULL;
    char sha[WCS_SHA], ent[WCS_PATH];
    if (wcs_sha_memo_get(memo, src, sha) != 0 ||
        wcs_cache_entry_path(src, sha, ent, sizeof ent) != 0)
        return 1;
    struct wcs_canon_dep *cdeps = zcl_malloc(raw->count * sizeof *cdeps,
                                             "wcs_canon_deps");
    size_t nc = 0;
    int failed = !cdeps || store_build_canon(raw, cdeps, &nc) != 0 ||
                 store_hash_canon(cdeps, nc, src, sha) != 0;
    if (!failed) failed = store_publish_atomic(ent, haslog, cdeps, nc, log);
    free(cdeps);
    return failed ? 1 : 0;
}

int wcs_cache_store_deps(const char *src, int rc, const char *log,
                         const char *depfile)
{
    /* Fail closed: never store non-zero exit codes or unverified depfiles. */
    if (!c_on || rc != 0 || !src || !log || !depfile) return 1;
    struct stat st;
    if (stat(log, &st) != 0 || !S_ISREG(st.st_mode)) return 1;
    struct wcs_dep_list raw = {0};
    if (wcs_depfile_parse(depfile, &raw) != 0) return 1;
    int res = store_deps_inner(src, log, st.st_size > 0, &raw);
    wcs_dep_list_free(&raw);
    return res;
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

static int cache_spawn_compiler(const char *log, char *const argv[])
{
    extern char **environ;
    int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return 126;
    posix_spawn_file_actions_t actions;
    int err = posix_spawn_file_actions_init(&actions);
    if (err) { close(fd); return 127; }
    err = posix_spawn_file_actions_adddup2(&actions, fd, STDOUT_FILENO);
    if (!err) err = posix_spawn_file_actions_adddup2(&actions, fd, STDERR_FILENO);
    pid_t pid;
    if (!err) err = posix_spawnp(&pid, argv[0], &actions, NULL,
                                 wcs_driver_argv(argv), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fd);
    if (err == ENOEXEC) return wcs_run_capture(log, log, argv);
    return err ? 127 : cache_wait_compiler(pid);
}

static int build_dep_argv(char *const cargv[], char *depf,
                          char *dargv[WCS_ARGS + 4])
{
    int n = 0;
    while (cargv[n] && n < WCS_ARGS) n++;
    if (cargv[n] != NULL || n < 2 || n + 3 >= WCS_ARGS + 4) return -1;
    int out = 0;
    for (int i = 0; i < n - 1; i++) dargv[out++] = cargv[i];
    dargv[out++] = (char *)"-MD";
    dargv[out++] = (char *)"-MF";
    dargv[out++] = depf;
    dargv[out++] = cargv[n - 1];
    dargv[out] = NULL;
    return 0;
}

int wcs_cache_compile(const char *log, const char *rcf, const char *cc,
                      char *const cargv[], const char *src)
{
    (void)cc;
    char depf[WCS_PATH];
    static char *dargv[WCS_ARGS + 4];
    int use_dep = 0;
    if (c_on && c_scratch[0] &&
        !ovf(snprintf(depf, sizeof depf, "%s/dep.%d.%u.d", c_scratch,
                      (int)getpid(), ++c_tmp_seq), sizeof depf) &&
        build_dep_argv(cargv, depf, dargv) == 0) {
        (void)unlink(depf);
        use_dep = 1;
    }
    int rc = cache_spawn_compiler(log, use_dep ? dargv : cargv);
    FILE *f = fopen(rcf, "w");
    if (f) { fprintf(f, "%d\n", rc); fclose(f); }
    if (use_dep) {
        if (rc == 0 && wcs_cache_store_deps(src, rc, log, depf) == 0)
            cache_event("s");
        (void)unlink(depf);
    }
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
