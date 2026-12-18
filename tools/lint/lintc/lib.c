/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * z23-lint — C23 replacements for tools/lint shell gates.
 * Invoke: z23-lint <gate-name> [--selftest] | z23-lint <gate-name> [args...] | --list
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include "platform/directory_compat.h"
#include "platform/os_proc.h"
#include "platform/path_compat.h"
#else
#include <sys/wait.h>
#endif
#include <unistd.h>
#include "base/serialize_le.h"
#include "lintc.h"
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#include "lintc_storage.h"

void *lint_storage_init(_Atomic(void *) *slot, size_t bytes, const char *name)
{
    static atomic_flag lock = ATOMIC_FLAG_INIT;
    while (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {}
    void *p = atomic_load_explicit(slot, memory_order_relaxed);
    if (!p) {
        p = calloc(1, bytes); // raw-alloc-ok:lint-runtime
        if (!p) {
            fprintf(stderr, "z23-lint: out of memory (%s, %zu bytes)\n",
                    name ? name : "storage", bytes);
            exit(2);
        }
        atomic_store_explicit(slot, p, memory_order_release);
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);
    return p;
}

const char k_ls_all[] = "git ls-files -z";
static thread_local FILE *diagnostics;

FILE *lc_diag(void)
{
    return diagnostics ? diagnostics : stderr;
}

FILE *lc_diag_set(FILE *stream)
{
    FILE *previous = diagnostics;
    diagnostics = stream;
    return previous;
}

int die(const char *msg, const char *arg)
{
    fprintf(lc_diag(), msg, arg);
    return 2;
}

int fin(FILE *f, char *line, const char *path, int rc)
{
    if (rc == 0 && ferror(f))
        rc = die("z23-lint: read failed: %s\n", path);
    free(line);
    if (fclose(f) != 0 && rc == 0)
        rc = die("z23-lint: fclose failed: %s\n", path);
    return rc;
}

int reg_fail(regex_t *re, int err)
{
    char msg[128];
    if (err == 0)
        return 0;
    (void)regerror(err, re, msg, sizeof msg);
    return die("z23-lint: regcomp failed: %s\n", msg);
}

/* UCRT pclose returns the exit code itself. POSIX returns a wait status. */
static int lc_pipe_code(int st)
{
    if (st == -1)
        return 127;
#if defined(_WIN32)
    return st;
#else
    return WIFEXITED(st) ? WEXITSTATUS(st) : 127;
#endif
}

int cmd_done(const char *cmd, int st, int allow_exit1)
{
    if (st == 0)
        return 0;
    if (allow_exit1 && lc_pipe_code(st) == 1)
        return 0;
    return die("z23-lint: command failed (%s)\n", cmd);
}

int each_zpath_st(const char *cmd, int allow_exit1,
                         int (*fn)(const char *, void *), void *ctx)
{
    FILE *pipe = popen(cmd, "r");
    if (!pipe)
        return die("z23-lint: popen failed (%s)\n", cmd);
    char *buf = NULL;
    size_t cap = 0;
    int rc = 0;
    ssize_t n;
    while ((n = getdelim(&buf, &cap, '\0', pipe)) >= 0) {
        if (n <= 0 || buf[0] == '\0')
            continue;
        rc = fn(buf, ctx);
        if (rc != 0)
            break;
    }
    if (rc == 0 && ferror(pipe))
        rc = die("z23-lint: read failed (%s)\n", cmd);
    free(buf);
    int st = pclose(pipe);
    if (rc != 0)
        return rc;
    return cmd_done(cmd, st, allow_exit1);
}

int each_zpath(const char *cmd, int (*fn)(const char *, void *), void *ctx)
{
    return each_zpath_st(cmd, 0, fn, ctx);
}

/* First index at or after `i` (below `n`) that is not ASCII whitespace.
 * The one whitespace skipper the line scanners share. */
size_t lc_skip_ws(const char *s, size_t i, size_t n)
{
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
                     s[i] == '\r' || s[i] == '\f' || s[i] == '\v'))
        i++;
    return i;
}

/* Checked line reader. Calls cb(ctx, line, len) for every line of path
 * (len includes any trailing newline). cb returns 0 to continue, 1 to stop
 * early successfully, anything else is a callback error. Returns 0 when
 * read to EOF or stopped, 1 when the file is absent (only when missing_ok
 * and errno==ENOENT), 2 FATAL (message names path and strerror) on an
 * open failure, a read error (ferror) or a callback error. On 2 errno is
 * the open or read error. */
int lc_each_line(const char *path,
                 int (*cb)(void *ctx, const char *line, size_t len),
                 void *ctx, int missing_ok)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        int e = errno;
        if (missing_ok && e == ENOENT)
            return 1;
        fprintf(lc_diag(), "z23-lint: cannot open %s: %s\n", path, strerror(e));
        errno = e;
        return 2;
    }
    char *buf = NULL;
    size_t cap = 0;
    int rc = 0;
    ssize_t n;
    while (rc == 0 && (n = getline(&buf, &cap, f)) >= 0) {
        int r = cb(ctx, buf, (size_t)n);
        if (r == 1)
            break;
        if (r != 0) {
            fprintf(lc_diag(), "z23-lint: line handler failed reading %s\n", path);
            rc = 2;
        }
    }
    if (rc == 0 && ferror(f)) {
        int e = errno;
        fprintf(lc_diag(), "z23-lint: read failed: %s: %s\n", path, strerror(e));
        rc = 2;
    }
    int saved = errno;
    free(buf);
    fclose(f);
    errno = saved; /* callers may report why a FATAL 2 happened */
    return rc;
}

/* ── native git index (".git/index", DIRC) enumeration ──────────────────
 * The no-subprocess successor to each_zpath("git ls-files -z ..."). Reads
 * the index file directly and invokes fn(path, stage, ctx) per entry in
 * index order — names byte-sorted, then ascending stage — which is exactly
 * the order `git ls-files` prints in (it walks the same sorted index and
 * only filters). A nonzero fn return stops the walk and propagates.
 *
 * Index path resolution mirrors git's: $GIT_INDEX_FILE, else .git/index,
 * else a ".git" gitfile's "gitdir: <path>/index" (linked worktrees keep
 * their per-worktree index there).
 *
 * Versions 2, 3 (extended flags), and 4 (prefix-compressed names) are
 * supported. Integrity is structural, not cryptographic: magic, version,
 * entry count, name NULs and v2/v3 eight-byte padding, strict
 * (name, stage) ordering, the extension walk, and the trailing hash all
 * must hold; the SHA-1 entry layout (62-byte fixed part, 20-byte trailer)
 * is assumed, so anything else desyncs the checks and fails closed.
 * Extensions between the entries and the trailer are walked by signature:
 * a lowercase-leading signature is MANDATORY by git's own rule ('link',
 * 'sdir') — the reader refuses it (exit 2) and names it through badext,
 * because skipping it could yield a silently partial file list; uppercase
 * signatures are optional and skipped by size. Failures return 2
 * SILENTLY — the shell gates this replaces sent git's stderr to
 * /dev/null, so the caller's own UNPROVEN/FATAL block is the only
 * diagnostic byte-parity allows. Buffer exhaustion is the exception:
 * die(), as everywhere in this runtime. */

enum { LGI_CAP = 32 << 20, LGI_NAME = 4096 };
LINT_STORE(g_lgi_buf, unsigned char[LGI_CAP + 1])
#define g_lgi_buf (*g_lgi_buf_store())

/* The git index is big-endian throughout. Both readers go through the one
 * codec in platform/modules/base rather than laying the shift ladder down
 * again here; base defines no 16-bit big-endian load, so that width is
 * composed from two byte loads instead of open-coded as a ladder. */
static uint32_t lgi_be32(const unsigned char *p)
{
    return zcl_read_u32_be((const uint8_t *)p);
}

static int lgi_be16(const unsigned char *p)
{
    return (int)p[0] * 256 + (int)p[1];
}

static int lgi_locate(char *out, size_t cap)
{
    const char *env = getenv("GIT_INDEX_FILE");
    if (env && env[0])
        return ovf(snprintf(out, cap, "%s", env), cap);
    struct stat st;
    if (stat(".git", &st) == 0 && S_ISDIR(st.st_mode))
        return ovf(snprintf(out, cap, ".git/index"), cap);
    FILE *f = fopen(".git", "r");
    if (!f)
        return 2;
    char line[4096];
    char *got = fgets(line, sizeof line, f);
    fclose(f);
    if (!got || strncmp(line, "gitdir: ", 8) != 0)
        return 2;
    char *nl = strchr(line, '\n');
    if (nl)
        *nl = '\0';
    return ovf(snprintf(out, cap, "%s/index", line + 8), cap);
}

static int lgi_load(const char *path, size_t *out_n)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 2;
    size_t n = fread(g_lgi_buf, 1, sizeof g_lgi_buf, f);
    int bad = n > LGI_CAP || ferror(f) || !feof(f);
    fclose(f);
    if (bad)
        return die("z23-lint: git index read failed or oversized\n", "");
    *out_n = n;
    return 0;
}

/* git's varint (MSB continuation, value = ((v + 1) << 7) | next per
 * continuation byte) — v4 name prefix compression. */
static int lgi_varint(const unsigned char **pp, const unsigned char *end,
                      size_t *out)
{
    if (*pp >= end)
        return 2;
    const unsigned char *p = *pp;
    unsigned char c = *p++;
    size_t v = c & 0x7f;
    while (c & 0x80) {
        if (p >= end)
            return 2;
        c = *p++;
        v = ((v + 1) << 7) | (size_t)(c & 0x7f);
    }
    *pp = p;
    *out = v;
    return 0;
}

static int lgi_ci_eq(const char *s, const char *lit, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (tolower((unsigned char)s[i]) != (unsigned char)lit[i])
            return 0;
    return 1;
}

static const char *lgi_skip_ws(const char *p)
{
    return p + strspn(p, " \t");
}

static int lgi_line_is_sha256(const char *line)
{
    const char *p = lgi_skip_ws(line);
    if (!lgi_ci_eq(p, "objectformat", 12))
        return 0;
    p = lgi_skip_ws(p + 12);
    if (*p != '=')
        return 0;
    p = lgi_skip_ws(p + 1);
    return lgi_ci_eq(p, "sha256", 6) && strchr("\n\r \t#;", p[6]) != NULL;
}

static size_t lgi_config_hash_size(const char *cpath)
{
    FILE *f = fopen(cpath, "r");
    if (!f)
        return 0;
    char line[1024];
    size_t hsz = 20;
    while (fgets(line, sizeof line, f)) {
        if (lgi_line_is_sha256(line))
            hsz = 32;
    }
    fclose(f);
    return hsz;
}

static size_t lgi_commondir_hash_size(const char *dir)
{
    char cpath[4700], rel[4096];
    if (ovf(snprintf(cpath, sizeof cpath, "%s/commondir", dir), sizeof cpath))
        return 0;
    FILE *f = fopen(cpath, "r");
    if (!f)
        return 0;
    char *got = fgets(rel, sizeof rel, f);
    fclose(f);
    if (!got)
        return 0;
    rel[strcspn(rel, "\r\n")] = '\0';
    int bad = rel[0] == '/'
        ? ovf(snprintf(cpath, sizeof cpath, "%s/config", rel), sizeof cpath)
        : ovf(snprintf(cpath, sizeof cpath, "%s/%s/config", dir, rel), sizeof cpath);
    return bad ? 0 : lgi_config_hash_size(cpath);
}

static size_t lgi_hash_size(const char *ipath)
{
    const char *slash = strrchr(ipath, '/');
    size_t dlen = slash ? (size_t)(slash - ipath) : 0;
    char dir[4608], cpath[4700];
    if (dlen == 0 || dlen >= sizeof dir)
        return 20;
    memcpy(dir, ipath, dlen);
    dir[dlen] = '\0';
    if (!ovf(snprintf(cpath, sizeof cpath, "%s/config", dir), sizeof cpath)) {
        size_t hsz = lgi_config_hash_size(cpath);
        if (hsz)
            return hsz;
    }
    size_t hsz = lgi_commondir_hash_size(dir);
    return hsz ? hsz : 20;
}

/* v2/v3 entry: fixed part (42 + hash_sz, plus 2 extended-flag bytes in v3), a
 * NUL-terminated name, padded so the whole entry is a multiple of 8. */
static int lgi_name_v23(const unsigned char *ent, const unsigned char *end,
                        size_t hdr, int flags, const char **name, size_t *esz)
{
    size_t nlen = (size_t)(flags & 0xFFF);
    const unsigned char *nm = ent + hdr;
    if (nlen == 0xFFF) {
        const unsigned char *nul = memchr(nm, 0, (size_t)(end - nm));
        if (!nul)
            return 2;
        nlen = (size_t)(nul - nm);
    }
    if ((size_t)(end - nm) < nlen + 1 || nm[nlen] != 0)
        return 2;
    *esz = (hdr + nlen + 8) & ~(size_t)7;
    if ((size_t)(end - ent) < *esz)
        return 2;
    *name = (const char *)nm;
    return 0;
}

/* v4 entry: unpadded fixed part, a strip varint against the previous
 * name, then the NUL-terminated suffix. prev is read-only input; the
 * composed name lands in name. */
static int lgi_name_v4(const unsigned char *ent, const unsigned char *end,
                       size_t hdr, const char *prev, char *name,
                       const unsigned char **next)
{
    const unsigned char *p = ent + hdr;
    size_t strip = 0;
    if (lgi_varint(&p, end, &strip))
        return 2;
    size_t plen = strlen(prev);
    if (strip > plen)
        return 2;
    const unsigned char *nul = memchr(p, 0, (size_t)(end - p));
    if (!nul)
        return 2;
    size_t keep = plen - strip, slen = (size_t)(nul - p);
    if (keep + slen + 1 > LGI_NAME)
        return 2;
    memcpy(name, prev, keep);
    memcpy(name + keep, p, slen + 1);
    *next = nul + 1;
    return 0;
}

/* Index entries sort by (name, stage): a name below the previous, or an
 * equal name without a strictly greater stage, is structural corruption. */
static int lgi_order(char *prev, int *pstage, int *have, const char *nm,
                     int stage)
{
    if (*have) {
        int c = strcmp(nm, prev);
        if (c < 0 || (c == 0 && stage <= *pstage))
            return 2;
    }
    if (ovf(snprintf(prev, LGI_NAME, "%s", nm), LGI_NAME))
        return 2;
    *pstage = stage;
    *have = 1;
    return 0;
}

static int lgi_entries(size_t n, int ver, uint32_t count, size_t hsz,
                       int (*fn)(const char *, int, void *), void *ctx,
                       const unsigned char **rest)
{
    const unsigned char *p = g_lgi_buf + 12;
    const unsigned char *end = g_lgi_buf + n;
    size_t fixed = 42 + hsz;
    char prev[LGI_NAME] = "";
    char name[LGI_NAME];
    int pstage = 0, have = 0, rc = 0;
    for (uint32_t i = 0; rc == 0 && i < count; i++) {
        if ((size_t)(end - p) < fixed)
            return 2;
        int flags = lgi_be16(p + 40 + hsz);
        int ext = (ver >= 3 && (flags & 0x4000)) ? 2 : 0;
        int stage = (flags >> 12) & 3;
        size_t hdr = fixed + (size_t)ext;
        const char *nm = NULL;
        const unsigned char *next = NULL;
        if (ver == 4) {
            if (lgi_name_v4(p, end, hdr, prev, name, &next))
                return 2;
            nm = name;
        } else {
            size_t esz = 0;
            if (lgi_name_v23(p, end, hdr, flags, &nm, &esz))
                return 2;
            next = p + esz;
        }
        if (lgi_order(prev, &pstage, &have, nm, stage))
            return 2;
        p = next;
        rc = fn(nm, stage, ctx);
    }
    if (rc == 0)
        *rest = p;
    return rc;
}

/* Extension records — 4-byte signature, 4-byte big-endian size, payload —
 * sit between the entries and the trailing hash (20 bytes SHA-1, 32 SHA-256).
 * Git's own rule:
 * a signature whose first byte is a lowercase letter is MANDATORY and a
 * reader that does not interpret it must refuse ('link' split index and
 * 'sdir' sparse directories are the live ones: ignoring either yields a
 * silently PARTIAL file list, the one failure mode a lint gate must not
 * have). Uppercase signatures (TREE, REUC, UNTR, FSMN, EOIE, IEOT) are
 * optional and skipped by size. A truncated or oversized header refuses
 * too. A refusal names the extension through badext (NUL-terminated). */
static int lgi_extensions(const unsigned char *p, const unsigned char *end,
                          size_t hsz, char *badext)
{
    while ((size_t)(end - p) > hsz) {
        if ((size_t)(end - p) < 8 + hsz)
            return 2;
        uint32_t sz = lgi_be32(p + 4);
        if (p[0] >= 'a' && p[0] <= 'z') {
            if (badext) {
                memcpy(badext, p, 4);
                badext[4] = '\0';
            }
            return 2;
        }
        if ((size_t)sz > (size_t)(end - p) - (8 + hsz))
            return 2;
        p += 8 + sz;
    }
    return (size_t)(end - p) == hsz ? 0 : 2;
}

int lint_git_index_foreach(int (*fn)(const char *, int, void *), void *ctx,
                           char *badext)
{
    if (badext)
        badext[0] = '\0';
    char ipath[4608];
    if (lgi_locate(ipath, sizeof ipath))
        return 2;
    size_t hsz = lgi_hash_size(ipath);
    size_t n = 0;
    if (lgi_load(ipath, &n))
        return 2;
    if (n < 12 + hsz || memcmp(g_lgi_buf, "DIRC", 4) != 0)
        return 2;
    uint32_t ver = lgi_be32(g_lgi_buf + 4);
    if (ver < 2 || ver > 4)
        return 2;
    const unsigned char *rest = NULL;
    int rc = lgi_entries(n, (int)ver, lgi_be32(g_lgi_buf + 8), hsz, fn, ctx,
                         &rest);
    if (rc == 0)
        rc = lgi_extensions(rest, g_lgi_buf + n, hsz, badext);
    return rc;
}
int replay(FILE *out)
{
    if (fseek(out, 0, SEEK_SET) != 0)
        return die("z23-lint: fseek failed\n", "");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, out)) >= 0) {
        if (fwrite(line, 1, (size_t)n, stderr) != (size_t)n) {
            free(line);
            return die("z23-lint: write failed\n", "");
        }
    }
    int err = ferror(out);
    free(line);
    return err ? die("z23-lint: read failed\n", "") : 0;
}

int st_ok(int bad, const char *msg)
{
    if (bad)
        return 1;
    fputs(msg, stdout);
    return 0;
}

int want(const char *tag, const regex_t *re, const char *s, int w)
{
    if ((regexec(re, s, 0, NULL, 0) == 0) != w) {
        fprintf(stderr, "%s selftest: want %d: %s\n", tag, w, s);
        return 1;
    }
    return 0;
}

void drop2(regex_t *a, regex_t *b) { regfree(a); regfree(b); }

static int walk_src_match(const char *name, size_t nl, int hdrs)
{
    if (nl < 2)
        return 0;
    if (hdrs == 2)
        return nl >= 4 && memcmp(name + nl - 4, ".def", 4) == 0;
    if (hdrs == 3)
        return (nl >= 4 && (memcmp(name + nl - 4, ".def", 4) == 0 ||
                            memcmp(name + nl - 4, ".inc", 4) == 0)) ||
            (name[nl - 2] == '.' && (name[nl - 1] == 'c' || name[nl - 1] == 'h'));
    return name[nl - 2] == '.'
        && (name[nl - 1] == 'c' || (hdrs && name[nl - 1] == 'h'));
}

static int walk_src_entry(const char *dir, const char *name, int hdrs,
                          int (*scan)(const char *, void *), void *ctx)
{
    char path[4096];
    enum lint_path_kind kind;
    size_t nl = strlen(name);
    int k = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (k < 0 || (size_t)k >= sizeof path)
        return die("z23-lint: path too long: %s\n", dir);
    if (lint_path_classify(path, &kind) != 0)
        return die("z23-lint: cannot stat %s\n", path);
    if (kind == LINT_PATH_DIRECTORY)
        return walk_src(path, hdrs, scan, ctx);
    if (kind == LINT_PATH_REGULAR && walk_src_match(name, nl, hdrs))
        return scan(path, ctx);
    return 0;
}

int walk_src(const char *dir, int hdrs,
                    int (*scan)(const char *, void *), void *ctx)
{
    struct dirent **names = NULL;
    int n = lint_scan_names(dir, &names);
    if (n < 0)
        return errno == ENOENT ? 0 : die("z23-lint: cannot scan %s\n", dir);
    int rc = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        if (rc == 0 && strcmp(name, ".") != 0 && strcmp(name, "..") != 0)
            rc = walk_src_entry(dir, name, hdrs, scan, ctx);
        free(names[i]);
    }
    free(names);
    return rc;
}

/* A gate that names its scan roots as a literal C array must not go quiet
 * when the tree is renamed out from under it: walk_src() (below) returns 0
 * on ENOENT so a recursive sub-directory that vanished mid-walk is not an
 * error, but the TOP-level root a gate hard-codes is a different thing — its
 * absence means the gate is scanning nothing and reporting false-clean.
 * require_scan_root() makes that FATAL; walk_src_root() is the checked
 * entry point gates should call instead of walk_src() for such a literal
 * root. Callers that already probe optional/derived paths (stat() the dir
 * themselves before walking, or accept a runtime-supplied path) keep calling
 * walk_src() directly — see each such call site's own comment. */
int require_scan_root(const char *gate, const char *root)
{
#if defined(_WIN32)
    enum lint_path_kind kind;
    if (lint_path_classify(root, &kind) == 0)
        return kind == LINT_PATH_DIRECTORY || kind == LINT_PATH_REGULAR
            ? 0 : die("z23-lint: invalid scan root %s\n", root);
#else
    struct stat st;
    if (stat(root, &st) == 0)
        return 0;
#endif
    if (errno == ENOENT) {
        fprintf(stderr, "FATAL — scan root '%s' does not exist (gate %s)\n",
                root, gate);
        return 2;
    }
    return die("z23-lint: cannot stat %s\n", root);
}

int walk_src_root(const char *gate, const char *root, int hdrs,
                         int (*scan)(const char *, void *), void *ctx)
{
    int rc = require_scan_root(gate, root);
    return rc ? rc : walk_src(root, hdrs, scan, ctx);
}

int fcount_scan(const char *path, void *ctx)
{
    (void)path;
    (*(int *)ctx)++;
    return 0;
}

/* Count files walk_src_root() would visit across `roots` (matching `hdrs`)
 * without running any pattern match — an independent number a gate can
 * check with gate_require_scanned() so a root that EXISTS but yields far
 * fewer files than expected (an extension-filter bug, not a missing
 * directory — require_scan_root() already FATALs on that) still trips. */
int walk_count_roots(const char *gate, const char *const *roots, size_t nroots,
                     int hdrs, int *out)
{
    *out = 0;
    int rc = 0;
    for (size_t i = 0; rc == 0 && i < nroots; i++)
        rc = walk_src_root(gate, roots[i], hdrs, fcount_scan, out);
    return rc;
}

static size_t cstrip_literal(const char *line, size_t n, char *out, size_t i,
                             char q)
{
    out[i] = line[i];
    i++;
    while (i < n && line[i] != q) {
        if (line[i] == '\\' && i + 1 < n) {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            continue;
        }
        out[i] = ' ';
        i++;
    }
    if (i < n) {
        out[i] = line[i];
        i++;
    }
    return i;
}

/* Blank //-line-comments, block comments (state persists across calls via
 * *st, for one that spans lines), and "..."/'...' literal bodies out of
 * `line` (n bytes, no trailing NUL needed in the count) into `out`, so a
 * regex hit-test against `out` skips commented-out code, doc prose, and a
 * pattern that only appears inside a string/char literal. `out` must hold
 * at least `cap` bytes; returns 0 (leaves `out` untouched) if n >= cap, so
 * the caller can fall back to matching the raw line for the rare
 * pathologically long one instead of truncating it silently. Reset *st to
 * {0} at the start of each file — block-comment state does not carry
 * across files. */
/* Advance past one character of an already-open block comment, blanking
 * it, and clear *in_block on its closing "*" "/" pair. Returns the new i. */
static size_t cstrip_in_block(const char *line, size_t n, char *out, size_t i,
                              int *in_block)
{
    if (line[i] == '*' && i + 1 < n && line[i + 1] == '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        *in_block = 0;
        return i + 2;
    }
    out[i] = ' ';
    return i + 1;
}

int cstrip_line(struct cstrip *st, const char *line, size_t n, char *out,
                size_t cap)
{
    if (n >= cap)
        return 0;
    size_t i = 0;
    while (i < n) {
        if (st->in_block) {
            i = cstrip_in_block(line, n, out, i, &st->in_block);
            continue;
        }
        if (line[i] == '/' && i + 1 < n && line[i + 1] == '/') {
            while (i < n) {
                out[i] = ' ';
                i++;
            }
            break;
        }
        if (line[i] == '/' && i + 1 < n && line[i + 1] == '*') {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            st->in_block = 1;
            continue;
        }
        if (line[i] == '"' || line[i] == '\'') {
            i = cstrip_literal(line, n, out, i, line[i]);
            continue;
        }
        out[i] = line[i];
        i++;
    }
    out[n] = '\0';
    return 1;
}

int compile_pat(regex_t *re, int flags, const char *a, const char *b,
                       const char *c, const char *d)
{
    char pat[160];
    int n = snprintf(pat, sizeof pat, "%s%s%s%s", a, b, c, d);
    if (n < 0 || (size_t)n >= sizeof pat)
        return die("z23-lint: pattern buffer overflow\n", "");
    return reg_fail(re, regcomp(re, pat, flags));
}

int pair_comp(regex_t *a, int fa, const char *a0, const char *a1,
                     const char *a2, const char *a3, regex_t *b, int fb,
                     const char *b0, const char *b1, const char *b2, const char *b3)
{
    int cr = compile_pat(a, fa, a0, a1, a2, a3);
    if (cr)
        return cr;
    cr = compile_pat(b, fb, b0, b1, b2, b3);
    if (cr)
        regfree(a);
    return cr;
}

int miss(const char *path, FILE *out, const char *fmt)
{
#if defined(_WIN32)
    enum lint_path_kind kind;
    if (lint_path_classify(path, &kind) != 0) {
        if (errno != ENOENT)
            return die("z23-lint: cannot stat %s\n", path);
    } else if (kind == LINT_PATH_REGULAR)
        return 0;
#else
    struct stat st;
    if (stat(path, &st) != 0) {
        if (errno != ENOENT)
            return die("z23-lint: cannot stat %s\n", path);
    } else if (S_ISREG(st.st_mode))
        return 0;
#endif
    fprintf(out, fmt, path);
    return 1;
}

int scan_re(const char *path, const regex_t *re, int *hits, int show)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", path);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int lineno = 0, rc = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        lineno++;
        if (regexec(re, line, 0, NULL, 0) != 0)
            continue;
        (*hits)++;
        if (!show)
            break;
        if (n > 0 && line[n - 1] == '\n')
            line[n - 1] = '\0';
        if (fprintf(stdout, "%s:%d:%s\n", path, lineno, line) < 0) {
            rc = die("z23-lint: write failed\n", "");
            break;
        }
    }
    return fin(f, line, path, rc);
}

void drop3(regex_t *a, regex_t *b, regex_t *c)
{
    drop2(a, b);
    regfree(c);
}

/* C scan_exclusions/gate_lib bits. Non-parity: no ZCL_GATE_SCAN_LOG. */
const char k_planted[] = "tools/lint/fixtures/planted";
static regex_t g_excl_re;
int g_excl_ok;

int ovf(int n, size_t cap)
{ return (n < 0 || (size_t)n >= cap) ? die("z23-lint: derived buffer overflow\n", "") : 0; }
/* Writes one violation line into dst (cap bytes). Overlong text is cut to
 * fit and noted on stderr; the caller always counts the hit, so a violation
 * is never dropped because its report text is long. */
void viol_put(char *dst, size_t cap, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (cap == 0)
        return;
    va_start(ap, fmt);
    n = vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    if (n < 0) {
        snprintf(dst, cap, "%s", "(unformattable lint report)");
        fprintf(stderr, "z23-lint: unformattable lint report counted\n");
        return;
    }
    if ((size_t)n >= cap)
        fprintf(stderr, "z23-lint: report text truncated: %.60s\n", dst);
}
int lint_prod_scan(void)
{ const char *e = getenv("ZCL_LINT_PRODUCTION_SCAN"); return e && strcmp(e, "1") == 0; }

int excl_ensure(void)
{
    if (g_excl_ok) return 0;
    char pat[256];
    int n = snprintf(pat, sizeof pat, "%s|%s%s%s%s%s",
                     "(^|/)_[^/]*fixture[^/]*\\.[ch]$", "(^|/)", k_planted,
                     "/|(^|/)build/|(^|/)vendor/|(^|/)\\.claude/",
                     "|(^|/)test-tmp/", "");
    if (ovf(n, sizeof pat)) return 2;
    int err = reg_fail(&g_excl_re, regcomp(&g_excl_re, pat, REG_EXTENDED));
    return err ? err : (g_excl_ok = 1, 0);
}

int lint_path_is_excluded(const char *path)
{ return lint_prod_scan() && !excl_ensure() && regexec(&g_excl_re, path, 0, NULL, 0) == 0; }

int lint_filter_excluded(const char *in, char *out, size_t cap)
{
    if (!lint_prod_scan())
        return ovf(snprintf(out, cap, "%s", in), cap);
    if (excl_ensure()) return 2;
    size_t used = 0;
    out[0] = '\0';
    for (const char *p = in; *p; ) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        char line[4096];
        if (n >= sizeof line) return die("z23-lint: derived buffer overflow\n", "");
        memcpy(line, p, n);
        line[n] = '\0';
        if (regexec(&g_excl_re, line, 0, NULL, 0) != 0) {
            int k = snprintf(out + used, cap - used, "%s%s", line, nl ? "\n" : "");
            if (ovf(k, cap - used)) return 2;
            used += (size_t)k;
        }
        p = nl ? nl + 1 : p + n;
        if (!nl) break;
    }
    return 0;
}

int lint_annotate_stray(const char *path, FILE *out)
{
    char cmd[4096];
    if (ovf(snprintf(cmd, sizeof cmd, "git ls-files --error-unmatch -- %s", path),
            sizeof cmd))
        return 2;
    FILE *p = popen(cmd, "r");
    if (!p) return die("z23-lint: popen failed (%s)\n", cmd);
    char *buf = NULL;
    size_t cap = 0;
    while (getline(&buf, &cap, p) >= 0) { }
    free(buf);
    int st = pclose(p);
    if (st == 0)
        return fputs(path, out) < 0 ? die("z23-lint: write failed\n", "") : 0;
    return fprintf(out, "%s [untracked stray file -- not a code violation; "
                   "likely left by a crashed agent/worktree, delete it]", path) < 0
               ? die("z23-lint: write failed\n", "") : 0;
}

int gate_require_scanned(int count, int floor, const char *name,
                                const char *hint)
{
    if (count >= floor) return 0;
    fprintf(stderr, "%s: FATAL — scan set is '%d' (< floor %d).\n", name, count, floor);
    fputs("  The scan producer (find/glob/grep) returned too little; a\n"
          "  scanned dir/file was likely renamed, moved, or deleted.\n"
          "  Refusing to report 'clean' off a hollow (empty) scan.\n", stderr);
    if (hint && hint[0]) fprintf(stderr, "  %s\n", hint);
    return 2;
}

int gate_count_and_report(const char *matches, int *out_count)
{
    *out_count = 0;
    if (!matches) return 0;
    int any = 0;
    for (const char *s = matches; *s; s++)
        if (!isspace((unsigned char)*s)) { any = 1; break; }
    if (!any) return 0;
    for (const char *p = matches; *p; ) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (n > 0) {
            (*out_count)++;
            if (fwrite(p, 1, n, stderr) != n || fputc('\n', stderr) == EOF)
                return die("z23-lint: write failed\n", "");
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

const char *clock_mode(void)
{ const char *m = getenv("ZCL_LINT_MODE"); return (m && m[0]) ? m : "FAIL"; }
int clock_grade(int v, const char *mode)
{ return (v > 0 && strcmp(mode, "FAIL") == 0) ? 1 : 0; }
int sr_has(const struct sr_set *s, const char *name)
{ for (int i = 0; i < s->count; i++) if (!strcmp(s->n[i], name)) return 1; return 0; }

int sr_add(struct sr_set *s, const char *name)
{
    size_t n = strlen(name);
    if (sr_has(s, name)) return 0;
    if (s->count >= SR_ALLOW || n >= SR_NAME) return die("z23-lint: stray-root overflow\n", "");
    memcpy(s->n[s->count++], name, n + 1);
    return 0;
}

int sr_load(struct sr_set *s, const char *path)
{
    FILE *f = lintc_read_regular(path);
    if (!f) {
#if defined(_WIN32)
        /* Only proven absence is optional. UCRT can report ENOENT when
         * an intermediate component is a file rather than a directory. */
        enum lint_path_kind kind;
        if (lint_path_classify(path, &kind) != 0 && errno == ENOENT)
            return 0;
        return die("z23-lint: cannot open %s\n", path);
#else
        return errno == ENOENT ? 0 : die("z23-lint: cannot open %s\n", path);
#endif
    }
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;
    ssize_t len;
    while (rc == 0 && (len = getline(&line, &cap, f)) >= 0) {
#if defined(_WIN32)
        if (memchr(line, '\0', (size_t)len)) {
            rc = die("z23-lint: embedded NUL in baseline %s\n", path);
            break;
        }
#endif
        char *h = strchr(line, '#'), *p = line;
        if (h) *h = '\0';
        while (*p && isspace((unsigned char)*p)) p++;
        size_t n = strlen(p);
        while (n && isspace((unsigned char)p[n - 1])) p[--n] = '\0';
        if (n) rc = sr_add(s, p);
    }
    return fin(f, line, path, rc);
}

int capture_cmd(const char *cmd, char *out, size_t cap, int *code)
{
    FILE *p = popen(cmd, "r");
    if (!p)
        return die("z23-lint: popen failed (%s)\n", cmd);
    size_t used = 0;
    out[0] = '\0';
    int rc = 0;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, p)) > 0) {
        if (used + n >= cap) {
            rc = die("z23-lint: derived buffer overflow\n", "");
            break;
        }
        memcpy(out + used, buf, n);
        used += n;
        out[used] = '\0';
    }
    if (rc == 0 && ferror(p))
        rc = die("z23-lint: read failed (%s)\n", cmd);
    int st = pclose(p);
    if (rc)
        return rc;
    while (used && out[used - 1] == '\n')
        out[--used] = '\0';
    *code = lc_pipe_code(st);
    return 0;
}

#if defined(_WIN32)
/* Validate each existing prefix before descending, including a competing
 * creator's result. A reparse point is never an existing directory here. */
static int csr_ensure_dir(const char *path)
{
    enum lint_path_kind kind;
    if (lint_path_classify(path, &kind) != 0) {
        wchar_t wide[32768];
        if (errno != ENOENT || !platform_windows_wide_path(path, wide) ||
            (!CreateDirectoryW(wide, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) ||
            lint_path_classify(path, &kind) != 0)
            return die("z23-lint: mkdir failed: %s\n", path);
    }
    return kind == LINT_PATH_DIRECTORY ? 0 : die("z23-lint: not a directory: %s\n", path);
}
#endif

#if defined(_WIN32)
static int csr_mkdirs_from(char *buf, char *first)
{
    for (char *p = first; *p; p++) {
        if (*p != '/' || p == buf || p[-1] == '/')
            continue;
        *p = '\0';
        if (csr_ensure_dir(buf))
            return 2;
        *p = '/';
    }
    return csr_ensure_dir(buf);
}
#endif

#if defined(_WIN32)
static int csr_windows_mkdirs(char *buf, const char *path)
{
    if (!lint_path_spelling_ok(buf) || !zcl_windows_path_utf8_valid(buf))
        return die("z23-lint: invalid directory: %s\n", path);
    for (char *s = buf; *s; s++)
        if (*s == '\\')
            *s = '/';
    char *first = buf;
    if (platform_path_drive_absolute(buf))
        first += 3;
    else if (buf[0] == '/' && buf[1] == '/') {
        if (!platform_path_unc_absolute(buf))
            return die("z23-lint: invalid share: %s\n", path);
        first = strchr(buf + 2, '/') + 1;
        first += strcspn(first, "/");
    }
    if (strchr(first, ':'))
        return die("z23-lint: invalid directory: %s\n", path);
    return csr_mkdirs_from(buf, first);
}
#endif

int csr_mkdirs(const char *path)
{
    char buf[4096];
    if (ovf(snprintf(buf, sizeof buf, "%s", path), sizeof buf))
        return 2;
#if defined(_WIN32)
    return csr_windows_mkdirs(buf, path);
#else
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return die("z23-lint: mkdir failed: %s\n", buf);
        *p = '/';
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST)
        return die("z23-lint: mkdir failed: %s\n", buf);
    return 0;
#endif
}

int csr_write(const char *path, const char *text)
{
    char dir[4096];
    const char *slash = strrchr(path, '/');
    if (!slash)
        return die("z23-lint: path too long: %s\n", path);
    size_t n = (size_t)(slash - path);
    if (n >= sizeof dir)
        return die("z23-lint: path too long: %s\n", path);
    memcpy(dir, path, n);
    dir[n] = '\0';
    int rc = csr_mkdirs(dir);
    if (rc)
        return rc;
    FILE *f = fopen(path, "w");
    if (!f)
        return die("z23-lint: cannot open %s\n", path);
    size_t len = strlen(text);
    rc = fwrite(text, 1, len, f) != len;
    if (fclose(f) != 0 && rc == 0)
        return die("z23-lint: fclose failed: %s\n", path);
    return rc ? die("z23-lint: write failed\n", "") : 0;
}

int csr_slurp(FILE *f, char *buf, size_t cap)
{
    rewind(f);
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    return ferror(f) ? die("z23-lint: read failed\n", "") : 0;
}

int psp_st_reset(FILE *out)
{
    rewind(out);
    return ftruncate(fileno(out), 0) != 0;
}

int rap_rm_rf(const char *root)
{
    char cmd[8192], dump[64];
    int code = 0;
    if (strchr(root, '\''))
        return die("z23-lint: path too long: %s\n", root);
    if (ovf(snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", root), sizeof cmd))
        return 2;
    return capture_cmd(cmd, dump, sizeof dump, &code);
}

int sh_single_quote(const char *in, char *out, size_t cap)
{
    size_t used = 0;
    if (cap < 3)
        return die("z23-lint: derived buffer overflow\n", "");
    out[used++] = '\'';
    for (const char *p = in; *p; p++) {
        if (*p == '\'') {
            if (used + 4 >= cap)
                return die("z23-lint: derived buffer overflow\n", "");
            out[used++] = '\'';
            out[used++] = '\\';
            out[used++] = '\'';
            out[used++] = '\'';
        } else {
            if (used + 2 > cap)
                return die("z23-lint: derived buffer overflow\n", "");
            out[used++] = *p;
        }
    }
    if (used + 2 > cap)
        return die("z23-lint: derived buffer overflow\n", "");
    out[used++] = '\'';
    out[used] = '\0';
    return 0;
}

/* The program's own absolute path, derived from argv[0] exactly the way the
 * shell gates derive SCRIPT_DIR — `cd "$(dirname "$0")" && pwd` — by entering
 * the directory and reading the working directory back. Every caller reaches
 * this binary through the tools/lint shim, which always passes a path with a
 * directory part; a bare name (found via PATH) is refused. No /proc read. */
const char *g_lint_argv0;

#if defined(_WIN32)
/* Callers use both UTF-8 platform paths and narrow chdir/fopen. Never
 * let those select different trees. Reject dot components before the
 * directory port normalizes them and walks the real ancestors. */
static bool lint_windows_absolute(char *path)
{
    if (!platform_path_drive_absolute(path) || !path[3] ||
        strchr(path + 2, ':') || !lint_path_spelling_ok(path))
        return false;
    bool utf8 = (AreFileApisANSI() ? GetACP() : GetOEMCP()) == CP_UTF8;
    for (char *p = path; *p; p++) {
        if (!utf8 && (unsigned char)*p >= 128)
            return false;
        if (*p == '\\') *p = '/';
    }
    return !strstr(path, "//") && !strstr(path, "/./") &&
           !strstr(path, "/../") && path[strlen(path) - 1] != '.';
}
#endif

#if defined(_WIN32)
static int lint_windows_self_exe(char *buf, size_t cap)
{
    char image[4096];
    enum lint_path_kind kind;
    if (!os_proc_exe_path(image, sizeof image) || !lint_windows_absolute(image))
        return die("z23-lint: cannot resolve executable path\n", "");
    char *leaf = strrchr(image, '/');
    if (!leaf || leaf == image + 2 || !leaf[1])
        return die("z23-lint: cannot resolve executable path\n", "");
    *leaf++ = '\0';
    if (!platform_directory_canonical_real(image, buf, cap))
        return die("z23-lint: cannot resolve executable directory\n", "");
    size_t n = strlen(buf);
    if (ovf(snprintf(buf + n, cap - n, "/%s", leaf), cap - n) ||
        !lint_windows_absolute(buf) || lint_path_classify(buf, &kind) ||
        kind != LINT_PATH_REGULAR)
        return die("z23-lint: cannot resolve executable path\n", "");
    return 0;
}
#endif

int lint_self_exe(char *buf, size_t cap)
{
#if defined(_WIN32)
    return lint_windows_self_exe(buf, cap);
#else
    const char *a0 = g_lint_argv0;
    const char *slash = a0 ? strrchr(a0, '/') : NULL;
    char dir[4096], here[4096], there[4096];
    if (!slash || cap == 0)
        return die("z23-lint: cannot resolve executable path\n", "");
    size_t dlen = slash == a0 ? 1 : (size_t)(slash - a0);
    if (dlen >= sizeof dir || !getcwd(here, sizeof here))
        return die("z23-lint: cannot resolve executable path\n", "");
    memcpy(dir, a0, dlen);
    dir[dlen] = '\0';
    int ok = chdir(dir) == 0 && getcwd(there, sizeof there) != NULL;
    if (chdir(here) != 0)
        return die("z23-lint: cannot restore working directory\n", "");
    if (!ok)
        return die("z23-lint: cannot resolve executable path\n", "");
    int n = snprintf(buf, cap, "%s/%s", there, slash + 1);
    if (n < 0 || (size_t)n >= cap)
        return die("z23-lint: cannot resolve executable path\n", "");
    return 0;
#endif
}

const char *env_or(const char *name, const char *fallback)
{
    const char *e = getenv(name);
    return (e && e[0]) ? e : fallback;
}

#define LINT_DEFAULT_TMPDIR "/tmp"

/* The caller owns the stream. POSIX scratch files have no directory entry
 * by the time the stream is returned. */
FILE *lintc_tmpfile(void)
{
#ifdef _WIN32
    return tmpfile();
#else
#ifdef P_tmpdir
    const char *fallback = P_tmpdir;
#else
    const char *fallback = LINT_DEFAULT_TMPDIR;
#endif
    char path[4096];
    const char suffix[] = "/z23-lint.XXXXXX";
    const char *dir = env_or("TMPDIR", fallback);
    size_t len = strlen(dir);
    while (len > 0 && dir[len - 1] == '/')
        --len;
    if (len > sizeof path - sizeof suffix) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(path, dir, len);
    memcpy(path + len, suffix, sizeof suffix);
    int fd = mkstemp(path);
    if (fd < 0)
        return NULL;

    int rc;
    do {
        rc = unlink(path);
    } while (rc < 0 && errno == EINTR);
    FILE *stream = rc == 0 ? fdopen(fd, "w+b") : NULL;
    if (!stream) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }
    return stream;
#endif
}

/* A gate's scratch directory is named under $TMPDIR (else /tmp)
 * plus z23-lint-<tag>.XXXXXX, created by mkdtemp. Gates call this instead
 * of repeating the literal, so check-no-bare-tmp-fixture pins it once. */
int lint_mkdtemp(char *out, size_t cap, const char *tag)
{
    int n = snprintf(out, cap, "%s/z23-lint-%s.XXXXXX",
                     env_or("TMPDIR", LINT_DEFAULT_TMPDIR), tag);
    if (n < 0 || (size_t)n >= cap)
        return die("z23-lint: scratch path too long for %s\n", tag);
    if (!mkdtemp(out))
        return die("z23-lint: cannot create a scratch directory for %s\n",
                   tag);
    return 0;
}

static int cic_root_from_image(char *buf, size_t cap)
{
    if (lint_self_exe(buf, cap))
        return 2;
    /* $ROOT/build/bin/z23-lint → $ROOT (executable dir, then two parents). */
    for (int i = 0; i < 3; i++) {
        char *slash = strrchr(buf, '/');
        if (!slash || slash == buf)
            return die("z23-lint: cannot resolve executable path\n", "");
#if defined(_WIN32)
        if (slash == buf + 2 || (i == 1 && strcmp(slash + 1, "bin")) ||
            (i == 2 && strcmp(slash + 1, "build")))
            return die("z23-lint: executable is outside build/bin\n", "");
#endif
        *slash = '\0';
    }
    return 0;
}

#if !defined(_WIN32)
static int cic_posix_root(const char *ov, char *buf, size_t cap)
{
    if (ov[0] != '/')
        return die("z23-lint: ZCL_LINT_REPO_ROOT must be an absolute directory\n", "");
    int n = snprintf(buf, cap, "%s", ov);
    if (n < 0 || (size_t)n >= cap)
        return die("z23-lint: ZCL_LINT_REPO_ROOT too long\n", "");
    return 0;
}
#endif

/* ZCL_LINT_REPO_ROOT, when set, names the tree to lint and wins over the
 * executable's own path: `precheck` sets it per tree so a gate that resolves
 * its root here (and a cic_invoke child, which inherits it) sees that tree. */
int cic_repo_root(char *buf, size_t cap)
{
    const char *ov = getenv("ZCL_LINT_REPO_ROOT");
#if defined(_WIN32)
    /* A lossy narrow environment value must not name a different root.
     * Only a genuinely absent override permits image-relative discovery. */
    wchar_t wide[4096];
    char path[4096];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(L"ZCL_LINT_REPO_ROOT", wide, 4096);
    if (ov || n || GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
        if (!ov || !n || n >= 4096 || !platform_windows_copy_utf8(wide, path, sizeof path) ||
            strcmp(ov, path) || !lint_windows_absolute(path) ||
            !platform_directory_canonical_real(path, buf, cap) || !lint_windows_absolute(buf))
            return die("z23-lint: ZCL_LINT_REPO_ROOT must be an absolute directory\n", "");
        return 0;
    }
#else
    if (ov)
        return cic_posix_root(ov, buf, cap);
#endif
    return cic_root_from_image(buf, cap);
}

int cic_invoke(const char *gate, int merge_err, char *out, size_t cap,
                      int *code)
{
    char exe[4096], quoted[8192], cmd[8192];
    if (lint_self_exe(exe, sizeof exe)
        || sh_single_quote(exe, quoted, sizeof quoted)
        || ovf(snprintf(cmd, sizeof cmd, "%s %s%s", quoted, gate,
                        merge_err ? " 2>&1" : ""), sizeof cmd))
        return 2;
    return capture_cmd(cmd, out, cap, code);
}

int lint_stream_has_nul(FILE *f, int *out)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int found = 0;
    while (!found && (n = getline(&line, &cap, f)) >= 0)
        found = memchr(line, '\0', (size_t)n) != NULL;
    free(line);
    rewind(f);
    *out = found;
    return 0;
}
