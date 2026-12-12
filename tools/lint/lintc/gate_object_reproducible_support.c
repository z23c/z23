/* Copyright 2026 Rhett Creighton - Licensed under Apache-2.0
 *
 * purpose: Support for the check-object-reproducible lint gate
 * (gate_object_reproducible.c): a FIPS 180-4 SHA-256, bounded no-shell file
 * helpers (read, hash, copy, recursive remove, PATH lookup), the ELF64
 * section walk that bounds-checks every header and names the first differing
 * section, and the gate's pure self-test (SHA-256 known answers, ELF bounds,
 * argument refusals, report-only excusing only a mismatch, and the real
 * compile runner driven by false, true, find, cp so a failed or empty compile
 * can never be satisfied by a stale object). Split from the gate only to keep
 * each file under the 1500-line ceiling.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/wait.h>
#endif
#include "lintc.h"
#include "gate_object_reproducible_priv.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#if defined(_WIN32)
#include "platform/directory_transaction.h"
#endif

/* ---- SHA-256 (FIPS 180-4) ------------------------------------------- */

static const uint32_t k_or_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t or_ror(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void or_sha_block(struct or_sha *s, const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = zcl_read_u32_be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = or_ror(w[i - 15], 7) ^ or_ror(w[i - 15], 18)
                      ^ (w[i - 15] >> 3);
        uint32_t s1 = or_ror(w[i - 2], 17) ^ or_ror(w[i - 2], 19)
                      ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t v[8];
    memcpy(v, s->h, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (or_ror(v[4], 6) ^ or_ror(v[4], 11)
                              ^ or_ror(v[4], 25))
                      + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k_or_k[i] + w[i];
        uint32_t t2 = (or_ror(v[0], 2) ^ or_ror(v[0], 13) ^ or_ror(v[0], 22))
                      + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof v[0]);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        s->h[i] += v[i];
}

void or_sha_init(struct or_sha *s)
{
    static const uint32_t iv[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    memcpy(s->h, iv, sizeof iv);
    s->total = 0;
    s->fill = 0;
}

void or_sha_update(struct or_sha *s, const void *data, size_t len)
{
    const uint8_t *p = data;
    s->total += len;
    while (len > 0) {
        size_t n = 64 - s->fill;
        if (n > len)
            n = len;
        memcpy(s->blk + s->fill, p, n);
        s->fill += n;
        p += n;
        len -= n;
        if (s->fill == 64) {
            or_sha_block(s, s->blk);
            s->fill = 0;
        }
    }
}

void or_sha_hex(struct or_sha *s, char out[65])
{
    uint64_t bits = s->total * 8;
    uint8_t pad = 0x80;
    or_sha_update(s, &pad, 1);
    pad = 0;
    while (s->fill != 56)
        or_sha_update(s, &pad, 1);
    uint8_t len[8];
    zcl_write_u64_be(len, bits);
    or_sha_update(s, len, 8);
    for (int i = 0; i < 8; i++)
        (void)snprintf(out + 8 * i, 9, "%08x", s->h[i]);
}

void or_sha_buf(const void *data, size_t len, char out[65])
{
    struct or_sha s;
    or_sha_init(&s);
    or_sha_update(&s, data, len);
    or_sha_hex(&s, out);
}


/* ---- bounded file helpers ------------------------------------------- */

unsigned char *or_read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    unsigned char *buf = zcl_malloc(OR_OBJ_MAX + 1, "or_read_file");
    if (!buf) {
        (void)fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, OR_OBJ_MAX + 1, f);
    bool bad = ferror(f) != 0 || n > OR_OBJ_MAX;
    (void)fclose(f);
    if (bad) {
        free(buf);
        return NULL;
    }
    *len = n;
    return buf;
}

/* An executable-looking FIFO must refuse without waiting for a writer. */
static FILE *or_open_hash(const char *path)
{
#if defined(_WIN32)
    return fopen(path, "rb");
#else
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *f = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? fdopen(fd, "rb") : NULL;
    if (!f) close(fd);
    return f;
#endif
}

static bool or_hashing_allowed(bool compiler)
{
    return !compiler || (!g_or_sig && or_now_ms() < g_or_deadline_ms);
}

static bool or_hash_path(const char *path, char out[65], bool compiler)
{
    FILE *f = or_open_hash(path);
    if (!f) return false;
    struct or_sha s; unsigned char buf[65536]; size_t n;
    or_sha_init(&s);
    while (or_hashing_allowed(compiler) && (n = fread(buf, 1, sizeof buf, f)) > 0)
        or_sha_update(&s, buf, n);
    bool ok = feof(f) && !ferror(f);
    (void)fclose(f);
    if (ok) or_sha_hex(&s, out);
    return ok;
}

bool or_hash_file(const char *path, char out[65])
{
    return or_hash_path(path, out, false);
}

bool or_hash_compiler(const char *path, char out[65])
{
    return or_hash_path(path, out, true);
}

static bool or_copy_file(const char *src, const char *dst)
{
    size_t n = 0;
    unsigned char *buf = or_read_file(src, &n);
    if (!buf)
        return false;
    FILE *f = fopen(dst, "wb");
    bool ok = f && fwrite(buf, 1, n, f) == n;
    if (f && fclose(f) != 0)
        ok = false;
    free(buf);
    return ok;
}

bool or_mkparent(const char *path)
{
    char buf[OR_PATH];
    if (snprintf(buf, sizeof buf, "%s", path) >= (int)sizeof buf)
        return false;
    char *slash = strrchr(buf, '/');
    if (!slash)
        return true;
    *slash = '\0';
    return csr_mkdirs(buf) == 0;
}

bool or_join(char *out, size_t cap, const char *a, const char *b)
{
    return snprintf(out, cap, "%s/%s", a, b) < (int)cap;
}

bool or_copy_tree(const char *src, const char *dst, int depth)
{
    struct stat st;
    if (depth > OR_DEPTH_MAX || stat(src, &st) != 0)
        return false;
    if (!S_ISDIR(st.st_mode))
        return or_mkparent(dst) && or_copy_file(src, dst);
    DIR *d = opendir(src);
    if (!d || csr_mkdirs(dst) != 0) {
        if (d)
            (void)closedir(d);
        return false;
    }
    bool ok = true;
    struct dirent *e;
    while (ok && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char s2[OR_PATH], d2[OR_PATH];
        ok = or_join(s2, sizeof s2, src, e->d_name)
             && or_join(d2, sizeof d2, dst, e->d_name)
             && or_copy_tree(s2, d2, depth + 1);
    }
    (void)closedir(d);
    return ok;
}

/* POSIX unlinks symlinks without following them. Windows delegates the
 * entire operation to retained directory transactions, with no path walk
 * fallback on a refused namespace. */
bool or_rm_rf(const char *path, int depth)
{
#if defined(_WIN32)
    return depth == 0 && platform_directory_transaction_remove_tree(path);
#else
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT;
    if (!S_ISDIR(st.st_mode))
        return unlink(path) == 0;
    DIR *d = depth > OR_RM_DEPTH ? NULL : opendir(path);
    if (!d)
        return false;
    bool ok = true;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        char c[OR_PATH];
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (!or_join(c, sizeof c, path, e->d_name)
            || !or_rm_rf(c, depth + 1))
            ok = false;
    }
    (void)closedir(d);
    return rmdir(path) == 0 && ok;
#endif
}

/* NULL when `name` is a usable clang driver name: a bare name or an absolute
 * path, 1..127 bytes of [A-Za-z0-9._+-] (and / for a path), else the reason. */
const char *or_clang_flaw(const char *name)
{
    if (!name || !name[0])
        return "--clang is empty: name the clang driver (REPRO_GATE_CLANG)";
    if (strlen(name) > 127)
        return "--clang is longer than 127 bytes";
    if (strchr(name, '/') && name[0] != '/')
        return "--clang has a slash but is not an absolute path";
    if (strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                     "0123456789._+-/") != strlen(name))
        return "--clang has a character outside [A-Za-z0-9._+-/]";
    if (strstr(name, "..") || name[0] == '-')
        return "--clang starts with - or contains ..";
    return NULL;
}

/* Resolve a compiler name to an executable path; false when absent. */
bool or_find_exe(const char *name, char *out, size_t cap)
{
    if (strchr(name, '/'))
        return snprintf(out, cap, "%s", name) < (int)cap
               && access(out, X_OK) == 0;
    const char *path = getenv("PATH");
    if (!path)
        return false;
    char dir[OR_PATH];
    while (*path) {
        size_t n = strcspn(path, ":");
        if (n > 0 && n < sizeof dir) {
            memcpy(dir, path, n);
            dir[n] = '\0';
            if (or_join(out, cap, dir, name) && access(out, X_OK) == 0)
                return true;
        }
        path += n + (path[n] == ':' ? 1 : 0);
    }
    return false;
}

/* ---- ELF section comparison ----------------------------------------- */

struct or_sec {
    const char *name;
    const unsigned char *data;
    uint64_t size;
    uint32_t type;
};

static uint64_t or_le(const unsigned char *p, int n)
{
    if (n == 2)
        return zcl_read_u16_le(p);
    return n == 4 ? zcl_read_u32_le(p) : zcl_read_u64_le(p);
}

struct or_elf {
    const unsigned char *b;
    size_t len;
    uint64_t shoff, shnum, shstr;
};

static bool or_elf_open(struct or_elf *e, const unsigned char *b, size_t len)
{
    if (len < 64 || memcmp(b, "\177ELF", 4) != 0 || b[4] != 2 || b[5] != 1)
        return false;
    e->b = b;
    e->len = len;
    e->shoff = or_le(b + 40, 8);
    e->shnum = or_le(b + 60, 2);
    e->shstr = or_le(b + 62, 2);
    return or_le(b + 58, 2) == 64 && e->shnum > 0 && e->shstr < e->shnum
           && e->shoff <= len && e->shnum * 64 <= len - e->shoff;
}

static bool or_elf_sec(const struct or_elf *e, uint64_t i, struct or_sec *s)
{
    const unsigned char *h = e->b + e->shoff + i * 64;
    const unsigned char *sh = e->b + e->shoff + e->shstr * 64;
    uint64_t noff = or_le(h, 4);
    uint64_t stroff = or_le(sh + 24, 8), strsz = or_le(sh + 32, 8);
    s->type = (uint32_t)or_le(h + 4, 4);
    uint64_t off = or_le(h + 24, 8);
    s->size = or_le(h + 32, 8);
    if (stroff > e->len || strsz > e->len - stroff || noff >= strsz)
        return false;
    s->name = (const char *)e->b + stroff + noff;
    if (memchr(s->name, 0, strsz - noff) == NULL)
        return false;
    s->data = e->b + off;
    return s->type == 8 /* NOBITS */
           || (off <= e->len && s->size <= e->len - off);
}

/* An ELF64 little-endian file of e_type `t` (1 relocatable) whose every
 * section header, name and data range lies inside the buffer; `t2` is an
 * alternative accepted type (pass `t` again for none). */
static bool or_elf_typed(const unsigned char *b, size_t len, int t, int t2)
{
    struct or_elf e;
    if (!or_elf_open(&e, b, len)
        || (or_le(b + 16, 2) != (uint64_t)t && or_le(b + 16, 2) != (uint64_t)t2))
        return false;
    for (uint64_t i = 0; i < e.shnum; i++) {
        struct or_sec s;
        if (!or_elf_sec(&e, i, &s))
            return false;
    }
    return true;
}

bool or_elf_valid(const unsigned char *b, size_t len)
{
    return or_elf_typed(b, len, 1, 1);
}

/* A linked executable: ET_EXEC or ET_DYN (position independent). */
bool or_elf_linked(const unsigned char *b, size_t len)
{
    return or_elf_typed(b, len, 2, 3);
}

static bool or_bitcode_signature(const unsigned char *b, size_t len)
{
    return len >= 4 && len % 4 == 0 && memcmp(b, "BC\xc0\xde", 4) == 0;
}

static const char *or_non_elf_format(const unsigned char *a, size_t la,
                                     const unsigned char *b, size_t lb)
{
    return or_bitcode_signature(a, la) && or_bitcode_signature(b, lb)
               ? "<llvm-bitcode>" : "<not-elf64-le>";
}

/* Name the first differing ELF section, or the format for LLVM modules. */
void or_elf_first_diff(const unsigned char *a, size_t la,
                              const unsigned char *b, size_t lb, char *out,
                              size_t cap)
{
    struct or_elf ea, eb;
    if (!or_elf_open(&ea, a, la) || !or_elf_open(&eb, b, lb)) {
        (void)snprintf(out, cap, "%s", or_non_elf_format(a, la, b, lb));
        return;
    }
    uint64_t n = ea.shnum < eb.shnum ? ea.shnum : eb.shnum;
    for (uint64_t i = 0; i < n; i++) {
        struct or_sec sa, sb;
        if (!or_elf_sec(&ea, i, &sa) || !or_elf_sec(&eb, i, &sb)) {
            (void)snprintf(out, cap, "<bad-section-header-%llu>",
                           (unsigned long long)i);
            return;
        }
        if (strcmp(sa.name, sb.name) != 0 || sa.size != sb.size
            || sa.type != sb.type
            || (sa.type != 8 && memcmp(sa.data, sb.data, sa.size) != 0)) {
            (void)snprintf(out, cap, "%s", sa.name[0] ? sa.name : "<null>");
            return;
        }
    }
    (void)snprintf(out, cap, ea.shnum != eb.shnum
                   ? "<section-count>" : "<elf-header-or-section-table>");
}
/* Append exactly one bracketed line naming how the child ended. The first
 * matching cause wins: timeout, no exit status (spawn failed or the exit was
 * not observed), output overflow, a clean exit whose output never closed,
 * then the exit code itself. */
static void or_cause_text(const struct zcl_spawn_binary_observation *ob,
                          int budget, char *line, size_t cap)
{
    if (ob->timed_out)
        (void)snprintf(line, cap, "[child timed out after %d ms]", budget);
    else if (!ob->exit_observed)
        (void)snprintf(line, cap, "[child did not report an exit status]");
    else if (ob->overflow)
        (void)snprintf(line, cap, "[child output exceeded the capture buffer]");
    else if (ob->exit_code == 0 && !ob->eof)
        (void)snprintf(line, cap,
                       "[child exit 0 but its output stream did not close]");
    else if (ob->exit_code > 128)
        (void)snprintf(line, cap, "[child exit %d (128+signal %d)]",
                       ob->exit_code, ob->exit_code - 128);
    else
        (void)snprintf(line, cap, "[child exit %d]", ob->exit_code);
}

void or_append_cause(char *diag, size_t n,
                     const struct zcl_spawn_binary_observation *ob, int budget)
{
    char line[160];
    or_cause_text(ob, budget, line, sizeof line);
    if (n > 0 && diag[n - 1] != '\n')
        diag[n++] = '\n';
    (void)snprintf(diag + n, OR_DIAG - n, "%s", line);
}

/* Print the first OR_DIAG_LINES lines of a diagnostic, then its last line
 * (the bracketed cause) even when the text runs longer than that. */
void or_print_diag(const char *diag)
{
    const char *p = diag;
    size_t len = strlen(diag);
    const char *last = diag;
    for (int line = 0; *p && line < OR_DIAG_LINES; line++) {
        size_t n = strcspn(p, "\n");
        printf("    compiler: %.*s\n", (int)(n > 200 ? 200 : n), p);
        p += n + (p[n] == '\n' ? 1 : 0);
    }
    while (len > 0 && diag[len - 1] == '\n')
        len--;
    for (size_t i = 0; i < len; i++)
        if (diag[i] == '\n')
            last = diag + i + 1;
    if (*p && last >= p) {
        size_t n = strcspn(last, "\n");
        printf("    compiler: %.*s\n", (int)(n > 200 ? 200 : n), last);
    }
}

/* ---- skipped cases and the summary line ------------------------------- */

enum { OR_SKIP_MAX = 32, OR_LIST = 512 };
static const char *g_or_skips[OR_SKIP_MAX];
static int g_or_nskips;

void or_skips_reset(void)
{
    g_or_nskips = 0;
}

/* Records a case skipped because its tool is missing and it is allowed. The
 * case table has far fewer than OR_SKIP_MAX entries. */
void or_skip_note(const char *name)
{
    if (g_or_nskips < OR_SKIP_MAX)
        g_or_skips[g_or_nskips++] = name;
}

/* The summary line from its inputs alone. One skip makes the word
 * PASS_WITH_SKIPS; the line always ends with skipped=<names> or skipped=none.
 * The names are fixed case-table names, far below OR_LIST. */
void or_summary_text(char *out, size_t cap, int worst, int runs,
                     const char *clang, double wall_s,
                     const char *const *skips, int nskips)
{
    char list[OR_LIST] = "none";
    if (nskips > 0) {
        size_t off = 0;
        list[0] = '\0';
        for (int i = 0; i < nskips; i++) {
            int k = snprintf(list + off, sizeof list - off, "%s%s",
                             i ? "," : "", skips[i]);
            if (k < 0 || (size_t)k >= sizeof list - off)
                break;
            off += (size_t)k;
        }
    }
    const char *word = worst != 0 ? "FAIL"
                       : nskips > 0 ? "PASS_WITH_SKIPS" : "PASS";
    (void)snprintf(out, cap, "check-object-reproducible: %s "
                   "compiler_invocations=%d clang=%s wall_s=%.1f skipped=%s",
                   word, runs, clang, wall_s, list);
}

void or_print_summary(int worst, int runs, const char *clang, double wall_s)
{
    char line[OR_LIST + 160];
    or_summary_text(line, sizeof line, worst, runs, clang, wall_s,
                    g_or_skips, g_or_nskips);
    printf("%s\n", line);
}

/* ---- case scheduling -------------------------------------------------- */

static int or_deadline(const struct or_case *cs, int64_t start_ms)
{
    printf("check-object-reproducible: REFUSED DEADLINE_EXCEEDED: "
           "OR_DEADLINE_S=%d elapsed_s=%.1f; ", OR_DEADLINE_S,
           (double)(or_now_ms() - start_ms) / 1000.0);
    if (cs)
        printf("case %s and the cases after it were not started\n", cs->name);
    else
        puts("the running cases reached the deadline");
    return OR_REFUSED;
}

static int or_run_serial(const struct or_cfg *cfg, const struct or_case *cases,
                         int count, or_case_fn run, int64_t start_ms)
{
    int worst = OR_OK;
    for (int i = 0; i < count && !g_or_sig; i++) {
        if (or_now_ms() >= g_or_deadline_ms)
            return or_deadline(&cases[i], start_ms);
        int rc = run(cfg, &cases[i]);
        if (rc > worst)
            worst = rc;
    }
    return worst;
}

#if !defined(_WIN32)
struct or_case_result {
    int rc;
    int runs;
    bool skipped;
};

struct or_worker {
    FILE *output;
    int result_fd;
    pid_t pid;
    int forwarded;
    bool valid;
    struct or_case_result result;
};

static int or_jobs(int count)
{
    const char *value = getenv("ZCL_OBJREPRO_JOBS");
    if (!value || !*value)
        value = getenv("ZCL_CC_JOBS");
    if (!value || !*value)
        return count;
    char *end;
    long jobs = strtol(value, &end, 10);
    if (*end || jobs < 1)
        return 1;
    return jobs > count ? count : (int)jobs;
}

static FILE *or_capture_file(void)
{
    FILE *file = lintc_tmpfile();
    if (!file && errno == ENOENT && csr_mkdirs(env_or("TMPDIR", "test-tmp")) == 0)
        file = lintc_tmpfile();
    return file;
}

static void or_worker_child(struct or_worker *workers, int i, int result_fd,
                            const struct or_cfg *cfg, const struct or_case *cs,
                            or_case_fn run)
{
    int output = fileno(workers[i].output);
    if (dup2(output, STDOUT_FILENO) < 0
        || fcntl(STDOUT_FILENO, F_SETFD, FD_CLOEXEC) < 0)
        _exit(1);
    for (int j = 0; j <= i; j++) {
        if (fileno(workers[j].output) != STDOUT_FILENO)
            close(fileno(workers[j].output));
        if (workers[j].result_fd >= 0)
            close(workers[j].result_fd);
    }
    g_or_runs = 0;
    or_skips_reset();
    int rc = run(cfg, cs);
    struct or_case_result result = { .rc = rc, .runs = g_or_runs,
                                     .skipped = g_or_nskips != 0 };
    if (fflush(stdout) != 0 || ferror(stdout))
        _exit(1);
    ssize_t n;
    do {
        n = write(result_fd, &result, sizeof result);
    } while (n < 0 && errno == EINTR);
    close(result_fd);
    _exit(n == sizeof result ? 0 : 1);
}

static bool or_worker_start(struct or_worker *workers, int i,
                            const struct or_cfg *cfg, const struct or_case *cs,
                            or_case_fn run)
{
    struct or_worker *w = &workers[i];
    int p[2];
    w->output = or_capture_file();
    if (!w->output)
        return false;
    if (pipe(p) != 0)
        goto fail;
    w->result_fd = p[0];
    int out_rc = fflush(stdout);
    int err_rc = fflush(stderr);
    if (out_rc == 0 && err_rc == 0 && fcntl(p[1], F_SETFD, FD_CLOEXEC) == 0
        && !g_or_sig && or_now_ms() < g_or_deadline_ms) {
        w->pid = fork();
        if (w->pid == 0)
            or_worker_child(workers, i, p[1], cfg, cs, run);
    }
    close(p[1]);
    if (w->pid > 0)
        return true;
    close(p[0]);
fail:
    fclose(w->output);
    return false;
}

static bool or_worker_reap(struct or_worker *w)
{
    int status;
    pid_t pid = waitpid(w->pid, &status, WNOHANG);
    if (pid == 0 || (pid < 0 && errno == EINTR))
        return false;
    if (pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        ssize_t n;
        do {
            n = read(w->result_fd, &w->result, sizeof w->result);
        } while (n < 0 && errno == EINTR);
        w->valid = n == sizeof w->result;
    }
    close(w->result_fd);
    w->result_fd = -1;
    w->pid = 0;
    return true;
}

static int or_worker_poll(struct or_worker *workers, int count,
                          bool stop_all, bool *deadline)
{
    int live = 0;
    if (or_now_ms() >= g_or_deadline_ms)
        *deadline = true;
    int sig = g_or_sig ? g_or_sig : ((stop_all || *deadline) ? SIGTERM : 0);
    for (int i = 0; i < count; i++) {
        struct or_worker *w = &workers[i];
        if (w->pid <= 0 || or_worker_reap(w))
            continue;
        if (sig && sig != w->forwarded) {
            (void)kill(w->pid, sig);
            w->forwarded = sig;
        }
        live++;
    }
    return live;
}

static bool or_replay(FILE *output)
{
    if (fseek(output, 0, SEEK_SET) != 0)
        return false;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, output)) > 0) {
        if (fwrite(buf, 1, n, stdout) != n)
            return false;
    }
    return !ferror(output);
}

static int or_worker_collect(struct or_worker *w, const struct or_case *cs)
{
    bool replayed = or_replay(w->output);
    fclose(w->output);
    if (w->valid) {
        g_or_runs += w->result.runs;
        if (w->result.skipped)
            or_skip_note(cs->name);
        if (replayed)
            return w->result.rc;
    }
    printf("check-object-reproducible: REFUSED WORKER: case %s could not return its output and result\n",
           cs->name);
    return OR_REFUSED;
}

static bool or_may_launch(int started, int count, bool failed)
{
    return started < count && !failed && !g_or_sig
           && or_now_ms() < g_or_deadline_ms;
}

static int or_run_parallel(const struct or_cfg *cfg, const struct or_case *cases,
                           int count, int jobs, or_case_fn run, int64_t start_ms)
{
    struct or_worker *workers = zcl_calloc((size_t)count, sizeof *workers, "objrepro_workers");
    if (!workers) {
        puts("check-object-reproducible: REFUSED WORKER: cannot allocate case slots");
        return OR_REFUSED;
    }
    int started = 0, live = 0, worst = OR_OK;
    bool failed = false, deadline = false;
    do {
        while (live < jobs && or_may_launch(started, count, failed)) {
            if (!or_worker_start(workers, started, cfg, &cases[started], run)) {
                failed = or_may_launch(started, count, false);
                break;
            }
            started++;
            live++;
        }
        live = or_worker_poll(workers, started, failed, &deadline);
        if (live > 0)
            (void)nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
    } while (live > 0 || or_may_launch(started, count, failed));
    for (int i = 0; i < started; i++) {
        int rc = or_worker_collect(&workers[i], &cases[i]);
        if (rc > worst)
            worst = rc;
    }
    free(workers);
    if (failed) {
        printf("check-object-reproducible: REFUSED WORKER: could not start case %s\n",
               cases[started].name);
        return OR_REFUSED;
    }
    if (!g_or_sig && (started < count || deadline))
        return or_deadline(started < count ? &cases[started] : NULL, start_ms);
    return worst;
}
#endif

int or_run_cases(const struct or_cfg *cfg, const struct or_case *cases,
                 int count, or_case_fn run, int64_t start_ms)
{
#if !defined(_WIN32)
    int jobs = or_jobs(count);
    if (jobs > 1)
        return or_run_parallel(cfg, cases, count, jobs, run, start_ms);
#endif
    return or_run_serial(cfg, cases, count, run, start_ms);
}

/* ---- pure-logic selftest ---------------------------------------------- */

static void or_fixture_elf(unsigned char *a, size_t cap)
{
    memset(a, 0, cap);
    memcpy(a, "\177ELF", 4);
    a[4] = 2;
    a[5] = 1;
    a[16] = 1;                /* ET_REL */
    a[40] = 64 + 16;          /* e_shoff: headers after 16 data bytes */
    a[58] = 64;               /* e_shentsize */
    a[60] = 2;                /* e_shnum */
    a[62] = 1;                /* e_shstrndx */
    /* section 0: PROGBITS at offset 64, size 8, name offset 1 (".text") */
    unsigned char *h0 = a + 64 + 16, *h1 = h0 + 64;
    h0[0] = 1;
    h0[4] = 1;
    h0[24] = 64;
    h0[32] = 8;
    /* section 1: STRTAB holding "\0.text\0" at offset 72, size 8 */
    h1[4] = 3;
    h1[24] = 72;
    h1[32] = 8;
    memcpy(a + 73, ".text", 6);
}

static int or_fail(const char *what)
{
    fprintf(stderr, "check_object_reproducible selftest: FAIL - %s\n", what);
    return 1;
}

static int or_selftest_elf(void)
{
    enum { N = 64 + 16 + 64 * 2 };
    unsigned char a[N], b[N];
    char sec[OR_NAME];
    or_fixture_elf(a, sizeof a);
    memcpy(b, a, sizeof a);
    b[66] = 0xff;
    or_elf_first_diff(a, sizeof a, b, sizeof b, sec, sizeof sec);
    if (strcmp(sec, ".text") != 0)
        return or_fail("section differ did not name .text");
    or_elf_first_diff(a, sizeof a, a, sizeof a, sec, sizeof sec);
    if (strcmp(sec, "<elf-header-or-section-table>") != 0)
        return or_fail("equal objects reported a differing section");
    if (!or_elf_valid(a, sizeof a))
        return or_fail("a well-formed ELF was refused");
    return 0;
}

/* The riscv64-link output check takes ET_EXEC + EM_RISCV and refuses an
 * object, a position-independent executable and another machine. */
static int or_selftest_xlink_elf(void)
{
    enum { N = 64 + 16 + 64 * 2 };
    unsigned char a[N];
    or_fixture_elf(a, sizeof a);
    a[16] = 2;                 /* ET_EXEC */
    a[18] = 243;               /* EM_RISCV */
    if (!or_xlink_elf_ok(a, sizeof a))
        return or_fail("a RISC-V ET_EXEC was refused");
    a[18] = 62;                /* EM_X86_64 */
    if (or_xlink_elf_ok(a, sizeof a))
        return or_fail("an x86-64 executable was accepted as riscv64");
    a[18] = 243;
    a[16] = 3;                 /* ET_DYN */
    if (or_xlink_elf_ok(a, sizeof a))
        return or_fail("a RISC-V ET_DYN was accepted as ET_EXEC");
    a[16] = 2;
    a[4] = 1;                  /* ELFCLASS32 */
    if (or_xlink_elf_ok(a, sizeof a))
        return or_fail("a 32-bit ELF was accepted as ELF64");
    return 0;
}

/* Negative bounds: each corruption of the fixture must be refused. */
static int or_selftest_elf_bounds(void)
{
    enum { N = 64 + 16 + 64 * 2 };
    unsigned char a[N], b[N];
    or_fixture_elf(a, sizeof a);
    if (or_elf_valid(a, sizeof a - 1))
        return or_fail("a truncated file (last header cut) was accepted");
    if (or_elf_valid(a, 60))
        return or_fail("a file shorter than the ELF header was accepted");
    memcpy(b, a, sizeof a);
    b[41] = 0xff;                          /* e_shoff far past the end */
    if (or_elf_valid(b, sizeof b))
        return or_fail("a section table offset past the end was accepted");
    memcpy(b, a, sizeof a);
    b[64 + 16 + 24 + 1] = 0xff;            /* section 0 data offset past end */
    if (or_elf_valid(b, sizeof b))
        return or_fail("a section data offset past the end was accepted");
    memcpy(b, a, sizeof a);
    b[16] = 3;                             /* ET_DYN is not an object */
    if (or_elf_valid(b, sizeof b))
        return or_fail("a non-relocatable ELF was accepted");
    return 0;
}

/* The root-path scan must find a path anywhere in a binary, and only there. */
static int or_selftest_contains(void)
{
    const unsigned char h[] = "xx/q/r/y\0/q/checkout";
    if (!or_contains(h, sizeof h - 1, "/q/r"))
        return or_fail("a path inside the output was not found");
    if (!or_contains(h, sizeof h - 1, "/q/checkout"))
        return or_fail("a path at the very end of the output was not found");
    if (or_contains(h, sizeof h - 1, "/q/zzz") || or_contains(h, 3, "xxx")
        || or_contains(h, sizeof h - 1, ""))
        return or_fail("an absent path was reported as present");
    return 0;
}

#define OR_GOOD_ARGS(SEED) \
    "--tree-root", "/t", "--repro-cflags", "-fx", "--base-cflags", "-O2", \
    "--shipped-cflags", "-O3", "--link-flags", "-pthread", \
    "--link-libs", "-lm", "--cross-flags", "-nostdlibinc", \
    "--xcc-flags", "-ffreestanding", "--xld", "mold", "--xld-flags", "-static", \
    "--targets", "clang-riscv64=--target=a,clang-aarch64=--target=b," \
    "riscv64-link=--target=a", \
    "--red-strip", "-ffile-prefix-map=", "--seed-flag", SEED

/* --report-only takes only shipped-recipe and --allow-missing only cross
 * cases. The Makefile's real values pass; an unknown name, host-cc in
 * --allow-missing and shipped-link in --report-only are each refused. */
static int or_selftest_names(void)
{
    char *real[] = { OR_GOOD_ARGS("none"), "--allow-missing",
                     "clang-riscv64,clang-aarch64,riscv64-link", "--report-only",
                     "shipped-recipe" };
    char *unknown[] = { OR_GOOD_ARGS("none"), "--allow-missing", "bogus" };
    char *hostcc[] = { OR_GOOD_ARGS("none"), "--allow-missing", "host-cc" };
    char *xlinkrep[] = { OR_GOOD_ARGS("none"), "--report-only",
                         "riscv64-link" };
    char *shiplink[] = { OR_GOOD_ARGS("none"), "--report-only",
                         "shipped-link" };
    struct or_cfg cfg;
    if (!or_parse((int)(sizeof real / sizeof real[0]), real, &cfg)
        || !or_cfg_names_ok(&cfg))
        return or_fail("the Makefile's --allow-missing and --report-only "
                       "names were refused");
    if (!or_parse((int)(sizeof unknown / sizeof unknown[0]), unknown, &cfg)
        || or_cfg_names_ok(&cfg))
        return or_fail("an unknown --allow-missing case was accepted");
    if (!or_parse((int)(sizeof hostcc / sizeof hostcc[0]), hostcc, &cfg)
        || or_cfg_names_ok(&cfg))
        return or_fail("--allow-missing host-cc was accepted");
    if (!or_parse((int)(sizeof shiplink / sizeof shiplink[0]), shiplink, &cfg)
        || or_cfg_names_ok(&cfg))
        return or_fail("--report-only shipped-link was accepted");
    if (!or_parse((int)(sizeof xlinkrep / sizeof xlinkrep[0]), xlinkrep, &cfg)
        || or_cfg_names_ok(&cfg))
        return or_fail("--report-only riscv64-link was accepted");
    return 0;
}

/* --targets must name every cross case (riscv64-link included), --xld must
 * not be empty, and --unsupported-host is parsed. */
static int or_selftest_targets(void)
{
    char *notgt[] = { OR_GOOD_ARGS("none"), "--targets", "clang-riscv64=--t=a" };
    char *nolink[] = { OR_GOOD_ARGS("none"), "--targets",
                       "clang-riscv64=--t=a,clang-aarch64=--t=b" };
    char *noxld[] = { OR_GOOD_ARGS("none"), "--xld", "" };
    char *host[] = { OR_GOOD_ARGS("none"), "--unsupported-host", "Darwin" };
    const int n = (int)(sizeof notgt / sizeof notgt[0]);
    struct or_cfg cfg;
    if (!or_parse(n, notgt, &cfg) || or_cfg_flaw(&cfg) == NULL)
        return or_fail("a --targets list missing a cross case was accepted");
    if (!or_parse(n, nolink, &cfg) || or_cfg_flaw(&cfg) == NULL)
        return or_fail("a --targets list missing riscv64-link was accepted");
    if (!or_parse(n, noxld, &cfg) || or_cfg_flaw(&cfg) == NULL)
        return or_fail("an empty --xld was accepted");
    if (!or_parse(n, host, &cfg) || or_cfg_flaw(&cfg) != NULL
        || strcmp(cfg.unsupported, "Darwin") != 0)
        return or_fail("--unsupported-host was not parsed");
    return or_selftest_names();
}

/* --clang is parsed; absent it stays "clang"; a bad value is refused by name. */
static int or_selftest_clang(void)
{
    char *none[] = { OR_GOOD_ARGS("none") };
    char *v19[] = { OR_GOOD_ARGS("none"), "--clang", "clang-19" };
    char *abs[] = { OR_GOOD_ARGS("none"), "--clang", "/opt/llvm/bin/clang" };
    char *rel[] = { OR_GOOD_ARGS("none"), "--clang", "bin/clang" };
    char *junk[] = { OR_GOOD_ARGS("none"), "--clang", "cl ang;x" };
    char *empty[] = { OR_GOOD_ARGS("none"), "--clang", "" };
    char *dash[] = { OR_GOOD_ARGS("none"), "--clang", "-clang" };
    char *longn[] = { OR_GOOD_ARGS("none"), "--clang", NULL };
    char big[200];
    struct or_cfg cfg;
    memset(big, 'c', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    longn[sizeof longn / sizeof longn[0] - 1] = big;
    if (!or_parse((int)(sizeof none / sizeof none[0]), none, &cfg)
        || strcmp(cfg.clang, "clang") != 0 || or_cfg_flaw(&cfg) != NULL)
        return or_fail("the default --clang is not clang");
    if (!or_parse((int)(sizeof v19 / sizeof v19[0]), v19, &cfg)
        || strcmp(cfg.clang, "clang-19") != 0 || or_cfg_flaw(&cfg) != NULL)
        return or_fail("--clang clang-19 was not parsed");
    if (!or_parse((int)(sizeof abs / sizeof abs[0]), abs, &cfg)
        || or_cfg_flaw(&cfg) != NULL)
        return or_fail("an absolute --clang path was refused");
    char **bad[] = { rel, junk, empty, dash, longn };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        if (!or_parse((int)(sizeof v19 / sizeof v19[0]), bad[i], &cfg)
            || or_cfg_flaw(&cfg) == NULL)
            return or_fail("a bad --clang value was accepted");
    }
    return 0;
}

static int or_selftest_args(void)
{
    char *good[] = { OR_GOOD_ARGS("-frandom-seed=@UNIT@") };
    char *empty[] = { OR_GOOD_ARGS("") };
    char *unsub[] = { OR_GOOD_ARGS("-frandom-seed=tools/lint/z23-lint") };
    const int n = (int)(sizeof good / sizeof good[0]);
    struct or_cfg cfg;
    if (!or_parse(n, good, &cfg) || or_cfg_flaw(&cfg) != NULL)
        return or_fail("a complete argument set was refused");
    if (!or_parse(n, empty, &cfg) || or_cfg_flaw(&cfg) == NULL)
        return or_fail("an empty seed flag was accepted");
    if (!or_parse(n, unsub, &cfg) || or_cfg_flaw(&cfg) == NULL)
        return or_fail("an unsubstituted seed flag was accepted");
    unsub[n - 1] = "none";
    if (!or_parse(n, unsub, &cfg) || or_cfg_flaw(&cfg) != NULL)
        return or_fail("an explicit seed none was refused");
    if (or_parse(n - 1, good, &cfg))
        return or_fail("an unpaired option was accepted");
    int tr = or_selftest_targets();
    return tr ? tr : or_selftest_clang();
}

/* Report-only excuses a hash MISMATCH of the named case and nothing else. */
static int or_selftest_excuse(void)
{
    struct or_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.report = "shipped-recipe";
    const struct or_case rep = { "shipped-recipe", NULL, false, true, false, false };
    const struct or_case other = { "host-cc", NULL, false, false, false, false };
    if (or_excuse(&cfg, &rep, OR_MISMATCH) != OR_OK)
        return or_fail("a report-only MISMATCH was not excused");
    if (or_excuse(&cfg, &rep, OR_REFUSED) != OR_REFUSED)
        return or_fail("a report-only non-mismatch refusal was swallowed");
    if (or_excuse(&cfg, &other, OR_MISMATCH) != OR_MISMATCH)
        return or_fail("a MISMATCH of a gating case was excused");
    char t[64];
    if (!or_target_of("a=--t=x,b=--t=y", "b", t, sizeof t)
        || strcmp(t, "--t=y") != 0 || or_target_of("a=--t=x", "b", t, sizeof t))
        return or_fail("--targets lookup is wrong");
    return 0;
}

static bool or_lto_enabled(const char *const *argv, int n)
{
    bool enabled = false;
    for (int i = 1; i < n; i++) {
        if (strcmp(argv[i], "-fno-lto") == 0) enabled = false;
        if (strcmp(argv[i], "-flto") == 0 || strncmp(argv[i], "-flto=", 6) == 0)
            enabled = true;
    }
    return enabled;
}

/* Require both the LTO recipe and raw bitcode signature, then let the same
 * compiler read and disassemble the entire module. A quiet exit without an
 * actual fresh disassembly is insufficient. The caller owns the input bytes. */
bool or_validate_lto(struct or_cmd *c, const unsigned char *b, size_t len,
                     char *diag, int *timeout_ms)
{
    if (!or_bitcode_signature(b, len) || !or_lto_enabled(c->argv, c->n))
        return false;
#if defined(_WIN32)
    /* A disassembly requires the same compiler authority as a build. */
    *timeout_ms = 0;
    (void)snprintf(diag, OR_DIAG, "[child not run: %s]", OR_WINDOWS_REFUSAL);
    return false;
#else
    if (unlink("verified.ll") != 0 && errno != ENOENT)
        return false;
    c->n = 1; /* keep the resolved, hashed compiler as argv[0] */
    const char *args[] = { "-S", "-emit-llvm", "-x", "ir", "out.o", "-o", "verified.ll" };
    for (size_t i = 0; i < sizeof args / sizeof args[0]; i++)
        if (!or_add(c, args[i])) return false;
    struct stat st;
    bool ok = or_seal(c, true) && or_run_compiler(c, diag, timeout_ms)
              && stat("verified.ll", &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
    return (unlink("verified.ll") == 0 || errno == ENOENT) && ok;
#endif
}

#if !defined(_WIN32)
/* Build a one-compiler command and run it through the real compile runner in
 * the current directory; 1 object accepted, 0 refused, -1 setup failure. */
static int or_rt_run(const char *const *words, int nw, bool stale)
{
    struct or_cmd *c = zcl_malloc(sizeof *c, "or_rt_run cmd");
    char *diag = zcl_malloc(OR_DIAG, "or_rt_run diag");
    int res = -1;
    bool ok = c && diag;
    if (ok)
        c->n = 0;
    for (int i = 0; ok && i < nw; i++)
        ok = or_add(c, words[i]);
    ok = ok && or_seal(c, true) && (!stale || or_copy_file("fixture.o",
                                                            "out.o"));
    if (ok) {
        size_t len = 0;
        const char *why = "";
        int tmo = 0;
        unsigned char *o = or_compile_run(c, false, diag, &len, &why, &tmo);
        res = o ? 1 : 0;
        free(o);
    }
    free(c);
    free(diag);
    return res;
}

/* One runner check: `what` fails the selftest unless the result is `want`. */
static int or_rt_expect(const char *what, const char *const *w, int nw,
                        bool stale, int want)
{
    return or_rt_run(w, nw, stale) == want ? 0 : or_fail(what);
}

/* A compiler that fails silently: its failure diagnostic names the exit. */
static int or_selftest_cause(const char *false_path)
{
    struct or_cmd *c = zcl_malloc(sizeof *c, "or_cause cmd");
    char *diag = zcl_malloc(OR_DIAG, "or_cause diag");
    bool ok = c && diag;
    int tmo = 0;
    int bad = 0;
    if (ok)
        c->n = 0;
    ok = ok && or_add(c, false_path) && or_seal(c, true);
    if (!ok)
        bad = or_fail("cannot build the failing compiler command");
    else if (or_run_compiler(c, diag, &tmo)
             || !strstr(diag, "[child exit 1]"))
        bad = or_fail("a failing compiler's diagnostic lacks [child exit 1]");
    free(c);
    free(diag);
    return bad;
}
#endif

/* The cause line for an output overflow and for a clean exit whose output
 * never closed: the observation is built directly, no child runs. */
static int or_selftest_cause_rows(void)
{
    char *diag = zcl_malloc(OR_DIAG, "or_cause rows diag");
    int bad = 0;
    if (!diag)
        return or_fail("cannot allocate the cause row diagnostic");
    struct zcl_spawn_binary_observation over = { 0 };
    over.overflow = true;
    over.exit_observed = true;
    struct zcl_spawn_binary_observation noeof = { 0 };
    noeof.exit_observed = true;
    diag[0] = '\0';
    or_append_cause(diag, 0, &over, 1000);
    if (strcmp(diag, "[child output exceeded the capture buffer]") != 0)
        bad = or_fail("an output overflow's cause line is wrong");
    diag[0] = '\0';
    or_append_cause(diag, 0, &noeof, 1000);
    if (!bad && strcmp(diag, "[child exit 0 but its output stream did not "
                             "close]") != 0)
        bad = or_fail("an exit 0 without end-of-stream's cause line is wrong");
    free(diag);
    return bad;
}

#if !defined(_WIN32)
/* t: the paths of false, true, cp and find. */
static int or_selftest_runner_checks(const char *const *t)
{
    if (or_selftest_cause(t[0]) || or_selftest_cause_rows())
        return 1;
    const char *const w_false[] = { t[0] };
    const char *const w_true[] = { t[1] };
    const char *const w_cp[] = { t[2], "fixture.o", "out.o" };
    const char *const w_bad[] = { t[2], "bad.o", "out.o" };
    /* writes a valid out.o, then exits non-zero: only the exit status
     * check can refuse it (find -exec ... + reports the failure). */
    const char *const w_wf[] = { t[3], ".", "-maxdepth", "1", "-name",
                                 "fixture.o", "-exec", t[2], "fixture.o",
                                 "out.o", ";", "-exec", t[0], "{}", "+" };
    if (or_rt_expect("a failing compiler (false) was accepted over a stale "
                     "valid object", w_false, 1, true, 0)
        || or_rt_expect("a compiler that exits 0 and writes nothing (true) "
                        "was accepted over a stale valid object", w_true, 1,
                        true, 0)
        || or_rt_expect("a compiler that exits 0 and writes nothing (true) "
                        "was accepted with no object", w_true, 1, false, 0)
        || or_rt_expect("a compiler that wrote a valid object and then exited "
                        "non-zero was accepted", w_wf, 15, false, 0)
        || or_rt_expect("a compiler that wrote a non-ELF file was accepted",
                        w_bad, 3, false, 0)
        || or_rt_expect("the positive control (a compiler that writes a "
                        "valid object) was refused", w_cp, 3, false, 1))
        return 1;
    g_or_deadline_ms = or_now_ms() - 1;
    if (or_rt_expect("a compile past the process deadline was run", w_cp, 3,
                     false, 0))
        return 1;
    g_or_deadline_ms = or_now_ms() + 60000;
    g_or_sig = SIGTERM;
    int bad = or_rt_expect("a compile after a stop signal was run", w_cp, 3,
                           false, 0);
    g_or_sig = 0;
    return bad;
}

static bool or_selftest_files(void)
{
    unsigned char elf[64 + 16 + 64 * 2];
    or_fixture_elf(elf, sizeof elf);
    FILE *f = fopen("fixture.o", "wb");
    bool ok = f && fwrite(elf, 1, sizeof elf, f) == sizeof elf;
    if (f && fclose(f) != 0)
        ok = false;
    f = fopen("bad.o", "wb");
    ok = ok && f && fputs("not an elf object at all\n", f) >= 0;
    if (f && fclose(f) != 0)
        ok = false;
    return ok;
}

/* Drive the real compile runner with false, true, find (writes then fails),
 * a non-ELF writer and a
 * valid-object writer, in a scratch directory that is removed afterwards. */
static int or_selftest_runner(void)
{
    static const char *const names[4] = { "false", "true", "cp", "find" };
    char paths[4][OR_PATH], tmpl[OR_PATH], saved[OR_PATH];
    const char *ptrs[4];
    const char *tmp = env_or("TMPDIR", "test-tmp");
    for (int i = 0; i < 4; i++) {
        ptrs[i] = paths[i];
        if (!or_find_exe(names[i], paths[i], sizeof paths[i]))
            return or_fail("false, true, cp and find were not found on PATH");
    }
    if (csr_mkdirs(tmp) != 0
        || !or_join(tmpl, sizeof tmpl, tmp, "z23-lint-objrepro-st.XXXXXX")
        || !mkdtemp(tmpl) || !getcwd(saved, sizeof saved))
        return or_fail("cannot create the selftest scratch directory");
    g_or_deadline_ms = or_now_ms() + 60000;
    int rc = 1;
    if (chdir(tmpl) == 0) {
        rc = or_selftest_files() ? or_selftest_runner_checks(ptrs)
                                 : or_fail("cannot write the scratch files");
        if (chdir(saved) != 0)
            rc = or_fail("cannot return from the scratch directory");
    }
    if (!or_rm_rf(tmpl, 0))
        rc = or_fail("cannot remove the selftest scratch directory");
    return rc;
}
#endif

/* The summary line: one skip makes the word PASS_WITH_SKIPS and names it; none
 * says skipped=none. */
static int or_selftest_summary(void)
{
    char line[OR_LIST + 160];
    const char *one[] = { "riscv64-link" };
    or_summary_text(line, sizeof line, 0, 70, "clang", 4.6, one, 1);
    if (strcmp(line, "check-object-reproducible: PASS_WITH_SKIPS "
               "compiler_invocations=70 clang=clang wall_s=4.6 "
               "skipped=riscv64-link") != 0)
        return or_fail("a summary with one skipped case is wrong");
    or_summary_text(line, sizeof line, 0, 70, "clang", 4.6, NULL, 0);
    if (strcmp(line, "check-object-reproducible: PASS compiler_invocations=70 "
               "clang=clang wall_s=4.6 skipped=none") != 0)
        return or_fail("a summary with no skipped case is wrong");
    return 0;
}

static int or_selftest_lto(void)
{
    const char *args[] = { "cc", "-flto=thin", "-fno-lto", "-flto" };
    if (or_lto_enabled(args, 1) || !or_lto_enabled(args, 2) ||
        or_lto_enabled(args, 3) || !or_lto_enabled(args, 4))
        return or_fail("the last LTO option must control bitcode admission");
    const unsigned char raw[] = { 'B', 'C', 0xc0, 0xde, 1, 0, 0, 0 };
    char sec[OR_NAME];
    or_elf_first_diff(raw, sizeof raw, raw, sizeof raw, sec, sizeof sec);
    if (strcmp(sec, "<llvm-bitcode>") != 0 || or_bitcode_signature(raw, 7))
        return or_fail("bitcode must have a whole-word length and its own mismatch diagnostic");
    return 0;
}

#if !defined(_WIN32)
static int or_test_case(const struct or_cfg *cfg, const struct or_case *cs)
{
    (void)cfg;
    if (cs->shipped)
        (void)nanosleep(&(struct timespec){ .tv_nsec = 80000000 }, NULL);
    puts(cs->name);
    g_or_runs += cs->link ? 3 : 2;
    if (cs->cross)
        or_skip_note(cs->name);
    return cs->xlink ? OR_REFUSED : cs->link ? OR_MISMATCH : OR_OK;
}

static int or_test_schedule(FILE *output, int jobs, int count)
{
    const struct or_case cases[] = {
        { .name = "first", .shipped = true, .cross = true },
        { .name = "second", .link = true, .cross = true },
        { .name = "third", .xlink = true },
        { .name = "fourth", .link = true },
    };
    const struct or_cfg cfg = { 0 };
    const char *expected = count == 2 ? "first\nsecond\n" : "first\nsecond\nthird\nfourth\n";
    int64_t start = or_now_ms();
    g_or_deadline_ms = start + 5000;
    g_or_runs = 0;
    or_skips_reset();
    int rc = jobs == 1 ? or_run_serial(&cfg, cases, count, or_test_case, start)
                       : or_run_parallel(&cfg, cases, count, jobs, or_test_case, start);
    char got[64] = { 0 };
    if (fflush(stdout) != 0 || fseek(output, 0, SEEK_SET) != 0)
        return or_fail("case scheduling: cannot rewind captured output");
    size_t n = fread(got, 1, sizeof got - 1, output);
    if (n != strlen(expected) || strcmp(got, expected) != 0)
        return or_fail("case scheduling: serial and parallel output order");
    if (g_or_runs != (count == 2 ? 5 : 10))
        return or_fail("case scheduling: compiler invocation total");
    if (g_or_nskips != 2 || strcmp(g_or_skips[0], "first") || strcmp(g_or_skips[1], "second"))
        return or_fail("case scheduling: skip order");
    if (rc != (count == 2 ? OR_MISMATCH : OR_REFUSED))
        return or_fail("case scheduling: refusal and mismatch precedence");
    return 0;
}

static int or_selftest_schedule(int jobs, int count)
{
    FILE *output = or_capture_file();
    if (!output)
        return or_fail("case scheduling: cannot create output capture");
    int saved = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    int rc = 1;
    if (saved >= 0 && fflush(stdout) == 0 && dup2(fileno(output), STDOUT_FILENO) >= 0) {
        rc = or_test_schedule(output, jobs, count);
        if (dup2(saved, STDOUT_FILENO) < 0)
            rc = or_fail("case scheduling: cannot restore stdout");
    } else {
        rc = or_fail("case scheduling: cannot redirect stdout");
    }
    if (saved >= 0)
        close(saved);
    fclose(output);
    return rc;
}

static int or_selftest_schedules(void)
{
    return or_selftest_schedule(1, 4) || or_selftest_schedule(2, 4)
           || or_selftest_schedule(2, 2);
}
#endif

int check_object_reproducible_selftest(void)
{
    char hex[65];
    or_sha_buf("abc", 3, hex);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61"
                    "f20015ad") != 0)
        return or_fail("SHA-256 known answer for \"abc\" is wrong");
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    or_sha_buf(two, strlen(two), hex);
    if (strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd4"
                    "19db06c1") != 0)
        return or_fail("SHA-256 known answer for the two-block message");
    if (or_selftest_lto() != 0 || or_selftest_elf() != 0 || or_selftest_elf_bounds() != 0
        || or_selftest_xlink_elf() != 0
        || or_selftest_args() != 0 || or_selftest_contains() != 0
        || or_selftest_excuse() != 0
#if defined(_WIN32)
        || or_selftest_cause_rows() != 0
#else
        || or_selftest_runner() != 0 || or_selftest_schedules() != 0
#endif
        || or_selftest_summary() != 0)
        return 1;
#if defined(_WIN32)
    /* Pure checks cannot substitute for the runner's positive control. */
    return or_fail(OR_WINDOWS_REFUSAL);
#else
    printf("check_object_reproducible selftest: ok (sha256 KATs, ELF section "
           "differ and bounds, argument refusals, report-only excuses only a "
           "mismatch, the compile runner refuses a failing compiler, one that "
           "writes an object then fails, a "
           "compiler that writes nothing, a non-ELF writer, a stop signal "
           "and an expired deadline, and accepts a valid object). The real "
           "run adds RED/GREEN controls for host-cc, clang-host, "
           "clang-riscv64 and clang-aarch64 (unit level) and shipped-link and "
           "riscv64-link "
           "(link level); shipped-recipe has none\n");
    return 0;
#endif
}
