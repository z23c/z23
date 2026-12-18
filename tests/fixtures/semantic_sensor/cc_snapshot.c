/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise private exact-byte session snapshot bounds and reuse. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#if defined(_WIN32)
#include <errno.h>
#include <stdio.h>
static void cs_win_refuse(void)
{
    errno = ENOSYS;
    fprintf(stderr, "cc_snapshot: unavailable on Windows (errno=%d)\n", errno);
}
#else
#define CM_CC_SNAPSHOT_MAX 64u
#include "../../../tools/sensors/clang_manifest_cc.c"

static bool cs_write(const char *path, size_t n, unsigned char value)
{
    FILE *f = fopen(path, "wb"); if (!f) return false;
    bool ok = true;
    for (size_t i = 0; i < n; ++i) if (fputc(value, f) == EOF) ok = false;
    return fclose(f) == 0 && ok;
}
static bool cs_digest(const char *path, struct cm_cc_snapshot *s)
{
    uint8_t actual[32], expected[32]; struct sha3_256_ctx c; sha3_256_init(&c);
    if (!cm_cc_sha3(path, &c)) return false;
    sha3_256_finalize(&c, expected);
    return cm_cc_digest(path, s, actual) && !memcmp(actual, expected, 32);
}
static bool cs_hit(const char *path, struct cm_cc_snapshot *s)
{
    struct cm_cc_snapshot_entry *e = NULL;
    for (size_t i = 0; i < CM_CC_SNAPSHOT_SLOTS; ++i)
        if (s->entries[i].bytes && !strcmp(s->entries[i].path, path)) e = &s->entries[i];
    if (!e) return false;
    uint8_t d[32], saved[32];
    memcpy(saved, e->digest, 32); memset(e->digest, 0xa5, 32);
    bool ok = cm_cc_digest(path, s, d) && !memcmp(d, e->digest, 32);
    memcpy(e->digest, saved, 32); return ok;
}
static bool cs_initial(const char *a, const char *b, const char *c, struct cm_cc_snapshot *s)
{
    return cs_write(a, 30, 'a') && cs_write(b, 20, 'b') && cs_write(c, 5, 'c') &&
        cs_digest(a, s) && cs_digest(b, s) && cs_hit(a, s) && cs_hit(b, s) &&
        cs_digest(c, s) && cs_hit(a, s) && cs_hit(b, s) && cs_hit(c, s);
}
static size_t cs_total(const struct cm_cc_snapshot *s)
{
    size_t total = 0;
    for (size_t i = 0; i < CM_CC_SNAPSHOT_SLOTS; ++i) total += s->entries[i].len;
    return total;
}
static bool cs_changes(const char *a, const char *d, struct cm_cc_snapshot *s)
{
    return cs_write(a, 30, 'x') && cs_digest(a, s) && cs_write(a, 7, 'y') && cs_digest(a, s) &&
        cs_write(d, 50, 'd') && cs_digest(d, s) && cs_hit(d, s) &&
        cs_total(s) <= 64 &&
        cs_write(a, 65, 'z') && cs_digest(a, s) && cs_hit(d, s) &&
        cs_total(s) <= 64;
}
static bool cs_custom_caps(const char *a, const char *d)
{
    struct cm_cc_snapshot disabled = {.max_bytes = 0, .cap_set = true};
    struct cm_cc_snapshot expanded = {.max_bytes = 80, .cap_set = true};
    bool ok = cs_write(a, 65, 'q') && cs_write(d, 10, 'r') &&
        cs_digest(a, &disabled) && !cs_hit(a, &disabled) && cs_total(&disabled) == 0 &&
        cs_digest(d, &disabled) && !cs_hit(d, &disabled) && cs_total(&disabled) == 0 &&
        cs_digest(a, &expanded) && cs_hit(a, &expanded) &&
        cs_digest(d, &expanded) && cs_hit(d, &expanded) &&
        cs_total(&expanded) == 75;
    for (size_t i = 0; i < CM_CC_SNAPSHOT_SLOTS; ++i) {
        free(disabled.entries[i].bytes);
        free(expanded.entries[i].bytes);
    }
    return ok;
}
static int cs_main(void)
{
    char dir[PATH_MAX - 16], a[PATH_MAX], b[PATH_MAX], c[PATH_MAX], d[PATH_MAX], absent[PATH_MAX];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || snprintf(dir, sizeof(dir), "%s/z23-cc-snapshot-XXXXXX", tmp) >= (int)sizeof(dir) || !mkdtemp(dir)) return 2;
    (void)snprintf(a, sizeof(a), "%s/a", dir); (void)snprintf(b, sizeof(b), "%s/b", dir);
    (void)snprintf(c, sizeof(c), "%s/c", dir); (void)snprintf(d, sizeof(d), "%s/d", dir);
    (void)snprintf(absent, sizeof(absent), "%s/absent", dir);
    struct cm_cc_snapshot s = {0}; uint8_t out[32];
    bool ok = cs_initial(a, b, c, &s) && cs_changes(a, d, &s) &&
        cs_custom_caps(a, d) && !cm_cc_digest(absent, &s, out);
    for (size_t i = 0; i < CM_CC_SNAPSHOT_SLOTS; ++i) free(s.entries[i].bytes);
    (void)unlink(a); (void)unlink(b); (void)unlink(c); (void)unlink(d); (void)rmdir(dir);
    puts(ok ? "cc snapshot fixture PASS" : "cc snapshot fixture FAIL");
    return ok ? 0 : 1;
}
#endif

int main(void)
{
#if defined(_WIN32)
    cs_win_refuse();
    return 1;
#else
    return cs_main();
#endif
}
