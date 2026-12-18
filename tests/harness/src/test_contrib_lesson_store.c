/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the JSONL lesson store reloads deduplicated lessons
 * and that the Top-3 guardrail block stays inside the area, under 540
 * bytes, and fail-closed on traversal, symlinks, and injection.
 * Fixtures live under test-tmp. Paths in lesson text are synthetic
 * src/demo leaves. Nothing here touches a live datadir. */
#include "test/test_core.h"
#include "command/native_contrib_lesson_store.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

static int g_fail;

static void ck(const char *name, int cond)
{
    if (!cond) {
        printf("contrib_lesson_store FAIL %s\n", name);
        g_fail++;
    }
}

static int pjoin(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int w = snprintf(dst, cap, "%s/%s", dir, leaf);
    if (w < 0 || (size_t)w >= cap)
        return 0;
    return 1;
}

static int plant(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    int ok;
    if (!fp)
        return 0;
    n = strlen(text);
    ok = fwrite(text, 1, n, fp) == n;
    if (fclose(fp) != 0)
        ok = 0;
    if (!ok)
        return 0;
    return chmod(path, 0600) == 0;
}

static void fill(struct zcl_contrib_lesson_v1 *l, enum zcl_contrib_lesson_code code,
                 const char *id, const char *area, uint8_t os, uint32_t hits,
                 const char *guard)
{
    memset(l, 0, sizeof *l);
    l->code = code;
    snprintf(l->lesson_id, sizeof l->lesson_id, "%s", id);
    snprintf(l->area_prefix, sizeof l->area_prefix, "%s", area);
    l->target_os_mask = os;
    l->hits_7d = hits;
    l->prevented_est_bps = 100;
    snprintf(l->guardrail_ascii, sizeof l->guardrail_ascii, "%s", guard);
}

static int hits_of(const struct zcl_contrib_lesson_v1 *rows, size_t n, const char *id)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].lesson_id, id) == 0)
            return (int)rows[i].hits_7d;
    return -1;
}

static int count_area(const struct zcl_contrib_lesson_v1 *rows, size_t n,
                      const char *area)
{
    size_t i;
    int c = 0;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].area_prefix, area) == 0)
            c++;
    return c;
}

static int guard_is(const struct zcl_contrib_lesson_v1 *rows, size_t n,
                    const char *id, const char *guard)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].lesson_id, id) == 0)
            return strcmp(rows[i].guardrail_ascii, guard) == 0;
    return 0;
}

static void test_absent(const char *dir)
{
    char path[512], block[64];
    struct zcl_contrib_lesson_v1 rows[4];
    size_t n = 9, wr = 9;
    ck("abs-join", pjoin(path, sizeof path, dir, "missing.jsonl"));
    ck("abs-load", zcl_contrib_lesson_store_load(path, rows, 4, &n));
    ck("abs-n", n == 0);
    block[0] = 'x';
    ck("abs-top", zcl_contrib_lesson_store_top3_for_area(
                      path, "win32-portability", 0, block, sizeof block, &wr));
    ck("abs-wr", wr == 0);
    ck("abs-empty", block[0] == '\0');
}

static void test_round(const char *dir)
{
    char path[512], block[600];
    struct zcl_contrib_lesson_v1 a, b, c, d, dup, rows[8];
    size_t n = 0, wr = 0;
    const char *latest = "Route src/demo/win32/env.c through windows_compat.";
    ck("rd-join", pjoin(path, sizeof path, dir, "lessons.jsonl"));
    fill(&a, ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW, "WIN32_POSIX_O_NOFOLLOW",
         "win32-portability", ZCL_LESSON_OS_WIN32, 10,
         "Gate O_NOFOLLOW in src/demo/win32/fs.c behind a platform check.");
    fill(&b, ZCL_LESSON_MINGW_LLP64_PRI64, "MINGW_LLP64_PRI64",
         "win32-portability", ZCL_LESSON_OS_WIN32, 30,
         "Print src/demo/win32/fmt.c values with PRIu64, never %lu.");
    fill(&c, ZCL_LESSON_WIN32_ENV_OR_TMP, "WIN32_ENV_OR_TMP",
         "win32-portability", ZCL_LESSON_OS_WIN32, 40,
         "Route src/demo/win32/env.c through the shared windows_compat shim.");
    fill(&d, ZCL_LESSON_LINT_MAX_LOC_450, "LINT_MAX_LOC_450",
         "cli-ux", ZCL_LESSON_OS_LINUX, 900,
         "Keep src/demo/cli/main.c at or under 450 lines.");
    ck("rd-a", zcl_contrib_lesson_store_record(path, &a));
    ck("rd-b", zcl_contrib_lesson_store_record(path, &b));
    ck("rd-c", zcl_contrib_lesson_store_record(path, &c));
    ck("rd-d", zcl_contrib_lesson_store_record(path, &d));
    fill(&dup, ZCL_LESSON_WIN32_ENV_OR_TMP, "WIN32_ENV_OR_TMP",
         "win32-portability", ZCL_LESSON_OS_WIN32, 15, latest);
    ck("rd-dup", zcl_contrib_lesson_store_record(path, &dup));
    ck("rd-load", zcl_contrib_lesson_store_load(path, rows, 8, &n));
    ck("rd-n", n == 4);
    ck("rd-win", count_area(rows, n, "win32-portability") == 3);
    ck("rd-cli", count_area(rows, n, "cli-ux") == 1);
    ck("rd-hits", hits_of(rows, n, "WIN32_ENV_OR_TMP") == 55);
    ck("rd-text", guard_is(rows, n, "WIN32_ENV_OR_TMP", latest));
    block[0] = 'x';
    ck("rd-top", zcl_contrib_lesson_store_top3_for_area(
                     path, "win32-portability", 1700000000, block, sizeof block, &wr));
    ck("rd-cap", wr <= 540);
    ck("rd-len", wr == strlen(block));
    ck("rd-first", strstr(block, "[GUARDRAIL-1] WIN32_ENV_OR_TMP:") == block);
    ck("rd-g2", strstr(block, "[GUARDRAIL-2]") != NULL);
    ck("rd-g3", strstr(block, "[GUARDRAIL-3]") != NULL);
    ck("rd-leak", strstr(block, "cli-ux") == NULL);
    ck("rd-leak2", strstr(block, "LINT_MAX_LOC_450") == NULL);
    ck("rd-nl", strstr(block, "\n") != NULL);
}

static int inject_blank(const char *path)
{
    char body[8192];
    FILE *fp = fopen(path, "rb");
    size_t n;
    int ok;
    if (!fp)
        return 0;
    n = fread(body, 1, sizeof body - 2, fp);
    if (fclose(fp) != 0)
        return 0;
    if (n == 0)
        return 0;
    fp = fopen(path, "wb");
    if (!fp)
        return 0;
    ok = fputc('\n', fp) != EOF;
    if (fwrite(body, 1, n, fp) != n)
        ok = 0;
    if (fputc('\n', fp) == EOF)
        ok = 0;
    if (fclose(fp) != 0)
        ok = 0;
    if (!ok)
        return 0;
    return chmod(path, 0600) == 0;
}

static void test_blank(const char *dir)
{
    char path[512];
    struct zcl_contrib_lesson_v1 one, rows[4];
    size_t n = 7;
    ck("bl-join", pjoin(path, sizeof path, dir, "blank.jsonl"));
    fill(&one, ZCL_LESSON_LINT_DOC_CLAIMS, "LINT_DOC_CLAIMS",
         "docs-claims", ZCL_LESSON_OS_ALL, 4,
         "Anchor src/demo/docs/claim.c to its real symbol.");
    ck("bl-rec", zcl_contrib_lesson_store_record(path, &one));
    ck("bl-inj", inject_blank(path));
    ck("bl-load", zcl_contrib_lesson_store_load(path, rows, 4, &n));
    ck("bl-n", n == 1);
    ck("bl-id", strcmp(rows[0].lesson_id, "LINT_DOC_CLAIMS") == 0);
}

static void test_security(const char *dir)
{
    char path[512], badp[512], block[8];
    struct zcl_contrib_lesson_v1 rows[4], bad;
    size_t n = 3, wr = 9;
    ck("sec-join", pjoin(path, sizeof path, dir, "bad.jsonl"));
    ck("sec-dot", !zcl_contrib_lesson_store_load("../lessons.jsonl", rows, 4, &n));
    ck("sec-dotn", n == 0);
    fill(&bad, ZCL_LESSON_WIN32_ENV_OR_TMP, "WIN32_ENV_OR_TMP",
         "win32-portability", ZCL_LESSON_OS_WIN32, 1,
         "Route src/demo/win32/env.c through windows_compat.");
    ck("sec-drec", !zcl_contrib_lesson_store_record("dir/../../lessons.jsonl", &bad));
    block[0] = 'Q';
    ck("sec-dtop", !zcl_contrib_lesson_store_top3_for_area(
                       "a/../b.jsonl", "win32-portability", 1, block, sizeof block, &wr));
    ck("sec-dwr", wr == 0);
    bad.guardrail_ascii[0] = '`';
    ck("sec-tick", !zcl_contrib_lesson_store_record(path, &bad));
    ck("sec-plant", plant(path, "{not json}\n"));
    n = 4;
    ck("sec-bad", !zcl_contrib_lesson_store_load(path, rows, 4, &n));
    ck("sec-badn", n == 0);
    ck("sec-live", pjoin(badp, sizeof badp, dir, "lessons.jsonl"));
    wr = 9;
    block[0] = 'Q';
    ck("sec-small", !zcl_contrib_lesson_store_top3_for_area(
                        badp, "win32-portability", 5, block, sizeof block, &wr));
    ck("sec-swr", wr == 0);
    ck("sec-sempty", block[0] == '\0');
    ck("sec-ctrl", !zcl_contrib_lesson_store_load("bad\nname.jsonl", rows, 4, &n));
}

#if !defined(_WIN32)
static void test_symlink(const char *dir)
{
    char path[512], link[512], block[600];
    struct zcl_contrib_lesson_v1 lesson, rows[8];
    size_t n = 0, wr = 1;
    ck("sy-src", pjoin(path, sizeof path, dir, "lessons.jsonl"));
    ck("sy-lnk", pjoin(link, sizeof link, dir, "lessons.link"));
    ck("sy-mk", symlink(path, link) == 0);
    fill(&lesson, ZCL_LESSON_WIN32_ENV_OR_TMP, "WIN32_ENV_OR_TMP",
         "win32-portability", ZCL_LESSON_OS_WIN32, 9,
         "Route src/demo/win32/env.c through windows_compat.");
    ck("sy-rec", !zcl_contrib_lesson_store_record(link, &lesson));
    ck("sy-load", !zcl_contrib_lesson_store_load(link, rows, 8, &n));
    ck("sy-top", !zcl_contrib_lesson_store_top3_for_area(
                     link, "win32-portability", 2, block, sizeof block, &wr));
    ck("sy-keep", zcl_contrib_lesson_store_load(path, rows, 8, &n));
    ck("sy-hits", hits_of(rows, n, "WIN32_ENV_OR_TMP") == 55);
}
#endif

int test_contrib_lesson_store(void)
{
    char dir[512];
    g_fail = 0;
    if (!test_mkdtemp(dir, sizeof dir, "lesson_store"))
        return 1;
    test_absent(dir);
    test_round(dir);
    test_blank(dir);
    test_security(dir);
#if !defined(_WIN32)
    test_symlink(dir);
#endif
    return g_fail;
}
