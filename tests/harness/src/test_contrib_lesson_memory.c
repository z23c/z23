/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the deterministic failure-lesson fingerprinter and
 * Top-3 guardrail ranker: all 10 diagnostic families classify to exact
 * enum codes on real GCC/Clang/MinGW/lint stderr shapes, the fail-closed
 * validator rejects every injection-shaped payload, the builtin catalog
 * is complete and valid, ranking follows the pure integer formula, and
 * the formatted Top-3 block is deterministic printable ASCII in <= 540
 * bytes with invalid entries skipped. */
#include "test/test_core.h"
#include "command/native_contrib_lesson_memory.h"

#include <string.h>

/* Real-shaped compiler and lint diagnostics. Paths and usernames are
 * deliberately present: the fingerprinter classifies bytes and never
 * echoes any of them back. */
static const struct t_fp_case {
    const char *text;
    enum zcl_contrib_lesson_code want;
} k_fp_cases[] = {
    { "In file included from C:/msys64/work/z23/platform/ports/win32/fs.c:9:\n"
      "C:/msys64/mingw64/x86_64-w64-mingw32/include/fcntl.h:16:37: error: "
      "'O_NOFOLLOW' undeclared (first use in this function)",
      ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW },
    { "tools/command/native_dev_seed.c: In function 'zcl_dev_seed_tmp':\n"
      "tools/command/native_dev_seed.c:88:5: error: implicit declaration of "
      "function 'setenv' [-Wimplicit-function-declaration]",
      ZCL_LESSON_WIN32_ENV_OR_TMP },
    { "tools/command/native_dev_wipe.c:41:3: error: implicit declaration of "
      "function 'mkdtemp'; did you mean 'mkdir'?  [-Wimplicit-function-declaration]",
      ZCL_LESSON_WIN32_ENV_OR_TMP },
    { "tools/command/native_contrib_stats.c:212:44: error: format '%lu' expects "
      "argument of type 'long unsigned int', but argument 3 has type 'uint64_t' "
      "{aka 'long long unsigned int'} [-Werror=format=]",
      ZCL_LESSON_MINGW_LLP64_PRI64 },
    { "tools/command/native_probe.c:77:9: warning: format '%ld' expects "
      "argument of type 'long int', but argument 2 has type 'int64_t' "
      "{aka 'long long int'} [-Wformat=]",
      ZCL_LESSON_MINGW_LLP64_PRI64 },
    { "[check-cyclomatic-complexity] FAIL - 2 complexity violation(s) at cap "
      "15 (mode: land)\ntools/lint/lintc/gate_kpi_floor.c:212: zcl_kpi_report: M=16 (cap 15)",
      ZCL_LESSON_LINT_CYCLOMATIC_M15 },
    { "FAIL: tools/command/native_big_file.c is 462 lines (limit 450)",
      ZCL_LESSON_LINT_MAX_LOC_450 },
    { "FAIL: tools/command/native_big_file.c exceeds the 450 lines limit",
      ZCL_LESSON_LINT_MAX_LOC_450 },
    { "check-kpi-floor: FAIL tools/command/native_contrib_next.c: floor 3, "
      "current 5 (duplicate_candidates: lower is better)",
      ZCL_LESSON_LINT_CHECK_KPI_FLOOR },
    { "tools/command/native_contrib_cli.c:141:3: warning: suspicious "
      "concatenation of string literals [-Wstring-concatenation]",
      ZCL_LESSON_LINT_NO_STRING_CONCAT },
    { "In function 'zcl_contrib_card_row':\n"
      "tools/command/native_contrib_card.c:78:9: warning: 'row' may be used "
      "uninitialized [-Werror=maybe-uninitialized]",
      ZCL_LESSON_LINT_MAYBE_UNINIT },
    { "check-doc-claims: FAIL claim: symbol-present t-fast Makefile # focused "
      "registered-test target (docs/README.md:12)",
      ZCL_LESSON_LINT_DOC_CLAIMS },
    { "check-hash-pq-only: FAIL engine/verify/ml_verify.c introduces an ECC "
      "verify call outside the sealed core scope",
      ZCL_LESSON_LINT_PQ_HASH_ONLY },
    { "collect2: error: ld returned 1 exit status",
      ZCL_LESSON_UNKNOWN },
    { "/usr/bin/ld: cannot find -lsqlite3\nmake: *** [Makefile:4971: build/bin/test_zcl] Error 1",
      ZCL_LESSON_UNKNOWN },
};

static int t_has(const char *hay, const char *needle)
{
    return strstr(hay, needle) != NULL;
}

/* Every byte is printable ASCII or a newline. */
static int t_printable_block(const char *s)
{
    size_t i;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 && c != '\n')
            return 0;
        if (c >= 0x7f)
            return 0;
    }
    return 1;
}

static size_t t_count_lines(const char *s)
{
    size_t i, n = 0;
    for (i = 0; s[i]; i++)
        if (s[i] == '\n')
            n++;
    return n;
}

static void t_fill_valid(struct zcl_contrib_lesson_v1 *l)
{
    memset(l, 0, sizeof *l);
    l->code = ZCL_LESSON_LINT_DOC_CLAIMS;
    memcpy(l->lesson_id, "LINT_DOC_CLAIMS", 16);
    memcpy(l->area_prefix, "docs-claims", 12);
    l->target_os_mask = ZCL_LESSON_OS_ALL;
    l->hits_7d = 7;
    l->prevented_est_bps = 500;
    memcpy(l->guardrail_ascii, "Anchor every symbol-present claim to its leaf", 46);
}

/* One mutation: restore a valid baseline, apply the corruption, expect
 * the fail-closed validator to reject it. */
static int t_check_reject(struct zcl_contrib_lesson_v1 *l, const char *why)
{
    if (zcl_contrib_lesson_validate(l)) {
        printf("FAIL: validator accepted a bad entry (%s)\n", why);
        return 1;
    }
    return 0;
}

static int t_fingerprint_families(void)
{
    int failures = 0;
    size_t i;
    char no_nul[40];
    TEST_CASE("fingerprint maps all 10 diagnostic families exactly") {
        for (i = 0; i < sizeof k_fp_cases / sizeof k_fp_cases[0]; i++)
            ASSERT_EQ(zcl_contrib_lesson_fingerprint(k_fp_cases[i].text,
                                                     strlen(k_fp_cases[i].text)),
                      k_fp_cases[i].want);
        ASSERT_EQ(zcl_contrib_lesson_fingerprint(NULL, 64), ZCL_LESSON_UNKNOWN);
        ASSERT_EQ(zcl_contrib_lesson_fingerprint("setenv", 0), ZCL_LESSON_UNKNOWN);
        /* Not NUL-terminated: the length bound must be respected. */
        memcpy(no_nul, "error: 'O_NOFOLLOW' undeclared", 29);
        ASSERT_EQ(zcl_contrib_lesson_fingerprint(no_nul, 29),
                  ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW);
        ASSERT_EQ(zcl_contrib_lesson_fingerprint(no_nul, 9), ZCL_LESSON_UNKNOWN);
        /* A needle cut off at the boundary never matches. */
        memcpy(no_nul, "setenv", 6);
        ASSERT_EQ(zcl_contrib_lesson_fingerprint(no_nul, 5), ZCL_LESSON_UNKNOWN);
    } TEST_END
    return failures;
}

static int t_validate_rejects(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 l;
    t_fill_valid(&l);
    TEST_CASE("validator accepts a clean entry") {
        ASSERT(zcl_contrib_lesson_validate(&l));
        memcpy(l.area_prefix, "*", 2);
        ASSERT(zcl_contrib_lesson_validate(&l));
    } TEST_END

    t_fill_valid(&l);
    l.guardrail_ascii[3] = '\x1b';
    failures += t_check_reject(&l, "ESC control byte in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[5] = '\n';
    failures += t_check_reject(&l, "newline in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[5] = '\r';
    failures += t_check_reject(&l, "carriage return in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[7] = '\t';
    failures += t_check_reject(&l, "tab in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[9] = (char)0x80;
    failures += t_check_reject(&l, "non-ASCII 0x80 in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[2] = '`';
    failures += t_check_reject(&l, "backtick prompt-injection in guardrail");
    t_fill_valid(&l);
    l.guardrail_ascii[0] = '\0';
    failures += t_check_reject(&l, "empty guardrail");
    t_fill_valid(&l);
    memset(l.guardrail_ascii, 'x', sizeof l.guardrail_ascii);
    failures += t_check_reject(&l, "unterminated 160-byte guardrail");
    t_fill_valid(&l);
    l.lesson_id[0] = '\0';
    failures += t_check_reject(&l, "empty lesson_id");
    t_fill_valid(&l);
    l.lesson_id[2] = 'a';
    failures += t_check_reject(&l, "lowercase letter in lesson_id");
    t_fill_valid(&l);
    l.lesson_id[2] = '-';
    failures += t_check_reject(&l, "dash in lesson_id");
    t_fill_valid(&l);
    memset(l.lesson_id, 'A', sizeof l.lesson_id);
    failures += t_check_reject(&l, "unterminated 32-byte lesson_id");
    t_fill_valid(&l);
    l.area_prefix[0] = '\0';
    failures += t_check_reject(&l, "empty area_prefix");
    t_fill_valid(&l);
    l.area_prefix[0] = 'A';
    failures += t_check_reject(&l, "uppercase in area_prefix");
    t_fill_valid(&l);
    l.area_prefix[4] = ' ';
    failures += t_check_reject(&l, "space in area_prefix");
    t_fill_valid(&l);
    memset(l.area_prefix, 'w', sizeof l.area_prefix);
    failures += t_check_reject(&l, "unterminated area_prefix");
    t_fill_valid(&l);
    l.target_os_mask = 0;
    failures += t_check_reject(&l, "zero OS mask");
    t_fill_valid(&l);
    l.target_os_mask = (uint8_t)(ZCL_LESSON_OS_ALL | 0x80u);
    failures += t_check_reject(&l, "unknown OS mask bit");
    t_fill_valid(&l);
    l.code = ZCL_LESSON_COUNT;
    failures += t_check_reject(&l, "out-of-range code");
    failures += t_check_reject(NULL, "NULL lesson");
    return failures;
}

static int t_catalog(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 cat[10];
    bool seen[ZCL_LESSON_COUNT];
    size_t i, n;
    TEST_CASE("builtin catalog returns 10 valid unique lessons") {
        n = zcl_contrib_lesson_builtin_catalog(cat, 10);
        ASSERT_EQ(n, (size_t)10);
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(NULL, 10), (size_t)0);
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(cat, 9), (size_t)0);
        memset(seen, 0, sizeof seen);
        for (i = 0; i < n; i++) {
            ASSERT(zcl_contrib_lesson_validate(&cat[i]));
            ASSERT(cat[i].code > ZCL_LESSON_UNKNOWN);
            ASSERT(cat[i].code < ZCL_LESSON_COUNT);
            ASSERT(!seen[cat[i].code]);
            seen[cat[i].code] = true;
            ASSERT(cat[i].hits_7d >= 1);
        }
        for (i = 1; i < ZCL_LESSON_COUNT; i++)
            ASSERT(seen[i]);
    } TEST_END
    return failures;
}

static int t_rank_formula(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 l;
    t_fill_valid(&l);
    memcpy(l.area_prefix, "win32-portability", 18);
    l.target_os_mask = ZCL_LESSON_OS_WIN32;
    l.hits_7d = 7;
    TEST_CASE("rank score is the pure integer formula") {
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "win32-portability", true),
                  (uint64_t)7 * 4 * 3);
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "cli-ux", false),
                  (uint64_t)7);
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "win32-portability", false),
                  (uint64_t)7 * 4);
        /* max(1, hits_7d): a zero hit count still ranks. */
        l.hits_7d = 0;
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "win32-portability", true),
                  (uint64_t)1 * 4 * 3);
        /* A non-Win32 mask drops the win32 multiplier. */
        l.hits_7d = 9;
        l.target_os_mask = ZCL_LESSON_OS_LINUX;
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "win32-portability", true),
                  (uint64_t)9 * 4);
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, NULL, true), (uint64_t)9);
        /* NULL card_area: no area match, but the win32 bit still applies. */
        l.target_os_mask = ZCL_LESSON_OS_WIN32;
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "cli-ux", true),
                  (uint64_t)9 * 3);
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, NULL, true),
                  (uint64_t)9 * 3);
        ASSERT_EQ(zcl_contrib_lesson_rank_score(NULL, "cli-ux", true),
                  (uint64_t)0);
        /* An invalid entry never ranks. */
        l.guardrail_ascii[1] = '`';
        ASSERT_EQ(zcl_contrib_lesson_rank_score(&l, "cli-ux", true),
                  (uint64_t)0);
    } TEST_END
    return failures;
}

static int t_top3_ranking(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 cat[10];
    char out[576], again[576];
    size_t w = 0;
    TEST_CASE("top-3 on a win32 card carries the win32 guardrails") {
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(cat, 10), (size_t)10);
        ASSERT(zcl_contrib_lesson_format_top3(cat, 10, "win32-portability",
                                              true, out, sizeof out, &w));
        ASSERT(w > 0);
        ASSERT(w <= 540);
        ASSERT_EQ(w, strlen(out));
        ASSERT(out[w] == '\0');
        ASSERT(t_printable_block(out));
        ASSERT_EQ(t_count_lines(out), (size_t)3);
        ASSERT(strncmp(out, "[GUARDRAIL-1] WIN32_POSIX_O_NOFOLLOW: ", 38) == 0);
        ASSERT(t_has(out, "[GUARDRAIL-2] WIN32_ENV_OR_TMP: "));
        ASSERT(t_has(out, "[GUARDRAIL-3] MINGW_LLP64_PRI64: "));
        ASSERT(!t_has(out, "LINT_CYCLOMATIC_M15"));
        ASSERT(!t_has(out, "LINT_DOC_CLAIMS"));
        ASSERT(!t_has(out, "[GUARDRAIL-4]"));
        /* Deterministic: the same inputs render byte-for-byte again. */
        memset(again, 'x', sizeof again);
        ASSERT(zcl_contrib_lesson_format_top3(cat, 10, "win32-portability",
                                              true, again, sizeof again, &w));
        ASSERT_STR_EQ(again, out);
    } TEST_END
    return failures;
}

static int t_top3_docs_area(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 cat[10];
    char out[576];
    size_t w = 0;
    TEST_CASE("top-3 on a docs-claims card leads with check-doc-claims") {
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(cat, 10), (size_t)10);
        ASSERT(zcl_contrib_lesson_format_top3(cat, 10, "docs-claims",
                                              false, out, sizeof out, &w));
        ASSERT(w > 0 && w <= 540);
        ASSERT(t_printable_block(out));
        ASSERT_EQ(t_count_lines(out), (size_t)3);
        ASSERT(strncmp(out, "[GUARDRAIL-1] LINT_DOC_CLAIMS: ", 31) == 0);
        /* No area or win32 multiplier: raw hits decide the next slots. */
        ASSERT(t_has(out, "[GUARDRAIL-2] WIN32_POSIX_O_NOFOLLOW: "));
        ASSERT(t_has(out, "[GUARDRAIL-3] WIN32_ENV_OR_TMP: "));
        ASSERT(!t_has(out, "LINT_CYCLOMATIC_M15"));
    } TEST_END
    return failures;
}

static int t_top3_ties(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 tie[4];
    char out[576];
    size_t w = 0;
    size_t i;
    TEST_CASE("ties break by lesson_id and invalid entries are skipped") {
        for (i = 0; i < 4; i++) {
            t_fill_valid(&tie[i]);
            memcpy(tie[i].area_prefix, "*", 2);
            tie[i].hits_7d = 5;
        }
        memcpy(tie[0].lesson_id, "BBB_TIE", 8);
        memcpy(tie[1].lesson_id, "CCC_TIE", 8);
        memcpy(tie[2].lesson_id, "AAB_TIE", 8);
        memcpy(tie[3].lesson_id, "AAA_TIE", 8);
        ASSERT(zcl_contrib_lesson_format_top3(tie, 4, "docs-claims",
                                              false, out, sizeof out, &w));
        ASSERT(t_count_lines(out) == 3);
        ASSERT(strncmp(out, "[GUARDRAIL-1] AAA_TIE: ", 23) == 0);
        ASSERT(t_has(out, "[GUARDRAIL-2] AAB_TIE: "));
        ASSERT(t_has(out, "[GUARDRAIL-3] BBB_TIE: "));
        ASSERT(!t_has(out, "CCC_TIE"));
        ASSERT(t_printable_block(out));
    } TEST_END
    return failures;
}

static int t_top3_invalid_skip(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 bad[10];
    char out[576];
    size_t w = 0;
    TEST_CASE("a corrupted top entry is dropped, never copied or rendered") {
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(bad, 10), (size_t)10);
        bad[0].guardrail_ascii[1] = '`';
        ASSERT(zcl_contrib_lesson_format_top3(bad, 10, "win32-portability",
                                              true, out, sizeof out, &w));
        ASSERT(!t_has(out, "WIN32_POSIX_O_NOFOLLOW"));
        ASSERT(!t_has(out, "`"));
        ASSERT(strncmp(out, "[GUARDRAIL-1] WIN32_ENV_OR_TMP: ", 32) == 0);
        ASSERT(t_printable_block(out));
        ASSERT_EQ(t_count_lines(out), (size_t)3);
    } TEST_END
    return failures;
}
static int t_top3_edges(void)
{
    int failures = 0;
    struct zcl_contrib_lesson_v1 cat[10];
    char out[576], small[16];
    size_t w = 0;
    TEST_CASE("argument and buffer edges fail closed") {
        ASSERT_EQ(zcl_contrib_lesson_builtin_catalog(cat, 10), (size_t)10);
        ASSERT(!zcl_contrib_lesson_format_top3(cat, 10, "cli-ux", false,
                                               NULL, 64, &w));
        ASSERT(!zcl_contrib_lesson_format_top3(cat, 10, "cli-ux", false,
                                               out, 0, &w));
        ASSERT(!zcl_contrib_lesson_format_top3(cat, 10, "cli-ux", false,
                                               out, sizeof out, NULL));
        ASSERT(!zcl_contrib_lesson_format_top3(NULL, 3, "cli-ux", false,
                                               out, sizeof out, &w));
        out[0] = 'x';
        ASSERT(zcl_contrib_lesson_format_top3(NULL, 0, "cli-ux", false,
                                              out, sizeof out, &w));
        ASSERT_EQ(w, (size_t)0);
        ASSERT_EQ(out[0], '\0');
        ASSERT(zcl_contrib_lesson_format_top3(cat, 0, "cli-ux", false,
                                              out, sizeof out, &w));
        ASSERT_EQ(w, (size_t)0);
        /* A tiny out_cap truncates but stays NUL-terminated in cap. */
        w = 999;
        ASSERT(zcl_contrib_lesson_format_top3(cat, 10, "win32-portability",
                                              true, small, sizeof small, &w));
        ASSERT(w < sizeof small);
        ASSERT_EQ(small[w], '\0');
        ASSERT(t_printable_block(small));
    } TEST_END
    return failures;
}

int test_contrib_lesson_memory(void)
{
    return t_fingerprint_families() + t_validate_rejects() + t_catalog()
        + t_rank_formula() + t_top3_ranking() + t_top3_docs_area()
        + t_top3_ties() + t_top3_invalid_skip() + t_top3_edges();
}
