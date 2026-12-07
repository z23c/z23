/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic failure-lesson fingerprinter and Top-3
 * guardrail ranker (see native_contrib_lesson_memory.h). Pure C23,
 * pure ASCII, zero heap allocation, no VLAs, Win32-portable: every
 * string stays inside fixed caller-owned storage and the formatted
 * guardrail block is strictly printable ASCII plus newlines. */
#include "command/native_contrib_lesson_memory.h"

#include <string.h>

/* Field capacities mirrored from struct zcl_contrib_lesson_v1; the
 * static asserts below keep a drift here a compile error. */
enum { LM_ID_CAP = 32, LM_AREA_CAP = 48, LM_GUARD_CAP = 160,
       LM_BUILTIN_COUNT = 10, LM_TOP3 = 3, LM_BLOCK_MAX = 540 };

static_assert(sizeof((struct zcl_contrib_lesson_v1 *)0)->lesson_id
              == LM_ID_CAP, "lesson_id capacity");
static_assert(sizeof((struct zcl_contrib_lesson_v1 *)0)->area_prefix
              == LM_AREA_CAP, "area_prefix capacity");
static_assert(sizeof((struct zcl_contrib_lesson_v1 *)0)->guardrail_ascii
              == LM_GUARD_CAP, "guardrail_ascii capacity");
static_assert(ZCL_LESSON_COUNT == LM_BUILTIN_COUNT + 1, "one lesson per code");

/* One fingerprint rule: the snippet matches when needle a is present
 * AND (needle b is NULL or also present). First matching row wins. */
struct lm_rule {
    enum zcl_contrib_lesson_code code;
    const char *a;
    const char *b;
};

static const struct lm_rule k_lm_rules[] = {
    { ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW, "O_NOFOLLOW", NULL },
    /* "setenv" also covers "unsetenv" as a substring: same code. */
    { ZCL_LESSON_WIN32_ENV_OR_TMP, "setenv", NULL },
    { ZCL_LESSON_WIN32_ENV_OR_TMP, "mkdtemp", NULL },
    { ZCL_LESSON_MINGW_LLP64_PRI64, "%lu", "format" },
    { ZCL_LESSON_MINGW_LLP64_PRI64, "%ld", "format" },
    { ZCL_LESSON_LINT_CYCLOMATIC_M15, "cyclomatic", NULL },
    { ZCL_LESSON_LINT_CYCLOMATIC_M15, "M > 15", NULL },
    { ZCL_LESSON_LINT_MAX_LOC_450, "450 lines", NULL },
    { ZCL_LESSON_LINT_MAX_LOC_450, "limit 450", NULL },
    { ZCL_LESSON_LINT_CHECK_KPI_FLOOR, "duplicate_candidates", NULL },
    { ZCL_LESSON_LINT_CHECK_KPI_FLOOR, "check-kpi-floor", NULL },
    { ZCL_LESSON_LINT_NO_STRING_CONCAT, "string-concatenation", NULL },
    { ZCL_LESSON_LINT_NO_STRING_CONCAT, "suspicious concatenation", NULL },
    { ZCL_LESSON_LINT_MAYBE_UNINIT, "maybe-uninitialized", NULL },
    { ZCL_LESSON_LINT_MAYBE_UNINIT, "may be used uninitialized", NULL },
    { ZCL_LESSON_LINT_DOC_CLAIMS, "check-doc-claims", NULL },
    { ZCL_LESSON_LINT_DOC_CLAIMS, "symbol-present", NULL },
    { ZCL_LESSON_LINT_PQ_HASH_ONLY, "check-hash-pq-only", NULL },
};

/* Bounded substring search: never reads past len bytes, so an
 * unterminated or NUL-carrying stderr snippet stays contained. */
static bool lm_has(const char *t, size_t n, const char *needle)
{
    size_t m = strlen(needle), i, j;
    if (m == 0 || m > n)
        return false;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m && t[i + j] == needle[j]; j++)
            ;
        if (j == m)
            return true;
    }
    return false;
}

enum zcl_contrib_lesson_code zcl_contrib_lesson_fingerprint(const char *stderr_text,
                                                            size_t stderr_len)
{
    size_t i;
    if (stderr_text == NULL || stderr_len == 0)
        return ZCL_LESSON_UNKNOWN;
    for (i = 0; i < sizeof k_lm_rules / sizeof k_lm_rules[0]; i++) {
        if (!lm_has(stderr_text, stderr_len, k_lm_rules[i].a))
            continue;
        if (k_lm_rules[i].b == NULL
            || lm_has(stderr_text, stderr_len, k_lm_rules[i].b))
            return k_lm_rules[i].code;
    }
    return ZCL_LESSON_UNKNOWN;
}

/* Non-empty strict [A-Z0-9_], NUL-terminated inside the field. */
static bool lm_id_ok(const char *id)
{
    size_t i = 0;
    while (i < LM_ID_CAP) {
        char c = id[i];
        if (c == '\0')
            return i > 0;
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
        i++;
    }
    return false;
}

/* Exactly "*" (global) or a non-empty [a-z0-9/_-] slug, NUL-terminated. */
static bool lm_area_ok(const char *a)
{
    size_t i = 0;
    if (a[0] == '*' && a[1] == '\0')
        return true;
    while (i < LM_AREA_CAP) {
        char c = a[i];
        if (c == '\0')
            return i > 0;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
              || c == '_' || c == '-' || c == '/'))
            return false;
        i++;
    }
    return false;
}

/* Non-empty, strictly 0x20..0x7E, no backtick, NUL-terminated. */
static bool lm_guard_ok(const char *g)
{
    size_t i = 0;
    while (i < LM_GUARD_CAP) {
        unsigned char c = (unsigned char)g[i];
        if (c == '\0')
            return i > 0;
        if (c < 0x20 || c > 0x7E || c == (unsigned char)'`')
            return false;
        i++;
    }
    return false;
}

bool zcl_contrib_lesson_validate(const struct zcl_contrib_lesson_v1 *l)
{
    if (l == NULL)
        return false;
    if (l->code >= ZCL_LESSON_COUNT)
        return false;
    if (l->target_os_mask == 0
        || (l->target_os_mask & ~ZCL_LESSON_OS_ALL) != 0)
        return false;
    return lm_id_ok(l->lesson_id) && lm_area_ok(l->area_prefix)
        && lm_guard_ok(l->guardrail_ascii);
}

/* The 10 canonical maintainer-vetted lessons, one per enum code. */
struct lm_seed {
    enum zcl_contrib_lesson_code code;
    const char *id;
    const char *area;
    uint8_t os;
    uint32_t hits;
    uint16_t bps;
    const char *guard;
};

static const struct lm_seed k_lm_seeds[LM_BUILTIN_COUNT] = {
    { ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW, "WIN32_POSIX_O_NOFOLLOW",
      "win32-portability", ZCL_LESSON_OS_WIN32, 140, 900,
      "O_NOFOLLOW is not defined on Win32: gate the flag behind a "
      "platform check and fall back to a plain open call." },
    { ZCL_LESSON_WIN32_ENV_OR_TMP, "WIN32_ENV_OR_TMP",
      "win32-portability", ZCL_LESSON_OS_WIN32, 120, 800,
      "setenv, unsetenv and mkdtemp are POSIX-only: route Win32 builds "
      "through the shared windows_compat shim, not bare calls." },
    { ZCL_LESSON_MINGW_LLP64_PRI64, "MINGW_LLP64_PRI64",
      "win32-portability", ZCL_LESSON_OS_WIN32, 96, 850,
      "MinGW is LLP64: long stays 32 bits; print 64-bit values with "
      "PRIu64 and PRId64 from inttypes.h, never %lu or %ld." },
    { ZCL_LESSON_LINT_CYCLOMATIC_M15, "LINT_CYCLOMATIC_M15",
      "*", ZCL_LESSON_OS_ALL, 60, 600,
      "Split a function before cyclomatic complexity passes 15: "
      "extract helpers along natural decision seams." },
    { ZCL_LESSON_LINT_MAX_LOC_450, "LINT_MAX_LOC_450",
      "*", ZCL_LESSON_OS_ALL, 48, 500,
      "Keep a new C file at or under 450 lines: split a growing file "
      "into cohesive modules before the size gate trips." },
    { ZCL_LESSON_LINT_CHECK_KPI_FLOOR, "LINT_CHECK_KPI_FLOOR",
      "*", ZCL_LESSON_OS_ALL, 40, 700,
      "Never weaken a KPI floor to pass: fix the duplicate candidates "
      "the duplicate_candidates metric actually counts." },
    { ZCL_LESSON_LINT_NO_STRING_CONCAT, "LINT_NO_STRING_CONCAT",
      "*", ZCL_LESSON_OS_ALL, 36, 400,
      "Avoid string-literal concatenation the lint flags: use one "
      "literal or compose with an explicit bounded copy." },
    { ZCL_LESSON_LINT_MAYBE_UNINIT, "LINT_MAYBE_UNINIT",
      "*", ZCL_LESSON_OS_ALL, 30, 550,
      "Initialize every local before use: LTO turns maybe-uninitialized "
      "into a hard error, so zero-init or guard the path." },
    { ZCL_LESSON_LINT_DOC_CLAIMS, "LINT_DOC_CLAIMS",
      "docs-claims", ZCL_LESSON_OS_ALL, 60, 750,
      "Every symbol-present claim must match a real symbol at its "
      "named leaf: move the anchor with the code, never reword it." },
    { ZCL_LESSON_LINT_PQ_HASH_ONLY, "LINT_PQ_HASH_ONLY",
      "*", ZCL_LESSON_OS_ALL, 24, 650,
      "New verification is SLH-DSA and SHA3 only: no new ECC or "
      "lattice inside the check-hash-pq-only scope." },
};

size_t zcl_contrib_lesson_builtin_catalog(struct zcl_contrib_lesson_v1 *out,
                                          size_t cap)
{
    size_t i;
    if (out == NULL || cap < LM_BUILTIN_COUNT)
        return 0;
    for (i = 0; i < LM_BUILTIN_COUNT; i++) {
        const struct lm_seed *s = &k_lm_seeds[i];
        memset(&out[i], 0, sizeof out[i]);
        out[i].code = s->code;
        memcpy(out[i].lesson_id, s->id, strlen(s->id) + 1);
        memcpy(out[i].area_prefix, s->area, strlen(s->area) + 1);
        out[i].target_os_mask = s->os;
        out[i].hits_7d = s->hits;
        out[i].prevented_est_bps = s->bps;
        memcpy(out[i].guardrail_ascii, s->guard, strlen(s->guard) + 1);
    }
    return LM_BUILTIN_COUNT;
}

uint64_t zcl_contrib_lesson_rank_score(const struct zcl_contrib_lesson_v1 *l,
                                       const char *card_area,
                                       bool is_win32_card)
{
    uint64_t hits, area_mult = 1, os_mult = 1;
    if (l == NULL || !zcl_contrib_lesson_validate(l))
        return 0;
    hits = l->hits_7d;
    if (hits == 0)
        hits = 1;
    if (card_area != NULL && strcmp(l->area_prefix, card_area) == 0)
        area_mult = 4;
    if (is_win32_card && (l->target_os_mask & ZCL_LESSON_OS_WIN32) != 0)
        os_mult = 3;
    return hits * area_mult * os_mult;
}

/* True when candidate a (score sa) outranks incumbent b (score sb):
 * higher score first, then lexicographically smaller lesson_id. */
static bool lm_ranked_better(const struct zcl_contrib_lesson_v1 *a, uint64_t sa,
                             const struct zcl_contrib_lesson_v1 *b, uint64_t sb)
{
    if (sa != sb)
        return sa > sb;
    return strcmp(a->lesson_id, b->lesson_id) < 0;
}

/* One data byte lands only while the trailing NUL still fits inside
 * hard; pos counts bytes actually written. */
static void lm_emit(char *out, size_t hard, size_t *pos, const char *s)
{
    while (*s != '\0' && *pos + 1 < hard)
        out[(*pos)++] = *s++;
}

static void lm_emit_char(char *out, size_t hard, size_t *pos, char c)
{
    if (*pos + 1 < hard)
        out[(*pos)++] = c;
}

/* Fail-closed argument check shared by the formatter. */
static bool lm_top3_args_ok(char *out, size_t out_cap, size_t *written_out,
                            const struct zcl_contrib_lesson_v1 *lessons,
                            size_t count)
{
    if (out == NULL || out_cap == 0 || written_out == NULL)
        return false;
    if (lessons == NULL && count > 0)
        return false;
    return true;
}

/* Deterministic Top-3 selection: highest score first, ties broken by
 * lexicographically smaller lesson_id. Invalid entries never enter. */
static void lm_select(const struct zcl_contrib_lesson_v1 *lessons, size_t count,
                      const char *card_area, bool is_win32_card,
                      size_t *sel, uint64_t *sc, size_t *nsel)
{
    size_t i;
    *nsel = 0;
    for (i = 0; i < count; i++) {
        uint64_t score;
        size_t j, last;
        if (!zcl_contrib_lesson_validate(&lessons[i]))
            continue;
        score = zcl_contrib_lesson_rank_score(&lessons[i], card_area,
                                              is_win32_card);
        for (j = 0; j < *nsel; j++)
            if (lm_ranked_better(&lessons[i], score, &lessons[sel[j]], sc[j]))
                break;
        if (j == LM_TOP3)
            continue;
        last = *nsel < LM_TOP3 ? *nsel : LM_TOP3 - 1;
        for (; last > j; last--) {
            sel[last] = sel[last - 1];
            sc[last] = sc[last - 1];
        }
        sel[j] = i;
        sc[j] = score;
        if (*nsel < LM_TOP3)
            (*nsel)++;
    }
}

/* Emits the ranked lines while pos + 1 stays under hard. */
static void lm_emit_block(const struct zcl_contrib_lesson_v1 *lessons,
                          const size_t *sel, size_t nsel, char *out,
                          size_t hard, size_t *pos)
{
    size_t i;
    for (i = 0; i < nsel; i++) {
        const struct zcl_contrib_lesson_v1 *l = &lessons[sel[i]];
        lm_emit(out, hard, pos, "[GUARDRAIL-");
        lm_emit_char(out, hard, pos, (char)('1' + i));
        lm_emit(out, hard, pos, "] ");
        lm_emit(out, hard, pos, l->lesson_id);
        lm_emit(out, hard, pos, ": ");
        lm_emit(out, hard, pos, l->guardrail_ascii);
        lm_emit_char(out, hard, pos, '\n');
    }
}

bool zcl_contrib_lesson_format_top3(const struct zcl_contrib_lesson_v1 *lessons,
                                    size_t count, const char *card_area,
                                    bool is_win32_card, char *out,
                                    size_t out_cap, size_t *written_out)
{
    size_t sel[LM_TOP3], nsel, pos = 0, hard;
    uint64_t sc[LM_TOP3];
    if (!lm_top3_args_ok(out, out_cap, written_out, lessons, count))
        return false;
    out[0] = '\0';
    *written_out = 0;
    hard = out_cap < (size_t)LM_BLOCK_MAX + 1
               ? out_cap : (size_t)LM_BLOCK_MAX + 1;
    lm_select(lessons, count, card_area, is_win32_card, sel, sc, &nsel);
    lm_emit_block(lessons, sel, nsel, out, hard, &pos);
    out[pos] = '\0';
    *written_out = pos;
    return true;
}
