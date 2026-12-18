/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic failure-lesson fingerprinter and Top-3
 * guardrail ranker for volunteer context briefs. Recurring compiler,
 * MinGW and lint failure signatures map to canonical lesson codes;
 * the ranked block is pure printable ASCII so it can never carry a
 * prompt-injection payload. Pure C23, zero heap, Win32-portable;
 * the caller owns every buffer. */
#ifndef ZCL_NATIVE_CONTRIB_LESSON_MEMORY_H
#define ZCL_NATIVE_CONTRIB_LESSON_MEMORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Bitmask of the platforms a lesson applies to. */
enum {
    ZCL_LESSON_OS_LINUX = 1u << 0,
    ZCL_LESSON_OS_MACOS = 1u << 1,
    ZCL_LESSON_OS_WIN32 = 1u << 2,
    ZCL_LESSON_OS_ALL = 7u
};

enum zcl_contrib_lesson_code {
    ZCL_LESSON_UNKNOWN = 0,
    ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW,   /* O_NOFOLLOW undeclared on Win32 */
    ZCL_LESSON_WIN32_ENV_OR_TMP,         /* bare setenv/unsetenv/mkdtemp    */
    ZCL_LESSON_MINGW_LLP64_PRI64,        /* %lu/%ld vs PRIu64 under MinGW   */
    ZCL_LESSON_LINT_CYCLOMATIC_M15,      /* cyclomatic complexity over 15   */
    ZCL_LESSON_LINT_MAX_LOC_450,         /* 450-line file-length limit      */
    ZCL_LESSON_LINT_CHECK_KPI_FLOOR,     /* duplicate_candidates floors     */
    ZCL_LESSON_LINT_NO_STRING_CONCAT,    /* string-concatenation warnings   */
    ZCL_LESSON_LINT_MAYBE_UNINIT,        /* maybe-uninitialized under LTO   */
    ZCL_LESSON_LINT_DOC_CLAIMS,          /* check-doc-claims symbol drift   */
    ZCL_LESSON_LINT_PQ_HASH_ONLY,        /* check-hash-pq-only scope        */
    ZCL_LESSON_COUNT
};

/* One maintainer-vetted failure lesson. Every string is fixed storage the
 * caller owns. lesson_id is strict [A-Z0-9_]; area_prefix is "*" (global)
 * or a [a-z0-9/_-] area slug such as "win32-portability"; guardrail_ascii
 * is strict printable ASCII 0x20..0x7E with no backticks, so a rendered
 * guardrail can never smuggle markdown or prompt syntax. */
struct zcl_contrib_lesson_v1 {
    enum zcl_contrib_lesson_code code;
    char lesson_id[32];
    char area_prefix[48];
    uint8_t target_os_mask;
    uint32_t hits_7d;
    uint16_t prevented_est_bps;
    char guardrail_ascii[160];
};

/* Deterministically classifies a compiler/MinGW/lint stderr snippet
 * (bounded: never reads past stderr_len, never echoes the text back)
 * into one canonical lesson code, or ZCL_LESSON_UNKNOWN for noise. */
enum zcl_contrib_lesson_code zcl_contrib_lesson_fingerprint(const char *stderr_text,
                                                            size_t stderr_len);

/* Fail-closed structural validator: strict [A-Z0-9_] non-empty
 * lesson_id, area_prefix "*" or [a-z0-9/_-], target_os_mask with at
 * least one known OS bit, code inside the enum, and a non-empty
 * guardrail_ascii strictly in 0x20..0x7E with no backtick or control
 * byte. Every array must be NUL-terminated in bounds. */
bool zcl_contrib_lesson_validate(const struct zcl_contrib_lesson_v1 *l);

/* Populates the 10 canonical maintainer-vetted lessons (one per code,
 * every entry passing zcl_contrib_lesson_validate). All-or-nothing:
 * returns 10 when out is non-NULL and cap >= 10, else 0 and no write. */
size_t zcl_contrib_lesson_builtin_catalog(struct zcl_contrib_lesson_v1 *out,
                                          size_t cap);

/* Pure integer ranking: max(1, hits_7d) * (1 + 3 * area_exact_match)
 * * (1 + 2 * (is_win32_card && (target_os_mask & ZCL_LESSON_OS_WIN32))).
 * An invalid or NULL lesson scores 0. */
uint64_t zcl_contrib_lesson_rank_score(const struct zcl_contrib_lesson_v1 *l,
                                       const char *card_area,
                                       bool is_win32_card);

/* Selects the Top-3 highest-ranked valid lessons (ties break by
 * lexicographically smaller lesson_id) and writes lines
 * "[GUARDRAIL-1] <lesson_id>: <guardrail>\n" into out: at most 540
 * data bytes, always NUL-terminated, out_cap respected, printable
 * ASCII plus newlines only. Invalid entries are skipped, never
 * copied. written_out (required) receives the data byte count.
 * Returns false only for invalid arguments. */
bool zcl_contrib_lesson_format_top3(const struct zcl_contrib_lesson_v1 *lessons,
                                    size_t count, const char *card_area,
                                    bool is_win32_card, char *out,
                                    size_t out_cap, size_t *written_out);

#endif
