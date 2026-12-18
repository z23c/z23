/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed qualify-to-verdict decision, JSONL publish, trailers. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_VERDICT_H
#define ZCL_NATIVE_DEV_CONTRIB_VERDICT_H

#include "command/native_contrib_schema.h"
#include "command/native_dev_contrib_qualify.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_dev_contrib_qual_outcome {
    char claimant_pubkey[65];
    char submission_sha256[65];
    int attempt;
    int build_rc;
    int test_rc;
    int lint_fast_rc;
    int win32_rc;
    int64_t qual_elapsed_s;
    enum zcl_contrib_review review_verdict;
    char reviewer_model[ZCL_CONTRIB_ID_MAX + 1];
    char landed_commit[41];
    int64_t land_seq;
    int64_t turnaround_s;
    int64_t defects_resolved;
    int64_t commons_repros;
    int warnings_delta;
};

/* Writes one parseable verdict. Hard security refusals are rejected.
 * Repairable refusals and gate failures need repair until max_attempts.
 * LANDED requires a clean diff, zero gate rcs, an approve review, a
 * 40-lowercase-hex commit and a positive land sequence. */
bool zcl_dev_contrib_build_verdict(
    const struct zcl_contrib_job *job,
    const struct zcl_dev_contrib_qual_report *diff_report,
    const struct zcl_dev_contrib_qual_outcome *in,
    struct zcl_contrib_verdict *out,
    char *reason_code, size_t reason_cap,
    char *err, size_t err_cap);

/* Appends one JSONL object: the verdict plus decided_at_unix, reason_code,
 * contributor_key and outcome. The file is a private regular file. */
bool zcl_dev_contrib_append_verdict_jsonl(
    const char *verdicts_path,
    const struct zcl_contrib_verdict *verdict,
    int64_t decided_at_unix, const char *reason_code,
    char *err, size_t err_cap);

/* Append one already-formed JSONL record (one object, trailing newline,
 * no embedded newline). Same private regular-file rules as the publisher. */
bool zcl_dev_contrib_append_raw_jsonl(const char *verdicts_path,
                                      const char *line,
                                      char *err, size_t err_cap);

/* LANDED only. reviewer_trailer overrides reviewer_model when non-empty.
 * Both are sanitized to token characters; an empty result omits the line. */
bool zcl_dev_contrib_format_commit_trailers(
    const struct zcl_contrib_verdict *verdict,
    const char *reviewer_trailer,
    char *out, size_t cap);

#endif
