/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: trustless git-ancestor and commit-trailer verdict checks.
 *          Nothing in contributor statistics is taken from the verdict
 *          alone: a landed row must be an ancestor of the target ref and
 *          must carry the Slice 3B trailers. */
#ifndef ZCL_NATIVE_CONTRIB_VERIFY_H
#define ZCL_NATIVE_CONTRIB_VERIFY_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>

enum zcl_contrib_verify_code {
    ZCL_CVER_OK = 0,
    ZCL_CVER_NOT_LANDED,          /* verdict status != landed (skipped cleanly) */
    ZCL_CVER_INVALID_COMMIT,      /* malformed 40-hex landed_commit */
    ZCL_CVER_NOT_ANCESTOR,        /* commit not an ancestor of target_ref */
    ZCL_CVER_MISSING_TRAILERS,    /* commit missing Z23-Contrib-Key or Z23-Card */
    ZCL_CVER_KEY_MISMATCH,        /* Z23-Contrib-Key != first 16 hex of claimant_pubkey */
    ZCL_CVER_CARD_MISMATCH,       /* Z23-Card != verdict->card_id */
    ZCL_CVER_SUBMISSION_MISMATCH, /* Z23-Submission-Sha256 present and != submission_sha256 */
    ZCL_CVER_GIT_ERROR            /* git failed or unsafe repo_root */
};

struct zcl_contrib_verify_summary {
    size_t total_lines;
    size_t landed_checked;
    size_t verified_ok;
    size_t not_ancestor;
    size_t trailer_mismatch;
    size_t duplicate_commits;
    size_t parse_errors;
    bool all_landed_verified;
};

/* Scan commit_msg for Z23-Contrib-Key, Z23-Card, and optional
 * Z23-Submission-Sha256. Identical repeats are kept. A second trailer
 * with a different value, or a value outside the strict charset, fails.
 * submission_sha256[0] is 0 when that trailer is absent. Outputs are
 * cleared when the required key or card is missing. */
bool zcl_contrib_parse_commit_trailers(const char *commit_msg,
                                      char key_fp16[17], char card_id[65],
                                      char submission_sha256[65]);

/* target_ref NULL or empty selects HEAD. Unsafe repo or ref returns
 * ZCL_CVER_GIT_ERROR before any git process starts. */
enum zcl_contrib_verify_code zcl_contrib_verify_verdict_commit(
    const char *repo_root, const char *target_ref,
    const struct zcl_contrib_verdict *verdict);

/* Symlink, directory, embedded NUL, and unreadable paths fail closed
 * (false, summary zeroed). A readable file returns true and fills out.
 * Duplicate landed_commit values increment duplicate_commits and are
 * not verified again. all_landed_verified is true only when parse_errors,
 * not_ancestor, and trailer_mismatch are all zero. */
bool zcl_contrib_verify_verdicts_file(const char *repo_root,
                                     const char *target_ref,
                                     const char *verdicts_path,
                                     struct zcl_contrib_verify_summary *out);

/* zcl.contrib_verify.v1. False when the buffer cannot hold the object. */
bool zcl_contrib_verify_summary_to_json(const struct zcl_contrib_verify_summary *s,
                                       char *out, size_t cap);

#endif
