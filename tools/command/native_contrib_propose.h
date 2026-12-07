/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: volunteer proposal schema zcl.contrib_proposal.v1 and the
 *          15-minute proposer-reserved endorsement bridge to a job card.
 *          Callers own every buffer; this header has no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_PROPOSE_H
#define ZCL_NATIVE_CONTRIB_PROPOSE_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_CONTRIB_PROPOSAL_SCHEMA "zcl.contrib_proposal.v1"

enum zcl_contrib_proposal_kind {
    ZCL_CPROP_OFFER = 0,
    ZCL_CPROP_PROBLEM = 1
};

enum {
    ZCL_CPROP_MAX_PATHS = 4,
    ZCL_CPROP_RESERVE_TTL_S = 900
};

/* A signed volunteer offer or problem report. owned_paths follow the
 * job-card path rules: relative, plain components, no traversal, and
 * none of the restricted prefixes (core/, engine/reducer/,
 * contexts/wallet/, Makefile, tools/lint/, .github/, .claude/, vendor/). */
struct zcl_contrib_proposal {
    enum zcl_contrib_proposal_kind kind;
    char proposal_id[65];     /* [a-z0-9._-], 1..64 */
    char proposer_pubkey[65]; /* 64 lowercase hex */
    char area[24];            /* one canonical volunteer area */
    char difficulty[4];       /* "S", "M" or "L" */
    char owned_paths[ZCL_CPROP_MAX_PATHS][128];
    size_t owned_path_count;  /* 1..4 */
    char verify_group[64];    /* [a-z0-9_], 1..63 */
    char title[256];          /* printable 7-bit ASCII, 1..255 */
    int64_t created_at;       /* unix seconds, > 0 */
};

/* Fail-closed field validation of a caller-owned struct. err receives a
 * short refusal token. */
bool zcl_contrib_proposal_validate(const struct zcl_contrib_proposal *p,
                                   char *err, size_t err_cap);

/* Parse one zcl.contrib_proposal.v1 JSON object. Rejects malformed JSON,
 * a foreign schema string, unknown or duplicate fields, and every
 * invalid field. out is zeroed on failure. */
bool zcl_contrib_proposal_parse(const char *json_text,
                                struct zcl_contrib_proposal *out,
                                char *err, size_t err_cap);

/* Serialize p. Returns the bytes written (excluding the NUL), or 0 on an
 * invalid p, an invalid buffer, or truncation; out[0] is '\0' in every
 * failure case. */
size_t zcl_contrib_proposal_format(const struct zcl_contrib_proposal *p,
                                   char *out, size_t cap);

/* Maintainer endorsement: convert a validated proposal into a job card
 * pinned to base_commit_40hex (40 lowercase hex). An offer reserves the
 * card for the proposer with lease_ttl_s = ZCL_CPROP_RESERVE_TTL_S; a
 * problem report stays open (reserved_for empty). job_ttl_s 0 means the
 * 3600 default, otherwise 300..86400. expires_at is now_unix + job_ttl_s,
 * overflow-checked; offload_ok is true. On success out_job is exactly a
 * re-parse of its own job JSON, so the card round-trips through
 * zcl_contrib_job_to_json/zcl_contrib_job_parse. out_job is zeroed on
 * failure. */
bool zcl_contrib_proposal_endorse(const struct zcl_contrib_proposal *p,
                                  const char *base_commit_40hex,
                                  int64_t now_unix, int64_t job_ttl_s,
                                  struct zcl_contrib_job *out_job,
                                  char *err, size_t err_cap);

#endif
