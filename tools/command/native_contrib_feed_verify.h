/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed verifier for the signed HTTPS volunteer job feed
 *          (GET https://z23.sh/api/v1/contrib/jobs). Node-less volunteers
 *          pin maintainer Ed25519 public keys and verify every job offline,
 *          so TLS and intermediate proxies are never trusted. Callers own
 *          every buffer; this module keeps no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_FEED_VERIFY_H
#define ZCL_NATIVE_CONTRIB_FEED_VERIFY_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZCL_CONTRIB_FEED_MAX_BYTES = 256 * 1024,
    ZCL_CONTRIB_FEED_ETAG_CAP = 64
};

struct zcl_contrib_feed_verify_stats {
    size_t total_seen;        /* jobs[] entries examined */
    size_t accepted;          /* verified, unexpired, safe, copied out */
    size_t rejected_unpinned; /* maintainer_pubkey not in pinned set */
    size_t rejected_bad_sig;  /* hex/sig malformed or Ed25519 verify false */
    size_t rejected_expired;  /* expires_at <= now_unix (replay refused) */
    size_t rejected_malformed;
};

/* True only for an exact "https://" URL of at most 255 printable ASCII
 * bytes with a non-empty host segment: no whitespace or control bytes
 * (header injection), no userinfo '@', no fragment '#', no backslash.
 * "http://", "file://" and every other scheme fail closed. */
bool zcl_contrib_feed_url_ok(const char *url);

/* Accepts the RFC 9110 forms "<token>" and W/"<token>" where <token> is
 * 1..63 printable ASCII bytes without '"' or control characters. On success
 * out receives the bare token, NUL-terminated (cap >= token + 1;
 * ZCL_CONTRIB_FEED_ETAG_CAP always suffices). CR/LF injection, an inner
 * quote, a missing quote pair or an overlong token returns false with
 * out[0] = '\0'. */
bool zcl_contrib_feed_etag_sanitize(const char *raw, char *out, size_t cap);

/* Verify a zcl.contrib_jobs_feed.v1 body. The body must be at most
 * ZCL_CONTRIB_FEED_MAX_BYTES with no embedded NUL, and pinned_pubkeys must
 * hold at least one 64-hex maintainer key. Every jobs[] entry carries
 * "maintainer_pubkey" (64 hex), "maintainer_sig" (128 hex, an Ed25519
 * signature over the exact bytes of the "signed_payload" string, checked
 * through vcs_proof_signature_verify: same verdict as Z23's own
 * ed25519_verify under the process COMPAT policy, refused fail-closed
 * under VCS_CRYPTO_POLICY_PQ_ONLY) and the job fields twice: once as
 * "job" { ... } (or flat zcl.contrib_job.v1 fields) and once as the
 * canonical JSON string "signed_payload". Both forms must parse through
 * zcl_contrib_job_parse to byte-identical structs; the signature is
 * checked BEFORE any job field is trusted. Classification order per
 * entry:
 *   unpinned key            -> rejected_unpinned
 *   bad sig hex / Ed25519   -> rejected_bad_sig
 *   broken envelope or job  -> rejected_malformed
 *   expires_at <= now_unix  -> rejected_expired (replays always refused)
 *   owned_paths under core/, engine/reducer/, contexts/wallet/, .github/
 *   or .claude/             -> rejected_malformed
 * Verified jobs are copied to out_jobs[(*out_count)++] while out_cap lasts;
 * an accepted job past out_cap fails the whole call (fail-closed, never a
 * silent drop). A structurally invalid body returns false with zeroed stats
 * and *out_count = 0; a false return always means "accept nothing".
 * stats and out_count must be non-NULL. */
bool zcl_contrib_feed_verify_jobs_json(const char *body, size_t body_len,
                                       const char *const *pinned_pubkeys,
                                       size_t pinned_count, int64_t now_unix,
                                       struct zcl_contrib_job *out_jobs,
                                       size_t out_cap, size_t *out_count,
                                       struct zcl_contrib_feed_verify_stats *stats);

#endif
