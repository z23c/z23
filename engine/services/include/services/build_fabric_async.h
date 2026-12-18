/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Requester-local durable state for asynchronous peer proof. */

#ifndef ZCL_SERVICES_BUILD_FABRIC_ASYNC_H
#define ZCL_SERVICES_BUILD_FABRIC_ASYNC_H

#include "base/result.h"
#include "models/build_proof_event.h"

#include <stdbool.h>
#include <stdint.h>

uint64_t build_fabric_proof_request_id(const char *action_id);

/* Exact immutable actions deduplicate to one REQUESTED event. Requesting a
 * newer candidate for the same task appends SUPERSEDED to older active
 * candidates; their receipts remain in the existing receipt ledger. */
struct zcl_result build_fabric_proof_request(
    struct node_db *ndb, const char *action_id, const char *workspace,
    uint64_t peer_hint, int64_t local_submit_us,
    int64_t now, struct db_build_proof_event *out, bool *created);

/* The original review REQUESTED event carries an immutable CAS binding.
 * Later transport transitions can replace context_root_sha3; the REQUESTED
 * event remains in the append-only chain. */
struct zcl_result build_fabric_proof_request_review_bound(
    struct node_db *ndb, const char *action_id, const char *workspace,
    const char *binding, int64_t now,
    struct db_build_proof_event *out, bool *created);

/* Append one closed transition. Roots not supplied inherit from the prior
 * event; the model recomputes and verifies the deterministic event root. */
struct zcl_result build_fabric_proof_transition(
    struct node_db *ndb, const char *action_id, const char *state,
    uint64_t peer_id, uint64_t request_id, const char *context_root,
    const char *receipt_root, int64_t deadline_at, int64_t elapsed_us,
    int64_t now,
    struct db_build_proof_event *out);

struct build_fabric_timing_metric {
    uint64_t measured_count;
    uint64_t missing_count;
    int64_t min_us;
    int64_t max_us;
    int64_t mean_us;
    int64_t p50_us;
    int64_t p95_us;
};

struct build_fabric_proof_timings {
    int64_t local_submit_us;
    int64_t peer_discovery_us;
    int64_t transfer_us;
    int64_t remote_queue_us;
    int64_t remote_execution_us;
    int64_t receipt_verification_us;
    int64_t total_background_proof_us;
    struct build_fabric_timing_metric metric_local_submit,
      metric_peer_discovery, metric_transfer,
      metric_remote_queue, metric_remote_execution,
      metric_receipt_verification, metric_total_background_proof;
    uint64_t total_events;
    uint64_t failure_events;
    uint64_t retry_events;
};

/* Derive named latency categories from the complete append-only event chain.
 * Legacy scalars preserve the first measurement, including zero. Aggregates
 * include every matching event (both REMOTE_GREEN and REMOTE_RED executions).
 * missing_count is one when the category has no event, otherwise zero; it is
 * not an estimate of unobserved worker attempts. Means truncate toward zero;
 * percentiles use nearest rank. retry_events counts PEER_DISCOVERED events
 * after the first; failure_events counts REMOTE_RED observations, not process
 * crashes. Chains over 64 events and sum overflow refuse without claiming a
 * complete report. No timing can alter proof acceptance or local feedback. */
struct zcl_result build_fabric_proof_timings(
    struct node_db *ndb, const char *action_id,
    struct build_fabric_proof_timings *out);

/* Durable non-author review request emitted when a candidate action reaches
 * READY_FOR_ACCEPTANCE. Uses only existing build_jobs / build_actions /
 * build_proof_events / CAS task & candidate authorities; never signs a review
 * verdict, never promotes a zcode_lane, and never creates accepted-work or
 * publication intents (human publication policy stays fully retained). */
struct build_fabric_review_request {
    char base_action_id[65];
    char review_action_id[65];
    char review_job_id[65];
    char review_event_root[65];
    char task_root_sha3[65];
    char candidate_root_sha3[65];
    char source_root_sha3[65];
    char proof_policy_root_sha3[65];
    char excluded_author_pubkey[65];
    uint64_t review_request_id;
    bool created;
    bool human_publication_retained;
};

/* Bridge one READY_FOR_ACCEPTANCE action into an idempotent non-author
 * VCS_BUILD_ACTION_KIND_REVIEW_V1 request via existing task/receipt authority.
 * If expected_base_source_root_sha3 is non-NULL, it must be canonical 64-hex
 * matching the task's base source_root (fail-closed stale-source guard).
 * Idempotent across duplicate delivery and node restart; clears *out on any
 * refusal. */
struct zcl_result build_fabric_review_request_from_ready(
    struct node_db *ndb, const char *action_id,
    const char *expected_base_source_root_sha3, int64_t now,
    struct build_fabric_review_request *out);

struct db_build_action;

/* Runtime claim-eligibility guard enforcing non-author exclusion on bridged
 * VCS_BUILD_ACTION_KIND_REVIEW_V1 actions. Fails closed if CAS candidate
 * metadata cannot be verified or if worker_signer_pubkey matches the
 * candidate's author_pubkey. */
struct zcl_result build_fabric_review_worker_eligible(
    struct node_db *ndb, const struct db_build_action *action,
    const char *worker_signer_pubkey);

#endif /* ZCL_SERVICES_BUILD_FABRIC_ASYNC_H */
