/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Requester-local build lifecycle, trust, and receipt verification. */

#include "services/build_fabric_service.h"
#include "services/build_fabric_async.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "crypto/random_secret.h"
#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "vcs/build_action.h"
#include "util/path_util.h"

#include <stdio.h>
#include <string.h>

enum { BUILD_FABRIC_ACTION_LIMIT = 256 };

/* node.db is one FULLMUTEX connection shared across worker lanes; hold the
 * recursive SQLite connection mutex across each BEGIN..COMMIT/ROLLBACK pair
 * (matching build_fabric_attach.c) so concurrent lanes cannot interleave
 * nested transactions on the same handle. */
static sqlite3_mutex *bf_tx_lock(struct node_db *ndb)
{
    if (!ndb || !ndb->db) return NULL;
    sqlite3_mutex *mu = sqlite3_db_mutex(ndb->db);
    if (mu) sqlite3_mutex_enter(mu);
    return mu;
}

static void bf_tx_unlock(sqlite3_mutex *mu)
{
    if (mu) sqlite3_mutex_leave(mu);
}

/* The 256-entry action array is about 516 KiB, larger than the usable portion
 * of a default macOS worker stack. Keep every scan buffer on the heap. */
static struct db_build_action *bf_actions_scratch(const char *label)
{
    return zcl_malloc(BUILD_FABRIC_ACTION_LIMIT *
                      sizeof(struct db_build_action), label);
}

static void bf_sha_text(struct sha3_256_ctx *sha, const char *text)
{
    uint64_t len = text ? strlen(text) : 0;
    unsigned char le[8];
    for (unsigned i = 0; i < sizeof(le); i++)
        le[i] = (unsigned char)((len >> (i * 8U)) & 0xffU);
    sha3_256_write(sha, le, sizeof(le));
    if (len) sha3_256_write(sha, (const unsigned char *)text, (size_t)len);
}

static void bf_sha_i64(struct sha3_256_ctx *sha, int64_t value)
{
    uint64_t raw = (uint64_t)value;
    unsigned char le[8];
    for (unsigned i = 0; i < sizeof(le); i++)
        le[i] = (unsigned char)((raw >> (i * 8U)) & 0xffU);
    sha3_256_write(sha, le, sizeof(le));
}

static void bf_sha_finish(struct sha3_256_ctx *sha,
                          char out_hex[BUILD_FABRIC_ID_HEX + 1])
{
    uint8_t digest[32];
    sha3_256_finalize(sha, digest);
    zcl_hex_encode(digest, sizeof(digest), out_hex);
}

struct zcl_result build_fabric_action_id(
    const struct db_build_job *job, const struct db_build_action *action,
    char out_hex[BUILD_FABRIC_ID_HEX + 1])
{
    if (!job || !action || !out_hex)
        return ZCL_ERR(-1, "action id requires a job, action, and output");
    struct vcs_build_action_v1 canonical = {0};
    if (!zcl_hex_decode_lower(job->source_sha256, canonical.source_sha256, 32) ||
        !zcl_hex_decode_lower(job->source_cas_sha3,
                              canonical.source_cas_sha3, 32) ||
        !zcl_hex_decode_lower(action->input_root_sha3,
                              canonical.input_root_sha3, 32) ||
        !zcl_hex_decode_lower(job->toolchain_sha3,
                              canonical.toolchain_capsule_sha3, 32) ||
        !zcl_hex_decode_lower(action->flags_sha3, canonical.flags_sha3, 32) ||
        !zcl_hex_decode_lower(action->environment_sha3,
                              canonical.environment_sha3, 32))
        return ZCL_ERR(-1, "build action digests must be lowercase 64-hex");
    (void)snprintf(canonical.target, sizeof(canonical.target), "%s",
                   action->target);
    (void)snprintf(canonical.profile, sizeof(canonical.profile), "%s",
                   job->profile);
    (void)snprintf(canonical.virtual_workdir,
                   sizeof(canonical.virtual_workdir), "%s",
                   action->virtual_workdir);
    (void)snprintf(canonical.declared_outputs,
                   sizeof(canonical.declared_outputs), "%s",
                   action->declared_outputs);
    (void)snprintf(canonical.resource_policy,
                   sizeof(canonical.resource_policy), "%s",
                   action->resource_policy);
    canonical.sequence = (uint64_t)action->sequence;
    uint8_t digest[32];
    if (action->sequence < 0 ||
        !vcs_build_action_v1_root_for_kind(
            action->kind, &canonical, digest))
        return ZCL_ERR(-1, "build action violates the fixed V1 execution policy");
    zcl_hex_encode(digest, sizeof(digest), out_hex);
    return ZCL_OK;
}

struct zcl_result build_fabric_job_id(
    const struct db_build_job *job, const char *action_id,
    char out_hex[BUILD_FABRIC_ID_HEX + 1])
{
    if (!job || !action_id || strlen(action_id) != BUILD_FABRIC_ID_HEX ||
        !out_hex)
        return ZCL_ERR(-1, "job id requires immutable job inputs and action id");
    static const char domain[] = "zcl.build_job.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const unsigned char *)domain, sizeof(domain));
    bf_sha_text(&sha, job->source_sha256);
    bf_sha_text(&sha, job->source_cas_sha3);
    bf_sha_text(&sha, job->toolchain_sha3);
    bf_sha_text(&sha, job->profile);
    bf_sha_text(&sha, action_id);
    bf_sha_finish(&sha, out_hex);
    return ZCL_OK;
}

struct zcl_result build_fabric_receipt_id(
    const struct db_build_receipt *receipt,
    char out_hex[BUILD_FABRIC_ID_HEX + 1])
{
    if (!receipt || !out_hex)
        return ZCL_ERR(-1, "receipt id requires a receipt and output buffer");
    static const char domain_v2[] = "zcl.build_receipt.v2";
    static const char domain_v3[] = "zcl.build_receipt.v3";
    const char *domain = receipt->observation_sha3[0] ? domain_v3 : domain_v2;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const unsigned char *)domain,
                   strlen(domain) + 1u);
    bf_sha_text(&sha, receipt->action_id);
    bf_sha_text(&sha, receipt->job_id);
    bf_sha_text(&sha, receipt->worker_id);
    bf_sha_text(&sha, receipt->lease_id);
    bf_sha_text(&sha, receipt->action_sha3);
    bf_sha_text(&sha, receipt->output_sha3);
    if (receipt->observation_sha3[0])
        bf_sha_text(&sha, receipt->observation_sha3);
    bf_sha_text(&sha, receipt->work_receipt_sha3);
    bf_sha_text(&sha, receipt->confinement);
    bf_sha_i64(&sha, receipt->exit_status);
    bf_sha_i64(&sha, receipt->created_at);
    bf_sha_finish(&sha, out_hex);
    return ZCL_OK;
}

static bool bf_job_same_plan(const struct db_build_job *a,
                             const struct db_build_job *b)
{
    return strcmp(a->source_sha256, b->source_sha256) == 0 &&
           strcmp(a->source_cas_sha3, b->source_cas_sha3) == 0 &&
           strcmp(a->toolchain_sha3, b->toolchain_sha3) == 0 &&
           strcmp(a->profile, b->profile) == 0;
}

static bool bf_action_same_plan(const struct db_build_action *a,
                                const struct db_build_action *b)
{
    /* context_root_sha3 is a request-scoped content.v2 carrier, not part of
     * the already-frozen build_action.v1 identity. The same immutable action
     * may be transported by a freshly repacked equivalent context. */
    return strcmp(a->job_id, b->job_id) == 0 &&
           a->sequence == b->sequence && strcmp(a->kind, b->kind) == 0 &&
           strcmp(a->input_root_sha3, b->input_root_sha3) == 0 &&
           strcmp(a->task_root_sha3, b->task_root_sha3) == 0 &&
           strcmp(a->candidate_root_sha3, b->candidate_root_sha3) == 0 &&
           strcmp(a->proof_policy_root_sha3,
                  b->proof_policy_root_sha3) == 0 &&
           strcmp(a->target, b->target) == 0 &&
           strcmp(a->flags_sha3, b->flags_sha3) == 0 &&
           strcmp(a->environment_sha3, b->environment_sha3) == 0 &&
           strcmp(a->virtual_workdir, b->virtual_workdir) == 0 &&
           strcmp(a->declared_outputs, b->declared_outputs) == 0 &&
           strcmp(a->resource_policy, b->resource_policy) == 0;
}

/* One comma-separated token spans [at, end). Trailing blanks are not part of
 * the name, so "gpu , cpu" matches both "gpu" and "cpu". */
static bool bf_capability_token_matches(const char *at, const char *end,
                                        const char *wanted, size_t wanted_len)
{
    const char *trim = end;
    while (trim > at && (trim[-1] == ' ' || trim[-1] == '\t')) trim--;
    return (size_t)(trim - at) == wanted_len &&
           memcmp(at, wanted, wanted_len) == 0;
}

static bool bf_capability_has(const char *capabilities, const char *wanted)
{
    if (!capabilities || !wanted || !wanted[0])
        return false;
    size_t wanted_len = strlen(wanted);
    const char *at = capabilities;
    while (*at) {
        while (*at == ',' || *at == ' ' || *at == '\t') at++;
        const char *end = at;
        while (*end && *end != ',') end++;
        if (bf_capability_token_matches(at, end, wanted, wanted_len))
            return true;
        at = *end ? end + 1 : end;
    }
    return false;
}

struct zcl_result build_fabric_worker_capability_check(
    const char *capabilities, const char *wanted)
{
    if (!bf_capability_has(capabilities, wanted))
        return ZCL_ERR(-1, "This worker cannot run the requested build. Choose a worker that supports this build type.");
    return ZCL_OK;
}

static bool bf_action_identity_current(const struct db_build_job *job,
                                       const struct db_build_action *action)
{
    char expected[BUILD_FABRIC_ID_HEX + 1];
    return build_fabric_action_id(job, action, expected).ok &&
           strcmp(expected, action->action_id) == 0;
}

/* Shared guards for the leased calls: ids are lowercase hex, the clock is
 * non-negative, and the db is open. Callers keep their own lease bounds. */
static bool bf_lease_ids_valid(struct node_db *ndb, const char *id,
                               const char *lease_id, int64_t now)
{
    return ndb && ndb->open && zcl_is_lower_hex(id, BUILD_FABRIC_ID_HEX) &&
           zcl_is_lower_hex(lease_id, BUILD_FABRIC_ID_HEX) && now >= 0;
}

static bool bf_lease_duration_valid(int64_t now, int64_t seconds)
{
    return seconds >= BUILD_FABRIC_LEASE_SECONDS_MIN &&
           seconds <= BUILD_FABRIC_LEASE_SECONDS_MAX &&
           now <= INT64_MAX - seconds;
}

/* A zero expiry means there is no live lease to act under. */
static bool bf_lease_expired(const struct db_build_action *action, int64_t now)
{
    return now < action->claimed_at || now >= action->lease_expires_at;
}

static bool bf_lease_held_state(const char *state)
{
    return strcmp(state, "CLAIMED") == 0 || strcmp(state, "RUNNING") == 0 ||
           strcmp(state, "VERIFYING") == 0;
}

static bool bf_load_action_job(struct node_db *ndb, const char *action_id,
                               struct db_build_action *action,
                               struct db_build_job *job)
{
    return db_build_action_find(ndb, action_id, action) &&
           db_build_job_find(ndb, action->job_id, job);
}

static bool bf_job_by_id(struct node_db *ndb, const char *job_id,
                         struct db_build_job *job)
{
    return ndb && ndb->open && job_id && db_build_job_find(ndb, job_id, job);
}

/* A worker may sign or claim only while approved, unrevoked, and unexpired;
 * an expiry of zero means it never expires. */
static bool bf_worker_active(const struct db_build_worker *worker, int64_t now)
{
    return worker->approved && !worker->revoked &&
           (worker->expires_at == 0 || now < worker->expires_at);
}

static bool bf_profile_ok(const char *profile)
{
    return profile && profile[0] &&
           strlen(profile) <= BUILD_FABRIC_PROFILE_MAX;
}

static bool bf_finish_outcome_valid(const char *outcome)
{
    return strcmp(outcome, "FAILED") == 0 ||
           strcmp(outcome, "LOCAL_FALLBACK") == 0 ||
           strcmp(outcome, "CANCELLED") == 0;
}

static struct zcl_result bf_plan_lifecycle(const struct db_build_job *job,
                                           const struct db_build_action *action)
{
    if (strcmp(job->state, "PLANNED") != 0 ||
        strcmp(action->state, "SNAPSHOTTED") != 0 ||
        strcmp(job->job_id, action->job_id) != 0)
        return ZCL_ERR(-1, "build plan lifecycle or ownership is invalid");
    return ZCL_OK;
}

static struct zcl_result bf_plan_fixed_policy(
    const struct db_build_action *action)
{
    uint8_t fixed_flags[32], fixed_environment[32];
    char fixed_flags_hex[65], fixed_environment_hex[65];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(
            action->kind, fixed_flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(
            action->kind, fixed_environment))
        return ZCL_ERR(-1, "build plan action kind is not executable");
    zcl_hex_encode(fixed_flags, 32, fixed_flags_hex);
    zcl_hex_encode(fixed_environment, 32, fixed_environment_hex);
    if (strcmp(action->flags_sha3, fixed_flags_hex) != 0 ||
        strcmp(action->environment_sha3, fixed_environment_hex) != 0)
        return ZCL_ERR(-1, "supervisor fixed flags or environment mismatch");
    return ZCL_OK;
}

static struct zcl_result bf_plan_identity(const struct db_build_job *job,
                                          const struct db_build_action *action)
{
    char expected_action[BUILD_FABRIC_ID_HEX + 1];
    char expected_job[BUILD_FABRIC_ID_HEX + 1];
    if (!build_fabric_action_id(job, action, expected_action).ok ||
        strcmp(expected_action, action->action_id) != 0 ||
        !build_fabric_job_id(job, action->action_id, expected_job).ok ||
        strcmp(expected_job, job->job_id) != 0)
        return ZCL_ERR(-1, "build plan ids do not match immutable inputs");
    return ZCL_OK;
}

static struct zcl_result bf_plan_persist(struct node_db *ndb,
                                         const struct db_build_job *job,
                                         const struct db_build_action *action,
                                         bool have_job, bool have_action)
{
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot begin build plan transaction");
    }
    bool ok = (have_job || db_build_job_save(ndb, job)) &&
              (have_action || db_build_action_save(ndb, action)) &&
              node_db_commit(ndb);
    if (!ok) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "plan save and rollback both failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot persist build plan atomically");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

struct zcl_result build_fabric_plan(struct node_db *ndb,
                                    const struct db_build_job *job,
                                    const struct db_build_action *action)
{
    if (!ndb || !ndb->open || !job || !action)
        return ZCL_ERR(-1, "build plan requires an open db, job, and action");
    struct zcl_result check = bf_plan_lifecycle(job, action);
    if (!check.ok) return check;
    check = bf_plan_fixed_policy(action);
    if (!check.ok) return check;
    check = bf_plan_identity(job, action);
    if (!check.ok) return check;
    struct db_build_job prior_job;
    bool have_job = db_build_job_find(ndb, job->job_id, &prior_job);
    if (have_job && !bf_job_same_plan(&prior_job, job))
        return ZCL_ERR(-1, "job id collides with a different immutable plan");
    struct db_build_action prior_action;
    bool have_action = db_build_action_find(ndb, action->action_id,
                                             &prior_action);
    if (have_action && !bf_action_same_plan(&prior_action, action))
        return ZCL_ERR(-1, "action id collides with different immutable inputs");
    /* An idempotent plan replay proves identity only.  In particular, it must
     * never rewind an already-queued or completed durable record. */
    if (have_job && have_action)
        return ZCL_OK;
    return bf_plan_persist(ndb, job, action, have_job, have_action);
}

struct zcl_result build_fabric_plan_reproduction(
    struct node_db *ndb, const char *primary_action_id,
    const char *reproduction_profile, int64_t now,
    char out_action_id[BUILD_FABRIC_ID_HEX + 1],
    char out_job_id[BUILD_FABRIC_ID_HEX + 1])
{
    if (out_action_id) out_action_id[0] = '\0';
    if (out_job_id) out_job_id[0] = '\0';
    if (!ndb || !ndb->open || !zcl_is_lower_hex(primary_action_id, BUILD_FABRIC_ID_HEX) ||
        !bf_profile_ok(reproduction_profile) || now <= 0 ||
        !out_action_id || !out_job_id)
        return ZCL_ERR(-1, "reproduction plan requires exact inputs");
    struct db_build_action action;
    struct db_build_job job;
    if (!bf_load_action_job(ndb, primary_action_id, &action, &job) ||
        !bf_action_identity_current(&job, &action))
        return ZCL_ERR(-1, "primary action is absent or noncanonical");
    if (strcmp(job.profile, reproduction_profile) == 0)
        return ZCL_ERR(-1, "reproduction profile must be distinct");

    (void)snprintf(job.profile, sizeof(job.profile), "%s",
                   reproduction_profile);
    job.job_id[0] = '\0';
    (void)snprintf(job.state, sizeof(job.state), "PLANNED");
    job.outcome[0] = '\0';
    job.cancel_requested = 0;
    job.created_at = job.updated_at = now;
    action.action_id[0] = '\0';
    action.job_id[0] = '\0';
    (void)snprintf(action.state, sizeof(action.state), "SNAPSHOTTED");
    action.outcome[0] = '\0';
    action.output_root_sha3[0] = '\0';
    action.worker_id[0] = '\0';
    action.lease_id[0] = '\0';
    action.last_error[0] = '\0';
    action.lease_expires_at = action.lease_heartbeat_at = 0;
    action.attempt_count = action.claimed_at = action.started_at = 0;
    action.finished_at = 0;
    action.created_at = action.updated_at = now;
    ZCL_CHECK(build_fabric_action_id(&job, &action, action.action_id));
    ZCL_CHECK(build_fabric_job_id(&job, action.action_id, job.job_id));
    (void)snprintf(action.job_id, sizeof(action.job_id), "%s", job.job_id);
    ZCL_CHECK(build_fabric_plan(ndb, &job, &action));
    (void)snprintf(out_action_id, BUILD_FABRIC_ID_HEX + 1u, "%s",
                   action.action_id);
    (void)snprintf(out_job_id, BUILD_FABRIC_ID_HEX + 1u, "%s", job.job_id);
    return ZCL_OK;
}

static bool bf_terminal(const char *state)
{
    return state && (strcmp(state, "ACCEPTED") == 0 ||
                     strcmp(state, "CACHE_HIT") == 0 ||
                     strcmp(state, "CANCELLED") == 0 ||
                     strcmp(state, "FAILED") == 0 ||
                     strcmp(state, "DISPUTED") == 0);
}

static struct zcl_result bf_submit_state(const struct db_build_job *job)
{
    if (strcmp(job->state, "PLANNED") != 0 &&
        strcmp(job->state, "SNAPSHOTTED") != 0)
        return ZCL_ERR(-1, "job state %s cannot transition to QUEUED", job->state);
    return ZCL_OK;
}

struct zcl_result build_fabric_submit(struct node_db *ndb,
                                      const char *job_id, int64_t now)
{
    struct db_build_job job;
    if (!bf_job_by_id(ndb, job_id, &job))
        return ZCL_ERR(-1, "build job not found");
    if (strcmp(job.state, "QUEUED") == 0)
        return ZCL_OK;
    struct zcl_result state = bf_submit_state(&job);
    if (!state.ok)
        return state;
    struct db_build_action *actions = bf_actions_scratch("build.submit.actions");
    if (!actions)
        return ZCL_ERR(-1, "cannot allocate build action scan buffer");
    int count = db_build_job_actions(ndb, job_id, actions,
                                     BUILD_FABRIC_ACTION_LIMIT);
    if (count <= 0) {
        free(actions);
        return ZCL_ERR(-1, "build job has no actions");
    }
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) { bf_tx_unlock(mu); free(actions); return ZCL_ERR(
        -1, "cannot begin build submit transaction"); }
    /* A concurrent submit may already have advanced to a live attempt. */
    bool ok = db_build_job_find(ndb, job_id, &job) && bf_submit_state(&job).ok;
    for (int i = 0; i < count && ok; i++) {
        if (bf_terminal(actions[i].state)) {
            ok = false;
            break;
        }
        (void)snprintf(actions[i].state, sizeof(actions[i].state), "QUEUED");
        actions[i].updated_at = now;
        ok = db_build_action_save(ndb, &actions[i]);
    }
    (void)snprintf(job.state, sizeof(job.state), "QUEUED");
    job.updated_at = now;
    ok = ok && db_build_job_save(ndb, &job) && node_db_commit(ndb);
    free(actions);
    if (!ok) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "submit and rollback both failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot queue build job atomically");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

/* A queued action is claimable when this worker holds its capability and its
 * job is still queued, uncancelled, and bound to the same immutable identity. */
static struct zcl_result bf_claim_eligible(
    struct node_db *ndb, const struct db_build_worker *worker,
    const struct db_build_action *queued, bool *eligible)
{
    *eligible = false;
    if (queued->attempt_count < 0 || queued->attempt_count == INT64_MAX ||
        !build_fabric_worker_capability_check(worker->capabilities,
                                               queued->kind).ok)
        return ZCL_OK;
    struct db_build_job job;
    if (!db_build_job_find(ndb, queued->job_id, &job))
        return ZCL_ERR(-1, "cannot load queued build job");
    if (job.cancel_requested || strcmp(job.state, "QUEUED") != 0 ||
        !bf_action_identity_current(&job, queued))
        return ZCL_OK;
    struct zcl_result review = build_fabric_review_worker_eligible(
        ndb, queued, worker->signer_pubkey);
    if (!review.ok) {
        /* The bridge shares code -1 across refusals and lookup errors.
         * Skip only known worker refusals. Unknown failures must surface. */
        if (strcmp(review.message, "candidate author cannot claim own review request") == 0 ||
            strcmp(review.message, "review claim guard: invalid worker signer pubkey") == 0)
            return ZCL_OK;
        return review;
    }
    *eligible = true;
    return ZCL_OK;
}

/* Re-read after the conditional action write holds the transaction's write
 * lock. Never overwrite a changed source with an earlier job snapshot. */
static bool bf_current_job(struct node_db *ndb,
                           const struct db_build_action *action,
                           struct db_build_job *job)
{
    return db_build_job_find(ndb, action->job_id, job) &&
           !job->cancel_requested && bf_plan_identity(job, action).ok;
}

/* Only a completed conditional update that matched no rows can be skipped.
 * A failed rollback also invalidates that otherwise harmless race. */
static struct zcl_result bf_persist_assignment(
    struct node_db *ndb, const struct db_build_action *next,
    const struct db_build_action *expired, bool *applied)
{
    *applied = false;
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot begin build assignment transaction");
    }
    bool miss = false;
    bool updated = expired
        ? db_build_action_requeue_expired(ndb, next, expired, next->updated_at, &miss)
        : db_build_action_claim_queued(ndb, next, &miss);
    struct db_build_job job;
    if (updated && bf_current_job(ndb, next, &job)) {
        (void)snprintf(job.state, sizeof(job.state), "%s", next->state);
        job.updated_at = next->updated_at;
        if (db_build_job_save(ndb, &job) && node_db_commit(ndb)) {
            bf_tx_unlock(mu);
            *applied = true;
            return ZCL_OK;
        }
    }
    if (!node_db_rollback(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot roll back build assignment transaction");
    }
    bf_tx_unlock(mu);
    if (miss) return ZCL_OK;
    return ZCL_ERR(-1, "cannot persist build assignment atomically");
}

static struct zcl_result bf_claim_from_queue(
    struct node_db *ndb, const struct db_build_worker *worker,
    const char *lease_id, int64_t now, int64_t lease_seconds,
    struct db_build_action *queued, struct db_build_action *out, bool *claimed)
{
    int count = db_build_actions_queued(ndb, queued,
                                        BUILD_FABRIC_ACTION_LIMIT);
    if (count < 0) {
        return ZCL_ERR(-1, "cannot scan queued build actions");
    }
    for (int i = 0; i < count; i++) {
        bool eligible;
        struct zcl_result check = bf_claim_eligible(ndb, worker,
                                                     &queued[i], &eligible);
        if (!check.ok) return check;
        if (!eligible) continue;
        struct db_build_action next = queued[i];
        (void)snprintf(next.state, sizeof(next.state), "CLAIMED");
        (void)snprintf(next.worker_id, sizeof(next.worker_id), "%s", worker->worker_id);
        /* A reconnect may repeat the original token. Receipts bind the
         * lease, so issue a fresh receiver token for every retry. */
        if (next.attempt_count == 0) {
            memcpy(next.lease_id, lease_id, sizeof(next.lease_id));
        } else {
            uint8_t token[32];
            if (!zcl_random_secret_bytes(token, sizeof(token), "zbuild_lease")) {
                return ZCL_ERR(-1, "cannot issue replacement build lease");
            }
            zcl_hex_encode(token, sizeof(token), next.lease_id);
        }
        next.lease_expires_at = now + lease_seconds;
        next.lease_heartbeat_at = now;
        next.attempt_count++;
        next.claimed_at = now;
        next.started_at = 0;
        next.finished_at = 0;
        next.updated_at = now;
        struct zcl_result result = bf_persist_assignment(ndb, &next, NULL, claimed);
        if (!result.ok) return result;
        if (!*claimed) continue;
        *out = next;
        return ZCL_OK;
    }
    return ZCL_OK;
}

struct zcl_result build_fabric_claim(
    struct node_db *ndb, const char *worker_id, const char *lease_id,
    int64_t now, int64_t lease_seconds, struct db_build_action *out,
    bool *claimed)
{
    if (claimed) *claimed = false;
    if (!bf_lease_ids_valid(ndb, worker_id, lease_id, now) ||
        !bf_lease_duration_valid(now, lease_seconds) || !out || !claimed)
        return ZCL_ERR(-1, "claim requires valid worker, lease, time, and bounds");
    struct db_build_worker worker;
    if (!db_build_worker_find(ndb, worker_id, &worker) ||
        !bf_worker_active(&worker, now))
        return ZCL_ERR(-1, "worker is unapproved, expired, or revoked");
    struct db_build_action *queued = bf_actions_scratch("build.claim.queued");
    if (!queued)
        return ZCL_ERR(-1, "cannot allocate build action scan buffer");
    struct zcl_result result = bf_claim_from_queue(ndb, &worker, lease_id,
        now, lease_seconds, queued, out, claimed);
    free(queued);
    return result;
}

/* Every leased transition re-checks the same ownership facts before it writes:
 * the expected state and lease, a live job, an unexpired lease, and identity. */
static struct zcl_result bf_leased_guard(const struct db_build_action *action,
                                         const struct db_build_job *job,
                                         const char *lease_id,
                                         const char *expected_state,
                                         int64_t now)
{
    if (strcmp(action->state, expected_state) != 0 ||
        strcmp(action->lease_id, lease_id) != 0)
        return ZCL_ERR(-1, "lease or expected action state is stale");
    if (job->cancel_requested || strcmp(job->state, "CANCELLED") == 0)
        return ZCL_ERR(-1, "build job is cancelled");
    if (bf_lease_expired(action, now))
        return ZCL_ERR(-1, "build action lease has expired");
    if (!bf_action_identity_current(job, action))
        return ZCL_ERR(-1, "build action immutable identity is stale");
    return ZCL_OK;
}

static struct zcl_result bf_leased_transition(
    struct node_db *ndb, const char *action_id, const char *lease_id,
    const char *expected_state, const char *next_state, int64_t now)
{
    if (!bf_lease_ids_valid(ndb, action_id, lease_id, now))
        return ZCL_ERR(-1, "leased transition requires valid ids and time");
    struct db_build_action action;
    struct db_build_job job;
    if (!bf_load_action_job(ndb, action_id, &action, &job))
        return ZCL_ERR(-1, "leased action or job not found");
    struct zcl_result guard = bf_leased_guard(&action, &job, lease_id,
                                              expected_state, now);
    if (!guard.ok) return guard;
    struct db_build_action next = action;
    (void)snprintf(next.state, sizeof(next.state), "%s", next_state);
    if (strcmp(next_state, "RUNNING") == 0 && next.started_at == 0)
        next.started_at = now;
    next.lease_heartbeat_at = now;
    next.updated_at = now;
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot begin leased transition");
    }
    bool ok = db_build_action_save_leased(ndb, &next, &action) &&
              bf_current_job(ndb, &next, &job);
    if (ok) {
        (void)snprintf(job.state, sizeof(job.state), "%s", next_state);
        job.updated_at = now;
        ok = db_build_job_save(ndb, &job) && node_db_commit(ndb);
    }
    if (!ok) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "leased transition rollback failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "leased transition lost ownership");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

struct zcl_result build_fabric_start(
    struct node_db *ndb, const char *action_id, const char *lease_id,
    int64_t now)
{
    return bf_leased_transition(ndb, action_id, lease_id, "CLAIMED",
                                "RUNNING", now);
}

struct zcl_result build_fabric_begin_verify(
    struct node_db *ndb, const char *action_id, const char *lease_id,
    int64_t now)
{
    return bf_leased_transition(ndb, action_id, lease_id, "RUNNING",
                                "VERIFYING", now);
}

struct zcl_result build_fabric_heartbeat(
    struct node_db *ndb, const char *action_id, const char *lease_id,
    int64_t now, int64_t lease_seconds)
{
    if (!bf_lease_ids_valid(ndb, action_id, lease_id, now) ||
        !bf_lease_duration_valid(now, lease_seconds))
        return ZCL_ERR(-1, "heartbeat requires valid ids, time, and bounds");
    struct db_build_action action;
    struct db_build_job job;
    if (!bf_load_action_job(ndb, action_id, &action, &job))
        return ZCL_ERR(-1, "heartbeat action or job not found");
    if (!bf_lease_held_state(action.state) ||
        strcmp(action.lease_id, lease_id) != 0 || job.cancel_requested ||
        bf_lease_expired(&action, now) ||
        !bf_action_identity_current(&job, &action))
        return ZCL_ERR(-1, "heartbeat lease, authority, or identity is stale");
    const struct db_build_action expected = action;
    action.lease_heartbeat_at = now;
    action.lease_expires_at = now + lease_seconds;
    action.updated_at = now;
    if (!db_build_action_renew_lease(ndb, &action, &expected))
        return ZCL_ERR(-1, "heartbeat lost lease ownership");
    return ZCL_OK;
}

struct zcl_result build_fabric_recover_expired(
    struct node_db *ndb, int64_t now, size_t *requeued)
{
    if (requeued) *requeued = 0;
    if (!ndb || !ndb->open || now < 0 || !requeued)
        return ZCL_ERR(-1, "lease recovery requires an open db and time");
    struct db_build_action *expired = bf_actions_scratch("build.recover.expired");
    if (!expired) {
        if (requeued) *requeued = 0;
        return ZCL_ERR(-1, "cannot allocate build action scan buffer");
    }
    int count = db_build_actions_expired(ndb, now, expired,
                                         BUILD_FABRIC_ACTION_LIMIT);
    if (count < 0) {
        free(expired);
        return ZCL_ERR(-1, "cannot scan expired build actions");
    }
    for (int i = 0; i < count; i++) {
        struct db_build_action next = expired[i];
        (void)snprintf(next.state, sizeof(next.state), "QUEUED");
        next.outcome[0] = '\0';
        next.worker_id[0] = '\0';
        next.lease_id[0] = '\0';
        next.lease_expires_at = 0;
        next.lease_heartbeat_at = 0;
        (void)snprintf(next.last_error, sizeof(next.last_error),
                       "lease-expired-requeued");
        next.updated_at = now;
        bool applied;
        struct zcl_result result = bf_persist_assignment(ndb, &next, &expired[i],
                                                          &applied);
        if (!result.ok) {
            free(expired);
            return result;
        }
        if (applied) (*requeued)++;
    }
    free(expired);
    return ZCL_OK;
}

struct zcl_result build_fabric_finish_leased(
    struct node_db *ndb, const char *action_id, const char *lease_id,
    const char *outcome, const char *detail, int64_t now)
{
    if (!bf_lease_ids_valid(ndb, action_id, lease_id, now) || !outcome ||
        !detail || !bf_finish_outcome_valid(outcome))
        return ZCL_ERR(-1, "leased finish requires a named terminal outcome");
    struct db_build_action action;
    struct db_build_job job;
    if (!bf_load_action_job(ndb, action_id, &action, &job))
        return ZCL_ERR(-1, "leased finish action or job not found");
    if (!bf_lease_held_state(action.state) ||
        !bf_leased_guard(&action, &job, lease_id, action.state, now).ok)
        return ZCL_ERR(-1, "leased finish owner or state is stale");
    const struct db_build_action expected = action;
    (void)snprintf(action.state, sizeof(action.state), "%s", outcome);
    (void)snprintf(action.outcome, sizeof(action.outcome), "%s", outcome);
    (void)snprintf(action.last_error, sizeof(action.last_error), "%s", detail);
    action.finished_at = now;
    action.updated_at = now;
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot begin leased terminal transition");
    }
    bool ok = db_build_action_save_leased(ndb, &action, &expected) &&
              bf_current_job(ndb, &action, &job);
    if (ok) {
        (void)snprintf(job.state, sizeof(job.state), "%s", outcome);
        (void)snprintf(job.outcome, sizeof(job.outcome), "%s", outcome);
        if (strcmp(outcome, "CANCELLED") == 0) job.cancel_requested = 1;
        job.updated_at = now;
        ok = db_build_job_save(ndb, &job) && node_db_commit(ndb);
    }
    if (!ok) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "leased finish rollback failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "leased terminal transition lost ownership");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

struct zcl_result build_fabric_cancel(struct node_db *ndb,
                                      const char *job_id, int64_t now)
{
    struct db_build_job job;
    if (!bf_job_by_id(ndb, job_id, &job))
        return ZCL_ERR(-1, "build job not found");
    if (strcmp(job.state, "CANCELLED") == 0)
        return ZCL_OK;
    if (strcmp(job.state, "ACCEPTED") == 0 || strcmp(job.state, "CACHE_HIT") == 0)
        return ZCL_ERR(-1, "completed build job cannot be cancelled");
    struct db_build_action *actions = bf_actions_scratch("build.cancel.actions");
    if (!actions)
        return ZCL_ERR(-1, "cannot allocate build action scan buffer");
    int count = db_build_job_actions(ndb, job_id, actions,
                                     BUILD_FABRIC_ACTION_LIMIT);
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) { bf_tx_unlock(mu); free(actions); return ZCL_ERR(
        -1, "cannot begin cancellation transaction"); }
    bool ok = true;
    for (int i = 0; i < count && ok; i++) {
        if (!bf_terminal(actions[i].state)) {
            (void)snprintf(actions[i].state, sizeof(actions[i].state),
                           "CANCELLED");
            (void)snprintf(actions[i].outcome, sizeof(actions[i].outcome),
                           "CANCELLED");
            actions[i].updated_at = now;
            ok = db_build_action_save(ndb, &actions[i]);
        }
    }
    (void)snprintf(job.state, sizeof(job.state), "CANCELLED");
    (void)snprintf(job.outcome, sizeof(job.outcome), "CANCELLED");
    job.cancel_requested = 1;
    job.updated_at = now;
    ok = ok && db_build_job_save(ndb, &job) && node_db_commit(ndb);
    free(actions);
    if (!ok) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "cancel and rollback both failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot cancel build job atomically");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

struct zcl_result build_fabric_worker_approve(
    struct node_db *ndb, const struct db_build_worker *worker, int64_t now)
{
    if (!ndb || !ndb->open || !worker)
        return ZCL_ERR(-1, "worker approval requires an open db and worker");
    struct db_build_worker next = *worker;
    next.approved = 1;
    next.revoked = 0;
    if (next.approved_at == 0) next.approved_at = now;
    if (!db_build_worker_save(ndb, &next))
        return ZCL_ERR(-1, "worker approval could not be persisted");
    return ZCL_OK;
}

struct zcl_result build_fabric_worker_enroll_local(
    struct node_db *ndb, const struct db_build_worker *worker, int64_t now)
{
    if (!ndb || !ndb->open || !worker || !worker->worker_id[0])
        return ZCL_ERR(-1, "local enrollment requires an open db and worker");
    struct db_build_worker existing;
    int found = db_build_worker_find_checked(ndb, worker->worker_id,
                                             &existing);
    if (found < 0)
        return ZCL_ERR(-1, "local enrollment cannot read worker trust state");
    if (found > 0)
        return ZCL_OK;
    struct db_build_worker next = *worker;
    next.approved = 1;
    next.revoked = 0;
    if (next.approved_at == 0) next.approved_at = now;
    bool already_exists = false;
    if (!db_build_worker_insert_if_absent(ndb, &next, &already_exists) &&
        !already_exists)
        return ZCL_ERR(-1, "local worker enrollment could not be persisted");
    return ZCL_OK;
}

struct zcl_result build_fabric_worker_revoke(
    struct node_db *ndb, const char *worker_id, int64_t now)
{
    (void)now;
    struct db_build_worker worker;
    if (!ndb || !ndb->open || !worker_id ||
        !db_build_worker_find(ndb, worker_id, &worker))
        return ZCL_ERR(-1, "build worker not found");
    if (worker.revoked)
        return ZCL_OK;
    worker.revoked = 1;
    if (!db_build_worker_save(ndb, &worker))
        return ZCL_ERR(-1, "worker revocation could not be persisted");
    return ZCL_OK;
}

/* The receipt must name this action, job, worker, and lease exactly; any
 * differing field means the receipt is bound to something else. */
static bool bf_receipt_mismatch(const struct db_build_receipt *receipt,
                                const struct db_build_action *action)
{
    return strcmp(action->job_id, receipt->job_id) != 0 ||
           strcmp(receipt->action_sha3, action->action_id) != 0 ||
           strcmp(receipt->worker_id, action->worker_id) != 0 ||
           strcmp(receipt->lease_id, action->lease_id) != 0;
}

/* A settled action that already holds this receipt is a replay, not an error. */
static bool bf_receipt_replayed(struct node_db *ndb,
                                const struct db_build_action *action,
                                const struct db_build_receipt *receipt)
{
    struct db_build_receipt prior;
    char digest[65];
    return strcmp(action->state, receipt->exit_status ? "FAILED" : "ACCEPTED") == 0 &&
           strcmp(action->output_root_sha3, receipt->output_sha3) == 0 &&
           db_build_receipt_find(ndb, receipt->receipt_id, &prior) &&
           strcmp(prior.trust_state, "LOCAL_ACCEPTED") == 0 &&
           strcmp(prior.signature, receipt->signature) == 0 &&
           build_fabric_receipt_id(&prior, digest).ok &&
           strcmp(digest, receipt->receipt_id) == 0;
}

static struct zcl_result bf_receipt_authentic(
    const struct db_build_receipt *receipt, const struct db_build_worker *worker)
{
    char expected_id[65];
    if (!build_fabric_receipt_id(receipt, expected_id).ok ||
        strcmp(expected_id, receipt->receipt_id) != 0)
        return ZCL_ERR(-1, "receipt id does not match its canonical preimage");
    uint8_t id[32], sig[64], pubkey[32];
    if (!zcl_hex_decode_lower(receipt->receipt_id, id, sizeof(id)) ||
        !zcl_hex_decode_lower(receipt->signature, sig, sizeof(sig)) ||
        !zcl_hex_decode_lower(worker->signer_pubkey, pubkey, sizeof(pubkey)) ||
        !ed25519_verify(sig, id, sizeof(id), pubkey))
        return ZCL_ERR(-1, "receipt Ed25519 signature is invalid");
    return ZCL_OK;
}

static void bf_receipt_settle(struct db_build_action *action,
                              const struct db_build_receipt *receipt,
                              int64_t now)
{
    const bool passed = receipt->exit_status == 0;
    const char *verdict = passed ? "ACCEPTED" : "FAILED";
    (void)snprintf(action->state, sizeof(action->state), "%s", verdict);
    (void)snprintf(action->outcome, sizeof(action->outcome), "%s", verdict);
    if (!passed)
        (void)snprintf(action->last_error, sizeof(action->last_error),
                       "fixed-action-reported-failure");
    (void)snprintf(action->output_root_sha3, sizeof(action->output_root_sha3),
                   "%s", receipt->output_sha3);
    (void)snprintf(action->worker_id, sizeof(action->worker_id), "%s",
                   receipt->worker_id);
    action->finished_at = now;
    action->updated_at = now;
}

static bool bf_actions_all_accepted(const struct db_build_action *actions,
                                    int count)
{
    for (int i = 0; i < count; i++)
        if (strcmp(actions[i].state, "ACCEPTED") != 0 &&
            strcmp(actions[i].state, "CACHE_HIT") != 0)
            return false;
    return true;
}

static bool bf_receipt_finish_job(struct node_db *ndb,
                                  struct db_build_job *job,
                                  const char *outcome, int64_t now)
{
    (void)snprintf(job->state, sizeof(job->state), "%s", outcome);
    (void)snprintf(job->outcome, sizeof(job->outcome), "%s", outcome);
    job->updated_at = now;
    return db_build_job_save(ndb, job);
}

static bool bf_receipt_apply(struct node_db *ndb,
                             const struct db_build_receipt *receipt,
                             struct db_build_action *action,
                             const struct db_build_action *expected,
                             int64_t now)
{
    const bool passed = receipt->exit_status == 0;
    struct db_build_job job;
    bool ok = db_build_receipt_save(ndb, receipt) &&
              db_build_action_save_leased(ndb, action, expected) &&
              bf_current_job(ndb, action, &job);
    struct db_build_action *actions = bf_actions_scratch("build.receipt.actions");
    int count = actions && ok ? db_build_job_actions(
        ndb, receipt->job_id, actions, BUILD_FABRIC_ACTION_LIMIT) : 0;
    ok = ok && count > 0;
    bool all_accepted = passed && ok && bf_actions_all_accepted(actions, count);
    if (ok && all_accepted)
        ok = bf_receipt_finish_job(ndb, &job, "ACCEPTED", now);
    else if (ok && !passed)
        ok = bf_receipt_finish_job(ndb, &job, "FAILED", now);
    ok = ok && node_db_commit(ndb);
    free(actions);
    return ok;
}

static struct zcl_result bf_receipt_commit(struct node_db *ndb,
                                           const struct db_build_receipt *receipt,
                                           struct db_build_action *action,
                                           const struct db_build_action *expected,
                                           int64_t now)
{
    sqlite3_mutex *mu = bf_tx_lock(ndb);
    if (!node_db_begin(ndb)) {
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "cannot begin receipt acceptance transaction");
    }
    if (!bf_receipt_apply(ndb, receipt, action, expected, now)) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("build_fabric", "receipt accept and rollback both failed");
        bf_tx_unlock(mu);
        return ZCL_ERR(-1, "verified receipt could not be accepted atomically");
    }
    bf_tx_unlock(mu);
    return ZCL_OK;
}

struct zcl_result build_fabric_receipt_accept(
    struct node_db *ndb, const struct db_build_receipt *receipt, int64_t now)
{
    if (!ndb || !ndb->open || !receipt)
        return ZCL_ERR(-1, "receipt acceptance requires an open db and receipt");
    if (strcmp(receipt->trust_state, "LOCAL_ACCEPTED") != 0)
        return ZCL_ERR(-1, "only a local accepted receipt may advance an action");
    struct db_build_worker worker;
    if (!db_build_worker_find(ndb, receipt->worker_id, &worker) ||
        !bf_worker_active(&worker, now))
        return ZCL_ERR(-1, "receipt signer is unapproved, expired, or revoked");
    struct db_build_action action;
    if (!db_build_action_find(ndb, receipt->action_id, &action) ||
        bf_receipt_mismatch(receipt, &action))
        return ZCL_ERR(-1, "receipt is not bound to the named action and job");
    ZCL_CHECK(bf_receipt_authentic(receipt, &worker));
    if (bf_receipt_replayed(ndb, &action, receipt))
        return ZCL_OK;
    if (strcmp(action.state, "VERIFYING") != 0)
        return ZCL_ERR(-1, "action state %s cannot accept a receipt",
                       action.state);
    if (bf_lease_expired(&action, now))
        return ZCL_ERR(-1, "receipt action lease is expired");
    const struct db_build_action expected = action;
    bf_receipt_settle(&action, receipt, now);
    return bf_receipt_commit(ndb, receipt, &action, &expected, now);
}
