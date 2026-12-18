/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "controllers/agent_security_posture.h"

#include "config/runtime.h"
#include "controllers/sovereignty_controller.h"
#include "jobs/utxo_apply_anchors.h"
#include "jobs/utxo_apply_nullifiers.h"
#include "json/json.h"
#include "models/database.h"
#include "platform/time_compat.h"
#include "services/bg_validation_authority.h"
#include "services/bg_validation_service.h"
#include "services/chain_evidence_authority_service.h"
#include "storage/anchor_kv.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"
#include "util/blocker.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>

#ifdef ZCL_TESTING
static _Atomic int g_test_review_required = -1;
#endif

static void posture_str(char *dst, size_t dst_sz, const char *src)
{
    if (!dst || dst_sz == 0)
        return;
    snprintf(dst, dst_sz, "%s", src ? src : "");
}

/* ── Last-live posture snapshot (see agent_security_posture.h) ──────────
 *
 * Every live collection republishes this cache. When the shared node.db
 * connection is busy with a long maintenance op, collect() serves this cache
 * instead of issuing reads that would serialize behind the op. The critical
 * section is a bare struct copy (microseconds); it is guarded by a plain mutex,
 * NOT the DB, so a reader can never block on maintenance — the whole point. */
static pthread_mutex_t g_posture_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static struct agent_security_posture g_posture_cache;
static int64_t g_posture_cache_ms;
static bool g_posture_cache_valid;

static void posture_cache_store(const struct agent_security_posture *p)
{
    if (!p)
        return;
    pthread_mutex_lock(&g_posture_cache_lock);
    g_posture_cache = *p;
    g_posture_cache.served_from_cache = false;
    g_posture_cache.cache_age_ms = 0;
    g_posture_cache_ms = platform_time_monotonic_ms();
    g_posture_cache_valid = true;
    pthread_mutex_unlock(&g_posture_cache_lock);
}

static bool posture_cache_load(struct agent_security_posture *out)
{
    bool ok;
    if (!out)
        return false;
    pthread_mutex_lock(&g_posture_cache_lock);
    ok = g_posture_cache_valid;
    if (ok) {
        *out = g_posture_cache;
        int64_t now = platform_time_monotonic_ms();
        out->served_from_cache = true;
        out->cache_age_ms = now > g_posture_cache_ms
            ? now - g_posture_cache_ms : 0;
    }
    pthread_mutex_unlock(&g_posture_cache_lock);
    return ok;
}

/* ── Ordinary write-contention guard (not a NAMED long op) ──────────────
 *
 * node_db_long_op_active() only covers NAMED long ops. A writer retrying
 * SQLITE_BUSY holds SQLite's per-connection mutex (SQLITE_OPEN_FULLMUTEX)
 * for up to ZCL_NODE_DB_BUSY_TIMEOUT_MS (10s), and every other call on that
 * connection queues behind it.
 *
 * try-locking sqlite3_db_mutex() first gives a non-blocking guarantee at the
 * connection level: acquired -> our reads run at native speed; not acquired
 * -> bail to the last-known-good snapshot instead of queuing. The
 * sqlite3_mutex_try/enter/leave calls are no-ops on a NULL db/mutex. */
static bool posture_ndb_try_lock(struct node_db *ndb)
{
    if (!ndb || !ndb->db)
        return false;
    return sqlite3_mutex_try(sqlite3_db_mutex(ndb->db)) == SQLITE_OK;
}

static void posture_ndb_unlock(struct node_db *ndb)
{
    if (ndb && ndb->db)
        sqlite3_mutex_leave(sqlite3_db_mutex(ndb->db));
}

/* Shared filler for both busy paths below (named long op / ordinary write
 * contention): name the state truthfully, invent no review gate, and never
 * claim node_db_available. Distinct `status`/`next_action` per path so an
 * operator can tell "a known maintenance op is running" apart from
 * "the connection is just contended right now". */
static void posture_fill_busy_partial(struct agent_security_posture *out,
                                      const char *status,
                                      const char *next_action)
{
    out->node_db_available = false;
    out->served_from_cache = true;
    out->cache_age_ms = -1;
    posture_str(out->status, sizeof(out->status), status);
    posture_str(out->next_action, sizeof(out->next_action), next_action);
    posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                "unknown_db_busy");
    posture_str(out->full_history_validation_state,
                sizeof(out->full_history_validation_state),
                "unknown_db_busy");
}

static void posture_fill_snapshot_validation(
    struct agent_security_posture *out,
    const struct chain_evidence_controller_view *view)
{
    out->snapshot_evidence_present =
        view->snapshot_evidence_loaded &&
        (view->snapshot_anchor_height >= 0 ||
         view->snapshot_evidence.source_class == CEC_SOURCE_CLASS_SNAPSHOT ||
         view->snapshot_evidence.full_validation_complete);
    out->snapshot_full_validation_complete =
        view->state == CEC_FULLY_VALIDATED &&
        view->snapshot_evidence_loaded &&
        view->full_validation_origin ==
            CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT &&
        view->snapshot_evidence.full_validation_complete;
}

static void posture_fill_bootstrap_labels(
    struct agent_security_posture *out,
    const struct chain_evidence_controller_view *view)
{
    if (out->full_history_validation_complete &&
        view->full_validation_origin ==
            CEC_FULL_VALIDATION_GENESIS_HISTORY) {
        posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                    "genesis_full_history_validated");
        posture_str(out->full_history_validation_state,
                    sizeof(out->full_history_validation_state), "complete");
    } else if (out->snapshot_full_validation_complete) {
        posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                    "assisted_snapshot_promoted_by_full_history_validation");
        posture_str(out->full_history_validation_state,
                    sizeof(out->full_history_validation_state), "complete");
    } else if (out->snapshot_evidence_present) {
        posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                    "assisted_snapshot_chain_location_verified");
        posture_str(out->full_history_validation_state,
                    sizeof(out->full_history_validation_state),
                    "snapshot_seed_not_from_genesis_verified");
    } else {
        posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                    "no_snapshot_evidence_recorded");
        posture_str(out->full_history_validation_state,
                    sizeof(out->full_history_validation_state),
                    "unknown_no_snapshot_evidence");
    }
}

static void posture_collect_bootstrap(struct agent_security_posture *out,
                                      struct node_db *ndb)
{
    struct chain_evidence_controller cec;
    struct chain_evidence_controller_view view;

    if (!out)
        return;
    if (!ndb)
        ndb = app_runtime_node_db();
    out->node_db_available = ndb != NULL;
    if (!ndb) {
        posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                    "unknown_no_node_db");
        posture_str(out->full_history_validation_state,
                    sizeof(out->full_history_validation_state),
                    "unknown_no_node_db");
        return;
    }

    /* This function holds sqlite3_db_mutex across the bounded bootstrap
     * snapshot. A mutating CEC initializer can submit a DB-service write and
     * wait for the worker that is itself waiting on this mutex. Observation
     * must therefore use the explicitly read-only binding. */
    chain_evidence_controller_init_readonly(&cec, ndb, csr_instance());
    chain_evidence_controller_snapshot(&cec, &view);
    out->snapshot_anchor_height = view.snapshot_anchor_height;
    out->background_validation_height = view.background_validation_height;
    posture_fill_snapshot_validation(out, &view);
    posture_str(out->full_history_validation_origin,
                sizeof(out->full_history_validation_origin),
                chain_evidence_full_validation_origin_name(
                    view.full_validation_origin));
    out->full_history_validation_complete =
        view.state == CEC_FULLY_VALIDATED &&
        (view.full_validation_origin ==
             CEC_FULL_VALIDATION_GENESIS_HISTORY ||
         (view.full_validation_origin ==
              CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT &&
          out->snapshot_full_validation_complete));
    out->snapshot_utxo_sha3_verified =
        view.snapshot_evidence.utxo_sha3_verified;
    out->snapshot_flyclient_verified =
        view.snapshot_evidence.mmb_flyclient_proof_verified;
    out->snapshot_chunk_hash_coverage_verified =
        view.snapshot_evidence.chunk_hash_coverage_verified;
    out->trusted_state_present =
        out->snapshot_evidence_present &&
        !out->snapshot_full_validation_complete;
    posture_fill_bootstrap_labels(out, &view);
}

static void posture_collect_anchors(struct agent_security_posture *out,
                                    sqlite3 *db)
{
    bool sprout_found = false;
    bool sapling_found = false;

    if (!out)
        return;
    if (!db) {
        posture_str(out->anchor_history_state,
                    sizeof(out->anchor_history_state),
                    "unknown_no_progress_store");
        return;
    }
    bool read_ok = anchor_kv_activation_cursor(
        db, ANCHOR_POOL_SPROUT,
        &out->sprout_anchor_activation_cursor, &sprout_found) &&
        anchor_kv_activation_cursor(
            db, ANCHOR_POOL_SAPLING,
            &out->sapling_anchor_activation_cursor, &sapling_found);
    if (!read_ok) {
        posture_str(out->anchor_history_state,
                    sizeof(out->anchor_history_state),
                    "unknown_activation_read_failed");
        return;
    }

    out->anchor_cursor_known = sprout_found && sapling_found;
    out->anchor_backfill_gap =
        !out->anchor_cursor_known ||
        out->sprout_anchor_activation_cursor > 0 ||
        out->sapling_anchor_activation_cursor > 0 ||
        blocker_exists(UTXO_APPLY_ANCHOR_GAP_BLOCKER_ID);
    out->anchor_history_complete =
        out->anchor_cursor_known && !out->anchor_backfill_gap;
    posture_str(out->anchor_history_state,
                sizeof(out->anchor_history_state),
                !out->anchor_cursor_known
                    ? "unknown_missing_activation_provenance"
                    : out->anchor_backfill_gap
                        ? "gap_below_activation_cursor"
                        : "complete_from_genesis_or_backfilled");
}

static void posture_collect_nullifiers(struct agent_security_posture *out,
                                       sqlite3 *db)
{
    bool found = false;
    int64_t cursor = -1;

    if (!out)
        return;
    out->progress_store_available = db != NULL;
    if (!out->progress_store_available) {
        posture_str(out->nullifier_history_state,
                    sizeof(out->nullifier_history_state),
                    "unknown_no_progress_store");
        return;
    }
    bool read_ok = nullifier_kv_activation_cursor(db, &cursor, &found);
    if (!read_ok) {
        posture_str(out->nullifier_history_state,
                    sizeof(out->nullifier_history_state),
                    "unknown_activation_read_failed");
        return;
    }
    out->nullifier_cursor_known = found;
    out->nullifier_activation_cursor = found ? cursor : -1;
    out->nullifier_backfill_gap = !found || cursor > 0 ||
        blocker_exists(UTXO_APPLY_NF_GAP_BLOCKER_ID);
    out->nullifier_history_complete = !out->nullifier_backfill_gap;
    posture_str(out->nullifier_history_state,
                sizeof(out->nullifier_history_state),
                !out->nullifier_cursor_known
                    ? "unknown_missing_activation_provenance"
                    : out->nullifier_backfill_gap
                        ? "gap_below_activation_cursor"
                        : "complete_from_genesis_or_backfilled");
}

static void posture_fill_review_required(struct agent_security_posture *out)
{
    out->review_required =
        !out->node_db_available ||
        !out->progress_store_available ||
        out->trusted_state_present ||
        !out->full_history_validation_complete ||
        !out->anchor_cursor_known ||
        out->anchor_backfill_gap ||
        !out->anchor_history_complete ||
        !out->nullifier_cursor_known ||
        out->nullifier_backfill_gap ||
        !out->nullifier_history_complete;
}

/* A checkpoint install is the one bootstrap-trust shape that is ready for
 * local use: every other review input must already be clean, and full-history
 * validation must still be the only open item (never claimed here). */
static void posture_fill_checkpoint(struct agent_security_posture *out)
{
    bool histories_clean =
        out->node_db_available && out->progress_store_available &&
        out->anchor_cursor_known && !out->anchor_backfill_gap &&
        out->anchor_history_complete && out->nullifier_cursor_known &&
        !out->nullifier_backfill_gap && out->nullifier_history_complete;
    out->checkpoint_verified = out->checkpoint_verified && histories_clean &&
                               !out->full_history_validation_complete;
    if (!out->checkpoint_verified) {
        out->checkpoint_height = -1;
        return;
    }
    posture_str(out->bootstrap_model, sizeof(out->bootstrap_model),
                "compiled_checkpoint_install_verified");
    posture_str(out->full_history_validation_state,
                sizeof(out->full_history_validation_state),
                "checkpoint_seed_background_check_pending");
}

static void posture_fill_review_status(struct agent_security_posture *out)
{
    if (out->anchor_backfill_gap) {
        posture_str(out->status, sizeof(out->status),
                    "review_required_anchor_backfill_gap");
        posture_str(out->next_action, sizeof(out->next_action),
                    "run_shielded_history_backfill_or_from_genesis_refold");
    } else if (out->nullifier_backfill_gap) {
        posture_str(out->status, sizeof(out->status),
                    "review_required_nullifier_backfill_gap");
        posture_str(out->next_action, sizeof(out->next_action),
                    "run_shielded_history_backfill_or_from_genesis_refold");
    } else if (!out->node_db_available || !out->progress_store_available ||
               !out->anchor_cursor_known || !out->nullifier_cursor_known) {
        posture_str(out->status, sizeof(out->status),
                    "review_required_unknown");
        posture_str(out->next_action, sizeof(out->next_action),
                    "query_running_node_datadir_security_posture");
    } else if (out->checkpoint_verified) {
        posture_str(out->status, sizeof(out->status), "checkpoint_verified");
        posture_str(out->next_action, sizeof(out->next_action),
                    "wait_for_full_history_check");
    } else if (out->trusted_state_present ||
               !out->full_history_validation_complete) {
        posture_str(out->status, sizeof(out->status),
                    "review_required_bootstrap_trust");
        posture_str(out->next_action, sizeof(out->next_action),
                    "finish_sovereign_refold_and_full_history_validation");
    } else {
        posture_str(out->status, sizeof(out->status), "ok");
        posture_str(out->next_action, sizeof(out->next_action), "none");
    }
}

static void posture_finalize(struct agent_security_posture *out)
{
    if (!out)
        return;
    posture_fill_review_required(out);
    posture_fill_checkpoint(out);
    posture_fill_review_status(out);
}

/* Acquire the reader before reserving the transaction lock: reader creation
 * takes the lifecycle lock, while metadata reads recurse into the tx lock. */
static bool posture_collect_progress(struct agent_security_posture *out)
{
    sqlite3 *reader = progress_store_open_reader();
    bool busy = reader && !progress_store_tx_trylock();
    if (busy) {
        sqlite3_close(reader);
        reader = NULL;
    }
    out->progress_store_available = reader != NULL;
    posture_collect_anchors(out, reader);
    posture_collect_nullifiers(out, reader);
    /* The spend guard's own derivation, under the trylock already held. */
    out->checkpoint_verified = reader &&
        sovereignty_checkpoint_install_locked(reader, &out->checkpoint_height);
    if (reader) {
        progress_store_tx_unlock();
        sqlite3_close(reader);
    }
    return busy;
}

void agent_security_posture_collect(struct agent_security_posture *out,
                                    struct node_db *ndb)
{
    struct agent_security_posture empty = {0};
    struct node_db *resolved_ndb;
    bool ndb_locked;

    if (!out)
        return;
    *out = empty;
    out->snapshot_anchor_height = -1;
    out->background_validation_height = -1;
    out->sprout_anchor_activation_cursor = -1;
    out->sapling_anchor_activation_cursor = -1;
    out->nullifier_activation_cursor = -1;
    out->checkpoint_height = -1;

    resolved_ndb = ndb ? ndb : app_runtime_node_db();

    /* A long maintenance op can hold the shared node.db connection and
     * serialize every read below. Route around it: serve the last live
     * snapshot so status never goes dark. */
    if (node_db_long_op_active(NULL, NULL)) {
        if (posture_cache_load(out))
            return;
        /* No snapshot has ever been published (e.g. maintenance at first boot).
         * Answer truthfully rather than block: name the maintenance state and
         * do NOT invent a review gate — the caller's db_maintenance field and
         * the typed blocker carry the maintenance signal. Cache the partial
         * too (labeled) so a sustained outage's later calls warm from this
         * instead of recomputing the identical placeholder every time; the
         * moment a real collect succeeds it overwrites this unconditionally
         * (this branch never fires again once posture_cache_load() above
         * finds a valid entry). */
        posture_fill_busy_partial(out, "db_maintenance_in_progress",
                                  "wait_db_maintenance");
        posture_cache_store(out);
        return;
    }

    /* Ordinary write contention: no NAMED long op is running, so the check
     * above sees nothing, but the shared connection may still be held by a
     * writer mid-SQLITE_BUSY-retry (see posture_ndb_try_lock's doc comment).
     * Try, don't wait: on a miss, serve the last-known-good snapshot (or a
     * labeled busy partial the first time) instead of queuing behind it. */
    ndb_locked = posture_ndb_try_lock(resolved_ndb);
    if (resolved_ndb && !ndb_locked) {
        if (posture_cache_load(out))
            return;
        posture_fill_busy_partial(out, "posture_unavailable_busy",
                                  "retry_status_query");
        posture_cache_store(out);
        return;
    }

    posture_collect_bootstrap(out, resolved_ndb);
    if (ndb_locked)
        posture_ndb_unlock(resolved_ndb);
    bool progress_busy = posture_collect_progress(out);
    posture_finalize(out);
    if (progress_busy) {
        /* Keep fresh bootstrap evidence; an older cached posture could erase
         * a new review gate. Unknown progress already finalizes fail-closed. */
        posture_str(out->anchor_history_state, sizeof(out->anchor_history_state),
                    "unknown_progress_busy");
        posture_str(out->nullifier_history_state,
                    sizeof(out->nullifier_history_state), "unknown_progress_busy");
        out->checkpoint_verified = false;
        out->checkpoint_height = -1;
        posture_str(out->status, sizeof(out->status),
                    "review_required_progress_store_busy");
        posture_str(out->next_action, sizeof(out->next_action), "retry_status_query");
    }
    posture_cache_store(out);
#ifdef ZCL_TESTING
    int override = atomic_load(&g_test_review_required);
    if (override >= 0) {
        out->review_required = override != 0;
        out->checkpoint_verified = false;
        out->checkpoint_height = -1;
        posture_str(out->status, sizeof(out->status),
                    out->review_required ? "review_required_test" : "ok");
        posture_str(out->next_action, sizeof(out->next_action),
                    out->review_required ? "test_review" : "none");
    }
#endif
}

bool agent_security_posture_status_ready(const char *status, bool allow_checkpoint)
{
    return status && (strcmp(status, "ok") == 0 ||
        (allow_checkpoint && strcmp(status, "checkpoint_verified") == 0));
}

bool agent_security_posture_allows_public_serving(
    const struct agent_security_posture *posture)
{
    return posture && !posture->review_required;
}

bool agent_security_posture_needs_review(
    const struct agent_security_posture *posture)
{
    return !posture ||
           (posture->review_required && !posture->checkpoint_verified);
}

bool agent_security_posture_allows_local_ready(
    const struct agent_security_posture *posture)
{
    return !agent_security_posture_needs_review(posture);
}

bool agent_security_posture_local_ready(
    const struct agent_security_posture *posture, bool healthy, bool serving,
    bool operator_needed)
{
    return healthy && serving && !operator_needed &&
           agent_security_posture_allows_local_ready(posture);
}

void agent_push_security_posture_snapshot_json(
    struct json_value *out, const char *key,
    const struct agent_security_posture *posture)
{
    struct json_value obj = {0};

    if (!out || !posture)
        return;
    json_set_object(&obj);
    json_push_kv_str(&obj, "schema", "zcl.security_posture.v1");
    json_push_kv_int(&obj, "schema_version", 1);
    json_push_kv_str(&obj, "status", posture->status);
    json_push_kv_bool(&obj, "review_required", posture->review_required);
    /* Only known good statuses support a green report. This does not change
     * the serving or checkpoint-local trust predicates. */
    json_push_kv_bool(&obj, "public_serving_allowed",
        agent_security_posture_status_ready(posture->status, false) &&
        agent_security_posture_allows_public_serving(posture));
    /* Never serve stale/partial posture silently: a busy-partial or
     * last-known-good snapshot always carries served_from_cache=true plus
     * its age (or -1 the first time, before anything has ever been cached),
     * so any caller embedding this object sees the same freshness label the
     * "agent"/status front door surfaces at its top level (source/age_ms —
     * see event_agent_summary.c). A live collection leaves these false/0. */
    json_push_kv_bool(&obj, "served_from_cache", posture->served_from_cache);
    json_push_kv_int(&obj, "cache_age_ms", posture->cache_age_ms);
    json_push_kv_bool(&obj, "node_db_available", posture->node_db_available);
    json_push_kv_bool(&obj, "progress_store_available",
                      posture->progress_store_available);
    json_push_kv_str(&obj, "bootstrap_model", posture->bootstrap_model);
    json_push_kv_bool(&obj, "snapshot_evidence_present",
                      posture->snapshot_evidence_present);
    json_push_kv_bool(&obj, "trusted_state_present",
                      posture->trusted_state_present);
    json_push_kv_int(&obj, "snapshot_anchor_height",
                     posture->snapshot_anchor_height);
    json_push_kv_int(&obj, "background_validation_height",
                     posture->background_validation_height);
    json_push_kv_bool(&obj, "snapshot_full_validation_complete",
                      posture->snapshot_full_validation_complete);
    json_push_kv_bool(&obj, "full_history_validation_complete",
                      posture->full_history_validation_complete);
    json_push_kv_str(&obj, "full_history_validation_origin",
                     posture->full_history_validation_origin);
    json_push_kv_bool(&obj, "snapshot_utxo_sha3_verified",
                      posture->snapshot_utxo_sha3_verified);
    json_push_kv_bool(&obj, "snapshot_flyclient_verified",
                      posture->snapshot_flyclient_verified);
    json_push_kv_bool(&obj, "snapshot_chunk_hash_coverage_verified",
                      posture->snapshot_chunk_hash_coverage_verified);
    json_push_kv_str(&obj, "full_history_validation_state",
                     posture->full_history_validation_state);
    json_push_kv_bool(&obj, "anchor_cursor_known",
                      posture->anchor_cursor_known);
    json_push_kv_int(&obj, "sprout_anchor_activation_cursor",
                     posture->sprout_anchor_activation_cursor);
    json_push_kv_int(&obj, "sapling_anchor_activation_cursor",
                     posture->sapling_anchor_activation_cursor);
    json_push_kv_bool(&obj, "anchor_history_complete",
                      posture->anchor_history_complete);
    json_push_kv_bool(&obj, "anchor_backfill_gap",
                      posture->anchor_backfill_gap);
    json_push_kv_str(&obj, "anchor_history_state",
                     posture->anchor_history_state);
    json_push_kv_bool(&obj, "nullifier_cursor_known",
                      posture->nullifier_cursor_known);
    json_push_kv_int(&obj, "nullifier_activation_cursor",
                     posture->nullifier_activation_cursor);
    json_push_kv_bool(&obj, "nullifier_history_complete",
                      posture->nullifier_history_complete);
    json_push_kv_bool(&obj, "nullifier_backfill_gap",
                      posture->nullifier_backfill_gap);
    json_push_kv_str(&obj, "nullifier_history_state",
                     posture->nullifier_history_state);
    json_push_kv_bool(&obj, "checkpoint_verified",
                      posture->checkpoint_verified);
    json_push_kv_int(&obj, "checkpoint_height", posture->checkpoint_height);
    json_push_kv_bool(&obj, "local_ready_allowed",
                      agent_security_posture_status_ready(posture->status, true) &&
                      agent_security_posture_allows_local_ready(posture));
    json_push_kv_str(&obj, "next_action", posture->next_action);
    json_push_kv_str(&obj, "semantics",
                     "public serving and healthy fail closed: sharing with "
                     "other users and reporting a healthy status are blocked "
                     "while the starting chain state or shielded transaction "
                     "history needs review. A node installed from a checkpoint "
                     "included in this version can be used locally while its "
                     "full history is checked. Wait for that check to finish "
                     "before serving other users; see next_action for any "
                     "review steps.");
    json_push_kv(out, key && key[0] ? key : "security_posture", &obj);
    json_free(&obj);
}

/* ── Phone-facing trust object (zcl.status_trust.v1) ──────────────────── */

struct posture_history_check {
    const char *state;
    int percent;
};

/* Percent of the background walk over the blocks it covers: above the
 * checkpoint on a checkpoint node, from genesis otherwise. The walk alone
 * never reports 100: that comes only from full-history validation or, on a
 * checkpoint node, from the publisher's typed "checked to tip" result. */
static int posture_walk_percent(int64_t verified, int64_t tip, int64_t floor)
{
    int64_t span = tip - floor;
    int64_t done = verified - floor;
    if (span <= 0 || done <= 0)
        return 0;
    int64_t pct = done * 100 / span;
    return pct > 99 ? 99 : (int)pct;
}

static const char *posture_walk_state(int state)
{
    switch ((enum bg_validation_state)state) {
    case BG_VALIDATION_RUNNING:  return "running";
    case BG_VALIDATION_PAUSED:   return "paused";
    case BG_VALIDATION_COMPLETE: return "caught_up";
    case BG_VALIDATION_FAILED:   return "failed";
    case BG_VALIDATION_IDLE:     break;
    }
    return "starting";
}

static struct posture_history_check posture_history_check(
    const struct agent_security_posture *p)
{
    if (p->full_history_validation_complete)
        return (struct posture_history_check){ "complete", 100 };
    if (!g_bg_validation)
        return (struct posture_history_check){ "not_running", 0 };
    struct bg_validation_checkpoint_check cc;
    if (p->checkpoint_verified &&
        bg_validation_checkpoint_check_get(g_bg_validation, &cc) &&
        cc.checkpoint_height == p->checkpoint_height)
        return (struct posture_history_check){ "checked_to_tip", 100 };
    struct bg_validation_progress pr = bg_validation_get_progress(g_bg_validation);
    int64_t floor = p->checkpoint_verified ? p->checkpoint_height : 0;
    return (struct posture_history_check){
        posture_walk_state(pr.state),
        posture_walk_percent(pr.verified_height, pr.chain_height, floor),
    };
}

/* 3200000 -> "3,200,000". */
static void posture_group_digits(char *dst, size_t cap, int64_t value)
{
    char raw[24];
    int n = snprintf(raw, sizeof(raw), "%lld", (long long)(value < 0 ? 0 : value));
    size_t at = 0;
    for (int i = 0; i < n && at + 1 < cap; i++) {
        if (i > 0 && (n - i) % 3 == 0 && at + 2 < cap)
            dst[at++] = ',';
        dst[at++] = raw[i];
    }
    if (cap)
        dst[at < cap ? at : cap - 1] = '\0';
}

static const char *posture_trust_source(const struct agent_security_posture *p)
{
    if (p->full_history_validation_complete && !p->review_required)
        return "full_history";
    return p->checkpoint_verified ? "checkpoint" : "unverified";
}

static void posture_trust_summary(char *dst, size_t cap,
                                  const struct agent_security_posture *p,
                                  bool ready,
                                  const struct posture_history_check *hc)
{
    const char *lead = ready ? "Ready." : "Not ready yet.";
    char height[32];
    if (p->checkpoint_verified) {
        posture_group_digits(height, sizeof(height), p->checkpoint_height);
        snprintf(dst, cap, "%s Verified from checkpoint %s built into this "
                 "version; background check %d%%.", lead, height, hc->percent);
    } else if (p->full_history_validation_complete && !p->review_required) {
        snprintf(dst, cap, "%s Full history verified on this device.", lead);
    } else {
        snprintf(dst, cap, "%s Chain history not verified on this device "
                 "yet.", lead);
    }
}

void agent_push_status_trust_json(struct json_value *out, const char *key,
                                  const struct agent_security_posture *posture,
                                  bool ready)
{
    struct json_value obj = {0}, check = {0};
    char summary[160];
    if (!out || !posture)
        return;
    struct posture_history_check hc = posture_history_check(posture);
    posture_trust_summary(summary, sizeof(summary), posture, ready, &hc);
    json_set_object(&obj);
    json_push_kv_str(&obj, "schema", "zcl.status_trust.v1");
    json_push_kv_str(&obj, "source", posture_trust_source(posture));
    json_push_kv_int(&obj, "checkpoint_height", posture->checkpoint_height);
    json_set_object(&check);
    json_push_kv_str(&check, "state", hc.state);
    json_push_kv_int(&check, "percent", hc.percent);
    json_push_kv(&obj, "history_check", &check);
    json_free(&check);
    json_push_kv_bool(&obj, "ready", ready);
    json_push_kv_str(&obj, "summary", summary);
    json_push_kv(out, key && key[0] ? key : "trust", &obj);
    json_free(&obj);
}

void agent_push_security_posture_json(struct json_value *out, const char *key,
                                      struct node_db *ndb)
{
    struct agent_security_posture posture;
    if (!out)
        return;
    agent_security_posture_collect(&posture, ndb);
    agent_push_security_posture_snapshot_json(out, key, &posture);
}

#ifdef ZCL_TESTING
void agent_security_posture_test_override_review_required(int required)
{
    atomic_store(&g_test_review_required,
                 required < 0 ? -1 : (required != 0));
}
#endif
