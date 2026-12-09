/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

// one-result-type-ok:single-cec-result-enum
//
// Every fallible mutation entry on this authority returns ONE coherent domain
// result type: enum chain_evidence_controller_result. It is richer than a
// generic ok/err carrier — each CEC_REJECTED_* code IS the named failure
// reason the callers switch on:
//   - import_snapshot_evidence(), promote_tip(), mark_background_progress(),
//     mark_fully_validated() all return enum chain_evidence_controller_result.
// Non-fallible surfaces:
//   - load_state() returns the state enum (a getter); freeze() is void but
//     ALWAYS names itself (no-silent-halt) and persists the reason.
//   - the bool helpers (u256_nonzero, has_*_required, persist_state/i64/blob,
//     state_allows_tip_promotion) are PRIVATE predicates feeding the result
//     enum; parse_state is a pure decoder with defaults. The startup
//     reconcile lives in chain_evidence_reconstruct.c (the recovery half).
//     32-byte presence checks use the canonical
//     zcl_chainwork_is_zero predicate (validation/sync_evidence_policy.h).
// No public fallible operation returns a bare reason-less bool. Behavior
// bit-for-bit.

#include "services/chain_evidence_authority_service.h"
#include "util/log_macros.h"
#include "services/chain_evidence_persistence_service.h"
#include "services/bg_validation_service.h"
#include "adapters/outbound/persistence/bg_validation_store_sqlite.h"
#include "chain/chainparams.h"
#include "chain_evidence_reconstruct.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"

#include "models/database.h"
#include "models/db_txn.h"
#include "event/event.h"
#include "validation/sync_evidence_policy.h"

#include <stdio.h>
#include <string.h>

/* ── enum name tables (pure enum -> const char* mappers) ──────── */

const char *chain_evidence_controller_state_name(enum chain_evidence_controller_state state)
{
    static const char *names[] = {
        [CEC_EMPTY]                 = "empty",
        [CEC_HEADERS_WORK_VALIDATED] = "headers_work_validated",
        [CEC_SNAPSHOT_UTXO_HASH_VERIFIED] = "snapshot_utxo_hash_verified",
        [CEC_TIP_FOLLOWING]         = "tip_following",
        [CEC_BACKGROUND_VALIDATING] = "background_validating",
        [CEC_FULLY_VALIDATED]       = "fully_validated",
        [CEC_CONTRADICTION_FROZEN]  = "contradiction_frozen",
    };
    if (state >= 0 && state < CEC_NUM_STATES)
        return names[state];
    return "unknown";
}

const char *chain_evidence_controller_result_name(enum chain_evidence_controller_result result)
{
    switch (result) {
    case CEC_OK:                              return "ok";
    case CEC_REJECTED_NULL_ARG:               return "null_arg";
    case CEC_REJECTED_FROZEN:                 return "frozen";
    case CEC_REJECTED_BAD_STATE:              return "bad_state";
    case CEC_REJECTED_BAD_PROOF:              return "bad_proof";
    case CEC_REJECTED_INCOMPLETE_INDEX_EVIDENCE:
        return "incomplete_index_evidence";
    case CEC_REJECTED_UTXO_AHEAD_OF_INDEX:    return "utxo_ahead_of_index";
    case CEC_REJECTED_CSR:                    return "csr";
    case CEC_REJECTED_PERSIST:                return "persist";
    case CEC_REJECTED_TIP_MOVED:              return "tip_moved";
    }
    return "unknown";
}

const char *chain_evidence_source_class_name(enum chain_evidence_source_class source)
{
    switch (source) {
    case CEC_SOURCE_CLASS_UNKNOWN:         return "unknown";
    case CEC_SOURCE_CLASS_NATIVE_P2P:      return "native_p2p";
    case CEC_SOURCE_CLASS_SNAPSHOT:        return "snapshot";
    case CEC_SOURCE_CLASS_LOCAL_IMPORT:    return "local_import";
    case CEC_SOURCE_CLASS_LEGACY_ADVISORY: return "legacy_advisory";
    }
    return "unknown";
}

const char *chain_evidence_publish_state_name(enum chain_evidence_publish_state state)
{
    switch (state) {
    case CEC_PUBLISH_NOT_PUBLISHABLE:        return "not_publishable";
    case CEC_PUBLISH_LOCAL_EVIDENCE:         return "publishable_local_evidence";
    case CEC_PUBLISH_FROZEN_CONTRADICTION:   return "frozen_contradiction";
    }
    return "unknown";
}

const char *chain_evidence_full_validation_origin_name(
    enum chain_evidence_full_validation_origin origin)
{
    switch (origin) {
    case CEC_FULL_VALIDATION_UNKNOWN:           return "unknown";
    case CEC_FULL_VALIDATION_GENESIS_HISTORY:   return "genesis_full_history";
    case CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT: return "assisted_snapshot";
    }
    return "unknown";
}

#ifdef ZCL_TESTING
static bool g_cec_test_fail_commit_after_csr;

void chain_evidence_controller_test_fail_commit_after_csr(bool fail)
{
    g_cec_test_fail_commit_after_csr = fail;
}
#endif

static bool u256_nonzero(const struct uint256 *u)
{
    return u && !zcl_chainwork_is_zero(u->data);
}

static bool cec_hash_equal(const uint8_t left[32], const uint8_t right[32])
{
    unsigned int diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff |= (unsigned int)(left[i] ^ right[i]);
    return diff == 0;
}

#define CEC_WIRE_V1_BYTES 16u
#define CEC_WIRE_V2_BYTES 24u
#define CEC_WIRE_MAGIC 0x43454345u
#define CEC_WIRE_VERSION 2u

static uint32_t cec_wire_u32(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static bool cec_wire_flags_valid(const uint8_t *flags)
{
    for (size_t i = 0; i < 8; i++) {
        if (flags[i] > 1)
            return false;
    }
    return true;
}

static bool cec_wire_shape_valid(const uint8_t *wire, size_t len)
{
    if (len == CEC_WIRE_V1_BYTES)
        return cec_wire_u32(wire) == CEC_WIRE_MAGIC &&
               cec_wire_u32(wire + 4) == 1u &&
               cec_wire_flags_valid(wire + 8);
    if (len != CEC_WIRE_V2_BYTES)
        return false;
    return cec_wire_u32(wire) == CEC_WIRE_MAGIC &&
           cec_wire_u32(wire + 4) == CEC_WIRE_VERSION &&
           cec_wire_u32(wire + 8) <=
               (uint32_t)CEC_SOURCE_CLASS_LEGACY_ADVISORY &&
           cec_wire_u32(wire + 12) <=
               (uint32_t)CEC_PUBLISH_FROZEN_CONTRADICTION &&
           cec_wire_flags_valid(wire + 16);
}

static void cec_wire_decode_flags(const uint8_t *flags,
                                  struct chain_evidence_record *out)
{
    out->header_ancestry_linked = flags[0] != 0;
    out->chainwork_recomputed = flags[1] != 0;
    out->nakamoto_selected_best_work = flags[2] != 0;
    out->block_bytes_hash_checked = flags[3] != 0;
    out->utxo_sha3_verified = flags[4] != 0;
    out->mmb_flyclient_proof_verified = flags[5] != 0;
    out->chunk_hash_coverage_verified = flags[6] != 0;
    out->full_validation_complete = flags[7] != 0;
}

static struct zcl_result cec_wire_invalid(const char *key, size_t len)
{
    LOG_WARN("cec.store", "authoritative load rejected key=%s len=%zu", key ? key : "(null)", len);
    return ZCL_ERR(-4, "authoritative load rejected key=%s len=%zu", key ? key : "(null)", len);
}

static struct zcl_result cec_authoritative_store_read(struct node_db *ndb, const char *key,
                                                       uint8_t *wire, size_t *len)
{
    bool present = false;
    if (!node_db_state_contains(ndb, key, &present) ||
        (present && !node_db_state_get(ndb, key, wire, CEC_WIRE_V2_BYTES + 1, len)))
        return cec_wire_invalid(key, *len);
    if (!present)
        return ZCL_ERR(-3, "authoritative load missing key=%s", key ? key : "(null)");
    return ZCL_OK;
}

static struct zcl_result cec_authoritative_store_load(struct node_db *ndb, const char *key,
                                                       struct chain_evidence_record *out)
{
    uint8_t wire[CEC_WIRE_V2_BYTES + 1];
    size_t len = 0;
    if (!ndb || !out)
        return chain_evidence_store_load(ndb, key, out);
    memset(out, 0, sizeof(*out));
    struct zcl_result loaded = cec_authoritative_store_read(ndb, key, wire, &len);
    if (!loaded.ok) return loaded;
    if (!cec_wire_shape_valid(wire, len)) return cec_wire_invalid(key, len);

    const uint8_t *flags = wire + (len == CEC_WIRE_V1_BYTES ? 8 : 16);
    cec_wire_decode_flags(flags, out);
    if (len == CEC_WIRE_V2_BYTES) {
        out->source_class = (enum chain_evidence_source_class)cec_wire_u32(wire + 8);
        out->publish_state = (enum chain_evidence_publish_state)cec_wire_u32(wire + 12);
        return ZCL_OK;
    }

    out->publish_state = CEC_PUBLISH_LOCAL_EVIDENCE;
    if (out->utxo_sha3_verified && out->mmb_flyclient_proof_verified &&
        out->chunk_hash_coverage_verified)
        out->source_class = CEC_SOURCE_CLASS_SNAPSHOT;
    else if (out->block_bytes_hash_checked)
        out->source_class = CEC_SOURCE_CLASS_NATIVE_P2P;
    return ZCL_OK;
}

bool chain_evidence_record_has_block_index_required(
    const struct chain_evidence_record *evidence)
{
    return evidence &&
           evidence->publish_state == CEC_PUBLISH_LOCAL_EVIDENCE &&
           evidence->header_ancestry_linked &&
           evidence->chainwork_recomputed &&
           evidence->nakamoto_selected_best_work &&
           evidence->block_bytes_hash_checked;
}

bool chain_evidence_record_has_snapshot_required(
    const struct chain_evidence_record *evidence)
{
    return evidence &&
           evidence->source_class == CEC_SOURCE_CLASS_SNAPSHOT &&
           evidence->publish_state == CEC_PUBLISH_LOCAL_EVIDENCE &&
           evidence->header_ancestry_linked &&
           evidence->chainwork_recomputed &&
           evidence->nakamoto_selected_best_work &&
           evidence->utxo_sha3_verified &&
           evidence->mmb_flyclient_proof_verified &&
           evidence->chunk_hash_coverage_verified;
}

static bool cec_savepoint_begin(struct node_db *ndb)
{
    if (!node_db_exec(ndb, "SAVEPOINT cec_authority_write")) {
        LOG_WARN("cec", "atomic evidence SAVEPOINT failed");
        return false;
    }
    return true;
}
static bool cec_savepoint_end(struct node_db *ndb, bool writes_ok)
{
    if (writes_ok && node_db_exec(ndb, "RELEASE cec_authority_write"))
        return true;
    bool rolled = node_db_exec(ndb, "ROLLBACK TO cec_authority_write");
    bool released = node_db_exec(ndb, "RELEASE cec_authority_write");
    if (!rolled || !released) LOG_ERROR("cec", "atomic evidence savepoint settlement failed");
    return false;
}

static bool persist_state(struct chain_evidence_controller *a,
                          enum chain_evidence_controller_state state)
{
    const char *name = chain_evidence_controller_state_name(state);
    if (!a || !a->ndb)
        return false;
    if (!node_db_state_set(a->ndb, "cec.sync_state", name, strlen(name) + 1)) {
        LOG_WARN("cec", "persist_state: node_db_state_set failed key=cec.sync_state value=%s", name);
        return false;
    }
    a->state = state;
    return true;
}

static bool persist_i64(struct chain_evidence_controller *a, const char *key, int64_t v)
{
    if (!a || !a->ndb)
        return false;
    if (node_db_state_set_int(a->ndb, key, v))
        return true;
    LOG_WARN("cec", "persist_i64: node_db_state_set_int failed key=%s",
             key ? key : "(null)");
    return false;
}

static bool persist_blob(struct chain_evidence_controller *a, const char *key,
                         const void *value, size_t len)
{
    if (!a || !a->ndb)
        return false;
    if (node_db_state_set(a->ndb, key, value, len))
        return true;
    LOG_WARN("cec", "persist_blob: node_db_state_set failed key=%s len=%zu",
             key ? key : "(null)", len);
    return false;
}

static enum chain_evidence_controller_state parse_state(const char *name)
{
    if (!name || !*name)
        return CEC_EMPTY;
    for (int i = 0; i < CEC_NUM_STATES; i++) {
        if (strcmp(name, chain_evidence_controller_state_name((enum chain_evidence_controller_state)i)) == 0)
            return (enum chain_evidence_controller_state)i;
    }
    return CEC_EMPTY;
}

static bool cec_raw_state_full(struct node_db *ndb)
{
    char state[64] = {0};
    size_t len = 0;
    return node_db_state_get(ndb, "cec.sync_state", state, sizeof state - 1, &len) &&
           parse_state(state) == CEC_FULLY_VALIDATED;
}

/* The key/value API reports the number of bytes copied. Read one byte
 * beyond the expected width so a longer record cannot pass by its prefix. */
static bool cec_read_private_marker(struct node_db *ndb, const char *key,
                                    void *out, size_t width)
{
    uint8_t bytes[sizeof(struct uint256) + 1];
    size_t len = 0;
    if (width >= sizeof bytes ||
        !node_db_state_get(ndb, key, bytes, width + 1, &len) || len != width)
        return false; // raw-return-ok: absent or malformed fixed-width evidence value
    memcpy(out, bytes, width);
    return true;
}

static bool cec_clear_full_stamp(struct chain_evidence_controller *a, const char *key)
{
    struct chain_evidence_record rec = {0};
    if (!cec_authoritative_store_load(a->ndb, key, &rec).ok) {
        bool present = true;
        return node_db_state_contains(a->ndb, key, &present) && !present;
    }
    if (!rec.full_validation_complete)
        return true;
    rec.full_validation_complete = false;
    return chain_evidence_store_persist(a, key, &rec).ok;
}

static bool cec_downgrade_stale_claim_locked(struct chain_evidence_controller *a)
{
    struct node_db_status status = {0};
    node_db_get_status(a->ndb, &status);
    if (status.tx_open)
        return false; // raw-return-ok: avoid joining an unrelated transaction
    __attribute__((cleanup(db_txn_auto_rollback)))
    struct db_txn *txn = db_txn_begin(a->ndb, "cec.private_genesis_coverage");
    if (!txn)
        return false; // raw-return-ok: read projection withholds claim on retry
    if (!cec_raw_state_full(a->ndb) || !cec_private_genesis_claim_stale(a->ndb))
        return true;
    return cec_clear_full_stamp(a, "cec.active_tip_evidence") &&
           cec_clear_full_stamp(a, "cec.snapshot_evidence") &&
           persist_i64(a, "cec.snapshot_validated", 0) &&
           persist_i64(a, "cec.genesis_coverage_version", 0) &&
           persist_i64(a, "cec.full_validation_origin", CEC_FULL_VALIDATION_UNKNOWN) &&
           persist_state(a, CEC_BACKGROUND_VALIDATING) &&
           db_txn_commit(txn);
}

static void cec_reconcile_private_coverage(struct chain_evidence_controller *a)
{
    if (!a->ndb || a->state != CEC_BACKGROUND_VALIDATING ||
        !cec_raw_state_full(a->ndb) || !cec_private_genesis_claim_stale(a->ndb))
        return;
    chain_evidence_write_lock();
    bool ok = cec_downgrade_stale_claim_locked(a);
    chain_evidence_write_unlock();
    if (!ok)
        LOG_WARN("cec", "private validation coverage downgrade deferred");
    (void)chain_evidence_controller_load_state_readonly(a);
}

void chain_evidence_controller_init(struct chain_evidence_controller *authority,
                         struct node_db *ndb,
                         struct chain_state_repository *csr)
{
    if (!authority)
        return;
    memset(authority, 0, sizeof(*authority));
    authority->ndb = ndb;
    authority->csr = csr ? csr : csr_instance();
    authority->state = CEC_EMPTY;
    (void)chain_evidence_controller_load_state(authority);
    cec_reconcile_private_coverage(authority);
    cec_reconcile_startup(authority);
}

void chain_evidence_controller_init_readonly(
    struct chain_evidence_controller *authority, struct node_db *ndb,
    struct chain_state_repository *csr)
{
    if (!authority)
        return;
    memset(authority, 0, sizeof(*authority));
    authority->ndb = ndb;
    authority->csr = csr ? csr : csr_instance();
    authority->state = CEC_EMPTY;
    (void)chain_evidence_controller_load_state_readonly(authority);
}

void chain_evidence_controller_init_unloaded(
    struct chain_evidence_controller *authority, struct node_db *ndb,
    struct chain_state_repository *csr)
{
    if (!authority)
        return;
    memset(authority, 0, sizeof(*authority));
    authority->ndb = ndb;
    authority->csr = csr ? csr : csr_instance();
    authority->state = CEC_EMPTY;
}

static void cec_set_contradiction_reason(
    struct chain_evidence_controller *authority, const char *reason)
{
    static const char fallback[] = "unspecified_contradiction";
    const char *text = (reason && reason[0]) ? reason : fallback;
    int written = snprintf(authority->contradiction_reason,
                           sizeof(authority->contradiction_reason), "%s", text);
    if (written < 0) {
        memcpy(authority->contradiction_reason, fallback, sizeof(fallback));
        LOG_WARN("cec", "formatting contradiction reason failed; fallback used");
        return;
    }
    if ((size_t)written >= sizeof(authority->contradiction_reason))
        LOG_WARN("cec", "contradiction reason truncated to %zu bytes",
                 sizeof(authority->contradiction_reason) - 1);
}

enum chain_evidence_controller_state
cec_load_durable_state(
    struct chain_evidence_controller *authority)
{
    char mode[64];
    size_t len = 0;

    if (!authority || !authority->ndb)
        return CEC_EMPTY;

    memset(mode, 0, sizeof(mode));
    if (cec_private_coverage_required())
        authority->state = CEC_EMPTY;
    bool state_present = false;
    if (node_db_state_read(authority->ndb, "cec.sync_state",
                           mode, sizeof(mode) - 1, &len, &state_present)) {
        if (state_present) {
            mode[sizeof(mode) - 1] = '\0';
            authority->state = parse_state(mode);
            if (authority->state == CEC_FULLY_VALIDATED &&
                cec_private_genesis_claim_stale(authority->ndb))
                authority->state = CEC_BACKGROUND_VALIDATING;
        }
    } else {
        LOG_WARN("cec", "durable sync-state read failed");
    }

    memset(authority->contradiction_reason, 0, sizeof(authority->contradiction_reason));
    bool reason_present = false;
    if (!node_db_state_read(authority->ndb, "cec.contradiction_reason",
                            authority->contradiction_reason,
                            sizeof(authority->contradiction_reason) - 1, &len,
                            &reason_present))
        LOG_WARN("cec", "durable contradiction-reason read failed");

    return authority->state;
}

/* This check may be called by observers already holding a database mutex.
 * The bounded CSR snapshot never waits indefinitely for the reducer. */
/* The reducer publishes height and hash together after durable finalization.
 * Sample this leaf while the CEC database observation is still protected. */
bool cec_served_private_tip_is(int64_t height, const struct uint256 *hash)
{
    int64_t finalized_height = -1;
    struct uint256 finalized_hash;
    return height >= 0 &&
           tip_finalize_stage_authority_snapshot(&finalized_height, finalized_hash.data) &&
           finalized_height == height && cec_hash_equal(finalized_hash.data, hash->data);
}

bool cec_live_tip_matches(struct chain_evidence_controller *a, int64_t height,
                          const struct uint256 *hash)
{
    struct chain_state_view live;
    return csr_snapshot_bounded(a->csr, &live).ok && height >= 0 &&
           live.tip_height == height && cec_hash_equal(live.tip_hash.data, hash->data);
}

enum chain_evidence_controller_state chain_evidence_controller_load_state_readonly(
    struct chain_evidence_controller *a)
{
    enum chain_evidence_controller_state state = cec_load_durable_state(a);
    if (state != CEC_FULLY_VALIDATED || !cec_private_coverage_required())
        return state;
    struct uint256 tip = {0};
    int64_t height = -1, origin = CEC_FULL_VALIDATION_UNKNOWN;
    void *token = NULL;
    if (!csr_ndb_try_enter(a->ndb, &token).ok) {
        a->state = CEC_BACKGROUND_VALIDATING;
        return a->state;
    }
    state = cec_load_durable_state(a);
    bool genesis = cec_read_private_marker(a->ndb, "cec.full_validation_origin", &origin, sizeof origin) &&
                   origin == CEC_FULL_VALIDATION_GENESIS_HISTORY;
    bool has_tip = cec_read_private_marker(a->ndb, "cec.active_tip_height", &height, sizeof height) &&
                   cec_read_private_marker(a->ndb, "cec.active_tip_hash", tip.data, sizeof tip.data) &&
                   cec_served_private_tip_is(height, &tip);
    csr_ndb_leave(token);
    if (state == CEC_FULLY_VALIDATED && genesis &&
        (!has_tip || !cec_live_tip_matches(a, height, &tip)))
        a->state = CEC_BACKGROUND_VALIDATING;
    return a->state;
}

/* Auto-clear stale freezes from reasons that have been demoted to
 * non-fatal warnings. Without this, a previously frozen node stays
 * frozen across upgrades even after the underlying check is gone. */
static void cec_clear_demoted_freeze(struct chain_evidence_controller *authority)
{
    if (authority->state != CEC_CONTRADICTION_FROZEN)
        return;
    const char *r = authority->contradiction_reason;
    bool demoted =
        (strcmp(r, "csr_header_tip_behind_active_tip") == 0) ||
        (strcmp(r, "sqlite_height_behind_active_tip") == 0) ||
        (strcmp(r, "csr_cursor_mismatch") == 0) ||
        (strcmp(r, "active_tip_hash_mismatch") == 0) ||
        (strcmp(r, "active_tip_height_mismatch") == 0) ||
        (strcmp(r, "missing_active_tip_evidence") == 0) ||
        (strcmp(r, "legacy advisory hash disagreement") == 0) ||
        (strcmp(r, "legacy advisory post-catchup disagreement") == 0);
    if (!demoted)
        return;
    LOG_WARN("cec", "[cec] auto-clearing stale freeze (reason=%s now " "demoted to warning)", r);
    if (!cec_savepoint_begin(authority->ndb))
        return;
    bool cleared = persist_blob(authority, "cec.contradiction_reason", "", 1) &&
                   persist_i64(authority, "cec.publish_state",
                               CEC_PUBLISH_NOT_PUBLISHABLE) &&
                   persist_blob(authority, "cec.sync_state",
                                "empty", strlen("empty") + 1);
    cleared = cec_savepoint_end(authority->ndb, cleared);
    if (!cleared) {
        LOG_WARN("cec", "stale freeze clear was not durable; controller stays frozen");
        return;
    }
    authority->state = CEC_EMPTY;
    memset(authority->contradiction_reason, 0,
           sizeof(authority->contradiction_reason));
}

/* A frozen controller always names itself, including after a torn load. */
static void cec_backfill_freeze_reason(struct chain_evidence_controller *authority)
{
    if (authority->state != CEC_CONTRADICTION_FROZEN ||
        authority->contradiction_reason[0] != '\0')
        return;
    cec_set_contradiction_reason(
        authority, "unspecified_contradiction_persisted_without_reason");
    LOG_WARN("cec",
             "[cec] frozen state had empty reason on load — backfilling "
             "'%s' (reconcile will re-derive and lift if stale)",
             authority->contradiction_reason);
    if (!persist_blob(authority, "cec.contradiction_reason",
                      authority->contradiction_reason,
                      strlen(authority->contradiction_reason) + 1))
        LOG_WARN("cec", "backfilled contradiction reason is not durable");
}

enum chain_evidence_controller_state chain_evidence_controller_load_state(
    struct chain_evidence_controller *authority)
{
    if (!authority)
        return CEC_EMPTY;
    (void)chain_evidence_controller_load_state_readonly(authority);
    cec_clear_demoted_freeze(authority);
    cec_backfill_freeze_reason(authority);
    return authority->state;
}

static void cec_freeze_undurable(const char *reason)
{
    event_emitf(EV_SYNC_STATE_CHANGE, 0, "cec_freeze_not_durable reason=%s",
                reason);
}
void chain_evidence_controller_freeze(struct chain_evidence_controller *authority,
                           const char *reason)
{
    if (!authority)
        return;
    authority->state = CEC_CONTRADICTION_FROZEN;
    /* A freeze MUST always name itself: a halt with an empty reason
     * violates the no-silent-halt mandate. Coalesce NULL and "" alike. */
    cec_set_contradiction_reason(authority, reason);
    if (!authority->ndb) {
        cec_freeze_undurable("node_db_unavailable");
        return;
    }
    struct node_db_status status = {0}; node_db_get_status(authority->ndb, &status);
    if (status.tx_open) {
        /* A caller-owned rollback cannot attest this freeze as durable. */
        cec_freeze_undurable("caller_transaction_open");
        return;
    }
    DB_TXN_SCOPE(txn, authority->ndb, "cec.freeze");
    const char *name = "contradiction_frozen";
    bool ok = txn &&
        node_db_state_set(authority->ndb, "cec.contradiction_reason",
            authority->contradiction_reason,
            strlen(authority->contradiction_reason) + 1) &&
        node_db_state_set(authority->ndb, "cec.sync_state", name,
                          strlen(name) + 1) &&
        node_db_state_set_int(authority->ndb, "cec.publish_state",
                              CEC_PUBLISH_FROZEN_CONTRADICTION) &&
        db_txn_commit(txn);
    if (!ok)
        cec_freeze_undurable("atomic_transaction_failed");
}

static bool cec_snapshot_meta_invalid(
    const struct chain_evidence_controller_snapshot_meta *snapshot)
{
    return snapshot->anchor_height < 0 ||
           !u256_nonzero(&snapshot->anchor_hash) ||
           !u256_nonzero(&snapshot->utxo_sha3) ||
           snapshot->utxo_count == 0 ||
           snapshot->utxo_count > (uint64_t)INT64_MAX ||
           zcl_chainwork_is_zero(snapshot->chainwork) ||
           zcl_chainwork_is_zero(snapshot->mmb_root) ||
           snapshot->schema_version == 0 ||
           snapshot->finality_depth == 0 ||
           !chain_evidence_record_has_snapshot_required(&snapshot->verified);
}

static bool cec_snapshot_anchor_regresses(
    struct chain_evidence_controller *authority, int32_t new_height)
{
    int64_t previous = -1;
    if (!authority->ndb)
        return false;
    if (cec_read_private_marker(authority->ndb, "cec.snapshot_anchor_height",
                                &previous, sizeof(previous)))
        return previous < 0 || new_height < previous;
    bool present = false;
    if (!node_db_state_contains(authority->ndb, "cec.snapshot_anchor_height",
                                &present)) {
        LOG_WARN("cec", "snapshot anchor height read failed");
        return true;
    }
    return present;
}

/* Persists the snapshot anchor/commitment keys and the header evidence record
 * in the original order; false on the first failure. */
static bool cec_persist_snapshot_metadata(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_snapshot_meta *snapshot,
    const struct chain_evidence_record *header)
{
    return persist_i64(authority, "cec.snapshot_anchor_height",
                       snapshot->anchor_height) &&
           persist_blob(authority, "cec.snapshot_anchor_hash",
                        snapshot->anchor_hash.data, 32) &&
           persist_blob(authority, "cec.snapshot_utxo_sha3",
                        snapshot->utxo_sha3.data, 32) &&
           persist_i64(authority, "cec.full_validation_origin",
                       CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT) &&
           persist_i64(authority, "cec.snapshot_validated", 0) &&
           persist_i64(authority, "cec.publish_state",
                       CEC_PUBLISH_NOT_PUBLISHABLE) &&
           persist_i64(authority, "cec.background_validation_height", 0) &&
           persist_blob(authority, "cec.snapshot_chainwork",
                        snapshot->chainwork, 32) &&
           persist_blob(authority, "cec.snapshot_mmb_root",
                        snapshot->mmb_root, 32) &&
           persist_i64(authority, "cec.snapshot_utxo_count",
                       (int64_t)snapshot->utxo_count) &&
           persist_i64(authority, "cec.snapshot_schema_version",
                       snapshot->schema_version) &&
           persist_i64(authority, "cec.snapshot_finality_depth",
                       snapshot->finality_depth) &&
           chain_evidence_store_persist(authority, "cec.header_chain_evidence", header).ok;
}

enum chain_evidence_controller_result chain_evidence_controller_import_snapshot_evidence(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_snapshot_meta *snapshot)
{
    if (!authority || !snapshot)
        return CEC_REJECTED_NULL_ARG;
    if (authority->state == CEC_CONTRADICTION_FROZEN)
        return CEC_REJECTED_FROZEN;
    if (cec_snapshot_meta_invalid(snapshot)) {
        chain_evidence_controller_freeze(authority, "snapshot manifest has invalid verified evidence");
        return CEC_REJECTED_BAD_PROOF;
    }
    if (cec_snapshot_anchor_regresses(authority, snapshot->anchor_height)) {
        chain_evidence_controller_freeze(
            authority, "snapshot anchor height regressed or is malformed");
        return CEC_REJECTED_BAD_PROOF;
    }

    struct chain_evidence_record header = {
        .source_class = CEC_SOURCE_CLASS_SNAPSHOT,
        .publish_state = CEC_PUBLISH_LOCAL_EVIDENCE,
        .header_ancestry_linked = snapshot->verified.header_ancestry_linked,
        .chainwork_recomputed = snapshot->verified.chainwork_recomputed,
        .nakamoto_selected_best_work =
            snapshot->verified.nakamoto_selected_best_work,
    };

    enum chain_evidence_controller_state old_state = authority->state;
    bool metadata_saved = false, producer_saved = false;
    if (cec_savepoint_begin(authority->ndb)) {
        metadata_saved = cec_persist_snapshot_metadata(authority, snapshot, &header);
        producer_saved = metadata_saved &&
            (!snapshot->producer ||
             persist_blob(authority, "cec.snapshot_producer", snapshot->producer,
                          strlen(snapshot->producer) + 1));
        bool saved = producer_saved &&
            chain_evidence_store_persist(authority, "cec.snapshot_evidence",
                                         &snapshot->verified).ok &&
            persist_state(authority, CEC_SNAPSHOT_UTXO_HASH_VERIFIED);
        if (cec_savepoint_end(authority->ndb, saved))
            return CEC_OK;
    }
    authority->state = old_state;
    if (!metadata_saved)
        chain_evidence_controller_freeze(authority, "snapshot metadata persistence failed");
    else if (!producer_saved)
        chain_evidence_controller_freeze(authority, "snapshot producer persistence failed");
    return CEC_REJECTED_PERSIST;
}

static bool state_allows_tip_promotion(enum chain_evidence_controller_state state)
{
    return state == CEC_EMPTY ||
           state == CEC_HEADERS_WORK_VALIDATED ||
           state == CEC_SNAPSHOT_UTXO_HASH_VERIFIED ||
           state == CEC_TIP_FOLLOWING ||
           state == CEC_BACKGROUND_VALIDATING ||
           state == CEC_FULLY_VALIDATED;
}

static void cec_restore_csr_view(struct chain_state_repository *csr,
                                 struct block_index *old_tip,
                                 struct block_index *old_header,
                                 const struct uint256 *old_coins_best)
{
    if (!csr_restore_in_memory_view(csr, old_tip, old_header, old_coins_best))
        LOG_ERROR("cec", "failed to restore CSR view after tip persistence failure");
}

int chain_evidence_clamp_coins_height_to_frontier(
    struct chain_evidence_controller *authority, int requested_height)
{
    /* wave-3 delete (with the cec.coins_best_block_height int twin): the
     * clamp + the twin exist only to keep a duplicate height honest. */
    if (!authority || !authority->csr)
        return requested_height;

    /* Clamp directly to the DERIVED coins-best height when
     * coins_applied_height is present — drops the in-memory-cache ->
     * block_map roundtrip. Legacy body unchanged on !found. */
    {
        int32_t d_h = -1;
        if (reducer_frontier_derive_coins_best_now(&d_h, NULL, NULL)) {
            if (d_h < 0 || d_h >= requested_height)
                return requested_height;
            LOG_WARN("cec",
                     "[cec] Guard A: clamping cec.coins_best_block_height "
                     "%d -> %d (derived coins-best, coins_kv authority)",
                     requested_height, d_h);
            return d_h;
        }
    }

    if (!authority->csr->block_map || !authority->csr->coins_tip)
        return requested_height;
    struct uint256 coins_hash;
    memset(&coins_hash, 0, sizeof(coins_hash));
    coins_view_cache_get_best_block(authority->csr->coins_tip, &coins_hash);
    if (uint256_is_null(&coins_hash))
        return requested_height;
    struct block_index *cb =
        block_map_find(authority->csr->block_map, &coins_hash);
    if (!cb || cb->nHeight < 0 || cb->nHeight >= requested_height)
        return requested_height;
    LOG_WARN("cec",
             "[cec] Guard A: clamping cec.coins_best_block_height %d -> %d "
             "(genuine coins frontier = height of coins_best_block)",
             requested_height, cb->nHeight);
    return cb->nHeight;
}

static void cec_capture_csr_view(struct chain_evidence_controller *authority,
                                 struct block_index **old_tip,
                                 struct block_index **old_header,
                                 struct uint256 *old_coins_best)
{
    if (!authority->csr)
        return;
    if (authority->csr->chain_active)
        *old_tip = active_chain_tip(authority->csr->chain_active);
    if (authority->csr->pindex_best_hdr)
        *old_header = *authority->csr->pindex_best_hdr;
    if (authority->csr->coins_tip)
        coins_view_cache_get_best_block(authority->csr->coins_tip,
                                        old_coins_best);
}

/* Persists the active-tip evidence keys in the original order; false on the
 * first failure. */
static bool cec_persist_tip_evidence(struct chain_evidence_controller *authority,
                                     const struct chain_evidence_controller_tip_request *request,
                                     const struct chain_evidence_record *verified)
{
    return chain_evidence_controller_mark_block_evidence(
               authority, request->new_tip->phashBlock, verified).ok &&
           persist_blob(authority, "cec.active_tip_hash",
                        request->new_tip->phashBlock->data, 32) &&
           persist_i64(authority, "cec.active_tip_height",
                       request->new_tip->nHeight) &&
           persist_i64(authority, "cec.coins_best_block_height",
                       chain_evidence_clamp_coins_height_to_frontier(
                           authority, request->new_tip->nHeight)) &&
           persist_i64(authority, "cec.utxo_max_height",
                       request->utxo_max_height) &&
           persist_i64(authority, "cec.publish_state",
                       CEC_PUBLISH_LOCAL_EVIDENCE) &&
           persist_i64(authority, "cec.active_tip_source_class",
                       verified->source_class) &&
           chain_evidence_store_persist(authority, "cec.block_index_evidence_state",
                            verified).ok &&
           chain_evidence_store_persist(authority, "cec.active_tip_evidence",
                            verified).ok;
}

static enum csr_result cec_commit_tip_to_csr(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_tip_request *request)
{
    /* When the new tip is below the current active tip, this "promotion" is in
     * fact a reducer unwind during sibling-fork reorg recovery. The evidence
     * controller has
     * already vetted the new tip via chain_evidence_record; pass that
     * authority through to CSR as a rollback authorization so the
     * UTXO-orphan-rows guard (csr step 7) doesn't reject the legitimate
     * rollback. Without this, sibling_fork_rollback wedges at the
     * disconnect step with utxo_delta_too_big.
     *
     * Use active_chain_height() rather than old_tip pointer for the
     * comparison. After a body-pull anchor promotion that walked back
     * through unlinked pprev pointers, c->chain[c->height] can be NULL
     * while c->height is non-negative — `active_chain_tip()` returns
     * NULL in that phantom state, but CSR step 7 still computes
     * from_height from `active_chain_height()` and fires the
     * orphan-rows guard. Comparing against the height field directly
     * closes the gap. */
    int old_active_height = (authority->csr && authority->csr->chain_active)
        ? active_chain_height(authority->csr->chain_active)
        : -1;
    struct chain_state_rollback_authorization rollback_auth = {
        .source = CSR_ROLLBACK_SOURCE_VALIDATION,
        .decision = POLICY_ALLOW,
        .from_height = (int64_t)old_active_height,
        .to_height = request->new_tip->nHeight,
        .max_depth = INT64_MAX,
        .evidence_class = "evidence_controller_vouched_rollback",
        .reason = request->reason ? request->reason
                                  : "chain_evidence_controller.promote_tip",
    };
    bool is_rollback = (old_active_height >= 0 &&
                        request->new_tip->nHeight < old_active_height);

    struct chain_state_commit commit = {
        .new_tip = request->new_tip,
        .new_coins_best = *request->new_tip->phashBlock,
        .expected_utxo_count = 0,
        .update_header_tip = request->update_header_tip,
        .persist_coins_best = true,
        .rollback_auth = is_rollback ? &rollback_auth : NULL,
        .wallet_scan_height = -1,
        .reason = request->reason ? request->reason : "chain_evidence_controller.promote_tip",
    };
    return csr_commit_tip(authority->csr, &commit);
}

static bool cec_tip_request_malformed(
    const struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_tip_request *request)
{
    return !authority || !request || !request->new_tip ||
           !request->new_tip->phashBlock;
}

static bool cec_tip_heights_invalid(
    const struct chain_evidence_controller_tip_request *request)
{
    return request->new_tip->nHeight < 0 || request->utxo_max_height < 0;
}

static void cec_default_tip_evidence(struct chain_evidence_record *verified)
{
    if (verified->source_class == CEC_SOURCE_CLASS_UNKNOWN)
        verified->source_class = CEC_SOURCE_CLASS_NATIVE_P2P;
    if (verified->publish_state == CEC_PUBLISH_NOT_PUBLISHABLE)
        verified->publish_state = CEC_PUBLISH_LOCAL_EVIDENCE;
}

static enum chain_evidence_controller_state cec_tip_next_state(
    enum chain_evidence_controller_state old_state)
{
    if (old_state == CEC_EMPTY ||
        old_state == CEC_SNAPSHOT_UTXO_HASH_VERIFIED ||
        old_state == CEC_HEADERS_WORK_VALIDATED)
        return CEC_TIP_FOLLOWING;
    return old_state;
}

/* The EARNED transition (genesis walk): called by the earn writer inside its
 * own node.db transaction, under the evidence write lock, after the tip hash
 * and both flags were checked. Advances ONLY EMPTY and HEADERS_WORK_VALIDATED,
 * via cec_tip_next_state exactly as promote_tip does, and persists the same
 * cec.sync_state key. SNAPSHOT_UTXO_HASH_VERIFIED (which cec_tip_next_state
 * also advances) and every other state are left untouched, so the assisted
 * path is unchanged. promote_tip does not write cec.header_chain_evidence
 * (only snapshot import does), so there is nothing else to persist. The
 * caller restores *previous_state if its transaction then fails to commit. */
bool chain_evidence_controller_advance_earned_tip_state(
    struct chain_evidence_controller *authority,
    enum chain_evidence_controller_state *previous_state)
{
    if (!authority || !authority->ndb || !previous_state) {
        LOG_WARN("cec", "earned tip state: bad args");
        return false;
    }
    (void)chain_evidence_controller_load_state_readonly(authority);
    *previous_state = authority->state;
    if (authority->state != CEC_EMPTY &&
        authority->state != CEC_HEADERS_WORK_VALIDATED)
        return true;
    enum chain_evidence_controller_state next =
        cec_tip_next_state(authority->state);
    const char *name = chain_evidence_controller_state_name(next);
    if (!persist_blob(authority, "cec.sync_state", name, strlen(name) + 1)) {
        LOG_WARN("cec", "earned tip state: persist failed state=%s", name);
        return false;
    }
    authority->state = next;
    return true;
}

static bool cec_outer_txn_open(struct chain_evidence_controller *authority)
{
    struct node_db_status status = {0};
    if (authority->ndb)
        node_db_get_status(authority->ndb, &status);
    return status.tx_open;
}

/* Persists the tip evidence, then the new sync_state when it changes. */
static bool cec_persist_tip_and_state(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_tip_request *request,
    const struct chain_evidence_record *verified,
    enum chain_evidence_controller_state old_state,
    enum chain_evidence_controller_state next_state)
{
    bool persisted = cec_persist_tip_evidence(authority, request, verified);
    if (persisted && next_state != old_state) {
        const char *name = chain_evidence_controller_state_name(next_state);
        persisted = persist_blob(authority, "cec.sync_state",
                                 name, strlen(name) + 1);
    }
    return persisted;
}

#ifdef ZCL_TESTING
/* Consumes the one-shot test hook; true when the forced failure fired. */
static bool cec_test_forced_commit_failure(
    struct chain_evidence_controller *authority,
    struct block_index *old_tip, struct block_index *old_header,
    const struct uint256 *old_coins_best,
    enum chain_evidence_controller_state old_state)
{
    if (!g_cec_test_fail_commit_after_csr)
        return false;
    g_cec_test_fail_commit_after_csr = false;
    chain_evidence_controller_freeze(authority,
        "test-forced tip promotion evidence transaction commit failure after csr commit");
    cec_restore_csr_view(authority->csr, old_tip, old_header,
                         old_coins_best);
    authority->state = old_state;
    return true;
}
#endif

enum chain_evidence_controller_result chain_evidence_controller_promote_tip(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_controller_tip_request *request)
{
    if (cec_tip_request_malformed(authority, request))
        return CEC_REJECTED_NULL_ARG;
    if (authority->state == CEC_CONTRADICTION_FROZEN)
        return CEC_REJECTED_FROZEN;
    if (!state_allows_tip_promotion(authority->state))
        return CEC_REJECTED_BAD_STATE;
    if (cec_tip_heights_invalid(request)) {
        chain_evidence_controller_freeze(
            authority, "tip promotion has a negative evidence height");
        return CEC_REJECTED_BAD_PROOF;
    }
    struct chain_evidence_record verified = request->verified;
    cec_default_tip_evidence(&verified);

    if (!chain_evidence_record_has_block_index_required(&verified)) {
        /* Don't freeze the controller on a missing-flag record: during
         * genesis-up sync the evidence flags (header_ancestry_linked,
         * chainwork_recomputed, nakamoto_selected_best_work,
         * block_bytes_hash_checked) can be temporarily missing on a
         * re-arrival of a block whose evidence record was constructed
         * before all the flags were stamped — e.g. a stale cached
         * record from a prior reorg disconnect, or a worker-thread
         * race that constructs the record before block_index_integrity
         * has finished marking it. Permanent freeze on this transient
         * shape blocks the chain
         * forever. The actual integrity of new_tip is checked further
         * down by csr_validate_locked (tip-in-index, hash-match,
         * sql-cross-check) before the commit lands. Returning
         * INCOMPLETE_INDEX_EVIDENCE without freeze lets the caller
         * retry on the next pass once the evidence record is rebuilt. */
        LOG_WARN("cec", "[cec] tip promotion missing block-index evidence " "(transient) h=%d ancestry=%d work=%d nakamoto=%d " "bytes=%d — controller stays in state=%s for retry", request->new_tip->nHeight, verified.header_ancestry_linked, verified.chainwork_recomputed, verified.nakamoto_selected_best_work, verified.block_bytes_hash_checked, chain_evidence_controller_state_name(authority->state));
        return CEC_REJECTED_INCOMPLETE_INDEX_EVIDENCE;
    }
    if (request->utxo_max_height > request->new_tip->nHeight) {
        chain_evidence_controller_freeze(authority,
            "utxo height exceeds evidenced block-index height");
        return CEC_REJECTED_UTXO_AHEAD_OF_INDEX;
    }
    if (!authority->ndb) {
        chain_evidence_controller_freeze(authority,
            "tip promotion has no evidence persistence target");
        return CEC_REJECTED_PERSIST;
    }

    struct block_index *old_tip = NULL;
    struct block_index *old_header = NULL;
    struct uint256 old_coins_best;
    memset(&old_coins_best, 0, sizeof(old_coins_best));
    cec_capture_csr_view(authority, &old_tip, &old_header, &old_coins_best);

    enum chain_evidence_controller_state old_state = authority->state;
    enum chain_evidence_controller_state next_state =
        cec_tip_next_state(old_state);

    /* chain_advance opens a node.db transaction at its step 3 BEFORE
     * calling process_block_commit_tip which routes here. db_txn_begin
     * correctly refuses nesting and returns NULL. Detect the outer
     * transaction and skip our own DB_TXN_SCOPE: the persist calls
     * below will join the existing transaction, and the caller's
     * commit/rollback will atomically close both our evidence
     * persistence AND the block-index write.
     *
     * When no outer txn exists (e.g. standalone csr_commit_tip from a
     * test or boot anchor promote), open our own and commit at end.
     * The cleanup attribute auto-rollbacks our owned txn if we early-
     * return without calling db_txn_commit. db_txn_auto_rollback is a
     * no-op on NULL handles, so the outer-txn case is safe. */
    bool outer_txn_present = cec_outer_txn_open(authority);
    __attribute__((cleanup(db_txn_auto_rollback)))
    struct db_txn *txn = NULL;
    if (!outer_txn_present) {
        txn = db_txn_begin(authority->ndb, "cec.promote_tip");
        if (!txn) {
            LOG_WARN("cec", "[cec] tip promotion txn open failed (transient) h=%d", request->new_tip->nHeight);
            return CEC_REJECTED_PERSIST;
        }
    }

    bool persisted = cec_persist_tip_and_state(authority, request, &verified,
                                               old_state, next_state);
    if (!persisted) {
        /* Persistence failure is transient (SQLite contention,
         * mid-write commit clash, etc.) — NOT a chain-state
         * contradiction. Do not freeze: that sets
         * state=CEC_CONTRADICTION_FROZEN permanently, rejecting EVERY
         * subsequent commit with "(frozen)" and wedging the node on
         * the first sqlite hiccup. The wedge was reproducible on
         * fresh-datadir genesis-up sync at h=3 where the first persist
         * failed once and the chain never advanced again. Freeze is
         * reserved for true contradictions (evidence integrity
         * violations, snapshot/index disagreement). Caller retries on
         * REJECTED_PERSIST. */
        LOG_WARN("cec", "[cec] tip promotion persist failure (transient) h=%d — " "controller stays in state=%s for retry", request->new_tip->nHeight, chain_evidence_controller_state_name(old_state));
        event_emitf(EV_CHAIN_TIP_REJECTED, 0,
                    "code=cec_persist_transient h=%d",
                    request->new_tip->nHeight);
        authority->state = old_state;
        return CEC_REJECTED_PERSIST;
    }

    enum csr_result csr = cec_commit_tip_to_csr(authority, request);
    if (csr != CSR_OK) {
        /* CSR rejections are typically transient or recoverable
         * (stale_index when block_index races ahead of active_chain,
         * utxo_delta_too_big when rollback auth missing — those
         * legitimate cases are fixed at the CSR layer). Freezing the
         * controller on any remaining CSR rejection wedges the node
         * for the rest of the process lifetime even though the
         * underlying issue might clear in the next pass. Restore
         * old_state and return CEC_REJECTED_CSR; the caller retries. */
        LOG_WARN("cec", "[cec] csr rejected tip promotion h=%d reason=%s — " "controller stays in state=%s for retry", request->new_tip->nHeight, csr_result_name(csr), chain_evidence_controller_state_name(old_state));
        authority->state = old_state;
        return CEC_REJECTED_CSR;
    }

#ifdef ZCL_TESTING
    if (cec_test_forced_commit_failure(authority, old_tip, old_header,
                                       &old_coins_best, old_state))
        return CEC_REJECTED_PERSIST;
#endif

    /* Commit our txn only if we opened it ourselves. The outer caller
     * (chain_advance) is responsible for committing its own txn after
     * our writes land in it. */
    if (txn && !db_txn_commit(txn)) {
        chain_evidence_controller_freeze(authority,
            "tip promotion evidence transaction commit failed after csr commit");
        cec_restore_csr_view(authority->csr, old_tip, old_header,
                             &old_coins_best);
        authority->state = old_state;
        return CEC_REJECTED_PERSIST;
    }
    authority->state = next_state;
    return CEC_OK;
}



/* True when the node holds assisted-snapshot metadata (anchor height or the
 * assisted full-validation origin), with or without its evidence record. */
static bool cec_snapshot_metadata_present(struct chain_evidence_controller *authority)
{
    int64_t snapshot_anchor_height = -1;
    int64_t persisted_origin = CEC_FULL_VALIDATION_UNKNOWN;
    bool snapshot_metadata_present = authority->ndb &&
        node_db_state_get_int(authority->ndb, "cec.snapshot_anchor_height",
                              &snapshot_anchor_height);
    if (authority->ndb &&
        node_db_state_get_int(authority->ndb, "cec.full_validation_origin",
                              &persisted_origin) &&
        persisted_origin == CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT)
        snapshot_metadata_present = true;
    return snapshot_metadata_present;
}

static bool cec_snapshot_commitment_mismatch(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3,
    const struct chain_evidence_record *snapshot_evidence)
{
    struct uint256 expected;
    memset(&expected, 0, sizeof(expected));
    return !authority->ndb ||
           !cec_read_private_marker(authority->ndb, "cec.snapshot_utxo_sha3",
                                    expected.data, sizeof(expected.data)) ||
           !cec_hash_equal(expected.data, utxo_sha3->data) ||
           !chain_evidence_record_has_snapshot_required(snapshot_evidence);
}

static bool cec_persist_snapshot_fully_validated(
    struct chain_evidence_controller *authority,
    const struct chain_evidence_record *snapshot_evidence)
{
    enum chain_evidence_controller_state old_state = authority->state;
    if (!cec_savepoint_begin(authority->ndb))
        return false; // raw-return-ok: savepoint begin logs its own failure
    bool saved = persist_i64(authority, "cec.snapshot_validated", 1) &&
                 chain_evidence_store_persist(
                     authority, "cec.snapshot_evidence", snapshot_evidence).ok &&
                 persist_i64(authority, "cec.full_validation_origin",
                             CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT) &&
                 persist_state(authority, CEC_FULLY_VALIDATED);
    if (cec_savepoint_end(authority->ndb, saved))
        return true;
    authority->state = old_state;
    return false;
}

static bool cec_genesis_tip_evidence_unusable(
    const struct zcl_result *active_tip_loaded,
    const struct chain_evidence_record *active_tip_evidence)
{
    return !active_tip_loaded->ok ||
           !chain_evidence_record_has_block_index_required(
               active_tip_evidence) ||
           (active_tip_evidence->source_class != CEC_SOURCE_CLASS_NATIVE_P2P &&
            active_tip_evidence->source_class != CEC_SOURCE_CLASS_LOCAL_IMPORT);
}

static bool cec_complete_private_cursor(const struct bg_validation_store_port *store,
                                        int *progress)
{
    int64_t skips = -1, version = -1;
    return store->load_progress(store->self, progress) && *progress >= 0 &&
           store->load_coverage_version(store->self, &version) &&
           version == BG_VALIDATION_PRIVATE_COVERAGE_VERSION &&
           store->load_skips(store->self, &skips) && skips == 0;
}

/* The background service and CEC publish in separate transactions. Recheck
 * the stored witness inside the CEC publication transaction. A missing
 * record (including an interrupted background save) withholds the claim. */
static bool cec_private_witness_matches_tip(struct node_db *ndb, struct uint256 *tip, bool require_served)
{
    struct bg_validation_store_port store;
    int progress = -1, witness_height = -1;
    int64_t witness_version = -1, tip_height = -1;
    uint8_t witness_hash[32];
    if (!bg_validation_store_sqlite_bind(ndb, &store) ||
        !cec_complete_private_cursor(&store, &progress) ||
        !store.load_witness(store.self, &witness_height, witness_hash, &witness_version))
        return false; // raw-return-ok: missing durable prefix evidence
    if (!cec_read_private_marker(ndb, "cec.active_tip_height", &tip_height, sizeof tip_height) ||
        !cec_read_private_marker(ndb, "cec.active_tip_hash", tip->data, sizeof tip->data))
        return false; // raw-return-ok: missing durable tip identity
    return progress == witness_height &&
           tip_height == witness_height &&
           (!require_served || cec_served_private_tip_is(witness_height, tip)) &&
           witness_version == BG_VALIDATION_PRIVATE_COVERAGE_VERSION &&
           cec_hash_equal(tip->data, witness_hash);
}

bool cec_private_coverage_required(void)
{
    const struct chain_research_descriptor *a = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    const struct chain_research_descriptor *b = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    return (a && chain_params_get() == a->chain) || (b && chain_params_get() == b->chain);
}

static bool cec_nonzero_persisted_hash(struct node_db *ndb, const char *key)
{
    struct uint256 hash;
    return cec_read_private_marker(ndb, key, hash.data, sizeof hash.data) &&
           u256_nonzero(&hash);
}

static bool cec_private_assisted_publication_valid(struct node_db *ndb)
{
    struct chain_evidence_record rec = {0};
    int64_t validated = 0, anchor_height = -1;
    return cec_read_private_marker(ndb, "cec.snapshot_validated", &validated, sizeof validated) &&
           validated == 1 &&
           cec_read_private_marker(ndb, "cec.snapshot_anchor_height", &anchor_height, sizeof anchor_height) &&
           anchor_height >= 0 &&
           cec_nonzero_persisted_hash(ndb, "cec.snapshot_anchor_hash") &&
           cec_nonzero_persisted_hash(ndb, "cec.snapshot_utxo_sha3") &&
           cec_authoritative_store_load(ndb, "cec.snapshot_evidence", &rec).ok &&
           rec.full_validation_complete && chain_evidence_record_has_snapshot_required(&rec);
}

/* A private genesis claim earns its version in the CEC transaction. A
 * newer BG cursor alone cannot upgrade a previously published claim. */
bool cec_private_genesis_claim_stale(struct node_db *ndb)
{
    int64_t origin = CEC_FULL_VALIDATION_UNKNOWN;
    int64_t version = 0;
    struct uint256 witness_tip, published_tip;
    if (!cec_private_coverage_required())
        return false; // raw-return-ok: private coverage rules apply only to the selected private profile
    if (cec_read_private_marker(ndb, "cec.full_validation_origin", &origin, sizeof origin) &&
        origin == CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT)
        return !cec_private_assisted_publication_valid(ndb);
    return origin != CEC_FULL_VALIDATION_GENESIS_HISTORY ||
           !cec_read_private_marker(ndb, "cec.genesis_coverage_version", &version, sizeof version) ||
           version != BG_VALIDATION_PRIVATE_COVERAGE_VERSION ||
           !cec_private_witness_matches_tip(ndb, &witness_tip, false) ||
           !cec_read_private_marker(ndb, "cec.genesis_coverage_tip", published_tip.data, sizeof published_tip.data) ||
           !cec_hash_equal(published_tip.data, witness_tip.data);
}

static bool cec_persist_genesis_fully_validated(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *private_tip,
    const struct chain_evidence_record *active_tip_evidence)
{
    if (private_tip &&
        (!persist_i64(authority, "cec.genesis_coverage_version", BG_VALIDATION_PRIVATE_COVERAGE_VERSION) ||
         !persist_blob(authority, "cec.genesis_coverage_tip", private_tip->data, sizeof private_tip->data)))
        return false; // raw-return-ok: enclosing publication rolls back
    return persist_blob(authority, "cec.full_history_utxo_sha3",
                        utxo_sha3->data, 32) &&
           chain_evidence_store_persist(
               authority, "cec.active_tip_evidence", active_tip_evidence).ok &&
           persist_i64(authority, "cec.full_validation_origin",
                       CEC_FULL_VALIDATION_GENESIS_HISTORY) &&
           persist_state(authority, CEC_FULLY_VALIDATED);
}

enum cec_genesis_mark_outcome {
    CEC_GENESIS_MARK_OK,
    CEC_GENESIS_MARK_TIP_MOVED,
    CEC_GENESIS_MARK_INCOMPLETE,
    CEC_GENESIS_MARK_UNUSABLE,
    CEC_GENESIS_MARK_PERSIST,
};

static bool cec_persisted_tip_is(struct chain_evidence_controller *authority,
                                 const struct uint256 *tip_hash)
{
    uint8_t persisted[32];
    return cec_read_private_marker(authority->ndb, "cec.active_tip_hash",
                                   persisted, sizeof(persisted)) &&
           cec_hash_equal(persisted, tip_hash->data);
}

static enum cec_genesis_mark_outcome cec_stamp_genesis_tip(
    struct chain_evidence_controller *authority, const struct uint256 *utxo_sha3,
    const struct uint256 *private_tip)
{
    struct chain_evidence_record rec = {0};
    struct zcl_result loaded = cec_authoritative_store_load(
        authority->ndb, "cec.active_tip_evidence", &rec);
    if (cec_genesis_tip_evidence_unusable(&loaded, &rec))
        return CEC_GENESIS_MARK_UNUSABLE;
    rec.full_validation_complete = true;
    if (!cec_persist_genesis_fully_validated(authority, utxo_sha3, private_tip, &rec))
        return CEC_GENESIS_MARK_PERSIST;
    return CEC_GENESIS_MARK_OK;
}

/* The genesis publication read-check-write in ONE transaction, so the record
 * it checks is the record it stamps. With `tip_hash` the persisted active
 * tip must still name it, else TIP_MOVED (retryable: nothing is written and
 * nothing freezes). The caller freezes on UNUSABLE after the transaction has
 * rolled back, so the freeze record is not itself rolled back. */
static enum cec_genesis_mark_outcome cec_mark_genesis_locked(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *tip_hash)
{
    struct node_db_status st = {0};
    node_db_get_status(authority->ndb, &st);
    /* Tip-bound publication never joins another writer's transaction (see
     * the evidence write lock order in the header): refuse, retry later. */
    bool private = cec_private_coverage_required();
    if ((private || tip_hash) && st.tx_open)
        return CEC_GENESIS_MARK_PERSIST;
    __attribute__((cleanup(db_txn_auto_rollback)))
    struct db_txn *txn = NULL;
    if (!st.tx_open)
        txn = db_txn_begin(authority->ndb, "cec.mark_fully_validated_genesis");
    if (!st.tx_open && !txn)
        return CEC_GENESIS_MARK_PERSIST;
    if (tip_hash && !cec_persisted_tip_is(authority, tip_hash))
        return CEC_GENESIS_MARK_TIP_MOVED;
    struct uint256 witness_tip;
    if (private && !cec_private_witness_matches_tip(authority->ndb, &witness_tip, true))
        return CEC_GENESIS_MARK_INCOMPLETE;
    enum cec_genesis_mark_outcome stamped = cec_stamp_genesis_tip(
        authority, utxo_sha3, private ? &witness_tip : NULL);
    if (stamped != CEC_GENESIS_MARK_OK) return stamped;
    if (txn && !db_txn_commit(txn))
        return CEC_GENESIS_MARK_PERSIST;
    return CEC_GENESIS_MARK_OK;
}

static enum cec_genesis_mark_outcome cec_mark_genesis_in_txn(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *tip_hash)
{
    chain_evidence_write_lock();
    enum cec_genesis_mark_outcome out =
        cec_mark_genesis_locked(authority, utxo_sha3, tip_hash);
    chain_evidence_write_unlock();
    return out;
}

static enum chain_evidence_controller_result cec_mark_genesis(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *tip_hash)
{
    switch (cec_mark_genesis_in_txn(authority, utxo_sha3, tip_hash)) {
    case CEC_GENESIS_MARK_OK:
        return CEC_OK;
    case CEC_GENESIS_MARK_TIP_MOVED:
        return CEC_REJECTED_TIP_MOVED;
    case CEC_GENESIS_MARK_INCOMPLETE:
        return CEC_REJECTED_BAD_PROOF;
    case CEC_GENESIS_MARK_UNUSABLE:
        chain_evidence_controller_freeze(
            authority,
            "genesis full validation missing local active-tip evidence");
        return CEC_REJECTED_BAD_PROOF;
    case CEC_GENESIS_MARK_PERSIST:
        break;
    }
    return CEC_REJECTED_PERSIST;
}

/* The one publication body. `tip_hash` NULL keeps the historical contract;
 * non-NULL (genesis path) binds the publication to that exact persisted
 * active tip and answers a moved tip with the retryable TIP_MOVED. */
static enum chain_evidence_controller_result cec_mark_fully_validated_impl(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *tip_hash)
{
    struct chain_evidence_record snapshot_evidence;
    struct zcl_result snapshot_loaded;
    bool snapshot_metadata_present = false;

    if (!authority || !utxo_sha3)
        return CEC_REJECTED_NULL_ARG;
    if (authority->state == CEC_CONTRADICTION_FROZEN)
        return CEC_REJECTED_FROZEN;
    if (!u256_nonzero(utxo_sha3)) {
        chain_evidence_controller_freeze(
            authority, "full validation UTXO commitment is zero");
        return CEC_REJECTED_BAD_PROOF;
    }

    memset(&snapshot_evidence, 0, sizeof(snapshot_evidence));
    snapshot_loaded = cec_authoritative_store_load(
        authority->ndb, "cec.snapshot_evidence", &snapshot_evidence);
    snapshot_metadata_present = cec_snapshot_metadata_present(authority);

    if (snapshot_loaded.ok) {
        /* Assisted promotion remains bound to the exact imported state and
         * its durable proof record.  A state enum or caller assertion alone
         * can never launder peer/release-assisted state into sovereignty. */
        if (cec_snapshot_commitment_mismatch(authority, utxo_sha3,
                                             &snapshot_evidence)) {
            chain_evidence_controller_freeze(
                authority,
                "background validation snapshot evidence mismatch");
            return CEC_REJECTED_BAD_PROOF;
        }
        snapshot_evidence.full_validation_complete = true;
        if (!cec_persist_snapshot_fully_validated(authority, &snapshot_evidence))
            return CEC_REJECTED_PERSIST;
        return CEC_OK;
    }

    /* Snapshot metadata without its evidence record is an interrupted or
     * corrupted assisted mode, not a genesis fold.  Fail closed instead of
     * falling through to the sovereign path. */
    if (snapshot_loaded.code != -3 || snapshot_metadata_present) {
        chain_evidence_controller_freeze(
            authority, "full validation missing or invalid snapshot evidence record");
        return CEC_REJECTED_PERSIST;
    }

    /* A genuine genesis/full-history campaign has no snapshot record.  It
     * must, however, terminate at a locally publishable active tip whose
     * ancestry, work selection and bytes have all been checked.  The caller
     * of this authority boundary attests that the fold covered genesis..tip;
     * the exact resulting UTXO commitment is persisted below. */
    if (authority->state != CEC_TIP_FOLLOWING &&
        authority->state != CEC_BACKGROUND_VALIDATING &&
        authority->state != CEC_FULLY_VALIDATED) {
        chain_evidence_controller_freeze(
            authority, "genesis full validation requested from invalid state");
        return CEC_REJECTED_BAD_STATE;
    }
    return cec_mark_genesis(authority, utxo_sha3, tip_hash);
}

enum chain_evidence_controller_result chain_evidence_controller_mark_fully_validated(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3)
{
    return cec_mark_fully_validated_impl(authority, utxo_sha3, NULL);
}

enum chain_evidence_controller_result
chain_evidence_controller_mark_fully_validated_at_tip(
    struct chain_evidence_controller *authority,
    const struct uint256 *utxo_sha3, const struct uint256 *tip_hash)
{
    if (!tip_hash)
        return CEC_REJECTED_NULL_ARG;
    return cec_mark_fully_validated_impl(authority, utxo_sha3, tip_hash);
}
