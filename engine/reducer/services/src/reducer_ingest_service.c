/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Reducer-ingest service — the synchronous block-intake path that drives the
 * staged Job pipeline as the authoritative chain-advance engine.
 *
 * This is the single responsibility split out of chain_activation_service.c
 * (which keeps the activation state machine). The reducer wrapper drives the
 * eight staged-Job step bodies and the stateless check_block gate, then reads
 * back the verdict from the freshly-written stage log rows. Public entry
 * points (reducer_is_authoritative / reducer_ingest_block) are declared in
 * services/chain_activation_service.h and keep identical names/signatures.
 * The drain core + the kick entry points (reducer_kick /
 * reducer_kick_unbudgeted / reducer_drain_to_convergence*) live in the sibling
 * reducer_drain.c — this file keeps only the block-intake path. */

// one-result-type-ok:reducer-drive-counts
/* The reducer entry points return advance-counts / authority bools; a
 * failure surfaces via the stage FATAL latch + EV_OPERATOR_NEEDED, not a
 * return-value reason (same rationale as the parent chain_activation_service.c). */

#include "services/chain_activation_service.h"
#include "conditions/block_height_census.h"
#include "services/reducer_ingest_service.h"
#include "services/reducer_drain.h"
#include "services/research_rules_gate.h"
#include "services/research_block_size.h"
#include "chain/chainparams.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "event/event.h"
#include "core/utiltime.h"
#include "platform/time_compat.h"
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>

#include "util/log_macros.h"
#include "util/boot_progress.h"
#include "util/hw_profile.h"  /* hw_profile_drain_batch_effective (K3 lever) */
#include "util/reducer_drive_guard.h"
#include "util/util.h"  /* GetDataDir */

/* ── Reducer-as-ingest includes ─────────────────────────────────────
 * The synchronous reducer wrapper drives the staged Job pipeline and the
 * stateless check_block gate, then reads back the verdict from the
 * freshly-written stage log rows. */
#include "consensus/validation.h"
#include "validation/check_block.h"
#include "primitives/block.h"
#include "chain/chain.h"
#include "core/uint256.h"
#include "storage/progress_store.h"
#include <sqlite3.h>
#include "storage/disk_block_io.h"
#include "services/header_admit_inbox.h"
#include "jobs/header_admit_stage.h"
#include "jobs/validate_headers_stage.h"
#include "jobs/block_header_emit.h"
#include "jobs/body_fetch_stage.h"
#include "jobs/body_persist_stage.h"
#include "jobs/script_validate_stage.h"
#include "jobs/proof_validate_stage.h"
#include "jobs/utxo_apply_stage.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/stage_helpers.h"
#include "jobs/stage_repair.h"  /* header-solution repair-table backfill */
#include "support/log_throttle.h"

static _Atomic int g_last_body_persist_log_height = -1;
static _Atomic uint64_t g_catchup_validated_solution_skip_total;

static bool reducer_should_log_body_persist(int height)
{
    int last = atomic_load_explicit(&g_last_body_persist_log_height,
                                    memory_order_relaxed);
    if (height <= 10 || height % 512 == 0 || height - last >= 512) {
        atomic_store_explicit(&g_last_body_persist_log_height, height,
                              memory_order_relaxed);
        return true;
    }
    return false;
}

bool reducer_is_authoritative(void)
{
    return true;
}

/* A failed validate_headers row whose reason is a pure header-source HASH
 * disagreement (the on-disk/index header pinned at a height differs from the
 * header source we validated) is NOT proof the peer is malicious — at a
 * CONTESTED height it is exactly the signature of a competing valid-PoW fork.
 * Distinguish it from genuinely-invalid reasons (high-hash, invalid-solution,
 * bad-equihash-solution-size, ...) so the ban classification can be softened
 * for the fork case ONLY. Validity is unaffected: a hash-mismatch row never
 * adopts the block here regardless of this classification. */
static bool reducer_reason_is_hash_mismatch(const char *reason)
{
    return reason && reason[0] && strstr(reason, "hash-mismatch") != NULL;
}

/* CONTESTED height = the block_index holds more than one entry at `height`
 * AND at least one of those entries already carries BLOCK_HAVE_DATA (i.e. a
 * real body for a competitor is on disk). That is the structural signature of
 * a fork at the height, distinct from a single pinned bodiless/failed orphan.
 * Read-only height-census lookup; safe under the reducer drive. */
struct reducer_contested_ctx {
    int entries;
    bool any_have_data;
};

static bool reducer_contested_visit(const struct block_index *bi, void *arg)
{
    struct reducer_contested_ctx *ctx = arg;
    ctx->entries++;
    if (bi->nStatus & BLOCK_HAVE_DATA)
        ctx->any_have_data = true;
    return ctx->entries <= 1 || !ctx->any_have_data;
}

static bool reducer_height_is_contested(struct main_state *ms, int height)
{
    if (!ms)
        return false;
    struct reducer_contested_ctx ctx = {0};
    (void)block_height_foreach(ms, height, reducer_contested_visit, &ctx);
    return ctx.entries > 1 && ctx.any_have_data;
}

#ifdef ZCL_TESTING
bool reducer_ingest_height_is_contested_for_testing(struct main_state *ms,
                                                    int height)
{
    return reducer_height_is_contested(ms, height);
}
#endif

static void reducer_format_not_finalized_debug(sqlite3 *pdb, int height,
                                               char *debug, size_t debug_size)
{
    uint64_t tf_cursor = pdb ? stage_cursor_persisted(
        pdb, "tip_finalize", "reducer") : tip_finalize_stage_cursor();
    uint64_t ua_cursor = pdb ? stage_cursor_persisted(
        pdb, "utxo_apply", "reducer") : 0;
    int64_t tf_published = tip_finalize_stage_last_height();
    bool ua_ok = utxo_apply_stage_succeeded_at(height);
    uint8_t witness_hash[32];
    bool tf_hash_witness = pdb &&
        tip_finalize_stage_block_hash_at(pdb, height, witness_hash);
    const char *tf_blocked = tip_finalize_stage_last_blocked_reason();
    snprintf(debug, debug_size,
             "h=%d tf_cursor=%llu tf_published=%lld ua_cursor=%llu "
             "ua_ok=%d tf_hash_witness=%d tf_blocked=%s",
             height, (unsigned long long)tf_cursor,
             (long long)tf_published, (unsigned long long)ua_cursor,
             ua_ok ? 1 : 0, tf_hash_witness ? 1 : 0,
             tf_blocked && tf_blocked[0] ? tf_blocked : "none");
}

/* Map freshly-written stage log rows for `height`/`hash` into `out`. */
static bool reducer_read_back_verdict(struct main_state *ms,
                                      int height,
                                      const struct uint256 *hash,
                                      struct validation_state *out)
{
    sqlite3 *pdb = progress_store_db();

    struct validate_headers_window_report rep;
    if (validate_headers_stage_window_report(height, height, &rep) &&
        rep.failed_count > 0) {
        /* Part B ban softening: at a CONTESTED height (>1 index entry, one
         * with a real body on disk) a header-source hash-mismatch is a
         * competing valid-PoW FORK, not a malicious block. The body already
         * passed the stateless check_block gate (step 1) before reaching this
         * read-back, so PoW/malformedness is NOT the cause. Drop the DoS to 0
         * so the peer serving the real chain is not banned. The block is still
         * NOT adopted (return false) — only the ban classification changes.
         * Genuinely-invalid reasons (high-hash, invalid-solution, ...) keep
         * dos=100; this is download/peer-ban policy, not a validity predicate. */
        int dos = 100;
        if (reducer_reason_is_hash_mismatch(rep.first_fail_reason) &&
            reducer_height_is_contested(ms, height))
            dos = 0;
        validation_state_dos(out, dos, false, REJECT_INVALID,
                             rep.first_fail_reason[0]
                                 ? rep.first_fail_reason
                                 : "header-validation-failed",
                             false, NULL);
        return false;
    }

    /* Convention-aware: "the hash of the block AT height" is witnessed by
     * the finalized row at height-1 OR an anchor row at height
     * (tip_finalize_stage.h). The raw finalized_tip_at(height) read only
     * matched anchor rows here (a finalized row at height carries the
     * LOOKAHEAD hash(height+1)), so a freshly-finalized block was invisible
     * to read-back until the trusted-tip anchor landed seconds later. */
    uint8_t finalized[32];
    if (pdb &&
        tip_finalize_stage_block_hash_at(pdb, height, finalized) &&
        memcmp(finalized, hash->data, 32) == 0) {
        return true; /* out left MODE_VALID by the caller's init */
    }

    char debug[MAX_REJECT_REASON];
    reducer_format_not_finalized_debug(pdb, height, debug, sizeof(debug));
    validation_state_invalid(out, false, REJECT_INVALID,
                             "block-not-finalized-by-reducer", debug);
    return false;
}

static bool reducer_header_rejected_at(struct main_state *ms, int height,
                                       struct validation_state *out)
{
    struct validate_headers_window_report rep;
    if (!validate_headers_stage_window_report(height, height, &rep) ||
        rep.failed_count == 0)
        return false;

    /* Part B ban softening (same rule as reducer_read_back_verdict): a
     * header-source hash-mismatch at a contested height is a fork, not a
     * malicious block — drop DoS to 0 so the real-chain peer is not banned.
     * The header is still REJECTED (return true) — only ban policy changes. */
    int dos = 100;
    if (reducer_reason_is_hash_mismatch(rep.first_fail_reason) &&
        reducer_height_is_contested(ms, height))
        dos = 0;
    validation_state_dos(out, dos, false, REJECT_INVALID,
                         rep.first_fail_reason[0]
                             ? rep.first_fail_reason
                             : "header-validation-failed",
                         false, NULL);
    return true;
}

static bool reducer_pending_body_is_accepted(
        struct main_state *ms,
        const struct block_index *bi,
        struct validation_state *out)
{
    if (!bi || !(bi->nStatus & BLOCK_HAVE_DATA) ||
        (bi->nStatus & BLOCK_FAILED_MASK))
        return false;

    if (reducer_header_rejected_at(ms, bi->nHeight, out))
        return false;

    /* Consensus gate: the live tip is accepted ONLY if it cleared utxo_apply
     * (HAVE_DATA && !FAILED is no witness — stage fails record ok=0, never
     * BLOCK_FAILED_MASK). Caller already confirmed bi IS the active tip. */
    if (!utxo_apply_stage_succeeded_at(bi->nHeight))
        return false;  // raw-return-ok:not-yet-cleared-utxo_apply-is-a-normal-gate-result

    validation_state_init(out);
    return true;
}

static bool reducer_body_persist_args_valid(
        const struct chain_activation_controller *ctl,
        const struct uint256 *block_hash,
        const struct block *pblock)
{
    return ctl && ctl->ms && block_hash && pblock;
}

static void reducer_stamp_ntx_from_body(struct block_index *bi,
                                        const struct block *pblock)
{
    if (bi->nTx == 0 && pblock->num_vtx > 0)
        bi->nTx = (unsigned int)pblock->num_vtx;
}

static bool reducer_body_runtime_wired(
        const struct chain_activation_controller *ctl)
{
    return ctl->datadir && ctl->datadir[0] && ctl->params;
}

static const char *reducer_body_persist_dir(
        const struct chain_activation_controller *ctl,
        char *persist_dir, size_t persist_dir_size)
{
    GetDataDir(true, persist_dir, persist_dir_size);
    return persist_dir[0] ? persist_dir : ctl->datadir;
}

static bool reducer_body_has_v6(const struct block *block)
{
    if (!block || (block->num_vtx && !block->vtx)) return false;
    for (size_t i = 0; i < block->num_vtx; ++i) {
        const struct transaction *tx = &block->vtx[i];
        if (tx->version == IRONWOOD_TX_VERSION || tx->v6_wire.data || tx->v6_wire.size) return true;
    }
    return false;
}

bool reducer_write_ingested_body(const struct chain_params *params, struct block *block,
                                 struct disk_block_pos *pos, const char *datadir)
{
    if (!params || !block || !pos || !datadir)
        LOG_FAIL("reducer", "body writer missing network, block, position or directory");
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    if (profile && params == profile->chain && chain_params_get() == profile->chain &&
        reducer_body_has_v6(block))
        return write_research_block_to_disk(block, pos, datadir, research_block_write_for_size);
    return write_block_to_disk(block, pos, datadir, params->pchMessageStart);
}

static bool reducer_persist_ingested_body_locked(
        struct chain_activation_controller *ctl,
        const struct uint256 *block_hash,
        struct block *pblock,
        struct validation_state *out,
        bool honor_header_reject)
{
    if (!reducer_body_persist_args_valid(ctl, block_hash, pblock)) {
        LOG_WARN("reducer", "body persist invalid args ctl=%p ms=%p hash=%p block=%p",
                 (void *)ctl, ctl ? (void *)ctl->ms : NULL,
                 (const void *)block_hash, (void *)pblock);
        return validation_state_error(out, "reducer-body-null-arg");
    }

    struct block_index *bi = block_map_find(&ctl->ms->map_block_index,
                                            block_hash);
    if (!bi) {
        char hex[65];
        uint256_get_hex(block_hash, hex);
        LOG_WARN("reducer",
                 "body persist missing block_index entry for hash=%s; "
                 "header admission did not create a selectable candidate",
                 hex);
        return validation_state_error(out, "reducer-body-header-missing");
    }

    /* Stamp nTx from the body in hand (defect #10): without it the
     * emitted EV_BLOCK_HEADER carries n_tx=0, the projection persists
     * that, and the next boot's nChainTx propagation breaks right at
     * this block — the restart-loses-the-connected-extent class. Set
     * even on the HAVE_DATA early-return below so a later stage's emit
     * carries it. */
    reducer_stamp_ntx_from_body(bi, pblock);

    if (bi->nStatus & BLOCK_HAVE_DATA)
        return true;

    /* Synchronous ingest needs the immediate prior verdict. Catch-up staging
     * deliberately skips this height-keyed gate after check_block(): stale
     * hash-mismatch rows must not prevent persisting the body that lets the
     * reducer re-fold the actual hash. */
    if (honor_header_reject &&
        reducer_header_rejected_at(ctl->ms, bi->nHeight, out))
        return false;

    if (!reducer_body_runtime_wired(ctl)) {
        LOG_WARN("reducer", "body persist missing runtime wiring h=%d datadir=%p params=%p",
                 bi->nHeight, (const void *)ctl->datadir,
                 (const void *)ctl->params);
        return validation_state_error(out, "reducer-body-runtime-unwired");
    }

    /* Write the body to the SAME directory the stage readers read from. Every
     * reader (body_persist/script_validate/proof_validate/utxo_apply) resolves
     * the block file under GetDataDir(true) — the NET-SPECIFIC datadir (e.g.
     * <base>/regtest). ctl->datadir is the BASE datadir (boot passes
     * ctx->datadir), so on a net with a subdir (regtest/testnet) writing to
     * ctl->datadir/blocks lands the body where the readers never look —
     * body_persist then fails read_failed and the whole drive cascades to
     * "block-not-finalized-by-reducer". On mainnet GetDataDir(true)==base, so
     * this is byte-identical there. This is exactly why mainnet sync works but
     * regtest `generate` mined nothing. */
    char persist_dir[2048];
    const char *bdir = reducer_body_persist_dir(ctl, persist_dir,
                                                sizeof(persist_dir));

    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    bool written = reducer_write_ingested_body(ctl->params, pblock, &pos, bdir);
    if (!written) {
        LOG_WARN("reducer", "body persist write failed h=%d", bi->nHeight);
        return validation_state_error(out, "reducer-body-write-failed");
    }

    if (!block_index_set_have_data_verified(bi, &pos, bdir)) {
        LOG_WARN("reducer", "body persist verify failed h=%d file=%d pos=%u",
                 bi->nHeight, pos.nFile, pos.nPos);
        return validation_state_error(out, "reducer-body-verify-failed");
    }

    block_index_emit_header_event_with_header(bi, &pblock->header,
                                             "reducer_ingest", NULL, NULL);
    boot_progress_tick("reducer_body_persist");
    if (reducer_should_log_body_persist(bi->nHeight))
        LOG_INFO("reducer", "persisted ingested block bodies through h=%d "
                 "file=%d pos=%u", bi->nHeight, pos.nFile, pos.nPos);
    return true;
}

static void reducer_cache_ingested_solution(
        struct chain_activation_controller *ctl,
        struct block *pblock,
        const struct uint256 *block_hash)
{
    if (!ctl || !pblock || !block_hash ||
        pblock->header.nSolutionSize == 0 || !ctl->ms)
        return;

    int sol_h = -1;
    struct block_index *self =
        block_map_find(&ctl->ms->map_block_index, block_hash);
    if (self) {
        sol_h = self->nHeight;
        /* An exact durable PASS already proves this header and its solution.
         * Replacing the same large solution row for every arriving body adds
         * no evidence and serializes catch-up on the progress-store writer. */
        if (validate_headers_stage_has_pass_record(sol_h, block_hash)) {
            atomic_fetch_add(&g_catchup_validated_solution_skip_total, 1u);
            return;
        }
    } else {
        struct block_index *prev =
            block_map_find(&ctl->ms->map_block_index,
                           &pblock->header.hashPrevBlock);
        if (prev)
            sol_h = prev->nHeight + 1;
    }
    sqlite3 *rdb = progress_store_db();
    if (sol_h >= 0 && rdb)
        (void)stage_repair_header_solution_save(rdb, sol_h, block_hash,
                                                &pblock->header);
}

static bool reducer_push_header_admit(struct block *pblock,
                                      const struct uint256 *block_hash,
                                      struct validation_state *out)
{
    struct header_admit_msg msg;
    memset(&msg, 0, sizeof(msg));
    msg.hash = *block_hash;
    msg.observed_unix = (int64_t)GetTime();
    msg.has_header = true;
    msg.header = pblock->header;
    msg.height = -1;
    if (mailbox_header_admit_push(&msg))
        return true;

    /* Inbox full: cannot admit this block right now. Not a consensus
     * reject — report a transient error so the caller can retry. */
    LOG_WARN("reducer", "header admit inbox full while staging block");
    return validation_state_error(out, "header-admit-inbox-full");
}

static _Atomic uint64_t g_catchup_known_header_bypass_total;

#ifdef ZCL_TESTING
static void (*g_context_main_hook)(void *);
static void *g_context_main_hook_ctx;
static void (*g_context_retry_hook)(void *);
static void *g_context_retry_hook_ctx;
void reducer_ingest_set_context_retry_hook_for_testing(void (*hook)(void *), void *ctx)
{
    g_context_retry_hook = hook;
    g_context_retry_hook_ctx = ctx;
}
void reducer_ingest_set_context_main_hook_for_testing(
    void (*hook)(void *), void *ctx);
void reducer_ingest_set_context_main_hook_for_testing(
    void (*hook)(void *), void *ctx)
{
    g_context_main_hook = hook;
    g_context_main_hook_ctx = ctx;
}
#endif

static void reducer_context_lock_main(struct main_state *ms)
{
#ifdef ZCL_TESTING
    if (g_context_main_hook)
        g_context_main_hook(g_context_main_hook_ctx);
#endif
    zcl_mutex_lock(&ms->cs_main);
}

/* Context is read under cs_main and progress-store before ctl->mutex/drain.
 * Release cs_main on contention: stage steps hold progress-store and may need
 * cs_main. Missing parents are rechecked by the staging/drain path. */
static bool reducer_gate_header_context(struct chain_activation_controller *ctl,
    struct block *block, struct validation_state *out)
{
    bool parent_known = false;
    for (;;) {
        reducer_context_lock_main(ctl->ms);
        if (progress_store_tx_trylock()) break;
        zcl_mutex_unlock(&ctl->ms->cs_main);
#ifdef ZCL_TESTING
        if (g_context_retry_hook) g_context_retry_hook(g_context_retry_hook_ctx);
#endif
        platform_sleep_ms(1);
    }
    bool ok = header_admit_check_contextual_locked(ctl->ms, ctl->params,
        &block->header, out, &parent_known);
    progress_store_tx_unlock();
    zcl_mutex_unlock(&ctl->ms->cs_main);
    return ok;
}

static bool reducer_research_preflight(struct chain_activation_controller *ctl,
                                      const struct block *block, struct validation_state *out)
{
    if (!research_rules_binding()) return true;
    char datadir[2048] = {0};
    GetDataDir(true, datadir, sizeof datadir);
    reducer_context_lock_main(ctl->ms);
    struct block_index *parent = block_map_find(&ctl->ms->map_block_index,
                                                 &block->header.hashPrevBlock);
    if (!parent && !uint256_is_null(&block->header.hashPrevBlock)) {
        zcl_mutex_unlock(&ctl->ms->cs_main);
        return true; /* The contextual header check decides unknown parents. */
    }
    struct research_gate_decision gate =
        research_rules_gate(ctl->params, block, parent, datadir);
    zcl_mutex_unlock(&ctl->ms->cs_main);
    if (gate.verdict == RESEARCH_GATE_PASS) return true;
    if (gate.verdict == RESEARCH_GATE_HOLD) {
        LOG_WARN("reducer", "research rule held: %s", gate.detail);
        /* Existing network retry handling treats intake unavailability as
         * operational backpressure and, where possible, requests the body again. */
        return validation_state_error(out, "p2p-block-intake-unavailable");
    }
    LOG_WARN("reducer", "research rule rejected: %s transaction=%zu", gate.rule, gate.offender);
    const char *reason = strcmp(gate.rule, "research-block-size-limit") == 0 ? "bad-blk-length" : gate.rule;
    return validation_state_dos(out, 100, false, REJECT_INVALID, reason, false, gate.detail);
}

static bool reducer_block_preflight(struct chain_activation_controller *ctl,
    struct block *block, struct validation_state *out, bool full)
{
    if (!ctl->ms || !ctl->params)
        return validation_state_error(out, "reducer-main-state-unwired");
    if (!reducer_research_preflight(ctl, block, out)) return false;
    if (!check_block(block, out, ctl->params, full, full, true)) {
        LOG_WARN("reducer", "%s: %s", full ? "check_block failed" : "catchup body preflight failed",
                 out->reject_reason[0] ? out->reject_reason : "unknown");
        return false;
    }
    return reducer_gate_header_context(ctl, block, out);
}

uint64_t reducer_ingest_catchup_known_header_bypass_total(void)
{
    return atomic_load(&g_catchup_known_header_bypass_total);
}

uint64_t reducer_ingest_catchup_validated_solution_skip_total(void)
{
    return atomic_load(&g_catchup_validated_solution_skip_total);
}

static bool reducer_intake_admitted(struct chain_activation_controller *ctl,
                                    struct block *block, struct validation_state *out)
{
    if (!out) return false;
    validation_state_init(out);
    if (!ctl || !block) return validation_state_error(out, "reducer-null-arg");
    if (reducer_startup_gate_held())
        return validation_state_error(out, "p2p-block-intake-stopped");
    return true;
}

bool reducer_stage_p2p_block_for_catchup(
    struct chain_activation_controller *ctl,
    struct block *pblock,
    struct validation_state *out)
{
    if (!reducer_intake_admitted(ctl, pblock, out)) return false;

    /* Catch-up body intake is not the consensus verdict. It is a pre-staging
     * body-shape gate: keep size/coinbase/tx-structural/sigops checks here,
     * but leave header PoW/Equihash to validate_headers and merkle
     * reconstruction to body_persist. That avoids doing the expensive header
     * proof work twice for every post-snapshot block. */
    if (!reducer_block_preflight(ctl, pblock, out, false)) return false;

    struct uint256 block_hash;
    block_get_hash(pblock, &block_hash);
    struct block_index *bi = block_map_find(&ctl->ms->map_block_index,
                                            &block_hash);
    reducer_cache_ingested_solution(ctl, pblock, &block_hash);
    /* Headers-first catch-up already owns this exact hash in the block map.
     * Keep the hash-bound solution backfill above, but do not enqueue the same
     * header again: validate_headers consumes the existing admitted frontier,
     * while the duplicate mailbox path turns every 1,024-body burst into an
     * O(burst) pending-header replay. Unknown hashes still take the sole
     * header-admit producer path below. */
    if (bi) {
        atomic_fetch_add(&g_catchup_known_header_bypass_total, 1u);
    } else if (!reducer_push_header_admit(pblock, &block_hash, out)) {
        LOG_WARN("reducer",
                 "catchup header admission deferred hash_prefix=%02x%02x%02x%02x",
                 block_hash.data[0], block_hash.data[1],
                 block_hash.data[2], block_hash.data[3]);
        return false;
    }

    zcl_mutex_lock(&ctl->mutex);
    reducer_drive_enter();
    reducer_enter_batched_body_sync();

    if (!bi)
        bi = block_map_find(&ctl->ms->map_block_index, &block_hash);
    const int hdr_batch = hw_profile_drain_batch_effective(100);
    for (int round = 0; !bi && round < 16; round++) {
        int advanced = header_admit_stage_drain(hdr_batch) +
                       validate_headers_stage_drain(hdr_batch);
        bi = block_map_find(&ctl->ms->map_block_index, &block_hash);
        if (advanced == 0)
            break;
    }
    if (!bi) {
        reducer_exit_batched_body_sync();
        reducer_drive_exit();
        zcl_mutex_unlock(&ctl->mutex);
        validation_state_invalid(out, false, REJECT_INVALID,
                                 "p2p-block-header-missing",
                                 "header not admitted yet");
        return false;
    }

    bool persisted = reducer_persist_ingested_body_locked(
        ctl, &block_hash, pblock, out, false);
    if (persisted && ctl->ms->pindex_best_header)
        (void)active_chain_extend_window_have_data(
            &ctl->ms->chain_active, &ctl->ms->map_block_index,
            ctl->ms->pindex_best_header, ctl->ms->pindex_best_header->nHeight);

    int staged_height = bi->nHeight;
    reducer_exit_batched_body_sync();
    reducer_drive_exit();
    zcl_mutex_unlock(&ctl->mutex);

    if (!persisted)
        return false;

    char debug[MAX_REJECT_REASON];
    snprintf(debug, sizeof(debug), "h=%d body persisted for staged reducer",
             staged_height);
    validation_state_invalid(out, false, REJECT_INVALID,
                             "p2p-block-staged-for-reducer", debug);
    return false;
}

/* Monotonic count of runtime seed-anchor re-seed failures. See the header. */
static _Atomic uint64_t g_seed_anchor_reseed_failures = 0;

void reducer_ingest_try_seed_anchor(int height, const uint8_t hash[32],
                                    const char *why)
{
    if (reducer_startup_gate_held()) return;
    if (tip_finalize_stage_seed_anchor(height, hash, false /* runtime re-seed */))
        return;
    atomic_fetch_add(&g_seed_anchor_reseed_failures, 1);
    LOG_WARN("reducer",
             "[reducer] runtime tip_finalize anchor re-seed failed h=%d "
             "reason=%s", height, why ? why : "");
}

uint64_t reducer_ingest_seed_anchor_reseed_failure_count(void)
{
    return atomic_load(&g_seed_anchor_reseed_failures);
}

/* True when this node has finalized nothing: the tip_finalize cursor is 0 and
 * tip_finalize_log has no row (an unreadable log counts as empty). This is the
 * test boot uses to publish the cached header tip as a "fresh" served tip
 * (has_no_durable_tip_history, tip_finalize_stage_durable.c), and the test the
 * init authority anchor uses to refuse (require_prior_progress,
 * tip_finalize_anchor.c). A seed-imported node is in this state with a header
 * tip and no coins; every applied or installed state leaves a row. */
static bool reducer_reseed_tip_unbacked(void)
{
    return tip_finalize_stage_cursor() == 0 &&
           stage_log_row_count(progress_store_db(), "reducer",
                               "tip_finalize_log") <= 0;
}

static void reducer_refuse_unbacked_reseed(int height)
{
    atomic_fetch_add(&g_seed_anchor_reseed_failures, 1);
    /* Reached on every ingest until something real anchors the node. */
    static struct log_throttle throttle = LOG_THROTTLE_INIT;
    uint64_t reps = 0;
    if (log_throttle_should_emit(&throttle, 1, platform_time_wall_unix(),
                                 3600, &reps))
        LOG_WARN("reducer",
                 "[reducer] runtime tip_finalize anchor re-seed refused h=%d "
                 "reason=no-applied-state (tip_finalize cursor 0, empty "
                 "tip_finalize_log): the served tip is a header tip with no "
                 "coin state behind it repeated=%llu",
                 height, (unsigned long long)reps);
}

/* True when `tip` is provably OFF the best-header chain: it has failed, or the
 * best header's ancestor at its height resolves, has not failed, and carries a
 * different hash. An unknowable answer (no best header, a tip above it, an
 * unresolved or failed ancestor) is not proof, so it stays false, the same
 * reading durable_candidate_on_best_header (tip_finalize_stage.c) uses. */
static bool reducer_reseed_tip_off_best_chain(const struct main_state *ms,
                                              const struct block_index *tip)
{
    if (block_has_any_failure(tip))
        return true;
    const struct block_index *best = ms->pindex_best_header;
    if (!best || tip->nHeight > best->nHeight)
        return false;
    const struct block_index *anc =
        block_index_get_ancestor((struct block_index *)best, tip->nHeight);
    if (!anc || !anc->phashBlock || block_has_any_failure(anc))
        return false;
    return !uint256_eq(anc->phashBlock, tip->phashBlock);
}

static void reducer_refuse_off_best_chain_reseed(int height)
{
    atomic_fetch_add(&g_seed_anchor_reseed_failures, 1);
    /* Reached on every ingest until the new branch finalizes past `height`. */
    static struct log_throttle throttle = LOG_THROTTLE_INIT;
    uint64_t reps = 0;
    if (log_throttle_should_emit(&throttle, 1, platform_time_wall_unix(),
                                 3600, &reps))
        LOG_WARN("reducer",
                 "[reducer] runtime tip_finalize anchor re-seed refused h=%d "
                 "reason=off-best-chain: the served tip is not the best "
                 "header's block at its height (a reorg is still re-"
                 "finalizing) repeated=%llu",
                 height, (unsigned long long)reps);
}

static void reducer_reseed_cursor_behind_tip(
        struct chain_activation_controller *ctl,
        const struct block_index *tip)
{
    if (reducer_reseed_tip_unbacked())
        reducer_refuse_unbacked_reseed(tip->nHeight);
    else if (reducer_reseed_tip_off_best_chain(ctl->ms, tip))
        reducer_refuse_off_best_chain_reseed(tip->nHeight);
    else
        reducer_ingest_try_seed_anchor(tip->nHeight, tip->phashBlock->data,
                                       "runtime-reseed-cursor-behind-tip");
}

static void reducer_seed_anchors_for_ingest_tip(
        struct chain_activation_controller *ctl)
{
    /* Runtime re-seed ONLY when the finalize cursor is genuinely BEHIND the
     * served tip's own transition (cursor < T). The boot repair clamp
     * (stage_reconcile_clamp_tip_finalize_to_floor, boot.c) does not leave
     * that state: tip_finalize init re-anchors the cursor to the cached tip or
     * publishes the resolved tip at the cursor. A reorg rewind does:
     * rewind_cursor_if_active_chain_reorged (tip_finalize_stage.c) lowers the
     * cursor while the served tip stays on the old block until the new branch
     * finalizes past its height (step_fin_publish_wanted is height-monotonic).
     * cursor == T is the healthy steady state — the T→T+1 transition is the
     * stage's own pending work — a `< T+1` gate would re-seed it on
     * EVERY at-tip ingest, stamping the cursor to T+1 and skipping the
     * pending transition: each new block could then only publish when ITS
     * successor arrived (the served-tip-trails-by-one defect).
     *
     * Never on a node that has finalized nothing: there the served tip is the
     * header tip boot published as "fresh", and the untrusted seed (its gate
     * is a linkage walk only) would stamp every cursor to it over an empty
     * coin set. Any block that passes check_block reaches this line, from any
     * peer (cmpctblock -> boot_submit_compact_block has no at-tip gate).
     * Proof: tests/harness/src/reducer_reseed_unbacked_test.h.
     *
     * Never on a served tip off the best-header chain: in the reorg window
     * that tip is the orphaned old block, and the seed would raise the
     * raise-only trusted base to it and write anchor rows naming it. Proof:
     * tests/harness/src/reducer_reseed_orphan_test.h. */
    struct block_index *anchor_tip = active_chain_tip(&ctl->ms->chain_active);
    if (anchor_tip && anchor_tip->phashBlock &&
        tip_finalize_stage_cursor() < (uint64_t)anchor_tip->nHeight)
        reducer_reseed_cursor_behind_tip(ctl, anchor_tip);

    /* Regtest on-demand bootstrap: a FRESH genesis-only node (no import /
     * snapshot / reindex ever ran tip_finalize_stage_seed_anchor) has no
     * genesis anchor row, so the staged cursors are stuck at 0 and the first
     * `generate` records no utxo_apply row (utx=-1) -> tip never finalizes
     * ("block-not-finalized-by-reducer"). Import/snapshot/reindex paths all
     * seed genesis; for a fresh on-demand node nothing does. The runtime
     * re-seed above cannot reach this case (tip at genesis => nHeight 0 =>
     * `cursor < 0` is always false). Seed the genesis anchor ONCE, exactly as
     * the passing `generate 1` model in test_reducer_step_drain_harness.c does.
     * Gated on fMineBlocksOnDemand so it is a no-op on main/testnet (the bool is
     * the FIRST condition; byte-identical there). Doubly inert off-regtest: it
     * only fires for a node whose tip IS genesis with an unseeded cursor, a
     * state a synced node is never in. Idempotent: seed_anchor is INSERT-OR-
     * IGNORE and runs the full seed_integrity_gate; the nHeight==0 && cursor==0
     * guard self-disables after the first block. */
    if (ctl->params && ctl->params->fMineBlocksOnDemand &&
        anchor_tip && anchor_tip->phashBlock &&
        anchor_tip->nHeight == 0 &&
        tip_finalize_stage_cursor() == 0)
        reducer_ingest_try_seed_anchor(0, anchor_tip->phashBlock->data,
                                       "regtest-genesis-seed");
}

#ifdef ZCL_TESTING
void reducer_ingest_seed_anchors_for_tip_for_testing(
        struct chain_activation_controller *ctl)
{
    if (ctl && ctl->ms)
        reducer_seed_anchors_for_ingest_tip(ctl);
}
#endif

static void reducer_drain_header_prefix(void)
{
    /* Body-INDEPENDENT prefix drain: run ONLY header_admit + validate_headers
     * to convergence so the block_index is created and the header is validated
     * BEFORE the body is persisted below. Draining the full pipeline here
     * (while the body is still absent) made the body-dependent stages record a
     * permanent failure row for this height — body_fetch turns a transient
     * validate_headers verdict into "skipped_invalid" and advances its cursor,
     * and the forward-only cursor never re-processes the height in the second
     * drain (where the body IS present), so the stale ok=0 propagated downstream
     * as upstream_failed and the block was rejected. Bounds match
     * reducer_drain_to_convergence (4096 rounds, 100/stage). K3 lever: the
     * per-stage batch is the derived value when -derive-drain-batch is on,
     * else the literal 100 (default). */
    const int _hdr_batch = hw_profile_drain_batch_effective(100);
    for (int _r = 0; _r < 4096; _r++) {
        int _adv = header_admit_stage_drain(_hdr_batch) +
                   validate_headers_stage_drain(_hdr_batch);
        if (_adv == 0)
            break;
    }
}

static void reducer_extend_window_to_best_header(
        struct chain_activation_controller *ctl)
{
    /* Extend the visible active-chain window along the contiguous have-data
     * frontier before draining the body-dependent stages, so body_fetch /
     * body_persist / script_validate can see active_chain_at(cursor+1) as the
     * just-persisted body lands. (See chain_activation_service.c for the full
     * rationale: the blocks-less snapshot boot retracts the window to the seed
     * and nothing else widens it inside this drive.) No-op when there is no gap;
     * takes only the active-chain + block-map rwlocks; inside reducer_drive. */
    if (ctl->ms->pindex_best_header)
        (void)active_chain_extend_window_have_data(
            &ctl->ms->chain_active, &ctl->ms->map_block_index,
            ctl->ms->pindex_best_header, ctl->ms->pindex_best_header->nHeight);
}

void reducer_publish_on_demand_tip(
        struct chain_activation_controller *ctl,
        const struct block_index *ingested,
        const struct uint256 *block_hash)
{
    /* Regtest on-demand mining (fMineBlocksOnDemand) has no successor header to
     * drive tip_finalize's one-block lookahead, so a self-mined block would
     * never finalize and `generate` would loop forever re-mining the same block
     * (the tip never leaves genesis). Publish the just-mined, fully-validated
     * at-tip block as the authoritative tip via the documented trusted-tip
     * primitive. set_authoritative_tip routes through anchor_cursor_to_authority
     * (monotonic guard: cannot lower the finalize cursor) and writes the own-hash
     * anchor row reducer_read_back_verdict reads. Gated on fMineBlocksOnDemand
     * (true ONLY for regtest; false on main/testnet, core/modules/chain/src/chainparams.c
     * — so byte-identical on a real network) AND on hash-bound full validation
     * and UTXO evidence for the ingested block. This does not change the
     * caller's `out`. The controller mutex is already held. */
    if (!ctl->params || !ctl->params->fMineBlocksOnDemand || !ingested ||
        !(ingested->nStatus & BLOCK_HAVE_DATA) ||
        (ingested->nStatus & BLOCK_FAILED_MASK))
        return;
    /* The setter nests this recursive lock; bind its write to the evidence. */
    progress_store_tx_lock();
    if (tip_finalize_full_evidence_at(progress_store_db(), ingested->nHeight,
                                      block_hash) == 1)
        tip_finalize_stage_set_authoritative_tip(ingested->nHeight,
                                                 block_hash->data);
    progress_store_tx_unlock();
}

static void reducer_format_on_demand_reject_line(int target_h, char *line,
                                                 size_t line_size)
{
    sqlite3 *pdb = progress_store_db();
    static const char *const tbl[7] = {
        "validate_headers_log", "body_fetch_log", "body_persist_log",
        "script_validate_log", "proof_validate_log", "utxo_apply_log",
        "tip_finalize_log" };
    int n = snprintf(line, line_size,
                     "[ondemand-reject] h=%d:", target_h);
    for (int i = 0; i < 7 && pdb && n < (int)line_size; i++) {
        sqlite3_stmt *st = NULL;
        char q[96];
        snprintf(q, sizeof(q), "SELECT ok FROM %s WHERE height=?", tbl[i]);
        int ok = -1;
        if (sqlite3_prepare_v2(pdb, q, -1, &st, NULL) == SQLITE_OK) {  // raw-sql-ok:regtest-diag
            sqlite3_bind_int(st, 1, target_h);
            if (sqlite3_step(st) == SQLITE_ROW)  // raw-sql-ok:regtest-diag
                ok = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
        }
        n += snprintf(line + n, line_size - (size_t)n, " %.3s=%d",
                      tbl[i], ok);
    }
}

static bool reducer_read_back_applied(struct main_state *ms, int height,
                                      const struct uint256 *hash, bool applied,
                                      struct validation_state *out)
{
    if (!reducer_read_back_verdict(ms, height, hash, out)) return false;
    if (applied) return true;
    validation_state_invalid(out, false, REJECT_INVALID,
                             "block-not-finalized-by-reducer",
                             "private block lacks applied validation evidence");
    return false;
}

/* A finalize row may contain the next block hash before that block is applied. */
static bool reducer_private_rpc_applied(enum reducer_source source, int height,
                                        const struct uint256 *hash)
{
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    if ((source != REDUCER_SRC_MINED && source != REDUCER_SRC_SUBMIT) ||
        !profile) return true;
    if (chain_params_get() != profile->chain) return false;
    progress_store_tx_lock();
    sqlite3 *db = progress_store_db();
    bool ok = db && tip_finalize_full_evidence_at(db, height, hash) == 1;
    progress_store_tx_unlock();
    return ok;
}

#ifdef ZCL_TESTING
bool reducer_private_rpc_applied_for_testing(enum reducer_source source, int height,
                                             const struct uint256 *hash)
{
    return reducer_private_rpc_applied(source, height, hash);
}
#endif

/* On a regtest on-demand (generate/submitblock) REJECT, dump each stage's
 * log row + cursor for the height so an operator can see exactly which
 * stage in the synchronous drive recorded the failure. Gated on
 * fMineBlocksOnDemand — regtest only, zero cost on a live network. */
static void reducer_log_on_demand_reject(struct chain_activation_controller *ctl,
                                         int target_h)
{
    if (ctl->params && ctl->params->fMineBlocksOnDemand) {
        char line[512];
        reducer_format_on_demand_reject_line(target_h, line, sizeof(line));
        LOG_INFO("reducer", "%s", line);
    }
}

bool reducer_ingest_block(struct chain_activation_controller *ctl,
                          struct block *pblock,
                          enum reducer_source source,
                          bool force,
                          struct validation_state *out)
{

    if (!reducer_intake_admitted(ctl, pblock, out)) return false;

    /* (1) Stateless gate FIRST, inline, BEFORE any log/stage mutation. A
     * garbage block is rejected with the verdict already in `out`; nothing is
     * admitted to the inbox. The `force`/requested flag does not relax the
     * stateless checks; it gates the relay pre-filters inside the admit
     * producer path, not this gate. */
    if (!reducer_block_preflight(ctl, pblock, out, true)) return false;

    /* (2) Push the header + raw bytes into the header_admit_inbox so the
     * producer path (step 2) can CREATE the block_index entry
     * without legacy accept_block_header. Hash-hint is the block hash. */
    struct uint256 block_hash;
    block_get_hash(pblock, &block_hash);

    /* Backfill the header's Equihash solution into the durable repair
     * side-table BEFORE the validate_headers drain below. check_block (above)
     * already stateless-verified this solution, so it is real. validate_headers
     * resolves any height ABOVE the persisted node.db tip from this table and
     * INDEPENDENTLY re-verifies PoW + Equihash, so this is a verified cache,
     * never a trust shortcut. Without it, a full block ingested for a height
     * whose in-index entry lost its nSolution (loaders drop it to save RAM)
     * fails validate_headers with "no-header-solution-backfill-required" even
     * though the trusted full block in hand carries the real solution — the
     * live wedge. Fixing it here makes EVERY full-block ingest (rebuild_recent
     * from the co-located zclassicd, submitblock, P2P block) self-supply its
     * solution. The save is hash-bound (recomputes hash(header)==block_hash)
     * and keyed by canonical height, so it cannot poison a different block. */
    reducer_cache_ingested_solution(ctl, pblock, &block_hash);
    bool header_pushed = reducer_push_header_admit(pblock, &block_hash, out);
    if (!header_pushed)
        return false;

    /* (3) Drain the eight stage step bodies synchronously under the SAME
     * mutex reducer activation serializes on, ahead of the 2s supervisor
     * tickers, so a single at-tip block reaches tip_finalize within the
     * call. The reorg disconnect (step 4) is driven from inside utxo_apply
     * when a better fork is selected. */
    zcl_mutex_lock(&ctl->mutex);
    /* Mark a synchronous drive so the staged_sync_supervisor yields its stage
     * ticks for the duration — they share the active-chain window, which is not
     * under the per-stage lock, and a concurrent supervisor drain races this
     * drive and can lock in a permanent failure row for the block being
     * ingested. Cleared before every return below (mutex unlock points). */
    reducer_drive_enter();
    reducer_enter_batched_body_sync();
    (void)force; /* relay pre-filter gating lives in the admit producer */
    reducer_seed_anchors_for_ingest_tip(ctl);

    reducer_drain_header_prefix();
    if (!reducer_persist_ingested_body_locked(ctl, &block_hash, pblock, out,
                                              true)) {
        reducer_exit_batched_body_sync();
        reducer_drive_exit();
        zcl_mutex_unlock(&ctl->mutex);
        return false;
    }
    reducer_extend_window_to_best_header(ctl);
    /* Full drain now that BLOCK_HAVE_DATA is set: body_fetch .. tip_finalize
     * each process this height exactly once, with the body present. */
    (void)reducer_drain_to_convergence_unpaced();

    struct block_index *ingested =
        block_map_find(&ctl->ms->map_block_index, &block_hash);

    reducer_publish_on_demand_tip(ctl, ingested, &block_hash);

    /* Prefer the just-ingested height for the read-back. The active tip may
     * still be one block behind while tip_finalize waits for lookahead, but
     * header/stateful rejects are recorded at the ingested height. */
    struct block_index *tip = active_chain_tip(&ctl->ms->chain_active);
    int target_h = ingested ? ingested->nHeight : (tip ? tip->nHeight : 0);
    bool applied = reducer_private_rpc_applied(source, ingested ? target_h : -1, &block_hash);
    reducer_exit_batched_body_sync();
    reducer_drive_exit();
    zcl_mutex_unlock(&ctl->mutex);

    /* (4) Read back the verdict from the freshly-written log rows. */
    if (reducer_read_back_applied(ctl->ms, target_h, &block_hash, applied, out))
        return true;

    /* Pending fallback: accept ONLY the live active tip (ingested == tip,
     * snapshotted under the lock) — a fork can't borrow another block's row. */
    if (applied && ingested && ingested == tip &&
        !utxo_reorg_reconcile_blocks_finalize(progress_store_db()) &&
        reducer_pending_body_is_accepted(ctl->ms, ingested, out))
        return true;

    reducer_log_on_demand_reject(ctl, target_h);
    return false;
}
