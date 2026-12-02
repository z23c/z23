/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_reducer_block_ingest_gate — the MVP "it works" gate.
 *
 * The authoritative tip-advance engine is the reducer (header_admit ->
 * validate_headers -> body_fetch -> body_persist -> script_validate ->
 * proof_validate -> utxo_apply -> tip_finalize), not the legacy
 * connect_block engine. This gate stands up a fresh regtest node-db /
 * progress.kv at genesis in-process, mines one real regtest block (height
 * genesis+1) with a valid Equihash (48,5) PoW, drives it through the reducer
 * front door (reducer_ingest_block, the entry every live intake caller
 * uses), and asserts:
 *
 *   1. block genesis+1 is finalized by the reducer, with the active-chain
 *      window bounded to the prepared genesis+1/genesis+2 span;
 *   2. the UTXO commitment recomputes with the applied block: the coinbase
 *      output is live, the live count rose by exactly one, and the SHA3
 *      commitment changed.
 *
 * The front door's first gate is check_block(..., check_pow=true), which
 * verifies a real Equihash witness; the verifier size-demuxes (N,K) from the
 * solution length (core/modules/crypto/src/equihash.c::
 * equihash_solution_params), so a 36-byte solution selects regtest's (48,5)
 * and a block from mine_block_pow() passes it. No stubs or injected readers:
 * the stages run on production defaults, and a coinbase-only block passes
 * script_validate / proof_validate trivially.
 *
 * One-block lookahead: tip_finalize finalizes height H by reading
 * active_chain_at(H+1). This gate stages height 2 as the lookahead witness; a
 * full drain may leave the visible window at height 1 or 2, so finality is
 * asserted through the reducer rows and the window is bounded to the
 * prepared span.
 */

#include "test/test_core.h"
#include "test/test_block_map.h"

#include "bloom/merkle.h"
#include "base/hex.h"
#include "chain/chainparams.h"
#include "chain/chainparamsbase.h"
#include "chain/pow.h"
#include "chain/subsidy.h"
#include "consensus/validation.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "domain/consensus/coinbase.h"
#include "mining/miner.h"
#include "models/database.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "services/chain_activation_service.h"
#include "services/reducer_ingest_service.h"
#include "services/node_db_catchup_service.h"
#include "services/block_index_loader.h"
#include "services/header_admit_inbox.h"
#include "storage/disk_block_io.h"
#include "storage/coins_kv.h"
#include "storage/event_log.h"
#include "storage/progress_store.h"
#include "jobs/header_admit_stage.h"
#include "jobs/validate_headers_stage.h"
#include "jobs/body_fetch_stage.h"
#include "jobs/body_persist_stage.h"
#include "jobs/script_validate_stage.h"
#include "jobs/proof_validate_stage.h"
#include "jobs/utxo_apply_stage.h"
#include "jobs/tip_finalize_stage.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/check_block.h"
#include "validation/process_block.h"
#include "validation/accept_block_header.h"
#include "validation/main_state.h"

#include "platform/time_compat.h"
#include <pthread.h>
#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define RBI_CHECK(name, expr) do {                          \
    printf("reducer_block_ingest_gate: %s... ", (name));    \
    if ((expr)) printf("OK\n");                             \
    else { printf("FAIL\n"); failures++; }                 \
} while (0)

static int rbi_mkdir_p(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static void rbi_discard_header(const struct header_admit_msg *msg)
{
    (void)msg;
}

/* Build a regtest block at `height` on top of `prev_hash` the way
 * create_new_block() shapes it: one coinbase tx (subsidy, no fees, a minimal
 * miner script), merkle root over that single tx, header fields filled,
 * nBits = the regtest powLimit compact (what GetNextWorkRequired hands the
 * first blocks). Mirrors test_regtest_generate.c::build_regtest_block.
 * Returns false on any allocation/build failure. */
static bool rbi_build_regtest_block(struct block *blk, int height,
                                    const struct uint256 *prev_hash,
                                    const struct chain_params *cp,
                                    int64_t *out_coinbase_value)
{
    block_init(blk);
    blk->vtx = zcl_calloc(1, sizeof(struct transaction), "rbi_vtx");
    if (!blk->vtx)
        return false;
    blk->num_vtx = 1;

    struct transaction *coinbase = &blk->vtx[0];
    transaction_init(coinbase);
    if (!transaction_alloc(coinbase, 1, 1))
        return false;

    /* A minimal, non-empty P2PKH-shaped miner script. */
    struct script miner_script;
    script_init(&miner_script);
    miner_script.data[0] = 0x76; /* OP_DUP        */
    miner_script.data[1] = 0xa9; /* OP_HASH160    */
    miner_script.data[2] = 0x14; /* push 20       */
    for (int i = 0; i < 20; i++)
        miner_script.data[3 + i] = (unsigned char)(0x10 + i);
    miner_script.data[23] = 0x88; /* OP_EQUALVERIFY */
    miner_script.data[24] = 0xac; /* OP_CHECKSIG    */
    miner_script.size = 25;

    int64_t subsidy = get_block_subsidy(height, &cp->consensus);
    struct domain_consensus_coinbase_inputs cb_in = {
        .n_height     = height,
        .subsidy      = subsidy,
        .total_fees   = 0,
        .miner_script = &miner_script,
        .params       = &cp->consensus,
    };
    struct zcl_result r = domain_consensus_coinbase_build(&cb_in, coinbase);
    if (!r.ok)
        return false;

    if (out_coinbase_value)
        *out_coinbase_value = subsidy;

    /* Merkle root over the single coinbase tx — AFTER coinbase_build computed
     * the coinbase hash. */
    struct uint256 txid = blk->vtx[0].hash;
    blk->header.hashMerkleRoot = compute_merkle_root(&txid, 1);

    blk->header.hashPrevBlock = *prev_hash;
    uint256_set_null(&blk->header.hashFinalSaplingRoot);
    blk->header.nTime = 1600000000u + (uint32_t)height;

    /* First-block work target: powLimit as a compact bits value, exactly what
     * GetNextWorkRequired returns before the averaging window fills. */
    struct arith_uint256 pow_limit;
    uint256_to_arith(&pow_limit, &cp->consensus.powLimit);
    blk->header.nBits = arith_uint256_get_compact(&pow_limit, false);

    return true;
}

/* Seed a genesis (height 0) utxo_apply_log row as already applied with a zero
 * coin delta. seed_anchor advanced the utxo_apply cursor past genesis without
 * writing that row, and tip_finalize reads utxo_apply_log[next_h] before
 * finalizing, so the row lets the anchor finalize into block 1 instead of
 * wedging at cursor 0. Returns false on SQL failure. */
static bool rbi_seed_genesis_utxo_apply_row(sqlite3 *db)
{
    if (!db) return false;
    /* The table is created by utxo_apply_stage_init; INSERT OR REPLACE is safe
     * whether or not a row already exists. Columns mirror the stage's schema
     * (see engine/jobs/src/utxo_apply_stage.c log schema / test_reducer_stage_fuzz
     * utxo_apply_log shape). */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO utxo_apply_log "
        "(height,status,ok,spent_count,added_count,total_value_delta,applied_at) "
        "VALUES(0,'verified',1,0,0,0,1)", -1, &st, NULL) != SQLITE_OK)
        return false;
    bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

struct rbi_ingest_ctx {
    const struct chain_params *cp;
    struct main_state *ms;
    struct chain_activation_controller *ctl;
    const char *datadir;
};

/* Mine a regtest block at `height` on `prev_hash`, admit its header (creating
 * the block_index via the reducer's header_admit producer + linking it to its
 * parent), write its body to disk, and mark the index BLOCK_HAVE_DATA — i.e.
 * the state a live node is in once headers AND bodies for this height have been
 * synced but before connection. On success fills `*out_blk` (caller block_free),
 * `*out_hash`, `*out_cb_value`, `*out_bi` (the block_index), returns true. */
static bool rbi_mine_admit_persist(struct rbi_ingest_ctx *c, int height,
                                   const struct uint256 *prev_hash,
                                   struct block *out_blk,
                                   struct uint256 *out_hash,
                                   int64_t *out_cb_value,
                                   struct block_index **out_bi)
{
    if (!rbi_build_regtest_block(out_blk, height, prev_hash, c->cp,
                                 out_cb_value))
        return false;
    if (!mine_block_pow(out_blk, height, c->cp, 0))
        return false;

    block_get_hash(out_blk, out_hash);

    struct header_admit_msg hmsg;
    memset(&hmsg, 0, sizeof(hmsg));
    hmsg.height = height;
    hmsg.hash = *out_hash;
    hmsg.has_header = true;
    hmsg.header = out_blk->header;
    if (!mailbox_header_admit_push(&hmsg))
        return false;
    (void)header_admit_stage_drain(64);

    struct block_index *bi = block_map_find(&c->ms->map_block_index, out_hash);
    if (!bi)
        return false;

    /* Body downloaded to disk; mark HAVE_DATA at its verified position so the
     * downstream stages' default disk reader can serve it AND tip_finalize's
     * one-block-lookahead precondition (the successor must have data) is met. */
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(out_blk, &pos, c->datadir,
                             c->cp->pchMessageStart))
        return false;
    if (!block_index_set_have_data_verified(bi, &pos, c->datadir))
        return false;

    /* Forward-extend the visible window + best-header anchor to this block so
     * the reducer can finalize down to it. */
    c->ms->pindex_best_header = bi;
    (void)active_chain_extend_window(&c->ms->chain_active, bi);

    if (out_bi) *out_bi = bi;
    return true;
}

int test_reducer_block_ingest_gate(void);
static const char *rbi_producer_dir;

void test_reducer_producer_target(const char *path)
{
    rbi_producer_dir = path;
}
static int rbi_context_valid_twin(struct chain_activation_controller *ctl,
    struct block *candidate, const struct block_index *parent)
{
    int failures = 0;
    candidate->header.nTime++;
    candidate->header.nBits = GetNextWorkRequired(parent, &candidate->header, &ctl->params->consensus);
    bool mined = mine_block_pow(candidate, 29, ctl->params, 0);
    RBI_CHECK("context: MTP+1 twin has real valid PoW", mined);
    struct block_index *twin = mined ? add_to_block_index(ctl->ms, &candidate->header) : NULL;
    struct validation_state verdict;
    bool accepted = twin && reducer_stage_p2p_block_for_catchup(ctl, candidate, &verdict);
    RBI_CHECK("context: known-header MTP+1 twin reaches ordinary catchup body staging",
        twin && !accepted && strcmp(verdict.reject_reason, "p2p-block-staged-for-reducer") == 0 &&
        (twin->nStatus & BLOCK_HAVE_DATA));
    return failures;
}

void reducer_ingest_set_context_main_hook_for_testing(
    void (*hook)(void *), void *ctx);
void reducer_ingest_set_context_retry_hook_for_testing(
    void (*hook)(void *), void *ctx);

struct rbi_main_cycle {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    struct chain_activation_controller *ctl;
    struct block *candidate;
    struct validation_state *verdict;
    int route;
    bool attempted, accepted, proceed;
};

static void rbi_observe_main_attempt(void *arg)
{
    struct rbi_main_cycle *cycle = arg;
    pthread_mutex_lock(&cycle->mutex);
    cycle->attempted = true;
    pthread_cond_broadcast(&cycle->changed);
    pthread_mutex_unlock(&cycle->mutex);
}

static void *rbi_contended_worker(void *arg)
{
    struct rbi_main_cycle *cycle = arg;
    cycle->accepted = cycle->route == 2
        ? reducer_stage_p2p_block_for_catchup(cycle->ctl, cycle->candidate, cycle->verdict)
        : reducer_ingest_block(cycle->ctl, cycle->candidate,
            cycle->route ? REDUCER_SRC_SUBMIT : REDUCER_SRC_MINED, true, cycle->verdict);
    return NULL;
}

static bool rbi_intake_main_order(struct chain_activation_controller *ctl,
    struct block *candidate, int route, struct validation_state *verdict,
    bool *ordered)
{
    struct rbi_main_cycle cycle = {
        .mutex = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
        .ctl = ctl, .candidate = candidate, .route = route, .verdict = verdict
    };
    validation_state_init(verdict);
    zcl_mutex_lock(&ctl->ms->cs_main);
    reducer_ingest_set_context_main_hook_for_testing(rbi_observe_main_attempt, &cycle);
    pthread_t worker;
    bool started = pthread_create(&worker, NULL, rbi_contended_worker, &cycle) == 0;
    struct timespec deadline;
    platform_time_realtime_timespec(&deadline);
    deadline.tv_sec += 5;
    pthread_mutex_lock(&cycle.mutex);
    int rc = 0;
    while (started && !cycle.attempted && rc == 0)
        rc = pthread_cond_timedwait(&cycle.changed, &cycle.mutex, &deadline);
    bool attempted = cycle.attempted;
    pthread_mutex_unlock(&cycle.mutex);
    bool progress_free = attempted && progress_store_tx_trylock();
    if (progress_free) progress_store_tx_unlock();
    zcl_mutex_unlock(&ctl->ms->cs_main);
    if (started) pthread_join(worker, NULL);
    reducer_ingest_set_context_main_hook_for_testing(NULL, NULL);
    pthread_cond_destroy(&cycle.changed);
    pthread_mutex_destroy(&cycle.mutex);
    *ordered = started && attempted && progress_free;
    return cycle.accepted;
}

static void rbi_hold_retry(void *arg)
{
    struct rbi_main_cycle *cycle = arg;
    pthread_mutex_lock(&cycle->mutex);
    cycle->attempted = true;
    pthread_cond_broadcast(&cycle->changed);
    while (!cycle->proceed) pthread_cond_wait(&cycle->changed, &cycle->mutex);
    pthread_mutex_unlock(&cycle->mutex);
}

static bool rbi_progress_contention(struct chain_activation_controller *ctl,
                                    struct block *candidate)
{
    struct validation_state verdict;
    struct rbi_main_cycle cycle = {
        .mutex = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
        .ctl = ctl, .candidate = candidate, .route = 2, .verdict = &verdict
    };
    reducer_ingest_set_context_retry_hook_for_testing(rbi_hold_retry, &cycle);
    progress_store_tx_lock();
    pthread_t worker;
    bool started = pthread_create(&worker, NULL, rbi_contended_worker, &cycle) == 0;
    struct timespec deadline;
    platform_time_realtime_timespec(&deadline);
    deadline.tv_sec += 5;
    pthread_mutex_lock(&cycle.mutex);
    int rc = 0;
    while (started && !cycle.attempted && rc == 0)
        rc = pthread_cond_timedwait(&cycle.changed, &cycle.mutex, &deadline);
    bool attempted = cycle.attempted;
    pthread_mutex_unlock(&cycle.mutex);
    bool main_free = attempted && zcl_mutex_trylock(&ctl->ms->cs_main);
    if (main_free) zcl_mutex_unlock(&ctl->ms->cs_main);
    progress_store_tx_unlock();
    pthread_mutex_lock(&cycle.mutex);
    cycle.proceed = true;
    pthread_cond_broadcast(&cycle.changed);
    pthread_mutex_unlock(&cycle.mutex);
    if (started) pthread_join(worker, NULL);
    reducer_ingest_set_context_retry_hook_for_testing(NULL, NULL);
    pthread_cond_destroy(&cycle.changed);
    pthread_mutex_destroy(&cycle.mutex);
    return started && attempted && main_free && !cycle.accepted &&
           strcmp(verdict.reject_reason, "time-too-old") == 0;
}

static int rbi_context_intake_case(void)
{
    int failures = 0;
    char dir[256], netdir[512], blocks[640];
    test_make_tmpdir(dir, sizeof(dir), "reducer_block_ingest_gate", "context");
    SetDataDir(dir);
    GetDataDir(true, netdir, sizeof(netdir));
    rbi_mkdir_p(netdir);
    snprintf(blocks, sizeof(blocks), "%s/blocks", netdir);
    rbi_mkdir_p(blocks);
    RBI_CHECK("context: isolated store opens", progress_store_open(dir));
    struct main_state ms;
    main_state_init(&ms);
    const struct chain_params *cp = chain_params_get();
    struct block_index parents[29];
    struct arith_uint256 limit;
    uint256_to_arith(&limit, &cp->consensus.powLimit);
    for (int h = 0; h < 29; h++) {
        block_index_init(&parents[h]);
        parents[h].hashBlock.data[0] = (uint8_t)(h + 1);
        parents[h].phashBlock = &parents[h].hashBlock;
        parents[h].nHeight = h; parents[h].nTime = 1600000000u + (uint32_t)h;
        parents[h].nBits = arith_uint256_get_compact(&limit, false);
        parents[h].nStatus = BLOCK_VALID_TREE;
        parents[h].pprev = h ? &parents[h - 1] : NULL;
        test_block_map_insert(&ms.map_block_index, parents[h].phashBlock, &parents[h]);
    }
    active_chain_move_window_tip(&ms.chain_active, &parents[28]);
    ms.pindex_best_header = &parents[28];
    RBI_CHECK("context: header stage binds", header_admit_stage_init(&ms));
    struct chain_activation_controller ctl;
    activation_controller_init(&ctl, &ms, NULL, cp, netdir);
    struct block candidate;
    bool built = rbi_build_regtest_block(&candidate, 29, parents[28].phashBlock, cp, NULL);
    if (built) {
        candidate.header.nTime = (uint32_t)block_index_get_median_time_past(&parents[28]);
        candidate.header.nBits = GetNextWorkRequired(&parents[28], &candidate.header, &cp->consensus);
        built = mine_block_pow(&candidate, 29, cp, 0);
    }
    RBI_CHECK("context: equal-MTP full block has real valid PoW", built);
    if (built) {
        RBI_CHECK("context: complete ancestry does not use sparse/IBD bypass",
            !process_block_should_skip_contextual_header(&ms, &parents[28], &cp->consensus));
        for (int route = 0; route < 3; route++) {
            struct validation_state verdict;
            int writes = sqlite3_total_changes(progress_store_db());
            size_t entries = ms.map_block_index.size;
            uint64_t cursor = header_admit_stage_cursor();
            bool ordered = false;
            bool accepted = rbi_intake_main_order(&ctl, &candidate, route, &verdict, &ordered);
            RBI_CHECK("context: intake main waiter leaves progress available", ordered);
            RBI_CHECK("context: all intake routes reject equal MTP before mutation",
                !accepted && strcmp(verdict.reject_reason, "time-too-old") == 0 &&
                sqlite3_total_changes(progress_store_db()) == writes && ms.map_block_index.size == entries &&
                header_admit_stage_cursor() == cursor && active_chain_height(&ms.chain_active) == 28 &&
                mailbox_header_admit_drain(rbi_discard_header) == 0);
        }
        RBI_CHECK("context: progress contention releases main before retry",
                  rbi_progress_contention(&ctl, &candidate));
        failures += rbi_context_valid_twin(&ctl, &candidate, &parents[28]);
    }
    block_free(&candidate);
    header_admit_stage_shutdown();
    activation_controller_destroy(&ctl);
    main_state_free(&ms);
    progress_store_close();
    test_cleanup_tmpdir(dir);
    SetDataDir(""); ClearDataDirCache();
    return failures;
}

/* Create the hermetic tmp datadir tree (with the net-specific blocks/ dir),
 * then open the fresh progress store and event log in it. On success stores
 * the open event log in *out_lg and fills the dir/netdir/blocksdir path
 * buffers the caller needs for the controller and teardown; on a setup
 * failure the helper closes the store, removes the tmp tree, restores the
 * global datadir + default chain, and leaves *out_lg NULL so the caller
 * aborts. Returns this phase's RBI_CHECK failure count. */
static int rbi_open_hermetic_datadir_store(char *dir, size_t dir_size,
                                           char *netdir, size_t netdir_size,
                                           char *blocksdir,
                                           size_t blocksdir_size,
                                           event_log_t **out_lg)
{
    int failures = 0;
    *out_lg = NULL;

    rbi_mkdir_p("./test-tmp");
    test_fmt_tmpdir(dir, dir_size, "reducer_block_ingest_gate", "main");
    rbi_mkdir_p(dir);

    /* Point the global datadir at the hermetic tmp dir so the front door's
     * write_block_to_disk(ctl->datadir, ...) and the stages' block reader
     * (GetDataDir(net_specific=true)) share one blocks/ directory. Use the
     * net-specific path GetDataDir returns for the controller and pre-create
     * its blocks/ dir. */
    SetDataDir(dir);
    GetDataDir(true /*net-specific (regtest subdir)*/, netdir, netdir_size);
    rbi_mkdir_p(netdir);
    snprintf(blocksdir, blocksdir_size, "%s/blocks", netdir);
    rbi_mkdir_p(blocksdir);

    char log_path[512];
    snprintf(log_path, sizeof(log_path), "%s/events.log", dir);

    progress_store_close();
    bool store_ok = progress_store_open(dir);
    RBI_CHECK("progress_store opens at fresh datadir", store_ok);

    event_log_t *lg = store_ok ? event_log_open(log_path) : NULL;
    RBI_CHECK("event log opens", lg != NULL);

    if (!store_ok || !lg) {
        if (lg)
            event_log_close(lg);
        progress_store_close();
        test_cleanup_tmpdir(blocksdir);
        test_cleanup_tmpdir(netdir);
        test_cleanup_tmpdir(dir);
        SetDataDir("");
        ClearDataDirCache();
        chain_params_select(CHAIN_MAIN);
    } else {
        *out_lg = lg;
    }
    return failures;
}

/* Insert the genesis block_index into the map, the active chain and the
 * best-header anchor. Returns this phase's RBI_CHECK failure count. */
static int rbi_install_genesis_anchor(struct main_state *ms,
                                      struct uint256 *genesis_hash)
{
    int failures = 0;
    struct block_index *genesis = chainstate_insert_block_index(
        (struct chainstate *)ms, genesis_hash);
    RBI_CHECK("genesis block_index inserted", genesis != NULL);
    if (genesis) {
        genesis->nHeight = 0;
        genesis->nStatus = BLOCK_HAVE_DATA | BLOCK_VALID_SCRIPTS;
        genesis->nTx = 1;
        genesis->nChainTx = 1;
        genesis->nChainWork = GetBlockProof(genesis);
        active_chain_move_window_tip(&ms->chain_active, genesis);
        ms->pindex_best_header = genesis;
    }
    return failures;
}

/* Init all eight reducer stages, then seed the genesis utxo_apply_log row
 * and the tip_finalize anchor. *stages_ok reports whether every stage init
 * succeeded. Returns this phase's RBI_CHECK failure count. */
static int rbi_bind_reducer_stages_and_seed_anchor(struct main_state *ms,
                                                   struct uint256 *genesis_hash,
                                                   bool *stages_ok)
{
    int failures = 0;
    *stages_ok =
        header_admit_stage_init(ms) &&
        validate_headers_stage_init(ms) &&
        body_fetch_stage_init(ms) &&
        body_persist_stage_init(ms) &&
        script_validate_stage_init(ms) &&
        proof_validate_stage_init(ms) &&
        utxo_apply_stage_init(ms) &&
        tip_finalize_stage_init(ms);
    RBI_CHECK("all eight reducer stages init", *stages_ok);

    /* Now that utxo_apply created its log table, seed the genesis (height 0)
     * applied row so the cold-start anchor can finalize cleanly into block 1
     * (see rbi_seed_genesis_utxo_apply_row). */
    if (*stages_ok)
        RBI_CHECK("seed genesis utxo_apply_log row",
                  rbi_seed_genesis_utxo_apply_row(progress_store_db()));

    /* Seed the processed genesis anchor after stage initialization: this
     * advances upstream cursors to 1 while preserving the fresh H0 authority. */
    RBI_CHECK("tip_finalize anchor seed at genesis",
              tip_finalize_stage_seed_anchor(0, genesis_hash->data, false));
    return failures;
}

/* Build and mine the standalone height-1 block under test and confirm it
 * passes the front door's stateless check_block gate; the block is freed
 * here. Reports *mined1 and *cb_value. Returns this phase's RBI_CHECK
 * failure count. */
static int rbi_verify_block1_passes_front_door_gate(
    const struct chain_params *cp, struct uint256 *genesis_hash,
    bool stages_ok, int64_t *cb_value, bool *mined1)
{
    int failures = 0;
    struct block blk1;
    block_init(&blk1);
    bool built1 = stages_ok &&
                  rbi_build_regtest_block(&blk1, 1, genesis_hash, cp,
                                          cb_value);
    RBI_CHECK("regtest block at height 1 builds", built1);
    *mined1 = built1 && mine_block_pow(&blk1, 1, cp, 0);
    RBI_CHECK("mine_block_pow solves Equihash (48,5) + nonce", *mined1);
    if (*mined1) {
        struct validation_state vs;
        validation_state_init(&vs);
        RBI_CHECK("mined block passes reducer check_block gate",
                  check_block(&blk1, &vs, cp, true, true, true));
    }
    block_free(&blk1);  /* rebuilt+admitted+persisted by the helper below */
    return failures;
}

/* Mine, header-admit and persist blocks 1 and 2 (rbi_mine_admit_persist) so
 * block 2 exists as the lookahead successor. blk1b/blk2 are caller-owned
 * (already block_init'd; the caller frees them); fills *hash1, *cb_txid
 * (block 1's coinbase txid, when block 1 prepared), *cb_value, *bi2 and
 * *prepared2. Returns this phase's RBI_CHECK failure count. */
static int rbi_prepare_blocks_one_and_two(struct rbi_ingest_ctx *ictx,
                                          struct uint256 *genesis_hash,
                                          bool mined1,
                                          struct block *blk1b,
                                          struct block *blk2,
                                          struct uint256 *hash1,
                                          struct uint256 *cb_txid,
                                          int64_t *cb_value,
                                          struct block_index **bi2,
                                          bool *prepared2)
{
    int failures = 0;
    struct uint256 hash2;
    uint256_set_null(&hash2);
    int64_t cb2_value = 0;
    struct block_index *bi1 = NULL;
    *bi2 = NULL;
    *prepared2 = false;

    bool prepared1 = mined1 &&
        rbi_mine_admit_persist(ictx, 1, genesis_hash, blk1b, hash1,
                               cb_value, &bi1);
    RBI_CHECK("block 1 mined + header-admitted + body-on-disk (HAVE_DATA)",
              prepared1);
    if (prepared1) *cb_txid = blk1b->vtx[0].hash;

    *prepared2 = prepared1 &&
        rbi_mine_admit_persist(ictx, 2, hash1, blk2, &hash2,
                               &cb2_value, bi2);
    RBI_CHECK("block 2 (lookahead successor) mined + admitted + body-on-disk",
              *prepared2);
    return failures;
}

/* Drive block 1's body through the reducer front door and kick the stages to
 * full convergence when the lookahead successor was prepared. Returns this
 * phase's RBI_CHECK failure count. */
static int rbi_ingest_block1_through_front_door(struct main_state *ms,
                                                struct chain_activation_controller *ctl,
                                                struct block *blk1b,
                                                struct block_index *bi2,
                                                bool prepared2)
{
    int failures = 0;
    bool front_door_ok = false;
    if (prepared2) {
        ms->pindex_best_header = bi2;  /* finalize down to the successor */
        (void)active_chain_extend_window(&ms->chain_active, bi2);

        struct validation_state out;
        validation_state_init(&out);
        front_door_ok = reducer_ingest_block(ctl, blk1b, REDUCER_SRC_MINED,
                                             true /*force: locally requested*/,
                                             &out);
        /* Drive stage work to full convergence: reducer_kick() drains only
         * within a bounded latency budget, so loop until a kick makes zero
         * advances (the cap is a runaway guard). */
        for (int it = 0; it < 1000 && reducer_kick(ctl) > 0; it++) {
            /* keep draining */
        }
        printf("reducer_block_ingest_gate: front-door verdict=%s%s\n",
               front_door_ok ? "accepted" : "pending",
               (!front_door_ok && out.reject_reason[0]) ? out.reject_reason
                                                        : "");
        /* The front door ran its real consensus gate (check_block) without a
         * stateless reject — a garbage block would have returned a DoS reason
         * here, not the benign tip-pending one. */
        RBI_CHECK("front door passed block 1 through the stateless gate "
                  "(no consensus reject)",
                  front_door_ok ||
                  strcmp(out.reject_reason, "block-not-finalized-by-reducer")
                      == 0);
    }
    return failures;
}

/* Assert the post-ingest invariants on the tip and the UTXO set: block 1's
 * finalized row with the window bounded to the prepared span, block 1's
 * coinbase live, and the SHA3 commitment moved. Returns this phase's
 * RBI_CHECK failure count. */
static int rbi_assert_block1_finalized_and_utxo_committed(
    struct main_state *ms, int height_before, uint64_t count_before,
    const uint8_t *commit_before, bool have_commit_before, bool applied2,
    struct uint256 *hash1, struct uint256 *cb_txid, int64_t cb_value)
{
    int failures = 0;
    /* ── (5a) ASSERT: block 1 finalized and the active window is bounded ──
     * Block 1 is finalized by the reducer. Block 2 is the prepared lookahead
     * successor; a full convergence drain may leave the visible active-chain
     * window at height 2, but it must not lag before block 1 or advance beyond
     * the staged lookahead. */
    int height_after = active_chain_height(&ms->chain_active);
    printf("reducer_block_ingest_gate: tip height %d -> %d\n",
           height_before, height_after);
    RBI_CHECK("active_chain_height reached block 1 and stayed within the "
              "prepared lookahead span",
              height_after >= height_before + 1 &&
              height_after <= height_before + 2);
    RBI_CHECK("block 1 is finalized by tip_finalize (reducer, not legacy)",
              tip_finalize_stage_finalized_total() >= 1);
    /* Block 1 landed on the active chain: tip_finalize's one-block-lookahead
     * convention stores at height H the hash of the block at H+1, so block 1
     * is witnessed by the row at height 0 carrying its hash. */
    {
        uint8_t fin_hash[32] = {0};
        bool finalized_row = tip_finalize_stage_finalized_tip_at(
            progress_store_db(), 0, fin_hash);
        RBI_CHECK("block 1 has a durable finalized tip row (height-0 lookahead "
                  "row carries block 1's hash)",
                  finalized_row && memcmp(fin_hash, hash1->data, 32) == 0);
    }

    /* ── (5b) ASSERT: UTXO commitment recomputes WITH the applied block 1 ──
     * Block 1's coinbase is live in the UTXO set and the SHA3 commitment moved.
     * (The set also carries block 2's coinbase as the pending successor; we
     * assert specifically on block 1's coinbase — the block under test.) */
    uint64_t count_after = (uint64_t)coins_kv_count(progress_store_db());
    printf("reducer_block_ingest_gate: utxo count %llu -> %llu\n",
           (unsigned long long)count_before, (unsigned long long)count_after);
    /* Block 1 added exactly one new coinbase UTXO over the genesis baseline
     * (block 2's coinbase is also live as the pending successor). */
    RBI_CHECK("block 1's coinbase added exactly one UTXO over genesis",
              count_after == count_before + 1 + (applied2 ? 1 : 0));

    int64_t live_value = 0;
    bool cb_live = coins_kv_get(progress_store_db(), cb_txid->data, 0,
                                &live_value, NULL, 0, NULL);
    RBI_CHECK("block 1's coinbase output is live in the UTXO set", cb_live);
    RBI_CHECK("live coinbase value equals subsidy",
              cb_live && live_value == cb_value && cb_value > 0);

    uint8_t commit_after[32];
    bool have_commit_after =
        (coins_kv_commitment(progress_store_db(), commit_after) == 0);
    RBI_CHECK("post-ingest UTXO commitment recomputes", have_commit_after);
    RBI_CHECK("UTXO commitment changed after the block applied",
              have_commit_before && have_commit_after &&
              memcmp(commit_before, commit_after, 32) != 0);
    return failures;
}

/* Replay block 1 through the headers-first catch-up path and assert the
 * exact-hash bypass behaviour. Returns this phase's RBI_CHECK failure
 * count. */
static int rbi_assert_known_header_catchup_bypass(
    struct chain_activation_controller *ctl, struct block *blk1b)
{
    int failures = 0;
    RBI_CHECK("known-header fast path starts with an empty admit inbox",
              mailbox_header_admit_drain(rbi_discard_header) == 0);
    uint64_t known_before =
        reducer_ingest_catchup_known_header_bypass_total();
    uint64_t solution_skip_before =
        reducer_ingest_catchup_validated_solution_skip_total();
    struct validation_state catchup_out;
    validation_state_init(&catchup_out);
    bool catchup_final = reducer_stage_p2p_block_for_catchup(
        ctl, blk1b, &catchup_out);
    RBI_CHECK("known-header catch-up remains a staged, non-final verdict",
              !catchup_final &&
              strcmp(catchup_out.reject_reason,
                     "p2p-block-staged-for-reducer") == 0);
    RBI_CHECK("known-header catch-up takes the exact-hash bypass",
              reducer_ingest_catchup_known_header_bypass_total() ==
                  known_before + 1);
    RBI_CHECK("validated header avoids a redundant solution rewrite",
              reducer_ingest_catchup_validated_solution_skip_total() ==
                  solution_skip_before + 1);
    RBI_CHECK("known-header catch-up enqueues no duplicate header",
              mailbox_header_admit_drain(rbi_discard_header) == 0);
    return failures;
}

/* Regtest genesis constants follow zclassic src/chainparams.cpp,
 * distributed under the MIT license. */
static bool rbi_regtest_genesis(struct block *block, const struct chain_params *cp)
{
    static const char timestamp[] =
        "Zclassic860413afe207aa173afee4fcfa9166dc745651c754a41ea8f155646f5aa828ac";
    static const char pubkey_hex[] =
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb"
        "649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";
    static const char solution_hex[] =
        "05ffd6ad016271ade20cfce093959c3addb2079629f9f123c52ef920caa316531af5af3f";
    const uint8_t difficulty[] = {0xff, 0xff, 0x00, 0x1d}, four[] = {4};
    uint8_t pubkey[65];
    block_init(block);
    block->vtx = zcl_calloc(1, sizeof(*block->vtx), "regtest genesis tx");
    if (!block->vtx) return false;
    block->num_vtx = 1;
    struct transaction *tx = block->vtx;
    transaction_init(tx);
    if (!transaction_alloc(tx, 1, 1) ||
        !zcl_hex_decode_lower(pubkey_hex, pubkey, sizeof(pubkey)) ||
        !zcl_hex_decode_lower(solution_hex, block->header.nSolution, 36)) return false;
    tx->version = 1;
    tx->vout[0].value = 0;
    bool ok = script_push_data(&tx->vin[0].script_sig, difficulty, sizeof(difficulty)) &&
        script_push_data(&tx->vin[0].script_sig, four, sizeof(four)) &&
        script_push_data(&tx->vin[0].script_sig, (const uint8_t *)timestamp, sizeof(timestamp) - 1) &&
        script_push_data(&tx->vout[0].script_pub_key, pubkey, sizeof(pubkey)) &&
        script_push_op(&tx->vout[0].script_pub_key, OP_CHECKSIG);
    if (!ok) return false;
    transaction_compute_hash(tx);
    block->header.hashMerkleRoot = tx->hash;
    block->header.nVersion = 4;
    block->header.nTime = 1482971059u;
    block->header.nBits = 0x200f0f0fu;
    block->header.nNonce.data[0] = 9;
    block->header.nSolutionSize = 36;
    struct uint256 hash;
    block_get_hash(block, &hash);
    return uint256_eq(&hash, &cp->consensus.hashGenesisBlock);
}

static bool rbi_store_body(const char *dir, const struct chain_params *cp,
                           struct block *block, struct block_index *index)
{
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    return index && write_block_to_disk(block, &pos, dir, cp->pchMessageStart) &&
           block_index_set_have_data_verified(index, &pos, dir);
}

static bool rbi_bind_genesis_index(struct block_index *genesis,
                                   struct block_index *first,
                                   struct block_index *second,
                                   const struct block_header *header)
{
    if (!genesis || !first || !second || first->pprev != genesis || second->pprev != first ||
        !block_index_set_hdrext(genesis, &header->hashMerkleRoot, &header->nNonce,
                                header->nSolution, header->nSolutionSize)) return false;
    genesis->nVersion = header->nVersion;
    genesis->hashFinalSaplingRoot = header->hashFinalSaplingRoot;
    genesis->nTime = header->nTime;
    genesis->nBits = header->nBits;
    genesis->nChainWork = GetBlockProof(genesis);
    struct arith_uint256 work = GetBlockProof(first);
    arith_uint256_add(&first->nChainWork, &genesis->nChainWork, &work);
    work = GetBlockProof(second);
    arith_uint256_add(&second->nChainWork, &first->nChainWork, &work);
    return true;
}


static bool rbi_prepare_paths(const char *dir, char *netdir, size_t nn,
                              char *dbpath, size_t dn)
{
    char blocks[512];
    int a = snprintf(netdir, nn, "%s/regtest", dir);
    int b = snprintf(dbpath, dn, "%s/node.db", dir);
    int c = snprintf(blocks, sizeof(blocks), "%s/blocks", netdir);
    return a >= 0 && (size_t)a < nn && b >= 0 && (size_t)b < dn &&
           c >= 0 && (size_t)c < sizeof(blocks) &&
           mkdir(netdir, 0700) == 0 && mkdir(blocks, 0700) == 0;
}

static bool rbi_prepare_producer(const char *dir, struct main_state *ms,
                                 const struct chain_params *cp,
                                 struct block *first, struct block *second,
                                 const struct uint256 *hash1,
                                 struct block_index *bi2)
{
    char netdir[512], dbpath[512];
    if (!rbi_prepare_paths(dir, netdir, sizeof(netdir), dbpath, sizeof(dbpath))) return false;
    struct block_index *bi0 = block_map_find(&ms->map_block_index, &cp->consensus.hashGenesisBlock);
    struct block_index *bi1 = block_map_find(&ms->map_block_index, hash1);
    struct block genesis;
    bool ok = rbi_regtest_genesis(&genesis, cp) &&
        rbi_bind_genesis_index(bi0, bi1, bi2, &genesis.header) &&
        rbi_store_body(netdir, cp, &genesis, bi0) &&
        rbi_store_body(netdir, cp, first, bi1) &&
        rbi_store_body(netdir, cp, second, bi2);
    if (!ok) { block_free(&genesis); return false; }
    struct node_db ndb = {0};
    if (!node_db_open(&ndb, dbpath)) { block_free(&genesis); return false; }
    ok = node_db_catchup_test_sync_block_lean(&ndb, &genesis, bi0) &&
         node_db_catchup_test_sync_block_lean(&ndb, first, bi1) &&
         node_db_catchup_test_sync_block_lean(&ndb, second, bi2) &&
         save_block_index_flat_identity(dir, ms, NULL).ok;
    block_free(&genesis);
    node_db_close(&ndb);
    struct node_db reopened = {0};
    if (!node_db_open_existing_runtime(&reopened, dbpath, "regtest fixture verification")) return false;
    return node_db_close_checked(&reopened) && ok;
}


static int rbi_prepare_if_requested(struct main_state *ms, const struct chain_params *cp,
    struct block *first, struct block *second, const struct uint256 *hash1,
    struct block_index *bi2, int prior_failures)
{
    if (!rbi_producer_dir || prior_failures) return 0;
    int failures = 0;
    RBI_CHECK("prepare real regtest producer input",
        rbi_prepare_producer(rbi_producer_dir, ms, cp, first, second, hash1, bi2));
    return failures;
}

int test_reducer_block_ingest_gate(void)
{
    printf("\n=== reducer block-ingest gate "
           "(MVP: one real regtest block -> reducer front door -> tip+1) ===\n");
    int failures = 0;

    /* OPT-IN gate. This drives the real reducer through process-global
     * singletons, so it is deterministic only in a fresh process; the
     * parallel runner reuses workers across groups. Run it isolated (`make
     * mvp-it-works` uses --only); the default `make ci` suite skips it. */
    if (!getenv("ZCL_STRESS_TESTS")) {
        printf("reducer_block_ingest_gate: SKIP "
               "(set ZCL_STRESS_TESTS=1 and run isolated via "
               "`make mvp-it-works`)\n");
        return 0;
    }

    blocker_module_init();

    /* The default runner inits CHAIN_MAIN; switch to regtest so the mined
     * (48,5) PoW passes the front-door check_block gate, and restore on the
     * way out so the sequential runner is unaffected (the parallel runner
     * forks per group, so it is naturally isolated). */
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    failures += rbi_context_intake_case();

    /* Sanity: regtest really is the small (48,5) parameter set the miner can
     * solve in-process. */
    {
        unsigned int n = chain_params_equihash_n(cp, 1);
        unsigned int k = chain_params_equihash_k(cp, 1);
        RBI_CHECK("regtest is Equihash (48,5)", n == 48 && k == 5);
    }

    /* ── (1) Stand up a fresh node-db / progress.kv at genesis ──────────── */
    char dir[256];
    char netdir[512];
    char blocksdir[640];
    event_log_t *lg = NULL;
    failures += rbi_open_hermetic_datadir_store(dir, sizeof(dir), netdir,
                                                sizeof(netdir), blocksdir,
                                                sizeof(blocksdir), &lg);
    if (!lg) {
        printf("=== reducer block-ingest gate: %d failures (setup) ===\n",
               failures);
        return failures;
    }

    /* utxo_apply writes the applied coinbase into the kernel coins_kv — the
     * SOLE live UTXO author and read source. The UTXO-count/commitment
     * assertions below read coins_kv directly, so they compare the store the
     * reducer genuinely authored. */

    struct main_state ms;
    main_state_init(&ms);

    /* Seed genesis exactly the way boot.c does: a block_index at height 0,
     * HAVE_DATA + VALID_SCRIPTS, real chain-work, installed in the map, the
     * active chain, and as the best-header anchor. The reducer extends the
     * window from pindex_best_header, so block 1 builds on this. */
    struct uint256 genesis_hash = cp->consensus.hashGenesisBlock;
    failures += rbi_install_genesis_anchor(&ms, &genesis_hash);

    /* Bind the fresh genesis authority before adding durable anchor history,
     * matching test_boot_matrix's production-default stage setup. */
    bool stages_ok = false;
    failures += rbi_bind_reducer_stages_and_seed_anchor(&ms, &genesis_hash,
                                                        &stages_ok);

    /* Build the activation controller (its mutex serializes the front door;
     * its params drive check_block). datadir is stored by pointer, so it must
     * outlive the controller and equal the stages' net-specific GetDataDir
     * path; `netdir` stays in scope through teardown. */
    struct chain_activation_controller ctl;
    activation_controller_init(&ctl, &ms, NULL, cp, netdir);

    /* ── (2) Record genesis tip height + UTXO commitment ────────────────── */
    int height_before = active_chain_height(&ms.chain_active);
    RBI_CHECK("genesis tip height is 0", height_before == 0);

    /* Snapshot the coins_kv set the reducer writes; it is empty here, so
     * count_before==0 and commit_before is the empty-set hash. */
    uint64_t count_before = (uint64_t)coins_kv_count(progress_store_db());
    uint8_t commit_before[32];
    bool have_commit_before =
        (coins_kv_commitment(progress_store_db(), commit_before) == 0);
    RBI_CHECK("genesis UTXO commitment computed", have_commit_before);
    printf("reducer_block_ingest_gate: genesis utxo count=%llu\n",
           (unsigned long long)count_before);

    struct rbi_ingest_ctx ictx = { .cp = cp, .ms = &ms, .ctl = &ctl,
                                   .datadir = netdir };

    /* ── (3) Mine ONE valid regtest block at height 1 (the block under test)
     * and confirm it passes the EXACT stateless gate the reducer front door
     * applies (check_block with check_pow=true). If this fails the front door
     * would reject before any stage runs. */
    int64_t cb_value = 0;
    bool mined1 = false;
    failures += rbi_verify_block1_passes_front_door_gate(cp, &genesis_hash,
                                                          stages_ok,
                                                          &cb_value,
                                                          &mined1);

    /* ── (3b) Prepare blocks 1 and 2 in the "headers + bodies synced" state ──
     * Block 2 is the lookahead successor tip_finalize needs to finalize
     * block 1. */
    struct block blk1b, blk2;
    block_init(&blk1b);
    block_init(&blk2);
    struct uint256 hash1, cb_txid;
    uint256_set_null(&hash1);
    uint256_set_null(&cb_txid);
    struct block_index *bi2 = NULL;
    bool prepared2 = false;
    failures += rbi_prepare_blocks_one_and_two(&ictx, &genesis_hash, mined1,
                                               &blk1b, &blk2, &hash1,
                                               &cb_txid, &cb_value, &bi2,
                                               &prepared2);

    /* ── (4) Drive block 1's body through the reducer front door ───────────
     * reducer_ingest_block runs check_block (real Equihash gate) then drains
     * the eight stages under the activation mutex. With block 2 as the
     * lookahead successor, the drain applies and finalizes block 1. */
    failures += rbi_ingest_block1_through_front_door(&ms, &ctl, &blk1b, bi2,
                                                     prepared2);

    /* The reducer (not legacy connect_block) applied block 1 end-to-end through
     * the front door: utxo_apply recorded a success at height 1, no
     * unknown-spend. */
    RBI_CHECK("utxo_apply succeeded at height 1 (reducer consensus)",
              utxo_apply_stage_succeeded_at(1));
    RBI_CHECK("utxo_apply recorded no spend-unknown",
              utxo_apply_stage_spend_unknown_total() == 0);
    bool applied2 = utxo_apply_stage_succeeded_at(2);
    struct uint256 wrong_hash = hash1;
    wrong_hash.data[0] ^= 1;
    RBI_CHECK("ordinary on-demand retains existing path",
              reducer_private_rpc_applied_for_testing(REDUCER_SRC_MINED, 999, &wrong_hash));
    RBI_CHECK("select private profile for synchronous evidence checks",
              chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    RBI_CHECK("private submit requires exact applied evidence",
              reducer_private_rpc_applied_for_testing(REDUCER_SRC_SUBMIT, 1, &hash1) &&
              !reducer_private_rpc_applied_for_testing(REDUCER_SRC_SUBMIT, 1, &wrong_hash) &&
              !reducer_private_rpc_applied_for_testing(REDUCER_SRC_MINED, 999, &hash1));
    sqlite3 *evidence_db = progress_store_db();
    uint8_t lookahead_hash[32];
    RBI_CHECK("lookahead cannot substitute for missing apply",
              evidence_db && sqlite3_exec(evidence_db, "SAVEPOINT witness_test", NULL, NULL, NULL) == SQLITE_OK &&
              tip_finalize_stage_block_hash_at(evidence_db, 1, lookahead_hash) &&
              !memcmp(lookahead_hash, hash1.data, 32) &&
              sqlite3_exec(evidence_db, "DELETE FROM utxo_apply_log WHERE height=1", NULL, NULL, NULL) == SQLITE_OK &&
              !reducer_private_rpc_applied_for_testing(REDUCER_SRC_MINED, 1, &hash1));
    RBI_CHECK("restore applied fixture row", evidence_db &&
              sqlite3_exec(evidence_db, "ROLLBACK TO witness_test", NULL, NULL, NULL) == SQLITE_OK &&
              sqlite3_exec(evidence_db, "RELEASE witness_test", NULL, NULL, NULL) == SQLITE_OK);
    RBI_CHECK("release2 submit and mining require applied evidence",
              chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
              !reducer_private_rpc_applied_for_testing(REDUCER_SRC_SUBMIT, 1, &wrong_hash) &&
              !reducer_private_rpc_applied_for_testing(REDUCER_SRC_MINED, 999, &hash1));
    RBI_CHECK("private P2P retains existing path",
              reducer_private_rpc_applied_for_testing(REDUCER_SRC_P2P, 999, &wrong_hash));
    chain_params_select(CHAIN_REGTEST);

    /* ── (5) Assert the post-ingest state: finality + UTXO commitment ──── */
    failures += rbi_assert_block1_finalized_and_utxo_committed(
        &ms, height_before, count_before, commit_before, have_commit_before,
        applied2, &hash1, &cb_txid, cb_value);

    /* Headers-first catch-up must not replay an exact known header through the
     * bounded mailbox. It still stages/persists the body and preserves the
     * normal pending-reducer verdict. */
    failures += rbi_assert_known_header_catchup_bypass(&ctl, &blk1b);

    failures += rbi_prepare_if_requested(&ms, cp, &blk1b, &blk2, &hash1, bi2, failures);

    /* ── (6) Teardown ───────────────────────────────────────────────────── */
    /* Both helper-built blocks were block_init'd unconditionally; block_free is
     * safe on an empty or partially-built block. (blk1 was already freed above
     * after the standalone check_block confirmation.) */
    block_free(&blk1b);
    block_free(&blk2);

    tip_finalize_stage_shutdown();
    utxo_apply_stage_shutdown();
    proof_validate_stage_shutdown();
    script_validate_stage_shutdown();
    body_persist_stage_shutdown();
    body_fetch_stage_shutdown();
    validate_headers_stage_shutdown();
    header_admit_stage_shutdown();

    activation_controller_destroy(&ctl);

    main_state_free(&ms);
    event_log_close(lg);
    progress_store_close();
    /* Remove the on-disk block file the front door wrote, then the dirs. */
    test_cleanup_tmpdir(blocksdir);
    test_cleanup_tmpdir(netdir);
    test_cleanup_tmpdir(dir);

    /* Restore the global datadir + the runner's default chain. */
    SetDataDir("");
    ClearDataDirCache();
    chain_params_select(CHAIN_MAIN);

    printf("=== reducer block-ingest gate: %d failure(s) ===\n", failures);
    return failures;
}
