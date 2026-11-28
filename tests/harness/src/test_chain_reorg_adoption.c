/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "test/test_core.h"
#include "bloom/merkle.h"
#include "chain/chainparams.h"
#include "chain/chainparamsbase.h"
#include "chain/pow.h"
#include "chain/subsidy.h"
#include "consensus/validation.h"
#include "core/uint256.h"
#include "core/arith_uint256.h"
#include "domain/consensus/coinbase.h"
#include "mining/miner.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "services/chain_activation_service.h"
#include "services/reducer_ingest_service.h"
#include "storage/progress_store.h"
#include "jobs/header_admit_stage.h"
#include "jobs/validate_headers_stage.h"
#include "jobs/body_fetch_stage.h"
#include "jobs/body_persist_stage.h"
#include "jobs/script_validate_stage.h"
#include "jobs/proof_validate_stage.h"
#include "jobs/utxo_apply_stage.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/stage_helpers.h"
#include "util/blocker.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"
#include "validation/process_block.h"

struct cra_env {
    char dir[256], netdir[512];
    const struct chain_params *cp;
    struct main_state ms;
    struct chain_activation_controller *ctl;
    bool bodies_accepted;
};

static bool cra_stages(struct main_state *ms)
{
    return header_admit_stage_init(ms) && validate_headers_stage_init(ms) &&
        body_fetch_stage_init(ms) && body_persist_stage_init(ms) &&
        script_validate_stage_init(ms) && proof_validate_stage_init(ms) &&
        utxo_apply_stage_init(ms) && tip_finalize_stage_init(ms);
}

static bool cra_open(struct cra_env *e)
{
    test_make_tmpdir(e->dir, sizeof(e->dir), "chain_reorg_adoption", "node");
    chain_params_select(CHAIN_REGTEST);
    e->cp = chain_params_get();
    SetDataDir(e->dir);
    GetDataDir(true, e->netdir, sizeof(e->netdir));
    char blocks[640];
    snprintf(blocks, sizeof(blocks), "%s/blocks", e->netdir);
    if ((mkdir(e->netdir, 0700) != 0 && errno != EEXIST) ||
        (mkdir(blocks, 0700) != 0 && errno != EEXIST) ||
        !progress_store_open(e->dir)) return false;
    main_state_init(&e->ms);
    struct block_index *genesis = chainstate_insert_block_index(
        (struct chainstate *)&e->ms, &e->cp->consensus.hashGenesisBlock);
    if (!genesis) return false;
    genesis->nHeight = 0;
    genesis->nStatus = BLOCK_HAVE_DATA | BLOCK_VALID_SCRIPTS;
    genesis->nTx = genesis->nChainTx = 1;
    genesis->nChainWork = GetBlockProof(genesis);
    if (!active_chain_move_window_tip(&e->ms.chain_active, genesis)) return false;
    e->ms.pindex_best_header = genesis;
    if (!cra_stages(&e->ms)) return false;
    e->ctl = boot_activation_controller();
    activation_controller_init(e->ctl, &e->ms, NULL, e->cp, e->netdir);
    e->bodies_accepted = true;
    return true;
}

static void cra_close(struct cra_env *e)
{
    tip_finalize_stage_shutdown();
    utxo_apply_stage_shutdown();
    proof_validate_stage_shutdown();
    script_validate_stage_shutdown();
    body_persist_stage_shutdown();
    body_fetch_stage_shutdown();
    validate_headers_stage_shutdown();
    header_admit_stage_shutdown();
    activation_controller_destroy(e->ctl);
    main_state_free(&e->ms);
    progress_store_close();
    test_rm_rf(e->dir);
    SetDataDir("");
    ClearDataDirCache();
    chain_params_select(CHAIN_MAIN);
}

/* Same coinbase and Equihash construction as test_regtest_generate. */
static bool cra_build(struct block *b, int height, const struct uint256 *parent,
                      const struct chain_params *cp, uint8_t salt)
{
    block_init(b);
    b->vtx = calloc(1, sizeof(*b->vtx));
    if (!b->vtx) return false;
    b->num_vtx = 1;
    transaction_init(b->vtx);
    if (!transaction_alloc(b->vtx, 1, 1)) return false;
    struct script script;
    script_init(&script);
    script.data[0] = 0x76; script.data[1] = 0xa9; script.data[2] = 0x14;
    for (int i = 0; i < 20; i++) script.data[3 + i] = (uint8_t)(0x10 + i + salt);
    script.data[23] = 0x88; script.data[24] = 0xac; script.size = 25;
    struct domain_consensus_coinbase_inputs in = {
        .n_height = height, .subsidy = get_block_subsidy(height, &cp->consensus),
        .total_fees = 0, .miner_script = &script, .params = &cp->consensus
    };
    if (!domain_consensus_coinbase_build(&in, b->vtx).ok) return false;
    b->header.hashMerkleRoot = compute_merkle_root(&b->vtx[0].hash, 1);
    b->header.hashPrevBlock = *parent;
    b->header.nTime = 1600000000u + (uint32_t)height;
    struct arith_uint256 limit;
    uint256_to_arith(&limit, &cp->consensus.powLimit);
    b->header.nBits = arith_uint256_get_compact(&limit, false);
    return mine_block_pow(b, height, cp, 100000);
}

static bool cra_ingest(struct cra_env *e, struct block *b, const char *name)
{
    struct validation_state vs;
    bool ok = reducer_ingest_block(e->ctl, b, REDUCER_SRC_P2P, false, &vs);
    e->bodies_accepted = e->bodies_accepted && ok;
    struct uint256 hash;
    char hex[65];
    block_get_hash(b, &hash);
    uint256_get_hex(&hash, hex);
    struct block_index *bi = block_map_find(&e->ms.map_block_index, &hash);
    printf("chain_reorg_adoption: %s hash=%s accepted=%d reason=%s indexed=%d have_data=%d header_cursor=%llu\n",
           name, hex, ok, vs.reject_reason, bi != NULL,
           bi && (bi->nStatus & BLOCK_HAVE_DATA) != 0,
           (unsigned long long)header_admit_stage_cursor());
    return bi != NULL && (bi->nStatus & BLOCK_HAVE_DATA);
}

static bool cra_header(struct cra_env *e, struct block *b, const char *name)
{
    struct validation_state vs;
    validation_state_init(&vs);
    struct block_index *bi = NULL;
    bool ok = accept_block_header(&b->header, &vs, &e->ms, e->cp, &bi);
    char hex[65] = "(none)";
    if (bi && bi->phashBlock) uint256_get_hex(bi->phashBlock, hex);
    printf("chain_reorg_adoption: header %s accepted=%d index=%p height=%d hash=%s reason=%s\n",
           name, ok, (void *)bi, bi ? bi->nHeight : -1, hex, vs.reject_reason);
    return ok && bi;
}

static bool cra_tip_is(struct cra_env *e, const struct uint256 *hash, int height)
{
    struct block_index *tip = active_chain_tip(&e->ms.chain_active);
    char hex[65] = "(none)";
    if (tip && tip->phashBlock) uint256_get_hex(tip->phashBlock, hex);
    printf("chain_reorg_adoption: active tip=%s height=%d expected_height=%d\n",
           hex, tip ? tip->nHeight : -1, height);
    return tip && tip->phashBlock && tip->nHeight == height &&
        uint256_eq(tip->phashBlock, hash);
}

static bool cra_body_readable(struct cra_env *e, struct block_index *bi,
                              const struct uint256 *hash, const char *name)
{
    struct block b;
    block_init(&b);
    bool read = bi && stage_default_block_reader(&b, bi, e->netdir, NULL);
    struct uint256 actual;
    if (read) block_get_hash(&b, &actual);
    bool matches = read && uint256_eq(&actual, hash);
    printf("chain_reorg_adoption: %s indexed=%d have_data=%d read=%d hash_matches=%d\n",
           name, bi != NULL, bi && (bi->nStatus & BLOCK_HAVE_DATA) != 0, read, matches);
    block_free(&b);
    return matches;
}

static bool cra_preconditions(struct cra_env *e, const struct uint256 *ph,
                              const struct uint256 *xh, const struct uint256 *y1h,
                              const struct uint256 *y2h)
{
    struct block_index *p = block_map_find(&e->ms.map_block_index, ph);
    struct block_index *x = block_map_find(&e->ms.map_block_index, xh);
    struct block_index *y1 = block_map_find(&e->ms.map_block_index, y1h);
    struct block_index *y2 = block_map_find(&e->ms.map_block_index, y2h);
    bool b1 = cra_body_readable(e, y1, y1h, "Y1");
    bool b2 = cra_body_readable(e, y2, y2h, "Y2");
    bool links = p && y1 && y2 && y1->pprev == p && y2->pprev == y1;
    bool heavier = x && y2 && arith_uint256_compare(&y2->nChainWork, &x->nChainWork) > 0;
    char wx[65] = "(none)", wy[65] = "(none)";
    if (x) arith_uint256_get_hex(&x->nChainWork, wx);
    if (y2) arith_uint256_get_hex(&y2->nChainWork, wy);
    printf("chain_reorg_adoption: links=%d X_work=%s Y2_work=%s heavier=%d\n",
           links, wx, wy, heavier);
    return b1 && b2 && links && heavier;
}

static void cra_cursors(struct cra_env *e)
{
    static const char *names[] = {"header_admit", "validate_headers", "body_fetch",
        "body_persist", "script_validate", "proof_validate", "utxo_apply", "tip_finalize"};
    sqlite3 *db = progress_store_db();
    printf("chain_reorg_adoption: durable cursors");
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        printf(" %s=%llu", names[i],
               (unsigned long long)stage_cursor_persisted(db, names[i], names[i]));
    struct block_index *window = active_chain_cached_tip(&e->ms.chain_active);
    char hex[65] = "(none)";
    if (window && window->phashBlock) uint256_get_hex(window->phashBlock, hex);
    printf(" window_tip=%s window_height=%d\n", hex, window ? window->nHeight : -1);
}

static void cra_drain(struct cra_env *e)
{
    struct block_index *last = active_chain_tip(&e->ms.chain_active);
    int stable = 0, rounds = 0;
    while (rounds < 200 && stable < 20) {
        (void)reducer_kick(e->ctl);
        struct block_index *tip = active_chain_tip(&e->ms.chain_active);
        stable = tip == last ? stable + 1 : 0;
        last = tip;
        rounds++;
    }
    printf("chain_reorg_adoption: rounds=%d stable=%d\n", rounds, stable);
    cra_cursors(e);
}

static bool cra_initial_chain(struct cra_env *e, struct block *p, struct block *x,
                              struct uint256 *ph, struct uint256 *xh)
{
    if (!cra_build(p, 1, &e->cp->consensus.hashGenesisBlock, e->cp, 0))
        return false;
    block_get_hash(p, ph);
    if (!cra_ingest(e, p, "P") || !cra_build(x, 2, ph, e->cp, 0))
        return false;
    block_get_hash(x, xh);
    if (!cra_ingest(e, x, "X")) return false;
    cra_drain(e);
    return cra_tip_is(e, xh, 2);
}

static bool cra_fork(struct cra_env *e, struct block *y1, struct block *y2,
                     const struct uint256 *ph, const struct uint256 *xh,
                     struct uint256 *y1h, struct uint256 *y2h)
{
    if (!cra_build(y1, 2, ph, e->cp, 1)) return false;
    block_get_hash(y1, y1h);
    if (!cra_build(y2, 3, y1h, e->cp, 1)) return false;
    block_get_hash(y2, y2h);
    if (!cra_header(e, y1, "Y1") || !cra_header(e, y2, "Y2")) return false;
    if (!cra_ingest(e, y1, "Y1") || !cra_ingest(e, y2, "Y2")) return false;
    return cra_preconditions(e, ph, xh, y1h, y2h);
}

int test_chain_reorg_adoption(void);
int test_chain_reorg_adoption(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: heavier local fork is adopted ===\n");
    blocker_module_init();
    struct cra_env e = {0};
    if (!cra_open(&e)) {
        printf("chain_reorg_adoption: setup failed\n");
        return 1;
    }
    struct block p = {0}, x = {0}, y1 = {0}, y2 = {0};
    struct uint256 ph, xh, y1h, y2h;
    ASSERT(cra_initial_chain(&e, &p, &x, &ph, &xh));
    ASSERT(cra_fork(&e, &y1, &y2, &ph, &xh, &y1h, &y2h));
    struct block_index *parent = block_map_find(&e.ms.map_block_index, &ph);
    ASSERT(parent != NULL);
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &y2h, parent->nHeight + 2));
    ASSERT(e.bodies_accepted);
_test_next:
    block_free(&p); block_free(&x); block_free(&y1); block_free(&y2);
    cra_close(&e);
    return failures;
}
