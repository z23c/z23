/* purpose: Exercise local fork adoption, unwind, and reconciliation. */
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
#include "script/standard.h"
#include "services/chain_activation_service.h"
#include "services/chain_tip.h"
#include "services/chain_restore_executor.h"
#include "services/block_index_integrity.h"
#include "controllers/sync_controller.h"
#include "models/wallet_tx.h"
#include "config/boot_internal.h"
#include "storage/coins_view_kv.h"
#include "validation/process_block_invalidate.h"
#include "validation/accept_to_mempool.h"
#include "wallet/wallet.h"
#include "event/event.h"
#include "services/reducer_ingest_service.h"
#include "storage/progress_store.h"
#include "storage/coins_kv.h"
#include "jobs/header_admit_adopt.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "jobs/utxo_apply_delta.h"
#include "jobs/reducer_frontier.h"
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
#include "validation/main_constants.h"

#ifdef ZCL_TESTING
extern int64_t boot_wallet_restore_for_test(struct boot_svc_ctx *,
    struct app_context *, int64_t, bool);
extern void boot_reorg_observer_set_for_test(void (*)(int, bool, void *), void *);
#endif

struct cra_env {
    char dir[256], netdir[512];
    const struct chain_params *cp;
    struct main_state ms;
    struct chain_activation_controller *ctl;
    bool initial_accepted, y1_accepted, y2_accepted;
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
    e->initial_accepted = true;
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
    if (strcmp(name, "P") == 0 || strcmp(name, "X") == 0)
        e->initial_accepted = e->initial_accepted && ok;
    if (strcmp(name, "Y1") == 0) e->y1_accepted = ok;
    if (strcmp(name, "Y2") == 0) e->y2_accepted = ok;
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

static int cra_test_adoption(void)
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
    ASSERT(e.initial_accepted);
    ASSERT(!e.y1_accepted);
    ASSERT(e.y2_accepted);
    ASSERT(!block_has_any_failure(block_map_find(&e.ms.map_block_index, &xh)));
    ASSERT(!block_has_any_failure(block_map_find(&e.ms.map_block_index, &y1h)));
    ASSERT(!block_has_any_failure(block_map_find(&e.ms.map_block_index, &y2h)));
_test_next:
    block_free(&p); block_free(&x); block_free(&y1); block_free(&y2);
    cra_close(&e);
    return failures;
}

struct cra_case {
    struct cra_env e;
    struct block p, x, y1, y2;
    struct uint256 ph, xh, y1h, y2h;
};

static bool cra_case_open(struct cra_case *c)
{
    return cra_open(&c->e) &&
        cra_initial_chain(&c->e, &c->p, &c->x, &c->ph, &c->xh) &&
        cra_fork(&c->e, &c->y1, &c->y2, &c->ph, &c->xh, &c->y1h, &c->y2h);
}

static void cra_case_close(struct cra_case *c)
{
    block_free(&c->p);
    block_free(&c->x);
    block_free(&c->y1);
    block_free(&c->y2);
    cra_close(&c->e);
}

static int cra_test_coins(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: fork coins and cursors follow winner ===\n");
    struct cra_case c = {0};
    struct block y3 = {0};
    ASSERT(cra_case_open(&c));
    cra_drain(&c.e);
    sqlite3 *db = progress_store_db();
    ASSERT(coins_kv_exists_checked(db, c.x.vtx[0].hash.data, 0) == 0);
    ASSERT(coins_kv_exists_checked(db, c.y1.vtx[0].hash.data, 0) == 1);
    ASSERT(coins_kv_exists_checked(db, c.y2.vtx[0].hash.data, 0) == 1);
    ASSERT(stage_cursor_persisted(db, "utxo_apply", "utxo_apply") > 3);
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active)->nHeight == 3);
    ASSERT(cra_tip_is(&c.e, &c.y2h, 3));
    printf("chain_reorg_adoption: served height=%d expected=3\n",
           reducer_frontier_provable_tip_cached());
    ASSERT(reducer_frontier_provable_tip_cached() == 3);
    ASSERT(cra_build(&y3, 4, &c.y2h, c.e.cp, 1));
    ASSERT(cra_header(&c.e, &y3, "Y3"));
    struct uint256 y3h;
    block_get_hash(&y3, &y3h);
    c.e.ms.pindex_best_header = block_map_find(&c.e.ms.map_block_index, &y3h);
    ASSERT(c.e.ms.pindex_best_header != NULL);
    cra_drain(&c.e);
    (void)tip_finalize_stage_drain(1);
    printf("chain_reorg_adoption: best=%d finalizer=%llu blocked=%s\n",
           c.e.ms.pindex_best_header ? c.e.ms.pindex_best_header->nHeight : -1,
           (unsigned long long)tip_finalize_stage_cursor(),
           tip_finalize_stage_last_blocked_reason());
    ASSERT(stage_cursor_persisted(db, "tip_finalize", "tip_finalize") > 3);
    ASSERT(cra_tip_is(&c.e, &c.y2h, 3));
_test_next:
    block_free(&y3);
    cra_case_close(&c);
    return failures;
}

static int cra_test_no_repeat(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: adoption is not repeated ===\n");
    struct cra_case c = {0};
    uint64_t before = header_admit_adoption_count();
    ASSERT(cra_case_open(&c));
    cra_drain(&c.e);
    ASSERT(header_admit_adoption_count() == before + 1);
    cra_drain(&c.e);
    ASSERT(header_admit_adoption_count() == before + 1);
_test_next:
    cra_case_close(&c);
    return failures;
}

static int cra_test_missing_body(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: missing body prevents adoption until persisted ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x = {0}, y1 = {0}, y2 = {0};
    struct uint256 ph, xh, y1h, y2h;
    uint64_t before = header_admit_adoption_count();
    ASSERT(cra_open(&e));
    ASSERT(cra_initial_chain(&e, &p, &x, &ph, &xh));
    ASSERT(cra_build(&y1, 2, &ph, e.cp, 1));
    block_get_hash(&y1, &y1h);
    ASSERT(cra_build(&y2, 3, &y1h, e.cp, 1));
    block_get_hash(&y2, &y2h);
    ASSERT(cra_header(&e, &y1, "Y1"));
    ASSERT(cra_header(&e, &y2, "Y2"));
    ASSERT(cra_ingest(&e, &y1, "Y1"));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh, 2));
    ASSERT(header_admit_adoption_count() == before);
    ASSERT(cra_ingest(&e, &y2, "Y2"));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &y2h, 3));
    ASSERT(header_admit_adoption_count() == before + 1);
_test_next:
    block_free(&p); block_free(&x); block_free(&y1); block_free(&y2);
    cra_close(&e);
    return failures;
}

static bool cra_reset_to_x(struct cra_case *c)
{
    struct block_index *x = block_map_find(&c->e.ms.map_block_index, &c->xh);
    struct block_index *y = block_map_find(&c->e.ms.map_block_index, &c->y2h);
    if (!x || !y || !active_chain_move_window_tip(&c->e.ms.chain_active, x))
        return false;
    c->e.ms.pindex_best_header = y;
    return true;
}

static int cra_test_work(bool equal)
{
    int failures = 0;
    struct cra_case c = {0};
    ASSERT(cra_case_open(&c));
    ASSERT(cra_reset_to_x(&c));
    struct block_index *x = active_chain_cached_tip(&c.e.ms.chain_active);
    struct block_index *y = c.e.ms.pindex_best_header;
    y->nChainWork = equal ? x->nChainWork : x->pprev->nChainWork;
    uint64_t before = header_admit_adoption_count();
    ASSERT(header_admit_adopt_heavier_fork(&c.e.ms, progress_store_db(), 4));
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active) == x);
    ASSERT(header_admit_adoption_count() == before);
_test_next:
    cra_case_close(&c);
    return failures;
}

static int cra_test_equal_work(void)
{
    printf("\n=== chain_reorg_adoption: equal work does not adopt ===\n");
    return cra_test_work(true);
}

static int cra_test_lower_work(void)
{
    printf("\n=== chain_reorg_adoption: lower work does not adopt ===\n");
    return cra_test_work(false);
}

static int cra_test_failed_fork(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: failed fork does not adopt ===\n");
    struct cra_case c = {0};
    ASSERT(cra_case_open(&c));
    ASSERT(cra_reset_to_x(&c));
    struct block_index *x = active_chain_cached_tip(&c.e.ms.chain_active);
    struct block_index *y = block_map_find(&c.e.ms.map_block_index, &c.y1h);
    ASSERT(y != NULL);
    y->nStatus |= BLOCK_FAILED_VALID;
    uint64_t before = header_admit_adoption_count();
    ASSERT(header_admit_adopt_heavier_fork(&c.e.ms, progress_store_db(), 4));
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active) == x);
    ASSERT(header_admit_adoption_count() == before);
_test_next:
    cra_case_close(&c);
    return failures;
}

static bool cra_make_branch(struct cra_env *e, struct block *blocks,
                            struct uint256 *hashes, int count,
                            const struct uint256 *parent, uint8_t salt)
{
    for (int i = 0; i < count; i++) {
        const struct uint256 *prev = i ? &hashes[i - 1] : parent;
        if (!cra_build(&blocks[i], i + 2, prev, e->cp, salt)) return false;
        block_get_hash(&blocks[i], &hashes[i]);
    }
    return true;
}

static bool cra_ingest_branch(struct cra_env *e, struct block *blocks, int n)
{
    for (int i = 0; i < n; i++)
        if (!cra_ingest(e, &blocks[i], "branch")) return false;
    return true;
}

static bool cra_headers_branch(struct cra_env *e, struct block *blocks, int n)
{
    for (int i = 0; i < n; i++)
        if (!cra_header(e, &blocks[i], "fork")) return false;
    return true;
}

static int cra_test_finality(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: below finality does not adopt ===\n");
    enum { NX = ZCL_FINALITY_DEPTH + 1, NY = NX + 1 };
    struct cra_env e = {0};
    struct block p = {0}, x[NX] = {0}, y[NY] = {0};
    struct uint256 ph, xh[NX], yh[NY];
    ASSERT(cra_open(&e));
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    ASSERT(cra_ingest(&e, &p, "P"));
    ASSERT(cra_make_branch(&e, x, xh, NX, &ph, 0));
    ASSERT(cra_ingest_branch(&e, x, NX));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh[NX - 1], NX + 1));
    ASSERT(cra_make_branch(&e, y, yh, NY, &ph, 1));
    ASSERT(cra_headers_branch(&e, y, NY));
    uint64_t before = header_admit_adoption_count();
    ASSERT(cra_ingest_branch(&e, y, NY));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh[NX - 1], NX + 1));
    ASSERT(header_admit_adoption_count() == before);
_test_next:
    block_free(&p);
    for (int i = 0; i < NX; i++) block_free(&x[i]);
    for (int i = 0; i < NY; i++) block_free(&y[i]);
    cra_close(&e);
    return failures;
}

static int cra_test_long_fork(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: four blocks displace three ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x[3] = {0}, y[4] = {0};
    struct uint256 ph, xh[3], yh[4];
    ASSERT(cra_open(&e));
    ASSERT(cra_build(&p, 1, &e.cp->consensus.hashGenesisBlock, e.cp, 0));
    block_get_hash(&p, &ph);
    ASSERT(cra_ingest(&e, &p, "P"));
    ASSERT(cra_make_branch(&e, x, xh, 3, &ph, 0));
    ASSERT(cra_ingest_branch(&e, x, 3));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &xh[2], 4));
    ASSERT(cra_make_branch(&e, y, yh, 4, &ph, 1));
    ASSERT(cra_headers_branch(&e, y, 4));
    ASSERT(cra_ingest_branch(&e, y, 4));
    cra_drain(&e);
    ASSERT(cra_tip_is(&e, &yh[3], 5));
    ASSERT(stage_cursor_persisted(progress_store_db(), "utxo_apply",
                                  "utxo_apply") == 6);
_test_next:
    block_free(&p);
    for (int i = 0; i < 3; i++) block_free(&x[i]);
    for (int i = 0; i < 4; i++) block_free(&y[i]);
    cra_close(&e);
    return failures;
}

struct cra_hook_capture {
    int calls;
    int first, last, fork;
    bool committed;
    bool fail;
    uint64_t finalized_at_hook;
    uint8_t first_hash[32], last_hash[32];
};

static bool cra_capture_reconcile(const struct utxo_reorg_record *record,
                                  void *opaque, bool relay)
{
    (void)relay;
    struct cra_hook_capture *cap = opaque;
    cap->calls++;
    cap->first = record->first_height;
    cap->last = record->last_height;
    cap->fork = record->fork_height;
    cap->committed = sqlite3_get_autocommit(progress_store_db()) != 0;
    cap->finalized_at_hook = tip_finalize_stage_cursor();
    memcpy(cap->first_hash, record->first_hash, 32);
    memcpy(cap->last_hash, record->last_hash, 32);
    return !cap->fail;
}

static int cra_test_reconcile(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: committed unwind reconciles once ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {0};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    cra_drain(&c.e);
    ASSERT(cap.calls == 1);
    ASSERT(cap.first == 2);
    ASSERT(cap.last == 2);
    ASSERT(cap.fork == 1);
    ASSERT(cap.committed);
    ASSERT(cap.finalized_at_hook <= 2);
    ASSERT(tip_finalize_stage_cursor() > cap.finalized_at_hook);
    ASSERT(memcmp(cap.first_hash, c.xh.data, 32) == 0);
    ASSERT(memcmp(cap.last_hash, c.xh.data, 32) == 0);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

static int cra_test_reconcile_retry(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: a failed reconcile is retried without a new block ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    cra_drain(&c.e);
    ASSERT(cap.calls > 0);
    ASSERT(cap.committed);
    ASSERT(tip_finalize_stage_cursor() == cap.finalized_at_hook);
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(pending);
    cap.fail = false;
    cra_drain(&c.e);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
    ASSERT(tip_finalize_stage_cursor() > cap.finalized_at_hook);
    ASSERT(cra_tip_is(&c.e, &c.y2h, 3));
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

static int cra_test_entry_gate(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: every finalizer entry refuses while a reconcile is pending ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(pending);
    uint64_t cursor = tip_finalize_stage_cursor();
    uint64_t finalized = tip_finalize_stage_finalized_total();
    int32_t served = reducer_frontier_provable_tip_cached();
    struct block_index *tip = active_chain_tip(&c.e.ms.chain_active);
    tip_finalize_stage_set_authoritative_tip(3, c.y2h.data);
    ASSERT(tip_finalize_stage_step_once() == JOB_IDLE);
    ASSERT(tip_finalize_stage_cursor() == cursor);
    ASSERT(tip_finalize_stage_finalized_total() == finalized);
    ASSERT(reducer_frontier_provable_tip_cached() == served);
    ASSERT(active_chain_tip(&c.e.ms.chain_active) == tip);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

static int cra_test_unbound_no_record(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: unbound unwind leaves no record ===\n");
    struct cra_case c = {0};
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(cra_case_open(&c));
    bool pending = true;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
_test_next:
    cra_case_close(&c);
    return failures;
}

static int cra_test_failed_tip_no_reconcile(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: failed displaced tip is not reconciled ===\n");
    struct cra_env e = {0};
    struct block p = {0}, x = {0}, y1 = {0}, y2 = {0};
    struct uint256 ph, xh, y1h, y2h;
    struct cra_hook_capture cap = {0};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_open(&e));
    ASSERT(cra_initial_chain(&e, &p, &x, &ph, &xh));
    ASSERT(cra_build(&y1, 2, &ph, e.cp, 1));
    block_get_hash(&y1, &y1h);
    ASSERT(cra_build(&y2, 3, &y1h, e.cp, 1));
    block_get_hash(&y2, &y2h);
    ASSERT(cra_header(&e, &y1, "Y1"));
    ASSERT(cra_header(&e, &y2, "Y2"));
    ASSERT(cra_ingest(&e, &y1, "Y1"));
    struct block_index *old = block_map_find(&e.ms.map_block_index, &xh);
    ASSERT(old != NULL);
    old->nStatus |= BLOCK_FAILED_VALID;
    uint64_t before = utxo_apply_stage_reorg_unwound_total();
    ASSERT(cra_ingest(&e, &y2, "Y2"));
    cra_drain(&e);
    ASSERT(utxo_apply_stage_reorg_unwound_total() > before);
    ASSERT(cap.calls == 0);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    block_free(&p); block_free(&x); block_free(&y1); block_free(&y2);
    cra_close(&e);
    return failures;
}

static int cra_test_boot_order(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: a rebuild-from-log boot with a pending record anchors and then replays ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(pending);
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(!utxo_reorg_reconcile_blocks_finalize(progress_store_db()));
    uint64_t before = tip_finalize_stage_cursor();
    tip_finalize_stage_set_authoritative_tip(3, c.y2h.data);
    ASSERT(tip_finalize_stage_cursor() > before);
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(utxo_reorg_reconcile_blocks_finalize(progress_store_db()));
    uint64_t anchored = tip_finalize_stage_cursor();
    tip_finalize_stage_set_authoritative_tip(3, c.xh.data);
    ASSERT(tip_finalize_stage_cursor() == anchored);
    cap.fail = false;
    ASSERT(utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

struct cra_unwind_fixture {
    struct cra_env e;
    struct block p, x, y;
    struct uint256 ph, xh, yh;
    stage_t *probe;
};

static job_result_t cra_noop_step(struct stage_step_ctx *ctx)
{
    (void)ctx;
    return JOB_IDLE;
}

static bool cra_unwind_open(struct cra_unwind_fixture *f)
{
    if (!cra_open(&f->e) ||
        !cra_initial_chain(&f->e, &f->p, &f->x, &f->ph, &f->xh) ||
        !cra_build(&f->y, 2, &f->ph, f->e.cp, 1))
        return false;
    block_get_hash(&f->y, &f->yh);
    if (!cra_header(&f->e, &f->y, "Y1") ||
        !cra_ingest(&f->e, &f->y, "Y1"))
        return false;
    struct block_index *y = block_map_find(&f->e.ms.map_block_index, &f->yh);
    if (!y || !active_chain_move_window_tip(&f->e.ms.chain_active, y))
        return false;
    f->probe = stage_create("cra_unwind", cra_noop_step, NULL);
    return f->probe != NULL;
}

static void cra_unwind_close(struct cra_unwind_fixture *f)
{
    if (f->probe) stage_destroy(f->probe);
    block_free(&f->p); block_free(&f->x); block_free(&f->y);
    cra_close(&f->e);
}

static bool cra_unwind_once(struct cra_unwind_fixture *f)
{
    _Atomic uint64_t count = 0;
    _Atomic int64_t last = 0;
    progress_store_tx_lock();
    bool ok = utxo_apply_reorg_unwind_if_needed(
        progress_store_db(), f->probe, &f->e.ms, &count, &last);
    progress_store_tx_unlock();
    return ok;
}

static int cra_sql_scalar(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int result = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    return result;
}

static int cra_test_write_failure(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: record write failure refuses unwind ===\n");
    struct cra_unwind_fixture f = {0};
    struct cra_hook_capture cap = {0};
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_unwind_open(&f));
    sqlite3 *db = progress_store_db();
    int deltas = cra_sql_scalar(db, "SELECT count(*) FROM utxo_apply_delta");
    int rows = cra_sql_scalar(db, "SELECT count(*) FROM utxo_apply_log");
    uint64_t cursor = stage_cursor_persisted(db, "utxo_apply", "utxo_apply");
    ASSERT(sqlite3_exec(db, "CREATE TRIGGER cra_refuse_record BEFORE INSERT ON progress_meta "
                        "WHEN NEW.key='utxo_apply.pending_reconcile.v1' "
                        "BEGIN SELECT RAISE(ABORT, 'injected'); END",
                        NULL, NULL, NULL) == SQLITE_OK);
    ASSERT(!cra_unwind_once(&f));
    ASSERT(stage_cursor_persisted(db, "utxo_apply", "utxo_apply") == cursor);
    ASSERT(cra_sql_scalar(db, "SELECT count(*) FROM utxo_apply_delta") == deltas);
    ASSERT(cra_sql_scalar(db, "SELECT count(*) FROM utxo_apply_log") == rows);
    ASSERT(coins_kv_exists_checked(db, f.x.vtx[0].hash.data, 0) == 1);
_test_next:
    if (progress_store_db())
        (void)sqlite3_exec(progress_store_db(), "DROP TRIGGER IF EXISTS cra_refuse_record",
                           NULL, NULL, NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_unwind_close(&f);
    return failures;
}

static bool cra_finalizer_ready(struct cra_case *c, struct block *y3)
{
    if (!cra_case_open(c) || !cra_build(y3, 4, &c->y2h, c->e.cp, 1) ||
        !cra_header(&c->e, y3, "Y3")) return false;
    struct uint256 hash;
    block_get_hash(y3, &hash);
    c->e.ms.pindex_best_header = block_map_find(&c->e.ms.map_block_index, &hash);
    return c->e.ms.pindex_best_header != NULL;
}

static int cra_test_short_blob(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: short record holds finalization ===\n");
    struct cra_case c = {0};
    struct block y3 = {0};
    struct cra_hook_capture cap = {0};
    ASSERT(cra_finalizer_ready(&c, &y3));
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    const char *sql = "INSERT OR REPLACE INTO progress_meta(key,value) VALUES('utxo_apply.pending_reconcile.v1',zeroblob(20))";
    ASSERT(sqlite3_exec(progress_store_db(), sql, NULL, NULL, NULL) == SQLITE_OK);
    uint64_t before = tip_finalize_stage_cursor();
    ASSERT(tip_finalize_stage_step_once() == JOB_IDLE);
    ASSERT(tip_finalize_stage_cursor() == before);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(cap.calls == 0);
    ASSERT(cra_sql_scalar(progress_store_db(), "SELECT count(*) FROM progress_meta WHERE key='utxo_apply.pending_reconcile.v1'") == 1);
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(tip_finalize_stage_step_once() == JOB_ADVANCED);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    block_free(&y3);
    cra_case_close(&c);
    return failures;
}

static int cra_test_text_record(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: text record holds finalization ===\n");
    struct cra_case c = {0};
    struct block y3 = {0};
    struct cra_hook_capture cap = {0};
    ASSERT(cra_finalizer_ready(&c, &y3));
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    const char *sql = "INSERT OR REPLACE INTO progress_meta(key,value) VALUES('utxo_apply.pending_reconcile.v1','bad')";
    ASSERT(sqlite3_exec(progress_store_db(), sql, NULL, NULL, NULL) == SQLITE_OK);
    uint64_t before = tip_finalize_stage_cursor();
    ASSERT(tip_finalize_stage_step_once() == JOB_IDLE);
    ASSERT(tip_finalize_stage_cursor() == before);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(cap.calls == 0);
    ASSERT(cra_sql_scalar(progress_store_db(), "SELECT count(*) FROM progress_meta WHERE key='utxo_apply.pending_reconcile.v1'") == 1);
    utxo_reorg_reconcile_bind(NULL, NULL);
    ASSERT(tip_finalize_stage_step_once() == JOB_ADVANCED);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    block_free(&y3);
    cra_case_close(&c);
    return failures;
}

static bool cra_put_record(sqlite3 *db, const struct utxo_reorg_record *r)
{
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    if (!utxo_reorg_record_write(db, r)) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return false;
    }
    return sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
}

static int cra_test_pending_unwind(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending record refuses second unwind ===\n");
    struct cra_unwind_fixture f = {0};
    struct cra_hook_capture cap = {0};
    struct utxo_reorg_record old = { .fork_height = 0, .first_height = 1,
                                    .last_height = 1 };
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_unwind_open(&f));
    sqlite3 *db = progress_store_db();
    ASSERT(cra_put_record(db, &old));
    ASSERT(!cra_unwind_once(&f));
    ASSERT(stage_cursor_persisted(db, "utxo_apply", "utxo_apply") == 3);
    ASSERT(utxo_reorg_reconcile_consume(db, true));
    ASSERT(cap.calls == 1 && cap.fork == 0);
    ASSERT(cra_unwind_once(&f));
    ASSERT(stage_cursor_persisted(db, "utxo_apply", "utxo_apply") == 2);
    ASSERT(utxo_reorg_reconcile_consume(db, true));
    ASSERT(cap.calls == 2 && cap.fork == 1);
    ASSERT(memcmp(cap.first_hash, f.xh.data, 32) == 0);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_unwind_close(&f);
    return failures;
}

static int cra_test_missing_old_tip(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: missing old tip refuses unwind ===\n");
    struct cra_unwind_fixture f = {0};
    struct cra_hook_capture cap = {0};
    struct block_map_entry *slot = NULL;
    struct block_index *old = NULL;
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_unwind_open(&f));
    old = block_map_find(&f.e.ms.map_block_index, &f.xh);
    ASSERT(old != NULL);
    for (size_t i = 0; i < f.e.ms.map_block_index.capacity; i++)
        if (f.e.ms.map_block_index.buckets[i].index == old) {
            slot = &f.e.ms.map_block_index.buckets[i];
            break;
        }
    ASSERT(slot != NULL);
    slot->index = NULL;
    ASSERT(!cra_unwind_once(&f));
    ASSERT(stage_cursor_persisted(progress_store_db(), "utxo_apply", "utxo_apply") == 3);
    ASSERT(cap.calls == 0);
_test_next:
    if (slot) slot->index = old;
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_unwind_close(&f);
    return failures;
}

static int cra_test_pending_blocks_adoption(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending reconcile holds adoption ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {0};
    struct utxo_reorg_record old = { .fork_height = 0, .first_height = 1,
                                    .last_height = 1 };
    ASSERT(cra_case_open(&c));
    ASSERT(cra_reset_to_x(&c));
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    sqlite3 *db = progress_store_db();
    ASSERT(cra_put_record(db, &old));
    struct block_index *tip = active_chain_cached_tip(&c.e.ms.chain_active);
    uint64_t header = stage_cursor_persisted(db, "header_admit", "header_admit");
    uint64_t coins = stage_cursor_persisted(db, "utxo_apply", "utxo_apply");
    uint64_t before = header_admit_adoption_count();
    ASSERT(header_admit_adopt_heavier_fork(&c.e.ms, db, header));
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active) == tip);
    ASSERT(stage_cursor_persisted(db, "header_admit", "header_admit") == header);
    ASSERT(stage_cursor_persisted(db, "utxo_apply", "utxo_apply") == coins);
    ASSERT(header_admit_adoption_count() == before);
    ASSERT(utxo_reorg_reconcile_consume(db, true));
    ASSERT(header_admit_adopt_heavier_fork(&c.e.ms, db, header));
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active)->nHeight == 1);
    ASSERT(header_admit_adoption_count() == before + 1);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

struct cra_tip_events { int updated, committed; };
static void cra_tip_event(enum event_type type, uint32_t peer,
                          const void *payload, uint32_t length, void *opaque)
{
    (void)peer; (void)payload; (void)length;
    struct cra_tip_events *events = opaque;
    if (type == EV_TIP_UPDATED) events->updated++;
    if (type == EV_CHAIN_TIP_COMMIT) events->committed++;
}

static int cra_test_pending_tip_event(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending reconcile holds chain tip events ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {0};
    struct cra_tip_events events = {0};
    struct utxo_reorg_record old = { .fork_height = 0, .first_height = 1,
                                    .last_height = 1 };
    ASSERT(cra_case_open(&c));
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_put_record(progress_store_db(), &old));
    ASSERT(event_observe(EV_TIP_UPDATED, cra_tip_event, &events));
    ASSERT(event_observe(EV_CHAIN_TIP_COMMIT, cra_tip_event, &events));
    struct block_index *before = active_chain_cached_tip(&c.e.ms.chain_active);
    struct block_index *p = block_map_find(&c.e.ms.map_block_index, &c.ph);
    ASSERT(p != NULL);
    struct zcl_result r = chain_set_active_tip(&c.e.ms, p, TIP_FROM_TEST, "pending");
    ASSERT(!r.ok);
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active) == before);
    ASSERT(events.updated == 0);
    ASSERT(events.committed == 0);
_test_next:
    event_clear_observers(EV_TIP_UPDATED);
    event_clear_observers(EV_CHAIN_TIP_COMMIT);
    utxo_reorg_reconcile_bind(NULL, NULL);
    cra_case_close(&c);
    return failures;
}

static int cra_test_pending_restore(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: pending reconcile refuses tip restoration ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {0};
    struct utxo_reorg_record old = {.fork_height = 0, .first_height = 1,
                                    .last_height = 1};
    struct coins_view base = {0};
    struct coins_view_cache cache;
    coins_view_cache_init(&cache, &base);
    ASSERT(cra_case_open(&c));
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_put_record(progress_store_db(), &old));
    struct block_index *before = active_chain_cached_tip(&c.e.ms.chain_active);
    struct block_index *p = block_map_find(&c.e.ms.map_block_index, &c.ph);
    ASSERT(p != NULL);
    struct zcl_result restored = chain_restore_commit_tip_via_csr(
        &c.e.ms, p, true, "pending_restore_test");
    ASSERT(!restored.ok);
    ASSERT(active_chain_cached_tip(&c.e.ms.chain_active) == before);
    struct bii_post_activation_result result;
    ASSERT(bii_repair_post_activation_anchor(&c.e.ms, &cache, c.e.dir, &result) == -1);
    ASSERT(result.tip_restore_refused && !result.tip_restored);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    coins_view_cache_free(&cache);
    cra_case_close(&c);
    return failures;
}

#ifdef ZCL_TESTING
struct cra_boot_observation { int count, events[4]; bool relay[4]; };
static void cra_boot_observe(int event, bool relay, void *opaque)
{
    struct cra_boot_observation *o = opaque;
    if (o->count < 4) {
        o->events[o->count] = event;
        o->relay[o->count] = relay;
    }
    o->count++;
}

static int cra_test_boot_consume(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: boot consumes once without relay before wallet catch-up ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    struct cra_boot_observation observed = {0};
    struct node_db db = {0};
    struct wallet *wallet = NULL;
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    coins_view_kv_init(&backing);
    coins_view_cache_init(&coins, &backing.view);
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    ASSERT(node_db_open(&db, ":memory:"));
    wallet = calloc(1, sizeof(*wallet));
    ASSERT(wallet != NULL);
    wallet_init_zeroed(wallet);
    struct boot_svc_ctx svc = {.state = &c.e.ms, .node_db = &db,
        .wallet = wallet, .mempool = &pool, .coins_tip = &coins,
        .params = c.e.cp, .datadir = c.e.dir};
    struct app_context ctx = {.datadir = c.e.dir};
    boot_register_process_block_hooks(&svc);
    boot_reorg_observer_set_for_test(cra_boot_observe, &observed);
    (void)boot_wallet_restore_for_test(&svc, &ctx, 0, false);
    bool pending = true;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
    ASSERT(observed.count == 2);
    ASSERT(observed.events[0] == 1 && !observed.relay[0]);
    ASSERT(observed.events[1] == 2);
    struct utxo_reorg_record again = {.fork_height = 1, .first_height = 2,
                                      .last_height = 2};
    memcpy(again.first_hash, c.xh.data, 32);
    memcpy(again.last_hash, c.xh.data, 32);
    ASSERT(cra_put_record(progress_store_db(), &again));
    (void)boot_wallet_restore_for_test(&svc, &ctx, 0, true);
    ASSERT(observed.count == 3);
    ASSERT(observed.events[2] == 1 && !observed.relay[2]);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
    ASSERT(cra_put_record(progress_store_db(), &again));
    (void)utxo_apply_stage_drain(1);
    ASSERT(observed.count == 4);
    ASSERT(observed.events[3] == 1 && observed.relay[3]);
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending));
    ASSERT(!pending);
_test_next:
    boot_reorg_observer_set_for_test(NULL, NULL);
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (wallet) { wallet_free(wallet); free(wallet); }
    if (db.open) node_db_close(&db);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    cra_case_close(&c);
    return failures;
}

/* Only the consumer is under test here: append an unverifiable synthetic
 * transaction to a locally written body without claiming block validity. */
static bool cra_unverifiable_body(struct cra_case *c)
{
    struct transaction *v = realloc(c->x.vtx, 2 * sizeof(*v));
    if (!v) return false;
    c->x.vtx = v;
    c->x.num_vtx = 2;
    struct transaction *tx = &v[1];
    transaction_init(tx);
    if (!transaction_alloc(tx, 1, 1)) return false;
    tx->version = 2;
    memset(tx->vin[0].prevout.hash.data, 0x31, 32);
    tx->vin[0].prevout.n = 0;
    tx->vout[0].value = 1;
    const uint8_t script[] = {0x51};
    script_set(&tx->vout[0].script_pub_key, script, sizeof(script));
    tx->v_joinsplit = calloc(1, sizeof(*tx->v_joinsplit));
    if (!tx->v_joinsplit) return false;
    tx->num_joinsplit = 1;
    memset(tx->v_joinsplit[0].nullifiers[0].data, 0x4e, 32);
    memset(tx->v_joinsplit[0].nullifiers[1].data, 0x4f, 32);
    memset(tx->v_joinsplit[0].commitments[0].data, 0xc0, 32);
    memset(tx->v_joinsplit[0].commitments[1].data, 0xc1, 32);
    transaction_compute_hash(tx);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    if (!write_block_to_disk(&c->x, &pos, c->e.netdir, c->e.cp->pchMessageStart))
        return false;
    struct block_index *bi = block_map_find(&c->e.ms.map_block_index, &c->xh);
    if (!bi) return false;
    bi->nFile = pos.nFile;
    bi->nDataPos = pos.nPos;
    return true;
}

static int cra_test_unverifiable(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: unverifiable admission keeps reconcile pending after wallet retract ===\n");
    struct cra_case c = {0};
    struct cra_hook_capture cap = {.fail = true};
    struct node_db db = {0};
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    struct coins_view_cache coins;
    coins_view_kv_init(&backing);
    coins_view_cache_init(&coins, &backing.view);
    utxo_reorg_reconcile_bind(cra_capture_reconcile, &cap);
    ASSERT(cra_case_open(&c));
    ASSERT(cra_unverifiable_body(&c));
    ASSERT(node_db_open(&db, ":memory:"));
    struct transaction *tx = &c.x.vtx[1];
    uint8_t raw[] = {1};
    struct db_wallet_tx row = {.raw_tx = raw, .raw_tx_len = 1,
        .has_block = true, .block_height = 2, .time_received = 1};
    memcpy(row.txid, tx->hash.data, 32);
    memcpy(row.block_hash, c.xh.data, 32);
    ASSERT(db_wallet_tx_save(&db, &row));
    char detail[96] = {0};
    ASSERT(accept_to_mempool_detailed(&pool, &coins, &c.e.ms, c.e.cp, tx,
        detail, sizeof(detail)) == MEMPOOL_ACCEPT_UNVERIFIABLE);
    struct boot_svc_ctx svc = {.state = &c.e.ms, .node_db = &db,
        .mempool = &pool, .coins_tip = &coins, .params = c.e.cp,
        .datadir = c.e.dir};
    boot_register_process_block_hooks(&svc);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), false));
    bool pending = false;
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
    struct db_wallet_tx found = {0};
    ASSERT(db_wallet_tx_find(&db, tx->hash.data, &found));
    ASSERT(!found.has_block);
    db_wallet_tx_free(&found);
    ASSERT(tx_mempool_size(&pool) == 0);
    ASSERT(!utxo_reorg_reconcile_consume(progress_store_db(), true));
    ASSERT(utxo_reorg_record_pending(progress_store_db(), &pending) && pending);
_test_next:
    utxo_reorg_reconcile_bind(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    process_block_set_gap_fill_kick(NULL, NULL);
    if (db.open) node_db_close(&db);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    cra_case_close(&c);
    return failures;
}
#endif

#define CRA_TX "x'1111111111111111111111111111111111111111111111111111111111111111'"
#define CRA_PARENT "x'2222222222222222222222222222222222222222222222222222222222222222'"
#define CRA_OLD "x'3333333333333333333333333333333333333333333333333333333333333333'"
#define CRA_NEW "x'4444444444444444444444444444444444444444444444444444444444444444'"
#define CRA_OTHER "x'5555555555555555555555555555555555555555555555555555555555555555'"

static bool cra_wallet_seed(struct node_db *ndb, const char *hash)
{
    char sql[4096];
    snprintf(sql, sizeof(sql),
        "INSERT OR REPLACE INTO wallet_transactions(txid,raw_tx,block_hash,block_height,time_received,from_me,fee)"
        " VALUES(" CRA_TX ",x'01',%s,2,1,0,0);"
        "INSERT OR REPLACE INTO wallet_utxos(txid,vout,value,address_hash,script,height,spent_txid) VALUES"
        "(" CRA_TX ",0,1,zeroblob(20),x'01',2,NULL),"
        "(" CRA_PARENT ",0,1,zeroblob(20),x'01',1," CRA_TX ");"
        "INSERT OR REPLACE INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,nullifier,block_height,spent_txid)"
        " VALUES(" CRA_TX ",0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'01',2,NULL),"
        "(" CRA_PARENT ",0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'02',1," CRA_TX ");",
        hash);
    return sqlite3_exec(ndb->db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int cra_test_wallet_remined(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: retry preserves transaction re-mined at same height ===\n");
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {false};
    uint8_t old[32]; memset(old, 0x33, sizeof(old));
    memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    enum db_wallet_tx_place place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_THIS_BLOCK);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    ASSERT(cra_wallet_seed(&db, CRA_NEW));
    const uint8_t witness[] = {1};
    ASSERT(db_sapling_note_save_witness(&db, tx.hash.data, 0, witness, sizeof(witness), 2));
    ASSERT(sqlite3_exec(db.db,
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,nullifier,block_height,witness_data,witness_height)"
        " VALUES(" CRA_OTHER ",0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'03',1,x'01',2)",
        NULL, NULL, NULL) == SQLITE_OK);
    place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE block_hash=" CRA_NEW) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND witness_height=2 AND witness_data=x'01'") == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_OTHER " AND witness_data IS NULL AND witness_height=0") == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE spent_txid=" CRA_TX) == 1);
    ASSERT(place == DB_WALLET_TX_PLACE_OTHER_BLOCK);
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static int cra_test_wallet_crash_order(void)
{
    int failures = 0;
    printf("\n=== chain_reorg_adoption: retry after deletes and releases completes ===\n");
    struct node_db db = {0};
    struct transaction tx = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool keep[] = {false};
    uint8_t old[32]; memset(old, 0x33, sizeof(old));
    memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(sqlite3_exec(db.db,
        "CREATE TRIGGER cra_release_order BEFORE INSERT ON wallet_utxos "
        "WHEN NEW.txid=" CRA_PARENT " AND EXISTS "
        "(SELECT 1 FROM wallet_utxos WHERE txid=NEW.txid AND spent_txid=" CRA_TX ") "
        "AND NOT EXISTS "
        "(SELECT 1 FROM wallet_transactions WHERE txid=" CRA_TX " AND block_hash=" CRA_OLD ") "
        "BEGIN SELECT RAISE(ABORT,'transaction changed before release'); END",
        NULL, NULL, NULL) == SQLITE_OK);
    enum db_wallet_tx_place place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    ASSERT(cra_wallet_seed(&db, CRA_OLD));
    ASSERT(db_wallet_utxo_delete_for_tx(&db, tx.hash.data));
    ASSERT(db_sapling_note_delete_for_tx(&db, tx.hash.data));
    ASSERT(db_wallet_utxo_release_spent_by(&db, tx.hash.data));
    ASSERT(db_sapling_note_release_reservation(&db, tx.hash.data));
    place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_THIS_BLOCK);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_transactions WHERE txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX " OR spent_txid=" CRA_TX) == 0);
    ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " OR spent_txid=" CRA_TX) == 0);
_test_next:
    if (db.open) node_db_close(&db);
    return failures;
}

static bool cra_seed_v6_owned_output(struct node_db *db, struct transaction *tx,
                                     struct tx_out *output)
{
    struct wallet *wallet = calloc(1, sizeof(*wallet));
    if (!wallet) return false;
    wallet_init_zeroed(wallet);
    struct privkey key;
    struct pubkey pub = {0};
    privkey_make_new(&key, true);
    bool ok = privkey_get_pubkey(&key, &pub) &&
              keystore_add_key(&wallet->keystore, &key);
    struct tx_destination dest = {.type = DEST_KEY_ID};
    dest.id.key = pubkey_get_id(&pub);
    tx_out_set_null(output);
    output->value = 1;
    script_for_destination(&output->script_pub_key, &dest);
    tx->overwintered = true;
    tx->version_group_id = IRONWOOD_VERSION_GROUP_ID;
    tx->vout = output;
    tx->num_vout = 1;
    bool ours = ok && wallet_is_mine(wallet, output);
    if (ours)
        (void)node_db_sync_wallet_tx(db, tx, wallet, 2);
    ok = ours && db_wallet_utxo_count_for_tx(db, tx->hash.data) == 1;
    wallet_free(wallet);
    free(wallet);
    return ok;
}

static bool cra_no_row_seed(struct node_db *db, struct transaction *tx,
                            struct tx_out *output, bool sapling)
{
    if (!sapling && !cra_seed_v6_owned_output(db, tx, output)) return false;
    const char *sql = sapling
        ? "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,nullifier,block_height)"
          " VALUES(" CRA_TX ",0,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'01',2),"
          "(" CRA_TX ",1,1,zeroblob(32),zeroblob(32),zeroblob(11),zeroblob(32),zeroblob(32),x'02',3)"
        : "INSERT INTO wallet_utxos(txid,vout,value,address_hash,script,height) VALUES"
          "(" CRA_TX ",1,1,zeroblob(20),x'01',3)";
    return sqlite3_exec(db->db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int cra_no_row_at_height(bool sapling)
{
    int failures = 0;
    struct node_db db = {0};
    struct transaction tx = {.version = sapling ? 4 : 6};
    struct tx_out output = {0};
    struct block block = {.vtx = &tx, .num_vtx = 1};
    struct wallet *wallet = NULL;
    uint32_t *indices = NULL;
    size_t count = 0;
    bool keep[] = {false};
    uint8_t old[32]; memset(old, 0x33, sizeof(old));
    memset(tx.hash.data, 0x11, 32);
    ASSERT(node_db_open(&db, ":memory:"));
    ASSERT(cra_no_row_seed(&db, &tx, &output, sapling));
    const uint8_t witness[] = {1};
    if (sapling) {
        ASSERT(db_sapling_note_save_witness(&db, tx.hash.data, 1, witness, sizeof(witness), 3));
        wallet = calloc(1, sizeof(*wallet));
        ASSERT(wallet != NULL);
        wallet_init_zeroed(wallet);
        wallet->sapling_notes = calloc(2, sizeof(*wallet->sapling_notes));
        ASSERT(wallet->sapling_notes != NULL);
        wallet->num_sapling_notes = wallet->sapling_notes_cap = 2;
        for (size_t i = 0; i < 2; i++) {
            wallet->sapling_notes[i].used = true;
            wallet->sapling_notes[i].txid = tx.hash;
            wallet->sapling_notes[i].output_index = (uint32_t)i;
        }
        ASSERT(db_sapling_note_indices_at_height(&db, tx.hash.data, 2, &indices, &count));
        ASSERT(count == 1 && indices[0] == 0);
        ASSERT(wallet_disconnect_transaction_selected(wallet, &tx, false, indices, count));
        ASSERT(wallet->num_sapling_notes == 1 && wallet->sapling_notes[0].output_index == 1);
        free(indices); indices = NULL;
    }
    enum db_wallet_tx_place place = db_wallet_tx_place_at_block(&db, tx.hash.data, old);
    ASSERT(place == DB_WALLET_TX_PLACE_ABSENT);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    ASSERT(cra_sql_scalar(db.db, sapling
        ? "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND block_height=2"
        : "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX " AND height=2") == 0);
    ASSERT(cra_sql_scalar(db.db, sapling
        ? "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND block_height=3"
        : "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX " AND height=3") == 1);
    if (sapling)
        ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND witness_height=3 AND witness_data=x'01'") == 1);
    ASSERT(node_db_sync_wallet_disconnect_block(&db, &block, keep, 2, &place));
    if (sapling) {
        ASSERT(db_sapling_note_indices_at_height(&db, tx.hash.data, 2, &indices, &count));
        ASSERT(count == 0);
        ASSERT(wallet_disconnect_transaction_selected(wallet, &tx, false, indices, count));
        ASSERT(wallet->num_sapling_notes == 1 && wallet->sapling_notes[0].output_index == 1);
        ASSERT(cra_sql_scalar(db.db, "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND witness_height=3 AND witness_data=x'01'") == 1);
    }
    ASSERT(cra_sql_scalar(db.db, sapling
        ? "SELECT count(*) FROM wallet_sapling_notes WHERE txid=" CRA_TX " AND block_height=3"
        : "SELECT count(*) FROM wallet_utxos WHERE txid=" CRA_TX " AND height=3") == 1);
_test_next:
    free(indices);
    if (wallet) { wallet_free(wallet); free(wallet); }
    if (db.open) node_db_close(&db);
    return failures;
}

static int cra_test_no_row_note(void)
{
    printf("\n=== chain_reorg_adoption: received note without transaction row is height scoped ===\n");
    return cra_no_row_at_height(true);
}

static int cra_test_no_row_v6(void)
{
    printf("\n=== chain_reorg_adoption: v6 owned output without transaction row is height scoped ===\n");
    return cra_no_row_at_height(false);
}

#include "chain_reorg_adoption_composition.h"
#define CRA_RECONCILE_INCLUDED
#include "test_chain_reorg_adoption_reconcile.c"
#define CRA_RESERVATION_INCLUDED 1
#include "test_chain_reorg_adoption_reservation.c"

int test_chain_reorg_adoption(void);
int test_chain_reorg_adoption(void)
{
    int failures = cra_test_adoption();
    failures += cra_test_coins();
    failures += cra_test_no_repeat();
    failures += cra_test_missing_body();
    failures += cra_test_equal_work();
    failures += cra_test_lower_work();
    failures += cra_test_failed_fork();
    failures += cra_test_finality();
    failures += cra_test_long_fork();
    failures += cra_test_reconcile();
    failures += cra_test_reconcile_retry();
    failures += cra_test_entry_gate();
    failures += cra_test_unbound_no_record();
    failures += cra_test_failed_tip_no_reconcile();
    failures += cra_test_boot_order();
    failures += cra_test_write_failure();
    failures += cra_test_short_blob();
    failures += cra_test_text_record();
    failures += cra_test_pending_unwind();
    failures += cra_test_missing_old_tip();
    failures += cra_test_pending_blocks_adoption();
    failures += cra_test_pending_tip_event();
    failures += cra_test_pending_restore();
#ifdef ZCL_TESTING
    failures += cra_test_boot_consume();
    failures += cra_test_unverifiable();
    failures += cra_test_reservations();
#endif
    failures += cra_test_wallet_remined();
    failures += cra_test_wallet_crash_order();
    failures += cra_test_no_row_note();
    failures += cra_test_no_row_v6();
    failures += cra_test_real_consumer();
    failures += cra_test_pending_ingest();
    failures += cra_test_fold_pending_log();
    failures += cra_test_fold_published_log();
    return failures;
}
