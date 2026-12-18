/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Full per-block explorer indexer fixture test.
 *
 * Builds one synthetic block with a transparent output, a transparent
 * input, and an OP_RETURN output, runs the single per-block indexer hook
 * (explorer_index_block) against an in-memory node.db, and asserts the
 * corresponding rows land in tx_outputs / tx_inputs / op_returns /
 * view_integrity. Proves the indexer populates the projection tables and
 * is idempotent under a re-walk (INSERT OR REPLACE). node.db only. */

#include "test/test_core.h"
#include "models/database.h"
#include "models/explorer_index.h"
#include "models/znam.h"
#include "znam/znam.h"
#include "primitives/transaction.h"
#include "primitives/block.h"
#include "chain/chain.h"
#include "config/db_service.h"
#include "config/runtime.h"
#include "controllers/sync_controller.h"
#include "models/block.h"
#include "core/serialize.h"
#include "zslp/slp.h"
#include "script/standard.h"
#include "wallet/wallet.h"
#include "models/wallet_tx.h"

static int count_rows(struct node_db *ndb, const char *sql)
{
    sqlite3_stmt *s = NULL;
    int n = -1;
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &s, NULL) == SQLITE_OK && s) {
        if (sqlite3_step(s) == SQLITE_ROW)  // raw-sql-ok:test-readonly-count
            n = sqlite3_column_int(s, 0);
    }
    if (s) sqlite3_finalize(s);
    return n;
}

/* Seed a spendable tx_output owned by `addr20` at outpoint (byte×32, n), so
 * a later tx spending it resolves that address as its ZNAM owner. */
static void seed_owner_utxo(struct node_db *ndb, uint8_t prevbyte,
                            uint32_t n, const uint8_t addr20[20], int height)
{
    uint8_t txid[32];
    memset(txid, prevbyte, 32);
    db_tx_output_save(ndb, txid, n, 5 * COIN, 0, addr20, height);
}

/* Build a one-tx block whose tx spends outpoint (prevbyte×32, prevn) and
 * carries `script` (a full OP_RETURN scriptPubKey) as its sole output, then
 * run the per-block indexer at `height`. The spender's first-input address
 * (from the seeded prevout) becomes the ZNAM owner apply_znam authorizes on. */
static bool run_znam_op(struct node_db *ndb, const uint8_t *script,
                        size_t slen, uint8_t prevbyte, uint32_t prevn,
                        int height)
{
    struct transaction tx;
    transaction_init(&tx);
    transaction_alloc(&tx, 1, 1);
    memset(tx.vin[0].prevout.hash.data, prevbyte, 32);
    tx.vin[0].prevout.n = prevn;
    tx.vin[0].sequence = 0xFFFFFFFFu;
    tx.vin[0].script_sig.size = 0;
    tx.vout[0].value = 0;
    memcpy(tx.vout[0].script_pub_key.data, script, slen);
    tx.vout[0].script_pub_key.size = slen;
    tx.lock_time = 0;
    transaction_compute_hash(&tx);

    struct block blk;
    block_init(&blk);
    blk.vtx = &tx;
    blk.num_vtx = 1;
    blk.header.nTime = 1700000000u + (uint32_t)height;

    struct uint256 bhash;
    memset(bhash.data, 0x50, 32);
    bhash.data[0] = (uint8_t)height;
    bhash.data[1] = (uint8_t)(height >> 8);
    struct block_index pindex;
    memset(&pindex, 0, sizeof(pindex));
    pindex.nHeight = height;
    pindex.phashBlock = &bhash;

    uint8_t prev_receipt[32] = {0}, out_receipt[32];
    bool ok = explorer_index_block(ndb, &blk, &pindex, prev_receipt,
                                   out_receipt, NULL, NULL);
    blk.vtx = NULL;
    blk.num_vtx = 0;
    transaction_free(&tx);
    return ok;
}

/* Owner-authorization + RENEW-fold regressions for apply_znam (path A).
 * Bug 1: SET_RECORD/SET_TEXT applied with no owner check (identity spoof).
 * Bug 2: RENEW was a silent no-op. */
static int test_znam_registration_bounds(struct node_db *ndb)
{
    uint8_t script[256];
    struct znam_entry row = {0};
    const int limit = INT32_MAX - ZNAM_REGISTRATION_TERM_BLOCKS;
    size_t len = znam_build_register(script, sizeof(script), "znbounds",
                                     ZNAM_TYPE_TADDR, "t1target");
    if (!run_znam_op(ndb, script, len, 0xA1, 0, limit + 1) ||
        db_znam_find(ndb, "znbounds", &row))
        return 1;
    if (!run_znam_op(ndb, script, len, 0xA1, 0, limit) ||
        !db_znam_find(ndb, "znbounds", &row) ||
        row.expiry_height != INT32_MAX)
        return 1;
    return 0;
}

static int test_znam_renewal_bounds(struct node_db *ndb)
{
    uint8_t script[256];
    struct znam_entry row = {0}, after = {0};
    const int limit = INT32_MAX - ZNAM_REGISTRATION_TERM_BLOCKS;
    if (!db_znam_find(ndb, "znbounds", &row))
        return 1;
    size_t len = znam_build_renew(script, sizeof(script), "znbounds");
    if (!run_znam_op(ndb, script, len, 0xA1, 0, 100) ||
        !db_znam_find(ndb, "znbounds", &after) ||
        after.expiry_height != row.expiry_height ||
        memcmp(after.last_update_txid, row.last_update_txid, 32) != 0)
        return 1;
    row.expiry_height = limit;
    if (!db_znam_save(ndb, &row) ||
        !run_znam_op(ndb, script, len, 0xA1, 0, 100) ||
        !db_znam_find(ndb, "znbounds", &after) ||
        after.expiry_height != INT32_MAX)
        return 1;
    printf("znam expiry bounds: OK\n");
    return 0;
}

static int test_znam_apply_auth(struct node_db *ndb)
{
    int failures = 0;
    uint8_t ownerA[20], attackerB[20];
    memset(ownerA, 0x11, 20);
    memset(attackerB, 0x22, 20);

    /* Distinct UTXOs owned by A (0xA1..0xA4) and by attacker B (0xB1). */
    seed_owner_utxo(ndb, 0xA1, 0, ownerA, 10);
    seed_owner_utxo(ndb, 0xA2, 0, ownerA, 10);
    seed_owner_utxo(ndb, 0xA3, 0, ownerA, 10);
    seed_owner_utxo(ndb, 0xA4, 0, ownerA, 10);
    seed_owner_utxo(ndb, 0xB1, 0, attackerB, 10);

    uint8_t buf[256];
    size_t len;

    /* REGISTER znexample by owner A → sets owner + expiry_height. */
    printf("znam apply: REGISTER sets expiry_height... ");
    len = znam_build_register(buf, sizeof(buf), "znexample",
                              ZNAM_TYPE_TADDR, "t1ownertarget");
    run_znam_op(ndb, buf, len, 0xA1, 0, 100);
    struct znam_entry e0 = {0};
    bool reg_ok = db_znam_find(ndb, "znexample", &e0);
    if (reg_ok && e0.expiry_height == 100 + ZNAM_REGISTRATION_TERM_BLOCKS &&
        e0.owner_address[0] != '\0')
        printf("OK\n");
    else { printf("FAIL (find=%d expiry=%d)\n", reg_ok, e0.expiry_height);
           failures++; }

    /* Bug 1a: attacker SET_RECORD must be REJECTED (no addr row written). */
    printf("znam apply: non-owner SET_RECORD rejected... ");
    len = znam_build_set_record(buf, sizeof(buf), "znexample",
                                ZNAM_TYPE_BTC, "1AttackerBtcAddr");
    run_znam_op(ndb, buf, len, 0xB1, 0, 101);
    char addr[256] = {0};
    bool leaked = db_znam_addr_get(ndb, "znexample", ZNAM_TYPE_BTC,
                                   addr, sizeof(addr));
    if (!leaked) printf("OK\n");
    else { printf("FAIL (attacker wrote %s)\n", addr); failures++; }

    /* Owner SET_RECORD succeeds. */
    printf("znam apply: owner SET_RECORD succeeds... ");
    len = znam_build_set_record(buf, sizeof(buf), "znexample",
                                ZNAM_TYPE_BTC, "1OwnerBtcAddr");
    run_znam_op(ndb, buf, len, 0xA2, 0, 102);
    memset(addr, 0, sizeof(addr));
    bool wrote = db_znam_addr_get(ndb, "znexample", ZNAM_TYPE_BTC,
                                  addr, sizeof(addr));
    if (wrote && strcmp(addr, "1OwnerBtcAddr") == 0) printf("OK\n");
    else { printf("FAIL (wrote=%d addr=%s)\n", wrote, addr); failures++; }

    /* Bug 1b: attacker SET_TEXT must be REJECTED. */
    printf("znam apply: non-owner SET_TEXT rejected... ");
    len = znam_build_set_text(buf, sizeof(buf), "znexample",
                              "onion", "evil.onion");
    run_znam_op(ndb, buf, len, 0xB1, 0, 103);
    char txt[256] = {0};
    bool tleaked = db_znam_text_get(ndb, "znexample", "onion",
                                    txt, sizeof(txt));
    if (!tleaked) printf("OK\n");
    else { printf("FAIL (attacker wrote %s)\n", txt); failures++; }

    /* Owner SET_TEXT succeeds. */
    printf("znam apply: owner SET_TEXT succeeds... ");
    len = znam_build_set_text(buf, sizeof(buf), "znexample",
                              "onion", "good.onion");
    run_znam_op(ndb, buf, len, 0xA3, 0, 104);
    memset(txt, 0, sizeof(txt));
    bool twrote = db_znam_text_get(ndb, "znexample", "onion",
                                   txt, sizeof(txt));
    if (twrote && strcmp(txt, "good.onion") == 0) printf("OK\n");
    else { printf("FAIL (wrote=%d txt=%s)\n", twrote, txt); failures++; }

    /* Bug 2: RENEW advances expiry_height by one registration term. */
    printf("znam apply: RENEW extends expiry_height... ");
    int32_t expiry_before = e0.expiry_height;   /* 100 + TERM */
    len = znam_build_renew(buf, sizeof(buf), "znexample");
    run_znam_op(ndb, buf, len, 0xA4, 0, 105);
    struct znam_entry e1 = {0};
    bool renew_ok = db_znam_find(ndb, "znexample", &e1);
    /* base = max(expiry_before, 105) = expiry_before; +TERM again. */
    if (renew_ok &&
        e1.expiry_height == expiry_before + ZNAM_REGISTRATION_TERM_BLOCKS)
        printf("OK\n");
    else { printf("FAIL (renew=%d expiry=%d want=%d)\n", renew_ok,
                  e1.expiry_height,
                  expiry_before + ZNAM_REGISTRATION_TERM_BLOCKS);
           failures++; }

    return failures;
}

/* ── Late-join async fold contiguity ─────────────────────────────────────
 * The regtest tip-finalize feed folds each connected block through
 * node_db_sync_connect_block_async_with_wallet → db_service_enqueue_write,
 * which REFUSES jobs when its queue is full. A late joiner syncing a burst
 * therefore loses some per-height jobs. A surviving job past the hole must
 * not move the projection cursor over it (the catchup walk starts at
 * cursor + 1 and would never project the skipped heights — the Commons
 * journey's missing historical ZID anchors). */

struct async_fold_block {
    struct transaction tx;
    struct block blk;
    struct uint256 hash;
    struct block_index pindex;
};

/* One-tx block at `height` with a distinct hash (`tag`) whose tx spends a
 * distinct prevout and, when `op_return`, carries an OP_RETURN output. */
static void async_fold_block_build(struct async_fold_block *b, int height,
                                   uint8_t tag, bool op_return)
{
    memset(b, 0, sizeof(*b));
    transaction_init(&b->tx);
    transaction_alloc(&b->tx, 1, 1);
    memset(b->tx.vin[0].prevout.hash.data, tag, 32);
    b->tx.vin[0].sequence = 0xFFFFFFFFu;
    struct script *sp = &b->tx.vout[0].script_pub_key;
    if (op_return) {
        sp->data[0] = 0x6a;    /* OP_RETURN */
        sp->data[1] = 0x03;    /* push 3 */
        sp->data[2] = 'Z'; sp->data[3] = 'I'; sp->data[4] = 'D';
        sp->size = 5;
    } else {
        sp->data[0] = 0x51;    /* OP_1 */
        sp->size = 1;
        b->tx.vout[0].value = COIN;
    }
    transaction_compute_hash(&b->tx);

    block_init(&b->blk);
    b->blk.vtx = &b->tx;
    b->blk.num_vtx = 1;
    b->blk.header.nVersion = 4;
    b->blk.header.nTime = 1700000000u + (uint32_t)height;
    b->blk.header.nBits = 0x200f0f0f;
    b->blk.header.nSolution[0] = 0;
    b->blk.header.nSolutionSize = 1;
    memset(b->blk.header.hashPrevBlock.data, (uint8_t)(tag - 1), 32);
    memset(b->blk.header.hashMerkleRoot.data, (uint8_t)(tag + 0x40), 32);
    memset(b->hash.data, tag, 32);
    b->pindex.nHeight = height;
    b->pindex.phashBlock = &b->hash;
    b->pindex.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
}

static void async_fold_block_free(struct async_fold_block *b)
{
    b->blk.vtx = NULL;     /* tx is owned here, not by the block */
    b->blk.num_vtx = 0;
    transaction_free(&b->tx);
}

static bool async_fold(struct node_db *ndb, struct db_service *svc,
                       const struct async_fold_block *b)
{
    return node_db_sync_connect_block_async(ndb, &b->blk, &b->pindex) &&
           db_service_flush_write(svc);
}

static bool async_fold_has_block(struct node_db *ndb, int height,
                                 const struct async_fold_block *b)
{
    struct db_block found;
    memset(&found, 0, sizeof(found));
    return db_block_find_by_height(ndb, height, &found) &&
           memcmp(found.hash, b->hash.data, 32) == 0;
}

static int async_fold_check(const char *label, bool ok)
{
    printf("explorer_index: async fold %s... %s\n", label, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

/* Fold `b` and require the cursor to land on `want_cursor` with b's row. */
static bool async_fold_lands(struct node_db *ndb, struct db_service *svc,
                             const struct async_fold_block *b, int want_cursor)
{
    return async_fold(ndb, svc, b) &&
           node_db_sync_get_tip_height(ndb) == want_cursor &&
           async_fold_has_block(ndb, b->pindex.nHeight, b);
}

/* h=2's job was dropped by a full queue; h=3's job survives. */
static int async_fold_check_gap(struct node_db *ndb, struct db_service *svc,
                                const struct async_fold_block *b3)
{
    bool ok = async_fold(ndb, svc, b3);
    int cursor = node_db_sync_get_tip_height(ndb);
    struct db_block none;
    bool row3 = db_block_find_by_height(ndb, 3, &none);
    int op_returns = count_rows(ndb, "SELECT COUNT(*) FROM op_returns");
    printf("explorer_index: gap fold h=3 over dropped h=2: ok=%d cursor=%d "
           "row3=%d op_returns=%d\n", ok, cursor, row3, op_returns);
    return async_fold_check("past a dropped height holds the cursor",
                            ok && cursor == 1 && !row3 && op_returns == 0);
}

static int async_fold_run(struct node_db *ndb, struct db_service *svc,
                          const struct async_fold_block blocks[4])
{
    const struct async_fold_block *b1 = &blocks[0], *b2 = &blocks[1],
                                  *b3 = &blocks[2], *b2_reorg = &blocks[3];
    int failures = async_fold_check("h=1 folds (cursor 1)",
                                    async_fold_lands(ndb, svc, b1, 1));
    failures += async_fold_check_gap(ndb, svc, b3);
    /* The backfill re-walk delivers h=2 then h=3 in order. */
    bool refill = async_fold_lands(ndb, svc, b2, 2) &&
                  async_fold_lands(ndb, svc, b3, 3);
    failures += async_fold_check("in-order refill projects h=2,h=3 + OP_RETURN",
        refill && count_rows(ndb, "SELECT COUNT(*) FROM op_returns "
                                  "WHERE block_height=3") == 1);
    /* A reconnect at/below the cursor (reorg) still folds. */
    failures += async_fold_check("reorg reconnect below cursor still folds",
                                 async_fold_lands(ndb, svc, b2_reorg, 2));
    return failures;
}

static int test_async_fold_contiguity(void)
{
    int failures = 0;
    struct node_db ndb;
    struct db_service svc;
    struct app_runtime_context runtime;
    struct async_fold_block blocks[4];

    memset(&ndb, 0, sizeof(ndb));
    memset(&runtime, 0, sizeof(runtime));
    db_service_init(&svc);
    bool up = node_db_open(&ndb, ":memory:") &&
              db_service_attach(&svc, &ndb) && db_service_start(&svc);
    runtime.db_service = &svc;
    app_runtime_set_current(&runtime);
    async_fold_block_build(&blocks[0], 1, 0x11, false);
    async_fold_block_build(&blocks[1], 2, 0x12, false);
    async_fold_block_build(&blocks[2], 3, 0x13, true);
    async_fold_block_build(&blocks[3], 2, 0x22, false);

    failures += async_fold_check("fixture node.db + db service up", up);
    if (up)
        failures += async_fold_run(&ndb, &svc, blocks);

    for (int i = 0; i < 4; i++)
        async_fold_block_free(&blocks[i]);
    app_runtime_set_current(NULL);
    db_service_stop(&svc);
    if (ndb.open)
        node_db_close(&ndb);
    return failures;
}

/* A block-row fault ends the connect transaction before wallet folding.
 * ROLLBACK exposes accidental later writes as durable wallet rows. */
static bool async_fold_seed_wallet(struct node_db *ndb, struct wallet *wallet,
                                    struct async_fold_block *block)
{
    uint8_t seed[32];
    memset(seed, 0x63, sizeof(seed));
    wallet_init(wallet);
    if (!wallet_init_hd(wallet, seed, sizeof(seed))) return false;
    char address[128];
    struct key_id kid;
    if (!wallet_get_new_address_with_key_id(wallet, address, sizeof(address), &kid))
        return false;
    struct tx_destination dest = { .type = DEST_KEY_ID };
    dest.id.key = kid;
    script_for_destination(&block->tx.vout[0].script_pub_key, &dest);
    transaction_compute_hash(&block->tx);
    struct db_wallet_utxo coin = {0};
    memcpy(coin.txid, block->tx.vin[0].prevout.hash.data, 32);
    coin.vout = block->tx.vin[0].prevout.n;
    coin.value = 2 * COIN;
    memcpy(coin.address_hash, kid.id.data, 20);
    coin.script = block->tx.vout[0].script_pub_key.data;
    coin.script_len = block->tx.vout[0].script_pub_key.size;
    coin.height = 1;
    return db_wallet_utxo_save(ndb, &coin);
}

static bool async_fold_wallet_rows(struct node_db *ndb, int txs,
                                    int outputs, int spends)
{
    return count_rows(ndb, "SELECT COUNT(*) FROM wallet_transactions") == txs &&
        count_rows(ndb, "SELECT COUNT(*) FROM wallet_utxos") == outputs &&
        count_rows(ndb, "SELECT COUNT(*) FROM wallet_utxos WHERE spent_txid IS NOT NULL") == spends;
}

static int async_fold_wallet_failure_run(struct node_db *ndb,
                                          struct db_service *svc,
                                          struct async_fold_block *block,
                                          struct wallet *wallet)
{
    int failures = 0;
    bool injected = sqlite3_exec(ndb->db,
        "CREATE TEMP TRIGGER s315_block_failure BEFORE INSERT ON blocks "
        "BEGIN SELECT RAISE(ROLLBACK,'s315 block write failure'); END",
        NULL, NULL, NULL) == SQLITE_OK;
    bool queued = injected && node_db_sync_connect_block_async_with_wallet(
        ndb, &block->blk, &block->pindex, wallet);
    bool drained = queued && db_service_flush_write(svc);
    failures += async_fold_check("failed block job drains", drained);
    failures += async_fold_check("failed block leaves no row or wallet effects",
        drained && !async_fold_has_block(ndb, block->pindex.nHeight, block) &&
        async_fold_wallet_rows(ndb, 0, 1, 0));
    bool repaired = sqlite3_exec(ndb->db, "DROP TRIGGER s315_block_failure",
                                  NULL, NULL, NULL) == SQLITE_OK;
    bool accepted = repaired && node_db_sync_connect_block_async_with_wallet(
        ndb, &block->blk, &block->pindex, wallet) && db_service_flush_write(svc);
    failures += async_fold_check("accepted block persists wallet tx, output and spend",
        accepted && async_fold_has_block(ndb, block->pindex.nHeight, block) &&
        async_fold_wallet_rows(ndb, 1, 2, 1));
    return failures;
}

static int test_async_fold_wallet_failure(void)
{
    struct node_db ndb = {0};
    struct db_service svc;
    struct app_runtime_context runtime = {0};
    struct async_fold_block block;
    static struct wallet wallet;
    db_service_init(&svc);
    async_fold_block_build(&block, 2, 0x64, false);
    bool opened = node_db_open(&ndb, ":memory:");
    bool seeded = opened && async_fold_seed_wallet(&ndb, &wallet, &block);
    bool up = seeded && db_service_attach(&svc, &ndb) && db_service_start(&svc);
    runtime.db_service = &svc;
    app_runtime_set_current(&runtime);
    int failures = async_fold_check("wallet rollback fixture", up);
    if (up) failures += async_fold_wallet_failure_run(&ndb, &svc, &block, &wallet);
    app_runtime_set_current(NULL);
    db_service_stop(&svc);
    if (opened) node_db_close(&ndb);
    if (opened) wallet_free(&wallet);
    async_fold_block_free(&block);
    return failures;
}

/* ── Explorer-index fixture checks ───────────────────────────────────────
 * Each helper below runs one labelled "... OK/FAIL" check (or one group of
 * them) with the exact ordering and wording the test has always used, and
 * returns its failure count. */
static bool explorer_fixture_db_open(struct node_db *ndb)
{
    printf("explorer_index: open in-memory node.db... ");
    if (node_db_open(ndb, ":memory:") && ndb->open) {
        printf("OK\n");
        return true;
    }
    printf("FAIL\n");
    return false;
}

/* Build one tx: 1 real (non-coinbase) input, 2 outputs — a transparent
 * P2PKH output and an OP_RETURN output. */
static void build_fixture_tx(struct transaction *tx)
{
    transaction_init(tx);
    transaction_alloc(tx, 1, 2);

    /* Input spends a known prevout. */
    uint256_set_null(&tx->vin[0].prevout.hash);
    tx->vin[0].prevout.hash.data[0] = 0xAB;
    tx->vin[0].prevout.n = 7;
    tx->vin[0].sequence = 0xFFFFFFFFu;
    tx->vin[0].script_sig.size = 0;

    /* vout[0]: P2PKH scriptPubKey (OP_DUP OP_HASH160 <20> OP_EQUALVERIFY
     * OP_CHECKSIG) so utxo_classify_script extracts an address. */
    tx->vout[0].value = 5 * COIN;
    {
        struct script *sp = &tx->vout[0].script_pub_key;
        sp->data[0] = 0x76;        /* OP_DUP */
        sp->data[1] = 0xa9;        /* OP_HASH160 */
        sp->data[2] = 0x14;        /* push 20 */
        for (int i = 0; i < 20; i++)
            sp->data[3 + i] = (unsigned char)(0x10 + i);
        sp->data[23] = 0x88;       /* OP_EQUALVERIFY */
        sp->data[24] = 0xac;       /* OP_CHECKSIG */
        sp->size = 25;
    }

    /* vout[1]: OP_RETURN with arbitrary payload. */
    tx->vout[1].value = 0;
    {
        struct script *sp = &tx->vout[1].script_pub_key;
        sp->data[0] = 0x6a;        /* OP_RETURN */
        sp->data[1] = 0x04;        /* push 4 */
        sp->data[2] = 'D'; sp->data[3] = 'A'; sp->data[4] = 'T'; sp->data[5] = 'A';
        sp->size = 6;
    }
    tx->lock_time = 0;
    transaction_compute_hash(tx);
}

/* Print `label... `, then OK when COUNT(*) of `sql` equals `want`, else
 * FAIL (got n). Returns 1 on mismatch, else 0. */
static int check_row_count(struct node_db *ndb, const char *label,
                           const char *sql, int want)
{
    printf("%s... ", label);
    int n = count_rows(ndb, sql);
    if (n == want) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL (got %d)\n", n);
    return 1;
}

/* Index the fixture block once, then assert the projection tables hold
 * exactly the expected rows. */
static int index_and_check_projection(struct node_db *ndb, struct block *blk,
                                      struct block_index *pindex,
                                      uint8_t prev_receipt[32],
                                      uint8_t out_receipt[32],
                                      int64_t *sprout_v, int64_t *sapling_v)
{
    int failures = 0;

    printf("explorer_index: index one synthetic block... ");
    bool indexed = explorer_index_block(ndb, blk, pindex, prev_receipt,
                                        out_receipt, sprout_v, sapling_v);
    if (indexed) {
        printf("OK\n");
    } else {
        printf("FAIL\n");
        failures++;
    }

    failures += check_row_count(ndb, "explorer_index: tx_outputs has 2 rows",
                                "SELECT COUNT(*) FROM tx_outputs", 2);
    failures += check_row_count(ndb,
        "explorer_index: P2PKH output recorded an address_hash",
        "SELECT COUNT(*) FROM tx_outputs WHERE address_hash IS NOT NULL", 1);
    failures += check_row_count(ndb,
        "explorer_index: tx_inputs has 1 row (input recorded)",
        "SELECT COUNT(*) FROM tx_inputs", 1);
    failures += check_row_count(ndb, "explorer_index: op_returns has 1 row",
                                "SELECT COUNT(*) FROM op_returns", 1);
    failures += check_row_count(ndb,
        "explorer_index: view_integrity has 1 row for the height",
        "SELECT COUNT(*) FROM view_integrity WHERE height=1", 1);
    return failures;
}

/* The model reads back the exact receipt stored for height 1. */
static int check_receipt_height_read(struct node_db *ndb,
                                     const uint8_t out_receipt[32])
{
    printf("explorer_index: model reads the exact receipt height... ");
    uint8_t got[32] = {0};
    if (db_view_integrity_get(ndb, 1, got) &&
        memcmp(got, out_receipt, 32) == 0 &&
        db_view_integrity_get_checked(ndb, 1, got) == DB_RECEIPT_READ_FOUND &&
        memcmp(got, out_receipt, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* Reads at a missing and a negative height must fail without touching the
 * caller's output buffer. */
static int check_missing_receipt_read_untouched(struct node_db *ndb)
{
    printf("explorer_index: missing/negative receipt leaves output untouched... ");
    uint8_t sentinel[32], before[32];
    memset(sentinel, 0x6C, sizeof(sentinel));
    memcpy(before, sentinel, sizeof(before));
    bool missing = db_view_integrity_get(ndb, 99, sentinel);
    bool negative = db_view_integrity_get(ndb, -1, sentinel);
    if (!missing && !negative &&
        db_view_integrity_get_checked(ndb, 99, sentinel) == DB_RECEIPT_READ_MISSING &&
        db_view_integrity_get_checked(ndb, -1, sentinel) == DB_RECEIPT_READ_ERROR &&
        memcmp(sentinel, before, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* Idempotency: re-index the same block; INSERT OR REPLACE must not
 * duplicate any row. */
static int check_reindex_idempotent(struct node_db *ndb, struct block *blk,
                                    struct block_index *pindex,
                                    uint8_t prev_receipt[32],
                                    uint8_t out_receipt[32],
                                    int64_t *sprout_v, int64_t *sapling_v)
{
    printf("explorer_index: re-index is idempotent (no duplicate rows)... ");
    bool reindexed = explorer_index_block(ndb, blk, pindex, prev_receipt,
                                          out_receipt, sprout_v, sapling_v);
    int n_out = count_rows(ndb, "SELECT COUNT(*) FROM tx_outputs");
    int n_in  = count_rows(ndb, "SELECT COUNT(*) FROM tx_inputs");
    int n_or  = count_rows(ndb, "SELECT COUNT(*) FROM op_returns");
    int n_vi  = count_rows(ndb, "SELECT COUNT(*) FROM view_integrity");
    if (reindexed && n_out == 2 && n_in == 1 && n_or == 1 && n_vi == 1) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL (out=%d in=%d or=%d vi=%d)\n", n_out, n_in, n_or, n_vi);
    return 1;
}

/* The integrity receipt must be deterministic + non-zero. */
static int deny_receipt_read(void *ctx, int action, const char *table,
                             const char *column, const char *db, const char *source)
{
    (void)ctx; (void)column; (void)db; (void)source;
    return action == SQLITE_READ && table && strcmp(table, "view_integrity") == 0
           ? SQLITE_DENY : SQLITE_OK;
}

static bool retry_receipt_write(struct node_db *db, struct block *blk,
                                struct block_index *pindex, uint8_t prev[32],
                                uint8_t out[32], bool *stored)
{
    return node_db_begin(db) && db_view_integrity_get(db, 0, prev) &&
        explorer_index_block_checked(db, blk, pindex, prev, out, NULL, NULL, stored) &&
        *stored && node_db_commit(db);
}

static int check_receipt_lookup_retry(struct block *blk, struct block_index *pindex)
{
    struct node_db db;
    if (!explorer_fixture_db_open(&db)) return 1;
    uint8_t seed[32] = {7}, prev[32] = {0}, out[32] = {0};
    bool stored = true;
    bool setup = db_view_integrity_save(&db, 0, seed) &&
                 db_view_integrity_save(&db, 2, seed) && node_db_begin(&db);
    bool armed = setup && sqlite3_set_authorizer(db.db, deny_receipt_read, NULL) == SQLITE_OK;
    bool read_failed = armed && !db_view_integrity_get(&db, 0, prev);
    if (armed) sqlite3_set_authorizer(db.db, NULL, NULL);
    bool skipped = read_failed && explorer_index_block_checked(&db, blk, pindex,
        NULL, out, NULL, NULL, &stored) && !stored;
    bool rolled_back = setup && node_db_rollback(&db);
    bool preserved = db_view_integrity_get(&db, 2, out) && out[0] == 7 &&
                     !db_view_integrity_get(&db, 1, out);
    bool retried = retry_receipt_write(&db, blk, pindex, prev, out, &stored);
    bool pass = armed;
    pass &= skipped; pass &= rolled_back; pass &= preserved; pass &= retried;
    printf("explorer_index: failed predecessor lookup preserves rows through rollback and retry... %s\n",
           pass ? "OK" : "FAIL");
    node_db_close(&db);
    return pass ? 0 : 1;
}

static int check_receipt_refusal(struct block *blk, struct block_index *pindex)
{
    struct node_db db;
    if (!explorer_fixture_db_open(&db)) return 1;
    uint8_t seed[32] = {1}, out[32], sentinel[32];
    memset(out, 0x6c, sizeof(out));
    memcpy(sentinel, out, sizeof(out));
    bool seeded = db_view_integrity_save(&db, 1, seed) &&
                  db_view_integrity_save(&db, 2, seed);
    bool stored = true;
    bool ok = explorer_index_block_checked(&db, blk, pindex, NULL, out,
                                            NULL, NULL, &stored);
    bool preserved = !stored && db_view_integrity_get(&db, 1, seed) && seed[0] == 1 &&
                     db_view_integrity_get(&db, 2, seed) && seed[0] == 1;
    bool projections = count_rows(&db, "SELECT COUNT(*) FROM tx_outputs") == 2;
    bool untouched = memcmp(out, sentinel, sizeof(out)) == 0;
    bool legacy_refused = !explorer_index_block(&db, blk, pindex, NULL, out,
                                                 NULL, NULL) &&
                          memcmp(out, sentinel, sizeof(out)) == 0;
    bool legacy_soft = explorer_index_block(&db, blk, pindex, NULL, NULL, NULL, NULL);
    bool reseeded = db_view_integrity_save(&db, 2, seed);
    bool trigger = node_db_exec(&db, "CREATE TRIGGER fail_receipt BEFORE INSERT ON view_integrity "
                                    "BEGIN SELECT RAISE(FAIL, 'injected'); END");
    stored = true;
    uint8_t prev[32] = {0};
    bool failed_save = explorer_index_block_checked(&db, blk, pindex, prev, out,
                                                    NULL, NULL, &stored);
    bool suffix_preserved = db_view_integrity_get(&db, 2, seed) && seed[0] == 1;
    bool pass = seeded;
    pass &= ok; pass &= preserved; pass &= projections; pass &= untouched;
    pass &= legacy_refused; pass &= legacy_soft; pass &= reseeded; pass &= trigger;
    pass &= failed_save; pass &= !stored; pass &= suffix_preserved;
    pass &= memcmp(out, sentinel, sizeof(out)) == 0;
    printf("explorer_index: missing predecessor and failed save preserve receipts... %s\n",
           pass ? "OK" : "FAIL");
    node_db_close(&db);
    return pass ? 0 : 1;
}

static int check_receipt_deterministic(struct node_db *ndb, struct block *blk,
                                       struct block_index *pindex,
                                       uint8_t prev_receipt[32],
                                       const uint8_t out_receipt[32])
{
    printf("explorer_index: integrity receipt is non-zero + deterministic... ");
    uint8_t zero[32] = {0};
    uint8_t r2[32];
    explorer_index_block(ndb, blk, pindex, prev_receipt, r2, NULL, NULL);
    if (memcmp(out_receipt, zero, 32) != 0 &&
        memcmp(out_receipt, r2, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* A receipt saved at height 2 must not disturb the height-1 read. */
static int check_adjacent_height_reads(struct node_db *ndb,
                                       const uint8_t out_receipt[32])
{
    printf("explorer_index: receipt read selects adjacent heights exactly... ");
    uint8_t second[32], got_first[32] = {0}, got_second[32] = {0};
    memset(second, 0xA5, sizeof(second));
    bool saved = db_view_integrity_save(ndb, 2, second);
    bool first_ok = db_view_integrity_get(ndb, 1, got_first);
    bool second_ok = db_view_integrity_get(ndb, 2, got_second);
    if (saved && first_ok && second_ok &&
        memcmp(got_first, out_receipt, 32) == 0 &&
        memcmp(got_second, second, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* Receipt rows of malformed lengths (2-byte and 33-byte blobs) must be
 * ignored without touching the caller's output buffer. */
static int check_malformed_receipt_lengths(struct node_db *ndb)
{
    printf("explorer_index: malformed receipt lengths leave output untouched... ");
    uint8_t sentinel[32], before[32];
    memset(sentinel, 0x3D, sizeof(sentinel));
    memcpy(before, sentinel, sizeof(before));
    int rc = sqlite3_exec(ndb->db,
        "INSERT INTO view_integrity(height,sha3_hash) VALUES"
        "(3,x'0102'),(4,zeroblob(33))",
        NULL, NULL, NULL); // raw-sql-ok:test-malformed-receipt-fixture
    bool short_found = db_view_integrity_get(ndb, 3, sentinel);
    bool long_found = db_view_integrity_get(ndb, 4, sentinel);
    if (rc == SQLITE_OK && !short_found && !long_found &&
        db_view_integrity_get_checked(ndb, 3, sentinel) == DB_RECEIPT_READ_ERROR &&
        db_view_integrity_get_checked(ndb, 4, sentinel) == DB_RECEIPT_READ_ERROR &&
        memcmp(sentinel, before, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* Reading a receipt after node_db_close must fail without touching the
 * caller's output buffer. */
static int check_closed_db_read_untouched(struct node_db *ndb)
{
    printf("explorer_index: closed-db receipt read leaves output untouched... ");
    uint8_t sentinel[32], before[32];
    memset(sentinel, 0xB7, sizeof(sentinel));
    memcpy(before, sentinel, sizeof(before));
    bool found = db_view_integrity_get(ndb, 1, sentinel);
    if (!found && memcmp(sentinel, before, 32) == 0) {
        printf("OK\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

/* ── token-name-rules parity vectors ─────────────────────────────────────
 * tests/fixtures/token_name_rules/token_name_rules.txt is shared byte for byte
 * with zclassicd (src/test/data/token_name_rules.txt): both implementations
 * read every record and must give the same answer.
 *   ZSLP-VOUT0:   an SLP message counts only as vout[0]'s script;
 *   ZNAM-OWNER-2: the owner of a name transaction is the address of the output
 *                 its first input spends, rendered by script type (P2PKH ->
 *                 P2PKH address, P2SH -> P2SH address, anything else none).
 * A missing file fails the test; it is never skipped. */

#define TNR_VECTORS "tests/fixtures/token_name_rules/token_name_rules.txt"

static int tnr_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes `hex` into out (cap bytes); returns the length or -1. */
static int tnr_hex_decode(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex);
    if (n % 2 != 0 || n / 2 > cap)
        return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = tnr_hex_nibble(hex[2 * i]), lo = tnr_hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return (int)(n / 2);
}

/* Splits `line` in place at '|' into at most `max` fields; returns the count. */
static int tnr_split(char *line, char **f, int max)
{
    int n = 0;
    f[n++] = line;
    for (char *p = line; *p && n < max; p++) {
        if (*p == '|') {
            *p = '\0';
            f[n++] = p + 1;
        }
    }
    return n;
}

/* Deserializes `hex` into *tx (caller frees); false on any parse problem. */
static bool tnr_tx_from_hex(const char *hex, struct transaction *tx)
{
    static uint8_t raw[8192];
    transaction_init(tx);
    int n = tnr_hex_decode(hex, raw, sizeof(raw));
    if (n <= 0)
        return false;
    struct byte_stream stream;
    stream_init_from_data(&stream, raw, (size_t)n);
    if (!transaction_deserialize(tx, &stream) || stream_remaining(&stream) != 0) {
        transaction_free(tx);
        return false;
    }
    transaction_compute_hash(tx);
    return true;
}

/* Run the per-block indexer over a one-tx block at `height`. */
static bool tnr_index_tx(struct node_db *ndb, struct transaction *tx, int height)
{
    struct block blk;
    block_init(&blk);
    blk.vtx = tx;
    blk.num_vtx = 1;
    blk.header.nTime = 1700000000u + (uint32_t)height;
    struct uint256 bhash;
    memset(&bhash, 0, sizeof(bhash));
    memset(bhash.data, 0x60, 32);
    bhash.data[0] = (uint8_t)height;
    bhash.data[1] = (uint8_t)(height >> 8);
    struct block_index pindex;
    memset(&pindex, 0, sizeof(pindex));
    pindex.nHeight = height;
    pindex.phashBlock = &bhash;
    uint8_t prev_receipt[32] = {0}, out_receipt[32];
    bool ok = explorer_index_block(ndb, &blk, &pindex, prev_receipt,
                                   out_receipt, NULL, NULL);
    blk.vtx = NULL;
    blk.num_vtx = 0;
    return ok;
}

static const char *tnr_slp_type_name(int t)
{
    return t == SLP_TX_GENESIS ? "genesis" : t == SLP_TX_MINT ? "mint" :
           t == SLP_TX_SEND ? "send" : "other";
}

/* One slp record: what the index reads from the transaction. */
static int tnr_slp_record(const char *id, const char *hex, const char *want)
{
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    if (!explorer_fixture_db_open(&ndb)) {
        printf("explorer_index: token-name-rules slp %s: db open FAIL\n", id);
        return 1;
    }
    struct transaction tx;
    if (!tnr_tx_from_hex(hex, &tx)) {
        printf("explorer_index: token-name-rules slp %s: bad hex FAIL\n", id);
        node_db_close(&ndb);
        return 1;
    }
    bool indexed = tnr_index_tx(&ndb, &tx, 100);
    int tokens = count_rows(&ndb, "SELECT COUNT(*) FROM zslp_tokens");
    int slp_rows = count_rows(&ndb, "SELECT COUNT(*) FROM op_returns WHERE is_slp=1");
    const char *got = "none";
    if (slp_rows == 1 && tx.num_vout > 0) {
        struct slp_message m;
        if (slp_parse(tx.vout[0].script_pub_key.data,
                      tx.vout[0].script_pub_key.size, &m))
            got = tnr_slp_type_name((int)m.type);
        else
            got = "unparseable";
    }
    /* A rejected message projects nothing: no token row either. */
    bool projected_ok = strcmp(want, "genesis") == 0 ? tokens == 1 : tokens == 0;
    bool ok = indexed && strcmp(got, want) == 0 && projected_ok &&
              (strcmp(want, "none") == 0 ? slp_rows == 0 : slp_rows == 1);
    if (!ok)
        printf("explorer_index: token-name-rules slp %s: got %s (tokens=%d "
               "is_slp rows=%d) want %s FAIL\n", id, got, tokens, slp_rows, want);
    transaction_free(&tx);
    node_db_close(&ndb);
    return ok ? 0 : 1;
}

/* One znam step against the scenario's open db. */
static int tnr_znam_step(struct node_db *ndb, const char *scenario,
                         const char *step, const char *prev_hex,
                         const char *tx_hex, const char *want, int height)
{
    uint8_t prev[256];
    int plen = tnr_hex_decode(prev_hex, prev, sizeof(prev));
    struct transaction tx;
    if (plen <= 0 || !tnr_tx_from_hex(tx_hex, &tx)) {
        printf("explorer_index: token-name-rules znam %s/%s: bad record FAIL\n",
               scenario, step);
        return 1;
    }
    /* The spent output as the indexer would have recorded it. */
    uint8_t a20[20];
    bool has = false;
    enum script_type st = utxo_classify_script(prev, (size_t)plen, a20, &has);
    bool seeded = tx.num_vin > 0 &&
                  db_tx_output_save(ndb, tx.vin[0].prevout.hash.data,
                                    tx.vin[0].prevout.n, 5 * COIN, (int)st,
                                    has ? a20 : NULL, height - 1);
    bool indexed = seeded && tnr_index_tx(ndb, &tx, height);

    /* want: <name>=<owner>/<type>:<value> or <name>=- */
    char got[256];
    char name[ZNAM_NAME_MAX + 1];
    const char *eq = strchr(want, '=');
    if (!eq || (size_t)(eq - want) > ZNAM_NAME_MAX) {
        printf("explorer_index: token-name-rules znam %s/%s: bad expect FAIL\n",
               scenario, step);
        transaction_free(&tx);
        return 1;
    }
    memcpy(name, want, (size_t)(eq - want));
    name[eq - want] = '\0';
    struct znam_entry e;
    memset(&e, 0, sizeof(e));
    if (db_znam_find(ndb, name, &e))
        snprintf(got, sizeof(got), "%s=%s/%d:%s", name, e.owner_address,
                 (int)e.target_type, e.target_value);
    else
        snprintf(got, sizeof(got), "%s=-", name);
    bool ok = indexed && strcmp(got, want) == 0;
    if (!ok)
        printf("explorer_index: token-name-rules znam %s/%s: got %s want %s "
               "FAIL\n", scenario, step, got, want);
    transaction_free(&tx);
    return ok ? 0 : 1;
}

/* State of one pass over the vector file. */
struct tnr_run {
    int failures;
    int slp_records, slp_accepted, znam_records;
    char scenario[96];
    struct node_db zdb;
    bool zdb_open;
    int height;
};

/* A znam record: steps of one scenario share one db, a new scenario opens a
 * fresh one. */
static void tnr_run_znam(struct tnr_run *r, char **f)
{
    if (!r->zdb_open || strcmp(r->scenario, f[1]) != 0) {
        if (r->zdb_open)
            node_db_close(&r->zdb);
        memset(&r->zdb, 0, sizeof(r->zdb));
        r->zdb_open = explorer_fixture_db_open(&r->zdb);
        snprintf(r->scenario, sizeof(r->scenario), "%s", f[1]);
        r->height = 100;
        if (!r->zdb_open) {
            r->failures++;
            return;
        }
    }
    r->failures += tnr_znam_step(&r->zdb, f[1], f[2], f[3], f[4], f[5],
                                 r->height++);
    r->znam_records++;
}

/* One non-comment line of the vector file. */
static void tnr_run_line(struct tnr_run *r, char *line)
{
    char *f[8];
    int nf = tnr_split(line, f, 8);
    if (strcmp(f[0], "slp") == 0 && nf == 4) {
        r->failures += tnr_slp_record(f[1], f[2], f[3]);
        r->slp_records++;
        if (strcmp(f[3], "none") != 0)
            r->slp_accepted++;
    } else if (strcmp(f[0], "znam") == 0 && nf == 6) {
        tnr_run_znam(r, f);
    } else {
        printf("\nexplorer_index: token-name-rules: unrecognised record "
               "%s FAIL\n", f[0]);
        r->failures++;
    }
}

/* Reads every record of the file; stops at the first failing one. */
static void tnr_run_file(struct tnr_run *r, FILE *fp)
{
    char line[16384];
    while (r->failures == 0 && fgets(line, sizeof(line), fp)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (n > 0 && line[0] != '#')
            tnr_run_line(r, line);
    }
}

static int test_token_name_rules_vectors(void)
{
    printf("explorer_index: token-name-rules parity vectors... ");
    const char *path = getenv("TOKEN_NAME_RULES_VECTORS");
    if (!path || !*path)
        path = TNR_VECTORS;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("FAIL (vector file missing: %s)\n", path);
        return 1;
    }
    struct tnr_run run;
    memset(&run, 0, sizeof(run));
    tnr_run_file(&run, fp);
    fclose(fp);
    if (run.zdb_open)
        node_db_close(&run.zdb);
    bool enough = run.slp_records >= 15 && run.slp_accepted >= 5 &&
                  run.znam_records >= 20;
    int failures = run.failures + (enough ? 0 : 1);
    printf("%s (%d slp, %d znam%s)\n", failures == 0 ? "OK" : "FAIL",
           run.slp_records, run.znam_records, failures ? " records" : "");
    return failures;
}

int test_explorer_index(void)
{
    int failures = 0;
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));

    if (!explorer_fixture_db_open(&ndb))
        return 1;   /* nothing else can run */

    /* Build one tx: 1 real (non-coinbase) input, 2 outputs — a transparent
     * P2PKH output and an OP_RETURN output. */
    struct transaction tx;
    build_fixture_tx(&tx);

    /* Wrap in a one-tx block at height 1. */
    struct block blk;
    block_init(&blk);
    blk.vtx = &tx;
    blk.num_vtx = 1;
    blk.header.nTime = 1700000000;

    struct uint256 bhash;
    memset(bhash.data, 0x42, 32);
    struct block_index pindex;
    memset(&pindex, 0, sizeof(pindex));
    pindex.nHeight = 1;
    pindex.phashBlock = &bhash;

    uint8_t prev_receipt[32] = {0};
    uint8_t out_receipt[32];
    int64_t sprout_v = 0, sapling_v = 0;

    failures += index_and_check_projection(&ndb, &blk, &pindex, prev_receipt,
                                           out_receipt, &sprout_v, &sapling_v);
    failures += check_receipt_height_read(&ndb, out_receipt);
    failures += check_missing_receipt_read_untouched(&ndb);
    failures += check_reindex_idempotent(&ndb, &blk, &pindex, prev_receipt,
                                         out_receipt, &sprout_v, &sapling_v);
    failures += check_receipt_deterministic(&ndb, &blk, &pindex, prev_receipt,
                                            out_receipt);
    failures += check_adjacent_height_reads(&ndb, out_receipt);
    failures += check_malformed_receipt_lengths(&ndb);
    failures += check_receipt_refusal(&blk, &pindex);
    failures += check_receipt_lookup_retry(&blk, &pindex);

    blk.vtx = NULL;   /* tx is stack-local; don't let block_free touch it */
    blk.num_vtx = 0;
    transaction_free(&tx);

    /* ZNAM apply-path authorization + RENEW regressions (same node.db). */
    failures += test_znam_apply_auth(&ndb);
    failures += test_znam_registration_bounds(&ndb);
    failures += test_znam_renewal_bounds(&ndb);

    node_db_close(&ndb);

    /* Late-join async fold contiguity (own node.db + db service). */
    failures += test_async_fold_contiguity();
    failures += test_async_fold_wallet_failure();
    failures += test_token_name_rules_vectors();

    failures += check_closed_db_read_untouched(&ndb);

    return failures;
}
