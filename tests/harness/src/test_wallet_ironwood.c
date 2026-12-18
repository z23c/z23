/* purpose: Test native Ironwood wallet custody, ziron1 addresses, scanning, witnesses and RPCs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "chain/chainparams.h"
#include "rpc/server.h"
#include "controllers/wallet_controller.h"
#include "controllers/wallet_shielded_internal.h"
#include "controllers/wallet_activity.h"
#include "models/wallet_activity.h"
#include "json/json.h"
#include "models/database.h"
#include "models/ironwood_note.h"
#include "models/wallet_key.h"
#include "models/block.h"
#include "jobs/reducer_frontier.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_wire.h"
#include "services/ironwood_address.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_nullifier.h"
#include "services/wallet_ironwood_service.h"
#include "validation/chainstate.h"
#include "validation/txmempool.h"
#include "wallet/wallet.h"
#include "wallet/wallet_keystore.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_sqlite.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct iw_rig {
    char dir[256];
    char db_path[300];
    struct node_db ndb;
    struct wallet_sqlite ws;
    struct wallet *w;
    struct main_state ms;
    struct tx_mempool mempool;
    struct rpc_table tbl;
};

static bool rig_setup(struct iw_rig *r, const char *tag)
{
    memset(r, 0, sizeof *r);
    snprintf(r->dir, sizeof r->dir, "./test-tmp/iw_wallet_%ld_%s", (long)getpid(), tag);
    (void)mkdir("./test-tmp", 0700);
    (void)mkdir(r->dir, 0700);
    snprintf(r->db_path, sizeof r->db_path, "%s/node.db", r->dir);
    unlink(r->db_path);
    if (!node_db_open(&r->ndb, r->db_path)) return false;
    if (!wallet_sqlite_open(&r->ws, r->ndb.db)) { node_db_close(&r->ndb); return false; }
    r->w = calloc(1, sizeof *r->w);
    if (!r->w) { wallet_sqlite_close(&r->ws); node_db_close(&r->ndb); return false; }
    wallet_init(r->w);
    r->w->best_block_height = 10;
    struct db_block tip_blk;
    memset(&tip_blk, 0, sizeof tip_blk);
    tip_blk.height = 10;
    tip_blk.hash[0] = 0x10;
    tip_blk.prev_hash[0] = 1; tip_blk.merkle_root[0] = 1; tip_blk.time = 1700000000; tip_blk.bits = 0x1f07ffff; static uint8_t sol[4] = {1,2,3,4}; tip_blk.solution = sol; tip_blk.solution_len = 4; tip_blk.status = 3;
    (void)db_block_save(&r->ndb, &tip_blk);
    reducer_frontier_provable_tip_set(10);
    (void)wallet_readiness_initialize(r->w, WALLET_READINESS_READY, false, 0);
    main_state_init(&r->ms);
    tx_mempool_init(&r->mempool, 0);
    rpc_table_init(&r->tbl);
    register_wallet_rpc_commands(&r->tbl);
    set_rpc_warmup_finished();
    rpc_wallet_set_state(r->w, &r->ms, r->dir, &r->ws, &r->mempool, NULL);
    rpc_wallet_set_node_db(&r->ndb);
    rpc_wallet_set_coins_tip(NULL);
    return true;
}

static void rig_teardown(struct iw_rig *r)
{
    rpc_wallet_set_node_db(NULL);
    rpc_wallet_set_state(NULL, NULL, NULL, NULL, NULL, NULL);
    tx_mempool_free(&r->mempool);
    main_state_free(&r->ms);
    if (r->w) { wallet_free(r->w); free(r->w); }
    wallet_sqlite_close(&r->ws);
    node_db_close(&r->ndb);
}

static bool rpc_call_str(struct rpc_table *tbl, const char *method,
                         const char *arg0, char *out, size_t cap)
{
    if (out && cap > 0) out[0] = '\0';
    struct json_value params, res;
    json_init(&params);
    json_set_array(&params);
    if (arg0) {
        struct json_value s;
        json_init(&s);
        json_set_str(&s, arg0);
        json_push_back(&params, &s);
        json_free(&s);
    }
    json_init(&res);
    bool ok = rpc_table_execute(tbl, method, &params, &res);
    if (ok && res.type == JSON_STR && res.val.s && out)
        snprintf(out, cap, "%s", res.val.s);
    json_free(&params);
    json_free(&res);
    return ok;
}

static bool load_file_bytes(const char *path, uint8_t **buf_out, size_t *len_out)
{
    *buf_out = NULL;
    *len_out = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long sz = ftell(f);
    if (sz <= 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) { fclose(f); return false; }
    bool ok = fread(buf, 1, (size_t)sz, f) == (size_t)sz;
    fclose(f);
    if (!ok) { free(buf); return false; }
    *buf_out = buf;
    *len_out = (size_t)sz;
    return true;
}

static bool make_v6_tx_from_fixture(const char *path, struct transaction *tx, uint8_t **raw_out)
{
    memset(tx, 0, sizeof *tx);
    *raw_out = NULL;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (!load_file_bytes(path, &buf, &len)) return false;
    tx->version = IRONWOOD_TX_VERSION;
    tx->v6_wire.data = buf;
    tx->v6_wire.size = len;
    tx->hash.data[0] = (uint8_t)(len & 0xffu);
    tx->hash.data[1] = 0x42;
    *raw_out = buf;
    return true;
}

static bool list_addresses_contains_both(struct rpc_table *tbl, const char *a0, const char *a1)
{
    struct json_value params, res;
    json_init(&params); json_set_array(&params); json_init(&res);
    bool ok = rpc_table_execute(tbl, "z_listaddresses", &params, &res) &&
              res.type == JSON_ARR && res.num_children >= 3;
    bool found0 = false, found1 = false;
    for (size_t i = 0; ok && i < res.num_children; i++) {
        const struct json_value *it = &res.children[i];
        if (it->type != JSON_STR) continue;
        if (strcmp(it->val.s, a0) == 0) found0 = true;
        if (strcmp(it->val.s, a1) == 0) found1 = true;
    }
    json_free(&params); json_free(&res);
    return ok && found0 && found1;
}

static bool check_regtest_non_regression(struct rpc_table *tbl)
{
    chain_params_select(CHAIN_REGTEST);
    char areg[128] = {0}, bad[128] = {0};
    return rpc_call_str(tbl, "z_getnewaddress", NULL, areg, sizeof areg) &&
           strncmp(areg, "zregtestsapling1", 16) == 0 &&
           !rpc_call_str(tbl, "z_getnewaddress", "ironwood", bad, sizeof bad);
}

static bool test_native_addresses_and_locking(void)
{
    struct iw_rig r;
    if (!rig_setup(&r, "addr")) return false;
    char a0[128] = {0}, a1[128] = {0}, asap[128] = {0};
    struct ironwood_payment_address pa;
    bool ok = chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
              rpc_call_str(&r.tbl, "z_getnewaddress", NULL, a0, sizeof a0) &&
              strncmp(a0, "ziron1", 6) == 0 && strlen(a0) == 81 &&
              strstr(a0, "sapling") == NULL &&
              ironwood_address_decode(a0, "ziron", &pa).ok &&
              rpc_call_str(&r.tbl, "z_getreceiveaddress", NULL, a1, sizeof a1) &&
              strncmp(a1, "ziron1", 6) == 0 && strcmp(a0, a1) != 0 &&
              rpc_call_str(&r.tbl, "z_getnewaddress", "sapling", asap, sizeof asap) &&
              strncmp(asap, "zironsapling1", 13) == 0 &&
              list_addresses_contains_both(&r.tbl, a0, a1) &&
              check_regtest_non_regression(&r.tbl);
    rig_teardown(&r);
    return ok;
}

static bool verify_wks1_key_row(struct node_db *ndb, const char *pass)
{
    struct db_ironwood_key *keys = NULL;
    int nk = db_ironwood_key_list_all(ndb, &keys);
    bool ok = nk == 1 && keys != NULL && keys[0].sk_len > 32 &&
              memcmp(keys[0].sk, "WKS1", 4) == 0;
    if (ok) {
        uint8_t plain[64] = {0};
        size_t plen = 0;
        ok = wks_decrypt(keys[0].sk, keys[0].sk_len, pass, plain, sizeof plain, &plen) &&
             plen == 32;
    }
    bool enc_detected = false;
    ok = ok && db_wallet_keys_encrypted_at_rest(ndb, &enc_detected) && enc_detected;
    free(keys);
    return ok;
}

static bool test_wks1_encryption_and_locked_receive(void)
{
    struct iw_rig r;
    if (!rig_setup(&r, "enc")) return false;
    const char *pass = "test-ironwood-passphrase-2026";
    wallet_lock_reset_for_test(); wallet_lock_note_encrypted_at_rest(); (void)wallet_lock_unlock(NULL, NULL, pass);
    char a0[128] = {0}, blocked[128] = {0}, a1[128] = {0};
    bool ok = chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
              rpc_call_str(&r.tbl, "z_getnewaddress", NULL, a0, sizeof a0) &&
              strncmp(a0, "ziron1", 6) == 0 &&
              verify_wks1_key_row(&r.ndb, pass);
    wallet_lock_lock(r.w);
    ok = ok && !rpc_call_str(&r.tbl, "z_getnewaddress", NULL, blocked, sizeof blocked) &&
         rpc_call_str(&r.tbl, "z_getreceiveaddress", NULL, a1, sizeof a1) &&
         strncmp(a1, "ziron1", 6) == 0 && strcmp(a0, a1) != 0;
    wallet_lock_reset_for_test();
    rig_teardown(&r);
    return ok;
}

static bool insert_fixture_key(struct node_db *ndb, uint8_t fill_byte, char addr_out[96])
{
    uint8_t sk[32];
    memset(sk, fill_byte, sizeof sk);
    struct ironwood_keyset ks;
    if (!ironwood_keyset_derive(sk, &ks).ok) return false;
    struct ironwood_payment_address pa;
    if (!ironwood_address_derive(ks.dk, ks.ivk, 0, &pa).ok ||
        !ironwood_address_encode("ziron", &pa, addr_out, 96).ok) {
        ironwood_keyset_wipe(&ks);
        return false;
    }
    struct db_ironwood_key row;
    memset(&row, 0, sizeof row);
    memcpy(row.ivk, ks.ivk, 32);
    memcpy(row.sk, ks.sk, 32);
    row.sk_len = 32;
    memcpy(row.ak, ks.fvk.ak, 32);
    memcpy(row.nk, ks.fvk.nk, 32);
    memcpy(row.rivk, ks.fvk.rivk, 32);
    memcpy(row.dk, ks.dk, 32);
    memcpy(row.ovk, ks.ovk, 32);
    row.child_index = 0;
    row.next_diversifier = 1;
    snprintf(row.address, sizeof row.address, "%s", addr_out);
    ironwood_keyset_wipe(&ks);
    return db_ironwood_key_save(ndb, &row);
}

static bool check_note_witness_anchor(struct node_db *ndb, int64_t *val_out, char addr_out[96])
{
    static const uint8_t expected_anchor[32] = {
        0x38,0x2c,0xca,0xd2,0x24,0xa7,0xe3,0x82,0xb6,0xe1,0x8d,0x38,0xbe,0xb6,0xf5,0x18,
        0xef,0x9a,0x30,0xea,0x0a,0x0c,0xc2,0x59,0xaa,0x90,0x21,0x73,0x7d,0x41,0xcf,0x22
    };
    *val_out = 0;
    addr_out[0] = '\0';
    struct db_ironwood_note *notes = NULL;
    int n = db_ironwood_note_list_unspent_alloc(ndb, &notes);
    bool ok = (n == 1 && notes != NULL && notes[0].witness_len > 0 && notes[0].value > 0);
    if (ok) {
        struct ironwood_note_witness w;
        uint8_t root[32] = {0};
        ok = ironwood_witness_deserialize(notes[0].witness_data, notes[0].witness_len, &w).ok &&
             ironwood_witness_root(&w, root).ok &&
             memcmp(root, expected_anchor, 32) == 0;
        *val_out = notes[0].value;
        snprintf(addr_out, 96, "%s", notes[0].address);
    }
    free(notes);
    return ok;
}

static bool check_unspent_rpc_ironwood(struct rpc_table *tbl)
{
    struct json_value params, res;
    json_init(&params); json_set_array(&params); json_init(&res);
    bool ok = rpc_table_execute(tbl, "z_listunspent", &params, &res) &&
              res.type == JSON_ARR && res.num_children == 1;
    if (ok) {
        const struct json_value *pool = json_get(&res.children[0], "pool");
        const struct json_value *a = json_get(&res.children[0], "address");
        ok = pool && pool->type == JSON_STR && strcmp(pool->val.s, "ironwood") == 0 &&
             a && a->type == JSON_STR && strncmp(a->val.s, "ziron1", 6) == 0;
    }
    json_free(&params); json_free(&res);
    return ok;
}

static bool check_summary_and_total(struct rpc_table *tbl, const char *bal_str, int64_t expected_zat)
{
    struct json_value params, res;
    json_init(&params); json_set_array(&params); json_init(&res);
    bool ok = rpc_table_execute(tbl, "walletsummary", &params, &res);
    const struct json_value *obs = json_get(&res, "ironwood_ownership_observed");
    const struct json_value *sp = json_get(&res, "spendable_zat");
    ok = ok && obs && obs->type == JSON_BOOL && obs->val.b &&
         sp && sp->type == JSON_INT && sp->val.i == expected_zat;
    json_free(&res);

    json_init(&res);
    ok = ok && rpc_table_execute(tbl, "z_gettotalbalance", &params, &res);
    const struct json_value *priv = json_get(&res, "private");
    ok = ok && priv && priv->type == JSON_STR && strcmp(priv->val.s, bal_str) == 0;
    json_free(&params); json_free(&res);
    return ok;
}

static bool verify_spend_and_no_resurrect(struct iw_rig *r, const struct transaction *tx1,
                                          const struct transaction *tx2,
                                          struct ironwood_note_frontier *frontier,
                                          const char *note_addr)
{
    char bal[64] = {0};
    size_t found = 0;
    return wallet_ironwood_scan_tx(&r->ndb, tx2, 2, frontier, &found).ok &&
           rpc_call_str(&r->tbl, "z_getbalance", note_addr, bal, sizeof bal) &&
           strcmp(bal, "0.00000000") == 0 &&
           wallet_ironwood_scan_tx(&r->ndb, tx1, 1, NULL, &found).ok &&
           rpc_call_str(&r->tbl, "z_getbalance", note_addr, bal, sizeof bal) &&
           strcmp(bal, "0.00000000") == 0;
}

static bool test_fixture_scan_witness_and_spend(void)
{
    struct iw_rig r;
    if (!rig_setup(&r, "scan")) return false;
    char addr0[96] = {0}, note_addr[96] = {0}, bal_str[64] = {0};
    struct transaction tx1, tx2;
    uint8_t *raw1 = NULL, *raw2 = NULL;
    struct ironwood_note_frontier frontier;
    memset(&frontier, 0, sizeof frontier);
    size_t found1 = 0;
    int64_t expected_zat = 0;
    bool ok = chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
              insert_fixture_key(&r.ndb, 0u, addr0) &&
              make_v6_tx_from_fixture("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", &tx1, &raw1) &&
              make_v6_tx_from_fixture("tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6", &tx2, &raw2) &&
              wallet_ironwood_scan_tx(&r.ndb, &tx1, 1, &frontier, &found1).ok && found1 == 1 &&
              check_note_witness_anchor(&r.ndb, &expected_zat, note_addr) &&
              rpc_call_str(&r.tbl, "z_getbalance", note_addr, bal_str, sizeof bal_str) &&
              check_unspent_rpc_ironwood(&r.tbl) &&
              check_summary_and_total(&r.tbl, bal_str, expected_zat) &&
              verify_spend_and_no_resurrect(&r, &tx1, &tx2, &frontier, note_addr);
    free(raw1);
    free(raw2);
    rig_teardown(&r);
    return ok;
}

static bool check_iw_history_rows(struct node_db *ndb, const struct transaction *tx1,
                                  const struct transaction *tx2)
{
    struct db_wallet_note_fact *notes = NULL;
    struct db_wallet_note_memo memos[4];
    struct wallet_history_entry *entries = NULL;
    uint8_t ivks[8][32];
    size_t n_ivks = 0;
    int nn = 0;
    bool ok = db_wallet_ironwood_note_memos_for_tx(ndb, tx1->hash.data, memos, 4) == 1 &&
              strncmp(memos[0].address, "ziron1", 6) == 0 &&
              wallet_ironwood_append_history_facts(ndb, &notes, &nn, ivks, &n_ivks, 8) &&
              nn == 1 && n_ivks == 1 && notes[0].spent && notes[0].spent_txid_ok &&
              memcmp(notes[0].spent_txid, tx2->hash.data, 32) == 0;
    if (ok) ok = wallet_history_build(notes, (size_t)nn, NULL, 0, NULL, 0,
                                      (const uint8_t (*)[32])ivks, n_ivks, 2, &entries) == 2;
    free(entries);
    free(notes);
    return ok;
}

static bool test_ironwood_history_facts(void)
{
    struct iw_rig r;
    if (!rig_setup(&r, "hist")) return false;
    char addr0[96] = {0};
    struct transaction tx1, tx2;
    uint8_t *raw1 = NULL, *raw2 = NULL;
    struct ironwood_note_frontier frontier;
    memset(&frontier, 0, sizeof frontier);
    size_t found1 = 0, found2 = 0;
    bool ok = chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
              insert_fixture_key(&r.ndb, 0u, addr0) &&
              make_v6_tx_from_fixture("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", &tx1, &raw1) &&
              make_v6_tx_from_fixture("tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6", &tx2, &raw2) &&
              wallet_ironwood_scan_tx(&r.ndb, &tx1, 1, &frontier, &found1).ok && found1 == 1 &&
              wallet_ironwood_scan_tx(&r.ndb, &tx2, 2, &frontier, &found2).ok &&
              check_iw_history_rows(&r.ndb, &tx1, &tx2);
    free(raw1);
    free(raw2);
    rig_teardown(&r);
    return ok;
}

int test_wallet_ironwood(void)
{
    int failures = 0;
    if (!test_native_addresses_and_locking()) {
        fprintf(stderr, "FAIL: test_wallet_ironwood: native_addresses_and_locking\n");
        failures++;
    }
    if (!test_wks1_encryption_and_locked_receive()) {
        fprintf(stderr, "FAIL: test_wallet_ironwood: wks1_encryption_and_locked_receive\n");
        failures++;
    }
    if (!test_fixture_scan_witness_and_spend()) {
        fprintf(stderr, "FAIL: test_wallet_ironwood: fixture_scan_witness_and_spend\n");
        failures++;
    }
    if (!test_ironwood_history_facts()) {
        fprintf(stderr, "FAIL: test_wallet_ironwood: ironwood_history_facts\n");
        failures++;
    }
    if (failures == 0)
        printf("PASS: test_wallet_ironwood (4/4 suites)\n");
    return failures;
}
