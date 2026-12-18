/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * W1-d — full shielded wallet E2E through the PRODUCTION prover.
 *
 * Sibling of test_simnet_sapling_shielded_send.c (Lane C). Lane C pins the
 * pure-C23 native Groth16 prover and its deterministic transaction plumbing.
 * This file exercises the wallet facade: with ~/.zcash-params present AND the
 * native prover self-test passing (zclassic_sapling_prover_is_ready), it builds real
 * Sapling bundles with the PRODUCTION backend (sapling_build_output_with_ctx /
 * sapling_build_spend_with_ctx over a native C23 proving ctx) and asserts the
 * REAL C23 verifier (contextual_check_transaction) *ACCEPTS* them.
 *
 *   PART A — consensus ACCEPT E2E over the deterministic simnet:
 *     1. t->z  shield a matured coinbase (value_balance=-V) with a memo.
 *        Verifier ACCEPTS; a one-byte proof tamper is REJECTED; the note
 *        DECRYPTS to the recipient (value+memo+rcm round-trip).
 *     2. z->z  spend note0 (tree position 0), new note1 (value_balance=0).
 *        Verifier ACCEPTS; the nullifier is recorded through the REAL durable
 *        path and a replay is REJECTED (shielded double-spend).
 *     3. z->t  spend note1 (position 1), transparent out (value_balance=+V).
 *        Verifier ACCEPTS. Each spend targets the exact note at its position;
 *        the two nullifiers are distinct (note-selection).
 *
 *   PART B — wallet RPC read surface over a persisted note: z_getnewaddress,
 *     then z_getbalance / z_gettotalbalance / z_listunspent / z_getmemo reflect
 *     the receive + memo; mark spent -> balance/unspent drop to zero.
 *
 * PARAMS-GATED: absent ~/.zcash-params (or a failing self-test) the whole test
 * SKIPs cleanly. Consensus crypto / the native Groth16 prover are NOT touched.
 */

#include "test/test_core.h"
#include "sapling/note_encryption.h"

#include "sim/simnet.h"
#include "sim/simnet_sapling.h"

#include "sapling/sapling.h"
#include "sapling/sapling_prover.h"
#include "sapling/params_init.h"
#include "sapling/zip32.h"
#include "sapling/fr.h"
#include "sapling/incremental_merkle_tree.h"
#include "support/cleanse.h"

#include "primitives/transaction.h"
#include "validation/sighash.h"
#include "validation/contextual_check_tx.h"
#include "consensus/validation.h"
#include "consensus/upgrades.h"
#include "script/script.h"
#include "script/sighashtype.h"
#include "core/uint256.h"
#include "util/safe_alloc.h"

#include "storage/nullifier_kv.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "jobs/reducer_frontier.h"
#include "jobs/utxo_apply_nullifiers.h"
#include "jobs/utxo_apply_delta.h"

/* PART B wallet RPC surface */
#include "platform/time_compat.h"
#include "controllers/wallet_controller.h"
#include "controllers/wallet_helpers.h"
#include "controllers/wallet_shielded_controller.h"
#include "wallet/wallet.h"
#include "wallet/keystore.h"
#include "wallet/sapling_keys.h"
#include "wallet/wallet_sqlite.h"
#include "models/wallet_tx.h"
#include "models/database.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "coins/coins.h"
#include "coins/coins_view.h"
#include "validation/main_state.h"
#include "validation/txmempool.h"
#include "validation/chainstate.h"
#include "rpc/server.h"
#include "json/json.h"

#include <errno.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WE_CHECK(name, expr) do {                    \
    printf("  %s... ", (name));                       \
    if (expr) printf("OK\n");                          \
    else { printf("FAIL\n"); failures++; }             \
} while (0)

/* ── Sapling spending identity (params-free ZIP-32). ───────────────────── */
struct we_id {
    uint8_t ask[32], nsk[32], ovk[32];
    uint8_t ak[32], nk[32], ivk[32];
    uint8_t d[11], pk_d[32];
};
static bool we_derive_id(struct we_id *id, const uint8_t seed[32])
{
    struct zip32_xsk xsk;
    zip32_xsk_master(&xsk, seed, 32);
    struct zip32_xfvk xfvk;
    zip32_xsk_to_xfvk(&xfvk, &xsk);
    if (!zip32_xfvk_address(&xfvk, id->d, id->pk_d))
        return false;
    memcpy(id->ask, xsk.expsk.ask, 32);
    memcpy(id->nsk, xsk.expsk.nsk, 32);
    memcpy(id->ovk, xsk.expsk.ovk, 32);
    memcpy(id->ak, xfvk.fvk.ak, 32);
    memcpy(id->nk, xfvk.fvk.nk, 32);
    sapling_crh_ivk(id->ak, id->nk, id->ivk);
    return true;
}

/* ZIP-243 Sapling sighash over an empty scriptCode / NOT_AN_INPUT — the exact
 * value contextual_check_transaction signs and the spend_auth/binding sigs
 * cover. Pass txd=NULL so this matches the verifier's own call byte-for-byte. */
static bool we_sighash(struct transaction *tx,
                       const struct consensus_params *cp, int height,
                       struct uint256 *out)
{
    uint32_t branch = consensus_current_epoch_branch_id(height, cp);
    struct sighash_type ht;
    ht.raw = 1; /* SIGHASH_ALL */
    struct script empty;
    empty.size = 0;
    uint256_set_null(out);
    return signature_hash(&empty, tx, NOT_AN_INPUT, ht, 0, branch, NULL, out);
}

/* Drive the REAL shielded verifier and return its accept/reject verdict. */
static bool we_verify(const struct transaction *tx,
                      const struct consensus_params *cp, int nHeight)
{
    struct validation_state st;
    validation_state_init(&st);
    return contextual_check_transaction(tx, &st, cp, nHeight, 100);
}

/* rsk = ask + ar (in Fs); the spend_auth signing key for a re-randomized
 * spend. Returns false only on Fs decode failure (never for valid keys). */
static void we_rsk(const uint8_t ask[32], const uint8_t ar[32], uint8_t rsk[32])
{
    struct fs ask_fs, ar_fs, rsk_fs;
    fs_from_bytes(&ask_fs, ask);
    fs_from_bytes(&ar_fs, ar);
    fs_add(&rsk_fs, &ask_fs, &ar_fs);
    fs_to_bytes(rsk, &rsk_fs);
    memory_cleanse(&ask_fs, sizeof(ask_fs));
    memory_cleanse(&ar_fs, sizeof(ar_fs));
    memory_cleanse(&rsk_fs, sizeof(rsk_fs));
}

/* Recipient-side decrypt: recover (value, rcm, memo) from an OutputDescription
 * using the recipient ivk. The honest receive path. Returns true on AEAD auth
 * success and fills value/rcm/memo (memo is the raw 512-byte field). */
static bool we_decrypt_note(const struct output_description *od,
                            const uint8_t ivk[32],
                            uint64_t *value_out, uint8_t rcm_out[32],
                            uint8_t memo_out[512])
{
    uint8_t dhsecret[32], enckey[32], pt[564];
    if (!sapling_ka_agree(od->ephemeral_key.data, ivk, dhsecret) ||
        !sapling_kdf(enckey, dhsecret, od->ephemeral_key.data) ||
        !sapling_note_decrypt(enckey, od->enc_ciphertext,
                              sizeof(od->enc_ciphertext), pt)) {
        memory_cleanse(dhsecret, sizeof(dhsecret));
        memory_cleanse(enckey, sizeof(enckey));
        return false;
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)pt[12 + i] << (8 * i);
    if (value_out) *value_out = v;
    if (rcm_out)  memcpy(rcm_out, pt + 20, 32);
    if (memo_out) memcpy(memo_out, pt + 52, 512);
    memory_cleanse(dhsecret, sizeof(dhsecret));
    memory_cleanse(enckey, sizeof(enckey));
    memory_cleanse(pt, sizeof(pt));
    return true;
}

/* ─────────────────────────────────────────────────────────────────────
 * PART A — production-prover consensus ACCEPT E2E (t->z, z->z, z->t).
 * ───────────────────────────────────────────────────────────────────── */
/* One note of the PART A chain: its rcm (recovered by decrypting the output),
 * its incremental witness and the tree anchor. have is true only when the
 * simulator tree held the note and returned both the witness and the anchor. */
struct we_a_note {
    uint8_t rcm[32];
    struct incremental_witness w;
    struct uint256 anchor;
    bool have;
};

/* Flip one proof byte of a copy of tz; the REAL verifier must reject it. */
/* Optional observer run after each send's proving context is freed; set only
 * by simnet_shielded_wallet_e2e_run_parts. Returns its failure count. */
static int (*g_after_send)(const char *send) = NULL;
static int we_after_send(const char *send)
{
    return g_after_send ? g_after_send(send) : 0;
}

static int part_a_tz_tamper(struct transaction *tz,
                            const struct consensus_params *cp, int tz_height)
{
    int failures = 0;
    struct transaction bad;
    transaction_init(&bad);
    bool copied = transaction_copy(&bad, tz);
    if (copied && bad.num_shielded_output == 1) {
        bad.v_shielded_output[0].zkproof[0] ^= 0x01;
        transaction_compute_hash(&bad);
    }
    WE_CHECK("t->z: tampered output proof REJECTED",
             copied && !we_verify(&bad, cp, tz_height));
    transaction_free(&bad);
    return failures;
}

/* t->z stage: shield the coinbase, check the verifier, decrypt, mint note0. */
static int part_a_t_to_z(struct simnet *s, struct we_id *id,
                         const struct consensus_params *cp,
                         const struct uint256 *cb_txid, int64_t shielded_value,
                         int tz_height, struct we_a_note *n0)
{
    int failures = 0;
    uint8_t memo[512];
    memset(memo, 0xF6, sizeof(memo));
    const char *msg = "zclassic23 W1-d: production t->z shield";
    memcpy(memo, msg, strlen(msg));

    void *pctx = zclassic_sapling_proving_ctx_init();
    WE_CHECK("t->z: acquire native C23 proving ctx", pctx != NULL);

    struct transaction tz;
    transaction_init(&tz);
    tz.overwintered     = true;
    tz.version          = SAPLING_TX_VERSION;
    tz.version_group_id = SAPLING_VERSION_GROUP_ID;
    tz.lock_time        = 0;
    tz.expiry_height    = 0;
    WE_CHECK("t->z: alloc transparent input", transaction_alloc(&tz, 1, 0));
    tz.vin[0].prevout.hash = *cb_txid;
    tz.vin[0].prevout.n    = 0;
    tz.vin[0].sequence     = 0xFFFFFFFF;
    { uint8_t ss[2] = {0x00, 0x00}; script_set(&tz.vin[0].script_sig, ss, sizeof(ss)); }
    tz.value_balance = -shielded_value;   /* value INTO the shielded pool */

    tz.v_shielded_output = zcl_calloc(1, sizeof(struct output_description),
                                      "we_tz_out");
    WE_CHECK("t->z: alloc shielded output", tz.v_shielded_output != NULL);
    tz.num_shielded_output = 1;

    bool built = pctx && tz.v_shielded_output &&
        sapling_build_output_with_ctx(
            pctx, id->ovk, id->d, id->pk_d, (uint64_t)shielded_value, memo,
            tz.v_shielded_output[0].cv.data,
            tz.v_shielded_output[0].cm.data,
            tz.v_shielded_output[0].ephemeral_key.data,
            tz.v_shielded_output[0].enc_ciphertext,
            tz.v_shielded_output[0].out_ciphertext,
            tz.v_shielded_output[0].zkproof);
    WE_CHECK("t->z: build output (production prover)", built);

    struct uint256 sighash;
    WE_CHECK("t->z: sighash", built && we_sighash(&tz, cp, tz_height, &sighash));
    WE_CHECK("t->z: binding sig (production ctx)",
             built && zclassic_sapling_binding_sig(
                 pctx, tz.value_balance, sighash.data, tz.binding_sig));
    transaction_compute_hash(&tz);

    /* THE assertion: the REAL consensus verifier ACCEPTS a production
     * bundle (not probe agreement). */
    WE_CHECK("t->z: consensus verifier ACCEPTS (contextual_check_transaction)",
             built && we_verify(&tz, cp, tz_height));

    /* Negative control: one flipped proof byte must be REJECTED. */
    if (built)
        failures += part_a_tz_tamper(&tz, cp, tz_height);

    /* Honest receive: decrypt back to (value, rcm, memo). */
    uint64_t dv = 0; uint8_t dmemo[512];
    bool dec = built && we_decrypt_note(&tz.v_shielded_output[0], id->ivk,
                                        &dv, n0->rcm, dmemo);
    WE_CHECK("t->z: note decrypts to recipient (AEAD authenticates)", dec);
    WE_CHECK("t->z: decrypted value matches", dec && dv == (uint64_t)shielded_value);
    WE_CHECK("t->z: memo round-trips (z_getmemo source)",
             dec && memcmp(dmemo, memo, 512) == 0);

    /* Mint: append note0 to the tree, advance tip. */
    /* simnet_mint_txs() re-inits tz, so keep the output array pointer. */
    struct output_description *tz_out_arr = tz.v_shielded_output;
    WE_CHECK("t->z: mint (tree append + connect_block)",
             built && simnet_mint_txs(s, &tz, 1));
    free(tz_out_arr);
    tz.v_shielded_output = NULL;
    tz.num_shielded_output = 0;
    WE_CHECK("t->z: tree has 1 note", simnet_sapling_tree_size(s) == 1);

    n0->have = simnet_sapling_tree_size(s) == 1 &&
               simnet_sapling_witness_last(s, &n0->w) &&
               simnet_sapling_tree_root(s, &n0->anchor);
    WE_CHECK("t->z: witness note0 + read anchor", n0->have);

    zclassic_sapling_proving_ctx_free(pctx);
    return failures;
}

/* Sign the spend_auth of one re-randomized spend; name labels its WE_CHECK. */
static int part_a_spend_auth(const char *name, struct we_id *id,
                             const uint8_t ar[32],
                             const struct uint256 *sighash,
                             struct spend_description *sp)
{
    int failures = 0;
    uint8_t rsk[32];
    we_rsk(id->ask, ar, rsk);
    WE_CHECK(name,
             redjubjub_sign(rsk, sighash->data, 32, sp->spend_auth_sig, 5));
    memory_cleanse(rsk, sizeof(rsk));
    return failures;
}

/* z->z build: the spend (note0, position 0) and the change output. */
static int part_a_zz_spend_output(void *pctx, struct we_id *id,
                                  struct we_a_note *n0, struct transaction *zz,
                                  int64_t shielded_value,
                                  uint8_t zz_spend_nf[32], uint8_t ar[32],
                                  bool *spend_out, bool *out_out)
{
    int failures = 0;
    uint8_t path[1 + 32 * 33]; size_t path_len = 0;
    bool pathok = n0->have &&
                  incremental_witness_merkle_path(&n0->w, path, &path_len);
    WE_CHECK("z->z: extract Merkle path (note0, position 0)", pathok);

    bool spend_built = pctx && zz->v_shielded_spend && pathok &&
        sapling_build_spend_with_ctx(
            pctx, id->ask, id->nsk, id->d, id->pk_d, n0->rcm,
            (uint64_t)shielded_value, /*position*/0, n0->anchor.data,
            path, path_len,
            zz->v_shielded_spend[0].cv.data,
            zz->v_shielded_spend[0].nullifier.data,
            zz->v_shielded_spend[0].rk.data,
            zz->v_shielded_spend[0].zkproof, ar);
    WE_CHECK("z->z: build spend (production spend prover)", spend_built);
    if (spend_built) {
        zz->num_shielded_spend = 1;
        memcpy(zz->v_shielded_spend[0].anchor.data, n0->anchor.data, 32);
        memcpy(zz_spend_nf, zz->v_shielded_spend[0].nullifier.data, 32);
    }

    bool out_built = pctx && zz->v_shielded_output &&
        sapling_build_output_with_ctx(
            pctx, id->ovk, id->d, id->pk_d, (uint64_t)shielded_value, NULL,
            zz->v_shielded_output[0].cv.data,
            zz->v_shielded_output[0].cm.data,
            zz->v_shielded_output[0].ephemeral_key.data,
            zz->v_shielded_output[0].enc_ciphertext,
            zz->v_shielded_output[0].out_ciphertext,
            zz->v_shielded_output[0].zkproof);
    WE_CHECK("z->z: build output (production prover)", out_built);
    if (out_built) zz->num_shielded_output = 1;

    *spend_out = spend_built;
    *out_out = out_built;
    return failures;
}

/* z->z sighash, signatures and the consensus verifier, then the change note. */
static int part_a_zz_sign_verify(void *pctx, struct we_id *id,
                                 const struct consensus_params *cp,
                                 struct transaction *zz, int zz_height,
                                 int64_t shielded_value, const uint8_t ar[32],
                                 bool ready, bool out_built,
                                 struct we_a_note *n1)
{
    int failures = 0;
    struct uint256 sighash;
    WE_CHECK("z->z: sighash", ready && we_sighash(zz, cp, zz_height, &sighash));

    if (ready)
        failures += part_a_spend_auth("z->z: spend_auth_sig", id, ar, &sighash,
                                      &zz->v_shielded_spend[0]);
    WE_CHECK("z->z: binding sig (production ctx)",
             ready && zclassic_sapling_binding_sig(
                 pctx, zz->value_balance, sighash.data, zz->binding_sig));
    transaction_compute_hash(zz);

    WE_CHECK("z->z: consensus verifier ACCEPTS",
             ready && we_verify(zz, cp, zz_height));

    /* Recover note1 rcm for the later z->t spend. */
    uint64_t dv1 = 0;
    bool dec1 = out_built && we_decrypt_note(&zz->v_shielded_output[0], id->ivk,
                                             &dv1, n1->rcm, NULL);
    WE_CHECK("z->z: change note decrypts",
             dec1 && dv1 == (uint64_t)shielded_value);
    return failures;
}

/* z->z durable nullifier path: record it, then reject a double-spend replay. */
static int part_a_zz_nullifier(struct transaction *zz, int zz_height,
                               bool ready, const uint8_t zz_spend_nf[32])
{
    int failures = 0;
    /* Durable nullifier path: record + double-spend replay reject. */
    sqlite3 *db = NULL;
    int rc = sqlite3_open(":memory:", &db);
    WE_CHECK("z->z: open :memory: nullifier db", rc == SQLITE_OK && db);
    WE_CHECK("z->z: nullifier_kv schema", db && nullifier_kv_ensure_schema(db));

    struct block blk; memset(&blk, 0, sizeof(blk));
    blk.num_vtx = 1; blk.vtx = zz;
    struct delta_summary sum1; memset(&sum1, 0, sizeof(sum1)); sum1.ok = true;
    WE_CHECK("z->z: utxo_apply records nullifier (real path)",
             ready && db &&
             utxo_apply_check_and_insert_nullifiers(db, &blk, zz_height, &sum1) &&
             sum1.ok);
    bool found = false;
    WE_CHECK("z->z: nullifier present in durable set",
             db && nullifier_kv_get(db, zz_spend_nf, NULLIFIER_POOL_SAPLING,
                                    &found, NULL) && found);
    struct delta_summary sum2; memset(&sum2, 0, sizeof(sum2)); sum2.ok = true;
    bool applied = db &&
        utxo_apply_check_and_insert_nullifiers(db, &blk, zz_height + 1, &sum2);
    WE_CHECK("z->z: replay of spent nullifier REJECTED (double-spend)",
             applied && !sum2.ok);
    if (db) sqlite3_close(db);
    return failures;
}

/* z->z stage: build, verify, record the nullifier, mint note1. */
static int part_a_z_to_z(struct simnet *s, struct we_id *id,
                         const struct consensus_params *cp,
                         int64_t shielded_value, int zz_height,
                         struct we_a_note *n0, struct we_a_note *n1,
                         uint8_t zz_spend_nf[32])
{
    int failures = 0;
    void *pctx = zclassic_sapling_proving_ctx_init();
    WE_CHECK("z->z: acquire proving ctx", pctx != NULL);

    struct transaction zz;
    transaction_init(&zz);
    zz.overwintered     = true;
    zz.version          = SAPLING_TX_VERSION;
    zz.version_group_id = SAPLING_VERSION_GROUP_ID;
    zz.lock_time        = 0;
    zz.expiry_height    = 0;
    zz.value_balance    = 0;   /* all value stays shielded */

    zz.v_shielded_spend  = zcl_calloc(1, sizeof(struct spend_description), "we_zz_sp");
    zz.v_shielded_output = zcl_calloc(1, sizeof(struct output_description), "we_zz_out");
    WE_CHECK("z->z: alloc spend + output",
             zz.v_shielded_spend && zz.v_shielded_output);

    uint8_t ar[32];
    bool spend_built = false, out_built = false;
    failures += part_a_zz_spend_output(pctx, id, n0, &zz, shielded_value,
                                       zz_spend_nf, ar, &spend_built, &out_built);
    bool ready = spend_built && out_built;
    failures += part_a_zz_sign_verify(pctx, id, cp, &zz, zz_height,
                                      shielded_value, ar, ready, out_built, n1);
    failures += part_a_zz_nullifier(&zz, zz_height, ready, zz_spend_nf);

    /* simnet_mint_txs() re-inits zz, so keep the array pointers. */
    struct spend_description *zz_spend_arr = zz.v_shielded_spend;
    struct output_description *zz_out_arr = zz.v_shielded_output;
    WE_CHECK("z->z: mint (tree append + connect_block)",
             ready && simnet_mint_txs(s, &zz, 1));
    free(zz_spend_arr);  zz.v_shielded_spend  = NULL; zz.num_shielded_spend  = 0;
    free(zz_out_arr); zz.v_shielded_output = NULL; zz.num_shielded_output = 0;
    WE_CHECK("z->z: tree has 2 notes", simnet_sapling_tree_size(s) == 2);

    n1->have = simnet_sapling_tree_size(s) == 2 &&
               simnet_sapling_witness_last(s, &n1->w) &&
               simnet_sapling_tree_root(s, &n1->anchor);
    WE_CHECK("z->z: witness note1 + read anchor", n1->have);

    zclassic_sapling_proving_ctx_free(pctx);
    return failures;
}

/* z->t mint: connect the block and check the transparent output value. */
static int part_a_zt_mint_check(struct simnet *s, struct transaction *zt,
                                int64_t shielded_value, bool zt_verified)
{
    int failures = 0;
    struct uint256 zt_txid = zt->hash;
    bool zt_mined = zt_verified && simnet_mint_txs(s, zt, 1);
    WE_CHECK("z->t: mint (transparent UTXO + connect_block)", zt_mined);
    int64_t transparent_value = 0;
    WE_CHECK("z->t: mined transparent output has exact value",
             zt_mined &&
             simnet_coin_value(s, &zt_txid, 0, &transparent_value) &&
             transparent_value == shielded_value);
    WE_CHECK("z->t: no shielded output means tree stays at 2 notes",
             zt_mined && simnet_sapling_tree_size(s) == 2);
    return failures;
}

/* z->t stage: spend note1 (position 1) into a transparent output. */
static int part_a_z_to_t(struct simnet *s, struct we_id *id,
                         const struct consensus_params *cp,
                         int64_t shielded_value, int zt_height,
                         struct we_a_note *n1,
                         const uint8_t zz_spend_nf[32])
{
    int failures = 0;
    void *pctx = zclassic_sapling_proving_ctx_init();
    WE_CHECK("z->t: acquire proving ctx", pctx != NULL);

    struct transaction zt;
    transaction_init(&zt);
    zt.overwintered     = true;
    zt.version          = SAPLING_TX_VERSION;
    zt.version_group_id = SAPLING_VERSION_GROUP_ID;
    zt.lock_time        = 0;
    zt.expiry_height    = 0;
    zt.value_balance    = shielded_value;   /* value OUT of the shielded pool */
    WE_CHECK("z->t: alloc transparent output", transaction_alloc(&zt, 0, 1));
    if (zt.vout) {
        zt.vout[0].value = shielded_value;
        uint8_t spk[3] = {0x76, 0xa9, 0x14};
        script_set(&zt.vout[0].script_pub_key, spk, sizeof(spk));
    }

    zt.v_shielded_spend = zcl_calloc(1, sizeof(struct spend_description), "we_zt_sp");
    WE_CHECK("z->t: alloc spend", zt.v_shielded_spend != NULL);

    uint8_t path[1 + 32 * 33]; size_t path_len = 0;
    bool pathok = n1->have &&
                  incremental_witness_merkle_path(&n1->w, path, &path_len);
    WE_CHECK("z->t: extract Merkle path (note1, position 1)", pathok);

    uint8_t ar[32];
    bool spend_built = pctx && zt.v_shielded_spend && pathok &&
        sapling_build_spend_with_ctx(
            pctx, id->ask, id->nsk, id->d, id->pk_d, n1->rcm,
            (uint64_t)shielded_value, /*position*/1, n1->anchor.data,
            path, path_len,
            zt.v_shielded_spend[0].cv.data,
            zt.v_shielded_spend[0].nullifier.data,
            zt.v_shielded_spend[0].rk.data,
            zt.v_shielded_spend[0].zkproof, ar);
    WE_CHECK("z->t: build spend (production spend prover)", spend_built);
    if (spend_built) {
        zt.num_shielded_spend = 1;
        memcpy(zt.v_shielded_spend[0].anchor.data, n1->anchor.data, 32);
    }

    /* Note-selection sanity: z->t spends a DIFFERENT note than z->z. */
    WE_CHECK("z->t: nullifier distinct from z->z (note-selection)",
             spend_built &&
             memcmp(zt.v_shielded_spend[0].nullifier.data, zz_spend_nf, 32) != 0);

    struct uint256 sighash;
    WE_CHECK("z->t: sighash",
             spend_built && we_sighash(&zt, cp, zt_height, &sighash));
    if (spend_built)
        failures += part_a_spend_auth("z->t: spend_auth_sig", id, ar, &sighash,
                                      &zt.v_shielded_spend[0]);
    WE_CHECK("z->t: binding sig (production ctx, value_balance=+V)",
             spend_built && zclassic_sapling_binding_sig(
                 pctx, zt.value_balance, sighash.data, zt.binding_sig));
    transaction_compute_hash(&zt);

    bool zt_verified = spend_built && we_verify(&zt, cp, zt_height);
    WE_CHECK("z->t: consensus verifier ACCEPTS", zt_verified);

    /* simnet_mint_txs() re-inits zt, so keep the spend array pointer. */
    struct spend_description *zt_spend_arr = zt.v_shielded_spend;
    failures += part_a_zt_mint_check(s, &zt, shielded_value, zt_verified);

    free(zt_spend_arr); zt.v_shielded_spend = NULL; zt.num_shielded_spend = 0;
    transaction_free(&zt);
    zclassic_sapling_proving_ctx_free(pctx);
    return failures;
}

static int part_a_consensus_accept(void)
{
    int failures = 0;

    const int64_t FUND_VALUE     = 100000000;   /* 1 ZCL coinbase to shield  */
    const int64_t FEE            = 10000;
    const int64_t SHIELDED_VALUE = FUND_VALUE - FEE;
    const int     SAPLING_H       = 100;

    uint8_t seed32[32];
    memset(seed32, 0x1d, sizeof(seed32));
    seed32[0] = 0x77;   /* W1-d tag */
    struct we_id id;
    WE_CHECK("derive Sapling spending key + address", we_derive_id(&id, seed32));

    /* Simulator: Sapling active at 100, live in-sim note tree; the verifier
     * is driven explicitly (mints advance via connect_block). */
    struct simnet s;
    WE_CHECK("simnet_init", simnet_init(&s));
    simnet_activate_sapling_at(&s, SAPLING_H);
    WE_CHECK("enable in-sim Sapling tree", simnet_enable_sapling_tree(&s));
    simnet_enable_contextual_check(&s, false);
    const struct consensus_params *cp = &s.params.consensus;

    /* Fund + mature one coinbase. */
    struct script fund_script;
    script_init(&fund_script);
    { uint8_t pk[3] = {0x76, 0xa9, 0x14}; script_set(&fund_script, pk, sizeof(pk)); }
    struct uint256 cb_txid;
    WE_CHECK("mint funding coinbase (h=100)",
             simnet_mint_coinbase_to(&s, &fund_script, FUND_VALUE, &cb_txid));
    WE_CHECK("mature coinbase",
             simnet_mint_to_height(&s, SAPLING_H + COINBASE_MATURITY));
    WE_CHECK("tree empty before t->z", simnet_sapling_tree_size(&s) == 0);

    const int mature_h  = SAPLING_H + COINBASE_MATURITY;
    const int tz_height = mature_h + 1;
    const int zz_height = tz_height + 1;
    const int zt_height = zz_height + 1;

    /* ── (1) t->z ─────────────────────────────────────────────────────── */
    struct we_a_note note0; memset(&note0, 0, sizeof(note0));
    failures += part_a_t_to_z(&s, &id, cp, &cb_txid, SHIELDED_VALUE,
                              tz_height, &note0);
    failures += we_after_send("t->z");

    /* ── (2) z->z ─────────────────────────────────────────────────────── */
    uint8_t zz_spend_nf[32]; memset(zz_spend_nf, 0, 32);
    struct we_a_note note1; memset(&note1, 0, sizeof(note1));
    failures += part_a_z_to_z(&s, &id, cp, SHIELDED_VALUE, zz_height,
                              &note0, &note1, zz_spend_nf);
    failures += we_after_send("z->z");

    /* ── (3) z->t ─────────────────────────────────────────────────────── */
    failures += part_a_z_to_t(&s, &id, cp, SHIELDED_VALUE, zt_height,
                              &note1, zz_spend_nf);
    failures += we_after_send("z->t");

    simnet_free(&s);
    return failures;
}

/* ─────────────────────────────────────────────────────────────────────
 * PART B — wallet RPC read surface over persisted shielded notes.
 *
 * Drives the SHIPPED shielded RPC handlers (z_getnewaddress, z_getbalance,
 * z_gettotalbalance, z_listunspent, z_getmemo) against a note persisted into
 * node.db, then marks it spent and asserts the balance / unspent view drops
 * to zero. This exercises the exact read path the RPCs sit on (SQLite is the
 * authoritative shielded-note store) plus the wallet keystore ivk lookup.
 * Independent of Part A (its own datadir + wallet).
 * ───────────────────────────────────────────────────────────────────── */

/* Execute one RPC with a caller-built params array; copy the string result
 * out (empty on non-string). Returns rpc_table_execute's ok. */
static bool we_rpc_str(struct rpc_table *tbl, const char *method,
                       struct json_value *params_arr,
                       char *out, size_t out_size)
{
    struct json_value result;
    json_init(&result);
    bool ok = rpc_table_execute(tbl, method, params_arr, &result);
    if (out && out_size) {
        const char *s = (result.type == JSON_STR) ? json_get_str(&result) : NULL;
        snprintf(out, out_size, "%s", s ? s : "");
    }
    json_free(&result);
    return ok;
}

static void part_b_str_param(struct json_value *arr, const char *s)
{
    json_set_array(arr);
    struct json_value a; json_init(&a); json_set_str(&a, s);
    json_push_back(arr, &a); json_free(&a);
}

static bool part_b_unready_balance(struct rpc_table *tbl, const char *zaddr)
{
    struct json_value params;
    json_init(&params);
    part_b_str_param(&params, zaddr);
    char message[128] = {0};
    bool ok = we_rpc_str(tbl, "z_getbalance", &params, message, sizeof(message));
    json_free(&params);
    return !ok && strcmp(message, "Wallet balance unavailable during cutover") == 0;
}

/* Drive the published frontier independently of the wallet's scan height. */
static bool part_b_note_depth(struct rpc_table *tbl, int minconf, size_t count, int depth)
{
    struct json_value p, r;
    json_init(&p);
    json_init(&r);
    json_set_array(&p);
    struct json_value filter;
    json_init(&filter);
    json_set_int(&filter, minconf);
    json_push_back(&p, &filter);
    json_free(&filter);
    bool ok = rpc_table_execute(tbl, "z_listunspent", &p, &r) &&
              r.type == JSON_ARR && json_size(&r) == count;
    if (ok && count) {
        const struct json_value *v = json_get(json_at(&r, 0), "confirmations");
        ok = v && v->type == JSON_INT && v->val.i == depth;
    }
    json_free(&p);
    json_free(&r);
    return ok;
}

/* Part B receive views: z_getbalance, z_gettotalbalance and z_listunspent. */
static int part_b_receive_views(struct rpc_table *tbl, const char *zaddr)
{
    int failures = 0;
    /* z_getbalance(zaddr) reflects the shielded receive (minconf-aware). */
    {
        struct json_value p; json_init(&p); part_b_str_param(&p, zaddr);
        char bal[32] = {0};
        bool ok = we_rpc_str(tbl, "z_getbalance", &p, bal, sizeof(bal));
        json_free(&p);
        WE_CHECK("Part B: z_getbalance == 2.50000000",
                 ok && strcmp(bal, "2.50000000") == 0);
    }

    /* z_gettotalbalance private field reflects it. */
    {
        struct json_value p, r; json_init(&p); json_init(&r); json_set_array(&p);
        bool ok = rpc_table_execute(tbl, "z_gettotalbalance", &p, &r);
        const struct json_value *priv = ok ? json_get(&r, "private") : NULL;
        const char *ps = priv ? json_get_str(priv) : NULL;
        WE_CHECK("Part B: z_gettotalbalance private == 2.50000000",
                 ok && ps && strcmp(ps, "2.50000000") == 0);
        json_free(&p); json_free(&r);
    }

    /* z_listunspent lists exactly the one note with the right amount + memo. */
    {
        struct json_value p, r; json_init(&p); json_init(&r); json_set_array(&p);
        bool ok = rpc_table_execute(tbl, "z_listunspent", &p, &r);
        bool one = ok && r.type == JSON_ARR && json_size(&r) == 1;
        const struct json_value *e0 = one ? json_at(&r, 0) : NULL;
        const struct json_value *amt = e0 ? json_get(e0, "amount") : NULL;
        const char *as = amt ? json_get_str(amt) : NULL;
        WE_CHECK("Part B: z_listunspent has 1 note @ 2.50000000",
                 one && as && strcmp(as, "2.50000000") == 0);
        json_free(&p); json_free(&r);
    }
    return failures;
}

/* Part B memo check: z_getmemo returns the persisted note's memo text. */
static int part_b_memo_check(struct rpc_table *tbl, bool note_saved)
{
    int failures = 0;
    /* z_getmemo round-trips the memo text for the note. */
    {
        char txid_hex[65];   /* note txid is 32 bytes of 0xB7 (palindromic) */
        for (int i = 0; i < 32; i++) { txid_hex[i * 2] = 'b'; txid_hex[i * 2 + 1] = '7'; }
        txid_hex[64] = '\0';
        struct json_value p; json_init(&p); part_b_str_param(&p, txid_hex);
        struct json_value r; json_init(&r);
        bool ok = rpc_table_execute(tbl, "z_getmemo", &p, &r);
        const struct json_value *memo = ok ? json_get(&r, "memo") : NULL;
        const char *ms2 = memo ? json_get_str(memo) : NULL;
        WE_CHECK("Part B: z_getmemo returns the note memo text",
                 note_saved && ok && ms2 &&
                 strncmp(ms2, "W1-d persisted note", 19) == 0);
        json_free(&p); json_free(&r);
    }
    return failures;
}

/* Part B spend checks: after the mark-spent, balance and unspent drop to zero. */
static int part_b_spend_checks(struct node_db *ndb, struct rpc_table *tbl,
                               const char *zaddr, uint8_t nnf[32])
{
    int failures = 0;
    uint8_t spent_by[32]; memset(spent_by, 0xC4, 32);
    enum db_mark_spent_result msr =
        db_sapling_note_mark_spent(ndb, nnf, spent_by);
    WE_CHECK("Part B: db_sapling_note_mark_spent OK", msr == DB_MARK_SPENT_OK);

    struct json_value p; json_init(&p); part_b_str_param(&p, zaddr);
    char bal[32] = {0};
    bool ok = we_rpc_str(tbl, "z_getbalance", &p, bal, sizeof(bal));
    json_free(&p);
    WE_CHECK("Part B: z_getbalance == 0 after spend",
             ok && strcmp(bal, "0.00000000") == 0);

    struct json_value p2, r2; json_init(&p2); json_init(&r2); json_set_array(&p2);
    bool ok2 = rpc_table_execute(tbl, "z_listunspent", &p2, &r2);
    WE_CHECK("Part B: z_listunspent empty after spend",
             ok2 && r2.type == JSON_ARR && json_size(&r2) == 0);
    json_free(&p2); json_free(&r2);
    return failures;
}

/* z_sendmany refuses a spend unless the tip is self-derived. Seed a store the
 * guard accepts: one coin, applied height 51, provable tip 50. Returns the
 * temporary directory (to clean up) or "" on failure. */
static bool part_b_seed_spend_guard(char *dir, size_t cap, bool *opened_here)
{
    *opened_here = false;
    sqlite3 *db = progress_store_db();
    if (!db) {
        if (!test_mkdtemp(dir, cap, "we_progress") || !progress_store_open(dir))
            return false;
        *opened_here = true;
        db = progress_store_db();
    }
    struct uint256 t; memset(&t, 0x51, sizeof(t));
    unsigned char sc[4] = {0xE0, 0xE0, 0xE0, 0xE0};
    char *err = NULL;
    bool ok = db && coins_kv_ensure_schema(db) &&
              coins_kv_add(db, t.data, 0, 1234, 50, true, sc, sizeof(sc)) &&
              sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, &err) == SQLITE_OK &&
              coins_kv_set_applied_height_in_tx(db, 51) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, &err) == SQLITE_OK;
    if (err) sqlite3_free(err);
    reducer_frontier_provable_tip_set(50);
    return ok;
}

/* A t->z send from a UTXO whose key is not in the wallet fails at signing,
 * after the proving context exists. The failure must release it. */
static int part_b_keyless_tz(struct node_db *ndb, struct rpc_table *tbl,
                             const char *zaddr, int tip_height)
{
    int failures = 0;
    uint8_t script[25] = {0x76, 0xa9, 0x14};
    memset(script + 3, 0x42, 20);
    script[23] = 0x88;
    script[24] = 0xac;

    struct db_wallet_utxo u; memset(&u, 0, sizeof(u));
    memset(u.txid, 0xC4, 32);
    u.vout = 0;
    u.value = 100000000;
    memset(u.address_hash, 0x42, 20);
    u.script = script;
    u.script_len = sizeof(script);
    char pdir[512] = {0};
    bool opened_here = false;
    WE_CHECK("Part B: keyless t->z spend guard seeded",
             part_b_seed_spend_guard(pdir, sizeof(pdir), &opened_here));
    u.height = tip_height - 10;
    WE_CHECK("Part B: keyless t->z fixture UTXO saved",
             db_wallet_utxo_save(ndb, &u));

    struct tx_destination from; memset(&from, 0, sizeof(from));
    from.type = DEST_KEY_ID;
    memset(from.id.key.id.data, 0x42, 20);
    char from_addr[128] = {0};
    WE_CHECK("Part B: keyless t->z from address encodes",
             wallet_encode_destination(&from, from_addr, sizeof(from_addr)));

    struct json_value p; json_init(&p); json_set_array(&p);
    struct json_value a; json_init(&a); json_set_str(&a, from_addr);
    json_push_back(&p, &a); json_free(&a);
    struct json_value recips; json_init(&recips); json_set_array(&recips);
    struct json_value r; json_init(&r); json_set_object(&r);
    json_push_kv_str(&r, "address", zaddr);
    json_push_kv_real(&r, "amount", 0.5);
    json_push_back(&recips, &r); json_free(&r);
    json_push_back(&p, &recips); json_free(&recips);

    char msg[256] = {0};
    bool ok = we_rpc_str(tbl, "z_sendmany", &p, msg, sizeof(msg));
    json_free(&p);
    printf("  Part B: keyless t->z result: ok=%d msg=%s\n", (int)ok, msg);
    WE_CHECK("Part B: keyless t->z is refused for the missing key",
             !ok || strstr(msg, "Private key not available") != NULL);
    WE_CHECK("Part B: keyless t->z names the missing key",
             strstr(msg, "Private key not available") != NULL);
    failures += we_after_send("keyless t->z");
    reducer_frontier_provable_tip_reset();
    if (opened_here) {
        progress_store_close();
        test_cleanup_tmpdir(pdir);
    }
    return failures;
}

static int part_b_wallet_rpc(void)
{
    int failures = 0;
    const int64_t NOTE_VALUE = 250000000; /* 2.50000000 ZCL */
    const int     TIP_H      = 500000;

    char tmpdir[256];
    snprintf(tmpdir, sizeof(tmpdir), "./test-tmp/we_%d", (int)getpid());
    mkdir("./test-tmp", 0755);
    if (mkdir(tmpdir, 0700) != 0 && errno != EEXIST) {
        printf("  Part B: FAIL (tmpdir)\n");
        return 1;
    }
    char dbpath[320];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", tmpdir);

    struct node_db ndb;            memset(&ndb, 0, sizeof(ndb));
    struct wallet_sqlite wsql;     memset(&wsql, 0, sizeof(wsql));
    struct main_state ms;          memset(&ms, 0, sizeof(ms));
    struct tx_mempool mempool;     memset(&mempool, 0, sizeof(mempool));
    struct coins_view null_view;   memset(&null_view, 0, sizeof(null_view));
    struct coins_view_cache ctip;  memset(&ctip, 0, sizeof(ctip));
    struct block_index tip;        memset(&tip, 0, sizeof(tip));
    struct rpc_table tbl;          memset(&tbl, 0, sizeof(tbl));
    struct wallet *wallet = zcl_calloc(1, sizeof(*wallet), "we_wallet");
    bool wsql_open = false;
    struct wallet_rpc_context saved_wallet_context = g_wallet_ctx;

    if (!wallet) { printf("  Part B: FAIL (wallet alloc)\n"); return 1; }
    wallet_init(wallet);
    if (!sapling_keystore_generate_seed(&wallet->sapling_keys)) {
        wallet_free(wallet); free(wallet);
        printf("  Part B: FAIL (sapling seed)\n"); return 1;
    }
    main_state_init(&ms);
    tx_mempool_init(&mempool, 0);
    coins_view_cache_init(&ctip, &null_view);
    rpc_table_init(&tbl);
    block_index_init(&tip);
    tip.nHeight = TIP_H;
    tip.nTime = (uint32_t)platform_time_wall_time_t();
    active_chain_move_window_tip(&ms.chain_active, &tip);
    wallet->best_block = &tip;
    wallet->best_block_height = tip.nHeight;

    if (!node_db_open(&ndb, dbpath)) {
        wallet_free(wallet); free(wallet);
        printf("  Part B: FAIL (node_db_open)\n"); return 1;
    }
    struct zcl_result wr = wallet_sqlite_open_r(&wsql, ndb.db);
    if (!wr.ok) {
        node_db_close(&ndb); wallet_free(wallet); free(wallet);
        printf("  Part B: FAIL (wallet_sqlite_open_r)\n"); return 1;
    }
    wsql_open = true;

    register_wallet_rpc_commands(&tbl);
    set_rpc_warmup_finished();
    rpc_wallet_set_state(wallet, &ms, tmpdir, &wsql, &mempool, NULL);
    rpc_wallet_set_node_db(&ndb);
    rpc_wallet_set_coins_tip(&ctip);

    /* z_getnewaddress → a wallet-owned Sapling address (persisted). */
    char zaddr[128] = {0};
    {
        struct json_value p; json_init(&p); json_set_array(&p);
        bool ok = we_rpc_str(&tbl, "z_getnewaddress", &p, zaddr, sizeof(zaddr));
        json_free(&p);
        WE_CHECK("Part B: z_getnewaddress returns zs1 address",
                 ok && strncmp(zaddr, "zs1", 3) == 0);
    }

    /* Resolve the address's ivk from the keystore and persist a received note. */
    uint8_t nd[11], npkd[32], nnf[32], ncm[32], nrcm[32];
    memset(nnf, 0x33, 32); memset(ncm, 0x22, 32); memset(nrcm, 0x11, 32);
    bool note_saved = false;
    if (sapling_decode_payment_address(zaddr, nd, npkd)) {
        const struct sapling_key_entry *ske =
            sapling_keystore_find_by_address(&wallet->sapling_keys, nd, npkd);
        WE_CHECK("Part B: keystore resolves ivk for new address", ske != NULL);
        if (ske) {
            struct db_sapling_note n; memset(&n, 0, sizeof(n));
            memset(n.txid, 0xB7, 32);
            n.output_index = 0;
            n.value = NOTE_VALUE;
            memcpy(n.rcm, nrcm, 32);
            const char *m = "W1-d persisted note: hello shielded";
            memset(n.memo, 0xF6, sizeof(n.memo));
            memcpy(n.memo, m, strlen(m));
            n.memo_len = 512;
            memcpy(n.ivk, ske->ivk, 32);
            memcpy(n.diversifier, nd, 11);
            memcpy(n.pk_d, npkd, 32);
            memcpy(n.cm, ncm, 32);
            memcpy(n.nullifier, nnf, 32);
            n.block_height = TIP_H - 5;   /* 6 confirmations */
            n.is_spent = false;
            snprintf(n.address, sizeof(n.address), "%s", zaddr);
            snprintf(n.source, sizeof(n.source), "%s", DB_SAPLING_NOTE_SOURCE_LOCAL);
            note_saved = db_sapling_note_save(&ndb, &n);
            WE_CHECK("Part B: persist received note (db_sapling_note_save)",
                     note_saved);
        }
    } else {
        WE_CHECK("Part B: decode new z-address", false);
    }

    WE_CHECK("Part B: unknown readiness refuses balance", part_b_unready_balance(&tbl, zaddr));
    WE_CHECK("Part B: initialize pending readiness", wallet_readiness_initialize(wallet, WALLET_READINESS_PENDING, false, 0));
    WE_CHECK("Part B: pending readiness refuses balance", part_b_unready_balance(&tbl, zaddr));
    WE_CHECK("Part B: synthetic wallet scan is ready", wallet_readiness_complete(wallet, false, 0));
    reducer_frontier_provable_tip_set(TIP_H - 6);
    WE_CHECK("Part B: note ahead of verified tip is pending", part_b_note_depth(&tbl, 0, 1, 0));
    WE_CHECK("Part B: pending note excluded at minconf one", part_b_note_depth(&tbl, 1, 0, 0));
    reducer_frontier_provable_tip_set(TIP_H - 5);
    WE_CHECK("Part B: verified funding block gives one confirmation", part_b_note_depth(&tbl, 1, 1, 1));
    reducer_frontier_provable_tip_reset();
    failures += part_b_receive_views(&tbl, zaddr);
    failures += part_b_memo_check(&tbl, note_saved);
    failures += part_b_keyless_tz(&ndb, &tbl, zaddr, TIP_H);

    /* Mark the note spent (note-selection view): balance + unspent drop to 0. */
    if (note_saved)
        failures += part_b_spend_checks(&ndb, &tbl, zaddr, nnf);

    g_wallet_ctx = saved_wallet_context;
    coins_view_cache_free(&ctip);
    tx_mempool_free(&mempool);
    if (wsql_open) wallet_sqlite_close(&wsql);
    node_db_close(&ndb);
    main_state_free(&ms);
    wallet_free(wallet);
    free(wallet);
    test_cleanup_tmpdir(tmpdir);
    return failures;
}

/* Parts A (consensus ACCEPT over simnet) and B (wallet RPC) against whichever
 * proving parameters the caller armed. after_send, when set, runs after each
 * Part A send has freed its proving context. Returns the failure count. */
int simnet_shielded_wallet_e2e_run_parts(int (*after_send)(const char *send));
int simnet_shielded_wallet_e2e_run_parts(int (*after_send)(const char *send))
{
    g_after_send = after_send;
    /* Pin proof-deferral to -1 (verify everything) for the whole test and
     * restore on exit, so a leaked deferral height from an earlier serial
     * test cannot silently skip proofs. */
    int saved_defer = atomic_load(&g_deferred_proof_validation_below_height);
    atomic_store(&g_deferred_proof_validation_below_height, -1);

    int failures = 0;
    failures += part_a_consensus_accept();
    failures += part_b_wallet_rpc();

    atomic_store(&g_deferred_proof_validation_below_height, saved_defer);

    g_after_send = NULL;
    return failures;
}

int test_simnet_shielded_wallet_e2e(void);
int test_simnet_shielded_wallet_e2e(void)
{
    printf("\n=== W1-d: full shielded wallet E2E (production prover) ===\n");

    const char *home = getenv("HOME");
    char params_dir[512];
    snprintf(params_dir, sizeof(params_dir), "%s/.zcash-params",
             (home && *home) ? home : ".");

    char output_path[640];
    snprintf(output_path, sizeof(output_path),
             "%s/sapling-output.params", params_dir);
    FILE *probe = fopen(output_path, "rb");
    if (!probe) {
        printf("  UNOBSERVED (~/.zcash-params absent; production prover leg "
               "did not run)\n");
        return 0;
    }
    fclose(probe);

    if (!sapling_init_params(params_dir) || !zclassic_sapling_prover_is_ready()) {
        /* The params-free contract has no meaningful leg in this group, but
         * an explicitly selected run still reached the fixture and observed
         * the host capability boundary.  UNOBSERVED keeps that environmental
         * absence visible without misclassifying it as a test that never ran. */
        printf("  UNOBSERVED (production prover not ready; status=%s)\n",
               zclassic_sapling_prover_status());
        return 0;
    }
    printf("  production prover READY (backend=%s) — running ACCEPT E2E\n",
           zclassic_sapling_prover_backend());

    int failures = simnet_shielded_wallet_e2e_run_parts(NULL);

    printf("W1-d shielded wallet E2E: %s (%d failures)\n",
           failures == 0 ? "OK" : "FAIL", failures);
    return failures;
}
