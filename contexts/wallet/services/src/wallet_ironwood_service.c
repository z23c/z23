/* purpose: Native Ironwood shielded wallet custody, scanning, witnesses and balances. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "services/wallet_ironwood_service.h"
#include "services/ironwood_address.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_note_frontier.h"
#include "services/ironwood_nullifier.h"
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_resident_params.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "crypto/blake2b.h"
#include "crypto/random_secret.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_wire.h"
#include "storage/disk_block_io.h"
#include "validation/chainstate.h"
#include "wallet/sapling_keys.h"
#include "wallet/wallet.h"
#include "wallet/wallet_keystore.h"
#include "wallet/wallet_lock.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "util/log_macros.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

enum { IW_WIRE_ACTION_LEN = 820u };

static const char *active_ironwood_hrp(void)
{
    const struct chain_params *cp = chain_params_get();
    if (!cp || cp->ironwoodAddressHRP[0] == '\0') return NULL;
    return cp->ironwoodAddressHRP;
}

bool wallet_ironwood_chain_active(void)
{
    return active_ironwood_hrp() != NULL;
}

static bool derive_seed_sk(const uint8_t seed[32], uint8_t sk_out[32])
{
    static const uint8_t person[17] = "Z23_Ironwood_SK0";
    struct blake2b_ctx ctx;
    bool ok = blake2b_init_salt_personal(&ctx, 32, NULL, 0, NULL, person) == 0 &&
              blake2b_update(&ctx, seed, 32) == 0 &&
              blake2b_final(&ctx, sk_out, 32) == 0;
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static struct zcl_result load_or_create_wallet_seed(struct wallet *w, uint8_t seed_out[32])
{
    if (!w) return ZCL_ERR(-1, "wallet_ironwood: wallet is null");
    zcl_mutex_lock(&w->sapling_keys.cs);
    bool have = w->sapling_keys.has_seed;
    bool locked = w->sapling_keys.locked;
    if (have) memcpy(seed_out, w->sapling_keys.seed, 32);
    zcl_mutex_unlock(&w->sapling_keys.cs);
    if (have) return ZCL_OK;
    if (locked)
        return ZCL_ERR(-1, "Error: wallet is locked - run walletunlock before creating Ironwood keys");
    if (!zcl_random_secret_bytes(seed_out, 32, "wallet_ironwood"))
        return ZCL_ERR(-1, "wallet_ironwood: failed to generate wallet seed");
    if (!sapling_keystore_set_seed(&w->sapling_keys, seed_out)) {
        memory_cleanse(seed_out, 32);
        return ZCL_ERR(-1, "wallet_ironwood: failed to set wallet seed");
    }
    return ZCL_OK;
}

static struct zcl_result wrap_spending_key(const uint8_t sk[32], struct db_ironwood_key *row)
{
    const char *pass = wallet_lock_effective_passphrase();
    bool need_enc = pass != NULL || wallet_lock_encrypted_at_rest();
    if (!need_enc) {
        memcpy(row->sk, sk, 32);
        row->sk_len = 32;
        return ZCL_OK;
    }
    if (!pass)
        return ZCL_ERR(-1, "wallet_ironwood: refusing plaintext key save for encrypted wallet");
    size_t out_len = 0;
    if (!wks_encrypt(sk, 32, pass, wks_default_iterations(),
                     row->sk, sizeof row->sk, &out_len) || out_len == 0)
        return ZCL_ERR(-1, "wallet_ironwood: failed to encrypt spending key");
    row->sk_len = out_len;
    return ZCL_OK;
}

static bool load_primary_key(struct node_db *ndb, struct db_ironwood_key *out)
{
    struct db_ironwood_key *keys = NULL;
    int n = db_ironwood_key_list_all(ndb, &keys);
    if (n <= 0 || !keys) {
        free(keys);
        return false;
    }
    *out = keys[0];
    memory_cleanse(out->sk, sizeof out->sk);
    out->sk_len = 0;
    memory_cleanse(keys, (size_t)n * sizeof *keys);
    free(keys);
    return true;
}

static struct zcl_result build_account_row(const struct ironwood_keyset *ks,
                                           const char *hrp,
                                           struct db_ironwood_key *row)
{
    memset(row, 0, sizeof *row);
    memcpy(row->ivk, ks->ivk, 32);
    memcpy(row->ak, ks->fvk.ak, 32);
    memcpy(row->nk, ks->fvk.nk, 32);
    memcpy(row->rivk, ks->fvk.rivk, 32);
    memcpy(row->dk, ks->dk, 32);
    memcpy(row->ovk, ks->ovk, 32);
    row->child_index = 0;
    row->next_diversifier = 0;
    struct ironwood_payment_address pa;
    struct zcl_result r = ironwood_address_derive(ks->dk, ks->ivk, 0, &pa);
    if (!r.ok) return r;
    r = ironwood_address_encode(hrp, &pa, row->address, sizeof row->address);
    if (!r.ok) return r;
    return wrap_spending_key(ks->sk, row);
}

struct zcl_result wallet_ironwood_ensure_account(struct node_db *ndb,
                                                 struct wallet *w,
                                                 struct db_ironwood_key *out)
{
    if (!ndb || !ndb->open || !out)
        return ZCL_ERR(-1, "wallet_ironwood_ensure_account: database unavailable");
    if (load_primary_key(ndb, out))
        return ZCL_OK;
    const char *hrp = active_ironwood_hrp();
    if (!hrp)
        return ZCL_ERR(-1, "Ironwood addresses are not active on this network");
    struct zcl_result lk = wallet_lock_spend_guard();
    if (!lk.ok)
        return ZCL_ERR(-1, "Error: wallet is locked - run walletunlock before creating Ironwood addresses");

    uint8_t seed[32] = {0}, sk[32] = {0};
    struct ironwood_keyset ks;
    memset(&ks, 0, sizeof ks);
    struct zcl_result r = load_or_create_wallet_seed(w, seed);
    if (r.ok && !derive_seed_sk(seed, sk))
        r = ZCL_ERR(-1, "wallet_ironwood: key derivation failed");
    if (r.ok) r = ironwood_keyset_derive(sk, &ks);
    struct db_ironwood_key row;
    memset(&row, 0, sizeof row);
    if (r.ok) r = build_account_row(&ks, hrp, &row);
    if (r.ok && !db_ironwood_key_save(ndb, &row))
        r = ZCL_ERR(-1, "wallet_ironwood: failed to persist account key");
    memory_cleanse(seed, sizeof seed);
    memory_cleanse(sk, sizeof sk);
    ironwood_keyset_wipe(&ks);
    if (r.ok) {
        *out = row;
        memory_cleanse(out->sk, sizeof out->sk);
        out->sk_len = 0;
    }
    memory_cleanse(&row, sizeof row);
    return r;
}

static struct zcl_result derive_and_encode_next(struct node_db *ndb,
                                                const struct db_ironwood_key *acct,
                                                const char *hrp,
                                                char *addr_out, size_t addr_cap)
{
    uint64_t div_idx = 0;
    if (!db_ironwood_key_reserve_diversifier(ndb, acct->ivk, &div_idx))
        return ZCL_ERR(-1, "Error: failed to reserve Ironwood diversifier index");
    struct ironwood_payment_address pa;
    struct zcl_result r = ironwood_address_derive(acct->dk, acct->ivk, div_idx, &pa);
    if (!r.ok) return r;
    return ironwood_address_encode(hrp, &pa, addr_out, addr_cap);
}

struct zcl_result wallet_ironwood_new_address(struct node_db *ndb,
                                              struct wallet *w,
                                              char *addr_out, size_t addr_cap)
{
    if (!addr_out || addr_cap < IRONWOOD_ADDRESS_MAX_STR)
        return ZCL_ERR(-1, "wallet_ironwood_new_address: output buffer too small");
    addr_out[0] = '\0';
    const char *hrp = active_ironwood_hrp();
    if (!hrp)
        return ZCL_ERR(-1, "Ironwood addresses are not active on this network");
    struct zcl_result lk = wallet_lock_spend_guard();
    if (!lk.ok)
        return ZCL_ERR(-1, "Error: wallet is locked - run walletunlock before creating addresses");
    struct db_ironwood_key acct;
    memset(&acct, 0, sizeof acct);
    struct zcl_result r = wallet_ironwood_ensure_account(ndb, w, &acct);
    if (r.ok) r = derive_and_encode_next(ndb, &acct, hrp, addr_out, addr_cap);
    memory_cleanse(&acct, sizeof acct);
    return r;
}

struct zcl_result wallet_ironwood_receive_address(struct node_db *ndb,
                                                  struct wallet *w,
                                                  char *addr_out, size_t addr_cap)
{
    if (!addr_out || addr_cap < IRONWOOD_ADDRESS_MAX_STR)
        return ZCL_ERR(-1, "wallet_ironwood_receive_address: output buffer too small");
    addr_out[0] = '\0';
    const char *hrp = active_ironwood_hrp();
    if (!hrp)
        return ZCL_ERR(-1, "Ironwood addresses are not active on this network");
    if (!ndb || !ndb->open)
        return ZCL_ERR(-1, "Error: wallet durability backend unavailable; address not issued");
    struct db_ironwood_key acct;
    memset(&acct, 0, sizeof acct);
    struct zcl_result r = ZCL_OK;
    if (!load_primary_key(ndb, &acct))
        r = wallet_ironwood_ensure_account(ndb, w, &acct);
    if (r.ok) r = derive_and_encode_next(ndb, &acct, hrp, addr_out, addr_cap);
    memory_cleanse(&acct, sizeof acct);
    return r;
}

static size_t count_issued_addrs(const struct db_ironwood_key *keys, int nkeys)
{
    size_t total = 0;
    for (int i = 0; i < nkeys; i++) {
        uint64_t issued = keys[i].next_diversifier > 0 ? (uint64_t)keys[i].next_diversifier : 1u;
        if (issued > 4096u) issued = 4096u;
        total += (size_t)issued;
    }
    return total;
}

static void append_key_addresses(const struct db_ironwood_key *k, const char *hrp,
                                 char (*list)[DB_IRONWOOD_ADDR_MAX], size_t cap, size_t *written)
{
    uint64_t issued = k->next_diversifier > 0 ? (uint64_t)k->next_diversifier : 1u;
    if (issued > 4096u) issued = 4096u;
    for (uint64_t d = 0; d < issued && *written < cap; d++) {
        struct ironwood_payment_address pa;
        if (ironwood_address_derive(k->dk, k->ivk, d, &pa).ok &&
            ironwood_address_encode(hrp, &pa, list[*written], DB_IRONWOOD_ADDR_MAX).ok)
            (*written)++;
    }
}

struct zcl_result wallet_ironwood_list_addresses(struct node_db *ndb,
                                                 char (**addrs_out)[DB_IRONWOOD_ADDR_MAX],
                                                 size_t *count_out)
{
    if (!addrs_out || !count_out)
        return ZCL_ERR(-1, "wallet_ironwood_list_addresses: null output");
    *addrs_out = NULL;
    *count_out = 0;
    const char *hrp = active_ironwood_hrp();
    if (!hrp || !ndb || !ndb->open) return ZCL_OK;
    struct db_ironwood_key *keys = NULL;
    int nkeys = db_ironwood_key_list_all(ndb, &keys);
    if (nkeys <= 0 || !keys) { free(keys); return ZCL_OK; }
    size_t cap = count_issued_addrs(keys, nkeys);
    char (*list)[DB_IRONWOOD_ADDR_MAX] = zcl_calloc(cap ? cap : 1, sizeof *list, "iw_addrs");
    if (!list) {
        memory_cleanse(keys, (size_t)nkeys * sizeof *keys);
        free(keys);
        return ZCL_ERR(-1, "wallet_ironwood_list_addresses: out of memory");
    }
    size_t written = 0;
    for (int i = 0; i < nkeys; i++) append_key_addresses(&keys[i], hrp, list, cap, &written);
    memory_cleanse(keys, (size_t)nkeys * sizeof *keys);
    free(keys);
    *addrs_out = list;
    *count_out = written;
    return ZCL_OK;
}

struct scan_key_ivks {
    uint8_t ext_ivk[32];
    uint8_t int_ivk[32];
    uint8_t nk[32];
    bool has_int;
};

static struct scan_key_ivks *load_scan_keys(struct node_db *ndb, int *count_out)
{
    *count_out = 0;
    struct db_ironwood_key *rows = NULL;
    int n = db_ironwood_key_list_all(ndb, &rows);
    if (n <= 0 || !rows) { free(rows); return NULL; }
    struct scan_key_ivks *out = zcl_calloc((size_t)n, sizeof *out, "iw_scan_keys");
    if (!out) {
        memory_cleanse(rows, (size_t)n * sizeof *rows);
        free(rows);
        return NULL;
    }
    for (int i = 0; i < n; i++) {
        memcpy(out[i].ext_ivk, rows[i].ivk, 32);
        memcpy(out[i].nk, rows[i].nk, 32);
        struct ironwood_fvk fvk;
        memcpy(fvk.ak, rows[i].ak, 32);
        memcpy(fvk.nk, rows[i].nk, 32);
        memcpy(fvk.rivk, rows[i].rivk, 32);
        uint8_t tmp_dk[32], tmp_ovk[32];
        out[i].has_int = ironwood_fvk_derive_internal(&fvk, out[i].int_ivk, tmp_dk, tmp_ovk).ok;
        memory_cleanse(&fvk, sizeof fvk);
        memory_cleanse(tmp_dk, sizeof tmp_dk);
        memory_cleanse(tmp_ovk, sizeof tmp_ovk);
    }
    memory_cleanse(rows, (size_t)n * sizeof *rows);
    free(rows);
    *count_out = n;
    return out;
}

static bool try_decrypt_with_key(const struct ironwood_public_recipient_output *wire_out,
                                 const uint8_t rho[32],
                                 const struct scan_key_ivks *k,
                                 struct ironwood_public_recipient_note *rec,
                                 uint8_t matched_ivk[32])
{
    if (ironwood_public_recipient_recover(wire_out, k->ext_ivk, rho, rec).ok) {
        memcpy(matched_ivk, k->ext_ivk, 32);
        return true;
    }
    if (k->has_int && ironwood_public_recipient_recover(wire_out, k->int_ivk, rho, rec).ok) {
        memcpy(matched_ivk, k->int_ivk, 32);
        return true;
    }
    return false;
}

static bool advance_existing_witnesses(struct node_db *ndb, const uint8_t cmx[32],
                                       uint64_t expected_count, int block_height)
{
    struct db_ironwood_note *notes = NULL;
    int n = db_ironwood_note_list_unspent_alloc(ndb, &notes);
    if (n <= 0 || !notes) { free(notes); return true; }
    bool ok = true;
    for (int i = 0; i < n; i++) {
        if (notes[i].witness_len == 0) continue;
        struct ironwood_note_witness w;
        if (!ironwood_witness_deserialize(notes[i].witness_data, notes[i].witness_len, &w).ok)
            continue;
        /* Only advance witnesses that sit at the exact pre-action tree position. */
        if (w.frontier.count != expected_count) continue;
        if (!ironwood_witness_append(&w, cmx).ok) { ok = false; continue; }
        uint8_t buf[DB_IRONWOOD_WITNESS_MAX];
        size_t wlen = 0;
        if (!ironwood_witness_serialize(&w, buf, sizeof buf, &wlen).ok ||
            !db_ironwood_note_update_witness(ndb, notes[i].txid, notes[i].action_index,
                                            buf, wlen, block_height))
            ok = false;
    }
    free(notes);
    return ok;
}

static bool populate_note_row(const uint8_t txid[32], int action_idx, int block_height,
                              const uint8_t rho[32], const uint8_t cmx[32],
                              const uint8_t nk[32], const uint8_t ivk[32],
                              const struct ironwood_public_recipient_note *rec,
                              const struct ironwood_note_frontier *frontier_before,
                              struct db_ironwood_note *row)
{
    memset(row, 0, sizeof *row);
    if (rec->value > (uint64_t)INT64_MAX) return false;
    uint8_t gd[32], pk_d[32];
    if (!ironwood_derive_pkd(ivk, rec->diversifier, gd, pk_d).ok) return false;

    struct ironwood_note_commitment_public nc_in, nc_full;
    memset(&nc_in, 0, sizeof nc_in);
    memset(&nc_full, 0, sizeof nc_full);
    memcpy(nc_in.gd, gd, 32);
    memcpy(nc_in.pkd, pk_d, 32);
    memcpy(nc_in.rho, rho, 32);
    nc_in.value = rec->value;
    bool derived = ironwood_note_derive_public(&nc_in, rec->rseed, &nc_full).ok;
    uint8_t cmx_check[32] = {0};
    bool ok = derived &&
              ironwood_note_commitment_compute_public(&nc_full, cmx_check).ok &&
              memcmp(cmx_check, cmx, 32) == 0 &&
              ironwood_derive_nullifier(nk, &nc_full, row->nullifier).ok;
    memory_cleanse(&nc_in, sizeof nc_in);
    memory_cleanse(&nc_full, sizeof nc_full);
    if (!ok) return false;

    memcpy(row->txid, txid, 32);
    row->action_index = action_idx;
    row->value = (int64_t)rec->value;
    memcpy(row->rho, rho, 32);
    memcpy(row->rseed, rec->rseed, 32);
    memcpy(row->memo, rec->memo, DB_IRONWOOD_MEMO_LEN);
    row->memo_len = DB_IRONWOOD_MEMO_LEN;
    memcpy(row->ivk, ivk, 32);
    memcpy(row->diversifier, rec->diversifier, 11);
    memcpy(row->pk_d, pk_d, 32);
    memcpy(row->cmx, cmx, 32);
    row->block_height = block_height;

    const char *hrp = active_ironwood_hrp();
    if (hrp) {
        struct ironwood_payment_address pa;
        memcpy(pa.d, rec->diversifier, 11);
        memcpy(pa.pk_d, pk_d, 32);
        (void)ironwood_address_encode(hrp, &pa, row->address, sizeof row->address);
    }
    if (frontier_before) {
        struct ironwood_note_witness w;
        if (ironwood_witness_init(&w, frontier_before, cmx).ok) {
            size_t wlen = 0;
            if (ironwood_witness_serialize(&w, row->witness_data, sizeof row->witness_data, &wlen).ok) {
                row->witness_len = wlen;
                row->witness_height = block_height;
            }
        }
    }
    return true;
}

static bool scan_one_action(struct node_db *ndb, const uint8_t txid[32],
                            int action_idx, int block_height,
                            const uint8_t *act, const struct scan_key_ivks *keys, int nkeys,
                            struct ironwood_note_frontier *frontier_opt,
                            size_t *found_out)
{
    const uint8_t *rho = act + 32;
    const uint8_t *cmx = act + 96;
    (void)db_ironwood_note_mark_spent(ndb, rho, txid);
    if (frontier_opt)
        (void)advance_existing_witnesses(ndb, cmx, frontier_opt->count, block_height);

    struct ironwood_public_recipient_output wire_out;
    memcpy(wire_out.cmx, cmx, 32);
    memcpy(wire_out.epk, act + 128, 32);
    memcpy(wire_out.enc_ciphertext, act + 160, 580);

    for (int k = 0; k < nkeys; k++) {
        struct ironwood_public_recipient_note rec;
        uint8_t matched_ivk[32] = {0};
        memset(&rec, 0, sizeof rec);
        if (!try_decrypt_with_key(&wire_out, rho, &keys[k], &rec, matched_ivk)) continue;
        struct db_ironwood_note row;
        memset(&row, 0, sizeof row);
        if (populate_note_row(txid, action_idx, block_height, rho, cmx,
                              keys[k].nk, matched_ivk, &rec, frontier_opt, &row)) {
            if (db_ironwood_note_save(ndb, &row) && found_out) (*found_out)++;
        }
        memory_cleanse(&rec, sizeof rec);
        memory_cleanse(matched_ivk, sizeof matched_ivk);
        memory_cleanse(&row, sizeof row);
        break;
    }

    if (frontier_opt) {
        size_t psize = 0;
        const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
        if (!params || psize == 0) LOG_FAIL("wallet_ironwood", "missing merkle params");
        uint8_t one[1][32], anchor[32];
        memcpy(one[0], cmx, 32);
        struct zcl_result fr = ironwood_note_frontier_extend(frontier_opt, one, 1, params, psize, anchor);
        if (!fr.ok) LOG_FAIL("wallet_ironwood", "frontier extend failed: %s", fr.message);
    }
    return true;
}

static struct zcl_result parse_ironwood_bundle(const struct transaction *tx,
                                               struct v6_wire_view *view)
{
    memset(view, 0, sizeof *view);
    if (tx->version != IRONWOOD_TX_VERSION || !tx->v6_wire.data || tx->v6_wire.size == 0)
        return ZCL_OK;
    if (v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, view) != V6_WIRE_OK)
        return ZCL_ERR(-1, "wallet_ironwood_scan_tx: malformed v6 wire");
    if (view->ironwood.count > 0 && (!view->ironwood.actions.data ||
        view->ironwood.actions.size < view->ironwood.count * IW_WIRE_ACTION_LEN))
        return ZCL_ERR(-1, "wallet_ironwood_scan_tx: truncated Ironwood actions");
    return ZCL_OK;
}

struct zcl_result wallet_ironwood_scan_tx(struct node_db *ndb,
                                          const struct transaction *tx,
                                          int block_height,
                                          struct ironwood_note_frontier *frontier_opt,
                                          size_t *found_out)
{
    if (found_out) *found_out = 0;
    if (!ndb || !ndb->open || !tx)
        return ZCL_ERR(-1, "wallet_ironwood_scan_tx: invalid arguments");
    struct v6_wire_view view;
    struct zcl_result pr = parse_ironwood_bundle(tx, &view);
    if (!pr.ok || view.ironwood.count == 0) return pr;
    int nkeys = 0;
    struct scan_key_ivks *keys = load_scan_keys(ndb, &nkeys);
    bool ok = true;
    for (uint64_t i = 0; i < view.ironwood.count; i++) {
        const uint8_t *act = view.ironwood.actions.data + (size_t)i * IW_WIRE_ACTION_LEN;
        if (!scan_one_action(ndb, tx->hash.data, (int)i, block_height, act,
                             keys, nkeys, frontier_opt, found_out)) {
            ok = false;
            break;
        }
    }
    if (keys) { memory_cleanse(keys, (size_t)nkeys * sizeof *keys); free(keys); }
    return ok ? ZCL_OK : ZCL_ERR(-1, "wallet_ironwood_scan_tx: frontier update failed");
}

struct zcl_result wallet_ironwood_scan_block(struct node_db *ndb,
                                             const struct block *blk,
                                             int block_height,
                                             struct ironwood_note_frontier *frontier_opt,
                                             size_t *found_out)
{
    if (found_out) *found_out = 0;
    if (!ndb || !ndb->open || !blk)
        return ZCL_ERR(-1, "wallet_ironwood_scan_block: invalid arguments");
    size_t total = 0;
    for (size_t i = 0; i < blk->num_vtx; i++) {
        size_t tx_found = 0;
        struct zcl_result r = wallet_ironwood_scan_tx(ndb, &blk->vtx[i], block_height,
                                                      frontier_opt, &tx_found);
        if (!r.ok) return r;
        total += tx_found;
    }
    if (found_out) *found_out = total;
    return ZCL_OK;
}

void wallet_ironwood_load_tip_frontier(struct node_db *ndb,
                                       struct ironwood_note_frontier *out)
{
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!ndb || !ndb->open) return;
    struct db_ironwood_note *notes = NULL;
    int n = db_ironwood_note_list_unspent_alloc(ndb, &notes);
    if (n <= 0 || !notes) { free(notes); return; }
    uint64_t best_count = 0;
    for (int i = 0; i < n; i++) {
        struct ironwood_note_witness w;
        if (notes[i].witness_len > 0 &&
            ironwood_witness_deserialize(notes[i].witness_data, notes[i].witness_len, &w).ok &&
            w.frontier.count >= best_count) {
            best_count = w.frontier.count;
            *out = w.frontier;
        }
    }
    free(notes);
}

static struct zcl_result scan_height_from_disk(struct node_db *ndb,
                                               const struct active_chain *chain,
                                               const char *datadir, int h,
                                               struct ironwood_note_frontier *frontier,
                                               size_t *found_out)
{
    *found_out = 0;
    const struct block_index *bi = active_chain_at(chain, h);
    if (!bi || !(bi->nStatus & BLOCK_HAVE_DATA))
        return h == 0 ? ZCL_OK : ZCL_ERR(-1, "wallet_ironwood_scan_chain_range: missing block data in prefix");
    struct block blk;
    block_init(&blk);
    if (!read_block_from_disk_index(&blk, bi, datadir)) {
        block_free(&blk);
        return ZCL_ERR(-1, "wallet_ironwood_scan_chain_range: block read failed");
    }
    struct zcl_result r = wallet_ironwood_scan_block(ndb, &blk, h, frontier, found_out);
    block_free(&blk);
    return r;
}

struct zcl_result wallet_ironwood_scan_chain_range(struct node_db *ndb,
                                                   const struct active_chain *chain,
                                                   const char *datadir,
                                                   int start_height,
                                                   int stop_height,
                                                   size_t *found_out)
{
    if (found_out) *found_out = 0;
    if (!ndb || !ndb->open || !chain || !datadir || start_height < 0 || stop_height < start_height)
        return ZCL_ERR(-1, "wallet_ironwood_scan_chain_range: invalid arguments");
    struct ironwood_note_frontier frontier;
    memset(&frontier, 0, sizeof frontier);
    size_t total = 0;
    for (int h = 0; h <= stop_height; h++) {
        size_t found = 0;
        struct zcl_result r = scan_height_from_disk(ndb, chain, datadir, h, &frontier, &found);
        if (!r.ok) return r;
        if (h >= start_height) total += found;
    }
    if (found_out) *found_out = total;
    return ZCL_OK;
}

static bool note_spent_on_chain(wallet_ironwood_nf_spent_fn fn, const uint8_t nf[32])
{
    bool spent = false;
    return fn && fn(nf, &spent) && spent;
}

struct zcl_result wallet_ironwood_balances(struct node_db *ndb,
                                           int tip_height,
                                           int minconf,
                                           wallet_ironwood_nf_spent_fn nf_spent_fn,
                                           struct wallet_ironwood_balance *out)
{
    if (!out) return ZCL_ERR(-1, "wallet_ironwood_balances: null output");
    memset(out, 0, sizeof *out);
    if (!ndb || !ndb->open) return ZCL_ERR(-1, "wallet_ironwood_balances: database closed");

    struct db_ironwood_note *notes = NULL;
    int n = db_ironwood_note_list_unspent_alloc(ndb, &notes);
    if (n < 0) return ZCL_ERR(-1, "wallet_ironwood_balances: query failed");
    for (int i = 0; i < n; i++) {
        if (note_spent_on_chain(nf_spent_fn, notes[i].nullifier)) {
            out->reconciling_count++;
            continue;
        }
        int confs = (notes[i].block_height >= 0 && tip_height >= notes[i].block_height)
            ? (tip_height - notes[i].block_height + 1) : 0;
        if (confs >= minconf) {
            if (notes[i].value > INT64_MAX - out->spendable_zat) {
                free(notes);
                return ZCL_ERR(-1, "wallet_ironwood_balances: balance overflow");
            }
            out->spendable_zat += notes[i].value;
            out->unspent_count++;
        } else {
            if (notes[i].value > INT64_MAX - out->pending_zat) {
                free(notes);
                return ZCL_ERR(-1, "wallet_ironwood_balances: pending overflow");
            }
            out->pending_zat += notes[i].value;
            out->pending_count++;
        }
    }
    free(notes);
    return ZCL_OK;
}

struct zcl_result wallet_ironwood_address_balance(struct node_db *ndb,
                                                  const char *address,
                                                  int tip_height,
                                                  int minconf,
                                                  wallet_ironwood_nf_spent_fn nf_spent_fn,
                                                  int64_t *balance_out)
{
    if (!balance_out) return ZCL_ERR(-1, "wallet_ironwood_address_balance: null output");
    *balance_out = 0;
    if (!ndb || !ndb->open || !address || !address[0])
        return ZCL_ERR(-1, "wallet_ironwood_address_balance: invalid arguments");

    struct db_ironwood_note *notes = NULL;
    int n = db_ironwood_note_list_by_address_alloc(ndb, address, &notes);
    if (n < 0) return ZCL_ERR(-1, "wallet_ironwood_address_balance: query failed");
    int64_t total = 0;
    for (int i = 0; i < n; i++) {
        if (notes[i].spent || note_spent_on_chain(nf_spent_fn, notes[i].nullifier))
            continue;
        int confs = (notes[i].block_height >= 0 && tip_height >= notes[i].block_height)
            ? (tip_height - notes[i].block_height + 1) : 0;
        if (confs < minconf) continue;
        if (notes[i].value > INT64_MAX - total) {
            free(notes);
            return ZCL_ERR(-1, "wallet_ironwood_address_balance: overflow");
        }
        total += notes[i].value;
    }
    free(notes);
    *balance_out = total;
    return ZCL_OK;
}
/* Append to wallet_ironwood_service.c */
static bool iw_row_matches_ivk(const struct db_ironwood_key *k,
                               const uint8_t note_ivk[32],
                               bool *is_internal_out)
{
    if (memcmp(k->ivk, note_ivk, 32) == 0) {
        *is_internal_out = false;
        return true;
    }
    struct ironwood_fvk fvk;
    memcpy(fvk.ak, k->ak, 32);
    memcpy(fvk.nk, k->nk, 32);
    memcpy(fvk.rivk, k->rivk, 32);
    uint8_t int_ivk[32], tmp_dk[32], tmp_ovk[32];
    bool ok = ironwood_fvk_derive_internal(&fvk, int_ivk, tmp_dk, tmp_ovk).ok &&
              memcmp(int_ivk, note_ivk, 32) == 0;
    memory_cleanse(&fvk, sizeof fvk);
    memory_cleanse(int_ivk, sizeof int_ivk);
    memory_cleanse(tmp_dk, sizeof tmp_dk);
    memory_cleanse(tmp_ovk, sizeof tmp_ovk);
    if (ok) *is_internal_out = true;
    return ok;
}

static struct zcl_result iw_unwrap_sk(const struct db_ironwood_key *k, uint8_t sk_out[32])
{
    if (k->sk_len == 32 && memcmp(k->sk, "WKS1", 4) != 0) {
        memcpy(sk_out, k->sk, 32);
        return ZCL_OK;
    }
    const char *pass = wallet_lock_effective_passphrase();
    if (!pass)
        return ZCL_ERR(-1, "wallet_ironwood: wallet is locked; unlock before spending");
    size_t plen = 0;
    uint8_t buf[DB_IRONWOOD_SK_MAX];
    bool ok = wks_decrypt(k->sk, k->sk_len, pass, buf, sizeof buf, &plen) && plen == 32;
    if (ok) memcpy(sk_out, buf, 32);
    memory_cleanse(buf, sizeof buf);
    return ok ? ZCL_OK : ZCL_ERR(-1, "wallet_ironwood: failed to decrypt spending key");
}

struct zcl_result wallet_ironwood_unseal_key(struct node_db *ndb,
                                             const uint8_t note_ivk[32],
                                             uint8_t sk_out[32],
                                             bool *is_internal_out)
{
    if (!ndb || !ndb->open || !note_ivk || !sk_out || !is_internal_out)
        return ZCL_ERR(-1, "wallet_ironwood_unseal_key: invalid arguments");
    struct zcl_result guard = wallet_lock_spend_guard(); if (!guard.ok)
        return ZCL_ERR(-1, "wallet_ironwood: wallet is locked");
    struct db_ironwood_key *keys = NULL;
    int n = db_ironwood_key_list_all(ndb, &keys);
    if (n <= 0 || !keys) {
        free(keys);
        return ZCL_ERR(-1, "wallet_ironwood: no Ironwood spending key in wallet");
    }
    struct zcl_result r = ZCL_ERR(-1, "wallet_ironwood: matching spending key not found");
    for (int i = 0; i < n; i++) {
        bool is_int = false;
        if (!iw_row_matches_ivk(&keys[i], note_ivk, &is_int)) continue;
        r = iw_unwrap_sk(&keys[i], sk_out);
        if (r.ok) *is_internal_out = is_int;
        break;
    }
    memory_cleanse(keys, (size_t)n * sizeof *keys);
    free(keys);
    return r;
}

struct zcl_result wallet_ironwood_internal_change(struct node_db *ndb,
                                                  struct wallet *w,
                                                  uint8_t d_out[11],
                                                  uint8_t pk_d_out[32],
                                                  uint8_t ovk_out[32])
{
    if (!ndb || !ndb->open || !d_out || !pk_d_out || !ovk_out)
        return ZCL_ERR(-1, "wallet_ironwood_internal_change: invalid arguments");
    struct db_ironwood_key acct = {0};
    struct zcl_result r = wallet_ironwood_ensure_account(ndb, w, &acct);
    if (!r.ok) return r;
    struct ironwood_fvk fvk;
    memcpy(fvk.ak, acct.ak, 32);
    memcpy(fvk.nk, acct.nk, 32);
    memcpy(fvk.rivk, acct.rivk, 32);
    uint8_t int_ivk[32], int_dk[32], int_ovk[32];
    r = ironwood_fvk_derive_internal(&fvk, int_ivk, int_dk, int_ovk);
    uint64_t div_idx = 0;
    if (r.ok && !db_ironwood_key_reserve_diversifier(ndb, acct.ivk, &div_idx))
        r = ZCL_ERR(-1, "wallet_ironwood_internal_change: failed to reserve diversifier");
    struct ironwood_payment_address pa = {0};
    if (r.ok) r = ironwood_address_derive(int_dk, int_ivk, div_idx, &pa);
    if (r.ok) {
        memcpy(d_out, pa.d, 11);
        memcpy(pk_d_out, pa.pk_d, 32);
        memcpy(ovk_out, int_ovk, 32);
    }
    memory_cleanse(&acct, sizeof acct);
    memory_cleanse(&fvk, sizeof fvk);
    memory_cleanse(int_ivk, sizeof int_ivk);
    memory_cleanse(int_dk, sizeof int_dk);
    memory_cleanse(int_ovk, sizeof int_ovk);
    return r;
}
