/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * Wallet rescan: walk a height range, fold each block's transactions into
 * the wallet, and account for what was actually READ versus merely visited.
 *
 * Split out of wallet.c because the coverage accounting here is a concern of
 * its own. A rescan's "found N" is only meaningful alongside how much of the
 * range the node could actually open: wallet_scan_block() historically
 * returned a bare 0 both for "this block holds nothing of yours" and for
 * "this node has no body for that block", which let a rescan over a
 * body-less range (the snapshot-bootstrap state) report zero found and look
 * like a definitive answer. Everything below keeps those two apart. */

#include "wallet/wallet.h"
#include "domain/consensus/check_block.h"
#include "util/log_macros.h"
#include "core/utiltime.h"
#include "platform/time_compat.h"
#include "storage/disk_block_io.h"
#include "primitives/transaction_v6_wire.h"
#include "validation/chainstate.h"
#include "models/database.h"
#include "models/wallet_tx.h"
#include "chain/chainparams.h"
#include "sapling/incremental_merkle_tree.h"
#include "sapling/sapling.h"
#include "storage/anchor_kv.h"
#include "storage/progress_store.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Durable Sapling scan store.
 * One scanner session: the node.db handle, the replayed commitment tree
 * with the height it covers, and the fail-closed flag. The store is what
 * turns a rescan's decrypted notes into durable wallet_sapling_notes rows
 * with exact-position nullifiers and witnesses, so z_getbalance (SQLite)
 * agrees with the RAM note array after a rescan and across a restart. */
struct wallet_sapling_store {
    struct node_db *ndb;
    struct incremental_merkle_tree tree;
    int64_t height;        /* height the tree covers, -1 = nothing */
    int block_height;      /* height being scanned (for row writes) */
    int64_t persisted;     /* note rows written this session */
    bool ok;
};

static bool wallet_scan_body_valid(struct block *block);

static size_t wallet_rescan_sapling_key_count(struct wallet *w)
{
    zcl_mutex_lock(&w->sapling_keys.cs);
    size_t count = w->sapling_keys.num_keys;
    zcl_mutex_unlock(&w->sapling_keys.cs);
    return count;
}

/* Header root at `h`, false when the header carries none (pre-Sapling or
 * an unpopulated projection). */
static bool wallet_sapling_header_root(const struct active_chain *chain,
                                       int h, struct uint256 *root)
{
    static const uint8_t zeros[32] = {0};
    const struct block_index *pi =
        (chain && h >= 0 && h <= INT32_MAX) ? active_chain_at(chain, h) : NULL;
    if (!pi || memcmp(pi->hashFinalSaplingRoot.data, zeros, 32) == 0)
        return false;
    *root = pi->hashFinalSaplingRoot;
    return true;
}

/* Sapling activation height of the selected network, or a negative value
 * when Sapling is not active (no commitment can exist anywhere). */
static int wallet_sapling_activation_height(void)
{
    const struct chain_params *cp = chain_params_get();
    return cp ? cp->consensus.vUpgrades[UPGRADE_SAPLING].nActivationHeight
              : NETWORK_UPGRADE_NO_ACTIVATION;
}

/* Append every shielded output commitment of one block to the tree. */
static void wallet_sapling_append_block_cms(
    struct incremental_merkle_tree *tree, const struct block *blk)
{
    for (size_t i = 0; i < blk->num_vtx; i++) {
        const struct transaction *tx = &blk->vtx[i];
        for (size_t j = 0; j < tx->num_shielded_output; j++)
            incremental_tree_append(tree, &tx->v_shielded_output[j].cm);
    }
}

/* Seed the store's tree from the reducer's verified anchor frontier at
 * start_height-1. False when no frontier is available or its root does
 * not match the header root at start_height-1. */
static bool wallet_sapling_store_seed_anchor(
    struct wallet_sapling_store *st, const struct active_chain *chain,
    int start_height)
{
    sqlite3 *rdb = progress_store_open_reader();
    if (!rdb)
        return false; /* store not open (fixture or legacy boot) */
    struct incremental_merkle_tree t;
    int64_t ah = -1;
    enum anchor_kv_lookup_result lr = anchor_kv_tree_at_or_below(
        rdb, ANCHOR_POOL_SAPLING, (int64_t)start_height - 1, &t, NULL, &ah);
    sqlite3_close(rdb);
    if (lr != ANCHOR_KV_FOUND || ah < 0)
        return false;
    struct uint256 root, want;
    incremental_tree_root(&t, &root);
    if (!wallet_sapling_header_root(chain, start_height - 1, &want) ||
        memcmp(root.data, want.data, 32) != 0)
        return false;
    st->tree = t;
    st->height = (int64_t)start_height - 1;
    return true;
}

/* Seed by replaying [activation, start_height) bodies' commitments. False
 * when a body is absent (the tree cannot be established) or the replayed
 * root disagrees with a present header root. */
static bool wallet_sapling_store_seed_replay(
    struct wallet_sapling_store *st, const struct active_chain *chain,
    const char *datadir, int activation, int start_height)
{
    for (int h = activation; h < start_height; h++) {
        const struct block_index *pi = active_chain_at(chain, h);
        if (!pi || !(pi->nStatus & BLOCK_HAVE_DATA))
            return false;
        struct block b;
        block_init(&b);
        if (!read_block_from_disk_index(&b, pi, datadir) ||
            !wallet_scan_body_valid(&b)) {
            block_free(&b);
            return false;
        }
        wallet_sapling_append_block_cms(&st->tree, &b);
        block_free(&b);
    }
    struct uint256 root, want;
    incremental_tree_root(&st->tree, &root);
    if (!wallet_sapling_header_root(chain, start_height - 1, &want))
        return true; /* no header root to verify against */
    return memcmp(root.data, want.data, 32) == 0;
}

/* Establish the tree covering start_height-1: the empty tree before the
 * Sapling activation, a verified anchor frontier, or a body replay. */
static bool wallet_sapling_store_seed(struct wallet_sapling_store *st,
    const struct active_chain *chain, const char *datadir, int start_height)
{
    int activation = wallet_sapling_activation_height();
    if (activation < 0 || start_height <= activation)
        return true; /* empty tree is the tree at start_height-1 */
    if (wallet_sapling_store_seed_anchor(st, chain, start_height))
        return true;
    return wallet_sapling_store_seed_replay(st, chain, datadir, activation,
                                            start_height);
}

struct wallet_sapling_store *wallet_sapling_store_open(
    struct node_db *ndb, const struct active_chain *chain,
    const char *datadir, int start_height)
{
    if (!ndb || !ndb->open || !chain || start_height < 0 || !datadir)
        return NULL;
    struct wallet_sapling_store *st =
        zcl_calloc(1, sizeof(*st), "wallet sapling store");
    if (!st)
        return NULL;
    st->ndb = ndb;
    st->ok = true;
    st->height = (int64_t)start_height - 1;
    sapling_tree_init(&st->tree);
    if (!wallet_sapling_store_seed(st, chain, datadir, start_height)) {
        LOG_WARN("wallet",
                 "rescan store: no Sapling commitment tree could be "
                 "established at height %d; shielded notes will not be "
                 "made durable", start_height);
        free(st);
        return NULL;
    }
    return st;
}

void wallet_sapling_store_close(struct wallet_sapling_store *store)
{
    free(store);
}

bool wallet_sapling_store_ok(const struct wallet_sapling_store *store)
{
    return store && store->ok;
}

int64_t wallet_sapling_store_persisted(const struct wallet_sapling_store *st)
{
    return st ? st->persisted : 0;
}

/* Note writes through the decrypt sink. */

/* The decrypt sink: save one note as a wallet_sapling_notes row through
 * the ActiveRecord model. A row that already exists is left untouched
 * (its witness and spend mark survive a re-scan). False fails the scan. */
static bool wallet_sapling_store_note_save(void *ctx,
    const struct sapling_received_note *note)
{
    struct wallet_sapling_store *st = ctx;
    if (!st || !st->ok || !note)
        return false;
    struct db_sapling_note row;
    memset(&row, 0, sizeof(row));
    memcpy(row.txid, note->txid.data, 32);
    row.output_index = note->output_index;
    row.value = (int64_t)note->value;
    memcpy(row.rcm, note->rcm, 32);
    memcpy(row.memo, note->memo, 512);
    row.memo_len = 512;
    memcpy(row.ivk, note->ivk, 32);
    memcpy(row.diversifier, note->diversifier, 11);
    memcpy(row.pk_d, note->pk_d, 32);
    memcpy(row.cm, note->cm, 32);
    memcpy(row.nullifier, note->nf, 32);
    row.block_height = st->block_height;
    enum sapling_replay_merge_result merged = db_sapling_note_merge_rescan(st->ndb, &row);
    memory_cleanse(&row, sizeof(row));
    if (merged == SAPLING_REPLAY_MERGE_INSERTED)
        st->persisted++;
    return merged == SAPLING_REPLAY_MERGE_INSERTED || merged == SAPLING_REPLAY_MERGE_EXISTING;
}

/* Exact-position nullifier and witness persistence. */

/* Persist one note witness together with its exact-position nullifier
 * (position = the witness tree's size - 1, the note's own leaf index). */
static bool wallet_sapling_store_witness_save(
    struct wallet_sapling_store *st, struct wallet *w,
    const struct db_sapling_note *note,
    const struct incremental_witness *witness,
    const uint8_t *witness_data, size_t witness_len, int height)
{
    size_t size = incremental_tree_size(&witness->tree);
    uint8_t nf[32] = {0};
    if (!size || !zcl_mutex_trylock(&w->sapling_keys.cs))
        return false;
    bool computed = false;
    for (size_t i = 0; i < w->sapling_keys.num_keys; i++) {
        const struct sapling_key_entry *key = &w->sapling_keys.keys[i];
        if (!key->used || memcmp(key->ivk, note->ivk, 32) != 0)
            continue;
        computed = sapling_compute_nf(note->diversifier, note->pk_d,
            (uint64_t)note->value, note->rcm, key->xfvk.fvk.ak,
            key->xfvk.fvk.nk, size - 1, nf);
        break;
    }
    zcl_mutex_unlock(&w->sapling_keys.cs);
    bool saved = computed && db_sapling_note_save_witness_and_nullifier(
        st->ndb, note->txid, note->output_index, witness_data,
        witness_len, height, nf);
    memory_cleanse(nf, sizeof(nf));
    return saved;
}

/* The unspent-note set the tree step works over. */
struct wallet_sapling_scan_notes {
    struct db_sapling_note *notes;
    int count;
    bool *has_witness;
    struct incremental_witness *witnesses;
    int *witness_idx;
    int with_witness;
};

static void wallet_sapling_scan_notes_release(
    struct wallet_sapling_scan_notes *sn)
{
    if (sn->notes) {
        for (int i = 0; i < sn->count; i++)
            db_sapling_note_free(&sn->notes[i]);
        memory_cleanse(sn->notes, (size_t)sn->count * sizeof(*sn->notes));
        free(sn->notes);
    }
    free(sn->has_witness);
    free(sn->witnesses);
    free(sn->witness_idx);
    memset(sn, 0, sizeof(*sn));
}

/* Load every unspent note row and mark which already hold a witness. */
static bool wallet_sapling_scan_notes_load(struct wallet_sapling_store *st,
    struct wallet_sapling_scan_notes *sn)
{
    memset(sn, 0, sizeof(*sn));
    sn->count = db_sapling_note_list_unspent_alloc(st->ndb, &sn->notes);
    if (sn->count < 0)
        return false;
    if (sn->count == 0)
        return true;
    sn->has_witness = zcl_calloc((size_t)sn->count, sizeof(bool),
                                 "rescan note witness flags");
    if (!sn->has_witness) {
        wallet_sapling_scan_notes_release(sn);
        return false;
    }
    return true;
}

static bool wallet_sapling_scan_witness_decode(
    const struct incremental_merkle_tree *tree, struct incremental_witness *witness,
    const uint8_t *blob, size_t len)
{
    struct byte_stream in;
    stream_init_from_data(&in, blob, len);
    bool ok = incremental_witness_deserialize(witness, &in, tree->depth,
        tree->combine, tree->uncommitted);
    stream_free(&in);
    if (!ok) return false;
    struct uint256 want, got;
    incremental_tree_root(tree, &want);
    incremental_witness_root(witness, &got);
    return memcmp(want.data, got.data, 32) == 0;
}

/* Deserialize the witnesses that are current at height-1; a witness saved
 * at another height is left as it is (it is already correct for the
 * height it covers, exactly as the engine's advance step treats it). */
static bool wallet_sapling_scan_witnesses_deserialize(
    struct wallet_sapling_store *st, struct wallet_sapling_scan_notes *sn,
    int height)
{
    if (sn->count == 0)
        return true;
    sn->witnesses = zcl_calloc((size_t)sn->count, sizeof(*sn->witnesses),
                               "rescan note witnesses");
    sn->witness_idx = zcl_calloc((size_t)sn->count, sizeof(*sn->witness_idx),
                                 "rescan note witness indices");
    if (!sn->witnesses || !sn->witness_idx)
        return false;
    for (int i = 0; i < sn->count; i++) {
        if (strcmp(sn->notes[i].source, DB_SAPLING_NOTE_SOURCE_VIEW) == 0) {
            sn->has_witness[i] = true;
            continue;
        }
        uint8_t *blob = NULL;
        size_t len = 0;
        int wh = 0;
        int loaded = db_sapling_note_load_witness_checked(st->ndb,
            sn->notes[i].txid, sn->notes[i].output_index, &blob, &len, &wh);
        sn->has_witness[i] = loaded > 0;
        bool current = loaded > 0 && wh == height - 1;
        bool ok = !current || wallet_sapling_scan_witness_decode(
            &st->tree, &sn->witnesses[sn->with_witness], blob, len);
        free(blob);
        if (loaded < 0 || !ok)
            return false;
        if (current)
            sn->witness_idx[sn->with_witness++] = i;
    }
    return true;
}

/* Create a note's initial witness at the moment its own commitment is
 * appended (the witness then covers exactly the tree up to and including
 * the note), persist it with the exact-position nullifier, and add it to
 * the advancement array so later commitments in this block extend it. */
static bool wallet_sapling_scan_note_witness_create(
    struct wallet_sapling_store *st, struct wallet *w,
    struct wallet_sapling_scan_notes *sn, int idx)
{
    struct incremental_witness iw;
    incremental_witness_init(&iw, &st->tree);
    struct byte_stream out;
    stream_init(&out, 2048);
    bool ok = incremental_witness_serialize(&iw, &out) &&
        wallet_sapling_store_witness_save(st, w, &sn->notes[idx], &iw,
                                          out.data, out.size,
                                          st->block_height);
    stream_free(&out);
    if (ok) {
        sn->has_witness[idx] = true;
        sn->witness_idx[sn->with_witness] = idx;
        sn->witnesses[sn->with_witness] = iw;
        sn->with_witness++;
    }
    return ok;
}

/* Append every output commitment, advancing the loaded witnesses and
 * creating initial witnesses for notes whose cm appears in this block. */
static bool wallet_sapling_scan_append_outputs(
    struct wallet_sapling_store *st, struct wallet *w, const struct block *blk,
    struct wallet_sapling_scan_notes *sn, bool *has_outputs)
{
    for (size_t i = 0; i < blk->num_vtx; i++) {
        const struct transaction *tx = &blk->vtx[i];
        for (size_t j = 0; j < tx->num_shielded_output; j++) {
            const struct uint256 *cm = &tx->v_shielded_output[j].cm;
            for (int wi = 0; wi < sn->with_witness; wi++)
                incremental_witness_append(&sn->witnesses[wi], cm);
            incremental_tree_append(&st->tree, cm);
            *has_outputs = true;
            for (int ni = 0; ni < sn->count; ni++) {
                const struct db_sapling_note *note = &sn->notes[ni];
                if (sn->has_witness[ni] || note->output_index != j ||
                    note->block_height != st->block_height ||
                    memcmp(note->txid, tx->hash.data, 32) != 0)
                    continue;
                if (memcmp(note->cm, cm->data, 32) != 0 ||
                    !wallet_sapling_scan_note_witness_create(st, w, sn, ni))
                    return false;
                break;
            }
        }
    }
    return true;
}

/* Write back the advanced witnesses. A block without shielded outputs
 * leaves every blob unchanged but must still move the stored height. */
static bool wallet_sapling_scan_witnesses_save(
    struct wallet_sapling_store *st,
    const struct wallet_sapling_scan_notes *sn, bool has_outputs)
{
    if (!has_outputs)
        return db_sapling_note_advance_witness_height(
            st->ndb, st->block_height - 1, st->block_height);
    for (int wi = 0; wi < sn->with_witness; wi++) {
        int ni = sn->witness_idx[wi];
        struct byte_stream out;
        stream_init(&out, 2048);
        const struct db_sapling_note *note = &sn->notes[ni];
        bool ok = incremental_witness_serialize(&sn->witnesses[wi], &out) &&
            db_sapling_note_save_witness(st->ndb, note->txid,
                note->output_index, out.data, out.size, st->block_height);
        stream_free(&out);
        if (!ok)
            return false;
    }
    return true;
}

/* One block's tree step: load unspent notes, advance every current
 * witness, create initial witnesses (with exact-position nullifiers) for
 * notes whose commitment this block appends. */
static bool wallet_sapling_store_advance(struct wallet_sapling_store *st,
    struct wallet *w, const struct block *blk)
{
    struct wallet_sapling_scan_notes sn;
    if (!wallet_sapling_scan_notes_load(st, &sn))
        return false;
    bool ok = wallet_sapling_scan_witnesses_deserialize(st, &sn,
                                                        st->block_height);
    bool has_outputs = false;
    ok = ok && wallet_sapling_scan_append_outputs(st, w, blk, &sn,
                                                  &has_outputs);
    ok = ok && wallet_sapling_scan_witnesses_save(st, &sn, has_outputs);
    wallet_sapling_scan_notes_release(&sn);
    return ok;
}

/* Mark this block's spend nullifiers spent in the store. Only a real
 * write error fails; a nullifier we never indexed is a benign miss. */
static bool wallet_sapling_store_mark_spends(struct wallet_sapling_store *st,
    const struct block *blk)
{
    for (size_t i = 0; i < blk->num_vtx; i++) {
        struct transaction *tx = (struct transaction *)&blk->vtx[i];
        if (tx->num_shielded_spend == 0)
            continue;
        transaction_compute_hash(tx);
        for (size_t si = 0; si < tx->num_shielded_spend; si++) {
            enum db_mark_spent_result r = db_sapling_note_mark_spent(
                st->ndb, tx->v_shielded_spend[si].nullifier.data,
                tx->hash.data);
            if (r == DB_MARK_SPENT_ERROR) {
                LOG_WARN("wallet",
                         "rescan store: marking a spent nullifier failed");
                return false;
            }
        }
    }
    return true;
}

/* The decrypt half of one block, with the store's sink attached. */
static bool wallet_sapling_store_decrypt(struct wallet_sapling_store *st,
    struct wallet *w, const struct block *blk, int *notes_found)
{
    uint64_t position = incremental_tree_size(&st->tree);
    for (size_t i = 0; i < blk->num_vtx; i++) {
        struct transaction *tx = (struct transaction *)&blk->vtx[i];
        if (tx->num_shielded_output == 0)
            continue;
        transaction_compute_hash(tx);
        int found = wallet_try_sapling_decrypt_sink(
            w, tx, &tx->hash, position, wallet_sapling_store_note_save, st);
        if (found < 0)
            return false;
        *notes_found += found;
        position += tx->num_shielded_output;
    }
    return true;
}

static bool wallet_sapling_store_root_matches(
    const struct wallet_sapling_store *store, const struct block *blk)
{
    static const struct uint256 absent = {0};
    const struct uint256 *expected = &blk->header.hashFinalSaplingRoot;
    if (memcmp(expected->data, absent.data, 32) == 0)
        return true;
    struct uint256 actual;
    incremental_tree_root(&store->tree, &actual);
    return memcmp(expected->data, actual.data, 32) == 0;
}

static bool wallet_sapling_store_commit_block(struct wallet_sapling_store *store,
    struct wallet *w, const struct block *blk, int *found)
{
    if (!node_db_begin_immediate(store->ndb))
        return false;
    bool ok = wallet_sapling_store_decrypt(store, w, blk, found) &&
        wallet_sapling_store_advance(store, w, blk) &&
        wallet_sapling_store_root_matches(store, blk) &&
        wallet_sapling_store_mark_spends(store, blk) &&
        node_db_commit(store->ndb);
    if (!ok)
        (void)node_db_rollback(store->ndb);
    return ok;
}

bool wallet_sapling_store_block(struct wallet_sapling_store *store,
    struct wallet *w, const struct block *blk, int height,
    int *notes_found)
{
    if (!store || !store->ok || !w || !blk)
        return false;
    if (height < 0 || height != store->height + 1) {
        store->ok = false;
        return false;
    }
    store->block_height = height;
    sqlite3_mutex *mutex = sqlite3_db_mutex(store->ndb->db);
    int64_t persisted = store->persisted;
    int found = 0;
    bool ok = false;
    if (mutex && sqlite3_mutex_try(mutex) == SQLITE_OK) {
        ok = wallet_sapling_store_commit_block(store, w, blk, &found);
        sqlite3_mutex_leave(mutex);
    }
    if (!ok) {
        store->ok = false;
        store->persisted = persisted;
        LOG_WARN("wallet", "rescan store: block %d could not be persisted", height);
        return false;
    }
    store->height = height;
    if (notes_found)
        *notes_found = found;
    return true;
}
/* One transaction's contribution to a block scan: fold it into the wallet,
 * count owned outputs, trial-decrypt Sapling outputs and mark spent
 * nullifiers. Returns outputs + notes found in this transaction. With a
 * store attached the Sapling decrypt moves to the store's block step. */
static void wallet_scan_observe_ironwood(const struct transaction *tx,
                                         struct wallet_rescan_report *r)
{
    if (r && tx->version == IRONWOOD_TX_VERSION) {
        struct v6_wire_view view;
        if (!tx->v6_wire.data ||
            v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &view) != V6_WIRE_OK)
            r->ironwood_observation_failed = true;
        else if (view.ironwood.count > 0)
            r->ironwood_txs_observed++;
    }
}

static int wallet_scan_one_tx(struct wallet *w, struct transaction *tx,
                              const struct block_index *pindex,
                              struct wallet_rescan_report *r,
                              const struct wallet_sapling_store *store)
{
    int found = 0;
    wallet_scan_observe_ironwood(tx, r);
    wallet_sync_transaction(w, tx, pindex);
    for (size_t j = 0; j < tx->num_vout; j++) {
        if (wallet_is_mine(w, &tx->vout[j])) {
            found++;
            if (r) r->outputs_found++;
        }
    }
    /* Trial-decrypt Sapling outputs */
    if (tx->num_shielded_output > 0 && !store) {
        if (wallet_rescan_sapling_key_count(w) > 0) {
            struct uint256 txid;
            transaction_compute_hash((struct transaction *)tx);
            txid = tx->hash;
            int z_found = wallet_try_sapling_decrypt(w, tx, &txid);
            found += z_found;
            if (r) r->shielded_notes_found += z_found;
        } else if (r) {
            /* No Sapling key: these outputs were never even tried. The
             * seed-only-restore state. Record it instead of silently
             * skipping — a caller that reports "0 found" here is
             * reporting the absence of a search, not of funds. */
            r->shielded_txs_unscanned++;
        }
    }
    /* Mark spent nullifiers */
    if (!store && tx->num_shielded_spend > 0)
        wallet_mark_sapling_nullifiers_spent(w, tx);
    return found;
}

/* Authenticate transaction data before folding it into the wallet. */
static bool wallet_scan_body_valid(struct block *block)
{
    for (size_t i = 0; i < block->num_vtx; i++)
        transaction_compute_hash(&block->vtx[i]);
    struct zcl_result checked = domain_consensus_check_block_merkle_root(block, NULL, 0, NULL);
    if (!checked.ok)
        LOG_WARN("wallet", "rescan block authentication failed: %s", checked.message);
    return checked.ok;
}

/* One block's contribution to a rescan. `r` is optional; when present every
 * outcome — including the two distinct ways a block yields nothing — is
 * counted into it. Returns outputs + notes found in this block. */
static int wallet_scan_one_block(struct wallet *w,
                                 const struct block_index *pindex,
                                 const char *datadir,
                                 struct wallet_rescan_report *r,
                                 struct wallet_sapling_store *store)
{
    /* The block is indexed but the node holds no body for it. This is NOT
     * "nothing of yours is here" — nothing was looked at. Count it apart. */
    if (!pindex || !(pindex->nStatus & BLOCK_HAVE_DATA)) {
        if (store) store->ok = false;
        if (r) r->blocks_missing_data++;
        return 0;
    }

    struct block b;
    block_init(&b);
    if (!read_block_from_disk_index(&b, pindex, datadir) || !wallet_scan_body_valid(&b)) {
        if (store) store->ok = false;
        /* Body claimed present but unreadable or unauthenticated.
         * Neither case is evidence that wallet funds are absent. */
        if (r) r->blocks_read_failed++;
        block_free(&b);
        return 0;
    }

    if (r) r->blocks_scanned++;

    int found = 0;
    for (size_t i = 0; i < b.num_vtx; i++) {
        found += wallet_scan_one_tx(w, &b.vtx[i], pindex, r, store);
    }

    if (store) {
        int z_found = 0;
        if (!wallet_sapling_store_block(store, w, &b, pindex->nHeight,
                                        &z_found)) {
            block_free(&b);
            return found;
        }
        found += z_found;
        if (r) r->shielded_notes_found += z_found;
    }

    block_free(&b);
    return found;
}

int wallet_scan_block(struct wallet *w, const struct block_index *pindex,
                      const char *datadir)
{
    return wallet_scan_one_block(w, pindex, datadir, NULL, NULL);
}

/* Decide whether this rescan's yield is trustworthy, and if not, name why.
 * Ladder is most-severe first; each name is stable and actionable. */
static void wallet_rescan_classify(struct wallet_rescan_report *r)
{
    r->blocker[0] = '\0';
    r->coverage_ok = true;
    r->shielded_scan_skipped = (r->shielded_txs_unscanned > 0 &&
                                r->sapling_key_count == 0);

    int64_t unread = r->blocks_missing_data + r->blocks_read_failed;
    int64_t found  = r->outputs_found + r->shielded_notes_found;

    if (unread <= 0)
        return;  /* every indexed height in range was actually read */

    const char *name = NULL;
    if (r->blocks_indexed > 0 && r->blocks_scanned == 0) {
        /* Not one body in the whole range. A snapshot-bootstrapped node
         * asked to rescan: the answer carries no information at all. */
        name = WALLET_RESCAN_BLOCKER_NO_BLOCK_DATA;
    } else if (r->blocks_indexed > 0 &&
               (r->blocks_scanned * 100) / r->blocks_indexed
                   < WALLET_RESCAN_MIN_COVERAGE_PCT) {
        name = WALLET_RESCAN_BLOCKER_INCOMPLETE;
    } else if (found == 0) {
        /* Coverage is high but not total AND we found nothing. We cannot
         * distinguish "you have no funds" from "your funds are in one of
         * the blocks we could not read." Refuse to imply the former. */
        name = WALLET_RESCAN_BLOCKER_INCONCLUSIVE;
    }

    if (name) {
        r->coverage_ok = false;
        snprintf(r->blocker, sizeof(r->blocker), "%s", name);
    }
}

/* Rows already in the map carry depths measured from the wallet's last
 * baseline. A rescan that starts above it moves the baseline to
 * stop_height without revisiting those rows, so raise them by the same
 * distance — the same adjustment a later connected tip applies through
 * wallet_advance_confirmations. Rows the scan re-finds get fresh depths;
 * a rescan at or under the old baseline changes nothing. */
static void wallet_rescan_rebase_depths(struct wallet *w, int stop_height)
{
    if (stop_height > w->best_block_height)
        (void)wallet_advance_confirmations(w, stop_height);
}

/* One completion line per rescan: heights, counts and milliseconds only. */
static void wallet_rescan_log_done(const struct wallet_rescan_report *r,
                                   int start_height, int stop_height,
                                   int64_t t0_ms)
{
    LOG_INFO("wallet",  // wallet-log-ok:note-count
             "[wallet_rescan] op=wallet_rescan start_height=%d end_height=%d "
             "blocks_scanned=%lld items=%lld elapsed_ms=%lld result=%s",
             start_height, stop_height, (long long)r->blocks_scanned,
             (long long)(r->outputs_found + r->shielded_notes_found),
             (long long)(platform_time_monotonic_ms() - t0_ms),
             r->coverage_ok ? "ok" : "failed");
}

/* A rescan that read every block from the marker to the tip is the read the
 * marker waits for. A partial one (starting above the marker, stopping before
 * the tip, missing a body, leaving shielded outputs untried for want of a
 * key, or holding a stored key that cannot scan while locked) proves nothing
 * about the rest and keeps it. A cutover marker waits for durable binding
 * completion even when this scan reads the entire range. */
#ifdef ZCL_TESTING
static void (*wallet_rescan_before_clear_hook)(void *);
static void *wallet_rescan_before_clear_context;
void wallet_rescan_test_before_clear(void (*hook)(void *), void *context)
{
    wallet_rescan_before_clear_hook = hook;
    wallet_rescan_before_clear_context = context;
}
static void wallet_rescan_run_before_clear(void)
{
    void (*hook)(void *) = wallet_rescan_before_clear_hook;
    void *context = wallet_rescan_before_clear_context;
    wallet_rescan_before_clear_hook = NULL;
    wallet_rescan_before_clear_context = NULL;
    if (hook) hook(context);
}
#endif

static bool wallet_rescan_lock_scan_set(struct wallet *w)
{
    if (!zcl_mutex_trylock(&w->keystore.cs)) return false;
    if (!zcl_mutex_trylock(&w->sapling_keys.cs)) { zcl_mutex_unlock(&w->keystore.cs); return false; }
    return true;
}

static void wallet_rescan_clear_marker(struct wallet *w, int start_height,
                                       int stop_height, int tip,
                                       const struct wallet_rescan_report *r,
                                       bool identified, const uint8_t identity[32])
{
    zcl_mutex_lock(&w->cs);
    bool locked = identified && wallet_rescan_lock_scan_set(w);
    uint8_t current[32];
    if (locked && r->coverage_ok && wallet_scan_identity_locked(w, current) &&
        memcmp(current, identity, sizeof(current)) == 0 &&
        wallet_readiness_get_locked(w).state != WALLET_READINESS_PENDING &&
        w->scan_retry.pending && start_height <= w->scan_retry.from &&
        stop_height >= tip && r->blocks_scanned == r->blocks_in_range &&
        r->shielded_txs_unscanned == 0 && w->sapling_keys.num_unscannable == 0) {
        if (strcmp(w->scan_retry.blocker, WALLET_BIRTHDAY_PENDING) == 0)
            w->initial_scan_floor = 0;
        memset(&w->scan_retry, 0, sizeof(w->scan_retry));
    }
    if (locked) {
        zcl_mutex_unlock(&w->sapling_keys.cs);
        zcl_mutex_unlock(&w->keystore.cs);
    }
    zcl_mutex_unlock(&w->cs);
}

int wallet_rescan_report(struct wallet *w, const struct active_chain *chain,
                         int start_height, int stop_height,
                         const char *datadir,
                         struct wallet_rescan_report *out)
{
    return wallet_rescan_report_store(w, chain, start_height, stop_height,
                                      datadir, NULL, out);
}

/* Open the durable Sapling store for this scan. True when the scan may
 * run (with *store possibly NULL: no keys, or no node.db attached); false
 * when the commitment tree could not be established, with the typed
 * blocker set before scanning. */
static bool wallet_rescan_store_begin(struct wallet *w,
    const struct active_chain *chain, const char *datadir,
    int start_height, struct node_db *ndb, struct wallet_sapling_store **store)
{
    *store = NULL;
    if (!ndb || !w || wallet_rescan_sapling_key_count(w) == 0)
        return true;
    *store = wallet_sapling_store_open(ndb, chain, datadir, start_height);
    if (*store)
        return true;
    LOG_ERROR("wallet",
              "Rescan from %d refused: no Sapling commitment tree could be "
              "established, so shielded notes found now would vanish on "
              "restart. Nothing was scanned.",
              start_height);
    return false;
}

static void wallet_rescan_store_failure(struct wallet *w, struct wallet_rescan_report *r)
{
    r->coverage_ok = false;
    snprintf(r->blocker, sizeof(r->blocker), "%s",
             WALLET_RESCAN_BLOCKER_SAPLING_STORE);
    zcl_mutex_lock(&w->cs);
    if (wallet_note_scan_gap_locked(w, r->start_height))
        snprintf(w->scan_retry.blocker, sizeof(w->scan_retry.blocker), "%s", r->blocker);
    else if (r->start_height < w->scan_retry.from)
        w->scan_retry.from = r->start_height;
    zcl_mutex_unlock(&w->cs);
}

/* Close the store: persist the durable-note count, reconcile the wallet's
 * RAM notes with the rows the scan just made durable, and fail the report
 * closed when any durable step failed mid-scan. */
static void wallet_rescan_store_end(struct wallet *w, struct node_db *ndb,
    struct wallet_sapling_store *store, struct wallet_rescan_report *r)
{
    if (!store)
        return;
    r->sapling_notes_persisted = wallet_sapling_store_persisted(store);
    bool synced = wallet_sapling_notes_sync_from_store(w, ndb, false);
    if (!wallet_sapling_store_ok(store) || !synced)
        wallet_rescan_store_failure(w, r);
    wallet_sapling_store_close(store);
}

static int wallet_rescan_walk(struct wallet *w, const struct active_chain *chain,
    const char *datadir, struct wallet_rescan_report *r,
    struct wallet_sapling_store *store)
{
    int found = 0;
    int last_log = r->start_height;
    for (int64_t h = r->start_height; h <= r->stop_height; h++) {
        struct block_index *pindex = active_chain_at(chain, (int)h);
        if (!pindex) {
            r->blocks_no_index++;
            if (!store) continue;
            store->ok = false;
            break;
        }
        r->blocks_indexed++;
        found += wallet_scan_one_block(w, pindex, datadir, r, store);
        if (store && !wallet_sapling_store_ok(store))
            break;
        if (h - last_log >= 10000) {
            LOG_INFO("wallet", "rescan progress: height %d / %d (%.1f%%)",
                     (int)h, r->stop_height,
                     100.0 * (h - r->start_height) / r->blocks_in_range);
            last_log = (int)h;
        }
    }
    return found;
}

int wallet_rescan_report_store(struct wallet *w,
                               const struct active_chain *chain,
                               int start_height, int stop_height,
                               const char *datadir,
                               struct node_db *ndb,
                               struct wallet_rescan_report *out)
{
    struct wallet_rescan_report local;
    struct wallet_rescan_report *r = out ? out : &local;
    memset(r, 0, sizeof(*r));
    r->coverage_ok = true;
    int64_t t0_ms = platform_time_monotonic_ms();

    if (!w || !chain) {
        r->coverage_ok = false;
        snprintf(r->blocker, sizeof(r->blocker), "RESCAN_NO_WALLET");
        /* LOG_ERR returns -1 — which it must, since every line below
         * dereferences both `w` and `chain`. */
        LOG_ERR("wallet", "rescan called with %s NULL",
                !w ? "wallet" : "chain");
    }

    uint8_t identity[32];
    bool identified = wallet_scan_identity(w, identity);
    int tip = active_chain_height(chain);
    if (stop_height < 0 || stop_height > tip)
        stop_height = tip;
    if (start_height < 0)
        start_height = 0;

    r->start_height = start_height;
    r->stop_height = stop_height;
    r->sapling_key_count = wallet_rescan_sapling_key_count(w);

    if (start_height > stop_height)
        return 0;

    r->blocks_in_range = (int64_t)stop_height - start_height + 1;

    struct wallet_sapling_store *store = NULL;
    if (!wallet_rescan_store_begin(w, chain, datadir, start_height, ndb,
                                   &store)) {
        wallet_rescan_store_failure(w, r);
        return 0;
    }

    LOG_INFO("wallet", "Rescanning blocks %d to %d...", start_height, stop_height);
    int64_t t_start = GetTime();
    /* Re-base stored depths, then measure every depth the scan computes
     * from stop_height so wallet_sync_transaction is correct. */
    wallet_rescan_rebase_depths(w, stop_height);
    w->best_block_height = stop_height;

    int total_found = wallet_rescan_walk(w, chain, datadir, r, store);

    struct block_index *final_tip = active_chain_at(chain, stop_height);
    if (final_tip) {
        w->best_block = final_tip;
        w->best_block_height = stop_height;
    }

    wallet_rescan_classify(r);
    wallet_rescan_store_end(w, ndb, store, r);
    #ifdef ZCL_TESTING
    wallet_rescan_run_before_clear();
    #endif
    wallet_rescan_clear_marker(w, start_height, stop_height, tip, r, identified, identity);

    int64_t elapsed = GetTime() - t_start;
    LOG_INFO("wallet",  // wallet-log-ok:note-count
             "Rescan complete: %d..%d, %"PRId64" of %"PRId64" indexed blocks read "
             "in %"PRId64"s, %"PRId64" outputs + %"PRId64" shielded notes found "
             "(%"PRId64" missing body, %"PRId64" unreadable, %"PRId64" unindexed).",
             start_height, stop_height, r->blocks_scanned, r->blocks_indexed,
             elapsed, r->outputs_found, r->shielded_notes_found,
             r->blocks_missing_data, r->blocks_read_failed, r->blocks_no_index);

    if (r->shielded_scan_skipped)
        LOG_WARN("wallet",
                 "Rescan left %"PRId64" shielded transaction(s) untried: the wallet "
                 "holds no Sapling key. Any shielded funds in %d..%d were NOT "
                 "searched for — import the Sapling key, then rescan again.",
                 r->shielded_txs_unscanned, start_height, stop_height);

    if (!r->coverage_ok)
        LOG_ERROR("wallet",  // wallet-log-ok:note-count
                  "%s: rescan of %d..%d read only %"PRId64" of %"PRId64" indexed "
                  "blocks (%"PRId64" have no block body on this node). The result "
                  "(%"PRId64" outputs, %"PRId64" notes) does NOT mean the wallet is "
                  "empty — this node cannot see those blocks' transactions.",
                  r->blocker, start_height, stop_height, r->blocks_scanned,
                  r->blocks_indexed, r->blocks_missing_data + r->blocks_read_failed,
                  r->outputs_found, r->shielded_notes_found);

    wallet_rescan_log_done(r, start_height, stop_height, t0_ms);

    return total_found;
}

int wallet_scanned_through_height(const struct wallet *w)
{
    if (!w)
        return -1;
    if (w->scan_retry.pending && w->scan_retry.from - 1 < w->best_block_height)
        return w->scan_retry.from - 1;
    return w->best_block_height;
}

int wallet_read_scanned_through_height(struct wallet *w)
{
    if (!w)
        return -1;
    zcl_mutex_lock(&w->cs);
    int through = wallet_scanned_through_height(w);
    zcl_mutex_unlock(&w->cs);
    return through;
}

int wallet_rescan(struct wallet *w, const struct active_chain *chain,
                  int start_height, int stop_height, const char *datadir)
{
    return wallet_rescan_report(w, chain, start_height, stop_height,
                                datadir, NULL);
}

bool wallet_note_scan_gap_locked(struct wallet *w, int from)
{
    if (!w || w->scan_retry.pending)
        return false;
    w->scan_retry.pending = true;
    w->scan_retry.from = from < 0 ? 0 : from;
    w->scan_retry.since = GetTime();
    snprintf(w->scan_retry.blocker, sizeof(w->scan_retry.blocker), "%s",
             WALLET_TIP_GAP);
    return true;
}
