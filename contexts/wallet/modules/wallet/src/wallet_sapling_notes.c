/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: in-memory Sapling received-note store of the wallet. */
#include "wallet/wallet.h"
#include "wallet_internal.h"
#include "models/database.h"
#include "models/wallet_tx.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

#ifdef ZCL_TESTING
static wallet_note_buffer_observer g_note_buffer_observer;

void wallet_set_note_buffer_observer_for_test(wallet_note_buffer_observer fn)
{
    g_note_buffer_observer = fn;
}
#endif

/* Cleanse and release a Sapling note buffer: it holds memos, note randomness
 * and viewing keys. */
void wallet_release_note_buffer(struct sapling_received_note *buf,
                                size_t cap)
{
    if (!buf)
        return;
    memory_cleanse(buf, cap * sizeof(*buf));
#ifdef ZCL_TESTING
    if (g_note_buffer_observer)
        g_note_buffer_observer(buf, cap * sizeof(*buf));
#endif
    free(buf);
}

bool wallet_add_sapling_note(struct wallet *w,
                                const struct sapling_received_note *note)
{
    /* w->cs guards the sapling_notes array, its count and capacity. The
     * append below reallocs (freeing the old buffer), so it must be
     * serialized against every reader; see wallet_copy_sapling_notes(). */
    zcl_mutex_lock(&w->cs);
    /* Check for duplicate */
    for (size_t i = 0; i < w->num_sapling_notes; i++) {
        if (uint256_eq(&w->sapling_notes[i].txid, &note->txid) &&
            w->sapling_notes[i].output_index == note->output_index) {
            zcl_mutex_unlock(&w->cs);
            return false;
        }
    }

    if (w->num_sapling_notes >= w->sapling_notes_cap) {
        size_t new_cap = w->sapling_notes_cap == 0 ? 64 : w->sapling_notes_cap * 2;
        /* Allocate, copy, cleanse the old buffer, free it: realloc would
         * leave the old copy of every memo unwiped in the allocator. */
        struct sapling_received_note *new_buf =
            zcl_malloc(new_cap * sizeof(*new_buf), "sapling_notes");
        if (!new_buf) {
            zcl_mutex_unlock(&w->cs);
            return false;
        }
        if (w->sapling_notes)
            memcpy(new_buf, w->sapling_notes,
                   w->num_sapling_notes * sizeof(*new_buf));
        wallet_release_note_buffer(w->sapling_notes, w->sapling_notes_cap);
        w->sapling_notes = new_buf;
        w->sapling_notes_cap = new_cap;
    }
    w->sapling_notes[w->num_sapling_notes] = *note;
    w->sapling_notes[w->num_sapling_notes].used = true;
    w->num_sapling_notes++;
    zcl_mutex_unlock(&w->cs);
    return true;
}

bool wallet_sapling_nullifier_is_spent(const struct wallet *w,
                                        const uint8_t nf[32])
{
    zcl_mutex_lock((zcl_mutex_t *)&w->cs);
    for (size_t i = 0; i < w->num_sapling_notes; i++) {
        if (w->sapling_notes[i].used && w->sapling_notes[i].spent &&
            memcmp(w->sapling_notes[i].nf, nf, 32) == 0) {
            zcl_mutex_unlock((zcl_mutex_t *)&w->cs);
            return true;
        }
    }
    zcl_mutex_unlock((zcl_mutex_t *)&w->cs);
    return false;
}

void wallet_mark_sapling_nullifiers_spent(struct wallet *w,
                                           const struct transaction *tx)
{
    zcl_mutex_lock(&w->cs);
    for (size_t si = 0; si < tx->num_shielded_spend; si++) {
        const uint8_t *nf = tx->v_shielded_spend[si].nullifier.data;
        for (size_t ni = 0; ni < w->num_sapling_notes; ni++) {
            if (w->sapling_notes[ni].used && !w->sapling_notes[ni].spent &&
                memcmp(w->sapling_notes[ni].nf, nf, 32) == 0) {
                w->sapling_notes[ni].spent = true;
            }
        }
    }
    zcl_mutex_unlock(&w->cs);
}

int64_t wallet_get_sapling_balance(const struct wallet *w)
{
    int64_t balance = 0;
    zcl_mutex_lock((zcl_mutex_t *)&w->cs);
    for (size_t i = 0; i < w->num_sapling_notes; i++) {
        if (w->sapling_notes[i].used && !w->sapling_notes[i].spent)
            balance += (int64_t)w->sapling_notes[i].value;
    }
    zcl_mutex_unlock((zcl_mutex_t *)&w->cs);
    return balance;
}

struct sapling_received_note *wallet_copy_sapling_notes(const struct wallet *w,
                                                         size_t *count)
{
    /* Point-in-time snapshot taken under w->cs so callers can iterate the
     * notes without holding the wallet lock and without racing a concurrent
     * wallet_add_sapling_note() realloc that frees the live array. */
    zcl_mutex_lock((zcl_mutex_t *)&w->cs);
    size_t n = w->num_sapling_notes;
    struct sapling_received_note *snap = NULL;
    if (n > 0) {
        snap = zcl_malloc(n * sizeof(*snap), "sapling_notes_snapshot");
        if (snap)
            memcpy(snap, w->sapling_notes, n * sizeof(*snap));
        else
            n = 0; /* OOM: report an empty snapshot, never a torn one */
    }
    zcl_mutex_unlock((zcl_mutex_t *)&w->cs);
    if (count)
        *count = n;
    return snap;
}

/* RAM and store reconciliation. */

/* RAM slot of the note an outpoint names, or NULL. Caller holds w->cs. */
static struct sapling_received_note *wallet_sapling_note_slot_locked(
    struct wallet *w, const uint8_t txid[32], uint32_t output_index)
{
    for (size_t i = 0; i < w->num_sapling_notes; i++) {
        struct sapling_received_note *note = &w->sapling_notes[i];
        if (note->used && note->output_index == output_index &&
            memcmp(note->txid.data, txid, 32) == 0)
            return note;
    }
    return NULL;
}

static bool wallet_sapling_note_reserve_locked(struct wallet *w, size_t count)
{
    if (count > SIZE_MAX - w->num_sapling_notes)
        return false;
    size_t cap = w->num_sapling_notes + count;
    if (cap <= w->sapling_notes_cap)
        return true;
    struct sapling_received_note *notes =
        zcl_calloc(cap, sizeof(*notes), "rescan RAM Sapling notes");
    if (!notes)
        return false;
    if (w->num_sapling_notes)
        memcpy(notes, w->sapling_notes, w->num_sapling_notes * sizeof(*notes));
    wallet_release_note_buffer(w->sapling_notes, w->sapling_notes_cap);
    w->sapling_notes = notes;
    w->sapling_notes_cap = cap;
    return true;
}

static void wallet_sapling_note_fill(struct sapling_received_note *note,
    const struct db_sapling_note *row, int tip_height)
{
    memset(note, 0, sizeof(*note));
    memcpy(note->txid.data, row->txid, 32);
    note->output_index = row->output_index;
    memcpy(note->diversifier, row->diversifier, 11);
    memcpy(note->pk_d, row->pk_d, 32);
    note->value = (uint64_t)row->value;
    memcpy(note->rcm, row->rcm, 32);
    if (row->memo_len > 0)
        memcpy(note->memo, row->memo, row->memo_len);
    memcpy(note->ivk, row->ivk, 32);
    memcpy(note->cm, row->cm, 32);
    memcpy(note->nf, row->nullifier, 32);
    if (row->block_height > 0 && tip_height >= row->block_height)
        note->confirms = tip_height - row->block_height + 1;
    note->spent = row->is_spent;
    note->used = true;
}

static bool wallet_sapling_notes_apply_locked(struct wallet *w,
    const struct db_sapling_note *rows, size_t count, bool replace)
{
    if (!wallet_sapling_note_reserve_locked(w, count))
        return false;
    if (replace && w->num_sapling_notes) {
        memory_cleanse(w->sapling_notes, w->num_sapling_notes * sizeof(*w->sapling_notes));
        w->num_sapling_notes = 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(rows[i].source, DB_SAPLING_NOTE_SOURCE_VIEW) == 0)
            continue;
        struct sapling_received_note *slot = replace ? NULL :
            wallet_sapling_note_slot_locked(w, rows[i].txid, rows[i].output_index);
        if (!slot)
            slot = &w->sapling_notes[w->num_sapling_notes++];
        wallet_sapling_note_fill(slot, &rows[i], w->best_block_height);
    }
    return true;
}

static bool wallet_sapling_notes_read_locked(struct wallet *w, struct node_db *ndb,
                                             bool replace)
{
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    if (!mutex || sqlite3_mutex_try(mutex) != SQLITE_OK)
        return false;
    if (!sqlite3_get_autocommit(ndb->db)) {
        sqlite3_mutex_leave(mutex);
        return false;
    }
    int total = db_sapling_note_count_all(ndb);
    size_t cap = total > 0 ? (size_t)total : 1;
    struct db_sapling_note *rows =
        zcl_calloc(cap, sizeof(*rows), "wallet note sync rows");
    int n = rows ? db_sapling_note_list_all_checked(ndb, rows, cap) : -1;
    bool ok = n >= 0 && wallet_sapling_notes_apply_locked(w, rows, (size_t)n, replace);
    sqlite3_mutex_leave(mutex);
    if (n > 0) {
        for (int i = 0; i < n; i++)
            db_sapling_note_free(&rows[i]);
        memory_cleanse(rows, (size_t)n * sizeof(*rows));
    }
    free(rows);
    return ok;
}

bool wallet_sapling_notes_sync_from_store(struct wallet *w, struct node_db *ndb,
                                          bool replace)
{
    if (!w || !ndb || !ndb->open || !ndb->db)
        return false;
    zcl_mutex_lock(&w->cs);
    bool ok = wallet_sapling_notes_read_locked(w, ndb, replace);
    zcl_mutex_unlock(&w->cs);
    return ok;
}
