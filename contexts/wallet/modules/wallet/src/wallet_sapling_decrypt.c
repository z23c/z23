/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Trial decryption of a transaction's Sapling outputs against the wallet's
 * incoming viewing keys. Needs no spending key, so a locked wallet still
 * finds its notes. */

#include "base/serialize_le.h"
#include "wallet/wallet.h"
#include "wallet_internal.h"
#include "sapling/note_encryption.h"
#include "sapling/sapling.h"
#include "support/cleanse.h"

#include <string.h>

/* Receiver for one decrypted, commitment-verified note. Called once per
 * found note in output order, before the note reaches the RAM store, so a
 * durable scan (the rescan's SQLite persistence) can save the row first.
 * False aborts the trial walk with a store failure. */
typedef bool (*wallet_sapling_note_sink)(void *ctx,
    const struct sapling_received_note *note);

/* Key agreement, KDF, decrypt and lead byte for one output/key pair.
 * False is the ordinary "not this key's note" answer, not an error. */
static bool wallet_sapling_open_output(const struct output_description *od,
    const struct sapling_key_entry *ke, uint8_t plaintext[564])
{
    /* Key agreement: dhsecret = [ivk] * epk */
    uint8_t dhsecret[32];
    if (!sapling_ka_agree(od->ephemeral_key.data, ke->ivk, dhsecret))
        return false;

    /* KDF */
    uint8_t dec_key[32];
    if (!sapling_kdf(dec_key, dhsecret, od->ephemeral_key.data)) {
        memory_cleanse(dhsecret, 32);
        return false;
    }
    memory_cleanse(dhsecret, 32);

    /* Try decrypt */
    if (!sapling_note_decrypt(dec_key, od->enc_ciphertext,
                              ZC_SAPLING_ENCCIPHERTEXT_SIZE,
                              plaintext)) {
        memory_cleanse(dec_key, 32);
        return false;
    }
    memory_cleanse(dec_key, 32);

    /* Parse plaintext: leadbyte(1) || d(11) || v(8) || rcm(32) || memo(512) */
    return plaintext[0] == 0x01;
}

/* Build the received note from a decrypted plaintext, verifying pk_d and
 * the note commitment against the output description. False is the
 * ordinary "not this key's note" answer (decryption succeeded but the
 * commitment disagrees), not an error. */
static bool wallet_sapling_note_from_plaintext(
    const struct output_description *od,
    const struct sapling_key_entry *ke,
    const uint8_t plaintext[ZC_SAPLING_ENCPLAINTEXT_SIZE],
    const struct uint256 *txid, size_t oi, uint64_t position,
    struct sapling_received_note *note)
{
    uint8_t d[11];
    memcpy(d, plaintext + 1, 11);
    uint64_t value = zcl_read_u64_le(plaintext + 12);
    uint8_t rcm[32];
    memcpy(rcm, plaintext + 20, 32);

    /* Derive pk_d from ivk and decrypted diversifier to verify */
    uint8_t pk_d[32];
    if (!sapling_ivk_to_pkd(ke->ivk, d, pk_d))
        return false;

    /* Recompute cm and verify against output_description.cm */
    uint8_t cm[32];
    if (!sapling_compute_cm(d, pk_d, value, rcm, cm))
        return false;

    if (memcmp(cm, od->cm.data, 32) != 0)
        return false;

    /* Compute nullifier for spend detection */
    /* The nullifier needs only the viewing key, so a locked wallet
     * still computes it. */
    const uint8_t *ak = ke->xfvk.fvk.ak;
    const uint8_t *nk = ke->xfvk.fvk.nk;

    memset(note, 0, sizeof(*note));
    note->txid = *txid;
    note->output_index = (uint32_t)oi;
    memcpy(note->diversifier, d, 11);
    memcpy(note->pk_d, pk_d, 32);
    note->value = value;
    memcpy(note->rcm, rcm, 32);
    memcpy(note->memo, plaintext + 52, 512);
    memcpy(note->ivk, ke->ivk, 32);
    memcpy(note->cm, cm, 32);

    return sapling_compute_nf(d, pk_d, value, rcm, ak, nk, position, note->nf);
}

/* Trial-decrypt one output against every key. Returns 1 when the note was
 * added to the RAM store, 0 when nothing was added (no key matched, or a
 * duplicate of a note already held), -1 when the sink refused the note. */
static bool wallet_sapling_decrypt_output_locked(struct wallet *w,
    const struct output_description *od,
    const struct uint256 *txid, size_t oi, uint64_t position,
    struct sapling_received_note *note)
{
    for (size_t ki = 0; ki < w->sapling_keys.num_keys; ki++) {
        const struct sapling_key_entry *ke = &w->sapling_keys.keys[ki];
        if (!ke->used)
            continue;

        uint8_t plaintext[ZC_SAPLING_ENCPLAINTEXT_SIZE] = {0};
        bool opened = wallet_sapling_open_output(od, ke, plaintext) &&
            wallet_sapling_note_from_plaintext(od, ke, plaintext, txid,
                                               oi, position, note);
        memory_cleanse(plaintext, sizeof(plaintext));
        if (opened)
            return true;
    }
    return false;
}

static int wallet_sapling_decrypt_output(struct wallet *w,
    const struct output_description *od, const struct uint256 *txid, size_t oi,
    uint64_t position,
    wallet_sapling_note_sink sink, void *sink_ctx)
{
    if (sink) {
        if (!zcl_mutex_trylock(&w->sapling_keys.cs))
            return -1;
    } else {
        zcl_mutex_lock(&w->sapling_keys.cs);
    }
    struct sapling_received_note note = {0};
    bool opened = wallet_sapling_decrypt_output_locked(w, od, txid, oi,
                                                      position, &note);
    zcl_mutex_unlock(&w->sapling_keys.cs);
    int found = 0;
    if (opened) {
        if (sink)
            found = sink(sink_ctx, &note) ? 1 : -1;
        else
            found = wallet_add_sapling_note(w, &note) ? 1 : 0;
    }
    memory_cleanse(&note, sizeof(note));
    return found;
}

int wallet_try_sapling_decrypt_sink(struct wallet *w,
                                    const struct transaction *tx,
                                    const struct uint256 *txid,
                                    uint64_t first_position,
                                    wallet_sapling_note_sink sink,
                                    void *sink_ctx)
{
    int found = 0;

    for (size_t oi = 0; oi < tx->num_shielded_output; oi++) {
        int added = wallet_sapling_decrypt_output(
            w, &tx->v_shielded_output[oi], txid, oi,
            sink ? first_position + oi : 0, sink, sink_ctx);
        if (added < 0)
            return -1;
        found += added;
    }
    return found;
}

int wallet_try_sapling_decrypt(struct wallet *w,
                                const struct transaction *tx,
                                const struct uint256 *txid)
{
    return wallet_try_sapling_decrypt_sink(w, tx, txid, 0, NULL, NULL);
}
