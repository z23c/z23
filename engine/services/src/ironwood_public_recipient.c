/* purpose: Construct the recipient ciphertext for a prepared public V3 note. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_diversify_hash.h"
#include "ironwood_pallas_agreement.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/blake2b.h"
#include "crypto/chacha20poly1305.h"
#include <string.h>

static bool recipient_key(const uint8_t shared[32], const uint8_t epk[32], uint8_t key[32])
{
    static const uint8_t domain[16] = {
        'Z','c','a','s','h','_','O','r','c','h','a','r','d','K','D','F'
    };
    struct blake2b_ctx hash;
    bool ok = blake2b_init_salt_personal(&hash, 32, NULL, 0, NULL, domain) == 0 &&
              blake2b_update(&hash, shared, 32) == 0 && blake2b_update(&hash, epk, 32) == 0 &&
              blake2b_final(&hash, key, 32) == 0;
    memory_cleanse(&hash, sizeof hash);
    return ok;
}

struct zcl_result ironwood_public_recipient_encrypt(
    const struct ironwood_public_recipient_note *note, const uint8_t shared[32],
    const uint8_t epk[32], uint8_t ciphertext[580])
{
    if (!note || !shared || !epk || !ciphertext)
        return ZCL_ERR(-1, "Missing public Ironwood recipient input");
    static const uint8_t nonce[12] = {0};
    uint8_t key[32], plain[564], sealed[580];
    plain[0] = 3;
    memcpy(plain + 1, note->diversifier, sizeof note->diversifier);
    zcl_write_u64_le(plain + 12, note->value);
    memcpy(plain + 20, note->rseed, sizeof note->rseed);
    memcpy(plain + 52, note->memo, sizeof note->memo);
    bool ok = recipient_key(shared, epk, key) &&
              chacha20poly1305_encrypt(plain, sizeof plain, NULL, 0, nonce, key, sealed);
    memory_cleanse(key, sizeof key);
    memory_cleanse(plain, sizeof plain);
    if (!ok) return ZCL_ERR(-1, "Public Ironwood recipient encryption failed");
    memcpy(ciphertext, sealed, sizeof sealed);
    return ZCL_OK;
}

static struct zcl_result open_recipient(const struct ironwood_public_recipient_output *output,
    const uint8_t ivk[32], struct ironwood_public_recipient_note *note)
{
    static const uint8_t nonce[12] = {0};
    uint8_t shared[32], key[32], plain[564];
    struct zcl_result result = ironwood_research_pallas_agree(ivk, output->epk, shared);
    if (result.ok && !(recipient_key(shared, output->epk, key) &&
            chacha20poly1305_decrypt(output->enc_ciphertext, sizeof output->enc_ciphertext,
                NULL, 0, nonce, key, plain) && plain[0] == 3))
        result = ZCL_ERR(-1, "Invalid public V3 recipient ciphertext or note version");
    if (result.ok) {
        memcpy(note->diversifier, plain + 1, sizeof note->diversifier);
        note->value = zcl_read_u64_le(plain + 12);
        memcpy(note->rseed, plain + 20, sizeof note->rseed);
        memcpy(note->memo, plain + 52, sizeof note->memo);
    }
    memory_cleanse(shared, sizeof shared);
    memory_cleanse(key, sizeof key);
    memory_cleanse(plain, sizeof plain);
    return result;
}

struct zcl_result ironwood_public_recipient_recover(
    const struct ironwood_public_recipient_output *output, const uint8_t ivk[32],
    const uint8_t rho[32], struct ironwood_public_recipient_note *out)
{
    if (!output || !ivk || !rho || !out) return ZCL_ERR(-1, "Missing public V3 recovery input");
    uint8_t gd[32], pk_d[32];
    struct ironwood_public_recipient_note note = {0};
    struct ironwood_public_recipient_output rebuilt;
    struct zcl_result result = open_recipient(output, ivk, &note);
    if (result.ok) result = ironwood_diversify_hash_public(note.diversifier, gd);
    if (result.ok) result = ironwood_research_pallas_agree(ivk, gd, pk_d);
    if (result.ok) result = ironwood_public_recipient_output_build(&note, pk_d, rho, &rebuilt);
    if (result.ok && (memcmp(rebuilt.cmx, output->cmx, sizeof rebuilt.cmx) ||
                      memcmp(rebuilt.epk, output->epk, sizeof rebuilt.epk)))
        result = ZCL_ERR(-1, "Recovered public V3 note differs from the action");
    if (result.ok) *out = note;
    memory_cleanse(&note, sizeof note);
    memory_cleanse(pk_d, sizeof pk_d);
    return result;
}
