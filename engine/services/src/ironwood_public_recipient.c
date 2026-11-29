/* purpose: Construct the recipient ciphertext for a prepared public V3 note. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_public_recipient.h"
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
