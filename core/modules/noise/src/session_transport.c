/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * session_transport implementation — length-prefixed ChaCha20-Poly1305 records
 * with per-direction nonce counters, epoch-in-AAD rekey, and the inner channel
 * tag. See noise/session_transport.h + docs/work/secure-transport-design.md
 * §4/§7. */

#include "noise/session_transport.h"

#include "crypto/chacha20poly1305.h"
#include "support/cleanse.h"
#include "util/log_macros.h"

#include <string.h>

/* Noise/ChaChaPoly nonce layout: 4×0x00 || LE64(counter). */
static void frame_nonce(uint64_t n, uint8_t nonce[12])
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(n >> (8 * i));
}

/* AAD = LE32(epoch) || LE24(length). Binds the rekey epoch and the wire length
 * into the tag, so an epoch-splice or truncation fails authentication. */
static void frame_aad(uint32_t epoch, uint32_t wire_len, uint8_t aad[7])
{
    aad[0] = (uint8_t)(epoch);
    aad[1] = (uint8_t)(epoch >> 8);
    aad[2] = (uint8_t)(epoch >> 16);
    aad[3] = (uint8_t)(epoch >> 24);
    aad[4] = (uint8_t)(wire_len);
    aad[5] = (uint8_t)(wire_len >> 8);
    aad[6] = (uint8_t)(wire_len >> 16);
}

/* REKEY (transport-design §7): k_next = first 32 bytes of
 * ChaCha20-Poly1305(k, nonce96(2^64-1), aad="", plaintext=32×0x00). Resets the
 * per-direction counter and increments the epoch. */
static bool rekey_direction(uint8_t key[32], uint32_t *epoch,
                            uint64_t *counter, uint64_t *bytes_epoch)
{
    uint8_t nonce[12];
    frame_nonce(UINT64_MAX, nonce);
    uint8_t zero[32] = {0};
    uint8_t ct[32 + SESSION_TAG_LEN];
    /* one-shot AEAD over 32 zero bytes; take the ciphertext (not the tag). */
    bool ok = chacha20poly1305_encrypt(zero, sizeof(zero), NULL, 0, nonce,
                                       key, ct);
    if (ok)
        memcpy(key, ct, 32);
    memory_cleanse(ct, sizeof(ct));
    memory_cleanse(zero, sizeof(zero));
    /* A failed derivation must NOT reset the counter — that would resume at
     * nonce 0 under the OLD key. Leave state untouched and fail closed. */
    if (!ok)
        return false;
    *epoch += 1;
    *counter = 0;
    *bytes_epoch = 0;
    return true;
}

void session_transport_init(struct session_transport *t,
                            const uint8_t send_key[32], const uint8_t recv_key[32])
{
    if (!t) return;
    memset(t, 0, sizeof(*t));
    memcpy(t->send_key, send_key, 32);
    memcpy(t->recv_key, recv_key, 32);
    t->tx_max_payload = SESSION_MAX_PAYLOAD;
    t->rx_max_payload = SESSION_MAX_PAYLOAD;
}

static_assert(SESSION_LARGE_MAX_WIRE - SESSION_FRAME_LEN_BYTES <= 65535,
              "record ciphertext must fit Noise's message limit");

bool session_transport_encrypt(struct session_transport *t,
                               enum session_channel channel,
                               const uint8_t *plaintext, size_t len,
                               uint8_t *out, size_t *out_len)
{
    if (!t || !out || !out_len || (len && !plaintext))
        LOG_FAIL("session", "encrypt: null arg");
    if (len > t->tx_max_payload || len > SESSION_LARGE_MAX_PAYLOAD)
        LOG_FAIL("session", "encrypt: payload %zu exceeds record limit", len);

    /* Rekey the send direction before this frame if a threshold is crossed. */
    if (t->send_n >= SESSION_REKEY_FRAME_LIMIT ||
        t->send_bytes_epoch >= SESSION_REKEY_BYTE_LIMIT) {
        if (!rekey_direction(t->send_key, &t->send_epoch, &t->send_n,
                             &t->send_bytes_epoch))
            LOG_FAIL("session", "encrypt: send rekey failed; refusing frame");
    }

    size_t inner_len = len + 1;

    uint32_t wire_len = (uint32_t)(inner_len + SESSION_TAG_LEN); /* ciphertext incl tag */
    uint8_t nonce[12]; frame_nonce(t->send_n, nonce);
    uint8_t aad[7];    frame_aad(t->send_epoch, wire_len, aad);

    uint8_t *inner = out + SESSION_FRAME_LEN_BYTES;
    if (len) memmove(inner + 1, plaintext, len);
    inner[0] = (uint8_t)channel;
    out[0] = (uint8_t)(wire_len);
    out[1] = (uint8_t)(wire_len >> 8);
    out[2] = (uint8_t)(wire_len >> 16);
    if (!chacha20poly1305_encrypt(inner, inner_len, aad, sizeof(aad), nonce,
                                  t->send_key, inner)) {
        memory_cleanse(inner, inner_len);
        LOG_FAIL("session", "encrypt: AEAD seal failed");
    }

    *out_len = SESSION_FRAME_LEN_BYTES + wire_len;
    t->send_n++;
    t->send_bytes_epoch += inner_len;
    return true;
}

static bool recv_authenticate(const uint8_t key[32], uint32_t epoch,
                              uint64_t counter, const uint8_t *ciphertext,
                              uint32_t wire_len, uint8_t *inner)
{
    uint8_t nonce[12]; frame_nonce(counter, nonce);
    uint8_t aad[7];    frame_aad(epoch, wire_len, aad);
    return chacha20poly1305_decrypt(ciphertext, wire_len, aad, sizeof(aad),
                                   nonce, key, inner);
}

/* The first record under a new key must authenticate before the receiver
 * commits the epoch, key, or nonce reset. */
static bool recv_authenticate_rekeyed(struct session_transport *t,
                                      const uint8_t *ciphertext,
                                      uint32_t wire_len, uint8_t *inner)
{
    uint8_t key[32];
    memcpy(key, t->recv_key, sizeof(key));
    uint32_t epoch = t->recv_epoch;
    uint64_t counter = t->recv_n, bytes = t->recv_bytes_epoch;
    bool ok = rekey_direction(key, &epoch, &counter, &bytes) &&
              recv_authenticate(key, epoch, counter, ciphertext, wire_len, inner);
    if (ok) {
        memcpy(t->recv_key, key, sizeof(key));
        t->recv_epoch = epoch;
        t->recv_n = counter;
        t->recv_bytes_epoch = bytes;
    }
    memory_cleanse(key, sizeof(key));
    return ok;
}

static bool session_transport_open_inner(struct session_transport *t,
                                         const uint8_t *in, size_t in_len,
                                         uint8_t *inner, size_t *inner_len_out)
{
    if (in_len < SESSION_FRAME_LEN_BYTES + SESSION_TAG_LEN)
        LOG_FAIL("session", "decrypt: frame too short (%zu)", in_len);

    uint32_t wire_len = (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16);
    if (wire_len < SESSION_TAG_LEN)
        LOG_FAIL("session", "decrypt: length %u below tag size", wire_len);
    if ((size_t)SESSION_FRAME_LEN_BYTES + wire_len > in_len)
        LOG_FAIL("session", "decrypt: declared length %u exceeds buffer %zu", wire_len, in_len);
    size_t inner_len = wire_len - SESSION_TAG_LEN;
    if (inner_len < 1 || inner_len - 1 > t->rx_max_payload ||
        inner_len - 1 > SESSION_LARGE_MAX_PAYLOAD)
        LOG_FAIL("session", "decrypt: inner length %zu out of range", inner_len);

    const uint8_t *ciphertext = in + SESSION_FRAME_LEN_BYTES;
    bool rekey = t->recv_n >= SESSION_REKEY_FRAME_LIMIT ||
                 t->recv_bytes_epoch >= SESSION_REKEY_BYTE_LIMIT;
    bool ok = rekey ? recv_authenticate_rekeyed(t, ciphertext, wire_len, inner)
                    : recv_authenticate(t->recv_key, t->recv_epoch, t->recv_n,
                                        ciphertext, wire_len, inner);
    if (!ok) {
        LOG_FAIL("session", "decrypt: record authentication failed at n=%llu",
                 (unsigned long long)t->recv_n);
    }

    *inner_len_out = inner_len;
    t->recv_n++;
    t->recv_bytes_epoch += inner_len;
    return true;
}

bool session_transport_decrypt(struct session_transport *t,
                               enum session_channel *channel,
                               const uint8_t *in, size_t in_len,
                               uint8_t *out, size_t *out_len)
{
    if (!t || !in || !out || !out_len) LOG_FAIL("session", "decrypt: null arg");
    uint8_t inner[SESSION_LARGE_MAX_PAYLOAD + 1];
    size_t inner_len;
    if (!session_transport_open_inner(t, in, in_len, inner, &inner_len))
        return false;
    if (channel) *channel = (enum session_channel)inner[0];
    *out_len = inner_len - 1;
    if (*out_len) memcpy(out, inner + 1, *out_len);
    memory_cleanse(inner, inner_len);
    return true;
}

bool session_transport_decrypt_in_place(struct session_transport *t,
                                        enum session_channel *channel,
                                        uint8_t *frame, size_t frame_len,
                                        size_t *payload_len)
{
    if (!t || !frame || !payload_len || frame_len < SESSION_FRAME_LEN_BYTES)
        LOG_FAIL("session", "decrypt in place: invalid argument");
    uint8_t *inner = frame + SESSION_FRAME_LEN_BYTES;
    size_t inner_len;
    if (!session_transport_open_inner(t, frame, frame_len, inner, &inner_len))
        return false;
    if (channel) *channel = (enum session_channel)inner[0];
    *payload_len = inner_len - 1;
    return true;
}

void session_transport_cleanse(struct session_transport *t)
{
    if (!t) return;
    memory_cleanse(t->send_key, sizeof(t->send_key));
    memory_cleanse(t->recv_key, sizeof(t->recv_key));
}
