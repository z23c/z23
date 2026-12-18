/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: X25519 (legacy compat) and strong hash-only PQ (512-bit PSK +
 *          256-bit salt + SHA3-512 + HKDF-SHA3-256 + ChaCha20-Poly1305)
 *          private-object chunk codec. Zero lattice, zero ECC in hash-PQ. */

#include "session/mesh_private_object_crypto.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/curve25519.h"
#include "crypto/hkdf_sha3.h"
#include "crypto/sha3.h"
#include "crypto/x25519_safe.h"
#include "platform/rng.h"

#include <stdatomic.h>
#include <string.h>

static const uint8_t chunk_key_domain[] =
    "zcl.mesh.private-object.chunk.key.v1";
static const uint8_t chunk_aad_domain[] =
    "zcl.mesh.private-object.chunk.aad.v1";
static const uint8_t hash_offer_context_domain[] =
    "zcl.mesh.private-object.offer.key-context.hash-psk.v1";
static const uint8_t hash_chunk_ikm_domain[] =
    "zcl.mesh.private-object.chunk.ikm.hash-psk.v1";
static const uint8_t hash_chunk_key_domain[] =
    "zcl.mesh.private-object.chunk.key.hash-psk.v1";
static const uint8_t hash_chunk_aad_domain[] =
    "zcl.mesh.private-object.chunk.aad.hash-psk.v1";

static _Atomic int g_crypto_policy = MESH_PRIVATE_OBJECT_CRYPTO_COMPAT;

void mesh_private_object_crypto_policy_set(
    enum mesh_private_object_crypto_policy policy)
{
    int normalized = (policy == MESH_PRIVATE_OBJECT_CRYPTO_COMPAT)
        ? MESH_PRIVATE_OBJECT_CRYPTO_COMPAT
        : MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY;
    atomic_store_explicit(&g_crypto_policy, normalized, memory_order_release);
}

enum mesh_private_object_crypto_policy
mesh_private_object_crypto_policy_get(void)
{
    int raw = atomic_load_explicit(&g_crypto_policy, memory_order_acquire);
    return (raw == MESH_PRIVATE_OBJECT_CRYPTO_COMPAT)
        ? MESH_PRIVATE_OBJECT_CRYPTO_COMPAT
        : MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY;
}

static bool ranges_overlap(const void *a, size_t a_len,
                           const void *b, size_t b_len)
{
    if (!a || !b || a_len == 0 || b_len == 0)
        return false;
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t b0 = (uintptr_t)b;
    if (a0 <= b0)
        return (size_t)(b0 - a0) < a_len;
    return (size_t)(a0 - b0) < b_len;
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_v1(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes)
{
    if (!offer || !plaintext_bytes || !sealed_bytes)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    *plaintext_bytes = 0;
    *sealed_bytes = 0;
    uint8_t context[32];
    if (mesh_private_object_offer_key_context_v1(offer, context) !=
        MESH_PRIVATE_OBJECT_PROTO_OK)
        return MESH_PRIVATE_OBJECT_CHUNK_OFFER;
    memory_cleanse(context, sizeof(context));
    if (chunk_index >= offer->chunk_count)
        return MESH_PRIVATE_OBJECT_CHUNK_INDEX;
    uint64_t offset =
        (uint64_t)chunk_index * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
    if (offset >= offer->object_size_bytes)
        return MESH_PRIVATE_OBJECT_CHUNK_INDEX;
    uint64_t remaining = offer->object_size_bytes - offset;
    uint32_t plain = remaining > MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
        ? MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
        : (uint32_t)remaining;
    *plaintext_bytes = plain;
    *sealed_bytes = plain + MESH_PRIVATE_OBJECT_TAG_BYTES;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static enum mesh_private_object_chunk_error chunk_key(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t secret[32], const uint8_t peer_public[32], uint8_t out[32],
    uint8_t context[32])
{
    if (mesh_private_object_offer_key_context_v1(offer, context) !=
        MESH_PRIVATE_OBJECT_PROTO_OK)
        return MESH_PRIVATE_OBJECT_CHUNK_OFFER;
    uint8_t shared[32];
    if (!x25519_safe(shared, secret, peer_public)) {
        memory_cleanse(context, 32);
        return MESH_PRIVATE_OBJECT_CHUNK_DH;
    }
    bool derived = hkdf_sha3_256(
        context, 32, shared, sizeof(shared), chunk_key_domain,
        sizeof(chunk_key_domain) - 1u, out, 32);
    memory_cleanse(shared, sizeof(shared));
    if (!derived) {
        memory_cleanse(context, 32);
        memory_cleanse(out, 32);
        return MESH_PRIVATE_OBJECT_CHUNK_KDF;
    }
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static size_t chunk_aad(uint8_t out[sizeof(chunk_aad_domain) + 48],
                        const uint8_t context[32], uint32_t chunk_index,
                        uint32_t plain_len, uint32_t sealed_len,
                        uint32_t chunk_count)
{
    size_t off = 0;
    memcpy(out + off, chunk_aad_domain, sizeof(chunk_aad_domain));
    off += sizeof(chunk_aad_domain);
    memcpy(out + off, context, 32);
    off += 32;
    zcl_write_u32_le(out + off, chunk_index); off += 4;
    zcl_write_u32_le(out + off, plain_len); off += 4;
    zcl_write_u32_le(out + off, sealed_len); off += 4;
    zcl_write_u32_le(out + off, chunk_count); off += 4;
    return off;
}

static void chunk_nonce(uint8_t out[CHACHA20_NONCE_SIZE], uint32_t index)
{
    out[0] = 'Z'; out[1] = 'M'; out[2] = 'P'; out[3] = 'O';
    zcl_write_u64_le(out + 4, index);
}

enum mesh_private_object_chunk_error mesh_private_object_ephemeral_public_v1(
    const uint8_t source_ephemeral_secret[32], uint8_t public_out[32])
{
    if (!source_ephemeral_secret || !public_out)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    return curve25519_scalarmult_base(public_out, source_ephemeral_secret)
        ? MESH_PRIVATE_OBJECT_CHUNK_OK : MESH_PRIVATE_OBJECT_CHUNK_DH;
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t source_ephemeral_secret[32], uint32_t chunk_index,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len)
{
    if (!offer || !source_ephemeral_secret || !plaintext || !sealed ||
        !sealed_len)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    *sealed_len = 0;
    if (mesh_private_object_crypto_policy_get() !=
        MESH_PRIVATE_OBJECT_CRYPTO_COMPAT)
        return MESH_PRIVATE_OBJECT_CHUNK_POLICY;
    uint32_t expected_plain, expected_sealed;
    enum mesh_private_object_chunk_error error =
        mesh_private_object_chunk_shape_v1(
            offer, chunk_index, &expected_plain, &expected_sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    if (plaintext_len != expected_plain || sealed_cap < expected_sealed)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    uint8_t public_key[32];
    if (mesh_private_object_ephemeral_public_v1(
            source_ephemeral_secret, public_key) !=
            MESH_PRIVATE_OBJECT_CHUNK_OK ||
        memcmp(public_key, offer->ephemeral_x25519_pubkey, 32) != 0) {
        memory_cleanse(public_key, sizeof(public_key));
        return MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH;
    }
    memory_cleanse(public_key, sizeof(public_key));
    uint8_t key[32], context[32], nonce[CHACHA20_NONCE_SIZE];
    error = chunk_key(offer, source_ephemeral_secret,
                      offer->target_noise_static, key, context);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    uint8_t aad[sizeof(chunk_aad_domain) + 48];
    size_t aad_len = chunk_aad(aad, context, chunk_index, expected_plain,
                               expected_sealed, offer->chunk_count);
    chunk_nonce(nonce, chunk_index);
    bool ok = chacha20poly1305_encrypt(
        plaintext, plaintext_len, aad, aad_len, nonce, key, sealed);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(context, sizeof(context));
    memory_cleanse(nonce, sizeof(nonce));
    memory_cleanse(aad, sizeof(aad));
    if (!ok)
        return MESH_PRIVATE_OBJECT_CHUNK_AUTH;
    *sealed_len = expected_sealed;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_open_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t target_noise_static_secret[32], uint32_t chunk_index,
    const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len)
{
    if (!offer || !target_noise_static_secret || !sealed || !plaintext ||
        !plaintext_len)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    *plaintext_len = 0;
    if (mesh_private_object_crypto_policy_get() !=
        MESH_PRIVATE_OBJECT_CRYPTO_COMPAT)
        return MESH_PRIVATE_OBJECT_CHUNK_POLICY;
    uint32_t expected_plain, expected_sealed;
    enum mesh_private_object_chunk_error error =
        mesh_private_object_chunk_shape_v1(
            offer, chunk_index, &expected_plain, &expected_sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    if (sealed_len != expected_sealed || plaintext_cap < expected_plain)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    uint8_t public_key[32];
    if (!curve25519_scalarmult_base(
            public_key, target_noise_static_secret) ||
        memcmp(public_key, offer->target_noise_static, 32) != 0) {
        memory_cleanse(public_key, sizeof(public_key));
        return MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH;
    }
    memory_cleanse(public_key, sizeof(public_key));
    uint8_t key[32], context[32], nonce[CHACHA20_NONCE_SIZE];
    error = chunk_key(offer, target_noise_static_secret,
                      offer->ephemeral_x25519_pubkey, key, context);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    uint8_t aad[sizeof(chunk_aad_domain) + 48];
    size_t aad_len = chunk_aad(aad, context, chunk_index, expected_plain,
                               expected_sealed, offer->chunk_count);
    chunk_nonce(nonce, chunk_index);
    bool ok = chacha20poly1305_decrypt(
        sealed, sealed_len, aad, aad_len, nonce, key, plaintext);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(context, sizeof(context));
    memory_cleanse(nonce, sizeof(nonce));
    memory_cleanse(aad, sizeof(aad));
    if (!ok) {
        memory_cleanse(plaintext, expected_plain);
        return MESH_PRIVATE_OBJECT_CHUNK_AUTH;
    }
    *plaintext_len = expected_plain;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static bool hash_offer_geometry_ok(
    const struct mesh_private_object_offer_v1 *offer)
{
    if (offer->object_size_bytes == 0 ||
        offer->object_size_bytes > MESH_PRIVATE_OBJECT_MAX_OBJECT_BYTES)
        return false;
    uint32_t expected_chunks = (uint32_t)(
        offer->object_size_bytes / MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES +
        (offer->object_size_bytes % MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES !=
         0));
    uint64_t expected_ct = offer->object_size_bytes +
        (uint64_t)expected_chunks * MESH_PRIVATE_OBJECT_TAG_BYTES;
    if (offer->ciphertext_size_bytes != expected_ct ||
        offer->ciphertext_size_bytes >
            MESH_PRIVATE_OBJECT_MAX_CIPHERTEXT_BYTES)
        return false;
    return offer->chunk_size == MESH_PRIVATE_OBJECT_CHUNK_BYTES &&
           offer->chunk_count == expected_chunks;
}

static bool hash_offer_validate(
    const struct mesh_private_object_offer_v1 *offer)
{
    if (offer->version != MESH_PRIVATE_OBJECT_PROTO_VERSION ||
        offer->flags != MESH_PRIVATE_OBJECT_FLAGS_NONE ||
        offer->connection_generation == 0)
        return false;
    const uint8_t *required[] = {
        offer->network_genesis, offer->pairing_id,
        offer->source_master_pubkey, offer->target_master_pubkey,
        offer->plaintext_root,
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++)
        if (!zcl_bytes_any_set(required[i], 32))
            return false;
    if (offer->issued_unix == 0 ||
        offer->expires_unix <= offer->issued_unix ||
        offer->expires_unix - offer->issued_unix >
            MESH_PRIVATE_OBJECT_MAX_LIFETIME_SECONDS)
        return false;
    if ((offer->deny_mask & MESH_PRIVATE_OBJECT_DENY_REQUIRED) !=
            MESH_PRIVATE_OBJECT_DENY_REQUIRED ||
        (offer->deny_mask & ~MESH_PRIVATE_OBJECT_DENY_KNOWN) != 0)
        return false;
    return hash_offer_geometry_ok(offer);
}

static void hash_offer_context(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint8_t context[SHA3_512_OUTPUT_SIZE])
{
    uint8_t fields[36];
    zcl_write_u16_le(fields, offer->version);
    zcl_write_u16_le(fields + 2, offer->flags);
    zcl_write_u64_le(fields + 4, offer->object_size_bytes);
    zcl_write_u64_le(fields + 12, offer->ciphertext_size_bytes);
    zcl_write_u32_le(fields + 20, offer->chunk_size);
    zcl_write_u32_le(fields + 24, offer->chunk_count);
    zcl_write_u64_le(fields + 28, offer->deny_mask);
    struct sha3_512_ctx sha;
    sha3_512_init(&sha);
    sha3_512_write(&sha, hash_offer_context_domain,
                   sizeof(hash_offer_context_domain));
    sha3_512_write(&sha, offer->network_genesis, 32);
    sha3_512_write(&sha, offer->pairing_id, 32);
    sha3_512_write(&sha, offer->source_master_pubkey, 32);
    sha3_512_write(&sha, offer->source_noise_static, 32);
    sha3_512_write(&sha, offer->target_master_pubkey, 32);
    sha3_512_write(&sha, offer->target_noise_static, 32);
    sha3_512_write(&sha, offer->plaintext_root, 32);
    sha3_512_write(&sha, object_salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES);
    sha3_512_write(&sha, fields, sizeof(fields));
    sha3_512_finalize(&sha, context);
    memory_cleanse(&sha, sizeof(sha));
    memory_cleanse(fields, sizeof(fields));
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_hash_v1(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes)
{
    if (!offer || !plaintext_bytes || !sealed_bytes)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    if (ranges_overlap(plaintext_bytes, sizeof(*plaintext_bytes),
                       sealed_bytes, sizeof(*sealed_bytes)) ||
        ranges_overlap(plaintext_bytes, sizeof(*plaintext_bytes),
                       offer, sizeof(*offer)) ||
        ranges_overlap(sealed_bytes, sizeof(*sealed_bytes),
                       offer, sizeof(*offer)))
        return MESH_PRIVATE_OBJECT_CHUNK_OVERLAP;
    *plaintext_bytes = 0;
    *sealed_bytes = 0;
    if (!hash_offer_validate(offer))
        return MESH_PRIVATE_OBJECT_CHUNK_OFFER;
    if (chunk_index >= offer->chunk_count)
        return MESH_PRIVATE_OBJECT_CHUNK_INDEX;
    uint64_t offset =
        (uint64_t)chunk_index * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
    if (offset >= offer->object_size_bytes)
        return MESH_PRIVATE_OBJECT_CHUNK_INDEX;
    uint64_t remaining = offer->object_size_bytes - offset;
    uint32_t plain = remaining > MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
        ? MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
        : (uint32_t)remaining;
    *plaintext_bytes = plain;
    *sealed_bytes = plain + MESH_PRIVATE_OBJECT_TAG_BYTES;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static enum mesh_private_object_chunk_error hash_fill_nonzero(
    uint8_t *out, size_t len)
{
    if (!out)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    if (!rng_fill(out, len) || !zcl_bytes_any_set(out, len)) {
        memory_cleanse(out, len);
        return MESH_PRIVATE_OBJECT_CHUNK_RNG;
    }
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

enum mesh_private_object_chunk_error mesh_private_object_hash_psk_generate(
    uint8_t psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES])
{
    return hash_fill_nonzero(psk, MESH_PRIVATE_OBJECT_HASH_PSK_BYTES);
}

enum mesh_private_object_chunk_error mesh_private_object_hash_salt_generate(
    uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES])
{
    return hash_fill_nonzero(object_salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES);
}

static size_t hash_chunk_aad(
    uint8_t out[sizeof(hash_chunk_aad_domain) + SHA3_512_OUTPUT_SIZE +
                MESH_PRIVATE_OBJECT_HASH_SALT_BYTES + 16u],
    const uint8_t context[SHA3_512_OUTPUT_SIZE],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint32_t chunk_index, uint32_t plain_len, uint32_t sealed_len,
    uint32_t chunk_count)
{
    size_t off = 0;
    memcpy(out + off, hash_chunk_aad_domain, sizeof(hash_chunk_aad_domain));
    off += sizeof(hash_chunk_aad_domain);
    memcpy(out + off, context, SHA3_512_OUTPUT_SIZE);
    off += SHA3_512_OUTPUT_SIZE;
    memcpy(out + off, object_salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES);
    off += MESH_PRIVATE_OBJECT_HASH_SALT_BYTES;
    zcl_write_u32_le(out + off, chunk_index); off += 4;
    zcl_write_u32_le(out + off, plain_len); off += 4;
    zcl_write_u32_le(out + off, sealed_len); off += 4;
    zcl_write_u32_le(out + off, chunk_count); off += 4;
    return off;
}

static void hash_chunk_nonce(uint8_t out[CHACHA20_NONCE_SIZE], uint32_t index)
{
    out[0] = 'Z'; out[1] = 'M'; out[2] = 'P'; out[3] = 'H';
    zcl_write_u64_le(out + 4, index);
}

static bool hash_chunk_key(
    const uint8_t context[SHA3_512_OUTPUT_SIZE],
    const uint8_t paired_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint8_t out[32])
{
    uint8_t ikm[SHA3_512_OUTPUT_SIZE];
    struct sha3_512_ctx sha;
    sha3_512_init(&sha);
    sha3_512_write(&sha, hash_chunk_ikm_domain, sizeof(hash_chunk_ikm_domain));
    sha3_512_write(&sha, paired_psk, MESH_PRIVATE_OBJECT_HASH_PSK_BYTES);
    sha3_512_write(&sha, object_salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES);
    sha3_512_write(&sha, context, SHA3_512_OUTPUT_SIZE);
    sha3_512_finalize(&sha, ikm);
    memory_cleanse(&sha, sizeof(sha));
    bool derived = hkdf_sha3_256(
        context, SHA3_512_OUTPUT_SIZE, ikm, sizeof(ikm),
        hash_chunk_key_domain, sizeof(hash_chunk_key_domain) - 1u, out, 32);
    memory_cleanse(ikm, sizeof(ikm));
    if (!derived)
        memory_cleanse(out, 32);
    return derived;
}

static bool hash_io_overlaps(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *paired_psk, const uint8_t *object_salt,
    const uint8_t *in_buf, size_t in_len,
    const void *out_buf, size_t out_len)
{
    return ranges_overlap(out_buf, out_len, offer, sizeof(*offer)) ||
           ranges_overlap(out_buf, out_len, paired_psk,
                          MESH_PRIVATE_OBJECT_HASH_PSK_BYTES) ||
           ranges_overlap(out_buf, out_len, object_salt,
                          MESH_PRIVATE_OBJECT_HASH_SALT_BYTES) ||
           ranges_overlap(out_buf, out_len, in_buf, in_len);
}

static enum mesh_private_object_chunk_error hash_chunk_validate_keys(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *paired_psk, const uint8_t *object_salt,
    const uint8_t *in_buf, size_t want_in, uint8_t *out_buf, size_t want_out)
{
    if (hash_io_overlaps(offer, paired_psk, object_salt, in_buf, want_in,
                         out_buf, want_out))
        return MESH_PRIVATE_OBJECT_CHUNK_OVERLAP;
    if (!zcl_bytes_any_set(paired_psk, MESH_PRIVATE_OBJECT_HASH_PSK_BYTES) ||
        !zcl_bytes_any_set(object_salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES))
        return MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static enum mesh_private_object_chunk_error hash_chunk_validate(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *paired_psk, const uint8_t *object_salt,
    uint32_t chunk_index, const uint8_t *in_buf, size_t in_len,
    uint8_t *out_buf, size_t out_cap, size_t *out_len,
    bool is_seal, uint32_t *expected_plain, uint32_t *expected_sealed)
{
    if (!offer || !paired_psk || !object_salt || !in_buf || !out_buf ||
        !out_len)
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    if (hash_io_overlaps(offer, paired_psk, object_salt, in_buf, in_len,
                         out_len, sizeof(*out_len)) ||
        ranges_overlap(out_len, sizeof(*out_len), out_buf, out_cap))
        return MESH_PRIVATE_OBJECT_CHUNK_OVERLAP;
    *out_len = 0;
    enum mesh_private_object_chunk_error error =
        mesh_private_object_chunk_shape_hash_v1(
            offer, chunk_index, expected_plain, expected_sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    size_t want_in = is_seal ? *expected_plain : *expected_sealed;
    size_t want_out = is_seal ? *expected_sealed : *expected_plain;
    if (in_len != want_in || out_cap < want_out)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    return hash_chunk_validate_keys(offer, paired_psk, object_salt,
                                    in_buf, want_in, out_buf, want_out);
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_hash_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t paired_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint32_t chunk_index, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len)
{
    uint32_t expected_plain = 0, expected_sealed = 0;
    enum mesh_private_object_chunk_error error = hash_chunk_validate(
        offer, paired_psk, object_salt, chunk_index, plaintext, plaintext_len,
        sealed, sealed_cap, sealed_len, true, &expected_plain,
        &expected_sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    uint8_t context[SHA3_512_OUTPUT_SIZE], key[32], nonce[CHACHA20_NONCE_SIZE];
    hash_offer_context(offer, object_salt, context);
    if (!hash_chunk_key(context, paired_psk, object_salt, key)) {
        memory_cleanse(context, sizeof(context));
        return MESH_PRIVATE_OBJECT_CHUNK_KDF;
    }
    uint8_t aad[sizeof(hash_chunk_aad_domain) + SHA3_512_OUTPUT_SIZE +
                MESH_PRIVATE_OBJECT_HASH_SALT_BYTES + 16u];
    size_t aad_len = hash_chunk_aad(aad, context, object_salt, chunk_index,
                                    expected_plain, expected_sealed,
                                    offer->chunk_count);
    hash_chunk_nonce(nonce, chunk_index);
    bool ok = chacha20poly1305_encrypt(
        plaintext, plaintext_len, aad, aad_len, nonce, key, sealed);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(context, sizeof(context));
    memory_cleanse(nonce, sizeof(nonce));
    memory_cleanse(aad, sizeof(aad));
    if (!ok) {
        memory_cleanse(sealed, expected_sealed);
        return MESH_PRIVATE_OBJECT_CHUNK_AUTH;
    }
    *sealed_len = expected_sealed;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_open_hash_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t paired_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint32_t chunk_index, const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len)
{
    uint32_t expected_plain = 0, expected_sealed = 0;
    enum mesh_private_object_chunk_error error = hash_chunk_validate(
        offer, paired_psk, object_salt, chunk_index, sealed, sealed_len,
        plaintext, plaintext_cap, plaintext_len, false, &expected_plain,
        &expected_sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    uint8_t context[SHA3_512_OUTPUT_SIZE], key[32], nonce[CHACHA20_NONCE_SIZE];
    hash_offer_context(offer, object_salt, context);
    if (!hash_chunk_key(context, paired_psk, object_salt, key)) {
        memory_cleanse(context, sizeof(context));
        return MESH_PRIVATE_OBJECT_CHUNK_KDF;
    }
    uint8_t aad[sizeof(hash_chunk_aad_domain) + SHA3_512_OUTPUT_SIZE +
                MESH_PRIVATE_OBJECT_HASH_SALT_BYTES + 16u];
    size_t aad_len = hash_chunk_aad(aad, context, object_salt, chunk_index,
                                    expected_plain, expected_sealed,
                                    offer->chunk_count);
    hash_chunk_nonce(nonce, chunk_index);
    bool ok = chacha20poly1305_decrypt(
        sealed, sealed_len, aad, aad_len, nonce, key, plaintext);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(context, sizeof(context));
    memory_cleanse(nonce, sizeof(nonce));
    memory_cleanse(aad, sizeof(aad));
    if (!ok) {
        memory_cleanse(plaintext, expected_plain);
        return MESH_PRIVATE_OBJECT_CHUNK_AUTH;
    }
    *plaintext_len = expected_plain;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

/* V2 deliberately excludes ciphertext_root, request_id and signature: these
 * are finalized after encryption. A fresh salt is mandatory for each offer;
 * callers must never reseal different plaintext under the same offer/salt. */
static const uint8_t v2_aad_domain[] = "zcl.mesh.private-object.chunk.aad.v2";
static const uint8_t v2_kdf_domain[] = "zcl.mesh.private-object.chunk.kdf.v2";
#define V2_AAD_BYTES (sizeof(v2_aad_domain) + 64u + 32u + 12u)

struct v2_io {
    const struct mesh_private_object_offer_v1 *offer;
    const uint8_t *psk, *salt, *input;
    size_t psk_len, input_len;
    uint8_t *output;
    size_t output_cap;
    size_t *output_len;
};

enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_v2(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes)
{
    return mesh_private_object_chunk_shape_hash_v1(
        offer, chunk_index, plaintext_bytes, sealed_bytes);
}

static bool v2_output_overlap(const struct v2_io *io,
                              const void *out, size_t len)
{
    return ranges_overlap(out, len, io->offer, sizeof(*io->offer)) ||
        ranges_overlap(out, len, io->psk,
                       io->psk_len > MESH_PRIVATE_OBJECT_HASH_PSK_BYTES
                           ? MESH_PRIVATE_OBJECT_HASH_PSK_BYTES : io->psk_len) ||
        ranges_overlap(out, len, io->salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES) ||
        ranges_overlap(out, len, io->input, io->input_len);
}

static bool v2_has_null(const struct v2_io *io)
{
    return !io->offer || !io->psk || !io->salt || !io->input ||
        !io->output || !io->output_len;
}

static enum mesh_private_object_chunk_error v2_validate_keys(
    const struct v2_io *io)
{
    if (v2_output_overlap(io, io->output, io->output_cap))
        return MESH_PRIVATE_OBJECT_CHUNK_OVERLAP;
    if (!zcl_bytes_any_set(io->psk, io->psk_len) ||
        !zcl_bytes_any_set(io->salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES))
        return MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

static enum mesh_private_object_chunk_error v2_validate(
    const struct v2_io *io, uint32_t index, bool seal,
    uint32_t *plain, uint32_t *sealed)
{
    if (v2_has_null(io))
        return MESH_PRIVATE_OBJECT_CHUNK_NULL;
    if (io->output_cap > MESH_PRIVATE_OBJECT_CHUNK_BYTES)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    if (v2_output_overlap(io, io->output_len, sizeof(*io->output_len)) ||
        ranges_overlap(io->output_len, sizeof(*io->output_len),
                       io->output, io->output_cap))
        return MESH_PRIVATE_OBJECT_CHUNK_OVERLAP;
    *io->output_len = 0;
    if (io->psk_len < 32u || io->psk_len > MESH_PRIVATE_OBJECT_HASH_PSK_BYTES)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    enum mesh_private_object_chunk_error error =
        mesh_private_object_chunk_shape_v2(io->offer, index, plain, sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    size_t want_in = seal ? *plain : *sealed;
    size_t want_out = seal ? *sealed : *plain;
    if (io->input_len != want_in || io->output_cap < want_out)
        return MESH_PRIVATE_OBJECT_CHUNK_SIZE;
    return v2_validate_keys(io);
}

static void v2_offer_context(const struct v2_io *io, uint8_t out[64])
{
    uint8_t stable[64], fields[32];
    hash_offer_context(io->offer, io->salt, stable);
    zcl_write_u64_le(fields, io->offer->connection_generation);
    zcl_write_u64_le(fields + 8, io->offer->pairing_revocation_generation);
    zcl_write_u64_le(fields + 16, io->offer->issued_unix);
    zcl_write_u64_le(fields + 24, io->offer->expires_unix);
    struct sha3_512_ctx sha;
    sha3_512_init(&sha);
    sha3_512_write(&sha, v2_aad_domain, sizeof(v2_aad_domain));
    sha3_512_write(&sha, stable, sizeof(stable));
    sha3_512_write(&sha, fields, sizeof(fields));
    sha3_512_write(&sha, io->offer->grant_id, 32);
    sha3_512_write(&sha, io->offer->source_online_pubkey, 32);
    sha3_512_write(&sha, io->offer->transcript_hash, 32);
    sha3_512_finalize(&sha, out);
    memory_cleanse(&sha, sizeof(sha));
    memory_cleanse(stable, sizeof(stable));
    memory_cleanse(fields, sizeof(fields));
}

static void v2_aad(const struct v2_io *io, uint32_t index,
                   uint32_t plain, uint8_t out[V2_AAD_BYTES])
{
    size_t pos = sizeof(v2_aad_domain);
    memcpy(out, v2_aad_domain, pos);
    v2_offer_context(io, out + pos);
    pos += 64;
    memcpy(out + pos, io->salt, MESH_PRIVATE_OBJECT_HASH_SALT_BYTES);
    pos += MESH_PRIVATE_OBJECT_HASH_SALT_BYTES;
    zcl_write_u32_le(out + pos, index);
    zcl_write_u32_le(out + pos + 4, io->offer->chunk_count);
    zcl_write_u32_le(out + pos + 8, plain);
}

static void v2_derive(const struct v2_io *io, const uint8_t aad[V2_AAD_BYTES],
                      uint8_t label, uint8_t *out, size_t len)
{
    uint8_t digest[SHA3_512_OUTPUT_SIZE];
    uint8_t psk_len = (uint8_t)io->psk_len;
    struct sha3_512_ctx sha;
    sha3_512_init(&sha);
    sha3_512_write(&sha, v2_kdf_domain, sizeof(v2_kdf_domain));
    sha3_512_write(&sha, &label, 1);
    sha3_512_write(&sha, &psk_len, 1);
    sha3_512_write(&sha, io->psk, io->psk_len);
    sha3_512_write(&sha, aad, V2_AAD_BYTES);
    sha3_512_finalize(&sha, digest);
    memcpy(out, digest, len);
    memory_cleanse(digest, sizeof(digest));
    memory_cleanse(&sha, sizeof(sha));
}

static enum mesh_private_object_chunk_error v2_crypt(
    const struct v2_io *io, uint32_t index, bool seal)
{
    uint32_t plain = 0, sealed = 0;
    enum mesh_private_object_chunk_error error =
        v2_validate(io, index, seal, &plain, &sealed);
    if (error != MESH_PRIVATE_OBJECT_CHUNK_OK)
        return error;
    uint8_t aad[V2_AAD_BYTES], key[32], nonce[CHACHA20_NONCE_SIZE];
    v2_aad(io, index, plain, aad);
    v2_derive(io, aad, 1, key, sizeof(key));
    v2_derive(io, aad, 2, nonce, sizeof(nonce));
    bool ok = seal
        ? chacha20poly1305_encrypt(io->input, io->input_len, aad, sizeof(aad),
                                   nonce, key, io->output)
        : chacha20poly1305_decrypt(io->input, io->input_len, aad, sizeof(aad),
                                   nonce, key, io->output);
    memory_cleanse(key, sizeof(key));
    memory_cleanse(nonce, sizeof(nonce));
    memory_cleanse(aad, sizeof(aad));
    size_t len = seal ? sealed : plain;
    if (!ok) {
        memory_cleanse(io->output, len);
        return MESH_PRIVATE_OBJECT_CHUNK_AUTH;
    }
    *io->output_len = len;
    return MESH_PRIVATE_OBJECT_CHUNK_OK;
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_v2(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *psk, size_t psk_len, const uint8_t offer_salt[32],
    uint32_t chunk_index, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len)
{
    const struct v2_io io = {offer, psk, offer_salt, plaintext, psk_len,
                             plaintext_len, sealed, sealed_cap, sealed_len};
    return v2_crypt(&io, chunk_index, true);
}

enum mesh_private_object_chunk_error mesh_private_object_chunk_open_v2(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *psk, size_t psk_len, const uint8_t offer_salt[32],
    uint32_t chunk_index, const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len)
{
    const struct v2_io io = {offer, psk, offer_salt, sealed, psk_len,
                             sealed_len, plaintext, plaintext_cap, plaintext_len};
    return v2_crypt(&io, chunk_index, false);
}
