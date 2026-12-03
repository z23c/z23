/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: Zero-allocation HASH_PQ_ONLY SHAKE256 KDF and keyed MAC framing. */
#include "util/shake_kdf.h"
#include "sha3/sha3.h"
#include "base/serialize_le.h"
#include <string.h>

static void kdf_wipe(void *pointer, size_t length)
{
    volatile uint8_t *bytes = pointer;
    while (length--) *bytes++ = 0;
}
static bool kdf_domain_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        c == '.' || c == '_' || c == ':' || c == '-';
}
bool zcl_shake_kdf_domain_valid(const char *domain)
{
    if (!domain) return false;
    for (size_t i = 0; i <= 64; ++i) {
        if (!domain[i]) return i != 0;
        if (i == 64 || !kdf_domain_byte((unsigned char)domain[i])) return false;
    }
    return false;
}
static bool kdf_refuse(uint8_t *out, size_t length)
{
    if (out) kdf_wipe(out, length);
    return false;
}
/* SHA3-256 and SHAKE256 share the 136-byte rate and streaming absorb
 * representation. Only final padding differs (SHAKE uses FIPS 202 0x1f). */
static void kdf_length(struct sha3_256_ctx *ctx, size_t length)
{
    uint8_t encoded[8];
    zcl_write_u64_le(encoded, (uint64_t)length);
    sha3_256_write(ctx, encoded, sizeof(encoded));
}
static void kdf_field(struct sha3_256_ctx *ctx, const uint8_t *data, size_t length)
{
    kdf_length(ctx, length);
    if (length) sha3_256_write(ctx, data, length);
}
static void kdf_begin(struct sha3_256_ctx *ctx, const char prefix[20], const char *domain)
{
    uint8_t length = (uint8_t)strlen(domain);
    sha3_256_init(ctx);
    sha3_256_write(ctx, (const uint8_t *)prefix, 20); /* includes NUL */
    sha3_256_write(ctx, &length, 1);
    sha3_256_write(ctx, (const uint8_t *)domain, length);
}
static void kdf_finish(struct sha3_256_ctx *ctx, uint8_t *out, size_t length)
{
    memset(ctx->buffer + ctx->bufsize, 0, sizeof(ctx->buffer) - ctx->bufsize);
    ctx->buffer[ctx->bufsize] ^= 0x1f;
    ctx->state[ctx->pos] ^= zcl_read_u64_le(ctx->buffer);
    ctx->state[16] ^= UINT64_C(0x8000000000000000);
    sha3_keccakf_scalar(ctx->state);
    for (size_t i = 0; i < length; ++i) {
        size_t offset = i % 136;
        if (i && !offset) sha3_keccakf_scalar(ctx->state);
        out[i] = (uint8_t)(ctx->state[offset / 8] >> (8 * (offset % 8)));
    }
    kdf_wipe(ctx, sizeof(*ctx));
}
bool zcl_shake_kdf_derive(const char *domain,
    const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
    const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
    if (!zcl_shake_kdf_domain_valid(domain) || !ikm || !ikm_len)
        return kdf_refuse(out, out_len);
    if ((!salt && salt_len) || (!info && info_len) || !out || !out_len)
        return kdf_refuse(out, out_len);
    static_assert(sizeof(size_t) <= sizeof(uint64_t), "v1 lengths fit le64");
    struct sha3_256_ctx ctx;
    kdf_begin(&ctx, "z23.shake256.kdf.v1", domain);
    kdf_field(&ctx, salt, salt_len);
    kdf_field(&ctx, ikm, ikm_len);
    kdf_field(&ctx, info, info_len);
    kdf_length(&ctx, out_len);
    kdf_finish(&ctx, out, out_len);
    return true;
}
bool zcl_shake_mac_compute(const char *domain,
    const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
    uint8_t out_tag[32])
{
    if (!zcl_shake_kdf_domain_valid(domain) || !key || key_len < 16 ||
        (!msg && msg_len) || !out_tag) return kdf_refuse(out_tag, 32);
    struct sha3_256_ctx ctx;
    kdf_begin(&ctx, "z23.shake256.mac.v1", domain);
    kdf_field(&ctx, key, key_len);
    kdf_field(&ctx, msg, msg_len);
    kdf_finish(&ctx, out_tag, 32);
    return true;
}
bool zcl_shake_mac_verify(const char *domain,
    const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
    const uint8_t expected_tag[32])
{
    uint8_t tag[32];
    if (!expected_tag) return false;
    bool valid = zcl_shake_mac_compute(domain, key, key_len, msg, msg_len, tag);
    volatile unsigned difference = 0;
    for (size_t i = 0; i < sizeof(tag); ++i) difference |= tag[i] ^ expected_tag[i];
    kdf_wipe(tag, sizeof(tag));
    return valid && difference == 0;
}
