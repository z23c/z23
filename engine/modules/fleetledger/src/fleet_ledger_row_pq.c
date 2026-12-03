/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Pure hash-based post-quantum fleet ledger row codec, signer and verifier
 * (FIPS 205 SLH-DSA-SHAKE-192s + SHA3-256). Zero ECC, zero lattice. */

#include "fleetledger/fleet_ledger_row_pq.h"
#include "fleet_ledger_row_priv.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdint.h>
#include <string.h>

static_assert(ZCL_FLEET_PQ_PK_BYTES == 48u,
              "SLH-DSA-SHAKE-192s public key must be 48 bytes");
static_assert(ZCL_FLEET_PQ_SK_BYTES == 96u,
              "SLH-DSA-SHAKE-192s secret key must be 96 bytes");
static_assert(ZCL_FLEET_PQ_SIG_BYTES == 16224u,
              "SLH-DSA-SHAKE-192s signature must be 16224 bytes");
static_assert(sizeof(ZCL_FLEET_ROW_PQ_DOMAIN) - 1u <=
                  (size_t)ZCL_SLHDSA_MAX_CONTEXT_SIZE,
              "PQ row domain must fit FIPS 205 context limit");

static bool pq_ranges_overlap(const void *a, size_t a_len, const void *b,
                              size_t b_len)
{
    if (!a || !b || a_len == 0u || b_len == 0u)
        return false;
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t b0 = (uintptr_t)b;
    if (a0 <= b0)
        return (b0 - a0) < a_len;
    return (a0 - b0) < b_len;
}

static bool pq_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

void zcl_fleet_pq_box_id(const uint8_t master_pk[ZCL_FLEET_PQ_PK_BYTES],
                         uint8_t out[ZCL_FLEET_ID_BYTES])
{
    if (!out)
        return;
    if (!master_pk) {
        memset(out, 0, ZCL_FLEET_ID_BYTES);
        return;
    }
    const uint8_t alg = (uint8_t)ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S;
    uint8_t digest[ZCL_FLEET_ID_BYTES];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)ZCL_FLEET_PQ_BOX_ID_DOMAIN,
                   sizeof(ZCL_FLEET_PQ_BOX_ID_DOMAIN));
    sha3_256_write(&ctx, &alg, 1u);
    sha3_256_write(&ctx, master_pk, ZCL_FLEET_PQ_PK_BYTES);
    sha3_256_finalize(&ctx, digest);
    memcpy(out, digest, ZCL_FLEET_ID_BYTES);
}

enum zcl_fleet_status zcl_fleet_pq_keygen(uint8_t pk[ZCL_FLEET_PQ_PK_BYTES],
                                          uint8_t sk[ZCL_FLEET_PQ_SK_BYTES],
                                          zcl_slhdsa_random_fn random,
                                          void *random_ctx)
{
    if (!pk || !sk || !random) {
        if (pk)
            memory_cleanse(pk, ZCL_FLEET_PQ_PK_BYTES);
        if (sk)
            memory_cleanse(sk, ZCL_FLEET_PQ_SK_BYTES);
        return ZCL_FLEET_ARGUMENT;
    }
    if (pq_ranges_overlap(pk, ZCL_FLEET_PQ_PK_BYTES, sk,
                          ZCL_FLEET_PQ_SK_BYTES)) {
        memory_cleanse(pk, ZCL_FLEET_PQ_PK_BYTES);
        memory_cleanse(sk, ZCL_FLEET_PQ_SK_BYTES);
        return ZCL_FLEET_ARGUMENT;
    }
    enum zcl_slhdsa_status st = zcl_slhdsa_keygen(
        ZCL_SLHDSA_SHAKE_192S, random, random_ctx, pk, ZCL_FLEET_PQ_PK_BYTES,
        sk, ZCL_FLEET_PQ_SK_BYTES);
    if (st != ZCL_SLHDSA_OK) {
        memory_cleanse(pk, ZCL_FLEET_PQ_PK_BYTES);
        memory_cleanse(sk, ZCL_FLEET_PQ_SK_BYTES);
        return st == ZCL_SLHDSA_ERR_RANDOM ? ZCL_FLEET_IO : ZCL_FLEET_ARGUMENT;
    }
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status
zcl_fleet_row_pq_validate(const struct zcl_fleet_row_pq *row)
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    if (row->version != ZCL_FLEET_ROW_PQ_VERSION ||
        row->alg != ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S)
        return ZCL_FLEET_MALFORMED;
    uint8_t derived[ZCL_FLEET_ID_BYTES];
    zcl_fleet_pq_box_id(row->signer_pk, derived);
    if (!pq_ct_memeq(derived, row->box_id, sizeof derived))
        return ZCL_FLEET_NOT_OWNER;
    const struct zcl_fleet_row_fields fields = {
        .seq = row->seq,
        .kind = row->kind,
        .subject = row->subject,
        .pair_count = row->pair_count,
        .note_len = row->note_len,
        .story_len = row->story_len,
        .pair = row->pair,
        .note = row->note,
        .story = row->story,
    };
    return zcl_fleet_row_validate_fields(&fields);
}

static size_t row_pq_body_bytes(const struct zcl_fleet_row_pq *row)
{
    return ZCL_FLEET_ROW_PQ_HEAD_BYTES +
           (size_t)row->pair_count * ZCL_FLEET_ROW_PAIR_BYTES +
           (size_t)row->note_len + (size_t)row->story_len;
}

static size_t row_pq_write_body(const struct zcl_fleet_row_pq *row,
                                uint8_t *out)
{
    size_t n = 0u;
    out[n++] = row->version;
    out[n++] = row->alg;
    out[n++] = row->kind;
    out[n++] = (uint8_t)(row->subject >> 8);
    out[n++] = (uint8_t)(row->subject & 0xffu);
    out[n++] = row->pair_count;
    out[n++] = row->note_len;
    out[n++] = row->story_len;
    zcl_write_u64_be(out + n, row->seq);
    n += 8u;
    zcl_write_u64_be(out + n, (uint64_t)row->ts_unix);
    n += 8u;
    memcpy(out + n, row->box_id, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out + n, row->signer_pk, ZCL_FLEET_PQ_PK_BYTES);
    n += ZCL_FLEET_PQ_PK_BYTES;
    memcpy(out + n, row->prev_hash, ZCL_FLEET_HASH_BYTES);
    n += ZCL_FLEET_HASH_BYTES;
    for (size_t i = 0u; i < row->pair_count; i++) {
        out[n++] = row->pair[i].key;
        zcl_write_u64_be(out + n, (uint64_t)row->pair[i].value);
        n += 8u;
    }
    if (row->note_len > 0u) {
        memcpy(out + n, row->note, row->note_len);
        n += row->note_len;
    }
    if (row->story_len > 0u) {
        memcpy(out + n, row->story, row->story_len);
        n += row->story_len;
    }
    return n;
}

size_t zcl_fleet_row_pq_encode(const struct zcl_fleet_row_pq *row, uint8_t *out,
                               size_t cap)
{
    if (!row || !out || zcl_fleet_row_pq_validate(row) != ZCL_FLEET_OK)
        return 0u;
    size_t body = row_pq_body_bytes(row);
    size_t total = body + ZCL_FLEET_PQ_SIG_BYTES;
    if (cap < total || pq_ranges_overlap(row, sizeof(*row), out, total))
        return 0u;
    size_t n = row_pq_write_body(row, out);
    memcpy(out + n, row->sig, ZCL_FLEET_PQ_SIG_BYTES);
    return n + ZCL_FLEET_PQ_SIG_BYTES;
}

static enum zcl_fleet_status
row_pq_decode_counts(const uint8_t *in, struct zcl_fleet_row_pq *out)
{
    out->version = in[0];
    out->alg = in[1];
    out->kind = in[2];
    out->subject = (uint16_t)(((uint16_t)in[3] << 8) | (uint16_t)in[4]);
    out->pair_count = in[5];
    out->note_len = in[6];
    out->story_len = in[7];
    if (out->pair_count > ZCL_FLEET_PAIRS_MAX ||
        out->note_len > ZCL_FLEET_NOTE_MAX ||
        out->story_len > ZCL_FLEET_STORY_MAX)
        return ZCL_FLEET_MALFORMED;
    return ZCL_FLEET_OK;
}

static void row_pq_decode_tail(const uint8_t *in, struct zcl_fleet_row_pq *out)
{
    size_t n = 8u;
    out->seq = zcl_read_u64_be(in + n);
    n += 8u;
    out->ts_unix = (int64_t)zcl_read_u64_be(in + n);
    n += 8u;
    memcpy(out->box_id, in + n, ZCL_FLEET_ID_BYTES);
    n += ZCL_FLEET_ID_BYTES;
    memcpy(out->signer_pk, in + n, ZCL_FLEET_PQ_PK_BYTES);
    n += ZCL_FLEET_PQ_PK_BYTES;
    memcpy(out->prev_hash, in + n, ZCL_FLEET_HASH_BYTES);
    n += ZCL_FLEET_HASH_BYTES;
    for (size_t i = 0u; i < out->pair_count; i++) {
        out->pair[i].key = in[n++];
        out->pair[i].value = (int64_t)zcl_read_u64_be(in + n);
        n += 8u;
    }
    if (out->note_len > 0u) {
        memcpy(out->note, in + n, out->note_len);
        n += out->note_len;
    }
    if (out->story_len > 0u) {
        memcpy(out->story, in + n, out->story_len);
        n += out->story_len;
    }
    memcpy(out->sig, in + n, ZCL_FLEET_PQ_SIG_BYTES);
}

static bool row_pq_decode_args_ok(const uint8_t *in, size_t len,
                                  struct zcl_fleet_row_pq *out,
                                  size_t *consumed)
{
    bool c_in = consumed && in &&
                pq_ranges_overlap(consumed, sizeof(*consumed), in, len);
    bool c_out = consumed && out &&
                 pq_ranges_overlap(consumed, sizeof(*consumed), out,
                                   sizeof(*out));
    if (out)
        memset(out, 0, sizeof(*out));
    if (consumed && !c_in)
        *consumed = 0u;
    if (!in || !out || c_in || c_out)
        return false;
    return !pq_ranges_overlap(in, len, out, sizeof(*out));
}

enum zcl_fleet_status zcl_fleet_row_pq_decode(const uint8_t *in, size_t len,
                                              struct zcl_fleet_row_pq *out,
                                              size_t *consumed)
{
    if (!row_pq_decode_args_ok(in, len, out, consumed))
        return ZCL_FLEET_ARGUMENT;
    if (len < ZCL_FLEET_ROW_PQ_HEAD_BYTES + ZCL_FLEET_PQ_SIG_BYTES ||
        in[0] != ZCL_FLEET_ROW_PQ_VERSION ||
        in[1] != ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S)
        return ZCL_FLEET_MALFORMED;
    if (row_pq_decode_counts(in, out) != ZCL_FLEET_OK) {
        memset(out, 0, sizeof(*out));
        return ZCL_FLEET_MALFORMED;
    }
    size_t total = row_pq_body_bytes(out) + ZCL_FLEET_PQ_SIG_BYTES;
    if (len < total) {
        memset(out, 0, sizeof(*out));
        return ZCL_FLEET_MALFORMED;
    }
    row_pq_decode_tail(in, out);
    enum zcl_fleet_status shape = zcl_fleet_row_pq_validate(out);
    if (shape != ZCL_FLEET_OK) {
        memset(out, 0, sizeof(*out));
        return shape;
    }
    if (consumed)
        *consumed = total;
    return ZCL_FLEET_OK;
}

void zcl_fleet_row_pq_hash(const uint8_t *encoded, size_t len,
                           uint8_t out[ZCL_FLEET_HASH_BYTES])
{
    if (!out)
        return;
    uint8_t digest[ZCL_FLEET_HASH_BYTES];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)ZCL_FLEET_ROW_PQ_DOMAIN,
                   sizeof(ZCL_FLEET_ROW_PQ_DOMAIN));
    if (encoded && len > 0u)
        sha3_256_write(&ctx, encoded, len);
    sha3_256_finalize(&ctx, digest);
    memcpy(out, digest, ZCL_FLEET_HASH_BYTES);
}

static enum zcl_fleet_status
row_pq_sign_prepare(struct zcl_fleet_row_pq *row,
                    const uint8_t sk[ZCL_FLEET_PQ_SK_BYTES],
                    uint8_t body[ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES],
                    size_t *body_len)
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    if (!sk || pq_ranges_overlap(row, sizeof(*row), sk,
                                 ZCL_FLEET_PQ_SK_BYTES)) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_ARGUMENT;
    }
    enum zcl_fleet_status shape = zcl_fleet_row_pq_validate(row);
    if (shape != ZCL_FLEET_OK) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return shape;
    }
    /* FIPS 205 SK layout: SK.seed(n) || SK.prf(n) || PK.seed(n) || PK.root(n).
     * The trailing 2*n = 48 bytes equal the public key. */
    if (!pq_ct_memeq(sk + ZCL_FLEET_PQ_PK_BYTES, row->signer_pk,
                     ZCL_FLEET_PQ_PK_BYTES)) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_SIG_INVALID;
    }
    *body_len = row_pq_write_body(row, body);
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status zcl_fleet_row_pq_sign(
    struct zcl_fleet_row_pq *row, const uint8_t sk[ZCL_FLEET_PQ_SK_BYTES],
    zcl_slhdsa_random_fn random, void *random_ctx)
{
    if (!random) {
        if (row)
            memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_ARGUMENT;
    }
    uint8_t body[ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES];
    size_t body_len = 0u;
    enum zcl_fleet_status prep = row_pq_sign_prepare(row, sk, body, &body_len);
    if (prep != ZCL_FLEET_OK)
        return prep;
    const uint8_t *ctx = (const uint8_t *)ZCL_FLEET_ROW_PQ_DOMAIN;
    const size_t ctx_len = sizeof(ZCL_FLEET_ROW_PQ_DOMAIN) - 1u;
    enum zcl_slhdsa_status st = zcl_slhdsa_sign(
        ZCL_SLHDSA_SHAKE_192S, sk, ZCL_FLEET_PQ_SK_BYTES, body, body_len, ctx,
        ctx_len, random, random_ctx, row->sig, ZCL_FLEET_PQ_SIG_BYTES);
    if (st != ZCL_SLHDSA_OK) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return st == ZCL_SLHDSA_ERR_RANDOM ? ZCL_FLEET_IO
                                           : ZCL_FLEET_SIG_INVALID;
    }
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status zcl_fleet_row_pq_sign_deterministic(
    struct zcl_fleet_row_pq *row, const uint8_t sk[ZCL_FLEET_PQ_SK_BYTES])
{
    uint8_t body[ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES];
    size_t body_len = 0u;
    enum zcl_fleet_status prep = row_pq_sign_prepare(row, sk, body, &body_len);
    if (prep != ZCL_FLEET_OK)
        return prep;
    const uint8_t *ctx = (const uint8_t *)ZCL_FLEET_ROW_PQ_DOMAIN;
    const size_t ctx_len = sizeof(ZCL_FLEET_ROW_PQ_DOMAIN) - 1u;
    enum zcl_slhdsa_status st = zcl_slhdsa_sign_deterministic(
        ZCL_SLHDSA_SHAKE_192S, sk, ZCL_FLEET_PQ_SK_BYTES, body, body_len, ctx,
        ctx_len, row->sig, ZCL_FLEET_PQ_SIG_BYTES);
    if (st != ZCL_SLHDSA_OK) {
        memory_cleanse(row->sig, sizeof(row->sig));
        return ZCL_FLEET_SIG_INVALID;
    }
    return ZCL_FLEET_OK;
}

enum zcl_fleet_status
zcl_fleet_row_pq_verify(const struct zcl_fleet_row_pq *row)
{
    if (!row)
        return ZCL_FLEET_ARGUMENT;
    enum zcl_fleet_status shape = zcl_fleet_row_pq_validate(row);
    if (shape != ZCL_FLEET_OK)
        return shape;
    uint8_t body[ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES];
    size_t body_len = row_pq_write_body(row, body);
    const uint8_t *ctx = (const uint8_t *)ZCL_FLEET_ROW_PQ_DOMAIN;
    const size_t ctx_len = sizeof(ZCL_FLEET_ROW_PQ_DOMAIN) - 1u;
    enum zcl_slhdsa_status st = zcl_slhdsa_verify(
        ZCL_SLHDSA_SHAKE_192S, row->signer_pk, ZCL_FLEET_PQ_PK_BYTES, body,
        body_len, ctx, ctx_len, row->sig, ZCL_FLEET_PQ_SIG_BYTES);
    return st == ZCL_SLHDSA_OK ? ZCL_FLEET_OK : ZCL_FLEET_SIG_INVALID;
}
