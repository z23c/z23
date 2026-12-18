/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-PQ FIPS 205 SLH-DSA-SHAKE-128s fleet board/wiki post codec,
 *          gossip post frame, and fail-closed PQ_ONLY verifier policy. */

#include "session/fleet_board_proto_pq.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "core/serialize.h"
#include "crypto/sha3.h"
#include "platform/rng.h"

#include <string.h>

static_assert(FLEET_BOARD_FRAME_PQ_HEADER_BYTES == 5,
              "PQ frame header is four magic bytes and one type byte");
static_assert((size_t)FLEET_BOARD_PQ_SIG_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE,
              "board signature must match the SLH-DSA parameter set");
static_assert(sizeof(FLEET_BOARD_FRAME_PQ_MAGIC) == 5,
              "PQ frame magic is four bytes plus its NUL terminator");
static_assert(sizeof(((struct fleet_board_post *)0)->text) >
                  FLEET_BOARD_WIKI_TEXT_MAX,
              "decoded wiki text needs room for its NUL terminator");

static_assert((size_t)FLEET_BOARD_PQ_PUBKEY_BYTES ==
                  (size_t)FLEET_BOARD_PUBKEY_BYTES,
              "SLH-DSA-SHAKE-128s public key must fit fleet_board_post.host_pubkey");
static_assert((size_t)FLEET_BOARD_PQ_SECRET_BYTES ==
                  2u * (size_t)FLEET_BOARD_PQ_PUBKEY_BYTES,
              "SLH-DSA-SHAKE-128s secret key must embed 32-byte public key at +32");

static bool fbpq_ranges_overlap(const void *a, size_t a_len,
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

static bool fbpq_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return rng_fill(out, len);
}

static bool fbpq_scope_allowed(uint8_t scope)
{
    return scope == FLEET_BOARD_SCOPE_PUBLIC ||
           scope == FLEET_BOARD_SCOPE_FLEET;
}

enum fleet_board_result fleet_board_pq_keygen(
    uint8_t public_key[FLEET_BOARD_PQ_PUBKEY_BYTES],
    uint8_t secret_key[FLEET_BOARD_PQ_SECRET_BYTES])
{
    if (!public_key || !secret_key)
        return FLEET_BOARD_ERR_ARGS;
    if (fbpq_ranges_overlap(public_key, FLEET_BOARD_PQ_PUBKEY_BYTES,
                            secret_key, FLEET_BOARD_PQ_SECRET_BYTES))
        return FLEET_BOARD_ERR_ARGS;
    enum zcl_slhdsa_status st = zcl_slhdsa_keygen(
        ZCL_SLHDSA_SHAKE_128S, fbpq_random, NULL,
        public_key, FLEET_BOARD_PQ_PUBKEY_BYTES,
        secret_key, FLEET_BOARD_PQ_SECRET_BYTES);
    if (st != ZCL_SLHDSA_OK) {
        memory_cleanse(public_key, FLEET_BOARD_PQ_PUBKEY_BYTES);
        memory_cleanse(secret_key, FLEET_BOARD_PQ_SECRET_BYTES);
        return FLEET_BOARD_ERR_SIGNATURE;
    }
    return FLEET_BOARD_OK;
}

static void fbpq_hash_id(const uint8_t *body, size_t body_len,
                         uint8_t out_id[FLEET_BOARD_ID_BYTES])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)FLEET_BOARD_POST_PQ_V1_DOMAIN,
                   sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN));
    sha3_256_write(&sha, body, body_len);
    sha3_256_finalize(&sha, out_id);
    memory_cleanse(&sha, sizeof(sha));
}

enum fleet_board_result fleet_board_post_pq_compute_id(
    const struct fleet_board_post *post, uint8_t out_id[FLEET_BOARD_ID_BYTES])
{
    if (!post || !out_id)
        return FLEET_BOARD_ERR_ARGS;
    if (fbpq_ranges_overlap(post, sizeof(*post), out_id, FLEET_BOARD_ID_BYTES))
        return FLEET_BOARD_ERR_ARGS;
    if (!fbpq_scope_allowed(post->scope))
        return FLEET_BOARD_ERR_SCOPE;
    uint8_t body[FLEET_BOARD_BODY_MAX];
    size_t body_len = 0;
    enum fleet_board_result r =
        fleet_board_post_canonical(post, body, sizeof(body), &body_len);
    if (r != FLEET_BOARD_OK) {
        memory_cleanse(body, sizeof(body));
        return r;
    }
    fbpq_hash_id(body, body_len, out_id);
    memory_cleanse(body, body_len);
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_post_pq_sign(
    struct fleet_board_post_pq *pq,
    const uint8_t host_sk[FLEET_BOARD_PQ_SECRET_BYTES],
    const uint8_t host_pubkey[FLEET_BOARD_PQ_PUBKEY_BYTES])
{
    if (!pq || !host_sk || !host_pubkey)
        return FLEET_BOARD_ERR_ARGS;
    if (fbpq_ranges_overlap(pq, sizeof(*pq), host_sk,
                            FLEET_BOARD_PQ_SECRET_BYTES) ||
        fbpq_ranges_overlap(pq, sizeof(*pq), host_pubkey,
                            FLEET_BOARD_PQ_PUBKEY_BYTES))
        return FLEET_BOARD_ERR_ARGS;
    if (memcmp(host_sk + FLEET_BOARD_PQ_PUBKEY_BYTES, host_pubkey,
               FLEET_BOARD_PQ_PUBKEY_BYTES) != 0)
        return FLEET_BOARD_ERR_SIGNATURE;
    if (!fbpq_scope_allowed(pq->post.scope))
        return FLEET_BOARD_ERR_SCOPE;
    memset(pq->post.signature, 0, sizeof(pq->post.signature));
    memcpy(pq->post.host_pubkey, host_pubkey, FLEET_BOARD_PQ_PUBKEY_BYTES);
    uint8_t id[FLEET_BOARD_ID_BYTES];
    enum fleet_board_result r = fleet_board_post_pq_compute_id(&pq->post, id);
    if (r != FLEET_BOARD_OK)
        return r;
    enum zcl_slhdsa_status st = zcl_slhdsa_sign(
        ZCL_SLHDSA_SHAKE_128S, host_sk, FLEET_BOARD_PQ_SECRET_BYTES,
        id, sizeof(id),
        (const uint8_t *)FLEET_BOARD_POST_PQ_V1_SIG_CTX,
        sizeof(FLEET_BOARD_POST_PQ_V1_SIG_CTX) - 1u,
        fbpq_random, NULL, pq->pq_signature, sizeof(pq->pq_signature));
    if (st != ZCL_SLHDSA_OK) {
        memset(pq->post.id, 0, sizeof(pq->post.id));
        memory_cleanse(pq->pq_signature, sizeof(pq->pq_signature));
        return FLEET_BOARD_ERR_SIGNATURE;
    }
    memcpy(pq->post.id, id, sizeof(id));
    return FLEET_BOARD_OK;
}

/* The caller has validated the body and derived this domain-separated id. */
static enum fleet_board_result fbpq_verify_id(
    const struct fleet_board_post_pq *pq,
    const uint8_t id[FLEET_BOARD_ID_BYTES])
{
    enum zcl_slhdsa_status st = zcl_slhdsa_verify(
        ZCL_SLHDSA_SHAKE_128S, pq->post.host_pubkey,
        FLEET_BOARD_PQ_PUBKEY_BYTES, id, FLEET_BOARD_ID_BYTES,
        (const uint8_t *)FLEET_BOARD_POST_PQ_V1_SIG_CTX,
        sizeof(FLEET_BOARD_POST_PQ_V1_SIG_CTX) - 1u,
        pq->pq_signature, sizeof(pq->pq_signature));
    return st == ZCL_SLHDSA_OK ? FLEET_BOARD_OK : FLEET_BOARD_ERR_SIGNATURE;
}

enum fleet_board_result fleet_board_post_pq_verify(
    const struct fleet_board_post_pq *pq)
{
    if (!pq)
        return FLEET_BOARD_ERR_ARGS;
    if (!fbpq_scope_allowed(pq->post.scope))
        return FLEET_BOARD_ERR_SCOPE;
    if (zcl_bytes_any_set(pq->post.signature, sizeof(pq->post.signature)))
        return FLEET_BOARD_ERR_SIGNATURE;
    uint8_t id[FLEET_BOARD_ID_BYTES];
    enum fleet_board_result r = fleet_board_post_pq_compute_id(&pq->post, id);
    if (r != FLEET_BOARD_OK)
        return r;
    if (memcmp(id, pq->post.id, sizeof(id)) != 0)
        return FLEET_BOARD_ERR_ID;
    return fbpq_verify_id(pq, id);
}

enum fleet_board_result fleet_board_post_pq_encode(
    const struct fleet_board_post_pq *pq, uint8_t *out, size_t out_capacity,
    size_t *out_len)
{
    if (!pq || !out_len)
        return FLEET_BOARD_ERR_ARGS;
    if (fbpq_ranges_overlap(pq, sizeof(*pq), out_len, sizeof(*out_len)) ||
        (out && (fbpq_ranges_overlap(pq, sizeof(*pq), out, out_capacity) ||
                 fbpq_ranges_overlap(out_len, sizeof(*out_len), out,
                                     out_capacity))))
        return FLEET_BOARD_ERR_ARGS;
    *out_len = 0;
    if (!fbpq_scope_allowed(pq->post.scope))
        return FLEET_BOARD_ERR_SCOPE;
    if (zcl_bytes_any_set(pq->post.signature, sizeof(pq->post.signature)))
        return FLEET_BOARD_ERR_SIGNATURE;
    uint8_t body[FLEET_BOARD_BODY_MAX];
    size_t body_len = 0;
    enum fleet_board_result r =
        fleet_board_post_canonical(&pq->post, body, sizeof(body), &body_len);
    if (r != FLEET_BOARD_OK) {
        memory_cleanse(body, sizeof(body));
        return r;
    }
    size_t total = FLEET_BOARD_PQ_HEADER_BYTES + body_len +
                   FLEET_BOARD_PQ_SIG_BYTES;
    *out_len = total;
    if (!out || out_capacity < total) {
        memory_cleanse(body, body_len);
        return FLEET_BOARD_ERR_CAPACITY;
    }
    size_t off = 0;
    memcpy(out + off, FLEET_BOARD_POST_PQ_V1_DOMAIN,
           sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN));
    off += sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN);
    zcl_write_u32_le(out + off, (uint32_t)body_len);
    off += 4u;
    memcpy(out + off, body, body_len);
    off += body_len;
    memcpy(out + off, pq->pq_signature, FLEET_BOARD_PQ_SIG_BYTES);
    memory_cleanse(body, body_len);
    return FLEET_BOARD_OK;
}

static bool fbpq_read_str16(struct byte_stream *s, char *dst, size_t dst_cap)
{
    uint16_t n = 0;
    if (!stream_read_u16_le(s, &n) || (size_t)n >= dst_cap) {
        s->error = true;
        return false;
    }
    if (n > 0 && !stream_read(s, dst, n))
        return false;
    dst[n] = '\0';
    return true;
}

static void fbpq_read_fields(struct byte_stream *s,
                             struct fleet_board_post *out,
                             uint32_t *text_len_out)
{
    (void)stream_read_u8(s, &out->kind);
    (void)stream_read_u64_le(s, &out->created_at);
    (void)stream_read_u32_le(s, &out->ttl);
    (void)stream_read(s, out->ref, FLEET_BOARD_ID_BYTES);
    (void)stream_read(s, out->host_pubkey, FLEET_BOARD_PUBKEY_BYTES);
    (void)stream_read_u8(s, &out->scope);
    (void)fbpq_read_str16(s, out->room, sizeof(out->room));
    (void)fbpq_read_str16(s, out->agent, sizeof(out->agent));
    (void)fbpq_read_str16(s, out->slug, sizeof(out->slug));
    (void)fbpq_read_str16(s, out->title, sizeof(out->title));
    (void)stream_read(s, out->supersedes, FLEET_BOARD_ID_BYTES);
    (void)fbpq_read_str16(s, out->receipt, sizeof(out->receipt));
    (void)stream_read_u32_le(s, text_len_out);
}

static enum fleet_board_result fbpq_parse_v2_body(
    const uint8_t *body, size_t body_len, struct fleet_board_post *out)
{
    struct byte_stream s;
    stream_init_from_data(&s, body, body_len);
    char domain[sizeof(FLEET_BOARD_POST_V2_DOMAIN)] = {0};
    if (!stream_read(&s, domain, sizeof(domain)))
        return FLEET_BOARD_ERR_TRUNCATED;
    if (memcmp(domain, FLEET_BOARD_POST_V2_DOMAIN, sizeof(domain)) != 0)
        return FLEET_BOARD_ERR_KIND;
    uint32_t text_len = 0;
    fbpq_read_fields(&s, out, &text_len);
    if (s.error)
        return FLEET_BOARD_ERR_TRUNCATED;
    if (text_len > FLEET_BOARD_WIKI_TEXT_MAX)
        return FLEET_BOARD_ERR_TEXT;
    out->text_len = text_len;
    if (text_len > 0 && !stream_read(&s, out->text, text_len))
        return FLEET_BOARD_ERR_TRUNCATED;
    out->text[text_len] = '\0';
    if (stream_remaining(&s) != 0)
        return FLEET_BOARD_ERR_TRAILING;
    if (!fbpq_scope_allowed(out->scope))
        return FLEET_BOARD_ERR_SCOPE;
    return fleet_board_post_validate(out);
}

static enum fleet_board_result fbpq_check_header(
    const uint8_t *wire, size_t wire_len, uint32_t *body_len_out)
{
    if (wire_len < FLEET_BOARD_PQ_HEADER_BYTES)
        return FLEET_BOARD_ERR_TRUNCATED;
    if (memcmp(wire, FLEET_BOARD_POST_PQ_V1_DOMAIN,
               sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN)) != 0)
        return FLEET_BOARD_ERR_KIND;
    uint32_t body_len =
        zcl_read_u32_le(wire + sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN));
    if (body_len == 0 || body_len > FLEET_BOARD_BODY_MAX)
        return FLEET_BOARD_ERR_TEXT;
    size_t expected = FLEET_BOARD_PQ_HEADER_BYTES + (size_t)body_len +
                      FLEET_BOARD_PQ_SIG_BYTES;
    if (wire_len < expected)
        return FLEET_BOARD_ERR_TRUNCATED;
    if (wire_len > expected)
        return FLEET_BOARD_ERR_TRAILING;
    *body_len_out = body_len;
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_post_pq_decode(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post_pq *out)
{
    if (!out)
        return FLEET_BOARD_ERR_ARGS;
    if (!wire || fbpq_ranges_overlap(wire, wire_len, out, sizeof(*out))) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    uint32_t body_len = 0;
    enum fleet_board_result r = fbpq_check_header(wire, wire_len, &body_len);
    if (r != FLEET_BOARD_OK)
        return r;
    const uint8_t *body = wire + FLEET_BOARD_PQ_HEADER_BYTES;
    r = fbpq_parse_v2_body(body, body_len, &out->post);
    if (r != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return r;
    }
    uint8_t canon[FLEET_BOARD_BODY_MAX];
    size_t canon_len = 0;
    r = fleet_board_post_canonical(&out->post, canon, sizeof(canon), &canon_len);
    if (r != FLEET_BOARD_OK || canon_len != body_len ||
        memcmp(canon, body, body_len) != 0) {
        memory_cleanse(canon, sizeof(canon));
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_ERR_ID;
    }
    memory_cleanse(canon, canon_len);
    memcpy(out->pq_signature, body + body_len, FLEET_BOARD_PQ_SIG_BYTES);
    fbpq_hash_id(body, body_len, out->post.id);
    r = fbpq_verify_id(out, out->post.id);
    if (r != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return r;
    }
    return FLEET_BOARD_OK;
}

bool fleet_board_frame_is_pq(const uint8_t *wire, size_t wire_len)
{
    if (!wire || wire_len < FLEET_BOARD_FRAME_PQ_HEADER_BYTES)
        return false;
    return memcmp(wire, FLEET_BOARD_FRAME_PQ_MAGIC, 4u) == 0 &&
           wire[4] == FLEET_BOARD_FRAME_PQ_POST;
}

enum fleet_board_result fleet_board_frame_encode_pq_post(
    const struct fleet_board_post_pq *pq, uint8_t *out, size_t out_capacity,
    size_t *out_len)
{
    if (!pq || !out_len)
        return FLEET_BOARD_ERR_ARGS;
    if (fbpq_ranges_overlap(pq, sizeof(*pq), out_len, sizeof(*out_len)) ||
        (out && (fbpq_ranges_overlap(pq, sizeof(*pq), out, out_capacity) ||
                 fbpq_ranges_overlap(out_len, sizeof(*out_len), out,
                                     out_capacity))))
        return FLEET_BOARD_ERR_ARGS;
    *out_len = 0;
    size_t wire_len = 0;
    uint8_t *payload = (out && out_capacity >= FLEET_BOARD_FRAME_PQ_HEADER_BYTES)
        ? out + FLEET_BOARD_FRAME_PQ_HEADER_BYTES
        : NULL;
    size_t payload_cap = payload
        ? out_capacity - FLEET_BOARD_FRAME_PQ_HEADER_BYTES
        : 0u;
    enum fleet_board_result r =
        fleet_board_post_pq_encode(pq, payload, payload_cap, &wire_len);
    if (r != FLEET_BOARD_OK) {
        if (r == FLEET_BOARD_ERR_CAPACITY && wire_len > 0)
            *out_len = FLEET_BOARD_FRAME_PQ_HEADER_BYTES + wire_len;
        return r;
    }
    memcpy(out, FLEET_BOARD_FRAME_PQ_MAGIC, 4u);
    out[4] = FLEET_BOARD_FRAME_PQ_POST;
    *out_len = FLEET_BOARD_FRAME_PQ_HEADER_BYTES + wire_len;
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_frame_decode_pq_post(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post_pq *out)
{
    if (!out)
        return FLEET_BOARD_ERR_ARGS;
    if (!wire || fbpq_ranges_overlap(wire, wire_len, out, sizeof(*out))) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));
    if (wire_len < FLEET_BOARD_FRAME_PQ_HEADER_BYTES)
        return FLEET_BOARD_ERR_TRUNCATED;
    if (!fleet_board_frame_is_pq(wire, wire_len))
        return FLEET_BOARD_ERR_KIND;
    return fleet_board_post_pq_decode(
        wire + FLEET_BOARD_FRAME_PQ_HEADER_BYTES,
        wire_len - FLEET_BOARD_FRAME_PQ_HEADER_BYTES, out);
}
