/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: authenticate versioned plugin chunk heads and retain local history. */
#include "plugin/plugin_chunk_head.h"
#include "base/serialize_le.h"
#include "blobmerkle/blobmerkle.h"
#include "sha3/sha3.h"

#include <string.h>

enum {
    REV = 64, MODE = REV + 8, ROOT = MODE + 1, PREV = ROOT + 32,
    BYTES = PREV + 32, COUNT = BYTES + 8, PK = COUNT + 4,
    SIG = PK + PLUGIN_CHUNK_HEAD_PK
};
static_assert(SIG + PLUGIN_CHUNK_HEAD_SIG == PLUGIN_CHUNK_HEAD_WIRE);

static bool head_valid(const struct plugin_chunk_head_record *r)
{
    if (!r || !r->part_name[0] || !r->revision || r->mode > PLUGIN_CHUNK_HEAD_PUBLIC ||
        !r->chunk_count || r->chunk_count > BMERK_MAX_LEAVES ||
        r->payload_bytes <= (uint64_t)(r->chunk_count - 1) * PLUGIN_CHUNK_MIN ||
        r->payload_bytes > (uint64_t)r->chunk_count * PLUGIN_CHUNK_DEFAULT ||
        !memcmp(r->chunk_root, (uint8_t[32]){}, 32))
        return false;
    const char *end = memchr(r->part_name, 0, sizeof r->part_name);
    return end && !memcmp(end, (char[64]){}, sizeof r->part_name - (size_t)(end - r->part_name));
}

static void head_prefix(const struct plugin_chunk_head_record *r, uint8_t *wire)
{
    memcpy(wire, r->part_name, sizeof r->part_name);
    zcl_write_u64_le(wire + REV, r->revision);
    wire[MODE] = r->mode;
    memcpy(wire + ROOT, r->chunk_root, 32);
    memcpy(wire + PREV, r->prev_root, 32);
    zcl_write_u64_le(wire + BYTES, r->payload_bytes);
    zcl_write_u32_le(wire + COUNT, r->chunk_count);
    memcpy(wire + PK, r->slhdsa_pk, sizeof r->slhdsa_pk);
}

bool plugin_chunk_head_encode(const struct plugin_chunk_head_record *r, uint8_t *wire, size_t len)
{
    if (!wire || len != PLUGIN_CHUNK_HEAD_WIRE || !head_valid(r))
        return false;
    head_prefix(r, wire);
    memcpy(wire + SIG, r->slhdsa_sig, sizeof r->slhdsa_sig);
    return true;
}

bool plugin_chunk_head_decode(const uint8_t *wire, size_t len, struct plugin_chunk_head_record *r)
{
    if (!wire || len != PLUGIN_CHUNK_HEAD_WIRE || !r)
        return false;
    struct plugin_chunk_head_record tmp = {
        .revision = zcl_read_u64_le(wire + REV), .mode = wire[MODE],
        .payload_bytes = zcl_read_u64_le(wire + BYTES),
        .chunk_count = zcl_read_u32_le(wire + COUNT)
    };
    memcpy(tmp.part_name, wire, sizeof tmp.part_name);
    memcpy(tmp.chunk_root, wire + ROOT, 32);
    memcpy(tmp.prev_root, wire + PREV, 32);
    memcpy(tmp.slhdsa_pk, wire + PK, sizeof tmp.slhdsa_pk);
    if (!head_valid(&tmp))
        return false;
    memcpy(tmp.slhdsa_sig, wire + SIG, sizeof tmp.slhdsa_sig);
    *r = tmp;
    return true;
}

static void head_digest(const struct plugin_chunk_head_record *r, uint8_t digest[32])
{
    static const uint8_t domain[] = "z23.plugin.chunk.head.v1";
    uint8_t prefix[SIG];
    head_prefix(r, prefix);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof domain);
    sha3_256_write(&ctx, prefix, sizeof prefix);
    sha3_256_finalize(&ctx, digest);
}

bool plugin_chunk_head_sign(struct plugin_chunk_head_record *r, const uint8_t *sk, size_t len)
{
    /* FIPS 205 secret keys end with PK.seed || PK.root. */
    if (!sk || len != PLUGIN_CHUNK_HEAD_SK || !head_valid(r) ||
        memcmp(r->slhdsa_pk, sk + len - sizeof r->slhdsa_pk, sizeof r->slhdsa_pk))
        return false;
    uint8_t digest[32];
    head_digest(r, digest);
    return zcl_slhdsa_sign_deterministic(ZCL_SLHDSA_SHAKE_128S, sk, len,
        digest, sizeof digest, NULL, 0, r->slhdsa_sig, sizeof r->slhdsa_sig) == ZCL_SLHDSA_OK;
}

bool plugin_chunk_head_verify(const struct plugin_chunk_head_record *r)
{
    if (!head_valid(r))
        return false;
    uint8_t digest[32];
    head_digest(r, digest);
    return zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_128S, r->slhdsa_pk, sizeof r->slhdsa_pk,
        digest, sizeof digest, NULL, 0, r->slhdsa_sig, sizeof r->slhdsa_sig) == ZCL_SLHDSA_OK;
}

bool plugin_chunk_head_slot_init(struct plugin_chunk_head_slot *s, const char *name,
                                 const uint8_t pk[PLUGIN_CHUNK_HEAD_PK])
{
    if (!s || !name || !*name || !pk)
        return false;
    size_t n = 0;
    while (n < sizeof s->part_name && name[n])
        ++n;
    if (n == sizeof s->part_name)
        return false;
    memset(s, 0, sizeof *s);
    memcpy(s->part_name, name, n);
    memcpy(s->author_pk, pk, sizeof s->author_pk);
    return true;
}

static bool head_select(struct plugin_chunk_head_slot *s, unsigned index)
{
    s->active = index;
    s->revision = s->history[index].revision;
    return true;
}

bool plugin_chunk_head_slot_apply(struct plugin_chunk_head_slot *s,
    const struct plugin_chunk_head_record *r, const struct plugin_chunk_capsule *c)
{
    if (!s || !r || !c || memcmp(s->part_name, r->part_name, sizeof s->part_name) ||
        memcmp(s->author_pk, r->slhdsa_pk, sizeof s->author_pk))
        return false;
    const struct plugin_chunk_head_record *tip = &s->history[s->tip];
    if (r->revision <= tip->revision || memcmp(r->prev_root, tip->chunk_root, 32) ||
        r->payload_bytes != c->total_bytes || r->chunk_count != c->chunk_count ||
        memcmp(r->chunk_root, c->binary_chunk_root, 32) || !plugin_chunk_head_verify(r))
        return false;
    unsigned next = tip->revision ? (s->tip + 1) % PLUGIN_CHUNK_HEAD_HISTORY : 0;
    s->history[next] = *r;
    s->tip = next;
    return head_select(s, next);
}

bool plugin_chunk_head_slot_rollback(struct plugin_chunk_head_slot *s,
    uint64_t target, const struct plugin_chunk_head_record **out)
{
    if (!s || !target || !out)
        return false;
    for (unsigned i = 0; i < PLUGIN_CHUNK_HEAD_HISTORY; ++i) {
        if (s->history[i].revision == target) {
            *out = &s->history[i];
            return head_select(s, i);
        }
    }
    return false;
}
