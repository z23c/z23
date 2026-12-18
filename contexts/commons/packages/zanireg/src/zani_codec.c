/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Canonical image writer: little-endian fields, records in slot order.
 *
 *   0   8   magic "ZANIREG\r\n"
 *   8   2   version
 *  10   2   header size (104)
 *  12   4   bones per skeleton
 *  16  16   slot capacities: skeletons, morphs, materials, clips
 *  32  16   live counts, same order
 *  48  16   free-list lengths, same order
 *  64   8   payload size
 *  72  32   SHA3-256 of every other byte of the image
 * 104  ..  payload
 *
 * The payload holds, per table in the order above: every live record in
 * ascending slot order (u32 index, u32 generation, kind fields), then the
 * free list head first (u32 index, u32 generation per entry). Kind fields:
 *   skeleton  u32 bones, u32 parents[bones], hash
 *   morph     u64 skeleton, u64 name, u32 targets, hash
 *   material  u64 skeleton, u64 name, u32 layer, hash
 *   clip      u64 skeleton, u32 frames, u32 fps_milli, u8 flags, u8 morph
 *             count, u8 material count, u8 zero, hash, u64 links
 * A hash is its kind byte followed by 32 digest bytes.
 */
#include "zanireg_internal.h"

struct zanir_writer {
    uint8_t *buf;          /* null while only measuring */
    size_t cap;
    size_t pos;
    struct zani_sha3 *sha; /* null while only measuring */
};

static void zanir_wbuf(struct zanir_writer *w, const void *src, size_t bytes)
{
    if (w->buf && w->pos < w->cap) {
        size_t room = w->cap - w->pos;
        memcpy(w->buf + w->pos, src, bytes < room ? bytes : room);
    }
}

static void zanir_wraw(struct zanir_writer *w, const void *src, size_t bytes)
{
    zanir_wbuf(w, src, bytes);
    if (w->sha)
        zanir_sha3_update(w->sha, src, bytes);
    w->pos += bytes;
}

/* Reserves zeroed room for the checksum. It is not fed to the digest: the
 * checksum covers every byte of the image except itself. */
static void zanir_wreserve(struct zanir_writer *w, size_t bytes)
{
    static const uint8_t zero[ZANIREG_CHECKSUM_BYTES] = {0};
    zanir_wbuf(w, zero, bytes);
    w->pos += bytes;
}

static void zanir_w8(struct zanir_writer *w, uint8_t value)
{
    zanir_wraw(w, &value, 1);
}

static void zanir_w16(struct zanir_writer *w, uint16_t value)
{
    uint8_t b[2] = { (uint8_t)value, (uint8_t)(value >> 8) };
    zanir_wraw(w, b, sizeof b);
}

static void zanir_w32(struct zanir_writer *w, uint32_t value)
{
    uint8_t b[4] = { (uint8_t)value, (uint8_t)(value >> 8), (uint8_t)(value >> 16),
                     (uint8_t)(value >> 24) };
    zanir_wraw(w, b, sizeof b);
}

static void zanir_w64(struct zanir_writer *w, uint64_t value)
{
    uint8_t b[8];
    for (unsigned i = 0; i < 8; ++i)
        b[i] = (uint8_t)(value >> (8 * i));
    zanir_wraw(w, b, sizeof b);
}

static void zanir_whash(struct zanir_writer *w, const struct zanireg_hash *hash)
{
    zanir_w8(w, hash->kind);
    zanir_wraw(w, hash->bytes, ZANIREG_HASH_BYTES);
}

static void zanir_wslot(struct zanir_writer *w, uint32_t index, const struct zanir_slot *slot)
{
    zanir_w32(w, index);
    zanir_w32(w, slot->generation);
}

static void zanir_wskeletons(const struct zanireg *reg, struct zanir_writer *w)
{
    for (uint32_t index = 0; index < reg->cap[0]; ++index) {
        const struct zanir_skeleton *s = (const struct zanir_skeleton *)zanir_cslot(reg, 0, index);
        if (s->slot.live != 1)
            continue;
        zanir_wslot(w, index, &s->slot);
        zanir_w32(w, s->bones);
        for (uint32_t i = 0; i < s->bones; ++i)
            zanir_w32(w, s->bone[i].parent);
        zanir_whash(w, &s->bind_pose);
    }
}

static void zanir_wmorphs(const struct zanireg *reg, struct zanir_writer *w)
{
    for (uint32_t index = 0; index < reg->cap[1]; ++index) {
        const struct zanir_morph *m = (const struct zanir_morph *)zanir_cslot(reg, 1, index);
        if (m->bound.slot.live != 1)
            continue;
        zanir_wslot(w, index, &m->bound.slot);
        zanir_w64(w, m->bound.skeleton);
        zanir_w64(w, m->name);
        zanir_w32(w, m->targets);
        zanir_whash(w, &m->content);
    }
}

static void zanir_wmaterials(const struct zanireg *reg, struct zanir_writer *w)
{
    for (uint32_t index = 0; index < reg->cap[2]; ++index) {
        const struct zanir_material *m = (const struct zanir_material *)zanir_cslot(reg, 2, index);
        if (m->bound.slot.live != 1)
            continue;
        zanir_wslot(w, index, &m->bound.slot);
        zanir_w64(w, m->bound.skeleton);
        zanir_w64(w, m->name);
        zanir_w32(w, m->layer);
        zanir_whash(w, &m->content);
    }
}

static void zanir_wclips(const struct zanireg *reg, struct zanir_writer *w)
{
    for (uint32_t index = 0; index < reg->cap[3]; ++index) {
        const struct zanir_clip *c = (const struct zanir_clip *)zanir_cslot(reg, 3, index);
        if (c->slot.live != 1)
            continue;
        zanir_wslot(w, index, &c->slot);
        zanir_w64(w, c->skeleton);
        zanir_w32(w, c->frames);
        zanir_w32(w, c->fps_milli);
        zanir_w8(w, (uint8_t)c->flags);
        zanir_w8(w, c->morph_count);
        zanir_w8(w, c->material_count);
        zanir_w8(w, 0);
        zanir_whash(w, &c->content);
        for (uint8_t i = 0; i < c->morph_count; ++i)
            zanir_w64(w, c->morph[i]);
        for (uint8_t i = 0; i < c->material_count; ++i)
            zanir_w64(w, c->material[i]);
    }
}

static void zanir_wfree(const struct zanireg *reg, struct zanir_writer *w)
{
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        uint32_t index = reg->free_head[t];
        for (uint32_t n = reg->free_count[t]; n--; index = zanir_cslot(reg, t, index)->next_free) {
            zanir_w32(w, index);
            zanir_w32(w, zanir_cslot(reg, t, index)->generation);
        }
    }
}

static void zanir_wpayload(const struct zanireg *reg, struct zanir_writer *w)
{
    zanir_wskeletons(reg, w);
    zanir_wmorphs(reg, w);
    zanir_wmaterials(reg, w);
    zanir_wclips(reg, w);
    zanir_wfree(reg, w);
    /* Explicit retirement distinguishes exhausted slots from missing entries. */
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        if (reg->live[t] + reg->free_count[t] == reg->cap[t])
            continue;
        for (uint32_t i = 0; i < reg->cap[t]; ++i) {
            const struct zanir_slot *slot = zanir_cslot(reg, t, i);
            if (!slot->live && slot->generation == UINT32_MAX)
                zanir_w32(w, i);
        }
    }
}

static void zanir_wheader(const struct zanireg *reg, struct zanir_writer *w, uint64_t payload)
{
    zanir_wraw(w, ZANIR_MAGIC, 8);
    zanir_w16(w, (uint16_t)ZANIREG_FORMAT_VERSION);
    zanir_w16(w, (uint16_t)ZANIREG_HEADER_BYTES);
    zanir_w32(w, reg->limits.bones);
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t)
        zanir_w32(w, reg->cap[t]);
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t)
        zanir_w32(w, reg->live[t]);
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t)
        zanir_w32(w, reg->free_count[t]);
    zanir_w64(w, payload);
    zanir_wreserve(w, ZANIREG_CHECKSUM_BYTES);
}

/* Measures the payload, then writes header and payload while digesting
 * them. The digest equals the stored checksum, so the same pass serves
 * zanireg_digest (buf null). */
static void zanir_image_write(const struct zanireg *reg, uint8_t *buf, size_t cap,
                              uint8_t digest[ZANIREG_CHECKSUM_BYTES], size_t *out_len)
{
    struct zanir_writer measure = {0};
    zanir_wpayload(reg, &measure);
    struct zani_sha3 sha;
    zanir_sha3_init(&sha);
    struct zanir_writer w = { .buf = buf, .cap = cap, .sha = &sha };
    zanir_wheader(reg, &w, measure.pos);
    zanir_wpayload(reg, &w);
    zanir_sha3_final(&sha, digest);
    if (buf && w.pos <= cap)
        memcpy(buf + ZANIR_OFF_CHECKSUM, digest, ZANIREG_CHECKSUM_BYTES);
    *out_len = w.pos;
}

size_t zanireg_encoded_bytes(const struct zanireg *reg)
{
    if (zanir_check(reg) != ZANIREG_OK)
        return 0;
    struct zanir_writer measure = {0};
    zanir_wpayload(reg, &measure);
    return ZANIREG_HEADER_BYTES + measure.pos;
}

int zanireg_encode(const struct zanireg *reg, uint8_t *buf, size_t cap, size_t *out_len)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    size_t need = zanireg_encoded_bytes(reg);
    if (!buf || !out_len || zanir_aliases(reg, buf, cap)
        || zanir_aliases(reg, out_len, sizeof *out_len)
        || zanir_overlaps(buf, cap, out_len, sizeof *out_len))
        return ZANIREG_ERR_ARG;
    if (cap < need) {
        *out_len = need;
        return ZANIREG_ERR_NOSPACE;
    }
    uint8_t digest[ZANIREG_CHECKSUM_BYTES];
    zanir_image_write(reg, buf, cap, digest, out_len);
    return ZANIREG_OK;
}

int zanireg_digest(const struct zanireg *reg, uint8_t out[ZANIREG_CHECKSUM_BYTES])
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!out || zanir_aliases(reg, out, ZANIREG_CHECKSUM_BYTES))
        return ZANIREG_ERR_ARG;
    size_t len = 0;
    zanir_image_write(reg, NULL, 0, out, &len);
    return ZANIREG_OK;
}
