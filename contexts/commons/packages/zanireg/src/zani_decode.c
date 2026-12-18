/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Canonical image loader. Only a fully validated staging bank is committed. */
#include "zanireg_internal.h"

struct zanir_source {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    bool bad;
};

static const uint8_t *zanir_rtake(struct zanir_source *r, size_t bytes)
{
    if (r->bad || bytes > r->len - r->pos) {
        r->bad = true;
        return NULL;
    }
    const uint8_t *p = r->buf + r->pos;
    r->pos += bytes;
    return p;
}

static uint32_t zanir_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t zanir_r32(struct zanir_source *r)
{
    const uint8_t *p = zanir_rtake(r, 4);
    return p ? zanir_rd32(p) : 0;
}

static uint64_t zanir_r64(struct zanir_source *r)
{
    const uint8_t *p = zanir_rtake(r, 8);
    return p ? (uint64_t)zanir_rd32(p) | (uint64_t)zanir_rd32(p + 4) << 32 : 0;
}

static uint8_t zanir_r8(struct zanir_source *r)
{
    const uint8_t *p = zanir_rtake(r, 1);
    return p ? p[0] : 0;
}

static void zanir_rhash(struct zanir_source *r, struct zanireg_hash *hash)
{
    memset(hash, 0, sizeof *hash);
    const uint8_t *p = zanir_rtake(r, ZANIR_HASH_IMAGE_BYTES);
    if (p) {
        hash->kind = p[0];
        memcpy(hash->bytes, p + 1, ZANIREG_HASH_BYTES);
    }
}

/* ---- header ---- */

static int zanir_image_probe(const uint8_t *buf, size_t len, struct zanireg_image *out)
{
    if (len < ZANIREG_HEADER_BYTES || memcmp(buf, ZANIR_MAGIC, 8) != 0)
        return ZANIREG_ERR_FORMAT;
    struct zanireg_image image;
    memset(&image, 0, sizeof image);
    image.version = (uint16_t)(buf[ZANIR_OFF_VERSION] | buf[ZANIR_OFF_VERSION + 1] << 8);
    image.header_bytes = (uint16_t)(buf[ZANIR_OFF_HEADER_BYTES] | buf[ZANIR_OFF_HEADER_BYTES + 1] << 8);
    image.bones = zanir_rd32(buf + ZANIR_OFF_BONES);
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        image.cap[t] = zanir_rd32(buf + ZANIR_OFF_CAP + 4 * t);
        image.live[t] = zanir_rd32(buf + ZANIR_OFF_LIVE + 4 * t);
        image.free[t] = zanir_rd32(buf + ZANIR_OFF_FREE + 4 * t);
    }
    image.payload_bytes = (uint64_t)zanir_rd32(buf + ZANIR_OFF_PAYLOAD)
                          | (uint64_t)zanir_rd32(buf + ZANIR_OFF_PAYLOAD + 4) << 32;
    memcpy(image.checksum, buf + ZANIR_OFF_CHECKSUM, ZANIREG_CHECKSUM_BYTES);
    if (image.version != ZANIREG_FORMAT_VERSION || image.header_bytes != ZANIREG_HEADER_BYTES)
        return ZANIREG_ERR_FORMAT;
    if (image.payload_bytes != (uint64_t)(len - ZANIREG_HEADER_BYTES))
        return ZANIREG_ERR_FORMAT;
    struct zani_sha3 sha;
    uint8_t digest[ZANIREG_CHECKSUM_BYTES];
    zanir_sha3_init(&sha);
    zanir_sha3_update(&sha, buf, ZANIR_OFF_CHECKSUM);
    zanir_sha3_update(&sha, buf + ZANIREG_HEADER_BYTES, len - ZANIREG_HEADER_BYTES);
    zanir_sha3_final(&sha, digest);
    if (memcmp(digest, image.checksum, ZANIREG_CHECKSUM_BYTES) != 0)
        return ZANIREG_ERR_CHECKSUM;
    if (out)
        *out = image;
    return ZANIREG_OK;
}

int zanireg_peek(const uint8_t *buf, size_t len, struct zanireg_image *out)
{
    if (!buf)
        return ZANIREG_ERR_ARG;
    return zanir_image_probe(buf, len, out);
}

static bool zanir_image_fits(const struct zanireg *reg, const struct zanireg_image *image)
{
    if (image->bones != reg->limits.bones)
        return false;
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        if (image->cap[t] != reg->cap[t])
            return false;
        if (image->live[t] > reg->cap[t] || image->free[t] > reg->cap[t] - image->live[t])
            return false;
    }
    return true;
}

/* ---- records ---- */

/* A record slot must be in range, strictly after the previous one and hold
 * a generation that was issued at least once. */
static bool zanir_slot_fresh(const struct zanireg *reg, unsigned table, uint32_t index,
                             uint32_t generation, uint32_t *next_index)
{
    if (index >= reg->cap[table] || index < *next_index || generation == 0)
        return false;
    *next_index = index + 1;
    return true;
}

static void zanir_slot_load(struct zanireg *reg, unsigned table, uint32_t index, uint32_t generation)
{
    struct zanir_slot *slot = zanir_slot(reg, table, index);
    slot->live = 1;
    slot->generation = generation;
}

static int zanir_load_skeletons(struct zanireg *reg, struct zanir_source *r, uint32_t count)
{
    uint32_t next = 0;
    for (uint32_t n = 0; n < count; ++n) {
        uint32_t index = zanir_r32(r), generation = zanir_r32(r), bones = zanir_r32(r);
        if (r->bad)
            break;
        if (!zanir_slot_fresh(reg, 0, index, generation, &next) || bones == 0
            || bones > reg->limits.bones)
            return ZANIREG_ERR_FORMAT;
        struct zanir_skeleton *s = (struct zanir_skeleton *)zanir_slot(reg, 0, index);
        const uint8_t *parents = zanir_rtake(r, (size_t)bones * 4);
        if (!parents)
            break;
        for (uint32_t i = 0; i < bones; ++i)
            s->bone[i].parent = zanir_rd32(parents + 4 * i);
        zanir_rhash(r, &s->bind_pose);
        if (r->bad)
            break;
        if (!zanir_hash_canonical(&s->bind_pose) || s->bind_pose.kind == ZANIREG_HASH_NONE)
            return ZANIREG_ERR_FORMAT;
        if (zanir_layout_bones(s, bones) != ZANIREG_OK)
            return ZANIREG_ERR_FORMAT;
        zanir_slot_load(reg, 0, index, generation);
    }
    return r->bad ? ZANIREG_ERR_FORMAT : ZANIREG_OK;
}

static int zanir_load_morphs(struct zanireg *reg, struct zanir_source *r, uint32_t count)
{
    uint32_t next = 0;
    for (uint32_t n = 0; n < count; ++n) {
        struct zanireg_morph desc;
        memset(&desc, 0, sizeof desc);
        uint32_t index = zanir_r32(r), generation = zanir_r32(r);
        desc.skeleton = zanir_r64(r);
        desc.name = zanir_r64(r);
        desc.targets = zanir_r32(r);
        zanir_rhash(r, &desc.content);
        if (r->bad)
            break;
        if (!zanir_slot_fresh(reg, 1, index, generation, &next) || !zanir_hash_canonical(&desc.content))
            return ZANIREG_ERR_FORMAT;
        if (zanir_morph_check(reg, &desc) != ZANIREG_OK)
            return ZANIREG_ERR_FORMAT;
        zanir_slot_load(reg, 1, index, generation);
        zanir_morph_fill(zanir_slot(reg, 1, index), &desc);
    }
    return r->bad ? ZANIREG_ERR_FORMAT : ZANIREG_OK;
}

static int zanir_load_materials(struct zanireg *reg, struct zanir_source *r, uint32_t count)
{
    uint32_t next = 0;
    for (uint32_t n = 0; n < count; ++n) {
        struct zanireg_material desc;
        memset(&desc, 0, sizeof desc);
        uint32_t index = zanir_r32(r), generation = zanir_r32(r);
        desc.skeleton = zanir_r64(r);
        desc.name = zanir_r64(r);
        desc.layer = zanir_r32(r);
        zanir_rhash(r, &desc.content);
        if (r->bad)
            break;
        if (!zanir_slot_fresh(reg, 2, index, generation, &next) || !zanir_hash_canonical(&desc.content))
            return ZANIREG_ERR_FORMAT;
        if (zanir_material_check(reg, &desc) != ZANIREG_OK)
            return ZANIREG_ERR_FORMAT;
        zanir_slot_load(reg, 2, index, generation);
        zanir_material_fill(zanir_slot(reg, 2, index), &desc);
    }
    return r->bad ? ZANIREG_ERR_FORMAT : ZANIREG_OK;
}

static bool zanir_read_links(struct zanir_source *r, zanireg_handle *links, uint8_t count)
{
    for (uint8_t i = 0; i < count; ++i) {
        links[i] = zanir_r64(r);
        if (i && zanireg_handle_index(links[i - 1]) >= zanireg_handle_index(links[i]))
            return false;
    }
    return !r->bad;
}

static int zanir_load_clips(struct zanireg *reg, struct zanir_source *r, uint32_t count)
{
    uint32_t next = 0;
    for (uint32_t n = 0; n < count; ++n) {
        struct zanireg_clip desc;
        memset(&desc, 0, sizeof desc);
        uint32_t index = zanir_r32(r), generation = zanir_r32(r);
        desc.skeleton = zanir_r64(r);
        desc.frames = zanir_r32(r);
        desc.fps_milli = zanir_r32(r);
        desc.flags = zanir_r8(r);
        desc.morph_count = zanir_r8(r);
        desc.material_count = zanir_r8(r);
        uint8_t reserved = zanir_r8(r);
        zanir_rhash(r, &desc.content);
        if (r->bad || reserved != 0 || desc.morph_count > ZANIREG_CLIP_MORPH_MAX
            || desc.material_count > ZANIREG_CLIP_MATERIAL_MAX)
            return ZANIREG_ERR_FORMAT;
        if (!zanir_read_links(r, desc.morph, desc.morph_count)
            || !zanir_read_links(r, desc.material, desc.material_count))
            return ZANIREG_ERR_FORMAT;
        if (!zanir_slot_fresh(reg, 3, index, generation, &next) || !zanir_hash_canonical(&desc.content))
            return ZANIREG_ERR_FORMAT;
        if (zanir_clip_check(reg, &desc) != ZANIREG_OK)
            return ZANIREG_ERR_FORMAT;
        zanir_slot_load(reg, 3, index, generation);
        zanir_clip_fill(zanir_slot(reg, 3, index), &desc);
    }
    return r->bad ? ZANIREG_ERR_FORMAT : ZANIREG_OK;
}

/* ---- free lists ---- */

/* Entries arrive head first. Each must name a slot that is neither live nor
 * already listed; the `live == 2` mark makes a repeated entry visible. */
static int zanir_load_free(struct zanireg *reg, struct zanir_source *r, const struct zanireg_image *image)
{
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        uint32_t previous = reg->cap[t];
        reg->free_head[t] = previous;
        for (uint32_t n = 0; n < image->free[t]; ++n) {
            uint32_t index = zanir_r32(r), generation = zanir_r32(r);
            if (r->bad)
                return ZANIREG_ERR_FORMAT;
            if (index >= reg->cap[t] || generation == UINT32_MAX)
                return ZANIREG_ERR_FORMAT;
            struct zanir_slot *slot = zanir_slot(reg, t, index);
            if (slot->live != 0)
                return ZANIREG_ERR_FORMAT;
            if (n == 0)
                reg->free_head[t] = index;
            else
                zanir_slot(reg, t, previous)->next_free = index;
            slot->live = 2;
            slot->generation = generation;
            previous = index;
        }
        if (previous != reg->cap[t])
            zanir_slot(reg, t, previous)->next_free = reg->cap[t];
        reg->free_count[t] = image->free[t];
    }
    return ZANIREG_OK;
}

/* Every remaining slot must have an explicit retirement index in table order. */
static int zanir_load_finish(struct zanireg *reg, struct zanir_source *r)
{
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        for (uint32_t index = 0; index < reg->cap[t]; ++index) {
            struct zanir_slot *slot = zanir_slot(reg, t, index);
            if (slot->live == 2)
                slot->live = 0;
            else if (slot->live == 0) {
                if (zanir_r32(r) != index || r->bad)
                    return ZANIREG_ERR_FORMAT;
                slot->generation = UINT32_MAX;
            }
        }
    }
    return r->pos == r->len ? ZANIREG_OK : ZANIREG_ERR_FORMAT;
}

static int zanir_image_load(struct zanireg *reg, const uint8_t *payload, size_t bytes,
                            const struct zanireg_image *image)
{
    struct zanir_source reader = { payload, bytes, 0, false };
    int rc = zanir_load_skeletons(reg, &reader, image->live[0]);
    if (rc == ZANIREG_OK)
        rc = zanir_load_morphs(reg, &reader, image->live[1]);
    if (rc == ZANIREG_OK)
        rc = zanir_load_materials(reg, &reader, image->live[2]);
    if (rc == ZANIREG_OK)
        rc = zanir_load_clips(reg, &reader, image->live[3]);
    if (rc == ZANIREG_OK)
        rc = zanir_load_free(reg, &reader, image);
    if (rc != ZANIREG_OK)
        return rc;
    return zanir_load_finish(reg, &reader);
}

int zanireg_decode(struct zanireg *reg, const uint8_t *buf, size_t len)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!buf || zanir_aliases(reg, buf, len))
        return ZANIREG_ERR_ARG;
    struct zanireg_image image;
    rc = zanir_image_probe(buf, len, &image);
    if (rc)
        return rc;
    if (!zanir_image_fits(reg, &image))
        return ZANIREG_ERR_CAPACITY;
    size_t bank = reg->storage_bytes / 2;
    struct zanireg stage = *reg;
    stage.storage = reg->storage + bank;
    stage.storage_bytes = bank;
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t)
        stage.tables[t] = (uint8_t *)reg->tables[t] + bank;
    rc = zanir_image_load(&stage, buf + ZANIREG_HEADER_BYTES, (size_t)image.payload_bytes, &image);
    if (rc == ZANIREG_OK) {
        memcpy(reg->storage, stage.storage, bank);
        memcpy(reg->live, image.live, sizeof reg->live);
        memcpy(reg->free_head, stage.free_head, sizeof reg->free_head);
        memcpy(reg->free_count, stage.free_count, sizeof reg->free_count);
    }
    /* Staging storage is always zero between calls, including after errors. */
    memset(stage.storage, 0, bank);
    return rc;
}
