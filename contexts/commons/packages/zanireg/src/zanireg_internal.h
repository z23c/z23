/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Slot layout and helpers shared by the zanireg translation units. */
#ifndef ZANIREG_INTERNAL_H
#define ZANIREG_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "zanireg/zanireg.h"

enum {
    ZANIR_STATE = 0x5A524731u,    /* marks an initialized registry object */
    ZANIR_DEPTH_UNKNOWN = 0xFFFFFFFFu,
    /* Byte offsets of the image header fields. */
    ZANIR_OFF_VERSION = 8,
    ZANIR_OFF_HEADER_BYTES = 10,
    ZANIR_OFF_BONES = 12,
    ZANIR_OFF_CAP = 16,
    ZANIR_OFF_LIVE = 32,
    ZANIR_OFF_FREE = 48,
    ZANIR_OFF_PAYLOAD = 64,
    ZANIR_OFF_CHECKSUM = 72,
    /* Image record sizes before the variable parts (bone parents, links). */
    ZANIR_HASH_IMAGE_BYTES = 1 + ZANIREG_HASH_BYTES
};

#define ZANIR_MAGIC "ZANIREG\n"
static_assert(sizeof ZANIR_MAGIC - 1 == ZANIR_OFF_VERSION, "magic width");

/* Header of every slot. Table index = kind - 1. */
struct zanir_slot {
    uint32_t generation; /* 0 until first use; a live slot holds 1..UINT32_MAX */
    uint32_t next_free;  /* free-list link; the table capacity ends the list */
    uint8_t live;        /* 0 free, 1 live, 2 free but listed while loading */
};

struct zanir_bone {
    uint32_t parent;
    uint32_t depth;
};

struct zanir_skeleton {
    struct zanir_slot slot;
    uint32_t bones;
    uint32_t depth;
    struct zanireg_hash bind_pose;
    struct zanir_bone bone[]; /* limits.bones entries follow */
};

/* Leading fields shared by the morph-target and material slots: the slot
 * header and the skeleton the record is bound to. */
struct zanir_bound {
    struct zanir_slot slot;
    zanireg_handle skeleton;
};

struct zanir_morph {
    struct zanir_bound bound;
    uint64_t name;
    uint32_t targets;
    struct zanireg_hash content;
};

struct zanir_material {
    struct zanir_bound bound;
    uint64_t name;
    uint32_t layer;
    struct zanireg_hash content;
};

struct zanir_clip {
    struct zanir_slot slot;
    zanireg_handle skeleton;
    uint32_t frames;
    uint32_t fps_milli;
    uint32_t flags;
    uint8_t morph_count;
    uint8_t material_count;
    struct zanireg_hash content;
    zanireg_handle morph[ZANIREG_CLIP_MORPH_MAX];
    zanireg_handle material[ZANIREG_CLIP_MATERIAL_MAX];
};

/* Incremental SHA3-256; finalize once, then initialize again to reuse. */
struct zani_sha3 {
    uint64_t state[25];
    uint8_t block[136];
    size_t fill;
};

/* zani_hash.c */
void zanir_sha3_init(struct zani_sha3 *ctx);
void zanir_sha3_update(struct zani_sha3 *ctx, const void *data, size_t len);
void zanir_sha3_final(struct zani_sha3 *ctx, uint8_t out[ZANIREG_CHECKSUM_BYTES]);
bool zanir_content_ok(const struct zanireg_hash *hash, bool allow_none);
bool zanir_hash_canonical(const struct zanireg_hash *hash);
void zanir_hash_normalize(struct zanireg_hash *hash);

/* zanireg.c */
bool zanir_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zanir_aliases(const struct zanireg *reg, const void *p, size_t bytes);
int zanir_check(const struct zanireg *reg);
struct zanir_slot *zanir_slot(struct zanireg *reg, unsigned table, uint32_t index);
const struct zanir_slot *zanir_cslot(const struct zanireg *reg, unsigned table, uint32_t index);
struct zanir_slot *zanir_find(const struct zanireg *reg, zanireg_handle handle,
                              enum zanireg_kind kind);
zanireg_handle zanir_handle(enum zanireg_kind kind, uint32_t generation, uint32_t index);
uint32_t zanir_acquire(struct zanireg *reg, unsigned table);
void zanir_release(struct zanireg *reg, unsigned table, uint32_t index);
void zanir_relink(struct zanireg *reg);
void zanir_release_all(struct zanireg *reg);

/* zani_skeleton.c */
int zanir_layout_bones(struct zanir_skeleton *s, uint32_t bones);

/* zani_registry.c */
int zanir_morph_check(const struct zanireg *reg, const void *desc);
int zanir_material_check(const struct zanireg *reg, const void *desc);
int zanir_clip_check(const struct zanireg *reg, const void *desc);
void zanir_morph_fill(void *slot, const void *desc);
void zanir_material_fill(void *slot, const void *desc);
void zanir_clip_fill(void *slot, const void *desc);

/* zani_deps.c */
size_t zanir_dependent_count(const struct zanireg *reg, zanireg_handle handle);

#endif
