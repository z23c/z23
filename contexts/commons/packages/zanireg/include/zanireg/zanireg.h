/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIREG_H
#define ZANIREG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zanireg: an animation resource registry over caller-owned storage.
 *
 * Four fixed-capacity tables share one backing buffer: skeletons,
 * morph-target sets, material-binding slots and clips. A record is found in
 * constant time through a 64-bit handle that carries a table kind, a slot
 * index and a generation; a freed or never-issued handle names nothing.
 * The registry allocates nothing and holds no state outside its object.
 *
 * A skeleton carries the morph-target sets and material-binding slots that rest
 * on its bind pose. A clip names one skeleton and up to
 * ZANIREG_CLIP_MORPH_MAX morph-target sets and ZANIREG_CLIP_MATERIAL_MAX
 * material-binding slots of that same skeleton. A record that another live
 * record still names cannot be removed.
 *
 * zanireg_encode writes the whole registry as one canonical image: a registry
 * state has exactly one image, and zanireg_decode restores that state with
 * every handle intact.
 */

enum {
    ZANIREG_FORMAT_VERSION = 1,
    ZANIREG_HEADER_BYTES = 104,
    ZANIREG_CHECKSUM_BYTES = 32,
    ZANIREG_HASH_BYTES = 32,
    ZANIREG_TABLES = 4,
    ZANIREG_CAP_MAX = 0x0FFFFFFFu,       /* slots one table may hold */
    ZANIREG_BONES_MAX = 0xFFFFu,         /* bones one skeleton may hold */
    ZANIREG_PARENT_NONE = 0xFFFFFFFFu,   /* parent index of a root bone */
    ZANIREG_CLIP_MORPH_MAX = 4,
    ZANIREG_CLIP_MATERIAL_MAX = 4,
    ZANIREG_CLIP_ROOT_MOTION = 1u << 0,
    ZANIREG_CLIP_FLAGS_MASK = ZANIREG_CLIP_ROOT_MOTION
};

/* Table order: skeleton, morph-target set, material-binding slot, clip. */
enum zanireg_kind {
    ZANIREG_KIND_NONE = 0,
    ZANIREG_KIND_SKELETON = 1,
    ZANIREG_KIND_MORPH = 2,
    ZANIREG_KIND_MATERIAL = 3,
    ZANIREG_KIND_CLIP = 4
};

enum zanireg_hash_kind {
    ZANIREG_HASH_NONE = 0,
    ZANIREG_HASH_FNV1A64 = 1,
    ZANIREG_HASH_SHA3_256 = 2
};

enum zanireg_status {
    ZANIREG_OK = 0,
    ZANIREG_ERR_ARG = 1,        /* null, misaligned, aliasing or overflowing argument */
    ZANIREG_ERR_STATE = 2,      /* registry object is not initialized */
    ZANIREG_ERR_FULL = 3,       /* table has no free slot */
    ZANIREG_ERR_HANDLE = 4,     /* none, stale or wrong-kind handle */
    ZANIREG_ERR_RANGE = 5,      /* descriptor field out of range */
    ZANIREG_ERR_CYCLE = 6,      /* bone parent chain is cyclic */
    ZANIREG_ERR_REFERENCED = 7, /* another live record still names the record */
    ZANIREG_ERR_NOSPACE = 8,    /* output capacity is too small */
    ZANIREG_ERR_FORMAT = 9,     /* image is malformed, truncated or not canonical */
    ZANIREG_ERR_CHECKSUM = 10,  /* image checksum does not match */
    ZANIREG_ERR_CAPACITY = 11   /* image capacities differ from the registry */
};

/* Bits 63..32 generation, 31..28 kind, 27..0 slot index. Zero names nothing. */
typedef uint64_t zanireg_handle;
#define ZANIREG_HANDLE_NONE ((zanireg_handle)0)

/* Content digest: a 64-bit FNV-1a value stored big-endian in bytes[0..8)
 * with the rest zero, or a 32-byte SHA3-256 value. */
struct zanireg_hash {
    uint8_t kind;
    uint8_t bytes[ZANIREG_HASH_BYTES];
};

struct zanireg_limits {
    uint32_t skeletons;
    uint32_t bones;    /* most bones one skeleton may hold, 1..ZANIREG_BONES_MAX */
    uint32_t morphs;
    uint32_t materials;
    uint32_t clips;
};

/* Descriptor of one skeleton. On input, `parents` (passed separately to
 * zanireg_skeleton_add) holds `bones` entries: the parent bone index or
 * ZANIREG_PARENT_NONE for a root. Any order is accepted; a chain that never
 * reaches a root is rejected. On output `depth` is the largest distance from
 * a bone to its root. */
struct zanireg_skeleton {
    uint32_t bones;
    uint32_t depth;
    struct zanireg_hash bind_pose;
};

/* A set of morph targets deforming the mesh bound to `skeleton`. */
struct zanireg_morph {
    zanireg_handle skeleton;
    uint64_t name;    /* caller's digest of the set name, stored verbatim */
    uint32_t targets; /* morph targets in the set, at least 1 */
    struct zanireg_hash content;
};

/* A named slot of the mesh bound to `skeleton` where a material attaches.
 * The none hash leaves the slot unbound. */
struct zanireg_material {
    zanireg_handle skeleton;
    uint64_t name;    /* caller's digest of the slot name, stored verbatim */
    uint32_t layer;   /* consumer's sort key, stored verbatim */
    struct zanireg_hash content;
};

/* An animation clip for `skeleton`. On input set morph_count entries of
 * morph and material_count entries of material; they are stored sorted by
 * slot index and returned that way, with unused entries none. */
struct zanireg_clip {
    zanireg_handle skeleton;
    uint32_t frames;    /* at least 1 */
    uint32_t fps_milli; /* frames per second times 1000, at least 1 */
    uint32_t flags;     /* ZANIREG_CLIP_FLAGS_MASK */
    struct zanireg_hash content;
    uint32_t morph_count;
    zanireg_handle morph[ZANIREG_CLIP_MORPH_MAX];
    uint32_t material_count;
    zanireg_handle material[ZANIREG_CLIP_MATERIAL_MAX];
};

/* Header of a canonical image, as reported by zanireg_peek. */
struct zanireg_image {
    uint16_t version;
    uint16_t header_bytes;
    uint32_t bones;
    uint32_t cap[ZANIREG_TABLES];
    uint32_t live[ZANIREG_TABLES];
    uint32_t free[ZANIREG_TABLES];
    uint64_t payload_bytes;
    uint8_t checksum[ZANIREG_CHECKSUM_BYTES];
};

/* Value type: the caller allocates it outside, and never overlapping, the
 * storage it is initialized with. */
struct zanireg {
    uint8_t *storage;
    size_t storage_bytes;
    void *tables[ZANIREG_TABLES];
    size_t strides[ZANIREG_TABLES];
    struct zanireg_limits limits;
    uint32_t cap[ZANIREG_TABLES];
    uint32_t live[ZANIREG_TABLES];
    uint32_t free_head[ZANIREG_TABLES];
    uint32_t free_count[ZANIREG_TABLES];
    uint32_t state;
};

/* ---- digests ---- */

/* FNV-1a-64 of len bytes; zero when data is null and len is nonzero. */
uint64_t zanireg_fnv1a64(const void *data, size_t len);

/* SHA3-256 of exactly len bytes. False when out overlaps data. */
bool zanireg_sha3_256(const void *data, size_t len, uint8_t out[ZANIREG_CHECKSUM_BYTES]);

void zanireg_hash_fnv(struct zanireg_hash *out, uint64_t value);
void zanireg_hash_sha3(struct zanireg_hash *out, const uint8_t digest[ZANIREG_HASH_BYTES]);

/* Digest of len bytes in the requested kind. */
bool zanireg_hash_of(struct zanireg_hash *out, enum zanireg_hash_kind kind,
                     const void *data, size_t len);

/* ---- handles ---- */

enum zanireg_kind zanireg_handle_kind(zanireg_handle handle);
uint32_t zanireg_handle_index(zanireg_handle handle);
uint32_t zanireg_handle_generation(zanireg_handle handle);

/* True when handle names a live record of any kind. */
bool zanireg_valid(const struct zanireg *reg, zanireg_handle handle);

/* ---- storage ---- */

/* Bytes for a registry with these limits: zero when an argument is out of
 * range, every table is empty or the layout does not fit size_t. */
size_t zanireg_bytes_needed(const struct zanireg_limits *limits);

/* Zeros storage and leaves every slot free. False statuses: storage must be
 * aligned for uint64_t, hold the needed bytes and not overlap reg. */
int zanireg_init(struct zanireg *reg, void *storage, size_t storage_bytes,
                 const struct zanireg_limits *limits);

/* Frees every record. Generations keep counting, so no earlier handle
 * becomes live again. */
int zanireg_clear(struct zanireg *reg);

uint32_t zanireg_count(const struct zanireg *reg, enum zanireg_kind kind);
uint32_t zanireg_capacity(const struct zanireg *reg, enum zanireg_kind kind);
uint32_t zanireg_bones_max(const struct zanireg *reg);

/* Live handles of one kind in ascending slot order. */
zanireg_handle zanireg_first(const struct zanireg *reg, enum zanireg_kind kind);
zanireg_handle zanireg_next(const struct zanireg *reg, zanireg_handle after);

/* ---- records ---- */

int zanireg_skeleton_add(struct zanireg *reg, const struct zanireg_skeleton *desc,
                         const uint32_t *parents, zanireg_handle *out);
int zanireg_skeleton_get(const struct zanireg *reg, zanireg_handle handle,
                         struct zanireg_skeleton *out);

/* Copies the parent index and the depth below the root of every bone. Either
 * array may be null; cap counts entries of each and must cover every bone. */
int zanireg_skeleton_bones(const struct zanireg *reg, zanireg_handle handle,
                           uint32_t *parents, uint32_t *depths, size_t cap);

int zanireg_morph_add(struct zanireg *reg, const struct zanireg_morph *desc,
                      zanireg_handle *out);
int zanireg_morph_get(const struct zanireg *reg, zanireg_handle handle,
                      struct zanireg_morph *out);

int zanireg_material_add(struct zanireg *reg, const struct zanireg_material *desc,
                         zanireg_handle *out);
int zanireg_material_get(const struct zanireg *reg, zanireg_handle handle,
                         struct zanireg_material *out);

int zanireg_clip_add(struct zanireg *reg, const struct zanireg_clip *desc,
                     zanireg_handle *out);
int zanireg_clip_get(const struct zanireg *reg, zanireg_handle handle,
                     struct zanireg_clip *out);

/* Frees one record. A skeleton, morph-target set or material-binding slot
 * that a live record still names returns ZANIREG_ERR_REFERENCED. */
int zanireg_remove(struct zanireg *reg, zanireg_handle handle);

/* ---- dependencies ---- */

/* Records the given record depends on, in table then slot order: a clip
 * names its skeleton, its morph-target sets and its material-binding slots;
 * a set or slot names its skeleton. A skeleton needs the morph-target sets and material-binding slots bound
 * to it. *count receives the total; when it exceeds cap only the first cap
 * entries are written and the status is ZANIREG_ERR_NOSPACE. */
int zanireg_deps(const struct zanireg *reg, zanireg_handle handle,
                 zanireg_handle *out, size_t cap, size_t *count);

/* Live records that name the given record, in the same order: the
 * morph-target sets and material-binding slots resting on a skeleton, the
 * clips made for it, and the clips linking a set or a slot. */
int zanireg_dependents(const struct zanireg *reg, zanireg_handle handle,
                       zanireg_handle *out, size_t cap, size_t *count);

/* Microseconds from the first frame to the last frame of a clip. */
uint64_t zanireg_clip_span_us(uint32_t frames, uint32_t fps_milli);

/* ---- image ---- */

/* Validates magic, version, exact length and checksum, then reports the
 * header. out may be null to validate alone. */
int zanireg_peek(const uint8_t *buf, size_t len, struct zanireg_image *out);

/* Exact size of the canonical image; zero when reg is unusable. */
size_t zanireg_encoded_bytes(const struct zanireg *reg);

/* Writes the canonical image. *out_len receives the needed size on
 * ZANIREG_ERR_NOSPACE. The SHA3-256 checksum covers every byte of the image
 * except itself. The output buffer and out_len must be disjoint. */
int zanireg_encode(const struct zanireg *reg, uint8_t *buf, size_t cap, size_t *out_len);

/* Restores the registry from an image whose capacities equal its own. On
 * success exactly the handles stored in the image are live; handles issued
 * before the call carry no meaning afterwards and must be dropped. Every failure
 * leaves the registry and its backing storage unchanged. */
int zanireg_decode(struct zanireg *reg, const uint8_t *buf, size_t len);

/* SHA3-256 of the canonical image, equal to the checksum zanireg_encode
 * stores at byte 72. */
int zanireg_digest(const struct zanireg *reg, uint8_t out[ZANIREG_CHECKSUM_BYTES]);

const char *zanireg_strerror(int status);

#ifdef __cplusplus
}
#endif

#endif
