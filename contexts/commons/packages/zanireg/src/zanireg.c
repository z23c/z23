/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Storage layout, handle resolution and slot lifetime shared by the tables. */
#include "zanireg_internal.h"

static_assert(ZANIREG_HEADER_BYTES == ZANIR_OFF_CHECKSUM + ZANIREG_CHECKSUM_BYTES,
              "image header layout");
static_assert(ZANIREG_KIND_CLIP - ZANIREG_KIND_SKELETON + 1 == ZANIREG_TABLES,
              "one table per record kind");
static_assert(offsetof(struct zanir_skeleton, bone) % _Alignof(uint64_t) == 0,
              "every skeleton slot stays aligned for every bone count");

bool zanir_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_bytes : x - y < b_bytes;
}

bool zanir_aliases(const struct zanireg *reg, const void *p, size_t bytes)
{
    return zanir_overlaps(reg, sizeof *reg, p, bytes)
        || zanir_overlaps(reg->storage, reg->storage_bytes, p, bytes);
}

int zanir_check(const struct zanireg *reg)
{
    if (!reg)
        return ZANIREG_ERR_ARG;
    return reg->state == ZANIR_STATE ? ZANIREG_OK : ZANIREG_ERR_STATE;
}

enum zanireg_kind zanireg_handle_kind(zanireg_handle handle)
{
    return (enum zanireg_kind)((handle >> 28) & 0xFu);
}

uint32_t zanireg_handle_index(zanireg_handle handle)
{
    return (uint32_t)(handle & 0x0FFFFFFFu);
}

uint32_t zanireg_handle_generation(zanireg_handle handle)
{
    return (uint32_t)(handle >> 32);
}

zanireg_handle zanir_handle(enum zanireg_kind kind, uint32_t generation, uint32_t index)
{
    return (uint64_t)generation << 32 | (uint64_t)kind << 28 | index;
}

static bool zanir_kind_ok(enum zanireg_kind kind)
{
    return kind >= ZANIREG_KIND_SKELETON && kind <= ZANIREG_KIND_CLIP;
}

struct zanir_slot *zanir_slot(struct zanireg *reg, unsigned table, uint32_t index)
{
    return (struct zanir_slot *)((uint8_t *)reg->tables[table]
                                 + (size_t)index * reg->strides[table]);
}

const struct zanir_slot *zanir_cslot(const struct zanireg *reg, unsigned table, uint32_t index)
{
    return (const struct zanir_slot *)((const uint8_t *)reg->tables[table]
                                       + (size_t)index * reg->strides[table]);
}

/* Live slot of the requested kind, or null for a none, stale, wrong-kind or
 * out-of-range handle. Constant time. */
struct zanir_slot *zanir_find(const struct zanireg *reg, zanireg_handle handle,
                              enum zanireg_kind kind)
{
    if (!zanir_kind_ok(kind) || zanireg_handle_kind(handle) != kind)
        return NULL;
    uint32_t index = zanireg_handle_index(handle);
    unsigned table = (unsigned)kind - 1;
    if (index >= reg->cap[table])
        return NULL;
    struct zanir_slot *slot = zanir_slot((struct zanireg *)reg, table, index);
    if (slot->live != 1 || slot->generation != zanireg_handle_generation(handle))
        return NULL;
    return slot;
}

bool zanireg_valid(const struct zanireg *reg, zanireg_handle handle)
{
    return zanir_check(reg) == ZANIREG_OK
        && zanir_find(reg, handle, zanireg_handle_kind(handle)) != NULL;
}

static bool zanir_add_product(uint64_t *total, uint64_t count, uint64_t each)
{
    if (count == 0)
        return true;
    if (each > UINT64_MAX / count || count * each > UINT64_MAX - *total)
        return false;
    *total += count * each;
    return true;
}

static size_t zanir_skeleton_stride(uint32_t bones)
{
    return offsetof(struct zanir_skeleton, bone) + (size_t)bones * sizeof(struct zanir_bone);
}

size_t zanireg_bytes_needed(const struct zanireg_limits *limits)
{
    if (!limits || !limits->bones || limits->bones > ZANIREG_BONES_MAX)
        return 0;
    const uint32_t caps[ZANIREG_TABLES] = {
        limits->skeletons, limits->morphs, limits->materials, limits->clips
    };
    uint64_t total = 0;
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t)
        if (caps[t] > ZANIREG_CAP_MAX)
            return 0;
    if (!zanir_add_product(&total, caps[0], zanir_skeleton_stride(limits->bones))
        || !zanir_add_product(&total, caps[1], sizeof(struct zanir_morph))
        || !zanir_add_product(&total, caps[2], sizeof(struct zanir_material))
        || !zanir_add_product(&total, caps[3], sizeof(struct zanir_clip)))
        return 0;
    /* The second bank stages a complete image before replacing live tables. */
    return total <= SIZE_MAX / 2 ? (size_t)total * 2 : 0;
}

int zanireg_init(struct zanireg *reg, void *storage, size_t storage_bytes,
                 const struct zanireg_limits *limits)
{
    size_t needed = zanireg_bytes_needed(limits);
    if (!reg || !storage || !limits || needed == 0 || storage_bytes < needed)
        return ZANIREG_ERR_ARG;
    if ((uintptr_t)storage % _Alignof(uint64_t) != 0)
        return ZANIREG_ERR_ARG;
    if (zanir_overlaps(reg, sizeof *reg, storage, storage_bytes))
        return ZANIREG_ERR_ARG;
    struct zanireg_limits copy = *limits;
    memset(reg, 0, sizeof *reg);
    reg->limits = copy;
    reg->storage = storage;
    reg->storage_bytes = needed;
    reg->cap[0] = copy.skeletons;
    reg->cap[1] = copy.morphs;
    reg->cap[2] = copy.materials;
    reg->cap[3] = copy.clips;
    reg->strides[0] = zanir_skeleton_stride(copy.bones);
    reg->strides[1] = sizeof(struct zanir_morph);
    reg->strides[2] = sizeof(struct zanir_material);
    reg->strides[3] = sizeof(struct zanir_clip);
    uint8_t *next = storage;
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        reg->tables[t] = next;
        next += (size_t)reg->cap[t] * reg->strides[t];
    }
    reg->state = ZANIR_STATE;
    memset(storage, 0, needed);
    zanir_relink(reg);
    return ZANIREG_OK;
}

/* Marks a slot free and advances its generation. */
static void zanir_bump(struct zanir_slot *slot)
{
    slot->live = 0;
    if (slot->generation != UINT32_MAX)
        slot->generation++;
}

/* Rebuilds every free list in ascending slot order, leaving retired slots
 * (generation UINT32_MAX) out. */
void zanir_relink(struct zanireg *reg)
{
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        uint32_t head = reg->cap[t], count = 0;
        for (uint32_t index = reg->cap[t]; index-- > 0;) {
            struct zanir_slot *slot = zanir_slot(reg, t, index);
            if (slot->live || slot->generation == UINT32_MAX)
                continue;
            slot->next_free = head;
            head = index;
            count++;
        }
        reg->free_head[t] = head;
        reg->free_count[t] = count;
    }
}

/* Frees every live slot; generations keep advancing. */
void zanir_release_all(struct zanireg *reg)
{
    for (unsigned t = 0; t < ZANIREG_TABLES; ++t) {
        for (uint32_t index = 0; index < reg->cap[t]; ++index) {
            struct zanir_slot *slot = zanir_slot(reg, t, index);
            if (slot->live)
                zanir_bump(slot);
        }
        reg->live[t] = 0;
    }
}

int zanireg_clear(struct zanireg *reg)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    zanir_release_all(reg);
    zanir_relink(reg);
    return ZANIREG_OK;
}

/* Takes the head free slot. Returns the table capacity when the table is full. */
uint32_t zanir_acquire(struct zanireg *reg, unsigned table)
{
    uint32_t index = reg->free_head[table];
    if (index == reg->cap[table])
        return index;
    struct zanir_slot *slot = zanir_slot(reg, table, index);
    reg->free_head[table] = slot->next_free;
    reg->free_count[table]--;
    reg->live[table]++;
    slot->generation++;
    slot->live = 1;
    return index;
}

/* Returns a slot to its table. A slot whose generation reached UINT32_MAX is
 * retired instead, so an ancient handle can never alias a later record. */
void zanir_release(struct zanireg *reg, unsigned table, uint32_t index)
{
    struct zanir_slot *slot = zanir_slot(reg, table, index);
    zanir_bump(slot);
    reg->live[table]--;
    if (slot->generation == UINT32_MAX)
        return;
    slot->next_free = reg->free_head[table];
    reg->free_head[table] = index;
    reg->free_count[table]++;
}

static zanireg_handle zanir_scan(const struct zanireg *reg, enum zanireg_kind kind,
                                 uint32_t from)
{
    if (reg->state != ZANIR_STATE || !zanir_kind_ok(kind))
        return ZANIREG_HANDLE_NONE;
    unsigned table = (unsigned)kind - 1;
    for (uint32_t index = from; index < reg->cap[table]; ++index) {
        const struct zanir_slot *slot = zanir_cslot(reg, table, index);
        if (slot->live == 1)
            return zanir_handle(kind, slot->generation, index);
    }
    return ZANIREG_HANDLE_NONE;
}

zanireg_handle zanireg_first(const struct zanireg *reg, enum zanireg_kind kind)
{
    if (!reg)
        return ZANIREG_HANDLE_NONE;
    return zanir_scan(reg, kind, 0);
}

zanireg_handle zanireg_next(const struct zanireg *reg, zanireg_handle after)
{
    if (!reg)
        return ZANIREG_HANDLE_NONE;
    return zanir_scan(reg, zanireg_handle_kind(after), zanireg_handle_index(after) + 1);
}

static uint32_t zanir_table_count(const struct zanireg *reg, enum zanireg_kind kind, bool live)
{
    if (!reg || reg->state != ZANIR_STATE || !zanir_kind_ok(kind))
        return 0;
    return (live ? reg->live : reg->cap)[(unsigned)kind - 1];
}

uint32_t zanireg_count(const struct zanireg *reg, enum zanireg_kind kind)
{
    return zanir_table_count(reg, kind, true);
}

uint32_t zanireg_capacity(const struct zanireg *reg, enum zanireg_kind kind)
{
    return zanir_table_count(reg, kind, false);
}

uint32_t zanireg_bones_max(const struct zanireg *reg)
{
    return zanir_check(reg) == ZANIREG_OK ? reg->limits.bones : 0;
}

/* One frame interval lasts 1e9 / fps_milli microseconds; a clip of n frames
 * spans n - 1 of them. The product stays below 2^64 for any frame count. */
uint64_t zanireg_clip_span_us(uint32_t frames, uint32_t fps_milli)
{
    if (frames == 0 || fps_milli == 0)
        return 0;
    return (uint64_t)(frames - 1) * UINT64_C(1000000000) / fps_milli;
}

const char *zanireg_strerror(int status)
{
    static const char *const texts[] = {
        "ok",
        "invalid argument: null, misaligned, aliasing or overflowing",
        "registry object is not initialized",
        "table is full",
        "handle is none, stale or of another kind",
        "descriptor field out of range",
        "bone parent chain is cyclic",
        "record is still named by another live record",
        "output capacity is too small",
        "image is malformed, truncated or not canonical",
        "image checksum does not match",
        "image capacities differ from the registry",
    };
    static_assert(sizeof texts / sizeof texts[0] == ZANIREG_ERR_CAPACITY + 1,
                  "one text per status");
    if (status < 0 || (unsigned)status >= sizeof texts / sizeof texts[0])
        return "unknown status";
    return texts[status];
}
