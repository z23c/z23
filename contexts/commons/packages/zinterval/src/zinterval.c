/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zinterval_internal.h"

#include <math.h>

/* ---- storage guards ---- */

/* True when [a, a + a_bytes) and [b, b + b_bytes) share a byte. Address
 * order is decided on integers, so unrelated objects compare safely and an
 * empty range never hits. */
bool zi_hit(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_bytes : x - y < b_bytes;
}

static size_t zi_slots_bytes(uint32_t cap)
{
    return (size_t)cap * sizeof(struct zinterval_slot);
}

static size_t zi_order_bytes(uint32_t cap)
{
    return (size_t)ZI_AXES * cap * sizeof(uint32_t);
}

static size_t zi_tree_bytes(uint32_t cap)
{
    return (size_t)ZI_TREE_NODES * cap * sizeof(float);
}

/* False when [ptr, ptr + bytes) touches the index or any of its arrays. */
bool zi_area_free(const struct zinterval *ix, const void *ptr, size_t bytes)
{
    if (zi_hit(ptr, bytes, ix, sizeof *ix))
        return false;
    if (zi_hit(ptr, bytes, ix->slots, zi_slots_bytes(ix->cap)))
        return false;
    if (zi_hit(ptr, bytes, ix->order, zi_order_bytes(ix->cap)))
        return false;
    return !zi_hit(ptr, bytes, ix->tree, zi_tree_bytes(ix->cap));
}

enum zinterval_status zi_out_ok(const struct zinterval *ix, const void *out,
                                size_t out_bytes, const uint32_t *count)
{
    if (zi_hit(out, out_bytes, count, sizeof *count))
        return ZINTERVAL_E_ALIAS;
    if (!zi_area_free(ix, out, out_bytes))
        return ZINTERVAL_E_ALIAS;
    return zi_area_free(ix, count, sizeof *count) ? ZINTERVAL_OK : ZINTERVAL_E_ALIAS;
}

static bool zi_storage_disjoint(const struct zinterval *ix, const struct zinterval_slot *slots,
                                const uint32_t *order, const float *tree, uint32_t cap)
{
    const void *addr[ZI_AXES + 1] = { ix, slots, order, tree };
    const size_t bytes[ZI_AXES + 1] = {
        sizeof *ix, zi_slots_bytes(cap), zi_order_bytes(cap), zi_tree_bytes(cap)
    };
    uint32_t i, j;
    for (i = 0; i < ZI_AXES + 1; ++i)
        for (j = i + 1; j < ZI_AXES + 1; ++j)
            if (zi_hit(addr[i], bytes[i], addr[j], bytes[j]))
                return false;
    return true;
}

bool zinterval_init(struct zinterval *ix, uint32_t dims, struct zinterval_slot *slots,
                    uint32_t *order, float *tree, uint32_t cap)
{
    uint32_t i;
    if (!ix || (dims != 1 && dims != ZI_AXES) || !cap || !slots || !order || !tree)
        return false;
    if (!zi_storage_disjoint(ix, slots, order, tree, cap))
        return false;
    for (i = 0; i < cap; ++i) {
        slots[i].gen = 0;
        slots[i].next = i + 1; /* the tail links to cap */
    }
    ix->slots = slots;
    ix->order = order;
    ix->tree = tree;
    ix->cap = cap;
    ix->live = 0;
    ix->dims = dims;
    ix->free_head = 0;
    ix->span = 0;
    ix->dirty = false;
    return true;
}

/* ---- boxes ---- */

bool zi_box_ok(uint32_t dims, const struct zinterval_box *box)
{
    uint32_t a;
    for (a = 0; a < dims; ++a)
        if (!isfinite(box->min[a]) || !isfinite(box->max[a]) || box->min[a] > box->max[a])
            return false;
    return true;
}

/* Copy the used axes and blank the rest, so a 1D index stores a canonical
 * box and every stored bound is defined. */
static bool zi_normalize(uint32_t dims, const struct zinterval_box *in, struct zinterval_box *out)
{
    uint32_t a;
    if (!zi_box_ok(dims, in))
        return false;
    for (a = 0; a < ZI_AXES; ++a) {
        out->min[a] = 0.0f;
        out->max[a] = 0.0f;
    }
    for (a = 0; a < dims; ++a) {
        out->min[a] = in->min[a];
        out->max[a] = in->max[a];
    }
    return true;
}

static void zi_write_box(struct zinterval_slot *slot, const struct zinterval_box *box)
{
    uint32_t a;
    for (a = 0; a < ZI_AXES; ++a) {
        slot->min[a] = box->min[a];
        slot->max[a] = box->max[a];
    }
}

/* ---- handles ---- */

uint32_t zinterval_handle_index(zinterval_handle h)
{
    return (uint32_t)h;
}

uint32_t zinterval_handle_generation(zinterval_handle h)
{
    return (uint32_t)(h >> 32);
}

zinterval_handle zi_handle(const struct zinterval *ix, uint32_t index)
{
    return (zinterval_handle)ix->slots[index].gen << 32 | index;
}

/* Slot index of a live handle, or cap. Only an odd generation is ever
 * issued, and a free slot holds an even one, so equality alone settles
 * liveness once the parity of the handle is known. */
uint32_t zi_resolve(const struct zinterval *ix, zinterval_handle h)
{
    uint32_t index = zinterval_handle_index(h), gen = zinterval_handle_generation(h);
    if (index >= ix->cap || !(gen & 1u) || ix->slots[index].gen != gen)
        return ix->cap;
    return index;
}

bool zinterval_valid(const struct zinterval *ix, zinterval_handle h)
{
    return ix && zi_resolve(ix, h) != ix->cap;
}

uint32_t zinterval_live(const struct zinterval *ix)
{
    return ix ? ix->live : 0;
}

uint32_t zinterval_cap(const struct zinterval *ix)
{
    return ix ? ix->cap : 0;
}

uint32_t zinterval_dims(const struct zinterval *ix)
{
    return ix ? ix->dims : 0;
}

/* ---- slot lifecycle ---- */

/* Pop the next reusable free slot. A slot old enough to overflow its
 * generation on the next insert leaves the list for good instead. */
static uint32_t zi_take_slot(struct zinterval *ix)
{
    for (;;) {
        uint32_t index = ix->free_head;
        if (index == ix->cap)
            return ix->cap;
        ix->free_head = ix->slots[index].next;
        if (ix->slots[index].gen < ZI_GEN_LAST)
            return index;
    }
}

/* Append the new entry to the end of each axis row. Sorting is deferred. */
static zinterval_handle zi_store(struct zinterval *ix, const struct zinterval_box *box)
{
    struct zinterval_slot *slot;
    uint32_t index = zi_take_slot(ix), a;
    if (index == ix->cap)
        return ZINTERVAL_INVALID;
    slot = &ix->slots[index];
    slot->gen += 1;
    zi_write_box(slot, box);
    for (a = 0; a < ix->dims; ++a) {
        ix->order[(size_t)a * ix->cap + ix->live] = index;
        slot->pos[a] = ix->live;
    }
    ix->live += 1;
    ix->dirty = true;
    return zi_handle(ix, index);
}

zinterval_handle zinterval_insert(struct zinterval *ix, struct zinterval_box box)
{
    struct zinterval_box stored;
    if (!ix || !zi_normalize(ix->dims, &box, &stored))
        return ZINTERVAL_INVALID;
    return zi_store(ix, &stored);
}

zinterval_handle zinterval_insert_interval(struct zinterval *ix, float lo, float hi)
{
    struct zinterval_box box = {{ lo, 0.0f, 0.0f }, { hi, 0.0f, 0.0f }};
    return zinterval_insert(ix, box);
}

bool zinterval_update(struct zinterval *ix, zinterval_handle h, struct zinterval_box box)
{
    struct zinterval_box stored;
    uint32_t index;
    if (!ix || !zi_normalize(ix->dims, &box, &stored))
        return false;
    index = zi_resolve(ix, h);
    if (index == ix->cap)
        return false;
    zi_write_box(&ix->slots[index], &stored);
    ix->dirty = true;
    return true;
}

bool zinterval_update_interval(struct zinterval *ix, zinterval_handle h, float lo, float hi)
{
    struct zinterval_box box = {{ lo, 0.0f, 0.0f }, { hi, 0.0f, 0.0f }};
    return zinterval_update(ix, h, box);
}

/* Free a live slot. Each axis row swaps its last entry into the freed
 * place, which costs constant time; the row is unsorted there until the
 * next prepare pass. */
bool zinterval_remove(struct zinterval *ix, zinterval_handle h)
{
    struct zinterval_slot *slot;
    uint32_t index, a, last;
    if (!ix)
        return false;
    index = zi_resolve(ix, h);
    if (index == ix->cap)
        return false;
    slot = &ix->slots[index];
    for (a = 0; a < ix->dims; ++a) {
        uint32_t *row = ix->order + (size_t)a * ix->cap;
        last = row[ix->live - 1];
        row[slot->pos[a]] = last;
        ix->slots[last].pos[a] = slot->pos[a];
    }
    ix->live -= 1;
    slot->gen += 1;
    slot->next = ix->free_head;
    ix->free_head = index;
    ix->dirty = true;
    return true;
}

bool zinterval_get(const struct zinterval *ix, zinterval_handle h, struct zinterval_box *out)
{
    const struct zinterval_slot *slot;
    uint32_t index, a;
    if (!ix || !out || !zi_area_free(ix, out, sizeof *out))
        return false;
    index = zi_resolve(ix, h);
    if (index == ix->cap)
        return false;
    slot = &ix->slots[index];
    for (a = 0; a < ZI_AXES; ++a) {
        out->min[a] = slot->min[a];
        out->max[a] = slot->max[a];
    }
    return true;
}
