/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zslot — generational handle table over caller storage.
 *
 * A slot map issues 64-bit handles (32-bit index + 32-bit generation)
 * for values of a fixed size. Getting a freed or never-issued handle
 * returns NULL instead of a dangling pointer. No malloc, no global
 * state, no clock: the caller owns the backing bytes.
 *
 * Generation 0 is never live, so handle 0 is always invalid. A slot
 * that would wrap its generation is retired rather than reused, so an
 * ancient handle cannot alias a new occupant.
 *
 * Occupied generations are odd; free generations are even. Insert
 * occupies the next odd value; remove advances to the next even value
 * and returns the index to the free list. The zslot struct must live
 * outside the backing storage.
 *
 * The same header also declares bounded spatial data structures over
 * caller storage, sharing one (key, value) pair type: 3D Morton
 * (z-order) codes with fail-closed box quantization, a stable 8-bit
 * LSD radix sort, a dense sparse set and a binary min-heap. They are
 * allocation-free and deterministic for a given input.
 */
#ifndef ZSLOT_H
#define ZSLOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t zslot_id;

#define ZSLOT_INVALID ((zslot_id)0)

typedef struct zslot zslot;

struct zslot {
    unsigned char *storage;
    uint32_t cap;
    uint32_t live;
    uint32_t free_head; /* cap when the free list is empty */
    uint32_t value_size;
    uint32_t stride;
};

/* Bytes of storage needed for `cap` slots of `value_size`. Returns 0
 * on overflow or when cap is 0. */
size_t zslot_storage_bytes(uint32_t cap, size_t value_size);

/* Initialize over storage[0..storage_bytes). False when the buffer
 * cannot hold at least one slot, args are NULL, or value_size makes
 * the stride overflow. */
bool zslot_init(zslot *t, void *storage, size_t storage_bytes,
                size_t value_size);

/* Copy `value_size` bytes from `value` into a free slot. NULL `value`
 * is allowed only when value_size is 0. Returns ZSLOT_INVALID when
 * the table is full or arguments are unusable. */
zslot_id zslot_insert(zslot *t, const void *value);

/* Free the slot named by `id`. False (no state change) on NULL table,
 * invalid/stale id, or double-remove. */
bool zslot_remove(zslot *t, zslot_id id);

/* Live payload, or NULL when `id` does not name a current occupant. */
void *zslot_get(zslot *t, zslot_id id);
const void *zslot_get_const(const zslot *t, zslot_id id);

bool zslot_contains(const zslot *t, zslot_id id);
uint32_t zslot_live(const zslot *t);
uint32_t zslot_cap(const zslot *t);

uint32_t zslot_id_index(zslot_id id);
uint32_t zslot_id_generation(zslot_id id);

typedef void (*zslot_visit_fn)(zslot_id id, void *value, void *ctx);

/* Visit every live slot in index order. Returns the number visited. */
uint32_t zslot_each(zslot *t, zslot_visit_fn fn, void *ctx);

/* ---- 3D Morton codes ------------------------------------------------ */

/* Interleave the low 10 bits of each axis into 30 bits, least
 * significant bit first: ... z1 y1 x1 z0 y0 x0. Bits above 9 on
 * any axis are ignored. The result is always below 2^30. */
uint32_t zslot_morton3d_encode32(uint32_t x, uint32_t y, uint32_t z);

/* Inverse of zslot_morton3d_encode32. Bits 30-31 of `code` are
 * ignored. Any of x, y, z may be NULL to discard that axis. */
void zslot_morton3d_decode32(uint32_t code, uint32_t *x, uint32_t *y,
                             uint32_t *z);

/* Interleave the low 21 bits of each axis into 63 bits. Bits above
 * 20 on any axis are ignored. */
uint64_t zslot_morton3d_encode64(uint32_t x, uint32_t y, uint32_t z);

/* Inverse of zslot_morton3d_encode64. Bit 63 of `code` is ignored.
 * Any of x, y, z may be NULL to discard that axis. */
void zslot_morton3d_decode64(uint64_t code, uint32_t *x, uint32_t *y,
                             uint32_t *z);

/* Quantize `pos` against the axis-aligned box [min_b, max_b]: each
 * axis maps linearly onto 2^21 cells and the result is the 64-bit
 * Morton code of that cell. pos on min_b is cell 0; pos on max_b is
 * the last cell.
 *
 * False, with *out_code untouched, when any pointer is NULL, any
 * coordinate or bound is not finite, min_b[i] >= max_b[i] on some
 * axis, max_b[i] - min_b[i] or pos[i] - min_b[i] overflows, or pos lies
 * outside the box on some axis. */
bool zslot_morton3d_quantize(const double pos[3], const double min_b[3],
                             const double max_b[3], uint64_t *out_code);

/* ---- Stable radix sort ---------------------------------------------- */

struct zslot_sort_item {
    uint64_t key;
    uint32_t value;
};

/* Sort `count` items by `key` with eight stable least-significant-
 * digit 8-bit counting passes, O(N) time. A pass whose byte is the
 * same in every key is skipped. `scratch` must hold `count` items
 * and must not overlap `items`. The sorted result is left in
 * `items`; equal keys keep their relative input order.
 *
 * False, with no writes, when count is nonzero and `items` or
 * `scratch` is NULL, or when items == scratch. A zero count is
 * a successful no-op. */
bool zslot_radix_sort64(struct zslot_sort_item *items,
                         struct zslot_sort_item *scratch, size_t count);

/* ---- Dense sparse set ----------------------------------------------- */

/* Members are the uint32_t values 0..capacity-1. Both buffers are
 * owned by the caller and must hold `capacity` uint32_t each. */
struct zslot_sparse_set {
    uint32_t *sparse; /* capacity entries: value -> dense index */
    uint32_t *dense;  /* count entries: dense index -> value    */
    uint32_t capacity;
    uint32_t count;
};

/* Initialize over caller storage. Both buffers are zeroed and the
 * set starts empty. False when s is NULL, capacity is 0, or a
 * buffer is NULL; a failed init leaves a safe, empty *s. */
bool zslot_ss_init(struct zslot_sparse_set *s, uint32_t *sparse,
                   uint32_t *dense, uint32_t capacity);

/* True when `value` was added. False, with no change, when `value`
 * is out of range or already present. */
bool zslot_ss_insert(struct zslot_sparse_set *s, uint32_t value);

/* True when `value` was removed (swap-remove, O(1)). False, with
 * no change, when `value` is out of range or absent. */
bool zslot_ss_remove(struct zslot_sparse_set *s, uint32_t value);

bool zslot_ss_contains(const struct zslot_sparse_set *s, uint32_t value);

/* ---- Binary min-heap ------------------------------------------------ */

/* `items` is owned by the caller and must hold `capacity` items.
 * The minimum key is always at items[0]. */
struct zslot_heap {
    struct zslot_sort_item *items;
    uint32_t capacity;
    uint32_t count;
};

/* False when h is NULL, items is NULL, or capacity is 0; a failed
 * init leaves a safe, empty *h. */
bool zslot_heap_init(struct zslot_heap *h, struct zslot_sort_item *items,
                     uint32_t capacity);

/* False, with no change, when the heap is full. */
bool zslot_heap_push(struct zslot_heap *h, uint64_t key, uint32_t value);

/* Remove the minimum-key item into *out. False, with no change,
 * when the heap is empty or out is NULL. */
bool zslot_heap_pop(struct zslot_heap *h, struct zslot_sort_item *out);

/* Copy the minimum-key item into *out without removing it. False,
 * with no change, when the heap is empty or out is NULL. */
bool zslot_heap_peek(const struct zslot_heap *h, struct zslot_sort_item *out);

#ifdef __cplusplus
}
#endif

#endif /* ZSLOT_H */
