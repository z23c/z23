/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZINTERVAL_H
#define ZINTERVAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* zinterval: a bounded, caller-owned broad-phase index for 3D boxes or 1D
 * intervals. Nothing allocates. The caller supplies every array, counted in
 * elements: slots[cap], order[3 * cap] and tree[4 * cap].
 *
 * Entries are closed boxes, so touching boundaries overlap. A 1D index
 * (dims 1) reads only the x pair of each box and stores the other axes as
 * [0, 0]; a 3D index reads all three pairs. Every bound on a used axis must
 * be finite with min <= max.
 *
 * An entry is named by a generational handle: the slot index in the low 32
 * bits and a generation in the high 32 bits. Generation 0 is never live, so
 * ZINTERVAL_INVALID names nothing. Removing advances the generation, so a
 * handle from before a removal, or from an earlier occupant of the slot, is
 * rejected by every call. A forged handle carries an even generation and
 * never matches. A slot whose generation would overflow is retired instead
 * of reused, so an old handle can never alias a new entry.
 *
 * Insert, update and remove each touch one slot in constant time and never
 * re-sort. The next pairs or query call restores the three sorted axis
 * orders with an incremental insertion sort, which costs time linear in the
 * entry count plus the distance entries moved, and rebuilds the query tree
 * in one linear pass. Calls made between mutations skip both steps. */

typedef uint64_t zinterval_handle;

#define ZINTERVAL_INVALID ((zinterval_handle)0)

/* Output functions leave their results untouched on every failure except
 * an overflow, which stores the total capped at UINT32_MAX. */
enum zinterval_status {
    ZINTERVAL_OK = 0,
    ZINTERVAL_E_ARG = 1,     /* NULL, nonfinite or inverted bounds, bad dims */
    ZINTERVAL_E_ALIAS = 2,   /* an output overlaps the index or its storage */
    ZINTERVAL_E_OVERFLOW = 3 /* output or count capacity exceeded */
};

struct zinterval_box {
    float min[3];
    float max[3];
};

/* pos is the entry's place in each axis order and next links free slots.
 * gen is odd while the slot is live and even while it is free. */
struct zinterval_slot {
    float min[3];
    float max[3];
    uint32_t pos[3];
    uint32_t gen;
    uint32_t next;
};

struct zinterval_pair {
    zinterval_handle a, b; /* a < b */
};
static_assert(sizeof(struct zinterval_pair) == 2 * sizeof(uint64_t));

struct zinterval {
    struct zinterval_slot *slots; /* cap entries */
    uint32_t *order;              /* 3 * cap entries; axis a owns order[a * cap] */
    float *tree;                  /* 4 * cap nodes of the query tree */
    uint32_t cap;
    uint32_t live;
    uint32_t dims;      /* 1 or 3 */
    uint32_t free_head; /* cap when no slot is free */
    uint32_t span;      /* leaves in the tree layout; zero before first use */
    bool dirty;         /* an axis order or the tree is stale */
};

/* Bind storage and empty the index. False when ix is NULL, dims is not 1 or
 * 3, cap is 0, an array is NULL, or any two of ix, slots, order and tree
 * overlap. Nothing is written on failure. */
bool zinterval_init(struct zinterval *ix, uint32_t dims,
                    struct zinterval_slot *slots, uint32_t *order, float *tree,
                    uint32_t cap);

/* Store box. Returns ZINTERVAL_INVALID when ix is NULL, the index is full
 * or a bound on a used axis is nonfinite or min exceeds max. */
zinterval_handle zinterval_insert(struct zinterval *ix, struct zinterval_box box);
/* Store [lo, hi] on x with [0, 0] on y and z. */
zinterval_handle zinterval_insert_interval(struct zinterval *ix, float lo, float hi);

/* Replace the box of a live handle. False, changing nothing, when the
 * handle is stale or the box is invalid. */
bool zinterval_update(struct zinterval *ix, zinterval_handle h, struct zinterval_box box);
bool zinterval_update_interval(struct zinterval *ix, zinterval_handle h, float lo, float hi);

/* Free the slot and retire the handle. False when the handle is stale. */
bool zinterval_remove(struct zinterval *ix, zinterval_handle h);

/* Copy the stored box out. False when the handle is stale or out overlaps
 * the index or its storage. */
bool zinterval_get(const struct zinterval *ix, zinterval_handle h, struct zinterval_box *out);

bool zinterval_valid(const struct zinterval *ix, zinterval_handle h);
uint32_t zinterval_live(const struct zinterval *ix);
uint32_t zinterval_cap(const struct zinterval *ix);
uint32_t zinterval_dims(const struct zinterval *ix);
uint32_t zinterval_handle_index(zinterval_handle h);
uint32_t zinterval_handle_generation(zinterval_handle h);

/* The three output functions share one contract. count is required and
 * receives the total capped at UINT32_MAX. Larger totals return
 * ZINTERVAL_E_OVERFLOW even for count-only calls. out may be NULL
 * only with out_cap 0 to request just the count. The
 * result order never depends on mutation history. A NULL ix, a bad query or
 * an output aliasing the index returns ZINTERVAL_E_ARG or ZINTERVAL_E_ALIAS
 * with *count untouched. When more than out_cap results exist they return
 * ZINTERVAL_E_OVERFLOW and leave out untouched. */

/* Every overlapping pair, each with a < b, sorted by a then b. The sweep
 * runs along the axis whose entry centers are spread widest. */
enum zinterval_status zinterval_pairs(struct zinterval *ix, struct zinterval_pair *out,
                                      uint32_t out_cap, uint32_t *count);

/* Live handles whose box overlaps box, ascending. */
enum zinterval_status zinterval_query_box(struct zinterval *ix, struct zinterval_box box,
                                          zinterval_handle *out, uint32_t out_cap,
                                          uint32_t *count);

/* Live handles whose box contains point, ascending. */
enum zinterval_status zinterval_query_point(struct zinterval *ix, const float point[3],
                                            zinterval_handle *out, uint32_t out_cap,
                                            uint32_t *count);

#ifdef __cplusplus
}
#endif

#endif
