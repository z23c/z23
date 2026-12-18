/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zedit: transactional live world editing and inspection.
 *
 * A bounded, caller-owned, zero-heap entity graph for agents and players:
 *   - compact queries by tag, radius and parent;
 *   - batched edits that are validated as a whole, previewed as an exact
 *     net diff and applied all at once, or not at all;
 *   - up to ZEDIT_HISTORY_MAX transactions of undo, redo and rollback.
 *
 * Serialize access to each world and its history. Mutating calls change
 * nothing unless they return ZEDIT_OK. The exception is the transaction
 * itself, which records a failed op in bad_op and a failed stage in fault.
 * No buffer passed to one call may overlap another.
 */
#ifndef ZEDIT_H
#define ZEDIT_H

#include <stdint.h>

#define ZEDIT_HISTORY_MAX 64u    /* retained transactions */
#define ZEDIT_HASH_BYTES 32u     /* asset content hash */
#define ZEDIT_QUAT_TOLERANCE 1e-6 /* allowed error of a squared norm */

typedef enum {
    ZEDIT_OK = 0,
    ZEDIT_ERR_ARGS,      /* NULL pointer, zero capacity, unknown op kind */
    ZEDIT_ERR_ALIAS,     /* caller buffers overlap */
    ZEDIT_ERR_BUSY,      /* a read frame is open */
    ZEDIT_ERR_FULL,      /* no room for another staged op */
    ZEDIT_ERR_CAPACITY,  /* world or generation space exhausted */
    ZEDIT_ERR_ID,        /* zero or already live entity id */
    ZEDIT_ERR_STALE,     /* handle names no live entity */
    ZEDIT_ERR_PARENT,    /* parent is not a live entity */
    ZEDIT_ERR_CYCLE,     /* reparent would form a loop */
    ZEDIT_ERR_TRANSFORM, /* NaN/Inf, non-unit rotation or scale <= 0 */
    ZEDIT_ERR_CHILDREN,  /* delete of an entity that still has children */
    ZEDIT_ERR_EMPTY,     /* the batch has no net effect */
    ZEDIT_ERR_HISTORY,   /* batch is larger than the delta storage */
    ZEDIT_ERR_SYNC,      /* another world, or changed outside this history */
    ZEDIT_ERR_NOTHING,   /* nothing to undo or redo */
    ZEDIT_ERR_EPOCH      /* checkpoint was evicted or left behind */
} zedit_status;

typedef enum {
    ZEDIT_OP_CREATE = 1,    /* every field of entity but generation */
    ZEDIT_OP_DELETE,        /* target only; children must be gone */
    ZEDIT_OP_SET_TRANSFORM, /* pos, rot, scale */
    ZEDIT_OP_SET_PARENT,    /* parent_id; 0 detaches to the root */
    ZEDIT_OP_SWAP_ASSET,    /* asset_hash */
    ZEDIT_OP_SET_MATERIAL   /* material_id */
} zedit_op_kind;

typedef struct {
    uint32_t id;         /* nonzero, unique among live entities */
    uint32_t generation; /* assigned by the world at creation */
    uint32_t parent_id;  /* 0 is a root */
    uint32_t material_id;
    uint64_t tag_mask;
    double pos[3];
    double rot_quat[4]; /* x, y, z, w */
    double scale[3];
    uint8_t asset_hash[ZEDIT_HASH_BYTES];
} zedit_entity;

/* entity.id and entity.generation are the target handle. Generation 0
 * targets an entity created earlier in the same batch. */
typedef struct {
    uint32_t kind; /* zedit_op_kind */
    zedit_entity entity;
} zedit_op;

typedef struct {
    zedit_entity *entities; /* caller storage, kept in ascending id order */
    uint32_t cap;
    uint32_t count;
    uint32_t last_generation; /* never rewinds, so handles stay unique */
    uint32_t frame_open;
    uint64_t revision; /* bumps on every commit, undo and redo */
} zedit_world;

typedef struct {
    zedit_op *ops;         /* caller storage for staged edits */
    zedit_entity *scratch; /* caller storage, at least the world's cap */
    uint32_t op_cap;
    uint32_t scratch_cap;
    uint32_t op_count;
    uint32_t bad_op;  /* index of the op that failed */
    uint32_t fault;   /* sticky stage failure; reset with zedit_tx_init */
} zedit_tx;

/* Net effect of a batch on the world. */
typedef struct {
    uint32_t created;
    uint32_t deleted;
    uint32_t moved;
    uint32_t reparented;
    uint32_t assets_swapped;
    uint32_t materials_changed;
} zedit_diff_summary;

/* One changed entity: its image before and after, when it has one. */
typedef struct {
    zedit_entity before;
    zedit_entity after;
    uint32_t has_before;
    uint32_t has_after;
} zedit_delta;

typedef struct {
    uint32_t first; /* index of this transaction's first delta */
    uint32_t count;
    uint64_t epoch; /* names the world state after this transaction */
} zedit_history_entry;

typedef struct {
    zedit_delta *deltas; /* caller storage for inverse records */
    uint32_t delta_cap;
    uint32_t used;
    uint32_t len;    /* retained transactions */
    uint32_t cursor; /* applied transactions; the rest can be redone */
    uint64_t last_epoch;
    uint64_t base_epoch; /* state before the oldest retained entry */
    const void *owner_world; /* the only world this history may change */
    uint32_t owner_cap;
    uint64_t world_revision;
    uint64_t world_digest; /* zedit_digest after its last change */
    zedit_history_entry entries[ZEDIT_HISTORY_MAX];
} zedit_history;

/* One row of query evidence. */
typedef struct {
    uint32_t id;
    uint32_t generation;
    uint32_t parent_id;
    uint32_t material_id;
    uint64_t tag_mask;
    double pos[3];
} zedit_hit;

/* Caller-provided result table. total counts every match, so
 * total > count means the table was too small. */
typedef struct {
    zedit_hit *rows;
    uint32_t cap;
    uint32_t count;
    uint32_t total;
} zedit_hits;

/* --- World and inspection --- */

int zedit_world_init(zedit_world *world, zedit_entity *storage, uint32_t cap);
int zedit_get(const zedit_world *world, uint32_t id, zedit_entity *out);
int zedit_frame_begin(zedit_world *world);
int zedit_frame_end(zedit_world *world);
/* Order-independent of edit history; FNV-1a-64, not cryptographic. */
uint64_t zedit_digest(const zedit_world *world);
/* Rows come back in ascending id order. Tags match when all of mask is set. */
int zedit_query_by_tag(const zedit_world *world, uint64_t mask,
                       zedit_hits *hits);
int zedit_query_in_radius(const zedit_world *world, const double center[3],
                          double radius, zedit_hits *hits);
int zedit_query_children(const zedit_world *world, uint32_t parent_id,
                         zedit_hits *hits);

/* --- Staging, preview and commit --- */

int zedit_tx_init(zedit_tx *tx, zedit_op *ops, uint32_t op_cap,
                  zedit_entity *scratch, uint32_t scratch_cap);
int zedit_tx_stage(zedit_tx *tx, const zedit_op *op);
int zedit_tx_preview(const zedit_world *world, zedit_tx *tx,
                     zedit_diff_summary *out);
/* Apply the whole batch and empty the transaction. Discards redo. */
int zedit_tx_commit(zedit_world *world, zedit_history *history, zedit_tx *tx,
                    zedit_diff_summary *out);

/* --- History --- */

/* Binds the history to the world at this address. A copy of the world, or
 * any other world, is refused with ZEDIT_ERR_SYNC. */
int zedit_history_init(zedit_history *history, const zedit_world *world,
                       zedit_delta *storage, uint32_t delta_cap);
int zedit_undo(zedit_world *world, zedit_history *history);
int zedit_redo(zedit_world *world, zedit_history *history);
/* Epoch of the current state, for a later rollback. */
uint64_t zedit_checkpoint(const zedit_history *history);
/* Undo back to a checkpoint on the current branch. */
int zedit_rollback(zedit_world *world, zedit_history *history, uint64_t epoch);

#endif
