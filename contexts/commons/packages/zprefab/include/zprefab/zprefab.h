/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zprefab: canonical binary component serialization, a bounded prefab
 * registry with inheritance override resolution, and a prefab dependency
 * graph with a deterministic topological instantiation order.
 *
 * Three bounded, caller-owned, zero-heap services for game worlds:
 *   1. A canonical little-endian binary codec (zpfb_writer / zpfb_decoder)
 *      with a checksummed "ZPFB" component record envelope.
 *   2. A registry of up to `cap` prefabs, each with an optional parent and
 *      up to ZPFB_COMPONENTS_MAX typed component blobs, whose parent ->
 *      child component overrides resolve into one flat component set.
 *   3. Kahn's topological sort over parent links plus caller dependency
 *      edges, and a deterministic FNV-1a-64 digest of registry state.
 *
 * All storage belongs to the caller; nothing here allocates. Status
 * functions return ZPFB_OK (0) on success and a nonzero zpfb_status on
 * failure. Writers and readers are fail-sticky: the first error is
 * remembered and replayed by every later call. A registry never mutates
 * unless every precondition holds.
 */
#ifndef ZPREFAB_H
#define ZPREFAB_H

#include <stddef.h>
#include <stdint.h>

/* Fixed capacities: all state lives in caller-provided objects. */
#define ZPFB_COMPONENTS_MAX 8u    /* typed component blobs per prefab */
#define ZPFB_BLOB_MAX 1024u       /* component blob bytes */
#define ZPFB_ASSET_HASH_LEN 32u   /* asset hash bytes, opaque to this package */
#define ZPFB_MAX_DEPTH 16u        /* parent hops allowed above a prefab */
#define ZPFB_SCHEMA_VERSION 1u    /* component record schema version */
#define ZPFB_RECORD_OVERHEAD 22u  /* envelope bytes around a payload */
#define ZPFB_FNV_BASIS 0xcbf29ce484222325ULL /* FNV-1a-64 offset basis */

/* Strict zero-on-failure status codes. */
typedef enum {
    ZPFB_OK = 0,
    ZPFB_ERR_ARGS = 1,     /* NULL pointer, bad handle, NULL data with length */
    ZPFB_ERR_BOUNDS = 2,   /* result, blob, workspace or output larger than allowed */
    ZPFB_ERR_TRUNC = 3,    /* reader ran out of bytes */
    ZPFB_ERR_MAGIC = 4,    /* record magic mismatch */
    ZPFB_ERR_SCHEMA = 5,   /* unsupported record schema version */
    ZPFB_ERR_CHECKSUM = 6, /* FNV-1a-64 integrity mismatch */
    ZPFB_ERR_FLOAT = 7,    /* NaN or infinity on a strict float write */
    ZPFB_ERR_FULL = 8,     /* registry has no free slot */
    ZPFB_ERR_EXISTS = 9,   /* duplicate prefab id or component type */
    ZPFB_ERR_MISSING = 10, /* prefab, parent or dependency not registered */
    ZPFB_ERR_CYCLE = 11,   /* inheritance or dependency cycle */
    ZPFB_ERR_DEPTH = 12    /* inheritance deeper than ZPFB_MAX_DEPTH */
} zpfb_status;

/* Streaming canonical little-endian writer over caller-owned storage. */
typedef struct {
    uint8_t *buf; /* caller-owned bytes */
    size_t cap;   /* storage size */
    size_t len;   /* bytes written */
    int status;   /* first failure; ZPFB_OK while healthy */
} zpfb_writer;

/* Streaming canonical little-endian reader over caller-owned storage. */
typedef struct {
    const uint8_t *buf; /* caller-owned bytes */
    size_t cap;         /* readable bytes */
    size_t pos;         /* next byte to read */
    int status;         /* first failure; ZPFB_OK while healthy */
} zpfb_decoder;

/* Decoded component record; payload points into the reader's buffer. */
typedef struct {
    uint16_t schema_ver;
    uint32_t type_id;
    const uint8_t *payload;
    uint32_t payload_len;
    uint64_t checksum; /* FNV-1a-64 over the header and payload */
} zpfb_record;

/* Typed component blob; data is caller-owned and must outlive its entry. */
typedef struct {
    uint32_t type_id;
    uint32_t len;
    const uint8_t *data;
} zpfb_component;

/* One prefab: identity, optional parent, and typed component blobs. */
typedef struct {
    uint32_t prefab_id;
    uint32_t parent_prefab_id; /* meaningful only when has_parent */
    uint8_t has_parent;
    uint8_t asset_hash[ZPFB_ASSET_HASH_LEN];
    zpfb_component comps[ZPFB_COMPONENTS_MAX];
    uint32_t comp_count;
} zpfb_prefab;

/* Bounded registry over caller-owned prefab slots (append-only). */
typedef struct {
    zpfb_prefab *prefabs;
    uint32_t cap;
    uint32_t count;
} zpfb_registry;

/* Directed dependency: `before` is instantiated before `after`. */
typedef struct {
    uint32_t before;
    uint32_t after;
} zpfb_edge;

/* --- Canonical little-endian binary codec ---
 * Integers are little-endian; floats are IEEE-754 binary32 / binary64 bit
 * patterns in little-endian order. Readers are bit-exact. */

int zpfb_writer_init(zpfb_writer *w, uint8_t *buf, size_t cap);
int zpfb_decoder_init(zpfb_decoder *r, const uint8_t *buf, size_t cap);

int zpfb_put_u8(zpfb_writer *w, uint8_t v);
int zpfb_put_u16(zpfb_writer *w, uint16_t v);
int zpfb_put_u32(zpfb_writer *w, uint32_t v);
int zpfb_put_u64(zpfb_writer *w, uint64_t v);
/* Strict: NaN and infinities are rejected with ZPFB_ERR_FLOAT. */
int zpfb_put_f32(zpfb_writer *w, float v);
int zpfb_put_f64(zpfb_writer *w, double v);
/* Zero length is a no-op; NULL data with a nonzero length is ZPFB_ERR_ARGS. */
int zpfb_put_bytes(zpfb_writer *w, const void *data, size_t len);

int zpfb_get_u8(zpfb_decoder *r, uint8_t *out);
int zpfb_get_u16(zpfb_decoder *r, uint16_t *out);
int zpfb_get_u32(zpfb_decoder *r, uint32_t *out);
int zpfb_get_u64(zpfb_decoder *r, uint64_t *out);
int zpfb_get_f32(zpfb_decoder *r, float *out);
int zpfb_get_f64(zpfb_decoder *r, double *out);
int zpfb_get_bytes(zpfb_decoder *r, void *out, size_t len);

/* Component record envelope, ZPFB_RECORD_OVERHEAD bytes plus the payload:
 *   0      4  magic "ZPFB"
 *   4      2  schema_ver (ZPFB_SCHEMA_VERSION)
 *   6      4  type_id
 *   10     4  payload_len
 *   14     N  payload
 *   14+N   8  FNV-1a-64 over every preceding byte of the record
 * Reading a truncated, corrupt or foreign record fails closed and leaves
 * *out untouched. */
int zpfb_write_record(zpfb_writer *w, uint32_t type_id, const void *payload,
                      uint32_t payload_len);
int zpfb_read_record(zpfb_decoder *r, zpfb_record *out);

/* --- FNV-1a-64 --- */

/* FNV-1a-64 over len bytes (NULL data digests as empty). */
uint64_t zpfb_fnv1a64(const void *data, size_t len);
/* Folds len bytes into a running FNV-1a-64 state; start from ZPFB_FNV_BASIS. */
uint64_t zpfb_fnv1a64_update(uint64_t state, const void *data, size_t len);

/* --- Bounded prefab registry --- */

int zpfb_reg_init(zpfb_registry *reg, zpfb_prefab *slots, uint32_t cap);
/* Appends a prefab. parent_prefab_id is NULL for a root; a parent may be
 * declared before it is registered and is validated on resolution.
 * Component descriptors are copied; blob bytes stay with the caller.
 * Component types must be unique within a prefab. */
int zpfb_reg_add(zpfb_registry *reg, uint32_t prefab_id,
                 const uint32_t *parent_prefab_id,
                 const uint8_t asset_hash[ZPFB_ASSET_HASH_LEN],
                 const zpfb_component *comps, uint32_t comp_count);
/* NULL when the prefab is not registered. */
const zpfb_prefab *zpfb_reg_find(const zpfb_registry *reg, uint32_t prefab_id);
/* Inheritance chain, root first and prefab_id last (out_len entries).
 * Fails closed on a missing ancestor, a revisit (ZPFB_ERR_CYCLE) or more
 * than ZPFB_MAX_DEPTH parent hops (ZPFB_ERR_DEPTH). */
int zpfb_reg_resolve_chain(const zpfb_registry *reg, uint32_t prefab_id,
                           uint32_t *out_chain, uint32_t cap, uint32_t *out_len);
/* Flattened component set of prefab_id: every type along its chain, the
 * most derived definition winning, sorted by type_id. Entries reference
 * registry blobs. Fails like zpfb_reg_resolve_chain. */
int zpfb_reg_resolve(const zpfb_registry *reg, uint32_t prefab_id,
                     zpfb_component *out, uint32_t cap, uint32_t *out_count);

/* --- Prefab dependency graph --- */

/* Kahn's topological sort over every registered prefab. Edges run from each
 * parent to its child and from `before` to `after` for every caller edge;
 * among ready prefabs the smallest id is emitted first, so the order is
 * deterministic. work needs reg->count entries and out at least as many.
 * Fails closed on a missing reference or a cycle (out then holds a prefix). */
int zpfb_graph_toposort(const zpfb_registry *reg, const zpfb_edge *edges,
                        uint32_t edge_count, uint32_t *work, uint32_t work_cap,
                        uint32_t *out, uint32_t cap, uint32_t *out_n);
/* Deterministic FNV-1a-64 over every prefab's canonical field encoding in
 * prefab-id order; insertion order and unused slots never change it. */
uint64_t zpfb_digest(const zpfb_registry *reg);

#endif
