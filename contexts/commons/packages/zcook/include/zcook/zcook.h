/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zcook: reproducible asset cooking and streaming in ISO C23.
 *
 * Dependency DAG and wave planner, content-addressed cook cache, and a
 * budgeted streaming scheduler. All storage is caller-owned, nothing is
 * allocated, no file or clock is read, and all arithmetic is integer.
 */
#ifndef ZCOOK_H
#define ZCOOK_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZCOOK_HASH_BYTES = 32,
    ZCOOK_MAX_NODES = 512,
    ZCOOK_MAX_NODE_DEPS = 64,
    ZCOOK_MAX_EDGES = 4096,
    ZCOOK_MAX_REQUESTS = 512,
    ZCOOK_MAX_LOOKAHEAD_TICKS = 4096,
    /* Every coordinate and velocity component lies within +/- this. */
    ZCOOK_COORD_LIMIT = 1 << 29
};

enum zcook_status {
    ZCOOK_OK = 0,
    ZCOOK_ERR_ARG,
    ZCOOK_ERR_FULL,
    ZCOOK_ERR_DUPLICATE,
    ZCOOK_ERR_NOT_FOUND,
    ZCOOK_ERR_MISSING_DEP,
    ZCOOK_ERR_CYCLE,
    ZCOOK_ERR_BUDGET,
    ZCOOK_ERR_COOK
};

enum zcook_kind {
    ZCOOK_KIND_MESH = 1,
    ZCOOK_KIND_TEXTURE,
    ZCOOK_KIND_MATERIAL,
    ZCOOK_KIND_SKELETON,
    ZCOOK_KIND_AUDIO,
    ZCOOK_KIND_SCENE
};

struct zcook_hash {
    uint8_t b[ZCOOK_HASH_BYTES];
};

/* SHA3-256. A null pointer is accepted only with n == 0. */
enum zcook_status zcook_hash_bytes(const void *data, size_t n, struct zcook_hash *out);

/* ---- Dependency DAG -------------------------------------------------- */

struct zcook_node {
    uint32_t id;
    uint32_t kind;
    struct zcook_hash source_hash;
    struct zcook_hash cooked_hash;
    uint32_t first_dep;
    uint32_t dep_count;
    bool dirty;
};

/* Nodes are kept in ascending id order. Each node's dependency ids are
 * edges[first_dep .. first_dep + dep_count), also ascending. */
struct zcook_dag {
    uint32_t node_count;
    uint32_t edge_count;
    struct zcook_node nodes[ZCOOK_MAX_NODES];
    uint32_t edges[ZCOOK_MAX_EDGES];
};

/* Cook order. id[i] is in wave[i]; waves ascend and ids ascend within one. */
struct zcook_plan {
    uint32_t count;
    uint32_t wave_count;
    uint32_t id[ZCOOK_MAX_NODES];
    uint16_t wave[ZCOOK_MAX_NODES];
};

void zcook_dag_init(struct zcook_dag *dag);

/* Ids are non-zero and unique; a dependency may be added after its consumer.
 * Repeated dependency ids are rejected. A new node starts dirty. */
enum zcook_status zcook_dag_add(struct zcook_dag *dag, uint32_t id, enum zcook_kind kind,
                                const struct zcook_hash *source_hash,
                                const uint32_t *deps, uint32_t dep_count);

/* Null when the id is absent. */
const struct zcook_node *zcook_dag_find(const struct zcook_dag *dag, uint32_t id);

/* Mark id and everything that depends on it, directly or not, as dirty.
 * *dirtied (optional) is the size of that set. */
enum zcook_status zcook_dag_invalidate(struct zcook_dag *dag, uint32_t id, uint32_t *dirtied);

/* Replace a source hash. An unchanged hash dirties nothing. */
enum zcook_status zcook_dag_set_source(struct zcook_dag *dag, uint32_t id,
                                       const struct zcook_hash *source_hash,
                                       uint32_t *dirtied);

/* Kahn's algorithm by waves. A missing target or a cycle zeroes *plan. */
enum zcook_status zcook_dag_plan(const struct zcook_dag *dag, struct zcook_plan *plan);

/* ---- Content-addressed cook cache ------------------------------------ */

/* SHA3-256 over a domain tag, kind, source hash, importer version, target
 * profile and the dependency cooked hashes in ascending byte order. Sorting
 * drops which dependency holds which role, so an asset that cares (albedo
 * against normal) must cover that binding in its source hash. */
enum zcook_status zcook_recipe_key(enum zcook_kind kind,
                                   const struct zcook_hash *source_hash,
                                   uint32_t importer_version, uint32_t target_profile,
                                   const struct zcook_hash *dep_hashes, uint32_t dep_count,
                                   struct zcook_hash *out);

struct zcook_cooked {
    struct zcook_hash hash;
    uint64_t vram_bytes;
    uint64_t disk_bytes;
};

struct zcook_cache_entry {
    struct zcook_hash key;
    struct zcook_cooked cooked;
    uint64_t stamp;
};

struct zcook_cache {
    struct zcook_cache_entry *entries;
    uint32_t capacity;
    uint32_t count;
    uint64_t vram_budget;
    uint64_t disk_budget;
    uint64_t vram_used;
    uint64_t disk_used;
    uint64_t clock;
    uint64_t evictions;
};

enum zcook_status zcook_cache_init(struct zcook_cache *cache,
                                   struct zcook_cache_entry *entries, uint32_t capacity,
                                   uint64_t vram_budget, uint64_t disk_budget);

/* A hit copies the record out (optional) and makes it most recent. */
bool zcook_cache_lookup(struct zcook_cache *cache, const struct zcook_hash *key,
                        struct zcook_cooked *out);

/* Evicts least recently used records until the new one fits. A record larger
 * than a whole budget returns ZCOOK_ERR_BUDGET and changes nothing. */
enum zcook_status zcook_cache_store(struct zcook_cache *cache, const struct zcook_hash *key,
                                    const struct zcook_cooked *cooked);

/* Importer supplied by the caller. Return false to abort the cook. */
typedef bool (*zcook_import_fn)(void *ctx, const struct zcook_node *node,
                                const struct zcook_hash *key, struct zcook_cooked *out);

struct zcook_build {
    struct zcook_dag *dag;
    struct zcook_cache *cache;
    zcook_import_fn import;
    void *ctx;
    uint32_t importer_version;
    uint32_t target_profile;
};

struct zcook_report {
    uint32_t cooked;
    uint32_t skipped;
    uint32_t uncached; /* cooked, but too large for the cache */
};

/* Cook in plan order. A recipe-key hit skips the importer. Finished nodes
 * become clean; on failure the remaining nodes keep their state. */
enum zcook_status zcook_build_run(const struct zcook_build *build,
                                  struct zcook_report *report);

/* ---- Distributed incremental cooking -------------------------------- */

struct zcook_source_edit {
    uint32_t source_id; /* DAG node id */
    struct zcook_hash source_hash;
};

struct zcook_wave_entry {
    uint32_t node_id;
    uint32_t wave_index;
    struct zcook_hash cook_key;
};

struct zcook_wave_plan {
    uint32_t total_nodes;
    uint32_t clean_nodes;
    uint32_t cache_hits;
    uint32_t dirty_to_cook;
    uint32_t wave_count;
    struct zcook_hash digest;
    uint64_t digest_fnv1a64;
    /* Resolved or predicted artifact hashes in ascending node id order. */
    struct zcook_hash artifacts[ZCOOK_MAX_NODES];
};

/* SHA3-256 of kind (little-endian u32), source hash and dependency artifact
 * hashes sorted by bytes. Include any recipe configuration and dependency
 * roles that affect the artifact in the source hash. */
enum zcook_status zcook_wave_key(enum zcook_kind kind, const struct zcook_hash *source_hash,
                                 const struct zcook_hash *dep_hashes, uint32_t dep_count,
                                 struct zcook_hash *out);

/* On a cache miss, predict the artifact hash for this key without cooking.
 * Return false if the identity is unavailable. A null predictor means the
 * artifact identity is its cook key. The callback must have no side effects. */
typedef bool (*zcook_predict_fn)(const struct zcook_node *node,
                                 const struct zcook_hash *cook_key,
                                 struct zcook_hash *artifact);

/* Only edits and their dependents are dirty for this plan. Nodes outside
 * that set must already be cooked. Cache records must use zcook_wave_key.
 * Entries contain only misses and ascend by (wave_index, node_id).
 * Null edits/entries are allowed with a zero count/capacity respectively.
 * All parameter buffers, including the cache backing store, must be disjoint.
 * Inputs and cache recency are read-only. Errors leave both outputs untouched.
 * Verify worker artifact hashes against artifacts before accepting the plan. */
enum zcook_status zcook_plan_incremental_waves(
    const struct zcook_dag *dag, const struct zcook_source_edit *edits,
    size_t edit_count, const struct zcook_cache *cache, zcook_predict_fn predict,
    struct zcook_wave_entry *entries, size_t entry_capacity, struct zcook_wave_plan *out);

/* Both DAGs must be valid, fully cooked and disjoint. A different ID set
 * returns ZCOOK_ERR_NOT_FOUND. A dirty node or hash mismatch returns ZCOOK_ERR_COOK. */
enum zcook_status zcook_verify_dag_equivalence(const struct zcook_dag *a,
                                               const struct zcook_dag *b);

/* ---- Streaming priority scheduler ------------------------------------ */

enum zcook_tier {
    ZCOOK_TIER_CRITICAL_PLAYER = 0,
    ZCOOK_TIER_NEAR_VISIBLE,
    ZCOOK_TIER_PREDICTIVE_AHEAD,
    ZCOOK_TIER_BACKGROUND
};

/* Any one length unit, for example millimetres. */
struct zcook_vec3 {
    int32_t x, y, z;
};

/* forward need not be normalised. The predicted position is
 * pos + velocity * lookahead_ticks, clamped to the coordinate limit. */
struct zcook_view {
    struct zcook_vec3 pos;
    struct zcook_vec3 velocity;
    struct zcook_vec3 forward;
    uint32_t lookahead_ticks;
};

struct zcook_request {
    uint32_t asset_id;
    enum zcook_tier tier;
    struct zcook_vec3 pos;
    uint64_t total_bytes;
    uint64_t sent_bytes;
};

struct zcook_stream {
    uint64_t max_upload_bytes_per_frame;
    uint32_t cancel_radius; /* farther than this from camera and path */
    uint32_t keep_radius;   /* nearer than this survives turning away */
    uint32_t count;
    struct zcook_request requests[ZCOOK_MAX_REQUESTS];
};

struct zcook_upload {
    uint32_t asset_id;
    uint64_t offset;
    uint64_t bytes;
    bool complete;
};

struct zcook_frame {
    uint64_t bytes; /* never above max_upload_bytes_per_frame */
    uint32_t upload_count;
    uint32_t cancel_count;
    struct zcook_upload uploads[ZCOOK_MAX_REQUESTS];
    uint32_t cancelled[ZCOOK_MAX_REQUESTS];
};

/* Both radii are at most ZCOOK_COORD_LIMIT; the budget is non-zero. */
enum zcook_status zcook_stream_init(struct zcook_stream *stream, uint64_t bytes_per_frame,
                                    uint32_t cancel_radius, uint32_t keep_radius);

enum zcook_status zcook_stream_submit(struct zcook_stream *stream, uint32_t asset_id,
                                      enum zcook_tier tier, struct zcook_vec3 pos,
                                      uint64_t total_bytes);

enum zcook_status zcook_stream_cancel(struct zcook_stream *stream, uint32_t asset_id);

/* Cancel what the view no longer needs (farther than cancel_radius from the
 * whole predicted path, sampled at whole ticks, or left behind), then fill
 * the byte budget in order of
 * tier, predicted distance, camera distance and id. A request larger than the
 * budget is sent in chunks over several frames. CRITICAL_PLAYER requests are
 * never cancelled by the view. */
enum zcook_status zcook_stream_frame(struct zcook_stream *stream,
                                     const struct zcook_view *view,
                                     struct zcook_frame *out);

/* ---- Determinism ----------------------------------------------------- */

/* SHA3-256 of the logical state, serialised field by field, little endian.
 * Any of dag, cache and stream may be null, which digests as empty. Budgets,
 * radii and counters are configuration and are not included. */
enum zcook_status zcook_digest(const struct zcook_dag *dag, const struct zcook_cache *cache,
                               const struct zcook_stream *stream, struct zcook_hash *out);

#endif
