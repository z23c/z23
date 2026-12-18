/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVIRTUALMESH_H
#define ZVIRTUALMESH_H
#include <stddef.h>
#include <stdint.h>

enum { ZVM_MAX = 256, ZVM_PAGES = 64, ZVM_PLANES = 6 };

typedef struct {
    float center[3], radius, error;
    uint32_t triangles, page;
} zvm_cluster;

/* Bottom-up groups partition the cluster array in order. Each cluster in
 * a group replaces the group's children jointly with its peers. Children
 * are consecutive earlier groups with one common replacement group.
 * Supply conservative simplification errors and preserve exterior edges
 * across representations. Leaf clusters are exact (zero error). */
typedef struct {
    unsigned clusters, first_child, children;
} zvm_group_spec;

typedef struct {
    zvm_group_spec spec;
    unsigned first_cluster, parent; /* ZVM_MAX for the root */
    double center[3], radius, error;
} zvm_group;

typedef struct {
    unsigned count, groups;
    zvm_cluster cluster[ZVM_MAX];
    zvm_group group[ZVM_MAX];
} zvm_hierarchy;

typedef struct {
    float eye[3], scale, threshold; /* scale = viewport height / (2 tan(fovY/2)) */
    unsigned planes;
    float plane[ZVM_PLANES][4]; /* inward ax + by + cz + d >= 0 */
} zvm_view;

typedef struct {
    unsigned count, index[ZVM_MAX];
} zvm_cut;

/* Distinct input and output storage. False clears the entire output.
 * Treat a successful hierarchy as immutable. Selection emits cluster
 * indices in input order, testing group error at nearest sphere distance.
 * A virtual parent has infinite error. Positive error inside is infinite. */
bool zvm_build_hierarchy(zvm_hierarchy *out, const zvm_cluster *clusters,
                         unsigned count, const zvm_group_spec *spec, unsigned groups);
bool zvm_select_detail(zvm_cut *out, const zvm_hierarchy *mesh, const zvm_view *view);

typedef struct {
    uint32_t id, pins, priority;
} zvm_page;

typedef struct {
    unsigned budget, resident, pending;
    zvm_page lru[ZVM_PAGES], queue[ZVM_PAGES];
} zvm_cache;

/* Equal-size pages. Initialize with {.budget = page_count}. Misses queue
 * by decreasing pixel error (fixed point), then increasing ID. Hits touch
 * MRU. Each pin needs one release, including while pending. Stream admits
 * one highest priority page, evicting the oldest unpinned page if full.
 * Failed operations leave cache unchanged and clear any output ID. */
bool zvm_request_page(zvm_cache *cache, uint32_t id, uint32_t priority, bool pin);
bool zvm_unpin(zvm_cache *cache, uint32_t id);
bool zvm_stream(zvm_cache *cache, uint32_t *loaded);
bool zvm_evict(zvm_cache *cache, uint32_t *evicted);
unsigned zvm_resident_pages(const zvm_cache *cache);
/* FNV-1a-64 over little-endian 32-bit counts and ordered page fields. */
uint64_t zvm_digest(const zvm_cache *cache);

/* Caller-sized hierarchical paged DAG and LRU residency streaming. */

#define ZVM_NO_GROUP UINT32_C(0xffffff)
struct zvm_cluster_desc {
    float center[3], radius, lod_error;
    uint32_t page_id;
    uint64_t group_id : 24, parent_group_id : 24, tri_count : 16;
};
static_assert(sizeof(struct zvm_cluster_desc) == 32);

struct zvm_group_desc {
    size_t first_cluster, cluster_count;
    uint32_t first_child, child_count;
};

struct zvm_bvh_node {
    double center[3], radius, error, parent_error;
};

struct zvm_paged_dag {
    const struct zvm_cluster_desc *clusters;
    size_t cluster_count;
    const struct zvm_group_desc *groups;
    struct zvm_bvh_node *nodes; /* group_count entries */
    uint32_t group_count;
};

/* Root first. Children form consecutive later ranges. Cluster ranges
 * partition the input in group order. Keep arrays immutable after build. */
bool zvm_paged_build(struct zvm_paged_dag *dag);

struct zvm_page_slot {
    uint64_t digest, bytes;
    uint32_t page_id, pins;
    bool root;
};

struct zvm_page_cache {
    struct zvm_page_slot *slots; /* oldest first */
    size_t max_resident_pages, resident;
    uint64_t max_vram_bytes, vram_bytes;
};

bool zvm_cache_touch(struct zvm_page_cache *cache, uint32_t id);
bool zvm_cache_pin(struct zvm_page_cache *cache, uint32_t id);
bool zvm_cache_unpin(struct zvm_page_cache *cache, uint32_t id);
/* Supply the first 64 bits of the page's SHA3-256 digest. IDs are
 * immutable while resident. Root protection survives all unpins. */
bool zvm_cache_install(struct zvm_page_cache *cache, uint32_t id,
                       uint64_t digest, uint64_t bytes, bool root);

typedef bool (*zvm_hiz_test_fn)(void *context, const double center[3], double radius);
struct zvm_page_request {
    double priority;
    uint32_t page_id;
};

struct zvm_stack_entry {
    uint32_t group, next_child;
    size_t mark;
    double sse;
    bool missing;
};

struct zvm_frame {
    struct zvm_stack_entry *stack;
    size_t stack_capacity;
    size_t *visible;
    size_t visible_capacity, count;
    struct zvm_page_request *requests;
    size_t request_capacity, pending;
    zvm_hiz_test_fn occluded; /* true rejects the entire sphere */
    void *context;
    size_t visited, fallbacks;
};

/* Preinstall all root pages as roots. Supply stack space for the depth
 * and visible space for intermediate cuts. False clears both counts. */
bool zvm_paged_select(const struct zvm_paged_dag *dag, const zvm_view *view,
                      struct zvm_page_cache *cache, struct zvm_frame *frame);
#endif
