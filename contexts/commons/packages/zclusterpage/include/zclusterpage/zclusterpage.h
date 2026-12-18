/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLUSTERPAGE_H
#define ZCLUSTERPAGE_H

#include "zcontract/zcontract.h"
#include "zgeomstream/zgeomstream.h"
#include "zmeshlet/zmeshlet.h"
#include "zvirtualmesh/zvirtualmesh.h"

#define ZCP_PAGE_MAX_BYTES 65536u

struct zcp_cluster {
    zvm_cluster bounds;
    float parent_error;
    uint32_t vertex_count;
    struct zmsh_vec3 positions[ZMESHLET_MAX_VERTS];
    struct zmsh_vec3 normals[ZMESHLET_MAX_VERTS];
    uint8_t indices[3u * ZMESHLET_MAX_TRIS];
};

struct zcp_page_info {
    size_t cluster_count, page_bytes, raw_bytes;
    double compression_ratio;
    uint64_t checksum;
};

/* Try 11..16-bit frames in increasing order and verify the Euclidean error
 * limit with a conservative margin for multi-axis rounding. Normals must
 * be finite and nonzero. Bounds use meshlet
 * sphere and LOD conventions. The stored radius encloses reconstructed points.
 * All supplied spans must be distinct. Failure leaves outputs unchanged. */
enum zcontract_err zcp_page_encode(const struct zcp_cluster *clusters, size_t count,
    double max_quant_err, uint8_t *page, size_t capacity, struct zcp_page_info *info);
enum zcontract_err zcp_page_inspect(const uint8_t *page, size_t size,
    struct zcp_page_info *info);
enum zcontract_err zcp_page_decode(const uint8_t *page, size_t size,
    struct zcp_cluster *clusters, size_t capacity, struct zcp_page_info *info);

/* The first parent uses page.parent_page_id. Further parents are indices in
 * the catalog, stored in the supplied edge array. Each parent must precede
 * its child in the catalog. A root uses ZGS_NO_PARENT and has no extra edges.
 * Copy checksum from the encoded page's zcp_page_info. */
struct zcp_page_spec {
    struct zgs_page_desc page;
    uint64_t checksum;
    size_t first_extra_parent, extra_parents;
};

struct zcp_slot {
    enum zgs_page_state state;
    size_t primary_parent, active_children, raw_bytes, planned_children;
    uint64_t last_use;
    double screen_error_px;
    uint32_t pins;
    bool requested;
};

struct zcp_telemetry {
    size_t resident_pages;
    uint64_t resident_bytes, uploading_bytes, evictions, cache_hits, cache_misses;
    uint64_t raw_bytes, compressed_bytes;
    double compression_ratio;
};

struct zcp_cache {
    const struct zcp_page_spec *catalog;
    const size_t *parents;
    struct zcp_slot *slots;
    size_t count, edge_count, roots_loading;
    uint64_t page_budget_bytes, tick;
    struct zcp_telemetry stats;
};

/* Keep the catalog, extra edges, cache and slots alive and disjoint. Treat
 * the initialized cache and its slots as read-only outside these functions.
 * Calls are serialized by the owner. Page IDs are unique and nonzero. */
enum zgs_status zcp_cache_init(struct zcp_cache *cache, struct zcp_slot *slots,
    const struct zcp_page_spec *catalog, size_t count,
    const size_t *parents, size_t edge_count, uint64_t page_budget_bytes);

/* Request queues a page or touches MRU. Request again to update priority.
 * Next selects the highest error per VRAM byte among eligible requests and
 * marks it READING so the caller can dispatch asynchronous I/O. Before
 * canceling a dispatched read, retire it. Report failed uploads with
 * uploaded=false after retiring their device work. */
enum zgs_status zcp_cache_request(struct zcp_cache *cache, uint64_t id, double screen_error_px);
enum zgs_status zcp_cache_next(struct zcp_cache *cache, uint64_t *id);
enum zgs_status zcp_cache_cancel(struct zcp_cache *cache, uint64_t id);

/* Admission validates the encoded page and reserves its VRAM bytes. Supply
 * cache.count entries of scratch. On success their prefix names the retired
 * page IDs in child-first order. Stop submitting work for those IDs, then
 * synchronize and retire their allocations before uploading. Only signal
 * completion after the upload fence. The caller serializes retirement and
 * allocation against the device budget. On failure the scratch may change,
 * but the cache and eviction count remain unchanged. */
enum zgs_status zcp_cache_admit(struct zcp_cache *cache, uint64_t id,
    const uint8_t *page, size_t bytes, uint64_t *evicted_ids, size_t capacity,
    size_t *evicted_count);
enum zgs_status zcp_cache_complete(struct zcp_cache *cache, uint64_t id, bool uploaded);
enum zgs_status zcp_cache_pin(struct zcp_cache *cache, uint64_t id);
enum zgs_status zcp_cache_unpin(struct zcp_cache *cache, uint64_t id);
enum zgs_status zcp_cache_evict(struct zcp_cache *cache, uint64_t id);

/* Roots are permanently protected once uploaded. Render a mesh only after
 * its root is resident. Every resident child has all ancestors resident. */
#endif
