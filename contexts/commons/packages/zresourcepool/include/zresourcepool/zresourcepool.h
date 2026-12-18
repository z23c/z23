/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRESOURCEPOOL_H
#define ZRESOURCEPOOL_H

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef zcontract_handle zrp_handle;

#define ZRP_HANDLE_NULL ((zrp_handle)0)
#define ZRP_NIL UINT32_MAX
#define ZRP_KIND_COUNT 6
#define ZRP_GENERATION_MAX ZCONTRACT_GENERATION_MAX

enum zrp_err {
    ZRP_OK = 0,
    ZRP_INVALID_ARG = 1,
    ZRP_OUT_OF_RANGE = 2,
    ZRP_CAPACITY = 3,
    ZRP_DENIED = 4,
    ZRP_NOT_FOUND = 5,
    ZRP_STALE_HANDLE = 6,
    ZRP_CORRUPT = 7,
    ZRP_OVERFLOW = 8,
    ZRP_BUDGET_EXCEEDED = 9,
    ZRP_WRONG_KIND = 10,
    ZRP_UNDERFLOW = 11,
    ZRP_NOT_PINNED = 12
};

enum zrp_kind {
    ZRP_KIND_NONE = 0,
    ZRP_MESH = 1,
    ZRP_TEXTURE = 2,
    ZRP_MATERIAL = 3,
    ZRP_ANIMATION = 4,
    ZRP_AUDIO = 5,
    ZRP_SHADER = 6
};

enum zrp_state {
    ZRP_EMPTY = 0,
    ZRP_ACTIVE = 1,
    ZRP_RETIRED_PENDING = 2,
    ZRP_EVICTABLE = 3
};

/* Either digest form may be zero, but not both. When both are present, both
 * participate in identity. Kind is always part of the content key. */
struct zrp_key {
    struct zcontract_asset_id asset;
    uint64_t digest64;
    enum zrp_kind kind;
};

struct zrp_desc {
    struct zrp_key key;
    const void *data;
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
    uint64_t asset_rev;
};

struct zrp_payload {
    const void *data;
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
};

struct zrp_slot {
    struct zrp_key key;
    const void *data;
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
    uint64_t asset_rev;
    uint64_t retire_frame;
    uint32_t generation;
    uint32_t refcount;
    uint32_t hash_next;
    enum zrp_state state;
    bool pinned;
};

/* One node per slot. Intrusive links make queue removal constant time. */
struct zrp_retire_node {
    uint32_t prev;
    uint32_t next;
};

struct zrp_config {
    struct zrp_slot *slots;
    uint32_t slot_capacity;
    uint32_t *buckets;
    uint32_t bucket_count;
    struct zrp_retire_node *retire_queue;
    uint32_t retire_capacity;
    uint64_t max_cpu_bytes;
    uint64_t max_gpu_bytes;
    uint32_t defer_frames;
};

struct zrp_pool {
    struct zrp_slot *slots;
    uint32_t *buckets;
    struct zrp_retire_node *retire_queue;
    uint32_t slot_capacity;
    uint32_t bucket_count;
    uint32_t retire_capacity;
    uint32_t free_head;
    uint32_t retire_head;
    uint32_t retire_tail;
    uint32_t defer_frames;
    uint32_t magic;
    uint64_t max_cpu_bytes;
    uint64_t max_gpu_bytes;
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
    uint64_t current_frame;
    uint64_t dedup_hits;
    uint64_t eviction_count;
    uint64_t resurrection_count;
};

struct zrp_view {
    struct zrp_key key;
    const void *data;
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
    uint64_t asset_rev;
    uint32_t refcount;
    enum zrp_state state;
    bool pinned;
};

struct zrp_kind_stats {
    uint64_t cpu_bytes;
    uint64_t gpu_bytes;
    uint32_t resident_count;
    uint32_t evictable_count;
    uint32_t pinned_count;
};

struct zrp_stats {
    /* Indexed directly by enum zrp_kind; element zero is unused. */
    struct zrp_kind_stats by_kind[ZRP_KIND_COUNT + 1];
    struct zrp_kind_stats total;
    uint64_t dedup_hits;
    uint64_t eviction_count;
    uint64_t resurrection_count;
};

/* All arrays and the pool are caller-owned and must not overlap. Failure
 * zeroes a nonnull pool and leaves all caller arrays unchanged. */
enum zrp_err zrp_init(struct zrp_pool *pool, const struct zrp_config *config);

/* A repeated key returns its original handle. New admission performs a
 * nonmutating eviction plan before reclaiming any slot. */
enum zrp_err zrp_acquire(struct zrp_pool *pool, const struct zrp_desc *desc,
                         zrp_handle *out);
enum zrp_err zrp_addref(struct zrp_pool *pool, zrp_handle handle);
enum zrp_err zrp_release(struct zrp_pool *pool, zrp_handle handle);

/* Pinning is idempotent. Unpinning an unpinned resource is an error. */
enum zrp_err zrp_pin(struct zrp_pool *pool, zrp_handle handle);
enum zrp_err zrp_unpin(struct zrp_pool *pool, zrp_handle handle);

/* expected may be ZRP_KIND_NONE to accept the kind encoded in the handle. */
enum zrp_err zrp_resolve(const struct zrp_pool *pool, zrp_handle handle,
                         enum zrp_kind expected, struct zrp_view *out);

/* Keeps the handle and content key unchanged and advances asset_rev by one. */
enum zrp_err zrp_hot_replace(struct zrp_pool *pool, zrp_handle handle,
                             const struct zrp_payload *next);

/* Frames are monotonic. Both calls promote entries whose full defer window
 * elapsed. Collect can additionally reclaim every unpinned evictable entry. */
enum zrp_err zrp_begin_frame(struct zrp_pool *pool, uint64_t frame);
enum zrp_err zrp_collect_retired(struct zrp_pool *pool, bool reclaim,
                                 uint32_t *out_evicted);

/* Explicit reclamation is restricted to unpinned, zero-ref evictable slots. */
enum zrp_err zrp_destroy(struct zrp_pool *pool, zrp_handle handle);

enum zrp_err zrp_stats(const struct zrp_pool *pool, struct zrp_stats *out);
const char *zrp_err_str(enum zrp_err error);

#ifdef __cplusplus
}
#endif

#endif
