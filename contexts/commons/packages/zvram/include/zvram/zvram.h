/* SPDX-License-Identifier: Apache-2.0
 * Purpose: caller-owned GPU memory allocation, staging, and residency APIs. */
#ifndef ZVRAM_H
#define ZVRAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zvram_status {
    ZVR_OK = 0,
    ZVR_ERR_INVALID,
    ZVR_ERR_NOT_FOUND,
    ZVR_ERR_NO_SPACE,
    ZVR_ERR_RING_FULL,
    ZVR_ERR_BUDGET,
    ZVR_ERR_STATE,
    ZVR_ERR_CONTENT
};

typedef uint64_t zvram_handle_t;

struct zvram_allocation {
    zvram_handle_t handle;
    uint64_t offset, bytes, alignment;
};

enum zvram_block_state {
    ZVRAM_BLOCK_FREE,
    ZVRAM_BLOCK_LIVE,
    ZVRAM_BLOCK_RETIRING
};

struct zvram_block {
    uint64_t offset, bytes, retire_fence;
    zvram_handle_t handle;
    size_t next_free, next_retire;
    enum zvram_block_state state;
};

/* Initialize with separate allocator and block storage. Treat fields as
 * read-only. used + retiring + free always equals heap_bytes. */
struct zvram_allocator {
    struct zvram_block *blocks;
    size_t block_capacity, block_count;
    size_t free_head, retire_head;
    uint64_t heap_bytes, used_bytes, retiring_bytes, free_bytes;
    uint64_t largest_free_block, completed_fence, next_handle;
};

enum zvram_status zvram_allocator_init(struct zvram_allocator *allocator,
                                       struct zvram_block *blocks, size_t block_capacity,
                                       uint64_t heap_bytes);
enum zvram_status zvram_alloc(struct zvram_allocator *allocator, uint64_t bytes,
                              uint64_t alignment, struct zvram_allocation *out);
enum zvram_status zvram_free(struct zvram_allocator *allocator,
                             zvram_handle_t handle, uint64_t retire_fence);
enum zvram_status zvram_allocator_advance(struct zvram_allocator *allocator,
                                          uint64_t completed_gpu_fence);

struct zvram_staging_slice {
    size_t offset, bytes, span;
    uint64_t transfer_fence;
};

/* The storage base must satisfy every requested slice alignment. Spans include
 * alignment and wrap padding. Issue fences must be nondecreasing and unfinished. */
struct zvram_staging {
    unsigned char *storage;
    struct zvram_staging_slice *slices;
    size_t slice_capacity, slice_head, slice_count;
    size_t ring_bytes, head_offset, tail_offset, used_bytes;
    uint64_t gpu_transfer_fence, last_transfer_fence;
};

enum zvram_status zvram_staging_init(struct zvram_staging *ring, void *storage,
                                     size_t ring_bytes, struct zvram_staging_slice *slices,
                                     size_t slice_capacity);
enum zvram_status zvram_staging_push(struct zvram_staging *ring, const void *source,
                                     size_t bytes, size_t alignment,
                                     uint64_t transfer_fence,
                                     struct zvram_staging_slice *out);
enum zvram_status zvram_staging_advance(struct zvram_staging *ring,
                                        uint64_t gpu_transfer_fence);
bool zvram_staging_front(const struct zvram_staging *ring,
                         struct zvram_staging_slice *out);

enum zvram_resource_kind {
    ZVRAM_TEXTURE,
    ZVRAM_MESHLET_PAGE,
    ZVRAM_BUFFER,
    ZVRAM_TLAS,
    ZVRAM_BLAS
};

enum zvram_resource_state {
    ZVRAM_RESIDENT,
    ZVRAM_NEEDS_REUPLOAD,
    ZVRAM_EVICTED
};

struct zvram_resource_desc {
    zvram_handle_t handle;
    uint32_t generation, pin_count;
    enum zvram_resource_kind kind;
    uint64_t byte_size, last_used_frame;
    const uint8_t *content_hash;
};

struct zvram_resource {
    zvram_handle_t handle;
    uint32_t generation, pin_count;
    enum zvram_resource_kind kind;
    enum zvram_resource_state state;
    uint64_t byte_size, last_used_frame;
    uint8_t content_hash[32];
};

struct zvram_resource_ref {
    zvram_handle_t handle;
    uint32_t generation;
    uint64_t byte_size;
};

/* Resources remain sorted by handle and generation. Evicted records retain
 * their content hashes until forgotten; all other records are active. */
struct zvram_residency {
    struct zvram_resource *resources;
    size_t resource_capacity, resource_count;
    uint64_t budget_bytes, resident_bytes, device_epoch;
    bool device_lost;
};

enum zvram_status zvram_residency_init(struct zvram_residency *ledger,
                                       struct zvram_resource *resources,
                                       size_t resource_capacity, uint64_t budget_bytes);
enum zvram_status zvram_residency_add(struct zvram_residency *ledger,
                                      const struct zvram_resource_desc *desc);
const struct zvram_resource *zvram_residency_find(const struct zvram_residency *ledger,
                                                  zvram_handle_t handle,
                                                  uint32_t generation);
enum zvram_status zvram_residency_touch(struct zvram_residency *ledger,
                                        zvram_handle_t handle, uint32_t generation,
                                        uint64_t frame);
enum zvram_status zvram_residency_pin(struct zvram_residency *ledger,
                                      zvram_handle_t handle, uint32_t generation,
                                      bool pin);
enum zvram_status zvram_residency_evict(struct zvram_residency *ledger,
                                        uint64_t incoming_bytes,
                                        struct zvram_resource_ref *victims,
                                        size_t victim_capacity, size_t *out_count);
enum zvram_status zvram_residency_forget(struct zvram_residency *ledger,
                                         zvram_handle_t handle, uint32_t generation);
enum zvram_status zvram_mark_device_lost(struct zvram_residency *ledger);
enum zvram_status zvram_residency_begin_recovery(struct zvram_residency *ledger);
enum zvram_status zvram_mark_reuploaded(struct zvram_residency *ledger,
                                        zvram_handle_t handle, uint32_t generation,
                                        const uint8_t content_hash[32]);

/* Deterministic telemetry, not an authentication or content-integrity hash. */
uint64_t zvram_digest(const struct zvram_residency *ledger);
const char *zvram_status_string(enum zvram_status status);

#endif
