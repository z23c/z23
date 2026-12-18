// SPDX-License-Identifier: Apache-2.0
#ifndef ZVTEX_H
#define ZVTEX_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t tex_id, mip, tx, ty;
} zvtx_tile;

typedef struct {
    uint32_t textures, max_mip, phys_slots_x, phys_slots_y;
    size_t max_uploads_per_frame;
} zvtx_config;

typedef struct {
    uint32_t phys_x, phys_y, resident_mip;
    bool valid;
} zvtx_mapping;

typedef struct {
    zvtx_tile tile;
    size_t count;
} zvtx_request;

typedef struct {
    zvtx_tile tile;
    uint64_t last_used_frame, uploaded_frame;
    bool valid;
} zvtx_slot;

// Caller-owned values. Only library calls may modify initialized storage.
typedef struct {
    zvtx_config config;
    size_t *pages; // physical index plus one, zero for absent
    zvtx_slot *slots;
    size_t page_count, slot_count;
} zvtx_cache;

// Zero indicates an unsupported shape. Preload root i in linear slot i.
size_t zvtx_page_count(zvtx_config config);
bool zvtx_init(zvtx_cache *cache, zvtx_config config, size_t *pages,
               size_t page_capacity, zvtx_slot *slots, size_t slot_capacity);

// Resolution touches the best resident ancestor. Target selection is read-only.
zvtx_mapping zvtx_resolve_indirection(zvtx_cache *cache, zvtx_tile tile, uint64_t frame);
zvtx_mapping zvtx_target(const zvtx_cache *cache, zvtx_tile tile);
// Call after upload under exclusive access, with no intervening cache operations.
bool zvtx_publish(zvtx_cache *cache, zvtx_tile tile, uint64_t frame);

// One batch per frame. SIZE_MAX means invalid buffers, tile or full scratch.
// All arrays must be disjoint. Scratch is disposable even on failure.
size_t zvtx_plan(zvtx_cache *cache, uint64_t frame, const zvtx_tile *feedback,
                 size_t length, zvtx_request *scratch, size_t capacity,
                 zvtx_request *uploads, size_t limit);
uint64_t zvtx_digest(const zvtx_cache *cache);

#endif
