/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKBINDLESS_H
#define ZVKBINDLESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t zvb_handle;

#define ZVB_INVALID_HANDLE UINT32_C(0)
#define ZVB_INDEX_BITS 20u
#define ZVB_GENERATION_BITS 9u
#define ZVB_KIND_BITS 3u
#define ZVB_INDEX_MASK UINT32_C(0xfffff)
#define ZVB_GENERATION_MASK UINT32_C(0x1ff)
#define ZVB_MAX_SLOTS (ZVB_INDEX_MASK + UINT32_C(1))
#define ZVB_DIRTY_WORD_BITS 64u
#define ZVB_GPU_INVALID_INDEX UINT32_MAX

typedef enum {
    ZVB_SAMPLED_IMAGE = 1,
    ZVB_STORAGE_IMAGE,
    ZVB_STORAGE_BUFFER,
    ZVB_SAMPLER,
    ZVB_ACCELERATION_STRUCTURE,
    ZVB_KIND_COUNT
} zvb_kind;

typedef enum {
    ZVB_OK = 0,
    ZVB_INVALID_ARGUMENT,
    ZVB_STALE_HANDLE,
    ZVB_EXHAUSTED,
    ZVB_RETIRE_FULL,
    ZVB_FRAME_ORDER,
    ZVB_FRAME_OVERFLOW,
    ZVB_BUSY,
    ZVB_UNPUBLISHED,
    ZVB_WRITE_FAILED
} zvb_result;

/* Opaque caller-defined backend resource/view IDs. All bit patterns are valid. */
typedef struct {
    uint64_t resource;
    uint64_t auxiliary;
} zvb_descriptor;

/* Caller supplies storage for these records. The runtime owns their contents. */
typedef struct {
    uint64_t last_use;
    uint32_t next;
    uint16_t generation;
    bool live;
    bool used;
    bool published;
} zvb_slot;

typedef struct {
    uint64_t frame;
    uint32_t offset;
    zvb_kind kind;
} zvb_retirement;

typedef struct {
    uint32_t first_index;
    uint32_t count;
    zvb_slot *slots;
    zvb_descriptor *descriptors;
    uint64_t *dirty_words;
} zvb_pool_config;

typedef struct {
    zvb_pool_config storage;
    uint32_t free_head;
} zvb_pool;

/* Initialize with zvb_init. Treat fields as private, including backing arrays. */
typedef struct {
    zvb_pool pools[ZVB_KIND_COUNT];
    zvb_retirement *retirements;
    size_t retire_capacity;
    size_t retire_head;
    size_t retire_count;
    uint64_t current_frame;
    uint64_t completed_frame;
    uint64_t frames_in_flight;
    bool has_completed_frame;
} zvb_table;

typedef struct {
    zvb_kind kind;
    uint32_t first_index;
    uint32_t count;
    const zvb_descriptor *descriptors;
} zvb_descriptor_write;

/* Consume the view synchronously. Return false if this entire batch failed.
 * Do not call back into the table from the writer. */
typedef bool (*zvb_write_fn)(void *context, const zvb_descriptor_write *write);

/* std430 scalar struct. Each field is an absolute descriptor index. */
typedef struct {
    alignas(4) uint32_t albedo;
    uint32_t normal;
    uint32_t orm;
    uint32_t emissive;
    uint32_t sampler;
} zvb_gpu_material_ref;

_Static_assert(sizeof(zvb_gpu_material_ref) == 20, "std430 material size");
_Static_assert(alignof(zvb_gpu_material_ref) == 4, "std430 material alignment");
_Static_assert(offsetof(zvb_gpu_material_ref, albedo) == 0, "std430 albedo");
_Static_assert(offsetof(zvb_gpu_material_ref, normal) == 4, "std430 normal");
_Static_assert(offsetof(zvb_gpu_material_ref, orm) == 8, "std430 orm");
_Static_assert(offsetof(zvb_gpu_material_ref, emissive) == 12, "std430 emissive");
_Static_assert(offsetof(zvb_gpu_material_ref, sampler) == 16, "std430 sampler");

zvb_handle zvb_handle_pack(zvb_kind kind, uint32_t index, uint32_t generation);
zvb_kind zvb_handle_kind(zvb_handle handle);
uint32_t zvb_handle_index(zvb_handle handle);
uint32_t zvb_handle_generation(zvb_handle handle);
uint32_t zvb_dirty_word_count(uint32_t count);

/* Frame zero starts open. Use disjoint arrays with count slots, count
 * descriptors and zvb_dirty_word_count(count) words per enabled kind. Index zero
 * of the config array is reserved and ignored. */
zvb_result zvb_init(zvb_table *table, const zvb_pool_config pools[ZVB_KIND_COUNT],
                    zvb_retirement *retirements, size_t retire_capacity,
                    uint64_t frames_in_flight);
zvb_result zvb_begin_frame(zvb_table *table, uint64_t frame);
zvb_result zvb_acquire(zvb_table *table, zvb_kind kind, zvb_descriptor descriptor,
                       zvb_handle *handle);
zvb_result zvb_lookup(const zvb_table *table, zvb_handle handle,
                      zvb_descriptor *descriptor);
zvb_result zvb_update(zvb_table *table, zvb_handle handle, zvb_descriptor descriptor);

/* Record every published handle the GPU may read in the open frame, including
 * indirect reads through material tables. A later update waits for this fence. */
zvb_result zvb_mark_used(zvb_table *table, zvb_handle handle);

/* Both names retire a slot. A full retirement ring leaves the handle live. */
zvb_result zvb_release(zvb_table *table, zvb_handle handle);
zvb_result zvb_retire(zvb_table *table, zvb_handle handle);
/* Completed frame is inclusive and must come from a real GPU fence. */
zvb_result zvb_advance_frame(zvb_table *table, uint64_t completed_frame);

/* Reports batches accepted by the writer, including on a partial failure.
 * A NULL batch_count is allowed. */
zvb_result zvb_flush_updates(zvb_table *table, zvb_write_fn writer,
                            void *context, size_t *batch_count);

/* Zero handles produce ZVB_GPU_INVALID_INDEX. Other handles must be live,
 * published, and match the field kind. Mark bound handles used separately. */
zvb_result zvb_pack_material_ref(const zvb_table *table, zvb_handle albedo,
                                zvb_handle normal, zvb_handle orm,
                                zvb_handle emissive, zvb_handle sampler,
                                zvb_gpu_material_ref *material);

#endif
