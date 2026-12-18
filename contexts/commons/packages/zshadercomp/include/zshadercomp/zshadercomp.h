/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADERCOMP_H
#define ZSHADERCOMP_H

#include <stddef.h>
#include <stdint.h>

enum zsc_status {
    ZSC_OK, ZSC_ERR_INVALID, ZSC_ERR_OVERFLOW, ZSC_ERR_LOCATION, ZSC_ERR_TYPE,
    ZSC_ERR_DUPLICATE, ZSC_ERR_BINDING, ZSC_ERR_PUSH, ZSC_ERR_CAPACITY,
    ZSC_ERR_MISS, ZSC_ERR_CORRUPT
};
enum zsc_type { ZSC_FLOAT, ZSC_VEC2, ZSC_VEC3, ZSC_VEC4, ZSC_MAT4, ZSC_UINT };
enum zsc_standard { ZSC_STD140, ZSC_STD430 };
enum zsc_stage { ZSC_VERTEX = 1, ZSC_FRAGMENT = 2, ZSC_COMPUTE = 4 };
enum zsc_kind { ZSC_UNIFORM, ZSC_STORAGE, ZSC_SAMPLER, ZSC_IMAGE };
enum { ZSC_MAX_ITEMS = 64, ZSC_HASH_BYTES = 32 };

typedef struct {
    enum zsc_type type;
    uint32_t count; /* One for a non-array. */
    bool array;
} zsc_member;
typedef struct { uint32_t offset, stride, size; } zsc_field;
typedef struct {
    zsc_field fields[ZSC_MAX_ITEMS];
    uint32_t size, alignment;
} zsc_layout;
enum zsc_status zsc_reflect(enum zsc_standard standard, const zsc_member *members,
                            size_t count, zsc_layout *out);

typedef struct { uint32_t location; enum zsc_type type; } zsc_varying;
typedef struct {
    uint32_t set, binding;
    enum zsc_kind kind;
    uint32_t stage_mask;
} zsc_binding;
typedef struct { uint32_t offset, size, stage_mask; } zsc_push;
typedef struct {
    const zsc_binding *bindings;
    size_t binding_count;
    const zsc_push *pushes;
    size_t push_count;
} zsc_resources;
typedef struct {
    uint32_t stages;
    const zsc_varying *outputs;
    size_t output_count;
    const zsc_varying *inputs;
    size_t input_count;
    zsc_resources required, target;
} zsc_pipeline;
enum zsc_status zsc_link(const zsc_pipeline *pipeline);

typedef struct { uint8_t bytes[ZSC_HASH_BYTES]; } zsc_hash;
typedef struct {
    zsc_hash source_sha3, defines_hash;
    uint32_t target_profile_id;
    zsc_hash driver_abi_hash;
} zsc_key;
enum zsc_status zsc_digest(const void *data, size_t size, zsc_hash *out);
enum zsc_status zsc_shader_key(const zsc_key *key, zsc_hash *out);
/* First is vertex or compute. Fragment is null for compute. */
enum zsc_status zsc_pipeline_key(const zsc_hash *first, const zsc_hash *fragment,
                                 const zsc_hash *state, zsc_hash *out);

typedef struct { zsc_hash key, checksum; size_t size, slot; } zsc_entry;
typedef struct {
    zsc_entry entries[ZSC_MAX_ITEMS];
    uint8_t *slab;
    size_t slot_size, capacity, count;
} zsc_cache;
enum zsc_status zsc_cache_init(zsc_cache *cache, void *slab, size_t bytes, size_t slots);
enum zsc_status zsc_put(zsc_cache *cache, const zsc_hash *key, const void *blob, size_t size);
enum zsc_status zsc_get(zsc_cache *cache, const zsc_hash *key, const uint8_t **blob, size_t *size);
/* Sorted binary records of key followed by checksum, 64 bytes each. */
enum zsc_status zsc_manifest(const zsc_cache *cache, void *out, size_t capacity, size_t *used);

#endif
