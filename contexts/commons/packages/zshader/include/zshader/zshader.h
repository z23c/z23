/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADER_H
#define ZSHADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZSHADER_NAME_CAP = 128,
    ZSHADER_MAX_INTERFACES = 64,
    ZSHADER_MAX_BINDINGS = 64,
    ZSHADER_MAX_SPECS = 64,
    ZSHADER_UUID_SIZE = 16
};

enum zshader_stage {
    ZSHADER_VERTEX = 0,
    ZSHADER_FRAGMENT = 4,
    ZSHADER_COMPUTE = 5
};

enum zshader_capability {
    ZSHADER_SHADER = 1u << 0,
    ZSHADER_FLOAT16 = 1u << 1,
    ZSHADER_INT8 = 1u << 2,
    ZSHADER_INT64 = 1u << 3
};

struct zshader_binding {
    uint32_t set, binding, id;
};

struct zshader_reflection {
    uint32_t version, bound, entry_id, capabilities;
    enum zshader_stage execution_model;
    char entry_name[ZSHADER_NAME_CAP];
    uint32_t workgroup_x, workgroup_y, workgroup_z;
    size_t interface_count, binding_count;
    uint32_t interfaces[ZSHADER_MAX_INTERFACES];
    struct zshader_binding bindings[ZSHADER_MAX_BINDINGS];
};

/* First supported entry point in module order. Errors leave *out zeroed. */
bool zshader_spirv_reflect(const void *bytes, size_t size,
                           struct zshader_reflection *out);

/* Specialization values are exact bytes in SPIR-V little-endian order. */
struct zshader_spec {
    uint32_t id;
    const void *bytes;
    size_t size;
};

/* Nonzero cache key, or zero for bad arguments or duplicate specialization IDs. */
uint64_t zshader_pipeline_cache_key(const void *spirv, size_t size,
                                    const uint8_t driver_uuid[ZSHADER_UUID_SIZE],
                                    const char *entry_name,
                                    const struct zshader_spec *specs,
                                    size_t spec_count);

bool zshader_reflect_json(const struct zshader_reflection *reflection,
                         char *buf, size_t capacity);

enum {
    ZRG_MAX_PASSES = 64,
    ZRG_MAX_RESOURCES = 64,
    ZRG_MAX_BARRIERS = ZRG_MAX_PASSES * ZRG_MAX_RESOURCES,
    ZRG_UNUSED = -1
};

enum zrg_resource_kind { ZRG_BUFFER, ZRG_IMAGE };
enum zrg_pass_kind { ZRG_GRAPHICS, ZRG_COMPUTE, ZRG_TRANSFER };
enum zrg_access {
    ZRG_READ_SHADER = 1u << 0,
    ZRG_WRITE_STORAGE = 1u << 1,
    ZRG_COLOR_ATTACHMENT = 1u << 2,
    ZRG_DEPTH_ATTACHMENT = 1u << 3,
    ZRG_TRANSFER_SRC = 1u << 4,
    ZRG_TRANSFER_DST = 1u << 5
};

struct zrg_resource {
    enum zrg_resource_kind kind;
    bool external;
    int first_pass, last_pass; /* Inclusive execution-order positions. */
};

struct zrg_pass {
    enum zrg_pass_kind kind;
    uint64_t predecessors;
    uint8_t access[ZRG_MAX_RESOURCES]; /* One usage per resource in this pass. */
};

struct zrg_barrier {
    unsigned pass_idx, resource_id;
    unsigned src_access, dst_access; /* Source may combine buffer read bits. */
};

struct zrg_graph {
    unsigned pass_count, resource_count;
    struct zrg_pass passes[ZRG_MAX_PASSES];
    struct zrg_resource resources[ZRG_MAX_RESOURCES];
    unsigned order[ZRG_MAX_PASSES];
    size_t barrier_count;
    struct zrg_barrier barriers[ZRG_MAX_BARRIERS];
    bool compiled;
};

/* Start with a zero-initialized graph. Pass and resource IDs use ZRG_UNUSED for errors. */
int zrg_add_resource(struct zrg_graph *graph, enum zrg_resource_kind kind,
                     bool external);
int zrg_add_pass(struct zrg_graph *graph, enum zrg_pass_kind kind);
bool zrg_use(struct zrg_graph *graph, unsigned pass, unsigned resource,
             enum zrg_access access);
bool zrg_depend(struct zrg_graph *graph, unsigned before, unsigned after);
bool zrg_compile(struct zrg_graph *graph);

/* Disjoint transient lifetimes of the same kind. The caller handles allocation compatibility. */
bool zrg_can_alias(const struct zrg_graph *graph, unsigned a, unsigned b);


enum zshader_visibility {
    ZSHADER_STAGE_VERT = 1, ZSHADER_STAGE_FRAG = 2, ZSHADER_STAGE_COMP = 4,
    ZSHADER_STAGE_TASK = 8, ZSHADER_STAGE_MESH = 16, ZSHADER_STAGE_RAYGEN = 32,
    ZSHADER_STAGE_CLOSEST_HIT = 64, ZSHADER_STAGE_MISS = 128
};
enum zshader_descriptor_type {
    ZSHADER_UNIFORM_BUFFER = 1, ZSHADER_STORAGE_BUFFER, ZSHADER_SAMPLER,
    ZSHADER_SAMPLED_IMAGE, ZSHADER_STORAGE_IMAGE, ZSHADER_COMBINED_IMAGE_SAMPLER,
    ZSHADER_UNIFORM_TEXEL_BUFFER, ZSHADER_STORAGE_TEXEL_BUFFER,
    ZSHADER_INPUT_ATTACHMENT, ZSHADER_ACCELERATION_STRUCTURE
};
struct zshader_descriptor {
    uint32_t set, binding, type, count, stages;
};
struct zshader_layout {
    uint32_t stages, push_offset, push_size, push_stages, count;
    struct zshader_descriptor bindings[ZSHADER_MAX_BINDINGS];
};
struct zshader_module {
    struct zshader_reflection reflection;
    struct zshader_layout layout;
};
/* Single entry, little-endian bytes. On failure the result is cleared. */
bool zshader_spirv_validate(const void *bytes, size_t size, struct zshader_module *out);
bool zshader_merge_stages(const struct zshader_module *modules, size_t count,
                          struct zshader_layout *out);

enum zshader_feature {
    ZSHADER_HAS_SKINNING = 1, ZSHADER_HAS_MORPH = 2, ZSHADER_HAS_CLEARCOAT = 4,
    ZSHADER_HAS_SSS = 8, ZSHADER_HAS_VSM = 16, ZSHADER_HAS_CLUSTERED = 32,
    ZSHADER_HAS_INSTANCING = 64, ZSHADER_HAS_NORMAL_MAP = 128
};
enum { ZSHADER_MAX_ATTRIBUTES = 32, ZSHADER_MAX_TARGETS = 8 };
struct zshader_attribute {
    uint32_t location, binding, format, offset, stride, divisor;
};
struct zshader_pipeline {
    uint64_t shader_key, features;
    uint32_t blend, depth, raster, topology, samples, depth_format;
    uint32_t target_count, formats[ZSHADER_MAX_TARGETS];
    uint32_t attribute_count;
    struct zshader_attribute attributes[ZSHADER_MAX_ATTRIBUTES];
    struct zshader_layout layout;
};
uint64_t zshader_variant_key(uint64_t shader_key, uint64_t features);
uint64_t zshader_pso_key(const struct zshader_pipeline *state);

struct zshader_pso_slot {
    uint64_t key;
    uint32_t size, index;
};
struct zshader_pso_cache {
    struct zshader_pso_slot *slots;
    unsigned char *storage;
    uint32_t capacity, stride, count;
    uint64_t hits, misses, evictions;
};
/* Supply capacity slots and at least capacity * stride bytes of separate storage.
 * Only mutate the table through this API. Wire buffers must be disjoint. */
bool zshader_pso_init(struct zshader_pso_cache *cache, struct zshader_pso_slot *slots,
                      uint32_t capacity, void *storage, size_t bytes, uint32_t stride);
bool zshader_pso_put(struct zshader_pso_cache *cache, uint64_t key,
                     const void *blob, size_t size);
/* Borrowed until replacement, eviction or reload. */
const void *zshader_pso_get(struct zshader_pso_cache *cache, uint64_t key, size_t *size);
/* NULL destination queries size. Zero indicates an error. */
size_t zshader_pso_serialize(const struct zshader_pso_cache *cache, void *dst, size_t cap);
/* Transactional reload into an initialized table. Successful reload resets telemetry. */
bool zshader_pso_deserialize(struct zshader_pso_cache *cache, const void *src, size_t size);

#endif
