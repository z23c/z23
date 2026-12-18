/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKEXEC_H
#define ZVKEXEC_H

#include <stdbool.h>
#include <stdint.h>

enum {
    ZVE_MAX_PASSES = 16,
    ZVE_MAX_RESOURCES = 24,
    ZVE_MAX_ACCESSES = 64,
    ZVE_MAX_DEPENDENCIES = 64,
    ZVE_MAX_BARRIERS = 96,
    ZVE_MAX_PSOS = 16,
    ZVE_MAX_TIMESTAMPS = 32,
    ZVE_COLOR_TARGETS = 4,
    ZVE_MEMORY_ALIGNMENT = 256,
    ZVE_RESOURCE_NONE = 255,
    ZVE_TIMESTAMP_NONE = 255
};

typedef enum {
    ZVE_PASS_SHADOW,
    ZVE_PASS_GBUFFER,
    ZVE_PASS_LIGHTING,
    ZVE_PASS_VOLUMETRIC,
    ZVE_PASS_POST,
    ZVE_PASS_PRESENT
} zve_pass_kind;

typedef enum {
    ZVE_USAGE_COLOR_ATTACHMENT,
    ZVE_USAGE_DEPTH_ATTACHMENT,
    ZVE_USAGE_SHADER_READ,
    ZVE_USAGE_STORAGE_WRITE,
    ZVE_USAGE_TRANSFER_DST,
    ZVE_USAGE_PRESENT_SRC
} zve_usage;

typedef enum {
    ZVE_LAYOUT_UNDEFINED,
    ZVE_LAYOUT_COLOR_ATTACHMENT,
    ZVE_LAYOUT_DEPTH_ATTACHMENT,
    ZVE_LAYOUT_SHADER_READ,
    ZVE_LAYOUT_STORAGE,
    ZVE_LAYOUT_TRANSFER_DST,
    ZVE_LAYOUT_PRESENT
} zve_layout;

typedef enum {
    ZVE_FORMAT_UNDEFINED,
    ZVE_FORMAT_RGBA8_UNORM,
    ZVE_FORMAT_BGRA8_UNORM,
    ZVE_FORMAT_RGBA16_FLOAT,
    ZVE_FORMAT_D32_FLOAT
} zve_format;

typedef enum {
    ZVE_HAZARD_RAW = 1,
    ZVE_HAZARD_WAR = 2,
    ZVE_HAZARD_WAW = 4
} zve_hazard;

typedef enum {
    ZVE_ACCESS_SHADER_READ = 1 << 0,
    ZVE_ACCESS_COLOR_READ = 1 << 1,
    ZVE_ACCESS_COLOR_WRITE = 1 << 2,
    ZVE_ACCESS_DEPTH_READ = 1 << 3,
    ZVE_ACCESS_DEPTH_WRITE = 1 << 4,
    ZVE_ACCESS_STORAGE_WRITE = 1 << 5,
    ZVE_ACCESS_TRANSFER_WRITE = 1 << 6,
    ZVE_ACCESS_PRESENT_READ = 1 << 7
} zve_access_mask;

typedef enum {
    ZVE_LOAD_CLEAR,
    ZVE_LOAD_LOAD
} zve_load_op;

typedef struct {
    uint32_t access_begin, access_count;
    uint32_t dependency_begin, dependency_count;
    zve_pass_kind kind;
    zve_load_op color_load_op, depth_load_op;
    bool output;
} zve_pass_desc;

typedef struct {
    uint32_t resource;
    zve_usage usage;
} zve_access_desc;

typedef struct {
    uint32_t size;
    zve_format format;
    zve_layout initial_layout;
    bool transient;
} zve_resource_desc;

typedef struct {
    uint32_t pass_count, resource_count, access_count, dependency_count;
    const zve_pass_desc *passes;
    const zve_resource_desc *resources;
    const zve_access_desc *accesses;
    const uint32_t *dependencies;
} zve_graph_desc;

typedef struct {
    uint32_t source_pass, access_begin, access_count;
    zve_pass_kind kind;
    zve_load_op color_load_op, depth_load_op;
} zve_compiled_pass;

typedef struct {
    uint32_t resource;
    zve_usage usage;
} zve_access_record;

typedef struct {
    uint32_t size, memory_offset, first_pass, last_pass;
    zve_format format;
    zve_layout initial_layout;
    bool transient;
} zve_graph_resource;

typedef struct {
    uint32_t pass, source_pass, resource, hazards;
    uint32_t source_access, destination_access;
    uint64_t source_stages, destination_stages;
    zve_layout old_layout, new_layout;
} zve_barrier;

typedef struct {
    uint32_t pass_count, resource_count, access_count, barrier_count;
    uint32_t memory_size;
    zve_compiled_pass passes[ZVE_MAX_PASSES];
    zve_graph_resource resources[ZVE_MAX_RESOURCES];
    zve_access_record accesses[ZVE_MAX_ACCESSES];
    zve_barrier barriers[ZVE_MAX_BARRIERS];
} zve_graph;

/* Roots are output passes and passes using PRESENT_SRC. Only roots and their
 * transitive explicit and producer-to-consumer dependencies survive. Lifetimes
 * use compiled pass indices and include both endpoints. Unused resources have
 * both endpoints at UINT32_MAX. A false result clears the entire graph. */
bool zve_graph_compile(zve_graph *out, const zve_graph_desc *desc);
uint32_t zve_usage_access(zve_usage usage);
zve_layout zve_usage_layout(zve_usage usage);

typedef enum {
    ZVE_VERTEX_POSITION_COLOR
} zve_vertex_layout;

typedef enum {
    ZVE_BLEND_OPAQUE,
    ZVE_BLEND_ALPHA,
    ZVE_BLEND_ADDITIVE
} zve_blend_mode;

typedef enum {
    ZVE_DEPTH_DISABLED,
    ZVE_DEPTH_GREATER,
    ZVE_DEPTH_GREATER_EQUAL,
    ZVE_DEPTH_ALWAYS
} zve_depth_op;

typedef enum {
    ZVE_CULL_NONE,
    ZVE_CULL_BACK,
    ZVE_CULL_FRONT
} zve_cull_mode;

typedef struct {
    zve_vertex_layout vertex_layout;
    zve_blend_mode blend_mode;
    zve_depth_op depth_op_reversed_z;
    zve_cull_mode cull_mode;
    zve_format color_formats[ZVE_COLOR_TARGETS];
    zve_format depth_format;
    uint8_t msaa_samples;
} zve_pso_desc;

typedef struct {
    uint8_t sha3[32];
    uint64_t fnv;
} zve_pso_key;

typedef struct {
    uint32_t slot, generation;
} zve_pso_handle;

typedef struct {
    zve_pso_key key;
    zve_pso_desc desc;
    uint64_t last_used;
    uint32_t generation;
    bool occupied;
} zve_pso_entry;

typedef struct {
    zve_pso_entry entries[ZVE_MAX_PSOS];
    uint64_t hits, misses, evictions, clock;
} zve_pso_cache;

void zve_pso_cache_init(zve_pso_cache *cache);
bool zve_pso_acquire(zve_pso_cache *cache, const zve_pso_desc *desc,
                     zve_pso_handle *handle);
const zve_pso_desc *zve_pso_get(const zve_pso_cache *cache,
                                zve_pso_handle handle);
bool zve_pso_compatible(const zve_pso_desc *desc, zve_format color,
                        zve_format depth);

typedef struct {
    float position[4];
    float color[4];
} zve_vertex;

typedef struct {
    const zve_vertex *vertices;
    const uint32_t *indices;
    uint32_t vertex_count, index_length;
    uint32_t index_count, instance_count, first_index;
    int32_t vertex_offset;
} zve_draw_indexed;

typedef struct {
    uint32_t index_count, instance_count, first_index;
    int32_t vertex_offset;
} zve_indirect_draw;

typedef struct {
    const zve_vertex *vertices;
    const uint32_t *indices;
    const zve_indirect_draw *draws;
    uint32_t vertex_count, index_length, draw_count;
} zve_draw_indirect;

typedef struct {
    uint32_t x, y, z;
} zve_dispatch;

typedef enum {
    ZVE_COMMAND_BEGIN_PASS,
    ZVE_COMMAND_BIND_PSO,
    ZVE_COMMAND_DRAW_INDEXED,
    ZVE_COMMAND_DRAW_INDIRECT,
    ZVE_COMMAND_DISPATCH,
    ZVE_COMMAND_BARRIER,
    ZVE_COMMAND_END_PASS,
    ZVE_COMMAND_TIMESTAMP
} zve_command_kind;

typedef struct {
    zve_command_kind kind;
    union {
        uint32_t begin_pass;
        zve_pso_handle bind_pso;
        zve_draw_indexed draw_indexed;
        zve_draw_indirect draw_indirect;
        zve_dispatch dispatch;
        uint32_t barrier;
        uint32_t end_pass;
        uint32_t timestamp;
    } data;
} zve_command;

typedef struct {
    zve_command *storage;
    uint32_t capacity, read_index, write_index, count, rejected;
} zve_stream;

void zve_stream_init(zve_stream *stream, zve_command *storage,
                     uint32_t capacity);
bool zve_stream_push(zve_stream *stream, const zve_command *command);
bool zve_record_begin(zve_stream *stream, const zve_graph *graph,
                      uint32_t pass);
bool zve_record_graph(zve_stream *stream, const zve_graph *graph);

typedef struct {
    uint64_t ticks[ZVE_MAX_TIMESTAMPS];
    uint32_t count;
} zve_profiler;

typedef struct {
    uint32_t commands, draws, indirect_draws, dispatches, barriers, timestamps;
} zve_exec_stats;

typedef struct {
    void *context;
    bool (*reset)(void *context, const zve_graph *graph);
    bool (*begin_pass)(void *context, const zve_graph *graph, uint32_t pass);
    bool (*bind_pso)(void *context, const zve_pso_desc *desc);
    bool (*draw_indexed)(void *context, const zve_draw_indexed *draw);
    bool (*dispatch)(void *context, const zve_dispatch *dispatch);
    bool (*barrier)(void *context, const zve_barrier *barrier);
    bool (*end_pass)(void *context, uint32_t pass);
    bool (*timestamp)(void *context, uint32_t query, uint64_t *ticks);
} zve_device;

bool zve_execute(zve_device *device, const zve_graph *graph,
                 const zve_pso_cache *cache, zve_stream *stream,
                 zve_profiler *profiler, zve_exec_stats *stats);

typedef struct {
    uint32_t width, height, color_stride, depth_stride;
    zve_format color_format, depth_format;
    uint8_t *color;
    float *depth;
} zve_target;

typedef struct {
    zve_layout layout;
    uint32_t readers;
    int32_t writer;
    bool synchronized;
} zve_cpu_resource;

typedef struct {
    uint32_t layout_mismatches, unsynchronized_reads, unsynchronized_writes;
    uint32_t pixels;
} zve_cpu_report;

typedef struct {
    zve_device device;
    zve_target *target;
    const zve_graph *graph;
    const zve_pso_desc *bound;
    zve_cpu_resource resources[ZVE_MAX_RESOURCES];
    zve_cpu_report report;
    uint64_t clock;
    uint32_t color_resource, depth_resource, current_pass;
    bool active;
} zve_cpu_device;

bool zve_cpu_init(zve_cpu_device *cpu, zve_target *target,
                  uint32_t color_resource, uint32_t depth_resource);

typedef bool zve_runtime_entry(zve_device *device);
typedef void *zve_runtime_open(void *context, const char *path);
typedef zve_runtime_entry *zve_runtime_resolve(void *context, void *handle,
                                               const char *name);
typedef void zve_runtime_unload(void *context, void *handle);

typedef struct {
    void *context;
    zve_runtime_open *open;
    zve_runtime_resolve *resolve;
    zve_runtime_unload *unload;
} zve_runtime_loader;

typedef struct {
    zve_runtime_loader loader;
    void *handle;
    zve_device device;
    bool available;
} zve_runtime;

/* An explicit path, or ZVKEXEC_GFX_LIBRARY when path is null, names a driver
 * exporting zve_runtime_entry. The caller supplies host loader hooks. Absence
 * is a normal false result. Keep the driver loaded while its device is used. */
bool zve_runtime_probe(zve_runtime *runtime, const char *path,
                       const zve_runtime_loader *loader);
void zve_runtime_close(zve_runtime *runtime);

/* FNV-1a-64 over canonical dimensions, formats, color rows, and depth bits. */
uint64_t zve_digest(const zve_target *target);

#endif
