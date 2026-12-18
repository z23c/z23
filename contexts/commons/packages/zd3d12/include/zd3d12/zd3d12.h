/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZD3D12_H
#define ZD3D12_H

#include <zcontract/zcontract.h>

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define ZD12_CALL __stdcall
#else
#define ZD12_CALL
#endif

typedef int32_t zd12_hresult;
typedef struct { uint32_t a; uint16_t b, c; uint8_t d[8]; } zd12_guid;
typedef struct { uint32_t low; int32_t high; } zd12_luid;
typedef struct zd12_factory zd12_factory;
typedef struct zd12_adapter_com zd12_adapter_com;
typedef struct zd12_device zd12_device;
typedef struct zd12_blob zd12_blob;
typedef struct zd12_heap_desc zd12_heap_desc;
typedef struct zd12_command_desc zd12_command_desc;
typedef void (ZD12_CALL *zd12_unused_method)(void);

enum {
    ZD12_FORMAT_RGBA16F = 10, ZD12_FORMAT_RGB10A2 = 24, ZD12_FORMAT_RGBA8 = 28,
    ZD12_COLOR_SRGB = 0, ZD12_COLOR_SCRGB = 1, ZD12_COLOR_HDR10 = 12,
    ZD12_FLIP_DISCARD = 4, ZD12_SWAP_TEARING = 2048, ZD12_PRESENT_TEARING = 512
};
#define ZD12_DEVICE_REMOVED ((zd12_hresult)-2005270523)

typedef struct {
    uint32_t width, height, format;
    int32_t stereo;
    struct { uint32_t count, quality; } sample;
    uint32_t usage, buffers, scaling, effect, alpha, flags;
} zd12_swap_desc;

typedef struct {
    uint16_t description[128];
    uint32_t vendor, device, subsystem, revision;
    size_t dedicated_video, dedicated_system, shared_system;
    zd12_luid luid;
    uint32_t flags;
} zd12_adapter_desc1;

typedef struct {
    zd12_unused_method query, add_ref;
    uint32_t (ZD12_CALL *release)(zd12_adapter_com *);
    zd12_unused_method inherited[7];
    zd12_hresult (ZD12_CALL *get_desc1)(zd12_adapter_com *, zd12_adapter_desc1 *);
} zd12_adapter_vtbl;
struct zd12_adapter_com { const zd12_adapter_vtbl *vtbl; };

typedef struct {
    zd12_unused_method query, add_ref;
    uint32_t (ZD12_CALL *release)(zd12_factory *);
    zd12_unused_method inherited[12];
    zd12_hresult (ZD12_CALL *create_swap_hwnd)(zd12_factory *, void *, void *, const zd12_swap_desc *,
                                               const void *, void *, void **);
    zd12_unused_method inherited2[10];
    zd12_hresult (ZD12_CALL *enum_luid)(zd12_factory *, zd12_luid, const zd12_guid *, void **);
    zd12_hresult (ZD12_CALL *enum_software)(zd12_factory *, const zd12_guid *, void **);
    zd12_hresult (ZD12_CALL *check_feature)(zd12_factory *, uint32_t, void *, uint32_t);
    zd12_hresult (ZD12_CALL *enum_adapter)(zd12_factory *, uint32_t, uint32_t,
                                          const zd12_guid *, void **);
} zd12_factory_vtbl;
struct zd12_factory { const zd12_factory_vtbl *vtbl; };

typedef struct {
    zd12_unused_method query, add_ref;
    uint32_t (ZD12_CALL *release)(zd12_device *);
    zd12_unused_method inherited[10];
    zd12_hresult (ZD12_CALL *check_feature)(zd12_device *, uint32_t, void *, uint32_t);
    zd12_hresult (ZD12_CALL *create_heap)(zd12_device *, const zd12_heap_desc *, const zd12_guid *,
                                         void **);
    zd12_unused_method descriptor_increment;
    zd12_hresult (ZD12_CALL *create_root)(zd12_device *, uint32_t, const void *, size_t,
                                         const zd12_guid *, void **);
    zd12_unused_method inherited2[24];
    zd12_hresult (ZD12_CALL *create_command_sig)(zd12_device *, const zd12_command_desc *, void *,
                                                 const zd12_guid *, void **);
} zd12_device_vtbl;
struct zd12_device { const zd12_device_vtbl *vtbl; };

typedef struct {
    zd12_unused_method query, add_ref;
    uint32_t (ZD12_CALL *release)(zd12_blob *);
    void *(ZD12_CALL *pointer)(zd12_blob *);
    size_t (ZD12_CALL *size)(zd12_blob *);
} zd12_blob_vtbl;
struct zd12_blob { const zd12_blob_vtbl *vtbl; };

enum {
    ZD12_RANGE_SRV, ZD12_RANGE_UAV, ZD12_RANGE_CBV, ZD12_RANGE_SAMPLER,
    ZD12_RANGE_VOLATILE = 1, ZD12_DATA_VOLATILE = 2,
    ZD12_DATA_STATIC_WHILE_SET = 4, ZD12_DATA_STATIC = 8,
    ZD12_RANGE_KEEP_BOUNDS = 0x10000,
    ZD12_ROOT_RESOURCE_DIRECT = 0x400, ZD12_ROOT_SAMPLER_DIRECT = 0x800
};
#define ZD12_RANGE_APPEND UINT32_MAX
typedef struct { uint32_t type, count, reg, space, flags, offset; } zd12_range;
typedef struct {
    uint32_t type;
    union {
        struct { uint32_t count; const zd12_range *ranges; } table;
        struct { uint32_t reg, space, count; } constants;
        struct { uint32_t reg, space, flags; } descriptor;
    };
    uint32_t visibility;
} zd12_root_param;

typedef struct {
    uint32_t count;
    const zd12_root_param *params;
    uint32_t sampler_count;
    const void *samplers;
    uint32_t flags;
} zd12_root_desc1;

typedef struct {
    uint32_t version;
    union { zd12_root_desc1 desc1; };
} zd12_versioned_root_desc;

typedef struct { uint32_t vertices, instances, first_vertex, first_instance; } zd12_draw;
typedef struct {
    uint32_t indices, instances, first_index;
    int32_t base_vertex;
    uint32_t first_instance;
} zd12_draw_indexed;
typedef struct { uint32_t x, y, z; } zd12_dispatch_mesh;

typedef struct {
    uint32_t type;
    union { struct { uint32_t parameter, offset, count; } constant; };
} zd12_argument_desc;

struct zd12_command_desc {
    uint32_t stride, count;
    const zd12_argument_desc *arguments;
    uint32_t node_mask;
};

typedef struct { uint32_t sync_before, sync_after, access_before, access_after; } zd12_global_abi;
typedef struct { zd12_global_abi scope; void *resource; uint64_t offset, size; } zd12_buffer_abi;
typedef struct {
    zd12_global_abi scope;
    uint32_t layout_before, layout_after;
    void *resource;
    struct { uint32_t index, mips, array, arrays, plane, planes; } subresources;
    uint32_t flags;
} zd12_texture_abi;
typedef struct {
    uint32_t type, count;
    union {
        const zd12_global_abi *globals;
        const zd12_texture_abi *textures;
        const zd12_buffer_abi *buffers;
    };
} zd12_barrier_group_abi;

enum { ZD12_HEAP_RESOURCE, ZD12_HEAP_SAMPLER };
struct zd12_heap_desc { uint32_t type, count, flags, node_mask; };

typedef zd12_hresult (ZD12_CALL *zd12_create_factory_fn)(uint32_t, const zd12_guid *, void **);
typedef zd12_hresult (ZD12_CALL *zd12_create_device_fn)(zd12_adapter_com *, uint32_t,
                                                      const zd12_guid *, void **);
typedef zd12_hresult (ZD12_CALL *zd12_serialize_root_fn)(const zd12_versioned_root_desc *,
                                                       zd12_blob **, zd12_blob **);

static_assert(sizeof(zd12_guid) == 16 && sizeof(zd12_swap_desc) == 48);
static_assert(sizeof(zd12_draw) == 16 && sizeof(zd12_draw_indexed) == 20);
static_assert(sizeof(zd12_dispatch_mesh) == 12 && sizeof(zd12_argument_desc) == 16);
static_assert(offsetof(zd12_factory_vtbl, enum_adapter) == 29 * sizeof(zd12_unused_method));
static_assert(offsetof(zd12_factory_vtbl, create_swap_hwnd) == 15 * sizeof(zd12_unused_method));
static_assert(offsetof(zd12_adapter_vtbl, get_desc1) == 10 * sizeof(zd12_unused_method));
static_assert(offsetof(zd12_device_vtbl, check_feature) == 13 * sizeof(zd12_unused_method));
static_assert(offsetof(zd12_device_vtbl, create_command_sig) == 41 * sizeof(zd12_unused_method));
#if UINTPTR_MAX == UINT64_MAX
static_assert(sizeof(zd12_adapter_desc1) == 312 && sizeof(zd12_root_param) == 32);
static_assert(sizeof(zd12_versioned_root_desc) == 48 && sizeof(zd12_command_desc) == 24);
static_assert(sizeof(zd12_texture_abi) == 64 && sizeof(zd12_buffer_abi) == 40);
#endif

typedef enum zcontract_err zd12_result;
enum { ZD12_SOFTWARE, ZD12_INTEGRATED, ZD12_DISCRETE };
enum { ZD12_BINDLESS = 1, ZD12_MESH = 2, ZD12_RAY = 4, ZD12_ENHANCED = 8 };
typedef struct {
    uint64_t vram;
    uint32_t id, kind, shader_model, binding_tier, mesh_tier, ray_tier;
    bool root11, enhanced, tearing;
    zd12_luid luid;
} zd12_adapter;
typedef struct { zd12_adapter adapter; uint32_t features; } zd12_selection;
zd12_result zd12_select_adapter(const zd12_adapter *, size_t, zd12_selection *);

typedef struct {
    uint32_t width, height, buffers;
    bool vsync, request_tearing, output_hdr, prefer_scrgb;
} zd12_swap_request;
typedef struct { zd12_swap_desc desc; uint32_t color, interval, present_flags; } zd12_swap_plan;
zd12_result zd12_plan_swapchain(const zd12_selection *, const zd12_swap_request *, zd12_swap_plan *);

enum { ZD12_TABLE, ZD12_CONSTANTS, ZD12_CBV, ZD12_SRV, ZD12_UAV };
typedef struct { uint32_t count, dwords, flags; uint64_t hash; } zd12_root;
zd12_result zd12_root_sig_build(const zd12_selection *, const zd12_root_param *, uint32_t,
                                uint32_t flags, zd12_root *);

enum { ZD12_STATIC = UINT32_MAX, ZD12_MAX_FRAMES = 3 };
typedef struct { uint32_t generation; bool live; } zd12_slot;
typedef struct {
    zd12_slot *slots;
    uint32_t capacity, static_count, frame_count, frame_size, live, type;
    uint64_t fences[ZD12_MAX_FRAMES];
    uint32_t cursor[ZD12_MAX_FRAMES];
} zd12_heap;
zd12_result zd12_desc_heap_init(zd12_heap *, zd12_slot *, uint32_t capacity, uint32_t type,
                                uint32_t tier, uint32_t static_count, uint32_t frames);
zd12_result zd12_desc_heap_alloc(zd12_heap *, uint32_t frame, zcontract_handle *);
zd12_result zd12_desc_heap_free(zd12_heap *, zcontract_handle);
zd12_result zd12_desc_frame_seal(zd12_heap *, uint32_t frame, uint64_t fence);
zd12_result zd12_desc_frame_begin(zd12_heap *, uint32_t frame, uint64_t completed);

enum { ZD12_READY, ZD12_RESIZE_PENDING, ZD12_REMOVED };
typedef struct {
    zd12_swap_plan plan;
    uint64_t fences[ZD12_MAX_FRAMES];
    uint32_t generation, state;
} zd12_swapchain;
zd12_result zd12_swap_resize(zd12_swapchain *);
zd12_result zd12_swap_present_result(zd12_swapchain *, zd12_hresult);
zd12_result zd12_swap_rebuild(zd12_swapchain *, const zd12_swap_plan *, uint64_t completed,
                              zd12_heap *resources, zd12_heap *samplers);

enum { ZD12_DRAW = 0, ZD12_DRAW_INDEXED = 1, ZD12_INDIRECT_CONSTANT = 5, ZD12_DISPATCH_MESH = 10 };
typedef struct {
    uint32_t kind, stride, constants, argument_count;
    zd12_argument_desc arguments[2];
} zd12_cmd_sig;
zd12_result zd12_cmd_sig_build(const zd12_selection *, uint32_t kind,
                              const zd12_root_param *, uint32_t param_count,
                              uint32_t parameter, uint32_t offset, uint32_t constants,
                              zd12_cmd_sig *);
zd12_result zd12_indirect_encode(const zd12_cmd_sig *, uint32_t record_kind,
                                const void *records, size_t record_stride,
                                const uint32_t *constants, size_t constant_words, size_t count,
                                unsigned char *out, size_t out_size);
zd12_result zd12_indirect_validate(const zd12_cmd_sig *, uint32_t record_kind,
                                  size_t stride, size_t count, size_t stream_size);

enum { ZD12_GLOBAL, ZD12_TEXTURE, ZD12_BUFFER };
enum {
    ZD12_SYNC_NONE = 0, ZD12_SYNC_ALL = 1, ZD12_SYNC_DRAW = 2,
    ZD12_SYNC_INDEX = 4, ZD12_SYNC_VERTEX = 8, ZD12_SYNC_PIXEL = 16,
    ZD12_SYNC_DEPTH = 32, ZD12_SYNC_TARGET = 64, ZD12_SYNC_COMPUTE = 128,
    ZD12_SYNC_RAY = 256, ZD12_SYNC_COPY = 512, ZD12_SYNC_INDIRECT = 2048,
    ZD12_SYNC_ALL_SHADING = 4096, ZD12_SYNC_NON_PIXEL = 8192
};
enum {
    ZD12_ACCESS_COMMON = 0, ZD12_ACCESS_CONSTANT = 2, ZD12_ACCESS_INDEX = 4,
    ZD12_ACCESS_TARGET = 8, ZD12_ACCESS_UAV = 16, ZD12_ACCESS_DEPTH_WRITE = 32,
    ZD12_ACCESS_DEPTH_READ = 64, ZD12_ACCESS_SHADER = 128, ZD12_ACCESS_INDIRECT = 512,
    ZD12_ACCESS_COPY_DST = 1024, ZD12_ACCESS_COPY_SRC = 2048
};
#define ZD12_NO_ACCESS UINT32_C(0x80000000)
#define ZD12_LAYOUT_UNDEFINED UINT32_MAX
enum {
    ZD12_LAYOUT_COMMON = 0, ZD12_LAYOUT_PRESENT = 0, ZD12_LAYOUT_READ = 1,
    ZD12_LAYOUT_TARGET = 2, ZD12_LAYOUT_UAV = 3, ZD12_LAYOUT_DEPTH_WRITE = 4,
    ZD12_LAYOUT_DEPTH_READ = 5, ZD12_LAYOUT_SHADER = 6, ZD12_LAYOUT_COPY_SRC = 7,
    ZD12_LAYOUT_COPY_DST = 8
};
enum { ZD12_RAW = 1, ZD12_WAW = 2, ZD12_WAR = 4 };
typedef struct { uint32_t sync, access, layout; bool initialized; } zd12_scope;
typedef struct { uint32_t kind, first_slot, slots; } zd12_resource;
typedef struct { uint32_t pass, resource, first, count; zd12_scope scope; } zd12_use;
typedef struct {
    uint32_t pass, resource, kind, first, count, hazard, discard;
    zd12_scope before, after;
} zd12_barrier;
typedef struct { size_t raw, batches; } zd12_barrier_stats;
/* Resources own disjoint contiguous state slots. The first write initializes a whole slot.
 * NO_ACCESS ends use of a subresource in the plan. All arrays must be disjoint. */
zd12_result zd12_barrier_plan(const zd12_resource *, size_t resource_count,
                              zd12_scope *states, zd12_scope *scratch, size_t slots,
                              const zd12_use *, size_t uses, zd12_barrier *, size_t capacity,
                              zd12_barrier_stats *);
typedef struct {
    union { zd12_global_abi global; zd12_buffer_abi buffer; zd12_texture_abi texture; };
} zd12_native_barrier;
/* Iterate a planned barrier using cursor = 0 until cursor reaches barrier.count.
 * For textures, supply the native mip, array slice, and plane counts. */
zd12_result zd12_barrier_lower(const zd12_barrier *, void *resource, uint32_t mips,
                              uint32_t arrays, uint32_t planes, uint32_t *cursor,
                              zd12_native_barrier *);

enum { ZD12_VS, ZD12_PS, ZD12_AS, ZD12_MS, ZD12_CS, ZD12_SHADER_COUNT };
typedef struct { const unsigned char *data; size_t size; } zd12_bytes;
enum { ZD12_BLEND_WORDS = 66, ZD12_RASTER_WORDS = 12, ZD12_DEPTH_WORDS = 16 };
typedef struct {
    uint32_t blend[ZD12_BLEND_WORDS], raster[ZD12_RASTER_WORDS], depth[ZD12_DEPTH_WORDS];
    uint32_t rtv[8], rtv_count, dsv, samples, quality, topology, sample_mask;
} zd12_pso_state;
typedef struct {
    uint64_t shader[ZD12_SHADER_COUNT], shader_size[ZD12_SHADER_COUNT], root;
    zd12_pso_state state;
} zd12_pso_key;
typedef struct { zd12_pso_key key; uint64_t token, stamp, hash; } zd12_pso_entry;
typedef struct { uint64_t hits, misses, evictions; size_t used; } zd12_pso_stats;
typedef struct {
    zd12_pso_entry *entries;
    size_t capacity;
    uint64_t clock;
    zd12_pso_stats stats;
} zd12_pso_cache;
zd12_result zd12_pso_key_build(const zd12_bytes shaders[ZD12_SHADER_COUNT],
                               const zd12_pso_state *, uint64_t root_hash, zd12_pso_key *);
uint64_t zd12_pso_key_hash(const zd12_pso_key *);
zd12_result zd12_pso_cache_init(zd12_pso_cache *, zd12_pso_entry *, size_t capacity);
zd12_result zd12_pso_cache_insert(zd12_pso_cache *, const zd12_pso_key *, uint64_t token);
zd12_result zd12_pso_cache_lookup(zd12_pso_cache *, const zd12_pso_key *, uint64_t *token);
/* Stable, versioned key + opaque pipeline-library token record. */
#define ZD12_PSO_RECORD_SIZE 536u
zd12_result zd12_pso_encode(const zd12_pso_key *, uint64_t token, unsigned char *, size_t);
zd12_result zd12_pso_decode(const unsigned char *, size_t, zd12_pso_key *, uint64_t *token);

typedef struct {
    void *d3d12, *dxgi;
    zd12_create_factory_fn create_factory;
    zd12_create_device_fn create_device;
    zd12_serialize_root_fn serialize_root;
} zd12_runtime;
zd12_result zd12_runtime_probe(zd12_runtime *);
void zd12_runtime_close(zd12_runtime *);
zd12_result zd12_runtime_select(const zd12_runtime *, zd12_selection *);
zd12_result zd12_runtime_device(const zd12_runtime *, const zd12_selection *, zd12_device **);

uint64_t zd12_session_digest(const zd12_swap_plan *, const zd12_root *, zd12_bytes indirect,
                             const zd12_barrier *, size_t batches, const zd12_pso_stats *);

#endif
