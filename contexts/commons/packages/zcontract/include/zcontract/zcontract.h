/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCONTRACT_H
#define ZCONTRACT_H

#include <stddef.h>
#include <stdint.h>

enum zcontract_err {
    ZCONTRACT_OK = 0,
    ZCONTRACT_INVALID_ARG = 1,
    ZCONTRACT_OUT_OF_RANGE = 2,
    ZCONTRACT_CAPACITY = 3,
    ZCONTRACT_DENIED = 4,
    ZCONTRACT_NOT_FOUND = 5,
    ZCONTRACT_STALE_HANDLE = 6,
    ZCONTRACT_CORRUPT = 7,
    ZCONTRACT_OVERFLOW = 8,
    ZCONTRACT_UNSUPPORTED = 9,
    ZCONTRACT_DEVICE_LOST = 10
};

#define ZCONTRACT_ABI_MAJOR 1
#define ZCONTRACT_ABI_MINOR 1
#define ZCONTRACT_GENERATION_MAX 0xffffffu

/* The linked provider serves this major and every lesser caller minor. */
bool zcontract_abi_compatible(uint32_t major, uint32_t minor);

const char *zcontract_err_str(enum zcontract_err error);

typedef uint64_t zcontract_handle;
struct zcontract_parts {
    uint32_t index;
    uint32_t generation;
    uint8_t type_tag;
};

/* Bit order is index, then generation, then type. A zero tag or generation packs as 0. */
zcontract_handle zcontract_handle_pack(uint32_t index, uint32_t generation, uint8_t type_tag);
struct zcontract_parts zcontract_handle_unpack(zcontract_handle handle);
bool zcontract_handle_is_valid(zcontract_handle handle);
bool zcontract_handle_must_retire(zcontract_handle handle);
/* Advance the owner's live handle on release. Exhaustion clears it permanently. */
enum zcontract_err zcontract_handle_advance(zcontract_handle *handle);

struct zcontract_span {
    unsigned char *data;
    size_t size;
};

struct zcontract_arena_view {
    struct zcontract_span storage;
    size_t used;
};

/* The context and backing bytes remain caller-owned. Reset invalidates
 * all allocations after a mark taken from this same arena. */
struct zcontract_allocator {
    void *context;
    enum zcontract_err (*alloc)(void *context, size_t size, size_t alignment,
                                struct zcontract_span *out);
    size_t (*mark)(const void *context);
    enum zcontract_err (*reset)(void *context, size_t mark);
};

struct zcontract_allocator zcontract_arena_allocator(struct zcontract_arena_view *arena);
enum zcontract_err zcontract_arena_alloc(void *context, size_t size, size_t alignment,
                                        struct zcontract_span *out);
size_t zcontract_arena_mark(const void *context);
enum zcontract_err zcontract_arena_reset(void *context, size_t mark);

enum zcontract_lifecycle {
    ZCONTRACT_UNINITIALIZED,
    ZCONTRACT_LOADING,
    ZCONTRACT_READY,
    ZCONTRACT_DEGRADED,
    ZCONTRACT_RELEASING,
    ZCONTRACT_DESTROYED
};

enum zcontract_err zcontract_lifecycle_transition(enum zcontract_lifecycle *state,
                                                  enum zcontract_lifecycle next);

struct zcontract_digest {
    uint64_t value;
};

void zcontract_digest_init(struct zcontract_digest *digest);
enum zcontract_err zcontract_digest_update(struct zcontract_digest *digest,
                                          const void *bytes, size_t size);
uint64_t zcontract_digest_finish(const struct zcontract_digest *digest);

/* The byte count covers the terminating NUL. A short destination stays unchanged. */
size_t zcontract_description_size(void);
enum zcontract_err zcontract_describe_json(char *out, size_t capacity);

/* Right handed, +Y up, -Z forward, metres and radians. */
struct zcontract_vec3d { double x, y, z; };
struct zcontract_vec3f { float x, y, z; };
struct zcontract_quatd { double w, x, y, z; };

struct zcontract_vec3d zcontract_enu_to_yup_vec3(struct zcontract_vec3d v);
struct zcontract_vec3d zcontract_yup_to_enu_vec3(struct zcontract_vec3d v);
struct zcontract_quatd zcontract_enu_to_yup_quat(struct zcontract_quatd q);
struct zcontract_quatd zcontract_yup_to_enu_quat(struct zcontract_quatd q);
struct zcontract_vec3d zcontract_zup_to_yup_vec3(struct zcontract_vec3d v);
struct zcontract_vec3d zcontract_yup_to_zup_vec3(struct zcontract_vec3d v);

enum zcontract_err zcontract_world_to_cam_rel(struct zcontract_vec3d world,
                                              struct zcontract_vec3d origin,
                                              struct zcontract_vec3f *out);
enum zcontract_err zcontract_cam_rel_to_world(struct zcontract_vec3f relative,
                                              struct zcontract_vec3d origin,
                                              struct zcontract_vec3d *out);
bool zcontract_si_finite_mass(double kg);
bool zcontract_si_finite_dt(double seconds);
bool zcontract_si_quat_unit(struct zcontract_quatd q);

typedef uint64_t zcontract_tick_t;
struct zcontract_clock {
    uint64_t step_ns;
    uint32_t max_substeps;
    uint64_t accum_ns;
    zcontract_tick_t tick;
    double alpha;
};

enum zcontract_err zcontract_clock_init(struct zcontract_clock *clock, uint64_t step_ns,
                                        uint32_t max_substeps);
/* Drop excess whole steps, preserving fractional time. Errors leave both outputs intact. */
enum zcontract_err zcontract_clock_advance(struct zcontract_clock *clock, uint64_t frame_dt_ns,
                                           uint32_t *out_steps);

#define ZCONTRACT_ASSET_HEX_SIZE 65
struct zcontract_asset_id { uint8_t sha3_256[32]; };

enum zcontract_err zcontract_asset_id_from_hex(const char *hex, struct zcontract_asset_id *out);
enum zcontract_err zcontract_asset_id_to_hex(const struct zcontract_asset_id *id,
                                             char *out, size_t capacity);
bool zcontract_asset_id_equal(const struct zcontract_asset_id *a, const struct zcontract_asset_id *b);
bool zcontract_asset_id_is_zero(const struct zcontract_asset_id *id);

#define ZCONTRACT_SCHEMA_BYTES 16
struct zcontract_schema_header {
    uint32_t schema_id;
    uint16_t major;
    uint16_t minor;
    uint32_t payload_bytes;
    uint32_t alignment;
};

bool zcontract_schema_valid(const struct zcontract_schema_header *header);
/* Header only, little endian, no native padding. */
enum zcontract_err zcontract_schema_encode(const struct zcontract_schema_header *header,
                                           uint8_t *out, size_t capacity);
enum zcontract_err zcontract_schema_decode(const uint8_t *bytes, size_t size,
                                           struct zcontract_schema_header *out);

struct zcontract_plugin_migration {
    struct zcontract_schema_header source, target;
    enum zcontract_err (*migrate)(void *context, unsigned char *staged,
                                  size_t source_bytes, size_t target_bytes);
    void *context;
};

/* Separate metadata, live storage and scratch. Callback writes only staged bytes.
 * Scratch must hold the larger payload and satisfy both alignments. */
enum zcontract_err zcontract_plugin_migrate_tx(const struct zcontract_plugin_migration *plan,
                                               struct zcontract_schema_header *current,
                                               void *state, size_t capacity,
                                               void *scratch, size_t scratch_size);

#define ZCONTRACT_BUDGET_WINDOW 128
struct zcontract_budget_limits {
    uint64_t frame_budget_us, cpu_budget_us, gpu_budget_us;
    uint64_t ram_budget_bytes, vram_budget_bytes;
    uint32_t max_draw_calls, max_entities;
};

struct zcontract_frame_sample {
    uint64_t frame_us, cpu_us, gpu_us;
    uint64_t ram_bytes, vram_bytes;
    uint32_t draw_calls, active_entities;
};

enum zcontract_budget_flag {
    ZCONTRACT_OVER_FRAME = 1,
    ZCONTRACT_OVER_CPU = 2,
    ZCONTRACT_OVER_GPU = 4,
    ZCONTRACT_OVER_RAM = 8,
    ZCONTRACT_OVER_VRAM = 16,
    ZCONTRACT_OVER_DRAW_CALLS = 32,
    ZCONTRACT_OVER_ENTITIES = 64
};

struct zcontract_budget_tracker {
    struct zcontract_budget_limits limits;
    struct zcontract_frame_sample samples[ZCONTRACT_BUDGET_WINDOW];
    uint32_t count, next;
};

struct zcontract_budget_summary {
    uint64_t p50_us, p95_us, p99_us;
    uint32_t count, violations;
};

enum zcontract_err zcontract_budget_init(struct zcontract_budget_tracker *tracker,
                                         struct zcontract_budget_limits limits);
enum zcontract_err zcontract_budget_record(struct zcontract_budget_tracker *tracker,
                                           struct zcontract_frame_sample sample);
/* Nearest ranks and union of violations over the current window. */
enum zcontract_err zcontract_budget_summarize(const struct zcontract_budget_tracker *tracker,
                                              struct zcontract_budget_summary *out);

#endif
