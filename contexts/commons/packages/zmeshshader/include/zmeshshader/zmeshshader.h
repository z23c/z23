/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMESHSHADER_H
#define ZMESHSHADER_H

#include <float.h>
#include <stddef.h>
#include <stdint.h>

enum { ZMS_MAX_VERTICES = 64, ZMS_MAX_TRIANGLES = 126, ZMS_WAVE_SIZE = 32 };
enum { ZMS_MAX_HIZ_LEVELS = 33 };

typedef struct { float x, y, z; } zms_vec3;

typedef struct {
    alignas(16) float sphere[4];
    float apex[3];
    uint32_t cone; /* XYZ signed bytes in bits 0..23; cutoff in bits 24..31. */
    uint32_t vertex_offset, triangle_offset, vertex_count, triangle_count;
    float lod_error, parent_error;
    uint32_t group_id, reserved;
} zms_meshlet_desc;

typedef struct {
    uint32_t group_count_x, group_count_y, group_count_z;
} zms_draw_mesh_tasks_indirect_cmd;

typedef struct {
    alignas(16) uint8_t delta[ZMS_WAVE_SIZE];
    uint32_t base_meshlet, instance_id, lod_level, surviving_count;
    uint32_t reserved[24];
} zms_task_payload;

_Static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
               FLT_MAX_EXP == 128, "binary32 required");
_Static_assert(DBL_MANT_DIG >= 53 && DBL_MAX_EXP >= 1024 && DBL_MIN_EXP <= -1021,
               "bounds arithmetic requires at least binary64 precision and range");
_Static_assert(sizeof(zms_meshlet_desc) == 64 && alignof(zms_meshlet_desc) == 16,
               "std430 meshlet ABI");
_Static_assert(offsetof(zms_meshlet_desc, apex) == 16 &&
               offsetof(zms_meshlet_desc, cone) == 28 &&
               offsetof(zms_meshlet_desc, vertex_offset) == 32 &&
               offsetof(zms_meshlet_desc, lod_error) == 48 &&
               offsetof(zms_meshlet_desc, group_id) == 56, "meshlet offsets");
_Static_assert(sizeof(zms_draw_mesh_tasks_indirect_cmd) == 12 &&
               alignof(zms_draw_mesh_tasks_indirect_cmd) == 4 &&
               offsetof(zms_draw_mesh_tasks_indirect_cmd, group_count_z) == 8, "indirect ABI");
_Static_assert(sizeof(zms_task_payload) == 144 && alignof(zms_task_payload) == 16 &&
               offsetof(zms_task_payload, base_meshlet) == 32 &&
               offsetof(zms_task_payload, surviving_count) == 44, "std430 payload ABI");

typedef enum { ZMS_OK, ZMS_INVALID, ZMS_CAPACITY, ZMS_MISMATCH } zms_status;

typedef struct {
    const zms_vec3 *positions;
    const uint32_t *indices;
    uint32_t position_count, triangle_count;
} zms_indexed_mesh;

typedef struct {
    zms_meshlet_desc *meshlets;
    uint32_t *vertices;
    uint8_t *triangles;
    uint32_t *triangle_ids; /* Optional source ordinals, one per local triangle. */
    uint32_t meshlet_capacity, vertex_capacity, triangle_capacity;
    uint32_t meshlet_count, vertex_count, triangle_count;
} zms_meshlet_buffer;

/* Distinct caller buffers. triangle_offset/capacity/count use triangle units;
 * the triangle byte stream has 3 bytes per triangle. Failure clears lengths. */
zms_status zms_build_meshlets(const zms_indexed_mesh *mesh, zms_meshlet_buffer *out);

typedef struct {
    const float *depth;
    uint32_t width, height;
} zms_hiz_level;

typedef struct {
    /* Row-major world-to-clip. Clip volume is -w<=x,y<=w and 0<=z<=w. */
    float clip_from_world[4][4];
    zms_vec3 camera;
    float proj_scale, max_pixel_error; /* proj_scale == 0 disables LOD. */
    bool backface_cull; /* Perspective, CCW in world space, camera at eye. */
    const zms_hiz_level *hiz;
    uint32_t hiz_levels; /* Standard depth, full-coverage maxima, level 0 first. */
} zms_view;

typedef struct {
    zms_vec3 translation, lod_center;
    float scale; /* Positive uniform object-to-world scale. */
    uint32_t first_meshlet, meshlet_count, lod_level;
} zms_instance;

typedef struct {
    const zms_meshlet_desc *meshlets;
    uint32_t meshlet_count;
    const zms_instance *instances;
    uint32_t instance_count;
} zms_scene;

typedef struct {
    uint64_t frustum_culled, cone_culled, hiz_culled, lod_culled;
    uint64_t emitted_meshlets, emitted_triangles;
} zms_cull_stats;

typedef struct {
    zms_task_payload *payloads;
    zms_draw_mesh_tasks_indirect_cmd *commands;
    size_t capacity, count;
    zms_cull_stats stats;
} zms_dispatch;

/* Wave stats are overwritten. Scene output contains one command per nonempty
 * wave, in instance/range order. On failure count and stats are zero. */
zms_status zms_task_cull_wave(const zms_view *view, const zms_scene *scene,
    uint32_t instance_id, uint32_t base_meshlet, uint32_t count,
    zms_task_payload *payload, zms_cull_stats *stats);
zms_status zms_dispatch_scene(const zms_view *view, const zms_scene *scene, zms_dispatch *out);

typedef struct {
    uint64_t vertices, visible_triangles, vertex_checksum, triangle_checksum;
} zms_mesh_result;

/* Hashes transformed homogeneous vertices and visible triangle IDs. The
 * buffer must retain provenance. Payload IDs refer to the supplied scene. */
zms_status zms_mesh_stage_emit(const zms_view *view, const zms_scene *scene,
    const zms_indexed_mesh *mesh, const zms_meshlet_buffer *buffer,
    const zms_task_payload *payload, zms_mesh_result *out);

/* Checks exact coverage for one instance. reference_enabled, when supplied,
 * selects the independently known LOD cut (one byte per source triangle).
 * seen holds at least mesh->triangle_count bytes of caller-owned scratch. */
zms_status zms_verify_parity(const zms_view *view, const zms_scene *scene,
    const zms_indexed_mesh *mesh, const zms_meshlet_buffer *buffer,
    const zms_task_payload *payloads, size_t payload_count, uint32_t instance_id,
    const uint8_t *reference_enabled, uint8_t *seen, uint32_t *missing);

#endif
