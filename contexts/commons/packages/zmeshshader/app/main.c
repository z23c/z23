/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

#include <inttypes.h>
#include <stdio.h>
#include <time.h>

enum { SIDE = 24, BOXES = SIDE*SIDE, VERTICES = 8*BOXES, TRIANGLES = 12*BOXES };
enum { SCREEN = 64, LEVELS = 7, FRAMES = 100, WAVES = (TRIANGLES+31)/32 };
static zms_vec3 positions[VERTICES];
static uint32_t indices[3*TRIANGLES], vertices[3*TRIANGLES], source[TRIANGLES];
static uint8_t triangles[3*TRIANGLES], seen[TRIANGLES];
static zms_meshlet_desc meshlets[TRIANGLES];
static zms_task_payload payloads[WAVES];
static zms_draw_mesh_tasks_indirect_cmd commands[WAVES];
static float depths[LEVELS][SCREEN*SCREEN];

static void box(unsigned id)
{
    static const uint8_t faces[36] = {
        0,2,1, 1,2,3, 4,5,6, 5,7,6, 0,1,4, 1,5,4,
        2,6,3, 3,6,7, 0,4,2, 2,4,6, 1,3,5, 3,7,5
    };
    float x = 2.0f*(float)(id % SIDE) - SIDE, z = 2.0f*(float)(id / SIDE) + 2;
    float height = 0.8f + (float)((id*17u + id/SIDE) % 19u)*0.15f;
    for (unsigned j = 0; j < 8; ++j)
        positions[8*id+j] = (zms_vec3){x + (j&1u)*1.3f, -1.5f + ((j>>1)&1u)*height,
                                      z + ((j>>2)&1u)*1.3f};
    for (unsigned j = 0; j < 36; ++j) indices[36*id+j] = 8*id + faces[j];
}

static void pyramid(zms_hiz_level levels[LEVELS])
{
    for (unsigned y = 0; y < SCREEN; ++y)
        for (unsigned x = 0; x < SCREEN; ++x)
            depths[0][y*SCREEN+x] = x >= 12 && x < 52 && y >= 8 && y < 56 ? 0.4f : 1.0f;
    levels[0] = (zms_hiz_level){depths[0], SCREEN, SCREEN};
    for (unsigned j = 1, width = SCREEN/2; j < LEVELS; ++j, width /= 2) {
        levels[j] = (zms_hiz_level){depths[j], width, width};
        for (unsigned y = 0; y < width; ++y)
            for (unsigned x = 0; x < width; ++x) {
                float farthest = 0;
                for (unsigned k = 0; k < 4; ++k) {
                    float d = depths[j-1][(2*y+k/2)*(2*width)+2*x+k%2];
                    if (d > farthest) farthest = d;
                }
                depths[j][y*width+x] = farthest;
            }
    }
}

static double elapsed_ms(clock_t start, clock_t end)
{
    if (start == (clock_t)-1 || end == (clock_t)-1) return 0;
    return 1000 * ((double)end - (double)start) / CLOCKS_PER_SEC;
}

static bool summarize(const zms_view *view, const zms_scene *scene, const zms_indexed_mesh *mesh,
                      const zms_meshlet_buffer *buffer, const zms_dispatch *draw)
{
    zms_mesh_result sum = {0};
    for (size_t j = 0; j < draw->count; ++j) {
        zms_mesh_result work;
        if (zms_mesh_stage_emit(view, scene, mesh, buffer, &draw->payloads[j], &work) != ZMS_OK)
            return false;
        sum.vertices += work.vertices;
        sum.visible_triangles += work.visible_triangles;
        sum.vertex_checksum = sum.vertex_checksum*UINT64_C(1099511628211) ^ work.vertex_checksum;
        sum.triangle_checksum = sum.triangle_checksum*UINT64_C(1099511628211) ^ work.triangle_checksum;
    }
    uint32_t missing;
    zms_status status = zms_verify_parity(view, scene, mesh, buffer, draw->payloads, draw->count,
                                          0, nullptr, seen, &missing);
    printf("mesh stage: %" PRIu64 " vertices, %" PRIu64 " visible triangles, "
           "checksums %016" PRIx64 " / %016" PRIx64 "\n",
           sum.vertices, sum.visible_triangles, sum.vertex_checksum, sum.triangle_checksum);
    printf("reference parity: %s (%" PRIu32 " missing visible triangles)\n",
           status == ZMS_OK ? "pass" : "FAIL", missing);
    return status == ZMS_OK;
}

int main(void)
{
    for (unsigned j = 0; j < BOXES; ++j) box(j);
    const zms_indexed_mesh mesh = {positions, indices, VERTICES, TRIANGLES};
    zms_meshlet_buffer buffer = {.meshlets = meshlets, .vertices = vertices, .triangles = triangles,
        .triangle_ids = source, .meshlet_capacity = TRIANGLES, .vertex_capacity = 3*TRIANGLES,
        .triangle_capacity = TRIANGLES};
    clock_t start = clock();
    if (zms_build_meshlets(&mesh, &buffer) != ZMS_OK) {
        fputs("meshlet build failed\n", stderr);
        return 1;
    }
    double build_ms = elapsed_ms(start, clock());
    zms_hiz_level levels[LEVELS];
    pyramid(levels);
    const zms_view view = {.clip_from_world = {{1.4f}, {0, 1.4f}, {0, 0, 1, -0.2f}, {0, 0, 1}},
        .backface_cull = true, .hiz = levels, .hiz_levels = LEVELS};
    const zms_instance instance = {.scale = 1, .meshlet_count = buffer.meshlet_count};
    const zms_scene scene = {meshlets, buffer.meshlet_count, &instance, 1};
    zms_dispatch draw = {.payloads = payloads, .commands = commands, .capacity = WAVES};
    start = clock();
    for (unsigned j = 0; j < FRAMES; ++j)
        if (zms_dispatch_scene(&view, &scene, &draw) != ZMS_OK) {
            fputs("scene dispatch failed\n", stderr);
            return 1;
        }
    double dispatch_ms = elapsed_ms(start, clock()) / FRAMES;
    zms_cull_stats s = draw.stats;
    double ratio = 1.0 - (double)s.emitted_meshlets / buffer.meshlet_count;
    printf("city: %d triangles, %" PRIu32 " meshlets, %.3f ms build, %.3f ms/task dispatch\n",
           TRIANGLES, buffer.meshlet_count, build_ms, dispatch_ms);
    printf("cull %.1f%%: %" PRIu64 " frustum, %" PRIu64 " cone, %" PRIu64
           " Hi-Z, %" PRIu64 " LOD\n", 100*ratio, s.frustum_culled,
           s.cone_culled, s.hiz_culled, s.lod_culled);
    printf("%zu indirect draws, %" PRIu64 " emitted meshlets, %" PRIu64 " emitted triangles\n",
           draw.count, s.emitted_meshlets, s.emitted_triangles);
    return summarize(&view, &scene, &mesh, &buffer, &draw) ? 0 : 1;
}
