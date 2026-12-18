/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <zvkmesh/zvkmesh.h>

#define WIDTH 97u
#define HEIGHT 65u
#define PIXELS (WIDTH*HEIGHT)
#define OBJECTS 41u

static const struct zvkm_camera perspective = {
    .view_proj = {1,0,0,0, 0,1,0,0, 0,0,-1,-1, 0,0,-1,0},
    .width = WIDTH, .height = HEIGHT,
};
static const uint8_t forward_quad[][3] = {{0,1,2}, {0,2,3}};
static const uint8_t reverse_quad[][3] = {{2,1,0}, {3,2,0}};
static const float ortho[] = {1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};

struct object {
    float x, y, half_x, half_y, distance;
    bool reverse, two_sided;
};

static struct zvkm_meshlet scene[OBJECTS];
static struct object objects[OBJECTS];

static void object_meshlet(struct object object, struct zvkm_meshlet *out)
{
    float l = (object.x-object.half_x)*object.distance;
    float r = (object.x+object.half_x)*object.distance;
    float t = (object.y-object.half_y)*object.distance;
    float b = (object.y+object.half_y)*object.distance;
    float z = -object.distance;
    float vertices[][3] = {{l,t,z}, {r,t,z}, {r,b,z}, {l,b,z}};
    assert(zvkm_compute_meshlet_bounds(vertices, 4, object.reverse ? reverse_quad : forward_quad,
        2, object.two_sided ? ZVKMS_TWO_SIDED : 0, out) == ZCONTRACT_OK);
}

static void empty(uint32_t *vis, float *depth, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        vis[i] = 0;
        depth[i] = 1;
    }
}

static void setup_scene(void)
{
    objects[0] = (struct object){0, 0, 0.75f, 0.75f, 2, false, false};
    for (unsigned i = 0; i < 10; ++i) {
        float y = ((int)i-5)*0.125f + 0.015625f;
        objects[1+i] = (struct object){1.5f, y, 0.03125f, 0.03125f, 4, false, false};
        objects[11+i] = (struct object){0, y, 0.03125f, 0.03125f, 4, true, false};
        objects[21+i] = (struct object){0.125f, y, 0.03125f, 0.03125f, 4, false, false};
        objects[31+i] = (struct object){0.875f, y, 0.046875f, 0.03125f, 4, i==0, i==0};
    }
    for (unsigned i = 0; i < OBJECTS; ++i)
        object_meshlet(objects[i], scene+i);
}

static void brute_pixel(uint32_t x, uint32_t y, uint32_t *id, float *depth)
{
    double nx = (2.0*x+1)/WIDTH-1, ny = (2.0*y+1)/HEIGHT-1;
    *id = 0;
    *depth = 1;
    for (unsigned i = 0; i < OBJECTS; ++i) {
        struct object o = objects[i];
        if (o.reverse && !o.two_sided)
            continue;
        double u = (nx-o.x)/o.half_x, v = (ny-o.y)/o.half_y;
        if (u < -1 || u >= 1 || v < -1 || v >= 1)
            continue;
        float z = 1.0f - 1.0f/o.distance;
        if (z < *depth) {
            *depth = z;
            *id = ((i+1) << 8) | (uint32_t)(v > u);
        }
    }
}

static void prove_parity(const uint32_t *vis, const float *depth)
{
    unsigned visible = 0;
    bool seen[OBJECTS] = {0};
    for (uint32_t y = 0; y < HEIGHT; ++y)
        for (uint32_t x = 0; x < WIDTH; ++x) {
            uint32_t ref;
            float z;
            brute_pixel(x, y, &ref, &z);
            size_t i = (size_t)y*WIDTH+x;
            assert(vis[i] == ref && depth[i] == z);
            if (ref) {
                ++visible;
                seen[(ref >> 8)-1] = true;
            }
        }
    assert(seen[0] && visible == 3657);
    for (unsigned i = 31; i < OBJECTS; ++i)
        assert(seen[i]);
    printf("parity pixels=%u visible=%u mismatches=0\n", PIXELS, visible);
}

static void check_payloads(const struct zvkm_task_payload payloads[2])
{
    assert(payloads[0].count == 2 && payloads[1].count == 9);
    assert(payloads[0].meshlet_ids[0] == 0 && payloads[0].meshlet_ids[1] == 31);
    for (uint32_t i = 0; i < 9; ++i)
        assert(payloads[1].meshlet_ids[i] == 32+i);
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned j = payloads[i].count; j < ZVKMS_TASK_LANES; ++j)
            assert(payloads[i].meshlet_ids[j] == 0);
}

static void parity_scene(void)
{
    static uint32_t vis[PIXELS];
    static float depth[PIXELS], storage[PIXELS*2];
    setup_scene();
    empty(vis, depth, PIXELS);
    assert(zvkm_mesh_shade_visbuf(scene, 1, nullptr, 0, perspective.view_proj,
        WIDTH, HEIGHT, vis, depth, PIXELS) == ZCONTRACT_OK);
    struct zvkm_hiz_pyramid hiz;
    assert(zvkm_hiz_build(depth, WIDTH, HEIGHT, storage, PIXELS*2, &hiz) == ZCONTRACT_OK);
    struct zvkm_task_payload payloads[2];
    struct zvkm_indirect_cmd cmd;
    struct zvkm_cull_stats stats;
    assert(zvkm_task_dispatch(scene, OBJECTS, &perspective, &hiz, payloads, 2,
        &cmd, &stats) == ZCONTRACT_OK);
    assert(cmd.group_count_x == 2 && cmd.group_count_y == 1 && cmd.group_count_z == 1);
    check_payloads(payloads);
    assert(stats.tested == OBJECTS && stats.emitted == 11);
    assert(stats.frustum_culled == 10 && stats.cone_culled == 10 && stats.hiz_culled == 10);
    assert((stats.tested-stats.emitted)*100 >= 40*stats.tested);
    empty(vis, depth, PIXELS);
    assert(zvkm_mesh_shade_visbuf(scene, OBJECTS, payloads, 2, perspective.view_proj,
        WIDTH, HEIGHT, vis, depth, PIXELS) == ZCONTRACT_OK);
    printf("tested=%u frustum=%u cone=%u hiz=%u emitted=%u\n",
        stats.tested, stats.frustum_culled, stats.cone_culled, stats.hiz_culled, stats.emitted);
    prove_parity(vis, depth);
    uint64_t digest;
    assert(zvkm_visbuf_digest(vis, depth, WIDTH, HEIGHT, &digest) == ZCONTRACT_OK);
    assert(digest == UINT64_C(0xa958238b99a7d48e));
    printf("digest=%016" PRIx64 "\n", digest);

    empty(vis, depth, PIXELS);
    assert(zvkm_mesh_shade_visbuf(scene, OBJECTS, nullptr, 0, perspective.view_proj,
        WIDTH, HEIGHT, vis, depth, PIXELS) == ZCONTRACT_OK);
    uint64_t unculled;
    assert(zvkm_visbuf_digest(vis, depth, WIDTH, HEIGHT, &unculled) == ZCONTRACT_OK);
    assert(unculled == digest);
}

static void bounds_tests(void)
{
    float points[][3] = {{0,0,0}, {2,0,0}, {0,2,0}, {0,0,2}};
    uint8_t triangles[][3] = {{0,1,2}, {0,3,1}};
    struct zvkm_meshlet meshlet;
    assert(zvkm_compute_meshlet_bounds(points, 4, triangles, 2, 0, &meshlet) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 3; ++i)
        assert(fabs(meshlet.center[i] - 2.0/3.0) < 1e-6);
    assert(fabs(meshlet.radius - sqrt(8.0/3.0)) < 1e-6);
    assert(fabs(meshlet.cone_cutoff - sqrt(0.5)) < 1e-6);
    assert(meshlet.packed_indices[0] == (1u << 6 | 2u << 12));
    assert(meshlet.unorm_vertices[1][0] == UINT16_MAX);
    unsigned char before[sizeof(meshlet)];
    memcpy(before, &meshlet, sizeof(before));
    triangles[1][0] = 1;
    assert(zvkm_compute_meshlet_bounds(points, 4, triangles, 2, 0, &meshlet) != ZCONTRACT_OK);
    triangles[1][0] = 4;
    assert(zvkm_compute_meshlet_bounds(points, 4, triangles, 2, 0, &meshlet) != ZCONTRACT_OK);
    assert(zvkm_compute_meshlet_bounds(meshlet.vertices, 4, triangles, 2, 0, &meshlet) != ZCONTRACT_OK);
    assert(zvkm_compute_meshlet_bounds(points, 65, triangles, 2, 0, &meshlet) != ZCONTRACT_OK);
    assert(zvkm_compute_meshlet_bounds(points, 4, triangles, 125, 0, &meshlet) != ZCONTRACT_OK);
    assert(zvkm_compute_meshlet_bounds(nullptr, 4, triangles, 2, 0, &meshlet) != ZCONTRACT_OK);
    points[0][0] = NAN;
    assert(zvkm_compute_meshlet_bounds(points, 4, triangles, 1, 0, &meshlet) != ZCONTRACT_OK);
    assert(memcmp(before, &meshlet, sizeof(before)) == 0);
}

static void odd_hiz(void)
{
    float depth[15] = {0}, storage[18];
    struct zvkm_hiz_pyramid hiz;
    assert(zvkm_hiz_storage_size(5, 3) == 18);
    depth[1*5+2] = 0.75f;
    assert(zvkm_hiz_build(depth, 5, 3, storage, 18, &hiz) == ZCONTRACT_OK);
    assert(hiz.level_count == 3 && hiz.levels[1].width == 2 && hiz.levels[1].height == 1);
    assert(storage[15] == 0.75f && storage[16] == 0.75f && storage[17] == 0.75f);
    assert(zvkm_hiz_build(storage, 5, 3, storage, 18, &hiz) == ZCONTRACT_INVALID_ARG);
    depth[14] = 1.0f;
    assert(zvkm_hiz_build(depth, 5, 3, storage, 18, &hiz) == ZCONTRACT_OK);
    assert(storage[15] == 0.75f && storage[16] == 1 && storage[17] == 1);
}

static void odd_hiz_visibility(void)
{
    struct zvkm_camera camera = perspective;
    camera.width = 5;
    camera.height = 3;
    struct zvkm_meshlet object;
    object_meshlet((struct object){0, 0, 0.15625f, 0.15625f, 4, false, false}, &object);
    float depth[15], storage[18];
    uint32_t vis[15];
    empty(vis, depth, 15);
    for (unsigned i = 0; i < 15; ++i)
        depth[i] = 0.25f;
    struct zvkm_hiz_pyramid hiz;
    struct zvkm_task_payload payload;
    struct zvkm_indirect_cmd cmd;
    struct zvkm_cull_stats stats;
    assert(zvkm_hiz_build(depth, 5, 3, storage, 18, &hiz) == ZCONTRACT_OK);
    assert(zvkm_task_dispatch(&object, 1, &camera, &hiz, &payload, 1, &cmd, &stats) == ZCONTRACT_OK);
    assert(stats.hiz_culled == 1);
    depth[7] = 1;
    assert(zvkm_hiz_build(depth, 5, 3, storage, 18, &hiz) == ZCONTRACT_OK);
    assert(zvkm_task_dispatch(&object, 1, &camera, &hiz, &payload, 1, &cmd, &stats) == ZCONTRACT_OK);
    assert(stats.emitted == 1);
    assert(zvkm_mesh_shade_visbuf(&object, 1, &payload, 1, camera.view_proj, 5, 3,
        vis, depth, 15) == ZCONTRACT_OK);
    assert(vis[7] == 256 && depth[7] == 0.75f);
}

static void edges_and_clip(void)
{
    float vertices[][3] = {{-1,-1,0.5f}, {1,-1,0.5f}, {1,1,0.5f}, {-1,1,0.5f}};
    struct zvkm_meshlet meshlet;
    uint32_t vis[25];
    float depth[25];
    assert(zvkm_compute_meshlet_bounds(vertices, 4, forward_quad, 2, 0, &meshlet) == ZCONTRACT_OK);
    empty(vis, depth, 16);
    assert(zvkm_mesh_shade_visbuf(&meshlet, 1, nullptr, 0, ortho, 4, 4,
        vis, depth, 16) == ZCONTRACT_OK);
    for (unsigned y = 0; y < 4; ++y)
        for (unsigned x = 0; x < 4; ++x)
            assert(vis[y*4+x] == (256u | (uint32_t)(y > x)));
    vertices[0][2] = -0.5f;
    assert(zvkm_compute_meshlet_bounds(vertices, 4, forward_quad, 2, 0, &meshlet) == ZCONTRACT_OK);
    empty(vis, depth, 16);
    assert(zvkm_mesh_shade_visbuf(&meshlet, 1, nullptr, 0, ortho, 4, 4,
        vis, depth, 16) == ZCONTRACT_OK);
    assert(vis[0] == 0 && vis[15] == 256);

    vertices[0][2] = 0.5f;
    const uint8_t descending[][3] = {{0,1,3}, {1,2,3}};
    assert(zvkm_compute_meshlet_bounds(vertices, 4, descending, 2, 0, &meshlet) == ZCONTRACT_OK);
    empty(vis, depth, 25);
    assert(zvkm_mesh_shade_visbuf(&meshlet, 1, nullptr, 0, ortho, 5, 5,
        vis, depth, 25) == ZCONTRACT_OK);
    for (unsigned y = 0; y < 5; ++y)
        for (unsigned x = 0; x < 5; ++x)
            assert(vis[y*5+x] == (256u | (uint32_t)(x+y >= 4)));
}

static void subpixel_and_apex(void)
{
    const float e = 0x1p-26f;
    const float tiny[][3] = {{-e,-e,0.5f}, {e,-e,0.5f}, {0,e,0.5f}};
    const float tilted[][3] = {{0,0,8}, {1,0,9}, {0,1,9}};
    struct zvkm_meshlet meshlet;
    uint32_t id = 0;
    float depth = 1;
    assert(zvkm_compute_meshlet_bounds(tiny, 3, forward_quad, 1, 0, &meshlet) == ZCONTRACT_OK);
    assert(zvkm_mesh_shade_visbuf(&meshlet, 1, nullptr, 0, ortho, 1, 1,
        &id, &depth, 1) == ZCONTRACT_OK);
    assert(id == 256 && depth == 0.5f);
    assert(zvkm_compute_meshlet_bounds(tilted, 3, forward_quad, 1, 0, &meshlet) == ZCONTRACT_OK);
    assert(meshlet.cone_cutoff < 1);
    assert((double)meshlet.cone_apex[2] - 8 - meshlet.cone_apex[0] - meshlet.cone_apex[1] <= 0);
}

int main(void)
{
    bounds_tests();
    odd_hiz();
    odd_hiz_visibility();
    edges_and_clip();
    subpixel_and_apex();
    parity_scene();
    return 0;
}
