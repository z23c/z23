/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 256 };
static zms_meshlet_desc desc[N];
static uint32_t vertices[3*N], provenance[N];
static uint8_t tris[3*N], seen[N];
static zms_task_payload payloads[N];
static zms_draw_mesh_tasks_indirect_cmd commands[N];

static zms_meshlet_buffer build(zms_indexed_mesh mesh)
{
    zms_meshlet_buffer b = {.meshlets = desc, .vertices = vertices, .triangles = tris,
        .triangle_ids = provenance, .meshlet_capacity = N, .vertex_capacity = 3*N,
        .triangle_capacity = N};
    assert(zms_build_meshlets(&mesh, &b) == ZMS_OK);
    return b;
}

static zms_view perspective(void)
{
    return (zms_view){.clip_from_world = {{1}, {0,1}, {0,0,1,-0.2f}, {0,0,1}},
                      .backface_cull = true};
}

static zms_dispatch dispatch(zms_view v, zms_scene s)
{
    zms_dispatch d = {.payloads = payloads, .commands = commands, .capacity = N};
    assert(zms_dispatch_scene(&v, &s, &d) == ZMS_OK);
    return d;
}

static void parity(zms_view v, zms_scene s, zms_indexed_mesh m, const zms_meshlet_buffer *b,
                   zms_dispatch d, uint32_t instance, const uint8_t *enabled)
{
    uint32_t missing = UINT32_MAX;
    assert(zms_verify_parity(&v, &s, &m, b, d.payloads, d.count, instance,
                             enabled, seen, &missing) == ZMS_OK);
    assert(missing == 0);
}

static void check_packing(const zms_meshlet_buffer *b, const zms_indexed_mesh *m)
{
    memset(seen, 0, sizeof(seen));
    for (uint32_t j = 0; j < b->meshlet_count; ++j) {
        zms_meshlet_desc d = desc[j];
        assert(d.vertex_count <= 64 && d.triangle_count <= 126);
        for (uint32_t k = 0; k < d.vertex_count; ++k) {
            zms_vec3 p = m->positions[vertices[d.vertex_offset + k]];
            double x = (double)p.x-d.sphere[0], y = (double)p.y-d.sphere[1], z = (double)p.z-d.sphere[2];
            assert(x*x+y*y+z*z <= (double)d.sphere[3]*d.sphere[3]);
        }
        for (uint32_t t = d.triangle_offset; t < d.triangle_offset+d.triangle_count; ++t) {
            uint32_t id = provenance[t];
            assert(id < m->triangle_count && !seen[id]++);
            for (unsigned k = 0; k < 3; ++k) {
                uint8_t l = tris[3*t+k];
                assert(l < d.vertex_count);
                assert(vertices[d.vertex_offset+l] == m->indices[3*id+k]);
            }
        }
    }
    for (uint32_t t = 0; t < m->triangle_count; ++t) assert(seen[t] == 1);
}

static void limits_and_capacity(void)
{
    zms_vec3 p[3*N];
    uint32_t ids[3*N];
    for (unsigned j = 0; j < 3*N; ++j) {
        p[j] = (zms_vec3){(float)(j%31), (float)(j/31), 2};
        ids[j] = j;
    }
    zms_indexed_mesh m = {p, ids, 3*N, N};
    zms_meshlet_buffer b = build(m);
    assert(b.meshlet_count > 1 && desc[0].vertex_count >= 63);
    check_packing(&b, &m);
    for (unsigned j = 0; j < 3*N; ++j) ids[j] = j%3;
    b = build(m);
    assert(b.meshlet_count == 3 && desc[0].triangle_count == 126 && desc[1].triangle_count == 126);
    assert((desc[0].cone >> 24) == 255); /* Collinear faces. */
    check_packing(&b, &m);
    b.meshlet_capacity = 2;
    assert(zms_build_meshlets(&m, &b) == ZMS_CAPACITY);
    assert(!b.meshlet_count && !b.vertex_count && !b.triangle_count);
    ids[3*N-1] = 3*N;
    assert(zms_build_meshlets(&m, &b) == ZMS_INVALID);
}

static void known_spheres(void)
{
    const uint32_t ids[] = {0,1,2, 0,2,3};
    const zms_vec3 tetra[] = {{1,1,3}, {1,-1,1}, {-1,1,1}, {-1,-1,3}};
    zms_indexed_mesh m = {tetra, ids, 4, 2};
    build(m);
    assert(fabs(desc[0].sphere[0]) < 1e-6 && fabs(desc[0].sphere[1]) < 1e-6);
    assert(fabs(desc[0].sphere[2]-2) < 1e-6 && fabs(desc[0].sphere[3]-sqrt(3)) < 1e-6);
    const zms_vec3 obtuse[] = {{-1,0,2}, {1,0,2}, {0,0.5f,2}};
    m = (zms_indexed_mesh){obtuse, ids, 3, 1};
    build(m);
    assert(desc[0].sphere[1] == 0 && fabs(desc[0].sphere[3]-1) < 1e-6);
}

static void cone_and_clip(void)
{
    const zms_vec3 p[] = {{-.1f,-.1f,2}, {.1f,-.1f,2}, {0,.1f,2},
                          {-.1f,-.1f,4}, {.1f,-.1f,4}, {0,.1f,4}};
    const uint32_t ids[] = {0,1,2,3,4,5};
    const zms_indexed_mesh m = {p, ids, 6, 2};
    zms_meshlet_buffer b = build(m);
    assert((desc[0].cone >> 24) < 255 && desc[0].apex[2] <= 2);
    zms_instance i = {.scale = 1, .meshlet_count = 1};
    zms_scene s = {desc, 1, &i, 1};
    zms_view v = perspective();
    zms_dispatch d = dispatch(v, s);
    assert(!d.count && d.stats.cone_culled == 1);
    parity(v, s, m, &b, d, 0, nullptr);
    /* Camera between the two planes. A center-only cone would drop a front face. */
    v.camera.z = 2.5f;
    v.clip_from_world[2][2] = v.clip_from_world[3][2] = -1;
    v.clip_from_world[2][3] = 2.3f;
    v.clip_from_world[3][3] = 2.5f;
    i.translation.x = 0.1f;
    d = dispatch(v, s);
    assert(d.count == 1);
    parity(v, s, m, &b, d, 0, nullptr);
    assert(seen[0] == 1);
    v = perspective();
    i.translation.x = 20;
    assert(dispatch(v, s).stats.frustum_culled == 1);
    i.translation = (zms_vec3){0,0,-1.85f};
    v.backface_cull = false;
    const float cover = 0;
    const zms_hiz_level level = {&cover, 1, 1};
    v.hiz = &level;
    v.hiz_levels = 1;
    d = dispatch(v, s);
    assert(d.count == 1 && !d.stats.hiz_culled);
    parity(v, s, m, &b, d, 0, nullptr);
}

static void hiz_and_proof(void)
{
    const zms_vec3 p[] = {{-1,-.8f,2}, {0,.9f,2}, {1,-.8f,2}};
    const uint32_t ids[] = {0,1,2};
    const zms_indexed_mesh m = {p, ids, 3, 1};
    zms_meshlet_buffer b = build(m);
    zms_instance i = {.scale = 1, .meshlet_count = 1};
    zms_scene s = {desc, 1, &i, 1};
    zms_view v = perspective();
    float base[15] = {0}, mip[6] = {0}, upper[2] = {0};
    zms_hiz_level h[] = {{base,5,3}, {mip,3,2}, {upper,2,1}};
    v.hiz = h;
    v.hiz_levels = 3;
    zms_dispatch d = dispatch(v, s);
    assert(!d.count && d.stats.hiz_culled == 1);
    parity(v, s, m, &b, d, 0, nullptr);
    base[7] = mip[1] = upper[0] = 1;
    d = dispatch(v, s);
    assert(d.count == 1 && !d.stats.hiz_culled);
    assert(commands[0].group_count_x == 1 && commands[0].group_count_y == 1 &&
           commands[0].group_count_z == 1 && payloads[0].delta[0] == 0);
    parity(v, s, m, &b, d, 0, nullptr);
    zms_mesh_result a, c;
    assert(zms_mesh_stage_emit(&v, &s, &m, &b, payloads, &a) == ZMS_OK);
    assert(a.vertices == 3 && a.visible_triangles == 1 && a.vertex_checksum && a.triangle_checksum);
    assert(zms_mesh_stage_emit(&v, &s, &m, &b, payloads, &c) == ZMS_OK);
    assert(a.vertex_checksum == c.vertex_checksum && a.triangle_checksum == c.triangle_checksum);
    uint32_t missing;
    assert(zms_verify_parity(&v, &s, &m, &b, nullptr, 0, 0, nullptr, seen, &missing) == ZMS_MISMATCH);
    assert(missing == 1);
    payloads[1] = payloads[0];
    assert(zms_verify_parity(&v, &s, &m, &b, payloads, 2, 0, nullptr, seen, &missing) == ZMS_MISMATCH);
    tris[0] = 65;
    assert(zms_mesh_stage_emit(&v, &s, &m, &b, payloads, &c) == ZMS_INVALID && !c.vertices);
}

static void lod_and_wave(void)
{
    const zms_vec3 p[] = {{-.1f,-.1f,2}, {0,.1f,2}, {.1f,-.1f,2}};
    const uint32_t ids[] = {0,1,2};
    const zms_indexed_mesh m = {p, ids, 3, 1};
    zms_meshlet_buffer b = build(m);
    for (unsigned j = 1; j < 34; ++j) desc[j] = desc[0];
    for (unsigned j = 0; j < 33; ++j) desc[j].parent_error = 2;
    desc[33].lod_error = 2;
    const zms_instance i[] = {{.scale=1, .lod_center={0,0,2}, .meshlet_count=33},
        {.scale=1, .lod_center={0,0,2}, .first_meshlet=33, .meshlet_count=1, .lod_level=1}};
    zms_scene s = {desc, 34, i, 2};
    zms_view v = perspective();
    v.proj_scale = 1;
    v.max_pixel_error = 0.99f;
    zms_dispatch d = dispatch(v, s);
    assert(d.count == 2 && d.stats.emitted_meshlets == 33 && d.stats.lod_culled == 1);
    assert(payloads[0].surviving_count == 32 && payloads[0].delta[31] == 31);
    assert(payloads[1].base_meshlet == 32 && payloads[1].surviving_count == 1);
    d.capacity = 1;
    assert(zms_dispatch_scene(&v, &s, &d) == ZMS_CAPACITY && !d.count && !d.stats.emitted_meshlets);
    v.max_pixel_error = 1;
    d = dispatch(v, s);
    assert(d.count == 1 && d.stats.lod_culled == 33);
    assert(payloads[0].base_meshlet == 33 && payloads[0].instance_id == 1 && payloads[0].lod_level == 1);
    const uint8_t disabled[] = {0};
    parity(v, s, m, &b, d, 0, disabled);
    parity(v, s, m, &b, d, 1, nullptr);
}

static void clip_cancellation(void)
{
    const zms_vec3 p[] = {{1,-.1f,2}, {1,.1f,2}, {1.1f,-.1f,2}};
    const uint32_t ids[] = {0,1,2};
    const zms_indexed_mesh m = {p, ids, 3, 1};
    const zms_meshlet_buffer b = build(m);
    const zms_instance i = {.scale=1, .meshlet_count=1};
    const zms_scene s = {desc, 1, &i, 1};
    const zms_view v = {.clip_from_world = {{1e20f,0,1,-1}, {0,1}, {0,0,0,1}, {1e20f}}};
    const zms_dispatch d = dispatch(v,s);
    assert(d.count == 1);
    parity(v,s,m,&b,d,0,nullptr);
}

int main(void)
{
    assert(sizeof(zms_meshlet_desc) == 64 && alignof(zms_meshlet_desc) == 16);
    assert(sizeof(zms_task_payload) == 144 && alignof(zms_task_payload) == 16);
    assert(sizeof(zms_draw_mesh_tasks_indirect_cmd) == 12 && alignof(zms_draw_mesh_tasks_indirect_cmd) == 4);
    limits_and_capacity();
    known_spheres();
    cone_and_clip();
    hiz_and_proof();
    lod_and_wave();
    clip_cancellation();
    puts("zmeshshader tests passed");
    return 0;
}
