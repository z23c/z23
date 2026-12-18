/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_SCENE_H
#define ZVP_SCENE_H
struct scene {
    struct zvp_vertex vertices[38];
    uint32_t indices[54];
    uint8_t texture[16], stream[1024];
    struct zvp_mesh mesh;
    struct zvp_mesh_gpu gpu;
    struct zvp_pass pass;
    struct zvp_pipeline pipeline;
    struct zvp_frame frame;
    zfg_resource resources[2];
    zfg_pass passes[2];
    zfg_usage usages[3];
    zfg_dependency dependencies[2];
    zfg_scheduled_pass scheduled[2];
    zfg_barrier barriers[8];
    zfg_allocation allocations[2];
    zfg_semaphore semaphores[2];
    zfg_plan plan;
    alignas(max_align_t) uint8_t workspace[4096];
};
static void mesh_make(struct scene *s)
{
    /* Rear, sides, front doorway jambs/header, and roof slopes (8 quads). */
    static const float quads[8][4][3] = {
        {{-1,0,-1},{1,0,-1},{1,2,-1},{-1,2,-1}},
        {{-1,0,1},{-1,0,-1},{-1,2,-1},{-1,2,1}},
        {{1,0,-1},{1,0,1},{1,2,1},{1,2,-1}},
        {{-1,0,1},{-.3f,0,1},{-.3f,2,1},{-1,2,1}},
        {{.3f,0,1},{1,0,1},{1,2,1},{.3f,2,1}},
        {{-.3f,1.4f,1},{.3f,1.4f,1},{.3f,2,1},{-.3f,2,1}},
        {{-1,2,-1},{-1,2,1},{0,3,1},{0,3,-1}},
        {{0,3,-1},{0,3,1},{1,2,1},{1,2,-1}}
    };
    /* Front and rear roof gables as true non-degenerate triangles. */
    static const float gables[2][3][3] = {
        {{-1,2,1},{1,2,1},{0,3,1}},
        {{1,2,-1},{-1,2,-1},{0,3,-1}}
    };
    static const float uv[4][2] = {{0,0},{1,0},{1,1},{0,1}};
    static const float guv[3][2] = {{0,0},{1,0},{0.5f,1}};
    static const uint32_t tri[6] = {0,1,2,0,2,3};
    for (unsigned f = 0; f < 8; ++f) {
        for (unsigned v = 0; v < 4; ++v) {
            memcpy(s->vertices[f*4+v].position, quads[f][v], sizeof(float[3]));
            memcpy(s->vertices[f*4+v].uv, uv[v], sizeof(float[2]));
        }
        for (unsigned i = 0; i < 6; ++i) s->indices[f*6+i] = f*4+tri[i];
    }
    for (unsigned g = 0; g < 2; ++g) {
        unsigned base = 32 + g * 3;
        for (unsigned v = 0; v < 3; ++v) {
            memcpy(s->vertices[base+v].position, gables[g][v], sizeof(float[3]));
            memcpy(s->vertices[base+v].uv, guv[v], sizeof(float[2]));
            s->indices[48 + g*3 + v] = base + v;
        }
    }
    memcpy(s->texture, (uint8_t[]){180,90,40,255, 220,180,90,255,
                                 220,180,90,255, 180,90,40,255}, 16);
    s->mesh = (struct zvp_mesh){s->vertices, s->indices, 38, 54,
        {s->texture, 16, {2,2}},
        {1.2f,0,0,0, 0,1.2f,0,0, 0,0,-1.02f,-1.0f, 0.25f,-0.5f,-5.2f,1.0f}};
}
static void graph_make(struct scene *s, bool depth)
{
    zfg_graph graph;
    assert(zfg_init(&graph, s->resources, 2, s->passes, 2, s->usages, 3,
                    s->dependencies, 2) == ZFG_OK);
    zfg_resource_desc color = {0, 4096, 256, ZFG_LAYOUT_UNDEFINED, 0, 0, 1};
    zfg_resource_desc z = {1, 4096, 256, ZFG_LAYOUT_UNDEFINED, 0, 0, 1};
    assert(zfg_add_resource(&graph, &color) == ZFG_OK);
    if (depth) assert(zfg_add_resource(&graph, &z) == ZFG_OK);
    assert(zfg_add_pass(&graph, &(zfg_pass_desc){0, ZFG_GRAPHICS, 0}) == ZFG_OK);
    assert(zfg_add_pass(&graph, &(zfg_pass_desc){1, ZFG_GRAPHICS, 0}) == ZFG_OK);
    assert(zfg_add_usage(&graph, &(zfg_usage){0,0,ZFG_WRITE,
        ZFG_LAYOUT_COLOR_ATTACHMENT,ZFG_ACCESS_COLOR_WRITE}) == ZFG_OK);
    if (depth) assert(zfg_add_usage(&graph, &(zfg_usage){0,1,ZFG_WRITE,
        ZFG_LAYOUT_DEPTH_STENCIL,ZFG_ACCESS_DEPTH_WRITE}) == ZFG_OK);
    assert(zfg_add_usage(&graph, &(zfg_usage){1,0,ZFG_PRESENT,
        ZFG_LAYOUT_PRESENT,ZFG_ACCESS_PRESENT_READ}) == ZFG_OK);
    s->plan = (zfg_plan){.passes=s->scheduled,.pass_capacity=2,
        .barriers=s->barriers,.barrier_capacity=8,.allocations=s->allocations,
        .allocation_capacity=2,.semaphores=s->semaphores,.semaphore_capacity=2};
    assert(zfg_workspace_bytes(2,2) <= sizeof(s->workspace));
    assert(zfg_compile(&graph, &(zfg_workspace){s->workspace,sizeof(s->workspace)},
                       &s->plan) == ZFG_OK);
    assert(s->plan.pass_count == 2 && s->plan.barrier_count == (depth ? 3u : 2u));
}
static void scene_bind(struct scene *s, struct zvp_presenter *p)
{
    struct zvp_upload uploader = {&m, upload, release};
    assert(zvp_mesh_upload(p, &uploader, &s->mesh, &s->gpu) == ZVP_OK);
    zcmdbuf_encoder encoder;
    assert(zcmdbuf_encoder_init(&encoder, s->stream, sizeof(s->stream)) == ZCMDBUF_OK);
    assert(zvp_house_pass(&encoder, &s->pass, &s->mesh, &s->gpu, 0, 3) == ZVP_OK);
    assert(zcmdbuf_validate(s->pass.stream,s->pass.length,NULL) == ZCMDBUF_OK);
    s->pipeline = pipeline_create(p->device.device);
}
static void scene_drop(struct scene *s)
{
    release(&m,&s->gpu); pipeline_drop(&s->pipeline);
    s->pass.vertices = s->pass.indices = 0;
}
static void scene_make(struct scene *s, struct zvp_presenter *p, bool depth)
{
    memset(s, 0, sizeof(*s)); mesh_make(s); graph_make(s, depth); scene_bind(s,p);
    s->frame = (struct zvp_frame){.plan=&s->plan,.passes=&s->pass,.pass_count=1,
        .pipelines=&s->pipeline,.pipeline_count=1,.sets=&s->gpu.descriptors,.set_count=1,
        .color_resource=0,.generation=p->generation};
    if (depth) s->frame.depth = (struct zvp_attachment){1,701,702,126,VK_IMAGE_ASPECT_DEPTH_BIT};
}
#endif
