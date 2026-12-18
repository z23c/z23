/* SPDX-License-Identifier: Apache-2.0 */
#include "zrender/zrender.h"
#include <inttypes.h>
static void check_capacity(void)
{
    static zrender_clusters grid;
    zrender_light lights[1024];
    uint16_t ids[1024];
    for (unsigned i = 0; i < 1024; ++i)
        lights[i] = (zrender_light){{0,0,-2}, 1, i % 2};
    expect(zrender_clusters_build(&grid, (zrender_grid){1,1,1,1,4,1,1}), "single cell");
    expect(zrender_clusters_assign_lights(&grid, lights, 1024, NULL, 0) &&
           grid.overflow == 1024 && !grid.written, "size query");
    expect(zrender_clusters_assign_lights(&grid, lights, 1024, ids, 1024) &&
           grid.written == 1024 && ids[1023] == 1023, "maximum lights");
    expect(!zrender_clusters_assign_lights(&grid, lights, 1025, ids, 1024), "light limit");
    expect(!zrender_clusters_build(&grid, (zrender_grid){17,1,1,1,4,1,1}), "grid limit");
}

static void check_perspective_wall(void)
{
    zrender_camera cam;
    zrender_hiz h;
    float depth = 0.5f;
    expect(zrender_camera_perspective(&cam, 1.5f, 1, 1, 10, (float[]){0,0,0},
                                      (float[]){0,0,-1}, (float[]){0,1,0}), "wall camera");
    expect(zrender_hiz_build(&h, &depth, 1, 1, false, NULL, 0), "one pixel");
    expect(!zrender_hiz_visible_aabb(&h, cam.view_proj, (float[]){-1,-1,-5},
                                     (float[]){1,1,-4}), "perspective hidden");
    expect(zrender_hiz_visible_aabb(&h, cam.view_proj, (float[]){-1,-1,-5},
                                    (float[]){1,1,1}), "eye crossing");
}


static bool sphere_hits(const zrender_cluster *c, const zrender_light *l)
{
    double dist = 0;
    for (unsigned a = 0; a < 3; ++a) {
        double p = l->center[a];
        double delta = p - fmin(c->max[a], fmax(c->min[a], p));
        dist += delta * delta;
    }
    return dist <= (double)l->radius * l->radius;
}

static void compare_lists(const zrender_clusters *grid, const zrender_light *lights,
                          const uint16_t *ids)
{
    uint32_t total = 0;
    for (unsigned i = 0; i < ZRENDER_MAX_CLUSTERS; ++i) {
        const zrender_cluster *c = &grid->cells[i];
        expect(c->offset == total && !c->dropped, "compact range");
        unsigned count = 0;
        for (unsigned j = 0; j < 512; ++j) {
            /* Every 16th sphere lies entirely beyond a side plane. */
            if (j % 16 && sphere_hits(c, lights + j)) {
                expect(count < c->count && ids[c->offset + count] == j, "sphere reference");
                ++count;
            }
        }
        expect(count == c->count, "no extra lights");
        total += count;
    }
    expect(total == grid->written && total >= 480, "reference total");
}

static void check_clusters(void)
{
    static zrender_clusters grid;
    static uint16_t ids[65536];
    zrender_light lights[512];
    zrender_grid config = {16, 9, 24, 1, 256, 1, 0.75f};
    expect(zrender_clusters_build(&grid, config), "full light grid");
    expect(grid.cells[12 * 144].max[2] == -16 && grid.cells[0].max[0] == -0.875f,
           "log slices and near corner");
    for (unsigned i = 0; i < 512; ++i) {
        float d = exp2f((float)((i * 53) % 512) / 64);
        float x = ((int)(i * 73 % 199) - 99) * 0.01f;
        float y = ((int)(i * 37 % 149) - 74) * 0.01f;
        lights[i] = (zrender_light){{i % 16 ? x*d : 1.1f*d, y*d, -d}, d*0.05f, i % 2};
    }
    clock_t start = clock();
    for (unsigned i = 0; i < 32; ++i)
        expect(zrender_clusters_assign_lights(&grid, lights, 512, ids, 65536), "assign lights");
    double ms = (clock() - start) * 1000.0 / (32 * CLOCKS_PER_SEC);
    fprintf(stderr, "bench clustered 512 x 3456 %.4f ms, %u indices\n", ms, grid.written);
    expect(ms < 1.0, "assignment under one millisecond");
    expect(grid.overflow == 0, "no list overflow");
    compare_lists(&grid, lights, ids);
    unsigned total = grid.written;
    uint16_t small[4] = {0, 0, 0, 999};
    expect(zrender_clusters_assign_lights(&grid, lights, 512, small, 3), "truncate");
    expect(grid.written == 3 && grid.overflow == total - 3 && small[3] == 999 &&
           !memcmp(ids, small, 3 * sizeof(*ids)), "exact prefix and overflow");
    unsigned dropped = 0;
    for (unsigned i = 0; i < ZRENDER_MAX_CLUSTERS; ++i)
        dropped += grid.cells[i].dropped;
    expect(dropped == total - 3, "per-cell overflow");
    zrender_light corner = {{257, 193, -256}, 1, false};
    expect(zrender_clusters_assign_lights(&grid, &corner, 1, NULL, 0) &&
           !grid.overflow, "outside far corner");
}

static void check_scroll(void);

static void check_pages(void)
{
    zrender_vsm v;
    expect(zrender_vsm_init(&v, 256, 1), "page table");
    for (unsigned frame = 0; frame < 2; ++frame) {
        expect(zrender_vsm_begin_frame(&v, 0, 0), "page frame");
        if (frame) {
            expect(zrender_vsm_invalidate_aabb(&v, (float[]){0,0}, (float[]){1,1}) == 4,
                   "old caster");
            expect(zrender_vsm_invalidate_aabb(&v, (float[]){1,0}, (float[]){2,1}) == 1,
                   "new caster");
        }
        for (unsigned k = 0; k < 4; ++k)
            for (unsigned y = 12; y < 20; ++y)
                for (unsigned x = 12; x < 20; ++x) {
                    zrender_vsm_page *p = zrender_vsm_request(&v, k, x, y, 10);
                    bool moved = y == 16 && (x == 16 || (k == 0 && x == 17));
                    expect(p && p->dirty == (!frame || moved), "only overlapping pages");
                    if (p)
                        p->dirty = false;
                }
    }
    fprintf(stderr, "bench shadow cache %u/%u\n", v.hits, v.requests);
    expect(v.hits == 251 && v.requests == 256, "static cache hits");
    check_scroll();
}

static void check_scroll(void)
{
    zrender_vsm v;
    expect(zrender_vsm_init(&v, 2, 1), "tiny pool");
    zrender_vsm_page *a = zrender_vsm_request(&v, 0, 0, 0, 1);
    zrender_vsm_page *b = zrender_vsm_request(&v, 0, 1, 0, 8);
    expect(a && b && a->physical != b->physical, "unique pages");
    if (!a || !b)
        return;
    b->dirty = false;
    unsigned tile = b->physical;
    expect(!zrender_vsm_request(&v, 0, 2, 0, 1), "priority refusal");
    expect(zrender_vsm_request(&v, 1, 0, 0, 2) && a->physical == UINT16_MAX, "evict lowest");
    expect(zrender_vsm_begin_frame(&v, 1, 0), "scroll");
    b = zrender_vsm_request(&v, 0, 0, 0, 8);
    expect(b && !b->dirty && b->physical == tile, "scroll retained");
    a = zrender_vsm_request(&v, 0, 31, 0, 2);
    expect(a && a->dirty && a->physical != tile, "scroll exposed");
}

static const float identity[16] = {1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};

static float draw_x(unsigned i)
{
    if (i % 4 == 2)
        return i & 4 ? -0.9f : 0.8f;
    if (i % 4 == 3)
        return 1.2f;
    return (int)(i % 31) * 0.02f - 0.3f;
}

static void check_draws(const zrender_hiz *h)
{
    static zrender_candidate draws[2048];
    static zrender_indirect_cmd packed[2048];
    unsigned visible = 0;
    for (unsigned i = 0; i < 2048; ++i) {
        float x = draw_x(i);
        float y = (int)(i % 43) * 0.04f - 0.85f;
        float z = i % 4 == 1 ? -0.8f : 0.5f;
        draws[i] = (zrender_candidate){{x,y,z}, {x+0.06f,y+0.05f,z+0.1f},
                                       {i+3, 2, 3*i, -(int32_t)i, i}};
        if (i % 4 != 3) {
            bool seen = zrender_hiz_visible_aabb(h, identity, draws[i].min, draws[i].max);
            expect(seen == (i % 4 != 0), "wall occlusion");
        }
    }
    zrender_cull_result r;
    clock_t start = clock();
    expect(zrender_cull_indirect(&r, h, identity, draws, 2048, packed, 2048), "draw cull");
    fprintf(stderr, "bench indirect 2048 %.3f ms, %u visible, digest %016" PRIx64 "\n",
           (clock()-start)*1000.0/CLOCKS_PER_SEC, r.written, r.digest);
    expect(r.written == 1024 && r.outside == 512 && r.occluded == 512 && !r.overflow,
           "draw partition");
    for (unsigned i = 0; i < 2048; ++i)
        if (i % 4 == 1 || i % 4 == 2)
            expect(!memcmp(&packed[visible++], &draws[i].cmd, sizeof(*packed)), "packed order");
    uint64_t digest = r.digest;
    printf("indirect %016" PRIx64 "\n", digest);
    expect(digest == UINT64_C(0x48e7766d4fd60b25), "known command digest");
    expect(zrender_cull_indirect(&r, h, identity, draws, 2048, packed, 2048) &&
           r.digest == digest, "repeat digest");
    expect(zrender_cull_indirect(&r, h, identity, draws, 2048, packed, 1) &&
           r.overflow == 1023 && r.written == 1, "draw overflow");
}

static void check_pyramid(void)
{
    float depth[128 * 64], scratch[4096];
    zrender_hiz h;
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
        for (unsigned i = 0; i < 128 * 64; ++i) {
            float d = i % 128 >= 32 && i % 128 < 96 ? 0.25f : 1;
            depth[i] = reverse ? 1 - d : d;
        }
        expect(zrender_hiz_build(&h, depth, 128, 64, reverse, scratch, 4096), "wall pyramid");
        check_draws(&h);
        expect(zrender_hiz_visible_aabb(&h, identity, (float[]){0,0,-1.1f},
                                        (float[]){0.1f,0.1f,0.8f}), "near crossing");
    }
    float odd[15] = {0};
    odd[14] = 1;
    expect(zrender_hiz_storage(5, 3) == 9, "odd storage");
    expect(!zrender_hiz_build(&h, odd, 5, 3, false, scratch, 8), "short pyramid");
    expect(zrender_hiz_build(&h, odd, 5, 3, false, scratch, 9) &&
           h.levels == 4 && h.data[3][0] == 1, "keep odd edge");
    expect(zrender_hiz_visible_aabb(&h, identity, (float[]){0,0,0},
                                    (float[]){1,1,1}), "edge hole");
}

static void check_rendering(void)
{
    check_clusters();
    check_capacity();
    check_perspective_wall();
    check_pages();
    check_pyramid();
}
