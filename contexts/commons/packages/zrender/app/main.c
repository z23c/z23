/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zrender CLI
 *   zrender selftest
 *     camera, frustum, sort, instancing, raster checksum, HUD layout.
 */

#include "zrender/zrender.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "fail %s\n", msg);
        g_fails++;
    }
}

#include "../tests/render_checks.h"

static int nearf(float a, float b)
{
    float d = a - b;
    if (d < 0.f)
        d = -d;
    return d < 0.0001f;
}

static void fill_node(zui_node *n, int32_t parent, uint8_t dir)
{
    memset(n, 0, sizeof *n);
    n->parent_idx = parent;
    n->dir = dir;
    n->visible = 1;
}

static void selftest_camera(zrender_camera *cam, zrender_frustum *fr, const float eye[3],
                            const float center[3], const float up[3])
{
    float origin[3] = { 0.f, 0.f, 0.f };
    float behind[3] = { 0.f, 0.f, 9.f };
    float side[3] = { -50.f, 0.f, 0.f };
    float farp[3] = { 0.f, 0.f, -80.f };
    float zero[3] = { 0.f, 0.f, 0.f };
    expect(zrender_camera_perspective(cam, 0.9f, 1.f, 0.2f, 30.f, eye, center, up), "camera");
    expect(nearf(cam->view[14], -5.f), "look-at");
    expect(zrender_frustum_from_vp(fr, cam->view_proj), "frustum");
    expect(zrender_frustum_test_sphere(fr, origin, 0.5f) != ZRENDER_CULL_OUT, "visible");
    expect(zrender_frustum_test_sphere(fr, behind, 0.2f) == ZRENDER_CULL_OUT, "behind");
    expect(zrender_frustum_test_sphere(fr, side, 0.2f) == ZRENDER_CULL_OUT, "left");
    expect(zrender_frustum_test_sphere(fr, farp, 0.2f) == ZRENDER_CULL_OUT, "far");
    expect(!zrender_camera_perspective(cam, 0.f, 1.f, 0.2f, 30.f, eye, center, up), "bad fov");
    expect(!zrender_camera_perspective(cam, 0.9f, 1.f, 4.f, 1.f, eye, center, up), "bad near");
    expect(!zrender_camera_perspective(cam, 0.9f, 1.f, 0.2f, 30.f, eye, center, zero), "bad up");
    expect(nearf(cam->view[14], -5.f), "kept");
}

static void selftest_few(zrender_queue *q, zrender_draw_cmd *few, zrender_draw_cmd *scratch)
{
    uint32_t i;
    expect(zrender_queue_init(q, few, 6), "q");
    for (i = 0; i < 3u; i++) {
        zrender_draw_cmd cmd;
        float dist = (i == 0u) ? 1.f : (i == 1u) ? 8.f : 4.f;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = i + 1u;
        cmd.material_id = 3u;
        cmd.instance_count = 1u;
        cmd.sort_key = zrender_make_sort_key(0, 2, 3, zrender_depth_key(dist, 0.f, 10.f, 0));
        zrender_queue_push(q, &cmd);
    }
    for (i = 0; i < 3u; i++) {
        zrender_draw_cmd cmd;
        float dist = (i == 0u) ? 1.f : (i == 1u) ? 8.f : 4.f;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 20u + i;
        cmd.material_id = 4u;
        cmd.instance_count = 1u;
        cmd.sort_key = zrender_make_sort_key(2, 2, 4, zrender_depth_key(dist, 0.f, 10.f, 1));
        zrender_queue_push(q, &cmd);
    }
    expect(zrender_queue_sort(q, scratch), "sort");
    expect(q->cmds[0].mesh_id == 1 && q->cmds[1].mesh_id == 3 && q->cmds[2].mesh_id == 2, "front");
    expect(q->cmds[3].mesh_id == 21 && q->cmds[4].mesh_id == 22 && q->cmds[5].mesh_id == 20, "back");
}

static void selftest_many(zrender_queue *q, zrender_draw_cmd *many, zrender_draw_cmd *scratch)
{
    zrender_batch_ratio ratio;
    uint32_t seq[5] = { 0, 0, 0, 0, 0 };
    uint32_t i;
    expect(zrender_queue_init(q, many, 1000), "many");
    for (i = 0; i < 1000u; i++) {
        uint32_t mat = i % 5u;
        zrender_draw_cmd cmd;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 9u;
        cmd.material_id = mat;
        cmd.instance_offset = seq[mat]++;
        cmd.instance_count = 1u;
        cmd.index_count = 12u;
        cmd.sort_key = zrender_make_sort_key(0, 3, mat, 0);
        zrender_queue_push(q, &cmd);
    }
    expect(zrender_queue_sort(q, scratch), "many sort");
    expect(zrender_queue_batch(q, &ratio), "many batch");
    expect(ratio.before == 1000u && ratio.after == 5u, "five batches");
}

static void selftest_raster(void)
{
    uint8_t pixels[8 * 8 * 4];
    zrender_fb fb = { pixels, 8, 8 };
    uint32_t sum;
    expect(zrender_raster_clear(&fb, 0, 0, 0, 255), "clear");
    expect(zrender_raster_rect(&fb, -1, 1, 3, 2, 10, 20, 30, 255), "rect");
    expect(zrender_raster_triangle_2d(&fb, -4, 0, 2, 7, 9, 2, 0, 0, 255, 255), "tri");
    sum = zrender_fb_checksum(&fb);
    expect(zrender_raster_clear(&fb, 0, 0, 0, 255), "clear2");
    expect(zrender_raster_rect(&fb, -1, 1, 3, 2, 10, 20, 30, 255), "rect2");
    expect(zrender_raster_triangle_2d(&fb, -4, 0, 2, 7, 9, 2, 0, 0, 255, 255), "tri2");
    expect(zrender_fb_checksum(&fb) == sum && sum != 0u, "sum");
}

static void selftest_ui(void)
{
    zui_node nodes[5];
    zui_rect rects[5];
    zui_rect sentinel[1];
    fill_node(&nodes[0], -1, ZUI_DIR_COLUMN);
    nodes[0].padding[0] = nodes[0].padding[1] = nodes[0].padding[2] = nodes[0].padding[3] = 10.f;
    nodes[0].gap = 4.f;
    nodes[0].focusable = 1;
    fill_node(&nodes[1], 0, ZUI_DIR_ROW);
    nodes[1].flex_grow = 1.f;
    nodes[1].gap = 4.f;
    fill_node(&nodes[2], 0, ZUI_DIR_ROW);
    nodes[2].flex_grow = 1.f;
    fill_node(&nodes[3], 1, ZUI_DIR_ROW);
    nodes[3].flex_grow = 1.f;
    nodes[3].focusable = 1;
    fill_node(&nodes[4], 1, ZUI_DIR_ROW);
    nodes[4].width = 30.f;
    nodes[4].focusable = 1;
    expect(zui_layout_compute(nodes, 5, 100.f, 80.f, rects), "layout");
    expect(nearf(rects[1].h, 28.f), "row h");
    expect(nearf(rects[3].w, 46.f), "flex w");
    expect(nearf(rects[4].x, 60.f), "fixed x");
    expect(zui_hit_test(nodes, rects, 5, 70.f, 20.f) == 4, "hit");
    expect(zui_focus_next(nodes, 5, 0) == 3, "focus");
    sentinel[0].x = sentinel[0].y = sentinel[0].w = sentinel[0].h = 3.5f;
    nodes[0].width = nanf("");
    expect(!zui_layout_compute(nodes, 1, 10.f, 10.f, sentinel), "nan");
    expect(sentinel[0].w == 3.5f, "untouched");
}

static void selftest_bench(zrender_camera *cam, zrender_frustum *fr, const float eye[3],
                           const float center[3], const float up[3])
{
    static zrender_draw_cmd bench_cmds[10000];
    static zrender_draw_cmd bench_scratch[10000];
    static zui_node bench_nodes[1000];
    static zui_rect bench_rects[1000];
    zrender_queue q;
    zrender_batch_ratio ratio;
    uint32_t i, visible = 0;
    uint32_t bseq[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    clock_t t0, t1;
    unsigned long long us;
    expect(zrender_camera_perspective(cam, 1.0f, 1.5f, 0.1f, 80.f, eye, center, up), "bcam");
    expect(zrender_frustum_from_vp(fr, cam->view_proj), "bfr");
    expect(zrender_queue_init(&q, bench_cmds, 10000), "bq");
    t0 = clock();
    for (i = 0; i < 10000u; i++) {
        float c[3];
        zrender_draw_cmd cmd;
        c[0] = (float)((int)(i % 40u) - 20);
        c[1] = (float)((int)((i / 40u) % 25u) - 12);
        c[2] = (float)((int)(i % 15u) - 2);
        if (zrender_frustum_test_sphere(fr, c, 0.35f) != ZRENDER_CULL_OUT)
            visible++;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 1u;
        cmd.material_id = i % 8u;
        cmd.instance_offset = bseq[i % 8u]++;
        cmd.instance_count = 1u;
        cmd.sort_key = zrender_make_sort_key(0, 1, cmd.material_id, 0);
        zrender_queue_push(&q, &cmd);
    }
    zrender_queue_sort(&q, bench_scratch);
    zrender_queue_batch(&q, &ratio);
    t1 = clock();
    us = (unsigned long long)(t1 - t0) * 1000000ull / (unsigned long long)CLOCKS_PER_SEC;
    printf("bench cull-sort-batch 10000 %llu.%03llu ms visible %u draws %u\n", us / 1000ull,
           us % 1000ull, visible, ratio.after);
    for (i = 0; i < 1000u; i++) {
        fill_node(&bench_nodes[i], i == 0u ? -1 : (int32_t)((i - 1u) / 4u), ZUI_DIR_ROW);
        bench_nodes[i].flex_grow = i == 0u ? 0.f : 1.f;
        bench_nodes[i].gap = 2.f;
        bench_nodes[i].focusable = 1;
    }
    t0 = clock();
    expect(zui_layout_compute(bench_nodes, 1000, 800.f, 600.f, bench_rects), "ui bench");
    t1 = clock();
    us = (unsigned long long)(t1 - t0) * 1000000ull / (unsigned long long)CLOCKS_PER_SEC;
    printf("bench ui-layout 1000 %llu.%03llu ms\n", us / 1000ull, us % 1000ull);
    expect(visible > 0u, "bench visible");
    expect(ratio.before == 10000u && ratio.after == 8u, "bench counts");
}

static void selftest(void)
{
    zrender_camera cam;
    zrender_frustum fr;
    zrender_draw_cmd few[6];
    zrender_draw_cmd few_scratch[6];
    static zrender_draw_cmd many[1000];
    static zrender_draw_cmd many_scratch[1000];
    zrender_queue q;
    float eye[3] = { 0.f, 0.f, 5.f };
    float center[3] = { 0.f, 0.f, 0.f };
    float up[3] = { 0.f, 1.f, 0.f };
    selftest_camera(&cam, &fr, eye, center, up);
    selftest_few(&q, few, few_scratch);
    selftest_many(&q, many, many_scratch);
    selftest_raster();
    selftest_ui();
    selftest_bench(&cam, &fr, eye, center, up);
    check_rendering();
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0) {
        selftest();
        if (g_fails) {
            fprintf(stderr, "zrender selftest failed %d\n", g_fails);
            return 1;
        }
        printf("zrender selftest ok\n");
        return 0;
    }
    fprintf(stderr, "usage: zrender selftest\n");
    return 2;
}
