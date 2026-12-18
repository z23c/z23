/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: camera, cull, sort, batch, raster, and HUD layout checks. */

#include "zrender/zrender.h"

#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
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

#include "camera_checks.h"
#include "render_checks.h"

static void test_ui_bounds(void)
{
    zui_node nodes[3];
    zui_rect rects[3];
    zui_node one;
    zui_rect sent;
    uint32_t i;
    fill_node(&nodes[0], -1, ZUI_DIR_ROW);
    fill_node(&nodes[1], 0, ZUI_DIR_ROW);
    nodes[1].width = 10.f;
    nodes[1].min_w = 40.f;
    nodes[1].flex_grow = 0.f;
    expect(zui_layout_compute(nodes, 2, 200.f, 40.f, rects), "min before");
    expect(nearf(rects[1].w, 40.f), "raised to min_w");
    nodes[1].flex_grow = 1.f;
    nodes[1].max_w = 50.f;
    expect(zui_layout_compute(nodes, 2, 200.f, 40.f, rects), "max after");
    expect(nearf(rects[1].w, 50.f), "clamped to max_w");
    fill_node(&nodes[0], -1, ZUI_DIR_ROW);
    nodes[0].width = 100.f;
    nodes[0].max_w = 50.f;
    expect(zui_layout_compute(nodes, 1, 200.f, 40.f, rects), "root max");
    expect(nearf(rects[0].w, 50.f), "root clamped to max_w");
    fill_node(&nodes[0], -1, ZUI_DIR_ROW);
    nodes[0].gap = FLT_MAX;
    fill_node(&nodes[1], 0, ZUI_DIR_ROW);
    nodes[1].width = FLT_MAX;
    fill_node(&nodes[2], 0, ZUI_DIR_ROW);
    nodes[2].width = 1.f;
    for (i = 0; i < 3u; i++)
        rects[i].x = rects[i].y = rects[i].w = rects[i].h = 4.5f;
    expect(!zui_layout_compute(nodes, 3, 100.f, 20.f, rects), "late overflow");
    expect(rects[0].x == 4.5f && rects[1].w == 4.5f && rects[2].h == 4.5f, "late untouched");
    memset(&one, 0, sizeof one);
    one.parent_idx = -1;
    one.dir = ZUI_DIR_ROW;
    one.visible = 1;
    sent.x = sent.y = sent.w = sent.h = 8.f;
    expect(!zui_layout_compute(&one, (uint32_t)INT32_MAX + 1u, 1.f, 1.f, &sent), "count cap");
    expect(sent.x == 8.f && sent.h == 8.f, "count untouched");
}

static void test_sort_batch(void)
{
    zrender_draw_cmd cmds[8];
    zrender_draw_cmd scratch[8];
    zrender_queue q;
    zrender_batch_ratio ratio;
    uint32_t i;
    expect(zrender_queue_init(&q, cmds, 8), "init");
    for (i = 0; i < 3u; i++) {
        float dist = (i == 0) ? 2.f : (i == 1) ? 9.f : 5.f;
        zrender_draw_cmd cmd;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = i + 1u;
        cmd.material_id = 1u;
        cmd.instance_count = 1u;
        cmd.sort_key = zrender_make_sort_key(0, 1, 1, zrender_depth_key(dist, 0.f, 10.f, 0));
        expect(zrender_queue_push(&q, &cmd), "push opaque");
    }
    for (i = 0; i < 3u; i++) {
        float dist = (i == 0) ? 2.f : (i == 1) ? 9.f : 5.f;
        zrender_draw_cmd cmd;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 10u + i;
        cmd.material_id = 2u;
        cmd.instance_count = 1u;
        cmd.sort_key = zrender_make_sort_key(1, 1, 2, zrender_depth_key(dist, 0.f, 10.f, 1));
        expect(zrender_queue_push(&q, &cmd), "push trans");
    }
    expect(zrender_queue_sort(&q, scratch), "sort");
    expect(q.cmds[0].mesh_id == 1 && q.cmds[1].mesh_id == 3 && q.cmds[2].mesh_id == 2, "opaque order");
    expect(q.cmds[3].mesh_id == 11 && q.cmds[4].mesh_id == 12 && q.cmds[5].mesh_id == 10,
           "transparent order");
    expect(zrender_queue_batch(&q, &ratio) && ratio.before == 6 && ratio.after == 6, "no batch");
}

static void test_instance_batch(void)
{
    static zrender_draw_cmd cmds[1000];
    static zrender_draw_cmd scratch[1000];
    zrender_queue q;
    zrender_batch_ratio ratio;
    uint32_t seq[5] = { 0, 0, 0, 0, 0 };
    uint32_t i;
    expect(zrender_queue_init(&q, cmds, 1000), "batch init");
    for (i = 0; i < 1000u; i++) {
        uint32_t mat = i % 5u;
        zrender_draw_cmd cmd;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 7u;
        cmd.material_id = mat;
        cmd.instance_offset = seq[mat]++;
        cmd.instance_count = 1u;
        cmd.first_index = 0u;
        cmd.index_count = 36u;
        cmd.flags = 2u;
        cmd.sort_key = zrender_make_sort_key(0, 4, mat, 0);
        expect(zrender_queue_push(&q, &cmd), "batch push");
    }
    expect(zrender_queue_sort(&q, scratch), "batch sort");
    expect(zrender_queue_batch(&q, &ratio), "batch");
    expect(ratio.before == 1000u && ratio.after == 5u, "1000 to 5");
    expect(q.count == 5u && q.cmds[0].instance_count == 200u, "instance count");
}

static void test_raster(void)
{
    uint8_t a[8 * 8 * 4];
    uint8_t b[8 * 8 * 4];
    zrender_fb fa = { a, 8, 8 };
    zrender_fb fb = { b, 8, 8 };
    uint32_t sum_a, sum_b;
    expect(zrender_raster_clear(&fa, 0, 0, 0, 255), "clear");
    expect(zrender_raster_clear(&fb, 0, 0, 0, 255), "clear b");
    expect(zrender_fb_checksum(&fa) == zrender_fb_checksum(&fb), "clear sum");
    expect(zrender_raster_rect(&fa, -2, -2, 4, 4, 255, 0, 0, 255), "rect");
    expect(a[0] == 255 && a[1] == 0 && a[3] == 255, "clipped rect pixel");
    expect(a[(7u * 8u + 7u) * 4u] == 0, "untouched");
    expect(zrender_raster_triangle_2d(&fa, -20, 7, 3, -5, 30, 7, 0, 255, 0, 255), "tri");
    expect(zrender_raster_rect(&fb, -2, -2, 4, 4, 255, 0, 0, 255), "rect b");
    expect(zrender_raster_triangle_2d(&fb, -20, 7, 3, -5, 30, 7, 0, 255, 0, 255), "tri b");
    sum_a = zrender_fb_checksum(&fa);
    sum_b = zrender_fb_checksum(&fb);
    expect(sum_a == sum_b && sum_a != 0u, "checksum");
    expect(zrender_raster_triangle_2d(&fa, 1, 1, 2, 1, 4, 1, 9, 9, 9, 9), "degenerate");
}

static void test_ui(void)
{
    zui_node nodes[5];
    zui_rect rects[5];
    zui_node bad[2];
    zui_rect sentinel[2];
    uint32_t i;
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
    expect(nearf(rects[0].w, 100.f) && nearf(rects[0].h, 80.f), "root");
    expect(nearf(rects[1].x, 10.f) && nearf(rects[1].y, 10.f), "row origin");
    expect(nearf(rects[1].w, 80.f) && nearf(rects[1].h, 28.f), "row size");
    expect(nearf(rects[2].y, 42.f) && nearf(rects[2].h, 28.f), "second row");
    expect(nearf(rects[3].x, 10.f) && nearf(rects[3].w, 46.f) && nearf(rects[3].h, 28.f), "flex child");
    expect(nearf(rects[4].x, 60.f) && nearf(rects[4].w, 30.f), "fixed child");
    expect(zui_hit_test(nodes, rects, 5, 61.f, 12.f) == 4, "top hit");
    expect(zui_hit_test(nodes, rects, 5, 12.f, 50.f) == 2, "lower row");
    expect(zui_hit_test(nodes, rects, 5, -1.f, -1.f) == -1, "miss");
    nodes[4].visible = 0;
    expect(zui_hit_test(nodes, rects, 5, 61.f, 12.f) == 1, "hidden child");
    expect(zui_focus_next(nodes, 5, -1) == 0, "focus root");
    expect(zui_focus_next(nodes, 5, 0) == 3, "skip row");
    expect(zui_focus_next(nodes, 5, 3) == 0, "wrap hidden");
    for (i = 0; i < 2u; i++) {
        sentinel[i].x = sentinel[i].y = sentinel[i].w = sentinel[i].h = 1.25f;
        fill_node(&bad[i], -1, ZUI_DIR_ROW);
    }
    bad[0].width = nanf("");
    expect(!zui_layout_compute(bad, 1, 10.f, 10.f, sentinel), "nan");
    expect(sentinel[0].x == 1.25f && sentinel[0].w == 1.25f, "nan untouched");
    bad[0].width = 0.f;
    bad[0].parent_idx = 0;
    bad[1].parent_idx = 0;
    expect(!zui_layout_compute(bad, 2, 10.f, 10.f, sentinel), "cycle");
    expect(sentinel[0].y == 1.25f && sentinel[1].h == 1.25f, "cycle untouched");
}

static void bench(void)
{
    static zrender_draw_cmd cmds[10000];
    static zrender_draw_cmd scratch[10000];
    static zui_node nodes[1000];
    static zui_rect rects[1000];
    zrender_camera cam;
    zrender_frustum fr;
    zrender_queue q;
    zrender_batch_ratio ratio;
    float eye[3] = { 0.f, 0.f, 8.f };
    float center[3] = { 0.f, 0.f, 0.f };
    float up[3] = { 0.f, 1.f, 0.f };
    clock_t t0, t1;
    uint32_t i, visible = 0;
    uint32_t seq[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    unsigned long long us;
    expect(zrender_camera_perspective(&cam, 1.0f, 1.6f, 0.1f, 100.f, eye, center, up), "bench cam");
    expect(zrender_frustum_from_vp(&fr, cam.view_proj), "bench fr");
    expect(zrender_queue_init(&q, cmds, 10000), "bench q");
    t0 = clock();
    for (i = 0; i < 10000u; i++) {
        float c[3];
        zrender_draw_cmd cmd;
        c[0] = (float)((int)(i % 50u) - 25);
        c[1] = (float)((int)((i / 50u) % 20u) - 10);
        c[2] = (float)((int)(i % 30u) - 5);
        if (zrender_frustum_test_sphere(&fr, c, 0.4f) != ZRENDER_CULL_OUT)
            visible++;
        memset(&cmd, 0, sizeof cmd);
        cmd.mesh_id = 1u;
        cmd.material_id = i % 8u;
        cmd.instance_offset = seq[i % 8u]++;
        cmd.instance_count = 1u;
        cmd.index_count = 3u;
        cmd.sort_key = zrender_make_sort_key(0u, 1u, cmd.material_id, 0u);
        zrender_queue_push(&q, &cmd);
    }
    zrender_queue_sort(&q, scratch);
    zrender_queue_batch(&q, &ratio);
    t1 = clock();
    us = (unsigned long long)(t1 - t0) * 1000000ull / (unsigned long long)CLOCKS_PER_SEC;
    fprintf(stderr, "bench cull-sort-batch 10000 %llu.%03llu ms visible %u draws %u\n", us / 1000ull,
           us % 1000ull, visible, ratio.after);
    for (i = 0; i < 1000u; i++) {
        fill_node(&nodes[i], i == 0u ? -1 : 0, ZUI_DIR_COLUMN);
        if (i > 0u) {
            nodes[i].parent_idx = (int32_t)((i - 1u) / 4u);
            nodes[i].flex_grow = 1.f;
            nodes[i].dir = (i & 1u) ? ZUI_DIR_ROW : ZUI_DIR_COLUMN;
        }
        nodes[i].gap = 1.f;
        nodes[i].focusable = 1u;
    }
    t0 = clock();
    expect(zui_layout_compute(nodes, 1000, 1280.f, 720.f, rects), "bench ui");
    t1 = clock();
    us = (unsigned long long)(t1 - t0) * 1000000ull / (unsigned long long)CLOCKS_PER_SEC;
    fprintf(stderr, "bench ui-layout 1000 %llu.%03llu ms\n", us / 1000ull, us % 1000ull);
    expect(visible > 0u && ratio.before == 10000u && ratio.after == 8u, "bench reduced");
}

int main(void)
{
    test_camera();
    test_camera_guards();
    test_depth_extremes();
    test_sort_batch();
    test_queue_guards();
    test_instance_batch();
    test_raster();
    test_raster_pixels();
    test_ui();
    test_ui_bounds();
    bench();
    check_rendering();
    if (g_fails) {
        fprintf(stderr, "%d failed\n", g_fails);
        return 1;
    }
    printf("ok\n");
    return 0;
}
