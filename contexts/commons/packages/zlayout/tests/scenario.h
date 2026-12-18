/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZL_SCENARIO_H
#define ZL_SCENARIO_H

#include "zlayout/zlayout.h"

#include <math.h>
#include <string.h>

#define ZL_DEMO_CAPACITY 24u

struct zl_demo {
    struct zl_node nodes[ZL_DEMO_CAPACITY];
    struct zl_rect rects[ZL_DEMO_CAPACITY];
    struct zl_rect clips[ZL_DEMO_CAPACITY];
    struct zl_tree tree;
};

static struct zl_style zl_demo_style(float width, float height)
{
    return (struct zl_style){.width = width, .height = height};
}

static uint32_t zl_demo_add(struct zl_demo *demo, uint32_t parent, struct zl_style style)
{
    uint32_t id = ZL_NO_NODE;
    (void)zl_tree_add_node(&demo->tree, parent, &style, &id);
    return id;
}

static void zl_demo_build(struct zl_demo *demo)
{
    memset(demo, 0, sizeof *demo);
    (void)zl_tree_init(&demo->tree, demo->nodes, demo->rects, demo->clips,
                       ZL_DEMO_CAPACITY);
    struct zl_style s = zl_demo_style(0.f, 0.f);
    s.direction = ZL_DIR_COLUMN;
    s.align = ZL_ALIGN_STRETCH;
    s.flags = ZL_FLAG_CLIP;
    (void)zl_demo_add(demo, ZL_NO_PARENT, s);

    s = zl_demo_style(0.f, 56.f);
    s.align = ZL_ALIGN_CENTER;
    s.gap = 12.f;
    s.pad[ZL_RIGHT] = s.pad[ZL_LEFT] = 16.f;
    (void)zl_demo_add(demo, 0, s);
    s = zl_demo_style(180.f, 32.f);
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 1, s);
    s = zl_demo_style(0.f, 1.f);
    s.flex_grow = 1.f;
    (void)zl_demo_add(demo, 1, s);
    s = zl_demo_style(92.f, 32.f);
    s.flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 1, s);
    (void)zl_demo_add(demo, 1, s);

    s = zl_demo_style(0.f, 0.f);
    s.flex_grow = 1.f;
    s.align = ZL_ALIGN_STRETCH;
    (void)zl_demo_add(demo, 0, s);
    s = zl_demo_style(220.f, 0.f);
    s.direction = ZL_DIR_COLUMN;
    s.align = ZL_ALIGN_STRETCH;
    s.gap = 8.f;
    s.pad[ZL_TOP] = s.pad[ZL_RIGHT] = s.pad[ZL_BOTTOM] = s.pad[ZL_LEFT] = 12.f;
    (void)zl_demo_add(demo, 6, s);
    s = zl_demo_style(0.f, 28.f);
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 7, s);
    s.height = 36.f;
    s.flags |= ZL_FLAG_FOCUSABLE;
    (void)zl_demo_add(demo, 7, s);
    s.flags |= ZL_FLAG_HIDDEN;
    (void)zl_demo_add(demo, 7, s);

    s = zl_demo_style(0.f, 0.f);
    s.direction = ZL_DIR_COLUMN;
    s.flex_grow = 1.f;
    s.gap = 10.f;
    s.scroll_y = 80.f;
    s.flags = ZL_FLAG_CLIP | ZL_FLAG_HIT_TEST;
    s.pad[ZL_TOP] = s.pad[ZL_RIGHT] = s.pad[ZL_BOTTOM] = s.pad[ZL_LEFT] = 12.f;
    (void)zl_demo_add(demo, 6, s);
    s = zl_demo_style(0.f, 120.f);
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 11, s);
    s.height = 160.f;
    s.gap = 8.f;
    s.pad[ZL_TOP] = s.pad[ZL_RIGHT] = s.pad[ZL_BOTTOM] = s.pad[ZL_LEFT] = 8.f;
    (void)zl_demo_add(demo, 11, s);
    s = zl_demo_style(200.f, 100.f);
    s.flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 13, s);
    s = zl_demo_style(0.f, 100.f);
    s.flex_grow = 1.f;
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 11 + 2, s);
    s = zl_demo_style(0.f, 300.f);
    s.flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 11, s);

    s = zl_demo_style(300.f, 0.f);
    s.direction = ZL_DIR_COLUMN;
    s.align = ZL_ALIGN_STRETCH;
    s.gap = 10.f;
    s.pad[ZL_TOP] = s.pad[ZL_RIGHT] = s.pad[ZL_BOTTOM] = s.pad[ZL_LEFT] = 16.f;
    (void)zl_demo_add(demo, 6, s);
    s = zl_demo_style(0.f, 28.f);
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 17, s);
    s = zl_demo_style(0.f, 100.f);
    s.direction = ZL_DIR_COLUMN;
    s.pad[ZL_TOP] = s.pad[ZL_RIGHT] = s.pad[ZL_BOTTOM] = s.pad[ZL_LEFT] = 8.f;
    s.flags = ZL_FLAG_CLIP | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 17, s);
    s = zl_demo_style(260.f, 140.f);
    s.flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 19, s);
    s = zl_demo_style(0.f, 36.f);
    s.flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 17, s);
    s = zl_demo_style(0.f, 28.f);
    s.flags = ZL_FLAG_HIT_TEST;
    (void)zl_demo_add(demo, 0, s);
}

static bool zl_demo_queries(struct zl_demo *demo)
{
    uint32_t id = 99;
    float x = demo->rects[4].x + demo->rects[4].w * 0.5f;
    float y = demo->rects[4].y + demo->rects[4].h * 0.5f;
    if (!zl_hit_test(&demo->tree, x, y, &id) || id != 4)
        return false;
    x = demo->rects[11].x + demo->rects[11].w * 0.5f;
    if (zl_hit_test(&demo->tree, x, 20.f, &id) || id != 4)
        return false;
    x = demo->rects[20].x + 20.f;
    y = demo->rects[19].y + 105.f;
    if (zl_hit_test(&demo->tree, x, y, &id) || id != 4)
        return false;
    static const uint32_t order[] = {4, 5, 9, 14, 16, 20, 21};
    id = ZL_NO_NODE;
    for (size_t i = 0; i < sizeof order / sizeof order[0]; ++i)
        if (!zl_focus_next(&demo->tree, id, false, &id) || id != order[i])
            return false;
    if (!zl_focus_next(&demo->tree, id, false, &id) || id != order[0])
        return false;
    return zl_focus_next(&demo->tree, id, true, &id) &&
           id == order[sizeof order / sizeof order[0] - 1];
}

static bool zlayout_scenario(uint64_t *out_digest)
{
    struct zl_demo demo;
    zl_demo_build(&demo);
    if (demo.tree.count != 23 || !zl_tree_solve(&demo.tree, 1280.f, 720.f))
        return false;
    if (fabsf(demo.rects[1].h - 56.f) > .001f ||
        fabsf(demo.rects[6].h - 636.f) > .001f ||
        fabsf(demo.clips[12].y - 56.f) > .001f ||
        fabsf(demo.clips[20].h - 92.f) > .001f)
        return false;
    if (!zl_demo_queries(&demo))
        return false;
    *out_digest = zl_tree_digest(&demo.tree);
    return *out_digest != 0;
}

#endif
