/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "scenario.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

#define CAP 40u

struct fixture {
    struct zl_node nodes[CAP];
    struct zl_rect rects[CAP];
    struct zl_rect clips[CAP];
    struct zl_tree tree;
};

static void setup(struct fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(zl_tree_init(&f->tree, f->nodes, f->rects, f->clips, CAP));
}

static uint32_t add(struct fixture *f, uint32_t parent, struct zl_style style)
{
    uint32_t id = ZL_NO_NODE;
    assert(zl_tree_add_node(&f->tree, parent, &style, &id));
    return id;
}

static void rect_is(struct zl_rect r, float x, float y, float w, float h)
{
    assert(fabsf(r.x - x) < .001f && fabsf(r.y - y) < .001f);
    assert(fabsf(r.w - w) < .001f && fabsf(r.h - h) < .001f);
}

static void unchanged(const struct fixture *f, const unsigned char *before)
{
    assert(memcmp(f, before, sizeof *f) == 0);
}

static void test_init_reject(void)
{
    struct fixture f;
    setup(&f);
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    assert(!zl_tree_init(NULL, f.nodes, f.rects, f.clips, CAP));
    assert(!zl_tree_init(&f.tree, f.nodes, f.rects, f.clips, 0));
    assert(!zl_tree_init(&f.tree, f.nodes, f.rects, f.clips, CAP + 1));
    assert(!zl_tree_init(&f.tree, (struct zl_node *)f.rects, f.rects, f.clips, CAP));
    unchanged(&f, before);
    assert(!zl_tree_solve(&f.tree, 10.f, 10.f));
    unchanged(&f, before);
    uint32_t id = 77;
    assert(!zl_tree_add_node(&f.tree, 0, &(struct zl_style){0}, &id) && id == 77);
    unchanged(&f, before);
    assert(!zl_tree_add_node(&f.tree, ZL_NO_PARENT, &(struct zl_style){0}, NULL));
    assert(!zl_tree_add_node(&f.tree, ZL_NO_PARENT, &(struct zl_style){0},
                             (uint32_t *)&f.tree.count));
    unchanged(&f, before);
    assert(zl_tree_add_node(&f.tree, ZL_NO_PARENT, &(struct zl_style){0}, &id) && id == 0);
    memcpy(before, &f, sizeof f);
    id = 88;
    assert(!zl_tree_add_node(&f.tree, ZL_NO_PARENT, &(struct zl_style){0}, &id));
    assert(!zl_tree_add_node(&f.tree, 99, &(struct zl_style){0}, &id) && id == 88);
    unchanged(&f, before);
}

static void test_style_reject(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    struct zl_style bad[10] = {{0}};
    bad[0].pad[ZL_LEFT] = -1.f;
    bad[1].gap = -1.f;
    bad[2].flex_grow = -1.f;
    bad[3].flex_shrink = -1.f;
    bad[4].min_w = 10.f;
    bad[4].max_w = 9.f;
    bad[5].width = NAN;
    bad[6].margin[ZL_TOP] = INFINITY;
    bad[7].direction = (enum zl_direction)-1;
    bad[8].align = (enum zl_align)99;
    bad[9].flags = 1u << 31;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        unsigned char before[sizeof f];
        memcpy(before, &f, sizeof f);
        uint32_t id = 123;
        assert(!zl_tree_add_node(&f.tree, 0, &bad[i], &id) && id == 123);
        unchanged(&f, before);
    }
    uint32_t id = add(&f, 0, (struct zl_style){.width = -1.f, .height = -1.f});
    assert(id == 1 && zl_tree_solve(&f.tree, 0.001f, 0.001f));
}

static void test_depth_capacity(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    for (uint32_t i = 1; i <= ZL_MAX_DEPTH; ++i)
        assert(add(&f, i - 1, (struct zl_style){0}) == i);
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    uint32_t id = 55;
    assert(!zl_tree_add_node(&f.tree, ZL_MAX_DEPTH, &(struct zl_style){0}, &id));
    assert(id == 55);
    unchanged(&f, before);
    for (uint32_t i = ZL_MAX_DEPTH + 1; i < CAP; ++i)
        assert(add(&f, 0, (struct zl_style){0}) == i);
    memcpy(before, &f, sizeof f);
    assert(!zl_tree_add_node(&f.tree, 0, &(struct zl_style){0}, &id) && id == 55);
    unchanged(&f, before);
}

static void test_grow(void)
{
    struct fixture f;
    setup(&f);
    struct zl_style root = {.align = ZL_ALIGN_CENTER, .gap = 10.f};
    for (size_t i = 0; i < 4; ++i)
        root.pad[i] = 10.f;
    (void)add(&f, ZL_NO_PARENT, root);
    struct zl_style s = {.width = 50.f, .height = 20.f, .flex_grow = 1.f, .max_w = 100.f};
    (void)add(&f, 0, s);
    s.flex_grow = 2.f;
    s.max_w = 0.f;
    (void)add(&f, 0, s);
    s = (struct zl_style){.width = 20.f, .height = 20.f};
    (void)add(&f, 0, s);
    assert(zl_tree_solve(&f.tree, 400.f, 120.f));
    rect_is(f.rects[0], 0, 0, 400, 120);
    rect_is(f.rects[1], 10, 50, 100, 20);
    rect_is(f.rects[2], 120, 50, 240, 20);
    rect_is(f.rects[3], 370, 50, 20, 20);
}

static void test_shrink(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    struct zl_style s = {.width = 100.f, .height = 20.f, .min_w = 90.f, .flex_shrink = 1.f};
    (void)add(&f, 0, s);
    s.min_w = 0.f;
    (void)add(&f, 0, s);
    assert(zl_tree_solve(&f.tree, 100.f, 40.f));
    rect_is(f.rects[1], 0, 0, 90, 20);
    rect_is(f.rects[2], 90, 0, 10, 20);
}

static void test_justify_snap(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    for (uint32_t i = 1; i <= 2; ++i)
        assert(add(&f, 0, (struct zl_style){.width = 20.f, .height = 10.f}) == i);
    static const float expected[5][2] = {{0,20}, {30,50}, {60,80}, {0,80}, {15,65}};
    for (unsigned mode = 0; mode < 5; ++mode) {
        f.nodes[0].style.justify = (enum zl_justify)mode;
        assert(zl_tree_solve(&f.tree, 100.f, 20.f));
        assert(fabsf(f.rects[1].x - expected[mode][0]) < .001f);
        assert(fabsf(f.rects[2].x - expected[mode][1]) < .001f);
    }
    f.nodes[0].style.justify = ZL_JUSTIFY_CENTER;
    f.tree.pixel_snap = true;
    assert(zl_tree_solve(&f.tree, 101.f, 20.f));
    rect_is(f.rects[1], 31, 0, 20, 10);
    rect_is(f.rects[2], 51, 0, 20, 10);
}

static void test_paint_focus(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){.flags = ZL_FLAG_CLIP});
    struct zl_style s = {.width = 100.f, .height = 100.f,
                         .flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST};
    (void)add(&f, 0, s);
    s.height = 10.f;
    s.margin[ZL_LEFT] = -100.f;
    (void)add(&f, 0, s);
    s = (struct zl_style){.width = 50.f, .height = 50.f,
                          .flags = ZL_FLAG_FOCUSABLE | ZL_FLAG_HIT_TEST};
    (void)add(&f, 1, s);
    assert(zl_tree_solve(&f.tree, 200.f, 150.f));
    uint32_t id = 90;
    assert(zl_hit_test(&f.tree, 25.f, 5.f, &id) && id == 2);
    assert(zl_hit_test(&f.tree, 25.f, 25.f, &id) && id == 3);
    assert(!zl_hit_test(&f.tree, 250.f, 25.f, &id) && id == 3);
    id = ZL_NO_NODE;
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 1);
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 3);
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 2);
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 1);
    assert(zl_focus_next(&f.tree, id, true, &id) && id == 2);
    f.nodes[2].style.flags |= ZL_FLAG_HIDDEN;
    assert(zl_tree_solve(&f.tree, 200.f, 150.f));
    rect_is(f.rects[2], 0, 0, 0, 0);
    assert(zl_hit_test(&f.tree, 25.f, 5.f, &id) && id == 3);
    id = 1;
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 3);
    assert(zl_focus_next(&f.tree, id, false, &id) && id == 1);
}

static void test_no_focus_hidden_subtree(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){.flags = ZL_FLAG_HIDDEN});
    (void)add(&f, 0, (struct zl_style){.flags = ZL_FLAG_FOCUSABLE});
    uint32_t id = 912;
    assert(!zl_focus_next(&f.tree, ZL_NO_NODE, false, &id) && id == 912);
    assert(!zl_focus_next(&f.tree, 0, false, &id) && id == 912);
    assert(!zl_focus_next(&f.tree, 8, false, &id) && id == 912);
}

static void test_atomic_solve(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    (void)add(&f, 0, (struct zl_style){.width = 10.f, .height = 10.f});
    assert(zl_tree_solve(&f.tree, 20.f, 20.f));
    const float bad_viewports[] = {-1.f, NAN, INFINITY};
    for (size_t i = 0; i < 3; ++i) {
        unsigned char before[sizeof f];
        memcpy(before, &f, sizeof f);
        assert(!zl_tree_solve(&f.tree, bad_viewports[i], 20.f));
        unchanged(&f, before);
    }
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    f.nodes[0].style.pad[ZL_TOP] = NAN;
    memcpy(before, &f, sizeof f);
    assert(!zl_tree_solve(&f.tree, 20.f, 20.f));
    unchanged(&f, before);
    f.nodes[0].style.pad[ZL_TOP] = 0.f;
    f.nodes[1].parent = 1;
    memcpy(before, &f, sizeof f);
    assert(!zl_tree_solve(&f.tree, 20.f, 20.f));
    unchanged(&f, before);
    f.nodes[1].parent = 0;
    f.tree.rects = (struct zl_rect *)f.nodes;
    memcpy(before, &f, sizeof f);
    assert(!zl_tree_solve(&f.tree, 20.f, 20.f));
    unchanged(&f, before);
}

static void test_digest(void)
{
    struct fixture f;
    setup(&f);
    (void)add(&f, ZL_NO_PARENT, (struct zl_style){0});
    (void)add(&f, 0, (struct zl_style){.width = 10.f, .height = 10.f});
    assert(zl_tree_solve(&f.tree, 20.f, 20.f));
    uint64_t digest = zl_tree_digest(&f.tree);
    assert(digest != 0);
    f.rects[0].x = -0.0f;
    f.clips[0].x = -0.0f;
    assert(zl_tree_digest(&f.tree) == digest);
    f.rects[1].w += .125f;
    assert(zl_tree_digest(&f.tree) != digest);
    f.rects[1].w = NAN;
    assert(zl_tree_digest(&f.tree) == 0);
    uint32_t id = 44;
    assert(!zl_hit_test(&f.tree, NAN, 0.f, &id) && id == 44);
}

static void test_golden(void)
{
    uint64_t digest = 0;
    assert(zlayout_scenario(&digest));
    printf("zlayout golden: %016" PRIx64 "\n", digest);
    assert(digest == UINT64_C(0x508e29fd0cf5afb9));
}

int main(void)
{
    test_init_reject();
    test_style_reject();
    test_depth_capacity();
    test_grow();
    test_shrink();
    test_justify_snap();
    test_paint_focus();
    test_no_focus_hidden_subtree();
    test_atomic_solve();
    test_digest();
    test_golden();
    return 0;
}
