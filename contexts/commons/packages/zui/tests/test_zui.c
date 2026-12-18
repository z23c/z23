/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zui/zui.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool near(float a, float b)
{
    return fabsf(a - b) < .001f;
}

static void rect_is(struct zui_rect rect, float x, float y, float w, float h)
{
    assert(near(rect.x, x));
    assert(near(rect.y, y));
    assert(near(rect.w, w));
    assert(near(rect.h, h));
}

static void tree_capacity_test(void)
{
    struct zui_tree tree;
    zui_tree_init(NULL);
    zui_tree_init(&tree);
    assert(tree.count == 0);
    assert(zui_add(NULL, ZUI_NONE, ZUI_PANEL) == ZUI_NONE);
    assert(zui_add(&tree, 0, ZUI_PANEL) == ZUI_NONE);
    assert(zui_add(&tree, ZUI_NONE, ZUI_PANEL) == 0);
    assert(zui_add(&tree, 0, ZUI_LABEL) == 1);
    assert(zui_add(&tree, 1, ZUI_BUTTON) == ZUI_NONE);
    assert(zui_set_text(&tree, 1, "abc"));
    assert(!zui_set_text(&tree, 1, NULL));
    assert(!zui_set_text(&tree, 9, "abc"));
    for (size_t i = tree.count; i < ZUI_MAX_NODES; ++i)
        assert(zui_add(&tree, 0, ZUI_LABEL) == (int32_t)i);
    assert(zui_add(&tree, 0, ZUI_LABEL) == ZUI_NONE);
    assert(tree.count == ZUI_MAX_NODES);

    struct zui_tree bad;
    zui_tree_init(&bad);
    assert(zui_add(&bad, ZUI_NONE, ZUI_CONTAINER) == 0);
    assert(zui_add(&bad, 0, ZUI_BUTTON) == 1);
    bad.nodes[1].parent = 1;
    assert(!zui_layout(&bad, 100.f, 100.f));
    bad.nodes[1].parent = 0;
    bad.nodes[0].preferred_w = NAN;
    assert(!zui_layout(&bad, 100.f, 100.f));
    bad.nodes[0].preferred_w = 0.f;
    assert(!zui_layout(&bad, INFINITY, 100.f));
    assert(!zui_layout(NULL, 100.f, 100.f));

    struct zui_tree overflow;
    zui_tree_init(&overflow);
    assert(zui_add(&overflow, ZUI_NONE, ZUI_LABEL) == 0);
    overflow.count = ZUI_MAX_NODES + 1;
    assert(!zui_set_text(&overflow, 0, "malformed"));
    assert(!zui_set_text(&overflow, (int32_t)ZUI_MAX_NODES, "malformed"));
    overflow.count = 1;
    assert(zui_set_text(&overflow, 0, "ok"));
}

static void depth_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    assert(zui_add(&tree, ZUI_NONE, ZUI_PANEL) == 0);
    for (int32_t i = 1; i < ZUI_MAX_DEPTH; ++i)
        assert(zui_add(&tree, i - 1, ZUI_PANEL) == i);
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(zui_add(&tree, ZUI_MAX_DEPTH - 1, ZUI_PANEL) == ZUI_MAX_DEPTH);
    assert(!zui_layout(&tree, 100.f, 100.f));
}

static void row_flex_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    tree.nodes[root].direction = ZUI_ROW;
    tree.nodes[root].align = ZUI_ALIGN_CENTER;
    tree.nodes[root].gap = 10.f;
    for (size_t i = 0; i < 4; ++i)
        tree.nodes[root].padding[i] = 10.f;
    int32_t a = zui_add(&tree, root, ZUI_BUTTON);
    int32_t b = zui_add(&tree, root, ZUI_BUTTON);
    int32_t c = zui_add(&tree, root, ZUI_BUTTON);
    tree.nodes[a].preferred_w = 50.f;
    tree.nodes[a].preferred_h = 20.f;
    tree.nodes[a].flex_grow = 1.f;
    tree.nodes[a].max_w = 100.f;
    tree.nodes[b].preferred_w = 50.f;
    tree.nodes[b].preferred_h = 20.f;
    tree.nodes[b].flex_grow = 2.f;
    tree.nodes[c].preferred_w = 20.f;
    tree.nodes[c].preferred_h = 20.f;
    assert(zui_layout(&tree, 400.f, 120.f));
    rect_is(tree.nodes[root].rect, 0.f, 0.f, 400.f, 120.f);
    rect_is(tree.nodes[a].rect, 10.f, 50.f, 100.f, 20.f);
    rect_is(tree.nodes[b].rect, 120.f, 50.f, 240.f, 20.f);
    rect_is(tree.nodes[c].rect, 370.f, 50.f, 20.f, 20.f);
    assert(near(tree.nodes[root].content.w, 380.f));
}

static void flex_weight_precision_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    tree.nodes[root].direction = ZUI_ROW;
    int32_t heavy = zui_add(&tree, root, ZUI_LABEL);
    int32_t light = zui_add(&tree, root, ZUI_LABEL);
    tree.nodes[heavy].preferred_w = 10.f;
    tree.nodes[heavy].preferred_h = 10.f;
    tree.nodes[heavy].flex_grow = 1000000.f;
    tree.nodes[heavy].max_w = 20.f;
    tree.nodes[light].preferred_w = 10.f;
    tree.nodes[light].preferred_h = 10.f;
    tree.nodes[light].flex_grow = 0.01f;
    assert(zui_layout(&tree, 200.f, 40.f));
    rect_is(tree.nodes[heavy].rect, 0.f, 0.f, 20.f, 10.f);
    rect_is(tree.nodes[light].rect, 20.f, 0.f, 180.f, 10.f);
}

static void wrap_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    tree.nodes[root].direction = ZUI_ROW;
    tree.nodes[root].wrap = true;
    tree.nodes[root].gap = 10.f;
    for (int32_t i = 1; i <= 3; ++i) {
        assert(zui_add(&tree, root, ZUI_BUTTON) == i);
        tree.nodes[i].preferred_w = 60.f;
        tree.nodes[i].preferred_h = 20.f;
    }
    assert(zui_layout(&tree, 130.f, 100.f));
    rect_is(tree.nodes[1].rect, 0.f, 0.f, 60.f, 20.f);
    rect_is(tree.nodes[2].rect, 70.f, 0.f, 60.f, 20.f);
    rect_is(tree.nodes[3].rect, 0.f, 30.f, 60.f, 20.f);
    assert(near(tree.nodes[root].content.w, 130.f));
    assert(near(tree.nodes[root].content.h, 50.f));
}

static void column_justify_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    tree.nodes[root].direction = ZUI_COLUMN;
    tree.nodes[root].align = ZUI_ALIGN_END;
    tree.nodes[root].justify = ZUI_JUSTIFY_CENTER;
    tree.nodes[root].gap = 10.f;
    for (int32_t i = 1; i <= 2; ++i) {
        assert(zui_add(&tree, root, ZUI_LABEL) == i);
        tree.nodes[i].preferred_w = 30.f;
        tree.nodes[i].preferred_h = 20.f;
    }
    assert(zui_layout(&tree, 100.f, 100.f));
    rect_is(tree.nodes[1].rect, 70.f, 25.f, 30.f, 20.f);
    rect_is(tree.nodes[2].rect, 70.f, 55.f, 30.f, 20.f);
    tree.nodes[root].min_w = 120.f;
    assert(zui_layout(&tree, 100.f, 100.f));
    rect_is(tree.nodes[root].rect, 0.f, 0.f, 120.f, 100.f);
}

static void focus_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    for (int32_t i = 1; i <= 4; ++i)
        assert(zui_add(&tree, root, ZUI_BUTTON) == i);
    tree.nodes[1].tab_order = 0;
    tree.nodes[2].tab_order = 2;
    tree.nodes[3].tab_order = 1;
    tree.nodes[4].tab_order = 0;
    assert(zui_focus_next(&tree, ZUI_NONE) == 3);
    assert(zui_focus_next(&tree, 3) == 2);
    assert(zui_focus_next(&tree, 2) == 1);
    assert(zui_focus_next(&tree, 1) == 4);
    assert(zui_focus_next(&tree, 4) == 3);
    assert(zui_focus_prev(&tree, 3) == 4);
    assert(zui_focus_prev(&tree, ZUI_NONE) == 4);
    tree.nodes[1].enabled = false;
    assert(zui_focus_next(&tree, 2) == 4);
    tree.nodes[0].visible = false;
    assert(zui_focus_next(&tree, ZUI_NONE) == ZUI_NONE);
    assert(zui_focus_prev(&tree, 3) == ZUI_NONE);
}

static void hit_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    int32_t panel = zui_add(&tree, root, ZUI_PANEL);
    int32_t child = zui_add(&tree, panel, ZUI_BUTTON);
    int32_t top = zui_add(&tree, root, ZUI_BUTTON);
    tree.nodes[root].rect = (struct zui_rect){0.f, 0.f, 200.f, 200.f};
    tree.nodes[panel].rect = (struct zui_rect){0.f, 0.f, 100.f, 100.f};
    tree.nodes[child].rect = (struct zui_rect){20.f, 20.f, 40.f, 40.f};
    tree.nodes[top].rect = (struct zui_rect){30.f, 30.f, 40.f, 40.f};
    assert(zui_hit_test(&tree, 35.f, 35.f) == top);
    assert(zui_hit_test(&tree, 10.f, 10.f) == panel);
    assert(zui_hit_test(&tree, 25.f, 25.f) == child);
    assert(zui_hit_test(&tree, 150.f, 150.f) == root);
    assert(zui_hit_test(&tree, 250.f, 150.f) == ZUI_NONE);
    assert(zui_hit_test(&tree, NAN, 10.f) == ZUI_NONE);

    zui_tree_init(&tree);
    root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    child = zui_add(&tree, root, ZUI_BUTTON);
    tree.nodes[root].rect = (struct zui_rect){0.f, 0.f, 100.f, 100.f};
    tree.nodes[root].padding[ZUI_LEFT] = 10.f;
    tree.nodes[root].padding[ZUI_TOP] = 10.f;
    tree.nodes[root].padding[ZUI_RIGHT] = 10.f;
    tree.nodes[root].padding[ZUI_BOTTOM] = 10.f;
    tree.nodes[child].rect = (struct zui_rect){0.f, 0.f, 100.f, 100.f};
    assert(zui_hit_test(&tree, 5.f, 5.f) == root);
    assert(zui_hit_test(&tree, 20.f, 20.f) == child);
}

static void interaction_slider(struct zui_tree *tree, struct zui_interaction *state,
                               int32_t button);

static void interaction_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_CONTAINER);
    tree.nodes[root].align = ZUI_ALIGN_STRETCH;
    int32_t button = zui_add(&tree, root, ZUI_BUTTON);
    int32_t checkbox = zui_add(&tree, root, ZUI_CHECKBOX);
    int32_t slider = zui_add(&tree, root, ZUI_SLIDER);
    assert(slider == 3);
    for (int32_t i = 1; i <= 3; ++i)
        tree.nodes[i].preferred_h = 40.f;
    assert(zui_layout(&tree, 300.f, 300.f));
    struct zui_interaction state;
    zui_interaction_init(&state);
    assert(state.focus == ZUI_NONE && state.hover == ZUI_NONE);

    struct zui_event event = zui_pointer_button(&tree, &state, 10.f, 10.f, true);
    assert(event.kind == ZUI_EVENT_FOCUS_CHANGED && event.node == button);
    assert(state.active == button && state.pointer_down);
    event = zui_pointer_button(&tree, &state, 10.f, 10.f, false);
    assert(event.kind == ZUI_EVENT_ACTIVATE && event.node == button);
    assert(!state.pointer_down && state.active == ZUI_NONE);

    event = zui_pointer_button(&tree, &state, 10.f, 50.f, true);
    assert(event.kind == ZUI_EVENT_FOCUS_CHANGED && event.node == checkbox);
    event = zui_pointer_button(&tree, &state, 10.f, 50.f, false);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 1.f));
    assert(near(tree.nodes[checkbox].value, 1.f));
    event = zui_key(&tree, &state, ZUI_KEY_SPACE);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 0.f));

    interaction_slider(&tree, &state, button);
}

static void interaction_slider(struct zui_tree *tree, struct zui_interaction *state,
                               int32_t button)
{
    struct zui_event event = zui_pointer_button(tree, state, 150.f, 90.f, true);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 50.f));
    event = zui_pointer_move(tree, state, 225.f, 90.f);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 75.f));
    event = zui_pointer_button(tree, state, 225.f, 90.f, false);
    assert(event.kind == ZUI_EVENT_NONE && !state->pointer_down);
    event = zui_key(tree, state, ZUI_KEY_HOME);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 0.f));
    event = zui_key(tree, state, ZUI_KEY_RIGHT);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 1.f));
    event = zui_key(tree, state, ZUI_KEY_END);
    assert(event.kind == ZUI_EVENT_VALUE_CHANGED && near(event.value, 100.f));
    event = zui_key(tree, state, ZUI_KEY_TAB);
    assert(event.kind == ZUI_EVENT_FOCUS_CHANGED && event.node == button);

    tree->nodes[button].enabled = false;
    event = zui_pointer_button(tree, state, 10.f, 10.f, true);
    assert(event.kind == ZUI_EVENT_NONE && state->active == ZUI_NONE);
    zui_pointer_button(tree, state, 10.f, 10.f, false);
}

static void scroll_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    tree.nodes[root].focusable = true;
    for (int32_t i = 1; i <= 3; ++i) {
        assert(zui_add(&tree, root, ZUI_BUTTON) == i);
        tree.nodes[i].preferred_h = 60.f;
    }
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(near(tree.nodes[root].content.h, 180.f));
    rect_is(tree.nodes[1].rect, 0.f, 0.f, 32.f, 60.f);
    assert(zui_scroll_by(&tree, root, 0.f, 30.f));
    assert(near(tree.nodes[root].scroll_y, 30.f));
    assert(zui_layout(&tree, 100.f, 100.f));
    rect_is(tree.nodes[1].rect, 0.f, -30.f, 32.f, 60.f);
    assert(zui_scroll_by(&tree, root, 0.f, 1000.f));
    assert(near(tree.nodes[root].scroll_y, 80.f));
    assert(zui_layout(&tree, 100.f, 100.f));
    rect_is(tree.nodes[1].rect, 0.f, -80.f, 32.f, 60.f);
    assert(zui_scroll_by(&tree, root, 0.f, -1000.f));
    assert(!zui_scroll_by(&tree, root, 0.f, 0.f));
    assert(!zui_scroll_by(&tree, 1, 0.f, 10.f));
    struct zui_interaction state;
    zui_interaction_init(&state);
    state.focus = root;
    struct zui_event event = zui_key(&tree, &state, ZUI_KEY_DOWN);
    assert(event.kind == ZUI_EVENT_SCROLL && event.node == root);
}

static void no_focus_key_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    assert(zui_add(&tree, ZUI_NONE, ZUI_BUTTON) == 0);
    assert(zui_layout(&tree, 100.f, 40.f));
    struct zui_interaction state;
    zui_interaction_init(&state);
    assert(state.focus == ZUI_NONE);
    assert(zui_key(&tree, &state, ZUI_KEY_LEFT).kind == ZUI_EVENT_NONE);
    assert(zui_key(&tree, &state, ZUI_KEY_RIGHT).kind == ZUI_EVENT_NONE);
    assert(zui_key(&tree, &state, ZUI_KEY_UP).kind == ZUI_EVENT_NONE);
    assert(zui_key(&tree, &state, ZUI_KEY_DOWN).kind == ZUI_EVENT_NONE);
    assert(state.focus == ZUI_NONE);
}

static void single_line_cross_overflow_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    tree.nodes[root].direction = ZUI_ROW;
    tree.nodes[root].wrap = true;
    tree.nodes[root].preferred_w = 100.f;
    tree.nodes[root].preferred_h = 50.f;
    tree.nodes[root].scroll_y = 20.f;
    int32_t child = zui_add(&tree, root, ZUI_LABEL);
    tree.nodes[child].preferred_w = 80.f;
    tree.nodes[child].preferred_h = 80.f;
    assert(zui_layout(&tree, 100.f, 50.f));
    assert(near(tree.nodes[root].content.h, 80.f));
    assert(near(tree.nodes[root].scroll_y, 20.f));
    rect_is(tree.nodes[child].rect, 0.f, -20.f, 80.f, 80.f);
}

static void scroll_extent_cap_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    int32_t first = zui_add(&tree, root, ZUI_LABEL);
    int32_t second = zui_add(&tree, root, ZUI_LABEL);
    tree.nodes[first].preferred_h = (float)ZUI_MAX_EXTENT;
    tree.nodes[second].preferred_h = (float)ZUI_MAX_EXTENT;
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(zui_scroll_by(&tree, root, 0.f, (float)ZUI_MAX_EXTENT));
    assert(near(tree.nodes[root].scroll_y, (float)ZUI_MAX_EXTENT));
    assert(!zui_scroll_by(&tree, root, 0.f, (float)ZUI_MAX_EXTENT));
    assert(near(tree.nodes[root].scroll_y, (float)ZUI_MAX_EXTENT));
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(near(tree.nodes[root].scroll_y, (float)ZUI_MAX_EXTENT));

    zui_tree_init(&tree);
    root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    tree.nodes[root].direction = ZUI_ROW;
    first = zui_add(&tree, root, ZUI_LABEL);
    second = zui_add(&tree, root, ZUI_LABEL);
    tree.nodes[first].preferred_w = (float)ZUI_MAX_EXTENT;
    tree.nodes[second].preferred_w = (float)ZUI_MAX_EXTENT;
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(zui_scroll_by(&tree, root, (float)ZUI_MAX_EXTENT, 0.f));
    assert(near(tree.nodes[root].scroll_x, (float)ZUI_MAX_EXTENT));
    assert(!zui_scroll_by(&tree, root, (float)ZUI_MAX_EXTENT, 0.f));
    assert(zui_layout(&tree, 100.f, 100.f));
    assert(near(tree.nodes[root].scroll_x, (float)ZUI_MAX_EXTENT));
}

static void wrapped_scroll_extent_test(void)
{
    struct zui_tree tree;
    zui_tree_init(&tree);
    int32_t root = zui_add(&tree, ZUI_NONE, ZUI_SCROLL_VIEW);
    tree.nodes[root].direction = ZUI_ROW;
    tree.nodes[root].wrap = true;
    tree.nodes[root].preferred_w = 100.f;
    tree.nodes[root].preferred_h = 50.f;
    tree.nodes[root].scroll_y = 30.f;
    int32_t first = zui_add(&tree, root, ZUI_LABEL);
    int32_t second = zui_add(&tree, root, ZUI_LABEL);
    tree.nodes[first].preferred_w = 80.f;
    tree.nodes[first].preferred_h = 40.f;
    tree.nodes[second].preferred_w = 80.f;
    tree.nodes[second].preferred_h = 40.f;
    assert(zui_layout(&tree, 100.f, 50.f));
    assert(near(tree.nodes[root].scroll_y, 30.f));
    assert(near(tree.nodes[root].content.h, 80.f));
    rect_is(tree.nodes[first].rect, 0.f, -30.f, 80.f, 40.f);
    rect_is(tree.nodes[second].rect, 0.f, 10.f, 80.f, 40.f);
}

static size_t draw_tree(struct zui_tree *tree)
{
    zui_tree_init(tree);
    int32_t root = zui_add(tree, ZUI_NONE, ZUI_PANEL);
    int32_t label = zui_add(tree, root, ZUI_LABEL);
    int32_t button = zui_add(tree, root, ZUI_BUTTON);
    int32_t slider = zui_add(tree, root, ZUI_SLIDER);
    int32_t checkbox = zui_add(tree, root, ZUI_CHECKBOX);
    int32_t progress = zui_add(tree, root, ZUI_PROGRESS);
    int32_t scroll = zui_add(tree, root, ZUI_SCROLL_VIEW);
    int32_t nested = zui_add(tree, scroll, ZUI_LABEL);
    zui_set_text(tree, label, "Status");
    zui_set_text(tree, button, "Go");
    zui_set_text(tree, slider, "Volume");
    zui_set_text(tree, checkbox, "Ready");
    zui_set_text(tree, nested, "Nested");
    tree->nodes[slider].value = 25.f;
    tree->nodes[checkbox].value = 1.f;
    tree->nodes[progress].value = .5f;
    assert(zui_layout(tree, 400.f, 400.f));
    return (size_t)button;
}

static void digest_change_test(struct zui_tree *tree, struct zui_draw_list *list,
                               const struct zui_interaction *state, uint64_t digest)
{
    struct zui_theme light = zui_theme_preset(ZUI_THEME_LIGHT);
    assert(zui_build_draw_list(tree, state, &light, list));
    assert(zui_draw_list_digest(list) != digest);
    struct zui_theme dark = zui_theme_preset(ZUI_THEME_DARK);
    assert(zui_set_text(tree, 1, "Changed"));
    assert(zui_layout(tree, 400.f, 400.f));
    assert(zui_build_draw_list(tree, state, &dark, list));
    assert(zui_draw_list_digest(list) != digest);
}

static void draw_and_digest_test(void)
{
    struct zui_tree tree;
    size_t button = draw_tree(&tree);
    struct zui_draw_command commands[ZUI_MAX_DRAW_COMMANDS];
    struct zui_draw_list list;
    assert(zui_draw_list_init(&list, commands, ZUI_MAX_DRAW_COMMANDS));
    assert(!zui_draw_list_init(&list, commands, 0));
    assert(zui_draw_list_init(&list, commands, ZUI_MAX_DRAW_COMMANDS));
    struct zui_interaction state;
    zui_interaction_init(&state);
    state.focus = (int32_t)button;
    state.hover = (int32_t)button;
    state.active = (int32_t)button;
    state.pointer_down = true;
    struct zui_theme theme = zui_theme_preset(ZUI_THEME_HIGH_CONTRAST);
    assert(zui_build_draw_list(&tree, &state, &theme, &list));
    assert(list.count > 15);
    uint64_t digest = zui_draw_list_digest(&list);
    assert(digest != 0);
    unsigned seen = 0;
    int clips = 0;
    for (size_t i = 0; i < list.count; ++i) {
        const struct zui_draw_command *command = &list.commands[i];
        seen |= 1u << command->kind;
        if (command->kind == ZUI_DRAW_CLIP_PUSH)
            ++clips;
        if (command->kind == ZUI_DRAW_CLIP_POP)
            --clips;
        assert(clips >= 0 && clips <= 1);
    }
    assert(clips == 0 && seen == 31u);
    assert(zui_build_draw_list(&tree, &state, &theme, &list));
    assert(zui_draw_list_digest(&list) == digest);
    digest_change_test(&tree, &list, &state, digest);
    assert(zui_build_draw_list(&tree, &state, &theme, &list));
    assert(zui_draw_list_init(&list, commands, 1));
    assert(!zui_build_draw_list(&tree, &state, &theme, &list));
    assert(list.count == 0 && list.overflow);
    tree.nodes[3].preferred_h = 4.f;
    assert(zui_layout(&tree, 400.f, 400.f));
    assert(zui_draw_list_init(&list, commands, ZUI_MAX_DRAW_COMMANDS));
    assert(zui_build_draw_list(&tree, &state, &theme, &list));
    assert(zui_draw_list_digest(&list) != 0);
}

static void theme_and_quantization_test(void)
{
    struct zui_theme dark = zui_theme_preset(ZUI_THEME_DARK);
    struct zui_theme light = zui_theme_preset(ZUI_THEME_LIGHT);
    struct zui_theme contrast = zui_theme_preset(ZUI_THEME_HIGH_CONTRAST);
    assert(dark.background.r != light.background.r);
    assert(contrast.background.r == 0 && contrast.text.r == 255);
    assert(contrast.focus.g == 255 && contrast.focus.b == 0);
    assert(contrast.focus_width > dark.focus_width);

    struct zui_draw_command command = {
        .kind = ZUI_DRAW_RECT,
        .rect = {1.f, 2.f, 3.f, 4.f},
        .color = {1, 2, 3, 4}
    };
    struct zui_draw_list list = {&command, 1, 1, false};
    uint64_t digest = zui_draw_list_digest(&list);
    assert(digest != 0);
    command.rect.x += .001f;
    assert(zui_draw_list_digest(&list) == digest);
    command.rect.w = -1.f;
    assert(zui_draw_list_digest(&list) == 0);
    list = (struct zui_draw_list){0};
    assert(zui_draw_list_digest(&list) == UINT64_C(14695981039346656037));
}

int main(void)
{
    tree_capacity_test();
    depth_test();
    row_flex_test();
    flex_weight_precision_test();
    wrap_test();
    column_justify_test();
    focus_test();
    hit_test();
    interaction_test();
    scroll_test();
    no_focus_key_test();
    single_line_cross_overflow_test();
    scroll_extent_cap_test();
    wrapped_scroll_extent_test();
    draw_and_digest_test();
    theme_and_quantization_test();
    puts("zui tests passed");
    return 0;
}
