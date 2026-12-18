/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zui/zui.h"

#include <inttypes.h>
#include <stdio.h>

static bool demo_layout(struct zui_tree *tree)
{
    zui_tree_init(tree);
    int32_t root = zui_add(tree, ZUI_NONE, ZUI_PANEL);
    if (root != 0)
        return false;
    tree->nodes[root].align = ZUI_ALIGN_STRETCH;
    tree->nodes[root].padding[ZUI_LEFT] = 16.f;
    tree->nodes[root].padding[ZUI_TOP] = 16.f;
    tree->nodes[root].padding[ZUI_RIGHT] = 16.f;
    tree->nodes[root].padding[ZUI_BOTTOM] = 16.f;
    tree->nodes[root].gap = 12.f;

    int32_t hud = zui_add(tree, root, ZUI_PANEL);
    tree->nodes[hud].direction = ZUI_ROW;
    tree->nodes[hud].preferred_h = 64.f;
    tree->nodes[hud].align = ZUI_ALIGN_CENTER;
    tree->nodes[hud].justify = ZUI_JUSTIFY_SPACE_BETWEEN;
    tree->nodes[hud].padding[ZUI_LEFT] = 16.f;
    tree->nodes[hud].padding[ZUI_RIGHT] = 16.f;
    int32_t title = zui_add(tree, hud, ZUI_LABEL);
    zui_set_text(tree, title, "ZUI // FLIGHT DECK");
    int32_t health = zui_add(tree, hud, ZUI_PROGRESS);
    tree->nodes[health].preferred_w = 220.f;
    tree->nodes[health].value = .82f;

    int32_t body = zui_add(tree, root, ZUI_CONTAINER);
    tree->nodes[body].direction = ZUI_ROW;
    tree->nodes[body].align = ZUI_ALIGN_STRETCH;
    tree->nodes[body].flex_grow = 1.f;
    tree->nodes[body].gap = 12.f;
    int32_t menu = zui_add(tree, body, ZUI_PANEL);
    tree->nodes[menu].preferred_w = 260.f;
    tree->nodes[menu].padding[ZUI_LEFT] = 14.f;
    tree->nodes[menu].padding[ZUI_TOP] = 14.f;
    tree->nodes[menu].padding[ZUI_RIGHT] = 14.f;
    tree->nodes[menu].padding[ZUI_BOTTOM] = 14.f;
    tree->nodes[menu].gap = 10.f;
    int32_t menu_title = zui_add(tree, menu, ZUI_LABEL);
    zui_set_text(tree, menu_title, "MISSION CONTROL");
    int32_t launch = zui_add(tree, menu, ZUI_BUTTON);
    zui_set_text(tree, launch, "Launch sortie");
    tree->nodes[launch].preferred_h = 40.f;
    tree->nodes[launch].tab_order = 1;
    int32_t options = zui_add(tree, menu, ZUI_BUTTON);
    zui_set_text(tree, options, "Options");
    tree->nodes[options].preferred_h = 40.f;
    tree->nodes[options].tab_order = 2;
    int32_t volume = zui_add(tree, menu, ZUI_SLIDER);
    zui_set_text(tree, volume, "Volume");
    tree->nodes[volume].value = 65.f;
    tree->nodes[volume].tab_order = 3;
    int32_t reduced = zui_add(tree, menu, ZUI_CHECKBOX);
    zui_set_text(tree, reduced, "Reduced motion");
    tree->nodes[reduced].value = 1.f;
    tree->nodes[reduced].tab_order = 4;

    int32_t telemetry = zui_add(tree, body, ZUI_PANEL);
    tree->nodes[telemetry].flex_grow = 1.f;
    tree->nodes[telemetry].padding[ZUI_LEFT] = 16.f;
    tree->nodes[telemetry].padding[ZUI_TOP] = 16.f;
    tree->nodes[telemetry].padding[ZUI_RIGHT] = 16.f;
    tree->nodes[telemetry].padding[ZUI_BOTTOM] = 16.f;
    tree->nodes[telemetry].gap = 10.f;
    int32_t telemetry_title = zui_add(tree, telemetry, ZUI_LABEL);
    zui_set_text(tree, telemetry_title, "LIVE TELEMETRY");
    int32_t scroll = zui_add(tree, telemetry, ZUI_SCROLL_VIEW);
    tree->nodes[scroll].flex_grow = 1.f;
    tree->nodes[scroll].focusable = true;
    tree->nodes[scroll].tab_order = 5;
    tree->nodes[scroll].gap = 8.f;
    tree->nodes[scroll].padding[ZUI_LEFT] = 8.f;
    tree->nodes[scroll].padding[ZUI_TOP] = 8.f;
    tree->nodes[scroll].padding[ZUI_RIGHT] = 8.f;
    tree->nodes[scroll].padding[ZUI_BOTTOM] = 8.f;
    for (int32_t i = 0; i < 8; ++i) {
        int32_t row = zui_add(tree, scroll, ZUI_LABEL);
        zui_set_text(tree, row, i & 1 ? "Altitude  12,400 m" : "Velocity   840 m/s");
    }
    if (root != 0 || hud < 0 || body < 0 || menu < 0 || telemetry < 0 || scroll < 0)
        return false;
    return zui_layout(tree, 960.f, 540.f);
}

int main(void)
{
    static struct zui_tree tree;
    static struct zui_draw_command commands[ZUI_MAX_DRAW_COMMANDS];
    struct zui_draw_list list;
    struct zui_interaction state;
    struct zui_theme theme = zui_theme_preset(ZUI_THEME_DARK);
    zui_interaction_init(&state);
    if (!demo_layout(&tree) || !zui_draw_list_init(&list, commands, ZUI_MAX_DRAW_COMMANDS))
        return 1;
    state.focus = zui_focus_next(&tree, ZUI_NONE);
    if (!zui_build_draw_list(&tree, &state, &theme, &list)) {
        fputs("zui demo: draw-list capacity exceeded\n", stderr);
        return 1;
    }
    uint64_t digest = zui_draw_list_digest(&list);
    if (!digest)
        return 1;
    printf("zui demo: nodes=%zu commands=%zu digest=%016" PRIx64 "\n",
           tree.count, list.count, digest);
    printf("focus=%d hud=[%.0f,%.0f %.0fx%.0f] menu=[%.0f,%.0f %.0fx%.0f]\n",
           state.focus, (double)tree.nodes[1].rect.x, (double)tree.nodes[1].rect.y,
           (double)tree.nodes[1].rect.w, (double)tree.nodes[1].rect.h,
           (double)tree.nodes[5].rect.x, (double)tree.nodes[5].rect.y,
           (double)tree.nodes[5].rect.w, (double)tree.nodes[5].rect.h);
    return 0;
}
