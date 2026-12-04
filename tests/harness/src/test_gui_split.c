/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded split/tab regression cases, invoked by test_gui(). */
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include "gui/ui.h"

#define S_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "gui split: %s:%d: %s\n", __FILE__, __LINE__, #c); \
    ++bad; } } while (0)

static struct gui_node *sn(struct gui_tree *t, const char *id)
{
    int i = gui_tree_find(t, id);
    return i < 0 ? NULL : &t->nodes[i];
}

static bool finish(struct gui_tree *t)
{
    char error[128];
    bool ok = gui_tree_end(t, error, sizeof(error));
    if (!ok) fprintf(stderr, "gui split fixture: %s\n", error);
    return ok;
}

static void panes(struct gui_tree *t, const char *id)
{
    gui_split(t, id, GUI_ROW);
    gui_box(t, "left", GUI_COL, GS_BODY);
    gui_end(t);
    gui_input(t, "input", GUI_IN_TEXT, "value", "", 32);
    gui_end(t);
}

static void fixture(struct gui_tree *t)
{
    gui_tree_begin(t);
    gui_split(t, "split", GUI_ROW);
    gui_tabs(t, "strip");
    gui_tab(t, "tab.a", "a\"b\\c\n", "choose.a", true);
    gui_tab(t, "tab.b", "MMMM", "choose.b", false);
    gui_end(t);
    gui_input(t, "input", GUI_IN_TEXT, "value", "", 32);
    gui_end(t);
}

static bool mouse(struct gui_ui *ui, bool down, int32_t x, int32_t y,
                  struct gui_action *a)
{
    struct gui_event e = {.type = GUI_EV_MOUSE_BUTTON};
    e.button.button = 1;
    e.button.down = down;
    e.button.x = x;
    e.button.y = y;
    return gui_ui_event(ui, &e, a);
}

static bool move(struct gui_ui *ui, int32_t x, int32_t y,
                 struct gui_action *a)
{
    struct gui_event e = {.type = GUI_EV_MOUSE_MOVE};
    e.move.x = x;
    e.move.y = y;
    return gui_ui_event(ui, &e, a);
}

static bool key(struct gui_ui *ui, enum gui_key k, uint32_t mods,
                struct gui_action *a)
{
    struct gui_event e = {.type = GUI_EV_KEY, .mods = mods};
    e.key.key = k;
    e.key.down = true;
    return gui_ui_event(ui, &e, a);
}

static bool payload(const struct gui_action *a, const char *name,
                    const char *id)
{
    return !strcmp(a->name, name) && !strcmp(a->node_id, id) && a->row == -1;
}

static int geometry(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_node *n = sn(ui->tree, "split");
    int slot = gui_split_lookup(ui, "split");
    if (slot < 0) return 1;
    struct gui_rect f = {0, 0, 101, 101};
    struct gui_split_parts p = gui_split_geometry(ui, n, f);
    S_CHECK(p.pane[0].w == 47 && p.divider.w == 6 && p.pane[1].w == 48);
    ui->splits[slot].permille = UINT16_MAX;
    p = gui_split_geometry(ui, n, f);
    S_CHECK(p.pane[0].w == 95 && p.pane[1].w == 0);
    p = gui_split_geometry(ui, n,
                           (struct gui_rect){INT32_MAX - 4, 0, INT32_MAX, 5});
    S_CHECK(p.divider.w == 4 && p.pane[1].x == INT32_MAX);
    p = gui_split_geometry(ui, n, (struct gui_rect){0, 0, -5, -2});
    S_CHECK(p.divider.w == 0 && p.divider.h == 0);
    ui->splits[slot].permille = 500;
    n->dir = GUI_COL;
    gui_ui_set_scale(ui, 2);
    p = gui_split_geometry(ui, n, f);
    S_CHECK(p.pane[0].h == 44 && p.divider.h == 12 && p.pane[1].h == 45);
    n->dir = GUI_ROW;
    gui_ui_set_scale(ui, 1);
    return bad;
}

static int geometry_padding(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_node *n = sn(ui->tree, "split");
    n->pad = 3;
    struct gui_split_parts p =
        gui_split_geometry(ui, n, (struct gui_rect){10, 20, 101, 60});
    S_CHECK(p.pane[0].x == 13 && p.pane[0].y == 23);
    S_CHECK(p.pane[0].w + p.divider.w + p.pane[1].w == 95);
    p = gui_split_geometry(ui, n, (struct gui_rect){0, 0, 5, 5});
    S_CHECK(p.pane[0].w == 0 && p.pane[1].h == 0);
    n->pad = 0;
    return bad;
}

static int capture(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_action a;
    gui_ui_layout(ui, 101, 60);
    S_CHECK(!mouse(ui, true, 52, 2, &a));
    S_CHECK(ui->split_capture != 0);
    S_CHECK(!move(ui, 52, 2, &a));
    S_CHECK(ui->splits[0].permille == 500);
    S_CHECK(!move(ui, INT32_MIN, 2, &a));
    S_CHECK(ui->splits[0].permille == 0);
    S_CHECK(!mouse(ui, false, INT32_MAX, 2, &a));
    S_CHECK(ui->split_capture == 0);
    S_CHECK(ui->splits[0].permille == 1000 && !a.name[0]);
    ui->splits[0].permille = 500;
    gui_ui_layout(ui, 101, 60);
    return bad;
}

static int tabs_actions(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_action a;
    struct gui_rect r = sn(ui->tree, "tab.b")->frame;
    int32_t x = r.x + r.w / 2, y = r.y + r.h / 2;
    S_CHECK(r.w > 0 && r.h > 0);
    S_CHECK(!mouse(ui, true, x, y, &a));
    S_CHECK(mouse(ui, false, x, y, &a));
    S_CHECK(payload(&a, "choose.b", "tab.b"));
    S_CHECK(!mouse(ui, true, x, y, &a));
    S_CHECK(!mouse(ui, false, -1, -1, &a));
    S_CHECK(!a.name[0]);
    S_CHECK(!mouse(ui, true, -1, -1, &a));
    S_CHECK(!mouse(ui, false, x, y, &a));
    S_CHECK(!a.name[0]);
    return bad;
}

static int tabs_keys(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_action a;
    gui_ui_focus(ui, "tab.a");
    (void)key(ui, GUI_KEY_TAB, 0, &a);
    S_CHECK(!strcmp(ui->focus, "tab.b"));
    S_CHECK(key(ui, GUI_KEY_ENTER, 0, &a));
    S_CHECK(payload(&a, "choose.b", "tab.b"));
    (void)key(ui, GUI_KEY_TAB, GUI_MOD_SHIFT, &a);
    S_CHECK(!strcmp(ui->focus, "tab.a"));
    S_CHECK(key(ui, GUI_KEY_ENTER, 0, &a));
    S_CHECK(payload(&a, "choose.a", "tab.a"));
    return bad;
}

static int hidden_panes(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_tree *t = ui->tree;
    struct gui_node *field = sn(t, "input");
    gui_ui_focus(ui, "input");
    field->flags |= GUI_F_HIDDEN;
    struct gui_event e = {.type = GUI_EV_TEXT};
    struct gui_action a;
    e.text.codepoint = 'x';
    S_CHECK(!gui_ui_event(ui, &e, &a));
    S_CHECK(!ui->focus[0]);
    gui_ui_layout(ui, 101, 60);
    S_CHECK(sn(t, "strip")->frame.w == 101 && field->frame.w == 0);
    sn(t, "strip")->flags |= GUI_F_HIDDEN;
    gui_ui_layout(ui, 101, 60);
    S_CHECK(sn(t, "strip")->frame.w == 0 && field->frame.w == 0);
    return bad;
}

static int dump_cases(struct gui_tree *t)
{
    int bad = 0;
    char dump[2048], small[5];
    size_t n = gui_tree_dump(t, dump, sizeof(dump));
    S_CHECK(n < sizeof(dump));
    S_CHECK(strstr(dump, "\"a\\\"b\\\\c\\x0a\"") != NULL);
    S_CHECK(gui_tree_dump(t, small, sizeof(small)) == n);
    S_CHECK(!memcmp(small, dump, 4) && small[4] == 0);
    S_CHECK(gui_tree_dump(t, NULL, 0) == n);
    return bad;
}

static void pages(struct gui_tree *t, bool hide_a)
{
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    gui_tabs(t, "tabs");
    gui_tab(t, "a", "A", "page.a", !hide_a);
    gui_tab(t, "b", "B", "page.b", hide_a);
    gui_end(t);
    gui_box(t, "page.a", GUI_COL, GS_BODY);
    if (hide_a) gui_flag(t, GUI_F_HIDDEN);
    gui_button(t, "default.a", GS_BUTTON, "A", "default.a");
    gui_flag(t, GUI_F_DEFAULT);
    gui_dialog(t, "nested", "Nested", "cancel");
    gui_button(t, "nested.ok", GS_BUTTON, "OK", "nested.ok");
    gui_end(t);
    gui_end(t);
    gui_box(t, "page.b", GUI_COL, GS_BODY);
    if (!hide_a) gui_flag(t, GUI_F_HIDDEN);
    gui_button(t, "default.b", GS_BUTTON, "B", "default.b");
    gui_flag(t, GUI_F_DEFAULT);
    gui_end(t);
    gui_end(t);
}

static int page_cases(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_action a;
    pages(ui->tree, false);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 320, 180);
    gui_ui_focus(ui, "nested.ok");
    S_CHECK(key(ui, GUI_KEY_ENTER, 0, &a));
    S_CHECK(payload(&a, "nested.ok", "nested.ok"));
    pages(ui->tree, true);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 320, 180);
    S_CHECK(!ui->focus[0]);
    S_CHECK(!gui_node_visible(ui->tree,
                              (uint16_t)gui_tree_find(ui->tree, "nested")));
    S_CHECK(key(ui, GUI_KEY_ENTER, 0, &a));
    S_CHECK(payload(&a, "default.b", "default.b"));
    (void)key(ui, GUI_KEY_TAB, 0, &a);
    S_CHECK(strcmp(ui->focus, "default.a") != 0);
    S_CHECK(strcmp(ui->focus, "nested.ok") != 0);
    return bad;
}

static void rebuilt(struct gui_tree *t, unsigned mode)
{
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    panes(t, mode == 3 ? "replacement" : "split");
    if (mode == 1) sn(t, "split")->flags |= GUI_F_HIDDEN;
    if (mode == 2) sn(t, "split")->flags |= GUI_F_DISABLED;
    if (mode == 4) {
        gui_dialog(t, "modal", "Modal", "cancel");
        gui_button(t, "ok", GS_BUTTON, "OK", "ok");
        gui_end(t);
    }
    if (mode == 5) sn(t, "root")->flags |= GUI_F_HIDDEN;
    if (mode == 6) sn(t, "root")->flags |= GUI_F_DISABLED;
    gui_end(t);
}

static int rebind_case(struct gui_ui *ui, unsigned mode)
{
    int bad = 0;
    struct gui_action a;
    rebuilt(ui->tree, 0);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 200, 100);
    struct gui_node *n = sn(ui->tree, "split");
    struct gui_split_parts p = gui_split_geometry(ui, n, n->frame);
    int32_t x = p.divider.x + 2, y = p.divider.y + 2;
    S_CHECK(!mouse(ui, true, x, y, &a));
    S_CHECK(ui->split_capture != 0);
    rebuilt(ui->tree, mode);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 200, 100);
    S_CHECK(!move(ui, x + 20, y, &a));
    S_CHECK(!a.name[0]);
    if (mode == 0) {
        S_CHECK(ui->split_capture != 0);
        int slot = gui_split_lookup(ui, "split");
        S_CHECK(slot >= 0);
        if (slot >= 0) S_CHECK(ui->splits[slot].permille > 500);
    } else {
        S_CHECK(ui->split_capture == 0);
    }
    S_CHECK(!mouse(ui, false, x + 20, y, &a));
    S_CHECK(!a.name[0] && ui->split_capture == 0);
    return bad;
}

static int replacement(struct gui_ui *ui)
{
    int bad = 0;
    rebuilt(ui->tree, 0);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 200, 100);
    int slot = gui_split_lookup(ui, "split");
    if (slot < 0) return bad + 1;
    ui->splits[slot].permille = 777;
    rebuilt(ui->tree, 3);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 200, 100);
    S_CHECK(gui_split_lookup(ui, "split") == -1);
    slot = gui_split_lookup(ui, "replacement");
    S_CHECK(slot >= 0);
    if (slot >= 0) S_CHECK(ui->splits[slot].permille == 500);
    return bad;
}

static void invalid_split(struct gui_tree *t, unsigned count)
{
    gui_tree_begin(t);
    gui_split(t, "split", GUI_ROW);
    for (unsigned i = 0; i < count; ++i) gui_spacer(t, 1);
    gui_end(t);
}

static int invalid_builders(struct gui_tree *t)
{
    int bad = 0;
    char error[128];
    for (unsigned n = 0; n < 4; ++n) {
        if (n == 2) continue;
        invalid_split(t, n);
        S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    }
    gui_tree_begin(t);
    gui_split(t, "", GUI_ROW);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_split(t, "bad", (enum gui_dir)99);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_tab(t, "outside", "X", "x", true);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_tabs(t, "tabs");
    gui_tab(t, "", "X", "x", true);
    gui_end(t);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    return bad;
}

static int invalid_groups(struct gui_tree *t)
{
    int bad = 0;
    char error[128];
    for (unsigned selected = 0; selected <= 2; selected += 2) {
        gui_tree_begin(t);
        gui_tabs(t, "tabs");
        gui_tab(t, "a", "A", "a", selected != 0);
        gui_tab(t, "b", "B", "b", selected != 0);
        gui_end(t);
        S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    }
    gui_tree_begin(t);
    gui_tabs(t, "tabs");
    gui_text(t, "text", GS_BODY, "wrong child");
    gui_end(t);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_tabs(t, "tabs");
    gui_tab(t, "same", "A", "a", true);
    gui_tab(t, "same", "B", "b", false);
    gui_end(t);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_tabs(t, "empty");
    gui_end(t);
    S_CHECK(finish(t));
    return bad;
}

static int ninth_split(struct gui_tree *t)
{
    int bad = 0;
    char error[128];
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_SCREEN);
    for (unsigned i = 0; i < 9; ++i) {
        char id[16];
        snprintf(id, sizeof(id), "split.%u", i);
        gui_split(t, id, GUI_ROW);
        gui_spacer(t, 1);
        gui_spacer(t, 1);
        gui_end(t);
    }
    gui_end(t);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    gui_tree_begin(t);
    gui_split(t, "split", GUI_ROW);
    gui_dialog(t, "pane", "Invalid", "cancel");
    gui_end(t);
    gui_spacer(t, 1);
    gui_end(t);
    S_CHECK(!gui_tree_end(t, error, sizeof(error)));
    return bad;
}

static void flood(struct gui_surface *s, struct gui_rect r, const char *value)
{
    (void)r;
    (void)value;
    gui_fill_rect(s, (struct gui_rect){0, 0, 320, 180}, 0x123456);
}

static void paint_fixture(struct gui_tree *t)
{
    gui_tree_begin(t);
    gui_split(t, "split", GUI_ROW);
    gui_split(t, "inner", GUI_COL);
    gui_qr(t, "flood", "", 32, flood);
    gui_input(t, "input", GUI_IN_TEXT, "value", "", 32);
    gui_end(t);
    gui_tabs(t, "strip");
    gui_tab(t, "tab.a", "M", "a", true);
    gui_tab(t, "tab.b", "M", "b", false);
    gui_end(t);
    gui_end(t);
}

static bool contains_color(const struct gui_surface *s, struct gui_rect r,
                           uint32_t color)
{
    struct gui_rect bounds = {0, 0, s->w, s->h};
    if (!gui_rect_intersect(r, bounds, &r)) return false;
    for (int32_t y = r.y; y < r.y + r.h; ++y)
        for (int32_t x = r.x; x < r.x + r.w; ++x)
            if (s->px[y * s->stride + x] == color) return true;
    return false;
}

static int paint_clipping(struct gui_ui *ui, struct gui_surface *s)
{
    int bad = 0;
    struct gui_node *n = sn(ui->tree, "split");
    struct gui_split_parts p = gui_split_geometry(ui, n, n->frame);
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(s->px[p.divider.y * s->stride + p.divider.x] == GUI_SPLIT_INK);
    uint32_t left = s->px[p.divider.y * s->stride + p.divider.x - 1];
    uint32_t right =
        s->px[p.divider.y * s->stride + p.divider.x + p.divider.w];
    S_CHECK(gui_contrast_x100(GUI_SPLIT_INK, left) >= 450);
    S_CHECK(gui_contrast_x100(GUI_SPLIT_INK, right) >= 450);
    S_CHECK(!contains_color(s, p.pane[1], 0x123456));
    struct gui_rect dirty = {10, 10, 12, 12};
    for (int i = 0; i < s->w * s->h; ++i) s->px[i] = 0xabcdef;
    gui_ui_paint(ui, s, &dirty, 1);
    S_CHECK(s->px[0] == 0xabcdef);
    S_CHECK(s->px[179 * s->stride + 319] == 0xabcdef);
    S_CHECK(s->depth == 0);
    return bad;
}

static int paint_full_stack(struct gui_ui *ui, struct gui_surface *s)
{
    int bad = 0;
    struct gui_rect whole = {0, 0, s->w, s->h};
    for (int i = 0; i < GUI_CLIP_DEPTH; ++i)
        S_CHECK(gui_clip_push(s, whole));
    struct gui_surface saved = *s;
    for (int i = 0; i < s->w * s->h; ++i) s->px[i] = 0xabcdef;
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(!memcmp(s, &saved, sizeof(saved)));
    S_CHECK(s->px[0] == 0xabcdef);
    S_CHECK(s->px[90 * s->stride + 160] == 0xabcdef);
    gui_ui_input_paint(ui, s, sn(ui->tree, "input"));
    S_CHECK(!memcmp(s, &saved, sizeof(saved)));
    S_CHECK(s->px[0] == 0xabcdef);
    gui_clip_pop(s);
    saved = *s;
    gui_ui_input_paint(ui, s, sn(ui->tree, "input"));
    S_CHECK(!memcmp(s, &saved, sizeof(saved)));
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(!memcmp(s, &saved, sizeof(saved)));
    while (s->depth) gui_clip_pop(s);
    return bad;
}

static int tab_colors(struct gui_ui *ui, struct gui_surface *s)
{
    int bad = 0;
    struct gui_node *a = sn(ui->tree, "tab.a");
    struct gui_node *b = sn(ui->tree, "tab.b");
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(contains_color(s, a->frame, gui_theme(GS_NAV_ACTIVE)->fg));
    S_CHECK(contains_color(s, b->frame, gui_theme(GS_NAV)->fg));
    S_CHECK(gui_contrast_x100(gui_theme(GS_NAV_ACTIVE)->fg,
                             gui_theme(GS_NAV_ACTIVE)->bg) >= 450);
    S_CHECK(gui_contrast_x100(gui_theme(GS_NAV)->fg,
                             gui_theme(GS_NAV)->bg) >= 450);
    strcpy(ui->pressed, "tab.b");
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(contains_color(s, b->frame, 0xe6e6e6));
    S_CHECK(contains_color(s, b->frame, 0x1a1d23));
    S_CHECK(gui_contrast_x100(0xe6e6e6, 0x1a1d23) >= 450);
    ui->pressed[0] = 0;
    b->flags |= GUI_F_DISABLED;
    gui_ui_paint(ui, s, NULL, 0);
    S_CHECK(contains_color(s, b->frame, GUI_SPLIT_INK));
    S_CHECK(gui_contrast_x100(GUI_SPLIT_INK, gui_theme(GS_NAV)->bg) >= 450);
    return bad;
}

static int paint_cases(struct gui_ui *ui)
{
    int bad = 0;
    static uint32_t pixels[320 * 180];
    struct gui_surface s = {
        .px = pixels, .w = 320, .h = 180, .stride = 320,
        .clip = {0, 0, 320, 180}
    };
    paint_fixture(ui->tree);
    S_CHECK(finish(ui->tree));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 320, 180);
    bad += paint_clipping(ui, &s);
    bad += paint_full_stack(ui, &s);
    bad += tab_colors(ui, &s);
    return bad;
}

bool gui_split_mirrored_rows(void)
{
    bool ok = true;
    for (int32_t y = 0; y < 200; y += 7) {
        struct gui_rect r = {0, y, 4, 200 - y};
        ok = ok && gui_dib_src_y(200, &r) == 0 &&
            gui_dib_src_y(200, &(struct gui_rect){0, y, 4, 1}) == 199 - y;
    }
    return ok;
}

bool gui_split_pool_intact(const struct gui_ui *ui)
{
    bool intact = true;
    for (int i = 0; i < 8; ++i) {
        char key[16];
        snprintf(key, sizeof(key), "fill.%d", i);
        const char *g = gui_ui_get(ui, key);
        intact = intact && g[0] == 'a' + i &&
            strlen(g) == (i < 7 ? 4096u : 4080u);
    }
    return intact;
}

static int extreme_layout(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_tree *t = ui->tree;
    gui_tree_begin(t);
    gui_tabs(t, "extreme");
    gui_tab(t, "a", "A", "a", true);
    gui_tab(t, "b", "B", "b", false);
    gui_end(t);
    S_CHECK(finish(t));
    gui_ui_rebind(ui);
    sn(t, "a")->grow = INT16_MAX;
    sn(t, "b")->grow = INT16_MAX;
    gui_ui_layout(ui, INT32_MAX, INT32_MAX);
    S_CHECK(sn(t, "a")->frame.w == INT32_MAX / 2);
    S_CHECK(sn(t, "b")->frame.w == INT32_MAX - INT32_MAX / 2);
    sn(t, "extreme")->pad = INT16_MAX;
    sn(t, "extreme")->gap = INT16_MAX;
    gui_ui_set_scale(ui, 16);
    gui_ui_layout(ui, 1, 1);
    S_CHECK(sn(t, "a")->frame.w == 0 && sn(t, "a")->frame.h == 0);
    gui_ui_layout(ui, INT32_MIN, -1);
    S_CHECK(ui->w == 0 && ui->h == 0);
    gui_ui_set_scale(ui, 1);
    return bad;
}

static int extreme_flow(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_tree *t = ui->tree;
    gui_tree_begin(t);
    gui_box(t, "root", GUI_ROW, GS_BODY);
    for (unsigned i = 0; i < 3; ++i) {
        char id[16];
        snprintf(id, sizeof(id), "box.%u", i);
        gui_box(t, id, GUI_ROW, GS_BODY);
        gui_spacer(t, 1);
        gui_end(t);
    }
    gui_end(t);
    S_CHECK(finish(t));
    gui_ui_rebind(ui);
    gui_ui_layout(ui, 10, 10);
    /* A negative gap must not overflow slack or subsequent origins. */
    sn(t, "root")->gap = INT16_MIN;
    sn(t, "root")->pad = INT16_MIN;
    gui_ui_layout(ui, INT32_MAX, INT32_MAX);
    for (unsigned i = 0; i < t->count; ++i) {
        struct gui_rect r = t->nodes[i].frame;
        S_CHECK(r.w >= 0 && r.h >= 0);
        S_CHECK((int64_t)r.x + r.w <= INT32_MAX);
        S_CHECK((int64_t)r.y + r.h <= INT32_MAX);
    }
    return bad;
}

static int extreme_dialog(struct gui_ui *ui)
{
    int bad = 0;
    struct gui_tree *t = ui->tree;
    gui_tree_begin(t);
    gui_box(t, "root", GUI_COL, GS_BODY);
    gui_dialog(t, "dialog", "Title", "cancel");
    gui_button(t, "ok", GS_BUTTON, "OK", "ok");
    gui_end(t);
    gui_dialog(t, "popup", "", "cancel");
    gui_button(t, "item", GS_BUTTON, "Item", "item");
    gui_end(t);
    gui_end(t);
    S_CHECK(finish(t));
    gui_ui_rebind(ui);
    sn(t, "popup")->w = INT16_MIN;
    ui->last_mx = INT32_MAX;
    ui->last_my = INT32_MIN;
    gui_ui_layout(ui, 0, 0);
    S_CHECK(sn(t, "dialog")->frame.w == 0);
    S_CHECK(sn(t, "dialog")->frame.h == 0);
    S_CHECK(sn(t, "popup")->frame.w == 0);
    gui_ui_layout(ui, INT32_MAX, INT32_MAX);
    S_CHECK(sn(t, "dialog")->frame.w > 0);
    S_CHECK(sn(t, "popup")->frame.w == 0);
    return bad;
}

int gui_split_tests(void)
{
    struct gui_tree *t = gui_tree_new();
    if (!t) return 1;
    fixture(t);
    if (!finish(t)) {
        gui_tree_free(t);
        return 1;
    }
    struct gui_ui *ui = gui_ui_new(t);
    if (!ui) {
        gui_tree_free(t);
        return 1;
    }
    gui_ui_layout(ui, 320, 180);
    int bad = geometry(ui);
    bad += geometry_padding(ui);
    bad += capture(ui);
    gui_ui_layout(ui, 320, 180);
    bad += tabs_actions(ui);
    bad += tabs_keys(ui);
    bad += dump_cases(t);
    bad += hidden_panes(ui);
    bad += page_cases(ui);
    for (unsigned mode = 0; mode < 7; ++mode) bad += rebind_case(ui, mode);
    bad += replacement(ui);
    bad += paint_cases(ui);
    bad += invalid_builders(t);
    bad += invalid_groups(t);
    bad += ninth_split(t);
    bad += extreme_layout(ui);
    bad += extreme_flow(ui);
    bad += extreme_dialog(ui);
    gui_ui_free(ui);
    gui_tree_free(t);
    return bad;
}
