/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ui lifecycle, dirty rectangles, hit testing, focus order, dialogs
 * and event dispatch that turns key and mouse events into named actions. */
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "gui/ui.h"

/* Shared with ui_layout.c and ui_table.c (ui.h only grows by style tokens). */
bool gui_ui_is_popup(const struct gui_node *n);
bool gui_ui_table_menu(struct gui_ui *ui, struct gui_node *n, int32_t x, int32_t y, struct gui_action *out);
bool gui_ui_scroll_to(struct gui_ui *ui, struct gui_node *n, int32_t offset);

struct gui_ui *gui_ui_new(struct gui_tree *tree)
{
    struct gui_ui *ui = zcl_calloc(1, sizeof(*ui), "gui_ui");
    if (!ui) return NULL;
    ui->data.pool = zcl_calloc(GUI_DATA_BYTES, 1, "gui_data_pool");
    if (!ui->data.pool) {
        free(ui);
        return NULL;
    }
    ui->tree = tree;
    ui->scale = 1.0f;
    ui->win_focused = true;
    ui->layout_dirty = true;
    for (size_t i = 0; i < 4; i++) ui->tables_st[i].hover = -1;
    return ui;
}

void gui_ui_free(struct gui_ui *ui)
{
    if (!ui) return;
    for (size_t i = 0; i < GUI_MAX_INPUTS; i++)
        if (ui->inputs[i].buf) {
            memory_cleanse(ui->inputs[i].buf, ui->inputs[i].cap + 1);
            free(ui->inputs[i].buf);
        }
    free(ui->data.pool);
    free(ui);
}

void gui_ui_set_window(struct gui_ui *ui, struct gui_window *w) { ui->win = w; }

void gui_ui_set_scale(struct gui_ui *ui, float scale)
{
    if (scale > 0.0f && scale <= 16.0f && scale != ui->scale) {
        ui->scale = scale;
        ui->layout_dirty = true;
    }
}

static int32_t dirty_clamp(int64_t v)
{
    return v < INT32_MIN ? INT32_MIN : v > INT32_MAX ? INT32_MAX : (int32_t)v;
}

static struct gui_rect dirty_union(struct gui_rect a, struct gui_rect b)
{
    if (a.w <= 0 || a.h <= 0) return b;
    if (b.w <= 0 || b.h <= 0) return a;
    int64_t x = a.x < b.x ? a.x : b.x, y = a.y < b.y ? a.y : b.y;
    int64_t ax = (int64_t)a.x + a.w, bx = (int64_t)b.x + b.w;
    int64_t ay = (int64_t)a.y + a.h, by = (int64_t)b.y + b.h;
    int64_t w = (ax > bx ? ax : bx) - x, h = (ay > by ? ay : by) - y;
    if (w > INT32_MAX || h > INT32_MAX)
        return (struct gui_rect){ 0, 0, INT32_MAX, INT32_MAX };
    return (struct gui_rect){ (int32_t)x, (int32_t)y, (int32_t)w, (int32_t)h };
}

void gui_ui_mark_rect(struct gui_ui *ui, struct gui_rect r)
{
    int32_t m = gui_px(ui, 3);
    r = (struct gui_rect){ dirty_clamp((int64_t)r.x - m), dirty_clamp((int64_t)r.y - m),
                           dirty_clamp((int64_t)r.w + 2 * (int64_t)m),
                           dirty_clamp((int64_t)r.h + 2 * (int64_t)m) };
    if (ui->ndirty < 8) {
        ui->dirty[ui->ndirty++] = r;
        return;
    }
    struct gui_rect u = r;
    for (size_t i = 0; i < ui->ndirty; i++) u = dirty_union(u, ui->dirty[i]);
    ui->dirty[0] = u;
    ui->ndirty = 1;
}

void gui_ui_mark_node(struct gui_ui *ui, const char *id)
{
    int at = gui_tree_find(ui->tree, id);
    if (at >= 0) gui_ui_mark_rect(ui, ui->tree->nodes[at].frame);
}

size_t gui_ui_take_dirty(struct gui_ui *ui, struct gui_rect *out, size_t cap)
{
    size_t n = ui->ndirty < cap ? ui->ndirty : cap;
    memcpy(out, ui->dirty, n * sizeof(*out));
    ui->ndirty = 0;
    return n;
}

void gui_ui_toast(struct gui_ui *ui, const char *utf8, uint32_t ms)
{
    snprintf(ui->toast, sizeof(ui->toast), "%s", utf8 ? utf8 : "");
    ui->toast_until_ns = gui_now_ns() + (uint64_t)ms * 1000000ull;
    gui_ui_mark_rect(ui, (struct gui_rect){ ui->w / 3, dirty_clamp((int64_t)ui->h - gui_px(ui, 110)), dirty_clamp((int64_t)ui->w - ui->w / 3),
                                            gui_px(ui, 110) });
}

bool gui_ui_tick(struct gui_ui *ui)
{
    if (!ui->toast[0] || gui_now_ns() < ui->toast_until_ns) return false;
    ui->toast[0] = 0;
    gui_ui_mark_rect(ui, (struct gui_rect){ ui->w / 3, dirty_clamp((int64_t)ui->h - gui_px(ui, 110)), dirty_clamp((int64_t)ui->w - ui->w / 3),
                                            gui_px(ui, 110) });
    return true;
}

void gui_ui_blink(struct gui_ui *ui)
{
    ui->caret_on = !ui->caret_on;
    gui_ui_mark_node(ui, ui->focus);
}

bool gui_ui_wants_blink(const struct gui_ui *ui)
{
    int at = gui_tree_find(ui->tree, ui->focus);
    return at >= 0 && ui->tree->nodes[at].kind == GUI_INPUT && ui->win_focused;
}

/* ---- scope, visibility, hit testing ---------------------------------- */

static bool gui_ancestors_clear(const struct gui_tree *t, uint16_t i, uint16_t flags)
{
    for (; i != GUI_NONE; i = t->nodes[i].parent)
        if (t->nodes[i].flags & flags) return false;
    return true;
}

bool gui_node_visible(const struct gui_tree *t, uint16_t i)
{
    return gui_ancestors_clear(t, i, GUI_F_HIDDEN);
}

static int open_dialog(const struct gui_tree *t)
{
    int found = -1;
    for (uint16_t i = 0; i < t->count; i++)
        if (t->nodes[i].kind == GUI_DIALOG && gui_node_visible(t, i)) found = i;
    return found;
}

static bool in_scope(const struct gui_tree *t, uint16_t i, int dialog)
{
    if (dialog < 0) return true;
    for (; i != GUI_NONE; i = t->nodes[i].parent)
        if (i == (uint16_t)dialog) return true;
    return false;
}

static bool interactive(const struct gui_node *n)
{
    return (n->flags & GUI_F_FOCUSABLE) && !(n->flags & GUI_F_DISABLED);
}

static bool guisp_enabled(const struct gui_tree *t, uint16_t i)
{
    return gui_ancestors_clear(t, i, GUI_F_DISABLED);
}

static bool guisp_available(const struct gui_tree *t, uint16_t i, int dialog)
{
    return gui_node_visible(t, i) && guisp_enabled(t, i) && in_scope(t, i, dialog);
}

static int guisp_focus_target(struct gui_ui *ui, int dialog)
{
    const struct gui_tree *t = ui->tree;
    int f = gui_tree_find(t, ui->focus);
    if (f >= 0 && interactive(&t->nodes[f]) && guisp_available(t, (uint16_t)f, dialog))
        return f;
    ui->focus[0] = 0;
    return -1;
}

static bool guisp_pointer_path(const struct gui_tree *t, uint16_t i, int32_t x, int32_t y)
{
    while (t->nodes[i].kind != GUI_DIALOG) {
        uint16_t parent = t->nodes[i].parent;
        if (parent == GUI_NONE) break;
        if (t->nodes[parent].kind == GUI_SPLIT &&
            !gui_rect_contains(t->nodes[i].frame, x, y)) return false;
        if (gui_node_scrolls(&t->nodes[parent]) &&
            !gui_rect_contains(t->nodes[parent].frame, x, y)) return false;
        i = parent;
    }
    return true;
}

static bool guisp_pointer_target(const struct gui_ui *ui, uint16_t i, int32_t x, int32_t y)
{
    const struct gui_node *n = &ui->tree->nodes[i];
    if (!guisp_pointer_path(ui->tree, i, x, y)) return false;
    if (n->kind == GUI_SPLIT) {
        struct gui_rect bar = gui_split_geometry(ui, n, n->frame).divider;
        return gui_rect_contains(bar, x, y);
    }
    return interactive(n) && gui_rect_contains(n->frame, x, y);
}

static const struct gui_node *guisp_captured(struct gui_ui *ui)
{
    unsigned token = ui->split_capture;
    if (!token || token > GUI_MAX_SPLITS || !ui->win_focused) return NULL;
    const struct gui_tree *t = ui->tree;
    int at = gui_tree_find(t, ui->splits[token - 1].id);
    if (at < 0 || !guisp_available(t, (uint16_t)at, open_dialog(t))) return NULL;
    const struct gui_node *n = &t->nodes[at];
    if (n->kind != GUI_SPLIT) return NULL;
    struct gui_rect bar = gui_split_geometry(ui, n, n->frame).divider;
    return bar.w > 0 && bar.h > 0 ? n : NULL;
}

void gui_split_revalidate(struct gui_ui *ui)
{
    if (ui->split_capture && !guisp_captured(ui)) ui->split_capture = 0;
}

static bool guisp_capture_event(struct gui_ui *ui, const struct gui_event *ev)
{
    if (!ui->split_capture) return false;
    bool release = ev->type == GUI_EV_MOUSE_BUTTON &&
                   ev->button.button == 1 && !ev->button.down;
    const struct gui_node *n = guisp_captured(ui);
    if (!n || (ev->type == GUI_EV_FOCUS && !ev->focus.gained)) {
        ui->split_capture = 0;
        return release;
    }
    if (release) {
        ui->last_mx = ev->button.x;
        ui->last_my = ev->button.y;
        gui_split_move(ui, n, ev->button.x, ev->button.y);
        ui->split_capture = 0;
        return true;
    }
    if (ev->type != GUI_EV_MOUSE_MOVE) return false;
    ui->last_mx = ev->move.x;
    ui->last_my = ev->move.y;
    gui_split_move(ui, n, ev->move.x, ev->move.y);
    return true;
}

void gui_ui_rebind(struct gui_ui *ui)
{
    ui->layout_dirty = true;
    gui_split_sync(ui);
    (void)guisp_focus_target(ui, open_dialog(ui->tree));
    if (gui_tree_find(ui->tree, ui->hover) < 0) ui->hover[0] = 0;
    if (gui_tree_find(ui->tree, ui->pressed) < 0) ui->pressed[0] = 0;
}

bool gui_ui_context_press(const struct gui_ui *ui, const struct gui_event *ev, const char *id)
{
    if (!ui || !ev || !id || ev->type != GUI_EV_MOUSE_BUTTON || ev->button.button != 2 || !ev->button.down)
        return false;
    const struct gui_tree *t = ui->tree;
    int at = gui_tree_find(t, id);
    return at >= 0 && open_dialog(t) < 0 &&
           guisp_available(t, (uint16_t)at, -1) &&
           guisp_pointer_path(t, (uint16_t)at, ev->button.x, ev->button.y) &&
           gui_rect_contains(t->nodes[at].frame, ev->button.x, ev->button.y);
}

static int hit_test(const struct gui_ui *ui, int32_t x, int32_t y, bool wheel)
{
    const struct gui_tree *t = ui->tree;
    int dialog = open_dialog(t), found = -1;
    for (uint16_t i = 0; i < t->count; i++) {
        const struct gui_node *n = &t->nodes[i];
        bool viewport = wheel && gui_node_scrolls(n) && gui_rect_contains(n->frame, x, y) &&
                        guisp_pointer_path(t, i, x, y);
        if (guisp_available(t, i, dialog) && (viewport || guisp_pointer_target(ui, i, x, y)))
            found = i;
    }
    return found;
}

static void set_focus(struct gui_ui *ui, const char *id, bool kbd)
{
    if (strcmp(ui->focus, id)) {
        gui_ui_mark_node(ui, ui->focus);
        snprintf(ui->focus, sizeof(ui->focus), "%s", id);
        gui_ui_mark_node(ui, id);
    }
    ui->kbd_focus = kbd;
    ui->caret_on = true;
}

void gui_ui_focus(struct gui_ui *ui, const char *id) { set_focus(ui, id, true); }

static void update_hover(struct gui_ui *ui, int32_t x, int32_t y);
static void table_pointer_at(struct gui_ui *ui, int32_t x, int32_t y);

static bool scroll_overflows(struct gui_ui *ui, const struct gui_node *n)
{
    struct gui_scroll_state *s = gui_ui_scroll_find(ui, n->id);
    return s && s->content_h > n->frame.h;
}

/* Nearest overflowing scroll box at or above `at`, including `at` itself. */
static struct gui_node *scroll_ancestor(struct gui_ui *ui, int at)
{
    uint16_t i;
    if (at < 0) return NULL;
    i = (uint16_t)at;
    while (i != GUI_NONE) {
        struct gui_node *n = &ui->tree->nodes[i];
        if (gui_node_scrolls(n) && scroll_overflows(ui, n)) return n;
        i = n->parent;
    }
    return NULL;
}

static struct gui_node *scroll_last(struct gui_ui *ui)
{
    struct gui_node *found = NULL;
    for (uint16_t i = 0; i < ui->tree->count; i++) {
        struct gui_node *n = &ui->tree->nodes[i];
        if (gui_node_scrolls(n) && scroll_overflows(ui, n)) found = n;
    }
    return found;
}

/* Focused content wins; otherwise the box under the pointer, else the last one. */
static struct gui_node *active_scroll(struct gui_ui *ui, int focus)
{
    struct gui_node *n = scroll_ancestor(ui, focus);
    int hit;
    if (n) return n;
    hit = hit_test(ui, ui->last_mx, ui->last_my, true);
    n = scroll_ancestor(ui, hit);
    return n ? n : scroll_last(ui);
}

static bool page_key(enum gui_key k)
{
    return k == GUI_KEY_PAGE_UP || k == GUI_KEY_PAGE_DOWN ||
           k == GUI_KEY_HOME || k == GUI_KEY_END;
}

static int32_t page_step(const struct gui_ui *ui, const struct gui_node *n)
{
    int32_t step = n->frame.h - gui_px(ui, 48);
    return step > 1 ? step : 1;
}

static int32_t page_target(enum gui_key k, int32_t offset, int32_t limit, int32_t step)
{
    int64_t next = offset;
    if (k == GUI_KEY_HOME) next = 0;
    else if (k == GUI_KEY_END) next = limit;
    else if (k == GUI_KEY_PAGE_DOWN) next = (int64_t)offset + step;
    else if (k == GUI_KEY_PAGE_UP) next = (int64_t)offset - step;
    if (next < 0) return 0;
    if (next > limit) return limit;
    return (int32_t)next;
}

static bool scroll_page(struct gui_ui *ui, enum gui_key k, int focus)
{
    struct gui_node *n;
    struct gui_scroll_state *s;
    int32_t limit;
    if (!page_key(k)) return false;
    n = active_scroll(ui, focus);
    if (!n) return false;
    s = gui_ui_scroll_find(ui, n->id);
    if (!s) return false;
    limit = s->content_h - n->frame.h;
    return gui_ui_scroll_to(ui, n, page_target(k, s->offset, limit, page_step(ui, n)));
}

static bool owns_page_keys(const struct gui_node *n)
{
    return n->kind == GUI_INPUT || n->kind == GUI_TABLE;
}

static void scroll_settled(struct gui_ui *ui, bool moved)
{
    if (!moved) return;
    update_hover(ui, ui->last_mx, ui->last_my);
    table_pointer_at(ui, ui->last_mx, ui->last_my);
}

static void maybe_page(struct gui_ui *ui, enum gui_key k, int dialog, int focus)
{
    if (dialog >= 0) return;
    if (focus >= 0 && owns_page_keys(&ui->tree->nodes[focus])) return;
    scroll_settled(ui, scroll_page(ui, k, focus));
}

static int32_t fit_margin(int32_t view_h, int32_t node_h, int32_t want)
{
    int32_t room;
    if (node_h + 2 * want <= view_h) return want;
    room = (view_h - node_h) / 2;
    return room > 0 ? room : 0;
}

static int32_t reveal_delta(const struct gui_rect *view, const struct gui_rect *node, int32_t want)
{
    int32_t margin, top, bot, node_bot;
    if (node->h >= view->h) return node->y - view->y;
    margin = fit_margin(view->h, node->h, want);
    top = view->y + margin;
    bot = view->y + view->h - margin;
    node_bot = node->y + node->h;
    if (node->y < top) return node->y - top;
    if (node_bot > bot) return node_bot - bot;
    return 0;
}

static void reveal_in(struct gui_ui *ui, struct gui_node *box, const struct gui_node *target)
{
    struct gui_scroll_state *s;
    int64_t next;
    int32_t delta, limit;
    if (!scroll_overflows(ui, box)) return;
    s = gui_ui_scroll_find(ui, box->id);
    if (!s) return;
    delta = reveal_delta(&box->frame, &target->frame, gui_px(ui, 12));
    if (!delta) return;
    limit = s->content_h - box->frame.h;
    next = (int64_t)s->offset + delta;
    if (next < 0) next = 0;
    if (next > limit) next = limit;
    if (next == s->offset) return;
    scroll_settled(ui, gui_ui_scroll_to(ui, box, (int32_t)next));
}

/* Only a real Tab / Shift+Tab move. Layout and paint never call this. */
static void reveal_focus(struct gui_ui *ui, int at)
{
    uint16_t p;
    if (at < 0) return;
    p = ui->tree->nodes[at].parent;
    while (p != GUI_NONE) {
        struct gui_node *box = &ui->tree->nodes[p];
        if (gui_node_scrolls(box)) reveal_in(ui, box, &ui->tree->nodes[at]);
        p = box->parent;
    }
}

static void focus_step(struct gui_ui *ui, bool back)
{
    const struct gui_tree *t = ui->tree;
    int dialog = open_dialog(t), cur = gui_tree_find(t, ui->focus), pick = -1;
    int count = (int)t->count;
    for (int k = 1; k <= count; k++) {
        int i = back ? (cur < 0 ? count - k : ((cur - k) % count + count) % count)
                     : (cur < 0 ? k - 1 : (cur + k) % count);
        if (interactive(&t->nodes[i]) && guisp_available(t, (uint16_t)i, dialog)) {
            pick = i;
            break;
        }
    }
    if (pick >= 0) {
        bool moved = strcmp(ui->focus, t->nodes[pick].id) != 0;
        set_focus(ui, t->nodes[pick].id, true);
        if (moved) reveal_focus(ui, pick);
    }
}

static bool fire(const struct gui_node *n, struct gui_action *out)
{
    if (!n->action[0]) return false;
    snprintf(out->name, sizeof(out->name), "%s", n->action);
    snprintf(out->node_id, sizeof(out->node_id), "%s", n->id);
    out->row = -1;
    return true;
}

static bool fire_default(struct gui_ui *ui, struct gui_action *out)
{
    const struct gui_tree *t = ui->tree;
    int dialog = open_dialog(t);
    for (uint16_t i = 0; i < t->count; i++)
        if (t->nodes[i].kind == GUI_BUTTON && (t->nodes[i].flags & GUI_F_DEFAULT) &&
            interactive(&t->nodes[i]) && guisp_available(t, i, dialog))
            return fire(&t->nodes[i], out);
    return false;
}

static bool guisp_text_key(struct gui_ui *ui, const struct gui_event *ev,
                           const struct gui_node *n)
{
    if (ev->key.key == GUI_KEY_C && (ev->mods & GUI_MOD_CTRL) && ui->win) {
        const char *s = n->bind[0] ? gui_ui_get(ui, n->bind) : gui_tree_text(ui->tree, n);
        gui_clipboard_set_text(ui->win, s, strlen(s));
    }
    return false;
}

static bool key_on_focus(struct gui_ui *ui, const struct gui_event *ev, struct gui_node *n,
                         struct gui_action *out)
{
    enum gui_key k = ev->key.key;
    switch (n->kind) {
    case GUI_BUTTON:
        return (k == GUI_KEY_ENTER || k == GUI_KEY_SPACE) && fire(n, out);
    case GUI_INPUT:
        if (gui_ui_text_key(ui, ev, n)) return false;
        return k == GUI_KEY_ENTER && fire_default(ui, out);
    case GUI_TABLE:
        return gui_ui_table_key(ui, n, ev, out);
    case GUI_TEXT:
        if (guisp_text_key(ui, ev, n)) return true;
        return k == GUI_KEY_ENTER && fire_default(ui, out);
    default: return false;
    }
}

static void focus_edge(struct gui_ui *ui, int dialog, bool last)
{
    const struct gui_tree *t = ui->tree;
    int count = (int)t->count;
    for (int k = 0; k < count; k++) {
        int i = last ? count - 1 - k : k;
        if (interactive(&t->nodes[i]) && guisp_available(t, (uint16_t)i, dialog)) {
            set_focus(ui, t->nodes[i].id, true);
            return;
        }
    }
}

static bool popup_nav_key(struct gui_ui *ui, int dialog, enum gui_key k)
{
    if (dialog < 0 || !gui_ui_is_popup(&ui->tree->nodes[dialog])) return false;
    if (k == GUI_KEY_DOWN || k == GUI_KEY_UP) {
        focus_step(ui, k == GUI_KEY_UP);
        return true;
    }
    if (k == GUI_KEY_HOME || k == GUI_KEY_END) {
        focus_edge(ui, dialog, k == GUI_KEY_END);
        return true;
    }
    return false;
}

static bool on_key(struct gui_ui *ui, const struct gui_event *ev, struct gui_action *out)
{
    if (!ev->key.down) return false;
    enum gui_key k = ev->key.key;
    if (k == GUI_KEY_TAB) {
        focus_step(ui, (ev->mods & GUI_MOD_SHIFT) != 0);
        return false;
    }
    int dialog = open_dialog(ui->tree);
    if (k == GUI_KEY_ESCAPE && dialog >= 0) return fire(&ui->tree->nodes[dialog], out);
    if (popup_nav_key(ui, dialog, k)) return false;
    int f = guisp_focus_target(ui, dialog);
    if (f >= 0) {
        ui->kbd_focus = true;
        if (key_on_focus(ui, ev, &ui->tree->nodes[f], out)) return true;
        if (ui->tree->nodes[f].kind != GUI_BUTTON || k != GUI_KEY_ENTER) {
            maybe_page(ui, k, dialog, f);
            return false;
        }
    } else maybe_page(ui, k, dialog, f);
    return k == GUI_KEY_ENTER && fire_default(ui, out);
}

static struct gui_node *scroll_node(struct gui_ui *ui, uint8_t slot)
{
    int at;
    struct gui_node *n;
    if (!slot || slot > GUI_MAX_SCROLLS || !ui->scrolls[slot - 1].id[0]) return NULL;
    at = gui_tree_find(ui->tree, ui->scrolls[slot - 1].id);
    if (at < 0) return NULL;
    n = &ui->tree->nodes[at];
    return gui_node_scrolls(n) ? n : NULL;
}

static void scroll_mark(struct gui_ui *ui, uint8_t slot)
{
    struct gui_node *n = scroll_node(ui, slot);
    struct gui_rect track, thumb;
    if (n && gui_ui_scroll_bar(ui, n, &track, &thumb)) gui_ui_mark_rect(ui, track);
}

static void scroll_hot_set(struct gui_ui *ui, uint8_t slot)
{
    uint8_t old = ui->scroll_hot;
    if (slot == old) return;
    ui->scroll_hot = slot;
    scroll_mark(ui, old);
    scroll_mark(ui, slot);
}

static uint8_t scroll_at(struct gui_ui *ui, int32_t x, int32_t y, struct gui_rect *thumb_out)
{
    const struct gui_tree *t = ui->tree;
    int dialog = open_dialog(t);
    uint8_t found = 0;
    for (uint16_t i = 0; i < t->count; i++) {
        const struct gui_node *n = &t->nodes[i];
        struct gui_rect track, thumb;
        struct gui_scroll_state *s;
        if (!gui_node_scrolls(n) || !guisp_available(t, i, dialog)) continue;
        if (!gui_ui_scroll_bar(ui, n, &track, &thumb) || !gui_rect_contains(track, x, y)) continue;
        if (!guisp_pointer_path(t, i, x, y)) continue;
        s = gui_ui_scroll_find(ui, n->id);
        found = s ? (uint8_t)((s - ui->scrolls) + 1) : 0;
        if (thumb_out) *thumb_out = thumb;
    }
    return found;
}

static int32_t scroll_grab_for(struct gui_rect thumb, int32_t y)
{
    int32_t grab = y - thumb.y;
    if (grab < 0 || grab >= thumb.h) return thumb.h / 2;
    return grab;
}

static bool scroll_press(struct gui_ui *ui, int32_t x, int32_t y)
{
    struct gui_rect thumb;
    struct gui_node *n;
    uint8_t slot = scroll_at(ui, x, y, &thumb);
    if (!slot) return false;
    n = scroll_node(ui, slot);
    ui->scroll_drag = slot;
    ui->scroll_grab = scroll_grab_for(thumb, y);
    scroll_hot_set(ui, slot);
    if (n) gui_ui_scroll_place(ui, n, y, ui->scroll_grab);
    gui_ui_table_pointer(ui, NULL, -1);
    return true;
}

static void scroll_release(struct gui_ui *ui, int32_t x, int32_t y)
{
    uint8_t slot = ui->scroll_drag;
    ui->scroll_drag = 0;
    scroll_hot_set(ui, x < 0 && y < 0 ? 0 : scroll_at(ui, x, y, NULL));
    scroll_mark(ui, slot);
}

static bool scroll_capture(struct gui_ui *ui, const struct gui_event *ev)
{
    struct gui_node *n;
    if (!ui->scroll_drag) return false;
    if (ev->type == GUI_EV_FOCUS && !ev->focus.gained) {
        ui->scroll_drag = 0;
        return false;
    }
    if (ev->type == GUI_EV_MOUSE_BUTTON && ev->button.button == 1 && !ev->button.down) {
        scroll_release(ui, ev->button.x, ev->button.y);
        return true;
    }
    if (ev->type != GUI_EV_MOUSE_MOVE || (ev->move.x < 0 && ev->move.y < 0))
        return ev->type == GUI_EV_MOUSE_MOVE;
    n = scroll_node(ui, ui->scroll_drag);
    if (n) gui_ui_scroll_place(ui, n, ev->move.y, ui->scroll_grab);
    return true;
}

static void scroll_hover(struct gui_ui *ui, int32_t x, int32_t y)
{
    if (ui->scroll_drag) return;
    scroll_hot_set(ui, x < 0 && y < 0 ? 0 : scroll_at(ui, x, y, NULL));
}

static void hover_mark(struct gui_ui *ui, const char *id)
{
    int at = id[0] ? gui_tree_find(ui->tree, id) : -1;
    if (at < 0 || ui->tree->nodes[at].kind == GUI_TABLE) return;
    gui_ui_mark_rect(ui, ui->tree->nodes[at].frame);
}

static void update_hover(struct gui_ui *ui, int32_t x, int32_t y)
{
    int h;
    const char *id;
    ui->last_mx = x;
    ui->last_my = y;
    h = ui->scroll_hot || ui->scroll_drag ? -1 : hit_test(ui, x, y, false);
    id = h >= 0 ? ui->tree->nodes[h].id : "";
    if (!strcmp(id, ui->hover)) return;
    hover_mark(ui, ui->hover);
    snprintf(ui->hover, sizeof(ui->hover), "%s", id);
    hover_mark(ui, id);
}

static void table_pointer_at(struct gui_ui *ui, int32_t x, int32_t y)
{
    int h;
    if (ui->scroll_hot || (x < 0 && y < 0)) {
        gui_ui_table_pointer(ui, NULL, -1);
        return;
    }
    h = hit_test(ui, x, y, false);
    if (h >= 0 && ui->tree->nodes[h].kind == GUI_TABLE)
        gui_ui_table_pointer(ui, ui->tree->nodes[h].id,
                             gui_ui_table_row_at(ui, &ui->tree->nodes[h], x, y));
    else gui_ui_table_pointer(ui, NULL, -1);
}

static void on_move(struct gui_ui *ui, int32_t x, int32_t y)
{
    int p;
    scroll_hover(ui, x, y);
    update_hover(ui, x, y);
    table_pointer_at(ui, x, y);
    p = gui_tree_find(ui->tree, ui->pressed);
    if (p >= 0 && ui->tree->nodes[p].kind == GUI_INPUT)
        gui_ui_input_click(ui, &ui->tree->nodes[p], x, true);
}

static void on_wheel(struct gui_ui *ui, const struct gui_event *ev)
{
    int at = hit_test(ui, ev->wheel.x, ev->wheel.y, true);
    if (at < 0) return;
    struct gui_node *n = &ui->tree->nodes[at];
    if (n->kind == GUI_TABLE) {
        gui_ui_table_wheel(ui, n, ev->wheel.dy);
        return;
    }
    while (!gui_node_scrolls(n)) {
        if (n->parent == GUI_NONE || n->kind == GUI_DIALOG) return;
        n = &ui->tree->nodes[n->parent];
    }
    if (gui_ui_scroll_wheel(ui, n, ev->wheel.dy)) update_hover(ui, ev->wheel.x, ev->wheel.y);
}

/* Right button: a table row asks for its context menu; outside an open
 * drop-down it closes the drop-down like a left click does. */
static bool on_right_button(struct gui_ui *ui, const struct gui_event *ev, struct gui_action *out)
{
    if (!ev->button.down) return false;
    int h = hit_test(ui, ev->button.x, ev->button.y, false), dialog = open_dialog(ui->tree);
    if (h < 0) return dialog >= 0 && gui_ui_is_popup(&ui->tree->nodes[dialog]) && fire(&ui->tree->nodes[dialog], out);
    struct gui_node *n = &ui->tree->nodes[h];
    if (n->kind != GUI_TABLE) return false;
    set_focus(ui, n->id, false);
    return gui_ui_table_menu(ui, n, ev->button.x, ev->button.y, out);
}

static bool guisp_primary_down(struct gui_ui *ui, const struct gui_event *ev,
                                struct gui_action *out, int h)
{
    if (h < 0) {
        int dialog = open_dialog(ui->tree);
        if (dialog < 0) set_focus(ui, "", false);
        else if (gui_ui_is_popup(&ui->tree->nodes[dialog])) return fire(&ui->tree->nodes[dialog], out);
        return false;
    }
    struct gui_node *n = &ui->tree->nodes[h];
    if (n->kind == GUI_SPLIT) {
        (void)gui_split_start(ui, n, ev->button.x, ev->button.y);
        return false;
    }
    set_focus(ui, n->id, false);
    snprintf(ui->pressed, sizeof(ui->pressed), "%s", n->id);
    gui_ui_mark_rect(ui, n->frame);
    if (n->kind == GUI_INPUT) {
        gui_ui_input_click(ui, n, ev->button.x, (ev->mods & GUI_MOD_SHIFT) != 0);
        if (ev->button.clicks >= 2) {
            struct gui_event all = { .type = GUI_EV_KEY, .mods = GUI_MOD_CTRL,
                                     .key = { GUI_KEY_A, 0, true, false } };
            (void)gui_ui_text_key(ui, &all, n);
        }
    }
    if (n->kind == GUI_TABLE) {
        out->row = ev->button.clicks >= 2 ? -2 : -1; /* -2 asks the table for "<bind>.open" */
        bool fired = gui_ui_table_click(ui, n, ev->button.x, ev->button.y, out);
        if (!fired) out->row = -1;
        return fired;
    }
    return false;
}

static bool on_button(struct gui_ui *ui, const struct gui_event *ev, struct gui_action *out)
{
    ui->last_mx = ev->button.x;
    ui->last_my = ev->button.y;
    if (ev->button.button == 2) return on_right_button(ui, ev, out);
    if (ev->button.button != 1) return false;
    int h = hit_test(ui, ev->button.x, ev->button.y, false);
    if (ev->button.down) {
        if (scroll_press(ui, ev->button.x, ev->button.y)) return false;
        return guisp_primary_down(ui, ev, out, h);
    }
    int p = gui_tree_find(ui->tree, ui->pressed);
    ui->pressed[0] = 0;
    if (p < 0) return false;
    gui_ui_mark_rect(ui, ui->tree->nodes[p].frame);
    return h == p && ui->tree->nodes[p].kind == GUI_BUTTON && fire(&ui->tree->nodes[p], out);
}

static void pointer_release(struct gui_ui *ui)
{
    if (ui->pressed[0]) {
        gui_ui_mark_node(ui, ui->pressed);
        ui->pressed[0] = 0;
    }
    if (ui->hover[0]) {
        gui_ui_mark_node(ui, ui->hover);
        ui->hover[0] = 0;
    }
    ui->scroll_drag = 0;
    scroll_hot_set(ui, 0);
    gui_ui_table_pointer(ui, NULL, -1);
}

static bool guisp_text_event(struct gui_ui *ui, const struct gui_event *ev)
{
    int f = guisp_focus_target(ui, open_dialog(ui->tree));
    if (f >= 0 && ui->tree->nodes[f].kind == GUI_INPUT &&
        !(ev->mods & GUI_MOD_CTRL))
        (void)gui_ui_text_insert(ui, &ui->tree->nodes[f], ev->text.codepoint);
    return false;
}

bool gui_ui_event(struct gui_ui *ui, const struct gui_event *ev, struct gui_action *out)
{
    memset(out, 0, sizeof(*out));
    out->row = -1;
    if (ui->layout_dirty) gui_ui_layout(ui, ui->w, ui->h);
    if (guisp_capture_event(ui, ev)) return false;
    if (scroll_capture(ui, ev)) return false;
    switch (ev->type) {
    case GUI_EV_KEY: return on_key(ui, ev, out);
    case GUI_EV_TEXT: return guisp_text_event(ui, ev);
    case GUI_EV_MOUSE_MOVE: on_move(ui, ev->move.x, ev->move.y); return false;
    case GUI_EV_MOUSE_BUTTON: return on_button(ui, ev, out);
    case GUI_EV_MOUSE_WHEEL: on_wheel(ui, ev); return false;
    case GUI_EV_FOCUS:
        ui->win_focused = ev->focus.gained;
        if (!ev->focus.gained) pointer_release(ui);
        gui_ui_mark_node(ui, ui->focus);
        return false;
    default: return false;
    }
}

static bool table_row_hot(const struct gui_ui *ui, const char *id)
{
    for (size_t i = 0; i < 4; i++) {
        const struct gui_table_state *st = &ui->tables_st[i];
        if (st->id[0] && !strcmp(st->id, id) && st->hover >= 0) return true;
    }
    return false;
}

enum gui_cursor gui_ui_cursor(const struct gui_ui *ui)
{
    int h;
    if (ui->scroll_drag || ui->scroll_hot) return GUI_CURSOR_HAND;
    h = hit_test(ui, ui->last_mx, ui->last_my, false);
    if (h < 0) return GUI_CURSOR_ARROW;
    switch (ui->tree->nodes[h].kind) {
    case GUI_INPUT: return GUI_CURSOR_IBEAM;
    case GUI_BUTTON: return GUI_CURSOR_HAND;
    case GUI_TABLE:
        return table_row_hot(ui, ui->tree->nodes[h].id) ? GUI_CURSOR_HAND : GUI_CURSOR_ARROW;
    default: return GUI_CURSOR_ARROW;
    }
}
