/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: retain split positions by ID and share bounded pane geometry
 * between layout, painting, hit testing and pointer capture. */
#include <string.h>

#include "gui/ui.h"

static int64_t guisp_bound(int64_t value, int64_t upper)
{
    if (value < 0) return 0;
    return value > upper ? upper : value;
}

int gui_split_lookup(const struct gui_ui *ui, const char *id)
{
    if (!id || !*id) return -1;
    for (unsigned i = 0; i < GUI_MAX_SPLITS; ++i)
        if (!strcmp(ui->splits[i].id, id)) return (int)i;
    return -1;
}

static void guisp_sweep(struct gui_ui *ui)
{
    for (unsigned i = 0; i < GUI_MAX_SPLITS; ++i) {
        struct gui_split_state *s = &ui->splits[i];
        if (!s->id[0]) continue;
        int at = gui_tree_find(ui->tree, s->id);
        if (at >= 0 && ui->tree->nodes[at].kind == GUI_SPLIT) {
            s->permille = (uint16_t)guisp_bound(s->permille, 1000);
            continue;
        }
        if (ui->split_capture == i + 1) ui->split_capture = 0;
        *s = (struct gui_split_state){0};
    }
}

void gui_split_sync(struct gui_ui *ui)
{
    guisp_sweep(ui);
    unsigned free_slot = 0;
    for (uint16_t i = 0; i < ui->tree->count; ++i) {
        const struct gui_node *n = &ui->tree->nodes[i];
        if (n->kind != GUI_SPLIT || gui_split_lookup(ui, n->id) >= 0) continue;
        while (free_slot < GUI_MAX_SPLITS && ui->splits[free_slot].id[0])
            ++free_slot;
        if (free_slot == GUI_MAX_SPLITS) return;
        struct gui_split_state *s = &ui->splits[free_slot++];
        memcpy(s->id, n->id, sizeof(s->id));
        s->permille = 500;
    }
}

/* Clip the exclusive endpoint into int32_t before deriving any origin.
 * Equal padding on a tiny odd span consumes its final pixel too. */
static void guisp_inset(int32_t *origin, int32_t *length, int32_t pad)
{
    int64_t span = guisp_bound(*length, (int64_t)INT32_MAX - *origin);
    int64_t inset = guisp_bound(pad, span);
    *origin = (int32_t)((int64_t)*origin + inset);
    *length = (int32_t)guisp_bound(span - 2 * inset, span);
}

static struct gui_rect guisp_slice(struct gui_rect r, bool row,
                                   int64_t offset, int64_t length)
{
    if (row) {
        r.x = (int32_t)((int64_t)r.x + offset);
        r.w = (int32_t)length;
    } else {
        r.y = (int32_t)((int64_t)r.y + offset);
        r.h = (int32_t)length;
    }
    return r;
}

struct gui_split_parts gui_split_geometry(const struct gui_ui *ui,
                                          const struct gui_node *n,
                                          struct gui_rect frame)
{
    struct gui_split_parts parts = {0};
    const struct gui_tree *t = ui->tree;
    if (n->first >= t->count || n->last >= t->count || n->first == n->last)
        return parts;
    int32_t pad = (n->pad > 0 ? gui_px(ui, n->pad) : 0);
    guisp_inset(&frame.x, &frame.w, pad);
    guisp_inset(&frame.y, &frame.h, pad);
    bool first = !(t->nodes[n->first].flags & GUI_F_HIDDEN);
    bool last = !(t->nodes[n->last].flags & GUI_F_HIDDEN);
    if (!first || !last) {
        if (first) parts.pane[0] = frame;
        if (last) parts.pane[1] = frame;
        return parts;
    }
    bool row = n->dir == GUI_ROW;
    int64_t span = row ? frame.w : frame.h;
    int64_t bar = guisp_bound(gui_px(ui, 6), span);
    int slot = gui_split_lookup(ui, n->id);
    int64_t ratio = slot < 0 ? 500 : guisp_bound(ui->splits[slot].permille, 1000);
    int64_t a = (span - bar) * ratio / 1000;
    parts.pane[0] = guisp_slice(frame, row, 0, a);
    parts.divider = guisp_slice(frame, row, a, bar);
    parts.pane[1] = guisp_slice(frame, row, a + bar, span - a - bar);
    return parts;
}

bool gui_split_start(struct gui_ui *ui, const struct gui_node *n,
                     int32_t x, int32_t y)
{
    int slot = gui_split_lookup(ui, n->id);
    if (slot < 0 || !ui->win_focused) return false;
    struct gui_rect bar = gui_split_geometry(ui, n, n->frame).divider;
    if (!gui_rect_contains(bar, x, y)) return false;
    int64_t grab = n->dir == GUI_ROW ? (int64_t)x - bar.x : (int64_t)y - bar.y;
    ui->split_grab = (int32_t)grab;
    ui->split_capture = (uint8_t)(slot + 1);
    ui->pressed[0] = 0;
    return true;
}

void gui_split_move(struct gui_ui *ui, const struct gui_node *n,
                    int32_t x, int32_t y)
{
    int slot = gui_split_lookup(ui, n->id);
    if (slot < 0 || ui->split_capture != slot + 1) return;
    struct gui_split_parts p = gui_split_geometry(ui, n, n->frame);
    if (p.divider.w <= 0 || p.divider.h <= 0) {
        ui->split_capture = 0;
        return;
    }
    bool row = n->dir == GUI_ROW;
    int64_t a = row ? p.pane[0].w : p.pane[0].h;
    int64_t room = a + (row ? p.pane[1].w : p.pane[1].h);
    if (room <= 0) return;
    int64_t offset = row ? (int64_t)x - p.pane[0].x : (int64_t)y - p.pane[0].y;
    int64_t pos = guisp_bound(offset - ui->split_grab, room);
    if (pos == a) return;
    uint16_t ratio = (uint16_t)((pos * 1000 + room / 2) / room);
    if (ui->splits[slot].permille == ratio) return;
    ui->splits[slot].permille = ratio;
    ui->layout_dirty = true;
}

bool gui_split_next(const struct gui_tree *t, const struct gui_node *n,
                    unsigned *cursor, unsigned *pane, uint16_t *child)
{
    while (*cursor < 2) {
        unsigned k = (*cursor)++;
        uint16_t at = k == 0 ? n->first : n->last;
        if (at >= t->count) continue;
        *pane = k;
        *child = at;
        return true;
    }
    return false;
}
