/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: paint the widget tree from theme tokens, clipped to dirty rects:
 * Greenback panels, the nav rail, pills, status icons, buttons and popups. */
#include <stdlib.h>
#include <string.h>

#include "gui/ui.h"

#define RGB(r, g, b) (((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))
#define FOCUS_RING RGB(0x5f, 0xd3, 0x8d)
#define C_HERO RGB(0x5f, 0xd3, 0x8d)
#define C_GREEN RGB(0x1c, 0x84, 0x47)
#define C_TEXT RGB(0xe8, 0xec, 0xe9)
#define C_WHITE RGB(0xff, 0xff, 0xff)
#define C_RAIL RGB(0x08, 0x0a, 0x09)
#define C_HOVER RGB(0x1f, 0x26, 0x21)
#define C_HOVER_LINE RGB(0x3a, 0x47, 0x3f)
#define C_NAV_HOVER RGB(0x12, 0x17, 0x14)
#define C_PRESS RGB(0x14, 0x1a, 0x16)
#define C_PRIMARY_HOT RGB(0x25, 0xa7, 0x5c)
#define C_PRIMARY_DOWN RGB(0x16, 0x6e, 0x3b)
#define C_TRACK RGB(0x18, 0x1e, 0x1a)
#define C_THUMB RGB(0x2a, 0x33, 0x2d)
#define C_DISABLED_FG RGB(0x66, 0x70, 0x6a)
#define C_DISABLED_BG RGB(0x12, 0x17, 0x14)
#define C_DISABLED_LINE RGB(0x2f, 0x3a, 0x33)

size_t gui_ui_glyph_map(const char *in, size_t len, char *out, size_t cap);
int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len);
int32_t gui_ui_fit_px(const struct gui_ui *ui, const struct gui_node *n, const char *s, size_t len,
                      int32_t avail);
bool gui_ui_is_pill(enum gui_style st);
int32_t gui_ui_pill_h(const struct gui_ui *ui, enum gui_style st);
bool gui_ui_is_popup(const struct gui_node *n);
void gui_ui_run_draw(struct gui_surface *s, enum gui_font f, int32_t px, int32_t x, int32_t baseline,
                     const char *str, size_t len, uint32_t color, uint32_t dot_color);
void gui_ui_pill_draw(struct gui_ui *ui, struct gui_surface *s, struct gui_rect r, enum gui_style st,
                      const char *label, size_t len);

static bool is_id(const char *a, const struct gui_node *n)
{
    return a[0] && !strcmp(a, n->id);
}

/* Text with the interim glyph map's dot (1) and circle (2) drawn as shapes. */
void gui_ui_run_draw(struct gui_surface *s, enum gui_font f, int32_t px, int32_t x, int32_t baseline,
                     const char *str, size_t len, uint32_t color, uint32_t dot_color)
{
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && str[i] != 1 && str[i] != 2) continue;
        gui_text_draw(s, f, px, x, baseline, str + start, i - start, color);
        if (i < len) {
            x += gui_text_width(f, px, str + start, i - start);
            int32_t w = gui_text_width(f, px, str[i] == 1 ? " " : "o", 1);
            int32_t r = str[i] == 1 ? (px + 8) / 10 : px * 3 / 10;
            gui_fill_circle(s, x + w / 2, baseline - px * 7 / 20, r < 1 ? 1 : r, str[i] == 1 ? color : dot_color);
            x += w;
        }
        start = i + 1;
    }
}

static void panel(struct gui_ui *ui, struct gui_surface *s, struct gui_rect fr,
                  const struct gui_theme_entry *th)
{
    int32_t rad = gui_px(ui, th->radius);
    if (th->border) {
        gui_fill_round_rect(s, fr, rad, th->border);
        struct gui_rect in = { fr.x + 1, fr.y + 1, fr.w - 2, fr.h - 2 };
        gui_fill_round_rect(s, in, rad > 0 ? rad - 1 : 0, th->bg);
    } else {
        gui_fill_round_rect(s, fr, rad, th->bg);
    }
}

static void focus_ring(struct gui_ui *ui, struct gui_surface *s, struct gui_rect fr, uint32_t color)
{
    int32_t t = gui_px(ui, 2), o = t + gui_px(ui, 2);
    struct gui_rect r = { fr.x - o, fr.y - o, fr.w + 2 * o, fr.h + 2 * o };
    gui_stroke_rect(s, r, t, color);
}

/* Pill: badge colour at alpha 38 over the cell, 1 px border, label in the
 * token's text colour (AA-safe), radius = height / 2. */
void gui_ui_pill_draw(struct gui_ui *ui, struct gui_surface *s, struct gui_rect r, enum gui_style st,
                      const char *label, size_t len)
{
    const struct gui_theme_entry *th = gui_theme(st);
    int32_t px = gui_ui_text_px(ui, st), asc, desc, lh;
    gui_font_metrics(th->font, px, &asc, &desc, &lh);
    gui_fill_round_rect(s, r, r.h / 2, th->border);
    gui_fill_round_rect(s, (struct gui_rect){ r.x + 1, r.y + 1, r.w - 2, r.h - 2 }, r.h / 2 - 1, th->bg);
    int32_t tw = gui_ui_run_width(th->font, px, label, len);
    gui_ui_run_draw(s, th->font, px, r.x + (r.w - tw) / 2, r.y + (r.h - lh) / 2 + asc, label, len, th->fg,
                    th->fg);
}

struct tline { const struct gui_theme_entry *th; int32_t px, asc, lh, x, y; struct gui_rect fr; uint32_t dot; };

static void paint_wrapped(struct gui_surface *s, const struct tline *l, const char *str, size_t len)
{
    size_t at = 0;
    int32_t ly = l->y;
    while (at < len) {
        size_t k = gui_wrap_line(l->th->font, l->px, str + at, len - at, l->fr.w);
        size_t shown = k;
        while (shown > 0 && (str[at + shown - 1] == ' ' || str[at + shown - 1] == '\n')) shown--;
        gui_ui_run_draw(s, l->th->font, l->px, l->x, ly + l->asc, str + at, shown, l->th->fg, l->dot);
        ly += l->lh;
        at += k ? k : len;
    }
}

/* "%2u  word": the index (and the spaces after it) is the dim tile number. */
static size_t backup_index_end(const char *str, size_t len)
{
    size_t i = 0;
    while (i < len && str[i] == ' ') i++;
    if (i >= len || str[i] < '0' || str[i] > '9') return 0;
    while (i < len && str[i] >= '0' && str[i] <= '9') i++;
    while (i < len && str[i] == ' ') i++;
    return i < len ? i : 0;
}

static void paint_backup_word(struct gui_ui *ui, struct gui_surface *s, const struct tline *l,
                              const char *str, size_t len)
{
    size_t cut = backup_index_end(str, len);
    const struct gui_theme_entry *num = gui_theme(GS_BACKUP_WORD_NUM);
    int32_t npx = gui_ui_text_px(ui, GS_BACKUP_WORD_NUM), nasc, ndesc, nlh, x = l->x;
    if (!cut) {
        gui_ui_run_draw(s, l->th->font, l->px, x, l->y + l->asc, str, len, l->th->fg, l->dot);
        return;
    }
    gui_font_metrics(num->font, npx, &nasc, &ndesc, &nlh);
    gui_ui_run_draw(s, num->font, npx, x, l->y + (l->lh - nlh) / 2 + nasc, str, cut, num->fg, num->fg);
    x += gui_ui_run_width(num->font, npx, str, cut);
    gui_ui_run_draw(s, l->th->font, l->px, x, l->y + l->asc, str + cut, len - cut, l->th->fg, l->dot);
}

static void paint_single(struct gui_surface *s, const struct tline *l, const struct gui_node *n,
                         const char *str, size_t len)
{
    const struct gui_theme_entry *th = l->th;
    int32_t tw = gui_ui_run_width(th->font, l->px, str, len), x = l->x;
    if ((n->flags & GUI_F_ELLIPSIS) && tw > l->fr.w && l->fr.w > 0) {
        int32_t dots = gui_text_width(th->font, l->px, "...", 3);
        size_t fit = gui_text_fit(th->font, l->px, str, len, l->fr.w - dots);
        gui_ui_run_draw(s, th->font, l->px, x, l->y + l->asc, str, fit, th->fg, l->dot);
        gui_text_draw(s, th->font, l->px, x + gui_ui_run_width(th->font, l->px, str, fit),
                      l->y + l->asc, "...", 3, th->fg);
        return;
    }
    if (n->flags & GUI_F_RIGHT) x = l->fr.x + l->fr.w - tw;
    gui_ui_run_draw(s, th->font, l->px, x, l->y + l->asc, str, len, th->fg, l->dot);
}

static void paint_text(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    struct tline l = { .th = gui_theme(n->style), .fr = n->frame };
    int32_t desc;
    char str[4200];
    const char *raw = n->bind[0] ? gui_ui_get(ui, n->bind) : gui_tree_text(ui->tree, n);
    size_t len = gui_ui_glyph_map(raw, strlen(raw), str, sizeof(str));
    if (gui_ui_is_pill(n->style)) {
        gui_ui_pill_draw(ui, s, n->frame, n->style, str, len);
        return;
    }
    l.px = gui_ui_fit_px(ui, n, str, len, l.fr.w);
    l.dot = n->style == GS_SYNC_PILL ? C_HERO : l.th->fg;
    gui_font_metrics(l.th->font, l.px, &l.asc, &desc, &l.lh);
    l.x = l.fr.x + (n->style == GS_GROUP_TITLE ? gui_px(ui, 14) : 0);
    l.y = l.fr.y;
    if (n->style == GS_BACKUP_WORD && !(n->flags & GUI_F_WRAP)) {
        paint_backup_word(ui, s, &l, str, len);
        return;
    }
    if ((n->flags & GUI_F_WRAP) && l.fr.w > 0) paint_wrapped(s, &l, str, len);
    else paint_single(s, &l, n, str, len);
    if ((n->flags & GUI_F_SELECTABLE) && is_id(ui->focus, n) && ui->kbd_focus)
        focus_ring(ui, s, l.fr, FOCUS_RING);
}

/* ---- buttons ---- */

static bool is_nav(enum gui_style st)
{
    return st == GS_NAV || st == GS_NAV_ACTIVE || (st >= GS_NAV_ITEM && st <= GS_NAV_ADV_ACTIVE);
}

static bool nav_active(enum gui_style st)
{
    return st == GS_NAV_ACTIVE || st == GS_NAV_ITEM_ACTIVE || st == GS_NAV_ADV_ACTIVE;
}

/* Hover and pressed colours from dark.qss, per button family. */
static void button_disabled(const struct gui_node *n, struct gui_theme_entry *th)
{
    bool flat = is_nav(n->style) || n->style == GS_MENU_ITEM;
    th->fg = C_DISABLED_FG;
    if (!flat && n->style != GS_MENUBAR_ITEM) {
        th->bg = C_DISABLED_BG;
        th->border = C_DISABLED_LINE;
    } else {
        th->border = 0;
    }
}

static void button_hot(enum gui_style st, bool pressed, struct gui_theme_entry *th)
{
    switch (st) {
    case GS_BUTTON_PRIMARY: th->bg = th->border = pressed ? C_PRIMARY_DOWN : C_PRIMARY_HOT; break;
    case GS_BUTTON_AMBER: th->bg = th->border = pressed ? RGB(0xc2, 0x73, 0x1f) : RGB(0xe0, 0x94, 0x44); break;
    case GS_BACKUP_BTN:
        th->bg = pressed ? C_PRESS : C_HOVER;
        th->border = C_HOVER_LINE;
        break;
    case GS_MENU_ITEM:
    case GS_MENUBAR_ITEM:
        th->bg = C_HOVER;
        th->border = C_HOVER_LINE;
        break;
    default:
        if (is_nav(st) && !nav_active(st)) {
            th->bg = C_NAV_HOVER;
            th->fg = C_TEXT;
        } else if (!is_nav(st)) {
            th->bg = pressed ? C_PRESS : C_HOVER;
            th->border = C_HOVER_LINE;
        }
        break;
    }
}

static void button_state(struct gui_ui *ui, const struct gui_node *n, struct gui_theme_entry *th)
{
    bool pressed = is_id(ui->pressed, n), hover = is_id(ui->hover, n);
    if (n->flags & GUI_F_DISABLED) {
        button_disabled(n, th);
        if (n->parent != GUI_NONE && ui->tree->nodes[n->parent].kind == GUI_TABS)
            th->fg = GUI_SPLIT_INK;
    }
    else if (pressed || hover) button_hot(n->style, pressed, th);
}

static void gear(struct gui_ui *ui, struct gui_surface *s, int32_t cx, int32_t cy, uint32_t color, uint32_t bg)
{
    for (int k = 0; k < 8; k++) { /* eight teeth */
        static const int8_t dx[8] = { 0, 4, 6, 4, 0, -4, -6, -4 }, dy[8] = { -6, -4, 0, 4, 6, 4, 0, -4 };
        gui_fill_circle(s, cx + gui_px(ui, dx[k]), cy + gui_px(ui, dy[k]), gui_px(ui, 1) + 1, color);
    }
    gui_fill_circle(s, cx, cy, gui_px(ui, 5), color);
    gui_fill_circle(s, cx, cy, gui_px(ui, 2), bg);
}

struct nav_seg { int8_t x0, y0, x1, y1; };

enum nav_glyph {
    NG_NONE, NG_HOUSE, NG_SEND, NG_RECV, NG_LIST, NG_SHIELD, NG_TAG, NG_COIN, NG_GEAR,
    NG_BOOK, NG_SLIDERS, NG_DOTS
};

static const struct nav_seg k_house[] = {
    { 2, 7, 8, 2 }, { 8, 2, 14, 7 }, { 4, 7, 4, 14 }, { 4, 14, 12, 14 }, { 12, 14, 12, 7 },
    { 7, 14, 7, 10 }, { 7, 10, 9, 10 }, { 9, 10, 9, 14 },
};
static const struct nav_seg k_send[] = {
    { 3, 12, 12, 3 }, { 7, 3, 12, 3 }, { 12, 3, 12, 8 },
};
static const struct nav_seg k_recv[] = {
    { 12, 2, 4, 10 }, { 4, 5, 4, 10 }, { 4, 10, 9, 10 }, { 2, 14, 14, 14 },
};
static const struct nav_seg k_shield[] = {
    { 3, 2, 13, 2 }, { 13, 2, 13, 7 }, { 13, 7, 8, 14 }, { 8, 14, 3, 7 }, { 3, 7, 3, 2 },
    { 8, 6, 8, 10 },
};
static const struct nav_seg k_tag[] = {
    { 3, 4, 12, 4 }, { 12, 4, 14, 8 }, { 14, 8, 12, 12 }, { 12, 12, 3, 12 }, { 3, 12, 3, 4 },
};
static const struct nav_seg k_book[] = {
    { 2, 4, 8, 3 }, { 8, 3, 14, 4 }, { 2, 4, 2, 13 }, { 14, 4, 14, 13 },
    { 2, 13, 8, 14 }, { 8, 14, 14, 13 }, { 8, 3, 8, 14 },
};

static void stroke2(struct gui_surface *s, int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t c)
{
    int32_t dx = x1 - x0, dy = y1 - y0;
    int32_t ax = dx < 0 ? -dx : dx, ay = dy < 0 ? -dy : dy;
    gui_line(s, x0, y0, x1, y1, c);
    if (ax >= ay) gui_line(s, x0, y0 + 1, x1, y1 + 1, c);
    else gui_line(s, x0 + 1, y0, x1 + 1, y1, c);
}

static void icon_segs(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, uint32_t c,
                      const struct nav_seg *seg, int n)
{
    for (int i = 0; i < n; i++)
        stroke2(s, x + gui_px(ui, seg[i].x0), y + gui_px(ui, seg[i].y0),
                x + gui_px(ui, seg[i].x1), y + gui_px(ui, seg[i].y1), c);
}

static void icon_list(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, uint32_t c)
{
    for (int i = 0; i < 3; i++) {
        int32_t row = y + gui_px(ui, 2 + i * 5), h = gui_px(ui, 2);
        gui_fill_rect(s, (struct gui_rect){ x + gui_px(ui, 2), row, gui_px(ui, 2), h }, c);
        gui_fill_rect(s, (struct gui_rect){ x + gui_px(ui, 6), row, gui_px(ui, 8), h }, c);
    }
}

static void icon_coin(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, uint32_t c, uint32_t bg)
{
    int32_t r = gui_px(ui, 6), t = gui_px(ui, 2);
    int32_t cx = x + gui_px(ui, 8), cy = y + gui_px(ui, 8);
    if (t < 1) t = 1;
    gui_fill_circle(s, cx, cy, r, c);
    if (r > t) gui_fill_circle(s, cx, cy, r - t, bg);
}

static bool nav_rail_item(const struct gui_node *n)
{
    return n->id[0] == 'n' && !strncmp(n->id, "nav_", 4);
}

static enum nav_glyph nav_glyph_of(const struct gui_node *n)
{
    static const struct { const char *id; enum nav_glyph g; } k[] = {
        { "nav_home", NG_HOUSE }, { "nav_send", NG_SEND }, { "nav_receive", NG_RECV },
        { "nav_activity", NG_LIST }, { "nav_backup", NG_SHIELD }, { "nav_names", NG_TAG },
        { "nav_tokens", NG_COIN }, { "nav_advanced", NG_GEAR }, { "nav_book", NG_BOOK },
        { "nav_net_toggle", NG_COIN }, { "nav_settings", NG_SLIDERS }, { "nav_more", NG_DOTS },
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++)
        if (!strcmp(n->id, k[i].id)) return k[i].g;
    return NG_NONE;
}

static void icon_sliders(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, uint32_t c)
{
    static const int8_t knob[3] = { 4, 11, 7 };
    for (int i = 0; i < 3; i++) {
        int32_t row = y + gui_px(ui, 3 + i * 5);
        gui_fill_rect(s, (struct gui_rect){ x + gui_px(ui, 2), row, gui_px(ui, 12), gui_px(ui, 2) }, c);
        gui_fill_circle(s, x + gui_px(ui, knob[i]), row + gui_px(ui, 1), gui_px(ui, 2), c);
    }
}

static void icon_dots(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, uint32_t c)
{
    int32_t cy = y + gui_px(ui, 8), r = gui_px(ui, 1) + 1;
    for (int i = 0; i < 3; i++)
        gui_fill_circle(s, x + gui_px(ui, 3 + i * 5), cy, r, c);
}

static void paint_nav_glyph(struct gui_ui *ui, struct gui_surface *s, int32_t x, int32_t y, int32_t side,
                            enum nav_glyph g, uint32_t c, uint32_t bg)
{
    switch (g) {
    case NG_HOUSE: icon_segs(ui, s, x, y, c, k_house, 8); break;
    case NG_SEND: icon_segs(ui, s, x, y, c, k_send, 3); break;
    case NG_RECV: icon_segs(ui, s, x, y, c, k_recv, 4); break;
    case NG_LIST: icon_list(ui, s, x, y, c); break;
    case NG_SHIELD: icon_segs(ui, s, x, y, c, k_shield, 6); break;
    case NG_TAG: icon_segs(ui, s, x, y, c, k_tag, 5); break;
    case NG_COIN: icon_coin(ui, s, x, y, c, bg); break;
    case NG_GEAR: gear(ui, s, x + side / 2, y + side / 2, c, bg); break;
    case NG_BOOK: icon_segs(ui, s, x, y, c, k_book, 7); break;
    case NG_SLIDERS: icon_sliders(ui, s, x, y, c); break;
    case NG_DOTS: icon_dots(ui, s, x, y, c); break;
    default: break;
    }
}

static void paint_nav(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n, struct gui_theme_entry *th)
{
    int32_t side = gui_px(ui, 16);
    int32_t x = n->frame.x + gui_px(ui, 12);
    int32_t y = n->frame.y + (n->frame.h - side) / 2;
    uint32_t ink = nav_active(n->style) ? C_HERO : th->fg;
    gui_fill_round_rect(s, n->frame, gui_px(ui, th->radius), th->bg);
    if (!nav_rail_item(n)) return;
    paint_nav_glyph(ui, s, x, y, side, nav_glyph_of(n), ink, th->bg);
}

static const char *nav_label(const char *lbl, size_t *len)
{
    while (*len && *lbl == ' ') { lbl++; (*len)--; }
    return lbl;
}

static void paint_button(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    struct gui_theme_entry th = *gui_theme(n->style);
    button_state(ui, n, &th);
    bool nav = is_nav(n->style), left = nav || n->style == GS_MENU_ITEM;
    if (nav) paint_nav(ui, s, n, &th);
    else panel(ui, s, n->frame, &th);
    int32_t px = gui_ui_text_px(ui, n->style), asc, desc, lh;
    gui_font_metrics(th.font, px, &asc, &desc, &lh);
    char buf[256];
    size_t len = gui_ui_glyph_map(gui_tree_text(ui->tree, n), n->text_len, buf, sizeof(buf));
    const char *lbl = buf;
    int32_t tw = gui_ui_run_width(th.font, px, lbl, len);
    int32_t x = left ? n->frame.x + gui_px(ui, nav ? 16 : 22) : n->frame.x + (n->frame.w - tw) / 2;
    if (nav && nav_rail_item(n)) {
        lbl = nav_label(lbl, &len);
        x += gui_px(ui, 26);
    }
    gui_ui_run_draw(s, th.font, px, x, n->frame.y + (n->frame.h - lh) / 2 + asc, lbl, len, th.fg, th.fg);
    if (is_id(ui->focus, n) && ui->kbd_focus) focus_ring(ui, s, n->frame, FOCUS_RING);
}

static void paint_progress(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    int32_t rad = n->frame.h / 2;
    gui_fill_round_rect(s, n->frame, rad, C_TRACK);
    const char *v = gui_ui_get(ui, n->bind);
    int32_t permille = v[0] ? (int32_t)strtol(v, NULL, 10) : -1;
    struct gui_rect bar = n->frame;
    if (permille >= 0) {
        if (permille > 1000) permille = 1000;
        bar.w = (int32_t)((int64_t)n->frame.w * permille / 1000);
    } else {
        bar.x += n->frame.w / 3;
        bar.w = n->frame.w / 3;
    }
    if (bar.w > 0) gui_fill_round_rect(s, bar, rad, C_GREEN);
}

/* ---- boxes ---- */

/* Iconic orange ZClassic ring + slanted Z + white right-arc mark (Beta 15 zcl-mark). */
#define C_BRAND_ORANGE RGB(0xe8, 0x70, 0x20)

static bool brand_z_white_arc(float u, float v, float r2)
{
    return u > 0.42f && v >= -0.64f && v <= 0.64f &&
           r2 >= 0.78f * 0.78f && r2 <= 0.91f * 0.91f;
}

static bool brand_z_glyph(float u, float v)
{
    float diag = -0.50f * v;
    if (v >= -0.45f && v <= -0.22f && u <= diag - 0.10f) return true;
    if (v >= -0.45f && v <= 0.45f && u >= diag - 0.01f && u <= diag + 0.25f) return true;
    return v >= 0.22f && v <= 0.45f && u >= diag - 0.01f;
}

static uint32_t brand_z_sample(float u, float v)
{
    float r2 = u * u + v * v;
    if (r2 > 0.96f * 0.96f) return C_RAIL;
    if (r2 >= 0.74f * 0.74f) return brand_z_white_arc(u, v, r2) ? C_WHITE : C_BRAND_ORANGE;
    return brand_z_glyph(u, v) ? C_BRAND_ORANGE : C_RAIL;
}

static uint32_t brand_z_pixel(float x, float y, float cx, float cy, float inv)
{
    uint32_t sr = 0, sg = 0, sb = 0;
    for (int sy = 0; sy < 2; sy++) {
        for (int sx = 0; sx < 2; sx++) {
            float u = (x + 0.25f + 0.5f * (float)sx - cx) * inv;
            float v = (y + 0.25f + 0.5f * (float)sy - cy) * inv;
            uint32_t c = brand_z_sample(u, v);
            sr += (c >> 16) & 0xffu;
            sg += (c >> 8) & 0xffu;
            sb += c & 0xffu;
        }
    }
    return RGB(sr >> 2, sg >> 2, sb >> 2);
}

static void paint_brand_z(struct gui_ui *ui, struct gui_surface *s, struct gui_rect f)
{
    int32_t side = f.w < f.h ? f.w : f.h;
    if (side <= 0) return;
    float cx = (float)f.x + (float)f.w * 0.5f;
    float cy = (float)f.y + (float)f.h * 0.5f;
    float inv = 2.0f / (float)side;
    for (int32_t y = f.y; y < f.y + f.h; y++) {
        for (int32_t x = f.x; x < f.x + f.w; x++) {
            uint32_t c = brand_z_pixel((float)x, (float)y, cx, cy, inv);
            if (c != C_RAIL) gui_fill_rect(s, (struct gui_rect){ x, y, 1, 1 }, c);
        }
    }
    (void)ui;
}

static void paint_icon(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n)
{
    struct gui_rect f = n->frame;
    if (is_id("nav_brand_mark", n)) {
        paint_brand_z(ui, s, f);
        return;
    }
    uint32_t c = gui_theme(n->style)->border;
    int32_t cx = f.x + f.w / 2, cy = f.y + f.h / 2, r = (f.w < f.h ? f.w : f.h) / 2;
    if (n->style == GS_ICON_WARN) { /* triangle with "!" */
        for (int32_t y = 0; y < f.h; y++) {
            int32_t half = (int32_t)((int64_t)f.w * (y + 1) / (2 * f.h));
            gui_fill_rect(s, (struct gui_rect){ cx - half, f.y + y, 2 * half, 1 }, c);
        }
        int32_t t = gui_px(ui, 2);
        gui_fill_rect(s, (struct gui_rect){ cx - t / 2, f.y + f.h * 3 / 8, t, f.h * 3 / 8 }, C_RAIL);
        gui_fill_rect(s, (struct gui_rect){ cx - t / 2, f.y + f.h * 13 / 16, t, t }, C_RAIL);
        return;
    }
    gui_fill_circle(s, cx, cy, r, c);
    int32_t u = (r + 3) / 4;
    for (int32_t k = 0; k < (u > 1 ? 2 : 1); k++) {
        if (n->style == GS_ICON_OK) { /* tick */
            gui_line(s, cx - 2 * u, cy + k, cx - u / 2, cy + 3 * u / 2 + k, C_WHITE);
            gui_line(s, cx - u / 2, cy + 3 * u / 2 + k, cx + 2 * u, cy - 3 * u / 2 + k, C_WHITE);
        } else { /* cross */
            gui_line(s, cx - u * 3 / 2 + k, cy - u * 3 / 2, cx + u * 3 / 2 + k, cy + u * 3 / 2, C_WHITE);
            gui_line(s, cx + u * 3 / 2 + k, cy - u * 3 / 2, cx - u * 3 / 2 + k, cy + u * 3 / 2, C_WHITE);
        }
    }
}

/* Elevated card across the whole group. The quiet caption is a child. */
static void paint_group(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n)
{
    panel(ui, s, n->frame, gui_theme(n->style));
}

static uint32_t lerp_ch(uint32_t a, uint32_t b, int32_t t, int32_t n, int s)
{
    int32_t av = (int32_t)((a >> s) & 255), bv = (int32_t)((b >> s) & 255);
    return (uint32_t)(av + (bv - av) * t / n) << s;
}

static uint32_t lerp_rgb(uint32_t a, uint32_t b, int32_t t, int32_t n)
{
    if (n < 1) n = 1;
    return lerp_ch(a, b, t, n, 16) | lerp_ch(a, b, t, n, 8) | lerp_ch(a, b, t, n, 0);
}

static int32_t isqrt_i(int32_t v)
{
    int32_t r = 0, bit = 1 << 14;
    while (bit) {
        int32_t t = r + bit;
        if ((int64_t)t * t <= v) r = t;
        bit >>= 1;
    }
    return r;
}

static int32_t corner_inset(int32_t d, int32_t rad)
{
    int32_t dd, inside;
    if (d >= rad || rad <= 0) return 0;
    dd = rad - d;
    inside = rad * rad - dd * dd;
    return rad - isqrt_i(inside < 0 ? 0 : inside);
}

static void fill_sheen(struct gui_surface *s, struct gui_rect in, int32_t rad, uint32_t top, uint32_t bot)
{
    int32_t span = in.h > 1 ? in.h - 1 : 1;
    for (int32_t y = 0; y < in.h; y++) {
        int32_t edge = y < rad ? y : in.h - 1 - y;
        int32_t inset = edge < rad ? corner_inset(edge, rad) : 0;
        if (in.w <= 2 * inset) continue;
        gui_fill_rect(s, (struct gui_rect){ in.x + inset, in.y + y, in.w - 2 * inset, 1 },
                      lerp_rgb(top, bot, y, span));
    }
}

static void paint_hero_card(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n)
{
    struct gui_theme_entry th = *gui_theme(n->style);
    struct gui_rect fr = n->frame, in;
    int32_t rad = gui_px(ui, th.radius);
    gui_fill_round_rect(s, fr, rad, th.border);
    in = (struct gui_rect){ fr.x + 1, fr.y + 1, fr.w - 2, fr.h - 2 };
    if (in.w < 2 || in.h < 2) return;
    fill_sheen(s, in, rad > 0 ? rad - 1 : 0, RGB(0x14, 0x26, 0x1b), RGB(0x12, 0x17, 0x14));
}

enum box_paint { BP_NONE, BP_FLAT, BP_RAIL, BP_MENUBAR, BP_STATUSBAR, BP_GROUP, BP_PANEL, BP_ICON };

static enum box_paint box_paint_of(enum gui_style st)
{
    static const uint8_t k[GS_COUNT] = {
        [GS_SCREEN] = BP_FLAT, [GS_PAGE] = BP_FLAT, [GS_MENUBAR] = BP_MENUBAR, [GS_NAV] = BP_FLAT,
        [GS_STATUS] = BP_FLAT, [GS_RAIL] = BP_RAIL, [GS_STATUSBAR] = BP_STATUSBAR, [GS_GROUP] = BP_GROUP,
        [GS_HERO_CARD] = BP_PANEL, [GS_CARD_AMBER] = BP_PANEL, [GS_CARD] = BP_PANEL,
        [GS_CARD_WARN] = BP_PANEL, [GS_TOAST] = BP_PANEL, [GS_MENU_POPUP] = BP_PANEL,
        [GS_BANNER_CONNECTING] = BP_PANEL, [GS_BANNER_SYNCING] = BP_PANEL, [GS_BANNER_INFO] = BP_PANEL,
        [GS_ICON_OK] = BP_ICON, [GS_ICON_WARN] = BP_ICON, [GS_ICON_CRIT] = BP_ICON,
        [GS_BACKUP_PAGE] = BP_FLAT, [GS_BACKUP_CARD] = BP_PANEL,
        [GS_BACKUP_WORD] = BP_PANEL, [GS_BACKUP_ROW] = BP_PANEL,
    };
    return st < GS_COUNT ? (enum box_paint)k[st] : BP_NONE;
}

static void paint_box_panel(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n)
{
    struct gui_theme_entry th = *gui_theme(n->style);
    struct gui_rect f = n->frame;
    enum box_paint bp = box_paint_of(n->style);
    if (bp == BP_FLAT || bp == BP_RAIL || bp == BP_MENUBAR || bp == BP_STATUSBAR)
        gui_fill_rect(s, f, th.bg);
    switch (bp) {
    case BP_RAIL: gui_fill_rect(s, (struct gui_rect){ f.x + f.w - 1, f.y, 1, f.h }, th.border); break;
    case BP_MENUBAR: gui_fill_rect(s, (struct gui_rect){ f.x, f.y + f.h - 1, f.w, 1 }, th.border); break;
    case BP_STATUSBAR: gui_fill_rect(s, (struct gui_rect){ f.x, f.y, f.w, 1 }, th.border); break;
    case BP_GROUP: paint_group(ui, s, n); break;
    case BP_PANEL:
        if (n->style == GS_HERO_CARD) paint_hero_card(ui, s, n);
        else panel(ui, s, f, &th);
        break;
    case BP_ICON: paint_icon(ui, s, n); break;
    default: break;
    }
}

static void paint_node(struct gui_ui *ui, struct gui_surface *s, uint16_t i);

static void guisp_paint(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    struct gui_split_parts p = gui_split_geometry(ui, n, n->frame);
    unsigned cursor = 0, k;
    uint16_t child;
    while (gui_split_next(ui->tree, n, &cursor, &k, &child)) {
        if (p.pane[k].w <= 0 || p.pane[k].h <= 0) continue;
        if (!gui_clip_push(s, p.pane[k])) continue;
        paint_node(ui, s, child);
        gui_clip_pop(s);
    }
    gui_fill_rect(s, p.divider, GUI_SPLIT_INK);
}

static void paint_scrollbar(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    struct gui_rect track, thumb;
    struct gui_scroll_state *st;
    uint8_t slot;
    uint32_t ink;
    if (!gui_ui_scroll_bar(ui, n, &track, &thumb)) return;
    st = gui_ui_scroll_find(ui, n->id);
    slot = st ? (uint8_t)((st - ui->scrolls) + 1) : 0;
    ink = slot && (slot == ui->scroll_hot || slot == ui->scroll_drag) ? C_HOVER_LINE : C_THUMB;
    gui_fill_round_rect(s, track, track.w / 2, C_TRACK);
    gui_fill_round_rect(s, thumb, track.w / 2, ink);
}

static void paint_box(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    paint_box_panel(ui, s, n);
    bool clipped = gui_node_scrolls(n);
    const struct gui_scroll_state *scroll = clipped ? gui_ui_scroll_find(ui, n->id) : NULL;
    if (scroll && scroll->content_h <= n->frame.h) clipped = false;
    if (clipped && !gui_clip_push(s, n->frame)) return;
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) paint_node(ui, s, c);
    if (clipped) {
        paint_scrollbar(ui, s, n);
        gui_clip_pop(s);
    }
}

static bool paint_node_visible(const struct gui_surface *s, const struct gui_node *n)
{
    return !(n->flags & GUI_F_HIDDEN) && n->kind != GUI_DIALOG &&
           gui_rect_intersect(n->frame, s->clip, NULL);
}

static void paint_node(struct gui_ui *ui, struct gui_surface *s, uint16_t i)
{
    struct gui_node *n = &ui->tree->nodes[i];
    if (!paint_node_visible(s, n)) return;
    if (n->kind == GUI_SPLIT) { guisp_paint(ui, s, n); return; }
    if (n->kind == GUI_TABS) { paint_box(ui, s, n); return; }
    switch (n->kind) {
    case GUI_BOX: paint_box(ui, s, n); break;
    case GUI_TEXT: paint_text(ui, s, n); break;
    case GUI_BUTTON: paint_button(ui, s, n); break;
    case GUI_INPUT: gui_ui_input_paint(ui, s, n); break;
    case GUI_TABLE: gui_ui_table_paint(ui, s, n); break;
    case GUI_PROGRESS: paint_progress(ui, s, n); break;
    case GUI_CANVAS:
        if (gui_clip_push(s, n->frame)) {
            n->canvas_paint(s, n->frame, ui->scale, n->canvas_ctx);
            gui_clip_pop(s);
        }
        break;
    case GUI_QR:
        if (n->paint_qr) n->paint_qr(s, n->frame, gui_ui_get(ui, n->bind));
        break;
    default: break;
    }
}

static void paint_dialog(struct gui_ui *ui, struct gui_surface *s, uint16_t i)
{
    struct gui_node *n = &ui->tree->nodes[i];
    if (gui_ui_is_popup(n)) {
        panel(ui, s, n->frame, gui_theme(GS_MENU_POPUP));
    } else {
        const struct gui_theme_entry *th = gui_theme(GS_DIALOG);
        gui_fill_rect_blend(s, (struct gui_rect){ 0, 0, ui->w, ui->h }, 0, 150);
        panel(ui, s, n->frame, th);
        int32_t px = gui_ui_text_px(ui, GS_TITLE), asc, desc, lh;
        const struct gui_theme_entry *tt = gui_theme(GS_TITLE);
        gui_font_metrics(tt->font, px, &asc, &desc, &lh);
        int32_t pad = gui_px(ui, n->pad);
        char str[256];
        size_t len = gui_ui_glyph_map(gui_tree_text(ui->tree, n), n->text_len, str, sizeof(str));
        gui_ui_run_draw(s, tt->font, px, n->frame.x + pad, n->frame.y + pad + asc, str, len, tt->fg, tt->fg);
    }
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next)
        paint_node(ui, s, c);
}

static void paint_toast(struct gui_ui *ui, struct gui_surface *s)
{
    if (!ui->toast[0]) return;
    const struct gui_theme_entry *th = gui_theme(GS_TOAST);
    int32_t px = gui_ui_text_px(ui, GS_TOAST), asc, desc, lh;
    gui_font_metrics(th->font, px, &asc, &desc, &lh);
    char str[128];
    size_t len = gui_ui_glyph_map(ui->toast, strlen(ui->toast), str, sizeof(str));
    int32_t tw = gui_ui_run_width(th->font, px, str, len);
    int32_t padx = gui_px(ui, 12), pady = gui_px(ui, 6);
    struct gui_rect r = { ui->w - tw - 2 * padx - gui_px(ui, 12),
                          ui->h - lh - 2 * pady - gui_px(ui, 40), tw + 2 * padx, lh + 2 * pady };
    if (!gui_rect_intersect(r, s->clip, NULL)) return;
    panel(ui, s, r, th);
    gui_ui_run_draw(s, th->font, px, r.x + padx, r.y + pady + asc, str, len, th->fg, th->fg);
}

static void paint_all(struct gui_ui *ui, struct gui_surface *s)
{
    const struct gui_tree *t = ui->tree;
    if (t->root == GUI_NONE) return;
    paint_node(ui, s, t->root);
    for (uint16_t i = 0; i < t->count; i++)
        if (t->nodes[i].kind == GUI_DIALOG && gui_node_visible(t, i))
            paint_dialog(ui, s, i);
    paint_toast(ui, s);
}

void gui_ui_paint(struct gui_ui *ui, struct gui_surface *s,
                  const struct gui_rect *dirty, size_t n)
{
    if (n == 0) {
        if (!gui_clip_push(s, (struct gui_rect){0, 0, s->w, s->h})) return;
        paint_all(ui, s);
        gui_clip_pop(s);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (!gui_clip_push(s, dirty[i])) continue;
        paint_all(ui, s);
        gui_clip_pop(s);
    }
}
