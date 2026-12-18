/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: measure and arrange the widget tree in physical pixels. Logical
 * values are multiplied by the window scale exactly once, here. Also: the
 * hero amount auto-fit, pill metrics, group titles, anchored drop-down
 * popups and the interim glyph map used until the vendored fonts cover the
 * few non-ASCII characters beta13 shows (lane F). */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "gui/ui.h"

/* Shared with ui_paint.c and ui_table.c (ui.h only grows by style tokens). */
size_t gui_ui_glyph_map(const char *in, size_t len, char *out, size_t cap);
int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len);
int32_t gui_ui_fit_px(const struct gui_ui *ui, const struct gui_node *n, const char *s, size_t len,
                      int32_t avail);
bool gui_ui_is_pill(enum gui_style st);
int32_t gui_ui_pill_h(const struct gui_ui *ui, enum gui_style st);
bool gui_ui_is_popup(const struct gui_node *n);
bool gui_ui_table_row_rect(struct gui_ui *ui, const struct gui_node *n, int64_t row, struct gui_rect *out);

#define GROUP_TITLE_X 14

/* Layout dimensions are nonnegative; intermediate sums stay wide until stored. */
static int32_t layout_size(int64_t value)
{
    if (value <= 0) return 0;
    return value > INT32_MAX ? INT32_MAX : (int32_t)value;
}

static int32_t layout_pos(int64_t value)
{
    if (value < INT32_MIN) return INT32_MIN;
    return value > INT32_MAX ? INT32_MAX : (int32_t)value;
}

static struct gui_rect layout_frame(struct gui_rect r)
{
    int64_t room_w = (int64_t)INT32_MAX - r.x;
    int64_t room_h = (int64_t)INT32_MAX - r.y;
    r.w = layout_size(room_w < r.w ? room_w : r.w);
    r.h = layout_size(room_h < r.h ? room_h : r.h);
    return r;
}

int32_t gui_px(const struct gui_ui *ui, int32_t logical)
{
    if (!(ui->scale > 0) || !isfinite(ui->scale)) return 0;
    double value = (double)logical * (double)ui->scale;
    if (value >= INT32_MAX) return INT32_MAX;
    if (value <= INT32_MIN) return INT32_MIN;
    return (int32_t)round(value);
}

int32_t gui_ui_text_px(const struct gui_ui *ui, enum gui_style st)
{
    int32_t lp = gui_theme(st)->text_px;
    if (lp < GUI_MIN_TEXT_PX) lp = GUI_MIN_TEXT_PX;
    return gui_px(ui, lp);
}

/* ---- interim glyph map (the bundled Inter subset is U+0020..U+007E) ----
 * Byte 1 stands for a middle dot and byte 2 for a filled circle; ui_paint
 * draws both as shapes. Everything else maps to ASCII look-alikes. */
static const struct { uint32_t cp; const char *ascii; } k_glyph_map[] = {
    { 0x00A0, " " }, { 0x00B7, "\001" }, { 0x2022, "\001" }, { 0x25CF, "\002" }, { 0x2026, "..." },
    { 0x2014, "-" }, { 0x2699, " " }, { 0x2713, "v" }, { 0x26A0, "!" }, { 0x2190, "<-" }, { 0x2192, "->" },
    { 0x2715, "x" }, { 0x25B8, ">" }, { 0x25BE, "v" },
};

static const char *glyph_ascii(uint32_t cp)
{
    for (size_t i = 0; i < sizeof(k_glyph_map) / sizeof(k_glyph_map[0]); i++)
        if (k_glyph_map[i].cp == cp) return k_glyph_map[i].ascii;
    return NULL;
}

size_t gui_ui_glyph_map(const char *in, size_t len, char *out, size_t cap)
{
    size_t o = 0, i = 0;
    while (i < len && o + 4 < cap) {
        size_t at = i;
        uint32_t cp = (unsigned char)in[i] < 0x80 ? (uint32_t)(unsigned char)in[i++] : gui_utf8_next(in, len, &i);
        const char *a = cp >= 0x80 ? glyph_ascii(cp) : NULL;
        if (a) {
            for (; *a && o + 1 < cap; a++) out[o++] = *a;
        } else {
            for (size_t k = at; k < i && o + 1 < cap; k++) out[o++] = in[k];
        }
    }
    out[o] = 0;
    return o;
}

int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len)
{
    int32_t w = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && s[i] != 1 && s[i] != 2) continue;
        w += gui_text_width(f, px, s + start, i - start);
        if (i < len) w += gui_text_width(f, px, s[i] == 1 ? " " : "o", 1);
        start = i + 1;
    }
    return w;
}

static const char *node_text(const struct gui_ui *ui, const struct gui_node *n)
{
    return n->bind[0] && n->kind == GUI_TEXT ? gui_ui_get(ui, n->bind)
                                             : gui_tree_text(ui->tree, n);
}

/* ---- hero auto-fit: 53 px down to 19 px until every digit fits ---- */

static bool is_hero(enum gui_style st)
{
    return st == GS_HERO || st == GS_HERO_AMOUNT_OK || st == GS_HERO_AMOUNT_WARM;
}

int32_t gui_ui_fit_px(const struct gui_ui *ui, const struct gui_node *n, const char *s, size_t len,
                      int32_t avail)
{
    int32_t px = gui_ui_text_px(ui, n->style);
    if (!is_hero(n->style) || avail <= 0) return px;
    int32_t floor_px = gui_px(ui, 19);
    if (px <= floor_px) return px;
    enum gui_font font = gui_theme(n->style)->font;
    if (gui_ui_run_width(font, px, s, len) <= avail) return px;
    if (gui_ui_run_width(font, floor_px, s, len) > avail) return floor_px;
    int32_t lo = floor_px, hi = px;
    while (lo + 1 < hi) {
        int32_t mid = lo + (hi - lo) / 2;
        if (gui_ui_run_width(font, mid, s, len) <= avail) lo = mid;
        else hi = mid;
    }
    return lo;
}

bool gui_ui_is_pill(enum gui_style st)
{
    return (st >= GS_BADGE_PRIVATE && st <= GS_BADGE_DANGER) || (st >= GS_PILL_PRIVATE && st <= GS_PILL_DESHIELD);
}

/* Pill height = max(20, ascent + descent of the pill font + 6). */
int32_t gui_ui_pill_h(const struct gui_ui *ui, enum gui_style st)
{
    int32_t asc, desc, lh;
    gui_font_metrics(gui_theme(st)->font, gui_ui_text_px(ui, st), &asc, &desc, &lh);
    int32_t h = asc + (desc < 0 ? -desc : desc) + gui_px(ui, 6);
    return h < gui_px(ui, 20) ? gui_px(ui, 20) : h;
}

/* A dialog without a title is a drop-down: no dimming, anchored, closes on
 * an outside click. */
bool gui_ui_is_popup(const struct gui_node *n)
{
    return n->kind == GUI_DIALOG && n->text_len == 0;
}

/* One wrapped line: bytes consumed (including a swallowed space/newline). */
size_t gui_wrap_line(enum gui_font f, int32_t px, const char *s, size_t len,
                     int32_t max_w)
{
    size_t nl = 0;
    while (nl < len && s[nl] != '\n') nl++;
    if (nl < len && gui_text_width(f, px, s, nl) <= max_w) return nl + 1;
    size_t fit = gui_text_fit(f, px, s, len, max_w);
    if (fit >= len) return len;
    size_t brk = fit;
    while (brk > 0 && s[brk - 1] != ' ') brk--;
    if (brk == 0) return fit ? fit : (size_t)1;
    return brk;
}

static bool visible(const struct gui_node *n)
{
    return !(n->flags & GUI_F_HIDDEN) && n->kind != GUI_DIALOG;
}

static void measure(struct gui_ui *ui, uint16_t i, int32_t avail_w);

static void measure_wrapped(struct gui_node *n, enum gui_font f, int32_t px, int32_t lh, const char *s,
                            size_t len, int32_t avail_w)
{
    int32_t maxw = 0, lines = 0;
    size_t at = 0;
    while (at < len || lines == 0) {
        size_t k = gui_wrap_line(f, px, s + at, len - at, avail_w);
        size_t shown = k;
        while (shown > 0 && (s[at + shown - 1] == ' ' || s[at + shown - 1] == '\n')) shown--;
        int32_t lw = gui_ui_run_width(f, px, s + at, shown);
        if (lw > maxw) maxw = lw;
        lines++;
        at += k;
        if (k == 0) break;
    }
    n->nat_w = maxw;
    n->nat_h = lines * lh;
}

static void measure_text(struct gui_ui *ui, struct gui_node *n, int32_t avail_w)
{
    const struct gui_theme_entry *th = gui_theme(n->style);
    char s[4200];
    const char *raw = node_text(ui, n);
    size_t len = gui_ui_glyph_map(raw, strlen(raw), s, sizeof(s));
    int32_t px = gui_ui_fit_px(ui, n, s, len, avail_w), asc, desc, lh;
    gui_font_metrics(th->font, px, &asc, &desc, &lh);
    if ((n->flags & GUI_F_WRAP) && avail_w > 0) {
        measure_wrapped(n, th->font, px, lh, s, len, avail_w);
    } else {
        n->nat_w = gui_ui_run_width(th->font, px, s, len);
        n->nat_h = lh;
    }
    if (gui_ui_is_pill(n->style)) {
        n->nat_w += 2 * gui_px(ui, 8);
        n->nat_h = gui_ui_pill_h(ui, n->style);
    }
    if (n->style == GS_GROUP_TITLE) n->nat_w += gui_px(ui, GROUP_TITLE_X + 4);
}

static void measure_button(struct gui_ui *ui, struct gui_node *n, enum gui_font f, int32_t px, int32_t lh)
{
    char lbl[256];
    size_t len = gui_ui_glyph_map(gui_tree_text(ui->tree, n), n->text_len, lbl, sizeof(lbl));
    int32_t padx = n->style == GS_MENU_ITEM ? 22 : n->style == GS_MENUBAR_ITEM ? 9 : 16;
    n->nat_w = gui_ui_run_width(f, px, lbl, len) + 2 * gui_px(ui, padx);
    n->nat_h = lh + 2 * gui_px(ui, n->style == GS_MENU_ITEM ? 7 : 8);
}

static void measure_leaf(struct gui_ui *ui, struct gui_node *n, int32_t avail_w)
{
    const struct gui_theme_entry *th = gui_theme(n->style);
    int32_t px = gui_ui_text_px(ui, n->style), asc, desc, lh;
    gui_font_metrics(th->font, px, &asc, &desc, &lh);
    switch (n->kind) {
    case GUI_TEXT: measure_text(ui, n, avail_w); break;
    case GUI_BUTTON: measure_button(ui, n, th->font, px, lh); break;
    case GUI_INPUT:
        n->nat_w = gui_px(ui, n->w ? n->w : 240);
        n->nat_h = (n->ikind == GUI_IN_MEMO ? 3 * lh : lh) + 2 * gui_px(ui, 8);
        break;
    case GUI_PROGRESS:
        n->nat_w = n->w ? gui_px(ui, n->w) : 0;
        n->nat_h = gui_px(ui, 8);
        break;
    case GUI_TABLE:
        n->nat_w = gui_px(ui, n->w ? n->w : 480);
        n->nat_h = gui_px(ui, n->h ? n->h : 220);
        break;
    default: n->nat_w = n->nat_h = 0; break;
    }
}

/* A row measures its fixed children first (pass 0); growing children (pass 1)
 * then learn the width left over so wrapped text inside them wraps right. A
 * column measures everyone in pass 1. */
static bool in_pass(const struct gui_node *n, const struct gui_node *ch, int pass)
{
    if (!visible(ch)) return false;
    if (n->dir == GUI_COL) return pass == 1;
    return pass == 0 ? ch->grow <= 0 : ch->grow > 0;
}

static int32_t child_avail(const struct gui_ui *ui, const struct gui_node *n,
                           const struct gui_node *ch, int32_t inner, int32_t fixed_sum,
                           int32_t vis_count, int32_t growers)
{
    if (n->dir == GUI_COL) return inner;
    if (ch->grow <= 0 || inner <= 0) return 0;
    int64_t a = (int64_t)inner - fixed_sum - (int64_t)gui_px(ui, n->gap) * (vis_count - 1);
    if (growers > 1) a = a * ch->grow / growers; /* equal shares, as arrange gives them */
    return layout_size(a);
}

static void measure_children(struct gui_ui *ui, struct gui_node *n, int32_t avail_w)
{
    int32_t inner = avail_w > 0 ? layout_size((int64_t)avail_w - 2 * (int64_t)gui_px(ui, n->pad)) : 0, fixed_sum = 0;
    int32_t vis_count = 0, growers = 0;
    if (n->dir == GUI_ROW) {
        for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
            const struct gui_node *ch = &ui->tree->nodes[c];
            if (!visible(ch)) continue;
            vis_count++;
            if (ch->grow > 0) growers += ch->grow;
        }
    }
    for (int pass = n->dir == GUI_COL ? 1 : 0; pass < 2; pass++)
        for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
            struct gui_node *ch = &ui->tree->nodes[c];
            if (!in_pass(n, ch, pass)) continue;
            measure(ui, c, child_avail(ui, n, ch, inner, fixed_sum, vis_count, growers));
            if (pass == 0 && n->dir == GUI_ROW) fixed_sum = layout_size((int64_t)fixed_sum + ch->nat_w);
        }
}

static void measure_box(struct gui_ui *ui, struct gui_node *n, int32_t avail_w)
{
    int32_t pad = gui_px(ui, n->pad), gap = gui_px(ui, n->gap);
    int64_t main_sum = 0;
    int32_t cross_max = 0, count = 0;
    bool col = n->dir == GUI_COL;
    measure_children(ui, n, avail_w);
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
        const struct gui_node *ch = &ui->tree->nodes[c];
        if (!visible(ch)) continue;
        main_sum += col ? ch->nat_h : ch->nat_w;
        int32_t cr = col ? ch->nat_w : ch->nat_h;
        if (cr > cross_max) cross_max = cr;
        count++;
    }
    if (count > 1) main_sum += (int64_t)gap * (count - 1);
    n->nat_w = layout_size(2 * (int64_t)pad + (col ? cross_max : main_sum));
    n->nat_h = layout_size(2 * (int64_t)pad + (col ? main_sum : cross_max));
}

static int32_t guisp_natural(int64_t content, int32_t pad)
{
    int64_t value = content + 2 * (int64_t)pad;
    if (value <= 0) return 0;
    return value > INT32_MAX ? INT32_MAX : (int32_t)value;
}

static void guisp_measure(struct gui_ui *ui, struct gui_node *n, int32_t width)
{
    struct gui_split_parts p = gui_split_geometry(ui, n, (struct gui_rect){0, 0, width, 0});
    int64_t main = 0, cross = 0;
    unsigned count = 0;
    bool row = n->dir == GUI_ROW;
    unsigned cursor = 0, k;
    uint16_t child;
    while (gui_split_next(ui->tree, n, &cursor, &k, &child)) {
        struct gui_node *ch = &ui->tree->nodes[child];
        if (!visible(ch)) continue;
        measure(ui, child, p.pane[k].w);
        main += row ? ch->nat_w : ch->nat_h;
        int32_t size = row ? ch->nat_h : ch->nat_w;
        if (cross < size) cross = size;
        ++count;
    }
    if (count == 2) main += gui_px(ui, 6);
    int32_t pad = n->pad > 0 ? gui_px(ui, n->pad) : 0;
    n->nat_w = guisp_natural(row ? main : cross, pad);
    n->nat_h = guisp_natural(row ? cross : main, pad);
}

static void measure(struct gui_ui *ui, uint16_t i, int32_t avail_w)
{
    struct gui_node *n = &ui->tree->nodes[i];
    if (n->kind == GUI_SPLIT) guisp_measure(ui, n, avail_w);
    else if (n->kind == GUI_BOX || n->kind == GUI_DIALOG || n->kind == GUI_TABS)
        measure_box(ui, n, avail_w);
    else measure_leaf(ui, n, avail_w);
    if (n->w && n->kind != GUI_INPUT && n->kind != GUI_TABLE) n->nat_w = gui_px(ui, n->w);
    if (n->h && n->kind != GUI_TABLE) n->nat_h = gui_px(ui, n->h);
}

static void arrange(struct gui_ui *ui, uint16_t i, struct gui_rect fr);

bool gui_node_scrolls(const struct gui_node *n)
{
    return (n->flags & GUI_F_SCROLL_Y) && n->dir == GUI_COL && n->kind == GUI_BOX;
}

struct gui_scroll_state *gui_ui_scroll_find(struct gui_ui *ui, const char *id)
{
    if (!id[0]) return NULL;
    for (size_t i = 0; i < GUI_MAX_SCROLLS; i++)
        if (!strcmp(ui->scrolls[i].id, id)) return &ui->scrolls[i];
    return NULL;
}

/* Idle geometry matches the UX-6 thumb: 6 px track, 16 px minimum. */
bool gui_ui_scroll_bar(struct gui_ui *ui, const struct gui_node *n,
                       struct gui_rect *track, struct gui_rect *thumb)
{
    struct gui_scroll_state *s = gui_ui_scroll_find(ui, n->id);
    struct gui_rect bar;
    int32_t w, thumb_h, min_h, top;
    if (!s || s->content_h <= n->frame.h || n->frame.h <= 0) return false;
    w = gui_px(ui, 6);
    if (n->frame.w < w) return false;
    bar = n->frame;
    bar.x += bar.w - w;
    bar.w = w;
    thumb_h = (int32_t)((int64_t)bar.h * bar.h / s->content_h);
    min_h = gui_px(ui, 16);
    if (thumb_h < min_h) thumb_h = min_h < bar.h ? min_h : bar.h;
    top = (int32_t)((int64_t)(bar.h - thumb_h) * s->offset / (s->content_h - bar.h));
    if (track) *track = bar;
    if (thumb) *thumb = (struct gui_rect){ bar.x, bar.y + top, w, thumb_h };
    return true;
}

static struct gui_scroll_state *scroll_state(struct gui_ui *ui, const struct gui_node *n)
{
    struct gui_scroll_state *s = gui_ui_scroll_find(ui, n->id);
    if (s || !n->id[0]) return s;
    for (size_t i = 0; i < GUI_MAX_SCROLLS; i++) {
        s = &ui->scrolls[i];
        if (s->id[0]) continue;
        memcpy(s->id, n->id, sizeof(s->id));
        return s;
    }
    return NULL;
}

static void scroll_sweep(struct gui_ui *ui)
{
    for (size_t i = 0; i < GUI_MAX_SCROLLS; i++) {
        struct gui_scroll_state *s = &ui->scrolls[i];
        if (!s->id[0]) continue;
        int at = gui_tree_find(ui->tree, s->id);
        if (at < 0 || !gui_node_scrolls(&ui->tree->nodes[at])) {
            if (ui->scroll_hot == (uint8_t)(i + 1)) ui->scroll_hot = 0;
            if (ui->scroll_drag == (uint8_t)(i + 1)) ui->scroll_drag = 0;
            *s = (struct gui_scroll_state){0};
        }
    }
}

struct flow {
    struct gui_rect in;
    int32_t gap, extra, grow_sum, given, seen_grow, pos;
    bool col, natural;
};

static void flow_totals(const struct gui_ui *ui, const struct gui_node *n, struct flow *f)
{
    int64_t total = 0;
    int32_t count = 0;
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
        const struct gui_node *ch = &ui->tree->nodes[c];
        if (!visible(ch)) continue;
        if (ch->grow <= 0) total += f->col ? ch->nat_h : ch->nat_w; /* growers start from zero */
        else f->grow_sum += ch->grow;
        count++;
    }
    if (count > 1) total += (int64_t)f->gap * (count - 1);
    f->extra = layout_size((f->col ? f->in.h : f->in.w) - total);
}

/* Main-axis size of one child: its natural size, or its share of the slack. */
static int32_t main_size(struct flow *f, const struct gui_node *ch)
{
    if (f->natural || ch->grow <= 0) return f->col ? ch->nat_h : ch->nat_w;
    f->seen_grow += ch->grow;
    int32_t share = f->seen_grow == f->grow_sum ? f->extra - f->given
                                                : (int32_t)((int64_t)f->extra * ch->grow / f->grow_sum);
    f->given += share;
    return share;
}

static int32_t cross_size(const struct gui_node *n, const struct gui_node *ch, bool col,
                          int32_t cross_avail)
{
    int32_t cross = col ? ch->nat_w : ch->nat_h;
    bool fixed = col ? ch->w != 0 : ch->h != 0;
    if (n->align == GUI_ALIGN_STRETCH && !fixed && ch->kind != GUI_BUTTON) cross = cross_avail;
    if (ch->kind == GUI_PROGRESS || ch->kind == GUI_TABLE) cross = col && !ch->w ? cross_avail : cross;
    return layout_size(cross > cross_avail ? cross_avail : cross);
}

static struct gui_rect child_rect(const struct gui_node *n, const struct gui_node *ch,
                                  const struct flow *f, int32_t main)
{
    int32_t cross_avail = f->col ? f->in.w : f->in.h;
    int32_t cross = cross_size(n, ch, f->col, cross_avail), off = 0;
    if (n->align == GUI_ALIGN_CENTER) off = (cross_avail - cross) / 2;
    else if (n->align == GUI_ALIGN_END) off = cross_avail - cross;
    return f->col ? (struct gui_rect){ layout_pos((int64_t)f->in.x + off), f->pos, cross, main }
                  : (struct gui_rect){ f->pos, layout_pos((int64_t)f->in.y + off), main, cross };
}

static int32_t scroll_child_height(struct gui_ui *ui, const struct gui_node *n, uint16_t child, int32_t width)
{
    struct gui_node *ch = &ui->tree->nodes[child];
    if (ch->kind != GUI_TEXT || !(ch->flags & GUI_F_WRAP)) return ch->nat_h;
    int32_t w = ch->nat_w, h = ch->nat_h;
    measure(ui, child, cross_size(n, ch, true, width));
    int32_t wrapped = ch->nat_h;
    ch->nat_w = w;
    ch->nat_h = h;
    return wrapped;
}

static void scroll_flow(struct gui_ui *ui, const struct gui_node *n, struct flow *f, int32_t pad)
{
    int64_t content = 2 * (int64_t)pad;
    int32_t count = 0;
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
        if (!visible(&ui->tree->nodes[c])) continue;
        content += scroll_child_height(ui, n, c, f->in.w);
        count++;
    }
    if (count > 1) content += (int64_t)f->gap * (count - 1);
    int32_t height = layout_size(content);
    int32_t max_offset = layout_size((int64_t)height - n->frame.h);
    f->natural = max_offset > 0;
    struct gui_scroll_state *s = scroll_state(ui, n);
    if (!s) return;
    s->content_h = height;
    if (s->offset > max_offset || !max_offset) {
        s->offset = max_offset;
        s->wheel_fraction = 0;
    }
    f->in.y = layout_pos((int64_t)f->in.y - s->offset);
}

/* Distribute main-axis space and place children. */
static void arrange_children(struct gui_ui *ui, struct gui_node *n,
                             struct gui_rect box, int32_t top_inset)
{
    int32_t pad = gui_px(ui, n->pad);
    struct flow f = { .in = { layout_pos((int64_t)box.x + pad), layout_pos((int64_t)box.y + pad + top_inset),
                              layout_size((int64_t)box.w - 2 * (int64_t)pad),
                              layout_size((int64_t)box.h - 2 * (int64_t)pad - top_inset) },
                      .gap = gui_px(ui, n->gap), .col = n->dir == GUI_COL };
    if (gui_node_scrolls(n)) scroll_flow(ui, n, &f, pad);
    if (!f.natural) flow_totals(ui, n, &f);
    f.pos = f.col ? f.in.y : f.in.x;
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
        struct gui_node *ch = &ui->tree->nodes[c];
        if (!visible(ch)) continue;
        int32_t main = main_size(&f, ch);
        struct gui_rect fr = child_rect(n, ch, &f, main);
        if (f.col && ch->kind == GUI_TEXT && (ch->flags & GUI_F_WRAP)) {
            measure(ui, c, fr.w);
            fr.h = ch->nat_h;
            main = ch->nat_h;
        }
        arrange(ui, c, fr);
        f.pos = layout_pos((int64_t)f.pos + main + f.gap);
    }
}

bool gui_ui_scroll_wheel(struct gui_ui *ui, struct gui_node *n, float dy)
{
    struct gui_scroll_state *s = gui_ui_scroll_find(ui, n->id);
    if (!s || !isfinite(dy) || s->content_h <= n->frame.h) return false;
    int32_t limit = s->content_h - n->frame.h;
    double value = s->offset + s->wheel_fraction - (double)dy * gui_px(ui, 48);
    if (value < 0) value = 0;
    if (value > limit) value = limit;
    int32_t offset = (int32_t)round(value);
    s->wheel_fraction = value - offset;
    if (offset == s->offset) return false;
    s->offset = offset;
    /* Only the viewport's layout and pixels change on a wheel event. */
    arrange_children(ui, n, n->frame, 0);
    gui_ui_mark_rect(ui, n->frame);
    return true;
}

/* Absolute offset for keyboard paging. Wheel and drag keep their own paths. */
bool gui_ui_scroll_to(struct gui_ui *ui, struct gui_node *n, int32_t offset)
{
    struct gui_scroll_state *s;
    int32_t limit, next;
    if (!ui || !n) return false;
    s = gui_ui_scroll_find(ui, n->id);
    if (!s || s->content_h <= n->frame.h) return false;
    limit = s->content_h - n->frame.h;
    next = offset < 0 ? 0 : offset > limit ? limit : offset;
    if (next == s->offset && s->wheel_fraction == 0) return false;
    s->offset = next;
    s->wheel_fraction = 0;
    arrange_children(ui, n, n->frame, 0);
    gui_ui_mark_rect(ui, n->frame);
    return true;
}

void gui_ui_scroll_place(struct gui_ui *ui, struct gui_node *n, int32_t pointer_y, int32_t grab)
{
    struct gui_rect track, thumb;
    struct gui_scroll_state *s = gui_ui_scroll_find(ui, n->id);
    int32_t travel, limit, pos, offset;
    if (!s || !gui_ui_scroll_bar(ui, n, &track, &thumb)) return;
    travel = track.h - thumb.h;
    limit = s->content_h - n->frame.h;
    pos = pointer_y - grab - track.y;
    if (pos < 0) pos = 0;
    if (pos > travel) pos = travel;
    offset = travel > 0 ? (int32_t)((int64_t)pos * limit / travel) : 0;
    if (offset == s->offset && s->wheel_fraction == 0) return;
    s->offset = offset;
    s->wheel_fraction = 0;
    arrange_children(ui, n, n->frame, 0);
    gui_ui_mark_rect(ui, n->frame);
}

static void arrange(struct gui_ui *ui, uint16_t i, struct gui_rect fr)
{
    fr = layout_frame(fr);
    struct gui_node *n = &ui->tree->nodes[i];
    n->frame = fr;
    if (n->kind == GUI_BOX || n->kind == GUI_TABS) arrange_children(ui, n, fr, 0);
    if (n->kind == GUI_SPLIT) {
        struct gui_split_parts p = gui_split_geometry(ui, n, fr);
        unsigned cursor = 0, k;
        uint16_t child;
        while (gui_split_next(ui->tree, n, &cursor, &k, &child)) {
            struct gui_node *ch = &ui->tree->nodes[child];
            ch->frame = p.pane[k];
            if (visible(ch)) arrange(ui, child, p.pane[k]);
        }
    }
}

/* ---- dialogs and drop-down popups ---- */

/* File, Edit, Help and More have no menu bar. Open them beside the rail. */
static bool rail_menu_id(const char *id)
{
    return !strcmp(id, "menu_more_pop") || !strcmp(id, "menu_file_pop") ||
           !strcmp(id, "menu_edit_pop") || !strcmp(id, "menu_help_pop");
}

static bool popup_base_missing(const struct gui_ui *ui, const char *pop_id)
{
    char id[GUI_ID_MAX];
    size_t n = strlen(pop_id);
    if (n >= sizeof(id)) return false;
    memcpy(id, pop_id, n + 1);
    if (n > 4 && !strcmp(id + n - 4, "_pop")) id[n - 4] = 0;
    return gui_tree_find(ui->tree, id) < 0;
}

static void rail_menu_clamp(int32_t *y, int32_t h, int32_t span, int32_t margin)
{
    int32_t limit = span - h - margin;
    if (*y < margin) *y = margin;
    if (*y > limit) *y = limit;
    if (*y < margin) *y = margin;
}

static bool rail_menu_place(struct gui_ui *ui, const struct gui_node *n, int32_t h, int32_t *x, int32_t *y)
{
    int rail, more;
    const struct gui_node *anchor;
    int32_t margin;
    if (!rail_menu_id(n->id) || !popup_base_missing(ui, n->id)) return false;
    rail = gui_tree_find(ui->tree, "rail");
    if (rail < 0) return false;
    more = gui_tree_find(ui->tree, "nav_more");
    anchor = more >= 0 ? &ui->tree->nodes[more] : &ui->tree->nodes[rail];
    margin = gui_px(ui, 8);
    *x = layout_pos((int64_t)ui->tree->nodes[rail].frame.x + ui->tree->nodes[rail].frame.w + margin);
    *y = layout_pos((int64_t)anchor->frame.y + anchor->frame.h - h);
    rail_menu_clamp(y, h, ui->h, margin);
    return true;
}

/* "<anchor>_pop" opens under <anchor>, or under the selected row of a table. */
static struct gui_rect popup_anchor(struct gui_ui *ui, const struct gui_node *n)
{
    char id[GUI_ID_MAX];
    snprintf(id, sizeof(id), "%s", n->id);
    size_t l = strlen(id);
    if (l > 4 && !strcmp(id + l - 4, "_pop")) id[l - 4] = 0;
    int at = gui_tree_find(ui->tree, id);
    if (at < 0) return (struct gui_rect){ ui->last_mx, ui->last_my, 0, 0 };
    const struct gui_node *a = &ui->tree->nodes[at];
    struct gui_rect r = a->frame;
    if (a->kind == GUI_TABLE) {
        const struct gui_table_state *st = gui_ui_table_find(ui, a->id);
        struct gui_rect row;
        if (st && gui_ui_table_row_rect(ui, a, st->selected, &row)) {
            int32_t x = ui->last_mx > row.x && ui->last_mx < (int64_t)row.x + row.w ? ui->last_mx : layout_pos((int64_t)row.x + gui_px(ui, 24));
            return (struct gui_rect){ x, row.y, 0, row.h };
        }
    }
    return r;
}

static void layout_popup(struct gui_ui *ui, uint16_t i)
{
    struct gui_node *n = &ui->tree->nodes[i];
    if (!n->pad) n->pad = 4;
    measure_box(ui, n, 0);
    int32_t w = layout_size(n->w ? gui_px(ui, n->w) : n->nat_w), h = n->nat_h;
    int32_t x = 0, y = 0;
    if (!rail_menu_place(ui, n, h, &x, &y)) {
        struct gui_rect a = popup_anchor(ui, n);
        x = a.x;
        y = layout_pos((int64_t)a.y + a.h);
        if ((int64_t)x + w > ui->w) x = layout_pos((int64_t)ui->w - w);
        if ((int64_t)y + h > ui->h) y = layout_pos((int64_t)a.y - h > 0 ? (int64_t)a.y - h : (int64_t)ui->h - h);
    }
    n->frame = layout_frame((struct gui_rect){ x < 0 ? 0 : x, y < 0 ? 0 : y, w, h });
    arrange_children(ui, n, n->frame, 0);
    int32_t pad = gui_px(ui, n->pad);
    for (uint16_t c = n->first; c != GUI_NONE; c = ui->tree->nodes[c].next) {
        struct gui_node *ch = &ui->tree->nodes[c];
        ch->frame.w = layout_size((int64_t)w - 2 * (int64_t)pad);
        ch->frame = layout_frame(ch->frame); /* menu items span the menu */
    }
}

static void layout_dialog(struct gui_ui *ui, uint16_t i)
{
    struct gui_node *n = &ui->tree->nodes[i];
    if (gui_ui_is_popup(n)) { layout_popup(ui, i); return; }
    if (!n->pad) n->pad = 20;
    if (!n->gap) n->gap = 12;
    int32_t dw = gui_px(ui, n->w ? n->w : 440);
    int32_t max_w = layout_size((int64_t)ui->w - 2 * (int64_t)gui_px(ui, 16));
    dw = layout_size(dw > max_w ? max_w : dw);
    int32_t px = gui_ui_text_px(ui, GS_TITLE), asc, desc, lh;
    gui_font_metrics(GUI_FONT_STRONG, px, &asc, &desc, &lh);
    int32_t inset = lh + gui_px(ui, 12);
    measure_box(ui, n, dw);
    int32_t dh = layout_size((int64_t)n->nat_h + inset);
    int32_t max_h = layout_size((int64_t)ui->h - 2 * (int64_t)gui_px(ui, 16));
    if (dh > max_h) dh = max_h;
    n->frame = (struct gui_rect){ (ui->w - dw) / 2, (ui->h - dh) / 3, dw, dh };
    arrange_children(ui, n, n->frame, inset);
    /* Children of a dialog box were measured at dw; re-arranged above. */
}

static void layout_dialogs(struct gui_ui *ui, uint16_t i)
{
    const struct gui_tree *t = ui->tree;
    for (uint16_t c = t->nodes[i].first; c != GUI_NONE; c = t->nodes[c].next) {
        if (t->nodes[c].flags & GUI_F_HIDDEN) continue;
        if (t->nodes[c].kind == GUI_DIALOG) layout_dialog(ui, c);
        else if (t->nodes[c].first != GUI_NONE) layout_dialogs(ui, c);
    }
}

void gui_ui_layout(struct gui_ui *ui, int32_t w, int32_t h)
{
    struct gui_tree *t = ui->tree;
    w = layout_size(w);
    h = layout_size(h);
    ui->w = w;
    ui->h = h;
    gui_split_sync(ui);
    scroll_sweep(ui);
    if (t->root == GUI_NONE) { gui_split_revalidate(ui); return; }
    measure(ui, t->root, w);
    arrange(ui, t->root, (struct gui_rect){ 0, 0, w, h });
    layout_dialogs(ui, t->root);
    gui_split_revalidate(ui);
    ui->layout_dirty = false;
    ui->layout_gen++;
    ui->dirty[0] = (struct gui_rect){ 0, 0, w, h };
    ui->ndirty = 1; /* a relayout repaints and presents everything */
}
