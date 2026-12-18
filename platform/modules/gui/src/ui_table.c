/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: virtual-row table: only visible rows ask the source for cells;
 * header sort, wheel/keyboard scrolling, row selection, double-click open
 * and right-click menu actions. Cell styles: a pill style means the cell
 * text is "<pill label>\t<text>" (pill, 8 px gap, text elided at the right);
 * amount styles are drawn right-aligned with 8 px padding. */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "gui/ui.h"

#define RGB(r, g, b) (((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))
#define T_HEAD RGB(0x12, 0x17, 0x14)
#define T_LINE RGB(0x23, 0x2b, 0x26)
#define T_HAIR RGB(0x1a, 0x20, 0x1c)
#define T_HOVER RGB(0x18, 0x1e, 0x1a)
#define T_SEL RGB(0x16, 0x33, 0x22)
#define T_DIM RGB(0x9a, 0xa5, 0x9d)
#define T_HERO RGB(0x5f, 0xd3, 0x8d)

size_t gui_ui_glyph_map(const char *in, size_t len, char *out, size_t cap);
int32_t gui_ui_run_width(enum gui_font f, int32_t px, const char *s, size_t len);
bool gui_ui_is_pill(enum gui_style st);
int32_t gui_ui_pill_h(const struct gui_ui *ui, enum gui_style st);
void gui_ui_run_draw(struct gui_surface *s, enum gui_font f, int32_t px, int32_t x, int32_t baseline,
                     const char *str, size_t len, uint32_t color, uint32_t dot_color);
void gui_ui_pill_draw(struct gui_ui *ui, struct gui_surface *s, struct gui_rect r, enum gui_style st,
                      const char *label, size_t len);
bool gui_ui_table_row_rect(struct gui_ui *ui, const struct gui_node *n, int64_t row, struct gui_rect *out);
bool gui_ui_table_menu(struct gui_ui *ui, struct gui_node *n, int32_t x, int32_t y, struct gui_action *out);

/* Geometry stays wide until it reaches the drawing API. Clip endpoints before
 * narrowing so rectangles never wrap around into unrelated screen positions. */
static int32_t coord(int64_t v)
{
    return v < INT32_MIN ? INT32_MIN : v > INT32_MAX ? INT32_MAX : (int32_t)v;
}

static struct gui_rect rect64(int64_t x, int64_t y, int64_t w, int64_t h)
{
    int32_t left = coord(x), top = coord(y);
    int64_t right = coord(x + (w > 0 ? w : 0));
    int64_t bottom = coord(y + (h > 0 ? h : 0));
    return (struct gui_rect){ left, top, coord(right - left), coord(bottom - top) };
}

static struct gui_rect clip64(struct gui_rect bounds, int64_t x, int64_t y, int64_t w, int64_t h)
{
    int64_t right = x + (w > 0 ? w : 0), bottom = y + (h > 0 ? h : 0);
    int64_t bx = (int64_t)bounds.x + bounds.w, by = (int64_t)bounds.y + bounds.h;
    if (x < bounds.x) x = bounds.x;
    if (y < bounds.y) y = bounds.y;
    if (right > bx) right = bx;
    if (bottom > by) bottom = by;
    return rect64(x, y, right - x, bottom - y);
}

static void table_focus(struct gui_surface *s, struct gui_rect r, int64_t t, uint32_t color)
{
    int64_t x = (int64_t)r.x - 2 * t, y = (int64_t)r.y - 2 * t;
    int64_t w = (int64_t)r.w + 4 * t, h = (int64_t)r.h + 4 * t;
    gui_fill_rect(s, clip64(s->clip, x, y, w, t), color);
    gui_fill_rect(s, clip64(s->clip, x, y + h - t, w, t), color);
    gui_fill_rect(s, clip64(s->clip, x, y + t, t, h - 2 * t), color);
    gui_fill_rect(s, clip64(s->clip, x + w - t, y + t, t, h - 2 * t), color);
}

static bool table_valid(const struct gui_ui *ui, const struct gui_node *n)
{
    return ui && n && n->ncols > 0 && n->ncols <= GUI_MAX_COLS &&
           n->frame.w > 2 && n->frame.h > 2;
}

static int64_t source_rows(const struct gui_table_source *src)
{
    size_t rows = src->rows(src->ctx);
    return rows > INT64_MAX ? INT64_MAX : (int64_t)rows;
}

static int64_t bounded_scroll(int64_t scroll, int64_t rows)
{
    return scroll < 0 ? 0 : scroll > rows ? rows : scroll;
}

/* The rounded primitive uses quarter-pixel int32_t corner coordinates. Large
 * rectangles retain their clipped fill without sending it unsafe corners. */
static void table_round(struct gui_surface *s, struct gui_rect r, int32_t rad, uint32_t color)
{
    int64_t right = (int64_t)r.x + r.w, bottom = (int64_t)r.y + r.h;
    if (r.x < -INT32_MAX / 8 || r.y < -INT32_MAX / 8 ||
        right > INT32_MAX / 8 || bottom > INT32_MAX / 8) {
        gui_fill_rect(s, r, color);
        return;
    }
    gui_fill_round_rect(s, r, rad, color);
}

/* Invalidation also needs wide expansion; the shared marker expands int32_t
 * rectangles before clipping, which is unsuitable for extreme table frames. */
static void table_mark(struct gui_ui *ui, struct gui_rect frame)
{
    int64_t pad = gui_px(ui, 3);
    struct gui_rect screen = { 0, 0, ui->w, ui->h };
    struct gui_rect clipped = clip64(screen, (int64_t)frame.x - pad, (int64_t)frame.y - pad,
                                    (int64_t)frame.w + 2 * pad, (int64_t)frame.h + 2 * pad);
    if (clipped.w <= 0 || clipped.h <= 0) return;
    if (ui->ndirty < 8) ui->dirty[ui->ndirty++] = clipped;
    else { ui->dirty[0] = screen; ui->ndirty = 1; }
}

static void table_selection(struct gui_table_state *st, int64_t sel, int64_t rows, int64_t vis)
{
    if (!rows) { st->selected = -1; st->scroll = 0; return; }
    sel = bounded_scroll(sel, rows - 1);
    st->selected = sel;
    if (sel < st->scroll) st->scroll = sel;
    if (sel - st->scroll >= vis) st->scroll = sel - vis + 1;
}

struct gui_table_state *gui_ui_table_find(struct gui_ui *ui, const char *id)
{
    if (!ui || !id) return NULL;
    struct gui_table_state *free_slot = NULL;
    for (size_t i = 0; i < 4; i++) {
        struct gui_table_state *s = &ui->tables_st[i];
        if (s->id[0] && !strcmp(s->id, id)) return s;
        if (!s->id[0] && !free_slot) free_slot = s;
    }
    if (!free_slot) return NULL;
    snprintf(free_slot->id, sizeof(free_slot->id), "%s", id);
    free_slot->selected = -1;
    free_slot->sort_col = -1;
    free_slot->hover = -1;
    return free_slot;
}

const struct gui_table_source *gui_ui_source(const struct gui_ui *ui, const char *name)
{
    if (!ui || !name) return NULL;
    for (size_t i = 0; i < 4; i++)
        if (ui->sources[i] && ui->sources[i]->name && ui->sources[i]->rows && ui->sources[i]->cell && !strcmp(ui->sources[i]->name, name)) return ui->sources[i];
    return NULL;
}

static bool table_matches_bind(const struct gui_ui *ui,
                               const struct gui_table_state *st,
                               const char *bind)
{
    const struct gui_table_source *src = gui_ui_source(ui, bind);
    if (src && st->fit_cache.src == src)
        return true;
    if (ui->tree && st->id[0]) {
        int idx = gui_tree_find(ui->tree, st->id);
        if (idx >= 0 && ui->tree->nodes[idx].kind == GUI_TABLE &&
            !strcmp(ui->tree->nodes[idx].bind, bind))
            return true;
    }
    return false;
}

void gui_ui_table_invalidate(struct gui_ui *ui, const char *bind)
{
    if (!ui) return;
    bool all = !bind || !bind[0];
    for (size_t j = 0; j < 4; j++) {
        if (!ui->tables_st[j].fit_cache.valid) continue;
        if (all || table_matches_bind(ui, &ui->tables_st[j], bind))
            ui->tables_st[j].fit_cache.valid = false;
    }
}

void gui_ui_table_source(struct gui_ui *ui, const struct gui_table_source *s)
{
    if (!ui || !s || !s->name) return;
    for (size_t i = 0; i < 4; i++)
        if (!ui->sources[i] || (ui->sources[i]->name && !strcmp(ui->sources[i]->name, s->name))) {
            ui->sources[i] = s;
            gui_ui_table_invalidate(ui, NULL);
            return;
        }
}

/* Row pitch and header height match the beta13 capture (30 and 47 at 100%
 * with the bundled Inter metrics): row = max(text + 11, pill + 6). */
static int64_t row_h(const struct gui_ui *ui)
{
    int32_t asc, desc, lh;
    gui_font_metrics(GUI_FONT_TEXT, gui_ui_text_px(ui, GS_TABLE), &asc, &desc, &lh);
    int64_t r = (int64_t)lh + gui_px(ui, 11), p = (int64_t)gui_ui_pill_h(ui, GS_PILL_PRIVATE) + gui_px(ui, 6);
    if (r < 1) r = 1;
    return r > p ? r : p;
}

static int32_t head_px(const struct gui_ui *ui) { return gui_px(ui, 16); }

static int64_t head_h(const struct gui_ui *ui)
{
    int32_t asc, desc, lh;
    gui_font_metrics(GUI_FONT_STRONG, head_px(ui), &asc, &desc, &lh);
    return (int64_t)lh + gui_px(ui, 31);
}

static int64_t visible_rows(const struct gui_ui *ui, const struct gui_node *n)
{
    int64_t v = ((int64_t)n->frame.h - head_h(ui)) / row_h(ui);
    return v < 1 ? 1 : v;
}

static int64_t max_scroll(const struct gui_ui *ui, const struct gui_node *n,
                          const struct gui_table_source *src)
{
    int64_t rows = source_rows(src), m = rows - visible_rows(ui, n);
    return m < 0 ? 0 : m;
}

/* Rows a fit column measures: the first ones, so widths never jump on scroll. */
#define FIT_ROWS_MAX 64
#define FIT_FNV_OFFSET UINT64_C(14695981039346656037)
#define FIT_FNV_PRIME UINT64_C(1099511628211)

static uint64_t fnv1a_byte(uint64_t h, uint8_t b)
{
    return (h ^ (uint64_t)b) * FIT_FNV_PRIME;
}

static uint64_t fnv1a_bytes(uint64_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++)
        h = (h ^ (uint64_t)p[i]) * FIT_FNV_PRIME;
    return h;
}

static bool table_has_fit_col(const struct gui_node *n)
{
    for (uint8_t c = 0; c < n->ncols; c++)
        if (n->cols[c].width < 0)
            return true;
    return false;
}

static uint64_t fit_col_fingerprint(uint64_t h, const struct gui_table_source *src,
                                    uint8_t c, size_t limit)
{
    h = fnv1a_byte(h, c);
    for (size_t r = 0; r < limit; r++) {
        char raw[256];
        raw[0] = '\0';
        enum gui_style cs = GS_BODY;
        bool ok = src->cell(src->ctx, r, c, raw, sizeof(raw), &cs);
        raw[sizeof(raw) - 1] = '\0';
        uint32_t style_u32 = (uint32_t)cs;
        h = fnv1a_byte(h, ok ? 1u : 0u);
        h = fnv1a_bytes(h, &style_u32, sizeof(style_u32));
        if (ok) {
            size_t len = strlen(raw);
            h = fnv1a_bytes(h, raw, len + 1u);
        }
        h = fnv1a_byte(h, 0xFFu);
    }
    return h;
}

static uint64_t fit_cells_fingerprint(const struct gui_node *n,
                                      const struct gui_table_source *src,
                                      int64_t rows)
{
    uint64_t h = FIT_FNV_OFFSET;
    if (!n || !src || !table_has_fit_col(n))
        return h;
    size_t limit = rows > FIT_ROWS_MAX ? (size_t)FIT_ROWS_MAX
                 : (rows > 0 ? (size_t)rows : 0u);
    for (uint8_t c = 0; c < n->ncols; c++) {
        if (n->cols[c].width < 0)
            h = fit_col_fingerprint(h, src, c, limit);
    }
    return h;
}

static int64_t cell_fit_w(const struct gui_ui *ui, const struct gui_table_source *src, size_t row, uint8_t c,
                          int32_t px)
{
    char raw[256], cell[300];
    enum gui_style cs = GS_BODY;
    if (!src->cell(src->ctx, row, c, raw, sizeof(raw), &cs)) return 0;
    size_t cl = gui_ui_glyph_map(raw, strlen(raw), cell, sizeof(cell));
    return (int64_t)gui_ui_run_width(GUI_FONT_TEXT, px, cell, cl) + 2LL * gui_px(ui, 10);
}

/* A negative width fits the header and the first rows' cells (at least
 * -width logical px, at most half the table), like Qt's ResizeToContents. */
static int64_t fit_width(const struct gui_ui *ui, const struct gui_node *n, uint8_t c)
{
    const struct gui_column *col = &n->cols[c];
    int64_t w = -(int64_t)gui_px(ui, col->width);
    int64_t hw = (int64_t)gui_text_width(GUI_FONT_STRONG, head_px(ui), col->label ? col->label : "", col->label ? strlen(col->label) : 0) + 2LL * gui_px(ui, 12);
    if (hw > w) w = hw;
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    int32_t px = gui_ui_text_px(ui, GS_TABLE);
    size_t rows = src ? src->rows(src->ctx) : 0;
    for (size_t r = 0; r < rows && r < FIT_ROWS_MAX; r++) {
        int64_t cw = cell_fit_w(ui, src, r, c, px);
        if (cw > w) w = cw;
    }
    return w < n->frame.w / 2 ? w : n->frame.w / 2;
}

static bool fit_cache_cols_match(const struct gui_table_fit_cache *fc,
                                 const struct gui_node *n)
{
    for (uint8_t c = 0; c < n->ncols; c++) {
        const char *lbl = n->cols[c].label ? n->cols[c].label : "";
        if (fc->col_widths[c] != n->cols[c].width ||
            strcmp(fc->col_labels[c], lbl) != 0)
            return false;
    }
    return true;
}

static bool fit_cache_meta_matches(const struct gui_table_fit_cache *fc,
                                   const struct gui_ui *ui,
                                   const struct gui_node *n,
                                   const struct gui_table_state *st)
{
    return fc->scale == ui->scale && fc->frame_w == n->frame.w &&
           fc->ncols == n->ncols && fc->sort_col == st->sort_col &&
           fc->sort_desc == st->sort_desc && fc->layout_gen == ui->layout_gen;
}

static bool fit_cache_matches(const struct gui_ui *ui, const struct gui_node *n,
                              const struct gui_table_source *src, int64_t rows,
                              uint64_t cell_hash, const struct gui_table_state *st)
{
    if (!st || !st->fit_cache.valid) return false;
    const struct gui_table_fit_cache *fc = &st->fit_cache;
    void *ctx = src ? src->ctx : NULL;
    return fc->src == src && fc->src_ctx == ctx && fc->rows == rows &&
           fc->cell_hash == cell_hash && fit_cache_meta_matches(fc, ui, n, st) &&
           fit_cache_cols_match(fc, n);
}

static void fit_cache_store(const struct gui_ui *ui, const struct gui_node *n,
                            const struct gui_table_source *src, int64_t rows,
                            uint64_t cell_hash, struct gui_table_state *st,
                            const int64_t *fit_w)
{
    if (!st) return;
    struct gui_table_fit_cache *fc = &st->fit_cache;
    fc->scale = ui->scale;
    fc->frame_w = n->frame.w;
    fc->ncols = n->ncols;
    fc->src = src;
    fc->src_ctx = src ? src->ctx : NULL;
    fc->rows = rows;
    fc->sort_col = st->sort_col;
    fc->sort_desc = st->sort_desc;
    fc->layout_gen = ui->layout_gen;
    fc->cell_hash = cell_hash;
    for (uint8_t c = 0; c < n->ncols; c++) {
        const char *lbl = n->cols[c].label ? n->cols[c].label : "";
        fc->col_widths[c] = n->cols[c].width;
        snprintf(fc->col_labels[c], sizeof(fc->col_labels[c]), "%s", lbl);
        fc->fit_w[c] = fit_w[c];
    }
    fc->valid = true;
}

static void col_place_x(const struct gui_node *n, int64_t fixed, int64_t grow,
                        int64_t *x, int64_t *w)
{
    int64_t rest = (int64_t)n->frame.w - fixed;
    int64_t each = grow && rest > 0 ? rest / grow : 0;
    int64_t pos = n->frame.x;
    for (uint8_t c = 0; c < n->ncols; c++) {
        x[c] = pos;
        if (!n->cols[c].width) w[c] = each;
        pos += w[c];
    }
}

static void col_geometry(const struct gui_ui *ui, const struct gui_node *n,
                         struct gui_table_state *st, int64_t *x, int64_t *w)
{
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    int64_t rows = src ? source_rows(src) : 0;
    bool has_fit_col = table_has_fit_col(n);
    uint64_t cell_hash = (has_fit_col && src) ? fit_cells_fingerprint(n, src, rows) : 0;
    bool hit = fit_cache_matches(ui, n, src, rows, cell_hash, st);
    int64_t fixed = 0, grow = 0, fit_w[GUI_MAX_COLS] = {0};
    for (uint8_t c = 0; c < n->ncols; c++) {
        int32_t cw = n->cols[c].width;
        if (cw > 0) w[c] = gui_px(ui, cw);
        else if (cw < 0) w[c] = fit_w[c] = hit ? st->fit_cache.fit_w[c] : fit_width(ui, n, c);
        else w[c] = 0;
        if (cw) fixed += w[c];
        else grow++;
    }
    if (!hit && st) fit_cache_store(ui, n, src, rows, cell_hash, st, fit_w);
    col_place_x(n, fixed, grow, x, w);
}

bool gui_ui_table_row_rect(struct gui_ui *ui, const struct gui_node *n, int64_t row, struct gui_rect *out)
{
    if (!table_valid(ui, n) || !out) return false;
    const struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    if (!st || !src || row < 0 || row >= source_rows(src)) return false;
    int64_t scroll = bounded_scroll(st->scroll, source_rows(src));
    if (row < scroll || row - scroll >= visible_rows(ui, n)) return false;
    *out = rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + head_h(ui) +
                  (row - scroll) * row_h(ui), (int64_t)n->frame.w - 2, row_h(ui));
    return out->w > 0 && out->h > 0;
}

static int64_t wheel_delta(float dy)
{
    if (!isfinite(dy)) return 0;
    double delta = (double)dy * 3000.0;
    if (delta > (double)INT32_MAX) return INT32_MAX;
    if (delta < (double)INT32_MIN) return INT32_MIN;
    return (int64_t)delta;
}

void gui_ui_table_wheel(struct gui_ui *ui, struct gui_node *n, float dy)
{
    if (!table_valid(ui, n)) return;
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    if (!src || !st) return;
    int64_t step = 0;
    int64_t to, mx;
    /* Bound before floating conversion and keep only a sub-row remainder. */
    st->wheel_milli = st->wheel_milli % 1000 + wheel_delta(dy);
    st->scroll = bounded_scroll(st->scroll, max_scroll(ui, n, src));
    step = st->wheel_milli / 1000;
    if (step == 0) return;
    st->wheel_milli -= step * 1000;
    mx = max_scroll(ui, n, src);
    to = step < 0 && st->scroll > mx + step ? mx : st->scroll - step;
    to = bounded_scroll(to, mx);
    if (to != st->scroll) {
        st->scroll = to;
        table_mark(ui, n->frame);
    }
}

/* New selection for a navigation key; *known is false for any other key. */
static int64_t key_target(enum gui_key k, int64_t sel, int64_t rows, int64_t vis, bool *known)
{
    *known = true;
    switch (k) {
    case GUI_KEY_DOWN: return sel < 0 ? 0 : sel < rows - 1 ? sel + 1 : sel;
    case GUI_KEY_UP: return sel < 0 ? 0 : sel - 1;
    case GUI_KEY_PAGE_DOWN: return sel > rows - vis ? rows - 1 : sel + vis;
    case GUI_KEY_PAGE_UP: return sel - vis;
    case GUI_KEY_HOME: return 0;
    case GUI_KEY_END: return rows - 1;
    default: break;
    }
    *known = false;
    return sel;
}

static bool row_action(const struct gui_node *n, const struct gui_table_state *st, const char *verb,
                       struct gui_action *out)
{
    if (st->selected < 0) return false;
    snprintf(out->name, sizeof(out->name), "%.24s.%s", n->bind, verb);
    snprintf(out->node_id, sizeof(out->node_id), "%s", n->id);
    out->row = st->selected;
    return true;
}

bool gui_ui_table_key(struct gui_ui *ui, struct gui_node *n, const struct gui_event *ev,
                      struct gui_action *out)
{
    if (!table_valid(ui, n) || !ev || !out) return false;
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    if (!src || !st || !ev->key.down) return false;
    int64_t rows = source_rows(src), vis = visible_rows(ui, n);
    st->scroll = bounded_scroll(st->scroll, rows);
    if (st->selected >= rows) st->selected = rows - 1;
    if (st->selected < -1) st->selected = -1;
    if (ev->key.key == GUI_KEY_ENTER) return row_action(n, st, "open", out);
    bool known;
    int64_t sel = key_target(ev->key.key, st->selected, rows, vis, &known);
    if (!known) return false;
    table_selection(st, sel, rows, vis);
    table_mark(ui, n->frame);
    return false;
}

/* Select the row under y; false when y is on the header or past the rows. */
static bool select_at(struct gui_ui *ui, struct gui_node *n, const struct gui_table_source *src,
                      struct gui_table_state *st, int32_t y)
{
    int64_t rh = row_h(ui), hh = head_h(ui);
    if ((int64_t)y < (int64_t)n->frame.y + hh) return false;
    int64_t rows = source_rows(src), scroll = bounded_scroll(st->scroll, rows);
    int64_t offset = ((int64_t)y - n->frame.y - hh) / rh;
    if (offset >= rows - scroll) return false;
    int64_t row = scroll + offset;
    table_mark(ui, n->frame);
    if (row >= source_rows(src)) return false;
    st->selected = row;
    return true;
}

static bool table_contains(const struct gui_node *n, int32_t x, int32_t y)
{
    return x >= n->frame.x && y >= n->frame.y &&
           (int64_t)x < (int64_t)n->frame.x + n->frame.w &&
           (int64_t)y < (int64_t)n->frame.y + n->frame.h;
}

static void table_hover_mark(struct gui_ui *ui, const char *id, int64_t row)
{
    int at;
    struct gui_rect r;
    if (row < 0 || !id || !id[0]) return;
    at = gui_tree_find(ui->tree, id);
    if (at < 0) return;
    if (gui_ui_table_row_rect(ui, &ui->tree->nodes[at], row, &r)) gui_ui_mark_rect(ui, r);
}

void gui_ui_table_pointer(struct gui_ui *ui, const char *id, int64_t row)
{
    for (size_t i = 0; i < 4; i++) {
        struct gui_table_state *st = &ui->tables_st[i];
        int64_t next = id && st->id[0] && !strcmp(st->id, id) ? row : (int64_t)-1;
        if (st->hover == next) continue;
        table_hover_mark(ui, st->id, st->hover);
        table_hover_mark(ui, st->id, next);
        st->hover = next;
    }
}

int64_t gui_ui_table_row_at(struct gui_ui *ui, struct gui_node *n, int32_t x, int32_t y)
{
    const struct gui_table_source *src;
    struct gui_table_state *st;
    int64_t hh, rows, scroll, offset;
    if (!table_valid(ui, n) || !table_contains(n, x, y)) return -1;
    src = gui_ui_source(ui, n->bind);
    st = gui_ui_table_find(ui, n->id);
    if (!src || !st) return -1;
    hh = head_h(ui);
    if ((int64_t)y < (int64_t)n->frame.y + hh) return -1;
    rows = source_rows(src);
    scroll = bounded_scroll(st->scroll, rows);
    offset = ((int64_t)y - n->frame.y - hh) / row_h(ui);
    if (offset >= rows - scroll) return -1;
    return scroll + offset;
}

static void sort_at(struct gui_ui *ui, struct gui_node *n,
                    const struct gui_table_source *src, struct gui_table_state *st, int32_t x)
{
    int64_t cx[GUI_MAX_COLS], cw[GUI_MAX_COLS];
    col_geometry(ui, n, st, cx, cw);
    for (uint8_t c = 0; c < n->ncols; c++)
        if (x >= cx[c] && x < cx[c] + cw[c] && n->cols[c].sortable && src->sort) {
            st->sort_desc = st->sort_col == c ? !st->sort_desc : false;
            st->sort_col = c;
            st->fit_cache.valid = false;
            src->sort(src->ctx, c, st->sort_desc);
            table_mark(ui, n->frame);
        }
}

bool gui_ui_table_click(struct gui_ui *ui, struct gui_node *n, int32_t x, int32_t y,
                        struct gui_action *out)
{
    if (!table_valid(ui, n) || !out) return false;
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    if (!src || !st) return false;
    if (!table_contains(n, x, y)) return false;
    if ((int64_t)y < (int64_t)n->frame.y + head_h(ui)) {
        sort_at(ui, n, src, st, x);
        return false;
    }
    bool hit = select_at(ui, n, src, st, y);
    return hit && out->row == -2 && row_action(n, st, "open", out); /* row -2: double click */
}

/* Right button: select the row under the pointer and ask for its menu. */
bool gui_ui_table_menu(struct gui_ui *ui, struct gui_node *n, int32_t x, int32_t y, struct gui_action *out)
{
    if (!table_valid(ui, n) || !out) return false;
    if (!table_contains(n, x, y)) return false;
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    if (!src || !st || !select_at(ui, n, src, st, y)) return false;
    return row_action(n, st, "menu", out);
}

static void paint_header(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n,
                         const struct gui_table_state *st, const int64_t *cx, const int64_t *cw)
{
    int32_t px = head_px(ui), asc, desc, lh;
    int64_t hh = head_h(ui), pad = gui_px(ui, 12);
    gui_font_metrics(GUI_FONT_STRONG, px, &asc, &desc, &lh);
    /* The header band follows the table's rounded top corners (beta13), so no
     * strip of the table border shows above it as a separate rule. */
    int32_t rad = gui_px(ui, gui_theme(GS_TABLE)->radius) - 1;
    rad = rad < 0 ? 0 : rad > hh / 2 ? hh / 2 : rad;
    table_round(s, rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + 1, (int64_t)n->frame.w - 2, (int64_t)hh - 1), rad,
                        T_HEAD);
    gui_fill_rect(s, rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + 1 + rad, (int64_t)n->frame.w - 2, (int64_t)hh - 1 - rad),
                  T_HEAD);
    gui_fill_rect(s, rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + hh - 1, (int64_t)n->frame.w - 2, (int64_t)1),
                  T_LINE);
    for (uint8_t c = 0; c < n->ncols; c++) {
        const char *lbl = n->cols[c].label ? n->cols[c].label : "";
        int32_t tw = gui_text_width(GUI_FONT_STRONG, px, lbl, strlen(lbl));
        int64_t x = n->cols[c].right ? cx[c] + cw[c] - pad - tw : cx[c] + (cw[c] - tw) / 2;
        int64_t base = (int64_t)n->frame.y + (hh - lh) / 2 + asc;
        if (x > -INT32_MAX / 4 && x < INT32_MAX / 4 &&
            base > -INT32_MAX / 4 && base < INT32_MAX / 4)
            gui_text_draw(s, GUI_FONT_STRONG, px, (int32_t)x, (int32_t)base, lbl, strlen(lbl),
                      T_DIM);
        if (st && st->sort_col == c)
            gui_fill_rect(s, rect64((int64_t)cx[c] + cw[c] - pad - gui_px(ui, 4), (int64_t)n->frame.y + hh / 2 - 1, (int64_t)gui_px(ui, 5), gui_px(ui, 2)), T_HERO);
    }
}

static void draw_fit(struct gui_surface *s, int32_t px, int64_t x, int64_t base, int64_t maxw, const char *t,
                     size_t len, uint32_t color)
{
    if (maxw <= 0 || x < -INT32_MAX / 4 || x > INT32_MAX / 4 ||
        base < -INT32_MAX / 4 || base > INT32_MAX / 4) return;
    if (gui_ui_run_width(GUI_FONT_TEXT, px, t, len) <= maxw) {
        gui_ui_run_draw(s, GUI_FONT_TEXT, px, x, base, t, len, color, color);
        return;
    }
    int32_t dots = gui_text_width(GUI_FONT_TEXT, px, "...", 3);
    size_t fit = gui_text_fit(GUI_FONT_TEXT, px, t, len, coord(maxw - dots));
    gui_ui_run_draw(s, GUI_FONT_TEXT, px, x, base, t, fit, color, color);
    gui_text_draw(s, GUI_FONT_TEXT, px, coord(x + gui_ui_run_width(GUI_FONT_TEXT, px, t, fit)), base, "...", 3, color);
}

struct cell_geo { struct gui_rect rr; int64_t x, w; int32_t px, asc, lh; bool selected, right; };

static void paint_pill_cell(struct gui_ui *ui, struct gui_surface *s, const struct cell_geo *g,
                            enum gui_style cs, const char *cell, size_t cl)
{
    const char *tab = memchr(cell, '\t', cl);
    size_t ll = tab ? (size_t)(tab - cell) : cl;
    int32_t ph = gui_ui_pill_h(ui, cs), ppx = gui_ui_text_px(ui, cs);
    int64_t pw = (int64_t)gui_ui_run_width(gui_theme(cs)->font, ppx, cell, ll) + 2LL * gui_px(ui, 8);
    int32_t pad = gui_px(ui, 10);
    struct gui_rect pr = rect64(g->x + pad, (int64_t)g->rr.y + ((int64_t)g->rr.h - ph) / 2, pw, ph);
    struct gui_rect hit;
    if (gui_rect_intersect(pr, s->clip, &hit) &&
        pr.x > -INT32_MAX / 8 && (int64_t)pr.x + pr.w < INT32_MAX / 8 &&
        pr.y > -INT32_MAX / 8 && (int64_t)pr.y + pr.h < INT32_MAX / 8)
        gui_ui_pill_draw(ui, s, pr, cs, cell, ll);
    if (!tab) return;
    int64_t tx = (int64_t)pr.x + pw + gui_px(ui, 8);
    draw_fit(s, g->px, tx, (int64_t)g->rr.y + ((int64_t)g->rr.h - g->lh) / 2 + g->asc, g->x + g->w - pad - tx, tab + 1,
             cl - ll - 1, g->selected ? RGB(0xff, 0xff, 0xff) : gui_theme(GS_BODY)->fg);
}

static void paint_cell(struct gui_ui *ui, struct gui_surface *s, const struct gui_table_source *src,
                       int64_t row, uint8_t c, struct cell_geo *g)
{
    char raw[256], cell[300];
    enum gui_style cs = GS_BODY;
    if (!src->cell(src->ctx, (size_t)row, c, raw, sizeof(raw), &cs)) return;
    size_t cl = gui_ui_glyph_map(raw, strlen(raw), cell, sizeof(cell));
    if (gui_ui_is_pill(cs)) { paint_pill_cell(ui, s, g, cs, cell, cl); return; }
    bool amount = cs == GS_AMOUNT_MONO || cs == GS_WARN_TEXT || g->right;
    int32_t pad = gui_px(ui, amount ? 8 : 10);
    int32_t tw = gui_ui_run_width(GUI_FONT_TEXT, g->px, cell, cl);
    int64_t x = amount ? g->x + g->w - pad - tw : g->x + pad;
    if (x < g->x + pad) x = g->x + pad;
    uint32_t fg = g->selected ? RGB(0xff, 0xff, 0xff) : gui_theme(cs)->fg;
    draw_fit(s, g->px, x, (int64_t)g->rr.y + ((int64_t)g->rr.h - g->lh) / 2 + g->asc, g->w - 2LL * pad, cell, cl, fg);
}

static void paint_rows(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n,
                       const struct gui_table_state *st, const int64_t *cx, const int64_t *cw)
{
    const struct gui_table_source *src = gui_ui_source(ui, n->bind);
    if (!src || !st) return;
    struct cell_geo g;
    int32_t desc;
    int64_t rh = row_h(ui);
    g.px = gui_ui_text_px(ui, GS_TABLE);
    gui_font_metrics(GUI_FONT_TEXT, g.px, &g.asc, &desc, &g.lh);
    int64_t rows = source_rows(src), vis = visible_rows(ui, n);
    int64_t scroll = bounded_scroll(st->scroll, rows);
    int64_t top = (int64_t)n->frame.y + head_h(ui);
    int64_t first = s->clip.y > top ? ((int64_t)s->clip.y - top) / rh : 0;
    int64_t end = ((int64_t)s->clip.y + s->clip.h - top + rh - 1) / rh;
    if (end < vis) vis = end;
    for (int64_t r = first; r < vis && r < rows - scroll; r++) {
        int64_t row = scroll + r;
        g.rr = rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + head_h(ui) + r * rh, (int64_t)n->frame.w - 2, (int64_t)rh);
        g.selected = row == st->selected;
        if (g.selected) gui_fill_rect(s, g.rr, T_SEL);
        else if (row == st->hover) gui_fill_rect(s, g.rr, T_HOVER);
        gui_fill_rect(s, rect64((int64_t)g.rr.x, (int64_t)g.rr.y + g.rr.h - 1, g.rr.w, 1), T_HAIR);
        for (uint8_t c = 0; c < n->ncols; c++) {
            g.x = cx[c];
            g.w = cw[c];
            g.right = n->cols[c].right;
            paint_cell(ui, s, src, row, c, &g);
        }
    }
}

void gui_ui_table_paint(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    if (!table_valid(ui, n) || !s || !s->px) return;
    struct gui_rect intersection;
    if (!gui_rect_intersect(n->frame, s->clip, &intersection)) return;
    const struct gui_theme_entry *th = gui_theme(GS_TABLE);
    int32_t rad = gui_px(ui, th->radius);
    int64_t cx[GUI_MAX_COLS], cw[GUI_MAX_COLS];
    table_round(s, n->frame, rad, th->border);
    table_round(s, rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + 1, (int64_t)n->frame.w - 2, (int64_t)n->frame.h - 2),
                        rad > 0 ? rad - 1 : 0, th->bg);
    struct gui_table_state *st = gui_ui_table_find(ui, n->id);
    col_geometry(ui, n, st, cx, cw);
    if (!gui_clip_push(s, rect64((int64_t)n->frame.x + 1, (int64_t)n->frame.y + 1, (int64_t)n->frame.w - 2, (int64_t)n->frame.h - 2)))
        return;
    paint_header(ui, s, n, st, cx, cw);
    paint_rows(ui, s, n, st, cx, cw);
    gui_clip_pop(s);
    if (ui->focus[0] && !strcmp(ui->focus, n->id) && ui->kbd_focus) {
        table_focus(s, n->frame, gui_px(ui, 2), T_HERO);
    }
}
