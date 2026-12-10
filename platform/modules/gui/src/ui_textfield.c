/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the text field: a bounded UTF-8 buffer with caret and selection on
 * codepoint boundaries, per-kind input filters, secret mode (bullets, no
 * copy/cut, cleansed buffer), clipboard paste and painting. */
#include <stdio.h>
#include <string.h>

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "gui/ui.h"

#define SEL_COLOR gui_rgb(0x2f, 0x4f, 0x8f)
#define ACCENT gui_rgb(0x7a, 0xb8, 0xff)

/* Narrow only at the drawing API boundary. */
static int32_t coord(int64_t v)
{
    if (v < INT32_MIN) return INT32_MIN;
    if (v > INT32_MAX) return INT32_MAX;
    return (int32_t)v;
}

/* Skip off-screen glyphs before entering the narrow drawing primitive. */
static void field_text(struct gui_surface *s, enum gui_font font, int32_t px,
                       int64_t x, int64_t y, const char *text, size_t len, uint32_t color)
{
    if (!text) return;
    int64_t margin = 2 * (int64_t)px + 1;
    if (y + margin < s->clip.y || y - margin > (int64_t)s->clip.y + s->clip.h) return;
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        (void)gui_utf8_next(text, len, &i);
        int32_t advance = gui_text_width(font, px, text + start, i - start);
        if (x + margin >= s->clip.x && x - margin <= (int64_t)s->clip.x + s->clip.w)
            gui_text_draw(s, font, px, coord(x), coord(y), text + start, i - start, color);
        x += advance;
    }
}

static void field_circle(struct gui_surface *s, int64_t x, int64_t y, int32_t r, uint32_t color)
{
    if (x + r < s->clip.x || x - r >= (int64_t)s->clip.x + s->clip.w) return;
    if (y + r < s->clip.y || y - r >= (int64_t)s->clip.y + s->clip.h) return;
    gui_fill_circle(s, coord(x), coord(y), r, color);
}

static void field_round(struct gui_surface *s, struct gui_rect r, int32_t radius, uint32_t color)
{
    struct gui_rect visible;
    if (!gui_rect_intersect(s->clip, r, &visible)) return;
    int64_t right = (int64_t)r.x + r.w, bottom = (int64_t)r.y + r.h;
    /* Quarter-pixel coverage in the primitive also needs representable corners. */
    const int32_t limit = INT32_MAX / 8;
    if (r.x < -limit || r.y < -limit || right > limit || bottom > limit) {
        gui_fill_rect(s, visible, color);
        return;
    }
    gui_fill_round_rect(s, r, radius, color);
}

static void field_dirty(struct gui_ui *ui, struct gui_rect frame)
{
    int64_t limit = INT32_MAX - 2 * (int64_t)gui_px(ui, 3);
    struct gui_rect viewport = { 0, 0, ui->w, ui->h }, visible;
    if (viewport.w > limit) viewport.w = coord(limit);
    if (viewport.h > limit) viewport.h = coord(limit);
    if (gui_rect_intersect(frame, viewport, &visible)) gui_ui_mark_rect(ui, visible);
}

static size_t boundary(const char *text, size_t len, size_t at)
{
    if (at > len) at = len;
    size_t i = 0, before = 0;
    while (i < at) {
        before = i;
        (void)gui_utf8_next(text, len, &i);
    }
    return i == at ? at : before;
}

static void normalize(struct gui_input_state *s)
{
    if (s->len > s->cap) s->len = s->cap;
    s->caret = boundary(s->buf, s->len, s->caret);
    s->anchor = boundary(s->buf, s->len, s->anchor);
    if (s->scroll_x < 0) s->scroll_x = 0;
}

struct gui_input_state *gui_ui_input_find(struct gui_ui *ui, const char *id,
                                          bool create, size_t cap)
{
    if (!ui || !id || cap == SIZE_MAX) return NULL;
    struct gui_input_state *free_slot = NULL;
    for (size_t i = 0; i < GUI_MAX_INPUTS; i++) {
        struct gui_input_state *s = &ui->inputs[i];
        if (s->buf && !strcmp(s->id, id)) { normalize(s); return s; }
        if (!s->buf && !free_slot) free_slot = s;
    }
    if (!create || !free_slot) return NULL;
    free_slot->buf = zcl_calloc(cap + 1, 1, "gui_input_buf");
    if (!free_slot->buf) return NULL;
    snprintf(free_slot->id, sizeof(free_slot->id), "%s", id);
    free_slot->cap = cap;
    free_slot->len = free_slot->caret = free_slot->anchor = 0;
    free_slot->scroll_x = 0;
    return free_slot;
}

static struct gui_input_state *state_of(struct gui_ui *ui, const struct gui_node *n)
{
    if (!n) return NULL;
    return gui_ui_input_find(ui, n->id, true, n->max_bytes);
}

static void changed(struct gui_ui *ui, struct gui_node *n, struct gui_input_state *s)
{
    if (n->bind[0] && !(n->flags & GUI_F_SECRET)) gui_ui_set(ui, n->bind, s->buf);
    field_dirty(ui, n->frame);
    ui->caret_on = true;
}

static bool sel_active(const struct gui_input_state *s) { return s->caret != s->anchor; }

static void sel_range(const struct gui_input_state *s, size_t *a, size_t *b)
{
    *a = s->caret < s->anchor ? s->caret : s->anchor;
    *b = s->caret < s->anchor ? s->anchor : s->caret;
}

static void delete_range(struct gui_input_state *s, size_t a, size_t b)
{
    memmove(s->buf + a, s->buf + b, s->len - b + 1);
    s->len -= b - a;
    s->caret = s->anchor = a;
}

static bool is_alnum(uint32_t cp)
{
    return (cp >= '0' && cp <= '9') || (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z');
}

/* AMOUNT: digits and one dot, at most 8 decimals. */
static bool amount_allows(const struct gui_input_state *s, uint32_t cp)
{
    const char *dot = strchr(s->buf, '.');
    if (cp == '.') return !dot;
    if (cp < '0' || cp > '9') return false;
    if (!dot || (size_t)(dot - s->buf) >= s->caret) return true;
    return strlen(dot + 1) < 8;
}

static bool allowed(const struct gui_input_state *s, enum gui_input_kind k, uint32_t cp)
{
    if (cp < 0x20u && !(cp == '\n' && k == GUI_IN_MEMO)) return false;
    if (cp == 0x7Fu) return false;
    if (k == GUI_IN_AMOUNT) return amount_allows(s, cp);
    if (k == GUI_IN_ADDRESS) return is_alnum(cp);
    return true;
}

bool gui_ui_text_insert(struct gui_ui *ui, struct gui_node *n, uint32_t cp)
{
    struct gui_input_state *s = state_of(ui, n);
    if (!s || !allowed(s, n->ikind, cp)) return false;
    char enc[4];
    size_t el = gui_utf8_encode(cp, enc);
    size_t a, b;
    sel_range(s, &a, &b);
    bool fits = el <= s->cap - (s->len - (b - a));
    if (fits) {
        if (sel_active(s)) delete_range(s, a, b);
        memmove(s->buf + s->caret + el, s->buf + s->caret, s->len - s->caret + 1);
        memcpy(s->buf + s->caret, enc, el);
        s->len += el;
        s->caret += el;
        s->anchor = s->caret;
        changed(ui, n, s);
    }
    if (n->flags & GUI_F_SECRET) memory_cleanse(enc, sizeof(enc));
    return fits;
}

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* Trim surrounding whitespace in place; returns the new length. */
static size_t trim_clip(char *clip, size_t cl)
{
    size_t a = 0;
    while (a < cl && is_space(clip[a])) a++;
    while (cl > a && is_space(clip[cl - 1])) cl--;
    memmove(clip, clip + a, cl - a);
    return cl - a;
}

/* Refused-paste toasts: why, then what to do. Each is under 390 px, a toast's room at 640 px wide. */
#define PASTE_TOO_LONG "That text is too long for this field. Paste a shorter piece."
#define PASTE_NO_ROOM "There isn't room for that text. Remove some text first."

/* The rule a field keeps, for a character the field refused. */
static const char *paste_rule(enum gui_input_kind k)
{
    switch (k) {
    case GUI_IN_AMOUNT: return "An amount takes digits and one dot, up to 8 decimals.";
    case GUI_IN_ADDRESS: return "An address takes letters and digits only.";
    default: return "That text has an invisible character, such as a tab.";
    }
}

/* Normalize Windows CRLF (\r\n) line endings to LF (\n) for multi-line fields. */
static size_t normalize_crlf(char *clip, size_t cl)
{
    size_t w = 0;
    for (size_t r = 0; r < cl; r++) {
        if (clip[r] == '\r' && r + 1 < cl && clip[r + 1] == '\n') continue;
        clip[w++] = clip[r];
    }
    return w;
}

static size_t prepare_paste(enum gui_input_kind kind, char *clip, size_t cl)
{
    if (kind == GUI_IN_MEMO) return normalize_crlf(clip, cl);
    if (kind != GUI_IN_ADDRESS && kind != GUI_IN_AMOUNT) return cl;
    cl = trim_clip(clip, cl);
    if (kind != GUI_IN_ADDRESS) return cl;
    size_t w = 0;
    for (size_t r = 0; r < cl; r++)
        if (clip[r] != '\r' && clip[r] != '\n') clip[w++] = clip[r];
    return w;
}

static void do_paste(struct gui_ui *ui, struct gui_node *n, struct gui_input_state *s)
{
    char clip[4104], saved[4104]; /* include lookahead past a 4096-byte payment link */
    size_t cl = ui->win ? gui_clipboard_get_text(ui->win, clip, sizeof(clip)) : 0;
    cl = prepare_paste(n->ikind, clip, cl);
    size_t a, b;
    sel_range(s, &a, &b);
    if (s->len - (b - a) + cl > s->cap || s->len >= sizeof(saved)) {
        gui_ui_toast(ui, cl > s->cap ? PASTE_TOO_LONG : PASTE_NO_ROOM, 3000);
        goto done;
    }
    /* A refused paste changes nothing: keep a copy of the state to restore. */
    size_t sl = s->len, sc = s->caret, sa = s->anchor;
    memcpy(saved, s->buf, sl + 1);
    size_t i = 0;
    while (i < cl) {
        uint32_t cp = gui_utf8_next(clip, cl, &i);
        /* Repaired broken bytes are longer, so a paste that passed the check above can still run out of room. */
        const char *why = allowed(s, n->ikind, cp) ? PASTE_NO_ROOM : paste_rule(n->ikind);
        if (gui_ui_text_insert(ui, n, cp)) continue;
        memcpy(s->buf, saved, sl + 1);
        if (n->flags & GUI_F_SECRET) memory_cleanse(s->buf + sl + 1, s->cap - sl);
        s->len = sl;
        s->caret = sc;
        s->anchor = sa;
        gui_ui_toast(ui, why, 3000);
        changed(ui, n, s);
        break;
    }
done:
    if (n->flags & GUI_F_SECRET) {
        memory_cleanse(saved, sizeof(saved));
        memory_cleanse(clip, sizeof(clip));
    }
}

static size_t word_step(const struct gui_input_state *s, size_t at, bool right)
{
    if (right) {
        while (at < s->len && s->buf[at] == ' ') at++;
        while (at < s->len && s->buf[at] != ' ') at++;
        return at;
    }
    while (at > 0 && s->buf[at - 1] == ' ') at--;
    while (at > 0 && s->buf[at - 1] != ' ') at--;
    return at;
}

static void move_caret(struct gui_input_state *s, size_t to, bool extend)
{
    s->caret = to;
    if (!extend) s->anchor = to;
}

static bool nav_key(struct gui_input_state *s, const struct gui_event *ev)
{
    bool shift = (ev->mods & GUI_MOD_SHIFT) != 0, ctrl = (ev->mods & GUI_MOD_CTRL) != 0;
    size_t a, b;
    sel_range(s, &a, &b);
    switch (ev->key.key) {
    case GUI_KEY_LEFT:
        if (sel_active(s) && !shift) move_caret(s, a, false);
        else move_caret(s, ctrl ? word_step(s, s->caret, false) : gui_utf8_prev(s->buf, s->len, s->caret), shift);
        return true;
    case GUI_KEY_RIGHT:
        if (sel_active(s) && !shift) move_caret(s, b, false);
        else if (s->caret < s->len) {
            size_t i = s->caret;
            (void)gui_utf8_next(s->buf, s->len, &i);
            move_caret(s, ctrl ? word_step(s, s->caret, true) : i, shift);
        }
        return true;
    case GUI_KEY_HOME: move_caret(s, 0, shift); return true;
    case GUI_KEY_END: move_caret(s, s->len, shift); return true;
    default: return false;
    }
}

static size_t backspace_from(const struct gui_input_state *s, bool ctrl)
{
    return ctrl ? word_step(s, s->caret, false) : gui_utf8_prev(s->buf, s->len, s->caret);
}

static size_t delete_to(const struct gui_input_state *s, bool ctrl)
{
    if (ctrl) return word_step(s, s->caret, true);
    size_t i = s->caret;
    (void)gui_utf8_next(s->buf, s->len, &i);
    return i;
}

static bool edit_key(struct gui_ui *ui, struct gui_node *n, struct gui_input_state *s,
                     const struct gui_event *ev)
{
    bool ctrl = (ev->mods & GUI_MOD_CTRL) != 0;
    size_t a, b;
    sel_range(s, &a, &b);
    switch (ev->key.key) {
    case GUI_KEY_BACKSPACE:
        if (sel_active(s)) delete_range(s, a, b);
        else if (s->caret > 0) delete_range(s, backspace_from(s, ctrl), s->caret);
        else return true;
        changed(ui, n, s);
        return true;
    case GUI_KEY_DELETE:
        if (sel_active(s)) delete_range(s, a, b);
        else if (s->caret < s->len) delete_range(s, s->caret, delete_to(s, ctrl));
        else return true;
        changed(ui, n, s);
        return true;
    case GUI_KEY_ENTER:
        if (n->ikind == GUI_IN_MEMO) (void)gui_ui_text_insert(ui, n, '\n');
        return n->ikind == GUI_IN_MEMO;
    default: return false;
    }
}

static bool ctrl_key(struct gui_ui *ui, struct gui_node *n, struct gui_input_state *s,
                     const struct gui_event *ev)
{
    size_t a, b;
    sel_range(s, &a, &b);
    bool secret = (n->flags & GUI_F_SECRET) != 0;
    switch (ev->key.key) {
    case GUI_KEY_A: s->anchor = 0; s->caret = s->len; return true;
    case GUI_KEY_C:
        if (!secret && sel_active(s) && ui->win) gui_clipboard_set_text(ui->win, s->buf + a, b - a);
        return true;
    case GUI_KEY_X:
        if (!secret && sel_active(s) && ui->win) {
            gui_clipboard_set_text(ui->win, s->buf + a, b - a);
            delete_range(s, a, b);
            changed(ui, n, s);
        }
        return true;
    case GUI_KEY_V: do_paste(ui, n, s); return true;
    default: return false;
    }
}

bool gui_ui_text_key(struct gui_ui *ui, const struct gui_event *ev, struct gui_node *n)
{
    struct gui_input_state *s = state_of(ui, n);
    if (!s || !ev || !ev->key.down) return false;
    size_t c0 = s->caret, a0 = s->anchor;
    bool used = (ev->mods & GUI_MOD_CTRL) && ctrl_key(ui, n, s, ev);
    if (!used) used = nav_key(s, ev);
    if (!used) used = edit_key(ui, n, s, ev);
    if (used && (c0 != s->caret || a0 != s->anchor)) {
        field_dirty(ui, n->frame);
        ui->caret_on = true;
    }
    return used;
}

static enum gui_style input_metric_style(enum gui_style st)
{
    return st == GS_BACKUP_INPUT ? GS_BACKUP_INPUT : GS_INPUT;
}

static const struct gui_theme_entry *input_theme(enum gui_style st)
{
    if (st == GS_INPUT_VALID || st == GS_INPUT_INVALID || st == GS_BACKUP_INPUT) return gui_theme(st);
    return gui_theme(GS_INPUT);
}

/* Greenback fields: hover, press, disabled and the #1f8f4e focus border. */
static void backup_field_state(const struct gui_ui *ui, const struct gui_node *n,
                               struct gui_theme_entry *th, bool focused)
{
    if (n->flags & GUI_F_DISABLED) {
        th->fg = gui_rgb(0x66, 0x70, 0x6a);
        th->bg = gui_rgb(0x12, 0x17, 0x14);
    } else if (ui->pressed[0] && !strcmp(ui->pressed, n->id)) {
        th->bg = gui_rgb(0x14, 0x1a, 0x16);
    } else if (ui->hover[0] && !strcmp(ui->hover, n->id)) {
        th->bg = gui_rgb(0x1f, 0x26, 0x21);
    }
    if (focused) th->border = gui_rgb(0x1f, 0x8f, 0x4e);
}

void gui_ui_input_click(struct gui_ui *ui, struct gui_node *n, int32_t x, bool extend)
{
    struct gui_input_state *s = state_of(ui, n);
    if (!s) return;
    enum gui_style st = input_metric_style(n->style);
    const struct gui_theme_entry *th = gui_theme(st);
    int32_t px = gui_ui_text_px(ui, st);
    int32_t rel = coord((int64_t)x - n->frame.x - gui_px(ui, 10) + s->scroll_x);
    size_t at = n->ikind == GUI_IN_SECRET
        ? (size_t)0 : gui_text_index_at_x(th->font, px, s->buf, s->len, rel);
    if (n->ikind == GUI_IN_SECRET) {
        int32_t step = px / 2 + 2;
        size_t chars = 0, i = 0;
        while (i < s->len) { (void)gui_utf8_next(s->buf, s->len, &i); chars++; }
        size_t k = rel <= 0 ? 0 : (size_t)(rel / step);
        if (k > chars) k = chars;
        at = 0;
        for (size_t c = 0; c < k; c++) (void)gui_utf8_next(s->buf, s->len, &at);
    }
    move_caret(s, at, extend);
    field_dirty(ui, n->frame);
    ui->caret_on = true;
}

bool gui_ui_input_text(const struct gui_ui *ui, const char *id, char *buf, size_t cap)
{
    if (!ui || !id || !buf) return false;
    for (size_t i = 0; i < GUI_MAX_INPUTS; i++)
        if (ui->inputs[i].buf && !strcmp(ui->inputs[i].id, id)) {
            if (ui->inputs[i].len > ui->inputs[i].cap || ui->inputs[i].len >= cap) return false;
            memcpy(buf, ui->inputs[i].buf, ui->inputs[i].len + 1);
            return true;
        }
    if (cap) buf[0] = 0;
    return cap != 0;
}

void gui_ui_input_clear(struct gui_ui *ui, const char *id)
{
    struct gui_input_state *s = gui_ui_input_find(ui, id, false, 0);
    if (!s) return;
    memory_cleanse(s->buf, s->cap + 1);
    s->len = s->caret = s->anchor = 0;
    if (!ui->tree) return;
    int at = gui_tree_find(ui->tree, id);
    if (at >= 0) field_dirty(ui, ui->tree->nodes[at].frame);
}

void gui_ui_input_set(struct gui_ui *ui, const char *id, const char *utf8)
{
    if (!ui || !ui->tree || !id || !utf8) return;
    int at = gui_tree_find(ui->tree, id);
    if (at < 0) return;
    struct gui_node *n = &ui->tree->nodes[at];
    struct gui_input_state *s = state_of(ui, n);
    if (!s) return;
    size_t l = strlen(utf8);
    if (l > s->cap) l = s->cap;
    memcpy(s->buf, utf8, l);
    s->buf[l] = 0;
    s->len = s->caret = s->anchor = l;
    changed(ui, n, s);
}

struct ictx {
    const struct gui_theme_entry *th;
    struct gui_input_state *st;
    const char *txt;
    size_t len;
    int32_t px, asc, desc, lh, step;
    int64_t sx, caret_x;
    struct gui_rect inner;
    bool secret;
};

static void ictx_init(struct ictx *c, struct gui_ui *ui, const struct gui_node *n)
{
    /* A validation style only recolours the border; metrics stay GS_INPUT's. */
    c->th = input_theme(n->style);
    c->st = gui_ui_input_find(ui, n->id, false, 0);
    c->txt = c->st ? c->st->buf : "";
    c->len = c->st ? c->st->len : 0;
    c->px = gui_ui_text_px(ui, input_metric_style(n->style));
    gui_font_metrics(c->th->font, c->px, &c->asc, &c->desc, &c->lh);
    int32_t padx = gui_px(ui, 10), pady = gui_px(ui, 8);
    c->inner = (struct gui_rect){ coord((int64_t)n->frame.x + padx), coord((int64_t)n->frame.y + pady),
        coord((int64_t)n->frame.w - 2 * (int64_t)padx), coord((int64_t)n->frame.h - 2 * (int64_t)pady) };
    c->secret = n->ikind == GUI_IN_SECRET;
    c->step = c->px / 2 + 2;
    c->sx = 0;
    c->caret_x = 0;
}

/* x offset of a byte index: bullets are fixed-width, text is measured. */
static int64_t index_x(const struct ictx *c, size_t at)
{
    at = boundary(c->txt, c->len, at);
    if (!c->secret) {
        int64_t width = 0;
        size_t i = 0;
        while (i < at) {
            size_t start = i;
            (void)gui_utf8_next(c->txt, at, &i);
            width += gui_text_width(c->th->font, c->px, c->txt + start, i - start);
        }
        return width;
    }
    size_t chars = 0, i = 0;
    while (i < at) {
        (void)gui_utf8_next(c->txt, c->len, &i);
        chars++;
    }
    return (int64_t)chars * c->step;
}

/* Keep the caret inside the visible window by scrolling. */
static void ictx_scroll(struct ictx *c)
{
    if (!c->st) return;
    c->caret_x = index_x(c, c->st->caret);
    int64_t visible = (int64_t)c->inner.w - 2;
    if (visible < 0) visible = 0;
    c->sx = c->st->scroll_x;
    if (c->caret_x - c->sx > visible) c->sx = c->caret_x - visible;
    if (c->caret_x - c->sx < 0) c->sx = c->caret_x;
    c->st->scroll_x = coord(c->sx);
}

static void paint_selection(struct gui_surface *s, const struct ictx *c)
{
    if (!c->st || !sel_active(c->st) || c->secret) return;
    size_t a, b;
    sel_range(c->st, &a, &b);
    int64_t xa = index_x(c, a), xb = index_x(c, b);
    gui_fill_rect(s, (struct gui_rect){ coord((int64_t)c->inner.x + xa - c->sx), c->inner.y, coord(xb - xa), c->lh }, SEL_COLOR);
}

static void paint_memo_lines(struct gui_surface *s, const struct ictx *c)
{
    size_t at = 0;
    int64_t y = c->inner.y;
    while (at <= c->len) {
        size_t e = at;
        while (e < c->len && c->txt[e] != '\n') e++;
        field_text(s, c->th->font, c->px, (int64_t)c->inner.x - c->sx, y + c->asc, c->txt + at, e - at, c->th->fg);
        y += c->lh;
        if (e == c->len) break;
        at = e + 1;
    }
}

static void paint_body(struct gui_surface *s, const struct ictx *c, const struct gui_node *n)
{
    if (c->secret) {
        size_t i = 0;
        int64_t x = (int64_t)c->inner.x - c->sx;
        while (i < c->len) {
            (void)gui_utf8_next(c->txt, c->len, &i);
            field_circle(s, x + c->step / 2, (int64_t)c->inner.y + c->lh / 2, c->px / 6 + 1, c->th->fg);
            x += c->step;
        }
    } else if (n->ikind == GUI_IN_MEMO) {
        paint_memo_lines(s, c);
    } else {
        field_text(s, c->th->font, c->px, (int64_t)c->inner.x - c->sx, (int64_t)c->inner.y + c->asc, c->txt, c->len,
                      c->th->fg);
    }
}

static void paint_counter(struct gui_ui *ui, struct gui_surface *s, const struct gui_node *n,
                          const struct ictx *c)
{
    if (n->ikind != GUI_IN_MEMO || !c->st) return;
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%zu/%u", c->st->len, n->max_bytes);
    int32_t cw = gui_text_width(GUI_FONT_TEXT, c->px, cnt, strlen(cnt));
    field_text(s, GUI_FONT_TEXT, c->px, (int64_t)n->frame.x + n->frame.w - cw - gui_px(ui, 10),
                  (int64_t)n->frame.y + n->frame.h - gui_px(ui, 6) - c->desc, cnt, strlen(cnt),
                  c->st->len > n->max_bytes ? gui_rgb(0xff, 0x6b, 0x5e) : gui_rgb(0x9a, 0xa3, 0xb2));
}

static void paint_placeholder(struct gui_ui *ui, struct gui_surface *s,
                              const struct gui_node *n, const struct ictx *c)
{
    if (c->len || !ui->tree) return;
    field_text(s, c->th->font, c->px, c->inner.x, (int64_t)c->inner.y + c->asc,
               gui_tree_text(ui->tree, n), n->text_len,
               n->style == GS_BACKUP_INPUT ? gui_rgb(0x9a, 0xa5, 0x9d) : gui_rgb(0x8a, 0x92, 0xa0));
}

void gui_ui_input_paint(struct gui_ui *ui, struct gui_surface *s, struct gui_node *n)
{
    if (!ui || !s || !n) return;
    struct ictx c;
    struct gui_theme_entry th;
    ictx_init(&c, ui, n);
    th = *c.th;
    bool focused = ui->focus[0] && !strcmp(ui->focus, n->id);
    if (n->style == GS_BACKUP_INPUT) backup_field_state(ui, n, &th, focused);
    else if (focused) th.border = ACCENT;
    c.th = &th;
    int32_t rad = gui_px(ui, c.th->radius);
    field_round(s, n->frame, rad, c.th->border);
    field_round(s, (struct gui_rect){ coord((int64_t)n->frame.x + 1), coord((int64_t)n->frame.y + 1), coord((int64_t)n->frame.w - 2), coord((int64_t)n->frame.h - 2) }, rad > 0 ? rad - 1 : 0, c.th->bg);
    if (!gui_clip_push(s, c.inner)) return;
    paint_placeholder(ui, s, n, &c);
    ictx_scroll(&c);
    paint_selection(s, &c);
    paint_body(s, &c, n);
    if (focused && ui->caret_on && ui->win_focused)
        gui_fill_rect(s, (struct gui_rect){ coord((int64_t)c.inner.x + c.caret_x - c.sx), c.inner.y, coord((int64_t)gui_px(ui, 1) + 1), c.lh },
                      c.th->fg);
    gui_clip_pop(s);
    paint_counter(ui, s, n, &c);
}
