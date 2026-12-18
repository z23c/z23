/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: arena tree builder with hard limits, canonical dump, and the
 * bound-data table. Builders never check per call: the first overflow is
 * recorded and every later call becomes a no-op. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "gui/ui.h"

struct gui_tree *gui_tree_new(void)
{
    struct gui_tree *t = zcl_calloc(1, sizeof(*t), "gui_tree");
    if (!t) return NULL;
    t->nodes = zcl_calloc(GUI_MAX_NODES, sizeof(*t->nodes), "gui_nodes");
    t->text = zcl_malloc(GUI_TEXT_ARENA, "gui_text_arena");
    if (!t->nodes || !t->text) {
        gui_tree_free(t);
        return NULL;
    }
    gui_tree_begin(t);
    return t;
}

void gui_tree_free(struct gui_tree *t)
{
    if (!t) return;
    free(t->nodes);
    free(t->text);
    free(t);
}

void gui_tree_begin(struct gui_tree *t)
{
    if (!t || !t->nodes) return;
    memset(t->nodes, 0, sizeof(*t->nodes) * (t->count <= GUI_MAX_NODES ? t->count : GUI_MAX_NODES));
    t->count = 0;
    t->root = GUI_NONE;
    t->cur = GUI_NONE;
    t->depth = 0;
    t->text_used = 0;
    t->error[0] = 0;
}

static void fail(struct gui_tree *t, const char *msg)
{
    if (t && !t->error[0]) snprintf(t->error, sizeof(t->error), "%s", msg);
}

static bool put_str(char *dst, size_t cap, const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n >= cap) return false;
    if (n) memcpy(dst, s, n);
    dst[n] = 0;
    return true;
}

static uint32_t arena_put(struct gui_tree *t, const char *s, uint16_t *len)
{
    size_t n = s ? strlen(s) : 0;
    if (!t->text || t->text_used >= GUI_TEXT_ARENA ||
        n > UINT16_MAX || n >= (size_t)GUI_TEXT_ARENA - t->text_used) {
        fail(t, "text arena overflow (64 KiB)");
        *len = 0;
        return 0;
    }
    uint32_t off = t->text_used;
    if (n) memcpy(t->text + off, s, n);
    t->text[off + n] = 0;
    t->text_used += (uint32_t)n + 1;
    *len = (uint16_t)n;
    return off;
}

static bool can_add(struct gui_tree *t)
{
    if (!t || !t->nodes || t->error[0]) return false;
    if (t->count >= GUI_MAX_NODES) { fail(t, "too many nodes (limit 1024)"); return false; }
    if (t->cur != GUI_NONE && t->cur >= t->count) { fail(t, "invalid parent"); return false; }
    if (t->cur != GUI_NONE && t->nodes[t->cur].last != GUI_NONE &&
        t->nodes[t->cur].last >= t->count) { fail(t, "invalid sibling"); return false; }
    if (t->root != GUI_NONE && t->cur == GUI_NONE) { fail(t, "second root element"); return false; }
    return true;
}

static struct gui_node *add(struct gui_tree *t, enum gui_kind kind,
                            const char *id, enum gui_style style)
{
    if (!can_add(t)) return NULL;
    struct gui_node *n = &t->nodes[t->count];
    memset(n, 0, sizeof(*n));
    n->kind = kind;
    n->style = style;
    n->parent = t->cur;
    n->first = n->next = n->last = GUI_NONE;
    n->depth = t->depth;
    if (!put_str(n->id, sizeof(n->id), id)) { fail(t, "id longer than 31 bytes"); return NULL; }
    uint16_t idx = t->count++;
    if (t->cur == GUI_NONE) {
        t->root = idx;
    } else {
        struct gui_node *p = &t->nodes[t->cur];
        if (p->last == GUI_NONE) p->first = idx; else t->nodes[p->last].next = idx;
        p->last = idx;
    }
    return n;
}

static uint16_t idx_of(const struct gui_tree *t, const struct gui_node *n)
{
    return (uint16_t)(n - t->nodes);
}

static void push(struct gui_tree *t, struct gui_node *n)
{
    if (t->depth + 1u > GUI_MAX_DEPTH) { fail(t, "nesting too deep (limit 16)"); return; }
    t->cur = idx_of(t, n);
    t->depth++;
}

void gui_box(struct gui_tree *t, const char *id, enum gui_dir dir,
             enum gui_style style)
{
    struct gui_node *n = add(t, GUI_BOX, id, style);
    if (!n) return;
    n->dir = dir;
    push(t, n);
}

void gui_split(struct gui_tree *t, const char *id, enum gui_dir dir)
{
    if (!t) return;
    if (!id || !*id) { fail(t, "split needs an id"); return; }
    if (dir != GUI_ROW && dir != GUI_COL) { fail(t, "Cannot arrange the window panes. Choose a row or column layout."); return; }
    struct gui_node *n = add(t, GUI_SPLIT, id, GS_BODY);
    if (!n) return;
    n->dir = dir;
    push(t, n);
}

void gui_tabs(struct gui_tree *t, const char *id)
{
    if (!t || !t->nodes) return;
    gui_box(t, id, GUI_ROW, GS_NAV);
    if (!t->error[0]) t->nodes[t->cur].kind = GUI_TABS;
}

void gui_tab(struct gui_tree *t, const char *id, const char *label,
             const char *action, bool selected)
{
    if (!t) return;
    if (!t->nodes || t->cur >= GUI_MAX_NODES || t->cur >= t->count || t->nodes[t->cur].kind != GUI_TABS) {
        fail(t, "tab needs an open strip");
        return;
    }
    if (!id || !*id) { fail(t, "tab needs an id"); return; }
    gui_button(t, id, selected ? GS_NAV_ACTIVE : GS_NAV, label, action);
}

static void guisp_validate_split(struct gui_tree *t, const struct gui_node *n)
{
    if (n->first >= t->count || n->last >= t->count || n->first == n->last ||
        t->nodes[n->first].next != n->last) {
        fail(t, "split needs exactly two panes");
        return;
    }
    if (t->nodes[n->first].kind == GUI_DIALOG || t->nodes[n->last].kind == GUI_DIALOG)
        fail(t, "Cannot place a dialog inside a split pane. Open the dialog separately.");
}

static void guisp_validate_tabs(struct gui_tree *t, const struct gui_node *n)
{
    if (n->first == GUI_NONE) return;
    unsigned selected = 0;
    size_t visited = 0;
    for (uint16_t c = n->first; c != GUI_NONE; c = t->nodes[c].next) {
        if (c >= t->count || visited++ >= t->count) { fail(t, "invalid tab links"); return; }
        const struct gui_node *tab = &t->nodes[c];
        if (tab->kind != GUI_BUTTON || !tab->id[0] ||
            (tab->style != GS_NAV && tab->style != GS_NAV_ACTIVE)) {
            fail(t, "invalid tab header");
            return;
        }
        selected += tab->style == GS_NAV_ACTIVE;
    }
    if (selected != 1) fail(t, "tab strip needs one selected header");
}

static void guisp_validate_tree(struct gui_tree *t)
{
    unsigned splits = 0;
    for (uint16_t i = 0; i < t->count && !t->error[0]; ++i) {
        const struct gui_node *n = &t->nodes[i];
        if (n->kind == GUI_SPLIT) {
            if (++splits > GUI_MAX_SPLITS) fail(t, "too many splits");
            else guisp_validate_split(t, n);
        } else if (n->kind == GUI_TABS) {
            guisp_validate_tabs(t, n);
        }
    }
}

void gui_end(struct gui_tree *t)
{
    if (!t || !t->nodes || t->error[0]) return;
    if (t->cur >= GUI_MAX_NODES || t->cur >= t->count || !t->depth) { fail(t, "gui_end without an open box"); return; }
    t->cur = t->nodes[t->cur].parent;
    t->depth--;
}

void gui_text(struct gui_tree *t, const char *id, enum gui_style style,
              const char *utf8)
{
    struct gui_node *n = add(t, GUI_TEXT, id, style);
    if (n) n->text_off = arena_put(t, utf8, &n->text_len);
}

static void add_bound(struct gui_tree *t, enum gui_kind kind, const char *id,
                      enum gui_style style, const char *bind)
{
    struct gui_node *n = add(t, kind, id, style);
    if (n && !put_str(n->bind, sizeof(n->bind), bind)) fail(t, "bind key too long");
}

void gui_text_bind(struct gui_tree *t, const char *id, enum gui_style style,
                   const char *bind)
{
    add_bound(t, GUI_TEXT, id, style, bind);
}

void gui_button(struct gui_tree *t, const char *id, enum gui_style style,
                const char *label, const char *action)
{
    struct gui_node *n = add(t, GUI_BUTTON, id, style);
    if (!n) return;
    n->flags |= GUI_F_FOCUSABLE;
    n->text_off = arena_put(t, label, &n->text_len);
    if (!put_str(n->action, sizeof(n->action), action)) fail(t, "action name too long");
}

void gui_input(struct gui_tree *t, const char *id, enum gui_input_kind kind,
               const char *bind, const char *placeholder, uint16_t max_bytes)
{
    struct gui_node *n = add(t, GUI_INPUT, id, GS_INPUT);
    if (!n) return;
    n->flags |= GUI_F_FOCUSABLE;
    n->ikind = kind;
    n->max_bytes = max_bytes ? max_bytes : 256;
    if (n->max_bytes > 512) n->max_bytes = 512;
    if (kind == GUI_IN_MEMO) n->flags |= GUI_F_MULTILINE;
    if (kind == GUI_IN_SECRET) n->flags |= GUI_F_SECRET;
    n->text_off = arena_put(t, placeholder, &n->text_len);
    if (!put_str(n->bind, sizeof(n->bind), bind)) fail(t, "bind key too long");
}

void gui_table(struct gui_tree *t, const char *id, const char *bind,
               const struct gui_column *cols, size_t ncols)
{
    struct gui_node *n = add(t, GUI_TABLE, id, GS_TABLE);
    if (!n) return;
    if (!cols || ncols == 0 || ncols > GUI_MAX_COLS) { fail(t, "table needs 1..8 columns"); return; }
    n->flags |= GUI_F_FOCUSABLE;
    n->ncols = (uint8_t)ncols;
    for (size_t i = 0; i < ncols; i++) {
        n->cols[i] = cols[i];
        if (!put_str(n->col_labels[i], sizeof(n->col_labels[i]), cols[i].label)) {
            fail(t, "column label too long");
            return;
        }
        n->cols[i].label = n->col_labels[i];
    }
    if (!put_str(n->bind, sizeof(n->bind), bind)) fail(t, "bind key too long");
}

void gui_canvas(struct gui_tree *t, const char *id, gui_canvas_paint_fn paint, const void *ctx)
{
    struct gui_node *n = add(t, GUI_CANVAS, id, GS_BODY);
    if (!n) return;
    if (!paint) { fail(t, "missing canvas painter"); return; }
    n->canvas_paint = paint;
    n->canvas_ctx = ctx;
}

void gui_progress(struct gui_tree *t, const char *id, const char *bind)
{
    add_bound(t, GUI_PROGRESS, id, GS_BODY, bind);
}

void gui_qr(struct gui_tree *t, const char *id, const char *bind, int16_t side,
            void (*paint)(struct gui_surface *, struct gui_rect, const char *))
{
    struct gui_node *n = add(t, GUI_QR, id, GS_BODY);
    if (!n) return;
    if (!put_str(n->bind, sizeof(n->bind), bind)) fail(t, "bind key too long");
    n->w = n->h = side;
    n->paint_qr = paint;
}

void gui_spacer(struct gui_tree *t, int16_t grow)
{
    struct gui_node *n = add(t, GUI_SPACER, "", GS_BODY);
    if (n) n->grow = grow;
}

void gui_dialog(struct gui_tree *t, const char *id, const char *title,
                const char *cancel_action)
{
    struct gui_node *n = add(t, GUI_DIALOG, id, GS_DIALOG);
    if (!n) return;
    n->dir = GUI_COL;
    n->text_off = arena_put(t, title, &n->text_len);
    if (!put_str(n->action, sizeof(n->action), cancel_action)) fail(t, "action name too long");
    push(t, n);
}

static void set_attr(struct gui_node *n, enum gui_attr a, int32_t v)
{
    switch (a) {
    case GUI_A_GAP: n->gap = (int16_t)v; break;
    case GUI_A_PAD: n->pad = (int16_t)v; break;
    case GUI_A_W: n->w = (int16_t)v; break;
    case GUI_A_H: n->h = (int16_t)v; break;
    case GUI_A_GROW: n->grow = (int16_t)v; break;
    case GUI_A_ALIGN: n->align = (enum gui_align)v; break;
    }
}

void gui_attr(struct gui_tree *t, enum gui_attr a, int32_t v)
{
    if (!t || !t->nodes || t->error[0] || t->count == 0 || t->count > GUI_MAX_NODES) return;
    if (v < -32768 || v > 32767) { fail(t, "attribute out of range"); return; }
    set_attr(&t->nodes[t->count - 1], a, v);
}

void gui_flag(struct gui_tree *t, uint16_t f)
{
    if (!t || !t->nodes || t->error[0] || t->count == 0 || t->count > GUI_MAX_NODES) return;
    t->nodes[t->count - 1].flags |= f;
}

static uint32_t id_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        h = (h ^ *p) * 16777619u;
    return h;
}

static void validate_duplicate_ids(struct gui_tree *t)
{
    if (t->error[0]) return;
    /* 2048 slots >= 2 * GUI_MAX_NODES keeps probe load <= 0.5 with zero heap
     * allocation. Tracking best_first preserves exact lowest-index reporting
     * order when multiple distinct duplicate ids exist in one tree. */
    enum { ID_SLOTS = 2048u, ID_MASK = ID_SLOTS - 1u };
    uint16_t slots[ID_SLOTS];
    memset(slots, 0xFF, sizeof(slots));
    uint16_t best_first = GUI_NONE;
    for (uint16_t i = 0; i < t->count; i++) {
        const char *id = t->nodes[i].id;
        if (!id[0]) continue;
        uint32_t h = id_hash(id) & ID_MASK;
        for (;;) {
            uint16_t cur = slots[h];
            if (cur == GUI_NONE) { slots[h] = i; break; }
            if (!strcmp(t->nodes[cur].id, id)) {
                if (cur < best_first) best_first = cur;
                break;
            }
            h = (h + 1u) & ID_MASK;
        }
    }
    if (best_first != GUI_NONE)
        snprintf(t->error, sizeof(t->error), "duplicate id %s", t->nodes[best_first].id);
}

static bool validate_children(const struct gui_tree *t, uint16_t parent,
                              bool seen[GUI_MAX_NODES])
{
    const struct gui_node *n = &t->nodes[parent];
    uint16_t last = GUI_NONE;
    for (uint16_t c = n->first; c != GUI_NONE; c = t->nodes[c].next) {
        if (c >= t->count || c <= parent || seen[c] || t->nodes[c].parent != parent) return false;
        seen[c] = true;
        last = c;
    }
    return last == n->last;
}

static void validate_topology(struct gui_tree *t)
{
    if (t->root >= t->count || t->nodes[t->root].parent != GUI_NONE ||
        t->nodes[t->root].next != GUI_NONE) { fail(t, "invalid root"); return; }
    bool seen[GUI_MAX_NODES] = { false };
    seen[t->root] = true;
    for (uint16_t i = 0; i < t->count; ++i) {
        if (!validate_children(t, i, seen)) { fail(t, "invalid tree links"); return; }
    }
    for (uint16_t i = 0; i < t->count; ++i) {
        if (!seen[i]) { fail(t, "unreachable node"); return; }
    }
}

static void validate_complete_tree(struct gui_tree *t)
{
    if (!t->nodes || t->count > GUI_MAX_NODES) { fail(t, "invalid nodes"); return; }
    if (t->cur != GUI_NONE) fail(t, "unclosed box");
    if (t->root == GUI_NONE) fail(t, "empty tree");
    if (t->error[0]) return;
    validate_topology(t);
    guisp_validate_tree(t);
    validate_duplicate_ids(t);
}

bool gui_tree_end(struct gui_tree *t, char *err, size_t cap)
{
    if (!t) { if (err && cap) snprintf(err, cap, "null tree"); return false; }
    if (!t->error[0]) validate_complete_tree(t);
    if (!t->error[0]) return true;
    if (err && cap) snprintf(err, cap, "%s", t->error);
    return false;
}

const char *gui_tree_text(const struct gui_tree *t, const struct gui_node *n)
{
    if (!t || !n || !t->text || n->text_off >= t->text_used ||
        n->text_off >= GUI_TEXT_ARENA || n->text_len >= GUI_TEXT_ARENA - n->text_off ||
        n->text_len >= t->text_used - n->text_off) return "";
    return t->text + n->text_off;
}

int gui_tree_find(const struct gui_tree *t, const char *id)
{
    if (!t || !t->nodes || t->count > GUI_MAX_NODES || !id || !id[0]) return -1;
    for (uint16_t i = 0; i < t->count; i++)
        if (!strcmp(t->nodes[i].id, id)) return i;
    return -1;
}

/* ---- dump ------------------------------------------------------------ */

static const char *const k_kind[] = { "box", "text", "button", "input", "table",
    "progress", "qr", "tabs", "spacer", "dialog", "menu", "split", "canvas" };
static const char *const k_style[GS_COUNT] = { "screen", "card", "card_warn",
    "title", "body", "muted", "hero", "amount", "badge_private", "badge_public",
    "badge_danger", "button", "button_primary", "button_danger", "input",
    "table", "nav", "nav_active", "status", "toast", "dialog",
    "rail", "nav_item", "nav_item_active", "nav_adv", "nav_adv_active", "page",
    "group", "group_title", "hero_card", "hero_caption", "hero_amount_ok",
    "hero_amount_warm", "hero_total", "hero_note", "button_secondary",
    "button_amber", "card_amber", "amber_text", "pill_private", "pill_public",
    "pill_deshield", "amount_mono", "sync_pill", "banner_connecting",
    "banner_syncing", "banner_info", "banner_text", "menubar", "menubar_item",
    "menu_popup", "menu_item", "statusbar", "status_label", "status_msg",
    "icon_ok", "icon_warn", "icon_crit", "warn_text",
    "input_valid", "input_invalid", "tx_pending", "status_ok", "status_warn",
    "backup_page", "backup_card", "backup_caption", "backup_body",
    "backup_muted", "backup_ok", "backup_warn", "backup_word",
    "backup_word_num", "backup_row", "backup_btn", "backup_input",
    "brand_name", "brand_sub", "kpi", "kpi_ok" };
static const char *const k_align[] = { "stretch", "start", "center", "end" };
static const char *const k_ikind[] = { "text", "amount", "address", "memo", "secret" };
static const struct { uint16_t f; const char *n; } k_flags[] = {
    { GUI_F_SCROLL_Y, "scroll" }, { GUI_F_DISABLED, "disabled" },
    { GUI_F_HIDDEN, "hidden" }, { GUI_F_DEFAULT, "default" },
    { GUI_F_WRAP, "wrap" }, { GUI_F_ELLIPSIS, "ellipsis" },
    { GUI_F_SELECTABLE, "selectable" }, { GUI_F_RIGHT, "right" },
};

const char *gui_style_name(enum gui_style s)
{
    return (unsigned)s < GS_COUNT ? k_style[s] : "?";
}

struct dump { char *buf; size_t cap, len; };

static void emit(struct dump *d, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void emit(struct dump *d, const char *fmt, ...)
{
    size_t left = d->len < d->cap ? d->cap - d->len : 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(left ? d->buf + d->len : NULL, left, fmt, ap);
    va_end(ap);
    if (n > 0) d->len += (size_t)n;
}

static const char *enum_name(const char *const *names, size_t count, unsigned index)
{
    return index < count ? names[index] : "?";
}

/* Kind, id, direction, input kind, style and the numeric attributes. */
static void dump_layout_attrs(struct dump *d, const struct gui_node *n)
{
    if (n->kind == GUI_BOX || n->kind == GUI_DIALOG || n->kind == GUI_SPLIT) emit(d, " dir=%s", n->dir == GUI_ROW ? "row" : "col");
    if (n->kind == GUI_INPUT) emit(d, " input=%s max=%u", enum_name(k_ikind, sizeof(k_ikind) / sizeof(k_ikind[0]), (unsigned)n->ikind), n->max_bytes);
    emit(d, " style=%s", gui_style_name(n->style));
    if (n->gap) emit(d, " gap=%d", n->gap);
    if (n->pad) emit(d, " pad=%d", n->pad);
    if (n->w) emit(d, " w=%d", n->w);
    if (n->h) emit(d, " h=%d", n->h);
    if (n->grow) emit(d, " grow=%d", n->grow);
    if (n->align) emit(d, " align=%s", enum_name(k_align, sizeof(k_align) / sizeof(k_align[0]), (unsigned)n->align));
}

static void guisp_dump_string(struct dump *d, const char *s, bool token)
{
    if (!s) return;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        unsigned c = *p;
        if (c == '\\' || c == '"') emit(d, "\\%c", (int)c);
        else if (c < 32 || c == 127 || (token && strchr(" #=/", (int)c)))
            emit(d, "\\x%02x", c);
        else emit(d, "%c", (int)c);
    }
}

static void guisp_dump_attr(struct dump *d, const char *prefix, const char *s)
{
    if (!*s) return;
    emit(d, "%s", prefix);
    guisp_dump_string(d, s, true);
}

/* Flags, bindings, columns and text. */
static void dump_content_attrs(struct dump *d, const struct gui_tree *t, const struct gui_node *n)
{
    for (size_t k = 0; k < sizeof(k_flags) / sizeof(k_flags[0]); k++)
        if (n->flags & k_flags[k].f) emit(d, " %s", k_flags[k].n);
    guisp_dump_attr(d, " bind=", n->bind);
    guisp_dump_attr(d, " action=", n->action);
    for (uint8_t c = 0; c < n->ncols && c < GUI_MAX_COLS; ++c) {
        emit(d, " col=");
        guisp_dump_string(d, n->cols[c].label, true);
        emit(d, "/%d%s%s", n->cols[c].width, n->cols[c].right ? "r" : "",
             n->cols[c].sortable ? "s" : "");
    }
    if (n->text_len) {
        emit(d, " \"");
        guisp_dump_string(d, gui_tree_text(t, n), false);
        emit(d, "\"");
    }
}

static void dump_node(const struct gui_tree *t, uint16_t i, struct dump *d, size_t *remaining)
{
    if (i >= t->count || !*remaining) return;
    --*remaining;
    const struct gui_node *n = &t->nodes[i];
    if ((unsigned)n->kind >= sizeof(k_kind) / sizeof(k_kind[0])) return;
    emit(d, "%*s%s", n->depth * 2, "", k_kind[n->kind]);
    guisp_dump_attr(d, "#", n->id);
    dump_layout_attrs(d, n);
    dump_content_attrs(d, t, n);
    emit(d, "\n");
    for (uint16_t c = n->first; c != GUI_NONE && c < t->count && *remaining; c = t->nodes[c].next)
        dump_node(t, c, d, remaining);
}

size_t gui_tree_dump(const struct gui_tree *t, char *buf, size_t cap)
{
    if (!buf) cap = 0;
    struct dump d = { buf, cap, 0 };
    if (cap) buf[0] = 0;
    size_t remaining = t && t->count <= GUI_MAX_NODES ? t->count : 0;
    if (t && t->nodes && t->root != GUI_NONE) dump_node(t, t->root, &d, &remaining);
    if (cap) buf[d.len < cap ? d.len : cap - 1] = 0;
    return d.len;
}

/* ---- bound data ------------------------------------------------------ */

static int data_find(const struct gui_data *d, const char *key)
{
    for (size_t i = 0; i < d->n; i++)
        if (!strcmp(d->e[i].key, key)) return (int)i;
    return -1;
}

static bool data_compact(struct gui_data *d)
{
    char *np = zcl_malloc(GUI_DATA_BYTES, "gui_data_compact");
    if (!np) return false;
    uint32_t used = 0;
    for (size_t i = 0; i < d->n; i++) {
        memcpy(np + used, d->pool + d->e[i].off, (size_t)d->e[i].len + 1u);
        d->e[i].off = used;
        d->e[i].cap = d->e[i].len;
        used += d->e[i].len + 1u;
    }
    free(d->pool);
    d->pool = np;
    d->used = used;
    return true;
}

/* Append an empty entry for key; -1 (and no change) when the table or the pool is
 * full. The pool is checked before the terminator byte is written, so used can
 * never pass GUI_DATA_BYTES; compaction first reclaims dead slack. */
static int data_add_key(struct gui_data *d, const char *key)
{
    if (d->n >= GUI_DATA_KEYS) {
        fprintf(stderr, "gui: data table full, dropping key %s\n", key);
        return -1;
    }
    if (d->used >= GUI_DATA_BYTES && !data_compact(d)) return -1;
    if (d->used >= GUI_DATA_BYTES) {
        fprintf(stderr, "gui: data pool full, dropping key %s\n", key);
        return -1;
    }
    int at = (int)d->n++;
    snprintf(d->e[at].key, sizeof(d->e[at].key), "%s", key);
    d->e[at].len = 0;
    d->e[at].cap = 0;
    d->pool[d->used] = 0;
    d->e[at].off = d->used;
    d->used += 1;
    return at;
}

static bool data_update(struct gui_data *d, int at, const char *key,
                        const char *value, size_t len)
{
    if (d->used > GUI_DATA_BYTES) {
        fprintf(stderr, "gui: invalid data pool usage\n");
        return false;
    }
    if (len > d->e[at].cap) {
        if (len >= (size_t)GUI_DATA_BYTES - d->used) {
            d->e[at].len = 0;
            if (!data_compact(d) || len >= (size_t)GUI_DATA_BYTES - d->used) {
                fprintf(stderr, "gui: data pool full, dropping key %s\n", key);
                return false;
            }
        }
        d->e[at].off = d->used;
        d->e[at].cap = (uint16_t)len;
        d->used += (uint32_t)len + 1u;
    }
    if (len) memcpy(d->pool + d->e[at].off, value, len);
    d->pool[d->e[at].off + len] = 0;
    d->e[at].len = (uint16_t)len;
    return true;
}

bool gui_ui_set(struct gui_ui *ui, const char *key, const char *value)
{
    if (!ui) return false;
    struct gui_data *d = &ui->data;
    if (!value) value = "";
    size_t len = strlen(value);
    if (!key || strlen(key) >= GUI_ID_MAX || len > 4096) return false;
    int at = data_find(d, key);
    if (at >= 0 && d->e[at].len == len && !memcmp(d->pool + d->e[at].off, value, len))
        return false;
    if (at < 0 && (at = data_add_key(d, key)) < 0) return false;
    if (!data_update(d, at, key, value, len)) return false;
    ui->layout_dirty = true;
    return true;
}

const char *gui_ui_get(const struct gui_ui *ui, const char *key)
{
    if (!ui) return "";
    int at = key ? data_find(&ui->data, key) : -1;
    return at < 0 ? "" : ui->data.pool + ui->data.e[at].off;
}
