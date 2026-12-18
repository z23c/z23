/* SPDX-License-Identifier: Apache-2.0 */
#include "render_math.h"

static int node_dims(const zui_node *n)
{
    unsigned i;
    if (!nonneg(n->width) || !nonneg(n->height) || !nonneg(n->min_w))
        return 0;
    if (!nonneg(n->max_w) || !nonneg(n->gap) || !nonneg(n->flex_grow))
        return 0;
    for (i = 0; i < 4u; i++) {
        if (!nonneg(n->padding[i]))
            return 0;
    }
    if (n->max_w > 0.f && n->min_w > n->max_w)
        return 0;
    return 1;
}

static int parent_earlier(int32_t parent, uint32_t index)
{
    int64_t p = (int64_t)parent;
    int64_t i = (int64_t)index;
    if (p < (int64_t)-1)
        return 0;
    return p < i;
}

static int node_ok(const zui_node *n, uint32_t index)
{
    if (!parent_earlier(n->parent_idx, index))
        return 0;
    if (n->dir != ZUI_DIR_ROW && n->dir != ZUI_DIR_COLUMN)
        return 0;
    if (n->focusable > 1u || n->visible > 1u)
        return 0;
    return node_dims(n);
}

static float clamp_width(const zui_node *n, float w)
{
    if (w < n->min_w)
        w = n->min_w;
    if (n->max_w > 0.f && w > n->max_w)
        w = n->max_w;
    return w;
}

static float main_base(const zui_node *n, int row)
{
    float s;
    if (!row)
        return n->height;
    s = n->width > 0.f ? n->width : n->min_w;
    return clamp_width(n, s);
}

static float cross_size(const zui_node *n, int row, float inner_cross)
{
    float s;
    if (row)
        return n->height > 0.f ? n->height : inner_cross;
    s = n->width > 0.f ? n->width : inner_cross;
    return clamp_width(n, s);
}

static void measure_children(const zui_node *nodes, uint32_t count, int32_t parent, int row,
                             float *base_sum, float *grow_sum, uint32_t *nchild, uint32_t *ngrow)
{
    uint32_t i;
    *base_sum = 0.f;
    *grow_sum = 0.f;
    *nchild = 0u;
    *ngrow = 0u;
    for (i = 0; i < count; i++) {
        if ((int64_t)nodes[i].parent_idx != (int64_t)parent)
            continue;
        *nchild += 1u;
        *base_sum += main_base(&nodes[i], row);
        *grow_sum += nodes[i].flex_grow;
        if (nodes[i].flex_grow > 0.f)
            *ngrow += 1u;
    }
}

static float grow_share(float extra, float grow, float grow_sum, float consumed, int last)
{
    float share;
    if (!(extra > 0.f) || !(grow > 0.f) || !(grow_sum > 0.f))
        return 0.f;
    if (last)
        share = extra - consumed;
    else
        share = extra * (grow / grow_sum);
    if (share < 0.f)
        share = 0.f;
    return share;
}

static int content_box(const zui_node *n, const zui_rect *r, float *x, float *y, float *w,
                       float *h)
{
    float iw = r->w - n->padding[0] - n->padding[2];
    float ih = r->h - n->padding[1] - n->padding[3];
    *x = r->x + n->padding[0];
    *y = r->y + n->padding[1];
    *w = iw > 0.f ? iw : 0.f;
    *h = ih > 0.f ? ih : 0.f;
    return fin(*x) && fin(*y) && fin(*w) && fin(*h);
}

static void write_child(zui_rect *dst, int row, float cursor, float cross_at, float main,
                        float cross)
{
    if (row) {
        dst->x = cursor;
        dst->y = cross_at;
        dst->w = main;
        dst->h = cross;
    } else {
        dst->x = cross_at;
        dst->y = cursor;
        dst->w = cross;
        dst->h = main;
    }
}

static int rect_fin(const zui_rect *r)
{
    return fin(r->x) && fin(r->y) && fin(r->w) && fin(r->h);
}

static int root_rect(const zui_node *n, float vw, float vh, zui_rect *o)
{
    o->x = 0.f;
    o->y = 0.f;
    o->w = n->width > 0.f ? n->width : vw;
    o->h = n->height > 0.f ? n->height : vh;
    o->w = clamp_width(n, o->w);
    return rect_fin(o);
}

static int child_sized(const zui_node *n, int row, float share, float inner, float *main,
                       float *cross)
{
    *main = main_base(n, row) + share;
    *cross = cross_size(n, row, inner);
    if (row)
        *main = clamp_width(n, *main);
    else
        *cross = clamp_width(n, *cross);
    return fin(share) && fin(*main) && fin(*cross);
}

struct flex_run {
    float extra;
    float grow;
    float cursor;
    float consumed;
    float inner;
    float cross_at;
    float gap;
    uint32_t nc;
    uint32_t ng;
    uint32_t seen;
    uint32_t grown;
    int row;
};

static int flex_prepare(const zui_node *nodes, uint32_t count, uint32_t parent,
                        const zui_rect *prect, struct flex_run *st)
{
    float bx, by, bw, bh, base, grow;
    int row = nodes[parent].dir == ZUI_DIR_ROW;
    if (!content_box(&nodes[parent], prect, &bx, &by, &bw, &bh))
        return 0;
    measure_children(nodes, count, (int32_t)parent, row, &base, &grow, &st->nc, &st->ng);
    if (!fin(base) || !fin(grow))
        return 0;
    st->gap = st->nc > 1u ? (float)(st->nc - 1u) * nodes[parent].gap : 0.f;
    st->extra = (row ? bw : bh) - base - st->gap;
    if (!fin(st->gap) || !fin(st->extra))
        return 0;
    if (st->extra < 0.f)
        st->extra = 0.f;
    st->cursor = row ? bx : by;
    st->inner = row ? bh : bw;
    st->cross_at = row ? by : bx;
    st->grow = grow;
    st->consumed = 0.f;
    st->seen = 0u;
    st->grown = 0u;
    st->row = row;
    return fin(st->cursor) && fin(st->inner) && fin(st->cross_at);
}

static int flex_advance(const zui_node *n, struct flex_run *st, float *main, float *cross)
{
    float share;
    int last;
    st->seen++;
    if (n->flex_grow > 0.f)
        st->grown++;
    last = n->flex_grow > 0.f && st->grown == st->ng;
    share = grow_share(st->extra, n->flex_grow, st->grow, st->consumed, last);
    st->consumed += share;
    if (!child_sized(n, st->row, share, st->inner, main, cross))
        return 0;
    return fin(st->consumed) && fin(st->cursor);
}

static int flex_commit(struct flex_run *st, float main, float cross, int is_target, zui_rect *out)
{
    float next = st->cursor + main;
    if (st->seen < st->nc)
        next += st->gap;
    if (!fin(next))
        return 0;
    if (!is_target) {
        st->cursor = next;
        return 1;
    }
    write_child(out, st->row, st->cursor, st->cross_at, main, cross);
    return rect_fin(out);
}

static int place_one(const zui_node *nodes, uint32_t count, uint32_t parent, uint32_t target,
                     const zui_rect *prect, zui_rect *out)
{
    struct flex_run st;
    uint32_t i;
    if (!flex_prepare(nodes, count, parent, prect, &st))
        return 0;
    for (i = 0; i < count; i++) {
        float main, cross;
        if ((int64_t)nodes[i].parent_idx != (int64_t)parent)
            continue;
        if (!flex_advance(&nodes[i], &st, &main, &cross))
            return 0;
        if (!flex_commit(&st, main, cross, i == target, out))
            return 0;
        if (i == target)
            return 1;
    }
    return 0;
}

static int eval_rect(const zui_node *nodes, uint32_t count, uint32_t index, float vw, float vh,
                     zui_rect *out)
{
    zui_rect cur;
    int32_t cursor = (int32_t)index;
    uint32_t guard = 0u;
    while (nodes[cursor].parent_idx >= 0) {
        cursor = nodes[cursor].parent_idx;
        if (++guard > count)
            return 0;
    }
    if (!root_rect(&nodes[cursor], vw, vh, &cur))
        return 0;
    while ((uint32_t)cursor != index) {
        int32_t child = (int32_t)index;
        zui_rect next;
        while ((int64_t)nodes[child].parent_idx != (int64_t)cursor) {
            child = nodes[child].parent_idx;
            if (child < 0)
                return 0;
        }
        if (!place_one(nodes, count, (uint32_t)cursor, (uint32_t)child, &cur, &next))
            return 0;
        cur = next;
        cursor = child;
    }
    *out = cur;
    return 1;
}

bool zui_layout_compute(const zui_node *nodes, uint32_t count, float viewport_w,
                        float viewport_h, zui_rect *out_rects)
{
    uint32_t i;
    zui_rect got;
    if (!nodes || !out_rects)
        return false;
    if (count == 0u)
        return true;
    if (count > (uint32_t)INT32_MAX)
        return false;
    if (!nonneg(viewport_w) || !nonneg(viewport_h))
        return false;
    for (i = 0; i < count; i++) {
        if (!node_ok(&nodes[i], i))
            return false;
    }
    for (i = 0; i < count; i++) {
        if (!eval_rect(nodes, count, i, viewport_w, viewport_h, &got))
            return false;
    }
    for (i = 0; i < count; i++) {
        if (!eval_rect(nodes, count, i, viewport_w, viewport_h, &out_rects[i]))
            return false;
    }
    return true;
}

static int rect_has(const zui_rect *r, float px, float py)
{
    return px >= r->x && py >= r->y && px < r->x + r->w && py < r->y + r->h;
}

int32_t zui_hit_test(const zui_node *nodes, const zui_rect *rects, uint32_t count,
                     float px, float py)
{
    uint32_t n;
    if (!nodes || !rects || !fin(px) || !fin(py) || count > (uint32_t)INT32_MAX)
        return -1;
    for (n = count; n > 0u; n--) {
        uint32_t i = n - 1u;
        if (!nodes[i].visible)
            continue;
        if (rect_has(&rects[i], px, py))
            return (int32_t)i;
    }
    return -1;
}

int32_t zui_focus_next(const zui_node *nodes, uint32_t count, int32_t cur_focus)
{
    uint32_t start, k;
    if (!nodes || count == 0u || count > (uint32_t)INT32_MAX)
        return -1;
    start = 0u;
    if (cur_focus >= 0 && (uint32_t)cur_focus < count)
        start = (uint32_t)cur_focus + 1u;
    for (k = 0u; k < count; k++) {
        uint32_t i = (uint32_t)(((uint64_t)start + k) % count);
        if (nodes[i].visible && nodes[i].focusable)
            return (int32_t)i;
    }
    return -1;
}
