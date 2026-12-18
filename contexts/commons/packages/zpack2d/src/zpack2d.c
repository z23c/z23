/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack2d/zpack2d.h"

#include <stddef.h>
#include <string.h>

enum { capacity = 512 };

static uint32_t area(struct zp2_rect_in r)
{
    return (uint32_t)r.w * r.h;
}

static bool prepare(const struct zp2_rect_in *in, uint32_t n, uint16_t *order)
{
    if (!in || !n || n > capacity)
        return false;
    for (uint32_t i = 0; i < n; ++i) {
        if (!in[i].w || !in[i].h)
            return false;
        uint32_t j = i;
        while (j) {
            struct zp2_rect_in prev = in[order[j - 1]];
            if (area(prev) > area(in[i]) ||
                (area(prev) == area(in[i]) && prev.h >= in[i].h))
                break;
            order[j] = order[j - 1];
            --j;
        }
        order[j] = (uint16_t)i;
    }
    return true;
}

/* Each step extends to the next x. Right and bottom gaps can cross atlas edges. */
struct step {
    uint32_t x, top;
};

struct placement {
    uint32_t index, x, y, w, h;
    bool rotated;
};

static void consider(const struct zp2_cfg *cfg, const struct step *steps, uint32_t len,
                     struct placement p, struct placement *best)
{
    p.x = steps[p.index].x;
    if (p.x + p.w > cfg->atlas_w)
        return;
    uint32_t end = p.x + p.w + cfg->padding;
    for (uint32_t i = p.index; i < len && steps[i].x < end; ++i) {
        if (steps[i].top > p.y)
            p.y = steps[i].top;
    }
    uint32_t top = p.y + p.h;
    if (top > cfg->atlas_h)
        return;
    if (!best->h || top < best->y + best->h ||
        (top == best->y + best->h && p.x < best->x))
        *best = p;
}

static struct placement choose(const struct zp2_cfg *cfg, const struct step *steps,
                               uint32_t len, struct zp2_rect_in r)
{
    struct placement best = {0};
    for (uint32_t i = 0; i < len; ++i) {
        consider(cfg, steps, len, (struct placement){.index=i, .w=r.w, .h=r.h}, &best);
        if (cfg->allow_rotate && r.w != r.h)
            consider(cfg, steps, len, (struct placement){.index=i, .w=r.h, .h=r.w,
                                                        .rotated=true}, &best);
    }
    return best;
}

/* Replace covered steps, restoring the old height at the right edge.
   Starting at an existing step adds at most one step per sprite. */
static uint32_t raise_span(struct step *steps, uint32_t len, struct placement p,
                           const struct zp2_cfg *cfg)
{
    uint32_t end = p.x + p.w + cfg->padding;
    uint32_t last = p.index;
    while (last + 1 < len && steps[last + 1].x <= end)
        ++last;
    uint32_t old = steps[last].top;
    steps[p.index].top = p.y + p.h + cfg->padding;
    if (end >= cfg->atlas_w)
        return p.index + 1;
    memmove(steps + p.index + 2, steps + last + 1,
            (len - last - 1) * sizeof *steps);
    steps[p.index + 1] = (struct step){end, old};
    return len + 1 - (last - p.index);
}

static struct zp2_rect_out sprite(const struct zp2_cfg *cfg, uint32_t id, struct placement p)
{
    return (struct zp2_rect_out){
        .id = id, .x = p.x, .y = p.y, .w = p.w, .h = p.h,
        .packed = true, .rotated = p.rotated,
        .u0 = (float)p.x / cfg->atlas_w, .v0 = (float)p.y / cfg->atlas_h,
        .u1 = (float)(p.x + p.w) / cfg->atlas_w, .v1 = (float)(p.y + p.h) / cfg->atlas_h
    };
}

static bool layout(const struct zp2_cfg *cfg, const struct zp2_rect_in *in, uint32_t n,
                   const uint16_t *order, struct zp2_rect_out *out, struct zp2_stats *stats)
{
    struct step steps[capacity + 1] = {{0, 0}};
    uint32_t len = 1;
    for (uint32_t k = 0; k < n; ++k) {
        uint32_t i = order[k];
        struct placement p = choose(cfg, steps, len, in[i]);
        if (!p.h) {
            if (!out)
                return false;
            out[i].id = in[i].id;
            ++stats->failed_count;
            continue;
        }
        len = raise_span(steps, len, p, cfg);
        if (out) {
            out[i] = sprite(cfg, in[i].id, p);
            ++stats->packed_count;
            stats->used_area += area(in[i]);
        }
    }
    return true;
}

bool zp2_pack(const struct zp2_cfg *cfg, const struct zp2_rect_in *inputs, uint32_t count,
              struct zp2_rect_out *outputs, struct zp2_stats *out_stats)
{
    uint16_t order[capacity];
    if (out_stats)
        *out_stats = (struct zp2_stats){0};
    if (outputs && count <= capacity)
        for (uint32_t i = 0; i < count; ++i)
            outputs[i] = (struct zp2_rect_out){0};
    if (!cfg || !cfg->atlas_w || !cfg->atlas_h || !outputs || !out_stats ||
        !prepare(inputs, count, order))
        return false;
    layout(cfg, inputs, count, order, outputs, out_stats);
    out_stats->atlas_area = (uint64_t)cfg->atlas_w * cfg->atlas_h;
    out_stats->occupancy = (float)((double)out_stats->used_area / out_stats->atlas_area);
    return true;
}

static bool separated(const struct zp2_rect_out *a, const struct zp2_rect_out *b, uint32_t pad)
{
    return (uint32_t)a->x + a->w + pad <= b->x || (uint32_t)b->x + b->w + pad <= a->x ||
           (uint32_t)a->y + a->h + pad <= b->y || (uint32_t)b->y + b->h + pad <= a->y;
}

static bool inside(const struct zp2_rect_out *r, uint16_t w, uint16_t h)
{
    return r->w && r->h && (uint32_t)r->x + r->w <= w && (uint32_t)r->y + r->h <= h;
}

bool zp2_verify_disjoint(uint16_t atlas_w, uint16_t atlas_h, uint16_t padding,
                         const struct zp2_rect_out *rects, uint32_t count, bool *out_ok)
{
    if (!out_ok)
        return false;
    *out_ok = false;
    if (!atlas_w || !atlas_h || !rects || !count || count > capacity)
        return false;
    for (uint32_t i = 0; i < count; ++i) {
        const struct zp2_rect_out *r = &rects[i];
        if (!r->packed)
            continue;
        if (!inside(r, atlas_w, atlas_h))
            return true;
        for (uint32_t j = 0; j < i; ++j)
            if (rects[j].packed && !separated(r, &rects[j], padding))
                return true;
    }
    *out_ok = true;
    return true;
}

static bool smaller(uint32_t w, uint32_t h, uint32_t bw, uint32_t bh)
{
    if (!bw || w * h != bw * bh)
        return !bw || w * h < bw * bh;
    return (w > h ? w : h) < (bw > bh ? bw : bh);
}

bool zp2_min_pow2_atlas(const struct zp2_rect_in *inputs, uint32_t count, uint16_t padding,
                        bool allow_rotate, uint16_t max_dim, uint16_t *out_w, uint16_t *out_h)
{
    uint16_t order[capacity];
    if (out_w)
        *out_w = 0;
    if (out_h)
        *out_h = 0;
    if (!out_w || !out_h || out_w == out_h || !prepare(inputs, count, order))
        return false;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; ++i)
        total += area(inputs[i]);
    for (uint32_t w = 1; w <= max_dim; w *= 2) {
        for (uint32_t h = 1; h <= max_dim; h *= 2) {
            if (w * h < total || !smaller(w, h, *out_w, *out_h))
                continue;
            struct zp2_cfg cfg = {w, h, padding, allow_rotate};
            if (layout(&cfg, inputs, count, order, NULL, NULL)) {
                *out_w = w;
                *out_h = h;
            }
        }
    }
    return *out_w != 0;
}
