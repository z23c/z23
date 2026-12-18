/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

#include <float.h>
#include <math.h>

enum { BOTH_LAYERS = ZSC_DIRTY_STATIC | ZSC_DIRTY_DYNAMIC };

static bool layout_valid(const zsc_config *cfg)
{
    return cfg && cfg->levels && cfg->levels <= ZSC_MAX_LEVELS &&
           cfg->side >= 2 && cfg->side <= ZSC_MAX_SIDE &&
           !(cfg->side & (cfg->side - 1));
}

bool zsc_init(zsc_cache *c, const zsc_config *cfg)
{
    if (!c || !layout_valid(cfg))
        return false;
    zsc_config settings = *cfg;
    zvsm_cascade proof[ZSC_MAX_LEVELS];
    if (!zvsm_clipmap((zvsm_vec){0}, settings.light, settings.base_texel, settings.page_texels,
                      settings.side, settings.half_depth, proof, settings.levels))
        return false;
    *c = (zsc_cache){.config = settings};
    uint32_t count = settings.levels * settings.side * settings.side;
    return zvsm_init(&c->table, c->pages, count, c->origins, settings.levels,
                     settings.side, count, settings.light);
}

uint32_t zsc_mark(zsc_cache *c, uint32_t level, zsc_rect r, uint32_t layers)
{
    uint32_t side = c->config.side, mask = 0, changed = 0;
    for (int64_t x = r.x0; x < r.x1; ++x)
        mask |= zsc_bit(x, side);
    if (!mask)
        return 0;
    for (int64_t y = r.y0; y < r.y1; ++y) {
        uint32_t row = zsc_wrap(y, side);
        uint32_t fresh = mask & ~(c->dirty_static[level][row] | c->dirty_dynamic[level][row]);
        for (; fresh; fresh &= fresh - 1)
            ++changed;
        if (layers & ZSC_DIRTY_STATIC)
            c->dirty_static[level][row] |= mask;
        if (layers & ZSC_DIRTY_DYNAMIC)
            c->dirty_dynamic[level][row] |= mask;
    }
    return changed;
}

static void mark_entering(zsc_cache *c, uint32_t level, zsc_rect old, zsc_rect next)
{
    int64_t x0 = old.x0 > next.x0 ? old.x0 : next.x0;
    int64_t x1 = old.x1 < next.x1 ? old.x1 : next.x1;
    int64_t y0 = old.y0 > next.y0 ? old.y0 : next.y0;
    int64_t y1 = old.y1 < next.y1 ? old.y1 : next.y1;
    if (!c->ready || x0 >= x1 || y0 >= y1) {
        zsc_mark(c, level, next, BOTH_LAYERS);
        return;
    }
    zsc_mark(c, level, (zsc_rect){next.x0, next.y0, x0, next.y1}, BOTH_LAYERS);
    zsc_mark(c, level, (zsc_rect){x1, next.y0, next.x1, next.y1}, BOTH_LAYERS);
    zsc_mark(c, level, (zsc_rect){x0, next.y0, x1, y0}, BOTH_LAYERS);
    zsc_mark(c, level, (zsc_rect){x0, y1, x1, next.y1}, BOTH_LAYERS);
}

static bool scroll(zsc_cache *c, uint32_t level, zvsm_origin next)
{
    zvsm_origin old = c->origins[level];
    int64_t dx = (int64_t)next.x - old.x, dy = (int64_t)next.y - old.y;
    if (dx >= INT32_MIN && dx <= INT32_MAX && dy >= INT32_MIN && dy <= INT32_MAX)
        return zvsm_scroll(&c->table, level, (int32_t)dx, (int32_t)dy);

    /* The native API limits each delta to int32, so use an intermediate
     * position for a jump across nearly the entire coordinate domain. */
    int32_t hx = (int32_t)(dx / 2), hy = (int32_t)(dy / 2);
    int64_t rx = dx - hx, ry = dy - hy;
    if (rx > INT32_MAX || ry > INT32_MAX)
        return false;
    return zvsm_scroll(&c->table, level, hx, hy) &&
           zvsm_scroll(&c->table, level, (int32_t)rx, (int32_t)ry);
}

bool zsc_update_camera(zsc_cache *c, zvsm_vec camera)
{
    if (!c || !c->table.pages)
        return false;
    const zsc_config *cfg = &c->config;
    zvsm_cascade next[ZSC_MAX_LEVELS];
    if (!zvsm_clipmap(camera, c->table.sun, cfg->base_texel, cfg->page_texels,
                      cfg->side, cfg->half_depth, next, cfg->levels))
        return false;
    for (uint32_t i = 0; i < cfg->levels; ++i) {
        zvsm_origin old = c->origins[i], origin = {next[i].x, next[i].y};
        if (!c->ready || old.x != origin.x || old.y != origin.y) {
            if (!scroll(c, i, origin))
                return false;
            mark_entering(c, i, zsc_window(old, cfg->side), zsc_window(origin, cfg->side));
        }
        c->cascades[i] = next[i];
    }
    c->ready = true;
    return true;
}

static uint32_t dirty_at(const zsc_cache *c, uint32_t level, uint32_t row, uint32_t bit)
{
    return ((c->dirty_static[level][row] & bit) ? ZSC_DIRTY_STATIC : 0) |
           ((c->dirty_dynamic[level][row] & bit) ? ZSC_DIRTY_DYNAMIC : 0);
}

bool zsc_lookup(const zsc_cache *c, uint32_t level, int32_t x, int32_t y,
                uint32_t *dirty, const zvsm_page **mapping)
{
    if (!c || !c->ready || level >= c->config.levels || !dirty || !mapping)
        return false;
    uint32_t side = c->config.side;
    zsc_rect w = zsc_window(c->origins[level], side);
    if (x < w.x0 || x >= w.x1 || y < w.y0 || y >= w.y1)
        return false;
    *dirty = dirty_at(c, level, zsc_wrap(y, side), zsc_bit(x, side));
    *mapping = zvsm_lookup(&c->table, level, x, y);
    return true;
}

static bool visible(const zsc_cache *c, const zrender_frustum *view,
                    uint32_t level, int64_t x, int64_t y)
{
    if (!view)
        return true;
    double w = zsc_page_width(c, level), depth = c->config.half_depth;
    double lo[] = {(double)x * w, (double)y * w, -depth};
    double hi[] = {(double)(x + 1) * w, (double)(y + 1) * w, depth};
    float min[3], max[3];
    for (unsigned i = 0; i < 3; ++i) {
        if (lo[i] <= -FLT_MAX || hi[i] >= FLT_MAX)
            return true;
        min[i] = nextafterf((float)lo[i], -INFINITY);
        max[i] = nextafterf((float)hi[i], INFINITY);
    }
    return zrender_frustum_test_aabb(view, min, max) != ZRENDER_CULL_OUT;
}

typedef struct {
    uint16_t items[ZRENDER_VSM_PAGES];
    uint32_t front, back;
} page_queue;

static void queue_level(const zsc_cache *c, uint32_t level, const zrender_frustum *view,
                        page_queue *q)
{
    uint32_t side = c->config.side;
    zvsm_origin o = c->origins[level];
    for (uint32_t y = 0; y < side; ++y) {
        int64_t ay = (int64_t)o.y + y;
        uint32_t row = zsc_wrap(ay, side);
        uint32_t mask = c->dirty_static[level][row] | c->dirty_dynamic[level][row];
        if (!mask)
            continue;
        for (uint32_t x = 0; x < side; ++x) {
            int64_t ax = (int64_t)o.x + x;
            if (!(mask & zsc_bit(ax, side)))
                continue;
            uint16_t id = (uint16_t)((level * side + y) * side + x);
            if (visible(c, view, level, ax, ay))
                q->items[q->front++] = id;
            else
                q->items[--q->back] = id;
        }
    }
}

static bool draw(zsc_cache *c, uint32_t id, zsc_render_page render, void *user)
{
    uint32_t side = c->config.side, level = id / (side * side);
    zvsm_origin o = c->origins[level];
    int32_t x = (int32_t)((int64_t)o.x + id % side);
    int32_t y = (int32_t)((int64_t)o.y + id / side % side);
    uint32_t row = zsc_wrap(y, side), bit = zsc_bit(x, side);
    const zvsm_page *p = zvsm_request(&c->table, level, x, y);
    if (!p)
        return false;
    zsc_job job = {level, x, y, p->physical, dirty_at(c, level, row, bit)};
    if (!render(user, &job) || !zvsm_rendered(&c->table, level, x, y))
        return false;
    c->dirty_static[level][row] &= ~bit;
    c->dirty_dynamic[level][row] &= ~bit;
    return true;
}

bool zsc_schedule_frame(zsc_cache *c, const zrender_frustum *view,
                        zsc_render_page render, void *user)
{
    if (!c || !c->ready || !render)
        return false;
    uint32_t side = c->config.side, total = c->config.levels * side * side;
    uint32_t proxies = zsc_route_proxies(c);
    page_queue q = {.back = total};
    for (uint32_t i = 0; i < c->config.levels; ++i)
        queue_level(c, i, view, &q);

    uint32_t pending = q.front + total - q.back;
    c->stats = (zsc_stats){.pages_reused = total - pending, .pages_deferred = pending,
                           .proxy_count = proxies,
                           .cache_hit_ratio = (double)(total - pending) / total};
    uint32_t limit = c->config.max_pages_per_frame;
    for (uint32_t i = 0; i < pending && i < limit; ++i) {
        uint32_t at = i < q.front ? i : total - 1 - (i - q.front);
        if (!draw(c, q.items[at], render, user))
            return false;
        ++c->stats.pages_rendered;
        --c->stats.pages_deferred;
    }
    return true;
}
