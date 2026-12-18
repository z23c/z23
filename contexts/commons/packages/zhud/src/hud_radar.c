/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud radar and popups: minimap blip projection with rim clamping, and a
 * FIFO pool of drifting, fading score labels.
 */
#include "zhud_internal.h"

#include <string.h>

#define ZHUD_HALF_PI 1.57079632679489661923
#define ZHUD_HALF_PI_LOW 6.12323399573676603587e-17
#define ZHUD_WORLD_LIMIT 1e9
#define ZHUD_TIME_LIMIT 1e12

/* ---------- radar ---------- */

/* Power series on |r| <= pi/4, so results match across math libraries. */
static void sin_cos(double a, double *s, double *c)
{
    double q = a / ZHUD_HALF_PI;
    int64_t k = (int64_t)(q < 0.0 ? q - 0.5 : q + 0.5);
    double r = (a - (double)k * ZHUD_HALF_PI) - (double)k * ZHUD_HALF_PI_LOW;
    double r2 = r * r;
    double sn = 1.0, cs = 1.0;
    for (int n = 8; n >= 1; --n) {
        sn = 1.0 - r2 / (double)(2 * n * (2 * n + 1)) * sn;
        cs = 1.0 - r2 / (double)((2 * n - 1) * 2 * n) * cs;
    }
    sn *= r;
    switch ((int)((k % 4 + 4) % 4)) {
    case 0: *s = sn; *c = cs; break;
    case 1: *s = cs; *c = -sn; break;
    case 2: *s = -sn; *c = -cs; break;
    default: *s = -cs; *c = sn; break;
    }
}

static bool point_ok(zhud_point p)
{
    return zhud_in_range(p.east, -ZHUD_WORLD_LIMIT, ZHUD_WORLD_LIMIT) &&
           zhud_in_range(p.north, -ZHUD_WORLD_LIMIT, ZHUD_WORLD_LIMIT);
}

static bool radar_ok(const zhud_radar *r, zhud_point player, double heading)
{
    return zhud_in_range(r->center_x, -1e6, 1e6) &&
           zhud_in_range(r->center_y, -1e6, 1e6) &&
           r->radius > 0.0 && r->radius <= 1e6 &&
           r->range >= 1e-6 && r->range <= ZHUD_WORLD_LIMIT &&
           zhud_in_range(heading, -1e6, 1e6) && point_ok(player);
}

static zhud_blip blip_at(const zhud_radar *r, double east, double north,
                         double s, double c)
{
    double right = east * c - north * s;
    double up = east * s + north * c;
    zhud_blip b = { .distance = zhud_sqrt(east * east + north * north) };
    /* Clamp in rim units (rim = 1): squaring pixels underflows to zero for
     * a tiny radius and would skip the clamp. */
    double u = right / r->range;
    double v = up / r->range;
    double reach = zhud_sqrt(u * u + v * v);
    if (r->shape == ZHUD_RADAR_SQUARE) {
        double au = u < 0.0 ? -u : u;
        double av = v < 0.0 ? -v : v;
        reach = au > av ? au : av;
    }
    if (reach > 1.0) {
        u /= reach;
        v /= reach;
        b.clamped = true;
    }
    b.x = r->center_x + u * r->radius;
    b.y = r->center_y - v * r->radius;
    return b;
}

zhud_status zhud_radar_project(const zhud_radar *radar, zhud_point player,
                               double heading, const zhud_point *points,
                               uint32_t count, zhud_blip *out)
{
    if (radar == NULL || points == NULL || out == NULL ||
        count > ZHUD_MAX_BLIPS || radar->shape > ZHUD_RADAR_SQUARE ||
        radar->mode > ZHUD_RADAR_HEADING_UP)
        return ZHUD_ERR_ARG;
    if (!radar_ok(radar, player, heading))
        return ZHUD_ERR_RANGE;
    for (uint32_t i = 0; i < count; ++i)
        if (!point_ok(points[i]))
            return ZHUD_ERR_RANGE;
    double s = 0.0, c = 1.0;
    if (radar->mode == ZHUD_RADAR_HEADING_UP)
        sin_cos(heading, &s, &c);
    for (uint32_t i = 0; i < count; ++i)
        out[i] = blip_at(radar, points[i].east - player.east,
                         points[i].north - player.north, s, c);
    return ZHUD_OK;
}

/* ---------- popups ---------- */

zhud_status zhud_popup_init(zhud_popup_pool *pool, zhud_popup *slots,
                            uint32_t capacity, double lifetime, double rise)
{
    if (pool == NULL || slots == NULL || capacity == 0 ||
        capacity > ZHUD_MAX_POPUPS)
        return ZHUD_ERR_ARG;
    if (!(lifetime > 0.0 && lifetime <= 1e6) || !zhud_in_range(rise, 0.0, 1e6))
        return ZHUD_ERR_RANGE;
    *pool = (zhud_popup_pool){
        .slots = slots, .capacity = capacity,
        .lifetime = lifetime, .rise = rise
    };
    return ZHUD_OK;
}

static bool pool_ok(const zhud_popup_pool *p)
{
    return p != NULL && p->slots != NULL && p->capacity != 0 &&
           p->capacity <= ZHUD_MAX_POPUPS && p->head < p->capacity &&
           p->count <= p->capacity;
}

static zhud_status copy_text(char *dst, const char *src)
{
    uint32_t len = 0;
    while (len < ZHUD_POPUP_TEXT_CAP && src[len] != '\0')
        ++len;
    if (len == ZHUD_POPUP_TEXT_CAP)
        return ZHUD_ERR_CAPACITY;
    for (uint32_t i = 0, n = 0; i < len; i += n) {
        n = zhud_utf8_step(src, len, i);
        if (n == 0)
            return ZHUD_ERR_UTF8;
    }
    memcpy(dst, src, len);
    return ZHUD_OK;
}

static uint32_t drop_expired(zhud_popup_pool *p, double now)
{
    uint32_t dropped = 0;
    while (p->count != 0 &&
           now - p->slots[p->head].spawn_time >= p->lifetime) {
        p->head = (p->head + 1u) % p->capacity;
        --p->count;
        ++dropped;
    }
    return dropped;
}

zhud_status zhud_popup_spawn(zhud_popup_pool *pool, double now, double x,
                             double y, uint32_t color, const char *text)
{
    if (!pool_ok(pool) || text == NULL)
        return ZHUD_ERR_ARG;
    if (!zhud_in_range(now, pool->last_time, ZHUD_TIME_LIMIT) ||
        !zhud_in_range(x, -1e6, 1e6) || !zhud_in_range(y, -1e6, 1e6))
        return ZHUD_ERR_RANGE;
    zhud_popup next = { .x = x, .y = y, .spawn_time = now, .color = color };
    zhud_status s = copy_text(next.text, text);
    if (s != ZHUD_OK)
        return s;
    (void)drop_expired(pool, now);
    if (pool->count == pool->capacity) {
        pool->head = (pool->head + 1u) % pool->capacity;
        --pool->count;
    }
    pool->slots[(pool->head + pool->count) % pool->capacity] = next;
    ++pool->count;
    pool->last_time = now;
    return ZHUD_OK;
}

zhud_status zhud_popup_expire(zhud_popup_pool *pool, double now,
                              uint32_t *expired)
{
    if (!pool_ok(pool) ||
        (expired != NULL &&
         zhud_overlaps(expired, sizeof *expired, pool, sizeof *pool)))
        return ZHUD_ERR_ARG;
    if (!zhud_in_range(now, pool->last_time, ZHUD_TIME_LIMIT))
        return ZHUD_ERR_RANGE;
    uint32_t n = drop_expired(pool, now);
    pool->last_time = now;
    if (expired != NULL)
        *expired = n;
    return ZHUD_OK;
}

zhud_status zhud_popup_sample(const zhud_popup_pool *pool, uint32_t index,
                              double now, zhud_popup_view *out)
{
    if (!pool_ok(pool) || out == NULL || index >= pool->count)
        return ZHUD_ERR_ARG;
    const zhud_popup *p = &pool->slots[(pool->head + index) % pool->capacity];
    if (!zhud_in_range(now, p->spawn_time, ZHUD_TIME_LIMIT))
        return ZHUD_ERR_RANGE;
    double t = (now - p->spawn_time) / pool->lifetime;
    double left = t < 1.0 ? 1.0 - t : 0.0;
    *out = (zhud_popup_view){
        .x = p->x,
        .y = p->y - pool->rise * (1.0 - left * left),
        .alpha = left * left,
        .color = p->color,
        .text = p->text
    };
    return ZHUD_OK;
}
