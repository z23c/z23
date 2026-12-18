/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"

#include <math.h>
#include <string.h>

static int tile_index(double cam, double tile)
{
    double q = cam / tile;
    int i = (int)q;
    if (q < 0 && (double)i != q)
        i -= 1;
    return i;
}

static double horiz(double ax, double az, double bx, double bz)
{
    double dx = ax - bx;
    double dz = az - bz;
    return sqrt(dx * dx + dz * dz);
}

static int inside(const struct zbs_stream *s, int tx, int tz)
{
    double tile = s->world.tile_m;
    double end = (double)(s->world.terrain.n - 1) * s->world.terrain.cell;
    double x1 = (double)(tx + 1) * tile + s->world.terrain.cell;
    double z1 = (double)(tz + 1) * tile + s->world.terrain.cell;
    return tx >= 0 && tz >= 0 && x1 <= end && z1 <= end;
}

static uint32_t fresh_detail(double dist, const struct zbs_radii *r)
{
    if (dist <= r->full_m)
        return ZBS_DETAIL_FULL;
    if (dist <= r->mid_m)
        return ZBS_DETAIL_MID;
    if (dist <= r->low_m)
        return ZBS_DETAIL_LOW;
    if (dist <= r->impostor_m)
        return ZBS_DETAIL_IMPOSTOR;
    return ZBS_DETAIL_EVICTED;
}

static int hold_full(uint32_t cur, double dist, const struct zbs_radii *r)
{
    return cur == ZBS_DETAIL_FULL && dist <= (double)r->full_m + r->hysteresis_m;
}

static int hold_mid(uint32_t cur, double dist, const struct zbs_radii *r)
{
    double exit = (double)r->mid_m + r->hysteresis_m;
    return cur == ZBS_DETAIL_MID && dist > r->full_m && dist <= exit;
}

static int hold_low(uint32_t cur, double dist, const struct zbs_radii *r)
{
    double exit = (double)r->low_m + r->hysteresis_m;
    return cur == ZBS_DETAIL_LOW && dist > r->mid_m && dist <= exit;
}

static int hold_far(uint32_t cur, double dist, const struct zbs_radii *r)
{
    double exit = (double)r->impostor_m + r->hysteresis_m;
    return cur == ZBS_DETAIL_IMPOSTOR && dist > r->low_m && dist <= exit;
}

static uint32_t hold_detail(uint32_t cur, double dist, const struct zbs_radii *r)
{
    if (hold_full(cur, dist, r))
        return ZBS_DETAIL_FULL;
    if (hold_mid(cur, dist, r))
        return ZBS_DETAIL_MID;
    if (hold_low(cur, dist, r))
        return ZBS_DETAIL_LOW;
    if (hold_far(cur, dist, r))
        return ZBS_DETAIL_IMPOSTOR;
    return fresh_detail(dist, r);
}

static uint32_t lookup(const struct zbs_stream *s, int32_t tx, int32_t tz, int *found)
{
    uint32_t i;
    *found = 0;
    for (i = 0; i < s->tile_count; i++) {
        if (s->buf.tiles[i].tx == tx && s->buf.tiles[i].tz == tz) {
            *found = 1;
            return s->buf.tiles[i].detail;
        }
    }
    return ZBS_DETAIL_EVICTED;
}

static int after(const struct zbs_plan_item *a, const struct zbs_plan_item *b)
{
    if (a->tz != b->tz)
        return a->tz > b->tz;
    return a->tx > b->tx;
}

static void sort_plan(struct zbs_plan *plan)
{
    uint32_t i;
    for (i = 1; i < plan->count; i++) {
        struct zbs_plan_item key = plan->item[i];
        uint32_t j = i;
        while (j > 0 && after(&plan->item[j - 1], &key)) {
            plan->item[j] = plan->item[j - 1];
            j--;
        }
        plan->item[j] = key;
    }
}

static int admit(struct zbs_stream *s, struct zbs_plan *plan, int tx, int tz, double cam_x,
                 double cam_z)
{
    double cx, cz, dist;
    int found = 0;
    uint32_t prev, detail;
    if (!inside(s, tx, tz))
        return ZBS_OK;
    cx = ((double)tx + 0.5) * s->world.tile_m;
    cz = ((double)tz + 0.5) * s->world.tile_m;
    dist = horiz(cx, cz, cam_x, cam_z);
    prev = lookup(s, tx, tz, &found);
    detail = found ? hold_detail(prev, dist, &s->world.radii) : fresh_detail(dist, &s->world.radii);
    if (detail == ZBS_DETAIL_EVICTED)
        return ZBS_OK;
    if (plan->count >= s->buf.tile_cap)
        return ZBS_ERR_CAPACITY;
    plan->item[plan->count].tx = tx;
    plan->item[plan->count].tz = tz;
    plan->item[plan->count].detail = detail;
    plan->count++;
    return ZBS_OK;
}

int zbs_plan_ring(struct zbs_stream *stream, double cam_x, double cam_z, struct zbs_plan *plan)
{
    double tile = stream->world.tile_m;
    double reach_m = (double)stream->world.radii.impostor_m + stream->world.radii.hysteresis_m;
    int base_x = tile_index(cam_x, tile);
    int base_z = tile_index(cam_z, tile);
    int reach = (int)ceil(reach_m / tile) + 1;
    int tx, tz;
    memset(plan, 0, sizeof *plan);
    for (tz = base_z - reach; tz <= base_z + reach; tz++) {
        for (tx = base_x - reach; tx <= base_x + reach; tx++) {
            int st = admit(stream, plan, tx, tz, cam_x, cam_z);
            if (st)
                return st;
        }
    }
    sort_plan(plan);
    return ZBS_OK;
}

static int budget(const struct zbs_stream *s, uint32_t count)
{
    if (count > s->buf.tile_cap)
        return ZBS_ERR_CAPACITY;
    if (count && s->buf.scatter_cap > s->buf.instance_cap / count)
        return ZBS_ERR_CAPACITY;
    return ZBS_OK;
}

int zbs_commit(struct zbs_stream *stream, const struct zbs_plan *plan)
{
    uint32_t cursor = 0;
    uint32_t i;
    int st = budget(stream, plan->count);
    if (st)
        return st;
    for (i = 0; i < plan->count; i++) {
        struct zbs_tile tile;
        uint32_t room = stream->buf.instance_cap - cursor;
        st = zbs_fill_tile(stream, plan->item[i].tx, plan->item[i].tz, plan->item[i].detail,
                           stream->buf.instances + cursor, room, &tile);
        if (st)
            return st;
        tile.tx = plan->item[i].tx;
        tile.tz = plan->item[i].tz;
        tile.detail = plan->item[i].detail;
        tile.begin = cursor;
        stream->buf.tiles[i] = tile;
        cursor += tile.count;
    }
    stream->tile_count = plan->count;
    stream->resident = plan->count;
    stream->instance_used = cursor;
    return ZBS_OK;
}

int zbs_restore(struct zbs_stream *stream, const struct zbs_snap *snap)
{
    struct zbs_plan plan;
    uint32_t i;
    int st;
    memset(&plan, 0, sizeof plan);
    for (i = 0; i < snap->count; i++) {
        plan.item[i].tx = snap->tile[i].tx;
        plan.item[i].tz = snap->tile[i].tz;
        plan.item[i].detail = snap->tile[i].detail;
    }
    plan.count = snap->count;
    st = zbs_commit(stream, &plan);
    if (st)
        return st;
    return zbs_apply_wind(stream, snap->time);
}
