/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinteriorstream/zinteriorstream.h"

#include <math.h>

struct span {
    const void *data;
    size_t count, width;
};

static zis_status check_spans(const struct span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const struct span s = spans[i];
        if (!s.data || s.count > SIZE_MAX / s.width)
            return ZIS_ERR_INPUT;
        uintptr_t start = (uintptr_t)s.data;
        size_t size = s.count * s.width;
        if (size > UINTPTR_MAX - start)
            return ZIS_ERR_INPUT;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t prev = (uintptr_t)spans[j].data;
            uintptr_t end = prev + spans[j].count * spans[j].width;
            if (start < end && prev < start + size)
                return ZIS_ERR_ALIAS;
        }
    }
    return ZIS_OK;
}

static bool finite_vec(struct zcontract_vec3d v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool valid_config(zis_config c)
{
    return isfinite(c.load_dist) && c.load_dist > 0 &&
           isfinite(c.unload_dist) && c.unload_dist > c.load_dist &&
           isfinite(c.lookahead_s) && c.lookahead_s >= 0 &&
           c.max_bytes > 0 && c.max_loads_per_frame > 0;
}

static bool valid_portals(const zis_building *b)
{
    if (!b->portal_count || b->portal_count > ZIS_MAX_PORTALS)
        return false;
    for (size_t i = 0; i < b->portal_count; ++i) {
        zis_portal p = b->portals[i];
        if (!finite_vec(p.center) || !isfinite(p.door_open_factor) ||
            p.door_open_factor < 0 || p.door_open_factor > 1)
            return false;
    }
    return true;
}

static bool valid_bounds(zis_aabb box)
{
    return finite_vec(box.min) && finite_vec(box.max) &&
           box.min.x <= box.max.x && box.min.y <= box.max.y && box.min.z <= box.max.z;
}

zis_status zis_world_init(zis_world *w, zis_config config, zis_building *b, size_t count)
{
    if (!count || !valid_config(config))
        return ZIS_ERR_INPUT;
    const struct span spans[] = {{w, 1, sizeof(*w)}, {b, count, sizeof(*b)}};
    zis_status rc = check_spans(spans, sizeof(spans) / sizeof(*spans));
    if (rc != ZIS_OK)
        return rc;
    uint64_t prev = 0;
    for (size_t i = 0; i < count; ++i) {
        if (b[i].building_id <= prev)
            return ZIS_ERR_ID;
        if (!b[i].interior_byte_cost || !valid_bounds(b[i].exterior_aabb) || !valid_portals(&b[i]))
            return ZIS_ERR_INPUT;
        prev = b[i].building_id;
    }
    for (size_t i = 0; i < count; ++i) {
        b[i].state = ZIS_UNLOADED;
        b[i].last_needed_frame = 0;
        b[i].ticket = 0;
        b[i].cancelling = false;
    }
    *w = (zis_world){.config = config, .buildings = b, .building_count = count};
    return ZIS_OK;
}

static zis_building *find_building(const zis_world *w, uint64_t id)
{
    size_t lo = 0, hi = w->building_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t key = w->buildings[mid].building_id;
        if (id == key)
            return &w->buildings[mid];
        if (id < key)
            hi = mid;
        else
            lo = mid + 1;
    }
    return nullptr;
}

static bool pinned(const zis_building *b)
{
    return b->player_inside || b->npc_occupants != 0;
}

zis_status zis_set_occupancy(zis_world *w, uint64_t id, bool player, uint32_t npcs)
{
    if (!w)
        return ZIS_ERR_INPUT;
    zis_building *b = find_building(w, id);
    if (!b)
        return ZIS_ERR_ID;
    if (b->state == ZIS_EVICTING && (player || npcs))
        return ZIS_ERR_STATE;
    b->player_inside = player;
    b->npc_occupants = npcs;
    return ZIS_OK;
}

static double distance(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static double approach_distance(struct zcontract_vec3d start, struct zcontract_vec3d end,
                                struct zcontract_vec3d portal, double now)
{
    double dx = end.x - start.x, dy = end.y - start.y, dz = end.z - start.z;
    double scale = fmax(fmax(fabs(dx), fabs(dy)), fabs(dz));
    double nearest = fmin(now, distance(end, portal));
    if (scale == 0 || !isfinite(scale))
        return nearest;
    dx /= scale;
    dy /= scale;
    dz /= scale;
    double dot = (portal.x - start.x) / scale * dx + (portal.y - start.y) / scale * dy +
                 (portal.z - start.z) / scale * dz;
    double t = dot / (dx * dx + dy * dy + dz * dz);
    if (!(t > 0 && t < 1))
        return nearest;
    struct zcontract_vec3d along = {fma(t, end.x, (1 - t) * start.x),
                                   fma(t, end.y, (1 - t) * start.y),
                                   fma(t, end.z, (1 - t) * start.z)};
    return fmin(nearest, distance(along, portal));
}

static zis_rank rank_building(const zis_world *w, size_t slot, const zis_view *v,
                              struct zcontract_vec3d ahead)
{
    const zis_building *b = &w->buildings[slot];
    zis_rank rank = {.slot = slot, .distance = INFINITY};
    for (size_t i = 0; i < b->portal_count; ++i) {
        zis_portal p = b->portals[i];
        double now = distance(v->pos, p.center);
        double near = approach_distance(v->pos, ahead, p.center, now);
        bool visible = p.visible && p.door_open_factor > 0 && now <= w->config.unload_dist;
        rank.distance = fmin(rank.distance, near);
        rank.hold |= near <= w->config.unload_dist;
        rank.load |= visible || (p.entry && near <= w->config.load_dist);
        if (visible)
            rank.tier = 1;
    }
    if (pinned(b)) {
        rank.tier = b->player_inside ? 3 : 2;
        rank.load = true;
        rank.hold = true;
    }
    return rank;
}

static bool lower(const zis_world *w, zis_rank a, zis_rank b)
{
    if (a.tier != b.tier)
        return a.tier < b.tier;
    if (a.distance != b.distance)
        return a.distance > b.distance;
    uint64_t fa = w->buildings[a.slot].last_needed_frame;
    uint64_t fb = w->buildings[b.slot].last_needed_frame;
    if (fa != fb)
        return fa < fb;
    return a.slot > b.slot;
}

static void sift(const zis_world *w, zis_rank *r, size_t root, size_t count)
{
    zis_rank item = r[root];
    while (root < count / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < count && lower(w, r[child], r[child + 1]))
            ++child;
        if (!lower(w, item, r[child]))
            break;
        r[root] = r[child];
        root = child;
    }
    r[root] = item;
}

static void sort_ranks(const zis_world *w, zis_rank *r, size_t count)
{
    for (size_t i = count / 2; i > 0; --i)
        sift(w, r, i - 1, count);
    for (size_t i = count - 1; i > 0; --i) {
        zis_rank top = r[0];
        r[0] = r[i];
        r[i] = top;
        sift(w, r, 0, i);
    }
}

static zis_status validate_plan(const zis_world *w, const zis_view *view, const zis_plan *p)
{
    if (!w || !view || !p || !w->building_count || w->frame == UINT64_MAX)
        return ZIS_ERR_INPUT;
    const struct span spans[] = {
        {w, 1, sizeof(*w)}, {view, 1, sizeof(*view)}, {p, 1, sizeof(*p)},
        {w->buildings, w->building_count, sizeof(*w->buildings)},
        {p->load_cmds, p->load_capacity, sizeof(*p->load_cmds)},
        {p->evict_cmds, p->evict_capacity, sizeof(*p->evict_cmds)},
        {p->work, p->work_capacity, sizeof(*p->work)}
    };
    zis_status rc = check_spans(spans, sizeof(spans) / sizeof(*spans));
    if (rc != ZIS_OK)
        return rc;
    size_t count = w->building_count;
    size_t throttle = w->config.max_loads_per_frame;
    if (p->load_capacity < (count < throttle ? count : throttle) ||
        p->evict_capacity < count || p->work_capacity < count)
        return ZIS_ERR_CAPACITY;
    if (!finite_vec(view->pos) || !finite_vec(view->vel))
        return ZIS_ERR_INPUT;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_portals(&w->buildings[i]))
            return ZIS_ERR_INPUT;
    }
    return ZIS_OK;
}

static void stage_evictions(zis_world *w, zis_plan *p)
{
    for (size_t i = 0; i < w->building_count; ++i) {
        zis_rank r = p->work[i];
        zis_building *b = &w->buildings[r.slot];
        if (r.load)
            b->last_needed_frame = w->frame;
        if (r.hold)
            continue;
        if (b->state == ZIS_UNLOADED || b->state == ZIS_EVICTING)
            continue;
        b->cancelling = b->state == ZIS_PREFETCHING;
        w->telemetry.prefetching -= b->cancelling;
        w->telemetry.resident_full -= b->state == ZIS_RESIDENT_FULL;
        b->state = ZIS_EVICTING;
        p->evict_cmds[p->evict_count++] = (zis_cmd){b->building_id, b->ticket, b->cancelling};
    }
}

static void stage_loads(zis_world *w, zis_plan *p)
{
    size_t remaining = w->building_count;
    while (remaining && p->load_count < w->config.max_loads_per_frame) {
        zis_rank r = p->work[--remaining];
        zis_building *b = &w->buildings[r.slot];
        if (!r.load || b->state != ZIS_UNLOADED)
            continue;
        if (b->interior_byte_cost > w->config.max_bytes - w->telemetry.resident_bytes) {
            ++w->telemetry.budget_deferrals;
            continue;
        }
        b->state = ZIS_PREFETCHING;
        b->ticket = w->frame;
        ++w->telemetry.prefetching;
        w->telemetry.resident_bytes += b->interior_byte_cost;
        p->load_cmds[p->load_count++] = (zis_cmd){.building_id = b->building_id, .ticket = b->ticket};
    }
}

zis_status zis_plan_frame(zis_world *w, const zis_view *v, zis_plan *p)
{
    zis_status rc = validate_plan(w, v, p);
    if (rc != ZIS_OK)
        return rc;
    double seconds = w->config.lookahead_s;
    struct zcontract_vec3d ahead = {fma(v->vel.x, seconds, v->pos.x),
                                   fma(v->vel.y, seconds, v->pos.y),
                                   fma(v->vel.z, seconds, v->pos.z)};
    if (!finite_vec(ahead))
        return ZIS_ERR_INPUT;
    ++w->frame;
    p->load_count = 0;
    p->evict_count = 0;
    for (size_t i = 0; i < w->building_count; ++i)
        p->work[i] = rank_building(w, i, v, ahead);
    sort_ranks(w, p->work, w->building_count);
    stage_evictions(w, p);
    stage_loads(w, p);
    return ZIS_OK;
}

zis_status zis_commit_load(zis_world *w, zis_cmd cmd, zis_state ready)
{
    if (!w)
        return ZIS_ERR_INPUT;
    zis_building *b = find_building(w, cmd.building_id);
    if (!b)
        return ZIS_ERR_ID;
    if (cmd.cancel || cmd.ticket != b->ticket)
        return ZIS_ERR_STATE;
    if (ready == ZIS_RESIDENT_PROXY && b->state == ZIS_PREFETCHING)
        --w->telemetry.prefetching;
    else if (ready == ZIS_RESIDENT_FULL && b->state == ZIS_RESIDENT_PROXY)
        ++w->telemetry.resident_full;
    else
        return ZIS_ERR_STATE;
    b->state = ready;
    return ZIS_OK;
}

static void release_bytes(zis_world *w, zis_building *b)
{
    w->telemetry.resident_bytes -= b->interior_byte_cost;
    b->state = ZIS_UNLOADED;
    b->cancelling = false;
}

zis_status zis_cancel_load(zis_world *w, zis_cmd cmd)
{
    if (!w)
        return ZIS_ERR_INPUT;
    zis_building *b = find_building(w, cmd.building_id);
    if (!b)
        return ZIS_ERR_ID;
    if (pinned(b))
        return ZIS_ERR_PINNED;
    if (cmd.ticket != b->ticket)
        return ZIS_ERR_STATE;
    if (b->state == ZIS_PREFETCHING && !cmd.cancel)
        --w->telemetry.prefetching;
    else if (b->state != ZIS_EVICTING || !b->cancelling || !cmd.cancel)
        return ZIS_ERR_STATE;
    release_bytes(w, b);
    ++w->telemetry.cancellations;
    return ZIS_OK;
}

zis_status zis_commit_evict(zis_world *w, zis_cmd cmd)
{
    if (!w)
        return ZIS_ERR_INPUT;
    zis_building *b = find_building(w, cmd.building_id);
    if (!b)
        return ZIS_ERR_ID;
    if (pinned(b))
        return ZIS_ERR_PINNED;
    if (b->state != ZIS_EVICTING || b->cancelling || cmd.cancel || cmd.ticket != b->ticket)
        return ZIS_ERR_STATE;
    release_bytes(w, b);
    ++w->telemetry.evictions;
    return ZIS_OK;
}
