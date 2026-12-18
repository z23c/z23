/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsw_internal.h"
#include "zacoustics/zacoustics.h"

#include <math.h>
#include <string.h>

static double gap(zsw_v3 a, zsw_v3 b)
{
    double x = a.x - b.x;
    double y = a.y - b.y;
    double z = a.z - b.z;
    return hypot(hypot(x, y), z);
}

static zsw_v3 center_of(const zsw_room_desc *room)
{
    zsw_v3 c;
    c.x = 0.5 * (room->min_pt.x + room->max_pt.x);
    c.y = 0.5 * (room->min_pt.y + room->max_pt.y);
    c.z = 0.5 * (room->min_pt.z + room->max_pt.z);
    return c;
}

static void to_local(const zsw_portal_desc *door, zsw_v3 p, zaco_point *out)
{
    if (door->axis == 0) *out = (zaco_point){p.x - door->plane, p.y, p.z};
    else if (door->axis == 1) *out = (zaco_point){p.y - door->plane, p.z, p.x};
    else *out = (zaco_point){p.z - door->plane, p.x, p.y};
}

static void push_side(zaco_point *a, zaco_point *b)
{
    if (a->x > 1e-4 && b->x < -1e-4) return;
    if (a->x < -1e-4 && b->x > 1e-4) return;
    if (fabs(a->x) < 0.05) a->x = (a->x < 0.0) ? -0.05 : 0.05;
    if (a->x * b->x >= 0.0) b->x = (a->x > 0.0) ? -0.05 : 0.05;
    if (fabs(b->x) < 1e-4) b->x = (a->x > 0.0) ? -0.05 : 0.05;
}

static void load_door(const zsw_portal_desc *door, zaco_portal *out)
{
    memset(out, 0, sizeof *out);
    out->y_min = door->u0;
    out->y_max = door->u1;
    out->z_min = door->v0;
    out->z_max = door->v1;
    out->aperture = door->aperture;
    out->wall_gain.band[0] = door->wall_gain[0];
    out->wall_gain.band[1] = door->wall_gain[1];
    out->wall_gain.band[2] = door->wall_gain[2];
    out->wall_gain.band[3] = door->wall_gain[3];
}

static void copy_gain(const zaco_spectrum *in, double g[ZSW_BANDS])
{
    g[0] = in->band[0];
    g[1] = in->band[1];
    g[2] = in->band[2];
    g[3] = in->band[3];
}

static int portal_link(const zsw_world *w, uint32_t pid, zsw_v3 a, zsw_v3 b,
                       double *dist, double g[ZSW_BANDS])
{
    zaco_portal door;
    zaco_point pa, pb;
    zaco_path path;
    const zsw_portal_desc *src = &w->portals[pid];
    load_door(src, &door);
    to_local(src, a, &pa);
    to_local(src, b, &pb);
    push_side(&pa, &pb);
    if (!zaco_propagate(&door, pa, pb, &path)) {
        *dist = gap(a, b);
        copy_gain(&door.wall_gain, g);
        return 1;
    }
    *dist = path.distance_m;
    copy_gain(&path.gain, g);
    return isfinite(*dist);
}

static int attenuate(double dist, double g[ZSW_BANDS])
{
    zspa_spread spread;
    zspa_loud loud;
    zspa_v3 from = {0, 0, 0};
    zspa_v3 to = {0, 0, 0};
    uint32_t i;
    if (dist < 1e-3) return 1;
    memset(&spread, 0, sizeof spread);
    spread.model = ZSPA_INVERSE;
    spread.ref_m = 1.0;
    spread.max_m = 80.0;
    spread.rolloff = 1.0;
    to.x = dist;
    if (!zspa_level(&spread, to, from, &loud)) return 0;
    for (i = 0; i < ZSW_BANDS; ++i) g[i] *= loud.gain;
    return 1;
}

typedef struct {
    double cost;
    uint32_t prev;
    uint32_t via;
    int used;
} zsw_node;

static int nearer(const zsw_node *node, uint32_t count, uint32_t *id)
{
    uint32_t i;
    uint32_t best = count;
    double cost = INFINITY;
    for (i = 0; i < count; ++i) {
        if (node[i].used) continue;
        if (node[i].cost < cost) {
            cost = node[i].cost;
            best = i;
        }
    }
    if (best == count) return 0;
    *id = best;
    return 1;
}

static void relax(const zsw_world *w, zsw_node *node, uint32_t room,
                  uint32_t other, uint32_t via)
{
    double dist = 0;
    double gain[ZSW_BANDS];
    double mean;
    double cost;
    zsw_v3 a = center_of(&w->rooms[room]);
    zsw_v3 b = center_of(&w->rooms[other]);
    if (other >= w->room_count || node[other].used) return;
    if (!portal_link(w, via, a, b, &dist, gain)) return;
    mean = 0.25 * (gain[0] + gain[1] + gain[2] + gain[3]);
    if (mean < 1e-4) mean = 1e-4;
    cost = node[room].cost + dist / mean;
    if (cost < node[other].cost) {
        node[other].cost = cost;
        node[other].prev = room;
        node[other].via = via;
    }
}

static void scan_room(const zsw_world *w, zsw_node *node, uint32_t room)
{
    uint32_t id = w->cells[room].first_portal;
    while (id < w->portal_count) {
        const zprt_portal *door = &w->doors[id];
        uint32_t a = door->desc.cell_a;
        uint32_t b = door->desc.cell_b;
        uint32_t other = (a == room) ? b : a;
        uint32_t next = (a == room) ? door->next_a : door->next_b;
        relax(w, node, room, other, id);
        id = next;
    }
}

static int search(const zsw_world *w, uint32_t src, uint32_t dst, zsw_node *node)
{
    uint32_t i;
    uint32_t cur;
    for (i = 0; i < w->room_count; ++i) {
        node[i].cost = INFINITY;
        node[i].prev = ZSW_MAX_ROOMS;
        node[i].via = ZSW_MAX_PORTALS;
        node[i].used = 0;
    }
    node[src].cost = 0;
    while (nearer(node, w->room_count, &cur)) {
        node[cur].used = 1;
        if (cur == dst) return 1;
        scan_room(w, node, cur);
    }
    return node[dst].cost < INFINITY;
}

static int unwind(const zsw_node *node, uint32_t src, uint32_t dst,
                  uint32_t *rooms, uint32_t *vias, uint32_t *hops)
{
    uint32_t rev_r[ZSW_MAX_ROOMS];
    uint32_t rev_v[ZSW_MAX_ROOMS];
    uint32_t h = 0;
    uint32_t cur = dst;
    uint32_t i;
    while (cur != src) {
        if (h >= ZSW_MAX_ROOMS || node[cur].prev >= ZSW_MAX_ROOMS) return 0;
        rev_r[h] = cur;
        rev_v[h] = node[cur].via;
        cur = node[cur].prev;
        h += 1;
    }
    rooms[0] = src;
    for (i = 0; i < h; ++i) {
        rooms[i + 1] = rev_r[h - 1 - i];
        vias[i] = rev_v[h - 1 - i];
    }
    *hops = h;
    return 1;
}

static int hop_ends(const zsw_world *w, zsw_v3 from, zsw_v3 to,
                    const uint32_t *rooms, uint32_t hops, uint32_t i,
                    zsw_v3 *a, zsw_v3 *b)
{
    if (i == 0) *a = from;
    else *a = center_of(&w->rooms[rooms[i]]);
    if (i + 1 == hops) *b = to;
    else *b = center_of(&w->rooms[rooms[i + 1]]);
    return 1;
}

static int along_hops(const zsw_world *w, zsw_v3 from, zsw_v3 to,
                      const uint32_t *rooms, const uint32_t *vias, uint32_t hops,
                      double *dist, double g[ZSW_BANDS])
{
    uint32_t i;
    g[0] = g[1] = g[2] = g[3] = 1;
    *dist = 0;
    for (i = 0; i < hops; ++i) {
        zsw_v3 a, b;
        double step = 0;
        double edge[ZSW_BANDS];
        uint32_t k;
        hop_ends(w, from, to, rooms, hops, i, &a, &b);
        if (!portal_link(w, vias[i], a, b, &step, edge)) return 0;
        *dist += step;
        for (k = 0; k < ZSW_BANDS; ++k) g[k] *= edge[k];
    }
    return attenuate(*dist, g);
}

static int direct_path(zsw_v3 from, zsw_v3 to, double *dist, double g[ZSW_BANDS],
                       uint32_t *hops)
{
    g[0] = g[1] = g[2] = g[3] = 1;
    *dist = gap(from, to);
    *hops = 0;
    return attenuate(*dist, g);
}

int zsw_gain_along(const zsw_world *w, zsw_v3 from, zsw_v3 to, uint32_t src,
                   uint32_t dst, double *dist, double g[ZSW_BANDS],
                   uint32_t *hops)
{
    zsw_node node[ZSW_MAX_ROOMS];
    uint32_t rooms[ZSW_MAX_ROOMS];
    uint32_t vias[ZSW_MAX_ROOMS];
    uint32_t n = 0;
    if (src == dst) return direct_path(from, to, dist, g, hops);
    if (!search(w, src, dst, node)) return 0;
    if (!unwind(node, src, dst, rooms, vias, &n)) return 0;
    *hops = n;
    return along_hops(w, from, to, rooms, vias, n, dist, g);
}

static int material_of(zsw_surface surface, zaco_material *out)
{
    switch (surface) {
    case ZSW_CARPET: *out = ZACO_CARPET; return 1;
    case ZSW_WOOD: *out = ZACO_WOOD_PANEL; return 1;
    case ZSW_STONE: *out = ZACO_CONCRETE_WET; return 1;
    case ZSW_TILE: *out = ZACO_CERAMIC_TILE; return 1;
    case ZSW_GRAVEL: *out = ZACO_DRYWALL; return 1;
    case ZSW_WATER: *out = ZACO_WATER_SURFACE; return 1;
    default: return 0;
    }
}

static void clamp_decay(double *low, double *high, double *early)
{
    if (*low < 0.08) *low = 0.08;
    if (*low > 8.0) *low = 8.0;
    if (*high < 0.05) *high = 0.05;
    if (*high > *low) *high = *low;
    if (*early < 0.02) *early = 0.02;
    if (*early > 0.95) *early = 0.95;
}

static int indoor_decay(const zsw_room_desc *room, double *low, double *high,
                        double *early)
{
    zaco_room box;
    zaco_spectrum absorb;
    zaco_spectrum seconds;
    zaco_material material;
    uint32_t face;
    uint32_t band;
    double mean = 0;
    if (!material_of(room->surface, &material)) return 0;
    if (!zaco_preset(material, &absorb)) return 0;
    memset(&box, 0, sizeof box);
    box.size.x = room->max_pt.x - room->min_pt.x;
    box.size.y = room->max_pt.y - room->min_pt.y;
    box.size.z = room->max_pt.z - room->min_pt.z;
    for (face = 0; face < ZACO_FACES; ++face) box.face[face] = absorb;
    if (!zaco_rt60(&box, &seconds)) return 0;
    for (band = 0; band < ZACO_BANDS; ++band) mean += absorb.band[band];
    *low = seconds.band[0];
    *high = seconds.band[ZACO_BANDS - 1];
    *early = 1.0 - mean / (double)ZACO_BANDS;
    clamp_decay(low, high, early);
    return 1;
}

int zsw_decay_of(const zsw_world *w, uint32_t room, double *low, double *high,
                 double *early)
{
    const zsw_room_desc *desc;
    if (!w || !low || !high || !early || room >= w->room_count) return 0;
    desc = &w->rooms[room];
    if (desc->outdoor >= 0.5) {
        *low = 0.12;
        *high = 0.05;
        *early = 0.03;
        return 1;
    }
    return indoor_decay(desc, low, high, early);
}

zsw_status zsw_propagate(zsw_world *w, zsw_v3 from, zsw_v3 to, zsw_path *out)
{
    uint32_t src;
    uint32_t dst;
    zsw_path path;
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (!out || !zsw_v3_ok(from) || !zsw_v3_ok(to)) return ZSW_ERR_ARG;
    st = zsw_find_room(w, from, &src);
    if (st != ZSW_OK) return st;
    st = zsw_find_room(w, to, &dst);
    if (st != ZSW_OK) return st;
    memset(&path, 0, sizeof path);
    path.from_room = src;
    path.to_room = dst;
    if (!zsw_gain_along(w, from, to, src, dst, &path.distance_m, path.gain,
                        &path.hops))
        return ZSW_ERR_STATE;
    *out = path;
    return ZSW_OK;
}

zsw_status zsw_room_decay(const zsw_world *w, uint32_t id, double *low_s,
                          double *high_s, double *early)
{
    if (!w || !low_s || !high_s || !early) return ZSW_ERR_ARG;
    if (!(w->rate >= 8000.0)) return ZSW_ERR_STATE;
    if (id >= w->room_count) return ZSW_ERR_ID;
    if (!zsw_decay_of(w, id, low_s, high_s, early)) return ZSW_ERR_STATE;
    return ZSW_OK;
}
