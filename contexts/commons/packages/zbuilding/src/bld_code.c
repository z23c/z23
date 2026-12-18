// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Gravity loads, fixed example checks, JSON summary and the example house.
#include "zbld_internal.h"

#include <stdio.h>
#include <string.h>

static const double live[] = {1.92, 2.40, 4.79};

// Each grid line receives half of each adjoining span.
static double share(const double *a, int n, int i)
{
    return .5 * (a[i + (i < n-1)] - a[i - (i > 0)]);
}

void zbld_gravity(const struct zbuilding_plan *p, const struct zbld_takeoff *t,
                    struct zbuilding_loads *l)
{
    const double self = p->column_area * p->story_height * zbld_density[p->column] * .00981;
    int n = p->nx * p->ny;
    for (int f = p->floors - 1; f >= 0; --f) {
        l->dead_kn[f] = t->kg[f] * .00981;
        l->live_kn[f] = zbld_footprint(p) * live[p->use];
        double uniform = (l->dead_kn[f] - n * self + l->live_kn[f]) / zbld_footprint(p);
        for (int i = 0; i < n; ++i) {
            double area = share(p->x, p->nx, i % p->nx) * share(p->y, p->ny, i / p->nx);
            double above = f + 1 < p->floors ? l->axial_kn[f+1][i] : 0;
            l->axial_kn[f][i] = above + self + area * uniform;
        }
    }
    for (int i = 0; i < n; ++i) {
        l->bearing_kpa[i] = l->axial_kn[0][i] / p->footing_area;
        if (l->bearing_kpa[i] > l->peak_kpa)
            l->peak_kpa = l->bearing_kpa[i];
    }
    l->safety_factor = p->soil_capacity / l->peak_kpa;
}

bool zbuilding_compute_loads(const struct zbuilding_plan *p, struct zbuilding_loads *l)
{
    if (!l)
        return false;
    memset(l, 0, sizeof *l);
    struct zbld_takeoff t = {0};
    if (!zbld_measure(p, &t))
        return false;
    zbld_gravity(p, &t, l);
    return true;
}

static void issue(struct zbuilding_report *r, enum zbuilding_code code, int room, int id)
{
    r->items[r->count++] = (struct zbuilding_violation){code, room, id};
}

struct routes {
    bool edge[ZBUILDING_ROOMS][ZBUILDING_ROOMS];
    int queue[ZBUILDING_ROOMS], tail;
};

static void visit(struct routes *g, struct zbuilding_report *r, int i)
{
    if (!r->reaches_exit[i]) {
        r->reaches_exit[i] = true;
        g->queue[g->tail++] = i;
    }
}

static void doors(const struct zbuilding_plan *p, struct zbuilding_report *r, struct routes *g)
{
    double minimum = p->use == ZB_RESIDENTIAL ? .813 : .914;
    for (int i = 0; i < p->openings; ++i) {
        const struct zbuilding_opening *o = &p->opening[i];
        if (o->kind != ZB_DOOR)
            continue;
        const struct zbuilding_wall *w = &p->wall[o->wall];
        if (o->width < minimum)
            issue(r, ZB_DOOR_WIDTH, w->room, i);
        if (o->blocked)
            continue;
        if (w->other != ZBUILDING_OUTSIDE)
            g->edge[w->room][w->other] = g->edge[w->other][w->room] = true;
        else if (p->room[w->room].floor == 0)
            visit(g, r, w->room);
    }
}

static void stairs(const struct zbuilding_plan *p, struct zbuilding_report *r, struct routes *g)
{
    double guard = p->use == ZB_RESIDENTIAL ? .914 : 1.067;
    for (int i = 0; i < p->stairs; ++i) {
        const struct zbuilding_stair *s = &p->stair[i];
        double step = 2 * s->riser + s->tread;
        if (s->riser < .10 || s->riser > .197)
            issue(r, ZB_RISER, s->lower, i);
        if (s->tread < .254)
            issue(r, ZB_TREAD, s->lower, i);
        if (step < .60 - 1e-12 || step > .66 + 1e-12)
            issue(r, ZB_BLONDEL, s->lower, i);
        if (s->headroom < 2.03)
            issue(r, ZB_HEADROOM, s->lower, i);
        if (s->guard < guard)
            issue(r, ZB_GUARD, s->lower, i);
        g->edge[s->lower][s->upper] = g->edge[s->upper][s->lower] = true;
    }
}

bool zbuilding_validate_code(const struct zbuilding_plan *p, struct zbuilding_report *r)
{
    if (!r)
        return false;
    memset(r, 0, sizeof *r);
    struct zbld_takeoff t = {0};
    if (!zbld_measure(p, &t))
        return false;
    struct routes g = {0};
    doors(p, r, &g);
    stairs(p, r, &g);
    for (int head = 0; head < g.tail; ++head)
        for (int i = 0; i < p->rooms; ++i)
            if (g.edge[g.queue[head]][i])
                visit(&g, r, i);

    for (int i = 0; i < p->rooms; ++i) {
        const struct zbuilding_room *room = &p->room[i];
        double area = room->width * room->depth;
        r->daylight_ratio[i] = t.window[i] / area;
        if (area < (room->habitable ? 6.5 : 2.0))
            issue(r, ZB_MIN_AREA, i, i);
        if (room->height < 2.4)
            issue(r, ZB_CEILING, i, i);
        if (room->habitable && r->daylight_ratio[i] < .08 - 1e-12)
            issue(r, ZB_DAYLIGHT, i, i);
        if (!r->reaches_exit[i])
            issue(r, ZB_NO_EXIT, i, i);
    }
    struct zbuilding_loads l = {0};
    zbld_gravity(p, &t, &l);
    for (int i = 0; i < p->nx * p->ny; ++i)
        if (l.bearing_kpa[i] > p->soil_capacity)
            issue(r, ZB_BEARING, -1, i);
    return true;
}

// Fixed precision guarantees six trailing digits. Replace the entire locale
// radix (possibly multiple bytes) without changing process locale.
static bool decimal(char out[64], double value)
{
    char tmp[64];
    int n = snprintf(tmp, sizeof tmp, "%.6f", value);
    if (n < 8 || n >= (int)sizeof tmp)
        return false;
    size_t whole = strspn(tmp, "0123456789");
    if (!whole || whole > (size_t)n - 7)
        return false;
    memcpy(out, tmp, whole);
    out[whole] = '.';
    memcpy(out + whole + 1, tmp + n - 6, 7);
    return true;
}

bool zbuilding_format_json(const struct zbuilding_plan *p, char *buf, size_t size)
{
    if (!buf || !size)
        return false;
    memset(buf, 0, size);
    struct zbuilding_quantities q;
    struct zbuilding_loads l;
    struct zbuilding_report r;
    if (!zbuilding_bill_of_quantities(p, &q) || !zbuilding_compute_loads(p, &l) ||
        !zbuilding_validate_code(p, &r))
        return false;
    double values[] = {q.floor_m2, q.net_wall_m2, q.glazing_m2, q.volume_m3[ZB_CONCRETE],
                       q.volume_m3[ZB_TIMBER], q.volume_m3[ZB_MASONRY], q.mass_kg,
                       l.peak_kpa, l.safety_factor};
    char num[sizeof values / sizeof *values][64];
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i)
        if (!decimal(num[i], values[i]))
            return false;
    char json[1024];
    int n = snprintf(json, sizeof json,
                     "{\"floor_m2\":%s,\"net_wall_m2\":%s,\"glazing_m2\":%s,"
                     "\"concrete_m3\":%s,\"timber_m3\":%s,\"masonry_m3\":%s,"
                     "\"mass_kg\":%s,\"peak_kpa\":%s,\"safety_factor\":%s,\"violations\":%d}",
                     num[0], num[1], num[2], num[3], num[4], num[5], num[6], num[7], num[8],
                     r.count);
    if (n < 0 || (size_t)n >= sizeof json || (size_t)n >= size)
        return false;
    memcpy(buf, json, (size_t)n + 1);
    return true;
}

void zbuilding_example_house(struct zbuilding_plan *p)
{
    if (!p)
        return;
    *p = (struct zbuilding_plan){
        .use = ZB_RESIDENTIAL, .floors = 2, .rooms = 6, .walls = 12,
        .openings = 9, .stairs = 1, .story_height = 2.88,
        .slab_thickness = .15, .roof_thickness = .1,
        .slab = ZB_CONCRETE, .column = ZB_CONCRETE, .roof = ZB_TIMBER,
        .nx = 2, .ny = 2, .x = {0, 8}, .y = {0, 6},
        .column_area = .09, .footing_area = 2, .soil_capacity = 300,
        .room = {
            {0, 0, 0, 4, 6, 2.6, true},  // living
            {0, 4, 0, 4, 3, 2.6, true},  // kitchen
            {0, 4, 3, 4, 3, 2.6, false}, // hall
            {1, 4, 3, 4, 3, 2.6, false}, // landing
            {1, 0, 0, 4, 6, 2.6, true},  // bedrooms
            {1, 4, 0, 4, 3, 2.6, true}
        },
        .wall = {
            {2, -1, 7, 2.6, .2, ZB_MASONRY}, {0, 2, 3, 2.6, .1, ZB_TIMBER},
            {1, 2, 4, 2.6, .1, ZB_TIMBER}, {3, 4, 3, 2.6, .1, ZB_TIMBER},
            {3, 5, 4, 2.6, .1, ZB_TIMBER}, {0, -1, 14, 2.6, .2, ZB_MASONRY},
            {1, -1, 7, 2.6, .2, ZB_MASONRY}, {4, -1, 14, 2.6, .2, ZB_MASONRY},
            {5, -1, 7, 2.6, .2, ZB_MASONRY}, {3, -1, 7, 2.6, .2, ZB_MASONRY},
            {0, 1, 3, 2.6, .1, ZB_TIMBER}, {4, 5, 3, 2.6, .1, ZB_TIMBER}
        },
        .opening = {
            {0, ZB_DOOR, 1, 2.1, false}, {1, ZB_DOOR, .9, 2.1, false},
            {2, ZB_DOOR, .9, 2.1, false}, {3, ZB_DOOR, .9, 2.1, false},
            {4, ZB_DOOR, .9, 2.1, false}, {5, ZB_WINDOW, 2, 1.2, false},
            {6, ZB_WINDOW, 1, 1.2, false}, {7, ZB_WINDOW, 2, 1.2, false},
            {8, ZB_WINDOW, 1, 1.2, false}
        },
        .stair = {{2, 3, .18, .28, 2.2, 1}}
    };
}
