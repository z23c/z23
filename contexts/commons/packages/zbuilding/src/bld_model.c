// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Plan validation, material take-off and quantities.
#include "zbld_internal.h"

#include <math.h>
#include <string.h>

const double zbld_density[] = {2400, 600, 7850, 2500, 1800};

static bool dimension(double d)
{
    return isfinite(d) && d >= .001 && d <= 1000;
}

static bool material(enum zbuilding_material m)
{
    return (unsigned)m <= ZB_MASONRY;
}

static bool axis(const double *a, int n)
{
    if (n < 2 || n > ZBUILDING_COLUMNS || a[0] != 0)
        return false;
    for (int i = 1; i < n; ++i)
        if (!dimension(a[i]) || a[i] - a[i-1] < .001)
            return false;
    return true;
}

static bool counts(const struct zbuilding_plan *p)
{
    return p && p->floors >= 1 && p->floors <= ZBUILDING_FLOORS &&
           p->rooms >= 1 && p->rooms <= ZBUILDING_ROOMS &&
           (unsigned)p->walls <= ZBUILDING_WALLS &&
           (unsigned)p->openings <= ZBUILDING_OPENINGS &&
           (unsigned)p->stairs <= ZBUILDING_STAIRS &&
           (unsigned)p->beams <= ZBUILDING_BEAMS;
}

static bool structure(const struct zbuilding_plan *p)
{
    return (unsigned)p->use <= ZB_ASSEMBLY && material(p->column) &&
           material(p->slab) && material(p->roof) && dimension(p->story_height) &&
           dimension(p->slab_thickness) && dimension(p->roof_thickness) &&
           dimension(p->column_area) && dimension(p->footing_area) &&
           dimension(p->soil_capacity) && axis(p->x, p->nx) && axis(p->y, p->ny) &&
           p->nx * p->ny <= ZBUILDING_COLUMNS;
}

static bool fits(double x, double width, double edge)
{
    return isfinite(x) && x >= 0 && x <= edge && dimension(width) && x + width <= edge;
}

static bool rooms_valid(const struct zbuilding_plan *p)
{
    for (int i = 0; i < p->rooms; ++i) {
        const struct zbuilding_room *r = &p->room[i];
        if ((unsigned)r->floor >= (unsigned)p->floors || !dimension(r->height) ||
            r->height > p->story_height || !fits(r->x, r->width, p->x[p->nx-1]) ||
            !fits(r->y, r->depth, p->y[p->ny-1]))
            return false;
    }
    return true;
}

static bool walls_valid(const struct zbuilding_plan *p)
{
    for (int i = 0; i < p->walls; ++i) {
        const struct zbuilding_wall *w = &p->wall[i];
        if ((unsigned)w->room >= (unsigned)p->rooms || !material(w->material) ||
            !dimension(w->length) || !dimension(w->height) || !dimension(w->thickness) ||
            w->room == w->other)
            return false;
        if (w->other != ZBUILDING_OUTSIDE &&
            ((unsigned)w->other >= (unsigned)p->rooms ||
             p->room[w->room].floor != p->room[w->other].floor))
            return false;
    }
    return true;
}

static bool stairs_valid(const struct zbuilding_plan *p)
{
    for (int i = 0; i < p->stairs; ++i) {
        const struct zbuilding_stair *s = &p->stair[i];
        if ((unsigned)s->lower >= (unsigned)p->rooms ||
            (unsigned)s->upper >= (unsigned)p->rooms ||
            p->room[s->lower].floor + 1 != p->room[s->upper].floor ||
            !dimension(s->riser) || !dimension(s->tread) ||
            !dimension(s->headroom) || !isfinite(s->guard) ||
            s->guard < 0 || s->guard > 1000)
            return false;
    }
    return true;
}

static bool beams_valid(const struct zbuilding_plan *p)
{
    for (int i = 0; i < p->beams; ++i) {
        const struct zbuilding_beam *b = &p->beam[i];
        if ((unsigned)b->floor >= (unsigned)p->floors || !material(b->material) ||
            !dimension(b->length) || !dimension(b->width) || !dimension(b->depth))
            return false;
    }
    return true;
}


static void add(struct zbld_takeoff *t, int floor, enum zbuilding_material m, double volume)
{
    t->q.volume_m3[m] += volume;
    t->q.mass_kg += volume * zbld_density[m];
    t->kg[floor] += volume * zbld_density[m];
}

static bool subtract_openings(const struct zbuilding_plan *p, struct zbld_takeoff *t, double *net)
{
    for (int i = 0; i < p->openings; ++i) {
        const struct zbuilding_opening *o = &p->opening[i];
        if ((unsigned)o->wall >= (unsigned)p->walls || (unsigned)o->kind > ZB_WINDOW ||
            !dimension(o->width) || !dimension(o->height))
            return false;
        const struct zbuilding_wall *w = &p->wall[o->wall];
        double area = o->width * o->height;
        if (o->width > w->length || o->height > w->height || area > net[o->wall])
            return false;
        net[o->wall] -= area;
        if (o->kind == ZB_WINDOW) {
            t->q.glazing_m2 += area;
            add(t, p->room[w->room].floor, ZB_GLASS, area * .006);
            if (w->other == ZBUILDING_OUTSIDE)
                t->window[w->room] += area;
        }
    }
    return true;
}

double zbld_footprint(const struct zbuilding_plan *p)
{
    return p->x[p->nx-1] * p->y[p->ny-1];
}

bool zbld_measure(const struct zbuilding_plan *p, struct zbld_takeoff *t)
{
    if (!counts(p) || !structure(p) || !rooms_valid(p) || !walls_valid(p) ||
        !stairs_valid(p) || !beams_valid(p))
        return false;
    double net[ZBUILDING_WALLS] = {0};
    for (int i = 0; i < p->walls; ++i)
        net[i] = p->wall[i].length * p->wall[i].height;
    if (!subtract_openings(p, t, net))
        return false;
    for (int i = 0; i < p->walls; ++i) {
        const struct zbuilding_wall *w = &p->wall[i];
        t->q.net_wall_m2 += net[i];
        add(t, p->room[w->room].floor, w->material, net[i] * w->thickness);
    }
    for (int i = 0; i < p->beams; ++i) {
        const struct zbuilding_beam *b = &p->beam[i];
        add(t, b->floor, b->material, b->length * b->width * b->depth);
    }
    t->q.floor_m2 = zbld_footprint(p) * p->floors;
    for (int f = 0; f < p->floors; ++f) {
        add(t, f, p->slab, zbld_footprint(p) * p->slab_thickness);
        add(t, f, p->column, p->nx * p->ny * p->column_area * p->story_height);
    }
    add(t, p->floors - 1, p->roof, zbld_footprint(p) * p->roof_thickness);
    return true;
}

bool zbuilding_bill_of_quantities(const struct zbuilding_plan *p, struct zbuilding_quantities *q)
{
    if (!q)
        return false;
    memset(q, 0, sizeof *q);
    struct zbld_takeoff t = {0};
    if (!zbld_measure(p, &t))
        return false;
    *q = t.q;
    return true;
}

