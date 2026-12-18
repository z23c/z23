/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zforestsim/zforestsim.h"

#include <math.h>

static const double pi = 3.14159265358979323846;
static const double sample_radius = 0.25;

static const zfs_species guilds[] = {
    /* Height, crown, diameter, rate, shade limit, preferred light, extinction,
       seed age, lifespan, dispersal distance, fire susceptibility. */
    [ZFS_PIONEER_PINE]     = {32, 4.2, 0.9, 0.24, 0.38, 0.95, 1.9,  8, 110, 47, 0.78},
    [ZFS_CANOPY_OAK]       = {39, 7.5, 1.6, 0.19, 0.18, 0.83, 2.8, 17, 340, 31, 0.64},
    [ZFS_SHADE_FIR]        = {46, 3.8, 1.2, 0.15, 0.04, 0.68, 2.3, 20, 290, 29, 0.88},
    [ZFS_UNDERSTORY_SHRUB] = { 3, 1.6, 0.1, 0.24, 0.12, 0.53, 1.3,  4,  45, 12, 1.00}
};

const zfs_species *zfs_species_get(zfs_species_id id)
{
    return (unsigned)id < ZFS_SPECIES_COUNT ? &guilds[id] : NULL;
}

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool inside(const zfs_stand *s, double x, double z)
{
    return x >= 0 && x < s->width_m && z >= 0 && z < s->depth_m;
}

static bool dimensions(const zfs_tree *t, const zfs_species *g)
{
    return t->height_m > 0 && t->height_m <= g->max_height_m &&
           t->crown_radius_m > 0 && t->crown_radius_m <= g->max_crown_radius_m &&
           t->dbh_m > 0 && t->dbh_m <= g->max_dbh_m;
}

static bool tree_valid(const zfs_stand *s, const zfs_tree *t)
{
    const zfs_species *g = zfs_species_get(t->species_id);
    if (!g || !inside(s, t->x, t->z) || !dimensions(t, g))
        return false;
    if (!isfinite(t->age_yr) || t->age_yr < 0 || !unit(t->vigor) || !unit(t->light))
        return false;
    if (t->alive)
        return t->wood == ZFS_LIVING && t->deadwood_yr == 0;
    return (t->wood == ZFS_SNAG || t->wood == ZFS_FALLEN_LOG) &&
           isfinite(t->deadwood_yr) && t->deadwood_yr >= 0;
}

static enum zcontract_err validate(const zfs_stand *s)
{
    if (!s || !s->trees || !positive(s->width_m) || !positive(s->depth_m) ||
        !(s->year_fraction >= 0 && s->year_fraction < 1))
        return ZCONTRACT_INVALID_ARG;
    if (!s->capacity || s->capacity > SIZE_MAX / sizeof(zfs_tree) || s->count > s->capacity)
        return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < s->count; ++i)
        if (!tree_valid(s, &s->trees[i]))
            return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zfs_init(zfs_stand *s, zfs_tree *trees, size_t capacity,
                            double width_m, double depth_m, uint64_t seed)
{
    if (!s || !trees || !positive(width_m) || !positive(depth_m))
        return ZCONTRACT_INVALID_ARG;
    if (!capacity || capacity > SIZE_MAX / sizeof(zfs_tree))
        return ZCONTRACT_CAPACITY;
    *s = (zfs_stand){.trees = trees, .capacity = capacity, .width_m = width_m,
                     .depth_m = depth_m, .seed = seed};
    return ZCONTRACT_OK;
}

enum zcontract_err zfs_plant(zfs_stand *s, const zfs_tree *tree)
{
    enum zcontract_err err = validate(s);
    if (err != ZCONTRACT_OK)
        return err;
    if (!tree || !tree_valid(s, tree))
        return ZCONTRACT_INVALID_ARG;
    if (s->count == s->capacity)
        return ZCONTRACT_CAPACITY;
    s->trees[s->count++] = *tree;
    return ZCONTRACT_OK;
}

static double segment(double angle)
{
    if (angle < 0.01) {
        double square = angle * angle;
        return (2.0 / 3.0) * angle * square * (1 - square / 5);
    }
    return angle - sin(angle)*cos(angle);
}

/* Intersection area as a fraction of the receiving disk. Scale the lens
 * calculation by the receiver radius to keep the extinction coefficient
 * comparable for large crowns and small seedlings. */
static double overlap(double distance, double receiver, double blocker)
{
    double small = fmin(receiver, blocker), large = fmax(receiver, blocker);
    double gap = distance - large;
    if (gap >= small)
        return 0;
    double ratio = small / receiver;
    if (gap <= -small)
        return ratio * ratio;
    double lens_ratio = small / large;
    /* At extreme radius ratios the larger circle is locally a straight edge. */
    double along = gap/small;
    if (lens_ratio > 0x1p-24)
        along = 0.5 * (distance/small + ((small-large)/distance) * (1 + large/small));
    along = fmax(-1, fmin(1, along));
    double chord = sqrt(fmax(0, 1 - along*along));
    double area = segment(atan2(chord, along));
    if (lens_ratio > 0x1p-24) {
        double other = distance/large - along*lens_ratio;
        double angle = atan2(chord*lens_ratio, other);
        area += segment(angle) / (lens_ratio*lens_ratio);
    }
    return ratio * ratio * fmin(1, area / pi);
}

static double light_at(const zfs_stand *s, double x, double z, double height, double radius)
{
    double depth = 0;
    for (size_t i = 0; i < s->count; ++i) {
        const zfs_tree *t = &s->trees[i];
        if (!t->alive || t->height_m <= height)
            continue;
        double reach = radius + t->crown_radius_m;
        double dx = t->x - x, dz = t->z - z;
        if (fabs(dx) > reach || fabs(dz) > reach)
            continue;
        depth += guilds[t->species_id].extinction *
                 overlap(hypot(dx, dz), radius, t->crown_radius_m);
    }
    return exp(-depth);
}

enum zcontract_err zfs_light_at(const zfs_stand *s, double x, double z,
                               double height_m, double radius_m, double *out_light)
{
    enum zcontract_err err = validate(s);
    if (err != ZCONTRACT_OK)
        return err;
    if (!out_light || !inside(s, x, z) || !isfinite(height_m) || height_m < 0 ||
        !positive(radius_m))
        return ZCONTRACT_INVALID_ARG;
    *out_light = light_at(s, x, z, height_m, radius_m);
    return ZCONTRACT_OK;
}

static void kill_tree(zfs_tree *t, zfs_wood wood)
{
    t->alive = false;
    t->wood = wood;
    t->vigor = 0;
    t->light = 0;
    t->deadwood_yr = 0;
}

static double grow(double size, double cap, double rate)
{
    if (size >= cap)
        return size;
    double gain = -expm1(-rate * (0.18 + 0.82 * (size / cap)));
    return fmin(nextafter(cap, 0), size + (cap - size) * gain);
}

static void grow_tree(zfs_tree *t, double climate, double dt)
{
    if (!t->alive) {
        t->deadwood_yr += dt;
        if (t->deadwood_yr >= 8)
            t->wood = ZFS_FALLEN_LOG;
        return;
    }
    const zfs_species *g = &guilds[t->species_id];
    t->age_yr += dt;
    double support = fmin(climate / 0.35, t->light / g->shade_limit);
    double change = fmin(0.09, (support - 1) * 0.20);
    t->vigor = fmin(1, t->vigor + change * dt);
    if (t->vigor <= 0.05 || t->age_yr >= g->lifespan_yr) {
        kill_tree(t, ZFS_SNAG);
        return;
    }

    double exposure = fmin(1, t->light / g->preferred_light);
    if (t->species_id == ZFS_UNDERSTORY_SHRUB)
        exposure *= 1 - 0.4 * fmax(0, t->light - g->preferred_light);
    double rate = g->growth_rate * climate * exposure * t->vigor * dt;
    t->height_m = grow(t->height_m, g->max_height_m, rate);
    double stage = sqrt(t->height_m / g->max_height_m);
    t->crown_radius_m = grow(t->crown_radius_m, g->max_crown_radius_m * stage, rate);
    t->dbh_m = grow(t->dbh_m, g->max_dbh_m * stage, rate * 0.7);
}

static void advance_growth(zfs_stand *s, double climate, double dt)
{
    for (size_t i = 0; i < s->count; ++i) {
        zfs_tree *t = &s->trees[i];
        if (t->alive)
            t->light = light_at(s, t->x, t->z, t->height_m, t->crown_radius_m);
    }
    for (size_t i = 0; i < s->count; ++i)
        grow_tree(&s->trees[i], climate, dt);
}

static uint64_t mix(uint64_t n)
{
    n = (n ^ (n >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)) * UINT64_C(0x94d049bb133111eb);
    return n ^ (n >> 31);
}

static double draw(uint64_t n)
{
    return (double)(mix(n) >> 11) * 0x1p-53;
}

static bool stem_space(const zfs_stand *s, double x, double z)
{
    for (size_t i = 0; i < s->count; ++i) {
        const zfs_tree *t = &s->trees[i];
        if (t->alive && hypot(t->x - x, t->z - z) < 1.4)
            return false;
    }
    return true;
}

static void recruit(zfs_stand *s, const zfs_tree *parent, uint64_t n, double climate)
{
    const zfs_species *g = &guilds[parent->species_id];
    double angle = 2*pi * draw(n);
    double distance = 2 + (g->dispersal_m - 2) * sqrt(draw(n + 1));
    double x = parent->x + distance * cos(angle);
    double z = parent->z + distance * sin(angle);
    if (!inside(s, x, z) || draw(n + 2) >= climate * parent->vigor || !stem_space(s, x, z))
        return;

    double light = light_at(s, x, z, 0.35, sample_radius);
    if (light < fmax(0.12, g->shade_limit * 1.5))
        return;
    s->trees[s->count++] = (zfs_tree){.x = x, .z = z, .height_m = 0.35,
        .crown_radius_m = 0.16, .dbh_m = 0.012, .vigor = 0.8, .light = light,
        .species_id = parent->species_id, .alive = true};
}

static void finish_year(zfs_stand *s, double climate)
{
    size_t retained = 0;
    for (size_t i = 0; i < s->count; ++i) {
        if (s->trees[i].deadwood_yr < 38)
            s->trees[retained++] = s->trees[i];
    }
    s->count = retained;
    uint64_t annual_seed = mix(s->seed ^ mix(++s->year));
    for (size_t i = 0; i < retained && s->count < s->capacity; ++i) {
        const zfs_tree *parent = &s->trees[i];
        const zfs_species *g = &guilds[parent->species_id];
        if (!parent->alive || parent->age_yr < g->maturity_yr ||
            parent->height_m < 0.16 * g->max_height_m)
            continue;
        uint64_t key = annual_seed ^ mix((uint64_t)i);
        unsigned attempts = parent->species_id == ZFS_PIONEER_PINE ? 6 : 2;
        for (unsigned j = 0; j < attempts && s->count < s->capacity; ++j)
            recruit(s, parent, key + 3*j, climate);
    }
}

enum zcontract_err zfs_step_year(zfs_stand *s, double moisture, double temperature, double dt)
{
    enum zcontract_err err = validate(s);
    if (err != ZCONTRACT_OK)
        return err;
    if (!unit(moisture) || !unit(temperature) || !(dt > 0 && dt <= 1000))
        return ZCONTRACT_INVALID_ARG;
    unsigned years = (unsigned)dt;
    double part = dt - years;
    double until = 1 - s->year_fraction;
    double remainder = fmin(nextafter(1, 0), s->year_fraction + part);
    /* Subtract the larger fraction first so the year-boundary comparison
       stays exact even when one fraction is smaller than a rounding unit. */
    double larger = fmax(part, s->year_fraction);
    double smaller = fmin(part, s->year_fraction);
    double past_boundary = smaller - (1 - larger);
    if (past_boundary >= 0) {
        ++years;
        remainder = past_boundary;
    }
    if (years > UINT64_MAX - s->year)
        return ZCONTRACT_OVERFLOW;

    double climate = sqrt(moisture) * temperature;
    if (!years) {
        advance_growth(s, climate, dt);
        s->year_fraction = remainder;
        return ZCONTRACT_OK;
    }
    advance_growth(s, climate, until);
    finish_year(s, climate);
    for (unsigned i = 1; i < years; ++i) {
        advance_growth(s, climate, 1);
        finish_year(s, climate);
    }
    s->year_fraction = remainder;
    if (remainder > 0)
        advance_growth(s, climate, remainder);
    return ZCONTRACT_OK;
}

static enum zcontract_err disturb(zfs_stand *s, double x, double z, double radius,
                                  double intensity, zfs_wood wood)
{
    enum zcontract_err err = validate(s);
    if (err != ZCONTRACT_OK)
        return err;
    if (!isfinite(x) || !isfinite(z) || !positive(radius) || !unit(intensity))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < s->count; ++i) {
        zfs_tree *t = &s->trees[i];
        if (!t->alive || hypot(t->x - x, t->z - z) > radius)
            continue;
        double risk = intensity * guilds[t->species_id].fire_susceptibility;
        if (intensity == 1 || draw(s->seed ^ mix(s->year) ^ mix((uint64_t)i)) < risk)
            kill_tree(t, wood);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zfs_clear_circle(zfs_stand *s, double x, double z, double radius)
{
    return disturb(s, x, z, radius, 1, ZFS_FALLEN_LOG);
}

enum zcontract_err zfs_fire_event(zfs_stand *s, double x, double z, double radius,
                                 double intensity)
{
    return disturb(s, x, z, radius, intensity, ZFS_SNAG);
}
