/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zquest/zquest.h"
#include <math.h>

static bool finite3(const float v[3])
{
    return isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

static bool zone_valid(const zqst_zone *z)
{
    if (!finite3(z->center))
        return false;
    if (z->shape == ZQST_SPHERE)
        return isfinite(z->radius) && z->radius > 0;
    return z->shape == ZQST_BOX && finite3(z->half) && z->half[0] > 0 &&
           z->half[1] > 0 && z->half[2] > 0;
}

/* Boundaries count as inside. The bounds are compared directly, so a huge
   center and extent keep the side they cancel on (c - h == 0 exactly when
   c == h). Double cannot overflow: the sphere sum is below 2^260. */
static bool axis_within(float p, float c, float h)
{
    return (double)p >= (double)c - (double)h &&
           (double)p <= (double)c + (double)h;
}

static bool box_contains(const float c[3], const float h[3], const float p[3])
{
    return axis_within(p[0], c[0], h[0]) && axis_within(p[1], c[1], h[1]) &&
           axis_within(p[2], c[2], h[2]);
}

/* The bounding box rejects first; the norm settles the interior. */
static bool sphere_contains(const float c[3], float r, const float p[3])
{
    if (!box_contains(c, (const float[3]){r, r, r}, p))
        return false;
    double sum = 0;
    for (unsigned i = 0; i < 3; ++i) {
        double d = (double)p[i] - (double)c[i];
        sum += d * d;
    }
    return sum <= (double)r * r;
}

static bool contains(const zqst_zone *z, const float p[3])
{
    if (z->shape == ZQST_BOX)
        return box_contains(z->center, z->half, p);
    return sphere_contains(z->center, z->radius, p);
}

bool zqst_zone_add(zqst_zones *zones, const zqst_zone *zone, uint32_t *id)
{
    if (!zones || !zone || !id || zones->count >= ZQST_ZONES || !zone_valid(zone))
        return false;
    *id = zones->count;
    zones->zone[zones->count++] = *zone;
    return true;
}

static bool zones_valid(const zqst_zones *zones)
{
    if (!zones || zones->count > ZQST_ZONES)
        return false;
    for (uint32_t i = 0; i < zones->count; ++i)
        if (!zone_valid(&zones->zone[i]))
            return false;
    return true;
}

bool zqst_zones_update(const zqst_zones *zones, zqst_tracker *tracker,
                       const float position[3], zqst_event *events,
                       uint32_t *count)
{
    if (!tracker || !position || !events || !count || !zones_valid(zones) ||
        !finite3(position))
        return false;
    uint32_t inside = 0, n = 0;
    for (uint32_t i = 0; i < zones->count; ++i) {
        uint32_t bit = UINT32_C(1) << i;
        bool was = tracker->inside & bit;
        bool is = contains(&zones->zone[i], position);
        if (is)
            inside |= bit;
        if (!was && !is)
            continue;
        zqst_edge edge = !was ? ZQST_ENTER : is ? ZQST_STAY : ZQST_EXIT;
        events[n++] = (zqst_event){i, zones->zone[i].tag, edge};
    }
    tracker->inside = inside;
    *count = n;
    return true;
}
