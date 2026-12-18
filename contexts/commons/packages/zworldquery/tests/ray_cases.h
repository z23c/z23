/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDQUERY_RAY_CASES_H
#define ZWORLDQUERY_RAY_CASES_H

/* Enumerate intersections with all six faces and keep the earliest point
 * contained by the other face pairs. No slab interval or grid is used. */
static double ray_time(struct zcol_aabb b, struct zcol_vec3 origin,
                       struct zcol_vec3 delta)
{
    double lo[] = {b.min.x, b.min.y, b.min.z};
    double hi[] = {b.max.x, b.max.y, b.max.z};
    double o[] = {origin.x, origin.y, origin.z};
    double d[] = {delta.x, delta.y, delta.z};
    if (distance2(b, o[0], o[1], o[2]) == 0)
        return 0;
    double first = INFINITY;
    for (unsigned axis = 0; axis < 3; ++axis) {
        if (d[axis] == 0)
            continue;
        for (unsigned face = 0; face < 2; ++face) {
            unsigned u = (axis + 1) % 3, v = (axis + 2) % 3;
            double t = ((face ? hi[axis] : lo[axis]) - o[axis]) / d[axis];
            double p = o[u] + t * d[u], q = o[v] + t * d[v];
            if (t >= 0 && t <= 1 && p >= lo[u] && p <= hi[u] &&
                q >= lo[v] && q <= hi[v] && t < first)
                first = t;
        }
    }
    return first;
}

static bool ray_before(struct zwq_ray_hit a, struct zwq_ray_hit b)
{
    return a.t < b.t || (a.t == b.t && a.handle < b.handle);
}

static size_t ray_oracle(struct zcol_vec3 o, struct zcol_vec3 d, struct zwq_filter f,
                         struct zwq_ray_hit want[ENTITIES])
{
    size_t count = 0;
    for (unsigned i = 0; i < ENTITIES; ++i) {
        if (!accepted(i, f))
            continue;
        double t = ray_time(model[i].box, o, d);
        if (!isfinite(t))
            continue;
        struct zwq_ray_hit hit = {.handle = model[i].handle, .t = (float)t, .tag = i};
        size_t at = count++;
        while (at > 0 && ray_before(hit, want[at - 1])) {
            want[at] = want[at - 1];
            --at;
        }
        want[at] = hit;
    }
    return count;
}

static int check_ray(struct zcol_vec3 o, struct zcol_vec3 d, struct zwq_filter f)
{
    struct zwq_ray_hit want[ENTITIES], got[ENTITIES], closest;
    size_t count, expected_count = ray_oracle(o, d, f, want);
    CHECK(zwq_raycast(&index, o, d, f, &closest, got, ENTITIES, &count) == ZCONTRACT_OK);
    CHECK(count == expected_count);
    CHECK(closest.handle == (count ? want[0].handle : 0));
    for (size_t i = 0; i < count; ++i) {
        CHECK(got[i].handle == want[i].handle);
        CHECK(got[i].tag == want[i].tag);
        CHECK(fabs(got[i].t - want[i].t) < 1e-6);
    }
    CHECK(zwq_raycast(&index, o, d, f, &closest, NULL, 0, NULL) == ZCONTRACT_OK);
    CHECK(closest.handle == (count ? want[0].handle : 0));
    if (count)
        CHECK(fabs(closest.t - want[0].t) < 1e-6);
    return 0;
}

static int test_ray_and_move(void)
{
    struct zwq_filter f = {.required_mask = RAYABLE};
    struct zcol_vec3 origin = {-5, 2, 5}, delta = {50, 0, 0};
    CHECK(check_ray(origin, delta, f) == 0);
    CHECK(check_ray((struct zcol_vec3){-2, 1, 3}, (struct zcol_vec3){40, 0, 28},
                    (struct zwq_filter){0}) == 0);
    CHECK(check_ray((struct zcol_vec3){-2, 12, 3}, (struct zcol_vec3){40, 0, 28},
                    (struct zwq_filter){0}) == 0);

    struct zcol_aabb old = model[121].box;
    model[121].box = (struct zcol_aabb){{60, 0, 35}, {61, 5, 36}};
    CHECK(zwq_update(&index, model[121].handle, model[121].box, model[121].mask,
                     model[121].layers, 121) == ZCONTRACT_OK);
    size_t count;
    f.required_mask = TARGET;
    CHECK(zwq_query_aabb(&index, old, f, actual, ENTITY_CAP, &count) == ZCONTRACT_OK);
    CHECK(count == 0);
    CHECK(zwq_query_aabb(&index, model[121].box, f, actual, ENTITY_CAP, &count) == ZCONTRACT_OK);
    CHECK(count == 1 && actual[0].handle == handle(121));
    return 0;
}

static int test_negative_flat_ray(void)
{
    struct zcol_aabb flat = {{10, 1, 4}, {11, 1, 6}};
    model[120].box = flat;
    CHECK(zwq_update(&index, handle(120), flat, model[120].mask, model[120].layers,
                     120) == ZCONTRACT_OK);
    struct zcol_vec3 origin = {30, 1, 5}, delta = {-50, 0, 0};
    struct zwq_filter filter = {.required_mask = RAYABLE};
    struct zwq_ray_hit hit;
    CHECK(check_ray(origin, delta, filter) == 0);
    CHECK(zwq_raycast(&index, origin, delta, filter, &hit, NULL, 0, NULL) == ZCONTRACT_OK);
    CHECK(hit.handle == handle(120) && fabs(hit.t - 0.38f) < 1e-6);
    CHECK(hit.hit_normal.x == 1 && hit.hit_normal.y == 0 && hit.hit_normal.z == 0);
    CHECK(fabs(hit.hit_point.x - 11) < 1e-6 && hit.hit_point.y == 1 && hit.hit_point.z == 5);
    CHECK(check_ray((struct zcol_vec3){30, 2, 5}, delta, filter) == 0);
    return 0;
}

#endif
