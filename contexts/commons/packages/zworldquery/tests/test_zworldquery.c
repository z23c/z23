/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "FAIL %d %s\n", __LINE__, #expr); return 1; } } while (0)
#define GOLDEN UINT64_C(0xd3990ddb8c484394)

struct specimen {
    zcontract_handle handle;
    struct zcol_aabb box;
    uint64_t mask;
    uint32_t layers;
};

static zwq_index index;
static struct zwq_entity entity_store[ENTITY_CAP];
static struct zwq_cell_link links[LINK_CAP];
static struct zwq_bucket buckets[BUCKETS], handle_buckets[BUCKETS];
static struct specimen model[ENTITIES];
static struct zwq_hit actual[ENTITY_CAP], expected[ENTITY_CAP];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value)
{
    digest = (digest ^ value) * UINT64_C(1099511628211);
}

static int setup(double cell_size)
{
    struct zwq_config config = {
        .cell_size = cell_size, .entities = entity_store, .links = links,
        .buckets = buckets, .handle_buckets = handle_buckets,
        .entity_capacity = ENTITY_CAP, .link_capacity = LINK_CAP,
        .bucket_count = BUCKETS, .handle_bucket_count = BUCKETS
    };
    CHECK(zwq_init(&index, &config) == ZCONTRACT_OK);
    for (unsigned n = 0; n < ENTITIES; ++n) {
        unsigned i = n * 73u % ENTITIES;
        model[i].handle = handle(i);
        entity(i, &model[i].box, &model[i].mask, &model[i].layers);
        CHECK(zwq_register(&index, model[i].handle, model[i].box, model[i].mask,
                           model[i].layers, i) == ZCONTRACT_OK);
    }
    CHECK(zwq_entity_count(&index) == ENTITIES);
    return 0;
}

static int accepted(unsigned i, struct zwq_filter f)
{
    return (model[i].mask & f.required_mask) == f.required_mask &&
           !(model[i].mask & f.excluded_mask) &&
           (!f.layer_mask || (model[i].layers & f.layer_mask));
}

static double distance2(struct zcol_aabb b, double x, double y, double z)
{
    double dx = x < b.min.x ? b.min.x - x : x > b.max.x ? x - b.max.x : 0;
    double dy = y < b.min.y ? b.min.y - y : y > b.max.y ? y - b.max.y : 0;
    double dz = z < b.min.z ? b.min.z - z : z > b.max.z ? z - b.max.z : 0;
    return dx * dx + dy * dy + dz * dz;
}

static int before(struct zwq_hit a, struct zwq_hit b)
{
    return a.distance2 < b.distance2 ||
           (a.distance2 == b.distance2 && a.handle < b.handle);
}

static void offer(struct zwq_hit *out, size_t capacity, size_t *count,
                  struct zwq_hit hit)
{
    size_t at = *count;
    if (at == capacity) {
        if (!before(hit, out[at - 1]))
            return;
        --at;
    }
    while (at && before(hit, out[at - 1])) {
        out[at] = out[at - 1];
        --at;
    }
    out[at] = hit;
    if (*count < capacity)
        ++*count;
}

static void oracle_hit(unsigned i, double x, double y, double z, size_t *count)
{
    offer(expected, ENTITY_CAP, count,
          (struct zwq_hit){model[i].handle, distance2(model[i].box, x, y, z), i});
}

static int compare(size_t got, size_t want)
{
    CHECK(got == want);
    for (size_t i = 0; i < got; ++i) {
        CHECK(actual[i].handle == expected[i].handle);
        CHECK(fabs(actual[i].distance2 - expected[i].distance2) < 1e-9);
        CHECK(actual[i].tag == expected[i].tag);
        for (size_t j = i + 1; j < got; ++j)
            CHECK(actual[i].handle != actual[j].handle);
    }
    return 0;
}

static size_t oracle_components(struct zwq_filter f)
{
    size_t count = 0;
    for (unsigned i = 0; i < ENTITIES; ++i)
        if (accepted(i, f))
            offer(expected, ENTITY_CAP, &count,
                  (struct zwq_hit){model[i].handle, 0, i});
    return count;
}

static size_t oracle_box(struct zcol_aabb b, struct zwq_filter f)
{
    size_t count = 0;
    double x = b.min.x + 0.5 * ((double)b.max.x - b.min.x);
    double y = b.min.y + 0.5 * ((double)b.max.y - b.min.y);
    double z = b.min.z + 0.5 * ((double)b.max.z - b.min.z);
    for (unsigned i = 0; i < ENTITIES; ++i) {
        struct zcol_aabb a = model[i].box;
        int overlap = a.min.x <= b.max.x && b.min.x <= a.max.x &&
                      a.min.y <= b.max.y && b.min.y <= a.max.y &&
                      a.min.z <= b.max.z && b.min.z <= a.max.z;
        if (accepted(i, f) && overlap)
            oracle_hit(i, x, y, z, &count);
    }
    return count;
}

static size_t oracle_sphere(struct zcol_sphere s, struct zwq_filter f)
{
    size_t count = 0;
    double r2 = (double)s.radius * s.radius;
    for (unsigned i = 0; i < ENTITIES; ++i)
        if (accepted(i, f) &&
            distance2(model[i].box, s.center.x, s.center.y, s.center.z) <= r2)
            oracle_hit(i, s.center.x, s.center.y, s.center.z, &count);
    return count;
}

static int test_components(void)
{
    struct zwq_filter f = {.required_mask = VEHICLE | INTERACTABLE,
                           .excluded_mask = DESTROYED};
    size_t want = oracle_components(f), got = 0;
    CHECK(zwq_query_components(&index, f, actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
    CHECK(compare(got, want) == 0);
    f.layer_mask = 2;
    want = oracle_components(f);
    CHECK(zwq_query_components(&index, f, actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
    return compare(got, want);
}

static int test_overlaps(void)
{
    struct zwq_filter f = {.excluded_mask = DESTROYED, .layer_mask = 1 | 2 | 4};
    struct zcol_aabb box = {{-5, -1, -5}, {35, 12, 35}};
    size_t want = oracle_box(box, f), got = 0;
    CHECK(zwq_query_aabb(&index, box, f, actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
    CHECK(compare(got, want) == 0);
    struct zcol_sphere sphere = {{17, 3, 18}, 16.5f};
    want = oracle_sphere(sphere, f);
    CHECK(zwq_query_sphere(&index, sphere, f, actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
    CHECK(compare(got, want) == 0);
    zcell_coord cell;
    CHECK(zwq_cell_coord(&index, (struct zcol_vec3){5, 1, 5}, &cell) == ZCONTRACT_OK);
    CHECK(zwq_query_cell(&index, cell, f, actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
    struct zcol_aabb cell_box = {{0, 0, 0}, {10, 10, 10}};
    want = oracle_box(cell_box, f);
    /* Cell ordering uses the same reference as this cell-centered box. */
    for (size_t i = 0; i < want; ++i) {
        unsigned id = (unsigned)(expected[i].handle & 0xffffffffu) - 1;
        expected[i].distance2 = distance2(model[id].box, 5, 5, 5);
    }
    for (size_t i = 0; i < want; ++i)
        for (size_t j = i + 1; j < want; ++j)
            if (before(expected[j], expected[i])) {
                struct zwq_hit swap = expected[i];
                expected[i] = expected[j];
                expected[j] = swap;
            }
    return compare(got, want);
}

static int test_nearest(void)
{
    struct zcol_sphere sphere = {{16, 2, 16}, 35};
    struct zwq_filter f = {.excluded_mask = DESTROYED};
    size_t total = oracle_sphere(sphere, f), got = 0;
    CHECK(total > 17);
    CHECK(zwq_query_nearest(&index, sphere.center, sphere.radius, f,
                            actual, 17, &got) == ZCONTRACT_OK);
    return compare(got, 17);
}

#include "contract_cases.h"
#include "ray_cases.h"

static int test_demo_digest(void)
{
    struct zwq_filter all = {0};
    struct zcol_aabb area = {{-5, -1, -5}, {35, 12, 35}};
    size_t count;
    CHECK(zwq_query_aabb(&index, area, all, actual, ENTITY_CAP, &count) == ZCONTRACT_OK);
    CHECK(compare(count, oracle_box(area, all)) == 0);
    mix(count);
    for (size_t i = 0; i < count; ++i)
        mix(actual[i].handle);

    struct zcol_sphere sphere = {{16, 2, 16}, 35};
    CHECK(oracle_sphere(sphere, all) >= 8);
    CHECK(zwq_query_nearest(&index, sphere.center, sphere.radius, all, actual,
                            8, &count) == ZCONTRACT_OK);
    CHECK(compare(count, 8) == 0);
    for (size_t i = 0; i < count; ++i)
        mix(actual[i].handle);

    struct zwq_ray_hit closest, hits[4];
    struct zwq_filter ray = {.required_mask = RAYABLE};
    CHECK(zwq_raycast(&index, (struct zcol_vec3){-5, 2, 5},
                      (struct zcol_vec3){50, 0, 0}, ray, &closest, hits, 4, &count) ==
          ZCONTRACT_OK);
    CHECK(closest.handle == handle(120) && count == 2);
    CHECK(hits[0].handle == handle(120) && hits[1].handle == handle(121));
    CHECK(fabs(closest.t - 0.3f) < 1e-6 && closest.hit_normal.x == -1);
    mix(closest.handle);
    return 0;
}

static struct zwq_frustum view(void)
{
    return (struct zwq_frustum){
        .planes = {
            {{1, 0, 1}, 0}, {{-1, 0, 1}, 0}, {{0, 1, 0.5f}, 0},
            {{0, -1, 0.5f}, 0}, {{0, 0, 1}, -1}, {{0, 0, -1}, 45}
        }
    };
}

static bool view_oracle(struct zcol_aabb b)
{
    /* Known fixture vertices at z=1 and z=45 give the envelope analytically.
     * Enumerate corners to test each named half-space independently. */
    if (b.min.x > 45 || b.max.x < -45 || b.min.y > 22.5 || b.max.y < -22.5)
        return false;
    unsigned sides = 0;
    for (unsigned corner = 0; corner < 8; ++corner) {
        double x = (corner & 1) ? b.max.x : b.min.x;
        double y = (corner & 2) ? b.max.y : b.min.y;
        double z = (corner & 4) ? b.max.z : b.min.z;
        sides |= (unsigned)(x >= -z) << 0;
        sides |= (unsigned)(x <= z) << 1;
        sides |= (unsigned)(y >= -z / 2) << 2;
        sides |= (unsigned)(y <= z / 2) << 3;
        sides |= (unsigned)(z >= 1) << 4;
        sides |= (unsigned)(z <= 45) << 5;
    }
    return sides == 63;
}

static int test_frustum(void)
{
    const double sizes[] = {10, 64};
    for (unsigned trial = 0; trial < sizeof sizes / sizeof *sizes; ++trial) {
        CHECK(setup(sizes[trial]) == 0);
        /* This box passes all six plane tests and shares a coarse cell with
         * the frustum, but is separated from the frustum's envelope. */
        struct zcol_aabb b = {{60, 0, 44}, {61, 1, 75}};
        model[125].box = b;
        CHECK(zwq_update(&index, handle(125), b, model[125].mask,
                         model[125].layers, 125) == ZCONTRACT_OK);
        size_t want = 0, got;
        for (unsigned i = 0; i < ENTITIES; ++i)
            if (view_oracle(model[i].box))
                oracle_hit(i, 0, 0, 0, &want);
        CHECK(zwq_query_frustum(&index, view(), (struct zwq_filter){0},
                                actual, ENTITY_CAP, &got) == ZCONTRACT_OK);
        CHECK(compare(got, want) == 0);
        for (size_t i = 0; i < got; ++i)
            CHECK(actual[i].handle != handle(122) && actual[i].handle != handle(125));
    }
    return 0;
}

static int test_invalid_frustums(void)
{
    struct zwq_frustum f = {.planes = {
        {{1, 0, 0}, 0}, {{1, 0, 0}, 0},
        {{0, 1, 0}, 0}, {{0, -1, 0}, 1},
        {{0, 0, 1}, 0}, {{0, 0, -1}, 1}
    }};
    struct zwq_filter filter = {0};
    size_t count = 77;
    actual[0].handle = 12345;
    CHECK(zwq_query_frustum(&index, f, filter, actual, 1, &count) == ZCONTRACT_INVALID_ARG);
    f.planes[1].normal.x = -1; /* Bounded with zero volume. */
    CHECK(zwq_query_frustum(&index, f, filter, actual, 1, &count) == ZCONTRACT_INVALID_ARG);
    f.planes[1].offset = -1; /* Bounded normals with an empty intersection. */
    CHECK(zwq_query_frustum(&index, f, filter, actual, 1, &count) == ZCONTRACT_INVALID_ARG);
    f = view();
    f.planes[2].normal = (struct zcol_vec3){0};
    CHECK(zwq_query_frustum(&index, f, filter, actual, 1, &count) == ZCONTRACT_INVALID_ARG);
    CHECK(count == 77 && actual[0].handle == 12345);
    return 0;
}

static int test_tie_fixture(void)
{
    struct zcol_aabb b = {{15, 1, 15}, {16, 3, 16}};
    for (unsigned i = 123; i <= 124; ++i) {
        model[i].box = b;
        model[i].mask = PROP | INTERACTABLE;
        model[i].layers = 4;
        CHECK(zwq_update(&index, handle(i), b, model[i].mask, 4, i) == ZCONTRACT_OK);
    }
    return 0;
}

static int test_frustum_vertex_contact(void)
{
    /* These three planes meet at (1,1,1) and have a diagonally dominant
     * system whose inverse gives x <= 1 throughout the frustum. */
    struct zwq_frustum f = {.planes = {
        {{-8444101, 855924, 657919}, 6930258}, {{8444101, -855924, -657919}, -5930258},
        {{338763, -6081265, 890597}, 4851905}, {{-338763, 6081265, -890597}, -3851905},
        {{604860, 22500, -6574813}, 5947453}, {{-604860, -22500, 6574813}, -4947453}
    }};
    struct zwq_config config = {
        .entities = entity_store, .links = links,
        .buckets = buckets, .handle_buckets = handle_buckets,
        .entity_capacity = ENTITY_CAP, .link_capacity = LINK_CAP,
        .bucket_count = BUCKETS, .handle_bucket_count = BUCKETS
    };
    struct zcol_aabb point = {{1, 1, 1}, {1, 1, 1}};
    for (unsigned i = 1; i <= 2; ++i) {
        config.cell_size = i;
        CHECK(zwq_init(&index, &config) == ZCONTRACT_OK);
        CHECK(zwq_register(&index, handle(0), point, 0, 0, 0) == ZCONTRACT_OK);
        size_t count;
        CHECK(zwq_query_frustum(&index, f, (struct zwq_filter){0}, actual,
                                ENTITY_CAP, &count) == ZCONTRACT_OK);
        CHECK(count == 1 && actual[0].handle == handle(0));
    }
    return 0;
}

int main(void)
{
    CHECK(setup(10) == 0);
    CHECK(test_demo_digest() == 0);
    CHECK(test_tie_fixture() == 0);
    CHECK(test_components() == 0);
    CHECK(test_overlaps() == 0);
    CHECK(test_nearest() == 0);
    CHECK(test_ray_and_move() == 0);
    CHECK(test_negative_flat_ray() == 0);
    CHECK(test_frustum() == 0);
    CHECK(test_invalid_frustums() == 0);
    CHECK(test_invalid() == 0);
    CHECK(test_capacity_and_reuse() == 0);
    CHECK(test_frustum_vertex_contact() == 0);
    printf("%016" PRIx64 "\n", digest);
    if (digest != GOLDEN) {
        fprintf(stderr, "golden=%016" PRIx64 "\n", digest);
        return 1;
    }
    return 0;
}
