/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <zlightgrid/zlightgrid.h>

enum { N = 1024, C = 16 * 9 * 20 };
static zlg_grid g;
static zlg_view view = {16, 9, 20, 1, 256, 1, 0.6};
static zlg_cell cells[C];
static uint32_t ids[C * 128];
static zlg_light lights[N];
static const zlg_vec ray = {0, 0, 1};
static double random_unit(void) {
    static uint32_t state = 599;
    state = 1664525u * state + 1013904223u;
    return state / 4294967296.0;
}
static zlg_vec point(void) {
    double z = exp2(8 * random_unit());
    double x = (2 * random_unit() - 1) * z;
    double y = (2 * random_unit() - 1) * z * 0.6;
    return (zlg_vec){x, y, z};
}
static double lux(size_t i, zlg_vec p) {
    zlg_sample s;
    assert(zlg_evaluate(lights + i, p, ray, 0.5, &s));
    return s.illuminance;
}
static size_t compare(zlg_vec p, size_t n) {
    const zlg_cell *c = zlg_lookup(&g, p);
    assert(c);
    bool seen[N] = {0};
    double sum = 0, reference = 0;
    size_t hits = 0;
    for (size_t j = 0; j < c->count; j++) {
        uint32_t i = ids[c->offset + j];
        assert(i < n);
        if (j)
            assert(ids[c->offset + j - 1] < i);
        double value = lux(i, p);
        seen[i] = value > 0;
        sum += value;
    }
    for (size_t i = 0; i < n; i++) {
        double value = lux(i, p);
        assert(seen[i] == (value > 0));
        reference += value;
        hits += seen[i];
    }
    assert(fabs(sum - reference) < 1e-11);
    return hits;
}
static void oracle(size_t n, bool city) {
    for (size_t i = 0; i < n; i++) {
        zlg_vec p = point();
        if (city)
            p = (zlg_vec){(i % 2 ? 1 : -1) * 6.0, 2, 10 + 0.24 * i};
        lights[i] = (zlg_light){.type = i % 2 ? ZLG_SPOT : ZLG_POINT,
                                .position = p,
                                .axis = {0, -1, 0},
                                .outer_cos = 0.6,
                                .inner_cos = 0.9,
                                .lumens = 700,
                                .softening = 0.1,
                                .range = city ? 5 : 2 + random_unit() * 3};
    }
    assert(zlg_build(&g, view, cells, C, N));
    assert(zlg_assign(&g, lights, n, ids, C * 128));
    uint64_t digest = zlg_digest(&g);
    assert(zlg_assign(&g, lights, n, ids, g.used));
    assert(digest == zlg_digest(&g));
    size_t hits = 0;
    for (int i = 0; i < 1000; i++)
        hits += compare(point(), n);
    assert(hits);
    double mean = (double)g.used / C;
    printf("%zu lights: %zu contributions, %.4f candidates/cell, %016" PRIx64 "\n", n, hits, mean,
           digest);
    if (city)
        assert(mean < 0.1 * n);
}
static void physical(void) {
    double last = zlg_attenuation(0, 2, 0.5);
    assert(last == 4);
    for (int i = 1; i <= 10000; i++) {
        double v = zlg_attenuation(2.0 * i / 10000, 2, 0.5);
        assert(isfinite(v) && v < last);
        last = v;
    }
    assert(last == 0 && zlg_attenuation(3, 2, 0.5) == 0);
    assert(zlg_attenuation(2 - 1e-7, 2, 0.5) / 1e-7 < 1e-6);
    assert(zlg_attenuation(1, 2, 0.5) == 0.703125);
    zlg_light l = {.type = ZLG_SPOT,
                   .axis = ray,
                   .range = 2,
                   .softening = 0.5,
                   .lumens = acos(-1),
                   .inner_cos = 1,
                   .outer_cos = 0};
    zlg_sample s;
    assert(zlg_evaluate(&l, ray, ray, 0.5, &s) && s.illuminance == 0.703125);
    assert(zlg_evaluate(&l, (zlg_vec){1, 0, 0}, ray, 0.5, &s) && s.illuminance == 0);
    assert(zlg_evaluate(&l, (zlg_vec){sqrt(0.75), 0, 0.5}, ray, 0.5, &s));
    assert(fabs(s.illuminance - 0.3515625) < 1e-14);
    l.type = ZLG_SPHERE;
    l.radius = 0.5;
    l.lumens *= 4;
    assert(zlg_evaluate(&l, (zlg_vec){1, 0, 0}, ray, 0.5, &s));
    assert(s.representative.x == 0.5 && s.specular_scale == 0.25 && s.illuminance == 0.703125);
}
static void boundaries(void) {
    zlg_view v = {2, 2, 2, 1, 4, 1, 1};
    zlg_light tube = {.type = ZLG_TUBE,
                      .position = {-5, 0, 2},
                      .end = {5, 0, 2},
                      .radius = 0.1,
                      .range = 0.25,
                      .softening = 0.01,
                      .lumens = 1};
    lights[0] = tube;
    assert(zlg_build(&g, v, cells, C, 1));
    assert(zlg_assign(&g, lights, 1, ids, 8));
    assert(zlg_lookup(&g, (zlg_vec){0, 0, 2}) == cells + 7);
    assert(zlg_lookup(&g, (zlg_vec){4, 4, 4}) == cells + 7);
    assert(zlg_lookup(&g, (zlg_vec){-1, -1, 1}) == cells);
    assert(!zlg_lookup(&g, (zlg_vec){NAN, 0, 1}));
    assert(compare((zlg_vec){2, 0, 2}, 1) == 1);
    assert(zlg_digest(&g) == UINT64_C(0xb1e6661a7b774ea4));
    ids[0] = 99;
    assert(!zlg_assign(&g, lights, 1, ids, 7) && ids[0] == 99);
    assert(!zlg_lookup(&g, ray) && !zlg_digest(&g));
    assert(!zlg_assign(&g, lights, 2, ids, 8));
    tube.range = INFINITY;
    assert(!zlg_assign(&g, &tube, 1, ids, 8));
    tube.range = NAN;
    zlg_sample s;
    assert(!zlg_evaluate(&tube, ray, ray, 1, &s) && s.illuminance == 0);
    assert(zlg_assign(&g, NULL, 0, NULL, 0));
    assert(!zlg_build(&g, v, cells, 7, 1));
    v.near_z = 0;
    assert(!zlg_build(&g, v, cells, C, 1));
    v.near_z = v.far_z;
    assert(!zlg_build(&g, v, cells, C, 1));
    v.near_z = NAN;
    assert(!zlg_build(&g, v, cells, C, 1));
}
static void area_oracle(void) {
    for (size_t i = 0; i < 256; i++) {
        zlg_vec p = point();
        zlg_vec end = {p.x + 2, p.y - 1, p.z + 3};
        lights[i] = (zlg_light){.type = i % 2 ? ZLG_SPHERE : ZLG_TUBE,
                                .position = p,
                                .end = end,
                                .range = 3,
                                .softening = 0.1,
                                .radius = 0.3,
                                .lumens = 100};
    }
    assert(zlg_build(&g, view, cells, C, N));
    assert(zlg_assign(&g, lights, 256, ids, C * 128));
    size_t hits = 0;
    for (int i = 0; i < 1000; i++)
        hits += compare(point(), 256);
    assert(hits);
}
static void tiled(void) {
    zlg_view v = {8, 1, 1, 1, 2, 1, 1};
    lights[0] = (zlg_light){.type = ZLG_SPOT,
                            .position = {0, 0, 1},
                            .axis = {1, 0, 0},
                            .range = 4,
                            .softening = 0.1,
                            .inner_cos = 1,
                            .outer_cos = 0.7,
                            .lumens = 80};
    lights[1] = (zlg_light){.type = ZLG_SPHERE,
                            .position = {-1, 0, 1},
                            .radius = 0.1,
                            .range = 0.5,
                            .softening = 0.1,
                            .lumens = 80};
    assert(zlg_build(&g, v, cells, C, 2));
    assert(zlg_assign(&g, lights, 2, ids, 16));
    assert(cells[0].count == 1 && ids[0] == 1);
    assert(compare((zlg_vec){-1, 0, 1}, 2) == 1);
    assert(compare((zlg_vec){1, 0, 1}, 2) == 1);
    lights[1].type = ZLG_TUBE;
    lights[1].position.x = 1e30;
    lights[1].end = (zlg_vec){1, 0, 2};
    assert(zlg_assign(&g, lights, 2, ids, 16));
    assert(lux(1, lights[1].end) > 0);
    assert(compare((zlg_vec){1.75, 0, 2}, 2) == 2);
}
int main(void) {
    physical();
    boundaries();
    oracle(512, false);
    oracle(1024, true);
    tiled();
    area_oracle();
    return 0;
}
