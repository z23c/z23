/* SPDX-License-Identifier: Apache-2.0 */
#include "zacoustics/zacoustics.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>

static zaco_room living(void)
{
    zaco_room r = {.size = {5, 4, 3}, .air_per_m = {{.0001, .0003, .001, .01}}};
    for (unsigned i = 0; i < 4; ++i) assert(zaco_preset(ZACO_WOOD_PANEL, &r.face[i]));
    assert(zaco_preset(ZACO_CARPET, &r.face[4]));
    assert(zaco_preset(ZACO_DRYWALL, &r.face[5]));
    return r;
}

static void reverb(void)
{
    zaco_room r = living();
    zaco_spectrum s;
    assert(zaco_rt60(&r, &s));
    for (unsigned i = 0; i < 4; ++i) {
        double mean = (54 * r.face[0].band[i] + 20 * r.face[4].band[i] +
                       20 * r.face[5].band[i]) / 94;
        double expected = .161 * 60 / (-94 * log(1 - mean) + 240 * r.air_per_m.band[i]);
        assert(fabs(s.band[i] - expected) < 1e-6);
    }
    assert(s.band[1] < .6);
    r.air_per_m.band[0] = DBL_MAX;
    assert(zaco_rt60(&r, &s) && s.band[0] == (.161 / 4) / DBL_MAX);
    r = living();
    r.size = (zaco_point){40, 20, 10};
    for (unsigned i = 0; i < 6; ++i) assert(zaco_preset(ZACO_CERAMIC_TILE, &r.face[i]));
    assert(zaco_rt60(&r, &s));
    double expected = .161 * 8000 / (-2800 * log(.99) + 32000 * .0003);
    assert(fabs(s.band[1] - expected) < 1e-6 && s.band[1] > 2.5);
    assert(zaco_preset(ZACO_WATER_SURFACE, &r.face[4]));
    assert(zaco_preset(ZACO_CONCRETE_WET, &r.face[5]));
    assert(zaco_rt60(&r, &s) && s.band[1] > 2.5);
}

static void first_order(const zaco_response *result, const zaco_room *r)
{
    const zaco_point expected[] = {
        {-1, 1, 1}, {9, 1, 1}, {1, -1, 1}, {1, 7, 1}, {1, 1, -1}, {1, 1, 5}
    };
    const double squared[] = {18, 38, 14, 30, 14, 14};
    for (unsigned face = 0; face < 6; ++face) {
        zaco_point q = expected[face];
        unsigned matches = 0;
        for (size_t i = 1; i < result->count; ++i) {
            const zaco_tap *t = &result->taps[i];
            zaco_point p = t->image;
            if (p.x != q.x || p.y != q.y || p.z != q.z) continue;
            ++matches;
            double distance = sqrt(squared[face]);
            assert(t->order == 1);
            assert(fabs(t->delay_s - distance / 343) < 1e-14);
            for (unsigned k = 0; k < 4; ++k) {
                double g = t->gain_4band[k];
                assert(g > 0 && g < result->taps[0].gain_4band[k]);
                assert(fabs(g - (1 - r->face[face].band[k]) / distance) < 1e-14);
            }
        }
        assert(matches == 1);
    }
}

static void second_order(const zaco_response *response);

static void images(void)
{
    zaco_room r = living();
    zaco_point a = {1, 1, 1}, b = {3, 2, 2};
    zaco_response result;
    assert(zaco_reflections(&r, a, b, 0, &result) && result.count == 1);
    assert(zaco_reflections(&r, a, b, 1, &result) && result.count == 7);
    first_order(&result, &r);
    assert(zaco_reflections(&r, a, b, 2, &result) && result.count == 25);
    const zaco_tap *t = result.taps;
    assert(t->order == 0 && fabs(t->delay_s - sqrt(6) / 343) < 1e-14);
    assert(fabs(t->gain_4band[0] - 1 / sqrt(6)) < 1e-14);
    second_order(&result);
}

static void second_order(const zaco_response *response)
{
    const zaco_tap *t = response->taps;
    unsigned first = 0, parallel = 0, corner = 0;
    for (size_t i = 1; i < response->count; ++i) {
        assert(t[i].delay_s > t->delay_s && t[i].delay_s >= t[i-1].delay_s);
        zaco_point p = t[i].image;
        for (size_t j = 0; j < i; ++j) {
            zaco_point q = t[j].image;
            assert(q.x != p.x || q.y != p.y || q.z != p.z);
        }
        if (t[i].order == 1) ++first;
        if (p.x == 11 && p.y == 1 && p.z == 1) {
            ++parallel;
            assert(fabs(t[i].delay_s - sqrt(66) / 343) < 1e-14);
        }
        if (p.x == -1 && p.z == -1) {
            ++corner;
            assert(fabs(t[i].gain_4band[1] - .90 * .43 / sqrt(26)) < 1e-14);
        }
    }
    assert(first == 6 && parallel == 1 && corner == 1);
}

static void doorway(void)
{
    zaco_portal d = {-1, 1, 0, 3, 1, {{.08, .04, .02, .01}}};
    zaco_point a = {-1, 0, 1}, b = {1, 0, 1};
    zaco_path p = {.distance_m = 42};
    assert(zaco_propagate(&d, a, b, &p) && p.bend_rad == 0 && p.distance_m == 2);
    for (unsigned i = 0; i < 4; ++i) assert(p.gain.band[i] == 1);
    a.y = b.y = 2;
    assert(zaco_propagate(&d, a, b, &p));
    assert(fabs(p.distance_m - 2 * sqrt(2)) < 1e-14);
    assert(fabs(p.bend_rad - acos(0)) < 1e-14);
    for (unsigned i = 1; i < 4; ++i) assert(p.gain.band[i] < p.gain.band[i-1]);
    double open = p.gain.band[3];
    d.aperture = .5;
    assert(zaco_propagate(&d, a, b, &p) && p.gain.band[3] == .5 * (open + .01));
    d.aperture = 0;
    assert(zaco_propagate(&d, a, b, &p));
    for (unsigned i = 0; i < 4; ++i) assert(p.gain.band[i] == d.wall_gain.band[i]);
    d.aperture = 1;
    b.y = 3;
    b.z = 2;
    assert(zaco_propagate(&d, a, b, &p));
    assert(fabs(p.crossing.z - (1 + sqrt(2) / (sqrt(2) + sqrt(5)))) < 1e-14);
    a.z = b.z = 4;
    assert(zaco_propagate(&d, b, a, &p) && p.crossing.y == 1 && p.crossing.z == 3);
}

static void invalid(void)
{
    zaco_room r = living();
    zaco_spectrum s = {{42}};
    zaco_response response = {.count = 8};
    zaco_point a = {1, 1, 1}, b = {2, 2, 2};
    assert(!zaco_rt60(&r, &r.face[1]));
    assert(!zaco_reflections(&r, a, a, 2, &response));
    assert(!zaco_reflections(&r, a, b, 3, &response));
    assert(!zaco_preset((zaco_material)99, &s));
    double bad[] = {NAN, INFINITY, -1, 1, 1.01};
    for (unsigned i = 0; i < 5; ++i) {
        r.face[3].band[1] = bad[i];
        assert(!zaco_rt60(&r, &s));
        assert(!zaco_reflections(&r, a, b, 1, &response));
    }
    r = living();
    zaco_room lossless = {.size = {5, 4, 3}};
    assert(!zaco_rt60(&lossless, &s));
    r.size.x = 0;
    assert(!zaco_rt60(&r, &s));
    r.size.x = -1;
    assert(!zaco_rt60(&r, &s));
    r = living();
    r.air_per_m.band[0] = INFINITY;
    assert(!zaco_rt60(&r, &s));
    assert(s.band[0] == 42 && response.count == 8);
    zaco_portal d = {-1, 1, 0, 3, NAN, {{0}}};
    zaco_path p = {.distance_m = 42};
    a.x = -1;
    assert(!zaco_propagate(&d, a, b, &p));
    d.aperture = 1;
    b.y = INFINITY;
    assert(!zaco_propagate(&d, a, b, &p));
    assert(p.distance_m == 42);
}

static void fingerprint(void)
{
    double values[] = {1, -0.0, 343};
    uint64_t h;
    assert(zaco_digest(values, 3, &h) && h == UINT64_C(0x140512aa5d6efa45));
    assert(!zaco_digest(values, 3, (uint64_t *)(void *)(values + 1)));
    values[2] = NAN;
    assert(!zaco_digest(values, 3, &h) && h == UINT64_C(0x140512aa5d6efa45));
}

int main(void)
{
    reverb();
    images();
    doorway();
    invalid();
    fingerprint();
    puts("zacoustics qualification passed");
    return 0;
}
