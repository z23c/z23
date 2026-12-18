// SPDX-License-Identifier: Apache-2.0
#include "zrestir/zrestir.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 1000, TRIALS = 50000 };
static const zrs_surface flat = {.normal = {0, 0, 1}, .depth = 1, .diffuse = 1};
typedef struct { double sum, square; } stats;

static void record(stats *s, double v)
{
    assert(isfinite(v));
    s->sum += v;
    s->square += v * v;
}

static double variance(stats s, double reference)
{
    double mean = s.sum / TRIALS;
    double error = fabs(mean / reference - 1);
    double v = s.square / TRIALS - mean * mean;
    printf("mean %.8g relative error %.6g variance %.8g\n", mean, error, v);
    assert(error < 0.015 && v >= 0);
    return v;
}

static double estimate(zrs_reservoir r)
{
    return r.W * r.target;
}

static void core(void)
{
    zrs_reservoir a = {}, b = {};
    zrs_reservoir_update(&a, (zrs_sample){.id = 1}, 1, 0);
    zrs_reservoir_update(&a, (zrs_sample){.id = 2}, 3, 0.74);
    zrs_reservoir_update(&a, (zrs_sample){}, 0, 0);
    zrs_finish(&a, 3);
    assert(a.y.id == 2 && a.M == 3 && a.w_sum == 4);
    for (int i = 0; i < 100; ++i)
        zrs_reservoir_update(&b, (zrs_sample){.id = 4}, 2, 0.5);
    zrs_finish(&b, 2);
    // Receiver contributes 4 * 5/3 and capped history contributes 20 * 5.
    for (int i = 0; i < 2; ++i) {
        zrs_reservoir merged = a;
        zrs_reservoir_merge(&merged, &b, 5, i ? 0.99 : 0);
        assert(merged.M == 23 && merged.y.id == (i ? 2u : 4u));
        assert(merged.target == 5 && fabs(merged.w_sum - 320.0 / 3) < 1e-13);
        assert(fabs(estimate(merged) - 320.0 / 69) < 1e-14);
    }
    b = (zrs_reservoir){.M = 1, .target = 1e308, .W = 1e-308, .w_sum = 1};
    a = b;
    zrs_pair(&a, &b, b.y, b.target, 1, b.target, 1, 0);
    assert(fabs(estimate(a) - 1) < 1e-14);
    a = b;
    zrs_pair(&a, &b, b.y, b.target, 0.5, b.target, 2, 0);
    assert(fabs(estimate(a) - 4.0 / 3) < 1e-14);
    a.M = UINT32_MAX;
    uint64_t h = zrs_digest(&a);
    zrs_pair(&a, &b, b.y, b.target, 1, b.target, 1, 0);
    assert(h == zrs_digest(&a));
    a = b;
    a.W = b.W = 1;
    a.w_sum = b.w_sum = 1e308;
    h = zrs_digest(&a);
    zrs_pair(&a, &b, b.y, b.target, 1, b.target, 1, 0);
    assert(h == zrs_digest(&a));
}

static void empty_receiver(void)
{
    zrs_reservoir a = {}, b = {.M = 40, .target = 2, .w_sum = 240, .W = 3};
    zrs_sample shifted = {.id = 7, .visible_pos = {1, 0, 0}};
    zrs_pair(&a, &b, shifted, 0, 0, 5, 0, 0);
    assert(a.M == 0);
    zrs_pair(&a, &b, shifted, 0, 0, 5, 0.5, 0.999);
    assert(a.M == 20 && a.y.id == 7 && a.y.visible_pos.x == 1);
    assert(a.target == 5 && a.w_sum == 150 && estimate(a) == 7.5);
}

static void direct(void)
{
    zrs_light lights[N];
    double total = 0;
    for (int i = 0; i < N; ++i) {
        lights[i] = (zrs_light){{0, 0, 1}, 1 + i};
        total += i + 1;
    }
    zrs_scene scene = {lights, N};
    uint64_t rng = 73;
    uint64_t digest = 0;
    stats uniform = {}, ris = {}, temporal = {}, spatial = {};
    for (int t = 0; t < TRIALS; ++t) {
        record(&uniform, N * lights[(int)(N * zrs_random(&rng))].emission);
        zrs_pixel pixels[9];
        for (int i = 0; i < 9; ++i)
            pixels[i] = (zrs_pixel){flat, zrs_di_initial(flat, scene, 16, &rng)};
        zrs_frame frame = {pixels, 3, 3, scene};
        zrs_pixel p = {flat, zrs_di_initial(flat, scene, 16, &rng)};
        record(&ris, estimate(p.res));
        zrs_di_temporal(&p, scene, frame, 1, 1, &rng);
        record(&temporal, estimate(p.res));
        zrs_di_spatial(&p, frame, 1, 1, 1, &rng);
        assert(p.res.M == 112);
        record(&spatial, estimate(p.res));
        digest ^= zrs_digest(&p.res);
    }
    assert(digest == UINT64_C(0x40f939a96a4a2df4));
    printf("digest %016" PRIx64 "\n", digest);
    double base = variance(uniform, total);
    double first = variance(ris, total);
    double second = variance(temporal, total);
    double last = variance(spatial, total);
    assert(base >= 10 * first && first > second && second > last);
}

static bool visible(void *ctx, zrs_vec from, zrs_vec to)
{
    ++*(int *)ctx;
    return to.z > from.z;
}

static void dynamic(void)
{
    zrs_light old[] = {{{0, 0, 1}, 7}, {{0, 0, 2}, 0}};
    zrs_light now[] = {{{0, 0, 2}, 4}, {{0, 0, 1}, 8}, {{0, 0, 1}, 1}};
    zrs_scene a = {old, 2}, b = {now, 3};
    zrs_pixel q = {.surface = flat};
    zrs_frame f = {&q, 1, 1, a};
    uint64_t rng = 99;
    stats s = {};
    for (int i = 0; i < TRIALS; ++i) {
        q.res = zrs_di_initial(flat, a, 4, &rng);
        zrs_pixel p = {flat, zrs_di_initial(flat, b, 4, &rng)};
        zrs_di_temporal(&p, b, f, 0.25, 0, &rng);
        assert(p.res.y.sample_pos.z == now[p.res.y.id].pos.z);
        record(&s, estimate(p.res));
    }
    variance(s, 10);
    zrs_pixel p = {flat, zrs_di_initial(flat, b, 8, &rng)};
    uint64_t before = zrs_digest(&p.res);
    zrs_di_temporal(&p, b, f, -1, 0, &rng);
    q.surface.depth = 2;
    zrs_di_temporal(&p, b, f, 0, 0, &rng);
    q.surface.depth = 1;
    q.surface.normal.z = -1;
    zrs_di_temporal(&p, b, f, 0, 0, &rng);
    assert(before == zrs_digest(&p.res));
    int calls = 0;
    zrs_visibility cache = {};
    assert(zrs_di_shade(&p.res, &cache, 0, nullptr, nullptr) == estimate(p.res));
    assert(!cache.known);
    for (int i = 0; i < 4; ++i)
        assert(zrs_di_shade(&p.res, &cache, i / 2, visible, &calls) == estimate(p.res));
    assert(calls == 2);
}

static bool blocked(void *ctx, zrs_vec from, zrs_vec to)
{
    ++*(int *)ctx;
    return from.z > to.z;
}

static void occlusion(void)
{
    zrs_sample hit = {.sample_pos = {0, 0, 1}, .sample_normal = {0, 0, -1}, .radiance = 1};
    zrs_surface other = flat;
    other.pos.x = 1;
    zrs_pixel p = {flat, zrs_gi_initial(flat, hit, 0.5)};
    hit.sample_pos.x = 1;
    hit.radiance = 9;
    zrs_pixel q = {other, zrs_gi_initial(other, hit, 0.5)};
    int calls = 0;
    zrs_gi_reuse(&p, &q, 0, blocked, &calls);
    assert(calls == 2 && estimate(p.res) == 2 && p.res.y.sample_pos.x == 0);
}

static void selection(void)
{
    uint64_t rng = 17;
    int selected = 0;
    for (int i = 0; i < TRIALS; ++i) {
        zrs_reservoir r = {};
        zrs_reservoir_update(&r, (zrs_sample){.id = 1}, 1, zrs_random(&rng));
        zrs_reservoir_update(&r, (zrs_sample){.id = 2}, 3, zrs_random(&rng));
        selected += r.y.id == 2;
    }
    assert(fabs((double)selected / TRIALS - 0.75) < 0.01);
}

static void indirect(void)
{
    zrs_sample hit = {.sample_pos = {0, 0, 1}, .sample_normal = {0, 0, -1}, .radiance = 1};
    assert(fabs(zrs_jacobian(hit, (zrs_vec){1, 0, 0}) - 1 / sqrt(8)) < 1e-14);
    assert(zrs_jacobian(hit, hit.sample_pos) == 0);
    assert(zrs_jacobian(hit, (zrs_vec){1, 0, 1}) == 0);
    assert(zrs_jacobian(hit, (zrs_vec){0, 0, 0.99999}) == 1e6);
    assert(zrs_jacobian(hit, (zrs_vec){0, 0, -9999}) == 1e-6);
    assert(zrs_jacobian(hit, (zrs_vec){0, 0, NAN}) == 0);
    zrs_surface other = flat;
    other.pos.x = 1;
    other.glossy = 2;
    other.reflection.z = 1;
    // Two equal area elements. Each has probability 1/2, so the
    // directional PDF is 1/(2 * projected solid angle per area).
    double sum = 0;
    for (int i = 0; i < 2; ++i) {
        for (int j = 0; j < 2; ++j) {
            hit.sample_pos.x = i;
            zrs_pixel p = {flat, zrs_gi_initial(flat, hit, i ? sqrt(2) : 0.5)};
            hit.sample_pos.x = j;
            zrs_pixel q = {other, zrs_gi_initial(other, hit, j ? 0.5 : sqrt(2))};
            zrs_gi_reuse(&p, &q, 0, nullptr, nullptr);
            assert(p.res.M == 2 && p.res.y.visible_pos.x == 0);
            sum += estimate(p.res) / 4;
        }
    }
    printf("indirect %.16g\n", sum);
    assert(fabs(sum - 1.25) < 1e-13);
}

int main(void)
{
    core();
    empty_receiver();
    selection();
    occlusion();
    direct();
    dynamic();
    indirect();
    return 0;
}
