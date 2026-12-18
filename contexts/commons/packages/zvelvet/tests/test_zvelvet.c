/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvelvet/zvelvet.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static const zvelvet_vec white = {1, 1, 1};
static const zvelvet_cloth cloth = {
    .diffuse = {1, 1, 1}, .warp = {1, 1, 1}, .weft = {1, 1, 1},
    .sheen = {1, 1, 1}, .alpha_u = 0.32, .alpha_v = 0.65,
    .warp_fraction = 0.7, .yarn_fraction = 0.6
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t q = (uint64_t)llround(x * 1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)q) * UINT64_C(1099511628211);
        q >>= 8;
    }
}

static zvelvet_vec ray(double mu, double phi)
{
    double r = sqrt(1 - mu * mu);
    return (zvelvet_vec){r * cos(phi), r * sin(phi), mu};
}

static void normalization(double r)
{
    double sum = 0;
    for (int k = 0; k < 4096; ++k) {
        double s = (k + 0.5) / 4096;
        sum += zvelvet_charlie(s, r) * s;
    }
    assert(fabs(sum * (2 * pi / 4096) - 1) < 1e-3);
    record(sum / 4096);
}

static void velvet_normalization(double r)
{
    enum { n = 65536 };
    double sum = 0;
    for (int k = 0; k < n; ++k) {
        double s = (k + 0.5) / n;
        sum += zvelvet_ashikhmin(s, r) * s;
    }
    double integral = sum * (2 * pi / n);
    assert(fabs(integral - 1) < 1e-4);
    record(integral);
}

static void close_rgb(zvelvet_vec a, zvelvet_vec b)
{
    assert(fabs(a.x - b.x) < 1e-12);
    assert(fabs(a.y - b.y) < 1e-12);
    assert(fabs(a.z - b.z) < 1e-12);
}

static void reciprocity(const zvelvet_layer *l, zvelvet_cloth m)
{
    for (int k = 0; k < 100; ++k) {
        zvelvet_vec i = ray((k + 0.5) / 100, k * 2.4);
        zvelvet_vec o = ray(((37*k) % 100 + 0.5) / 100, k * 1.7);
        zvelvet_vec a, b;
        assert(zvelvet_eval(l, &m, &i, &o, &a));
        assert(zvelvet_eval(l, &m, &o, &i, &b));
        close_rgb(a, b);
        record(a.x);
        record(a.y);
        record(a.z);
    }
}

static void weave(const zvelvet_layer *l)
{
    zvelvet_cloth m = cloth;
    m.sheen = (zvelvet_vec){0};
    m.warp = (zvelvet_vec){1, 0, 0};
    m.weft = (zvelvet_vec){0, 1, 0};
    m.warp_fraction = 0.5;
    m.yarn_fraction = 1;
    reciprocity(l, m);
    zvelvet_vec n = {0, 0, 1}, u = {0.8, 0, 0.6}, v = {0, 0.8, 0.6}, a, b;
    assert(zvelvet_eval(l, &m, &n, &u, &a));
    assert(zvelvet_eval(l, &m, &n, &v, &b));
    assert(a.x < a.y && a.z == 0);
    close_rgb(a, (zvelvet_vec){b.y, b.x, 0});
    assert(zvelvet_eval(l, &m, &n, &n, &a));
    assert(fabs(a.x - 1 / (8 * pi * m.alpha_u * m.alpha_v)) < 1e-12);
}

/* Midpoints in outgoing cosine and azimuth, independent of layer preparation. */
static double furnace(const zvelvet_layer *l, const zvelvet_cloth *m, zvelvet_vec view)
{
    enum { n = 64 };
    double sum = 0;
    for (int j = 0; j < n; ++j) {
        double mu = (j + 0.5) / n;
        for (int k = 0; k < 2*n; ++k) {
            zvelvet_vec light = ray(mu, pi * (k + 0.5) / n), value;
            assert(zvelvet_eval(l, m, &view, &light, &value));
            assert(value.x >= 0 && value.x == value.y && value.y == value.z);
            sum += value.x * mu;
        }
    }
    double energy = sum * pi / (n * n);
    assert(energy > 0 && energy <= 1);
    record(energy);
    return energy;
}

static void grazing_charlie(void)
{
    const double r = 0.01, mu = 0.01;
    zvelvet_layer l;
    assert(zvelvet_prepare(&l, ZVELVET_CHARLIE, r));
    double projected = mu * (1 + zvelvet_lambda(mu, r));
    assert(projected > 1);
    double reserved = zvelvet_albedo_bound(&l, mu);
    zvelvet_vec view = ray(mu, 0);
    zvelvet_cloth m = cloth;
    m.yarn_fraction = 0;
    m.diffuse = (zvelvet_vec){0};
    double delivered = furnace(&l, &m, view);
    /* The scale must fit the budget even without the excess masking. */
    assert(delivered * projected <= reserved);
    assert(delivered <= reserved && reserved <= 1);
    assert(delivered + (1 - reserved) <= 1);
    m.diffuse = white;
    assert(furnace(&l, &m, view) <= 1);
    view = ray(DBL_TRUE_MIN, 0);
    m.diffuse = (zvelvet_vec){0};
    assert(furnace(&l, &m, view) <= zvelvet_albedo_bound(&l, view.z));
}

static void angles(zvelvet_lobe lobe, double r)
{
    zvelvet_layer l;
    assert(zvelvet_prepare(&l, lobe, r));
    zvelvet_cloth fibers = cloth;
    fibers.diffuse = (zvelvet_vec){0};
    fibers.yarn_fraction = 0;
    reciprocity(&l, fibers);
    reciprocity(&l, cloth);
    double previous = -1;
    const double cosines[] = {1, 0.85, 0.7, 0.5, 0.3, 0.15, 0.1, 0.075, 0.05, 0.03, 0.02, 0.015, 0.01, 0.005, 0.001, 1e-8};
    for (size_t j = 0; j < sizeof cosines / sizeof *cosines; ++j) {
        double mu = cosines[j];
        zvelvet_vec view = ray(mu, j * 0.73);
        double e = furnace(&l, &fibers, view);
        assert(e <= zvelvet_albedo_bound(&l, mu));
        assert(e > previous);
        previous = e;
        zvelvet_cloth woven = cloth;
        woven.alpha_u = 0.16 + 0.84 * r;
        woven.alpha_v = 1 - 0.75 * r;
        furnace(&l, &woven, view);
        zvelvet_cloth mixed = cloth;
        mixed.sheen = (zvelvet_vec){0.45, 0.45, 0.45};
        mixed.yarn_fraction = 0;
        furnace(&l, &mixed, view);
    }
}

static void attenuation(const zvelvet_layer *l)
{
    zvelvet_cloth m = cloth;
    m.yarn_fraction = 0;
    m.sheen = (zvelvet_vec){0.2, 0.8, 0.1};
    zvelvet_vec a = ray(0.6, 0.2), b = ray(0.9, 1.1), full, top;
    assert(zvelvet_eval(l, &m, &a, &b, &full));
    m.diffuse = (zvelvet_vec){0};
    assert(zvelvet_eval(l, &m, &a, &b, &top));
    double e = fmax(zvelvet_albedo_bound(l, a.z), zvelvet_albedo_bound(l, b.z));
    double base = (1 - 0.8 * e) / pi;
    close_rgb(full, (zvelvet_vec){base + top.x, base + top.y, base + top.z});
}

static void guards(zvelvet_layer *l)
{
    zvelvet_vec n = {0, 0, 1}, out = white;
    assert(!zvelvet_prepare(NULL, ZVELVET_CHARLIE, 1));
    assert(!zvelvet_prepare(l, ZVELVET_CHARLIE, NAN));
    assert(!zvelvet_prepare(l, (zvelvet_lobe)7, 1));
    assert(!zvelvet_eval(NULL, &cloth, &n, &n, &out));
    assert(!zvelvet_eval(l, NULL, &n, &n, &out));
    assert(!zvelvet_eval(l, &cloth, NULL, &n, &out));
    assert(!zvelvet_eval(l, &cloth, &n, NULL, &out));
    assert(!zvelvet_eval(l, &cloth, &n, &n, NULL));
    zvelvet_vec bad[] = {{DBL_MAX, 0, 1}, {0, NAN, 1}, {0, 0, 0}, {0, 0, -1}, {1, 1, 1}};
    for (size_t j = 0; j < sizeof bad / sizeof *bad; ++j)
        assert(!zvelvet_eval(l, &cloth, &bad[j], &n, &out));
    zvelvet_cloth m = cloth;
    m.warp.x = INFINITY;
    assert(!zvelvet_eval(l, &m, &n, &n, &out));
    close_rgb(out, white);
    assert(zvelvet_eval(l, &cloth, &n, &n, &out));
    assert(zvelvet_eval(l, &cloth, &n, &n, &n));
    close_rgb(n, out);
}

int main(void)
{
    assert(zvelvet_charlie(0, 0.5) == 0);
    assert(fabs(zvelvet_charlie(0.5, 0.5) - 0.5 / pi) < 1e-14);
    assert(zvelvet_charlie(DBL_MAX, 1) == 0);
    assert(zvelvet_lambda(NAN, 0.1) == 0);
    assert(fabs(zvelvet_lambda(0.25, 0.5) - 2.576695757602721) < 1e-12);
    assert(fabs(zvelvet_lambda(0.75, 0.5) - 0.3457493723370394) < 1e-12);
    assert(fabs(zvelvet_lambda(0, 1) / exp(21.5473 - 4.32054) - 1) < 1e-12);
    zvelvet_layer layer;
    assert(zvelvet_prepare(&layer, ZVELVET_CHARLIE, 0.5));
    guards(&layer);
    weave(&layer);
    attenuation(&layer);
    grazing_charlie();
    velvet_normalization(0.01);
    angles(ZVELVET_CHARLIE, 0.01);
    angles(ZVELVET_ASHIKHMIN, 0.01);
    for (int k = 1; k <= 10; ++k) {
        double r = k / 10.0;
        normalization(r);
        velvet_normalization(r);
        angles(ZVELVET_CHARLIE, r);
        angles(ZVELVET_ASHIKHMIN, r);
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
