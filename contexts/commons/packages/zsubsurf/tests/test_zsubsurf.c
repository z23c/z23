/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsubsurf/zsubsurf.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t v = (uint64_t)llround(x * 1e7);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (v & 255)) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void disk(zs_rgb d)
{
    zs_rgb a = {{0.83, 0.65, 0.41}}, sum = {0};
    double step = 48 * d.c[0] / 120000;
    for (int i = 0; i < 120000; ++i) {
        double r = (i + 0.5) * step;
        zs_rgb rd;
        assert(zs_diffusion(r, &a, &d, &rd));
        for (int k = 0; k < 3; ++k)
            sum.c[k] += 2 * pi * r * step * rd.c[k];
    }
    for (int k = 0; k < 3; ++k) {
        assert(fabs(sum.c[k] - a.c[k]) < 1e-4);
        record(sum.c[k]);
    }
}

static void inversion(void)
{
    for (int i = 0; i <= 1000; ++i) {
        double u = i == 1000 ? nextafter(1, 0) : i / 1000.0;
        double d = zs_dermis_mm.c[i % 3], c, p;
        zs_sample s;
        assert(zs_sample_radius(u, d, &s));
        assert(zs_cdf(s.radius, d, &c) && fabs(c - u) < 1e-9);
        double x = s.radius / d;
        assert(fabs(c - (1 - (exp(-x) + 3 * exp(-x / 3)) / 4)) < 1e-14);
        assert(zs_pdf(s.radius, d, &p) && p == s.pdf);
        assert(fabs(p - (exp(-x) + exp(-x / 3)) / (4 * d)) < 1e-14);
        record(s.radius);
    }
}

static void hair_energy(zs_fiber f, double ti)
{
    zs_scattering s;
    double m[3] = {0}, n[3] = {0}, energy = 0;
    const int count = 16384;
    for (int i = 0; i < count; ++i) {
        double u = (i + 0.5) / count, to = pi * (u - 0.5);
        assert(zs_hair(&f, ti, to, 2 * pi * u, &s));
        for (int p = 0; p < 3; ++p) {
            assert(s.longitudinal[p] >= 0 && s.azimuthal[p] >= 0);
            assert(s.lobe[p].c[0] >= 0);
            m[p] += s.longitudinal[p] * cos(to) * pi / count;
            n[p] += s.azimuthal[p] * 2 * pi / count;
        }
    }
    for (int p = 0; p < 3; ++p) {
        assert(fabs(m[p] - 1) < 1e-6 && fabs(n[p] - 1) < 1e-6);
        energy += m[p] * n[p] * s.attenuation[p].c[0];
    }
    double F = s.attenuation[0].c[0];
    assert(energy <= 1 && fabs(energy - (1 - (1 - F) * F * F)) < 1e-6);
    record(energy);
}

static void pigments(zs_fiber f, bool red)
{
    zs_scattering s, prev;
    assert(zs_hair(&f, 0, 0, pi, &prev));
    assert(fabs(prev.attenuation[0].c[0] - pow(0.55 / 2.55, 2)) < 1e-14);
    for (int i = 1; i <= 10; ++i) {
        if (red) f.pheomelanin = i / 10.0;
        else f.eumelanin = i / 10.0;
        assert(zs_hair(&f, 0, 0, pi, &s));
        for (int k = 0; k < 3; ++k) {
            assert(s.total.c[k] >= 0 && s.total.c[k] < prev.total.c[k]);
            for (int p = 1; p <= 2; ++p)
                assert(s.attenuation[p].c[k] < prev.attenuation[p].c[k]);
            record(s.total.c[k]);
        }
        prev = s;
    }
}

static void skin(double ci)
{
    zs_skin_response s;
    double sum = 0;
    for (int i = 0; i < 100000; ++i) {
        double ch = (i + 0.5) / 100000;
        assert(zs_skin(ci, ch, 0.04, 0.7, 0.2, 0.6, &s));
        assert(s.narrow >= 0 && s.broad >= 0);
        sum += (s.narrow + s.broad) * 2 * pi * ch / 100000;
    }
    assert(fabs(s.transmission - 0.96 * (1 - pow(1 - ci, 5))) < 1e-14);
    assert(fabs(sum + s.transmission - 1) < 1e-7);
    record(sum);
}

static void hemisphere(double ci)
{
    double sum = 0;
    zs_skin_response s;
    for (int i = 0; i < 256; ++i) {
        double co = (i + 0.5) / 256;
        for (int j = 0; j < 512; ++j) {
            double phi = 2 * pi * (j + 0.5) / 512;
            double dot = ci * co + sqrt((1 - ci * ci) * (1 - co * co)) * cos(phi);
            double ch = (ci + co) / sqrt(2 + 2 * dot);
            assert(zs_skin_brdf(ci, co, ch, 0.04, 0.7, 0.2, 0.6, &s));
            sum += (s.narrow + s.broad) * co * 2 * pi / (256 * 512);
        }
    }
    assert(sum > 0 && sum + s.transmission <= 1);
    record(sum);
}

static void guards(void)
{
    zs_rgb a = {{1, 1, 1}}, r;
    assert(!zs_diffusion(0, &a, &a, &r));
    assert(!zs_diffusion(1, NULL, &a, &r));
    assert(!zs_diffusion(DBL_TRUE_MIN, &a, &a, &r));
    assert(zs_diffusion(1, &a, &a, &r));
    assert(zs_diffusion(1, &a, &a, &a) && a.c[2] == r.c[2]);
    zs_sample s = {3, 4};
    assert(!zs_sample_radius(0.9, DBL_MAX, &s) && s.radius == 3);
    assert(!zs_sample_radius(1, 1, &s));
    assert(!zs_sample_radius(NAN, 1, &s));
    assert(!zs_pdf(1, 1, NULL) && !zs_cdf(1, NAN, &s.pdf));
    zs_fiber f = {0, 0.3, 0.4, 0, 0, 0};
    zs_scattering b;
    assert(!zs_hair(&f, NAN, 0, 0, &b));
    assert(!zs_hair(NULL, 0, 0, 0, &b));
    assert(!zs_hair(&f, 0, 0, 0, NULL));
    f.eumelanin = DBL_MAX;
    assert(!zs_hair(&f, 0, 0, 0, &b));
    zs_skin_response t;
    assert(!zs_skin(1, 1, NAN, 0, 0.1, 1, &t));
    assert(!zs_skin(1, 1, 1, 0, 0.1, DBL_MAX, &t));
    assert(!zs_skin(1, 1, 1, 0, 0.1, 1, NULL));
}

int main(void)
{
    disk(zs_dermis_mm);
    disk(zs_epidermis_mm);
    inversion();
    zs_fiber f = {0.04, 0.32, 0.35, 0, 0, 0};
    pigments(f, false);
    pigments(f, true);
    hair_energy(f, 0);
    f.offset = 0.6;
    hair_energy(f, -0.8);
    skin(0);
    skin(0.4);
    skin(1);
    hemisphere(0.2);
    hemisphere(0.7);
    hemisphere(1);
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
