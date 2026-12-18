/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zprobesh/zprobesh.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static const zp_vec up = {{0, 0, 1}};
static const zp_matrix rotation = {{{1./9, 8./9, 4./9},
                                    {8./9, 1./9, -4./9},
                                    {-4./9, 4./9, -7./9}}};

static zp_sh uniform(double level)
{
    zp_sample samples[6] = {};
    for (int i = 0; i < 6; i++) {
        samples[i].direction.v[i/2] = i%2 ? -1 : 1;
        samples[i].rgb = (zp_vec){{level, level, level}};
        samples[i].solid_angle = 4*pi/6;
    }
    zp_sh field;
    assert(zp_project(samples, 6, 6, &field));
    return field;
}

static void furnace(void)
{
    zp_sh s = uniform(1);
    for (int a = 0; a < 3; a++) {
        assert(fabs(s.c[0][a] - 2*sqrt(pi)) < 1e-11);
        for (int j = 1; j < 9; j++) assert(fabs(s.c[j][a]) < 1e-11);
    }
    assert(zp_convolve(&s, false, &s));
    zp_vec e;
    assert(zp_eval(&s, (zp_vec){{1, -2, 3}}, &e));
    for (int a = 0; a < 3; a++) assert(fabs(e.v[a]-pi) < 1e-10);
}

static void directional(void)
{
    zp_sample sample = {up, {{1, 2, 3}}, 1};
    zp_sh s, filtered;
    assert(zp_project(&sample, 1, 1, &s));
    assert(zp_convolve(&s, true, &filtered));
    assert(zp_convolve(&s, false, &s));
    zp_vec e;
    assert(zp_eval(&s, up, &e));
    assert(fabs(e.v[0] - 17./16) < 1e-12);
    assert(zp_eval(&filtered, up, &e));
    assert(fabs(e.v[2]-1.5) < 1e-12);
    assert(zp_eval(&filtered, (zp_vec){{0, 0, -1}}, &e));
    assert(fabs(e.v[1]) < 1e-12);
}

static double energy(const zp_sh *s, int l, int a)
{
    double sum = 0;
    for (int j = l*l; j < (l+1)*(l+1); j++) sum += s->c[j][a]*s->c[j][a];
    return sum;
}

static void rotate_test(void)
{
    zp_sh s;
    for (int i = 0; i < 9; i++)
        for (int j = 0; j < 3; j++) s.c[i][j] = sin(3*i+j+1);
    zp_sh t = s;
    assert(zp_rotate(&t, rotation, &t));
    for (int l = 0; l < 3; l++)
        for (int a = 0; a < 3; a++)
            assert(fabs(energy(&s, l, a)-energy(&t, l, a)) < 1e-11);
    for (int i = 1; i <= 32; i++) {
        zp_vec n = {{cos(i), sin(i), cos(3*i)}}, rn = {}, before, after;
        for (int j = 0; j < 3; j++)
            for (int a = 0; a < 3; a++) rn.v[j] += rotation.m[j][a]*n.v[a];
        assert(zp_eval(&s, n, &before));
        assert(zp_eval(&t, rn, &after));
        for (int a = 0; a < 3; a++) assert(fabs(before.v[a]-after.v[a]) < 1e-11);
    }
}

static uint64_t wall(void)
{
    zp_probe probes[8] = {};
    zp_grid g = {probes, 8, {2, 2, 2}};
    for (int i = 0; i < 8; i++) {
        zp_sh s = uniform(i%2 ? 10 : 0.1);
        assert(zp_convolve(&s, false, &probes[i].irradiance));
        for (int j = 0; j < 6; j++) probes[i].face[j] = (zp_depth){2, 0};
        if (i%2) probes[i].face[1] = (zp_depth){0.70, 1e-6};
    }
    zp_vec p = {{0.45, 0.5, 0.5}}, n = {{-1, 0, 0}}, e;
    assert(zp_lookup(&g, p, n, false, &e));
    assert(fabs(e.v[0]-pi*(0.55*0.1+0.45*10)) < 1e-10);
    assert(zp_lookup(&g, p, n, true, &e));
    assert(fabs(e.v[0]-0.1*pi) < 0.05*0.1*pi);
    uint64_t digest, again;
    assert(zp_digest(&g, &digest));
    assert(zp_digest(&g, &again) && again == digest);
    probes[0].irradiance.c[1][0] += 1;
    assert(zp_digest(&g, &again) && again != digest);
    return digest;
}

static void fallback(void)
{
    zp_probe probes[2] = {};
    probes[0].irradiance = uniform(2);
    probes[1].irradiance = uniform(6);
    zp_grid g = {probes, 2, {2, 1, 1}};
    zp_vec e, p = {{0.25, 0, 0}};
    assert(zp_lookup(&g, p, up, true, &e));
    assert(e.v[0] == 0);
    probes[0].face[0].mean = 1;
    assert(zp_lookup(&g, p, (zp_vec){{1, 0, 0}}, true, &e));
    assert(fabs(e.v[0]-2) < 1e-12);
    probes[0].face[0].mean = probes[1].face[1].mean = 1;
    assert(zp_lookup(&g, p, (zp_vec){{1, 0, 0}}, true, &e));
    assert(fabs(e.v[0]-6) < 1e-12);
    assert(zp_lookup(&g, (zp_vec){{1, 0, 0}}, up, true, &e));
    assert(fabs(e.v[0]-6) < 1e-12);
}

static void guards(void)
{
    zp_sh s = {};
    zp_vec e;
    double y[9];
    assert(!zp_basis(up, y, 8));
    assert(!zp_basis(up, NULL, 9));
    assert(!zp_eval(&s, (zp_vec){}, &e));
    assert(!zp_rotate(&s, (zp_matrix){}, &s));
    assert(!zp_rotate(NULL, rotation, &s));
    zp_matrix r = rotation;
    r.m[0][1] = NAN;
    assert(!zp_rotate(&s, r, &s));
    s.c[0][0] = DBL_MAX;
    assert(!zp_convolve(&s, false, &s));
    assert(s.c[0][0] == DBL_MAX);
    zp_sample sample = {up, {{DBL_MAX, 1, 1}}, 10};
    assert(!zp_project(&sample, 1, 1, &s));
    assert(!zp_project(&sample, 2, 1, &s));
    assert(!zp_project(&sample, SIZE_MAX, SIZE_MAX, &s));
    sample.rgb.v[0] = NAN;
    assert(!zp_project(&sample, 1, 1, &s));
}

static void grid_guards(void)
{
    zp_probe probe = {};
    zp_grid g = {&probe, 1, {1, 1, 1}};
    uint64_t digest;
    zp_vec zero = {}, e;
    assert(zp_digest(&g, &digest) && digest == UINT64_C(0xc0d504cf615fea44));
    assert(!zp_lookup(&g, zero, zero, true, &e));
    assert(!zp_lookup(&g, (zp_vec){{NAN, 0, 0}}, up, true, &e));
    assert(!zp_digest(NULL, &digest));
    probe.face[0].variance = NAN;
    assert(!zp_digest(&g, &digest));
    g.size[1] = 2;
    assert(!zp_lookup(&g, zero, up, false, &e));
    g.size[0] = g.capacity = SIZE_MAX;
    assert(!zp_lookup(&g, zero, up, false, &e));
}

int main(void)
{
    furnace();
    directional();
    rotate_test();
    fallback();
    guards();
    grid_guards();
    printf("%016" PRIx64 "\n", wall());
    return 0;
}
