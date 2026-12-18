/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlightprobe/zlightprobe.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <limits.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const double pi = 3.14159265358979323846;
static const double white[3] = {1,1,1};
static const zlp_vec up = {0,0,1};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t v = (uint64_t)llround(x*1e7);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (v & 255))*UINT64_C(1099511628211);
        v >>= 8;
    }
}

static zlp_vec direction(double z, double phi)
{
    double r = sqrt(1-z*z);
    return (zlp_vec){r*cos(phi), r*sin(phi), z};
}

static void orthonormal(void)
{
    double gram[9][9] = {};
    double z[] = {-sqrt(0.6), 0, sqrt(0.6)}, w[] = {5.0/9, 8.0/9, 5.0/9};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 16; ++j) {
            double b[9];
            assert(zlp_basis(direction(z[i], j*pi/8), b));
            for (int a = 0; a < 9; ++a)
                for (int k = 0; k < 9; ++k)
                    gram[a][k] += w[i]*pi/8*b[a]*b[k];
        }
    for (int i = 0; i < 9; ++i)
        for (int j = 0; j < 9; ++j) {
            assert(fabs(gram[i][j]-(i == j)) < 1e-13);
            record(gram[i][j]);
        }
}

static zlp_rotation axis_angle(zlp_vec v, double angle)
{
    double a[] = {v.x, v.y, v.z}, c = cos(angle), s = sin(angle);
    zlp_rotation r;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        r.m[i][i] = c+(1-c)*a[i]*a[i];
        r.m[i][j] = (1-c)*a[i]*a[j]-s*a[k];
        r.m[j][i] = (1-c)*a[i]*a[j]+s*a[k];
    }
    return r;
}

static zlp_vec apply(zlp_rotation r, zlp_vec v)
{
    double a[3];
    for (int i = 0; i < 3; ++i)
        a[i] = r.m[i][0]*v.x+r.m[i][1]*v.y+r.m[i][2]*v.z;
    return (zlp_vec){a[0],a[1],a[2]};
}

static double norm(const zlp_sh *s, int band, int k)
{
    double sum = 0;
    for (int i = band*band; i < (band+1)*(band+1); ++i)
        sum += s->c[i][k]*s->c[i][k];
    return sqrt(sum);
}

static void check_rotation(zlp_rotation r)
{
    zlp_sh a;
    for (int i = 0; i < 9; ++i)
        for (int k = 0; k < 3; ++k)
            a.c[i][k] = sin(13*i+7*k+1);
    zlp_sh b = a;
    assert(zlp_rotate(&b, &r, &b));
    for (int l = 0; l < 3; ++l)
        for (int k = 0; k < 3; ++k)
            assert(fabs(norm(&a,l,k)-norm(&b,l,k)) < 1e-12);
    for (int i = 0; i <= 32; ++i) {
        zlp_vec d = direction(i/16.0-1, i*2.4);
        double x[3], y[3];
        assert(zlp_eval(&a, d, x));
        assert(zlp_eval(&b, apply(r,d), y));
        for (int k = 0; k < 3; ++k)
            assert(fabs(x[k]-y[k]) < 1e-11);
    }
    for (int i = 0; i < 9; ++i) record(b.c[i][0]);
}

static void rotations(void)
{
    check_rotation(axis_angle(up, 1.2));
    check_rotation(axis_angle(direction(0,0.7), pi));
    check_rotation(axis_angle(direction(0,0.7), pi-1e-9));
    check_rotation((zlp_rotation){{{1,0,0},{0,-1,0},{0,0,-1}}});
    for (int i = 0; i < 100; ++i)
        check_rotation(axis_angle(direction(i/50.0-1,i*1.7), i*0.31));
}

static void constant(void)
{
    zlp_sh sky = {}, tiny = {};
    assert(zlp_texel(&tiny, 0, 1, 0, UINT_MAX, white));
    double h = 2.0/UINT_MAX;
    assert(fabs(tiny.c[0][0]*sqrt(4*pi)/(h*h)-1/sqrt(27.0)) < 2*h);
    for (unsigned f = 0; f < 6; ++f)
        for (unsigned y = 0; y < 17; ++y)
            for (unsigned x = 0; x < 17; ++x)
                assert(zlp_texel(&sky, f, x, y, 17, white));
    assert(zlp_irradiance(&sky, &sky));
    for (int i = 0; i <= 256; ++i) {
        double rgb[3];
        assert(zlp_eval(&sky, direction(i/128.0-1, i*1.9), rgb));
        for (int k = 0; k < 3; ++k)
            assert(fabs(rgb[k]-pi) < 1e-10);
        record(rgb[0]);
    }
}

static void point(void)
{
    zlp_sh light = {};
    double rgb[3];
    assert(zlp_project(&light, up, white, 2));
    assert(zlp_irradiance(&light, &light));
    assert(zlp_eval(&light, up, rgb));
    assert(fabs(rgb[0]-2.125) < 1e-13);
    assert(zlp_eval(&light, direction(-0.5,0), rgb));
    assert(rgb[0] < 0);
    double dc = light.c[0][0];
    assert(zlp_dering(&light, &light));
    assert(light.c[0][0] == dc && light.c[2][0] > 0);
    for (int i = 0; i <= 1024; ++i) {
        assert(zlp_eval(&light, direction(i/512.0-1,0), rgb));
        for (int k = 0; k < 3; ++k) assert(rgb[k] >= 0);
        record(rgb[0]);
    }
}

static void off_center(void)
{
    zlp_probe cell[8] = {};
    for (int i = 0; i < 8; ++i) {
        cell[i].mean = 5;
        cell[i].light.c[3][1] = i&1;
    }
    zlp_sh result;
    zlp_vec extent = {4,2,2}, p = {1,1,1};
    assert(zlp_blend(cell, extent, p, up, &result));
    double expected = 1/(1+3*sqrt(11.0/3));
    assert(fabs(result.c[3][1]-expected) < 1e-14);
    record(result.c[3][1]);
}

static void probes(void)
{
    zlp_probe cell[8] = {};
    zlp_vec extent = {2,2,2}, p = {1,1,1};
    zlp_sh result;
    for (int i = 0; i < 8; ++i) {
        cell[i].mean = 3;
        cell[i].light.c[0][0] = i < 4 ? 10000 : 2;
    }
    assert(zlp_blend(cell, extent, p, up, &result));
    assert(fabs(result.c[0][0]-2) < 1e-13);
    cell[4].mean = sqrt(3.0)-1;
    cell[4].light.c[0][0] = 16;
    assert(zlp_blend(cell, extent, p, up, &result));
    assert(fabs(result.c[0][0]-2) < 1e-13);
    cell[4].variance = 1;
    assert(zlp_blend(cell, extent, p, up, &cell[0].light));
    assert(fabs(cell[0].light.c[0][0]-4) < 1e-13);
    record(cell[0].light.c[0][0]);
    for (int i = 4; i < 8; ++i) cell[i].mean = cell[i].variance = 0;
    assert(!zlp_blend(cell, extent, p, up, &result));
    assert(zlp_blend(cell, extent, extent, up, &result));
    assert(result.c[0][0] == 2);
    cell[3].mean = NAN;
    assert(!zlp_blend(cell, extent, p, up, &result));
    assert(!zlp_blend(NULL, extent, p, up, &result));
}

static void guards(void)
{
    zlp_sh s = {};
    double rgb[3] = {NAN,0,1};
    zlp_rotation reflection = {{{1,0,0},{0,1,0},{0,0,-1}}};
    assert(!zlp_basis(up, NULL));
    assert(!zlp_eval(NULL, up, rgb));
    assert(!zlp_eval(&s, (zlp_vec){}, rgb));
    assert(!zlp_eval(&s, (zlp_vec){1,NAN,0}, rgb));
    assert(!zlp_rotate(&s, &reflection, &s));
    assert(!zlp_rotate(&s, NULL, &s));
    assert(!zlp_project(&s, up, rgb, 1));
    assert(!zlp_project(&s, up, white, NAN));
    assert(!zlp_texel(&s, 6, 0, 0, 1, white));
    assert(!zlp_texel(&s, 0, 0, 0, 0, white));
    s.c[0][0] = DBL_MAX;
    zlp_sh saved = s;
    assert(!zlp_irradiance(&s, &s));
    assert(!zlp_project(&s, up, s.c[0], DBL_MAX));
    assert(memcmp(&s, &saved, sizeof s) == 0);
    s.c[0][0] = 1;
    assert(zlp_project(&s, up, s.c[0], 1));
    assert(fabs(s.c[2][0]-sqrt(3/(4*pi))) < 1e-14);
    assert(zlp_eval(&s, up, s.c[0]));
}

int main(void)
{
    orthonormal();
    rotations();
    constant();
    point();
    probes();
    off_center();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
