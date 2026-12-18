/* SPDX-License-Identifier: Apache-2.0 */
#include "zmaterial/zmaterial.h"
#include <float.h>

static const double normal[3] = {0,0,1};
static const double side[3] = {0.8,0,0.6};
static const double across[3] = {0,0.6,0.8};

static double furnace(const zmat_surface *s, double mu)
{
    double v[] = {sqrt(1-mu*mu),0,mu};
    double sum = 0;
    /* Resolve the narrow GGX peak near the pole for smooth metal. */
    const int polar = s->base.roughness < 0.3f ? 1000 : 100, azimuth = 128;
    const double tau = 6.283185307179586;
    for (int i = 0; i < polar; ++i) {
        double z = (i+0.5)/polar, r = sqrt(1-z*z);
        for (int j = 0; j < azimuth; ++j) {
            double a = tau*(j+0.5)/azimuth;
            double l[] = {r*cos(a),r*sin(a),z}, f[3];
            assert(zmat_bsdf_eval(s,v,l,f));
            assert(f[0] >= 0 && f[0] == f[1] && f[1] == f[2]);
            sum += z*f[0];
        }
    }
    return sum*tau/(polar*azimuth);
}

static void test_furnace(void)
{
    zmat_surface s = {.base = {.base_color={1,1,1,1}, .metallic=1}};
    double low = 1, high = 1;
    for (int i = 8; i <= 10; ++i) {
        s.base.roughness = i/10.0f;
        for (int j = 1; j <= 10; ++j) {
            double energy = furnace(&s,j/10.0);
            assert(energy >= 0.92 && energy <= 1.05);
            low = fmin(low,energy);
            high = fmax(high,energy);
        }
    }
    for (int sign = -1; sign <= 1; sign += 2) {
        s.anisotropy = sign;
        for (int i = 8; i <= 10; ++i) {
            s.base.roughness = i/10.0f;
            for (int j = 1; j <= 10; ++j) {
                double energy = furnace(&s,j/10.0);
                assert(energy >= 0.92 && energy <= 1.05);
            }
        }
    }
    printf("rough metal furnace [%.6f, %.6f]\n",low,high);
}

static void test_pbr_limits(void)
{
    zmat_surface s = {.base = {.base_color={1,1,1,1}, .roughness=0.5f, .reflectance=0.5f}};
    for (int j = 5; j <= 10; ++j) {
        double energy = furnace(&s,j/10.0);
        assert(energy >= 0.98 && energy <= 1.05);
    }
    s.base.metallic = 1;
    s.base.roughness = 0.2f;
    double energy = furnace(&s,1);
    assert(energy >= 0.98 && energy <= 1.05);

    const double grazing[] = {1,0,DBL_TRUE_MIN};
    double rgb[3];
    assert(zmat_bsdf_eval(&s,grazing,grazing,rgb));
    for (int i = 0; i < 3; ++i)
        assert(isfinite(rgb[i]) && rgb[i] == 0);
}

static void test_reciprocal(void)
{
    zmat_surface s = {.base = {.base_color={1,0.4f,0.2f,1}, .roughness=0.5f,
                               .reflectance=0.5f}, .clearcoat_roughness=0.15};
    double a[3], b[3];
    for (int k = 0; k < 12; ++k) {
        s.base.metallic = k%2;
        s.clearcoat = (k/2)%2;
        s.anisotropy = (k/4-1)*0.85;
        for (int j = 1; j <= 10; ++j) {
            double mu = j/10.0, v[] = {sqrt(1-mu*mu),0,mu};
            assert(zmat_bsdf_eval(&s,v,across,a));
            assert(zmat_bsdf_eval(&s,across,v,b));
            for (int i = 0; i < 3; ++i)
                assert(fabs(a[i]-b[i]) < 1e-5);
        }
    }
    assert(zmat_bsdf_eval(&s,normal,side,a));
    s.anisotropy *= -1;
    assert(zmat_bsdf_eval(&s,normal,side,b));
    assert(a[0] > b[0]);
    assert(zmat_bsdf_eval(&s,normal,normal,a));
    s.clearcoat = 0;
    assert(zmat_bsdf_eval(&s,normal,normal,b));
    assert(a[0] > b[0]);
}

static void test_organic_furnace(void)
{
    zmat_organic s = {.scatter_color={1,1,1}, .scatter_radius_m=0.001,
                      .subsurface_weight=1};
    double a[3], sum = 0;
    for (int i = 0; i < 100; ++i) {
        assert(zmat_organic_eval(&s,s.scatter_color,(i+0.5)/50-1,a));
        sum += a[0];
    }
    assert(fabs(sum*12.566370614359172/100-1) < 1e-6);
    s.scatter_radius_m = DBL_MIN;
    s.thickness_m = DBL_MAX;
    assert(zmat_organic_eval(&s,s.scatter_color,1,a) && isfinite(a[0]));
}

static void test_organic(void)
{
    const double albedo[] = {1,0.7,0.4};
    zmat_organic s = {.scatter_color={1,0.3,0.1}, .scatter_radius_m=0.003,
                      .thickness_m=0.001};
    double a[3], b[3];
    assert(zmat_organic_eval(&s,albedo,-1,a) && a[0] == 0);
    s.subsurface_weight = 1;
    assert(zmat_organic_eval(&s,albedo,0,a) && a[0] > a[1] && a[1] > 0);
    assert(zmat_organic_eval(&s,albedo,-1,a) && a[0] > a[2] && a[2] > 0);
    s.subsurface_weight = 0;
    s.transmission_weight = 1;
    assert(zmat_organic_eval(&s,albedo,-1,a) && a[0] > 0);
    s.thickness_m *= 2;
    assert(zmat_organic_eval(&s,albedo,-1,b) && b[0] < a[0]);
}

static void test_fiber(void)
{
    const double back[] = {0,0,-1};
    zmat_hair h = {.roughness=0.35};
    double a[3], b[3];
    assert(zmat_hair_eval(&h,normal,back,a));
    h.melanin = 0.7;
    assert(zmat_hair_eval(&h,normal,back,b));
    assert(a[0] > b[0] && b[0] > b[2] && b[2] > 0);
    assert(zmat_hair_eval(&h,normal,normal,a));
    assert(a[0] > a[2] && a[2] > 0);
    h.cuticle_shift_rad = 0.1;
    assert(zmat_hair_eval(&h,normal,normal,b) && b[0] < a[0]);
}

static void test_curves(void)
{
    double a = zmat_tonemap_aces(0), b = zmat_tonemap_agx(0);
    assert(a == 0 && b == 0);
    for (int i = -320; i <= 320; ++i) {
        double x = exp2(i/16.0);
        double aa = zmat_tonemap_aces(x), bb = zmat_tonemap_agx(x);
        assert(aa > a && aa < 1 && bb > b && bb < 1);
        a = aa;
        b = bb;
    }
    assert(zmat_tonemap_aces(DBL_MAX) >= a && zmat_tonemap_aces(DBL_MAX) < 1);
    assert(zmat_tonemap_agx(DBL_MAX) >= b && zmat_tonemap_agx(DBL_MAX) < 1);
    double hot[] = {100,1,0};
    zmat_tonemap_agx_rgb(hot,hot);
    assert(hot[0]-hot[2] < 0.01);
}

static void test_color(void)
{
    for (int i = 0; i <= 1000; ++i) {
        double x = i/1000.0;
        assert(fabs(zmat_srgb_decode(zmat_srgb_encode(x))-x) < 1e-5);
        assert(fabs(zmat_pq_decode(zmat_pq_encode(x))-x) < 1e-5);
    }
    assert(fabs(zmat_pq_encode(0.01)-0.50807842) < 1e-7);
    for (int i = 0; i < 3; ++i) {
        double c[3] = {0};
        c[i] = 1;
        assert(zmat_convert_rgb(ZMAT_REC709,ZMAT_DISPLAY_P3,c,c));
        if (i == 0)
            assert(fabs(c[0]-0.82246197) < 1e-7);
        assert(zmat_convert_rgb(ZMAT_DISPLAY_P3,ZMAT_REC2020,c,c));
        assert(zmat_convert_rgb(ZMAT_REC2020,ZMAT_REC709,c,c));
        for (int j = 0; j < 3; ++j)
            assert(fabs(c[j]-(i==j)) < 1e-5);
    }
}

static void test_adaptation(void)
{
    zmat_histogram h = {0};
    zmat_exposure e = {0,-3,3,1,2};
    assert(zmat_exposure_adapt(&e,&h,1) && e.ev == 0);
    assert(zmat_histogram_add(&h,0.001));
    assert(zmat_exposure_adapt(&e,&h,1));
    assert(fabs(e.ev-3*(1-exp(-1))) < 1e-8);
    h = (zmat_histogram){0};
    assert(zmat_histogram_add(&h,100));
    double old = e.ev;
    assert(zmat_exposure_adapt(&e,&h,1));
    assert(fabs(e.ev+3-(old+3)*exp(-2)) < 1e-8);
}


static void test_render(void)
{
    test_furnace();
    test_pbr_limits();
    test_reciprocal();
    test_organic();
    test_organic_furnace();
    test_fiber();
    test_curves();
    test_color();
    test_adaptation();
}
