/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

enum { N = 64, COUNT = N*N };
static const double pi = 3.14159265358979323846;
static zoc_complex scratch[2*COUNT];
static zoc_surface sea[COUNT];

static double energy(zoc_complex a)
{
    return a.re*a.re + a.im*a.im;
}

static void transforms(void)
{
    zoc_complex impulse[4] = {[1] = {1, 0}};
    assert(zoc_fft1d(impulse, 4, false));
    assert(fabs(impulse[1].im + 1) < 1e-12);
    assert(zoc_fft1d(impulse, 4, true));
    assert(fabs(impulse[1].re - 1) < 1e-12);
    double input = 0, output = 0, error = 0;
    for (size_t i = 0; i < COUNT; ++i) {
        scratch[i] = scratch[i+COUNT] = (zoc_complex){sin(i*0.37), cos(i*0.05)};
        input += energy(scratch[i]);
    }
    assert(zoc_fft2d(scratch, N, false));
    for (size_t i = 0; i < COUNT; ++i)
        output += energy(scratch[i]) / COUNT;
    assert(zoc_fft2d(scratch, N, true));
    for (size_t i = 0; i < COUNT; ++i)
        error = fmax(error, hypot(scratch[i].re - scratch[i+COUNT].re,
                                 scratch[i].im - scratch[i+COUNT].im));
    printf("FFT max error %.3g  energy relative error %.3g\n", error, fabs(output/input-1));
    assert(error < 1e-5);
    assert(fabs(output/input-1) < 1e-5);
}

static double height(double wind, size_t *folds)
{
    zoc_ocean o = {256, wind, 0, 0.003, 0.1, -2, 521};
    assert(zoc_ocean_build(&o, N, 7, sea, scratch));
    double sum = 0, squares = 0;
    *folds = 0;
    for (size_t i = 0; i < COUNT; ++i) {
        zoc_vec3 v = sea[i].normal;
        assert(fabs(hypot(hypot(v.x, v.y), v.z) - 1) < 1e-5);
        assert(sea[i].foam >= 0 && sea[i].foam <= 1);
        assert((sea[i].foam > 0) == (sea[i].jacobian < 0));
        *folds += sea[i].foam > 0;
        sum += sea[i].height;
        squares += sea[i].height * sea[i].height;
    }
    double mean = sum / COUNT;
    return 4 * sqrt(squares / COUNT - mean * mean);
}

static void waves(void)
{
    size_t low, high;
    double weak = height(5, &low);
    uint64_t digest = zoc_digest(sea, COUNT);
    double strong = height(18, &high);
    assert(strong > weak && high > low);
    assert(digest != zoc_digest(sea, COUNT));
    assert(height(5, &low) == weak);
    assert(digest == zoc_digest(sea, COUNT));
    zoc_surface s;
    assert(zoc_ocean_sample(sea, N, 256, -2, 258, &s));
    double expected = (sea[63].height + sea[0].height + sea[127].height + sea[64].height)/4;
    assert(fabs(s.height - expected) < 1e-12);
    assert(fabs(hypot(hypot(s.normal.x, s.normal.y), s.normal.z) - 1) < 1e-12);
}

/* On four points the only nonconstant frequencies are +/-1. A quarter-period
   difference gives the exact derivative. Summing over z isolates the x wave. */
static void analytical(void)
{
    zoc_ocean o = {32, 12, 0, 0.01, 0.2, -1.5, 18};
    double k = 2*pi/o.length, wave[3] = {0};
    for (int t = 0; t < 3; ++t) {
        assert(zoc_ocean_build(&o, 4, t, sea, scratch));
        double dx = 0, slope = 0;
        for (int j = 0; j < 16; j += 4) {
            wave[t] += sea[j].height;
            slope += (sea[j+1].height - sea[j+3].height) * k/2;
            dx += sea[j].dx;
        }
        assert(fabs(dx + o.lambda*slope/k) < 1e-11);
    }
    assert(fabs(wave[1]) > 1e-6);
    assert(fabs(wave[0] + wave[2] - 2*cos(sqrt(9.81*k))*wave[1]) < 1e-11);
    double xx = 1 + (sea[1].dx - sea[3].dx)*k/2;
    double zz = 1 + (sea[4].dz - sea[12].dz)*k/2;
    double xz = (sea[4].dx - sea[12].dx)*k/2;
    double hx = (sea[1].height - sea[3].height)*k/2;
    double hz = (sea[4].height - sea[12].height)*k/2;
    assert(fabs(sea[0].jacobian - (xx*zz - xz*xz)) < 1e-12);
    zoc_vec3 v = sea[0].normal;
    assert(fabs(v.x*xx + v.y*hx + v.z*xz) < 1e-12);
    assert(fabs(v.x*xz + v.y*hz + v.z*zz) < 1e-12);
}

static const zoc_cloud sky = {1000, 2200, 4096, 0.75, 0.8, 0.003, 0.00002, {1, 2, 0}, 521};

static void clouds(void)
{
    double integral = 0;
    for (int i = 0; i < 100000; ++i)
        integral += zoc_phase((i + 0.5)/50000 - 1) * 4*pi/100000;
    printf("phase integral %.10f\n", integral);
    assert(fabs(integral-1) < 1e-3);
    assert(zoc_phase(0.95) > zoc_phase(0));
    zoc_vec3 p = {-60, 1400, 30}, q = {4036, 1400, -4066};
    double peak = 0;
    for (int i = 0; i < 64; ++i) {
        double density = zoc_cloud_density(&sky, p);
        assert(density >= 0 && density <= 1);
        assert(fabs(density - zoc_cloud_density(&sky, q)) < 1e-12);
        peak = fmax(peak, density);
        p.x += 64;
        q.x += 64;
    }
    assert(peak > 0);
    assert(zoc_cloud_density(&sky, (zoc_vec3){0}) == 0);
    zoc_light light;
    assert(zoc_cloud_march(&sky, (zoc_vec3){0}, sky.sun, 3000, 96, &light));
    assert(light.radiance > 0 && isfinite(light.radiance));
    assert(light.transmittance >= 0 && light.transmittance < exp(-3000*sky.haze));
    zoc_cloud clear = sky;
    clear.coverage = 0;
    assert(zoc_cloud_march(&clear, p, sky.sun, 3000, 96, &light));
    assert(light.radiance == 0 && fabs(light.transmittance - exp(-3000*sky.haze)) < 1e-12);
}

static void invalid(void)
{
    zoc_ocean o = {256, 5, 0, 0.003, 0.1, -2, 521};
    assert(!zoc_fft2d(scratch, 63, true));
    assert(!zoc_fft1d(scratch, 0, false));
    assert(!zoc_ocean_build(&o, 63, 7, sea, scratch));
    o.wind_x = NAN;
    assert(!zoc_ocean_build(&o, N, 7, sea, scratch));
    o.wind_x = INFINITY;
    assert(!zoc_ocean_build(&o, N, 7, sea, scratch));
    zoc_light light;
    zoc_vec3 zero = {0}, bad = {NAN, 1, 0};
    assert(!zoc_cloud_march(&sky, zero, bad, 100, 16, &light));
    bad.x = INFINITY;
    assert(!zoc_cloud_march(&sky, bad, sky.sun, 100, 16, &light));
    assert(!zoc_cloud_march(&sky, zero, bad, 100, 16, &light));
    assert(!zoc_cloud_march(&sky, zero, zero, 100, 16, &light));
}

int main(void)
{
    transforms();
    waves();
    analytical();
    clouds();
    invalid();
    puts("zocean tests passed");
    return 0;
}
