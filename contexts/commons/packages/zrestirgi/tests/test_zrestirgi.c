#include "zrestirgi/zrestirgi.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zgi_sample light = {{0,0,0}, {0,0,1}, 1};
static const double tau = 6.2831853071795864769;

static double uniform(uint64_t *state)
{
    *state = *state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (double)(*state >> 11) * 0x1p-53;
}

static zgi_reservoir draw(uint64_t *state)
{
    zgi_reservoir r = {0};
    for (int i = 0; i < 4; ++i) {
        double mu = uniform(state);
        zgi_sample s = light;
        s.point.z = mu;
        s.radiance = 1 + 2*mu;
        assert(zgi_update(&r, &s, mu*s.radiance, 1/tau, uniform(state)));
    }
    return r;
}

static double estimate(zgi_reservoir r)
{
    return r.W * r.y.point.z * r.y.radiance;
}

static uint64_t hemisphere(uint64_t seed)
{
    const double exact = tau * (0.5 + 2.0/3);
    const int trials = 24000;
    double single = 0, reused = 0, v1 = 0, v2 = 0;
    double moment = 0;
    uint64_t digest = 14695981039346656037ULL;
    for (int i = 0; i < trials; ++i) {
        zgi_reservoir base = draw(&seed), neighbors[7], out;
        zgi_pair pairs[7];
        for (int k = 0; k < 7; ++k) {
            neighbors[k] = draw(&seed);
            pairs[k] = (zgi_pair){&neighbors[k], neighbors[k].p_hat,
                                  base.p_hat, 1, 1, uniform(&seed)};
        }
        assert(zgi_spatial(&out, &base, pairs, 7) && out.M == 32);
        double a = estimate(base), b = estimate(out);
        single += a;
        reused += b;
        moment += b * out.y.point.z;
        v1 += a*a;
        v2 += b*b;
        digest = (digest ^ (uint64_t)(out.y.point.z * 65536)) * 1099511628211ULL;
    }
    assert(fabs(moment/trials/tau/(1.0/3 + 0.5)-1) < 0.01);
    assert(fabs(single/trials/exact-1) < 0.01);
    assert(fabs(reused/trials/exact-1) < 0.01);
    assert(v1-single*single/trials > 4*(v2-reused*reused/trials));
    return digest;
}

/* Two unit cells. The source sees only the first with twice the solid angle. */
static void edge(void)
{
    zgi_sample a = light, b = light;
    b.point.x = 1;
    zgi_reservoir source = {0};
    assert(zgi_update(&source, &a, 1, 0.5, 0));
    double mean = 0;
    for (int i = 0; i < 2; ++i) {
        zgi_reservoir base = {0}, out;
        assert(zgi_update(&base, i ? &b : &a, 1, 0.5, 0));
        zgi_pair p = {&source, 1, i ? 0 : 1, 0.5, 0.5, 0.25};
        assert(zgi_spatial(&out, &base, &p, 1));
        assert(fabs(out.W - (i ? 8.0/3 : 4.0/3)) < 1e-12);
        mean += out.W/2;
    }
    assert(fabs(mean-2) < 1e-12);
}

static void geometry(void)
{
    zgi_vec q = {0,0,2}, r = {3,0,4}, grazing = {1,0,1e-14};
    double j;
    assert(zgi_shift(q, r, light, 100, &j));
    assert(fabs(j - 0.8*4/25) < 1e-10);
    assert(zgi_shift(q, r, light, 2, &j) && j == 0.5);
    assert(zgi_shift(r, q, light, 2, &j) && j == 2);
    assert(!zgi_shift(grazing, r, light, 2, &j));
    assert(!zgi_shift(q, grazing, light, 2, &j));
    assert(!zgi_shift(light.point, r, light, 2, &j));
    assert(!zgi_shift(q, r, light, 2, NULL));
    assert(!zgi_shift(q, r, light, NAN, &j) && j == 2);
}

static void history(void)
{
    zgi_reservoir base = {0}, old = {0}, out;
    zgi_surface now = {1, {0,0,1}}, past = now;
    assert(zgi_update(&base, &light, 1, 1, 0));
    for (int i = 0; i < 100; ++i)
        assert(zgi_update(&old, &light, 1, 1, 0.5));
    zgi_pair p = {&old, 1, 1, 1, 1, 0.5};
    assert(zgi_temporal(&out, &base, &p, 4, now, past, 0.1, 0.9));
    assert(out.M == 5 && out.W == 1 && old.M == 100);
    past.depth = 2;
    assert(!zgi_temporal(&out, &base, &p, 4, now, past, 0.1, 0.9));
    past.depth = 1;
    past.normal.z = -1;
    assert(!zgi_temporal(&out, &base, &p, 4, now, past, 0.1, 0.9));
    assert(!zgi_temporal(&old, &base, &p, 4, now, now, 0.1, 0.9));
    assert(!zgi_spatial(&base, &base, &p, 1));
    assert(!zgi_spatial(&out, &base, NULL, 1));
    p.here = NAN;
    assert(!zgi_spatial(&out, &base, &p, 1));
    assert(out.M == 5 && out.W == 1);
}

static void guards(void)
{
    zgi_reservoir r = {0};
    assert(!zgi_update(NULL, &light, 1, 1, 0));
    assert(!zgi_update(&r, NULL, 1, 1, 0));
    assert(!zgi_update(&r, &light, NAN, 1, 0));
    assert(!zgi_update(&r, &light, 1, 0, 0));
    assert(!zgi_update(&r, &light, 1, 1, NAN));
    assert(!zgi_update(&r, &light, DBL_MAX, 0.5, 0));
    assert(zgi_update(&r, &light, 0, 1, 0));
    assert(zgi_update(&r, &light, DBL_MAX, 1, 0));
    assert(!zgi_update(&r, &r.y, 1, 1, 0));
    assert(!zgi_update(&r, &light, DBL_MAX, 1, 0));
    assert(r.M == 2 && r.W == 0.5);
    r = (zgi_reservoir){.M = UINT64_MAX};
    assert(!zgi_update(&r, &light, 1, 1, 0));
}

int main(void)
{
    edge();
    geometry();
    history();
    guards();
    uint64_t digest = 0;
    for (unsigned i = 1; i <= 4; ++i)
        digest ^= hemisphere(i);
    assert(digest == UINT64_C(0xdf2c866e5d5a7377));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
