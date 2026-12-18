/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbluenoise/zbluenoise.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        digest = (digest ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
}

static uint32_t random_word(uint32_t *s)
{
    *s ^= *s << 13;
    *s ^= *s >> 17;
    *s ^= *s << 5;
    return *s;
}

static zbn_point sample(uint32_t i, uint32_t seed)
{
    zbn_point p;
    assert(zbn_sample(i,0,seed,&p.x));
    assert(zbn_sample(i,1,seed,&p.y));
    return p;
}

static void net(unsigned m, uint32_t seed)
{
    unsigned n = 1u << m;
    for (unsigned k = 0; k <= m; ++k) {
        bool seen[256] = {0};
        unsigned w = 1u << k, h = n/w;
        for (unsigned i = 0; i < n; ++i) {
            zbn_point p = sample(i,seed);
            unsigned x = (unsigned)(w*p.x), y = (unsigned)(h*p.y);
            assert(x < w && y < h && !seen[y*w+x]);
            seen[y*w+x] = true;
        }
    }
}

static void directions(void)
{
    uint32_t v;
    static const unsigned eighths[] = {3,3,5,7,3,1,3,7};
    for (unsigned d = 0; d < 8; ++d) {
        assert(zbn_sobol(4,d,&v));
        assert(v == (uint32_t)eighths[d] << 29);
        assert(zbn_sobol(UINT32_MAX,d,&v));
        record(v);
        record(zbn_owen(v,43));
    }
    for (unsigned m = 0; m <= 8; ++m) {
        net(m,0);
        net(m,17);
        net(m,UINT32_MAX);
    }
}

static double error(unsigned n, bool quasi, unsigned function)
{
    double mse = 0;
    for (uint32_t seed = 1; seed <= 64; ++seed) {
        uint32_t state = seed * 0x9e3779b9u;
        double sum = 0;
        for (unsigned i = 0; i < n; ++i) {
            zbn_point p;
            if (quasi) p = sample(i,seed);
            else {
                p.x = random_word(&state) * 0x1p-32;
                p.y = random_word(&state) * 0x1p-32;
            }
            sum += function ? p.x*p.y : p.x*p.x + p.y*p.y;
        }
        double e = sum/n - (function ? 0.25 : 2.0/3);
        mse += e*e;
    }
    return mse/64;
}

static void integration(void)
{
    for (unsigned f = 0; f < 2; ++f) {
        double q = error(256,true,f), w = error(256,false,f);
        assert(q < w);
        assert(q * error(16,false,f) < w * error(16,true,f));
    }
}

static void compare(const zbn_point *blue, const zbn_point *white, size_t n)
{
    double a, b;
    assert(zbn_distance(blue,n,&a) && zbn_distance(white,n,&b));
    assert(a > b);
    for (unsigned r = 1; r <= 2; ++r) {
        assert(zbn_power(blue,n,r,&a) && zbn_power(white,n,r,&b));
        assert(a < b);
    }
}

static void masks(void)
{
    uint32_t rank[256], state = 1234567;
    zbn_cell work[256];
    zbn_point blue[256], white[256];
    bool seen[256] = {0};
    assert(zbn_mask(16,16,42,rank,256,work,256));
    for (unsigned i = 0; i < 256; ++i) {
        assert(rank[i] < 256 && !seen[rank[i]]);
        seen[rank[i]] = true;
        record(rank[i]);
        zbn_point p = {(i%16)/16.0,(i/16)/16.0};
        blue[rank[i]] = p;
        unsigned j = random_word(&state) % (i+1);
        if (j != i) white[i] = white[j];
        white[j] = p;
    }
    compare(blue,white,16);
    compare(blue,white,32);
    compare(blue,white,64);
    assert(zbn_mask(1,1,0,rank,1,work,1) && rank[0] == 0);
    assert(!zbn_mask(0,1,0,rank,256,work,256));
    assert(!zbn_mask(SIZE_MAX,2,0,rank,256,work,256));
    assert(!zbn_mask(16,16,0,rank,255,work,256));
    assert(!zbn_mask(16,16,0,rank,256,work,255));
    assert(!zbn_mask(16,16,0,NULL,256,work,256));
    assert(!zbn_mask(16,16,0,(uint32_t *)(work+1),256,work,256));
}

static void points(void)
{
    zbn_point p[256], shift = {0.75,0.125};
    size_t order[256];
    double d;
    for (unsigned i = 0; i < 256; ++i) {
        p[i] = zbn_r2(i);
        assert(zbn_shift(p[i],shift,&p[i]));
        assert(p[i].x >= 0 && p[i].x < 1 && p[i].y >= 0 && p[i].y < 1);
        record((uint32_t)(p[i].x * 0x1p32));
        record((uint32_t)(p[i].y * 0x1p32));
    }
    assert(p[0].x == 0.25 && p[0].y == 0.625);
    assert(zbn_star(p,256,order,256,&d) && d < 0.03);
    assert(!zbn_star(p,256,order,255,&d));
    assert(!zbn_star(p,256,(size_t *)p,256,&d));
    assert(!zbn_distance(p,2,&p[0].x));
    assert(!zbn_distance(p,SIZE_MAX,&d));
    assert(!zbn_power(p,256,0,&d));
    assert(!zbn_power(NULL,256,1,&d));
    assert(!zbn_sample(0,8,0,&d) && !zbn_sample(0,0,0,NULL));
    p[0] = p[1] = zbn_r2(0);
    assert(zbn_star(p,2,order,2,&d) && d == 0.75);
    p[0].x = 0.9375;
    p[1].x = 0.0625;
    assert(zbn_distance(p,2,&d) && d == 0.125);
    shift.y = NAN;
    assert(!zbn_shift(p[0],shift,p));
}

int main(void)
{
    directions();
    integration();
    masks();
    points();
    assert(digest == UINT64_C(0xa6edb0d7253578c8));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
