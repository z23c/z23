/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zreverb/zreverb.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { rate = 48000, count = 2 * rate };
static zreverb s;
static double input[count], wet[2 * count];
static uint64_t digest = UINT64_C(14695981039346656037);

static double square(double x) { return x * x; }

static unsigned gcd(unsigned a, unsigned b)
{
    while (b) {
        unsigned r = a % b;
        a = b;
        b = r;
    }
    return a;
}

static double stored(void)
{
    double sum = 0;
    for (unsigned i = 0; i < 8; ++i)
        for (unsigned j = 0; j < s.lines[i].length; ++j)
            sum += square(s.lines[i].samples[j]);
    return sum;
}

static void lossless(zreverb_matrix matrix)
{
    assert(zreverb_init(&s, 8000, INFINITY, INFINITY, matrix, 0));
    for (unsigned i = 0; i < 8; ++i) {
        zreverb_line *a = &s.lines[i];
        for (unsigned j = 0; j < i; ++j)
            assert(gcd(a->length, s.lines[j].length) == 1);
        for (unsigned j = 0; j < a->length; ++j)
            a->samples[j] = ((int)((i + j * 31) % 127) - 63) / 1024.0;
    }
    double initial = stored();
    assert(initial > 0.5);
    for (unsigned n = 0; n < 4096; ++n) {
        double before = 0, after = 0, out[2];
        for (unsigned i = 0; i < 8; ++i)
            before += square(s.lines[i].samples[s.lines[i].head]);
        zreverb_late(&s, 0, out);
        for (unsigned i = 0; i < 8; ++i) after += square(s.lines[i].memory);
        assert(fabs(before - after) < 1e-14);
        assert(square(out[0]) + square(out[1]) <= before + 1e-14);
        assert(fabs(stored() - initial) < 1e-11);
    }
}

static void basis(zreverb_matrix matrix)
{
    for (unsigned i = 0; i < 8; ++i) {
        assert(zreverb_init(&s, rate, INFINITY, INFINITY, matrix, 0));
        s.lines[i].samples[0] = 1;
        zreverb_late(&s, 0, wet);
        for (unsigned j = 0; j < 8; ++j) {
            unsigned k = i & j;
            unsigned parity = (k ^ (k >> 1) ^ (k >> 2)) & 1;
            double expected = matrix == ZREVERB_HOUSEHOLDER ?
                (i == j) - 0.25 : (parity ? -1 : 1) / sqrt(8);
            assert(fabs(s.lines[j].memory - expected) < 1e-15);
        }
    }
}

static void decay(zreverb_matrix matrix)
{
    assert(zreverb_init(&s, rate, 0.5, 0.5, matrix, 0));
    input[0] = 1;
    assert(zreverb_process(&s, input, count, wet, 2 * count));
    double total = 0, tail = 0, dc[2] = {0};
    for (unsigned i = 0; i < 2 * count; ++i) {
        assert(isfinite(wet[i]) && fabs(wet[i]) < 1);
        total += square(wet[i]);
        if (i >= rate) tail += square(wet[i]);
        if (i >= 2 * rate) dc[i % 2] += wet[i];
        uint32_t v = (uint32_t)(int32_t)lround(wet[i] * 1e6);
        for (unsigned b = 0; b < 4; ++b)
            digest = (digest ^ (uint8_t)(v >> (8 * b))) * UINT64_C(1099511628211);
    }
    double db = 10 * log10(tail / total);
    assert(fabs(db + 60) <= 1.5);
    assert(fabs(dc[0]) < 1e-4 && fabs(dc[1]) < 1e-4);
}

static void damping(void)
{
    assert(zreverb_init(&s, rate, 1, 0.15, ZREVERB_HOUSEHOLDER, 0));
    for (unsigned i = 0; i < 8; ++i) {
        zreverb_line *a = &s.lines[i];
        double dc = a->feed / (1 - a->pole);
        double ny = a->feed / (1 + a->pole);
        double seconds = (double)a->length / rate;
        assert(fabs(dc - pow(10, -3 * seconds)) < 1e-14);
        assert(fabs(ny - pow(10, -3 * seconds / 0.15)) < 1e-14);
        assert(0 < ny && ny < dc && dc < 1);
    }
    double dc = 0, ny = 0;
    s.lines[0].samples[0] = 1;
    for (unsigned i = 0; i < 256; ++i) {
        zreverb_late(&s, 0, wet);
        dc += s.lines[0].memory;
        ny += (i & 1) ? -s.lines[0].memory : s.lines[0].memory;
    }
    assert(square(ny) < square(dc) && ny > 0);
}

static void band_decay(void)
{
    assert(zreverb_init(&s, rate, 1, 0.15, ZREVERB_HADAMARD, 0));
    input[0] = 1;
    assert(zreverb_process(&s, input, count, wet, 2 * count));
    double low = 0, high = 0, low_tail = 0, high_tail = 0;
    for (unsigned n = 0; n < count; n += 128) {
        double dc = 0, ny = 0;
        for (unsigned j = 0; j < 128; ++j) {
            double x = wet[2 * (n + j)];
            dc += x;
            ny += (j & 1) ? -x : x;
        }
        low += square(dc);
        high += square(ny);
        if (n >= rate / 4) {
            low_tail += square(dc);
            high_tail += square(ny);
        }
    }
    assert(low > 0 && high > 0);
    assert(high_tail / high < low_tail / low);
}

static void diffusion(void)
{
    assert(zreverb_init(&s, rate, 1, 1, ZREVERB_HADAMARD, 1));
    input[0] = 1;
    double energy = 0;
    for (unsigned i = 0; i < rate; ++i)
        energy += square(zreverb_diffuse(&s, i == 0));
    assert(fabs(energy - 1) < 1e-9);
    assert(zreverb_process(&s, input, 800, wet, 1600));
    unsigned hits[2] = {0};
    double cross = 0;
    for (unsigned i = 0; i < 288; ++i) {
        hits[0] += wet[2*i] != 0;
        hits[1] += wet[2*i+1] != 0;
        cross += wet[2*i] * wet[2*i+1];
    }
    assert(hits[0] == 6 && hits[1] == 6 && fabs(cross) < 0.1);
}

static void guards(void)
{
    double x[] = {1, NAN, 0, 0, 0};
    assert(!zreverb_init(NULL, rate, 1, 1, 0, 0));
    assert(!zreverb_init(&s, 0, 1, 1, 0, 0));
    assert(!zreverb_init(&s, rate, NAN, 1, 0, 0));
    assert(!zreverb_init(&s, rate, 1, 2, 0, 0));
    assert(!zreverb_init(&s, rate, 1, 1, 2, 0));
    assert(!zreverb_init(&s, rate, 1, 1, 0, NAN));
    assert(zreverb_init(&s, 192000, 1, 1, 0, 1));
    assert(!zreverb_process(NULL, input, 1, wet, 2));
    assert(!zreverb_process(&s, NULL, 1, wet, 2));
    assert(!zreverb_process(&s, input, 1, NULL, 2));
    assert(!zreverb_process(&s, input, 1, wet, 1));
    assert(!zreverb_process(&s, input, SIZE_MAX, wet, SIZE_MAX));
    assert(!zreverb_process(&s, input, 2, input + 1, 4));
    assert(!zreverb_process(&s, input, 1, s.history, 2));
    assert(!zreverb_process(&s, x, 2, wet, 4));
    x[1] = DBL_MAX;
    assert(!zreverb_process(&s, x, 2, wet, 4));
    assert(s.cursor == 0);
}

int main(void)
{
    guards();
    for (unsigned m = 0; m < 2; ++m) {
        basis(m);
        lossless(m);
        decay(m);
    }
    damping();
    band_decay();
    diffusion();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
