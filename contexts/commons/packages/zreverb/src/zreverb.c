/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zreverb/zreverb.h"
#include <math.h>
#include <stdint.h>
#include <string.h>

static const double norm = 0x1.6a09e667f3bcdp-2;

static unsigned next_prime(unsigned n)
{
    for (;; ++n) {
        unsigned d = 2;
        while (d * d <= n && n % d != 0) ++d;
        if (d * d > n) return n;
    }
}

static bool valid_time(double t)
{
    return (t >= 0.01 && t <= 3600) || t == INFINITY;
}

static void tune(zreverb_line *line, unsigned length, unsigned rate,
                 double low, double high)
{
    double dc = pow(10.0, -3.0 * length / (rate * low));
    double ny = pow(10.0, -3.0 * length / (rate * high));
    line->length = length;
    line->pole = (dc - ny) / (dc + ny);
    line->feed = dc * (1 - line->pole);
}

static void place_taps(zreverb *s, unsigned rate)
{
    uint32_t seed = 173;
    s->spacing = rate / 1000;
    for (unsigned ch = 0; ch < 2; ++ch) {
        for (unsigned i = 0; i < ZREVERB_TAPS; ++i) {
            seed = seed * 1664525u + 1013904223u;
            unsigned lag = i * s->spacing + (seed >> 16) % s->spacing;
            s->taps[ch][i] = 2 * lag + (seed >> 31);
        }
    }
}

bool zreverb_init(zreverb *s, unsigned rate, double low, double high,
                  zreverb_matrix matrix, double early)
{
    static const unsigned ms[] = {6, 7, 8, 9, 10, 11, 13, 15};
    static const unsigned us[] = {541, 1153, 1979};
    if (!s || rate < 8000 || rate > 192000 || !valid_time(low) ||
        !valid_time(high) || high > low || !(early >= 0 && early <= 1) ||
        (matrix != ZREVERB_HADAMARD && matrix != ZREVERB_HOUSEHOLDER))
        return false;

    memset(s, 0, sizeof *s);
    s->matrix = matrix;
    s->early = early;
    unsigned previous = 0;
    for (unsigned i = 0; i < 8; ++i) {
        unsigned n = rate * ms[i] / 1000;
        previous = next_prime(n > previous ? n : previous + 1);
        tune(&s->lines[i], previous, rate, low, high);
    }
    for (unsigned i = 0; i < 3; ++i)
        s->stages[i].length = next_prime(rate * us[i] / 1000000);
    place_taps(s, rate);
    return true;
}

double zreverb_diffuse(zreverb *s, double x)
{
    for (unsigned i = 0; i < 3; ++i) {
        zreverb_diffuser *a = &s->stages[i];
        double delayed = a->samples[a->head];
        double y = delayed - 0.625 * x;
        a->samples[a->head] = x + 0.625 * y;
        a->head = (a->head + 1) % a->length;
        x = y;
    }
    return x;
}

static void mix(double v[8], zreverb_matrix matrix)
{
    if (matrix == ZREVERB_HOUSEHOLDER) {
        double sum = 0;
        for (unsigned i = 0; i < 8; ++i) sum += v[i];
        for (unsigned i = 0; i < 8; ++i) v[i] -= sum * 0.25;
        return;
    }
    for (unsigned bit = 1; bit < 8; bit *= 2) {
        for (unsigned i = 0; i < 8; ++i) {
            if (i & bit) continue;
            double a = v[i], b = v[i + bit];
            v[i] = a + b;
            v[i + bit] = a - b;
        }
    }
    for (unsigned i = 0; i < 8; ++i) v[i] *= norm;
}

void zreverb_late(zreverb *s, double x, double out[2])
{
    double v[8], left = 0, right = 0;
    for (unsigned i = 0; i < 8; ++i) {
        zreverb_line *a = &s->lines[i];
        v[i] = a->samples[a->head];
        left += (i & 1) ? -v[i] : v[i];
        right += (i & 2) ? -v[i] : v[i];
    }
    out[0] = left * norm;
    out[1] = right * norm;
    mix(v, s->matrix);
    for (unsigned i = 0; i < 8; ++i) {
        zreverb_line *a = &s->lines[i];
        a->memory = a->feed * v[i] + a->pole * a->memory;
        a->samples[a->head] = a->memory + norm * x;
        a->head = (a->head + 1) % a->length;
    }
}

static double reflect(const zreverb *s, unsigned channel)
{
    double sum = 0;
    for (unsigned i = 0; i < ZREVERB_TAPS; ++i) {
        unsigned tap = s->taps[channel][i];
        double x = s->history[(s->cursor + 6144 - tap / 2) % 6144];
        sum += (tap & 1) ? -x : x;
    }
    return sum * (norm * 0.5) * s->early;
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

bool zreverb_process(zreverb *s, const double *input, size_t frames,
                     double *output, size_t capacity)
{
    if (!s || !input || !output || !s->spacing ||
        frames > SIZE_MAX / (2 * sizeof(double)) || frames > capacity / 2)
        return false;
    size_t bytes = frames * sizeof(double);
    if (overlap(input, bytes, output, bytes * 2) ||
        overlap(s, sizeof *s, input, bytes) ||
        overlap(s, sizeof *s, output, bytes * 2)) return false;
    for (size_t i = 0; i < frames; ++i)
        if (!(fabs(input[i]) <= 1e100)) return false;

    for (size_t i = 0; i < frames; ++i) {
        double *out = output + 2 * i;
        s->history[s->cursor] = input[i];
        zreverb_late(s, zreverb_diffuse(s, input[i]), out);
        if (s->early > 0) {
            out[0] += reflect(s, 0);
            out[1] += reflect(s, 1);
        }
        s->cursor = (s->cursor + 1) % 6144;
    }
    return true;
}
