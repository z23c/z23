// SPDX-License-Identifier: Apache-2.0
#include "zfac_internal.h"

// Two-pole low-pass sections, reset per frame for independent observations.
typedef struct { double a, b, c, s1, s2; } section;

static section lowpass(double cutoff, unsigned rate)
{
    double t = tan(3.141592653589793 * cutoff / rate);
    double q = 1 / (1 + sqrt(2) * t + t * t);
    return (section){t * t * q, 2 * (t * t - 1) * q,
                     (1 - sqrt(2) * t + t * t) * q, 0, 0};
}

static double power(section *f, double x)
{
    double y = f->a * x + f->s1;
    f->s1 = 2 * f->a * x - f->b * y + f->s2;
    f->s2 = f->a * x - f->c * y;
    return y * y;
}

static bool measure(zfac_speech *s, const float *pcm, size_t n, unsigned rate)
{
    section f1 = lowpass(850, rate), f2 = lowpass(2800, rate);
    double total = 0, low = 0, below = 0;
    for (size_t i = 0; i < n; ++i) {
        double x = pcm[i];
        if (!(fabs(x) <= 1))
            return false;
        total += x * x;
        low += power(&f1, x);
        below += power(&f2, x);
    }
    s->rms = sqrt(total / n);
    double scale = total > 0 ? total : 1;
    s->low = fmin(low / scale, 1);
    s->mid = fmax(0, fmin(below / scale, 1) - s->low);
    s->high = total > 0 ? fmax(0, 1 - s->low - s->mid) : 0;
    return true;
}

static void classify(const zfac_speech *s, double *goal)
{
    if (s->rms < .001) {
        goal[ZFAC_SIL] = 1;
        return;
    }
    double open = fmin(1, s->rms * 4);
    double voiced = fmin(1, (s->rms - .001) * 50);
    double l = s->low, m = s->mid, h = s->high;
    goal[ZFAC_MBP] = 1 - voiced;
    goal[ZFAC_AA] = voiced * l * open;
    goal[ZFAC_OO] = voiced * l * (1 - open);
    goal[ZFAC_EE] = voiced * m * (1 - h);
    goal[ZFAC_TH] = voiced * m * h;
    goal[ZFAC_FV] = voiced * h * (1 - h);
    goal[ZFAC_SS] = voiced * h * h;
}

static void silence(zfac_speech *s)
{
    *s = (zfac_speech){0};
    s->w[ZFAC_SIL] = 1;
}

bool zfac_sync(zfac_speech *s, const float *pcm, size_t n, unsigned rate)
{
    if (!s)
        return false;
    if (!pcm || rate < 8000 || rate > 192000 || !n || n > rate ||
        !measure(s, pcm, n, rate)) {
        silence(s);
        return false;
    }
    double goal[ZFAC_VISEME_COUNT] = {0};
    classify(s, goal);
    double sum = 0;
    for (size_t i = 0; i < ZFAC_VISEME_COUNT; ++i)
        sum += s->w[i];
    if (sum == 0)
        s->w[ZFAC_SIL] = 1;
    sum = 0;
    for (size_t i = 0; i < ZFAC_VISEME_COUNT; ++i) {
        zfac_damp(&s->w[i], &s->velocity[i], goal[i], 40, (double)n / rate);
        s->w[i] = fmax(0, s->w[i]);
        sum += s->w[i];
    }
    for (size_t i = 0; i < ZFAC_VISEME_COUNT; ++i)
        s->w[i] /= sum;
    if (goal[ZFAC_SIL] == 1 && s->w[ZFAC_SIL] > 1 - 1e-8)
        silence(s);
    return true;
}
