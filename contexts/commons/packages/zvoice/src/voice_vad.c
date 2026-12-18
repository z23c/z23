/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice_internal.h"

static bool speech(zvc_vad *v, const int16_t *pcm, size_t n)
{
    double power = 0;
    unsigned crossings = 0;
    int sign = 0;
    for (size_t i = 0; i < n; ++i) {
        int x = pcm[i];
        power += (double)x * x;
        if (!x) continue;
        int next = x > 0 ? 1 : -1;
        if (sign && sign != next) ++crossings;
        sign = next;
    }
    power /= n;
    if (v->floor_power < 1024) v->floor_power = 1024;
    /* A full cycle gives two crossings in a 20 ms window. */
    if (crossings >= 4 && crossings <= 136 && power >= 10 * v->floor_power)
        return true;
    if (!v->hold) {
        double rate = power < v->floor_power ? 0.15 : 0.04;
        v->floor_power += rate * (power - v->floor_power);
    }
    return false;
}

bool zvc_gate(zvc_vad *v, int16_t *pcm, size_t n)
{
    if (!v || !pcm || !valid_count(n)) return false;
    bool active = speech(v, pcm, n);
    bool transmit = active || v->hold;
    if (active) v->hold = ZVC_HANGOVER;
    else if (v->hold) --v->hold;

    /* Finish release inside the final transmitted hangover frame. */
    double target = v->hold ? 1 : 0;
    size_t ramp = active ? n / 10 : n;
    double start = v->gain;
    for (size_t i = 0; i < n; ++i) {
        v->gain = i < ramp ? start + (target - start) * (i + 1) / ramp : target;
        pcm[i] = (int16_t)(pcm[i] * v->gain);
    }
    return transmit;
}
