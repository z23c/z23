/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwavmix/zwavmix.h"

#include <math.h>

static const double k_pi = 3.14159265358979323846;

int zwavmix_equal_power(double pan, double *left, double *right)
{
    double theta, l, r;
    if (!left || !right)
        return 0;
    if (!isfinite(pan) || pan < -1.0 || pan > 1.0)
        return 0;
    theta = (pan + 1.0) * (k_pi * 0.25);
    l = cos(theta);
    r = sin(theta);
    if (!isfinite(l) || !isfinite(r))
        return 0;
    *left = l;
    *right = r;
    return 1;
}

int zwavmix_rolloff(double distance, double ref_distance, double rolloff,
                    double *gain)
{
    double g;
    if (!gain)
        return 0;
    if (!isfinite(distance) || distance < 0.0)
        return 0;
    if (!isfinite(ref_distance) || !(ref_distance > 0.0))
        return 0;
    if (!isfinite(rolloff) || rolloff < 0.0)
        return 0;
    if (distance <= ref_distance || rolloff == 0.0)
        g = 1.0;
    else
        g = ref_distance /
            (ref_distance + rolloff * (distance - ref_distance));
    if (!isfinite(g) || g < 0.0)
        return 0;
    *gain = g;
    return 1;
}

int zwavmix_bus_clear(double *bus, size_t channels)
{
    size_t i;
    if (!bus || channels == 0 || channels > ZWAVMIX_CH_MAX)
        return 0;
    for (i = 0; i < channels; i++)
        bus[i] = 0.0;
    return 1;
}

static int frame_finite(const double *frame, size_t channels)
{
    size_t i;
    for (i = 0; i < channels; i++) {
        if (!isfinite(frame[i]))
            return 0;
    }
    return 1;
}

int zwavmix_bus_add(double *bus, const double *frame, size_t channels,
                    double gain)
{
    size_t i;
    if (!bus || !frame)
        return 0;
    if (channels == 0 || channels > ZWAVMIX_CH_MAX)
        return 0;
    if (!isfinite(gain))
        return 0;
    if (!frame_finite(frame, channels))
        return 0;
    for (i = 0; i < channels; i++)
        bus[i] += frame[i] * gain;
    return 1;
}

int zwavmix_bus_add_spatial(double *bus, size_t channels, double sample,
                            double pan, double distance, double ref_distance,
                            double rolloff)
{
    double g, l, r;
    if (!bus || channels == 0 || channels > ZWAVMIX_CH_MAX)
        return 0;
    if (!isfinite(sample))
        return 0;
    if (!zwavmix_rolloff(distance, ref_distance, rolloff, &g))
        return 0;
    if (channels == 1) {
        bus[0] += sample * g;
        return 1;
    }
    if (!zwavmix_equal_power(pan, &l, &r))
        return 0;
    bus[0] += sample * g * l;
    bus[1] += sample * g * r;
    return 1;
}
