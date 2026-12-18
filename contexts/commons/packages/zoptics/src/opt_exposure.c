// SPDX-License-Identifier: Apache-2.0
#include "zopt_internal.h"

bool zopt_ev100(float f_stop, float shutter_s, float iso, double *ev)
{
    if (!ev || !positive(f_stop) || !positive(shutter_s) || !positive(iso))
        return false;
    *ev = log2((double)f_stop * f_stop / shutter_s) - log2(iso / 100.0);
    return true;
}

bool zopt_multiplier(double ev, double *multiplier)
{
    if (!multiplier || !isfinite(ev) || ev < -1023 || ev > 1074)
        return false;
    double value = exp2(-ev) / 1.2;
    if (!positive(value))
        return false;
    *multiplier = value;
    return true;
}

static bool histogram(const zopt_rgb *frame, size_t pixels, size_t *bins, double *logs)
{
    for (size_t i = 0; i < pixels; ++i) {
        if (!valid_rgb(frame[i]))
            return false;
        double log_y = log2(fmax(0x1p-16, luminance(frame[i])));
        unsigned bin = (unsigned)fmin(63, (log_y + 16) * 2);
        ++bins[bin];
        logs[bin] += log_y;
    }
    return true;
}

// Fractional boundary bins contribute the retained fraction of their log sum.
static double trimmed_mean(const size_t *bins, const double *logs, double lo, double hi)
{
    double rank = 0, sum = 0;
    for (unsigned i = 0; i < ZOPT_BINS; ++i) {
        double end = rank + bins[i];
        double overlap = fmin(end, hi) - fmax(rank, lo);
        if (overlap > 0)
            sum += logs[i] * (overlap / bins[i]);
        rank = end;
    }
    return sum / (hi - lo);
}

static bool valid_settings(zopt_settings s)
{
    return s.low_pct >= 0 && s.low_pct < s.high_pct && s.high_pct <= 100
        && nonnegative(s.speed_up) && nonnegative(s.speed_down);
}

bool zopt_adapt(const zopt_rgb *frame, size_t pixels, zopt_settings s,
                double previous_ev, double seconds, zopt_meter *out)
{
    double previous_gain;
    if (!frame || !out || !pixels || pixels > SIZE_MAX / sizeof(*frame)
        || !valid_settings(s) || !nonnegative(seconds)
        || !zopt_multiplier(previous_ev, &previous_gain))
        return false;

    zopt_meter result = {};
    double logs[ZOPT_BINS] = {};
    double lo = s.low_pct * pixels / 100, hi = s.high_pct * pixels / 100;
    if (hi <= lo || !histogram(frame, pixels, result.bins, logs))
        return false;
    result.mean_log2 = trimmed_mean(result.bins, logs, lo, hi);
    // Reflected-light calibration constant 12.5 at ISO 100.
    result.target_ev100 = result.mean_log2 + 3;
    double delta = result.target_ev100 - previous_ev;
    double speed = delta > 0 ? s.speed_up : s.speed_down;
    double alpha = seconds > 1 && speed > DBL_MAX / seconds
                 ? 1 : -expm1(-speed * seconds);
    result.ev100 = previous_ev + alpha * delta;
    if (!zopt_multiplier(result.ev100, &result.multiplier))
        return false;
    *out = result;
    return true;
}
