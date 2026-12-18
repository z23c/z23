/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: acoustic Doppler ratio and fractional-phase mono resampling. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <float.h>
#include <math.h>

#define ZAUD_RATIO_MIN 0.25
#define ZAUD_RATIO_MAX 4.0
#define ZAUD_MAX_STEP 16.0

bool zaud_doppler_ratio(zaud_vec3 listener_pos, zaud_vec3 listener_vel,
                        zaud_vec3 source_pos, zaud_vec3 source_vel,
                        float *ratio)
{
    if (!ratio || !zaud_finite3(listener_pos) || !zaud_finite3(listener_vel) ||
        !zaud_finite3(source_pos) || !zaud_finite3(source_vel))
        return false;
    zaud_d3 line = zaud_delta(listener_pos, source_pos);
    double value = 1.0;
    if (zaud_unit(&line)) {
        zaud_d3 vl = {listener_vel.x, listener_vel.y, listener_vel.z};
        zaud_d3 vs = {source_vel.x, source_vel.y, source_vel.z};
        double num = ZAUD_SPEED_OF_SOUND + zaud_dot(vl, line);
        double den = ZAUD_SPEED_OF_SOUND + zaud_dot(vs, line);
        if (den <= 0.0)
            value = ZAUD_RATIO_MAX;
        else if (num <= 0.0)
            value = ZAUD_RATIO_MIN;
        else
            value = num / den;
    }
    *ratio = (float)fmin(fmax(value, ZAUD_RATIO_MIN), ZAUD_RATIO_MAX);
    return true;
}

static float tap(const float *pcm, size_t frames, size_t index, size_t back,
                 size_t ahead, bool loop)
{
    if (loop)
        return pcm[(index + ahead + frames - back % frames) % frames];
    if (back > index)
        return pcm[0];
    size_t at = index - back + ahead;
    return pcm[at < frames ? at : frames - 1u];
}

/* Cubic Hermite read in double precision. False if any of the four taps is
 * non-finite or the interpolated value does not fit a float. `position` is
 * nonnegative and, after loop wrapping, below `frames`. */
static bool cubic_read(const float *pcm, size_t frames, double position,
                       bool loop, float *sample)
{
    size_t i = (size_t)position;
    double t = position - (double)i;
    double a = tap(pcm, frames, i, 1, 0, loop);
    double b = pcm[i];
    double c = tap(pcm, frames, i, 0, 1, loop);
    double d = tap(pcm, frames, i, 0, 2, loop);
    if (!isfinite(a) || !isfinite(b) || !isfinite(c) || !isfinite(d))
        return false;
    double value = b + 0.5 * t * (c - a +
                   t * (2.0 * a - 5.0 * b + 4.0 * c - d +
                        t * (3.0 * (b - c) + d - a)));
    if (!isfinite(value) || fabs(value) > FLT_MAX)
        return false;
    *sample = (float)value;
    return true;
}

float zaud_sample_cubic(const float *pcm, size_t frames, double position,
                        bool loop)
{
    if (!pcm || !frames || frames > SIZE_MAX / 2u || !isfinite(position) ||
        position < 0.0)
        return 0.0f;
    if (loop)
        position = fmod(position, (double)frames);
    float sample = 0.0f;
    if (position >= (double)frames ||
        !cubic_read(pcm, frames, position, loop, &sample))
        return 0.0f;
    return sample;
}

static double advance(double phase, double step, size_t frames, bool loop)
{
    phase += step;
    if (loop && phase >= (double)frames)
        phase = fmod(phase, (double)frames);
    return phase;
}

/* Dry run of a block: every read it would make must succeed, so a rejected
 * block leaves `out` and the phase untouched. */
static bool block_readable(const float *pcm, size_t frames, double phase,
                           double step, bool loop, size_t out_frames)
{
    float sample;
    for (size_t i = 0; i < out_frames; i++) {
        if (!loop && !(phase < (double)frames))
            break;
        double at = loop ? fmod(phase, (double)frames) : phase;
        if (!cubic_read(pcm, frames, at, loop, &sample))
            return false;
        phase = advance(phase, step, frames, loop);
    }
    return true;
}

size_t zaud_resample(const float *pcm, size_t frames, double *phase,
                     double step, bool loop, float *out, size_t out_frames)
{
    if (!pcm || !frames || frames > SIZE_MAX / 2u || !phase || !out ||
        !isfinite(*phase) || *phase < 0.0 || !(step > 0.0) ||
        step > ZAUD_MAX_STEP ||
        !block_readable(pcm, frames, *phase, step, loop, out_frames))
        return 0;
    size_t produced = 0;
    for (size_t i = 0; i < out_frames; i++) {
        bool live = loop || *phase < (double)frames;
        out[i] = live ? zaud_sample_cubic(pcm, frames, *phase, loop) : 0.0f;
        if (!live)
            continue;
        produced++;
        *phase = advance(*phase, step, frames, loop);
    }
    return produced;
}
