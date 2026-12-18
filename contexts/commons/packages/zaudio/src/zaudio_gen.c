/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: procedural sine, square and seeded-noise generators. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <math.h>

static bool valid_wave_args(const float *out, size_t frames,
                            uint32_t sample_rate_hz, float frequency_hz,
                            float amplitude)
{
    if (!out || !frames || !valid_rate(sample_rate_hz))
        return false;
    if (!isfinite(frequency_hz) || frequency_hz < 0.0f ||
        frequency_hz > sample_rate_hz / 2.0f)
        return false;
    return isfinite(amplitude) && amplitude >= 0.0f;
}

static double advance_phase(double phase, double step)
{
    phase += step;
    if (phase >= 1.0)
        phase -= floor(phase);
    return phase;
}

bool zaudio_gen_sine(float *out, size_t frames, uint32_t sample_rate_hz,
                     float frequency_hz, float amplitude)
{
    if (!valid_wave_args(out, frames, sample_rate_hz, frequency_hz, amplitude))
        return false;
    double step = (double)frequency_hz / sample_rate_hz;
    double phase = 0.0;
    const double tau = 6.283185307179586476925286766559;
    for (size_t i = 0; i < frames; i++) {
        out[i] = amplitude * (float)sin(phase * tau);
        phase = advance_phase(phase, step);
    }
    return true;
}

bool zaudio_gen_square(float *out, size_t frames, uint32_t sample_rate_hz,
                       float frequency_hz, float amplitude)
{
    if (!valid_wave_args(out, frames, sample_rate_hz, frequency_hz, amplitude))
        return false;
    double step = (double)frequency_hz / sample_rate_hz;
    double phase = 0.0;
    for (size_t i = 0; i < frames; i++) {
        out[i] = phase < 0.5 ? amplitude : -amplitude;
        phase = advance_phase(phase, step);
    }
    return true;
}

bool zaudio_gen_noise_seeded(float *out, size_t frames, float amplitude,
                             uint64_t seed)
{
    if (!out || !frames || !isfinite(amplitude) || amplitude < 0.0f)
        return false;
    uint64_t state = seed ? seed : UINT64_C(0x9e3779b97f4a7c15);
    for (size_t i = 0; i < frames; i++) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        uint32_t bits = (uint32_t)(state >> 40);
        float unit = (float)((double)bits / 8388607.5 - 1.0);
        out[i] = amplitude * unit;
    }
    return true;
}

