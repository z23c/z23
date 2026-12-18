/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfl_internal.h"

#include "zcontract/zcontract.h"

static int crossed(float previous, float sample)
{
    if (previous < 0.0f && sample >= 0.0f)
        return 1;
    if (previous >= 0.0f && sample < 0.0f)
        return 1;
    return 0;
}

enum zfl_err zfl_measure_rms_peak(const float *pcm, uint32_t frame_count,
                                  struct zfl_metrics *out)
{
    size_t bytes = 0;
    double sum = 0.0;
    float peak = 0.0f;
    float previous = 0.0f;
    uint32_t crossings = 0;
    uint32_t i;
    struct zfl_metrics metrics;
    if (!pcm || !out || frame_count == 0u)
        return ZFL_INVALID_ARG;
    if (!zfl_pcm_bytes(frame_count, &bytes))
        return ZFL_OUT_OF_RANGE;
    if (zfl_overlap(pcm, bytes, out, sizeof *out))
        return ZFL_INVALID_ARG;
    for (i = 0; i < frame_count; i++) {
        float sample = pcm[i];
        float mag;
        if (!zfl_finite_f(sample))
            return ZFL_OUT_OF_RANGE;
        mag = sample < 0.0f ? -sample : sample;
        if (mag > peak)
            peak = mag;
        sum += (double)sample * (double)sample;
        if (i > 0u && crossed(previous, sample))
            crossings++;
        previous = sample;
    }
    metrics.rms = (float)zfl_sqrt(sum / (double)frame_count);
    metrics.peak = peak;
    metrics.zero_crossing_rate = (float)crossings / (float)frame_count;
    *out = metrics;
    return ZFL_OK;
}

static int quantize_i16(float sample, int16_t *out)
{
    double scaled;
    long value;
    if (!zfl_finite_f(sample))
        return 0;
    if (sample == 0.0f) {
        *out = 0;
        return 1;
    }
    scaled = (double)sample * 32768.0;
    if (scaled >= 32767.0)
        value = 32767;
    else if (scaled <= -32768.0)
        value = -32768;
    else if (scaled > 0.0)
        value = (long)(scaled + 0.5);
    else
        value = -(long)(-scaled + 0.5);
    *out = (int16_t)value;
    return 1;
}

static void store_le_i16(unsigned char out[2], int16_t sample)
{
    uint16_t bits = (uint16_t)sample;
    out[0] = (unsigned char)bits;
    out[1] = (unsigned char)(bits >> 8);
}

enum zfl_err zfl_pcm_digest(const float *pcm, uint32_t frame_count,
                            uint64_t *out_digest)
{
    size_t bytes = 0;
    struct zcontract_digest digest;
    uint32_t i;
    if (!pcm || !out_digest || frame_count == 0u)
        return ZFL_INVALID_ARG;
    if (!zfl_pcm_bytes(frame_count, &bytes))
        return ZFL_OUT_OF_RANGE;
    if (zfl_overlap(pcm, bytes, out_digest, sizeof *out_digest))
        return ZFL_INVALID_ARG;
    for (i = 0; i < frame_count; i++) {
        if (!zfl_finite_f(pcm[i]))
            return ZFL_OUT_OF_RANGE;
    }
    zcontract_digest_init(&digest);
    for (i = 0; i < frame_count; i++) {
        unsigned char encoded[2];
        int16_t quantized = 0;
        if (!quantize_i16(pcm[i], &quantized))
            return ZFL_OUT_OF_RANGE;
        store_le_i16(encoded, quantized);
        if (zcontract_digest_update(&digest, encoded, sizeof encoded) != ZCONTRACT_OK)
            return ZFL_INVALID_ARG;
    }
    *out_digest = zcontract_digest_finish(&digest);
    return ZFL_OK;
}
