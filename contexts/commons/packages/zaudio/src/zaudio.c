/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fixed-capacity clip mixer: clips, voice handles and listener. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <math.h>
#include <string.h>

bool zaudio_mixer_init(zaudio_mixer *mixer, uint32_t sample_rate_hz)
{
    if (!mixer || !valid_rate(sample_rate_hz))
        return false;
    memset(mixer, 0, sizeof(*mixer));
    mixer->sample_rate_hz = sample_rate_hz;
    mixer->listener_forward[2] = -1.0f;
    mixer->listener_right[0] = 1.0f;
    return true;
}

static bool valid_clip_args(const zaudio_mixer *mixer, const float *samples,
                            size_t frame_count, uint32_t channels,
                            uint32_t sample_rate_hz)
{
    if (!mixer || !samples || !valid_rate(mixer->sample_rate_hz))
        return false;
    if (!frame_count || (channels != 1u && channels != 2u))
        return false;
    if (!valid_rate(sample_rate_hz) || frame_count > SIZE_MAX / channels)
        return false;
    return true;
}

zaudio_clip_t zaudio_add_clip(zaudio_mixer *mixer, const float *samples,
                              size_t frame_count, uint32_t channels,
                              uint32_t sample_rate_hz)
{
    if (!valid_clip_args(mixer, samples, frame_count, channels, sample_rate_hz))
        return 0;
    size_t sample_count = frame_count * channels;
    for (size_t i = 0; i < sample_count; i++) {
        if (!isfinite(samples[i]))
            return 0;
    }
    for (uint32_t i = 0; i < ZAUDIO_MAX_CLIPS; i++) {
        if (mixer->clips[i].samples)
            continue;
        mixer->clips[i].samples = samples;
        mixer->clips[i].frame_count = frame_count;
        mixer->clips[i].channels = channels;
        mixer->clips[i].sample_rate_hz = sample_rate_hz;
        return i + 1u;
    }
    return 0;
}

static struct zaudio_voice *find_voice(zaudio_mixer *mixer,
                                       zaudio_voice_t handle)
{
    if (!mixer || !handle)
        return NULL;
    uint32_t index = (uint32_t)handle;
    uint32_t generation = (uint32_t)(handle >> 32);
    if (index >= ZAUDIO_MAX_VOICES || !generation)
        return NULL;
    struct zaudio_voice *voice = &mixer->voices[index];
    if (!voice->active || voice->generation != generation)
        return NULL;
    return voice;
}

zaudio_voice_t zaudio_play(zaudio_mixer *mixer, zaudio_clip_t clip,
                           float gain, float pitch, bool looping)
{
    if (!mixer || !clip || clip > ZAUDIO_MAX_CLIPS)
        return 0;
    if (!mixer->clips[clip - 1u].samples || !isfinite(gain) || gain < 0.0f)
        return 0;
    if (!isfinite(pitch) || pitch <= 0.0f)
        return 0;
    for (uint32_t i = 0; i < ZAUDIO_MAX_VOICES; i++) {
        struct zaudio_voice *voice = &mixer->voices[i];
        if (voice->active || voice->generation == UINT32_MAX)
            continue;
        voice->generation++;
        voice->position = 0.0;
        voice->gain = gain;
        voice->pitch = pitch;
        voice->x = 0.0f;
        voice->y = 0.0f;
        voice->z = 0.0f;
        voice->min_dist = 1.0f;
        voice->max_dist = 1.0f;
        voice->clip_id = clip;
        voice->looping = looping;
        voice->spatial = false;
        voice->active = true;
        return ((zaudio_voice_t)voice->generation << 32) | i;
    }
    return 0;
}

bool zaudio_stop(zaudio_mixer *mixer, zaudio_voice_t handle)
{
    struct zaudio_voice *voice = find_voice(mixer, handle);
    if (!voice)
        return false;
    voice->active = false;
    return true;
}

bool zaudio_voice_active(const zaudio_mixer *mixer, zaudio_voice_t handle)
{
    return find_voice((zaudio_mixer *)mixer, handle) != NULL;
}

bool zaudio_voice_set_gain(zaudio_mixer *mixer, zaudio_voice_t handle,
                           float gain)
{
    struct zaudio_voice *voice = find_voice(mixer, handle);
    if (!voice || !isfinite(gain) || gain < 0.0f)
        return false;
    voice->gain = gain;
    return true;
}

static bool valid_spatial(float x, float y, float z,
                          float min_dist, float max_dist)
{
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        return false;
    if (!isfinite(min_dist) || !isfinite(max_dist))
        return false;
    return min_dist > 0.0f && max_dist >= min_dist;
}

bool zaudio_voice_set_spatial(zaudio_mixer *mixer, zaudio_voice_t handle,
                              float x, float y, float z,
                              float min_dist, float max_dist)
{
    struct zaudio_voice *voice = find_voice(mixer, handle);
    if (!voice || !valid_spatial(x, y, z, min_dist, max_dist))
        return false;
    voice->x = x;
    voice->y = y;
    voice->z = z;
    voice->min_dist = min_dist;
    voice->max_dist = max_dist;
    voice->spatial = true;
    return true;
}

static bool normalized_vector(const float input[3], float output[3])
{
    double length = 0.0;
    for (size_t i = 0; i < 3; i++) {
        if (!isfinite(input[i]))
            return false;
        length += (double)input[i] * input[i];
    }
    length = sqrt(length);
    if (!isfinite(length) || length <= 1.0e-12)
        return false;
    for (size_t i = 0; i < 3; i++)
        output[i] = (float)(input[i] / length);
    return true;
}

bool zaudio_listener_set(zaudio_mixer *mixer, const float pos[3],
                         const float forward[3], const float right[3])
{
    if (!mixer || !pos || !forward || !right)
        return false;
    float new_forward[3], new_right[3];
    if (!normalized_vector(forward, new_forward) ||
        !normalized_vector(right, new_right))
        return false;
    for (size_t i = 0; i < 3; i++) {
        if (!isfinite(pos[i]))
            return false;
    }
    memcpy(mixer->listener_pos, pos, sizeof(mixer->listener_pos));
    memcpy(mixer->listener_forward, new_forward, sizeof(new_forward));
    memcpy(mixer->listener_right, new_right, sizeof(new_right));
    return true;
}
