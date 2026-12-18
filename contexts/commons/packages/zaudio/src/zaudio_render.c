/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: clip mixer rendering: panning, resampling and soft clipping. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <limits.h>
#include <math.h>

static struct zaudio_clip *voice_clip(zaudio_mixer *mixer,
                                      const struct zaudio_voice *voice)
{
    if (!voice->clip_id || voice->clip_id > ZAUDIO_MAX_CLIPS)
        return NULL;
    return &mixer->clips[voice->clip_id - 1u];
}

/* Length of a vector after scaling by its largest component, so coordinates
 * near the float extreme stay finite in double. */
static double scaled_length(double a, double b, double c)
{
    double scale = fabs(a);
    double abs_b = fabs(b);
    double abs_c = fabs(c);
    if (abs_b > scale)
        scale = abs_b;
    if (abs_c > scale)
        scale = abs_c;
    if (scale == 0.0)
        return 0.0;
    a /= scale;
    b /= scale;
    c /= scale;
    return scale * sqrt(a * a + b * b + c * c);
}

static double listener_dot(const double delta[3], const float basis[3])
{
    return delta[0] * (double)basis[0] + delta[1] * (double)basis[1] +
           delta[2] * (double)basis[2];
}

static void spatial_gains(const zaudio_mixer *mixer,
                          const struct zaudio_voice *voice,
                          float *left, float *right)
{
    double delta[3];
    double distance;
    double attenuation;
    double side;
    double ahead;
    double horizontal;
    double pan;
    double gain;
    if (!voice->spatial) {
        *left = voice->gain;
        *right = voice->gain;
        return;
    }
    delta[0] = (double)voice->x - (double)mixer->listener_pos[0];
    delta[1] = (double)voice->y - (double)mixer->listener_pos[1];
    delta[2] = (double)voice->z - (double)mixer->listener_pos[2];
    distance = scaled_length(delta[0], delta[1], delta[2]);
    if (!isfinite(distance) || distance >= (double)voice->max_dist) {
        *left = 0.0f;
        *right = 0.0f;
        return;
    }
    attenuation = distance <= (double)voice->min_dist
                      ? 1.0
                      : (double)voice->min_dist / distance;
    side = listener_dot(delta, mixer->listener_right);
    ahead = listener_dot(delta, mixer->listener_forward);
    horizontal = scaled_length(side, ahead, 0.0);
    pan = 0.0;
    if (horizontal > 1.0e-12) {
        pan = side / horizontal;
        if (pan < -1.0)
            pan = -1.0;
        else if (pan > 1.0)
            pan = 1.0;
    }
    gain = (double)voice->gain * attenuation;
    *left = (float)(gain * sqrt(0.5 * (1.0 - pan)));
    *right = (float)(gain * sqrt(0.5 * (1.0 + pan)));
}

struct stereo_sample {
    float left;
    float right;
};

static struct stereo_sample interpolated_sample(const struct zaudio_clip *clip,
                                                 double position,
                                                 bool looping)
{
    size_t index = (size_t)position;
    double fraction = position - (double)index;
    size_t next = index + 1u;
    if (next >= clip->frame_count)
        next = looping ? 0u : index;
    uint32_t channels = clip->channels;
    const float *a = clip->samples + index * channels;
    const float *b = clip->samples + next * channels;
    uint32_t right_a = channels == 2u ? 1u : 0u;
    uint32_t right_b = channels == 2u ? 1u : 0u;
    struct stereo_sample sample;
    sample.left = (float)(a[0] + ((double)b[0] - a[0]) * fraction);
    sample.right = (float)(a[right_a] +
                           ((double)b[right_b] - a[right_a]) * fraction);
    return sample;
}

static void advance_voice(struct zaudio_voice *voice, size_t frame_count,
                          double step)
{
    double next = voice->position + step;
    if (!isfinite(next)) {
        voice->active = false;
    } else if (voice->looping) {
        if (next >= (double)frame_count)
            next = fmod(next, (double)frame_count);
        voice->position = next;
    } else if (next >= (double)frame_count) {
        voice->active = false;
    } else {
        voice->position = next;
    }
}

struct mix_lane {
    struct zaudio_voice *voice;
    struct zaudio_clip *clip;
    double step;
    double left;
    double right;
};

static bool prepare_lane(zaudio_mixer *mixer, struct zaudio_voice *voice,
                         struct mix_lane *lane)
{
    float left;
    float right;
    struct zaudio_clip *clip = voice_clip(mixer, voice);
    if (!clip || !clip->samples || !clip->frame_count)
        return false;
    spatial_gains(mixer, voice, &left, &right);
    lane->voice = voice;
    lane->clip = clip;
    lane->step = (double)voice->pitch * (double)clip->sample_rate_hz /
                 (double)mixer->sample_rate_hz;
    lane->left = left;
    lane->right = right;
    return true;
}

static void lane_frame(struct mix_lane *lane, double *mix_l, double *mix_r)
{
    struct stereo_sample sample;
    if (!lane->voice->active)
        return;
    sample = interpolated_sample(lane->clip, lane->voice->position,
                                 lane->voice->looping);
    *mix_l += (double)sample.left * lane->left;
    *mix_r += (double)sample.right * lane->right;
    advance_voice(lane->voice, lane->clip->frame_count, lane->step);
}

static float soft_clip(double value)
{
    if (!isfinite(value))
        return value > 0.0 ? 1.0f : (value < 0.0 ? -1.0f : 0.0f);
    /* tanh is saturated here; clamping keeps the float cast finite. */
    if (value > 16.0)
        value = 16.0;
    else if (value < -16.0)
        value = -16.0;
    return tanhf((float)value);
}

bool zaudio_mix_stereo(zaudio_mixer *mixer, float *out_interleaved_lr,
                       size_t frames)
{
    struct mix_lane lanes[ZAUDIO_MAX_VOICES];
    uint32_t lane_count = 0;
    if (!mixer || !out_interleaved_lr || !valid_rate(mixer->sample_rate_hz))
        return false;
    if (frames > SIZE_MAX / (2u * sizeof(*out_interleaved_lr)))
        return false;
    for (uint32_t i = 0; i < ZAUDIO_MAX_VOICES; i++) {
        if (!mixer->voices[i].active)
            continue;
        if (prepare_lane(mixer, &mixer->voices[i], &lanes[lane_count]))
            lane_count++;
    }
    for (size_t frame = 0; frame < frames; frame++) {
        double mix_l = 0.0;
        double mix_r = 0.0;
        for (uint32_t i = 0; i < lane_count; i++)
            lane_frame(&lanes[i], &mix_l, &mix_r);
        out_interleaved_lr[frame * 2u] = soft_clip(mix_l);
        out_interleaved_lr[frame * 2u + 1u] = soft_clip(mix_r);
    }
    return true;
}
