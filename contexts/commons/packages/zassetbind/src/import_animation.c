/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static uint32_t path_components(uint32_t path)
{
    return path == ZASSETIO_ROTATION ? 4u : 3u;
}

static bool append_accessor(zab_template *t, const struct zassetio_gltf_scene *s,
                            uint32_t id, size_t *first)
{
    if (id >= s->count.accessors)
        return false;
    const struct zassetio_gltf_accessor *a = s->data.accessors + id;
    size_t count = (size_t)a->count * a->components;
    if (a->count && count / a->count != a->components)
        return false;
    if (count > ZAB_MAX_ANIMATION_FLOATS - t->animation_float_used)
        return false;
    *first = t->animation_float_used;
    float *out = t->storage.animation_floats + *first;
    if (!zassetio_gltf_read_floats(s, id, out, count))
        return false;
    t->animation_float_used += count;
    return true;
}

static bool import_track(zab_template *t, const struct zassetio_gltf_scene *s,
                         const struct zassetio_gltf_channel *channel)
{
    if (t->track_count >= ZAB_MAX_TRACKS || channel->path == ZASSETIO_WEIGHTS ||
        channel->sampler >= s->count.samplers || channel->node >= t->node_count)
        return false;
    const struct zassetio_gltf_sampler *sampler = s->data.samplers + channel->sampler;
    if (sampler->input >= s->count.accessors)
        return false;
    zab_track *track = t->storage.tracks + t->track_count;
    track->node = channel->node;
    track->path = channel->path;
    track->interpolation = sampler->interpolation;
    track->count = s->data.accessors[sampler->input].count;
    if (!track->count || !append_accessor(t, s, sampler->input, &track->first_time))
        return false;
    const float *times = t->storage.animation_floats + track->first_time;
    for (uint32_t i = 0; i < track->count; ++i)
        if (!isfinite(times[i]) || (i > 0 && times[i] <= times[i - 1]))
            return false;
    if (!append_accessor(t, s, sampler->output, &track->first_value))
        return false;
    ++t->track_count;
    return true;
}

static bool add_time(float *times, uint32_t *count, float value)
{
    uint32_t at = 0;
    while (at < *count && times[at] < value)
        ++at;
    if (at < *count && times[at] == value)
        return true;
    if (*count >= ZAB_MAX_CLIP_TIMES)
        return false;
    for (uint32_t i = *count; i > at; --i)
        times[i] = times[i - 1];
    times[at] = value;
    ++*count;
    return true;
}

static uint32_t make_timeline(const zab_template *t, const zab_clip *clip, float *times)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < clip->track_count; ++i) {
        const zab_track *track = t->storage.tracks + clip->first_track + i;
        const float *source = t->storage.animation_floats + track->first_time;
        for (uint32_t j = 0; j < track->count; ++j)
            if (!add_time(times, &count, source[j]))
                return 0;
    }
    return count;
}

static const float *key_value(const zab_template *t, const zab_track *track,
                              uint32_t key, uint32_t part)
{
    uint32_t dimensions = path_components(track->path);
    uint32_t stride = track->interpolation == ZASSETIO_CUBICSPLINE ? 3u : 1u;
    return t->storage.animation_floats + track->first_value +
           ((size_t)key * stride + part) * dimensions;
}

static uint32_t key_floor(const float *times, uint32_t count, float time)
{
    uint32_t lo = 0, hi = count;
    while (lo + 1 < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (times[mid] <= time)
            lo = mid;
        else
            hi = mid;
    }
    return lo;
}

static void linear_value(const zab_template *t, const zab_track *track,
                         uint32_t key, float u, float *out)
{
    const float *a = key_value(t, track, key, 0);
    const float *b = key_value(t, track, key + 1, 0);
    uint32_t dimensions = path_components(track->path);
    for (uint32_t i = 0; i < dimensions; ++i)
        out[i] = a[i] + (b[i] - a[i]) * u;
}

static void cubic_value(const zab_template *t, const zab_track *track,
                        uint32_t key, float u, float *out)
{
    const float *times = t->storage.animation_floats + track->first_time;
    float dt = times[key + 1] - times[key];
    float u2 = u * u, u3 = u2 * u;
    float h00 = 2 * u3 - 3 * u2 + 1;
    float h10 = u3 - 2 * u2 + u;
    float h01 = -2 * u3 + 3 * u2;
    float h11 = u3 - u2;
    const float *a = key_value(t, track, key, 1);
    const float *b = key_value(t, track, key + 1, 1);
    const float *m0 = key_value(t, track, key, 2);
    const float *m1 = key_value(t, track, key + 1, 0);
    for (uint32_t i = 0; i < path_components(track->path); ++i)
        out[i] = h00 * a[i] + h10 * dt * m0[i] + h01 * b[i] + h11 * dt * m1[i];
}

bool zab_sample_track(const zab_template *t, const zab_track *track,
                      float time, float *out)
{
    const float *times = t->storage.animation_floats + track->first_time;
    uint32_t dimensions = path_components(track->path);
    if (!track->count)
        return false;
    if (time <= times[0] || track->count == 1) {
        memcpy(out, key_value(t, track, 0,
                              track->interpolation == ZASSETIO_CUBICSPLINE ? 1u : 0u),
               dimensions * sizeof *out);
        return true;
    }
    if (time >= times[track->count - 1]) {
        memcpy(out, key_value(t, track, track->count - 1,
                              track->interpolation == ZASSETIO_CUBICSPLINE ? 1u : 0u),
               dimensions * sizeof *out);
        return true;
    }
    uint32_t key = key_floor(times, track->count, time);
    float u = (time - times[key]) / (times[key + 1] - times[key]);
    if (track->interpolation == ZASSETIO_STEP)
        memcpy(out, key_value(t, track, key, 0), dimensions * sizeof *out);
    else if (track->interpolation == ZASSETIO_CUBICSPLINE)
        cubic_value(t, track, key, u, out);
    else
        linear_value(t, track, key, u, out);
    return true;
}

bool zab_apply_track(zanim_trs *pose, uint32_t path, const float *value)
{
    uint32_t dimensions = path_components(path);
    for (uint32_t i = 0; i < dimensions; ++i)
        if (!isfinite(value[i]))
            return false;
    if (path == ZASSETIO_TRANSLATION)
        memcpy(&pose->t, value, sizeof pose->t);
    else if (path == ZASSETIO_ROTATION) {
        memcpy(&pose->r, value, sizeof pose->r);
        return zab_quat_normalize(&pose->r);
    } else if (path == ZASSETIO_SCALE)
        memcpy(&pose->s, value, sizeof pose->s);
    else
        return false;
    return true;
}

static bool fill_key(zanim_key *key, const zab_template *t, const zab_clip *clip,
                     uint32_t node, float time)
{
    key->time = time;
    key->pose = t->storage.nodes[node].local;
    for (uint32_t i = 0; i < clip->track_count; ++i) {
        const zab_track *track = t->storage.tracks + clip->first_track + i;
        float value[4];
        if (track->interpolation != ZASSETIO_LINEAR)
            continue;
        if (track->node == node &&
            (!zab_sample_track(t, track, time, value) ||
             !zab_apply_track(&key->pose, track->path, value)))
            return false;
    }
    return zab_quat_normalize(&key->pose.r);
}

static bool node_animated(const zab_template *t, const zab_clip *clip, uint32_t node)
{
    for (uint32_t i = 0; i < clip->track_count; ++i) {
        const zab_track *track = t->storage.tracks + clip->first_track + i;
        if (track->node == node && track->interpolation == ZASSETIO_LINEAR)
            return true;
    }
    return false;
}

static bool build_channel(zab_template *t, const zab_clip *clip, uint32_t node,
                          const float *times, uint32_t time_count)
{
    if (t->channel_count >= ZAB_MAX_NODE_CHANNELS ||
        time_count > ZAB_MAX_ANIMATION_KEYS - t->key_used)
        return false;
    zab_node_channel *channel = t->storage.channels + t->channel_count;
    zanim_key *keys = t->storage.keys + t->key_used;
    for (uint32_t i = 0; i < time_count; ++i)
        if (!fill_key(keys + i, t, clip, node, times[i]))
            return false;
    channel->node = node;
    channel->channel = (zanim_channel){keys, time_count};
    ++t->channel_count;
    t->key_used += time_count;
    return true;
}

static bool build_channels(zab_template *t, const zab_clip *clip,
                           const float *times, uint32_t time_count)
{
    for (uint32_t i = 0; i < t->node_count; ++i)
        if (node_animated(t, clip, i) &&
            !build_channel(t, clip, i, times, time_count))
            return false;
    return true;
}

static bool import_clip(zab_template *t, const struct zassetio_gltf_scene *s,
                        uint32_t index, zab_import_scratch *scratch)
{
    const struct zassetio_gltf_animation *source = s->data.animations + index;
    if (source->channel_count > ZAB_MAX_TRACKS - t->track_count)
        return false;
    zab_clip clip = {.first_track = t->track_count,
                     .first_channel = t->channel_count};
    for (uint32_t i = 0; i < source->channel_count; ++i)
        if (!import_track(t, s, s->data.channels + source->first_channel + i))
            return false;
    clip.track_count = t->track_count - clip.first_track;
    uint32_t time_count = make_timeline(t, &clip, scratch->timeline);
    if (!time_count || !build_channels(t, &clip, scratch->timeline, time_count))
        return false;
    clip.channel_count = t->channel_count - clip.first_channel;
    clip.start_time = scratch->timeline[0];
    clip.end_time = scratch->timeline[time_count - 1];
    t->storage.clips[index] = clip;
    return true;
}

bool zab_import_animations(zab_template *t, const struct zassetio_gltf_scene *s,
                           zab_import_scratch *scratch)
{
    if (s->count.animations > ZAB_MAX_CLIPS)
        return false;
    for (uint32_t i = 0; i < s->count.animations; ++i)
        if (!import_clip(t, s, i, scratch))
            return false;
    t->clip_count = s->count.animations;
    return true;
}
