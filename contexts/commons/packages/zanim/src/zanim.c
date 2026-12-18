/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
int zanim_validate_skeleton(const zanim_bone *bones, uint32_t count)
{
    uint32_t i;
    if (!bones || count == 0)
        return -1;
    for (i = 0; i < count; i++) {
        int32_t p = bones[i].parent_idx;
        if (p < -1 || (int64_t)p >= (int64_t)i)
            return -1;
        if (!trs_ok(&bones[i].bind))
            return -1;
    }
    return 0;
}

static int keys_ok(const zanim_key *keys, uint32_t n)
{
    uint32_t i;
    if (!keys || n == 0)
        return 0;
    for (i = 0; i < n; i++) {
        if (!finf(keys[i].time))
            return 0;
        if (i > 0 && keys[i].time < keys[i - 1].time)
            return 0;
        if (!trs_ok(&keys[i].pose))
            return 0;
    }
    return 1;
}

static uint32_t key_floor(const zanim_key *keys, uint32_t n, float t)
{
    uint32_t lo = 0;
    uint32_t hi = n;
    while (lo + 1u < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (keys[mid].time <= t)
            lo = mid;
        else
            hi = mid;
    }
    return lo;
}

static float wrap_time(float t, float t0, float t1, int mode, int *ok)
{
    float span = t1 - t0;
    float u;
    *ok = 1;
    if (!finf(span)) {
        *ok = 0;
        return t0;
    }
    if (mode == ZANIM_SAMPLE_CLAMP || !(span > 0.f)) {
        if (t < t0)
            return t0;
        if (t > t1)
            return t1;
        return t;
    }
    u = (t - t0) / span;
    if (!finf(u)) {
        *ok = 0;
        return t0;
    }
    u = u - floorf(u);
    if (u < 0.f)
        u += 1.f;
    return t0 + u * span;
}

static int sample_one(const zanim_channel *ch, float time, int mode, zanim_trs *out)
{
    float t0;
    float t1;
    float t;
    float u;
    float denom;
    uint32_t i;
    int ok;
    if (!keys_ok(ch->keys, ch->count))
        return 0;
    if (ch->count == 1u) {
        *out = ch->keys[0].pose;
        out->r = qnorm(out->r);
        return 1;
    }
    t0 = ch->keys[0].time;
    t1 = ch->keys[ch->count - 1u].time;
    t = wrap_time(time, t0, t1, mode, &ok);
    if (!ok)
        return 0;
    i = key_floor(ch->keys, ch->count, t);
    if (i + 1u >= ch->count) {
        *out = ch->keys[i].pose;
        out->r = qnorm(out->r);
        return 1;
    }
    denom = ch->keys[i + 1u].time - ch->keys[i].time;
    if (!(denom > 0.f)) {
        *out = ch->keys[i].pose;
        out->r = qnorm(out->r);
        return 1;
    }
    u = (t - ch->keys[i].time) / denom;
    if (!finf(u))
        return 0;
    *out = lerp_trs(ch->keys[i].pose, ch->keys[i + 1u].pose, u);
    return trs_ok(out);
}

int zanim_sample_clip(const zanim_channel *channels, uint32_t bone_count,
                      float time, int mode, zanim_trs *out)
{
    uint32_t i;
    if (!channels || !out || bone_count == 0)
        return -1;
    if (mode != ZANIM_SAMPLE_CLAMP && mode != ZANIM_SAMPLE_LOOP)
        return -1;
    if (!finf(time))
        return -1;
    for (i = 0; i < bone_count; i++) {
        if (!sample_one(&channels[i], time, mode, &out[i]))
            return -1;
    }
    return 0;
}

int zanim_blend_poses(const zanim_trs *a, const zanim_trs *b, uint32_t count,
                      float weight, zanim_trs *out)
{
    uint32_t i;
    if (!a || !b || !out)
        return -1;
    if (!finf(weight) || weight < 0.f || weight > 1.f)
        return -1;
    for (i = 0; i < count; i++) {
        if (!trs_ok(&a[i]) || !trs_ok(&b[i]))
            return -1;
        out[i] = lerp_trs(a[i], b[i], weight);
        if (!trs_ok(&out[i]))
            return -1;
    }
    return 0;
}

int zanim_eval_world_poses(const zanim_bone *bones, const zanim_trs *local,
                           uint32_t count, zanim_trs *world)
{
    uint32_t i;
    if (zanim_validate_skeleton(bones, count) != 0)
        return -1;
    if (!local || !world)
        return -1;
    for (i = 0; i < count; i++) {
        int32_t p = bones[i].parent_idx;
        if (!trs_ok(&local[i]))
            return -1;
        if (p < 0)
            world[i] = local[i];
        else
            world[i] = mul_trs(world[p], local[i]);
        world[i].r = qnorm(world[i].r);
        if (!trs_ok(&world[i]))
            return -1;
    }
    return 0;
}
