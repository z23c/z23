/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Scalar and transform keyframe tracks. */
#include "zseq_internal.h"

#define ZSEQ_UNIT_TOLERANCE 1e-6

static bool finite_array(const double *v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(v[i])) return false;
    return true;
}

static int time_check(double time, double previous)
{
    if (!isfinite(time) || time < 0.0) return ZSEQ_ERR_VALUE;
    return time < previous ? ZSEQ_ERR_ORDER : ZSEQ_OK;
}

static int key_check(const zseq_key *key)
{
    const double v[3] = { key->value, key->tan_in, key->tan_out };
    return finite_array(v, 3) ? ZSEQ_OK : ZSEQ_ERR_VALUE;
}

static int xform_key_check(const zseq_xform_key *key)
{
    if (!finite_array(key->position, 3) || !finite_array(key->rotation, 4))
        return ZSEQ_ERR_VALUE;
    double norm = 0.0;
    for (int i = 0; i < 4; ++i) norm += key->rotation[i] * key->rotation[i];
    return fabs(norm - 1.0) <= ZSEQ_UNIT_TOLERANCE ? ZSEQ_OK : ZSEQ_ERR_VALUE;
}

int zseq_curve_check(const zseq_curve *curve)
{
    if (curve == NULL || curve->keys == NULL || curve->count == 0u ||
        (unsigned)curve->interp > (unsigned)ZSEQ_HERMITE)
        return ZSEQ_ERR_ARGS;
    if (curve->count > ZSEQ_MAX_KEYS) return ZSEQ_ERR_CAPACITY;
    double previous = 0.0;
    for (uint32_t i = 0; i < curve->count; ++i) {
        int rc = time_check(curve->keys[i].time, previous);
        if (rc == ZSEQ_OK) rc = key_check(&curve->keys[i]);
        if (rc != ZSEQ_OK) return rc;
        previous = curve->keys[i].time;
    }
    return ZSEQ_OK;
}

int zseq_xform_check(const zseq_xform_track *track)
{
    if (track == NULL || track->keys == NULL || track->count == 0u ||
        (unsigned)track->interp > (unsigned)ZSEQ_LINEAR)
        return ZSEQ_ERR_ARGS;
    if (track->count > ZSEQ_MAX_KEYS) return ZSEQ_ERR_CAPACITY;
    double previous = 0.0;
    for (uint32_t i = 0; i < track->count; ++i) {
        int rc = time_check(track->keys[i].time, previous);
        if (rc == ZSEQ_OK) rc = xform_key_check(&track->keys[i]);
        if (rc != ZSEQ_OK) return rc;
        previous = track->keys[i].time;
    }
    return ZSEQ_OK;
}

int zseq_curve_init(zseq_curve *curve, const zseq_key *keys, uint32_t count,
                    zseq_interp interp)
{
    const zseq_curve candidate = { keys, count, interp };
    if (curve == NULL) return ZSEQ_ERR_ARGS;
    const int rc = zseq_curve_check(&candidate);
    if (rc != ZSEQ_OK) return rc;
    if (zseq_overlaps(curve, sizeof *curve, keys, (size_t)count * sizeof *keys))
        return ZSEQ_ERR_ALIAS;
    *curve = candidate;
    return ZSEQ_OK;
}

int zseq_xform_init(zseq_xform_track *track, const zseq_xform_key *keys,
                    uint32_t count, zseq_interp interp)
{
    const zseq_xform_track candidate = { keys, count, interp };
    if (track == NULL) return ZSEQ_ERR_ARGS;
    const int rc = zseq_xform_check(&candidate);
    if (rc != ZSEQ_OK) return rc;
    if (zseq_overlaps(track, sizeof *track, keys, (size_t)count * sizeof *keys))
        return ZSEQ_ERR_ALIAS;
    *track = candidate;
    return ZSEQ_OK;
}

/* Number of keys at or before `time`, by binary search. `stride` and the
 * leading `double time` member let both key types share it. */
static uint32_t keys_at_or_before(const void *keys, size_t stride,
                                  uint32_t count, double time)
{
    uint32_t lo = 0u, hi = count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        double key_time;
        memcpy(&key_time, (const unsigned char *)keys + stride * mid,
               sizeof key_time);
        if (key_time <= time) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

static double segment_value(const zseq_curve *curve, const zseq_key *a,
                            const zseq_key *b, double time)
{
    if (curve->interp == ZSEQ_STEP) return a->value;
    const double span = b->time - a->time;
    const double u = (time - a->time) / span;
    if (curve->interp == ZSEQ_LINEAR)
        return (1.0 - u) * a->value + u * b->value;
    const double v = 1.0 - u;
    return (1.0 + 2.0 * u) * v * v * a->value + u * v * v * span * a->tan_out
         + u * u * (3.0 - 2.0 * u) * b->value - u * u * v * span * b->tan_in;
}

int zseq_curve_eval(const zseq_curve *curve, double time, double *out)
{
    if (curve == NULL || curve->keys == NULL || curve->count == 0u || out == NULL)
        return ZSEQ_ERR_ARGS;
    if (!isfinite(time)) return ZSEQ_ERR_VALUE;
    if (zseq_overlaps(out, sizeof *out, curve->keys,
                      (size_t)curve->count * sizeof *curve->keys) ||
        zseq_overlaps(out, sizeof *out, curve, sizeof *curve))
        return ZSEQ_ERR_ALIAS;
    const uint32_t n = keys_at_or_before(curve->keys, sizeof *curve->keys,
                                         curve->count, time);
    double value;
    if (n == 0u) value = curve->keys[0].value;
    else if (n == curve->count) value = curve->keys[n - 1u].value;
    else value = segment_value(curve, &curve->keys[n - 1u], &curve->keys[n], time);
    if (!isfinite(value)) return ZSEQ_ERR_VALUE;
    *out = value;
    return ZSEQ_OK;
}

static void quat_normalize(double q[4])
{
    const double n = sqrt(q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]);
    if (n > 0.0)
        for (int i = 0; i < 4; ++i) q[i] /= n;
}

void zseq_slerp(const double a[4], const double b[4], double u, double out[4])
{
    double dot = a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3];
    const double sign = dot < 0.0 ? -1.0 : 1.0; /* take the short arc */
    dot *= sign;
    double wa = 1.0 - u, wb = u;
    if (dot < 0.9995) {
        const double angle = acos(dot);
        const double s = sin(angle);
        wa = sin(wa * angle) / s;
        wb = sin(wb * angle) / s;
    }
    for (int i = 0; i < 4; ++i) out[i] = wa * a[i] + wb * sign * b[i];
    quat_normalize(out);
}

static void key_pose(const zseq_xform_key *key, zseq_xform *pose)
{
    memcpy(pose->position, key->position, sizeof pose->position);
    memcpy(pose->rotation, key->rotation, sizeof pose->rotation);
    quat_normalize(pose->rotation);
}

static void segment_pose(const zseq_xform_key *a, const zseq_xform_key *b,
                         double time, zseq_xform *pose)
{
    const double u = (time - a->time) / (b->time - a->time);
    for (int i = 0; i < 3; ++i)
        pose->position[i] = (1.0 - u) * a->position[i] + u * b->position[i];
    zseq_slerp(a->rotation, b->rotation, u, pose->rotation);
}

int zseq_xform_eval(const zseq_xform_track *track, double time,
                    zseq_xform *out)
{
    if (track == NULL || track->keys == NULL || track->count == 0u || out == NULL)
        return ZSEQ_ERR_ARGS;
    if (!isfinite(time)) return ZSEQ_ERR_VALUE;
    if (zseq_overlaps(out, sizeof *out, track->keys,
                      (size_t)track->count * sizeof *track->keys) ||
        zseq_overlaps(out, sizeof *out, track, sizeof *track))
        return ZSEQ_ERR_ALIAS;
    const uint32_t n = keys_at_or_before(track->keys, sizeof *track->keys,
                                         track->count, time);
    zseq_xform pose;
    if (n == 0u) key_pose(&track->keys[0], &pose);
    else if (n == track->count || track->interp == ZSEQ_STEP)
        key_pose(&track->keys[n - 1u], &pose);
    else segment_pose(&track->keys[n - 1u], &track->keys[n], time, &pose);
    if (!finite_array(pose.position, 3)) return ZSEQ_ERR_VALUE;
    *out = pose;
    return ZSEQ_OK;
}
