/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

static int v3_ok(zspa_v3 v)
{
    if (!zva_finite(v.x) || !zva_finite(v.y) || !zva_finite(v.z)) return 0;
    return 1;
}

static int unit_ok(zspa_v3 v)
{
    double n = v.x * v.x + v.y * v.y + v.z * v.z;
    if (n < 0.98 || n > 1.02) return 0;
    return 1;
}

static int ortho_ok(zspa_v3 a, zspa_v3 b)
{
    double d = a.x * b.x + a.y * b.y + a.z * b.z;
    if (d < -1e-4 || d > 1e-4) return 0;
    return 1;
}

static int cylinders_ok(int n)
{
    if (n < 2 || n > 12) return 0;
    if ((n & 1) != 0) return 0;
    return 1;
}

static enum zcontract_err finite_drive(const zva_drive *d)
{
    if (!zva_finite(d->rpm) || !zva_finite(d->throttle)) return ZCONTRACT_INVALID_ARG;
    if (!zva_finite(d->engine_load) || !zva_finite(d->gear_ratio))
        return ZCONTRACT_INVALID_ARG;
    if (!zva_finite(d->sample_rate) || !zva_finite(d->speed_mps))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static enum zcontract_err range_drive(const zva_drive *d)
{
    if (d->rpm < 0 || d->rpm > 20000) return ZCONTRACT_OUT_OF_RANGE;
    if (d->speed_mps < 0 || d->speed_mps > 200) return ZCONTRACT_OUT_OF_RANGE;
    if (d->sample_rate < 8000 || d->sample_rate > 192000) return ZCONTRACT_OUT_OF_RANGE;
    if (d->throttle < 0 || d->throttle > 1) return ZCONTRACT_OUT_OF_RANGE;
    if (d->engine_load < 0 || d->engine_load > 1) return ZCONTRACT_OUT_OF_RANGE;
    if (d->gear_ratio <= 0 || d->gear_ratio > 40) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err enums_ok(const zva_drive *d)
{
    if (!cylinders_ok(d->cylinders)) return ZCONTRACT_OUT_OF_RANGE;
    if (d->gear < -1 || d->gear > 6) return ZCONTRACT_OUT_OF_RANGE;
    if ((unsigned)d->surface > ZVA_SNOW) return ZCONTRACT_OUT_OF_RANGE;
    if ((unsigned)d->place > ZVA_EXTERIOR_PASSBY) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err wheels_ok(const zva_drive *d)
{
    int i;
    for (i = 0; i < ZVA_WHEELS; ++i) {
        double k = d->wheel[i].kappa;
        double a = d->wheel[i].alpha_rad;
        if (!zva_finite(k) || !zva_finite(a)) return ZCONTRACT_INVALID_ARG;
        if (k < -2 || k > 2) return ZCONTRACT_OUT_OF_RANGE;
        if (a < -1.2 || a > 1.2) return ZCONTRACT_OUT_OF_RANGE;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err space_ok(const zva_drive *d)
{
    if (!v3_ok(d->vehicle_pos) || !v3_ok(d->vehicle_vel)) return ZCONTRACT_INVALID_ARG;
    if (!v3_ok(d->ear.pos) || !v3_ok(d->ear.vel)) return ZCONTRACT_INVALID_ARG;
    if (!v3_ok(d->ear.forward) || !v3_ok(d->ear.up)) return ZCONTRACT_INVALID_ARG;
    if (!unit_ok(d->ear.forward) || !unit_ok(d->ear.up)) return ZCONTRACT_OUT_OF_RANGE;
    if (!ortho_ok(d->ear.forward, d->ear.up)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zva_check(const zva_synth *synth, const zva_drive *drive,
                             const float *pcm, size_t frames, const zva_meters *meters)
{
    enum zcontract_err err;
    if (!synth || !drive || !pcm || !meters) return ZCONTRACT_INVALID_ARG;
    if (synth->magic != ZVA_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (frames == 0) return ZCONTRACT_INVALID_ARG;
    if (frames > ZVA_MAX_FRAMES) return ZCONTRACT_CAPACITY;
    err = finite_drive(drive);
    if (err != ZCONTRACT_OK) return err;
    err = range_drive(drive);
    if (err != ZCONTRACT_OK) return err;
    err = enums_ok(drive);
    if (err != ZCONTRACT_OK) return err;
    err = wheels_ok(drive);
    if (err != ZCONTRACT_OK) return err;
    err = space_ok(drive);
    if (err != ZCONTRACT_OK) return err;
    if (drive->sample_rate != (double)synth->rate) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}
