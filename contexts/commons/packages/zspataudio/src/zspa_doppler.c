/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspa_internal.h"

static int scene_speed(const zspa_scene *scene)
{
    if (!scene || !(scene->rate > 0) || !(scene->sound_mps > 1)) return 0;
    return zspa_finite(scene->rate) && zspa_finite(scene->sound_mps);
}

bool zspa_alias_ok(double rate, double bandwidth_hz, double ratio)
{
    double top;
    if (!zspa_finite(rate) || !zspa_finite(bandwidth_hz) || !zspa_finite(ratio)) return false;
    if (!(rate > 0) || !(bandwidth_hz >= 0) || !(ratio > 0)) return false;
    top = zspa_mul(bandwidth_hz, ratio);
    return top < zspa_mul(rate, 0.5);
}

static double project(const zspa_scene *scene, const zspa_source *src, int *ok)
{
    zspa_v3 dir = zspa_sub3(scene->ear.pos, src->pos);
    double dist = zspa_length(dir);
    double limit;
    double v_src;
    double v_ear;
    *ok = 0;
    if (!(dist > 1e-9) || !zspa_v3_ok(src->vel) || !zspa_v3_ok(scene->ear.vel)) return 0;
    dir.x = zspa_div(dir.x, dist);
    dir.y = zspa_div(dir.y, dist);
    dir.z = zspa_div(dir.z, dist);
    v_src = zspa_dot(src->vel, dir);
    v_ear = zspa_sub(0, zspa_dot(scene->ear.vel, dir));
    if (!zspa_finite(v_src) || !zspa_finite(v_ear)) return 0;
    limit = zspa_mul(scene->sound_mps, 0.99);
    v_src = zspa_clamp(v_src, zspa_sub(0, limit), limit);
    v_ear = zspa_clamp(v_ear, zspa_sub(0, limit), limit);
    *ok = 1;
    return zspa_div(zspa_add(scene->sound_mps, v_ear), zspa_sub(scene->sound_mps, v_src));
}

bool zspa_doppler(const zspa_scene *scene, const zspa_source *src, double *ratio)
{
    int ok = 0;
    double r;
    if (!ratio || !src || !scene_speed(scene) || !zspa_v3_ok(src->pos)) return false;
    if (!zspa_v3_ok(scene->ear.pos)) return false;
    r = project(scene, src, &ok);
    if (!ok || !zspa_finite(r) || !(r > 0)) return false;
    *ratio = r;
    return true;
}
