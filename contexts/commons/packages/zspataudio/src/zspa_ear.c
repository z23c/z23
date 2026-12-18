/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspa_internal.h"
#include <math.h>

static int near_one(double x)
{
    return x > 0.999999 && x < 1.000001;
}

bool zspa_basis_ok(const zspa_ear *ear)
{
    double dot;
    if (!ear || !zspa_v3_ok(ear->pos) || !zspa_v3_ok(ear->vel)) return false;
    if (!zspa_v3_ok(ear->forward) || !zspa_v3_ok(ear->up)) return false;
    if (!near_one(zspa_length(ear->forward)) || !near_one(zspa_length(ear->up))) return false;
    dot = zspa_dot(ear->forward, ear->up);
    return dot > -1e-6 && dot < 1e-6;
}

static int axes(const zspa_ear *ear, zspa_v3 *right)
{
    *right = zspa_cross(ear->up, ear->forward);
    return near_one(zspa_length(*right));
}

static void ild(double azimuth, double *left, double *right)
{
    double pan = zspa_clamp(zspa_div(azimuth, zspa_pi()), -1, 1);
    double shade;
    *left = zspa_sqrt(zspa_mul(0.5, zspa_sub(1, pan)));
    *right = zspa_sqrt(zspa_mul(0.5, zspa_add(1, pan)));
    if (pan > 0) {
        shade = zspa_sub(1, zspa_mul(0.25, pan));
        *left = zspa_mul(*left, shade);
    } else if (pan < 0) {
        shade = zspa_sub(1, zspa_mul(0.25, zspa_sub(0, pan)));
        *right = zspa_mul(*right, shade);
    }
}

static void itd(const zspa_scene *scene, double azimuth, double *left, double *right)
{
    double samples = zspa_mul(scene->rate, zspa_div(scene->head_m, scene->sound_mps));
    samples = zspa_mul(samples, zspa_add(azimuth, sin(azimuth)));
    if (samples >= 0) {
        *left = samples;
        *right = 0;
        return;
    }
    *left = 0;
    *right = zspa_sub(0, samples);
}

static int pan_rates(const zspa_scene *scene)
{
    if (!(scene->rate > 0) || !(scene->sound_mps > 1) || !(scene->head_m > 0)) return 0;
    if (!zspa_finite(scene->rate) || !zspa_finite(scene->sound_mps)) return 0;
    return zspa_finite(scene->head_m);
}

static int pan_finite(const zspa_ears *p)
{
    if (!zspa_finite(p->left_gain) || !zspa_finite(p->right_gain)) return 0;
    return zspa_finite(p->left_delay) && zspa_finite(p->right_delay);
}

bool zspa_pan(const zspa_scene *scene, zspa_v3 source, zspa_ears *out)
{
    zspa_v3 right;
    zspa_v3 rel;
    double lateral;
    double front;
    zspa_ears local;
    if (!scene || !out || !zspa_basis_ok(&scene->ear) || !pan_rates(scene)) return false;
    if (!zspa_v3_ok(source) || !axes(&scene->ear, &right)) return false;
    rel = zspa_sub3(source, scene->ear.pos);
    lateral = zspa_dot(rel, right);
    front = zspa_dot(rel, scene->ear.forward);
    if (lateral == 0 && front == 0) return false;
    local.azimuth = atan2(lateral, front);
    ild(local.azimuth, &local.left_gain, &local.right_gain);
    itd(scene, local.azimuth, &local.left_delay, &local.right_delay);
    if (!pan_finite(&local)) return false;
    *out = local;
    return true;
}
