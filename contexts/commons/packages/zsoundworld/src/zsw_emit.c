/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsw_internal.h"
#include "zvoice/zvoice.h"

#include <math.h>
#include <string.h>

static const double zsw_pi2 = 6.283185307179586;

static uint32_t lcg(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

static int chunk_step(zsw_surface surface, double rate, double *mono, size_t n)
{
    float tmp[ZSPA_MAX_FRAMES];
    size_t i;
    if (n == 0 || n > ZSPA_MAX_FRAMES) return 0;
    if (!zspa_footstep((int)surface, rate, tmp, n)) return 0;
    for (i = 0; i < n; ++i) mono[i] = (double)tmp[i];
    return 1;
}

static zsw_status foot_hard(zsw_surface surface, double rate, double *mono,
                            size_t frames)
{
    size_t done = 0;
    while (done < frames) {
        size_t n = frames - done;
        if (n > ZSPA_MAX_FRAMES) n = ZSPA_MAX_FRAMES;
        if (!chunk_step(surface, rate, mono + done, n)) return ZSW_ERR_STATE;
        done += n;
    }
    return ZSW_OK;
}

static int soft_coeff(zsw_surface surface, double rate, double *coeff)
{
    double hz = (surface == ZSW_WATER) ? 700.0 : 5400.0;
    return zspa_lowpass_coeff(hz, rate, coeff);
}

static zsw_status foot_soft(zsw_surface surface, double rate, double *mono,
                            size_t frames)
{
    double coeff = 0;
    double state = 0;
    uint32_t noise = (surface == ZSW_WATER) ? 0x51Au : 0xC0FFu;
    size_t i;
    if (!soft_coeff(surface, rate, &coeff)) return ZSW_ERR_ARG;
    for (i = 0; i < frames; ++i) {
        double env = 0.45 / (1.0 + (double)i);
        double white = ((int32_t)(lcg(&noise) >> 8) / 8388608.0) - 1.0;
        double y = 0;
        if (!zspa_lowpass(coeff, &state, white * env, &y)) return ZSW_ERR_STATE;
        mono[i] = y;
    }
    return ZSW_OK;
}

zsw_status zsw_footstep(zsw_surface surface, double rate, double *mono,
                        size_t frames)
{
    if (!mono) return ZSW_ERR_ARG;
    if ((unsigned)surface > (unsigned)ZSW_WATER) return ZSW_ERR_ARG;
    if (!zsw_num_ok(rate) || rate < 8000.0 || rate > 192000.0) return ZSW_ERR_ARG;
    if (rate != floor(rate)) return ZSW_ERR_ARG;
    if (frames == 0 || frames > ZSW_MAX_FRAMES) return ZSW_ERR_RANGE;
    if ((unsigned)surface <= (unsigned)ZSW_TILE)
        return foot_hard(surface, rate, mono, frames);
    return foot_soft(surface, rate, mono, frames);
}

zsw_status zsw_trigger_step(zsw_world *w, uint32_t id)
{
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (id >= w->emitter_count) return ZSW_ERR_ID;
    if (w->emitters[id].kind != ZSW_FOOTSTEP) return ZSW_ERR_STATE;
    st = zsw_footstep(w->emitters[id].surface, w->rate, w->step_pcm[id], ZSW_STEP);
    if (st != ZSW_OK) return st;
    w->step_at[id] = 0;
    w->step_n[id] = ZSW_STEP;
    return ZSW_OK;
}

static double harm_weight(int k, double throttle)
{
    double taper = 1.0 / (1.0 + 0.45 * (double)k);
    return taper + 0.15 * throttle * (double)k;
}

static double harm_scale(double rpm, double throttle)
{
    return (0.35 + 0.65 * throttle) * (0.5 + 0.5 * rpm / 4000.0);
}

static int dominant(double rpm, double throttle, double ratio, zsw_tone *out)
{
    int k;
    int best = 0;
    double peak = -1;
    double energy = 0;
    for (k = 0; k < ZSW_HARM; ++k) {
        double w = harm_weight(k, throttle);
        energy += w * w;
        if (w > peak) {
            peak = w;
            best = k;
        }
    }
    out->hz = (rpm / 60.0) * (double)(best + 1) * ratio;
    out->doppler = ratio;
    out->energy = energy * harm_scale(rpm, throttle);
    return isfinite(out->hz) && isfinite(out->energy);
}

static int speed_ratio(const zsw_world *w, uint32_t id, double *ratio)
{
    zspa_scene scene;
    zspa_source src;
    zsw_scene_of(w, &scene);
    memset(&src, 0, sizeof src);
    src.pos.x = w->emitters[id].pos.x;
    src.pos.y = w->emitters[id].pos.y;
    src.pos.z = w->emitters[id].pos.z;
    src.vel.x = w->emitters[id].vel.x;
    src.vel.y = w->emitters[id].vel.y;
    src.vel.z = w->emitters[id].vel.z;
    *ratio = 1;
    if (!zspa_doppler(&scene, &src, ratio)) *ratio = 1;
    return *ratio > 0.0 && isfinite(*ratio);
}

zsw_status zsw_engine_probe(const zsw_world *w, uint32_t id, zsw_tone *out)
{
    double ratio = 1;
    zsw_tone tone;
    if (!w || !out) return ZSW_ERR_ARG;
    if (!(w->rate >= 8000.0)) return ZSW_ERR_STATE;
    if (id >= w->emitter_count) return ZSW_ERR_ID;
    if (w->emitters[id].kind != ZSW_ENGINE) return ZSW_ERR_STATE;
    if (!speed_ratio(w, id, &ratio)) return ZSW_ERR_STATE;
    if (!dominant(w->emitters[id].rpm, w->emitters[id].throttle, ratio, &tone))
        return ZSW_ERR_STATE;
    *out = tone;
    return ZSW_OK;
}

static int engine_sample(zsw_world *w, uint32_t id, double ratio, double *sample)
{
    const zsw_emitter_desc *em = &w->emitters[id];
    double sum = 0;
    int k;
    for (k = 0; k < ZSW_HARM; ++k) {
        double freq = (em->rpm / 60.0) * (double)(k + 1) * ratio;
        double step = zsw_pi2 * freq / w->rate;
        w->phase[id][k] += step;
        if (w->phase[id][k] >= zsw_pi2)
            w->phase[id][k] = fmod(w->phase[id][k], zsw_pi2);
        sum += sin(w->phase[id][k]) * harm_weight(k, em->throttle);
    }
    *sample = 0.12 * harm_scale(em->rpm, em->throttle) * sum;
    return isfinite(*sample);
}

static int step_sample(zsw_world *w, uint32_t id, double *sample)
{
    if (w->step_at[id] >= w->step_n[id]) {
        *sample = 0;
        return 1;
    }
    *sample = w->step_pcm[id][w->step_at[id]];
    w->step_at[id] += 1;
    return isfinite(*sample);
}

static int rain_sample(zsw_world *w, uint32_t id, double *sample)
{
    double white = ((int32_t)(lcg(&w->noise[id]) >> 8) / 8388608.0) - 1.0;
    double low = 0;
    if (!zspa_lowpass(w->lp_c[2], &w->phase[id][0], white, &low)) return 0;
    *sample = 0.55 * low + 0.45 * white;
    return isfinite(*sample);
}

static int voice_sample(zsw_world *w, uint32_t id, double *sample)
{
    double sum = 0;
    int k;
    w->phase[id][1] += zsw_pi2 * 150.0 / w->rate;
    if (w->phase[id][1] >= zsw_pi2) w->phase[id][1] -= zsw_pi2;
    for (k = 1; k <= 8; ++k)
        sum += sin(w->phase[id][1] * (double)k) / (double)k;
    *sample = 0.18 * sum;
    return isfinite(*sample);
}

int zsw_emitter_mono(zsw_world *w, uint32_t id, double ratio, double *sample)
{
    const zsw_emitter_desc *em = &w->emitters[id];
    int ok = 0;
    if (em->kind == ZSW_FOOTSTEP) ok = step_sample(w, id, sample);
    else if (em->kind == ZSW_ENGINE) ok = engine_sample(w, id, ratio, sample);
    else if (em->kind == ZSW_AMBIENT) ok = rain_sample(w, id, sample);
    else ok = voice_sample(w, id, sample);
    if (!ok) return 0;
    *sample *= em->gain;
    return isfinite(*sample);
}

static double dot(zsw_v3 a, zsw_v3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

int zsw_voice_pan(const zsw_world *w, uint32_t id, double *left, double *right)
{
    zvoice_frame frame;
    int16_t stereo[2 * ZVOICE_SAMPLES];
    zsw_v3 up = w->ear.up, forward = w->ear.forward;
    /* Match zspa_pan's up × forward convention for the listener's right. */
    zsw_v3 lateral = {up.y * forward.z - up.z * forward.y,
                      up.z * forward.x - up.x * forward.z,
                      up.x * forward.y - up.y * forward.x};
    int i;
    const zsw_emitter_desc *em = &w->emitters[id];
    memset(stereo, 0, sizeof stereo);
    for (i = 0; i < ZVOICE_SAMPLES; ++i) frame.pcm[i] = 1000;
    zsw_v3 world_rel = {em->pos.x - w->ear.pos.x, em->pos.y - w->ear.pos.y,
                        em->pos.z - w->ear.pos.z};
    /* Normalize direction so zvoice_spatial_mix supplies pan without duplicating 1/d attenuation. */
    double dist = sqrt(dot(world_rel, world_rel));
    if (dist > 1e-9) {
        world_rel.x /= dist;
        world_rel.y /= dist;
        world_rel.z /= dist;
    }
    zvoice_position rel = {dot(world_rel, lateral), dot(world_rel, up),
                           dot(world_rel, forward)};
    zvoice_spatial_mix(&frame, rel, stereo);
    *left = (double)stereo[0] / 1000.0;
    *right = (double)stereo[1] / 1000.0;
    return isfinite(*left) && isfinite(*right);
}
