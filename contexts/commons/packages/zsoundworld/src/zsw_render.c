/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsw_internal.h"

#include <math.h>
#include <string.h>

enum { ZSW_CHUNK = 128 };

typedef struct {
    double low;
    double high;
    double early;
} zsw_decay;

static int tune_slot(zsw_world *w, int slot, const zsw_decay *decay)
{
    zreverb_matrix matrix = slot ? ZREVERB_HOUSEHOLDER : ZREVERB_HADAMARD;
    if (!zreverb_init(&w->wet[slot], (unsigned)w->rate, decay->low, decay->high,
                      matrix, decay->early))
        return 0;
    w->tuned[slot] = w->listener_room;
    return 1;
}

static int prepare_reverb(const zsw_world *w, zsw_decay *decay)
{
    int room = w->listener_room;
    if (w->room_count > ZSW_MAX_ROOMS || room < 0 || (uint32_t)room >= w->room_count)
        return 0;
    if (w->tuned[0] == room || w->tuned[1] == room) return 1;
    return zsw_decay_of(w, (uint32_t)room, &decay->low, &decay->high, &decay->early);
}

static int wet_target(zsw_world *w, const zsw_decay *decay)
{
    int room = w->listener_room;
    if (w->tuned[0] == room) return 0;
    if (w->tuned[1] == room) return 1;
    if (w->tuned[0] < 0 && w->tuned[1] < 0)
        return tune_slot(w, 0, decay) ? 0 : -1;
    if (w->blend == 0) return tune_slot(w, 1, decay) ? 1 : -1;
    if (w->blend == 1) return tune_slot(w, 0, decay) ? 0 : -1;
    /* Fade out the quieter network before clearing its delay lines. */
    return w->blend < 0.5 ? 0 : 1;
}

static double slew(double *state, double target)
{
    double step = 0.0015;
    double d = target - *state;
    if (d > step) d = step;
    if (d < -step) d = -step;
    *state += d;
    return *state;
}

static int split_bands(zsw_world *w, uint32_t id, double x, double band[ZSW_BANDS])
{
    double b0 = 0;
    double b1 = 0;
    double b2 = 0;
    if (!zspa_lowpass(w->lp_c[0], &w->lp_s[id][0], x, &b0)) return 0;
    if (!zspa_lowpass(w->lp_c[1], &w->lp_s[id][1], x, &b1)) return 0;
    if (!zspa_lowpass(w->lp_c[2], &w->lp_s[id][2], x, &b2)) return 0;
    band[0] = b0;
    band[1] = b1 - b0;
    band[2] = b2 - b1;
    band[3] = x - b2;
    return 1;
}

static int color_one(zsw_world *w, uint32_t id, double x, const double g[ZSW_BANDS],
                     double *y, double *hi)
{
    double band[ZSW_BANDS];
    double a0 = slew(&w->lp_r[id][0], g[0]);
    double a1 = slew(&w->lp_r[id][1], g[1]);
    double a2 = slew(&w->lp_r[id][2], g[2]);
    double a3 = slew(&w->lp_n[id], g[3]);
    if (!split_bands(w, id, x, band)) return 0;
    *y = a0 * band[0] + a1 * band[1] + a2 * band[2] + a3 * band[3];
    *hi = a3 * band[3];
    return isfinite(*y) && isfinite(*hi);
}

typedef struct {
    uint32_t id;
    double gain[ZSW_BANDS];
    double ratio;
    double left;
    double right;
} zsw_mix;

static int emitter_path(zsw_world *w, zsw_v3 pos, double g[ZSW_BANDS])
{
    uint32_t src = 0;
    double dist = 0;
    uint32_t hops = 0;
    if (zsw_find_room(w, pos, &src) != ZSW_OK) return 0;
    return zsw_gain_along(w, pos, w->ear.pos, src, (uint32_t)w->listener_room,
                          &dist, g, &hops);
}

static int prepare_pan(const zsw_world *w, const zspa_scene *scene, zsw_mix *mix)
{
    const zsw_emitter_desc *em = &w->emitters[mix->id];
    zspa_v3 src = {em->pos.x, em->pos.y, em->pos.z};
    zspa_ears pan;
    if (em->kind == ZSW_VOICE)
        return zsw_voice_pan(w, mix->id, &mix->left, &mix->right);
    mix->left = mix->right = 0.7071067811865476;
    if (zspa_pan(scene, src, &pan)) {
        mix->left = pan.left_gain;
        mix->right = pan.right_gain;
    }
    return 1;
}

static int prepare_mix(zsw_world *w, zsw_mix table[ZSW_MAX_EMITTERS],
                       uint32_t *count, double *hz)
{
    zspa_scene scene;
    double best = -1;
    zsw_scene_of(w, &scene);
    for (uint32_t id = 0; id < w->emitter_count; ++id) {
        const zsw_emitter_desc *em = &w->emitters[id];
        if (!zsw_emitter_ok(em)) return 0;
        if (!em->active) continue;
        zsw_mix *mix = &table[(*count)++];
        mix->id = id;
        mix->ratio = 1;
        if (!emitter_path(w, em->pos, mix->gain) || !prepare_pan(w, &scene, mix))
            return 0;
        if (em->kind == ZSW_ENGINE) {
            zsw_tone tone;
            if (zsw_engine_probe(w, id, &tone) != ZSW_OK) return 0;
            mix->ratio = tone.doppler;
            if (tone.energy > best) {
                best = tone.energy;
                *hz = tone.hz;
            }
        }
    }
    return 1;
}

static int mix_one(zsw_world *w, const zsw_mix *mix, double *left, double *right,
                   double *send, double *hi, double *all)
{
    double mono = 0;
    double colored = 0;
    double high = 0;
    if (!zsw_emitter_mono(w, mix->id, mix->ratio, &mono)) return 0;
    if (!color_one(w, mix->id, mono, mix->gain, &colored, &high)) return 0;
    *hi += high * high;
    *all += colored * colored;
    *send += colored;
    *left += colored * mix->left;
    *right += colored * mix->right;
    return 1;
}

static int mix_emitters(zsw_world *w, const zsw_mix *table, uint32_t count,
                        double *left, double *right, double *send, double *hi,
                        double *all)
{
    uint32_t id;
    *left = 0;
    *right = 0;
    *send = 0;
    for (id = 0; id < count; ++id) {
        if (!mix_one(w, &table[id], left, right, send, hi, all)) return 0;
    }
    return 1;
}

static double step_blend(double blend, double target, double step)
{
    if (blend < target) return fmin(blend + step, target);
    if (blend > target) return fmax(blend - step, target);
    return blend;
}

static int wet_segment(zsw_world *w, const double *mono, size_t n,
                       const double *weights, double *left, double *right)
{
    double a[ZSW_CHUNK * 2];
    double b[ZSW_CHUNK * 2];
    size_t i;
    if (!zreverb_process(&w->wet[0], mono, n, a, ZSW_CHUNK * 2)) return 0;
    if (!zreverb_process(&w->wet[1], mono, n, b, ZSW_CHUNK * 2)) return 0;
    for (i = 0; i < n; ++i) {
        double blend = weights[i];
        left[i] = (1.0 - blend) * a[2 * i] + blend * b[2 * i];
        right[i] = (1.0 - blend) * a[2 * i + 1] + blend * b[2 * i + 1];
    }
    return 1;
}

static int wet_pair(zsw_world *w, const zsw_decay *decay, const double *mono,
                    size_t n, double *left, double *right)
{
    double weights[ZSW_CHUNK];
    double step = 1.0 / (w->rate * 0.08);
    for (size_t done = 0; done < n;) {
        int target = wet_target(w, decay);
        if (target < 0) return 0;
        int pending = w->tuned[target] != w->listener_room;
        size_t count = 0;
        double blend = w->blend;
        do {
            blend = step_blend(blend, target, step);
            weights[count++] = blend;
        } while (count < n - done && !(pending && blend == target));
        if (!wet_segment(w, mono + done, count, weights, left + done, right + done))
            return 0;
        w->blend = blend;
        done += count;
    }
    return 1;
}

static int limit_pair(double left, double right, double *out)
{
    if (!zspa_limit(left, &out[0])) return 0;
    return zspa_limit(right, &out[1]);
}

typedef struct {
    double peak;
    double mix;
    double dry;
    double wet;
    double hi;
    double all;
    unsigned zc;
    int sign;
} zsw_acc;

static void acc_init(zsw_acc *acc)
{
    memset(acc, 0, sizeof *acc);
}

static void acc_sample(zsw_acc *acc, double left, double right, double dry_l,
                       double dry_r, double wet_l, double wet_r)
{
    double a = fabs(left);
    int sign = (left > 0.0) - (left < 0.0);
    if (a > acc->peak) acc->peak = a;
    acc->mix += left * left + right * right;
    acc->dry += dry_l * dry_l + dry_r * dry_r;
    acc->wet += wet_l * wet_l + wet_r * wet_r;
    if (acc->sign != 0 && sign != 0 && sign != acc->sign) acc->zc += 1;
    if (sign != 0) acc->sign = sign;
}

static int render_chunk(zsw_world *w, const zsw_mix *table, uint32_t count,
                        const zsw_decay *decay, double *dst, size_t n, zsw_acc *acc)
{
    double mono[ZSW_CHUNK];
    double wet_l[ZSW_CHUNK];
    double wet_r[ZSW_CHUNK];
    size_t i;
    for (i = 0; i < n; ++i) {
        double l = 0;
        double r = 0;
        if (!mix_emitters(w, table, count, &l, &r, &mono[i], &acc->hi, &acc->all))
            return 0;
        dst[2 * i] = l;
        dst[2 * i + 1] = r;
    }
    if (!wet_pair(w, decay, mono, n, wet_l, wet_r)) return 0;
    for (i = 0; i < n; ++i) {
        double dry_l = dst[2 * i];
        double dry_r = dst[2 * i + 1];
        double mix_l = dry_l + 0.35 * wet_l[i];
        double mix_r = dry_r + 0.35 * wet_r[i];
        if (!limit_pair(mix_l, mix_r, dst + 2 * i)) return 0;
        acc_sample(acc, dst[2 * i], dst[2 * i + 1], dry_l, dry_r, wet_l[i],
                   wet_r[i]);
    }
    return 1;
}

static int finish_meters(const zsw_world *w, const zsw_acc *acc, size_t frames,
                         const double *pcm, double hz, zsw_meters *meters)
{
    double denom = (double)frames * 2.0;
    meters->peak = acc->peak;
    meters->rms = sqrt(acc->mix / denom);
    meters->dry_rms = sqrt(acc->dry / denom);
    meters->wet_rms = sqrt(acc->wet / denom);
    meters->high_ratio = (acc->all > 1e-18) ? acc->hi / acc->all : 0;
    if (hz > 0) meters->dominant_hz = hz;
    else if (frames > 1)
        meters->dominant_hz = 0.5 * w->rate * (double)acc->zc / (double)frames;
    return zsw_digest(pcm, frames * 2, &meters->digest) == ZSW_OK;
}

zsw_status zsw_render(zsw_world *w, double *interleaved, size_t frames,
                      zsw_meters *meters)
{
    zsw_acc acc;
    zsw_mix table[ZSW_MAX_EMITTERS];
    zsw_decay decay = {0};
    uint32_t count = 0;
    double hz = 0;
    size_t done = 0;
    zsw_status st = zsw_ready(w);
    if (st != ZSW_OK) return st;
    if (!interleaved || !meters) return ZSW_ERR_ARG;
    if (frames == 0 || frames > ZSW_MAX_FRAMES) return ZSW_ERR_RANGE;
    if (!prepare_reverb(w, &decay)) return ZSW_ERR_STATE;
    if (w->emitter_count > ZSW_MAX_EMITTERS || !prepare_mix(w, table, &count, &hz))
        return ZSW_ERR_STATE;
    acc_init(&acc);
    memset(interleaved, 0, frames * 2 * sizeof *interleaved);
    while (done < frames) {
        size_t n = frames - done;
        if (n > ZSW_CHUNK) n = ZSW_CHUNK;
        if (!render_chunk(w, table, count, &decay, interleaved + done * 2, n, &acc))
            return ZSW_ERR_STATE;
        done += n;
    }
    memset(meters, 0, sizeof *meters);
    if (!finish_meters(w, &acc, frames, interleaved, hz, meters)) return ZSW_ERR_STATE;
    return ZSW_OK;
}
