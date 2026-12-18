/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspa_internal.h"
#include <string.h>

typedef struct {
    double ratio;
    double amp;
    double gL, gR, dL, dR;
    double air_hz;
    double air_a;
    double coeff_a;
    double coeff_b;
    double blend;
    int color;
    int live;
} zspa_prep;

bool zspa_lowpass_coeff(double cutoff_hz, double rate, double *coeff)
{
    double w;
    double a;
    if (!coeff || !(cutoff_hz > 0) || !(rate > 0)) return false;
    if (!zspa_finite(cutoff_hz) || !zspa_finite(rate)) return false;
    if (!(cutoff_hz < zspa_mul(rate, 0.5))) return false;
    w = zspa_div(zspa_mul(zspa_mul(2, zspa_pi()), cutoff_hz), rate);
    a = zspa_div(w, zspa_add(w, 1));
    if (!zspa_finite(a) || !(a > 0) || !(a <= 1)) return false;
    *coeff = a;
    return true;
}

bool zspa_lowpass(double coeff, double *state, double sample, double *out)
{
    double y;
    if (!state || !out || !zspa_finite(coeff) || !zspa_finite(sample)) return false;
    if (!zspa_finite(*state) || !(coeff >= 0) || !(coeff <= 1)) return false;
    y = zspa_add(*state, zspa_mul(coeff, zspa_sub(sample, *state)));
    if (!zspa_finite(y)) return false;
    *state = y;
    *out = y;
    return true;
}

bool zspa_limit(double sample, double *out)
{
    double y;
    if (!out || !zspa_finite(sample)) return false;
    y = zspa_div(sample, zspa_add(1, zspa_abs(sample)));
    if (!zspa_finite(y) || y < -1 || y > 1) return false;
    *out = y;
    return true;
}

static int scene_ok(const zspa_scene *s)
{
    if (!zspa_basis_ok(&s->ear)) return 0;
    if (!(s->rate > 0) || !(s->sound_mps > 1) || !(s->head_m > 0)) return 0;
    if (!zspa_finite(s->blend) || s->blend < 0 || s->blend > 1) return 0;
    return s->occ_hz >= 0 && zspa_finite(s->occ_hz);
}

static int room_ok(const zspa_scene *s)
{
    double g;
    double c;
    if (!s->use_room) return 1;
    return zspa_transition(s->from_mat, s->to_mat, s->blend, &g, &c);
}

typedef struct {
    const void *base;
    size_t bytes;
} buffer;

static int disjoint(const buffer *buffers, size_t writable, size_t total)
{
    for (size_t i = 0; i < writable; ++i) {
        uintptr_t a = (uintptr_t)buffers[i].base;
        if (!buffers[i].bytes) continue;
        for (size_t j = i + 1; j < total; ++j) {
            uintptr_t b = (uintptr_t)buffers[j].base;
            if (a <= b ? b - a < buffers[i].bytes : a - b < buffers[j].bytes) return 0;
        }
    }
    return 1;
}

static int mix_args(const zspa_scene *scene, const zspa_source *sources, zspa_voice *voices,
                    size_t count, const float *mono, size_t in_frames, const float *dst,
                    size_t frames)
{
    if (!scene || !sources || !voices || !mono || !dst) return 0;
    if (count == 0 || count > ZSPA_MAX_SOURCES) return 0;
    if (frames == 0 || frames > ZSPA_MAX_FRAMES) return 0;
    if (in_frames == 0 || in_frames > ZSPA_MAX_FRAMES) return 0;
    return scene_ok(scene) && room_ok(scene);
}

static int span_ok(size_t frames, double ratio, size_t in_frames)
{
    double last;
    double frac;
    size_t need;
    if (!(ratio > 0) || frames == 0) return 0;
    last = zspa_mul((double)(frames - 1), ratio);
    if (!zspa_finite(last) || last < 0 || last > 1e12) return 0;
    frac = zspa_sub(last, (double)(size_t)last);
    need = (size_t)last + 1u;
    if (frac != 0) need += 1u;
    return need <= in_frames;
}

static int prep_motion(const zspa_scene *sc, const zspa_source *src, size_t in_frames,
                       size_t frames, zspa_prep *p)
{
    zspa_loud level;
    zspa_ears pan;
    double ratio = 1;
    if (!src->active) {
        p->live = 0;
        return 1;
    }
    p->live = 1;
    if (!zspa_v3_ok(src->pos) || !zspa_finite(src->gain)) return 0;
    if (!(src->bandwidth_hz >= 0) || !zspa_finite(src->bandwidth_hz)) return 0;
    if (!zspa_level(&src->spread, src->pos, sc->ear.pos, &level)) return 0;
    if (!zspa_doppler(sc, src, &ratio)) return 0;
    if (!zspa_alias_ok(sc->rate, src->bandwidth_hz, ratio)) return 0;
    if (!zspa_pan(sc, src->pos, &pan)) return 0;
    if (pan.left_delay > ZSPA_DELAY - 1 || pan.right_delay > ZSPA_DELAY - 1) return 0;
    if (!span_ok(frames, ratio, in_frames)) return 0;
    p->ratio = ratio;
    p->amp = zspa_mul(src->gain, level.gain);
    p->gL = pan.left_gain;
    p->gR = pan.right_gain;
    p->dL = pan.left_delay;
    p->dR = pan.right_delay;
    p->air_hz = level.air_hz;
    return 1;
}

static int set_coeff(double hz, double rate, double *coeff)
{
    return zspa_lowpass_coeff(zspa_clamp(hz, 0, zspa_mul(rate, 0.45)), rate, coeff);
}

static int prep_color(const zspa_scene *sc, const zspa_source *src, zspa_prep *p)
{
    double sg = 1;
    double scut = 0;
    double c0 = 0;
    double c1 = 0;
    p->blend = sc->blend;
    p->air_a = -1;
    p->color = 0;
    if (p->air_hz > 0 && !set_coeff(p->air_hz, sc->rate, &p->air_a)) return 0;
    if (src->use_surface) {
        if (!zspa_surface(src->surface, &sg, &scut) || !(scut > 0)) return 0;
        p->amp = zspa_mul(p->amp, sg);
    }
    if (sc->use_room) {
        if (!zspa_surface(sc->from_mat, &sg, &c0)) return 0;
        if (!zspa_surface(sc->to_mat, &sg, &c1)) return 0;
        if (!set_coeff(c0, sc->rate, &p->coeff_a)) return 0;
        if (!set_coeff(c1, sc->rate, &p->coeff_b)) return 0;
        p->color = 2;
        return 1;
    }
    if (sc->occ_hz > 0) {
        if (!set_coeff(sc->occ_hz, sc->rate, &p->coeff_a)) return 0;
        p->color = 1;
    }
    return 1;
}

static int row_finite(const float *row, size_t n)
{
    size_t i;
    if (!row) return 0;
    for (i = 0; i < n; ++i) {
        if (!zspa_finite((double)row[i])) return 0;
    }
    return 1;
}

static int voice_ok(const zspa_voice *v)
{
    if (v->head >= ZSPA_DELAY) return 0;
    for (size_t i = 0; i < ZSPA_DELAY; ++i) {
        if (!zspa_finite(v->left[i]) || !zspa_finite(v->right[i])) return 0;
    }
    if (!zspa_finite(v->air) || !zspa_finite(v->room_a)) return 0;
    return zspa_finite(v->room_b);
}

static int prep_one(const zspa_scene *sc, const zspa_source *src, const zspa_voice *voice,
                    const float *row, size_t in_frames, size_t frames, zspa_prep *p)
{
    if (!prep_motion(sc, src, in_frames, frames, p)) return 0;
    if (!p->live) return 1;
    if (!prep_color(sc, src, p) || !voice_ok(voice)) return 0;
    return row_finite(row, in_frames);
}

static int prep_all(const zspa_scene *sc, const zspa_source *sources, const zspa_voice *voices,
                    size_t count, const float *mono, size_t in_frames, size_t frames,
                    zspa_prep *prep)
{
    size_t i;
    if (in_frames != 0 && count > SIZE_MAX / in_frames) return 0;
    for (i = 0; i < count; ++i) {
        if (!prep_one(sc, &sources[i], &voices[i], mono + i * in_frames, in_frames, frames,
                      &prep[i]))
            return 0;
    }
    return 1;
}

static double read_at(const float *row, double pos)
{
    size_t i = (size_t)pos;
    double frac = zspa_sub(pos, (double)i);
    double s0 = (double)row[i];
    if (frac == 0) return s0;
    return zspa_add(zspa_mul(zspa_sub(1, frac), s0), zspa_mul(frac, (double)row[i + 1]));
}

static double color_sample(zspa_voice *v, const zspa_prep *p, double x)
{
    double y = x;
    double a = x;
    double b = x;
    if (p->air_a >= 0 && zspa_lowpass(p->air_a, &v->air, x, &y)) x = y;
    if (p->color == 2) {
        zspa_lowpass(p->coeff_a, &v->room_a, x, &a);
        zspa_lowpass(p->coeff_b, &v->room_b, x, &b);
        return zspa_add(zspa_mul(zspa_sub(1, p->blend), a), zspa_mul(p->blend, b));
    }
    if (p->color == 1 && zspa_lowpass(p->coeff_a, &v->room_a, x, &a)) {
        return zspa_add(zspa_mul(zspa_sub(1, p->blend), x), zspa_mul(p->blend, a));
    }
    return x;
}

static double tap(const double *line, unsigned head, double delay)
{
    unsigned n = (unsigned)delay;
    double frac = zspa_sub(delay, (double)n);
    unsigned newest = (head + ZSPA_DELAY - 1u) % ZSPA_DELAY;
    unsigned i0 = (newest + ZSPA_DELAY - n) % ZSPA_DELAY;
    unsigned i1 = (i0 + ZSPA_DELAY - 1u) % ZSPA_DELAY;
    return zspa_add(zspa_mul(zspa_sub(1, frac), line[i0]), zspa_mul(frac, line[i1]));
}

static void push_ears(zspa_voice *v, double left, double right, const zspa_prep *p, double *oL,
                      double *oR)
{
    v->left[v->head] = left;
    v->right[v->head] = right;
    v->head++;
    if (v->head >= ZSPA_DELAY) v->head = 0;
    *oL = tap(v->left, v->head, p->dL);
    *oR = tap(v->right, v->head, p->dR);
}

static bool render(zspa_voice *voices, const zspa_prep *prep, size_t count, const float *mono,
                   size_t in_frames, float *dst, size_t frames)
{
    size_t f;
    size_t i;
    for (f = 0; f < frames; ++f) {
        double acc_l = 0;
        double acc_r = 0;
        double bounded = 0;
        for (i = 0; i < count; ++i) {
            double x;
            double oL;
            double oR;
            if (!prep[i].live) continue;
            x = read_at(mono + i * in_frames, zspa_mul((double)f, prep[i].ratio));
            x = color_sample(&voices[i], &prep[i], x);
            x = zspa_mul(x, prep[i].amp);
            if (!zspa_finite(x)) return false;
            push_ears(&voices[i], zspa_mul(x, prep[i].gL), zspa_mul(x, prep[i].gR),
                      &prep[i], &oL, &oR);
            acc_l = zspa_add(acc_l, oL);
            acc_r = zspa_add(acc_r, oR);
        }
        if (!zspa_limit(acc_l, &bounded)) return false;
        dst[f * 2] = (float)bounded;
        if (!zspa_limit(acc_r, &bounded)) return false;
        dst[f * 2 + 1] = (float)bounded;
    }
    return true;
}

bool zspa_mix(const zspa_scene *scene, const zspa_source *sources, zspa_voice *voices,
              size_t count, const float *mono, size_t in_frames, float *interleaved,
              size_t out_frames, uint64_t *digest)
{
    zspa_prep prep[ZSPA_MAX_SOURCES];
    zspa_voice next[ZSPA_MAX_SOURCES];
    float stereo[2 * ZSPA_MAX_FRAMES];
    const buffer buffers[] = {
        {digest, digest ? sizeof *digest : 0},
        {voices, count * sizeof *voices},
        {interleaved, 2 * out_frames * sizeof *interleaved},
        {mono, count * in_frames * sizeof *mono},
        {sources, count * sizeof *sources},
        {scene, sizeof *scene},
    };
    if (!mix_args(scene, sources, voices, count, mono, in_frames, interleaved, out_frames))
        return false;
    if (!disjoint(buffers, 3, sizeof buffers / sizeof buffers[0])) return false;
    if (!prep_all(scene, sources, voices, count, mono, in_frames, out_frames, prep)) return false;
    /* Finite inputs can still overflow during gain or summation. */
    memcpy(next, voices, count * sizeof *voices);
    if (!render(next, prep, count, mono, in_frames, stereo, out_frames)) return false;
    if (digest && !zspa_digest(stereo, out_frames * 2, digest)) return false;
    memcpy(voices, next, count * sizeof *voices);
    memcpy(interleaved, stereo, 2 * out_frames * sizeof *interleaved);
    return true;
}
