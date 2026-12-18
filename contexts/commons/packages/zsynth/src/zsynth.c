// SPDX-License-Identifier: Apache-2.0
#include "zsynth/zsynth.h"

#include <math.h>

static const double tau = 6.28318530717958647693;

zsynth_patch zsynth_default_patch(void)
{
    return (zsynth_patch){
        .wave = ZSYNTH_SINE, .filter = ZSYNTH_BYPASS,
        .attack = 0.005, .decay = 0.08, .sustain = 0.8, .release = 0.15,
        .width = 0.5, .fm_ratio = 2, .cutoff = 4000, .q = 0.707
    };
}

double zsynth_note_hz(int note)
{
    if (note < 0 || note > 127) return 0;
    return 440 * exp2((note - 69) / 12.0);
}

static bool within(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static bool ready(const zsynth_engine *e)
{
    return e && within(e->rate, 32000, 192000);
}

bool zsynth_init(zsynth_engine *e, double rate)
{
    if (!e || !within(rate, 32000, 192000)) return false;
    *e = (zsynth_engine){.rate = rate, .seed = 1};
    for (unsigned i = 0; i < ZSYNTH_VOICES; ++i) e->voices[i].rank = i;
    return true;
}

static bool valid(const zsynth_patch *p, double rate)
{
    return p && (unsigned)p->wave <= ZSYNTH_NOISE && (unsigned)p->filter <= ZSYNTH_HIGHPASS
        && within(p->attack, 0, 60) && within(p->decay, 0, 60)
        && within(p->sustain, 0, 1) && within(p->release, 0, 60)
        && within(p->width, 0.01, 0.99) && within(p->pan, -1, 1)
        && within(p->fm_ratio, 0.01, 16) && within(p->fm_depth, 0, 0.95)
        && within(p->cutoff, 1, rate * 0.49) && within(p->q, 0.1, 20);
}

static zsynth_voice *find_note(zsynth_engine *e, int note)
{
    if (!ready(e)) return NULL;
    for (unsigned i = 0; i < ZSYNTH_VOICES; ++i) {
        zsynth_voice *v = &e->voices[i];
        if (v->stage != ZSYNTH_IDLE && v->note == note) return v;
    }
    return NULL;
}

// Maintain a permutation of recency ranks, avoiding a wrapping timestamp.
static zsynth_voice *allocate_voice(zsynth_engine *e, int note)
{
    zsynth_voice *slot = find_note(e, note);
    if (!slot) {
        slot = e->voices;
        for (unsigned i = 0; i < ZSYNTH_VOICES; ++i) {
            zsynth_voice *v = &e->voices[i];
            if (v->stage == ZSYNTH_IDLE) {
                slot = v;
                break;
            }
            if (v->rank > slot->rank) slot = v;
        }
    }
    for (unsigned i = 0; i < ZSYNTH_VOICES; ++i) {
        zsynth_voice *v = &e->voices[i];
        if (v->rank < slot->rank) ++v->rank;
    }
    return slot;
}

static uint32_t random_word(uint32_t x)
{
    x ^= x << 13;
    x ^= x >> 17;
    return x ^ (x << 5);
}

static void start_decay(zsynth_voice *v)
{
    v->level = 1;
    v->remaining = v->decay_frames;
    if (v->remaining) {
        v->stage = ZSYNTH_DECAY;
        v->slope = (v->patch.sustain - 1) / v->remaining;
    } else {
        v->stage = ZSYNTH_SUSTAIN;
        v->level = v->patch.sustain;
    }
}

bool zsynth_note_on(zsynth_engine *e, int note, double velocity, const zsynth_patch *p)
{
    if (!ready(e) || !valid(p, e->rate) || !(velocity > 0 && velocity <= 1)) return false;
    double step = zsynth_note_hz(note) / e->rate;
    if (!step || step * (1 + p->fm_depth) >= 0.5) return false;
    if (p->fm_depth && step * p->fm_ratio >= 0.5) return false;

    double g = tan(0.5 * tau * p->cutoff / e->rate);
    double k = 1 / p->q;
    uint32_t attack = (uint32_t)round(p->attack * e->rate);
    e->seed = random_word(e->seed);
    zsynth_voice *v = allocate_voice(e, note);
    *v = (zsynth_voice){
        .patch = *p, .note = note, .noise = e->seed * 2654435761u,
        .step = step, .mod_step = step * p->fm_ratio,
        .left = velocity * sqrt((1 - p->pan) * 0.5),
        .right = velocity * sqrt((1 + p->pan) * 0.5),
        .g = g, .damping = k, .norm = 1 / (1 + g * (g + k)),
        .stage = ZSYNTH_ATTACK, .remaining = attack,
        .decay_frames = (uint32_t)round(p->decay * e->rate),
        .release_frames = (uint32_t)round(p->release * e->rate)
    };
    if (attack) v->slope = 1.0 / attack;
    else start_decay(v);
    return true;
}

bool zsynth_note_off(zsynth_engine *e, int note)
{
    zsynth_voice *v = find_note(e, note);
    if (!v || v->stage == ZSYNTH_RELEASE) return false;
    v->remaining = v->release_frames;
    if (v->remaining && v->level > 0) {
        v->stage = ZSYNTH_RELEASE;
        v->slope = -v->level / v->remaining;
    } else {
        v->stage = ZSYNTH_IDLE;
        v->level = 0;
    }
    return true;
}

bool zsynth_set_width(zsynth_engine *e, int note, double width)
{
    zsynth_voice *v = find_note(e, note);
    if (!v || !within(width, 0.01, 0.99)) return false;
    v->patch.width = width;
    return true;
}

static double envelope(zsynth_voice *v)
{
    if (v->stage == ZSYNTH_SUSTAIN) return v->level;
    v->level += v->slope;
    if (--v->remaining) return v->level;
    if (v->stage == ZSYNTH_ATTACK) {
        start_decay(v);
        return 1;
    }
    if (v->stage == ZSYNTH_DECAY) {
        v->stage = ZSYNTH_SUSTAIN;
        v->level = v->patch.sustain;
    } else {
        v->stage = ZSYNTH_IDLE;
        v->level = 0;
    }
    return v->level;
}

static double wrap(double t)
{
    return t >= 1 ? t - 1 : t;
}

// Quadratic step residual around the wrap, in cycles.
static double blep(double t, double dt)
{
    if (t < dt) {
        double u = 1 - t / dt;
        return -u * u;
    }
    if (t > 1 - dt) {
        double u = 1 - (1 - t) / dt;
        return u * u;
    }
    return 0;
}

// Integral of the step residual for triangle slope discontinuities.
static double blamp(double t, double dt)
{
    double distance = t < 0.5 ? t : 1 - t;
    if (distance >= dt) return 0;
    double u = 1 - distance / dt;
    return dt * u * u * u / 3;
}

static double oscillator(zsynth_voice *v)
{
    double t = v->phase, dt = v->step;
    if (v->patch.fm_depth) {
        dt *= 1 + v->patch.fm_depth * sin(tau * v->mod_phase);
        v->mod_phase = wrap(v->mod_phase + v->mod_step);
    }
    v->phase = wrap(t + dt);
    double width = v->patch.width;
    switch (v->patch.wave) {
    case ZSYNTH_SAW:
        return 2 * t - 1 - blep(t, dt);
    case ZSYNTH_PULSE:
        return (t < width ? 1 : -1) + blep(t, dt) - blep(wrap(t + 1 - width), dt);
    case ZSYNTH_TRIANGLE:
        return 1 - 4 * fabs(t - 0.5) + 4 * (blamp(t, dt) - blamp(wrap(t + 0.5), dt));
    case ZSYNTH_NOISE:
        v->noise = random_word(v->noise);
        return v->noise * (2.0 / UINT32_MAX) - 1;
    default:
        return sin(tau * t);
    }
}

// Two trapezoidal integrators with the feedback loop solved algebraically.
static double filter(zsynth_voice *v, double x)
{
    if (v->patch.filter == ZSYNTH_BYPASS) return x;
    double band = (v->ic1 + v->g * (x - v->ic2)) * v->norm;
    double low = v->ic2 + v->g * band;
    v->ic1 = 2 * band - v->ic1;
    v->ic2 = 2 * low - v->ic2;
    if (v->patch.filter == ZSYNTH_LOWPASS) return low;
    if (v->patch.filter == ZSYNTH_BANDPASS) return band;
    return x - v->damping * band - low;
}

static float limit(double x)
{
    return (float)(x / sqrt(1 + x * x));
}

bool zsynth_render_block(zsynth_engine *e, float *stereo, size_t frames)
{
    if (!ready(e) || !stereo || frames > SIZE_MAX / sizeof(float) / 2) return false;
    for (size_t i = 0; i < frames; ++i) {
        double left = 0, right = 0;
        for (unsigned j = 0; j < ZSYNTH_VOICES; ++j) {
            zsynth_voice *v = &e->voices[j];
            if (v->stage == ZSYNTH_IDLE) continue;
            double sample = filter(v, oscillator(v)) * envelope(v);
            left += sample * v->left;
            right += sample * v->right;
        }
        stereo[2 * i] = limit(left);
        stereo[2 * i + 1] = limit(right);
    }
    return true;
}
