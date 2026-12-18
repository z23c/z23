// SPDX-License-Identifier: Apache-2.0
#include "zsynth/zsynth.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool ok, int line, const char *expr)
{
    if (!ok) {
        fprintf(stderr, "line %d failed %s\n", line, expr);
        exit(1);
    }
}

#define CHECK(expr) check((expr), __LINE__, #expr)

static zsynth_patch steady(void)
{
    zsynth_patch p = zsynth_default_patch();
    p.attack = p.decay = p.release = 0;
    p.sustain = 1;
    return p;
}

static void pitch(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    CHECK(zsynth_note_hz(69) == 440);
    CHECK(zsynth_note_hz(57) == 220);
    CHECK(zsynth_note_hz(-1) == 0);
    CHECK(zsynth_note_hz(128) == 0);
    CHECK(zsynth_init(&e, 48000));
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    float s[960];
    float prev = 0;
    int crossings = 0;
    for (int b = 0; b < 100; ++b) {
        CHECK(zsynth_render_block(&e, s, 480));
        for (int i = 0; i < 960; i += 2) {
            CHECK(s[i] == s[i + 1]);
            if (prev <= 0 && s[i] > 0) ++crossings;
            prev = s[i];
        }
    }
    CHECK(crossings == 440);
}

static void advance(zsynth_engine *e, size_t n, zsynth_stage stage, double level)
{
    float s[32];
    CHECK(n <= 16);
    CHECK(zsynth_render_block(e, s, n));
    CHECK(e->voices[0].stage == stage);
    CHECK(e->voices[0].level == level);
}

static void adsr(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    p.attack = p.decay = p.release = 4.0 / 48000;
    p.sustain = 0.5;
    CHECK(zsynth_init(&e, 48000));
    CHECK(zsynth_note_on(&e, 60, 1, &p));
    advance(&e, 2, ZSYNTH_ATTACK, 0.5);
    advance(&e, 2, ZSYNTH_DECAY, 1);
    advance(&e, 2, ZSYNTH_DECAY, 0.75);
    advance(&e, 2, ZSYNTH_SUSTAIN, 0.5);
    advance(&e, 16, ZSYNTH_SUSTAIN, 0.5);
    CHECK(zsynth_note_off(&e, 60));
    advance(&e, 2, ZSYNTH_RELEASE, 0.25);
    advance(&e, 2, ZSYNTH_IDLE, 0);
    CHECK(zsynth_note_on(&e, 60, 1, &p));
    advance(&e, 1, ZSYNTH_ATTACK, 0.25);
    CHECK(zsynth_note_off(&e, 60));
    advance(&e, 2, ZSYNTH_RELEASE, 0.125);
    advance(&e, 2, ZSYNTH_IDLE, 0);
}

static void bounded(const float *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        CHECK(isfinite(s[i]));
        CHECK(fabs(s[i]) <= 1);
    }
}

static void polyphony(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    p.wave = ZSYNTH_PULSE;
    p.filter = ZSYNTH_LOWPASS;
    p.cutoff = 2200;
    p.q = 20;
    CHECK(zsynth_init(&e, 48000));
    for (int i = 0; i < 16; ++i) CHECK(zsynth_note_on(&e, 40 + i, 1, &p));
    for (int i = 0; i < 16; ++i) CHECK(e.voices[i].stage == ZSYNTH_SUSTAIN);
    float s[1024];
    CHECK(zsynth_render_block(&e, s, 512));
    bounded(s, 1024);
    CHECK(s[20] > 0.95);
    CHECK(zsynth_note_on(&e, 40, 1, &p));
    CHECK(zsynth_note_on(&e, 90, 1, &p));
    CHECK(!zsynth_note_off(&e, 41));
    CHECK(zsynth_note_off(&e, 40));
    CHECK(zsynth_note_on(&e, 91, 1, &p));
    for (int i = 0; i < 128; ++i) {
        CHECK(zsynth_note_on(&e, i, 1, &p));
        CHECK(zsynth_render_block(&e, s, 512));
        bounded(s, 1024);
    }
    for (int i = 112; i < 128; ++i) CHECK(zsynth_note_off(&e, i));
    CHECK(zsynth_render_block(&e, s, 512));
    for (int i = 0; i < 1024; ++i) CHECK(s[i] == 0);
}

static double energy(zsynth_filter mode, int note)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    p.filter = mode;
    p.cutoff = 880;
    CHECK(zsynth_init(&e, 48000));
    CHECK(zsynth_note_on(&e, note, 0.1, &p));
    float s[9600];
    CHECK(zsynth_render_block(&e, s, 4800));
    double sum = 0;
    for (int i = 4800; i < 9600; ++i) sum += s[i] * s[i];
    return sum;
}

static void filters(void)
{
    CHECK(energy(ZSYNTH_LOWPASS, 57) > 1000 * energy(ZSYNTH_LOWPASS, 117));
    CHECK(energy(ZSYNTH_HIGHPASS, 117) > 100 * energy(ZSYNTH_HIGHPASS, 57));
    CHECK(energy(ZSYNTH_BANDPASS, 81) > 5 * energy(ZSYNTH_BANDPASS, 57));
    CHECK(energy(ZSYNTH_BANDPASS, 81) > 10 * energy(ZSYNTH_BANDPASS, 117));
}

static void deterministic(void)
{
    zsynth_engine a, b;
    float x[2048], y[2048];
    CHECK(zsynth_init(&a, 44100));
    CHECK(zsynth_init(&b, 44100));
    for (int i = 0; i < 5; ++i) {
        zsynth_patch p = zsynth_default_patch();
        p.wave = (zsynth_wave)i;
        p.pan = i * 0.5 - 1;
        p.filter = ZSYNTH_BANDPASS;
        p.fm_depth = 0.8;
        CHECK(zsynth_note_on(&a, 60 + i, 0.6, &p));
        CHECK(zsynth_note_on(&b, 60 + i, 0.6, &p));
    }
    CHECK(zsynth_render_block(&a, x, 1024));
    for (int i = 0; i < 1024; ++i) CHECK(zsynth_render_block(&b, y + 2 * i, 1));
    bounded(x, 2048);
    CHECK(memcmp(x, y, sizeof x) == 0);
    CHECK(x[80] != x[81]);
}

static void invalid(void)
{
    zsynth_engine e = {0};
    zsynth_patch p = steady();
    float s[2] = {1, 2};
    CHECK(!zsynth_init(NULL, 48000));
    CHECK(!zsynth_init(&e, NAN));
    CHECK(!zsynth_init(&e, INFINITY));
    CHECK(!zsynth_init(&e, 0));
    CHECK(!zsynth_render_block(&e, s, 1));
    CHECK(zsynth_init(&e, 32000));
    CHECK(!zsynth_render_block(&e, NULL, 1));
    CHECK(!zsynth_render_block(&e, s, SIZE_MAX));
    CHECK(s[0] == 1);
    CHECK(!zsynth_note_on(&e, 69, NAN, &p));
    CHECK(!zsynth_note_on(&e, 69, 0, &p));
    CHECK(!zsynth_note_on(&e, 69, 1, NULL));
    CHECK(!zsynth_note_on(&e, 128, 1, &p));
}

static void bad_patch(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    CHECK(zsynth_init(&e, 32000));
    double *fields[] = {&p.attack, &p.decay, &p.sustain, &p.release, &p.width,
                        &p.fm_ratio, &p.fm_depth, &p.cutoff, &p.q, &p.pan};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        double old = *fields[i];
        const double bad[] = {NAN, INFINITY, -INFINITY, -2, 1e8};
        for (size_t j = 0; j < sizeof bad / sizeof bad[0]; ++j) {
            *fields[i] = bad[j];
            CHECK(!zsynth_note_on(&e, 69, 1, &p));
        }
        *fields[i] = old;
    }
    p.fm_depth = 0.95;
    CHECK(!zsynth_note_on(&e, 127, 1, &p));
    p.wave = (zsynth_wave)99;
    CHECK(!zsynth_note_on(&e, 69, 1, &p));
    CHECK(e.seed == 1);
}

static void waveforms(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    p.pan = -1;
    CHECK(zsynth_init(&e, 44000));
    float s[64];
    p.wave = ZSYNTH_SAW;
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    CHECK(zsynth_render_block(&e, s, 2));
    CHECK(s[0] == 0);
    CHECK(s[2] < -0.69);
    CHECK(s[3] == 0);
    p.wave = ZSYNTH_TRIANGLE;
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    CHECK(zsynth_render_block(&e, s, 1));
    double corner = -1 + 4 * 0.01 / 3;
    CHECK(fabs(s[0] - corner / sqrt(1 + corner * corner)) < 1e-7);
    p.wave = ZSYNTH_PULSE;
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    CHECK(zsynth_render_block(&e, s, 25));
    CHECK(s[0] == 0);
    CHECK(s[48] > 0.7);
    CHECK(!zsynth_set_width(&e, 69, NAN));
    CHECK(zsynth_set_width(&e, 69, 0.25));
    CHECK(zsynth_render_block(&e, s, 2));
    CHECK(fabs(s[0]) < 1e-6);
    CHECK(s[2] < -0.7);
}

static void modulation(void)
{
    zsynth_engine e;
    zsynth_patch p = steady();
    p.fm_depth = 0.5;
    p.fm_ratio = 2;
    CHECK(zsynth_init(&e, 44000));
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    float s[8];
    CHECK(zsynth_render_block(&e, s, 2));
    double expected = 0.02 + 0.005 * sin(0.04 * acos(-1.0));
    CHECK(fabs(e.voices[0].phase - expected) < 1e-14);
    p.wave = ZSYNTH_NOISE;
    CHECK(zsynth_note_on(&e, 69, 1, &p));
    CHECK(zsynth_render_block(&e, s, 4));
    CHECK(s[0] != s[2]);
    CHECK(s[2] != s[4]);
}

int main(void)
{
    pitch();
    adsr();
    polyphony();
    filters();
    deterministic();
    invalid();
    bad_patch();
    waveforms();
    modulation();
    puts("zsynth tests passed");
    return 0;
}
