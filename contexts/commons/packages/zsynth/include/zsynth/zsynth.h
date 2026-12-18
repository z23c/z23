// SPDX-License-Identifier: Apache-2.0
#ifndef ZSYNTH_H
#define ZSYNTH_H

#include <stddef.h>
#include <stdint.h>

#define ZSYNTH_VOICES 16

typedef enum {
    ZSYNTH_SINE, ZSYNTH_SAW, ZSYNTH_PULSE, ZSYNTH_TRIANGLE, ZSYNTH_NOISE
} zsynth_wave;

typedef enum {
    ZSYNTH_BYPASS, ZSYNTH_LOWPASS, ZSYNTH_BANDPASS, ZSYNTH_HIGHPASS
} zsynth_filter;

typedef enum {
    ZSYNTH_IDLE, ZSYNTH_ATTACK, ZSYNTH_DECAY, ZSYNTH_SUSTAIN, ZSYNTH_RELEASE
} zsynth_stage;

typedef struct {
    zsynth_wave wave;
    zsynth_filter filter;
    double attack, decay, sustain, release; // seconds [0,60], sustain [0,1]
    double width;                          // duty cycle [0.01,0.99]
    double fm_ratio, fm_depth;             // [0.01,16], fractional deviation [0,0.95]
    double cutoff, q;                      // Hz [1,0.49 * rate], [0.1,20]
    double pan;                            // [-1,1], left to right
} zsynth_patch;

// Caller-owned state. Treat fields as read-only between API calls.
typedef struct {
    zsynth_patch patch;
    int note;
    zsynth_stage stage;
    unsigned rank;
    uint32_t noise, remaining, decay_frames, release_frames;
    double phase, mod_phase, step, mod_step, level, slope;
    double left, right, g, damping, norm, ic1, ic2;
} zsynth_voice;

typedef struct {
    double rate;
    uint32_t seed;
    zsynth_voice voices[ZSYNTH_VOICES];
} zsynth_engine;

zsynth_patch zsynth_default_patch(void);
double zsynth_note_hz(int note); // 0 for notes outside [0,127]
bool zsynth_init(zsynth_engine *engine, double rate); // [32000,192000] Hz
// Velocity (0,1]. Same note retriggers, otherwise oldest stolen when full.
bool zsynth_note_on(zsynth_engine *engine, int note, double velocity, const zsynth_patch *patch);
bool zsynth_note_off(zsynth_engine *engine, int note);
bool zsynth_set_width(zsynth_engine *engine, int note, double width);
// Overwrite 2 * frames floats, interleaved left then right. No allocation.
bool zsynth_render_block(zsynth_engine *engine, float *stereo, size_t frames);

#endif
