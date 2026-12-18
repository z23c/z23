/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREVERB_H
#define ZREVERB_H

#include <stddef.h>

enum { ZREVERB_LINES = 8, ZREVERB_TAPS = 32 };
typedef enum { ZREVERB_HADAMARD, ZREVERB_HOUSEHOLDER } zreverb_matrix;

typedef struct {
    unsigned length, head;
    double feed, pole, memory;
    double samples[3072];
} zreverb_line;

typedef struct {
    unsigned length, head;
    double samples[512];
} zreverb_diffuser;

typedef struct {
    zreverb_matrix matrix;
    zreverb_line lines[ZREVERB_LINES];
    zreverb_diffuser stages[3];
    double history[6144];
    unsigned cursor, spacing, taps[2][ZREVERB_TAPS];
    double early;
} zreverb;

/* Rate in Hz, decay times in seconds, early amplitude in [0,1]. */
bool zreverb_init(zreverb *state, unsigned rate, double low, double high,
                  zreverb_matrix matrix, double early);
/* Single sample primitives for isolated networks. Use initialized state. */
double zreverb_diffuse(zreverb *state, double input);
void zreverb_late(zreverb *state, double input, double stereo[2]);
/* Mono input to interleaved wet stereo. Capacity counts doubles. */
bool zreverb_process(zreverb *state, const double *input, size_t frames,
                     double *output, size_t capacity);
#endif
