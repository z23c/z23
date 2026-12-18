/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSEQ_INTERNAL_H
#define ZSEQ_INTERNAL_H

#include "zsequencer/zsequencer.h"

#include <math.h>
#include <stdbool.h>
#include <string.h>

/* One monotonic traversal of the timeline. */
typedef struct {
    double from, to;
    bool include_from;
} zseq_span;

typedef struct {
    zseq_fired *items;
    uint32_t capacity, count;
} zseq_sink;

bool zseq_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
/* True when [out, out+bytes) touches the sequence or anything it references. */
bool zseq_aliases_sequence(const zseq_sequence *sequence, const void *out,
                           size_t bytes);
bool zseq_time_in(const zseq_sequence *sequence, double time);
int zseq_events_check(const zseq_event *events, uint32_t count,
                      double duration);
int zseq_fire_forward(const zseq_sequence *sequence, zseq_span span,
                      zseq_sink *sink);
int zseq_fire_backward(const zseq_sequence *sequence, zseq_span span,
                       zseq_sink *sink);
void zseq_slerp(const double a[4], const double b[4], double u, double out[4]);
int zseq_curve_check(const zseq_curve *curve);
int zseq_xform_check(const zseq_xform_track *track);

#endif
