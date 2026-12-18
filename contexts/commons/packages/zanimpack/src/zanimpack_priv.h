/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMPACK_PRIV_H
#define ZANIMPACK_PRIV_H

#include "zanimpack/zanimpack.h"

enum {
    ZAP_HDR = 16,
    ZAP_TRACK = 6,
    ZAP_AABB = 48,
    ZAP_KEY = 14,
    ZAP_F_CONST = 1
};

typedef struct zap_buf {
    uint8_t *p;
    size_t n, cap;
    int err;
} zap_buf;

typedef struct zap_in {
    const uint8_t *p;
    size_t n, i;
    int err;
} zap_in;

typedef struct zap_plan {
    uint16_t bone;
    uint16_t stored;
    uint8_t channel;
    uint8_t constant;
    int64_t t0;
    double min_x, min_y, min_z;
    double max_x, max_y, max_z;
    zanimpack_quat qmean;
    const zanimpack_sample *keys;
    uint16_t src_n;
} zap_plan;

int zap_overlap(const void *a, size_t an, const void *b, size_t bn);
int zap_wle(zap_buf *b, uint64_t u, unsigned nbytes);
int zap_rle(zap_in *in, unsigned nbytes, uint64_t *o);
int zap_wf64(zap_buf *b, double v);
int zap_rf64(zap_in *in, double *o);
int zap_finite(double x);
void zap_slerp(const zanimpack_quat *a, const zanimpack_quat *b, double t,
               zanimpack_quat *o);
int zap_plan_one(const zanimpack_track_in *t, int64_t dur, zap_plan *p);
uint16_t zap_q16(double v, double lo, double hi);
double zap_dq16(unsigned q, double lo, double hi);

#endif
