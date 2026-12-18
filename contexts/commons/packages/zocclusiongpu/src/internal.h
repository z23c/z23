/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOG_INTERNAL_H
#define ZOG_INTERNAL_H

#include "zocclusiongpu/zocclusiongpu.h"

typedef struct {
    const void *data;
    size_t size;
} zog_span;

typedef struct {
    const zog_view *view;
    zrender_frustum frustum;
    bool frustum_valid;
    zog_span spans[4];
} zog_prepared;

typedef struct {
    double lo[3], hi[3];
    zog_visibility visibility;
    bool sampleable;
} zog_projection;

bool zog_span_valid(zog_span a);
bool zog_overlap(zog_span a, zog_span b);
bool zog_depth_valid(float depth);
bool zog_bounds_valid(const struct zcol_aabb *box);
enum zcontract_err zog_prepare(const zog_view *view, zog_prepared *out);
enum zcontract_err zog_prepare_projection(const zog_view *view, zog_prepared *out);
zog_projection zog_project(const zog_prepared *view, const struct zcol_aabb *box);
enum zcontract_err zog_sample(const zog_hiz *hiz, const zog_projection *box,
                              zog_visibility *out);

#endif
