/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPRT_INTERNAL_H
#define ZPRT_INTERNAL_H

#include "zportal/zportal.h"

#include <math.h>

constexpr uint32_t ZPRT_NONE = UINT32_MAX;
constexpr double ZPRT_W_REL = 1e-6;    /* eye-plane clip, times max |w| */
constexpr double ZPRT_RECT_PAD = 1e-5; /* outward rounding, NDC */

bool zprt_finite3(zprt_vec3 v);
bool zprt_finite_box(const zprt_aabb *b);
bool zprt_box_ordered(const zprt_aabb *b);
bool zprt_finite_rect(const zprt_rect *r);
bool zprt_rect_ordered(const zprt_rect *r);
bool zprt_overlaps(const void *a, size_t an, const void *b, size_t bn);
double zprt_box_distance(const zprt_aabb *b, zprt_vec3 p);
bool zprt_camera_valid(const zprt_camera *cam);
/* Arguments already validated. */
bool zprt_project_unchecked(const zprt_camera *cam, const zprt_portal *portal,
                            const zprt_rect *parent, zprt_rect *out);

#endif
