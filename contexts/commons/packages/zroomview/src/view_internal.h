/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRV_VIEW_INTERNAL_H
#define ZRV_VIEW_INTERNAL_H

#include "zroomview/zroomview.h"
#include <math.h>

typedef struct {
    zprt_camera portal;
    zrender_frustum frustum;
    const zref_plane *clip;
} zrv_visibility;

bool zrv_prepare(zrv_pass *pass, const zrv_camera *camera, zrv_visibility *vis);
bool zrv_reflected(const zrv_camera *parent, const float base_projection[16],
                   zref_plane plane, zprt_rect rect, zrv_camera *out);
double zrv_side(zref_plane p, zprt_vec3 v);
bool zrv_front(zref_plane p, zprt_vec3 eye);
zref_vec zrv_cross_edges(zprt_vec3 a, zprt_vec3 b, zprt_vec3 c);
double zrv_dot(zref_vec a, zref_vec b);
bool zrv_reflector_portal(const zrv_reflector *r, zprt_portal *out);
bool zrv_project(const zrv_visibility *vis, const zprt_portal *portal,
                 const zprt_rect *parent, zprt_rect *rect);
bool zrv_box_visible(const zrv_visibility *vis, const zprt_rect *rect, zprt_aabb box);
bool zrv_shadow_begin(zrv_shadow *shadow);
void zrv_shadow_mark(zrv_shadow *shadow, zprt_aabb box);
#endif
