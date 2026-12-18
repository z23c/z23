/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMOTIONFIELD_H
#define ZMOTIONFIELD_H

#include "zdenoise/zdenoise.h"
#include "zmotionblur/zmotionblur.h"
#include "zskinmesh/zskinmesh.h"
#include "ztaa/ztaa.h"

typedef struct { float m[16]; } zmf_matrix;
typedef struct { zmf_matrix current, previous; } zmf_transforms;
typedef struct { ztaa_vec uv; bool valid; } zmf_motion;
typedef struct {
    zsk_vec3 amplitude;
    double angular_frequency, phase, current_time, previous_time;
} zmf_wind;

/* Row-major matrices multiply column vectors. VP matrices exclude jitter.
   UV origin is top left, +V is down, and motion is current minus previous.
   Both clip-space W values must be positive. Invalid motion is zero. */
zmf_motion zmf_motion_camera(const zmf_transforms *vp, zsk_vec3 world);
zmf_motion zmf_motion_rigid(const zmf_transforms *vp, const zmf_transforms *model,
                            zsk_vec3 local);
zmf_motion zmf_motion_vegetation(const zmf_transforms *vp, const zmf_transforms *model,
                                 zsk_vec3 local, zmf_wind wind);
/* Each rig supplies a single vertex's influence and its frame's palette. */
zmf_motion zmf_motion_skinned(const zmf_transforms *vp, const zmf_transforms *model,
                              zsk_vec3 bind_position, const zsk_rig *current,
                              const zsk_rig *previous);

/* Current-to-previous pixel offset for temporal reprojection. Copy x and y
   to the packed motion plane for denoising. Blur uses forward pixel motion,
   which can be supplied as object motion with the camera field set to zero. */
ztaa_vec zmf_reprojection_pixels(zmf_motion motion, uint32_t width, uint32_t height);
zmb_vec zmf_blur_velocity(zmf_motion motion, uint32_t width, uint32_t height);

typedef struct {
    float depth;
    zsk_vec3 normal;
    uint32_t object_id;
} zmf_surface;
typedef struct { float confidence; bool valid; } zmf_history;

typedef struct {
    float rgb[3];
    zmf_surface surface;
    uint16_t age;
} zmf_pixel;

/* Depth is positive linear depth in comparable units. Normals are nonzero and
   in a shared space. previous_uv is the unjittered history lookup in [0,1). */
zmf_history zmf_evaluate_disocclusion(zmf_surface current, zmf_surface previous,
                                     ztaa_vec previous_uv, bool camera_cut,
                                     const struct zdn_temporal_cfg *config);

/* All supplied buffers are disjoint and hold at least width*height elements.
   Previous may be null for initialization, and mask may be null. Motion may
   be null on a cut or when previous is null. Current age is ignored.
   Output carries new history for the next frame. Radiance is linear RGB,
   clamped to [0, FLT_MAX]. Invalid arguments return false before writes. */
bool zmf_resolve_frame(uint32_t width, uint32_t height, size_t count,
                       const zmf_pixel *current, const zmf_pixel *previous,
                       const zmf_motion *motion, bool camera_cut,
                       const struct zdn_temporal_cfg *config,
                       zmf_pixel *output, zmf_history *mask);

#endif
