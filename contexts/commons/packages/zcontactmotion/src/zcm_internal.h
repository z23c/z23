/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCM_INTERNAL_H
#define ZCM_INTERNAL_H

#include "zcontactmotion/zcontactmotion.h"

#include <math.h>
#include <stddef.h>

enum {
    ZCM_KIND_NONE = 0,
    ZCM_KIND_PLANE,
    ZCM_KIND_BOX,
    ZCM_KIND_PLATFORM,
    ZCM_NO_PLATFORM = -1
};

#define ZCM_PI 3.14159265358979323846
#define ZCM_EPS 1e-9
#define ZCM_LIMIT 1e100
#define ZCM_RISE 0.06          /* surfaces this far above the feet still support */
#define ZCM_AIR_PROBE 50.0     /* depth searched for the ground under an airbound body */
#define ZCM_SLOPE_EPS 0.087    /* five degrees */
#define ZCM_SPEED_OMEGA 12.0f
#define ZCM_TURN_OMEGA 10.0f
#define ZCM_LEAN_OMEGA 8.0f
#define ZCM_LEAN_LIMIT 0.35
#define ZCM_PELVIS_OMEGA 12.0f
#define ZCM_LOCK_TICKS 2.0     /* ticks for a foot lock blend to complete */
#define ZCM_SETTLE_RATE 2.0    /* cycles per second used to settle onto both feet */
#define ZCM_DIR_RATE 12.0      /* per-second easing of the stride direction */
#define ZCM_LANDING_RATE 20.0  /* per-second easing of the predicted landing */
#define ZCM_CADENCE_BASE 0.86
#define ZCM_CADENCE_GAIN 0.55
#define ZCM_STANCE_BASE 0.6
#define ZCM_STANCE_TAPER 0.1
#define ZCM_MIN_STRIDE 0.5
#define ZCM_STOP_SPEED 0.08
#define ZCM_STEP_MARGIN 0.07    /* reach of a step-up before the capsule can touch it */
#define ZCM_STEP_LEVEL 0.01     /* box top within this of the feet counts as level */
#define ZCM_FOOT_TILT 0.7
#define ZCM_FOOT_CLEAR 0.02
#define ZCM_MAX_DROP 0.35

/* Static boxes plus the platform box shifted to its pose for this tick. */
struct zcm_world_view {
    struct zchar_aabb boxes[ZCM_MAX_STATIC_AABBS + 1];
    size_t box_count;
    ptrdiff_t platform;
    struct zchar_world world;
};

struct zcm_surface_hit {
    double y;
    double normal[3];
    int kind;
};

struct zcm_carry {
    double delta[3];
    double yaw;
    bool riding;
};

struct zcm_adhere {
    bool jump;
    bool was_grounded;
    double hold_y;
    double speed;
};

/* A box temporarily removed from the physics view. */
struct zcm_exclusion {
    struct zchar_aabb box;
    size_t index;
    bool active;
};

/* zcm_clearance.c */
double zcm_capsule_penetration(const struct zcm_world_view *view,
                                const struct zcm_config *cfg, const double at[3]);
double zcm_snap_height(const struct zcm_world_view *view, const struct zcm_state *s,
                        double floor_y);

/* math helpers, zcm_ground.c */
double zcm_clamp(double v, double lo, double hi);
double zcm_wrap(double a);
bool zcm_bounded(double v);
bool zcm_bounded3(const double v[3]);
void zcm_rotate_y(const double v[3], double angle, double out[3]);
void zcm_left_vector(double heading, double out[3]);
bool zcm_over_box(const struct zchar_aabb *box, double x, double z);

/* zcm_platform.c */
bool zcm_platform_ok(const struct zcm_platform *p);
bool zcm_view_build(struct zcm_world_view *view, const struct zchar_world *world,
                    const struct zcm_platform *platform, double shift);
bool zcm_riding(const struct zcm_state *s, const struct zcm_world_view *view);
void zcm_carry_compute(struct zcm_carry *carry, const struct zcm_state *s,
                       const struct zcm_platform *p, double dt);
void zcm_carry_apply(struct zcm_state *s, const struct zcm_carry *carry,
                     const struct zcm_platform *p);
void zcm_platform_velocity(const struct zcm_platform *p, const double at[3],
                           double dt, double out[3]);

/* zcm_ground.c */
bool zcm_probe(const struct zcm_world_view *view, double x, double z,
               double ref_y, double max_drop, double max_rise,
               struct zcm_surface_hit *hit);
bool zcm_step_ahead(const struct zcm_world_view *view, const struct zcm_state *s,
                    const double dir[2]);
bool zcm_step_up(struct zcm_state *s, const struct zcm_world_view *view,
                 const double dir[2], bool jump, double speed, size_t *stepped);
ptrdiff_t zcm_step_index(const struct zcm_world_view *view,
                         const struct zcm_state *s, const double dir[2]);
bool zcm_edge_ahead(const struct zcm_world_view *view, const struct zcm_state *s,
                    double dt);
void zcm_view_exclude(struct zcm_world_view *view, size_t index,
                      struct zcm_exclusion *ex);
void zcm_view_include(struct zcm_world_view *view, const struct zcm_exclusion *ex);
void zcm_adhere(struct zcm_state *s, const struct zcm_world_view *view,
                const double dir[2], const struct zcm_adhere *a);
double zcm_air_height(const struct zcm_state *s, const struct zcm_world_view *view);

/* zcm_features.c */
bool zcm_features(struct zcm_state *s, const double before[3],
                  double heading_before, const struct zcm_carry *carry,
                  const struct zchar_input *input, double dt);
double zcm_stride_length(double speed);
void zcm_advance_phase(struct zcm_state *s, const struct zcm_contact *c, double dt);

/* zcm_gait.c */
bool zcm_gait(struct zcm_state *s, const struct zcm_world_view *view,
              const struct zchar_input *input, double dt);
bool zcm_pelvis(struct zcm_state *s, double dt);
bool zcm_foot_pose(struct zcm_state *s, int foot, bool stance,
                   const double target[3], const double normal[3]);

#endif /* ZCM_INTERNAL_H */
