/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCONTACTMOTION_H
#define ZCONTACTMOTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcharacter/zcharacter.h>
#include <zfootik/zfootik.h>
#include <zmotionmatch/zmotionmatch.h>
#include <zpuppetmotion/zpuppetmotion.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    /* Static boxes accepted per step besides the platform box. */
    ZCM_MAX_STATIC_AABBS = 255,
    /* Foot indices; paired channels are left then right. */
    ZCM_LEFT = 0,
    ZCM_RIGHT = 1
};

/* Moving platform. position is the pivot on the top surface at the start of
 * the tick, delta_pos the translation applied over the tick and yaw_rate the
 * angular velocity about +Y. bounds is the solid box at the starting pose;
 * a rotating body should supply bounds that cover its sweep. */
struct zcm_platform {
    double position[3];
    double delta_pos[3];
    double yaw_rate;
    struct zchar_aabb bounds;
    bool active;
};

/* Metres, seconds and radians in a Y-up world. */
struct zcm_config {
    double radius;         /* capsule radius */
    double height;         /* capsule height */
    double max_speed;      /* planar speed at unit input */
    double acceleration;   /* speeding up, m/s^2 */
    double deceleration;   /* slowing down, m/s^2 */
    double max_slope_rad;  /* steeper planes do not support the body */
    double max_step_height;/* highest riser the capsule steps up */
    double snap_distance;  /* ground adhesion range below the feet */
    double turn_rate;      /* heading limit, rad/s */
    double turn_stride;    /* gait cycles per radian turned in place */
    double lean_gain;      /* radians of lean per m/s^2 or per rad/s */
    double hip_half_width; /* lateral foot offset */
    double hip_height;     /* hips above the feet at rest */
    double foot_height;    /* swing clearance */
    double leg_upper;
    double leg_lower;
    double gravity;
};

enum zcm_surface {
    ZCM_SURFACE_NONE = 0,
    ZCM_SURFACE_FLAT,
    ZCM_SURFACE_SLOPE,
    ZCM_SURFACE_STAIR,
    ZCM_SURFACE_STEEP,
    ZCM_SURFACE_PLATFORM
};

struct zcm_foot {
    double target[3]; /* world IK target */
    double normal[3]; /* surface normal under the target */
    bool locked;      /* stance: planted */
    double slip;      /* horizontal distance from solved ankle to plant, m */
};

/* Features measured from the post-collision displacement of one tick. */
struct zcm_contact {
    double displacement[3];  /* pos_after - pos_before */
    double carry[3];         /* platform share of the displacement */
    double contact_delta[3]; /* displacement - carry */
    double velocity[2];      /* contact_delta / dt, x and z */
    double ground_speed;     /* hypot(velocity) */
    double heading_delta;    /* heading change minus platform yaw */
    double slope_rad;
    double stride_phase;
    double foot_slip;        /* largest planted-foot slip this tick */
    bool turn_in_place;
    bool grounded;
    bool on_platform;
    enum zcm_surface surface;
    struct zcm_foot foot[2];
};

struct zcm_state {
    struct zcm_config config;
    struct zchar_controller body;      /* world-frame velocity */
    struct zpm_state puppet;
    struct zpm_pose pose;
    zfootik_foot foot[2];       /* contact poses with surface tilt */
    zfootik_pose leg[2];        /* knee and ankle solutions */
    zmm_foot_lock_state lock[2];
    struct zpm_spring speed;           /* smoothed animation speed */
    struct zpm_spring heading_rate;    /* turn momentum */
    struct zpm_spring lean_pitch;      /* acceleration lean */
    struct zpm_spring lean_roll;       /* banking */
    struct zpm_spring pelvis_y;
    struct zpm_spring pelvis_drop;
    double heading;
    double stride_phase;
    double skate_total;                /* accumulated planted-foot slip */
    double plant[2][3];                /* world plant of each foot */
    double swing_from[2][3];
    double swing_to[2][3];             /* eased landing point of each swing */
    double pelvis[3];
    double pelvis_drop_m;
    double air_height;
    double ground_normal[3];
    /* Platform point velocity already included in body.velocity while riding. */
    double platform_velocity[3];
    double gait_dir[2];                /* smoothed stride direction */
    bool grounded;
    bool stepping;                     /* inside a stair step-up or step-down */
    bool on_platform;
    bool planted[2];
    struct zcm_contact contact;
};

void zcm_config_init(struct zcm_config *config);
bool zcm_config_ok(const struct zcm_config *config);
/* config may be NULL for defaults. On failure, a nonnull state is zeroed. */
bool zcm_init(struct zcm_state *state, const struct zcm_config *config,
              const double position[3], double heading);
/* Advance one fixed tick. platform may be NULL or inactive. A body standing
 * on an active platform is simulated relative to it: the carry moves it with
 * the platform and its velocity inherits platform changes without sliding.
 * False on invalid input or an unresolved physics step; state is unchanged. */
bool zcm_step(struct zcm_state *state, const struct zchar_input *input,
              const struct zchar_world *world,
              const struct zcm_platform *platform, double dt);
/* FNV-1a/64 over the measured contact features quantized to millionths. */
uint64_t zcm_contact_digest(const struct zcm_state *state);

#ifdef __cplusplus
}
#endif

#endif /* ZCONTACTMOTION_H */
