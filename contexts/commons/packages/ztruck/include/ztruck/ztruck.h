/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZTRUCK_H
#define ZTRUCK_H

#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zdrivetrain/zdrivetrain.h"
#include "zsurfacegrip/zsurfacegrip.h"
#include "zsuspension/zsuspension.h"
#include "ztire/ztire.h"

enum {
    ZTRK_MIN_AXLES = 2,
    ZTRK_MAX_AXLES = 4,
    ZTRK_WHEELS_PER_AXLE = 2,
    ZTRK_MAX_WHEELS = ZTRK_MAX_AXLES * ZTRK_WHEELS_PER_AXLE
};

/* Canonical GLB scene-graph node names for the municipal snowplow truck. */
#define ZTRK_NODE_CHASSIS     "Chassis"
#define ZTRK_NODE_CAB         "Cab"
#define ZTRK_NODE_SALT_HOPPER "Salt_Hopper"

/* Standard 3-axle municipal snowplow wheel indices (6x4 / 6x6):
 * Wheel_FL, Wheel_FR, Wheel_ML, Wheel_MR, Wheel_RL, Wheel_RR. */
enum ztrk_wheel_id {
    ZTRK_WHEEL_FL = 0,
    ZTRK_WHEEL_FR = 1,
    ZTRK_WHEEL_ML = 2,
    ZTRK_WHEEL_MR = 3,
    ZTRK_WHEEL_RL = 4,
    ZTRK_WHEEL_RR = 5
};

enum ztrk_drive_mode {
    ZTRK_DRIVE_6X4 = 0, /* Rear tandem driven */
    ZTRK_DRIVE_6X6 = 1  /* All axles driven via transfer case */
};

struct ztrk_axle_cfg {
    double x_m;              /* +X forward from chassis origin (m) */
    double track_m;          /* Left-to-right contact patch spacing (m) */
    double wheel_radius_m;   /* Rolling radius (m) */
    double wheel_inertia;    /* Rotational inertia per side (kg*m^2) */
    double brake_max_nm;     /* Max service brake torque per wheel (Nm) */
    double spring_n_m;       /* Effective axle wheel rate per side (N/m) */
    double damper_ns_m;      /* Effective damper per side (N*s/m) */
    double load_share;       /* Nominal static load weight (> 0) */
    bool steered;            /* Receives front Ackermann steering */
    bool driven;             /* Receives drivetrain torque */
    bool dual_tire;          /* Dual rear wheels (higher capacity & stiffness) */
};

struct ztrk_config {
    uint32_t axle_count;           /* 2, 3, or 4 */
    struct ztrk_axle_cfg axles[ZTRK_MAX_AXLES];
    double empty_mass_kg;          /* Dry chassis + cab + spreader frame (kg) */
    double hopper_capacity_kg;     /* Max salt/sand hopper load (kg) */
    double hopper_x_m;             /* Hopper CG X in chassis frame (m) */
    double hopper_z_m;             /* Hopper CG height above road (m) */
    double empty_cg_x_m;           /* Empty CG X in chassis frame (m) */
    double empty_cg_z_m;           /* Empty CG height above road (m) */
    double hitch_x_m;              /* Front snowplow hitch X in chassis frame (m) */
    double hitch_z_m;              /* Front snowplow hitch height (m) */
    double length_m;               /* Overall chassis length for inertia (m) */
    double width_m;                /* Overall chassis width (m) */
    double height_m;               /* Overall chassis height (m) */
    double max_steer_rad;          /* Max inner/centerline steer angle (rad) */
    double ackermann_ratio;        /* [0, 1] Ackermann fraction */
    double drag_area_m2;           /* Cd * frontal area (m^2) */
    double air_density_kg_m3;      /* Ambient air density (kg/m^3) */
    double engine_brake_max_nm;    /* Max engine compression retarder torque at crank (Nm) */
    double front_drive_split;      /* Front torque share when 6x6 engaged [0, 0.5] */
    double gravity_m_s2;           /* Positive downward acceleration (m/s^2) */
    enum zsg_compound tire_compound;
    double tread_depth;            /* Tire tread fraction [0, 1] */
    double tire_pressure_kpa;      /* Heavy truck inflation pressure (kPa) */
    struct zd_config drivetrain;   /* Base diesel + transmission + diff config */
    ztire_model tire_model;        /* Pacejka tire curves */
    zs_car suspension_model;       /* Equivalent heave/pitch/roll sprung model */
};

struct ztrk_plow_load {
    double fx_n;      /* Body-frame +X forward force from plow (drag is negative) */
    double fy_n;      /* Body-frame +Y left force from angled blade */
    double fz_n;      /* Body-frame +Z upward force (down-pressure reacts upward) */
    double roll_nm;   /* Body-frame roll torque about hitch (Nm) */
    double pitch_nm;  /* Body-frame pitch torque about hitch (Nm) */
    double yaw_nm;    /* Body-frame yaw torque about hitch (Nm) */
};

struct ztrk_wheel_surface {
    enum zsg_surface surface;
    struct zsg_weather weather;
    double water_depth_mm;
    double road_height_m;
};

struct ztrk_input {
    double throttle;          /* [0, 1] */
    double service_brake;     /* [0, 1] */
    double engine_brake;      /* [0, 1] engine compression retarder lever */
    double steer;             /* [-1, 1], positive turns left */
    int gear;                 /* -1 reverse, 0 neutral, 1..count forward */
    enum ztrk_drive_mode drive_mode;
    enum zd_mode diff_mode;   /* Open, LSD, or locked cross-axle diff */
    double grade_rad;         /* Longitudinal uphill road slope (rad) */
    double bank_rad;          /* Lateral cross-slope tilting right-down (rad) */
    struct ztrk_wheel_surface wheels[ZTRK_MAX_WHEELS];
    struct ztrk_plow_load plow;
};

struct ztrk_wheel_state {
    double omega_rad_s;       /* Wheel angular velocity (rad/s) */
    double steer_rad;         /* Wheel steering angle (rad) */
    double normal_load_n;     /* Vertical tire load (N) */
    double fx_n;              /* Longitudinal tire force in wheel frame (N) */
    double fy_n;              /* Lateral tire force in wheel frame (N) */
    double drive_torque_nm;   /* Applied drive torque (Nm) */
    double brake_torque_nm;   /* Applied service+engine brake torque (Nm) */
    double slip_ratio;        /* Longitudinal slip kappa */
    double slip_angle_rad;    /* Lateral slip angle alpha (rad) */
    double mu_long;           /* Effective peak longitudinal grip */
    double mu_lat;            /* Effective peak lateral grip */
    double rolling_drag_n;    /* Rolling resistance (N) */
    double tire_temp_c;       /* Tire tread temperature (C) */
    ztire_state tire;         /* Pacejka relaxation state */
};

struct ztrk_inertia {
    double total_mass_kg;
    double cg_x_m;
    double cg_z_m;
    double ixx_kg_m2;
    double iyy_kg_m2;
    double izz_kg_m2;
};

struct ztrk_state {
    double x_m;               /* World X (m) */
    double y_m;               /* World Y (m) */
    double z_m;               /* World elevation (m) */
    double heading_rad;       /* World yaw angle (rad, +CCW) */
    double vx_m_s;            /* Body-frame longitudinal speed (+X forward) */
    double vy_m_s;            /* Body-frame lateral speed (+Y left) */
    double yaw_rate_rad_s;    /* Body-frame yaw rate (+CCW) */
    double ax_m_s2;           /* Body-frame longitudinal acceleration */
    double ay_m_s2;           /* Body-frame lateral acceleration */
    double pitch_rad;         /* Chassis pitch (+nose up) */
    double roll_rad;          /* Chassis roll (+left side down) */
    double heave_m;           /* Chassis vertical deflection */
    double hopper_mass_kg;    /* Live salt/sand hopper payload mass (kg) */
    double distance_m;        /* Cumulative odometer distance (m) */
    double sim_time_s;        /* Cumulative simulation time (s) */
    struct ztrk_inertia inertia;
    struct zd_state drivetrain;
    zs_state suspension;
    struct ztrk_wheel_state wheels[ZTRK_MAX_WHEELS];
};

struct ztrk_step_diag {
    double total_normal_n;
    double total_drive_n;
    double total_brake_n;
    double grade_force_n;
    double plow_drag_n;
    double plow_yaw_nm;
    double engine_rpm;
    double engine_torque_nm;
    double engine_brake_nm;
};

/* Default 3-axle 6x4/6x6 municipal snowplow truck (~18,000 kg GVW full). */
struct ztrk_config ztrk_default_snowplow(void);

/* Configure a 2-axle (4x4) or 4-axle (8x6) heavy municipal truck preset. */
enum zcontract_err ztrk_preset_axles(uint32_t axle_count, struct ztrk_config *out);

/* Validate chassis and axle configuration. */
enum zcontract_err ztrk_validate_config(const struct ztrk_config *cfg);

/* Recompute total mass, CG, and principal inertia tensor for hopper load. */
enum zcontract_err ztrk_compute_inertia(const struct ztrk_config *cfg,
                                        double hopper_mass_kg,
                                        struct ztrk_inertia *out);

/* Initialize state at rest with the requested initial salt hopper mass. */
enum zcontract_err ztrk_init(const struct ztrk_config *cfg,
                             double hopper_mass_kg,
                             struct ztrk_state *state);

/* Update live salt hopper mass (e.g. as salt is spread) and refresh inertia. */
enum zcontract_err ztrk_set_hopper_mass(const struct ztrk_config *cfg,
                                        struct ztrk_state *state,
                                        double hopper_mass_kg);

/* Compute Ackermann left/right steer angles (rad) for a given steer command. */
enum zcontract_err ztrk_ackermann_angles(const struct ztrk_config *cfg,
                                         double steer_cmd,
                                         double *out_left_rad,
                                         double *out_right_rad);

/* Return canonical wheel label ("Wheel_FL", "Wheel_ML", "Wheel_RL", etc.). */
const char *ztrk_wheel_name(uint32_t axle_count, uint32_t wheel_index);

/* Advance vehicle dynamics by dt_s. diag may be NULL. On error state stays unchanged. */
enum zcontract_err ztrk_step(const struct ztrk_config *cfg,
                             const struct ztrk_input *in,
                             double dt_s,
                             struct ztrk_state *state,
                             struct ztrk_step_diag *diag);

/* Deterministic FNV-1a replay digest of state via zcontract. */
uint64_t ztrk_digest(const struct ztrk_state *state);

#endif
