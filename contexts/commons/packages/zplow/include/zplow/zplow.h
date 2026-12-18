/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZPLOW_H
#define ZPLOW_H

#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"

/* Canonical GLB scene-graph node names for the articulated snowplow assembly. */
#define ZPLW_NODE_BLADE_PIVOT "Blade_Pivot"
#define ZPLW_NODE_BLADE_LIFT  "Blade_Lift"
#define ZPLW_NODE_BLADE_ANGLE "Blade_Angle"
#define ZPLW_NODE_HYDRAULIC_L "Hydraulic_L"
#define ZPLW_NODE_HYDRAULIC_R "Hydraulic_R"

enum zplw_mode {
    ZPLW_MODE_STOWED = 0,
    ZPLW_MODE_FLOAT = 1,
    ZPLW_MODE_DOWN_PRESSURE = 2
};

struct zplw_vec2 {
    double x;
    double y;
};

struct zplw_config {
    double width_m;              /* Moldboard cutting width (m), e.g. 3.35 m */
    double height_m;             /* Moldboard height (m), e.g. 1.05 m */
    double hitch_x_m;            /* Forward distance from vehicle CG to A-frame hitch (m) */
    double hitch_z_m;            /* Hitch vertical height above road (m) */
    double blade_offset_x_m;     /* Forward distance from hitch pivot to cutting edge (m) */
    double mass_kg;              /* Moldboard + push-frame mass (kg) */
    double max_lift_m;           /* Max stowed cutting-edge clearance (m) */
    double lift_speed_m_s;       /* Hydraulic lift actuator speed limit (m/s) */
    double max_angle_rad;        /* Max blade angle magnitude (rad), default 35 deg */
    double angle_speed_rad_s;    /* Hydraulic angling slew rate (rad/s) */
    double max_downforce_n;      /* Max active hydraulic down-pressure (N) */
    double cyl_base_len_m;       /* Neutral Hydraulic_L / Hydraulic_R cylinder length (m) */
    double cyl_arm_m;            /* Lever arm from A-frame pivot to cylinder clevis (m) */
    double cyl_bore_area_m2;     /* Hydraulic cylinder piston area (m^2) */
    double relief_pressure_pa;   /* Hydraulic relief valve pressure (Pa) */
    double scrape_mu;            /* Cutting-edge on asphalt friction coefficient */
    double contact_stiffness;    /* Road/asphalt contact penalty stiffness (N/m) */
    double trip_threshold_n;     /* Obstacle force threshold to trigger trip-edge (N) */
    double trip_spring_nm_rad;   /* Trip-edge torsional spring rate (Nm/rad) */
    double trip_damper_nms_rad;  /* Trip-edge torsional damping (Nm*s/rad) */
    double trip_inertia_kg_m2;   /* Lower trip-edge rotational inertia (kg*m^2) */
    double trip_edge_height_m;   /* Lower hinged edge moment arm (m) */
    double max_trip_rad;         /* Mechanical stop for trip-edge deflection (rad) */
    double gravity_m_s2;         /* Gravity magnitude (m/s^2) */
};

struct zplw_pose {
    double vehicle_x_m;          /* Vehicle CG world X (m) */
    double vehicle_y_m;          /* Vehicle CG world Y (m) */
    double vehicle_z_m;          /* Vehicle road base elevation Z (m) */
    double heading_rad;          /* Vehicle world heading (+CCW from +X) */
    double forward_speed_m_s;    /* Vehicle forward speed along heading (m/s) */
    double lateral_speed_m_s;    /* Vehicle lateral speed (+left, m/s) */
    double road_height_l_m;      /* Local road elevation under left blade tip (m) */
    double road_height_c_m;      /* Local road elevation under blade center (m) */
    double road_height_r_m;      /* Local road elevation under right blade tip (m) */
};

struct zplw_snow_resistance {
    double drag_n;               /* Positive backward snow resistance along vehicle -X (N) */
    double side_n;               /* Lateral snow reaction on blade (+left, N) */
    double lift_n;               /* Vertical upward lift from wedge snow pack (N) */
    double cop_offset_m;         /* Lateral center-of-pressure offset along blade (+left, m) */
};

struct zplw_command {
    enum zplw_mode mode;
    double target_lift_m;        /* Desired lift clearance when stowed/manual [0, max_lift] */
    double target_angle_rad;     /* Desired blade angle [-max_angle, +max_angle]; +casts right */
    double downforce_frac;       /* Active down-pressure fraction [0, 1] in DOWN_PRESSURE mode */
    double obstacle_force_n;     /* External curb/manhole impact force on cutting edge (N) */
    struct zplw_snow_resistance snow;
};

struct zplw_footprint {
    struct zplw_vec2 prev_left;
    struct zplw_vec2 prev_right;
    struct zplw_vec2 curr_left;
    struct zplw_vec2 curr_right;
    struct zplw_vec2 quad[4];    /* CCW ordered swept footprint corners */
    struct zplw_vec2 forward_dir;/* Unit vector along vehicle travel */
    struct zplw_vec2 cast_dir;   /* Unit vector along blade lateral casting direction */
    double aabb_min_x;
    double aabb_min_y;
    double aabb_max_x;
    double aabb_max_y;
    double swept_area_m2;
    double effective_width_m;    /* Projected swath width perpendicular to travel (m) */
    double cut_height_m;         /* Cutting edge height above road surface (m) */
    bool active_cut;             /* True when blade is lowered and sweeping forward */
};

struct zplw_truck_wrench {
    double fx_n;                 /* Body-frame force on truck (+X forward; drag is negative) */
    double fy_n;                 /* Body-frame lateral force (+Y left) */
    double fz_n;                 /* Body-frame vertical force (+Z upward) */
    double roll_nm;              /* Body-frame roll torque about hitch (Nm) */
    double pitch_nm;             /* Body-frame pitch torque about hitch (Nm) */
    double yaw_nm;               /* Body-frame yaw torque about hitch (Nm) */
};

struct zplw_state {
    enum zplw_mode mode;
    double lift_m;               /* Blade_Lift: cutting edge height above nominal road (m) */
    double lift_vel_m_s;         /* Lift actuator velocity (m/s) */
    double angle_rad;            /* Blade_Angle: +angle shifts right tip back, casts snow right */
    double angle_vel_rad_s;      /* Angle slew rate (rad/s) */
    double roll_rad;             /* Blade terrain-following roll angle (rad) */
    double hydraulic_l_m;        /* Hydraulic_L cylinder length (m) */
    double hydraulic_r_m;        /* Hydraulic_R cylinder length (m) */
    double pressure_l_pa;        /* Hydraulic_L cylinder pressure (Pa) */
    double pressure_r_pa;        /* Hydraulic_R cylinder pressure (Pa) */
    double pressure_lift_pa;     /* Lift cylinder hydraulic pressure (Pa) */
    double downforce_n;          /* Active hydraulic down-pressure force (N) */
    double contact_normal_n;     /* Ground/asphalt normal contact force (N) */
    double scrape_drag_n;        /* Cutting-edge asphalt friction drag (N) */
    double contact_fraction;     /* Fraction of blade edge contacting asphalt [0, 1] */
    double trip_angle_rad;       /* Spring-loaded trip-edge deflection angle (rad) */
    double trip_vel_rad_s;       /* Trip-edge angular rate (rad/s) */
    double transmitted_shock_n;  /* Shock force passed through trip-edge into A-frame (N) */
    bool tripped;                /* True while trip-edge is deflected past latch */
    bool has_prev_edge;          /* True after first pose update */
    struct zplw_vec2 prev_left;
    struct zplw_vec2 prev_right;
    struct zplw_footprint footprint;
    struct zplw_truck_wrench wrench;
};

/* Default heavy 3.35 m (11 ft) municipal snowplow blade configuration. */
struct zplw_config zplw_default_config(void);

/* Validate plow configuration parameters. */
enum zcontract_err zplw_validate_config(const struct zplw_config *cfg);

/* Initialize plow in stowed mode at neutral center angle. */
enum zcontract_err zplw_init(const struct zplw_config *cfg, struct zplw_state *state);

/* Compute Hydraulic_L and Hydraulic_R lengths for any blade angle. */
enum zcontract_err zplw_cylinder_lengths(const struct zplw_config *cfg,
                                         double angle_rad,
                                         double *out_left_m,
                                         double *out_right_m);

/* Step hydraulics, trip-edge, terrain contact, swept footprint, and truck wrench. */
enum zcontract_err zplw_step(const struct zplw_config *cfg,
                             const struct zplw_pose *pose,
                             const struct zplw_command *cmd,
                             double dt_s,
                             struct zplw_state *state);

/* Deterministic FNV-1a replay digest via zcontract. */
uint64_t zplw_digest(const struct zplw_state *state);

#endif
