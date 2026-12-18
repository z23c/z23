/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMECHANISM_H
#define ZMECHANISM_H

#include <stddef.h>
#include <stdint.h>

/* All results are caller-owned and cleared on failure. SI throughout.
 * Use a separate output object from any input array. */
typedef struct {
    uint32_t teeth_in, teeth_out;
    double eta, backlash_rad;
} zmec_gear_stage;

typedef struct {
    double ratio, eta, speed_rad_s, torque_nm, reflected_kg_m2, backlash_rad;
} zmec_train;

/* Positive axes follow power flow at each mesh. Backlash is output-referred. */
bool zmec_gear_train_eval(const zmec_gear_stage *stages, size_t count,
                          double speed_rad_s, double torque_nm, double load_kg_m2,
                          zmec_train *out);

typedef struct { double gap_rad, motion_rad; } zmec_backlash;
/* gap_rad ranges from zero (reverse flank) to backlash_rad (forward flank). */
bool zmec_gear_step_backlash(double backlash_rad, double gap_rad,
                             double delta_rad, zmec_backlash *out);

typedef struct {
    double polar_m4, stiffness_nm_rad, twist_rad, stress_pa;
} zmec_shaft;

bool zmec_shaft_torsion(double shear_pa, double diameter_m, double length_m,
                        double torque_nm, zmec_shaft *out);

/* Linear (m, N) or rotary (rad, N m). Force uses post-impact state. */
typedef struct {
    double stiffness, damping, rest, min_pos, max_pos, restitution;
} zmec_spring;

typedef struct { double position, velocity, force; bool contact; } zmec_response;

bool zmec_spring_damper_force(zmec_spring spring, double position,
                              double velocity, zmec_response *out);

typedef struct { double ground, crank, coupler, rocker; } zmec_links;
typedef enum {
    ZMEC_INVALID, ZMEC_CRANK_ROCKER, ZMEC_DOUBLE_CRANK,
    ZMEC_DOUBLE_ROCKER, ZMEC_CHANGE_POINT, ZMEC_NON_GRASHOF
} zmec_class;

typedef struct { double theta3_rad, theta4_rad, mu_rad; } zmec_pose;

bool zmec_fourbar_grashof(zmec_links links, zmec_class *out);
/* branch +1 or -1 selects the side of the crank-tip to fixed-pivot line. */
bool zmec_fourbar_solve(zmec_links links, double theta2_rad, int branch,
                        zmec_pose *out);

typedef struct {
    double ratio, wrap_rad, max_tension_ratio, max_torque_nm, speed_rad_s;
    bool slip;
} zmec_pulley;

/* Open belt. Torque demand at driver, nominal driven speed before slip. */
bool zmec_pulley_eval(double driver_m, double driven_m, double centers_m,
                      double friction, double slack_n, double torque_nm,
                      double speed_rad_s, zmec_pulley *out);

/* Featherstone articulated-body dynamics, 6D spatial algebra. */

#define ZMECH_MAX_LINKS 32
typedef struct { double x[6]; } zmech_vec;
typedef struct { double m[6][6]; } zmech_mat;

/* Angular then linear. X maps parent motion to child motion, X^T maps
 * child wrench to parent. R rotates parent components into child axes.
 * r points from parent to child origin in parent coordinates. */
zmech_vec zmech_motion_cross(zmech_vec v, zmech_vec u);
zmech_vec zmech_force_cross(zmech_vec v, zmech_vec f);
zmech_vec zmech_apply(const zmech_mat *a, zmech_vec v);
zmech_mat zmech_transform(const double R[3][3], const double r[3]);
zmech_mat zmech_inertia(double mass, const double com[3], const double principal[3]);

typedef enum { ZMECH_REVOLUTE, ZMECH_PRISMATIC, ZMECH_SPHERICAL, ZMECH_FREE } zmech_kind;
typedef struct {
    int parent; /* -1 at link zero, otherwise an earlier index */
    zmech_kind kind;
    double offset[3], axis[3]; /* parent frame, unit axis for scalar joints */
    double mass, com[3], principal[3]; /* child frame, moments about COM */
    zmech_vec effort;
} zmech_link;

typedef struct {
    int count;
    double gravity[3];
    zmech_link link[ZMECH_MAX_LINKS];
} zmech_model;

/* Scalar q[0], or unit quaternion wxyz (child to parent) followed for
 * a free root by xyz translation in world axes. Speeds and efforts use
 * the first 1, 3 or 6 components, in child axes for multiaxis joints. */
typedef struct { double q[7]; zmech_vec speed; } zmech_joint;
typedef struct { zmech_joint joint[ZMECH_MAX_LINKS]; } zmech_state;
typedef enum { ZMECH_RK4, ZMECH_SEMI_IMPLICIT } zmech_method;

typedef struct {
    zmech_mat X, inertia;
    zmech_vec v, c, bias, a, qdd, S[6], U[6];
    double d[6], u[6], gravity[3], potential;
    int width;
} zmech_body;

typedef struct {
    zmech_body body[ZMECH_MAX_LINKS];
    zmech_state stage, sum;
} zmech_workspace;

/* Separate caller-owned objects. Workspace contents valid only on success.
 * Forward returns body[i].qdd and gravity-adjusted spatial acceleration a.
 * Composite returns each locked subtree inertia in body[i].inertia.
 * Step updates state only on success. */
bool zmech_aba_forward_dynamics(const zmech_model *, const zmech_state *, zmech_workspace *);
bool zmech_aba_composite(const zmech_model *, const zmech_state *, zmech_workspace *);
bool zmech_aba_energy(const zmech_model *, const zmech_state *, zmech_workspace *, double *);
bool zmech_aba_step(const zmech_model *, zmech_state *, zmech_workspace *, double, zmech_method);
#endif
