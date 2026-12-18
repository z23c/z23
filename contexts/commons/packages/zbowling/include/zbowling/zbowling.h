// SPDX-License-Identifier: Apache-2.0
#ifndef ZBOWLING_H
#define ZBOWLING_H
#include <stdint.h>

typedef enum { ZBWL_OIL_HOUSE, ZBWL_OIL_SPORT_FLAT, ZBWL_OIL_SHORT, ZBWL_OIL_LONG } zbwl_oil_pattern;

typedef enum {
    ZBWL_MAT_POLYESTER, ZBWL_MAT_URETHANE, ZBWL_MAT_REACTIVE_SOLID,
    ZBWL_MAT_REACTIVE_PEARL, ZBWL_MAT_REACTIVE_HYBRID
} zbwl_material;

typedef enum {
    ZBWL_CORE_SPHERE, ZBWL_CORE_LIGHTBULB, ZBWL_CORE_ASYM_ELLIPSOID, ZBWL_CORE_MASS_BIAS
} zbwl_core;

typedef struct {
    double density, grit, mu_dry, mu_oil, absorption, thickness_m;
} zbwl_cover;

typedef struct zbwl_hole {
    double pos_surface_dir[3], diameter_m, depth_m;
} zbwl_hole;

typedef struct {
    zbwl_cover cover;
    zbwl_core core;
    double filler_density, core_density;
    double slug_pos[3], slug_radius, slug_density;
    unsigned hole_count;
    zbwl_hole holes[3];
} zbwl_construction;

typedef struct {
    double mass, r_cm[3], I[3][3], moments[3], R_p[3][3];
    double rg, differential, intermediate_differential; // inches
} zbwl_ball_physics;

zbwl_construction zbwl_design(zbwl_material, zbwl_core);
bool zbwl_build_ball_physics(zbwl_ball_physics *, const zbwl_construction *);
// Unit principal-to-world quaternion, principal momentum and positive moments.
void zbwl_hamiltonian_free_step(double q[4], double L[3], const double moments[3], double dt);

typedef struct {
    double mass, rg, differential;
} zbwl_ball_spec;

#define ZBWL_DEFAULT_BALL ((zbwl_ball_spec){6.80, 2.52, .045})

typedef struct {
    double pos[3], vel[3], quat[4], omega[3]; // scalar-first quaternion, world rates
    double mass, inertia[3];                  // body principal moments
} zbwl_body;

typedef struct {
    zbwl_body ball, pins[10];
    double oil[13][20], remainder, pickup;
    zbwl_oil_pattern pattern;
    bool active, gutter;
    unsigned ball_hits, pin_hits, kickbacks;
    zbwl_ball_physics physics;
    zbwl_cover cover;
    double oil_ball[16][8], absorbed, friction, torque_cm[3];
} zbwl_lane;

typedef struct {
    int rolls[21], count, score;
    bool complete;
} zbwl_game;

bool zbwl_init_physical(zbwl_lane *, zbwl_oil_pattern, const zbwl_construction *);
double zbwl_ball_oil_at(const zbwl_lane *, const double body_dir[3]);
bool zbwl_init(zbwl_lane *, zbwl_oil_pattern, zbwl_ball_spec);
void zbwl_rack(zbwl_lane *);
bool zbwl_launch_ball(zbwl_lane *, double x, double aim, double speed, double rpm, double rotation_deg,
                      double tilt_deg);
bool zbwl_step(zbwl_lane *, double dt);
int zbwl_pins_standing(const zbwl_lane *);
double zbwl_oil_at(const zbwl_lane *, double x, double z);
bool zbwl_score_roll(zbwl_game *, int pins_down);
uint64_t zbwl_digest(const zbwl_lane *);
#endif
