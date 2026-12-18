// SPDX-License-Identifier: Apache-2.0
#ifndef ZROTORCRAFT_H
#define ZROTORCRAFT_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    double mass, radius, rho, omega, inertia[3];
    double solidity, lift_slope, profile_cd, drag_area;
    double tail_arm, tail_limit, hub_stiffness;
} zrot_model;

typedef struct {
    double pos[3], vel[3], quat[4], omega[3];
} zrot_state;

typedef struct {
    double collective, cyclic_pitch, cyclic_roll, pedal;
} zrot_control;

typedef struct {
    double induced_velocity, induced_power, profile_power, ground_factor;
} zrot_flow;

typedef struct {
    double force[3], moment[3], thrust, torque, tail_thrust;
    zrot_flow flow;
} zrot_load;

typedef struct {
    zrot_control control;
    double roll_trim;
} zrot_trim;

// SI units, angles in radians. Outputs must be disjoint from inputs.
// Failure leaves outputs unchanged. Use height >= 20 radii for free air.
zrot_model zrot_reference(void);
bool zrot_inflow(const zrot_model *model, double thrust, double planar,
                 double axial, double height, zrot_flow *out);
bool zrot_forces(const zrot_model *model, const zrot_state *state,
                 const zrot_control *control, zrot_load *out);
bool zrot_hover_trim(const zrot_model *model, double height, zrot_trim *out);
bool zrot_step(const zrot_model *model, const zrot_state *state,
               const zrot_control *control, double dt, zrot_state *out);
bool zrot_digest(const zrot_state *state, uint64_t *out);

#endif
