/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHASSIS_H
#define ZCHASSIS_H

/* SI units, radians, degrees Celsius. Positive y and steer point left.
 * Corner order FL, FR, RL, RR. All results are zero on failure. */
enum zchassis_surface { ZC_DRY, ZC_WET, ZC_GRAVEL, ZC_ICE };
enum zchassis_diff { ZC_OPEN, ZC_LIMITED, ZC_LOCKED };

struct zchassis_car {
    double mass, wheelbase, track, radius, cg_height;
    double spring, damping, bar[2], travel;
    double drag, downforce; /* N per (m/s)^2 */
    double gear;            /* total reduction */
    enum zchassis_diff diff;
};

struct zchassis_road {
    double compression[4], velocity[4]; /* positive in bump */
};

struct zchassis_input {
    double throttle, brake, steer;
    enum zchassis_surface surface;
    struct zchassis_road road;
};

struct zchassis_state {
    double x, y, heading, vx, vy, yaw_rate; /* world pose, body velocities */
    double ax, ay, pitch, roll, pitch_rate, roll_rate;
    double omega[4], rotor[4];
    double load[4], slip[4], brake_torque[4], aero_load;
};

struct zchassis_force { double fx, fy; };
struct zchassis_pair { double left, right; };

struct zchassis_car zchassis_default(void);
bool zchassis_tire_force(double kappa, double alpha, double fz,
                         enum zchassis_surface surface, struct zchassis_force *out);
bool zchassis_suspension_forces(const struct zchassis_car *car,
                                const struct zchassis_road *road,
                                double ax, double ay, double downforce, double out[4]);
bool zchassis_ackermann(double wheelbase, double track, double steer,
                        struct zchassis_pair *out);
bool zchassis_diff_split(enum zchassis_diff type, double torque,
                         double left_speed, double right_speed, struct zchassis_pair *out);
bool zchassis_step(const struct zchassis_car *car, const struct zchassis_input *input,
                   const struct zchassis_state *state, double dt, struct zchassis_state *out);

/* Combined-slip tire model. */
#define ZC_DRY_ASPHALT ZC_DRY
#define ZC_WET_ASPHALT ZC_WET
#define ZC_PEAK_SLIP 0.11

struct zchassis_tread { double temperature, wear; }; /* Celsius, fraction lost */
struct zchassis_contact { double fx, fy, mz, limit_x, limit_y; };

bool zchassis_combined(double kappa, double alpha, double load, enum zchassis_surface surface,
                       struct zchassis_tread tread, struct zchassis_contact *out);

/* Coupe drivetrain and full-vehicle run. */
enum zchassis_layout { ZC_RWD, ZC_FWD, ZC_AWD };
struct zchassis_coupe {
    struct zchassis_car car;
    double idle_rpm, peak_torque_rpm, redline_rpm;
    double torque[3], ratio[6], reverse, final_drive;
    enum zchassis_layout layout;
    bool automatic, abs_enabled, tcs, esc;
};

struct zchassis_controls {
    struct zchassis_input pedals;
    int shift; /* manual only, -1/0/+1 once per call */
    double clutch_pedal; /* 1 disconnects */
};

struct zchassis_motion {
    struct zchassis_state body;
    struct zchassis_tread tread[4];
    double mz[4], drive[4], rpm, engagement;
    int gear; /* -1 reverse, 0 neutral, 1..6 forward */
};

struct zchassis_coupe zchassis_sports_coupe(void);
struct zchassis_motion zchassis_start(const struct zchassis_coupe *c, double speed);
bool zchassis_run(const struct zchassis_coupe *c, const struct zchassis_controls *input,
                  const struct zchassis_motion *state, double dt, struct zchassis_motion *out);
#endif
