/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBOWLPHYS_H
#define ZBOWLPHYS_H

#include <zcontract/zcontract.h>

#define ZBP_LANE_WIDTH_M 1.0541
#define ZBP_BOARD_WIDTH_M (ZBP_LANE_WIDTH_M / 39.0)
#define ZBP_HEADPIN_Z_M 18.288
#define ZBP_DECK_END_Z_M 19.18
#define ZBP_PIT_EDGE_Z_M 19.20
#define ZBP_PIT_Z_M 19.8
#define ZBP_GUTTER_RADIUS_M 0.118
#define ZBP_GUTTER_FLOOR_M (-0.095)
#define ZBP_KICKBACK_X_M (ZBP_LANE_WIDTH_M / 2.0 + 0.235)
#define ZBP_BALL_RADIUS_M 0.1085
#define ZBP_PIN_HEIGHT_M 0.381
#define ZBP_PIN_COM_Y_M 0.146
#define ZBP_PIN_MASS_KG 1.588
#define ZBP_PIN_IXX_KG_M2 0.013137497
#define ZBP_PIN_IYY_KG_M2 0.001951054
#define ZBP_PIN_IZZ_KG_M2 ZBP_PIN_IXX_KG_M2
#define ZBP_PIN_COUNT 10
#define ZBP_OIL_BOARDS 39
#define ZBP_OIL_ZONES 60
#define ZBP_FOOT_M 0.3048
#define ZBP_SUBSTEP_S (1.0 / 480.0)

enum zbp_oil_preset {
    ZBP_OIL_HOUSE_40FT, ZBP_OIL_SPORT_FLAT_42FT,
    ZBP_OIL_SHORT_35FT, ZBP_OIL_LONG_46FT, ZBP_OIL_DRY
};

enum zbp_phase {
    ZBP_PHASE_AIRBORNE, ZBP_PHASE_SKID, ZBP_PHASE_HOOK,
    ZBP_PHASE_ROLL, ZBP_PHASE_GUTTER, ZBP_PHASE_PIT, ZBP_PHASE_COUNT
};

enum zbp_event_type {
    ZBP_EVT_BOUNCE, ZBP_EVT_GUTTER, ZBP_EVT_PIN_HIT,
    ZBP_EVT_PIN_PIN, ZBP_EVT_KICKBACK, ZBP_EVT_PIN_DOWN
};

struct zbp_event {
    enum zbp_event_type type;
    double time_s, pos[3], impulse_ns, board;
    unsigned body_a, body_b; /* Ball 0, pins 1–10, surface 11. */
};

struct zbp_lane_oil {
    double film_um[ZBP_OIL_ZONES][ZBP_OIL_BOARDS];
    /* Totals are sums of film in equal-area cell equivalents.
       Surface oil still on earlier balls is included in total_oil_on_ball. */
    double total_oil_initial, total_oil_lane, total_oil_absorbed, total_oil_on_ball;
};

struct zbp_ball_spec {
    double mass_kg, radius_m, inertia_body[3];
    double rg_m, rg_diff_m, psa_diff_m;
    double mu_dry, mu_oil, oil_transition_um, absorb_rate, carrydown_rate;
    double restitution, board_damping;
};

struct zbp_body {
    struct zcontract_vec3d pos, vel, omega; /* World axes, rad/s. */
    struct zcontract_quatd q;             /* Body to world. */
};

struct zbp_ball_state {
    struct zbp_ball_spec spec;
    struct zbp_body body;
    struct zcontract_vec3d release_axis_body;
    double carried_oil_um, slip_mps, axis_tilt_deg, axis_rotation_deg, flare_deg;
    double phase_distance_m[ZBP_PHASE_COUNT];
    double impact_impulse_ns, impact_start_s;
    struct zcontract_vec3d impact_position;
    enum zbp_phase phase;
    bool in_contact, gutter, pit;
    int gutter_side;
};

struct zbp_pin_state {
    struct zbp_body body; /* Position is the centre of mass. */
    bool asleep, pit;
};

struct zbp_release {
    double start_board, loft_height_m, speed_mps, launch_deg, loft_deg;
    double rev_rpm, axis_rotation_deg, axis_tilt_deg, core_pin_angle_deg;
};

struct zbp_world {
    struct zbp_lane_oil oil;
    struct zbp_ball_state ball;
    struct zbp_pin_state pins[ZBP_PIN_COUNT];
    uint64_t ticks;
    double remainder_s;
    uint16_t knocked_mask;
    bool released;
};

enum zcontract_err zbp_ball_spec_default(struct zbp_ball_spec *spec);
/* Recompute principal inertias after changing mass or radii of gyration. */
enum zcontract_err zbp_ball_spec_inertia(struct zbp_ball_spec *spec);
enum zcontract_err zbp_oil_reset(struct zbp_lane_oil *oil, enum zbp_oil_preset preset);
enum zcontract_err zbp_rack_reset(struct zbp_pin_state pins[ZBP_PIN_COUNT]);
enum zcontract_err zbp_world_init(struct zbp_world *world, enum zbp_oil_preset preset);
/* Rightmost board is 1. Positive launch points towards +X, and positive
   axis rotation produces leftward hook. Loft height is above rolling height.
   A new release retains the lane, retired surface oil and rack. */
enum zcontract_err zbp_ball_release(struct zbp_world *world,
                                    const struct zbp_ball_spec *spec,
                                    const struct zbp_release *release);
/* Advances fixed ticks, retaining fractional frame time. Bounce events
   report contact onset position and the integrated impulse at separation.
   With cap == 0
   events may be NULL. Counts include only written events. Excess events
   are dropped in chronological solver order. Errors preserve all bytes. */
enum zcontract_err zbp_world_step(struct zbp_world *world, double dt,
                                  struct zbp_event *events, size_t cap, size_t *out_count);
bool zbp_world_settled(const struct zbp_world *world);
unsigned zbp_world_standing(const struct zbp_world *world);
/* Returns zero for invalid state. */
uint64_t zbp_world_digest(const struct zbp_world *world);

#endif
