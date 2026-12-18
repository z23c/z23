/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

static bool gyration_valid(const struct zbp_ball_spec *spec)
{
    return zcontract_si_finite_mass(spec->mass_kg) &&
           range(spec->mass_kg, 2.72, 7.257) && range(spec->radius_m, 0.10795, 0.1092) &&
           range(spec->rg_m, 0.055, 0.075) && range(spec->rg_diff_m, 0, 0.002) &&
           range(spec->psa_diff_m, 0, spec->rg_diff_m);
}

enum zcontract_err zbp_ball_spec_inertia(struct zbp_ball_spec *spec)
{
    if (!spec) return ZCONTRACT_INVALID_ARG;
    if (!gyration_valid(spec)) return ZCONTRACT_OUT_OF_RANGE;
    double low = spec->rg_m, high = low + spec->rg_diff_m;
    double middle = high - spec->psa_diff_m;
    spec->inertia_body[0] = spec->mass_kg * low * low;
    spec->inertia_body[1] = spec->mass_kg * middle * middle;
    spec->inertia_body[2] = spec->mass_kg * high * high;
    return ZCONTRACT_OK;
}

enum zcontract_err zbp_ball_spec_default(struct zbp_ball_spec *spec)
{
    if (!spec) return ZCONTRACT_INVALID_ARG;
    *spec = (struct zbp_ball_spec){
        .mass_kg = 6.804, .radius_m = ZBP_BALL_RADIUS_M,
        .rg_m = 0.064, .rg_diff_m = 0.0014, .psa_diff_m = 0.00052,
        .mu_dry = 0.32, .mu_oil = 0.033, .oil_transition_um = 2.1,
        .absorb_rate = 0.00055, .carrydown_rate = 0.48,
        .restitution = 0.42, .board_damping = 1.4
    };
    return zbp_ball_spec_inertia(spec);
}

static bool release_valid(const struct zbp_release *r)
{
    return range(r->start_board, 1, 39) && range(r->loft_height_m, 0, 0.8) &&
           range(r->speed_mps, 4, 12) && range(r->launch_deg, -45, 45) &&
           range(r->loft_deg, -45, 45) && range(r->rev_rpm, 0, 650) &&
           range(r->axis_rotation_deg, 0, 90) && range(r->axis_tilt_deg, 0, 45) &&
           range(r->core_pin_angle_deg, -360, 360);
}

enum zcontract_err zbp_world_init(struct zbp_world *world, enum zbp_oil_preset preset)
{
    if (!world) return ZCONTRACT_INVALID_ARG;
    if (preset < ZBP_OIL_HOUSE_40FT || preset > ZBP_OIL_DRY) return ZCONTRACT_OUT_OF_RANGE;
    *world = (struct zbp_world){0};
    zbp_oil_reset(&world->oil, preset);
    zbp_rack_reset(world->pins);
    zbp_ball_spec_default(&world->ball.spec);
    world->ball.body.q.w = 1;
    return ZCONTRACT_OK;
}

static struct zbp_body launch_body(const struct zbp_ball_spec *spec, const struct zbp_release *r)
{
    double yaw = r->launch_deg * ZBP_RAD, elevation = r->loft_deg * ZBP_RAD;
    double forward = r->speed_mps * cos(elevation);
    double tilt = r->axis_tilt_deg * ZBP_RAD;
    double turn = (r->axis_rotation_deg - r->launch_deg) * ZBP_RAD;
    double spin = r->rev_rpm * ZBP_PI / 30;
    double pin = r->core_pin_angle_deg * ZBP_RAD / 2;
    return (struct zbp_body){
        .pos = {(20 - r->start_board) * ZBP_BOARD_WIDTH_M,
                spec->radius_m + r->loft_height_m, 0},
        .vel = {forward * sin(yaw), r->speed_mps * sin(elevation), forward * cos(yaw)},
        .omega = {spin * cos(tilt) * cos(turn), spin * sin(tilt),
                  spin * cos(tilt) * sin(turn)},
        .q = {cos(pin), 0, sin(pin), 0}
    };
}

enum zcontract_err zbp_ball_release(struct zbp_world *world, const struct zbp_ball_spec *spec,
                                    const struct zbp_release *release)
{
    if (!world || !spec || !release) return ZCONTRACT_INVALID_ARG;
    if (zbp_overlap(world, sizeof(*world), spec, sizeof(*spec)) ||
        zbp_overlap(world, sizeof(*world), release, sizeof(*release)) ||
        zbp_overlap(spec, sizeof(*spec), release, sizeof(*release)))
        return ZCONTRACT_INVALID_ARG;
    if (!zbp_spec_valid(spec) || !release_valid(release))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zbp_world_valid(world)) return ZCONTRACT_CORRUPT;

    struct zbp_ball_state ball = {.spec = *spec, .body = launch_body(spec, release)};
    ball.release_axis_body = unit_or(unrot(ball.body.q, ball.body.omega), v(0,0,0));
    zbp_ball_metrics(&ball);
    world->ball = ball;
    world->released = true;
    return ZCONTRACT_OK;
}
