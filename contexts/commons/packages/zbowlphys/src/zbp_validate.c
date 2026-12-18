/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

bool zbp_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (!an || !bn) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

static bool vector_valid(vec a, double limit)
{
    return range(a.x, -limit, limit) && range(a.y, -limit, limit) && range(a.z, -limit, limit);
}

static bool body_valid(const struct zbp_body *body)
{
    return vector_valid(body->pos, 10000) && vector_valid(body->vel, 500) &&
           vector_valid(body->omega, 5000) && zcontract_si_quat_unit(body->q);
}

static bool surface_valid(const struct zbp_ball_spec *spec)
{
    return range(spec->mu_dry, 0.16, 0.34) && range(spec->mu_oil, 0.030, 0.065) &&
           range(spec->oil_transition_um, 0.05, 50) && range(spec->absorb_rate, 0, 0.1) &&
           range(spec->carrydown_rate, 0, 20) && range(spec->restitution, 0.32, 0.52) &&
           range(spec->board_damping, 0.1, 4);
}

bool zbp_spec_valid(const struct zbp_ball_spec *spec)
{
    struct zbp_ball_spec expected = *spec;
    if (zbp_ball_spec_inertia(&expected) != ZCONTRACT_OK || !surface_valid(spec)) return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!range(spec->inertia_body[i], expected.inertia_body[i] - 1e-10,
                   expected.inertia_body[i] + 1e-10)) return false;
    return true;
}

static bool ball_valid(const struct zbp_ball_state *ball)
{
    if (!zbp_spec_valid(&ball->spec) || !body_valid(&ball->body) ||
        !vector_valid(ball->release_axis_body, 1.000001) ||
        !vector_valid(ball->impact_position, 10000)) return false;
    const double values[] = {ball->carried_oil_um, ball->slip_mps, ball->flare_deg,
                             ball->impact_impulse_ns, ball->impact_start_s};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        if (!range(values[i], 0, 1e9)) return false;
    for (unsigned i = 0; i < ZBP_PHASE_COUNT; ++i)
        if (!range(ball->phase_distance_m[i], 0, 1e9)) return false;
    return range(ball->axis_tilt_deg, -90, 90) && range(ball->axis_rotation_deg, -180, 180) &&
           ball->phase >= ZBP_PHASE_AIRBORNE && ball->phase < ZBP_PHASE_COUNT &&
           (ball->gutter ? (ball->gutter_side == 1 || ball->gutter_side == -1) : ball->gutter_side == 0);
}

bool zbp_world_valid(const struct zbp_world *world)
{
    if (!world || !range(world->remainder_s, 0, ZBP_SUBSTEP_S) ||
        world->ticks > ZBP_MAX_TICKS || world->knocked_mask >= (1u << ZBP_PIN_COUNT) ||
        !ball_valid(&world->ball) || !zbp_oil_valid(&world->oil)) return false;
    if (world->ball.carried_oil_um > world->oil.total_oil_on_ball + 1e-7) return false;
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
        if (!body_valid(&world->pins[i].body)) return false;
    return true;
}
