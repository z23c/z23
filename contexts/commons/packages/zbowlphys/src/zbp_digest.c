/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

static void word(struct zcontract_digest *hash, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    zcontract_digest_update(hash, bytes, sizeof(bytes));
}

static void numbers(struct zcontract_digest *hash, const double *data, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        word(hash, (uint64_t)(int64_t)llround(data[i] * 1000000));
}

static void vector(struct zcontract_digest *hash, vec a)
{
    numbers(hash, (double[]){a.x,a.y,a.z}, 3);
}

static void body(struct zcontract_digest *hash, const struct zbp_body *rigid)
{
    vector(hash, rigid->pos);
    vector(hash, rigid->vel);
    vector(hash, rigid->omega);
    quat q = rigid->q;
    numbers(hash, (double[]){q.w,q.x,q.y,q.z}, 4);
}

static void ball_digest(struct zcontract_digest *hash, const struct zbp_ball_state *ball)
{
    const struct zbp_ball_spec *s = &ball->spec;
    const double spec[] = {s->mass_kg, s->radius_m, s->rg_m, s->rg_diff_m, s->psa_diff_m,
                           s->mu_dry, s->mu_oil, s->oil_transition_um, s->absorb_rate,
                           s->carrydown_rate, s->restitution, s->board_damping};
    const double metrics[] = {ball->carried_oil_um, ball->slip_mps, ball->axis_tilt_deg,
                              ball->axis_rotation_deg, ball->flare_deg, ball->impact_impulse_ns,
                              ball->impact_start_s};
    body(hash, &ball->body);
    vector(hash, ball->release_axis_body);
    vector(hash, ball->impact_position);
    numbers(hash, spec, sizeof(spec) / sizeof(spec[0]));
    numbers(hash, s->inertia_body, 3);
    numbers(hash, metrics, sizeof(metrics) / sizeof(metrics[0]));
    numbers(hash, ball->phase_distance_m, ZBP_PHASE_COUNT);
    word(hash, ball->phase);
    word(hash, ball->in_contact);
    word(hash, ball->gutter);
    word(hash, ball->pit);
    word(hash, (uint64_t)ball->gutter_side);
}

uint64_t zbp_world_digest(const struct zbp_world *world)
{
    if (!zbp_world_valid(world)) return 0;
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    for (unsigned i = 0; i < ZBP_OIL_ZONES; ++i)
        numbers(&hash, world->oil.film_um[i], ZBP_OIL_BOARDS);
    const struct zbp_lane_oil *oil = &world->oil;
    numbers(&hash, (double[]){oil->total_oil_initial, oil->total_oil_lane,
                              oil->total_oil_absorbed, oil->total_oil_on_ball}, 4);
    ball_digest(&hash, &world->ball);
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i) {
        body(&hash, &world->pins[i].body);
        word(&hash, world->pins[i].asleep);
        word(&hash, world->pins[i].pit);
    }
    word(&hash, world->ticks);
    word(&hash, (uint64_t)llround(world->remainder_s * 1e12));
    word(&hash, world->knocked_mask);
    word(&hash, world->released);
    return zcontract_digest_finish(&hash);
}
