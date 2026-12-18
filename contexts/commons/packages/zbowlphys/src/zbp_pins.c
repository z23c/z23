/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

static struct zbp_rigid rigid_pin(struct zbp_pin_state *pin)
{
    return (struct zbp_rigid){&pin->body, zbp_pin_inertia(), ZBP_PIN_MASS_KG};
}

enum zcontract_err zbp_rack_reset(struct zbp_pin_state pins[ZBP_PIN_COUNT])
{
    if (!pins) return ZCONTRACT_INVALID_ARG;
    int slot = 0;
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col <= row; ++col) {
            pins[slot++] = (struct zbp_pin_state){
                .body = {.pos = {(col - row / 2.0) * ZBP_FOOT_M, ZBP_PIN_COM_Y_M,
                                 ZBP_HEADPIN_Z_M + row * ZBP_FOOT_M * sqrt(3) / 2},
                         .q = {1,0,0,0}},
                .asleep = true
            };
        }
    }
    return ZCONTRACT_OK;
}

static double upright(const struct zbp_pin_state *pin)
{
    return rot(pin->body.q, v(0,1,0)).y;
}

bool zbp_pin_down(const struct zbp_pin_state *pin)
{
    return pin->pit || fabs(pin->body.pos.x) > ZBP_HALF_LANE || upright(pin) < 0.866025403784;
}

static void kickback(struct zbp_pin_state *pin, unsigned id, struct zbp_output *out)
{
    if (!range(pin->body.pos.z, 17.8, 19.6)) return;
    double side = pin->body.pos.x < 0 ? -1 : 1;
    vec point = zbp_pin_support(pin, v(side,0,0));
    double overlap = side * point.x - ZBP_KICKBACK_X_M;
    if (overlap <= 0) return;
    vec normal = v(-side,0,0);
    double impulse = zbp_contact(rigid_pin(pin), (struct zbp_rigid){0}, point,
                                 normal, 0.55, 0.16);
    pin->body.pos = add(pin->body.pos, scale(normal, overlap));
    if (impulse > 0.01)
        zbp_emit(out, ZBP_EVT_KICKBACK, point, impulse, id, ZBP_SURFACE, out->time);
}

static double deck_floor(vec point)
{
    return fabs(point.x) <= ZBP_HALF_LANE ? 0 : ZBP_GUTTER_FLOOR_M;
}

static double deck_contact(struct zbp_pin_state *pin, vec point)
{
    vec normal = v(0,1,0);
    if (point.z > ZBP_DECK_END_Z_M) return 0;
    double floor = deck_floor(point);
    if (point.y >= floor) return 0;
    vec arm = sub(point, pin->body.pos);
    double closing = dot(zbp_contact_velocity(&pin->body, arm), normal);
    double e = closing < -0.6 ? 0.24 : 0;
    zbp_contact(rigid_pin(pin), (struct zbp_rigid){0}, point, normal, e, 0.32);
    return floor - point.y;
}

static void deck(struct zbp_pin_state *pin)
{
    vec points[3];
    zbp_pin_deck_points(pin, points);
    double depth = 0;
    for (unsigned i = 0; i < 3; ++i)
        depth = fmax(depth, deck_contact(pin, points[i]));
    if (depth == 0) return;
    pin->body.pos.y += fmin(0.008, depth * 0.7);
    /* The base radius and COM give a static tipping angle of 9.8 degrees. */
    double damping = upright(pin) > 0.985 ? 4.0 : 2.3;
    pin->body.omega = scale(pin->body.omega, 1 / (1 + damping * ZBP_SUBSTEP_S));
}

static void settle(struct zbp_pin_state *pin)
{
    if (norm(pin->body.vel) > 0.055 || norm(pin->body.omega) > 0.19) return;
    vec points[3];
    zbp_pin_deck_points(pin, points);
    bool grounded = false;
    for (unsigned i = 0; i < 3; ++i)
        if (points[i].z <= ZBP_DECK_END_Z_M && fabs(points[i].y - deck_floor(points[i])) < 0.004)
            grounded = true;
    if (!grounded) return;
    if (upright(pin) > 0.9998 && deck_floor(pin->body.pos) == 0) {
        pin->body.q = (quat){1,0,0,0};
        pin->body.pos.y = ZBP_PIN_COM_Y_M;
    } else if (!zbp_pin_down(pin)) {
        return;
    }
    pin->body.vel = v(0,0,0);
    pin->body.omega = v(0,0,0);
    pin->asleep = true;
}

static void move_pin(struct zbp_pin_state *pin, unsigned id, struct zbp_output *out)
{
    if (pin->asleep) return;
    pin->body.vel.y -= ZBP_G * ZBP_SUBSTEP_S;
    pin->body.pos = add(pin->body.pos, scale(pin->body.vel, ZBP_SUBSTEP_S));
    zbp_rotate(&pin->body, zbp_pin_inertia());
    if (pin->body.pos.z > ZBP_PIT_EDGE_Z_M) pin->pit = true;
    if (pin->body.pos.y < -0.5) pin->pit = true;
    if (pin->pit) {
        if (pin->body.pos.y > -0.05) kickback(pin, id, out);
        if (pin->body.pos.z > ZBP_PIT_Z_M) {
            pin->body.pos.z = ZBP_PIT_Z_M;
            pin->body.vel.z = fmin(0, -0.2 * pin->body.vel.z);
        }
        if (pin->body.pos.y < -0.65) {
            pin->asleep = true;
            pin->body.vel = v(0,0,0);
            pin->body.omega = v(0,0,0);
        }
        return;
    }
    deck(pin);
    kickback(pin, id, out);
    settle(pin);
}

static void ball_pin(struct zbp_ball_state *ball, struct zbp_pin_state *pin,
                     unsigned id, struct zbp_output *out)
{
    if (pin->pit) return;
    vec d = sub(ball->body.pos, pin->body.pos);
    if (dot(d,d) > 0.35*0.35) return;
    vec point, n;
    double depth = ball->spec.radius_m - zbp_pin_sphere(pin, ball->body.pos, &point, &n);
    if (depth <= 0) return;
    struct zbp_rigid a = {&ball->body, ball->spec.inertia_body, ball->spec.mass_kg};
    double impulse = zbp_contact(a, rigid_pin(pin), point, n, 0.68, 0.16);
    if (impulse > 0) pin->asleep = false;
    ball->body.pos = add(ball->body.pos, scale(n, 0.3 * depth));
    if (impulse > 0.01)
        zbp_emit(out, ZBP_EVT_PIN_HIT, point, impulse, 0, id, out->time);
}

static void pin_pair(struct zbp_pin_state *a, struct zbp_pin_state *b,
                     unsigned ia, unsigned ib, struct zbp_output *out)
{
    if (a->pit || b->pit || (a->asleep && b->asleep)) return;
    vec point, n;
    double separation = zbp_pin_pair(a, b, &point, &n);
    if (separation >= 0) return;
    double impulse = zbp_contact(rigid_pin(a), rigid_pin(b), point, n, 0.62, 0.18);
    if (impulse > 0 || separation < -1e-4) a->asleep = b->asleep = false;
    double correction = fmin(0.012, -0.35 * separation);
    a->body.pos = add(a->body.pos, scale(n, correction));
    b->body.pos = sub(b->body.pos, scale(n, correction));
    if (impulse > 0.01)
        zbp_emit(out, ZBP_EVT_PIN_PIN, point, impulse, ia, ib, out->time);
}

void zbp_pins_tick(struct zbp_world *w, struct zbp_output *out)
{
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
        move_pin(&w->pins[i], i+1, out);

    if (w->released && !w->ball.pit)
        for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
            ball_pin(&w->ball, &w->pins[i], i+1, out);

    uint16_t mask = 0;
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
        for (unsigned j = i + 1; j < ZBP_PIN_COUNT; ++j)
            pin_pair(&w->pins[i], &w->pins[j], i+1, j+1, out);
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i) {
        if (!zbp_pin_down(&w->pins[i])) continue;
        uint16_t bit = (uint16_t)(1u << i);
        if (!(w->knocked_mask & bit))
            zbp_emit(out, ZBP_EVT_PIN_DOWN, w->pins[i].body.pos, 0, i+1, ZBP_SURFACE, out->time);
        mask |= bit;
    }
    w->knocked_mask = mask;
}
