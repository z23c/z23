/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

static vec patch_slip(const struct zbp_ball_state *ball, vec arm, vec normal)
{
    vec slip = zbp_contact_velocity(&ball->body, arm);
    return sub(slip, scale(normal, dot(slip, normal)));
}

static vec tangent_response(struct zbp_rigid rigid, vec arm, vec u)
{
    vec spin = zbp_inverse(rigid.body->q, rigid.inertia, cross(arm, u));
    return add(scale(u, 1 / rigid.mass), cross(spin, arm));
}

static void friction(struct zbp_ball_state *ball, vec normal, double load, double oil)
{
    struct zbp_rigid rigid = {&ball->body, ball->spec.inertia_body, ball->spec.mass_kg};
    vec arm = scale(normal, -ball->spec.radius_m);
    vec moving = sub(ball->body.vel, scale(normal, dot(normal, ball->body.vel)));
    double speed = norm(moving);
    double max_drag = 0.004 * load * ZBP_SUBSTEP_S / rigid.mass;
    ball->body.vel = sub(ball->body.vel, scale(unit_or(moving, v(0,0,0)), fmin(speed, max_drag)));

    vec slip = patch_slip(ball, arm, normal);
    double slip_speed = norm(slip);
    if (slip_speed < 1e-10) return;
    vec u = scale(slip, 1 / slip_speed);
    vec t = cross(normal, u);
    vec ku = tangent_response(rigid, arm, u);
    double a = dot(u, ku), b = dot(t, ku);
    double c = dot(t, tangent_response(rigid, arm, t));
    double k = slip_speed / (a*c - b*b);
    vec stop = add(scale(u, -c*k), scale(t, b*k));
    double lubrication = oil / ball->spec.oil_transition_um;
    double mu = ball->spec.mu_oil +
                (ball->spec.mu_dry - ball->spec.mu_oil) / (1 + lubrication*lubrication);
    double stribeck = slip_speed / 0.35;
    mu *= 1 + 0.18 * exp(-stribeck*stribeck);
    zbp_impulse(rigid, arm, scale(stop, fmin(1, mu * load * ZBP_SUBSTEP_S / norm(stop))));
}

static void lane_impact(struct zbp_ball_state *ball, struct zbp_output *out,
                        double load)
{
    if (load > 0 && !ball->in_contact) {
        ball->in_contact = true;
        ball->impact_start_s = out->time;
        ball->impact_position = v(ball->body.pos.x, 0, ball->body.pos.z);
        ball->impact_impulse_ns = 0;
    }
    if (!ball->in_contact) return;
    ball->impact_impulse_ns += load * ZBP_SUBSTEP_S;
    if (load > 0) return;
    if (ball->impact_impulse_ns > 0.12)
        zbp_emit(out, ZBP_EVT_BOUNCE, ball->impact_position, ball->impact_impulse_ns,
                 0, ZBP_SURFACE, out->time);
    ball->impact_impulse_ns = 0;
    ball->in_contact = false;
}

static double elastic_force(double depth)
{
    double compression = fmax(0, depth);
    return 2.5e6 * compression * sqrt(compression);
}

static double mean_load(double from, double to, double speed, double damping)
{
    double change = from - to;
    double average = elastic_force((from + to) / 2);
    if (fabs(change) > 1e-8) {
        /* Integrate kδ^(3/2) along the normal displacement. */
        double a = 0.4 * fmax(0, from) * elastic_force(from);
        double b = 0.4 * fmax(0, to) * elastic_force(to);
        average = (a - b) / change;
    }
    return average * fmax(0, 1 - damping * speed);
}

static double normal_load(const struct zbp_ball_state *ball, double depth, vec normal)
{
    double speed = dot(ball->body.vel, normal);
    double damping = ball->spec.board_damping * (1 - ball->spec.restitution);
    double upper = mean_load(depth, depth - speed*ZBP_SUBSTEP_S, speed, damping);
    if (upper <= 0) return 0;
    double lower = 0, load = upper;
    /* Midpoint momentum with the average elastic force keeps the spring
       work consistent with its change in potential across touchdown. */
    for (unsigned i = 0; i < 30; ++i) {
        load = (lower + upper) / 2;
        double mid = speed + load * ZBP_SUBSTEP_S / (2 * ball->spec.mass_kg);
        double predicted = mean_load(depth, depth - mid*ZBP_SUBSTEP_S, mid, damping);
        if (predicted > load) lower = load;
        else upper = load;
    }
    return load;
}

static bool on_wood(vec pos)
{
    return pos.z >= -1 && pos.z <= ZBP_DECK_END_Z_M && fabs(pos.x) <= ZBP_HALF_LANE;
}

static void gutter_geometry(const struct zbp_ball_state *ball, vec *normal, double *depth)
{
    double center_x = ball->gutter_side * (ZBP_HALF_LANE + ZBP_GUTTER_RADIUS_M);
    double u = clamp((ball->body.pos.x - center_x) / ZBP_GUTTER_RADIUS_M, -0.92, 0.92);
    double vertical = sqrt(1 - u*u);
    double floor = ZBP_GUTTER_FLOOR_M + ZBP_GUTTER_RADIUS_M * (1 - vertical);
    /* Local tangent to the lower semicircle, with a finite lip slope. */
    *normal = v(-u,vertical,0);
    *depth = (ball->spec.radius_m + floor - ball->body.pos.y) * vertical;
}

static void gutter_lip(struct zbp_ball_state *ball)
{
    double edge = ZBP_HALF_LANE + 2 * ZBP_GUTTER_RADIUS_M;
    double x = ball->gutter_side * ball->body.pos.x;
    double clipped = clamp(x, ZBP_HALF_LANE, edge);
    if (clipped == x) return;
    ball->body.pos.x = ball->gutter_side * clipped;
    ball->body.vel.x *= -0.25;
}

static void update_phase(struct zbp_ball_state *ball, double load, double oil)
{
    vec slip = patch_slip(ball, v(0,-ball->spec.radius_m,0), v(0,1,0));
    vec heading = unit_or(v(ball->body.vel.x,0,ball->body.vel.z), v(0,0,1));
    double lateral_slip = slip.x*heading.z - slip.z*heading.x;
    ball->slip_mps = norm(slip);
    if (ball->pit) ball->phase = ZBP_PHASE_PIT;
    else if (ball->gutter) ball->phase = ZBP_PHASE_GUTTER;
    else if (load <= 0) ball->phase = ZBP_PHASE_AIRBORNE;
    else if (ball->slip_mps < 0.15) ball->phase = ZBP_PHASE_ROLL;
    else if (oil < 2 * ball->spec.oil_transition_um && fabs(lateral_slip) > 0.01)
        ball->phase = ZBP_PHASE_HOOK;
    else ball->phase = ZBP_PHASE_SKID;
}

void zbp_ball_metrics(struct zbp_ball_state *ball)
{
    vec spin = ball->body.omega;
    double speed = norm(spin);
    if (speed < 1e-6) return;
    ball->axis_tilt_deg = asin(clamp(spin.y / speed, -1, 1)) / ZBP_RAD;
    vec heading = unit_or(v(ball->body.vel.x,0,ball->body.vel.z), v(0,0,1));
    vec roll_axis = v(heading.z,0,-heading.x);
    ball->axis_rotation_deg = atan2(dot(spin, heading), dot(spin, roll_axis)) / ZBP_RAD;
    if (norm(ball->release_axis_body) == 0) return;
    vec axis = unrot(ball->body.q, scale(spin, 1 / speed));
    double flare = atan2(norm(cross(axis, ball->release_axis_body)),
                         dot(axis, ball->release_axis_body)) / ZBP_RAD;
    ball->flare_deg = fmax(ball->flare_deg, flare);
}

static void check_boundaries(struct zbp_ball_state *ball, struct zbp_output *out)
{
    vec pos = ball->body.pos;
    if (pos.z > ZBP_PIT_EDGE_Z_M) ball->pit = true;
    if (ball->pit || ball->gutter) return;
    if (fabs(pos.x) > ZBP_HALF_LANE && pos.y <= ball->spec.radius_m + 0.002) {
        ball->gutter = true;
        ball->gutter_side = pos.x > 0 ? 1 : -1;
        zbp_emit(out, ZBP_EVT_GUTTER, pos, 0, 0, ZBP_SURFACE, out->time);
    }
}

static void pit_backstop(struct zbp_ball_state *ball)
{
    struct zbp_body *body = &ball->body;
    if (body->pos.z > ZBP_PIT_Z_M) {
        body->pos.z = ZBP_PIT_Z_M;
        body->vel.z = fmin(0, -0.12 * body->vel.z);
    }
    if (body->pos.y < -0.55) {
        body->vel = v(0,0,0);
        body->omega = v(0,0,0);
        ball->slip_mps = 0;
    }
}

struct surface_contact { vec normal; double load; bool wood; };

static struct surface_contact surface_contact(const struct zbp_ball_state *ball)
{
    struct surface_contact contact = {.normal = {0,1,0}};
    if (ball->pit) return contact;
    contact.wood = !ball->gutter && on_wood(ball->body.pos);
    double depth = ball->spec.radius_m - ball->body.pos.y;
    if (ball->gutter) gutter_geometry(ball, &contact.normal, &depth);
    if (contact.wood || ball->gutter)
        contact.load = normal_load(ball, depth, contact.normal);
    return contact;
}

void zbp_ball_tick(struct zbp_world *w, struct zbp_output *out)
{
    struct zbp_ball_state *ball = &w->ball;
    struct zbp_body *body = &ball->body;
    if (ball->pit && body->pos.y < -0.55) return;
    check_boundaries(ball, out);
    body->vel.y -= ZBP_G * ZBP_SUBSTEP_S / 2;
    struct surface_contact contact = surface_contact(ball);
    vec normal = contact.normal;
    double load = contact.load;
    lane_impact(ball, out, contact.wood ? load : 0);
    vec delta = scale(normal, load * ZBP_SUBSTEP_S / ball->spec.mass_kg);
    body->vel = add(body->vel, delta);
    double distance = hypot(body->vel.x, body->vel.z) * ZBP_SUBSTEP_S;
    double slip = norm(patch_slip(ball, scale(normal, -ball->spec.radius_m), normal));
    double oil = 0;
    if (contact.wood && load > 0) oil = zbp_oil_touch(w, load, slip * ZBP_SUBSTEP_S, distance);
    if (load > 0) friction(ball, normal, load, ball->gutter ? 6 : oil);
    update_phase(ball, load, oil);
    ball->phase_distance_m[ball->phase] += distance;
    body->pos = add(body->pos, scale(sub(body->vel, scale(delta, 0.5)), ZBP_SUBSTEP_S));
    body->vel.y -= ZBP_G * ZBP_SUBSTEP_S / 2;
    if (ball->gutter && !ball->pit) gutter_lip(ball);
    zbp_rotate(body, ball->spec.inertia_body);
    zbp_ball_metrics(ball);
    if (ball->pit) pit_backstop(ball);
}
