/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    double speed, room, current, dt, decel;
} authority;

/* Reserve room for this step's trapezoid and the subsequent braking distance. */
static void constrain(authority *a, double distance, double limit)
{
    double half = a->decel * a->dt / 2;
    double budget = distance - a->current * a->dt / 2;
    double speed = sqrt(fmax(0, half * half + limit * limit + 2 * a->decel * budget)) - half;
    a->speed = fmin(a->speed, fmax(limit, speed));
}

static void stop_at(authority *a, double distance)
{
    a->room = fmax(0, distance - ZRP_CLEARANCE);
    constrain(a, a->room, 0);
}

static bool blocked(const zrp_segment *seg, zrp_location p, zrp_direction dir,
                    unsigned owner, double *distance)
{
    int first = (int)zrp_block(seg, p.s);
    if (dir == ZRP_REVERSE && first > 0 && p.s == zrp_boundary(seg, (unsigned)first))
        --first;
    for (int block = first; block >= 0 && block < (int)seg->spec.blocks; block += dir) {
        if (seg->owner[block] && seg->owner[block] != owner) {
            unsigned edge = (unsigned)(dir == ZRP_FORWARD ? block : block + 1);
            *distance = fmax(0, dir * (zrp_boundary(seg, edge) - p.s));
            return true;
        }
    }
    return false;
}

static void look_ahead(const zrp_network *n, zrp_location p, zrp_direction dir,
                       unsigned owner, authority *a)
{
    double distance = 0;
    for (size_t i = 0; i <= n->segment_count; ++i) {
        const zrp_segment *seg = &n->segments[p.segment];
        if (i == 0) a->speed = fmin(a->speed, seg->spec.max_speed_mps);
        else constrain(a, distance, seg->spec.max_speed_mps);
        double obstacle;
        if (blocked(seg, p, dir, owner, &obstacle)) {
            stop_at(a, distance + obstacle);
            return;
        }
        distance += dir == ZRP_FORWARD ? seg->length - p.s : p.s;
        size_t next = zrp_next(n, p.segment, dir);
        if (next == ZRP_NONE) {
            stop_at(a, distance);
            return;
        }
        p = (zrp_location){next, dir == ZRP_FORWARD ? 0 : n->segments[next].length};
    }
}

static double brake_rate(const zrp_train_spec *spec, zrp_controls controls)
{
    return controls.emergency ? spec->emergency_mps2 : controls.brake * spec->service_mps2;
}

static double occupied_speed(const zrp_network *n, const zrp_footprint *body)
{
    double speed = ZRP_MAX_SPEED;
    for (size_t i = 0; i < n->segment_count; ++i)
        if (body->blocks[i]) speed = fmin(speed, n->segments[i].spec.max_speed_mps);
    return speed;
}

static enum zcontract_err advance(const zrp_network *n, zrp_train *t, size_t id, zrp_controls c,
                                  double h, const zrp_footprint *body)
{
    zrp_track_pose pose;
    enum zcontract_err err = zrp_sample(n, t->head, &pose);
    if (err != ZCONTRACT_OK) return err;
    const zrp_train_spec *spec = &t->spec;
    double v = fabs(t->velocity_mps);
    double throttle = c.emergency ? 0 : c.throttle;
    double drive = throttle * (spec->traction_n / spec->mass_kg) - ZRP_GRAVITY * pose.forward.y;
    double drag = ((spec->davis_c * v + spec->davis_b) * v + spec->davis_a) / spec->mass_kg;
    double opposition = drag + brake_rate(spec, c);
    zrp_direction dir = (v > 0 ? t->velocity_mps : drive) < 0 ? ZRP_REVERSE : ZRP_FORWARD;
    double accel = dir * drive - opposition;
    double requested = v + accel * h;
    if (!isfinite(requested)) return ZCONTRACT_OVERFLOW;
    if (!v && requested <= 0) return ZCONTRACT_OK;
    zrp_location leading = t->head;
    if (dir == ZRP_REVERSE) {
        err = zrp_walk(n, &leading, -t->length);
        if (err != ZCONTRACT_OK) return err;
    }
    authority a = {occupied_speed(n, body), INFINITY, v, h, spec->service_mps2};
    look_ahead(n, leading, dir, (unsigned)id + 1, &a);
    double speed = fmin(a.speed, fmax(0, requested));
    double travel_time = requested < 0 ? -v / accel : h;
    double travel = (v + speed) * travel_time / 2;
    t->atp |= speed < requested;
    if (travel >= a.room) {
        travel = a.room;
        speed = 0;
        t->atp = true;
    }
    err = zrp_walk(n, &t->head, dir * travel);
    if (err != ZCONTRACT_OK) return err;
    t->velocity_mps = dir * speed;
    return ZCONTRACT_OK;
}

static bool valid_controls(zrp_controls c, double dt)
{
    return isfinite(c.throttle) && fabs(c.throttle) <= 1 &&
           isfinite(c.brake) && c.brake >= 0 && c.brake <= 1 &&
           isfinite(dt) && dt > 0 && dt <= 10;
}

enum zcontract_err zrp_step(zrp_network *n, size_t id, zrp_controls controls, double dt)
{
    if (!zrp_valid_train(n, id) || !valid_controls(controls, dt)) return ZCONTRACT_INVALID_ARG;
    zrp_train train = n->trains[id];
    if (!zrp_valid_location(n, train.head) || !isfinite(train.velocity_mps))
        return ZCONTRACT_INVALID_ARG;
    unsigned ticks = (unsigned)ceil(dt * 20);
    double h = dt / ticks;
    train.atp = false;
    zrp_footprint body = {0};
    enum zcontract_err err = zrp_occupancy(n, &train, id, &body);
    if (err != ZCONTRACT_OK) return err;
    for (unsigned i = 0; i < ticks; ++i) {
        err = advance(n, &train, id, controls, h, &body);
        if (err != ZCONTRACT_OK) return err;
        body = (zrp_footprint){0};
        err = zrp_occupancy(n, &train, id, &body);
        if (err != ZCONTRACT_OK) return err;
    }
    err = zrp_layout(n, &train);
    if (err != ZCONTRACT_OK) return err;
    n->trains[id] = train;
    zrp_mark(n, id, &body);
    return ZCONTRACT_OK;
}
