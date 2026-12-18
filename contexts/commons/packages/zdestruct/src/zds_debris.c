/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static void aggregate_mass(const struct zds_structure *s, uint16_t id, struct zds_island *body)
{
    for (size_t i = 0; i < s->cell_count; ++i) {
        const struct zds_cell *c = &s->cells[i];
        if (c->island_id != id)
            continue;
        ++body->cell_count;
        body->mass += c->mass;
        body->centroid = add(body->centroid,
                             scale(sub(c->centroid, body->centroid), c->mass / body->mass));
    }
}

static void aggregate_inertia(const struct zds_structure *s, uint16_t id, struct zds_island *body)
{
    for (size_t i = 0; i < s->cell_count; ++i) {
        const struct zds_cell *c = &s->cells[i];
        if (c->island_id != id)
            continue;
        v3 offset = sub(c->centroid, body->centroid);
        double d[] = {offset.x, offset.y, offset.z};
        for (size_t a = 0; a < 3; ++a)
            for (size_t b = 0; b < 3; ++b) {
                size_t u = (a + 1) % 3, v = (a + 2) % 3;
                double shift = a == b ? d[u] * d[u] + d[v] * d[v] : -d[a] * d[b];
                body->inertia[a][b] += c->inertia[a][b] + c->mass * shift;
            }
    }
}

bool zds_promote(struct zds_structure *s, uint16_t id,
                 const struct zds_island *parent, v3 point, v3 impulse)
{
    struct zds_island body = {.orientation = {1, 0, 0, 0}};
    aggregate_mass(s, id, &body);
    if (!zcontract_si_finite_mass(body.mass))
        return false;
    aggregate_inertia(s, id, &body);
    body.position = body.centroid;
    if (parent) {
        body.orientation = parent->orientation;
        v3 offset = rotate(body.orientation, sub(body.centroid, parent->centroid));
        body.position = add(parent->position, offset);
        body.velocity = add(parent->velocity, cross(parent->angular_velocity, offset));
        body.angular_velocity = parent->angular_velocity;
    }
    quat inverse = {body.orientation.w, -body.orientation.x,
                    -body.orientation.y, -body.orientation.z};
    body.velocity = add(body.velocity, unit(impulse, body.mass));
    v3 torque = cross(sub(point, body.position), impulse);
    v3 spin = zds_solve(body.inertia, rotate(inverse, torque));
    body.angular_velocity = add(body.angular_velocity, rotate(body.orientation, spin));
    if (!finite_vec(body.position) || !finite_vec(body.velocity) ||
        !finite_vec(body.angular_velocity) || !zds_tensor_valid(body.inertia))
        return false;
    s->islands[id - 1] = body;
    return true;
}

static quat advance_orientation(quat q, v3 spin, double dt)
{
    double speed = norm(spin);
    if (speed == 0.0)
        return q;
    double angle = (0.5 * speed) * dt;
    if (!isfinite(angle))
        return (quat){NAN, NAN, NAN, NAN};
    v3 axis = scale(unit(spin, speed), sin(angle));
    v3 old = {q.x, q.y, q.z};
    double w = cos(angle);
    v3 xyz = add(add(scale(old, w), scale(axis, q.w)), cross(axis, old));
    double real = w * q.w - dot(axis, old);
    double length = hypot(real, norm(xyz));
    return (quat){real / length, xyz.x / length, xyz.y / length, xyz.z / length};
}

static double support_height(const struct zds_structure *s, uint16_t id,
                             const struct zds_island *body)
{
    double low = 0.0;
    for (size_t i = 0; i < s->cell_count; ++i) {
        const struct zds_cell *c = &s->cells[i];
        if (c->island_id != id)
            continue;
        for (uint16_t j = 0; j < c->mesh.vertex_count; ++j) {
            v3 offset = sub(c->mesh.vertices[j], body->centroid);
            low = fmin(low, rotate(body->orientation, offset).y);
        }
    }
    return s->domain_min.y - low;
}

static void advance_pose(struct zds_island *b, double dt, double gravity)
{
    b->position = add(b->position, scale(b->velocity, dt));
    b->position.y -= (0.5 * gravity * dt) * dt;
    b->velocity.y -= gravity * dt;
    b->orientation = advance_orientation(b->orientation, b->angular_velocity, dt);
}

static void damp(struct zds_island *b, double factor)
{
    b->velocity.x *= factor;
    b->velocity.z *= factor;
    b->angular_velocity = scale(b->angular_velocity, factor);
}

static void slide(struct zds_island *b, double dt, double friction)
{
    b->velocity.y = 0.0;
    damp(b, pow(1.0 - friction, 60.0 * dt));
    if (hypot(b->velocity.x, b->velocity.z) < 1e-4 &&
        norm(b->angular_velocity) < 1e-4) {
        b->velocity = b->angular_velocity = (v3){0};
        b->sleeping = true;
    }
    advance_pose(b, dt, 0.0);
}

static bool advance_ballistic(struct zds_island *b, double floor, double dt,
                              double restitution, double friction)
{
    const double gravity = 9.81;
    /* Hold the support height over a flight segment. The final pose is
     * projected onto the floor using its rotated vertices. */
    for (unsigned contact = 0; dt > 0.0 && contact < 64; ++contact) {
        double height = b->position.y - floor;
        double vy = b->velocity.y;
        double speed = hypot(vy, sqrt(2.0 * gravity) * sqrt(height));
        double hit = vy >= 0.0 ? vy / gravity + speed / gravity
                               : height / (0.5 * speed - 0.5 * vy);
        if (hit > dt) {
            advance_pose(b, dt, gravity);
            return true;
        }
        advance_pose(b, hit, gravity);
        b->position.y = floor;
        b->velocity.y = restitution * speed;
        damp(b, 1.0 - friction);
        dt -= hit;
        if (b->velocity.y < 0.05) {
            slide(b, dt, friction);
            return true;
        }
    }
    return dt == 0.0;
}

static bool step_island(const struct zds_structure *s, uint16_t id, struct zds_island *b,
                        double dt, double restitution, double friction)
{
    if (b->sleeping)
        return true;
    double floor = support_height(s, id, b);
    b->position.y = fmax(b->position.y, floor);
    if (!advance_ballistic(b, floor, dt, restitution, friction))
        return false;
    b->position.y = fmax(b->position.y, support_height(s, id, b));
    return finite_vec(b->position) && finite_vec(b->velocity) &&
           finite_vec(b->angular_velocity) && zcontract_si_quat_unit(b->orientation);
}

enum zcontract_err zds_step_debris(struct zds_structure *structure, double dt,
    double restitution, double friction)
{
    if (!zds_counts_valid(structure) || !zcontract_si_finite_dt(dt) ||
        !(restitution >= 0.0 && restitution <= 1.0) ||
        !(friction >= 0.0 && friction <= 1.0))
        return ZCONTRACT_INVALID_ARG;
    struct zds_island candidate[ZDS_MAX_CELLS];
    size_t bytes = structure->island_count * sizeof candidate[0];
    memcpy(candidate, structure->islands, bytes);
    for (uint16_t i = 0; i < structure->island_count; ++i)
        if (!step_island(structure, i + 1, &candidate[i], dt, restitution, friction))
            return ZCONTRACT_OUT_OF_RANGE;
    memcpy(structure->islands, candidate, bytes);
    return ZCONTRACT_OK;
}
