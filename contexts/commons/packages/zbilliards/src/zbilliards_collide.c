// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

// Impulses are divided by ball mass. Both contact arms produce the same
// torque. Two translations plus two sphere rotations give 7 inverse masses.
static void impact(Ball *a, Ball *b, const Table *t, const double *n, double approach) {
    double spin[3], surface[3], j[3], torque[3];
    for (int i = 0; i < 3; i++)
        spin[i] = a->omega[i] + b->omega[i];
    cross(surface, spin, n);
    double normal = -(1 + t->e_bb) * approach * .5;
    for (int i = 0; i < 3; i++)
        j[i] = (a->vel[i] - b->vel[i] + t->radius * surface[i] + approach * n[i]) / 7;
    double length = sqrt(dot(j, j));
    double scale = length > 0 ? fmin(1, t->mu_bb * normal / length) : 0;
    for (int i = 0; i < 3; i++) {
        j[i] = scale * j[i] + normal * n[i];
        a->vel[i] -= j[i];
        b->vel[i] += j[i];
    }
    cross(torque, n, j);
    for (int i = 0; i < 3; i++) {
        double dw = -2.5 * torque[i] / t->radius;
        a->omega[i] += dw;
        b->omega[i] += dw;
    }
}

static void pair(World *w, Ball *a, Ball *b) {
    double n[3], diameter = 2 * w->table.radius;
    for (int i = 0; i < 3; i++)
        n[i] = b->pos[i] - a->pos[i];
    double distance = sqrt(dot(n, n));
    if (distance >= diameter || distance == 0)
        return;
    for (int i = 0; i < 3; i++) {
        n[i] /= distance;
        double correction = .5 * (diameter - distance) * n[i];
        a->pos[i] -= correction;
        b->pos[i] += correction;
    }
    a->pos[2] = fmax(0, a->pos[2]);
    b->pos[2] = fmax(0, b->pos[2]);
    double approach = dot(n, b->vel) - dot(n, a->vel);
    if (approach >= 0)
        return;
    if (!a->id && !w->report.first_hit_ball)
        w->report.first_hit_ball = b->id;
    impact(a, b, &w->table, n, approach);
}

static void record(World *w, const Ball *b) {
    if (!w->report.first_hit_ball)
        return;
    if (w->report.rail_contacts < UINT8_MAX)
        w->report.rail_contacts++;
    if (b->id)
        w->rail_mask |= 1u << b->id;
}

static void cushion(World *w, Ball *b, double nx, double ny, double depth) {
    const Table *t = &w->table;
    b->pos[0] += nx * depth;
    b->pos[1] += ny * depth;
    double vn = nx * b->vel[0] + ny * b->vel[1];
    if (vn >= 0)
        return;
    record(w, b);
    // Contact at the raised nose. Resolve slip along the rail and vertically,
    // with the combined tangential impulse inside one friction cone.
    double z = 2 * t->nose_ratio - 1 - b->pos[2] / t->radius;
    double h = sqrt(fmax(0, 1 - z * z)), arm[3] = {-h * nx, -h * ny, z};
    double surface[3], torque[3];
    cross(surface, b->omega, arm);
    for (int i = 0; i < 3; i++)
        surface[i] = b->vel[i] + t->radius * surface[i];
    double jn = -(1 + t->e_cushion) * vn;
    double side = (ny * surface[0] - nx * surface[1]) / 3.5;
    double vertical = -(surface[2] + 2.5 * h * z * jn) / (1 + 2.5 * h * h);
    double limit = t->mu_cushion * jn, mag = hypot(side, vertical);
    double scale = mag > limit ? limit / mag : 1;
    double j[3] = {nx * jn - ny * side * scale, ny * jn + nx * side * scale, vertical * scale};
    cross(torque, arm, j);
    for (int i = 0; i < 3; i++) {
        b->vel[i] += j[i];
        b->omega[i] += 2.5 * torque[i] / t->radius;
    }
    if (b->pos[2] == 0)
        b->vel[2] = fmax(0, b->vel[2]);
}

// Local x points away from the opening along the rail, y into the bed.
// Return the outward normal of the closest feature and penetration.
static double jaw(const Table *t, double x, double y, bool side, double *nx, double *ny) {
    double r = t->radius;
    *nx = 0;
    *ny = 1;
    if (x >= 0)
        return r - y;
    if (t->rounded) {
        double radius = side ? .017 : .023;
        y += radius;
        r += radius;
    } else {
        double slope = side ? .23 : .80;
        double along = fmax(0, (-slope * x - y) / (1 + slope * slope));
        x += slope * along;
        y += along;
    }
    double distance = hypot(x, y);
    if (distance == 0)
        return 0;
    *nx = x / distance;
    *ny = y / distance;
    return r - distance;
}

static void edge(World *w, Ball *b, int axis) {
    const Table *t = &w->table;
    double span = axis ? t->width : t->length, across = axis ? t->length : t->width;
    double s = b->pos[axis], d = b->pos[1 - axis];
    double sign = s < span / 2 ? 1 : -1, inward = d < across / 2 ? 1 : -1;
    s = fmin(s, span - s);
    d = fmin(d, across - d);
    if (d >= t->radius)
        return;
    bool side = axis == 0 && s > span / 4;
    double gap = s - t->corner_mouth / sqrt(2);
    if (side) {
        gap = span / 2 - s - t->side_mouth / 2;
        sign = -sign;
    }
    double u, v, depth = jaw(t, gap, d, side, &u, &v);
    if (depth <= 0)
        return;
    u *= sign;
    v *= inward;
    cushion(w, b, axis ? v : u, axis ? u : v, depth);
}

static void boundary(World *w, Ball *b) {
    const Table *t = &w->table;
    if (b->pos[2] > 2 * t->nose_ratio * t->radius) {
        if (b->pos[0] < 0 || b->pos[0] > t->length || b->pos[1] < 0 || b->pos[1] > t->width) {
            w->report.off_table_mask |= 1u << b->id;
            b->pocketed = true;
            if (!b->id)
                w->report.cue_scratched = true;
        }
        return;
    }
    edge(w, b, 0);
    edge(w, b, 1);
    double x = b->pos[0], y = b->pos[1];
    double dx = fmin(x, t->length - x), dy = fmin(y, t->width - y);
    bool side = fabs(x - t->length / 2) < t->side_mouth / 2 && dy < 0;
    if (!side && dx + dy > 0)
        return;
    b->pocketed = true;
    b->pocket_idx = (y > t->width / 2 ? 3 : 0) + (side ? 1 : (x > t->length / 2 ? 2 : 0));
    Report *p = &w->report;
    if (!b->id)
        p->cue_scratched = true;
    else
        p->potted_ids[p->potted_count++] = b->id;
}

void zbil_contacts(World *w) {
    for (int i = 0; i < w->ball_count; i++) {
        Ball *b = w->balls + i;
        if (b->pocketed)
            continue;
        for (int j = i + 1; j < w->ball_count; j++)
            if (!w->balls[j].pocketed)
                pair(w, b, w->balls + j);
        boundary(w, b);
    }
}
