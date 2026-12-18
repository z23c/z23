// SPDX-License-Identifier: Apache-2.0
#include "zbowl_internal.h"
#include <string.h>

static bool finite_tensor(zb_tensor t)
{
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            if (!isfinite(t.a[i][j]))
                return false;
    return true;
}

static bool consistent(zb_tensor a, zb_tensor inverse)
{
    for (int i = 0; i < 3; ++i) {
        if (!(a.a[i][i] > 0))
            return false;
        for (int j = 0; j < 3; ++j) {
            if (a.a[i][j] != a.a[j][i])
                return false;
            double x = 0;
            for (int k = 0; k < 3; ++k)
                x += a.a[i][k] * inverse.a[k][j];
            if (!(fabs(x - (i == j)) < 1e-10))
                return false;
        }
    }
    return true;
}

bool zb_valid_ball(const zb_ball *b)
{
    if (!b || !(b->mass > 0 && b->radius > 0 && b->rg > 0))
        return false;
    if (!isfinite(b->mass + b->radius + b->rg + b->differential + b->intermediate))
        return false;
    for (int i = 0; i < 3; ++i)
        if (!(b->principal[i] > 0 && isfinite(b->principal[i])))
            return false;
    return valid(b->com) && finite_tensor(b->inertia) && finite_tensor(b->inverse) &&
           consistent(b->inertia, b->inverse);
}

static bool valid_rings(const zb_state *s)
{
    double sum = 0;
    for (int i = 0; i < 33; ++i) {
        if (!(s->rings[i] >= 0))
            return false;
        sum += s->rings[i];
    }
    double n = norm(s->pole);
    return sum == s->carried && (n == 0 || fabs(n - 1) < 1e-10);
}

bool zb_valid_state(const zb_state *s)
{
    if (!s || !valid(s->position) || !valid(s->velocity) || !valid(s->omega))
        return false;
    if (!(fabs(hypot(s->orientation.w, norm(s->orientation.v)) - 1) < 1e-10))
        return false;
    return valid_rings(s) && s->flare >= 0 && s->carried >= 0 && s->absorbed >= 0 &&
           isfinite(s->flare + s->carried + s->absorbed);
}

bool zbowl_rack(zb_pin pins[ZB_PINS])
{
    if (!pins)
        return false;
    int k = 0;
    for (int row = 0; row < 4; ++row)
        for (int i = 0; i <= row; ++i)
            pins[k++] =
                (zb_pin){(i - 0.5 * row) * 0.3048, ZB_LENGTH + row * 0.1524 * sqrt(3), 0, 0};
    return true;
}

static bool finite_pin(zb_pin p)
{
    return isfinite(p.x) && isfinite(p.z) && isfinite(p.vx) && isfinite(p.vz);
}

// Smooth disks with positional separation weighted by inverse mass.
static void collide(zb_pin *a, zb_pin *b, double mass, double distance, double e)
{
    double x = b->x - a->x, z = b->z - a->z, d = hypot(x, z);
    if (d > distance)
        return;
    double nx = d > 0 ? x / d : 0, nz = d > 0 ? z / d : 1;
    double speed = (a->vx - b->vx) * nx + (a->vz - b->vz) * nz;
    double change = (1 + e) * fmax(0, speed);
    double wa = 1.55 / (mass + 1.55), wb = 1 - wa;
    a->vx -= wa * change * nx;
    a->vz -= wa * change * nz;
    b->vx += wb * change * nx;
    b->vz += wb * change * nz;
    a->x -= wa * (distance - d) * nx;
    a->z -= wa * (distance - d) * nz;
    b->x += wb * (distance - d) * nx;
    b->z += wb * (distance - d) * nz;
}

static bool advance(zb_pin *p, double dt)
{
    if (!finite_pin(*p) || dt * hypot(p->vx, p->vz) > 0.03)
        return false;
    p->x += dt * p->vx;
    p->z += dt * p->vz;
    return finite_pin(*p);
}

bool zbowl_impact(const zb_ball *b, zb_state *s, zb_pin pins[ZB_PINS], double e, double dt)
{
    if (!zb_valid_ball(b) || !zb_valid_state(s) || !pins)
        return false;
    if (!(e >= 0 && e <= 1 && dt > 0 && dt <= 0.002))
        return false;
    zb_pin p[ZB_PINS];
    zb_pin ball = {s->position.x, s->position.z, s->velocity.x, s->velocity.z};
    if (!advance(&ball, dt))
        return false;
    for (int i = 0; i < ZB_PINS; ++i) {
        p[i] = pins[i];
        if (!advance(&p[i], dt))
            return false;
        collide(&ball, &p[i], b->mass, b->radius + 0.0605, e);
        for (int j = 0; j < i; ++j)
            collide(&p[j], &p[i], 1.55, 0.121, e);
    }
    for (int i = 0; i < ZB_PINS; ++i)
        if (!finite_pin(p[i]))
            return false;
    if (!finite_pin(ball))
        return false;
    memcpy(pins, p, sizeof p);
    s->position.x = ball.x;
    s->position.z = ball.z;
    s->velocity.x = ball.vx;
    s->velocity.z = ball.vz;
    return true;
}

// Non-cryptographic replay checksum. Serialize words low byte first.
uint64_t zbowl_digest(const zb_state *s)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    if (!zb_valid_state(s))
        return 0;
    double values[52] = {
        s->position.x,      s->position.y,      s->position.z,      s->velocity.x, s->velocity.y,
        s->velocity.z,      s->omega.x,         s->omega.y,         s->omega.z,    s->orientation.w,
        s->orientation.v.x, s->orientation.v.y, s->orientation.v.z, s->flare,      s->carried,
        s->absorbed,        s->pole.x,          s->pole.y,          s->pole.z};
    memcpy(values + 19, s->rings, sizeof s->rings);
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        uint64_t word;
        memcpy(&word, &values[i], sizeof word);
        for (int j = 0; j < 8; ++j) {
            h = (h ^ (word & 255)) * UINT64_C(1099511628211);
            word >>= 8;
        }
    }
    return h;
}
