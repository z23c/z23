/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

vec zbp_inertia(quat q, const double i[3], vec a)
{
    vec b = unrot(q, a);
    return rot(q, v(i[0]*b.x, i[1]*b.y, i[2]*b.z));
}

vec zbp_inverse(quat q, const double i[3], vec a)
{
    vec b = unrot(q, a);
    return rot(q, v(b.x/i[0], b.y/i[1], b.z/i[2]));
}

static quat advance(quat q, vec omega, double dt)
{
    double angle = norm(omega) * dt / 2;
    double f = angle < 1e-8 ? dt / 2 : dt / 2 * sin(angle) / angle;
    vec a = scale(omega, f);
    vec b = v(q.x, q.y, q.z);
    double w = cos(angle);
    vec new_b = add(add(scale(b, w), scale(a, q.w)), cross(a, b));
    double new_w = w * q.w - dot(a, b);
    double inv = 1 / sqrt(new_w*new_w + dot(new_b, new_b));
    return (quat){new_w*inv, new_b.x*inv, new_b.y*inv, new_b.z*inv};
}

void zbp_rotate(struct zbp_body *body, const double inertia[3])
{
    /* Holding world angular momentum fixed gives the Euler gyroscopic
       term in body coordinates. Evaluate angular speed at the midpoint. */
    vec momentum = zbp_inertia(body->q, inertia, body->omega);
    quat midpoint = advance(body->q, body->omega, ZBP_SUBSTEP_S / 2);
    body->q = advance(body->q, zbp_inverse(midpoint, inertia, momentum), ZBP_SUBSTEP_S);
    body->omega = zbp_inverse(body->q, inertia, momentum);
}

vec zbp_contact_velocity(const struct zbp_body *body, vec arm)
{
    return body ? add(body->vel, cross(body->omega, arm)) : v(0, 0, 0);
}

void zbp_impulse(struct zbp_rigid a, vec arm, vec impulse)
{
    if (!a.body) return;
    a.body->vel = add(a.body->vel, scale(impulse, 1 / a.mass));
    vec delta = zbp_inverse(a.body->q, a.inertia, cross(arm, impulse));
    a.body->omega = add(a.body->omega, delta);
}

static vec response(struct zbp_rigid a, vec arm, vec dir)
{
    if (!a.body) return v(0, 0, 0);
    vec angular = zbp_inverse(a.body->q, a.inertia, cross(arm, dir));
    return add(scale(dir, 1 / a.mass), cross(angular, arm));
}

/* Normal points from B towards A. Friction solves in the local slip
   direction after the normal impulse has been applied. */
double zbp_contact(struct zbp_rigid a, struct zbp_rigid b, vec point, vec normal,
                   double restitution, double friction)
{
    vec ra = sub(point, a.body->pos);
    vec rb = b.body ? sub(point, b.body->pos) : v(0, 0, 0);
    vec slip = sub(zbp_contact_velocity(a.body, ra), zbp_contact_velocity(b.body, rb));
    double closing = dot(slip, normal);
    if (closing >= 0) return 0;
    double inv = dot(normal, add(response(a, ra, normal), response(b, rb, normal)));
    double impulse = -(1 + restitution) * closing / inv;
    zbp_impulse(a, ra, scale(normal, impulse));
    zbp_impulse(b, rb, scale(normal, -impulse));
    slip = sub(zbp_contact_velocity(a.body, ra), zbp_contact_velocity(b.body, rb));
    vec tangent = sub(slip, scale(normal, dot(slip, normal)));
    double speed = norm(tangent);
    if (speed < 1e-10) return impulse;
    tangent = scale(tangent, 1 / speed);
    inv = dot(tangent, add(response(a, ra, tangent), response(b, rb, tangent)));
    double jt = fmin(speed / inv, friction * impulse);
    zbp_impulse(a, ra, scale(tangent, -jt));
    zbp_impulse(b, rb, scale(tangent, jt));
    return impulse;
}
