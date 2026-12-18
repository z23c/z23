/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zphysics_vec3 scaled(zphysics_vec3 v, double k)
{
    return (zphysics_vec3){v.x * k, v.y * k, v.z * k};
}

static zphysics_vec3 add(zphysics_vec3 a, zphysics_vec3 b)
{
    return (zphysics_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static double dot(zphysics_vec3 a, zphysics_vec3 b)
{
    return (a.x * b.x + a.y * b.y) + a.z * b.z;
}

static bool fallback_pair(const zphysics_body *a, const zphysics_body *b)
{
    return (a->shape == ZPHYSICS_CAPSULE && b->shape != ZPHYSICS_SPHERE) ||
           (b->shape == ZPHYSICS_CAPSULE && a->shape != ZPHYSICS_SPHERE);
}

/* Move the vertical segment to the other primitive. The Minkowski sum
 * preserves the translational penetration and contact normal. */
bool zpl_contact(const zphysics_body *a, const zphysics_body *b, zphysics_contact *out)
{
    if (!fallback_pair(a, b))
        return zphysics_collide_pair(a, b, out);
    bool flip = a->shape != ZPHYSICS_CAPSULE;
    zphysics_body round = flip ? *b : *a;
    zphysics_body other = flip ? *a : *b;
    if (other.shape == ZPHYSICS_AABB)
        other.half_extents.y += round.half_height;
    else
        other.half_height += round.half_height;
    round.shape = ZPHYSICS_SPHERE;
    if (!zphysics_collide_pair(&round, &other, out))
        return false;
    if (flip)
        out->normal = scaled(out->normal, -1);
    return true;
}

static void apply(zphysics_body *body, zphysics_vec3 dv, zphysics_vec3 dx, double weight)
{
    if (weight != 0) {
        body->velocity = add(body->velocity, scaled(dv, weight));
        body->position = add(body->position, scaled(dx, weight));
    }
}

static void resolve(zphysics_body *a, zphysics_body *b, double beta)
{
    zphysics_contact contact;
    if (!zpl_contact(a, b, &contact))
        return;
    double wa = a->motion == ZPHYSICS_DYNAMIC ? a->inv_mass : 0;
    double wb = b->motion == ZPHYSICS_DYNAMIC ? b->inv_mass : 0;
    double sum = wa + wb;
    zphysics_vec3 va = wa > 0 ? a->velocity : (zphysics_vec3){0};
    zphysics_vec3 vb = wb > 0 ? b->velocity : (zphysics_vec3){0};
    zphysics_vec3 rel = add(vb, scaled(va, -1));
    double speed = dot(rel, contact.normal);
    double impulse = fmax(0, -speed) * (1 + fmin(a->restitution, b->restitution));
    zphysics_vec3 tangent = add(rel, scaled(contact.normal, -speed));
    double tangent_speed = sqrt(dot(tangent, tangent));
    double friction = impulse * sqrt(a->friction * b->friction);
    double drag = tangent_speed > 0 ? fmin(1, friction / tangent_speed) : 0;
    zphysics_vec3 dv = add(scaled(contact.normal, impulse), scaled(tangent, -drag));
    zphysics_vec3 dx = scaled(contact.normal, beta * contact.penetration);
    apply(a, dv, dx, -wa / sum);
    apply(b, dv, dx, wb / sum);
}

static bool missing_pair(const zphysics_body *a, const zphysics_body *b, size_t i, size_t j)
{
    if (i == j || (a->motion == ZPHYSICS_STATIC && b->motion == ZPHYSICS_STATIC))
        return false;
    return b->shape == ZPHYSICS_AABB || (b->shape == ZPHYSICS_CAPSULE && i < j);
}

static uint64_t solve_capsules(zphysics_body *bodies, size_t start, size_t count, double beta)
{
    uint64_t pairs = 0;
    for (size_t i = start; i < count; ++i) {
        if (bodies[i].shape != ZPHYSICS_CAPSULE)
            continue;
        for (size_t j = 0; j < count; ++j)
            if (missing_pair(&bodies[i], &bodies[j], i, j)) {
                resolve(&bodies[i], &bodies[j], beta);
                ++pairs;
            }
    }
    return pairs;
}

uint64_t zpl_capsule_pass(zphysics_body *bodies, size_t count, double beta,
                          unsigned iterations)
{
    size_t first = 0;
    while (first < count && bodies[first].shape != ZPHYSICS_CAPSULE)
        ++first;
    uint64_t pairs = 0;
    if (first < count)
        for (unsigned pass = 0; pass < iterations; ++pass)
            pairs += solve_capsules(bodies, first, count, beta);
    return pairs;
}
