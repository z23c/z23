/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Rigid transform composition, equipment sockets and clothing occlusion. */
#include "zavt_internal.h"

#include <string.h>

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

uint32_t zavt_socket_joint(uint32_t socket)
{
    static const uint32_t joint[ZAVT_SOCKET_COUNT] = {
        ZAVT_HEAD, ZAVT_R_HAND, ZAVT_L_HAND,
        ZAVT_CHEST, ZAVT_CHEST, ZAVT_PELVIS
    };
    return socket < ZAVT_SOCKET_COUNT ? joint[socket] : ZAVT_JOINT_COUNT;
}

bool zavt_quat_unit(const struct zavt_quat *q)
{
    if (!zavt_canonical(q->x) || !zavt_canonical(q->y)
        || !zavt_canonical(q->z) || !zavt_canonical(q->w))
        return false;
    double norm = q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
    return zavt_in_range(norm, 1.0 - ZAVT_QUAT_EPSILON,
                         1.0 + ZAVT_QUAT_EPSILON);
}

/* Computed transforms may hold -0.0, so only finiteness is required here. */
static bool finite_value(double value)
{
    return value - value == 0.0;
}

static bool vec_finite(const struct zavt_vec3 *v)
{
    return finite_value(v->x) && finite_value(v->y) && finite_value(v->z);
}

static bool quat_near_unit(const struct zavt_quat *q)
{
    double norm = q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
    return norm >= 1.0 - ZAVT_QUAT_EPSILON && norm <= 1.0 + ZAVT_QUAT_EPSILON;
}

static bool transform_ok(const struct zavt_transform *t)
{
    return vec_finite(&t->pos) && quat_near_unit(&t->rot)
           && finite_value(t->scale) && t->scale > 0.0;
}

static struct zavt_vec3 cross(struct zavt_vec3 a, struct zavt_vec3 b)
{
    struct zavt_vec3 c = {a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                          a.x * b.y - a.y * b.x};
    return c;
}

static struct zavt_vec3 rotate(const struct zavt_quat *q, struct zavt_vec3 v)
{
    struct zavt_vec3 axis = {q->x, q->y, q->z};
    struct zavt_vec3 t = cross(axis, v);
    struct zavt_vec3 u = cross(axis, t);
    v.x += 2.0 * (q->w * t.x + u.x);
    v.y += 2.0 * (q->w * t.y + u.y);
    v.z += 2.0 * (q->w * t.z + u.z);
    return v;
}

static struct zavt_quat multiply(const struct zavt_quat *a,
                                 const struct zavt_quat *b)
{
    struct zavt_quat q = {
        a->w * b->x + a->x * b->w + a->y * b->z - a->z * b->y,
        a->w * b->y - a->x * b->z + a->y * b->w + a->z * b->x,
        a->w * b->z + a->x * b->y - a->y * b->x + a->z * b->w,
        a->w * b->w - a->x * b->x - a->y * b->y - a->z * b->z};
    return q;
}

/* For a squared norm within a few ZAVT_QUAT_EPSILON of 1, one Newton step
 * toward 1/sqrt(norm) is exact to binary64 precision and needs no libm. */
static void renormalize(struct zavt_quat *q)
{
    double norm = q->x * q->x + q->y * q->y + q->z * q->z + q->w * q->w;
    double factor = 1.5 - 0.5 * norm;
    q->x *= factor;
    q->y *= factor;
    q->z *= factor;
    q->w *= factor;
}

static bool compose(const struct zavt_transform *parent,
                    const struct zavt_transform *local,
                    struct zavt_transform *out)
{
    struct zavt_transform next;
    struct zavt_vec3 offset;
    if (!transform_ok(parent) || !transform_ok(local))
        return false;
    offset = rotate(&parent->rot, local->pos);
    next.pos.x = parent->pos.x + parent->scale * offset.x;
    next.pos.y = parent->pos.y + parent->scale * offset.y;
    next.pos.z = parent->pos.z + parent->scale * offset.z;
    next.rot = multiply(&parent->rot, &local->rot);
    renormalize(&next.rot);
    next.scale = parent->scale * local->scale;
    if (!transform_ok(&next))
        return false;
    *out = next;
    return true;
}

bool zavt_transform_compose(const struct zavt_transform *parent,
                            const struct zavt_transform *local,
                            struct zavt_transform *out)
{
    if (!out || zavt_overlaps(parent, sizeof *parent, out, sizeof *out)
        || zavt_overlaps(local, sizeof *local, out, sizeof *out))
        return false;
    if (parent && local && compose(parent, local, out))
        return true;
    memset(out, 0, sizeof *out);
    return false;
}

static bool joint_world(const struct zavt_rig *rig,
                        const struct zavt_transform *root, uint32_t joint,
                        struct zavt_transform *out)
{
    struct zavt_transform bone = {{0.0, 0.0, 0.0}, {0.0, 0.0, 0.0, 1.0}, 1.0};
    if (!rig || !root || joint >= ZAVT_JOINT_COUNT)
        return false;
    bone.pos = rig->joint[joint];
    return compose(root, &bone, out);
}

bool zavt_joint_world(const struct zavt_rig *rig,
                      const struct zavt_transform *root, uint32_t joint,
                      struct zavt_transform *out)
{
    if (!out || zavt_overlaps(rig, sizeof *rig, out, sizeof *out)
        || zavt_overlaps(root, sizeof *root, out, sizeof *out))
        return false;
    if (joint_world(rig, root, joint, out))
        return true;
    memset(out, 0, sizeof *out);
    return false;
}

bool zavt_attachment_ok(const struct zavt_attachment *a)
{
    const struct zavt_vec3 *p = &a->local.pos;
    return a->socket < ZAVT_SOCKET_COUNT && zavt_root_ok(a->item_hash)
           && zavt_in_range(p->x, -ZAVT_MAX_OFFSET_M, ZAVT_MAX_OFFSET_M)
           && zavt_in_range(p->y, -ZAVT_MAX_OFFSET_M, ZAVT_MAX_OFFSET_M)
           && zavt_in_range(p->z, -ZAVT_MAX_OFFSET_M, ZAVT_MAX_OFFSET_M)
           && zavt_quat_unit(&a->local.rot)
           && zavt_in_range(a->local.scale, ZAVT_MIN_SCALE, ZAVT_MAX_SCALE);
}

bool zavt_resolve_socket(const struct zavt_rig *rig,
                         const struct zavt_transform *root,
                         const struct zavt_attachment *attachment,
                         struct zavt_transform *out)
{
    struct zavt_transform bone;
    if (!out || zavt_overlaps(rig, sizeof *rig, out, sizeof *out)
        || zavt_overlaps(root, sizeof *root, out, sizeof *out)
        || zavt_overlaps(attachment, sizeof *attachment, out, sizeof *out))
        return false;
    if (attachment && zavt_attachment_ok(attachment)
        && joint_world(rig, root, zavt_socket_joint(attachment->socket), &bone)
        && compose(&bone, &attachment->local, out))
        return true;
    memset(out, 0, sizeof *out);
    return false;
}

bool zavt_occlusion_mask(const struct zavt_profile *profile, uint32_t *mask)
{
    if (!mask || zavt_overlaps(profile, sizeof *profile, mask, sizeof *mask))
        return false;
    *mask = 0;
    if (!zavt_profile_validate(profile))
        return false;
    for (size_t i = 0; i < profile->layer_count; ++i) {
        const struct zavt_layer *layer = &profile->layers[i];
        if (!(layer->flags & ZAVT_FULL_COVERAGE))
            continue;
        if (layer->slot == ZAVT_HELMET)
            *mask |= (1u << ZAVT_HAIR) | (1u << ZAVT_FACE);
        if (layer->slot == ZAVT_TORSO_OUTER)
            *mask |= 1u << ZAVT_TORSO_BASE;
    }
    return true;
}
