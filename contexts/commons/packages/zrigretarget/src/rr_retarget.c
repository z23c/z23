/* SPDX-License-Identifier: Apache-2.0 */
#include "zrr_internal.h"

static zrr_vec vector(zrr_quat q) { return (zrr_vec){q.x, q.y, q.z}; }

static zrr_quat product(zrr_quat a, zrr_quat b) {
    zrr_vec u = vector(a), v = vector(b);
    zrr_vec r = add(add(scale(v, a.w), scale(u, b.w)), cross(u, v));
    return (zrr_quat){r.x, r.y, r.z, a.w * b.w - dot(u, v)};
}

static zrr_vec rotate(zrr_quat q, zrr_vec v) {
    zrr_vec u = vector(q);
    return add(v, scale(cross(u, add(cross(u, v), scale(v, q.w))), 2));
}

static bool transfer(const zrr_joint *j, zrr_quat *out) {
    zrr_quat b = j->src_bind_world;
    if (!unit(b) || !unit(j->src_pose_world) || !unit(j->dst_bind_world))
        return false;
    zrr_quat inverse = {-b.x, -b.y, -b.z, b.w};
    zrr_quat q = product(j->dst_bind_world, product(inverse, j->src_pose_world));
    double n = sqrt(dot(vector(q), vector(q)) + q.w * q.w);
    *out = (zrr_quat){q.x / n, q.y / n, q.z / n, q.w / n};
    return true;
}

static bool place(const zrr_joint *j, size_t i, zrr_pose *poses) {
    if (j->parent >= i || !isfinite(j->dst_bone_length) || j->dst_bone_length <= 0)
        return false;
    double n = length(j->dst_local_axis);
    if (!isfinite(n) || fabs(n - 1) > 1e-8)
        return false;
    zrr_pose p = poses[j->parent];
    zrr_vec direction = rotate(p.rotation, scale(j->dst_local_axis, 1 / n));
    poses[i].position = add(p.position, scale(direction, j->dst_bone_length));
    return valid(poses[i].position);
}

static double rescale(double v, double src, double dst) {
    int a, b, k;
    double x = frexp(v, &k), s = frexp(src, &a), t = frexp(dst, &b);
    return scalbn(x * t / s, k + b - a);
}
static bool heights(double src, double dst) {
    return isfinite(src) && isfinite(dst) && src > 0 && dst > 0;
}

bool zrr_retarget(const zrr_joint *joints, size_t count, zrr_vec delta, double src, double dst,
                  zrr_pose *out) {
    if (!joints || !out || !count || count > ZRR_MAX_JOINTS)
        return false;
    if (overlap(joints, count * sizeof *joints, out, count * sizeof *out))
        return false;
    if (!valid(delta) || !heights(src, dst))
        return false;
    zrr_pose tmp[ZRR_MAX_JOINTS];
    tmp[0].position = (zrr_vec){rescale(delta.x, src, dst), rescale(delta.y, src, dst),
                                rescale(delta.z, src, dst)};
    if (!valid(tmp[0].position))
        return false;
    for (size_t i = 0; i < count; i++) {
        if (!transfer(&joints[i], &tmp[i].rotation))
            return false;
        if (i && !place(&joints[i], i, tmp))
            return false;
    }
    for (size_t i = 0; i < count; i++)
        out[i] = tmp[i];
    return true;
}
