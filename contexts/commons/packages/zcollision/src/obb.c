/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
static double sat_radius(const struct zcol_obb* o, double nx, double ny, double nz) {
    double sum = 0.0;
    int i;
    for (i = 0; i < 3; i++) {
        double ax = o->axes[i].x, ay = o->axes[i].y, az = o->axes[i].z;
        double d = ax * nx + ay * ny + az * nz;
        if (d < 0.0) d = -d;
        sum += d * (double)vcomp(o->half_extents, i);
    }
    return sum;
}

static int sat_axis(const struct zcol_obb* a, const struct zcol_obb* b, double ax, double ay, double az, double dx,
                    double dy, double dz, float* best, struct zcol_vec3* best_n) {
    double l2 = ax * ax + ay * ay + az * az;
    double inv, ra, rb, dist, ad, pen;
    if (!(l2 > 1e-18)) return 1;
    inv = 1.0 / sqrt(l2);
    ax *= inv;
    ay *= inv;
    az *= inv;
    ra = sat_radius(a, ax, ay, az);
    rb = sat_radius(b, ax, ay, az);
    dist = dx * ax + dy * ay + dz * az;
    ad = dist < 0.0 ? -dist : dist;
    pen = ra + rb - ad;
    if (pen < -1e-5) return 0;
    if (pen < 0.0) pen = 0.0;
    if (pen < (double)*best) {
        *best = (float)pen;
        if (dist < 0.0) {
            ax = -ax;
            ay = -ay;
            az = -az;
        }
        *best_n = v3((float)ax, (float)ay, (float)az);
    }
    return 1;
}

static struct zcol_vec3 obb_support(const struct zcol_obb* o, struct zcol_vec3 dir) {
    struct zcol_vec3 p = o->center;
    int i;
    for (i = 0; i < 3; i++) {
        float h = vcomp(o->half_extents, i);
        float s = vdot(o->axes[i], dir) < 0.f ? -h : h;
        p = vadd(p, vscale(o->axes[i], s));
    }
    return p;
}

static int sat_faces(const struct zcol_obb* a, const struct zcol_obb* b, double dx, double dy, double dz, float* best,
                     struct zcol_vec3* best_n) {
    for (int i = 0; i < 6; i++) {
        const struct zcol_obb* o = i < 3 ? a : b;
        int axis = i % 3;
        if (!sat_axis(a, b, o->axes[axis].x, o->axes[axis].y, o->axes[axis].z, dx, dy, dz, best, best_n))
            return 0;
    }
    return 1;
}

static int sat_cross(const struct zcol_obb* a, const struct zcol_obb* b, double dx, double dy, double dz, float* best,
                     struct zcol_vec3* best_n) {
    int i, j;
    for (i = 0; i < 3; i++) {
        for (j = 0; j < 3; j++) {
            double aix = a->axes[i].x, aiy = a->axes[i].y, aiz = a->axes[i].z;
            double bjx = b->axes[j].x, bjy = b->axes[j].y, bjz = b->axes[j].z;
            double cx = aiy * bjz - aiz * bjy, cy = aiz * bjx - aix * bjz, cz = aix * bjy - aiy * bjx;
            if (!sat_axis(a, b, cx, cy, cz, dx, dy, dz, best, best_n)) return 0;
        }
    }
    return 1;
}

bool zcol_sat_obb(const struct zcol_obb* a, const struct zcol_obb* b, struct zcol_contact* out) {
    struct zcol_vec3 normal;
    double dx, dy, dz;
    float best;
    contact_zero(out);
    if (!out || !a || !b) return false;
    if (!obb_halves(a) || !obb_halves(b) || !obb_frame(a) || !obb_frame(b)) return false;
    /* Float subtraction of 1e8 and -1 rounds away the 1-unit gap. */
    dx = (double)a->center.x - (double)b->center.x;
    dy = (double)a->center.y - (double)b->center.y;
    dz = (double)a->center.z - (double)b->center.z;
    best = 1e30f;
    normal = v3(1.f, 0.f, 0.f);
    if (!sat_faces(a, b, dx, dy, dz, &best, &normal)) return false;
    if (!sat_cross(a, b, dx, dy, dz, &best, &normal)) return false;
    if (!(best < 1e29f)) return false;
    out->hit = true;
    out->normal = normal;
    out->depth = best;
    out->point = obb_support(a, vneg(normal));
    return true;
}
