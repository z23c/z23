/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
static struct zcol_vec3 closest_aabb(struct zcol_vec3 p, struct zcol_aabb b) {
    return (struct zcol_vec3){p.x < b.min.x ? b.min.x : (p.x > b.max.x ? b.max.x : p.x),
                              p.y < b.min.y ? b.min.y : (p.y > b.max.y ? b.max.y : p.y),
                              p.z < b.min.z ? b.min.z : (p.z > b.max.z ? b.max.z : p.z)};
}

static void inside_hit(struct zcol_vec3 c, struct zcol_aabb b, struct zcol_vec3* n, struct zcol_vec3* point) {
    float best = INFINITY;
    int axis = 0, sign = -1;
    for (int i = 0; i < 3; i++) {
        for (int side = 0; side < 2; side++) {
            float d = side ? vcomp(b.max, i) - vcomp(c, i) : vcomp(c, i) - vcomp(b.min, i);
            if (d < best) {
                best = d;
                axis = i;
                sign = side ? 1 : -1;
            }
        }
    }
    *n = vsetc(v3(0.f, 0.f, 0.f), axis, (float)sign);
    *point = vsetc(c, axis, vcomp(sign > 0 ? b.max : b.min, axis));
}

static void load3(struct zcol_vec3 v, float o[3]) {
    o[0] = v.x;
    o[1] = v.y;
    o[2] = v.z;
}

static int quad_toi(double a, double b, double c, double* t) {
    double r0, r1, tmp;
    if (!isfinite(a) || !isfinite(b) || !isfinite(c)) return 0;
    if (fabs(a) < 1e-12) {
        double r;
        if (fabs(b) < 1e-12) return 0;
        r = -c / b;
        if (r < 0.0 || r > 1.0) return 0;
        *t = r;
        return 1;
    }
    double dd = b * b - 4.0 * a * c;
    if (!(dd >= 0.0)) return 0;
    double sd = sqrt(dd), invd = 0.5 / a;
    r0 = (-b - sd) * invd;
    r1 = (-b + sd) * invd;
    if (r0 > r1) {
        tmp = r0;
        r0 = r1;
        r1 = tmp;
    }
    if (!(r0 >= 0.0 && r0 <= 1.0)) r0 = r1;
    if (!(r0 >= 0.0 && r0 <= 1.0)) return 0;
    *t = r0;
    return 1;
}

static void sweep_one_face(const float c[3], const float dlt[3], const float mn[3], const float mx[3], float r,
                           int axis, int sign, float* best, struct zcol_vec3* n, struct zcol_vec3* pt) {
    int u = (axis + 1) % 3, v = (axis + 2) % 3;
    double ca = c[axis], da = dlt[axis], rd = r;
    double plane = sign > 0 ? (double)mx[axis] : (double)mn[axis];
    double target = plane + (double)sign * rd;
    double t, pu, pv, start;
    if (da == 0.0) return;
    t = (target - ca) / da;
    if (t < 0.0 || t > 1.0 || t >= (double)*best) return;
    pu = (double)c[u] + t * (double)dlt[u];
    pv = (double)c[v] + t * (double)dlt[v];
    /* Exact face of the Minkowski box. Rounded edges and corners are
     * separate queries, so the rectangle is not inflated. */
    if (pu < (double)mn[u] || pu > (double)mx[u] || pv < (double)mn[v] || pv > (double)mx[v]) return;
    start = ca - plane;
    if ((double)sign * start < 0.0) return;
    *best = (float)t;
    *n = vsetc(v3(0.f, 0.f, 0.f), axis, (float)sign);
    *pt = vsetc(vsetc(vsetc(v3(0.f, 0.f, 0.f), axis, (float)plane), u,
                            clampf((float)pu, mn[u], mx[u])),
                      v, clampf((float)pv, mn[v], mx[v]));
}

static void sweep_faces(const float c[3], const float dlt[3], const float mn[3], const float mx[3], float r,
                        float* best, struct zcol_vec3* n, struct zcol_vec3* pt) {
    int axis;
    for (axis = 0; axis < 3; axis++) {
        sweep_one_face(c, dlt, mn, mx, r, axis, 1, best, n, pt);
        sweep_one_face(c, dlt, mn, mx, r, axis, -1, best, n, pt);
    }
}

static void sweep_one_edge(const float c[3], const float dlt[3], const float mn[3], const float mx[3], float r,
                           int axis, float eu, float ev, int su, int sv, float* best, struct zcol_vec3* n,
                           struct zcol_vec3* pt) {
    int u = (axis + 1) % 3, v = (axis + 2) % 3;
    double cu = c[u], cv = c[v], du = dlt[u], dv = dlt[v], rd = r;
    double au = cu - (double)eu, av = cv - (double)ev;
    double qa = du * du + dv * dv;
    double qb = 2.0 * (au * du + av * dv);
    double qc = au * au + av * av - rd * rd;
    double t, along, hu, hv, ou, ov;
    struct zcol_vec3 nrm;
    if (qc < 0.0 || !quad_toi(qa, qb, qc, &t) || t >= (double)*best) return;
    along = (double)c[axis] + t * (double)dlt[axis];
    if (along < (double)mn[axis] - 1e-4 || along > (double)mx[axis] + 1e-4) return;
    hu = cu + t * du;
    hv = cv + t * dv;
    ou = su ? (hu - (double)mx[u]) : ((double)mn[u] - hu);
    ov = sv ? (hv - (double)mx[v]) : ((double)mn[v] - hv);
    if (ou < -1e-3 || ov < -1e-3) return;
    nrm = vsetc(vsetc(v3(0.f, 0.f, 0.f), u, (float)(hu - (double)eu)), v, (float)(hv - (double)ev));
    if (!vunit(nrm, &nrm)) return;
    *best = (float)t;
    *n = nrm;
    *pt = vsetc(vsetc(vsetc(v3(0.f, 0.f, 0.f), axis, clampf((float)along, mn[axis], mx[axis])), u, eu), v,
                ev);
}

static void sweep_edges(const float c[3], const float dlt[3], const float mn[3], const float mx[3], float r,
                        float* best, struct zcol_vec3* n, struct zcol_vec3* pt) {
    int axis, su, sv;
    for (axis = 0; axis < 3; axis++) {
        int u = (axis + 1) % 3;
        int v = (axis + 2) % 3;
        for (su = 0; su < 2; su++) {
            for (sv = 0; sv < 2; sv++) {
                float eu = su ? mx[u] : mn[u];
                float ev = sv ? mx[v] : mn[v];
                sweep_one_edge(c, dlt, mn, mx, r, axis, eu, ev, su, sv, best, n, pt);
            }
        }
    }
}

static int corner_out(float h, float mn, float mx, int side) {
    return side > 0 ? h >= mx - 1e-3f : h <= mn + 1e-3f;
}

static void sweep_one_corner(const float c[3], const float dlt[3], const float corner[3], float r, const float mn[3],
                             const float mx[3], int sx, int sy, int sz, float* best, struct zcol_vec3* n,
                             struct zcol_vec3* pt) {
    double c0 = c[0], c1 = c[1], c2 = c[2];
    double d0 = dlt[0], d1 = dlt[1], d2 = dlt[2];
    double k0 = corner[0], k1 = corner[1], k2 = corner[2];
    double rd = r, ax = c0 - k0, ay = c1 - k1, az = c2 - k2;
    double qa = d0 * d0 + d1 * d1 + d2 * d2;
    double qb = 2.0 * (ax * d0 + ay * d1 + az * d2);
    double qc = ax * ax + ay * ay + az * az - rd * rd;
    double t, hx, hy, hz;
    struct zcol_vec3 nrm;
    if (qc < 0.0 || !quad_toi(qa, qb, qc, &t) || t >= (double)*best) return;
    hx = c0 + t * d0;
    hy = c1 + t * d1;
    hz = c2 + t * d2;
    if (!corner_out((float)hx, mn[0], mx[0], sx) || !corner_out((float)hy, mn[1], mx[1], sy) ||
        !corner_out((float)hz, mn[2], mx[2], sz))
        return;
    nrm = v3((float)(hx - k0), (float)(hy - k1), (float)(hz - k2));
    if (!vunit(nrm, &nrm)) return;
    *best = (float)t;
    *n = nrm;
    *pt = v3(corner[0], corner[1], corner[2]);
}

static void sweep_corners(const float c[3], const float dlt[3], const float mn[3], const float mx[3], float r,
                          float* best, struct zcol_vec3* n, struct zcol_vec3* pt) {
    int ix, iy, iz;
    for (ix = 0; ix < 2; ix++) {
        for (iy = 0; iy < 2; iy++) {
            for (iz = 0; iz < 2; iz++) {
                float corner[3] = {ix ? mx[0] : mn[0], iy ? mx[1] : mn[1], iz ? mx[2] : mn[2]};
                int sx = ix ? 1 : -1, sy = iy ? 1 : -1, sz = iz ? 1 : -1;
                sweep_one_corner(c, dlt, corner, r, mn, mx, sx, sy, sz, best, n, pt);
            }
        }
    }
}

static int sweep_overlap(struct zcol_sphere s, struct zcol_aabb box, struct zcol_sweep* out) {
    struct zcol_vec3 closest = closest_aabb(s.center, box);
    struct zcol_vec3 sep = vsub(s.center, closest);
    float d2 = vlen2(sep);
    if (d2 > s.radius * s.radius) return 0;
    out->hit = true;
    out->toi = 0.f;
    if (d2 > 1e-12f) {
        if (!vunit(sep, &out->normal)) out->normal = v3(1.f, 0.f, 0.f);
        out->point = closest;
        return 1;
    }
    inside_hit(s.center, box, &out->normal, &out->point);
    return 1;
}

bool zcol_sweep_sphere_aabb(struct zcol_sphere s, struct zcol_vec3 delta, struct zcol_aabb box,
                            struct zcol_sweep* out) {
    float c[3], dlt[3], mn[3], mx[3];
    sweep_zero(out);
    if (!out || !vfinite(s.center) || !vfinite(delta) || !aabb_ok(box)) return false;
    if (!radius_ok(s.radius)) return false;
    if (sweep_overlap(s, box, out)) return true;
    if (!(vlen2(delta) > 0.f)) return false;
    load3(s.center, c);
    load3(delta, dlt);
    load3(box.min, mn);
    load3(box.max, mx);
    float best = 2.f;
    struct zcol_vec3 nrm = v3(0.f, 0.f, 0.f), pt = v3(0.f, 0.f, 0.f);
    sweep_faces(c, dlt, mn, mx, s.radius, &best, &nrm, &pt);
    sweep_edges(c, dlt, mn, mx, s.radius, &best, &nrm, &pt);
    sweep_corners(c, dlt, mn, mx, s.radius, &best, &nrm, &pt);
    if (best > 1.f) return false;
    *out = (struct zcol_sweep){.hit = true, .toi = best, .normal = nrm, .point = pt};
    return true;
}
