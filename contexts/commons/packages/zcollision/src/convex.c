/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include "simplex.h"
static uint32_t support_index(const struct zcol_hull* h, struct zcol_vec3 dir) {
    uint32_t best = 0;
    uint32_t i;
    float bd = vdot(h->verts[0], dir);
    for (i = 1; i < h->count; i++) {
        float d = vdot(h->verts[i], dir);
        if (d > bd) {
            bd = d;
            best = i;
        }
    }
    return best;
}

struct zcol_md zcol_md_support(const struct zcol_hull* a, const struct zcol_hull* b, struct zcol_vec3 dir) {
    uint32_t ia = support_index(a, dir);
    uint32_t ib = support_index(b, vneg(dir));
    struct zcol_md m;
    m.pa = a->verts[ia];
    m.pb = b->verts[ib];
    m.w = vsub(m.pa, m.pb);
    return m;
}

static void simplex_add(struct zcol_simplex* s, struct zcol_md m) {
    s->v[3] = s->v[2];
    s->v[2] = s->v[1];
    s->v[1] = s->v[0];
    s->v[0] = m;
    if (s->n < 4) s->n++;
}

static int line_case(struct zcol_simplex* s, struct zcol_vec3* dir) {
    struct zcol_vec3 a = s->v[0].w;
    struct zcol_vec3 b = s->v[1].w;
    struct zcol_vec3 ab = vsub(b, a);
    struct zcol_vec3 ao = vneg(a);
    if (vdot(ab, ao) > 0.f) {
        *dir = vcross(vcross(ab, ao), ab);
        return 0;
    }
    s->n = 1;
    *dir = ao;
    return 0;
}

static int tri_case(struct zcol_simplex* s, struct zcol_vec3* dir) {
    struct zcol_vec3 a = s->v[0].w;
    struct zcol_vec3 b = s->v[1].w;
    struct zcol_vec3 c = s->v[2].w;
    struct zcol_vec3 ab = vsub(b, a);
    struct zcol_vec3 ac = vsub(c, a);
    struct zcol_vec3 ao = vneg(a);
    struct zcol_vec3 abc = vcross(ab, ac);
    if (vdot(vcross(abc, ac), ao) > 0.f) {
        if (vdot(ac, ao) > 0.f) {
            s->v[1] = s->v[2];
            s->n = 2;
            *dir = vcross(vcross(ac, ao), ac);
            return 0;
        }
        s->n = 2;
        return line_case(s, dir);
    }
    if (vdot(vcross(ab, abc), ao) > 0.f) {
        s->n = 2;
        return line_case(s, dir);
    }
    if (vdot(abc, ao) > 0.f) {
        *dir = abc;
        return 0;
    }
    {
        struct zcol_md tmp = s->v[1];
        s->v[1] = s->v[2];
        s->v[2] = tmp;
    }
    *dir = vneg(abc);
    return 0;
}

static int tet_case(struct zcol_simplex* s, struct zcol_vec3* dir) {
    struct zcol_vec3 a = s->v[0].w;
    struct zcol_vec3 ao = vneg(a);
    struct zcol_vec3 b = s->v[1].w;
    struct zcol_vec3 c = s->v[2].w;
    struct zcol_vec3 d = s->v[3].w;
    if (vdot(vcross(vsub(b, a), vsub(c, a)), ao) > 0.f) {
        s->n = 3;
        return tri_case(s, dir);
    }
    if (vdot(vcross(vsub(c, a), vsub(d, a)), ao) > 0.f) {
        s->v[1] = s->v[2];
        s->v[2] = s->v[3];
        s->n = 3;
        return tri_case(s, dir);
    }
    if (vdot(vcross(vsub(d, a), vsub(b, a)), ao) > 0.f) {
        struct zcol_md vb = s->v[1];
        s->v[1] = s->v[3];
        s->v[2] = vb;
        s->n = 3;
        return tri_case(s, dir);
    }
    return 1;
}

static int evolve(struct zcol_simplex* s, struct zcol_vec3* dir) {
    if (s->n == 2) return line_case(s, dir);
    if (s->n == 3) return tri_case(s, dir);
    if (s->n == 4) return tet_case(s, dir);
    *dir = vneg(s->v[0].w);
    return 0;
}

static struct zcol_vec3 perp_dir(const struct zcol_simplex* s) {
    struct zcol_vec3 axis = v3(1.f, 0.f, 0.f);
    struct zcol_vec3 ab, p;
    if (s->n < 2) return v3(0.f, 1.f, 0.f);
    ab = vsub(s->v[0].w, s->v[1].w);
    p = vcross(ab, axis);
    if (vlen2(p) < 1e-12f) p = vcross(ab, v3(0.f, 1.f, 0.f));
    if (vlen2(p) < 1e-12f) return v3(0.f, 0.f, 1.f);
    return p;
}

/* Origin test scaled by the support itself. A fixed 1e-6 (1e-12 on the
 * squared length) swallows a 1e-7 cube. */
static int support_origin(struct zcol_vec3 w) {
    double ax = fabs((double)w.x);
    double ay = fabs((double)w.y);
    double az = fabs((double)w.z);
    double m = ax;
    double d2 = (double)w.x * (double)w.x + (double)w.y * (double)w.y + (double)w.z * (double)w.z;
    if (ay > m) m = ay;
    if (az > m) m = az;
    return d2 <= 1e-12 * m * m;
}

int zcol_gjk_run(const struct zcol_hull* a, const struct zcol_hull* b, struct zcol_simplex* s) {
    struct zcol_vec3 dir = v3(1.f, 0.f, 0.f);
    struct zcol_md m;
    int iter;
    s->n = 0;
    m = zcol_md_support(a, b, dir);
    s->v[0] = m;
    s->n = 1;
    if (support_origin(m.w)) return 1;
    dir = vneg(m.w);
    for (iter = 0; iter < 32; iter++) {
        if (vlen2(dir) < 1e-16f) dir = perp_dir(s);
        m = zcol_md_support(a, b, dir);
        if (vdot(m.w, dir) < 0.f) return 0;
        simplex_add(s, m);
        if (evolve(s, &dir)) return 1;
    }
    return 0;
}

bool zcol_gjk_overlap(const struct zcol_hull* a, const struct zcol_hull* b) {
    struct zcol_simplex s;
    if (!hull_ok(a) || !hull_ok(b)) return false;
    return zcol_gjk_run(a, b, &s) ? true : false;
}
