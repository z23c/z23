/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include "simplex.h"
enum { ZCOL_EPA_V = 32, ZCOL_EPA_F = 64, ZCOL_EPA_E = 96 };

struct zcol_face {
    int i, j, k;
    struct zcol_vec3 n;
    float dist;
};

struct zcol_epa {
    struct zcol_md v[ZCOL_EPA_V];
    int nv;
    struct zcol_face f[ZCOL_EPA_F];
    int nf;
    struct zcol_vec3 interior;
};

struct zcol_edge {
    int a, b;
};

static int face_make(struct zcol_epa* e, struct zcol_face* f, int i, int j, int k) {
    struct zcol_vec3 n = vcross(vsub(e->v[j].w, e->v[i].w), vsub(e->v[k].w, e->v[i].w));
    float l2 = vlen2(n);
    if (!(l2 > 1e-16f)) return 0;
    f->n = vscale(n, 1.f / sqrtf(l2));
    f->i = i;
    f->j = j;
    f->k = k;
    if (vdot(f->n, vsub(e->v[i].w, e->interior)) < 0.f) {
        int tmp = f->j;
        f->j = f->k;
        f->k = tmp;
        f->n = vneg(f->n);
    }
    f->dist = vdot(f->n, e->v[i].w);
    return 1;
}

static int epa_init(struct zcol_epa* e, const struct zcol_simplex* s) {
    static const int idx[4][3] = {{1, 2, 3}, {0, 3, 2}, {0, 1, 3}, {0, 2, 1}};
    int i;
    memset(e, 0, sizeof *e);
    if (s->n != 4) return 0;
    e->nv = 4;
    for (i = 0; i < 4; i++) e->v[i] = s->v[i];
    e->interior = vscale(vadd(vadd(e->v[0].w, e->v[1].w), vadd(e->v[2].w, e->v[3].w)), 0.25f);
    for (i = 0; i < 4; i++) {
        if (!face_make(e, &e->f[e->nf], idx[i][0], idx[i][1], idx[i][2])) return 0;
        e->nf++;
    }
    return 1;
}

static int epa_closest(const struct zcol_epa* e) {
    int best = -1;
    int i;
    for (i = 0; i < e->nf; i++) {
        if (e->f[i].dist < -1e-4f) continue;
        if (best < 0 || e->f[i].dist < e->f[best].dist) best = i;
    }
    return best;
}

static int face_sees(const struct zcol_face* f, struct zcol_vec3 w) { return vdot(f->n, w) > f->dist + 1e-5f; }

static void edge_add(struct zcol_edge* edges, int* ne, int a, int b) {
    int i;
    for (i = 0; i < *ne; i++) {
        if (edges[i].a == b && edges[i].b == a) {
            edges[i] = edges[*ne - 1];
            (*ne)--;
            return;
        }
    }
    if (*ne >= ZCOL_EPA_E) return;
    edges[*ne].a = a;
    edges[*ne].b = b;
    (*ne)++;
}

static int epa_horizon(struct zcol_epa* e, struct zcol_vec3 w, struct zcol_edge* edges, int* ne) {
    unsigned char vis[ZCOL_EPA_F];
    int i, nvis = 0, nf = 0;
    *ne = 0;
    for (i = 0; i < e->nf; i++) {
        vis[i] = 0;
        if (face_sees(&e->f[i], w)) {
            vis[i] = 1;
            nvis++;
            edge_add(edges, ne, e->f[i].i, e->f[i].j);
            edge_add(edges, ne, e->f[i].j, e->f[i].k);
            edge_add(edges, ne, e->f[i].k, e->f[i].i);
        }
    }
    if (nvis == 0) return 0;
    for (i = 0; i < e->nf; i++) {
        if (!vis[i]) e->f[nf++] = e->f[i];
    }
    e->nf = nf;
    return 1;
}

static int epa_stitch(struct zcol_epa* e, int ni, struct zcol_vec3 w) {
    struct zcol_edge edges[ZCOL_EPA_E];
    int ne = 0;
    int i;
    if (!epa_horizon(e, w, edges, &ne)) return 0;
    for (i = 0; i < ne; i++) {
        struct zcol_face f;
        if (e->nf >= ZCOL_EPA_F) return -1;
        if (!face_make(e, &f, edges[i].b, edges[i].a, ni)) continue;
        e->f[e->nf++] = f;
    }
    return e->nf > 0;
}

static int epa_expand(struct zcol_epa* e, const struct zcol_hull* a, const struct zcol_hull* b) {
    int iter;
    for (iter = 0; iter < 24; iter++) {
        int fi;
        struct zcol_md nw;
        if (e->nf <= 0) return -1;
        fi = epa_closest(e);
        if (fi < 0) return -1;
        nw = zcol_md_support(a, b, e->f[fi].n);
        if (vdot(nw.w, e->f[fi].n) - e->f[fi].dist < 1e-5f) return fi;
        if (e->nv >= ZCOL_EPA_V) return -1;
        e->v[e->nv] = nw;
        {
            int st = epa_stitch(e, e->nv, nw.w);
            if (st < 0) return -1;
            if (!st) return -1;
        }
        e->nv++;
    }
    return -1;
}

static struct zcol_vec3 epa_point(const struct zcol_epa* e, const struct zcol_face* f) {
    struct zcol_vec3 a = e->v[f->i].w;
    struct zcol_vec3 b = e->v[f->j].w;
    struct zcol_vec3 c = e->v[f->k].w;
    struct zcol_vec3 p = vscale(f->n, f->dist);
    struct zcol_vec3 nraw = vcross(vsub(b, a), vsub(c, a));
    float inv, u, v, w, sum;
    struct zcol_vec3 pa, pb, pc;
    inv = vlen2(nraw);
    if (!(inv > 1e-16f)) return e->v[f->i].pa;
    inv = 1.f / inv;
    u = vdot(vcross(vsub(b, p), vsub(c, p)), nraw) * inv;
    v = vdot(vcross(vsub(c, p), vsub(a, p)), nraw) * inv;
    w = vdot(vcross(vsub(a, p), vsub(b, p)), nraw) * inv;
    sum = u + v + w;
    if (!(sum > 1e-8f)) return e->v[f->i].pa;
    u /= sum;
    v /= sum;
    w /= sum;
    pa = e->v[f->i].pa;
    pb = e->v[f->j].pa;
    pc = e->v[f->k].pa;
    return vadd(vadd(vscale(pa, u), vscale(pb, v)), vscale(pc, w));
}

static int epa_finish(struct zcol_epa* e, int fi, struct zcol_contact* out) {
    struct zcol_face* f;
    if (fi < 0 || fi >= e->nf) return 0;
    f = &e->f[fi];
    if (!vunit(vneg(f->n), &out->normal)) out->normal = v3(1.f, 0.f, 0.f);
    out->depth = f->dist;
    out->point = epa_point(e, f);
    out->hit = true;
    return 1;
}

bool zcol_gjk_epa(const struct zcol_hull* a, const struct zcol_hull* b, struct zcol_contact* out) {
    struct zcol_simplex s;
    struct zcol_epa e;
    int fi;
    contact_zero(out);
    if (!out || !hull_ok(a) || !hull_ok(b)) return false;
    if (!zcol_gjk_run(a, b, &s)) return false;
    if (s.n < 4) {
        out->hit = true;
        out->normal = v3(1.f, 0.f, 0.f);
        out->depth = 0.f;
        out->point = s.v[0].pa;
        return true;
    }
    if (!epa_init(&e, &s)) return false;
    fi = epa_expand(&e, a, b);
    if (!epa_finish(&e, fi, out)) {
        contact_zero(out);
        return false;
    }
    return true;
}
