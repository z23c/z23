/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zslice3d/zslice3d.h"
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define ZSL_SLICES 16
#define ZSL_RINGS 8
#define ZSL_LIMIT 1.0e6f
#define ZSL_PI 3.14159265358979f

typedef struct {
    float n[3], raw[3], point[3];
    zsl_mesh *side[2]; /* 0 positive, 1 negative */
    float seg[ZSL_MAX_TRIS][2][3];
    uint32_t segs;
    bool full;
} zsl_cut;

static bool overlaps(const void *a, size_t na, const void *b, size_t nb)
{
    if (!a || !b) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < na : x - y < nb;
}

#define OVERLAP(a, b) overlaps((a), sizeof *(a), (b), sizeof *(b))
#define VECTOR_ALIAS(a, v, n) overlaps((a), sizeof *(a), (v), (n) * sizeof(float))

static bool ok_floats(const float *v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(v[i]) || fabsf(v[i]) > ZSL_LIMIT) return false;
    return true;
}

static float dot3(const float a[3], const float b[3]) { return a[0]*b[0] + a[1]*b[1] + a[2]*b[2]; }
static void sub3(const float a[3], const float b[3], float out[3])
{ for (int k = 0; k < 3; ++k) out[k] = a[k] - b[k]; }
static void cross3(const float a[3], const float b[3], float o[3])
{ for (int k = 0; k < 3; ++k) o[k] = a[(k+1)%3] * b[(k+2)%3] - a[(k+2)%3] * b[(k+1)%3]; }
static bool unit3(const float a[3], float out[3])
{
    double len = sqrt((double)a[0]*a[0] + (double)a[1]*a[1] + (double)a[2]*a[2]);
    bool ok = isfinite(len) && len > 0.0f;
    for (int k = 0; k < 3; ++k) out[k] = ok ? (float)(a[k] / len) : 0.0f;
    return ok;
}
static bool same3(const float a[3], const float b[3])
{ return a[0] == b[0] && a[1] == b[1] && a[2] == b[2]; }
/* Index undirected edges by their endpoints. Keep matched slots occupied
 * so that a third use of an edge always fails. */
static uint32_t point_hash(const float p[3])
{
    unsigned char bytes[3 * sizeof(float)];
    /* Equal positions must probe the same slots even with signed zeros. */
    for (int k = 0; k < 3; ++k) {
        float x = p[k] == 0.0f ? 0.0f : p[k];
        memcpy(bytes + (size_t)k * sizeof x, &x, sizeof x);
    }
    uint32_t h = 0;
    for (size_t i = 0; i < sizeof bytes; ++i) h = (h ^ bytes[i]) * 16777619u;
    return h;
}

static size_t next_corner(size_t i) { return i % 3 == 2 ? i - 2 : i + 1; }

static bool manifold(const zsl_mesh *m)
{
    enum { slots = 2 * ZSL_MAX_VERTS };
    int edges[slots] = { 0 };
    int pending = 0;
    for (size_t i = 0; i < 3u * m->tri_count; ++i) {
        const float *a = m->v[i].pos, *b = m->v[next_corner(i)].pos;
        if (same3(a, b)) return false;
        size_t slot = (point_hash(a) ^ point_hash(b)) % slots;
        while (edges[slot]) {
            int id = edges[slot];
            size_t j = (size_t)(id < 0 ? -id : id) - 1;
            const float *c = m->v[j].pos, *d = m->v[next_corner(j)].pos;
            if (same3(a, c) && same3(b, d)) return false;
            if (!memcmp(a, d, sizeof m->v[i].pos) && !memcmp(b, c, sizeof m->v[i].pos)) {
                if (id < 0) return false;
                break;
            }
            slot = (slot + 1) % slots;
        }
        if (edges[slot]) {
            edges[slot] = -edges[slot];
            --pending;
        } else {
            edges[slot] = (int)i + 1;
            ++pending;
        }
    }
    return pending == 0;
}

/* Appends a triangle; zero-length-edge ones cancel out and are dropped. False means full. */
static bool push_tri(zsl_mesh *m, const zsl_vertex *a, const zsl_vertex *b, const zsl_vertex *c)
{
    if (same3(a->pos, b->pos) || same3(b->pos, c->pos) || same3(c->pos, a->pos)) return true;
    if (m->tri_count >= ZSL_MAX_TRIS) return false;
    zsl_vertex *dst = &m->v[(size_t)m->tri_count++ * 3u];
    dst[0] = *a, dst[1] = *b, dst[2] = *c;
    return true;
}

static void melon_vertex(const float center[3], float radius, float half, int ring, int slice,
                         zsl_vertex *out)
{
    float theta = ZSL_PI * (float)ring / ZSL_RINGS;
    float phi = 2.0f * ZSL_PI * (float)(slice % ZSL_SLICES) / ZSL_SLICES;
    float r = ring == 0 || ring == ZSL_RINGS ? 0.0f : radius * sinf(theta); /* exact poles */
    float x = ring == 0 ? -half : ring == ZSL_RINGS ? half : -half * cosf(theta);
    /* Preserve exact symmetry planes instead of evaluating sin(pi). */
    int quadrant = slice % ZSL_SLICES;
    float y = quadrant % (ZSL_SLICES / 2) == ZSL_SLICES / 4 ? 0.0f : r * cosf(phi);
    float z = quadrant % (ZSL_SLICES / 2) == 0 ? 0.0f : r * sinf(phi);
    float local[3] = { ring == ZSL_RINGS / 2 ? 0.0f : x, y, z };
    float grad[3];
    for (int k = 0; k < 3; ++k) {
        out->pos[k] = center[k] + local[k];
        grad[k] = local[k] / (k ? radius * radius : half * half);
    }
    (void)unit3(grad, out->normal);
}

static void melon_quad(const float center[3], float radius, float half, int ring, int slice,
                       zsl_mesh *out)
{
    static const float stripe[2][4] = { { 0.05f, 0.30f, 0.08f, 1.0f },
                                        { 0.45f, 0.72f, 0.25f, 1.0f } };
    zsl_vertex q[4];
    for (int i = 0; i < 4; ++i) {
        melon_vertex(center, radius, half, ring + (i == 1 || i == 2), slice + (i >= 2), &q[i]);
        memcpy(q[i].rgba, stripe[slice % 2], sizeof q[i].rgba);
    }
    (void)push_tri(out, &q[0], &q[2], &q[1]); /* collapsed pole triangles drop out */
    (void)push_tri(out, &q[0], &q[3], &q[2]);
}

zsl_status zsl_make_watermelon(const float center[3], float radius, float half_length,
                               zsl_mesh *out)
{
    if (!out) return ZSL_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (VECTOR_ALIAS(out, center, 3)) return ZSL_ERR_INVALID;
    float size[2] = { radius, half_length };
    if (!center || !ok_floats(center, 3) || !ok_floats(size, 2)) return ZSL_ERR_INVALID;
    if (fabsf(center[0]) > ZSL_LIMIT - half_length || fabsf(center[1]) > ZSL_LIMIT - radius ||
        fabsf(center[2]) > ZSL_LIMIT - radius) return ZSL_ERR_INVALID;
    if (radius < 1.0e-3f || half_length < radius) return ZSL_ERR_INVALID;
    for (int ring = 0; ring < ZSL_RINGS; ++ring)
        for (int slice = 0; slice < ZSL_SLICES; ++slice)
            melon_quad(center, radius, half_length, ring, slice, out);
    if (out->tri_count != 2 * (ZSL_RINGS - 1) * ZSL_SLICES || !manifold(out)) {
        memset(out, 0, sizeof *out);
        return ZSL_ERR_INVALID;
    }
    return ZSL_SPLIT_OK;
}

/* Interpolated from the positive vertex, so both triangles on an edge get identical bits. */
static void edge_point(const zsl_vertex *p, double dp, const zsl_vertex *q, double dq,
                       zsl_vertex *out)
{
    if (dq == 0.0f) { *out = *q; return; }
    float t = (float)(dp / (dp - dq)), nrm[3];
    for (int k = 0; k < 4; ++k) out->rgba[k] = p->rgba[k] + t * (q->rgba[k] - p->rgba[k]);
    for (int k = 0; k < 3; ++k) {
        out->pos[k] = (float)((dp * q->pos[k] - dq * p->pos[k]) / (dp - dq));
        nrm[k] = p->normal[k] + t * (q->normal[k] - p->normal[k]);
    }
    if (!unit3(nrm, out->normal)) memcpy(out->normal, p->normal, sizeof out->normal);
}

/* Clips a triangle into both sides; its cut segment runs exit to entry on the positive one. */
static void split_tri(zsl_cut *cut, const zsl_vertex t[3], const double d[3])
{
    zsl_vertex poly[2][4], x;
    int count[2] = { 0, 0 };
    float ends[2][3] = { { 0 } };
    for (int i = 0; i < 3; ++i) {
        int j = (i + 1) % 3;
        bool pi = d[i] > 0.0f, pj = d[j] > 0.0f;
        int own = pi ? 0 : 1;
        poly[own][count[own]++] = t[i];
        if (pi == pj) continue;
        if (pi) edge_point(&t[i], d[i], &t[j], d[j], &x);
        else edge_point(&t[j], d[j], &t[i], d[i], &x);
        poly[0][count[0]++] = x;
        poly[1][count[1]++] = x;
        memcpy(ends[own], x.pos, sizeof x.pos);
    }
    for (int s = 0; s < 2; ++s)
        for (int i = 2; i < count[s]; ++i)
            if (!push_tri(cut->side[s], &poly[s][0], &poly[s][i - 1], &poly[s][i]))
                cut->full = true;
    if (count[0] && count[1] && !same3(ends[0], ends[1]))
        memcpy(cut->seg[cut->segs++], ends, sizeof ends);
}

/* One cap wedge: inner triangle plus two-triangle band; a fleck darkens one band triangle. */
static void cap_wedge(zsl_cut *cut, int s, const float hub[3], const float from[3],
                      const float to[3], const float rgba[4], bool fleck)
{
    const float dark[4] = { 0.08f, 0.03f, 0.02f, rgba[3] };
    const float *rim[5] = { hub, from, to, from, to };
    zsl_vertex v[5], seed[3]; /* hub, from, to, inner from, inner to */
    for (int i = 0; i < 5; ++i) {
        for (int k = 0; k < 3; ++k) {
            v[i].pos[k] = i < 3 ? rim[i][k] : hub[k] + 0.6f * (rim[i][k] - hub[k]);
            v[i].normal[k] = s ? cut->n[k] : -cut->n[k];
        }
        memcpy(v[i].rgba, rgba, sizeof v[i].rgba);
    }
    seed[0] = v[3], seed[1] = v[2], seed[2] = v[4];
    for (int i = 0; i < 3 && fleck; ++i) memcpy(seed[i].rgba, dark, sizeof dark);
    bool ok = push_tri(cut->side[s], &v[0], &v[3], &v[4]);
    ok = push_tri(cut->side[s], &seed[0], &seed[1], &seed[2]) && ok;
    ok = push_tri(cut->side[s], &v[3], &v[1], &v[2]) && ok;
    if (!ok) cut->full = true;
}

static void build_caps(zsl_cut *cut, const float rgba[4])
{
    double sum[3] = { 0 };
    float hub[3];
    for (uint32_t i = 0; i < cut->segs; ++i)
        for (int k = 0; k < 3; ++k) sum[k] += cut->seg[i][0][k];
    for (int k = 0; k < 3; ++k) hub[k] = (float)(sum[k] / cut->segs);
    for (uint32_t i = 0; i < cut->segs; ++i) {
        const float *p = cut->seg[i][0], *q = cut->seg[i][1];
        cap_wedge(cut, 0, hub, q, p, rgba, i % 3 == 0);
        cap_wedge(cut, 1, hub, p, q, rgba, i % 3 == 0);
    }
}

static zsl_status check_mesh(const zsl_mesh *m)
{
    if (!m || m->tri_count == 0) return ZSL_ERR_INVALID;
    if (m->tri_count > ZSL_MAX_TRIS) return ZSL_ERR_CAPACITY;
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; ++i)
        if (!ok_floats(m->v[i].pos, 3) || !ok_floats(m->v[i].normal, 3) ||
            !ok_floats(m->v[i].rgba, 4))
            return ZSL_ERR_INVALID;
    return ZSL_SPLIT_OK;
}

static void distances(const zsl_cut *cut, const zsl_vertex t[3], double d[3])
{
    for (int i = 0; i < 3; ++i) {
        d[i] = 0.0;
        for (int k = 0; k < 3; ++k)
            d[i] += ((double)t[i].pos[k] - cut->point[k]) * cut->raw[k];
    }
}

static bool plane_hits(const zsl_cut *cut, const zsl_mesh *in)
{
    bool above = false, below = false;
    for (uint32_t i = 0; i < in->tri_count; ++i) {
        double d[3];
        distances(cut, &in->v[(size_t)i * 3u], d);
        for (int k = 0; k < 3; ++k) above |= d[k] > 0.0f, below |= d[k] < 0.0f;
    }
    return above && below;
}

static zsl_status run_cut(zsl_cut *cut, const zsl_mesh *in, const float rgba[4])
{
    if (!plane_hits(cut, in)) return ZSL_SPLIT_MISSED;
    for (uint32_t i = 0; i < in->tri_count && !cut->full; ++i) {
        double d[3];
        distances(cut, &in->v[(size_t)i * 3u], d);
        split_tri(cut, &in->v[(size_t)i * 3u], d);
    }
    if (cut->full) return ZSL_ERR_CAPACITY;
    if (cut->segs < 3) return ZSL_ERR_OPEN;
    build_caps(cut, rgba);
    if (cut->full) return ZSL_ERR_CAPACITY;
    float whole, pos, neg, center[3];
    if (zsl_mesh_measure(in, &whole, center) || zsl_mesh_measure(cut->side[0], &pos, center) ||
        zsl_mesh_measure(cut->side[1], &neg, center)) return ZSL_ERR_OPEN;
    return fabsf(pos + neg - whole) < 1.0e-4f * whole ? ZSL_SPLIT_OK : ZSL_ERR_OPEN;
}

static bool cut_plane(zsl_cut *cut, const float point[3], const float normal[3], const float rgba[4])
{
    if (!point || !normal || !rgba || !ok_floats(point, 3) || !ok_floats(normal, 3) ||
        !ok_floats(rgba, 4) || !unit3(normal, cut->n))
        return false;
    memcpy(cut->raw, normal, sizeof cut->raw);
    memcpy(cut->point, point, sizeof cut->point);
    return true;
}

static bool cut_alias(const zsl_mesh *out, const float *p, const float *n, const float *rgba)
{
    return VECTOR_ALIAS(out, p, 3) || VECTOR_ALIAS(out, n, 3) || VECTOR_ALIAS(out, rgba, 4);
}

zsl_status zsl_slice_mesh(const zsl_mesh *in, const float plane_point[3],
                          const float plane_normal[3], const float cap_rgba[4],
                          zsl_mesh *out_pos, zsl_mesh *out_neg)
{
    bool pos_alias = OVERLAP(out_pos, in), neg_alias = OVERLAP(out_neg, in);
    if (out_pos && !pos_alias) memset(out_pos, 0, sizeof *out_pos);
    if (out_neg && !neg_alias) memset(out_neg, 0, sizeof *out_neg);
    if (!out_pos || !out_neg || OVERLAP(out_pos, out_neg) || pos_alias || neg_alias)
        return ZSL_ERR_INVALID;
    if (cut_alias(out_pos, plane_point, plane_normal, cap_rgba) ||
        cut_alias(out_neg, plane_point, plane_normal, cap_rgba)) return ZSL_ERR_INVALID;
    zsl_status status = check_mesh(in);
    if (status != ZSL_SPLIT_OK) return status;
    zsl_cut cut = { .side = { out_pos, out_neg } };
    if (!cut_plane(&cut, plane_point, plane_normal, cap_rgba)) return ZSL_ERR_INVALID;
    status = run_cut(&cut, in, cap_rgba);
    if (status != ZSL_SPLIT_OK)
        memset(out_pos, 0, sizeof *out_pos), memset(out_neg, 0, sizeof *out_neg);
    return status;
}

static bool measure_alias(const zsl_mesh *mesh, float *volume, float *centroid)
{
    return VECTOR_ALIAS(volume, centroid, 3) || OVERLAP(mesh, volume) ||
           VECTOR_ALIAS(mesh, centroid, 3);
}

zsl_status zsl_mesh_measure(const zsl_mesh *mesh, float *volume, float centroid[3])
{
    if (volume) *volume = 0.0f;
    if (centroid) memset(centroid, 0, 3 * sizeof *centroid);
    if (!volume || !centroid || measure_alias(mesh, volume, centroid)) return ZSL_ERR_INVALID;
    zsl_status status = check_mesh(mesh);
    if (status != ZSL_SPLIT_OK) return status;
    if (!manifold(mesh)) return ZSL_ERR_OPEN;
    const float *ref = mesh->v[0].pos;
    double total = 0.0, sum[3] = { 0.0, 0.0, 0.0 };
    for (size_t i = 0; i < (size_t)mesh->tri_count * 3u; i += 3) {
        double a[3], b[3], c[3];
        for (int k = 0; k < 3; ++k) {
            a[k] = (double)mesh->v[i].pos[k] - ref[k];
            b[k] = (double)mesh->v[i + 1].pos[k] - ref[k];
            c[k] = (double)mesh->v[i + 2].pos[k] - ref[k];
        }
        double vol = (a[0] * (b[1]*c[2] - b[2]*c[1]) +
                      a[1] * (b[2]*c[0] - b[0]*c[2]) +
                      a[2] * (b[0]*c[1] - b[1]*c[0])) / 6.0;
        total += vol;
        for (int k = 0; k < 3; ++k) sum[k] += vol * (double)(a[k] + b[k] + c[k]) / 4.0;
    }
    if (!(total > 1.0e-12)) return ZSL_ERR_OPEN;
    for (int k = 0; k < 3; ++k)
        if (fabs(ref[k] + sum[k] / total) > ZSL_LIMIT) return ZSL_ERR_OPEN;
    *volume = (float)total;
    for (int k = 0; k < 3; ++k) centroid[k] = (float)(ref[k] + sum[k] / total);
    return ZSL_SPLIT_OK;
}

/* Tumble about n x swing; without a swing, about a horizontal axis. */
static void spin_axis(const float n[3], const float tangent[3], float axis[3])
{
    float raw[3], flat[3] = { n[2], 0.0f, -n[0] };
    cross3(n, tangent, raw);
    if (!unit3(raw, axis) && !unit3(flat, axis)) axis[0] = 1.0f;
}

static bool ok_body(const zsl_body *b);

static bool launch_alias(zsl_halves *out, const zsl_mesh *pos, const zsl_mesh *neg,
                         const float *normal, const float *swing)
{
    return OVERLAP(out, pos) || OVERLAP(out, neg) ||
           VECTOR_ALIAS(out, normal, 3) || VECTOR_ALIAS(out, swing, 3);
}

zsl_status zsl_halves_launch(const zsl_mesh *pos_mesh, const zsl_mesh *neg_mesh,
                             const float plane_normal[3], const float swing[3], float speed,
                             float spin, zsl_halves *out)
{
    if (!out) return ZSL_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (launch_alias(out, pos_mesh, neg_mesh, plane_normal, swing))
        return ZSL_ERR_INVALID;
    float n[3], tangent[3], axis[3], rate[2] = { speed, spin }, volume;
    if (!plane_normal || !swing || !ok_floats(plane_normal, 3) || !ok_floats(swing, 3) ||
        !ok_floats(rate, 2) || !unit3(plane_normal, n))
        return ZSL_ERR_INVALID;
    zsl_status status = zsl_mesh_measure(pos_mesh, &volume, out->pos.local_origin);
    if (status == ZSL_SPLIT_OK) status = zsl_mesh_measure(neg_mesh, &volume, out->neg.local_origin);
    if (status != ZSL_SPLIT_OK) { memset(out, 0, sizeof *out); return status; }
    memcpy(out->pos.center, out->pos.local_origin, sizeof out->pos.center);
    memcpy(out->neg.center, out->neg.local_origin, sizeof out->neg.center);
    out->pos.orient[0] = out->neg.orient[0] = 1.0f;
    float along = dot3(swing, n);
    for (int k = 0; k < 3; ++k) tangent[k] = swing[k] - along * n[k];
    spin_axis(n, tangent, axis);
    for (int k = 0; k < 3; ++k) {
        out->pos.velocity[k] = tangent[k] + speed * n[k];
        out->neg.velocity[k] = tangent[k] - speed * n[k];
        out->pos.omega[k] = spin * axis[k];
        out->neg.omega[k] = -spin * axis[k];
    }
    if (!ok_body(&out->pos) || !ok_body(&out->neg)) {
        memset(out, 0, sizeof *out);
        return ZSL_ERR_INVALID;
    }
    return ZSL_SPLIT_OK;
}

static void place(const zsl_body *body, const float local[3], float world[3])
{
    const float *q = body->orient;
    float rel[3], t[3], u[3];
    sub3(local, body->local_origin, rel);
    cross3(&q[1], rel, t);
    for (int k = 0; k < 3; ++k) t[k] *= 2.0f;
    cross3(&q[1], t, u);
    for (int k = 0; k < 3; ++k) world[k] = body->center[k] + (rel[k] + q[0] * t[k] + u[k]);
}

static bool ok_body(const zsl_body *b)
{
    return ok_floats(b->local_origin, 3) && ok_floats(b->center, 3) &&
           ok_floats(b->velocity, 3) && ok_floats(b->omega, 3) && ok_floats(b->orient, 4) &&
           fabsf(b->orient[0] * b->orient[0] + dot3(b->orient + 1, b->orient + 1) - 1.0f) < 1.0e-4f;
}

static bool body_step(zsl_body *b, const zsl_mesh *m, float dt)
{
    b->velocity[1] -= 9.81f * dt;
    for (int k = 0; k < 3; ++k) b->center[k] += b->velocity[k] * dt;
    float *q = b->orient, vec[3]; /* integrate the orientation, then renormalize */
    float w = q[0] - 0.5f * dt * dot3(b->omega, &q[1]);
    cross3(b->omega, &q[1], vec);
    for (int k = 0; k < 3; ++k) q[k + 1] += 0.5f * dt * (q[0] * b->omega[k] + vec[k]);
    q[0] = w;
    float len = sqrtf(q[0] * q[0] + dot3(&q[1], &q[1]));
    for (int k = 0; k < 4; ++k) q[k] /= len;
    float center_y = b->center[1], low = INFINITY, world[3];
    b->center[1] = 0.0f;
    for (size_t i = 0; i < (size_t)m->tri_count * 3u; ++i) {
        place(b, m->v[i].pos, world);
        low = fminf(low, world[1]);
    }
    b->center[1] = fmaxf(center_y, -low);
    if (center_y >= -low) return ok_body(b);
    if (b->velocity[1] < 0.0f) b->velocity[1] *= -0.35f;
    if (b->velocity[1] < 0.2f) b->velocity[1] = 0.0f;
    b->velocity[0] *= 0.8f, b->velocity[2] *= 0.8f;
    for (int k = 0; k < 3; ++k) b->omega[k] *= 0.8f;
    return ok_body(b);
}

zsl_status zsl_halves_step(zsl_halves *halves, const zsl_mesh *pos_mesh,
                           const zsl_mesh *neg_mesh, float dt)
{
    if (!halves) return ZSL_ERR_INVALID;
    if (OVERLAP(halves, pos_mesh) || OVERLAP(halves, neg_mesh)) {
        memset(halves, 0, sizeof *halves);
        return ZSL_ERR_INVALID;
    }
    zsl_status status = check_mesh(pos_mesh);
    if (status == ZSL_SPLIT_OK) status = check_mesh(neg_mesh);
    if (status == ZSL_SPLIT_OK &&
        !(dt > 0.0f && dt <= 0.1f && ok_body(&halves->pos) && ok_body(&halves->neg) &&
          body_step(&halves->pos, pos_mesh, dt) && body_step(&halves->neg, neg_mesh, dt)))
        status = ZSL_ERR_INVALID;
    if (status != ZSL_SPLIT_OK) memset(halves, 0, sizeof *halves);
    return status;
}

zsl_status zsl_body_point(const zsl_body *body, const float local[3], float world[3])
{
    if (world) memset(world, 0, 3 * sizeof *world);
    if (!world || !body || !local || VECTOR_ALIAS(body, world, 3) ||
        overlaps(local, 3 * sizeof *local, world, 3 * sizeof *world) ||
        !ok_body(body) || !ok_floats(local, 3)) return ZSL_ERR_INVALID;
    place(body, local, world);
    return ZSL_SPLIT_OK;
}
