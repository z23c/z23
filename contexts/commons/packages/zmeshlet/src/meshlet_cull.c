/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"
#include "zml_vec.h"

/* Smallest enclosing ball by incremental support-set search. The
 * point count is at most ZMESHLET_MAX_TRIS, so no shuffling is needed. */
struct ball { struct zml_v c; double r2; };

static bool inside(struct ball b, struct zml_v p)
{
    struct zml_v d = zml_sub(p, b.c);
    return zml_dot(d, d) <= b.r2 * (1 + 1e-10);
}

static struct ball through(struct zml_v center, struct zml_v p)
{
    struct zml_v d = zml_sub(p, center);
    return (struct ball){center, zml_dot(d, d)};
}

static struct ball ball2(struct zml_v a, struct zml_v b)
{
    return through(zml_scale(zml_add(a, b), 0.5), a);
}

/* Collinear support falls back to the widest pair. */
static struct ball ball3(struct zml_v p, struct zml_v q, struct zml_v r)
{
    struct zml_v a = zml_sub(q, p), b = zml_sub(r, p), n = zml_cross(a, b);
    double n2 = zml_dot(n, n), aa = zml_dot(a, a), bb = zml_dot(b, b);
    if (n2 <= 1e-20 * aa * bb) {
        struct ball best = ball2(p, q), other = ball2(p, r), third = ball2(q, r);
        if (other.r2 > best.r2) best = other;
        return third.r2 > best.r2 ? third : best;
    }
    struct zml_v off = zml_add(zml_scale(zml_cross(b, n), aa),
                               zml_scale(zml_cross(n, a), bb));
    return through(zml_add(p, zml_scale(off, 0.5 / n2)), p);
}

/* Coplanar support keeps the three-point ball. */
static struct ball ball4(const struct zml_v s[4])
{
    struct zml_v a = zml_sub(s[1], s[0]), b = zml_sub(s[2], s[0]), c = zml_sub(s[3], s[0]);
    double det = zml_dot(a, zml_cross(b, c));
    double aa = zml_dot(a, a), bb = zml_dot(b, b), cc = zml_dot(c, c);
    if (det * det <= 1e-20 * aa * bb * cc) return ball3(s[0], s[1], s[2]);
    struct zml_v off = zml_add(zml_scale(zml_cross(b, c), aa),
        zml_add(zml_scale(zml_cross(c, a), bb), zml_scale(zml_cross(a, b), cc)));
    return through(zml_add(s[0], zml_scale(off, 0.5 / det)), s[0]);
}

static struct ball fix3(const struct zml_v *p, uint32_t k, struct zml_v support[4])
{
    struct ball b = ball3(support[0], support[1], support[2]);
    for (uint32_t i = 0; i < k; ++i) {
        if (inside(b, p[i])) continue;
        support[3] = p[i];
        b = ball4(support);
    }
    return b;
}

static struct ball fix2(const struct zml_v *p, uint32_t j, struct zml_v support[4])
{
    struct ball b = ball2(support[0], support[1]);
    for (uint32_t k = 0; k < j; ++k) {
        if (inside(b, p[k])) continue;
        support[2] = p[k];
        b = fix3(p, k, support);
    }
    return b;
}

static struct ball fix1(const struct zml_v *p, uint32_t i, struct zml_v support[4])
{
    struct ball b = {support[0], 0};
    for (uint32_t j = 0; j < i; ++j) {
        if (inside(b, p[j])) continue;
        support[1] = p[j];
        b = fix2(p, j, support);
    }
    return b;
}

static struct zml_v enclose(const struct zml_v *p, uint32_t n)
{
    struct zml_v support[4];
    struct ball b = {p[0], 0};
    for (uint32_t i = 1; i < n; ++i) {
        if (inside(b, p[i])) continue;
        support[0] = p[i];
        b = fix1(p, i, support);
    }
    return b.c;
}

static double reach(struct zml_v c, const struct zml_v *p, uint32_t n)
{
    double r2 = 0;
    for (uint32_t i = 0; i < n; ++i) {
        struct zml_v d = zml_sub(p[i], c);
        r2 = fmax(r2, zml_dot(d, d));
    }
    return sqrt(r2);
}

static void store(float out[3], struct zml_v v)
{
    out[0] = (float)v.x;
    out[1] = (float)v.y;
    out[2] = (float)v.z;
}

static struct zml_v load(const float v[3])
{
    return (struct zml_v){v[0], v[1], v[2]};
}

/* The box midpoint guards against a numerically poor support solve. */
static bool sphere(const struct zml_v *p, uint32_t n, struct zml_bounds *out)
{
    struct zml_v lo = p[0], hi = p[0];
    for (uint32_t i = 1; i < n; ++i) {
        lo = (struct zml_v){fmin(lo.x, p[i].x), fmin(lo.y, p[i].y), fmin(lo.z, p[i].z)};
        hi = (struct zml_v){fmax(hi.x, p[i].x), fmax(hi.y, p[i].y), fmax(hi.z, p[i].z)};
    }
    float exact[3], box[3];
    store(exact, enclose(p, n));
    store(box, zml_scale(zml_add(lo, hi), 0.5));
    double r = reach(load(exact), p, n), rb = reach(load(box), p, n);
    bool use_box = rb < r;
    if (use_box) r = rb;
    if (!(r < FLT_MAX)) return false;
    for (unsigned i = 0; i < 3; ++i) out->center[i] = use_box ? box[i] : exact[i];
    out->radius = nextafterf((float)r, FLT_MAX);
    return true;
}

/* A sliver or zero-area face has no trustworthy direction: cancellation in the
 * cross product can point it anywhere. Below a relative sine of 1e-10 the
 * whole cone is given up; no triangle is ever left out of it. */
static bool face_normal(struct zml_v e1, struct zml_v e2, struct zml_v *out)
{
    struct zml_v n = zml_cross(e1, e2);
    double n2 = zml_dot(n, n);
    if (!(n2 >= DBL_MIN) || n2 <= 1e-20 * zml_dot(e1, e1) * zml_dot(e2, e2))
        return false;
    *out = zml_unit(n);
    return true;
}

/* Zero means the cone must stay uncullable. */
static uint32_t normals(const struct zml_cluster_view *view, const struct zml_v *p,
                        struct zml_v *n, struct zml_v *origin)
{
    for (uint32_t i = 0; i < view->tri_count; ++i) {
        const uint8_t *t = view->local_tris + 3 * i;
        if (!face_normal(zml_sub(p[t[1]], p[t[0]]), zml_sub(p[t[2]], p[t[0]]), &n[i]))
            return 0;
        origin[i] = p[t[0]];
    }
    return view->tri_count;
}

/* Slide the apex back along the axis until it lies behind every plane. */
static void apex(struct zml_bounds *b, const struct zml_v *n, const struct zml_v *p,
                 uint32_t count)
{
    struct zml_v axis = load(b->cone.axis), c = load(b->center);
    double back = 0;
    for (uint32_t i = 0; i < count; ++i)
        back = fmax(back, zml_dot(n[i], zml_sub(c, p[i])) / zml_dot(n[i], axis));
    double size = fabs(c.x) + fabs(c.y) + fabs(c.z) + b->radius + back;
    back += 1e-5 * b->radius + 4 * FLT_EPSILON * size;
    store(b->cone.apex, zml_sub(c, zml_scale(axis, back)));
}

static void cone(const struct zml_cluster_view *view, const struct zml_v *p,
                 struct zml_bounds *b)
{
    struct zml_v n[ZMESHLET_MAX_TRIS], origin[ZMESHLET_MAX_TRIS];
    for (unsigned i = 0; i < 3; ++i) b->cone.apex[i] = b->center[i];
    b->cone.cutoff = 1;
    uint32_t count = normals(view, p, n, origin);
    if (!count) return;
    float axis[3];
    store(axis, zml_unit(enclose(n, count)));
    struct zml_v a = zml_unit(load(axis));
    double cosine = 1;
    for (uint32_t i = 0; i < count; ++i) cosine = fmin(cosine, zml_dot(a, n[i]));
    if (cosine <= 0.1) return;
    double cutoff = sqrt(1 - cosine * cosine) + 5e-4;
    if (cutoff >= 1) return;
    for (unsigned i = 0; i < 3; ++i) b->cone.axis[i] = axis[i];
    b->cone.cutoff = (float)cutoff;
    apex(b, n, origin, count);
}

bool zml_compute_bounds(const struct zml_cluster_view *view, struct zml_bounds *out)
{
    if (!out) return false;
    *out = (struct zml_bounds){.cone.cutoff = 1};
    struct zml_v p[ZMESHLET_MAX_VERTS];
    if (!zml_view_valid(view)) goto fail;
    for (uint32_t i = 0; i < view->id_count; ++i)
        p[i] = zml_point(view->positions[view->vert_ids[i]]);
    if (!sphere(p, view->id_count, out)) goto fail;
    cone(view, p, out);
    return true;
fail:
    *out = (struct zml_bounds){0};
    return false;
}

bool zml_cone_visible(const struct zml_cone *cone, struct zmsh_vec3 camera)
{
    float x = cone->apex[0] - camera.x;
    float y = cone->apex[1] - camera.y;
    float z = cone->apex[2] - camera.z;
    float s = x * cone->axis[0] + y * cone->axis[1] + z * cone->axis[2];
    float d = x * x + y * y + z * z;
    return !(cone->cutoff < 1.0f && s > 0.0f && d > 1e-30f && d <= FLT_MAX &&
             s * s >= cone->cutoff * cone->cutoff * d);
}
