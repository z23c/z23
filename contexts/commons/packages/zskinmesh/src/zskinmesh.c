/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinmesh/zskinmesh.h"

#include <math.h>
#include <string.h>

typedef struct { float x, y, z, w; } quat;
typedef struct { quat real, dual; zsk_vec3 t; } pose;

static zsk_vec3 add(zsk_vec3 a, zsk_vec3 b)
{ return (zsk_vec3){ a.x + b.x, a.y + b.y, a.z + b.z }; }
static zsk_vec3 sub(zsk_vec3 a, zsk_vec3 b)
{ return (zsk_vec3){ a.x - b.x, a.y - b.y, a.z - b.z }; }
static zsk_vec3 scale(zsk_vec3 a, float s)
{ return (zsk_vec3){ a.x * s, a.y * s, a.z * s }; }
static float dot(zsk_vec3 a, zsk_vec3 b)
{ return a.x * b.x + a.y * b.y + a.z * b.z; }
static zsk_vec3 cross(zsk_vec3 a, zsk_vec3 b)
{
    return (zsk_vec3){ a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                       a.x * b.y - a.y * b.x };
}
static int finite3(zsk_vec3 v)
{ return isfinite(v.x) && isfinite(v.y) && isfinite(v.z); }

/* Unit vector along v, or fallback when v has no usable direction. */
static zsk_vec3 unit_or(zsk_vec3 v, zsk_vec3 fallback)
{
    double len = sqrt((double)v.x * v.x + (double)v.y * v.y + (double)v.z * v.z);
    if (!isfinite(len))
        return v;
    if (len == 0)
        return fallback;
    return (zsk_vec3){ (float)(v.x / len), (float)(v.y / len), (float)(v.z / len) };
}

static zsk_vec3 rotate(quat q, zsk_vec3 v)
{
    zsk_vec3 a = { q.x, q.y, q.z };
    return add(v, scale(cross(a, add(cross(a, v), scale(v, q.w))), 2.0f));
}

static void zero_surface(uint32_t n, zsk_vec3 *normal, zsk_tangent *tangent)
{
    if (normal)
        memset(normal, 0, (size_t)n * sizeof *normal);
    if (tangent)
        memset(tangent, 0, (size_t)n * sizeof *tangent);
}
static void zero_output(const zsk_output *out, uint32_t n)
{
    zero_surface(n, out->position, NULL);
    zero_surface(n, out->normal, NULL);
}

static int aliases(const zsk_output *out, const void *input)
{ return input && (out->position == input || out->normal == input); }

static int buffers_ok(const zsk_vertices *in, const zsk_output *out,
                      const void *extra, const void *other)
{
    if (!in || !out || !in->count || out->position == out->normal)
        return 0;
    if (aliases(out, in->position) || aliases(out, in->normal) ||
        aliases(out, extra) || aliases(out, other))
        return 0;
    if (!out->position || !out->normal) {
        zero_output(out, in->count);
        return 0;
    }
    return 1;
}
static zsk_status check_vertices(const zsk_vertices *in)
{
    if (!in->position || !in->normal)
        return ZSK_E_ARG;
    for (uint32_t i = 0; i < in->count; ++i)
        if (!finite3(in->position[i]) || !finite3(in->normal[i]))
            return ZSK_E_NONFINITE;
    return ZSK_OK;
}

static zsk_status prepare_bone(const zsk_bone *b, pose *p)
{
    const float *r = b->rotation;
    float n2 = r[0] * r[0] + r[1] * r[1] + r[2] * r[2] + r[3] * r[3];
    if (!isfinite(n2) || !finite3(b->translation))
        return ZSK_E_NONFINITE;
    if (fabsf(n2 - 1.0f) > 1e-5f)
        return ZSK_E_BONE;
    float k = 1.0f / sqrtf(n2);
    /* Canonicalise before alignment so even an exact dot-zero tie is stable. */
    unsigned major = 0;
    for (unsigned i = 1; i < 4; ++i)
        if (fabsf(r[i]) > fabsf(r[major]))
            major = i;
    if (r[major] < 0)
        k = -k;
    p->real = (quat){ r[0] * k, r[1] * k, r[2] * k, r[3] * k };
    p->t = b->translation;
    zsk_vec3 v = { p->real.x, p->real.y, p->real.z };
    zsk_vec3 half = scale(p->t, 0.5f);
    zsk_vec3 d = add(scale(half, p->real.w), cross(half, v));
    p->dual = (quat){ d.x, d.y, d.z, -dot(half, v) };
    if (!finite3(d) || !isfinite(p->dual.w))
        return ZSK_E_NONFINITE;
    return ZSK_OK;
}
static zsk_status check_influence(const zsk_influence *f, uint32_t bones)
{
    uint32_t sum = 0;
    for (unsigned k = 0; k < ZSK_INFLUENCES; ++k) {
        if (f->bone[k] >= bones)
            return ZSK_E_BONE;
        sum += f->weight[k];
    }
    return sum == ZSK_WEIGHT_ONE ? ZSK_OK : ZSK_E_WEIGHT;
}

static zsk_status prepare_rig(const zsk_rig *rig, uint32_t vertices,
                              pose poses[ZSK_MAX_BONES])
{
    if (!rig || !rig->bones || !rig->influence)
        return ZSK_E_ARG;
    if (!rig->bone_count || rig->bone_count > ZSK_MAX_BONES)
        return ZSK_E_ARG;
    for (uint32_t i = 0; i < rig->bone_count; ++i) {
        zsk_status s = prepare_bone(&rig->bones[i], &poses[i]);
        if (s != ZSK_OK)
            return s;
    }
    for (uint32_t i = 0; i < vertices; ++i) {
        zsk_status s = check_influence(&rig->influence[i], rig->bone_count);
        if (s != ZSK_OK)
            return s;
    }
    return ZSK_OK;
}

static void blend_linear(const pose *poses, const zsk_influence *f,
                         zsk_vec3 *p, zsk_vec3 *n)
{
    zsk_vec3 pos = {}, nrm = {};
    for (unsigned k = 0; k < ZSK_INFLUENCES; ++k) {
        const pose *b = &poses[f->bone[k]];
        float w = (float)f->weight[k] / (float)ZSK_WEIGHT_ONE;
        if (!f->weight[k])
            continue;
        pos = add(pos, scale(add(rotate(b->real, *p), b->t), w));
        nrm = add(nrm, scale(rotate(b->real, *n), w));
    }
    *p = pos;
    *n = unit_or(nrm, (zsk_vec3){});
}

static void add_scaled(quat *sum, quat q, float s)
{
    *sum = (quat){ sum->x + q.x * s, sum->y + q.y * s, sum->z + q.z * s,
                   sum->w + q.w * s };
}

static void blend_dual(const pose *poses, const zsk_influence *f,
                       zsk_vec3 *p, zsk_vec3 *n)
{
    unsigned top = 0;
    for (unsigned k = 1; k < ZSK_INFLUENCES; ++k)
        if (f->weight[k] > f->weight[top])
            top = k;
    quat pivot = poses[f->bone[top]].real, real = {}, dual = {};
    for (unsigned k = 0; k < ZSK_INFLUENCES; ++k) {
        const pose *b = &poses[f->bone[k]];
        float w = (float)f->weight[k] / (float)ZSK_WEIGHT_ONE;
        float d = pivot.x * b->real.x + pivot.y * b->real.y +
                  pivot.z * b->real.z + pivot.w * b->real.w;
        if (d < 0.0f)
            w = -w;
        add_scaled(&real, b->real, w);
        add_scaled(&dual, b->dual, w);
    }
    /* Aligned terms keep the length at or above the pivot weight, >= 1/4. */
    float k = 1.0f / sqrtf(real.x * real.x + real.y * real.y +
                           real.z * real.z + real.w * real.w);
    real = (quat){ real.x * k, real.y * k, real.z * k, real.w * k };
    dual = (quat){ dual.x * k, dual.y * k, dual.z * k, dual.w * k };
    /* A unit dual quaternion also requires real dot dual = 0. */
    float parallel = real.x * dual.x + real.y * dual.y +
                     real.z * dual.z + real.w * dual.w;
    add_scaled(&dual, real, -parallel);
    zsk_vec3 rv = { real.x, real.y, real.z }, dv = { dual.x, dual.y, dual.z };
    zsk_vec3 t = add(sub(scale(dv, real.w), scale(rv, dual.w)), cross(rv, dv));
    *p = add(rotate(real, *p), scale(t, 2.0f));
    *n = unit_or(rotate(real, *n), (zsk_vec3){});
}

typedef void blend_fn(const pose *, const zsk_influence *, zsk_vec3 *,
                      zsk_vec3 *);

static zsk_status skin(const zsk_rig *rig, const zsk_vertices *in,
                       const zsk_output *out, blend_fn *blend)
{
    if (!buffers_ok(in, out, rig ? rig->bones : NULL, rig ? rig->influence : NULL))
        return ZSK_E_ARG;
    pose poses[ZSK_MAX_BONES];
    zsk_status s = check_vertices(in);
    if (s == ZSK_OK)
        s = prepare_rig(rig, in->count, poses);
    for (uint32_t i = 0; s == ZSK_OK && i < in->count; ++i) {
        zsk_vec3 p = in->position[i];
        zsk_vec3 n = unit_or(in->normal[i], (zsk_vec3){});
        blend(poses, &rig->influence[i], &p, &n);
        if (!finite3(p) || !finite3(n))
            s = ZSK_E_NONFINITE;
        out->position[i] = p;
        out->normal[i] = n;
    }
    if (s != ZSK_OK)
        zero_output(out, in->count);
    return s;
}

zsk_status zsk_skin_lbs(const zsk_rig *rig, const zsk_vertices *in,
                        const zsk_output *out)
{ return skin(rig, in, out, blend_linear); }
zsk_status zsk_skin_dqs(const zsk_rig *rig, const zsk_vertices *in,
                        const zsk_output *out)
{ return skin(rig, in, out, blend_dual); }

static zsk_status check_channel(const zsk_morphs *m, zsk_channel c,
                                uint32_t vertices)
{
    if (c.first > m->delta_count || c.count > m->delta_count - c.first)
        return ZSK_E_INDEX;
    if (c.count && !m->delta)
        return ZSK_E_ARG;
    for (uint32_t i = 0; i < c.count; ++i) {
        const zsk_delta *d = &m->delta[c.first + i];
        if (d->vertex >= vertices)
            return ZSK_E_INDEX;
        if (!finite3(d->position) || !finite3(d->normal))
            return ZSK_E_NONFINITE;
    }
    return ZSK_OK;
}

static zsk_status check_morphs(const zsk_morphs *m, const uint16_t *weight,
                               uint32_t vertices)
{
    if (!m || !weight)
        return ZSK_E_ARG;
    for (unsigned c = 0; c < ZSK_MORPH_CHANNELS; ++c) {
        if (weight[c] > ZSK_MORPH_ONE)
            return ZSK_E_WEIGHT;
        zsk_status s = check_channel(m, m->channel[c], vertices);
        if (s != ZSK_OK)
            return s;
    }
    return ZSK_OK;
}
static void add_channel(const zsk_delta *d, uint32_t n, float w,
                        const zsk_output *out)
{
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t v = d[i].vertex;
        out->position[v] = add(out->position[v], scale(d[i].position, w));
        out->normal[v] = add(out->normal[v], scale(d[i].normal, w));
    }
}

zsk_status zsk_apply_morphs(const zsk_morphs *morphs,
                            const uint16_t weight[ZSK_MORPH_CHANNELS],
                            const zsk_vertices *in, const zsk_output *out)
{
    if (!buffers_ok(in, out, morphs ? morphs->delta : NULL, weight))
        return ZSK_E_ARG;
    zsk_status s = check_vertices(in);
    if (s == ZSK_OK)
        s = check_morphs(morphs, weight, in->count);
    if (s != ZSK_OK) {
        zero_output(out, in->count);
        return s;
    }
    memcpy(out->position, in->position,
           (size_t)in->count * sizeof *out->position);
    memcpy(out->normal, in->normal, (size_t)in->count * sizeof *out->normal);
    for (unsigned c = 0; c < ZSK_MORPH_CHANNELS; ++c) {
        zsk_channel ch = morphs->channel[c];
        if (weight[c] && ch.count)
            add_channel(&morphs->delta[ch.first], ch.count,
                        (float)weight[c] / (float)ZSK_MORPH_ONE, out);
    }
    for (uint32_t i = 0; i < in->count; ++i) {
        zsk_vec3 sum = out->normal[i];
        out->normal[i] = unit_or(sum, unit_or(in->normal[i], (zsk_vec3){}));
        if (!finite3(out->position[i]) || !finite3(sum)) {
            zero_output(out, in->count);
            return ZSK_E_NONFINITE;
        }
    }
    return ZSK_OK;
}

static zsk_status check_surface(const zsk_surface *s, int tangents)
{
    if (!s->position || !s->index || (tangents && !s->uv) ||
        !s->index_count || s->index_count % 3u)
        return ZSK_E_ARG;
    for (uint32_t i = 0; i < s->index_count; ++i)
        if (s->index[i] >= s->vertex_count)
            return ZSK_E_INDEX;
    for (uint32_t i = 0; i < s->vertex_count; ++i) {
        if (!finite3(s->position[i]))
            return ZSK_E_NONFINITE;
        if (tangents && !(isfinite(s->uv[i].u) && isfinite(s->uv[i].v)))
            return ZSK_E_NONFINITE;
    }
    return ZSK_OK;
}

/* Adds one triangle's tangent and its signed area (for handedness). */
static void add_tangent(const zsk_surface *s, const uint32_t *t,
                        zsk_tangent *out)
{
    zsk_vec3 e1 = sub(s->position[t[1]], s->position[t[0]]);
    zsk_vec3 e2 = sub(s->position[t[2]], s->position[t[0]]);
    double du1 = (double)s->uv[t[1]].u - s->uv[t[0]].u;
    double dv1 = (double)s->uv[t[1]].v - s->uv[t[0]].v;
    double du2 = (double)s->uv[t[2]].u - s->uv[t[0]].u;
    double dv2 = (double)s->uv[t[2]].v - s->uv[t[0]].v;
    double det = du1 * dv2 - du2 * dv1;
    zsk_vec3 face = cross(e1, e2);
    float area = hypotf(hypotf(face.x, face.y), face.z);
    if (area == 0 || det == 0)
        return;
    float side = det > 0 ? 1.0f : -1.0f;
    double x = e1.x * dv2 - e2.x * dv1;
    double y = e1.y * dv2 - e2.y * dv1;
    double z = e1.z * dv2 - e2.z * dv1;
    double len = sqrt(x * x + y * y + z * z);
    if (len == 0)
        return;
    zsk_vec3 along = { (float)(x / len), (float)(y / len), (float)(z / len) };
    along = scale(along, side * area);
    for (unsigned k = 0; k < 3; ++k) {
        zsk_tangent *o = &out[t[k]];
        o->x += along.x, o->y += along.y, o->z += along.z;
        o->w += side * area;
    }
}

/* Orthogonalise against the normal; pick a perpendicular if none survives. */
static void finish_tangent(zsk_vec3 n, zsk_tangent *t)
{
    zsk_vec3 axis = fabsf(n.x) < 0.9f ? (zsk_vec3){ 1.0f, 0.0f, 0.0f }
                                      : (zsk_vec3){ 0.0f, 1.0f, 0.0f };
    zsk_vec3 spare = unit_or(sub(axis, scale(n, dot(n, axis))), axis);
    zsk_vec3 v = { t->x, t->y, t->z };
    v = unit_or(v, spare);
    zsk_vec3 binormal = unit_or(cross(n, v), cross(n, spare));
    v = unit_or(cross(binormal, n), spare);
    *t = (zsk_tangent){ v.x, v.y, v.z, t->w < 0.0f ? -1.0f : 1.0f };
}
static zsk_status accumulate(const zsk_surface *s, zsk_vec3 *normal,
                             zsk_tangent *tangent)
{
    for (uint32_t i = 0; i < s->index_count; i += 3) {
        const uint32_t *t = &s->index[i];
        zsk_vec3 p = s->position[t[0]];
        /* Cross-product length is twice the area: the weighting we want. */
        zsk_vec3 face = cross(sub(s->position[t[1]], p),
                              sub(s->position[t[2]], p));
        if (!finite3(face))
            return ZSK_E_NONFINITE;
        for (unsigned k = 0; k < 3; ++k)
            normal[t[k]] = add(normal[t[k]], face);
        if (tangent)
            add_tangent(s, t, tangent);
    }
    return ZSK_OK;
}
static zsk_status normalise(uint32_t n, zsk_vec3 *normal, zsk_tangent *tangent)
{
    for (uint32_t i = 0; i < n; ++i) {
        if (!finite3(normal[i]))
            return ZSK_E_NONFINITE;
        normal[i] = unit_or(normal[i], (zsk_vec3){ 0.0f, 0.0f, 1.0f });
        if (!tangent)
            continue;
        zsk_tangent t = tangent[i];
        if (!finite3((zsk_vec3){ t.x, t.y, t.z }) || !isfinite(t.w))
            return ZSK_E_NONFINITE;
        finish_tangent(normal[i], &tangent[i]);
    }
    return ZSK_OK;
}
static int surface_aliased(const zsk_surface *s, const void *n, const void *t)
{
    const void *in[3] = { s->position, s->uv, s->index };
    for (unsigned i = 0; i < 3; ++i)
        if (in[i] && (n == in[i] || t == in[i]))
            return 1;
    return n == t;
}

zsk_status zsk_recompute_normals(const zsk_surface *surface, zsk_vec3 *normal,
                                 zsk_tangent *tangent)
{
    if (!surface || !surface->vertex_count)
        return ZSK_E_ARG;
    if (surface_aliased(surface, normal, tangent))
        return ZSK_E_ARG;
    uint32_t n = surface->vertex_count;
    zero_surface(n, normal, tangent);
    if (!normal)
        return ZSK_E_ARG;
    zsk_status s = check_surface(surface, tangent != NULL);
    if (s == ZSK_OK)
        s = accumulate(surface, normal, tangent);
    if (s == ZSK_OK)
        s = normalise(n, normal, tangent);
    if (s != ZSK_OK)
        zero_surface(n, normal, tangent);
    return s;
}
