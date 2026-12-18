/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigskin/zrigskin.h"
#include <math.h>
#include <stdint.h>

static zr_vec add(zr_vec a, zr_vec b)
{
    return (zr_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zr_vec scale(zr_vec a, double k)
{
    return (zr_vec){a.x*k, a.y*k, a.z*k};
}

static double dot(zr_vec a, zr_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zr_vec cross(zr_vec a, zr_vec b)
{
    return (zr_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool valid(zr_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double length(zr_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool unit(zr_vec *v)
{
    double n = length(*v);
    if (!(n > 0) || !isfinite(n)) return false;
    *v = (zr_vec){v->x/n, v->y/n, v->z/n};
    return true;
}

static bool frame(zr_vertex *v)
{
    if (!valid(v->position) || !unit(&v->normal) || !unit(&v->tangent)) return false;
    zr_vec b = cross(v->normal, v->tangent);
    if (length(b) < 1e-14) return false;
    v->tangent = cross(b, v->normal);
    return unit(&v->tangent);
}

static zr_quat mul(zr_quat a, zr_quat b)
{
    zr_vec t = add(scale(b.v, a.w), scale(a.v, b.w));
    return (zr_quat){a.w*b.w-dot(a.v,b.v), add(t, cross(a.v,b.v))};
}

static zr_quat conjq(zr_quat q)
{
    return (zr_quat){q.w, scale(q.v, -1)};
}

static zr_quat accumulate(zr_quat a, zr_quat b, double w)
{
    return (zr_quat){a.w + w*b.w, add(a.v, scale(b.v,w))};
}

static bool normalize(zr_quat *q)
{
    double n = hypot(q->w, length(q->v));
    if (!(n > 0) || !isfinite(n)) return false;
    q->w /= n;
    q->v = (zr_vec){q->v.x/n, q->v.y/n, q->v.z/n};
    return true;
}

static zr_vec rotate(zr_quat q, zr_vec v)
{
    return mul(mul(q, (zr_quat){0,v}), conjq(q)).v;
}

double zr_pose(zr_quat joint, zr_quat target, double width, zr_kernel kernel)
{
    if (!normalize(&joint) || !normalize(&target) || !isfinite(width) || width <= 0)
        return -1;
    zr_quat d = mul(joint, conjq(target));
    double x = 2 * atan2(length(d.v), fabs(d.w)) / width;
    if (kernel == ZR_CONE) return fmax(0, 1-x);
    if (kernel == ZR_GAUSSIAN) return x > 40 ? 0 : exp(-0.5*x*x);
    return -1;
}

static bool separate(const void *p, size_t n, size_t size, uintptr_t start, uintptr_t end)
{
    if (!n) return true;
    uintptr_t addr = (uintptr_t)p;
    if (!p || n > (UINTPTR_MAX-addr)/size || n > SIZE_MAX/size) return false;
    return addr >= end || addr+n*size <= start;
}

static bool layout(const zr_mesh *m, zr_vertex *out, size_t cap)
{
    uintptr_t a = (uintptr_t)out;
    if (!m || !out || !m->count || !m->bone_count || cap < m->count ||
        cap > SIZE_MAX/sizeof(*out) || m->count > (UINTPTR_MAX-a)/sizeof(*out))
        return false;
    uintptr_t b = a + m->count*sizeof(*out);
    return separate(m, 1, sizeof(*m), a,b) &&
           separate(m->vertices, m->count, sizeof(zr_vertex), a,b) &&
           separate(m->skin, m->count, sizeof(zr_skin), a,b) &&
           separate(m->bones, m->bone_count, sizeof(zr_bone), a,b) &&
           separate(m->shapes, m->shape_count, sizeof(zr_shape), a,b) &&
           separate(m->deltas, m->delta_count, sizeof(zr_delta), a,b);
}

static bool morph(const zr_mesh *m, zr_vertex *out)
{
    for (size_t i = 0; i < m->count; ++i) out[i] = m->vertices[i];
    for (size_t i = 0; i < m->shape_count; ++i) {
        zr_shape s = m->shapes[i];
        if (!isfinite(s.weight) || s.first > m->delta_count ||
            s.count > m->delta_count-s.first) return false;
        double w = fmin(1, fmax(0, s.weight));
        for (size_t j = 0; j < s.count; ++j) {
            zr_delta d = m->deltas[s.first+j];
            if (d.vertex >= m->count || !valid(d.position) || !valid(d.normal)) return false;
            zr_vertex *v = &out[d.vertex];
            v->position = add(v->position, scale(d.position,w));
            v->normal = add(v->normal, scale(d.normal,w));
        }
    }
    return true;
}

typedef struct {
    zr_quat reference, real, dual;
    zr_vec position, tangent, bitangent;
} blend;

static void dual_add(blend *b, zr_bone bone, double w)
{
    zr_quat r = bone.rotation;
    zr_quat d = mul((zr_quat){0,scale(bone.translation,0.5)}, r);
    if (b->reference.w*r.w + dot(b->reference.v,r.v) < 0) w = -w;
    b->real = accumulate(b->real,r,w);
    b->dual = accumulate(b->dual,d,w);
}

static void linear_add(blend *b, zr_bone bone, double w, const zr_vertex *v)
{
    zr_quat r = bone.rotation;
    zr_vec p = add(rotate(r,v->position), bone.translation);
    zr_vec bitangent = cross(v->normal,v->tangent);
    b->position = add(b->position,scale(p,w));
    b->tangent = add(b->tangent,scale(rotate(r,v->tangent),w));
    b->bitangent = add(b->bitangent,scale(rotate(r,bitangent),w));
}

static bool dual_finish(const blend *b, zr_vertex *v)
{
    zr_quat r = b->real;
    double n = hypot(r.w,length(r.v));
    if (!normalize(&r)) return false;
    /* The component of the dual part parallel to r contributes only a scalar. */
    zr_vec t = scale(mul(b->dual,conjq(r)).v, 2/n);
    v->position = add(rotate(r,v->position), t);
    v->tangent = rotate(r,v->tangent);
    v->normal = rotate(r,v->normal);
    return frame(v);
}

static bool linear_finish(const blend *b, zr_vertex *v)
{
    /* The cross product transforms the oriented normal by the cofactor matrix. */
    zr_vec n = cross(b->tangent,b->bitangent);
    v->position = b->position;
    if (length(n) < 1e-14) {
        v->normal = rotate(b->reference,v->normal);
        v->tangent = rotate(b->reference,v->tangent);
    } else {
        v->normal = n;
        v->tangent = b->tangent;
    }
    return frame(v);
}

static bool skin_vertex(const zr_mesh *m, const zr_skin *s, zr_method method, zr_vertex *v)
{
    double sum = 0;
    for (size_t j = 0; j < 4; ++j) {
        if (!isfinite(s->weight[j]) || s->weight[j] < 0) return false;
        sum += s->weight[j];
    }
    if (!isfinite(sum) || sum == 0 || !frame(v)) return false;
    blend b = {};
    bool first = true;
    for (size_t j = 0; j < 4; ++j) {
        if (!s->weight[j]) continue;
        if (s->bone[j] >= m->bone_count) return false;
        zr_bone bone = m->bones[s->bone[j]];
        if (!normalize(&bone.rotation) || !valid(bone.translation)) return false;
        if (first) b.reference = bone.rotation;
        first = false;
        double w = s->weight[j]/sum;
        if (method == ZR_DQS) dual_add(&b,bone,w);
        else linear_add(&b,bone,w,v);
    }
    return method == ZR_DQS ? dual_finish(&b,v) : linear_finish(&b,v);
}

bool zr_deform(const zr_mesh *m, zr_method method, zr_vertex *out, size_t capacity)
{
    if (method != ZR_DQS && method != ZR_LBS) return false;
    if (!layout(m,out,capacity) || !morph(m,out)) return false;
    for (size_t i = 0; i < m->count; ++i)
        if (!skin_vertex(m,&m->skin[i],method,&out[i])) return false;
    return true;
}
