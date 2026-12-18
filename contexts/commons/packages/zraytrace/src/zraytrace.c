/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "vector.h"

static bool surface(const zrt_bvh *b, const zrt_hit *h)
{
    return ready(b) && h && h->tri_idx < b->count && bounded(h->pos)
        && bounded(h->normal) && fabs(dot(h->normal, h->normal)-1) < 1e-10
        && isfinite(h->t) && isfinite(h->u) && isfinite(h->v);
}

static zrt_ray secondary(const zrt_hit *h, double radius)
{
    zrt_ray r = {.t_max=radius};
    add_scaled(r.origin, h->pos, h->normal, eps);
    return r;
}

static double uniform(uint64_t *seed)
{
    uint64_t x = (*seed += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((x ^ (x >> 31)) >> 11) * 0x1p-53;
}

static bool sampling(double radius, unsigned spp)
{
    return radius > 0 && radius <= far_m && spp > 0 && spp <= ZRT_MAX_SPP;
}

bool zrt_eval_ao(const zrt_bvh *b, const zrt_hit *h, double radius,
                 unsigned spp, uint64_t seed, double *visibility)
{
    if (!visibility) return false;
    *visibility = 0;
    if (!surface(b, h) || !sampling(radius, spp)) return false;
    zrt_vec axis = {0}, tangent, bitangent;
    axis[fabs(h->normal[0]) < 0.9 ? 0 : 1] = 1;
    cross(tangent, axis, h->normal);
    unit(tangent, tangent);
    cross(bitangent, h->normal, tangent);
    zrt_ray r = secondary(h, radius);
    unsigned clear = 0;
    for (unsigned i = 0; i < spp; ++i) {
        double u = uniform(&seed);
        double angle = 2*pi*uniform(&seed);
        double x = sqrt(u)*cos(angle), y = sqrt(u)*sin(angle), z = sqrt(1-u);
        for (int k = 0; k < 3; ++k)
            r.dir[k] = x*tangent[k] + y*bitangent[k] + z*h->normal[k];
        if (!zrt_trace_any_hit(b, &r)) ++clear;
    }
    *visibility = (double)clear/spp;
    return true;
}

static void sky(const zrt_vec dir, zrt_vec rgb)
{
    double a = 0.5*(1 + dir[1]);
    rgb[0] = 1 - 0.6*a;
    rgb[1] = 1 - 0.4*a;
    rgb[2] = 1 - 0.1*a;
}

bool zrt_trace_reflection(const zrt_bvh *b, const zrt_hit *h,
                          const zrt_vec incoming, const zrt_vec diffuse, zrt_vec result)
{
    if (!result) return false;
    memset(result, 0, sizeof(zrt_vec));
    zrt_vec d, reflected;
    if (!surface(b, h) || !bounded(incoming) || !color(diffuse) || !unit(d, incoming))
        return false;
    double cosine = fmin(1, -dot(d, h->normal));
    if (cosine < 0) return false;
    double f0 = b->triangles[h->tri_idx].f0;
    double x = 1-cosine;
    double fresnel = f0 + (1-f0)*x*x*x*x*x;
    zrt_ray r = secondary(h, far_m);
    add_scaled(r.dir, d, h->normal, 2*cosine);
    zrt_hit other;
    if (zrt_trace_closest(b, &r, &other))
        memcpy(reflected, b->triangles[other.tri_idx].rgb, sizeof reflected);
    else
        sky(r.dir, reflected);
    for (int k = 0; k < 3; ++k)
        result[k] = diffuse[k]*(1-fresnel) + reflected[k]*fresnel;
    return true;
}

typedef struct {
    zrt_vec forward, right, up, light;
    double step;
} frame;

static bool camera_frame(const zrt_camera *c, size_t height, frame *f)
{
    if (!c || !bounded(c->eye) || !bounded(c->forward) || !bounded(c->up)
        || !bounded(c->to_light) || !sampling(c->ao_radius_m, c->spp)) return false;
    if (!(c->vertical_fov_deg > 0 && c->vertical_fov_deg < 179)) return false;
    if (!unit(f->forward, c->forward) || !unit(f->light, c->to_light)) return false;
    cross(f->right, f->forward, c->up);
    if (!unit(f->right, f->right)) return false;
    cross(f->up, f->right, f->forward);
    f->step = 2*tan(c->vertical_fov_deg*pi/360)/height;
    return true;
}

static bool shade(const zrt_bvh *b, const zrt_camera *c, const frame *f,
                  const zrt_ray *r, size_t pixel, zrt_vec rgb)
{
    zrt_hit h;
    if (!zrt_trace_closest(b, r, &h)) {
        sky(r->dir, rgb);
        return true;
    }
    double ao;
    if (!zrt_eval_ao(b, &h, c->ao_radius_m, c->spp, c->seed+pixel, &ao)) return false;
    zrt_ray shadow = secondary(&h, far_m);
    memcpy(shadow.dir, f->light, sizeof shadow.dir);
    double direct = fmax(0, dot(h.normal, f->light));
    if (direct > 0 && zrt_trace_any_hit(b, &shadow)) direct = 0;
    zrt_vec diffuse;
    for (int k = 0; k < 3; ++k)
        diffuse[k] = b->triangles[h.tri_idx].rgb[k]*(0.2*ao + 0.8*direct);
    return zrt_trace_reflection(b, &h, r->dir, diffuse, rgb);
}

static bool dimensions(size_t w, size_t h, size_t capacity)
{
    return w && h && w <= ZRT_MAX_PIXELS/h && capacity >= 3*w*h;
}

bool zrt_render_tile(const zrt_bvh *b, const zrt_camera *c,
                     size_t w, size_t h, float *rgb, size_t capacity)
{
    if (!rgb) return false;
    frame f;
    if (!dimensions(w, h, capacity) || !ready(b) || !camera_frame(c, h, &f)) {
        size_t limit = 3*ZRT_MAX_PIXELS;
        memset(rgb, 0, (capacity < limit ? capacity : limit)*sizeof *rgb);
        return false;
    }
    zrt_ray r = {.t_min=eps, .t_max=far_m};
    memcpy(r.origin, c->eye, sizeof r.origin);
    for (size_t i = 0; i < w*h; ++i) {
        double x = ((double)(i%w)+0.5-0.5*w)*f.step;
        double y = (0.5*h-(double)(i/w)-0.5)*f.step;
        add_scaled(r.dir, f.forward, f.right, x);
        add_scaled(r.dir, r.dir, f.up, y);
        unit(r.dir, r.dir);
        zrt_vec sample;
        if (!shade(b, c, &f, &r, i, sample)) {
            memset(rgb, 0, 3*w*h*sizeof *rgb);
            return false;
        }
        for (int k = 0; k < 3; ++k) rgb[3*i+k] = (float)sample[k];
    }
    return true;
}
