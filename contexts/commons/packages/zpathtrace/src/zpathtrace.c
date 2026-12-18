/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

struct ray { vec origin, dir; };
struct hit { double t; vec normal; uint32_t id; };

static bool material_ok(const struct zpt_material *m)
{
    return color_ok(m->albedo) && color_ok(m->emission) &&
           m->roughness >= 0 && m->roughness <= 1 &&
           m->metallic >= 0 && m->metallic <= 1;
}

static bool geometry_ok(const struct zpt_scene *s)
{
    for (size_t i = 0; i < s->tri_count; ++i) {
        const struct zpt_tri *t = &s->tris[i];
        if (!finite_point(t->v0) || !finite_point(t->v1) ||
            !finite_point(t->v2) || t->material_id >= s->material_count)
            return false;
    }
    for (size_t i = 0; i < s->sphere_count; ++i) {
        const struct zpt_sphere *p = &s->spheres[i];
        if (!finite_point(p->center) || !isfinite(p->radius) ||
            p->radius <= 0 || p->material_id >= s->material_count)
            return false;
    }
    return true;
}

bool zpt_scene_validate(const struct zpt_scene *s)
{
    if (!s || !s->max_bounces || s->max_bounces > 16 || !color_ok(s->sky_color))
        return false;
    if ((s->tri_count && !s->tris) || (s->sphere_count && !s->spheres) ||
        (s->material_count && !s->materials))
        return false;
    for (size_t i = 0; i < s->material_count; ++i)
        if (!material_ok(&s->materials[i]))
            return false;
    return geometry_ok(s);
}

/* Two-sided Moller-Trumbore. Parallel and degenerate faces have no hit. */
static void triangle_hit(const struct zpt_tri *tri, struct ray r, struct hit *h)
{
    vec a = widen(tri->v0);
    vec e = sub(widen(tri->v1), a), f = sub(widen(tri->v2), a);
    vec p = cross(r.dir, f);
    double det = dot(e, p);
    if (det == 0)
        return;
    vec d = sub(r.origin, a);
    double u = dot(d, p) / det;
    if (u < 0 || u > 1)
        return;
    vec q = cross(d, e);
    double v = dot(r.dir, q) / det;
    if (v < 0 || u + v > 1)
        return;
    double t = dot(f, q) / det;
    if (t > 0 && t < h->t)
        *h = (struct hit){t, unit(cross(e, f)), tri->material_id};
}

static void sphere_hit(const struct zpt_sphere *s, struct ray r, struct hit *h)
{
    vec d = sub(widen(s->center), r.origin);
    double mid = dot(d, r.dir);
    vec offset = sub(scale(r.dir, mid), d);
    double disc = (double)s->radius * s->radius - dot(offset, offset);
    if (disc < 0)
        return;
    double delta = sqrt(disc);
    if (mid - delta > 0)
        delta = -delta;
    double t = mid + delta;
    if (t > 0 && t < h->t)
        *h = (struct hit){t, unit(add(offset, scale(r.dir, delta))), s->material_id};
}

/* Sample a cosine-power lobe in an orthonormal frame around axis. */
static vec lobe(vec axis, double exponent, uint64_t *state)
{
    double z = pow(uniform(state), exponent);
    double phi = 2 * acos(-1.0) * uniform(state);
    double radius = sqrt(1 - z * z);
    vec helper = fabs(axis.x) < 0.9 ? (vec){1,0,0} : (vec){0,1,0};
    vec x = unit(cross(helper, axis)), y = cross(axis, x);
    return unit(add(scale(axis, z), add(scale(x, radius * cos(phi)),
                                        scale(y, radius * sin(phi)))));
}

static vec scatter(vec d, vec n, const struct zpt_material *m, uint64_t *state)
{
    if (uniform(state) >= m->metallic)
        return lobe(n, 0.5, state);
    vec mirror = unit(sub(d, scale(n, 2 * dot(d, n))));
    double rough = m->roughness;
    return rough == 0 ? mirror : lobe(mirror, 0.5 * rough * rough, state);
}

static void trace(const struct zpt_scene *s, struct ray r, uint64_t state, double rgb[3])
{
    double weight[3] = {1, 1, 1};
    for (uint32_t depth = 0; depth < s->max_bounces; ++depth) {
        struct hit h = {.t = DBL_MAX};
        for (size_t i = 0; i < s->tri_count; ++i)
            triangle_hit(&s->tris[i], r, &h);
        for (size_t i = 0; i < s->sphere_count; ++i)
            sphere_hit(&s->spheres[i], r, &h);
        if (h.t == DBL_MAX) {
            for (int c = 0; c < 3; ++c)
                rgb[c] += weight[c] * s->sky_color[c];
            return;
        }
        const struct zpt_material *m = &s->materials[h.id];
        for (int c = 0; c < 3; ++c) {
            rgb[c] += weight[c] * m->emission[c];
            weight[c] *= m->albedo[c];
        }
        vec n = dot(h.normal, r.dir) > 0 ? scale(h.normal, -1) : h.normal;
        vec point = add(r.origin, scale(r.dir, h.t));
        /* Project coordinate error onto the normal to ignore translations
           along the surface when offsetting the next ray. */
        double eps = 64 * DBL_EPSILON * (h.t + fabs(point.x * n.x) +
                                         fabs(point.y * n.y) + fabs(point.z * n.z));
        r.origin = add(point, scale(n, eps));
        r.dir = scatter(r.dir, n, m, &state);
        if (dot(r.dir, n) <= 0)
            return;
    }
}

static bool frame_ok(uint32_t w, uint32_t h)
{
    return w && h && w <= SIZE_MAX / (3 * sizeof(float)) / h;
}

struct frame {
    const struct zpt_scene *scene;
    struct view view;
    uint32_t width, height, spp;
    uint64_t seed;
    float *rgb;
    uint32_t *counts;
};

static bool pixel(const struct frame *f, uint32_t x, uint32_t y)
{
    size_t i = (size_t)y * f->width + x;
    float *sum = f->rgb + 3 * i;
    uint32_t count = f->counts[i];
    if (count > UINT32_MAX - f->spp || !color_ok(sum))
        return false;
    for (uint32_t j = 0; j < f->spp; ++j) {
        uint64_t state = mix(f->seed ^ mix(i)) ^ mix(count + j);
        double u = 2 * (x + uniform(&state)) / f->width - 1;
        double v = 1 - 2 * (y + uniform(&state)) / f->height;
        vec offset = add(scale(f->view.right, u), scale(f->view.up, v));
        struct ray r = {f->view.origin, unit(add(f->view.forward, offset))};
        double rgb[3] = {0};
        trace(f->scene, r, state, rgb);
        for (int c = 0; c < 3; ++c) {
            double next = sum[c] + rgb[c];
            if (!(next >= 0 && next <= FLT_MAX))
                return false;
            sum[c] = (float)next;
        }
    }
    f->counts[i] += f->spp;
    return true;
}

static void clear_tile(const struct frame *f, uint32_t x, uint32_t y,
                       uint32_t w, uint32_t h)
{
    for (uint32_t row = y; row < y + h; ++row) {
        size_t i = (size_t)row * f->width + x;
        if (f->counts)
            memset(f->counts + i, 0, w * sizeof(uint32_t));
        if (f->rgb)
            memset(f->rgb + 3 * i, 0, w * (3 * sizeof(float)));
    }
}

static bool tile_ok(uint32_t width, uint32_t height, uint32_t x, uint32_t y,
                    uint32_t w, uint32_t h)
{
    return frame_ok(width, height) && w && h && x < width && y < height &&
           w <= width - x && h <= height - y;
}

bool zpt_render_tile(const struct zpt_scene *scene, const struct zpt_camera *cam,
                     uint32_t width, uint32_t height, uint32_t x, uint32_t y,
                     uint32_t w, uint32_t h, uint32_t spp, uint64_t seed,
                     float *rgb, uint32_t *counts)
{
    if (!tile_ok(width, height, x, y, w, h))
        return false;
    struct frame f = {.scene = scene, .width = width, .height = height,
                      .spp = spp, .seed = seed, .rgb = rgb, .counts = counts};
    bool ok = rgb && counts && spp && zpt_scene_validate(scene) &&
              camera_view(cam, (double)width / height, &f.view);
    for (uint32_t row = y; ok && row < y + h; ++row)
        for (uint32_t col = x; ok && col < x + w; ++col)
            ok = pixel(&f, col, row);
    if (!ok)
        clear_tile(&f, x, y, w, h);
    return ok;
}

static uint8_t encode(double linear)
{
    double t = linear / (1 + linear);
    double srgb = t <= 0.0031308 ? 12.92 * t : 1.055 * pow(t, 1 / 2.4) - 0.055;
    return (uint8_t)(255 * srgb + 0.5);
}

static bool resolve_frame(uint8_t *out, size_t bytes, uint32_t w, uint32_t h)
{
    if (!out || !w || !h)
        return false;
    if (frame_ok(w, h))
        return true;
    if (w <= SIZE_MAX / 4 / h && bytes > (size_t)w * h * 4)
        bytes = (size_t)w * h * 4;
    memset(out, 0, bytes);
    return false;
}

bool zpt_resolve_rgba8(const float *rgb, const uint32_t *counts,
                       uint32_t width, uint32_t height, float exposure,
                       uint8_t *out, size_t bytes)
{
    if (!resolve_frame(out, bytes, width, height))
        return false;
    size_t n = (size_t)width * height;
    if (!rgb || !counts || !isfinite(exposure) || exposure < 0 || bytes < n * 4) {
        memset(out, 0, bytes < n * 4 ? bytes : n * 4);
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (!color_ok(rgb + 3 * i)) {
            memset(out, 0, n * 4);
            return false;
        }
        double gain = counts[i] ? (double)exposure / counts[i] : 0;
        for (int c = 0; c < 3; ++c)
            out[4 * i + c] = encode(rgb[3 * i + c] * gain);
        out[4 * i + 3] = 255;
    }
    return true;
}

bool zpt_compare_images(const uint8_t *ref, const uint8_t *got,
                        uint32_t width, uint32_t height, double *mse,
                        double *psnr, uint8_t *peak)
{
    if (mse)
        *mse = 0;
    if (psnr)
        *psnr = 0;
    if (peak)
        *peak = 0;
    if (!ref || !got || !mse || !psnr || !peak || !frame_ok(width, height))
        return false;
    size_t n = (size_t)width * height * 4;
    if (n > UINT64_MAX / 65025)
        return false;
    uint64_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        int d = (int)ref[i] - got[i];
        if (d < 0)
            d = -d;
        if (d > *peak)
            *peak = (uint8_t)d;
        sum += (uint64_t)d * d;
    }
    *mse = (double)sum / n;
    *psnr = sum ? fmin(200, 10 * log10(65025 / *mse)) : 200;
    return true;
}

bool zpt_trace_ray(const struct zpt_scene *scene, const struct zpt_ray *ray,
                   uint64_t seed, double rgb[3])
{
    if (!rgb || !ray || !finite_point(ray->origin) || !finite_point(ray->direction) ||
        !(ray->t >= 0 && ray->t <= 1) || !zpt_scene_validate(scene))
        return false;
    struct ray r = {widen(ray->origin), unit(widen(ray->direction))};
    if (dot(r.dir, r.dir) == 0)
        return false;
    rgb[0] = rgb[1] = rgb[2] = 0;
    trace(scene, r, seed, rgb);
    return isfinite(rgb[0]) && isfinite(rgb[1]) && isfinite(rgb[2]);
}
