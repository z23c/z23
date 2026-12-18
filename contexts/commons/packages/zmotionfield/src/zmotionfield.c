/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionfield/zmotionfield.h"

#include <float.h>
#include <math.h>

typedef struct { double x, y, z, w; } point;

static point transform(const zmf_matrix *matrix, point p)
{
    double v[] = {p.x, p.y, p.z, p.w};
    double r[4] = {0};
    for (unsigned row = 0; row < 4; ++row)
        for (unsigned col = 0; col < 4; ++col)
            r[row] += (double)matrix->m[4 * row + col] * v[col];
    return (point){r[0], r[1], r[2], r[3]};
}

static point position(zsk_vec3 v)
{
    return (point){v.x, v.y, v.z, 1};
}

static bool projectable(point p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z) && isfinite(p.w)
        && p.w > 0 && fabs(p.x / p.w) <= FLT_MAX && fabs(p.y / p.w) <= FLT_MAX
        && isfinite(p.z / p.w);
}

static zmf_motion project_pair(const zmf_transforms *vp, point cur, point prev)
{
    if (!vp) return (zmf_motion){0};
    cur = transform(&vp->current, cur);
    prev = transform(&vp->previous, prev);
    if (!projectable(cur) || !projectable(prev)) return (zmf_motion){0};
    double u = (cur.x / cur.w - prev.x / prev.w) * .5;
    double v = (prev.y / prev.w - cur.y / cur.w) * .5;
    return (zmf_motion){{(float)u, (float)v}, true};
}

zmf_motion zmf_motion_camera(const zmf_transforms *vp, zsk_vec3 world)
{
    return project_pair(vp, position(world), position(world));
}

static zmf_motion model_motion(const zmf_transforms *vp, const zmf_transforms *model,
                               point current, point previous)
{
    if (!model) return (zmf_motion){0};
    return project_pair(vp, transform(&model->current, current),
                        transform(&model->previous, previous));
}

zmf_motion zmf_motion_rigid(const zmf_transforms *vp, const zmf_transforms *model,
                            zsk_vec3 local)
{
    return model_motion(vp, model, position(local), position(local));
}

static point sway(zsk_vec3 local, zmf_wind wind, double time)
{
    double phase = wind.angular_frequency * time + wind.phase;
    double swing = isfinite(phase) ? sin(phase) : NAN;
    return (point){local.x + wind.amplitude.x * swing, local.y + wind.amplitude.y * swing,
                   local.z + wind.amplitude.z * swing, 1};
}

zmf_motion zmf_motion_vegetation(const zmf_transforms *vp, const zmf_transforms *model,
                                 zsk_vec3 local, zmf_wind wind)
{
    return model_motion(vp, model, sway(local, wind, wind.current_time),
                        sway(local, wind, wind.previous_time));
}

zmf_motion zmf_motion_skinned(const zmf_transforms *vp, const zmf_transforms *model,
                              zsk_vec3 bind, const zsk_rig *current, const zsk_rig *previous)
{
    zsk_vec3 normal = {0}, a, b, out_normal;
    zsk_vertices vertex = {&bind, &normal, 1};
    zsk_output cur = {&a, &out_normal}, prev = {&b, &out_normal};
    if (zsk_skin_lbs(current, &vertex, &cur) != ZSK_OK
        || zsk_skin_lbs(previous, &vertex, &prev) != ZSK_OK)
        return (zmf_motion){0};
    return model_motion(vp, model, position(a), position(b));
}

static double clamp(double v, double lo, double hi)
{
    return fmin(fmax(v, lo), hi);
}

static bool finite_motion(zmf_motion motion)
{
    return motion.valid && isfinite(motion.uv.x) && isfinite(motion.uv.y);
}

zmb_vec zmf_blur_velocity(zmf_motion motion, uint32_t width, uint32_t height)
{
    if (!finite_motion(motion)) return (zmb_vec){0};
    return (zmb_vec){(double)motion.uv.x * width, (double)motion.uv.y * height};
}

ztaa_vec zmf_reprojection_pixels(zmf_motion motion, uint32_t width, uint32_t height)
{
    zmb_vec p = zmf_blur_velocity(motion, width, height);
    return (ztaa_vec){(float)clamp(-p.x, -FLT_MAX, FLT_MAX),
                      (float)clamp(-p.y, -FLT_MAX, FLT_MAX)};
}

static bool geometry_config(const struct zdn_temporal_cfg *c)
{
    return c && isfinite(c->depth_rel_thresh) && c->depth_rel_thresh >= 0
        && c->normal_cos_thresh >= -1 && c->normal_cos_thresh <= 1;
}

static bool inside(double u, double v)
{
    return u >= 0 && u < 1 && v >= 0 && v < 1;
}

static double dot(zsk_vec3 a, zsk_vec3 b)
{
    return (double)a.x * b.x + (double)a.y * b.y + (double)a.z * b.z;
}

static double alignment(zsk_vec3 a, zsk_vec3 b)
{
    double lengths = sqrt(dot(a, a) * dot(b, b));
    return lengths > 0 && isfinite(lengths) ? clamp(dot(a, b) / lengths, -1, 1) : NAN;
}

static zmf_history surface_match(zmf_surface a, zmf_surface b,
                                 const struct zdn_temporal_cfg *c)
{
    if (a.object_id != b.object_id || !isfinite(a.depth) || !isfinite(b.depth)
        || a.depth <= 0 || b.depth <= 0)
        return (zmf_history){0};
    double depth_error = fabs((double)a.depth - b.depth) / fmax(a.depth, b.depth);
    double normal = alignment(a.normal, b.normal);
    if (!(normal >= c->normal_cos_thresh) || depth_error >= c->depth_rel_thresh)
        return (zmf_history){0};
    double depth = 1 - depth_error / c->depth_rel_thresh;
    double angle = c->normal_cos_thresh < 1
        ? (normal - c->normal_cos_thresh) / (1 - (double)c->normal_cos_thresh) : 1;
    return (zmf_history){(float)clamp(depth * angle, 0, 1), true};
}

zmf_history zmf_evaluate_disocclusion(zmf_surface current, zmf_surface previous,
                                     ztaa_vec uv, bool camera_cut,
                                     const struct zdn_temporal_cfg *config)
{
    if (camera_cut || !inside(uv.x, uv.y) || !geometry_config(config))
        return (zmf_history){0};
    return surface_match(current, previous, config);
}

typedef struct {
    uint32_t width, height;
    const zmf_pixel *current, *previous;
    const struct zdn_temporal_cfg *config;
} frame;

typedef struct { double rgb[3], age, coverage; } history_sample;

/* A nearest-sample test rejects newly exposed surfaces. Each bilinear tap
   then passes the same test independently to prevent foreground leakage. */
static zmf_history gather(frame f, uint32_t x, uint32_t y, zmf_surface surface,
                           zmf_motion motion, history_sample *sample)
{
    if (!finite_motion(motion)) return (zmf_history){0};
    double u = (x + .5) / f.width - motion.uv.x;
    double v = (y + .5) / f.height - motion.uv.y;
    if (!inside(u, v)) return (zmf_history){0};
    size_t nearest = (size_t)(v * f.height) * f.width + (size_t)(u * f.width);
    zmf_history mask = surface_match(surface, f.previous[nearest].surface, f.config);
    if (!mask.valid || !f.previous[nearest].age) return (zmf_history){0};

    double px = clamp(u * f.width - .5, 0, f.width - 1);
    double py = clamp(v * f.height - .5, 0, f.height - 1);
    size_t ix = (size_t)px, iy = (size_t)py;
    double fx = px - ix, fy = py - iy;
    for (unsigned k = 0; k < 4; ++k) {
        unsigned dx = k % 2, dy = k / 2;
        double w = (dx ? fx : 1 - fx) * (dy ? fy : 1 - fy);
        if (w <= 0) continue;
        const zmf_pixel *tap = &f.previous[(iy + dy) * f.width + ix + dx];
        zmf_history match = surface_match(surface, tap->surface, f.config);
        if (!match.valid || !tap->age) continue;
        w *= match.confidence;
        sample->coverage += w;
        sample->age += w * tap->age;
        for (unsigned c = 0; c < 3; ++c)
            sample->rgb[c] += w * clamp(tap->rgb[c], 0, FLT_MAX);
    }
    mask.confidence = (float)clamp(sample->coverage, 0, mask.confidence);
    return mask;
}

typedef struct { double y, co, cg; } ycocg;

static ycocg color(const float rgb[3])
{
    double r = clamp(rgb[0], 0, FLT_MAX);
    double g = clamp(rgb[1], 0, FLT_MAX);
    double b = clamp(rgb[2], 0, FLT_MAX);
    return (ycocg){(r + 2 * g + b) * .25, (r - b) * .5, (2 * g - r - b) * .25};
}

typedef struct { double mean, m2, lo, hi; } moment;

static void accumulate(moment *m, double value, unsigned count)
{
    double delta = value - m->mean;
    m->mean += delta / count;
    m->m2 += delta * (value - m->mean);
    m->lo = count == 1 ? value : fmin(m->lo, value);
    m->hi = count == 1 ? value : fmax(m->hi, value);
}

static double clip(double v, moment m, unsigned count, double gamma)
{
    double radius = gamma * sqrt(fmax(0, m.m2 / count));
    return clamp(clamp(v, m.mean - radius, m.mean + radius), m.lo, m.hi);
}

/* Measure the current 3x3 neighborhood only on compatible surfaces. */
static ycocg clip_history(frame f, uint32_t x, uint32_t y, zmf_surface surface, ycocg old)
{
    moment luma = {0}, orange = {0}, green = {0};
    unsigned count = 0;
    for (int dy = -1; dy <= 1; ++dy) {
        int64_t py = (int64_t)y + dy;
        if (py < 0 || py >= f.height) continue;
        size_t row = (size_t)py * f.width;
        for (int dx = -1; dx <= 1; ++dx) {
            int64_t px = (int64_t)x + dx;
            if (px < 0 || px >= f.width) continue;
            const zmf_pixel *p = &f.current[row + (size_t)px];
            if (!surface_match(surface, p->surface, f.config).valid) continue;
            ycocg c = color(p->rgb);
            ++count;
            accumulate(&luma, c.y, count);
            accumulate(&orange, c.co, count);
            accumulate(&green, c.cg, count);
        }
    }
    double gamma = f.config->variance_gamma;
    return (ycocg){clip(old.y, luma, count, gamma), clip(old.co, orange, count, gamma),
                   clip(old.cg, green, count, gamma)};
}

static zmf_history resolve_pixel(frame f, uint32_t x, uint32_t y,
                                 zmf_motion motion, zmf_pixel *out)
{
    history_sample sample = {0};
    zmf_history mask = gather(f, x, y, out->surface, motion, &sample);
    if (mask.confidence <= 0) return mask;

    float rgb[3];
    for (unsigned c = 0; c < 3; ++c)
        rgb[c] = (float)clamp(sample.rgb[c] / sample.coverage, 0, FLT_MAX);
    ycocg h = clip_history(f, x, y, out->surface, color(rgb));
    double clipped[] = {h.y + h.co - h.cg, h.y + h.cg, h.y - h.co - h.cg};
    double age = fmin(f.config->max_history, round(sample.age / sample.coverage) + 1);
    zmb_vec pixels = zmf_blur_velocity(motion, f.width, f.height);
    double speed = hypot(pixels.x, pixels.y);
    double responsive = 1 - mask.confidence / (1 + speed);
    double alpha = clamp(fmax(1 / age, responsive), f.config->alpha_min, f.config->alpha_max);
    double weight = (1 - alpha) * mask.confidence;
    for (unsigned c = 0; c < 3; ++c)
        out->rgb[c] = (float)clamp(out->rgb[c] + weight * (clipped[c] - out->rgb[c]), 0, FLT_MAX);
    out->age = weight > 0 ? (uint16_t)age : 1;
    return mask;
}

static bool resolve_config(const struct zdn_temporal_cfg *c)
{
    return geometry_config(c) && c->alpha_min >= 0 && c->alpha_min <= c->alpha_max
        && c->alpha_max <= 1 && isfinite(c->variance_gamma) && c->variance_gamma >= 0
        && c->max_history > 0;
}

typedef struct { const void *data; size_t bytes; } span;

static bool disjoint(span a, span b)
{
    if (!a.data || !b.data) return true;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return a.bytes <= UINTPTR_MAX - x && b.bytes <= UINTPTR_MAX - y
        && (x + a.bytes <= y || y + b.bytes <= x);
}

static bool buffers(frame f, size_t n, const zmf_motion *motion, zmf_pixel *out,
                    zmf_history *mask)
{
    span inputs[] = {{f.current, n * sizeof *out}, {f.previous, n * sizeof *out},
                     {motion, n * sizeof *motion}, {f.config, sizeof *f.config}};
    span result = {out, n * sizeof *out}, validity = {mask, n * sizeof *mask};
    if (!disjoint(result, validity)) return false;
    for (size_t i = 0; i < sizeof inputs / sizeof *inputs; ++i)
        if (!disjoint(result, inputs[i]) || !disjoint(validity, inputs[i])) return false;
    return true;
}

bool zmf_resolve_frame(uint32_t width, uint32_t height, size_t count,
                       const zmf_pixel *current, const zmf_pixel *previous,
                       const zmf_motion *motion, bool camera_cut,
                       const struct zdn_temporal_cfg *config,
                       zmf_pixel *output, zmf_history *mask)
{
    size_t n = ztaa_count((ztaa_config){.width = width, .height = height, .scale_half = 2});
    if (!n || n > count || n > SIZE_MAX / sizeof *output) return false;
    if (!current || !output || !resolve_config(config)) return false;
    frame f = {width, height, current, previous, config};
    bool reuse_history = previous && !camera_cut;
    if ((reuse_history && !motion) || !buffers(f, n, motion, output, mask))
        return false;
    for (size_t i = 0; i < n; ++i) {
        zmf_pixel p = current[i];
        p.age = 1;
        for (unsigned c = 0; c < 3; ++c)
            p.rgb[c] = (float)clamp(p.rgb[c], 0, FLT_MAX);
        zmf_history h = {0};
        if (reuse_history)
            h = resolve_pixel(f, (uint32_t)(i % width), (uint32_t)(i / width), motion[i], &p);
        output[i] = p;
        if (mask) mask[i] = h;
    }
    return true;
}
