/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgtao/zgtao.h"
#include <math.h>
#include <stdint.h>
#include <stddef.h>

typedef zgtao_vec3 vec;
static const vec front = {0, 0, -1};

static vec add(vec a, vec b) { return (vec){a.x + b.x, a.y + b.y, a.z + b.z}; }
static vec mul(vec a, float s) { return (vec){a.x * s, a.y * s, a.z * s}; }
static float dot(vec a, vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static vec cross(vec a, vec b)
{
    return (vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static vec unit(vec a, vec fallback)
{
    float d = dot(a, a);
    return d > 0 && isfinite(d) ? mul(a, 1 / sqrtf(d)) : fallback;
}

float zgtao_linear_depth(float depth, float near_z, float far_z)
{
    if (!(near_z > 0 && far_z > near_z && isfinite(far_z) && depth >= 0 && depth <= 1))
        return 0;
    return (float)((double)near_z * far_z / ((1.0 - depth) * far_z + (double)depth * near_z));
}

static bool parameters(const zgtao_view *v)
{
    return v->focal >= 1 && v->focal <= 1e8f && v->radius > 0 && v->radius <= 1e10f &&
           v->thickness > 0 && v->thickness <= 1e10f;
}

static bool valid(const zgtao_view *v)
{
    if (!v || !v->depth || v->width < 1 || v->height < 1 || v->width > 65536 || v->height > 65536)
        return false;
    if (!parameters(v))
        return false;
    size_t count = (size_t)v->width * v->height;
    if (count > SIZE_MAX / sizeof(zgtao_pixel) || count / v->width != (size_t)v->height)
        return false;
    for (size_t i = 0; i < count; i++)
        if (!(v->depth[i] >= 0 && v->depth[i] <= 1e10f))
            return false;
    return true;
}
static size_t index_of(const zgtao_view *v, int x, int y) { return (size_t)y * v->width + x; }
static bool inside(const zgtao_view *v, int x, int y)
{
    return x >= 0 && y >= 0 && x < v->width && y < v->height;
}
zgtao_vec3 zgtao_position(const zgtao_view *v, int x, int y)
{
    float z = v->depth[index_of(v, x, y)];
    return (vec){(x + .5f - v->width * .5f) * z / v->focal,
                 (y + .5f - v->height * .5f) * z / v->focal, z};
}

/* Use the closer one-sided difference to avoid bridging a silhouette. */
static vec derivative(const zgtao_view *v, int x, int y, int dx, int dy)
{
    vec p = zgtao_position(v, x, y), best = {dx, dy, 0};
    float gap = INFINITY;
    for (int s = -1; s <= 1; s += 2) {
        int i = x + s * dx, j = y + s * dy;
        if (!inside(v, i, j))
            continue;
        vec q = zgtao_position(v, i, j);
        if (q.z > 0 && fabsf(q.z - p.z) < gap) {
            gap = fabsf(q.z - p.z);
            best = mul(add(q, mul(p, -1)), s);
        }
    }
    /* Preserve direction without squaring scene-scale derivatives. */
    float scale = fmaxf(fabsf(best.x), fmaxf(fabsf(best.y), fabsf(best.z)));
    if (scale == 0)
        return (vec){dx, dy, 0};
    return (vec){best.x / scale, best.y / scale, best.z / scale};
}
zgtao_vec3 zgtao_normal(const zgtao_view *v, int x, int y)
{
    return unit(cross(derivative(v, x, y, 0, 1), derivative(v, x, y, 1, 0)), front);
}

/* In elevation e above the tangent plane, cosine-weighted solid angle
 * integrates to sin^2(e). Quantize that primitive, not the angle. */
static float horizon(vec d, vec n)
{
    float h = fmaxf(dot(d, n), 0);
    float area = h * h / fmaxf(dot(d, d), 1e-30f);
    return fminf(area, 1);
}
static uint32_t sectors(float area)
{
    unsigned k = (unsigned)(area * 32 + .5f);
    return k == 32 ? UINT32_MAX : (UINT32_C(1) << k) - 1;
}
static uint32_t band(const zgtao_view *v, vec p, vec n, vec q)
{
    vec d = add(q, mul(p, -1));
    float distance = sqrtf(dot(d, d));
    if (q.z == 0 || distance >= v->radius)
        return 0;
    float fade = fminf(1, 2 * (1 - distance / v->radius));
    vec back = add(d, mul((vec){q.x / q.z, q.y / q.z, 1}, v->thickness));
    /* Shrink within the actual band so falloff cannot cover unrelated directions. */
    float lo = horizon(back, n), hi = horizon(d, n);
    return sectors(lo + fade * (hi - lo)) & ~sectors(lo);
}
enum { RAYS = 16, STEPS = 12 };
static uint32_t trace(const zgtao_view *v, int x, int y, vec p, vec n, vec t)
{
    float dx = t.x - p.x / p.z * t.z, dy = t.y - p.y / p.z * t.z;
    float length = sqrtf(dx * dx + dy * dy);
    if (length < 1e-6f)
        return 0;
    float reach = fminf(2.0f * (v->width + v->height), length * v->radius * v->focal / p.z);
    uint32_t mask = 0;
    for (int i = 0; i < STEPS; i++) {
        float u = (float)i / (STEPS - 1);
        float r = (1 + u * u * fmaxf(0, reach - 1)) / length;
        int a = x + (int)roundf(dx * r), b = y + (int)roundf(dy * r);
        if (!inside(v, a, b))
            break;
        mask |= band(v, p, n, zgtao_position(v, a, b));
    }
    return mask;
}

static zgtao_pixel integrate(const zgtao_view *v, int x, int y, const vec moments[32])
{
    vec p = zgtao_position(v, x, y);
    if (p.z == 0)
        return (zgtao_pixel){front, 1};
    vec n = zgtao_normal(v, x, y);
    vec axis = fabsf(n.z) > .9f ? (vec){0, 1, 0} : front;
    vec a = unit(cross(n, axis), (vec){1, 0, 0}), b = cross(n, a);
    int visible = 0;
    vec sum = {0};
    for (int i = 0; i < RAYS; i++) {
        float angle = 6.28318530718f * i / RAYS;
        vec t = add(mul(a, cosf(angle)), mul(b, sinf(angle)));
        uint32_t mask = trace(v, x, y, p, n, t);
        float along = 0, up = 0;
        for (int j = 0; j < 32; j++) {
            if (mask & (UINT32_C(1) << j))
                continue;
            visible++;
            along += moments[j].x;
            up += moments[j].y;
        }
        sum = add(sum, add(mul(t, along), mul(n, up)));
    }
    vec bent = visible == 32 * RAYS ? n : unit(sum, n);
    return (zgtao_pixel){bent, (float)visible / (32 * RAYS)};
}
bool zgtao_render(const zgtao_view *v, zgtao_pixel *out)
{
    if (!out || !valid(v))
        return false;
    vec moments[32];
    for (int i = 0; i < 32; i++) {
        float u = (i + .5f) / 32;
        moments[i] = (vec){sqrtf(1 - u), sqrtf(u), 0};
    }
    for (int y = 0; y < v->height; y++)
        for (int x = 0; x < v->width; x++)
            out[index_of(v, x, y)] = integrate(v, x, y, moments);
    return true;
}

static zgtao_pixel filter(const zgtao_view *v, const zgtao_pixel *in, int x, int y, float sigma)
{
    static const float spatial[] = {1, 4, 6, 4, 1};
    size_t center = index_of(v, x, y);
    float z = v->depth[center], sum = 0, weight = 0;
    if (z == 0)
        return in[center];
    vec bent = {0};
    for (int j = -2; j <= 2; j++)
        for (int i = -2; i <= 2; i++) {
            if (!inside(v, x + i, y + j))
                continue;
            size_t k = index_of(v, x + i, y + j);
            float delta = (v->depth[k] - z) / sigma;
            if (v->depth[k] == 0 || fabsf(delta) > 3)
                continue;
            float w = spatial[i + 2] * spatial[j + 2] * expf(-.5f * delta * delta);
            sum += w * in[k].visibility;
            bent = add(bent, mul(in[k].bent, w));
            weight += w;
        }
    return (zgtao_pixel){unit(bent, in[center].bent), sum / weight};
}
bool zgtao_denoise(const zgtao_view *v, const zgtao_pixel *in, float sigma, zgtao_pixel *out)
{
    if (!in || !out || in == out || !(sigma > 0) || !isfinite(sigma) || !valid(v))
        return false;
    for (int y = 0; y < v->height; y++)
        for (int x = 0; x < v->width; x++)
            out[index_of(v, x, y)] = filter(v, in, x, y, sigma);
    return true;
}
