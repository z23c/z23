/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zddgi/zddgi.h"
#include <math.h>
typedef zddgi_vec V;
typedef zddgi_texel T;
static V add(V a, V b) { return (V){a.x + b.x, a.y + b.y, a.z + b.z}; }
static V scale(V a, float s) { return (V){a.x * s, a.y * s, a.z * s}; }
static float dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static float sign1(float a) { return a < 0 ? -1 : 1; }
static zddgi_uv fold(float x, float y)
{
    return (zddgi_uv){sign1(x) * (1 - fabsf(y)), sign1(y) * (1 - fabsf(x))};
}

zddgi_uv zddgi_encode(V a)
{
    float l = fabsf(a.x) + fabsf(a.y) + fabsf(a.z);
    if (!(l > 0))
        return (zddgi_uv){0};
    float x = a.x / l, y = a.y / l;
    return a.z < 0 ? fold(x, y) : (zddgi_uv){x, y};
}

V zddgi_decode(zddgi_uv uv)
{
    float z = 1 - fabsf(uv.u) - fabsf(uv.v);
    if (z < 0)
        uv = fold(uv.u, uv.v);
    V a = {uv.u, uv.v, z};
    return scale(a, 1 / sqrtf(dot(a, a)));
}

float zddgi_visibility(float mean, float second, float distance)
{
    float d = distance - mean;
    if (d <= 0)
        return 1;
    float v = fmaxf(second - mean * mean, 0);
    float p = v > 0 ? v / (v + d * d) : 0;
    return p * p * p;
}

static T blend(T a, T b, float h)
{
    return (T){add(scale(a.irradiance, h), scale(b.irradiance, 1 - h)),
               a.mean * h + b.mean * (1 - h), a.second * h + b.second * (1 - h)};
}

static T integrate(V n, const zddgi_ray *r, size_t count)
{
    double w = 0, m = 0, s = 0, c = 0, x = 0, y = 0, z = 0;
    for (size_t i = 0; i < count; i++) {
        double a = dot(n, r[i].direction);
        if (a <= 0)
            continue;
        /* Narrow distance lobe (cos^16) preserves occluder edges. */
        double b = a * a;
        b *= b;
        b *= b;
        b *= b;
        double d = r[i].distance;
        w += b;
        m += b * d;
        s += b * d * d;
        c += a;
        if (r[i].backface)
            continue;
        x += a * r[i].radiance.x;
        y += a * r[i].radiance.y;
        z += a * r[i].radiance.z;
    }
    if (!w)
        return (T){0};
    double k = 3.141592653589793 / c;
    return (T){{x * k, y * k, z * k}, m / w, s / w};
}

static bool valid(zddgi_ray r)
{
    V a = r.radiance;
    return fabsf(dot(r.direction, r.direction) - 1) < 0.001f && r.distance >= 0 &&
           r.distance <= 1e12f && a.x >= 0 && a.y >= 0 && a.z >= 0 && a.x + a.y + a.z <= 1e20f;
}

static bool relocate(zddgi_probe *p, const zddgi_ray *r, size_t count, float spacing)
{
    const zddgi_ray *front = NULL, *back = NULL;
    size_t inside = 0;
    for (size_t i = 0; i < count; i++) {
        const zddgi_ray **hit = r[i].backface ? &back : &front;
        inside += r[i].backface;
        if (!*hit || r[i].distance < (*hit)->distance)
            *hit = r + i;
    }
    bool trapped = inside > count / 4;
    float clearance = spacing * 0.1f;
    if (!trapped && front->distance >= clearance)
        return false;
    const zddgi_ray *hit = trapped ? back : front;
    float step = hit->distance + (trapped ? clearance : -clearance);
    V next = add(p->offset, scale(hit->direction, step));
    float len = sqrtf(dot(next, next));
    if (len > 0.45f * spacing)
        next = scale(next, 0.45f * spacing / len);
    V delta = add(next, scale(p->offset, -1));
    if (!trapped && dot(delta, delta) < 1e-8f * spacing * spacing)
        return false;
    p->offset = next;
    p->active = false;
    return true;
}

bool zddgi_update(zddgi_probe *p, const zddgi_ray *r, size_t count, float spacing, float h)
{
    if (!p || !r || !count || !(spacing >= 1e-8f && spacing <= 1e12f && h >= 0 && h < 1))
        return false;
    for (size_t i = 0; i < count; i++)
        if (!valid(r[i]))
            return false;
    if (relocate(p, r, count, spacing))
        return true;
    for (int i = 0; i < 64; i++) {
        V n = zddgi_decode((zddgi_uv){(i % 8 + 0.5f) / 4 - 1, (i / 8 + 0.5f) / 4 - 1});
        T next = integrate(n, r, count);
        p->map[i] = p->active ? blend(p->map[i], next, h) : next;
    }
    p->active = true;
    return true;
}

/* Reflect the perpendicular coordinate across each octahedron seam. */
static T fetch(const T *map, int x, int y)
{
    if (x < 0 || x > 7) {
        x = x < 0 ? 0 : 7;
        y = 7 - y;
    }
    if (y < 0 || y > 7) {
        y = y < 0 ? 0 : 7;
        x = 7 - x;
    }
    return map[y * 8 + x];
}

static T lookup(const T *map, V n)
{
    zddgi_uv uv = zddgi_encode(n);
    float u = 4 * uv.u + 3.5f, v = 4 * uv.v + 3.5f;
    int x = (int)floorf(u), y = (int)floorf(v);
    T a = blend(fetch(map, x + 1, y), fetch(map, x, y), u - x);
    T b = blend(fetch(map, x + 1, y + 1), fetch(map, x, y + 1), u - x);
    return blend(b, a, v - y);
}

static float axis(float x, int bit) { return bit ? x : 1 - x; }
static bool in_cell(V t)
{
    return t.x >= 0 && t.x <= 1 && t.y >= 0 && t.y <= 1 && t.z >= 0 && t.z <= 1;
}

V zddgi_sample(const zddgi_probe cell[8], V pos, V n, float spacing)
{
    V sum = {0};
    float total = 0;
    if (!cell || !(spacing >= 1e-8f && spacing <= 1e12f) || !(fabsf(dot(n, n) - 1) < 0.001f))
        return sum;
    V t = {pos.x / spacing, pos.y / spacing, pos.z / spacing};
    if (!in_cell(t))
        return sum;
    for (int i = 0; i < 8; i++) {
        const zddgi_probe *p = cell + i;
        if (!p->active)
            continue;
        V origin = {i & 1 ? spacing : 0, i & 2 ? spacing : 0, i & 4 ? spacing : 0};
        V d = add(pos, scale(add(origin, p->offset), -1));
        float len = sqrtf(dot(d, d));
        V dir = len > 0 ? scale(d, 1 / len) : n;
        T m = lookup(p->map, dir);
        float wrap = len > 0 ? 0.5f - 0.5f * dot(n, dir) : 1;
        float w =
            axis(t.x, i & 1) * axis(t.y, i & 2) * axis(t.z, i & 4) * (wrap * wrap + 0.02f);
        w *= zddgi_visibility(m.mean, m.second, len);
        sum = add(sum, scale(lookup(p->map, n).irradiance, w));
        total += w;
    }
    return total > 1e-6f ? scale(sum, 1 / total) : (V){0};
}
