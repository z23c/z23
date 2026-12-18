/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: nine-term spherical harmonic probes and the probe grid. */
#include "zgi/zgi.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

#define PI_F 3.14159265358979f
#define SKY_SAMPLES 128
#define MIN_DIST2 0.01f

static bool finite3(struct zgi_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool color_ok(struct zgi_vec3 v)
{
    return finite3(v) && v.x >= 0 && v.y >= 0 && v.z >= 0;
}

static bool unit(struct zgi_vec3 v, struct zgi_vec3 *out)
{
    float len = sqrtf(zgi_dot(v, v));
    if (!isfinite(len) || !(len > 1e-6f))
        return false;
    *out = zgi_scale(v, 1.0f / len);
    return true;
}

static void basis(struct zgi_vec3 d, float y[static ZGI_SH_COUNT])
{
    y[0] = 0.282095f;
    y[1] = 0.488603f * d.y;
    y[2] = 0.488603f * d.z;
    y[3] = 0.488603f * d.x;
    y[4] = 1.092548f * d.x * d.y;
    y[5] = 1.092548f * d.y * d.z;
    y[6] = 0.315392f * (3.0f * d.z * d.z - 1.0f);
    y[7] = 1.092548f * d.x * d.z;
    y[8] = 0.546274f * (d.x * d.x - d.y * d.y);
}

static void splat(struct zgi_sh9 *sh, struct zgi_vec3 dir, struct zgi_vec3 value)
{
    float y[ZGI_SH_COUNT];
    basis(dir, y);
    for (int i = 0; i < ZGI_SH_COUNT; ++i)
        sh->c[i] = zgi_add(sh->c[i], zgi_scale(value, y[i]));
}

bool zgi_sh9_add_dir_light(struct zgi_sh9 *sh, struct zgi_vec3 toward_light,
                           struct zgi_vec3 irradiance)
{
    struct zgi_vec3 d;
    if (!sh || !color_ok(irradiance) || !unit(toward_light, &d))
        return false;
    splat(sh, d, irradiance);
    return true;
}

bool zgi_sh9_project_sky(struct zgi_sh9 *sh, const struct zgi_sky *sky)
{
    struct zgi_vec3 sun;
    if (!sh || !zgi_sky_valid(sky) || !unit(sky->sun_dir, &sun))
        return false;
    /* Evenly spread spiral directions, each covering the same solid angle. */
    float weight = 4.0f * PI_F / SKY_SAMPLES;
    for (int i = 0; i < SKY_SAMPLES; ++i) {
        float y = 1.0f - 2.0f * ((float)i + 0.5f) / SKY_SAMPLES;
        float r = sqrtf(fmaxf(0.0f, 1.0f - y * y)), a = 2.39996323f * (float)i;
        struct zgi_vec3 d = zgi_v3(r * cosf(a), y, r * sinf(a));
        struct zgi_vec3 radiance = zgi_sky_eval(sky, d);
        /* The disk is far smaller than a sample; it is added once below. */
        if (zgi_dot(d, sun) < 0.9999f)
            splat(sh, d, zgi_scale(radiance, weight));
    }
    splat(sh, sun, zgi_sun_at_eye(sky));
    return true;
}

struct zgi_vec3 zgi_sh9_eval_irradiance(const struct zgi_sh9 *sh, struct zgi_vec3 normal)
{
    struct zgi_vec3 n, e = {0, 0, 0};
    float y[ZGI_SH_COUNT];
    if (!sh || !unit(normal, &n))
        return e;
    basis(n, y);
    for (int i = 0; i < ZGI_SH_COUNT; ++i) {
        /* Cosine lobe weight per band. */
        float lobe = i == 0 ? PI_F : (i < 4 ? 2.0f * PI_F / 3.0f : PI_F / 4.0f);
        e = zgi_add(e, zgi_scale(sh->c[i], lobe * y[i]));
    }
    return zgi_v3(fmaxf(e.x, 0), fmaxf(e.y, 0), fmaxf(e.z, 0));
}

static bool axis_ok(uint32_t n, uint32_t max, float origin, float spacing)
{
    return n >= 1 && n <= max && isfinite(origin) && isfinite(spacing) && spacing > 0;
}

static bool layout_ok(uint32_t nx, uint32_t ny, uint32_t nz, struct zgi_vec3 o, struct zgi_vec3 s)
{
    return axis_ok(nx, ZGI_MAX_X, o.x, s.x) && axis_ok(ny, ZGI_MAX_Y, o.y, s.y) &&
           axis_ok(nz, ZGI_MAX_Z, o.z, s.z);
}

bool zgi_grid_valid(const struct zgi_probe_grid *g)
{
    return g && layout_ok(g->nx, g->ny, g->nz, g->origin, g->spacing);
}

static uint32_t probe_count(const struct zgi_probe_grid *g)
{
    return g->nx * g->ny * g->nz;
}

static struct zgi_vec3 probe_pos(const struct zgi_probe_grid *g, uint32_t i)
{
    uint32_t x = i % g->nx, y = i / g->nx % g->ny, z = i / (g->nx * g->ny);
    return zgi_add(g->origin, zgi_mul(g->spacing, zgi_v3((float)x, (float)y, (float)z)));
}

bool zgi_grid_init(struct zgi_probe_grid *g, uint32_t nx, uint32_t ny, uint32_t nz,
                   struct zgi_vec3 origin, struct zgi_vec3 spacing)
{
    if (!g)
        return false;
    memset(g, 0, sizeof *g);
    if (!layout_ok(nx, ny, nz, origin, spacing))
        return false;
    g->nx = nx;
    g->ny = ny;
    g->nz = nz;
    g->origin = origin;
    g->spacing = spacing;
    return true;
}

static void sh_blend(struct zgi_sh9 *into, const struct zgi_sh9 *from, float weight)
{
    for (int i = 0; i < ZGI_SH_COUNT; ++i)
        into->c[i] = zgi_add(into->c[i], zgi_scale(from->c[i], weight));
}

bool zgi_grid_add_sh(struct zgi_probe_grid *g, const struct zgi_sh9 *sh)
{
    if (!zgi_grid_valid(g) || !sh)
        return false;
    for (uint32_t i = 0; i < probe_count(g); ++i)
        sh_blend(&g->probes[i], sh, 1.0f);
    return true;
}

bool zgi_grid_add_point_light(struct zgi_probe_grid *g, struct zgi_vec3 pos,
                              struct zgi_vec3 intensity)
{
    if (!zgi_grid_valid(g) || !finite3(pos) || !color_ok(intensity))
        return false;
    for (uint32_t i = 0; i < probe_count(g); ++i) {
        struct zgi_vec3 to = zgi_sub(pos, probe_pos(g, i)), d;
        if (!unit(to, &d))
            continue; /* a probe inside the lamp has no direction */
        float falloff = 1.0f / fmaxf(zgi_dot(to, to), MIN_DIST2);
        splat(&g->probes[i], d, zgi_scale(intensity, falloff));
    }
    return true;
}

static bool patch_ok(const struct zgi_patch *p)
{
    return p && finite3(p->pos) && color_ok(p->emission) && color_ok(p->albedo) &&
           p->albedo.x <= 1 && p->albedo.y <= 1 && p->albedo.z <= 1 && isfinite(p->area_m2) &&
           p->area_m2 > 0;
}

bool zgi_grid_add_patch(struct zgi_probe_grid *g, const struct zgi_patch *patch,
                        struct zgi_vec3 incident)
{
    struct zgi_vec3 n;
    if (!zgi_grid_valid(g) || !patch_ok(patch) || !color_ok(incident) || !unit(patch->normal, &n))
        return false;
    struct zgi_vec3 radiance = zgi_add(patch->emission,
                                       zgi_scale(zgi_mul(patch->albedo, incident), 1.0f / PI_F));
    for (uint32_t i = 0; i < probe_count(g); ++i) {
        struct zgi_vec3 to = zgi_sub(patch->pos, probe_pos(g, i)), d;
        if (!unit(to, &d))
            continue;
        float facing = -zgi_dot(n, d);
        if (facing <= 0)
            continue;
        /* The area term bounds the result as a probe nears the surface. */
        float solid = patch->area_m2 * facing / (zgi_dot(to, to) + patch->area_m2 / PI_F);
        splat(&g->probes[i], d, zgi_scale(radiance, solid));
    }
    return true;
}

struct cell {
    uint32_t lo, hi;
    float t;
};

static struct cell locate(float pos, float origin, float spacing, uint32_t n)
{
    float u = fminf(fmaxf((pos - origin) / spacing, 0.0f), (float)(n - 1));
    uint32_t lo = (uint32_t)u;
    return (struct cell){lo, lo + 1 < n ? lo + 1 : lo, u - (float)lo};
}

bool zgi_grid_sample(const struct zgi_probe_grid *g, struct zgi_vec3 pos, struct zgi_sh9 *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!zgi_grid_valid(g) || !finite3(pos))
        return false;
    struct cell x = locate(pos.x, g->origin.x, g->spacing.x, g->nx);
    struct cell y = locate(pos.y, g->origin.y, g->spacing.y, g->ny);
    struct cell z = locate(pos.z, g->origin.z, g->spacing.z, g->nz);
    for (int k = 0; k < 8; ++k) {
        uint32_t ix = k & 1 ? x.hi : x.lo, iy = k & 2 ? y.hi : y.lo, iz = k & 4 ? z.hi : z.lo;
        float w = (k & 1 ? x.t : 1 - x.t) * (k & 2 ? y.t : 1 - y.t) * (k & 4 ? z.t : 1 - z.t);
        sh_blend(out, &g->probes[ix + g->nx * (iy + g->ny * iz)], w);
    }
    return true;
}
