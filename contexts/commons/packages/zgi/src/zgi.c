/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: vector helpers, filmic tone curve and probe grid replay digest. */
#include "zgi/zgi.h"

#include <math.h>
#include <stddef.h>

struct zgi_vec3 zgi_v3(float x, float y, float z)
{
    return (struct zgi_vec3){x, y, z};
}

struct zgi_vec3 zgi_add(struct zgi_vec3 a, struct zgi_vec3 b)
{
    return zgi_v3(a.x + b.x, a.y + b.y, a.z + b.z);
}

struct zgi_vec3 zgi_sub(struct zgi_vec3 a, struct zgi_vec3 b)
{
    return zgi_v3(a.x - b.x, a.y - b.y, a.z - b.z);
}

struct zgi_vec3 zgi_mul(struct zgi_vec3 a, struct zgi_vec3 b)
{
    return zgi_v3(a.x * b.x, a.y * b.y, a.z * b.z);
}

struct zgi_vec3 zgi_scale(struct zgi_vec3 a, float s)
{
    return zgi_v3(a.x * s, a.y * s, a.z * s);
}

float zgi_dot(struct zgi_vec3 a, struct zgi_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static float filmic(float x)
{
    if (!(x > 0))
        return 0.0f;
    /* Double keeps rounding noise from reversing neighboring floats. */
    double d = (double)fminf(x, 1e6f);
    double y = d * (2.43 * d + 0.029) / (d * (2.43 * d + 0.59) + 0.14);
    return fminf((float)y, 0x1.fffffep-1f);
}

struct zgi_vec3 zgi_tonemap_aces(struct zgi_vec3 hdr)
{
    return zgi_v3(filmic(hdr.x), filmic(hdr.y), filmic(hdr.z));
}

static uint64_t hash_word(uint64_t h, uint32_t word)
{
    for (int i = 0; i < 4; ++i) {
        h ^= (word >> (8 * i)) & 0xffu;
        h *= 0x100000001b3u;
    }
    return h;
}

/* Signed ten-thousandths, saturated; NaN takes the minimum. */
static uint64_t hash_float(uint64_t h, float v)
{
    double q = (double)v * 10000.0;
    int32_t n = INT32_MIN;
    if (q >= 2147483647.0)
        n = INT32_MAX;
    else if (q > -2147483648.0)
        n = (int32_t)lround(q);
    return hash_word(h, (uint32_t)n);
}

static uint64_t hash_vec(uint64_t h, struct zgi_vec3 v)
{
    return hash_float(hash_float(hash_float(h, v.x), v.y), v.z);
}

uint64_t zgi_digest(const struct zgi_probe_grid *g)
{
    if (!zgi_grid_valid(g))
        return 0;
    uint64_t h = 0xcbf29ce484222325u;
    h = hash_word(hash_word(hash_word(h, g->nx), g->ny), g->nz);
    h = hash_vec(hash_vec(h, g->origin), g->spacing);
    for (uint32_t i = 0; i < g->nx * g->ny * g->nz; ++i)
        for (int k = 0; k < ZGI_SH_COUNT; ++k)
            h = hash_vec(h, g->probes[i].c[k]);
    return h;
}
