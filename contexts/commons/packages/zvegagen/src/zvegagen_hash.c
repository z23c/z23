/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen_internal.h"

#include <math.h>
#include <string.h>

uint64_t zvg_splitmix64(uint64_t *state)
{
    uint64_t z;
    if (!state) return 0;
    *state += UINT64_C(0x9E3779B97F4A7C15);
    z = *state;
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

uint64_t zvg_fnv_init(void)
{
    return UINT64_C(14695981039346656037);
}

uint64_t zvg_fnv_mem(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    size_t i;
    if (!b) return h;
    for (i = 0; i < n; i++)
        h = (h ^ b[i]) * UINT64_C(1099511628211);
    return h;
}

uint64_t zvg_fnv_u32(uint64_t h, uint32_t v)
{
    return zvg_fnv_mem(h, &v, sizeof v);
}

uint64_t zvg_fnv_u64(uint64_t h, uint64_t v)
{
    return zvg_fnv_mem(h, &v, sizeof v);
}

void zvg_draws(uint64_t seed, uint32_t ix, uint32_t iz, uint32_t si,
               uint64_t out[4])
{
    uint64_t s = seed + UINT64_C(0x9E3779B97F4A7C15);
    uint32_t i;
    s ^= (uint64_t)ix << 1;
    s ^= (uint64_t)iz << 33;
    s ^= (uint64_t)(si + 1u) * UINT64_C(0xD1B54A32D192ED03);
    for (i = 0; i < 4u; i++)
        out[i] = zvg_splitmix64(&s);
}

float zvg_add(float a, float b)
{
    volatile float r = a + b;
    return r;
}

float zvg_mul(float a, float b)
{
    volatile float r = a * b;
    return r;
}

float zvg_unit(uint64_t x)
{
    return (float)(x >> 40) * (1.0f / 16777216.0f);
}

float zvg_phase(float x, float z)
{
    float t = zvg_mul(zvg_add(x, z), 0.35f);
    float w = t - floorf(t);
    if (w < 0.f) w = zvg_add(w, 1.f);
    return zvg_mul(w, 6.283185307179586f);
}

uint64_t zvg_digest(uint64_t seed, const struct zvg_instance *v, uint32_t n,
                    const struct zvg_report *report)
{
    uint64_t h = zvg_fnv_init();
    uint32_t i;
    h = zvg_fnv_u64(h, seed);
    h = zvg_fnv_u32(h, n);
    for (i = 0; i < n; i++)
        h = zvg_fnv_mem(h, &v[i], sizeof v[i]);
    h = zvg_fnv_mem(h, report->by_species, sizeof report->by_species);
    h = zvg_fnv_mem(h, report->by_kind, sizeof report->by_kind);
    return h;
}

static int zvg_wind_num(float x)
{
    if (x != x) return ZVG_ERR_NAN;
    if (x > 1.0e20f || x < -1.0e20f) return ZVG_ERR_OVERFLOW;
    return ZVG_OK;
}

static int zvg_wind_fields(const struct zvg_instance *inst,
                           const struct zvg_wind *wind)
{
    int st = zvg_wind_num(inst->scale);
    if (st) return st;
    st = zvg_wind_num(inst->stiffness);
    if (st) return st;
    st = zvg_wind_num(inst->gust_phase);
    if (st) return st;
    st = zvg_wind_num(wind->dir_x);
    if (st) return st;
    st = zvg_wind_num(wind->dir_z);
    if (st) return st;
    st = zvg_wind_num(wind->gust);
    if (st) return st;
    st = zvg_wind_num(wind->time);
    if (st) return st;
    if (inst->scale < 0.f || wind->gust < 0.f) return ZVG_ERR_RANGE;
    if (inst->stiffness < 0.f || inst->stiffness > 1.f) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static void zvg_bend_set(struct zvg_bend *bend, float x, float y, float z)
{
    bend->x = x;
    bend->y = y;
    bend->z = z;
}

static float zvg_wave(float time, float phase)
{
    float s = sinf(zvg_add(time, phase));
    return zvg_add(0.5f, zvg_mul(0.5f, s));
}

int zvg_wind_bend(const struct zvg_instance *inst, const struct zvg_wind *wind,
                  struct zvg_bend *bend)
{
    int st;
    float m, rx, rz, len, nx, nz, amp, bx, bz;
    if (!inst || !wind || !bend) return ZVG_ERR_NULL;
    st = zvg_wind_fields(inst, wind);
    if (st) return st;
    m = fmaxf(fabsf(wind->dir_x), fabsf(wind->dir_z));
    if (wind->gust == 0.f || inst->stiffness == 1.f || m == 0.f) {
        zvg_bend_set(bend, 0.f, 0.f, 0.f);
        return ZVG_OK;
    }
    rx = wind->dir_x / m;
    rz = wind->dir_z / m;
    len = sqrtf(zvg_add(zvg_mul(rx, rx), zvg_mul(rz, rz)));
    nx = rx / len;
    nz = rz / len;
    amp = zvg_mul(1.f - inst->stiffness, inst->scale);
    amp = zvg_mul(amp, wind->gust);
    amp = zvg_mul(amp, zvg_wave(wind->time, inst->gust_phase));
    if (!isfinite(amp)) return ZVG_ERR_OVERFLOW;
    bx = zvg_mul(nx, amp);
    bz = zvg_mul(nz, amp);
    if (!isfinite(bx) || !isfinite(bz)) return ZVG_ERR_OVERFLOW;
    zvg_bend_set(bend, bx, 0.f, bz);
    return ZVG_OK;
}
