/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvd_internal.h"

#include <math.h>
#include <string.h>

uint64_t zvd_i_isqrt(uint64_t x)
{
    uint64_t op = x;
    uint64_t res = 0;
    uint64_t one = UINT64_C(1) << 62;
    while (one > op)
        one >>= 2;
    while (one != 0) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return res;
}

bool zvd_i_vec_ok(struct zvd_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool zvd_i_um(double metres, int64_t *out)
{
    volatile double scaled;
    volatile double bias;
    volatile double rounded;
    if (!out || !isfinite(metres) || metres > 10000.0 || metres < -10000.0)
        return false;
    scaled = metres * 1000000.0;
    bias = 0.5;
    if (scaled < 0.0)
        bias = -0.5;
    rounded = scaled + bias;
    *out = (int64_t)rounded;
    return true;
}

bool zvd_i_um3(struct zvd_vec3 p, int64_t *x, int64_t *y, int64_t *z)
{
    if (!x || !y || !z || !zvd_i_vec_ok(p))
        return false;
    if (!zvd_i_um(p.x, x) || !zvd_i_um(p.y, y) || !zvd_i_um(p.z, z))
        return false;
    return true;
}

bool zvd_i_unit(struct zvd_vec3 n, int32_t *x, int32_t *y, int32_t *z)
{
    double ax, ay, az, m;
    volatile double ix, iy, iz, sx, sy, sz;
    int64_t qx, qy, qz;
    uint64_t len;
    if (!x || !y || !z || !zvd_i_vec_ok(n))
        return false;
    ax = n.x < 0.0 ? -n.x : n.x;
    ay = n.y < 0.0 ? -n.y : n.y;
    az = n.z < 0.0 ? -n.z : n.z;
    m = ax;
    if (ay > m)
        m = ay;
    if (az > m)
        m = az;
    if (!(m > 0.0))
        return false;
    ix = n.x / m;
    iy = n.y / m;
    iz = n.z / m;
    sx = ix * 1000000.0;
    sy = iy * 1000000.0;
    sz = iz * 1000000.0;
    qx = (int64_t)sx;
    qy = (int64_t)sy;
    qz = (int64_t)sz;
    len = zvd_i_isqrt((uint64_t)(qx * qx + qy * qy + qz * qz));
    if (len == 0)
        return false;
    *x = (int32_t)(qx * 1000000 / (int64_t)len);
    *y = (int32_t)(qy * 1000000 / (int64_t)len);
    *z = (int32_t)(qz * 1000000 / (int64_t)len);
    return true;
}

static int64_t clamp_mm(int64_t um)
{
    int64_t mm = um / 1000;
    if (mm > 20000)
        return 20000;
    if (mm < -20000)
        return -20000;
    return mm;
}

int64_t zvd_i_weight(const struct zvd_zone_store *s, int64_t x, int64_t y, int64_t z,
                     int32_t nx, int32_t ny, int32_t nz)
{
    int64_t dx, dy, dz, radius, d2, r2, t, spatial, align, gain;
    if (!s)
        return 0;
    dx = clamp_mm(x - s->cx);
    dy = clamp_mm(y - s->cy);
    dz = clamp_mm(z - s->cz);
    radius = s->radius_um / 1000;
    d2 = dx * dx + dy * dy + dz * dz;
    r2 = radius * radius;
    if (radius <= 0 || d2 >= r2)
        return 0;
    t = (r2 - d2) / 64;
    if (t < 1)
        t = 1;
    spatial = t * t;
    align = ((int64_t)s->ix * nx + (int64_t)s->iy * ny + (int64_t)s->iz * nz) / 1000000;
    if (align < -1000000)
        align = -1000000;
    if (align > 1000000)
        align = 1000000;
    gain = align + 1000000;
    if (gain < 250000)
        gain = 250000;
    return (spatial >> 10) * (gain >> 10);
}

int64_t zvd_i_damage_ppm(const struct zvd_zone_store *s)
{
    if (!s || s->capacity_mJ <= 0 || s->absorbed_mJ <= 0)
        return 0;
    if (s->absorbed_mJ >= s->capacity_mJ)
        return 1000000;
    return s->absorbed_mJ * 1000000 / s->capacity_mJ;
}

int64_t zvd_i_crush_um(const struct zvd_zone_store *s)
{
    if (!s || s->capacity_mJ <= 0 || s->absorbed_mJ <= 0)
        return 0;
    if (s->absorbed_mJ >= s->capacity_mJ)
        return s->max_crush_um;
    return (int64_t)s->max_crush_um * s->absorbed_mJ / s->capacity_mJ;
}

double zvd_i_ppm(int64_t ppm)
{
    if (ppm < 0)
        ppm = 0;
    if (ppm > 1000000)
        ppm = 1000000;
    return (double)ppm / 1000000.0;
}

static enum zvd_door_state door_state(int64_t ppm)
{
    if (ppm < 80000)
        return ZVD_DOOR_INTACT;
    if (ppm < 550000)
        return ZVD_DOOR_JAMMED;
    return ZVD_DOOR_DETACHED;
}

static void publish_wheel(struct zvd_mechanics *m, int index, int64_t ppm)
{
    if (ppm >= 820000) {
        m->wheel_detached[index] = true;
        m->corner_integrity[index] = 0.0;
        m->wheel_wobble[index] = 0.35;
        return;
    }
    m->wheel_detached[index] = false;
    m->corner_integrity[index] = zvd_i_ppm(1000000 - ppm);
    m->wheel_wobble[index] = zvd_i_ppm(ppm * 180 / 1000);
}

static void publish_thermal(struct zvd_mechanics *m, int64_t radiator, int64_t fuel)
{
    int64_t thermal = 0;
    int64_t fire;
    if (radiator > 900000)
        thermal = (radiator - 900000) * 5;
    fire = fuel / 2 + thermal;
    if (fire > 1000000)
        fire = 1000000;
    if (fire < 0)
        fire = 0;
    m->fire_risk = zvd_i_ppm(fire);
    m->engine_stalled = radiator >= 900000 || fire >= 850000;
}

static void publish_power(struct zvd_mechanics *m, int64_t radiator)
{
    int64_t span;
    if (radiator <= 80000) {
        m->engine_power_scale = 1.0;
        m->overheat_per_s = 0.0;
    } else {
        span = radiator - 80000;
        if (span > 920000)
            span = 920000;
        m->engine_power_scale = zvd_i_ppm(1000000 - span * 900000 / 920000);
        m->overheat_per_s = (double)(radiator * 5) / 1000000.0;
    }
    if (radiator <= 220000)
        m->smoke_intensity = 0.0;
    else
        m->smoke_intensity = zvd_i_ppm((radiator - 220000) * 1000000 / 780000);
}

void zvd_i_publish(struct zvd_vehicle *v)
{
    int i;
    int64_t front, fender, radiator, rear, under, fuel, left, right;
    if (!v)
        return;
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        v->zone[i].max_crush_m = (double)v->store[i].max_crush_um / 1000000.0;
        v->zone[i].crush_m = (double)zvd_i_crush_um(&v->store[i]) / 1000000.0;
        v->zone[i].health = zvd_i_ppm(1000000 - zvd_i_damage_ppm(&v->store[i]));
    }
    front = zvd_i_damage_ppm(&v->store[ZVD_ZONE_FRONT]);
    fender = (zvd_i_damage_ppm(&v->store[ZVD_ZONE_FENDER_L]) +
              zvd_i_damage_ppm(&v->store[ZVD_ZONE_FENDER_R])) / 2;
    radiator = front * 4 / 5 + fender / 5;
    rear = zvd_i_damage_ppm(&v->store[ZVD_ZONE_REAR]);
    under = zvd_i_damage_ppm(&v->store[ZVD_ZONE_UNDER]);
    fuel = rear > under ? rear : under;
    publish_thermal(&v->mech, radiator, fuel);
    publish_power(&v->mech, radiator);
    v->mech.door_l = door_state(zvd_i_damage_ppm(&v->store[ZVD_ZONE_DOOR_L]));
    v->mech.door_r = door_state(zvd_i_damage_ppm(&v->store[ZVD_ZONE_DOOR_R]));
    left = zvd_i_crush_um(&v->store[ZVD_ZONE_WHEEL_FL]) +
           zvd_i_crush_um(&v->store[ZVD_ZONE_FENDER_L]) / 2;
    right = zvd_i_crush_um(&v->store[ZVD_ZONE_WHEEL_FR]) +
            zvd_i_crush_um(&v->store[ZVD_ZONE_FENDER_R]) / 2;
    v->mech.steering_pull_rad = (double)(left - right) / 4000000.0;
    for (i = 0; i < ZVD_WHEEL_COUNT; i++)
        publish_wheel(&v->mech, i, zvd_i_damage_ppm(&v->store[ZVD_ZONE_WHEEL_FL + i]));
}

static uint64_t mix_u(uint64_t hash, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        hash ^= (value >> (8 * i)) & 0xffu;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t mix_d(uint64_t hash, double value)
{
    uint64_t bits = 0;
    memcpy(&bits, &value, sizeof bits);
    return mix_u(hash, bits);
}

uint64_t zvd_digest(const struct zvd_vehicle *v)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    int i;
    if (!v)
        return hash;
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        hash = mix_u(hash, (uint64_t)v->store[i].absorbed_mJ);
        hash = mix_d(hash, v->zone[i].crush_m);
        hash = mix_d(hash, v->zone[i].health);
        if (i < ZVD_WHEEL_COUNT) {
            hash = mix_d(hash, v->mech.wheel_wobble[i]);
            hash = mix_d(hash, v->mech.corner_integrity[i]);
            hash = mix_u(hash, (uint64_t)v->mech.wheel_detached[i]);
        }
    }
    hash = mix_d(hash, v->mech.engine_power_scale);
    hash = mix_d(hash, v->mech.overheat_per_s);
    hash = mix_d(hash, v->mech.steering_pull_rad);
    hash = mix_d(hash, v->mech.smoke_intensity);
    hash = mix_d(hash, v->mech.fire_risk);
    hash = mix_u(hash, (uint64_t)v->mech.door_l);
    hash = mix_u(hash, (uint64_t)v->mech.door_r);
    hash = mix_u(hash, (uint64_t)v->mech.engine_stalled);
    return hash;
}
