/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcoinpush/zcoinpush.h"
#include <string.h>

#define ZCP_READY 0x5a435031u
#define ZCP_SUBSTEPS 4
#define ZCP_ITERATIONS 6
#define ZCP_GRAVITY 9.81f
#define ZCP_RESTITUTION 0.18f
#define ZCP_FRICTION 0.45f
#define ZCP_PEG_RADIUS 0.006f
#define ZCP_SLIDE_STEP 0.0012f /* overhang slide per pass */
#define ZCP_PI 3.14159265f

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

/* Per-substep working data; lives on the stack. */
struct zcp_work {
    float prev[ZCP_MAX_COINS][3];
    float face_z;
    float fall[ZCP_MAX_COINS];       /* vy before contacts */
    float carry[ZCP_MAX_COINS][2];   /* x,z velocity of the support */
    uint8_t support[ZCP_MAX_COINS];
};

/* Newton square root: identical on every compiler and needs no libm. */
static float zcp_sqrt(float v)
{
    if (!(v > 0.0f))
        return 0.0f;
    float g = v > 1.0f ? v : 1.0f;
    for (int i = 0; i < 24; ++i) {
        float n = 0.5f * (g + v / g);
        if (!(n < g))
            break;
        g = n;
    }
    return g;
}

static float zcp_clamp(float v, float lo, float hi)
{ return v < lo ? lo : (v > hi ? hi : v); }

static float zcp_abs(float v) { return v < 0.0f ? -v : v; }

static float zcp_pusher_at(float phase)
{
    float t = phase < 0.5f ? 2.0f * phase : 2.0f - 2.0f * phase;
    float s = t * t * (3.0f - 2.0f * t);
    return ZCP_PUSHER_MIN_Z + (ZCP_PUSHER_MAX_Z - ZCP_PUSHER_MIN_Z) * s;
}

static int zcp_ready(const struct zcp_machine *m)
{ return m != 0 && m->ready == ZCP_READY; }

int zcp_init(struct zcp_machine *m, float pusher_hz)
{
    if (m == 0)
        return 0;
    memset(m, 0, sizeof *m);
    if (!(pusher_hz >= ZCP_MIN_HZ && pusher_hz <= ZCP_MAX_HZ))
        return 0;
    m->pusher_hz = pusher_hz;
    m->pusher_z = ZCP_PUSHER_MIN_Z;
    m->ready = ZCP_READY;
    return 1;
}

static void zcp_place(struct zcp_coin *c, float x, float y, float z)
{
    *c = (struct zcp_coin){.pos = {x, y, z},
                           .radius = ZCP_COIN_RADIUS,
                           .thickness = ZCP_COIN_THICKNESS,
                           .active = 1,
                           .state = ZCP_RESTING};
}

/* splitmix64 mapped to [-1, 1). */
static float zcp_noise(uint64_t *s)
{
    uint64_t z = (*s += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    z ^= z >> 31;
    return (float)(uint32_t)(z >> 40) / 8388608.0f - 1.0f;
}

int zcp_seed_bed(struct zcp_machine *m, uint64_t seed, uint32_t count)
{
    if (!zcp_ready(m) || count < ZCP_SEED_MIN || count > ZCP_SEED_MAX) {
        if (m != 0)
            memset(m, 0, sizeof *m);
        return 0;
    }
    float hz = m->pusher_hz;
    if (!zcp_init(m, hz))
        return 0;
    uint32_t shelf = count / 4u;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t k = i < shelf ? i : i - shelf;
        /* Six deck rows span the gap from the extended face to the lip. */
        uint32_t cols = i < shelf ? 11u : (count - shelf + 5u) / 6u;
        float x = 0.052f * ((float)(k % cols) - 0.5f * (float)(cols - 1u));
        float z = i < shelf ? 0.026f + 0.050f * (float)(k / cols)
                            : 0.538f - 0.0497f * (float)(k / cols);
        float y = (i < shelf ? ZCP_SHELF_Y : 0.0f) + 0.5f * ZCP_COIN_THICKNESS;
        x += 0.0015f * zcp_noise(&seed);
        z += 0.0008f * zcp_noise(&seed);
        zcp_place(&m->coins[i], x, y, z);
        m->coins[i].spin_yaw = ZCP_PI * zcp_noise(&seed);
    }
    return 1;
}

/* Queue simultaneous drops above intersecting discs in the chute. */
static float zcp_drop_height(const struct zcp_machine *m, float x)
{
    float y = ZCP_CHUTE_Y;
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        const struct zcp_coin *c = &m->coins[i];
        float dx = x - c->pos[0], dz = ZCP_CHUTE_Z - c->pos[2];
        float reach = c->radius + ZCP_COIN_RADIUS;
        if (c->active && dx * dx + dz * dz < reach * reach) {
            float next = c->pos[1] + ZCP_COIN_THICKNESS + 0.001f;
            if (next > y)
                y = next;
        }
    }
    return y;
}

int zcp_insert_coin(struct zcp_machine *m, float slot_x, uint32_t *out_index)
{
    if (out_index != 0)
        *out_index = 0;
    if (!zcp_ready(m) ||
        !(slot_x >= -ZCP_SLOT_LIMIT && slot_x <= ZCP_SLOT_LIMIT))
        return 0;
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        struct zcp_coin *c = &m->coins[i];
        if (c->active)
            continue;
        zcp_place(c, slot_x, zcp_drop_height(m, slot_x), ZCP_CHUTE_Z);
        c->state = ZCP_FALLING;
        c->vel[1] = -0.2f;
        c->vel[2] = 0.08f; /* the chute is angled toward the player */
        if (out_index != 0)
            *out_index = i;
        return 1;
    }
    return 0;
}

static void zcp_integrate(struct zcp_machine *m, struct zcp_work *w, float h)
{
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        struct zcp_coin *c = &m->coins[i];
        w->support[i] = 0;
        w->carry[i][0] = w->carry[i][1] = 0.0f;
        if (!c->active)
            continue;
        c->vel[1] -= ZCP_GRAVITY * h;
        w->fall[i] = c->vel[1];
        for (int a = 0; a < 3; ++a) {
            w->prev[i][a] = c->pos[a];
            c->pos[a] += zcp_clamp(c->vel[a], -4.0f, 4.0f) * h;
        }
    }
}

/* Two staggered peg rows in the X-Y plane behind the drop chute. */
static void zcp_pegs(struct zcp_coin *c, uint32_t index)
{
    if (c->pos[2] > 0.10f || c->pos[1] < 0.12f)
        return;
    float reach = ZCP_PEG_RADIUS + c->radius;
    for (int p = 0; p < 13; ++p) {
        float px = p < 7 ? -0.24f + 0.08f * (float)p
                         : -0.20f + 0.08f * (float)(p - 7);
        float dx = c->pos[0] - px;
        float dy = c->pos[1] - (p < 7 ? 0.32f : 0.23f);
        if (zcp_abs(dx) < 0.003f) /* never balance on a crown */
            dx = (index & 1u) ? 0.003f : -0.003f;
        float d2 = dx * dx + dy * dy;
        if (d2 >= reach * reach)
            continue;
        float d = zcp_sqrt(d2);
        float nx = dx / d, ny = dy / d;
        c->pos[0] = px + nx * reach;
        c->pos[1] += ny * (reach - d);
        float vn = c->vel[0] * nx + c->vel[1] * ny;
        if (vn < 0.0f) {
            c->vel[0] -= (1.0f + ZCP_RESTITUTION) * vn * nx;
            c->vel[1] -= (1.0f + ZCP_RESTITUTION) * vn * ny;
        }
        c->tilt_roll = zcp_clamp(c->tilt_roll + 0.3f * nx, -0.6f, 0.6f);
    }
}

/* Coin `u` was above coin `l`: rest on it, carried by its motion. */
static void zcp_stack(struct zcp_machine *m, struct zcp_work *w, float h,
                      uint32_t u, uint32_t l)
{
    struct zcp_coin *up = &m->coins[u];
    const struct zcp_coin *lo = &m->coins[l];
    up->pos[1] = lo->pos[1] + 0.5f * (up->thickness + lo->thickness);
    w->support[u] = 1;
    w->carry[u][0] = (lo->pos[0] - w->prev[l][0]) / h;
    w->carry[u][1] = (lo->pos[2] - w->prev[l][2]) / h;
    float k = 0.25f / up->radius;
    up->tilt_roll = zcp_clamp(k * (up->pos[0] - lo->pos[0]), -0.25f, 0.25f);
    up->tilt_pitch = zcp_clamp(k * (up->pos[2] - lo->pos[2]), -0.25f, 0.25f);
}

static void zcp_separate(struct zcp_coin *a, struct zcp_coin *b, float dx,
                         float dz, float d2, float limit)
{
    float d = zcp_sqrt(d2);
    float nx = d > 1e-6f ? dx / d : 1.0f;
    float nz = d > 1e-6f ? dz / d : 0.0f;
    float half = 0.5f * (a->radius + b->radius - d);
    half = half > limit ? limit : half;
    a->pos[0] -= nx * half;
    a->pos[2] -= nz * half;
    b->pos[0] += nx * half;
    b->pos[2] += nz * half;
}

static void zcp_pair(struct zcp_machine *m, struct zcp_work *w, float h,
                     uint32_t i, uint32_t j)
{
    struct zcp_coin *a = &m->coins[i], *b = &m->coins[j];
    float dx = b->pos[0] - a->pos[0], dz = b->pos[2] - a->pos[2];
    float reach = a->radius + b->radius;
    float d2 = dx * dx + dz * dz;
    if (d2 >= reach * reach)
        return;
    float t = 0.5f * (a->thickness + b->thickness);
    float was = w->prev[j][1] - w->prev[i][1];
    float now = b->pos[1] - a->pos[1];
    int from_above = zcp_abs(was) >= 0.9f * t &&
                     (was > 0.0f ? now : -now) < t;
    /* Hold vertical contact while an unsupported overhang slides clear. */
    if (from_above) {
        if (d2 >= 0.25f * reach * reach)
            zcp_separate(a, b, dx, dz, d2, ZCP_SLIDE_STEP);
        zcp_stack(m, w, h, was > 0.0f ? j : i, was > 0.0f ? i : j);
        return;
    }
    if (zcp_abs(now) < t)
        zcp_separate(a, b, dx, dz, d2, reach);
}

/* Clearing the shelf edge is positional. Only the moving face adds speed. */
static void zcp_face(const struct zcp_machine *m, struct zcp_work *w,
                     struct zcp_coin *c, uint32_t i)
{
    c->pos[2] = m->pusher_z + c->radius;
    float start = (m->pusher_vel < 0.0f ? m->pusher_z : w->face_z) + c->radius;
    if (w->prev[i][2] < start)
        w->prev[i][2] = start;
}

/* Shelf, pusher face, walls and deck for one coin. */
static void zcp_bounds(struct zcp_machine *m, struct zcp_work *w, uint32_t i)
{
    struct zcp_coin *c = &m->coins[i];
    float half = 0.5f * c->thickness;
    float side = ZCP_HALF_WIDTH - c->radius;
    float was_y = w->prev[i][1];
    if (c->pos[2] < ZCP_GUTTER_Z)
        c->pos[0] = zcp_clamp(c->pos[0], -side, side);
    if (c->pos[2] < c->radius)
        c->pos[2] = c->radius; /* back wall scrapes the retracting shelf */
    if (was_y >= ZCP_SHELF_Y + half - 0.002f) {
        if (c->pos[2] <= m->pusher_z && c->pos[1] <= ZCP_SHELF_Y + half) {
            c->pos[1] = ZCP_SHELF_Y + half;
            w->support[i] = 1;
            w->carry[i][0] = 0.0f;
            w->carry[i][1] = m->pusher_vel;
        }
    } else if (c->pos[1] < ZCP_SHELF_Y && c->pos[2] < m->pusher_z + c->radius) {
        zcp_face(m, w, c, i);
    }
    if (c->pos[2] <= ZCP_LIP_Z && zcp_abs(c->pos[0]) <= ZCP_HALF_WIDTH &&
        was_y >= half - 0.002f && c->pos[1] <= half) {
        c->pos[1] = half;
        w->support[i] = 1;
        w->carry[i][0] = w->carry[i][1] = 0.0f;
    }
}

static void zcp_solve(struct zcp_machine *m, struct zcp_work *w, float h)
{
    for (int it = 0; it < ZCP_ITERATIONS; ++it) {
        for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
            if (!m->coins[i].active)
                continue;
            for (uint32_t j = i + 1u; j < ZCP_MAX_COINS; ++j)
                if (m->coins[j].active)
                    zcp_pair(m, w, h, i, j);
        }
        for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i)
            if (m->coins[i].active)
                zcp_bounds(m, w, i);
    }
}

/* Coulomb friction toward the support velocity, plus yaw from the slip. */
static void zcp_friction(struct zcp_coin *c, const float carry[2], float h)
{
    float sx = c->vel[0] - carry[0], sz = c->vel[2] - carry[1];
    float slip = zcp_sqrt(sx * sx + sz * sz);
    float limit = ZCP_FRICTION * ZCP_GRAVITY * h;
    float keep = slip > limit ? (slip - limit) / slip : 0.0f;
    c->vel[0] = carry[0] + sx * keep;
    c->vel[2] = carry[1] + sz * keep;
    float yaw = c->spin_yaw + 0.5f * sx * h / c->radius;
    yaw -= yaw > ZCP_PI ? 2.0f * ZCP_PI : 0.0f;
    yaw += yaw < -ZCP_PI ? 2.0f * ZCP_PI : 0.0f;
    c->spin_yaw = yaw;
}

static void zcp_velocity(struct zcp_coin *c, const struct zcp_work *w,
                         uint32_t i, float h)
{
    for (int a = 0; a < 3; ++a)
        c->vel[a] = zcp_clamp((c->pos[a] - w->prev[i][a]) / h, -4.0f, 4.0f);
    if (!w->support[i]) {
        c->state = ZCP_FALLING;
        if (c->pos[2] > ZCP_LIP_Z) /* tips over the ledge */
            c->tilt_pitch = zcp_clamp(c->tilt_pitch + 6.0f * h, -1.4f, 1.4f);
        return;
    }
    c->state = ZCP_RESTING;
    c->vel[1] = w->fall[i] < -0.25f ? -ZCP_RESTITUTION * w->fall[i] : 0.0f;
    c->tilt_pitch *= 1.0f - 8.0f * h;
    c->tilt_roll *= 1.0f - 8.0f * h;
    zcp_friction(c, w->carry[i], h);
}

static void zcp_retire(struct zcp_machine *m, struct zcp_coin *c)
{
    if (c->pos[1] > -0.03f)
        return;
    if (c->pos[2] > ZCP_LIP_Z) {
        c->state = ZCP_CHUTE_WON;
        m->coins_won += 1u;
        m->score += ZCP_WIN_SCORE;
    } else {
        c->state = ZCP_SIDE_LOST;
        m->coins_lost += 1u;
    }
    c->active = 0;
}

static void zcp_substep(struct zcp_machine *m, float h)
{
    struct zcp_work w;
    float phase = m->phase + m->pusher_hz * h;
    if (phase >= 1.0f)
        phase -= 1.0f;
    float z = zcp_pusher_at(phase);
    w.face_z = m->pusher_z;
    m->pusher_vel = (z - m->pusher_z) / h;
    m->pusher_z = z;
    m->phase = phase;
    zcp_integrate(m, &w, h);
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i)
        if (m->coins[i].active)
            zcp_pegs(&m->coins[i], i);
    zcp_solve(m, &w, h);
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        if (!m->coins[i].active)
            continue;
        zcp_velocity(&m->coins[i], &w, i, h);
        zcp_retire(m, &m->coins[i]);
    }
}

int zcp_step(struct zcp_machine *m, float dt)
{
    if (!zcp_ready(m) || !(dt > 0.0f && dt <= ZCP_MAX_DT))
        return 0;
    if (dt < 1e-12f) /* below position resolution; avoid underflow in h */
        return 1;
    for (int s = 0; s < ZCP_SUBSTEPS; ++s)
        zcp_substep(m, dt / (float)ZCP_SUBSTEPS);
    return 1;
}

static uint64_t zcp_mix(uint64_t d, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        d = (d ^ (uint8_t)(v >> (8 * i))) * UINT64_C(1099511628211);
    return d;
}

uint64_t zcp_digest(const struct zcp_machine *m)
{
    if (!zcp_ready(m))
        return 0;
    uint64_t d = UINT64_C(14695981039346656037);
    d = zcp_mix(d, m->coins_won);
    d = zcp_mix(d, m->coins_lost);
    d = zcp_mix(d, m->score);
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        const struct zcp_coin *c = &m->coins[i];
        d = zcp_mix(d, (uint32_t)c->active | ((uint32_t)c->state << 8));
        for (int a = 0; a < 3; ++a)
            d = zcp_mix(d, (uint32_t)(int32_t)(c->pos[a] * 10000.0f));
    }
    return d;
}
