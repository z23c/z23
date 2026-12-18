/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcoinpush/zcoinpush.h"
#include <inttypes.h>
#include <math.h>
#include <float.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c)                                                  \
    do {                                                          \
        if (!(c)) {                                               \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c);  \
            return 1;                                             \
        }                                                         \
    } while (0)

#define DT (1.0f / 60.0f)

static int all_zero(const struct zcp_machine *m)
{
    static const struct zcp_machine zero;
    return memcmp(m, &zero, sizeof zero) == 0;
}

static int finite(float v)
{
    return v - v == 0.0f;
}

/* Finite, inside the walls, and never below a floor it should stand on. */
static int coins_sane(const struct zcp_machine *m)
{
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        const struct zcp_coin *c = &m->coins[i];
        if (!c->active)
            continue;
        for (int a = 0; a < 3; ++a)
            CHECK(finite(c->pos[a]) && finite(c->vel[a]));
        CHECK(finite(c->tilt_pitch) && finite(c->tilt_roll));
        CHECK(finite(c->spin_yaw));
        CHECK(c->pos[2] >= c->radius - 0.001f);
        if (c->pos[2] < ZCP_GUTTER_Z)
            CHECK(c->pos[0] >= -0.277f && c->pos[0] <= 0.277f);
        if (c->pos[2] <= ZCP_LIP_Z && c->pos[0] >= -0.30f && c->pos[0] <= 0.30f)
            CHECK(c->pos[1] >= 0.5f * c->thickness - 0.001f);
    }
    return 0;
}

/* Deepest overlap of coins sharing height, as a fraction of the diameter. */
static float worst_overlap(const struct zcp_machine *m)
{
    float worst = 0.0f;
    const float dia = 2.0f * ZCP_COIN_RADIUS;
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        for (uint32_t j = i + 1u; j < ZCP_MAX_COINS; ++j) {
            const struct zcp_coin *a = &m->coins[i], *b = &m->coins[j];
            float dx = a->pos[0] - b->pos[0], dz = a->pos[2] - b->pos[2];
            float dy = a->pos[1] - b->pos[1];
            float d2 = dx * dx + dz * dz;
            if (!a->active || !b->active || d2 >= dia * dia)
                continue;
            if (dy > 0.95f * ZCP_COIN_THICKNESS ||
                dy < -0.95f * ZCP_COIN_THICKNESS)
                continue;
            /* depth from squares: 1 - d2/D^2 is about 2 * depth/D */
            float depth = 0.5f * (1.0f - d2 / (dia * dia));
            worst = depth > worst ? depth : worst;
        }
    }
    return worst;
}

static int test_rejects(void)
{
    static struct zcp_machine m, before;
    const float nan = NAN, inf = INFINITY;
    CHECK(!zcp_init(0, 0.5f));
    memset(&m, 0xff, sizeof m);
    CHECK(!zcp_init(&m, nan) && all_zero(&m));
    CHECK(!zcp_init(&m, 5.0f) && all_zero(&m));
    CHECK(!zcp_step(&m, DT) && zcp_digest(&m) == 0);
    CHECK(zcp_init(&m, 0.5f));
    CHECK(!zcp_seed_bed(&m, 1, ZCP_SEED_MIN - 1u) && all_zero(&m));
    CHECK(zcp_init(&m, 0.5f));
    CHECK(!zcp_seed_bed(&m, 1, ZCP_SEED_MAX + 1u) && all_zero(&m));
    CHECK(zcp_init(&m, 0.5f) && zcp_seed_bed(&m, 1, 48));
    memcpy(&before, &m, sizeof m);
    const float bad_dt[] = {nan, inf, -inf, 0.0f, -DT, 0.02f};
    for (unsigned i = 0; i < sizeof bad_dt / sizeof bad_dt[0]; ++i)
        CHECK(!zcp_step(&m, bad_dt[i]));
    const float bad_x[] = {nan, inf, -inf, 0.241f, -0.241f};
    for (unsigned i = 0; i < sizeof bad_x / sizeof bad_x[0]; ++i) {
        uint32_t index = 99u;
        CHECK(!zcp_insert_coin(&m, bad_x[i], &index) && index == 0u);
    }
    CHECK(memcmp(&m, &before, sizeof m) == 0);
    for (unsigned i = 48; i < ZCP_MAX_COINS; ++i)
        CHECK(zcp_insert_coin(&m, 0.0f, 0));
    CHECK(!zcp_insert_coin(&m, 0.0f, 0)); /* full */
    return 0;
}

/* Gutter loss, ledge payout, a stable stack and an overhang that tips off. */
static int test_states(void)
{
    static struct zcp_machine m;
    const float y = 0.5f * ZCP_COIN_THICKNESS;
    CHECK(zcp_init(&m, 0.5f));
    for (unsigned i = 0; i < 6; ++i)
        CHECK(zcp_insert_coin(&m, 0.0f, 0));
    const float at[6][3] = {
        {0.32f, y, 0.50f}, {0.0f, y, 0.575f},
        {-0.15f, y, 0.45f}, {-0.14f, y + ZCP_COIN_THICKNESS, 0.45f},
        {0.15f, y, 0.45f}, {0.182f, y + ZCP_COIN_THICKNESS, 0.45f}};
    for (unsigned i = 0; i < 6; ++i) {
        memcpy(m.coins[i].pos, at[i], sizeof at[i]);
        memset(m.coins[i].vel, 0, sizeof m.coins[i].vel);
    }
    for (int t = 0; t < 60; ++t)
        CHECK(zcp_step(&m, DT));
    CHECK(m.coins[0].state == ZCP_SIDE_LOST && m.coins_lost == 1u);
    CHECK(m.coins[1].state == ZCP_CHUTE_WON && m.coins_won == 1u);
    CHECK(m.coins[3].pos[1] > y + 0.9f * ZCP_COIN_THICKNESS);
    CHECK(m.coins[3].tilt_roll > 0.0f);
    CHECK(m.coins[5].pos[1] < y + 0.1f * ZCP_COIN_THICKNESS);
    return 0;
}

static int run(struct zcp_machine *m, uint32_t *inserted_low)
{
    CHECK(zcp_init(m, 0.5f) && zcp_seed_bed(m, UINT64_C(473), 48));
    for (int t = 0; t < 120; ++t) {
        CHECK(zcp_step(m, DT));
        CHECK(coins_sane(m) == 0);
    }
    uint32_t slot[12] = {0};
    uint32_t n = 0;
    for (int t = 0; t < 600; ++t) {
        if (t % 40 == 0 && n < 12) {
            float x = -0.22f + 0.04f * (float)((n * 5u) % 12u);
            CHECK(zcp_insert_coin(m, x, &slot[n]));
            ++n;
        }
        CHECK(zcp_step(m, DT));
        CHECK(coins_sane(m) == 0);
    }
    CHECK(n == 12);
    *inserted_low = 0;
    for (unsigned i = 0; i < n; ++i) {
        const struct zcp_coin *c = &m->coins[slot[i]];
        *inserted_low += !c->active || c->pos[1] < ZCP_SHELF_Y + 0.03f;
    }
    return 0;
}

/* The smallest and largest beds settle without interpenetration. */
static int test_seed_range(void)
{
    static struct zcp_machine m;
    const uint32_t count[] = {ZCP_SEED_MIN, ZCP_SEED_MAX};
    for (unsigned k = 0; k < 2; ++k) {
        CHECK(zcp_init(&m, 0.5f) && zcp_seed_bed(&m, 7, count[k]));
        CHECK(worst_overlap(&m) == 0.0f);
        for (int t = 0; t < 120; ++t)
            CHECK(zcp_step(&m, DT));
        CHECK(coins_sane(&m) == 0);
        CHECK(worst_overlap(&m) < 0.10f);
    }
    return 0;
}

static int test_capacity(void)
{
    static struct zcp_machine m, before;
    CHECK(zcp_init(&m, ZCP_MAX_HZ));
    uint32_t index = 99;
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i) {
        CHECK(zcp_insert_coin(&m, ZCP_SLOT_LIMIT, &index));
        CHECK(index == i);
    }
    CHECK(worst_overlap(&m) == 0.0f);
    memcpy(&before, &m, sizeof m);
    CHECK(!zcp_insert_coin(&m, -ZCP_SLOT_LIMIT, &index));
    CHECK(index == 0 && memcmp(&m, &before, sizeof m) == 0);
    CHECK(zcp_step(&m, FLT_TRUE_MIN) && finite(m.pusher_vel));
    for (int t = 0; t < 120; ++t) {
        CHECK(zcp_step(&m, DT));
        CHECK(coins_sane(&m) == 0);
        CHECK(worst_overlap(&m) < 0.10f);
    }
    return 0;
}

static int test_collisions(void)
{
    static struct zcp_machine m;
    CHECK(zcp_init(&m, ZCP_MIN_HZ));
    CHECK(zcp_insert_coin(&m, -ZCP_SLOT_LIMIT, 0));
    CHECK(zcp_insert_coin(&m, ZCP_SLOT_LIMIT, 0));
    struct zcp_coin *a = &m.coins[0], *b = &m.coins[1];
    a->pos[0] = -0.03f;
    b->pos[0] = 0.03f;
    a->pos[2] = b->pos[2] = 0.40f;
    a->vel[0] = 24.0f;
    b->vel[0] = -24.0f;
    CHECK(zcp_step(&m, DT));
    CHECK(a->pos[0] < b->pos[0] && worst_overlap(&m) < 0.10f);
    a->pos[0] = 0.0f;
    b->pos[0] = 0.032f;
    b->pos[1] = a->pos[1] + 0.010f;
    a->vel[0] = b->vel[0] = 0.0f;
    b->vel[1] = -4.0f;
    CHECK(zcp_step(&m, DT));
    CHECK(b->pos[1] >= a->pos[1] && worst_overlap(&m) < 0.10f);
    return 0;
}

static int test_shelf(void)
{
    static struct zcp_machine m;
    CHECK(zcp_init(&m, ZCP_MAX_HZ));
    CHECK(zcp_insert_coin(&m, 0, 0));
    m.phase = 0.75f;
    m.pusher_z = 0.20f;
    struct zcp_coin *c = &m.coins[0];
    c->pos[1] = ZCP_SHELF_Y + 0.5f * c->thickness;
    c->pos[2] = m.pusher_z - 0.001f;
    memset(c->vel, 0, sizeof c->vel);
    CHECK(zcp_step(&m, DT));
    CHECK(c->state == ZCP_FALLING && c->pos[2] > m.pusher_z);
    for (int t = 0; t < 14; ++t)
        CHECK(zcp_step(&m, DT));
    CHECK(c->state == ZCP_RESTING && c->pos[1] == 0.5f * c->thickness);
    return 0;
}

static int test_cascade(void)
{
    static struct zcp_machine m;
    CHECK(zcp_init(&m, ZCP_MAX_HZ));
    for (unsigned i = 0; i < 9; ++i) {
        CHECK(zcp_insert_coin(&m, 0, 0));
        struct zcp_coin *c = &m.coins[i];
        c->pos[1] = 0.5f * c->thickness;
        c->pos[2] = 0.14f + 0.048f * (float)i;
        memset(c->vel, 0, sizeof c->vel);
    }
    for (int t = 0; t < 60; ++t) {
        CHECK(zcp_step(&m, DT));
        CHECK(m.coins[0].pos[2] >= m.pusher_z + ZCP_COIN_RADIUS);
        CHECK(worst_overlap(&m) < 0.10f);
    }
    CHECK(m.coins_won >= 3 && m.coins_lost == 0);
    CHECK(m.score == m.coins_won * ZCP_WIN_SCORE);
    uint32_t index = 99;
    CHECK(zcp_insert_coin(&m, -ZCP_SLOT_LIMIT, &index));
    CHECK(index < 9 && m.coins[index].state == ZCP_FALLING);
    return 0;
}

int main(void)
{
    static struct zcp_machine a, b;
    uint32_t low_a = 0, low_b = 0;
    CHECK(test_rejects() == 0);
    CHECK(test_capacity() == 0);
    CHECK(test_collisions() == 0);
    CHECK(test_shelf() == 0);
    CHECK(test_cascade() == 0);
    CHECK(test_states() == 0);
    CHECK(test_seed_range() == 0);
    CHECK(run(&a, &low_a) == 0);
    fprintf(stderr, "won=%" PRIu32 " lost=%" PRIu32 " low=%" PRIu32 " overlap=%.3f\n", a.coins_won,
            a.coins_lost, low_a, (double)worst_overlap(&a));
    CHECK(low_a == 12);
    CHECK(a.coins_won >= 3);
    CHECK(a.score == a.coins_won * ZCP_WIN_SCORE);
    CHECK(worst_overlap(&a) < 0.10f);
    uint32_t active = 0;
    for (uint32_t i = 0; i < ZCP_MAX_COINS; ++i)
        active += a.coins[i].active;
    CHECK(active + a.coins_won + a.coins_lost == 60u);
    CHECK(run(&b, &low_b) == 0 && zcp_digest(&a) == zcp_digest(&b));
    printf("%016" PRIx64 "\n", zcp_digest(&a));
    return 0;
}
