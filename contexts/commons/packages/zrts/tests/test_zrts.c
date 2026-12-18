/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrts/zrts.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static struct zrts_world a, b, scratch;
static uint8_t packet[ZRTS_PACKET_MAX + 1];

static uint32_t oracle(uint32_t i, uint32_t radius)
{
    uint32_t best = 0, distance = radius * radius;
    for (uint32_t j = 0; j < a.used; j++) {
        if (!a.hp[j] || a.team[i] == a.team[j])
            continue;
        int x = (int)a.x[i] - (int)a.x[j], y = (int)a.y[i] - (int)a.y[j];
        uint32_t d = x * x + y * y;
        if (d < distance || (!best && d == distance)) {
            distance = d;
            best = a.generation[j] * ZRTS_MAX + j;
        }
    }
    return best;
}

static bool spatial(void)
{
    zrts_init(&a, 17);
    for (uint32_t i = 0; i < 128; i++) {
        uint32_t c = i < 24 ? 65 : (i * 37) % 256;
        if (!zrts_spawn(&a, c, i < 20 ? 0 : i % 2, 0))
            return false;
        a.x[i] += i;
    }
    zrts_index(&a);
    if (a.count[65] <= ZRTS_BUCKET)
        return false;
    const uint32_t ranges[] = {0, 21, 256, 701, 24000};
    for (uint32_t i = 0; i < a.used; i++)
        for (size_t k = 0; k < sizeof ranges / sizeof ranges[0]; k++)
            if (zrts_nearest(&a, ZRTS_MAX + i, ranges[k]) != oracle(i, ranges[k]))
                return false;
    zrts_step(&a);
    return a.vx[0] < 0;
}

static bool path(void)
{
    zrts_init(&a, 1);
    uint32_t h = zrts_spawn(&a, 0, 0, 0), next;
    a.blocked[1] = 1;
    if (zrts_next(&a, 0, 1, &next) || !zrts_next(&a, 0, 2, &next) || next != 64)
        return false;
    a.blocked[64] = 1;
    struct zrts_command move = {.order = ZRTS_MOVE, .actor = h, .cell = 2};
    if (zrts_command(&a, &move))
        return false;
    a.blocked[64] = 0;
    if (!zrts_command(&a, &move))
        return false;
    for (int i = 0; i < 17; i++) {
        zrts_step(&a);
        if (a.blocked[a.y[0] / 256 * 64 + a.x[0] / 256])
            return false;
    }
    return a.x[0] == 640 && a.y[0] == 128 && a.state[0] == ZRTS_IDLE;
}

static const struct zrts_command stream[] = {
    {.order = ZRTS_SPAWN, .cell = 0, .unit_type = 1},
    {.order = ZRTS_SPAWN, .cell = 2, .team = 1},
    {.order = ZRTS_MOVE, .actor = ZRTS_MAX, .cell = 1},
    {.tick = 5, .order = ZRTS_ATTACK, .actor = ZRTS_MAX, .target = ZRTS_MAX + 1},
    {.tick = 50, .order = ZRTS_SPAWN, .cell = 3, .team = 1}};
static bool run_tick(struct zrts_world *w)
{
    for (size_t i = 0; i < sizeof stream / sizeof stream[0]; i++)
        if (stream[i].tick == w->tick && !zrts_command(w, &stream[i]))
            return false;
    zrts_step(w);
    return true;
}

/* Recompute the transport checksum independently to exercise inner validation. */
static bool reject_resealed(size_t n, size_t pos)
{
    packet[pos] ^= 1;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n - 8; i++)
        h = (h ^ packet[i]) * UINT64_C(1099511628211);
    for (int i = 0; i < 8; i++)
        packet[n - 8 + i] = (uint8_t)(h >> (8 * i));
    uint64_t before = zrts_state_digest(&b);
    return !zrts_decode(&b, &scratch, packet, n) && before == zrts_state_digest(&b);
}

static bool wire(void)
{
    zrts_init(&a, 23);
    zrts_init(&b, 23);
    if (!zrts_spawn(&a, 1, 0, 0))
        return false;
    size_t n = zrts_encode(&b, &a, packet, sizeof packet);
    if (n != 108 || packet[52] != 128 || packet[53] != 1)
        return false;
    if (!reject_resealed(n, 44)) /* invalid slot */
        return false;
    return zrts_encode(&b, &a, packet, n) == n && reject_resealed(n, 12); /* result digest */
}

static bool malformed(size_t n)
{
    uint64_t before = zrts_state_digest(&b);
    if (zrts_decode(&b, &scratch, packet, n - 1) || zrts_decode(&b, &scratch, packet, n + 1))
        return false;
    packet[24] ^= 1;
    bool accepted = zrts_decode(&b, &scratch, packet, n);
    packet[24] ^= 1;
    return !accepted && before == zrts_state_digest(&b);
}

static bool replication(void)
{
    zrts_init(&a, 23);
    zrts_init(&b, 23);
    bool death = false;
    for (int i = 0; i < 55; i++) {
        if (!run_tick(&a))
            return false;
        if (a.alive == 1)
            death = true;
        size_t n = zrts_encode(&b, &a, packet, sizeof packet);
        if (!n || !malformed(n) || !zrts_decode(&b, &scratch, packet, n))
            return false;
        if (zrts_state_digest(&a) != zrts_state_digest(&b) || zrts_decode(&b, &scratch, packet, n))
            return false;
    }
    return death && !zrts_live(&b, ZRTS_MAX + 1) && zrts_live(&b, 2 * ZRTS_MAX + 1);
}

static bool replay(void)
{
    zrts_init(&a, 23);
    zrts_init(&b, 23);
    for (int i = 0; i < 55; i++)
        if (!run_tick(&a) || !run_tick(&b) || zrts_state_digest(&a) != zrts_state_digest(&b))
            return false;
    return a.gold[0] == 148 && a.gold[1] == 135;
}

static bool inspect(void)
{
    char buf[192], expected[192];
    zrts_init(&a, 23);
    size_t n = zrts_inspect_json(&a, buf, sizeof buf);
    int len =
        snprintf(expected, sizeof expected,
                 "{\"tick\":0,\"alive\":0,\"gold\":[100,100],\"state_digest\":\"%" PRIu64 "\"}",
                 zrts_state_digest(&a));
    return n > 0 && n == (size_t)len && !strcmp(buf, expected) && !zrts_inspect_json(&a, buf, n);
}

static bool capacity(void)
{
    zrts_init(&a, 23);
    zrts_init(&b, 23);
    for (uint32_t i = 0; i < ZRTS_MAX; i++)
        if (!zrts_spawn(&a, i % 4096, 0, 1))
            return false;
    if (zrts_spawn(&a, 1, 0, 0))
        return false;
    size_t n = zrts_encode(&b, &a, packet, sizeof packet);
    if (!n || !zrts_decode(&b, &scratch, packet, n))
        return false;
    return zrts_state_digest(&a) == zrts_state_digest(&b) &&
           zrts_encode(&b, &a, packet, sizeof packet) == 52;
}

static bool benchmark(void)
{
    struct timespec ts;
    if (!zrts_battle_init(&a, 23) || timespec_get(&ts, TIME_UTC) != TIME_UTC)
        return false;
    struct timespec start = ts;
    for (int i = 0; i < 20; i++)
        zrts_step(&a);
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC)
        return false;
    int64_t ns = (int64_t)(ts.tv_sec - start.tv_sec) * 1000000000 + ts.tv_nsec - start.tv_nsec;
    if (ns < 0)
        return false;
    printf("10000 units x 20 ticks: %" PRId64 ".%06" PRId64 " ms, %" PRId64 ".%06" PRId64
           " ns/unit/tick, alive=%u digest=%016" PRIx64 "\n",
           ns / 1000000, ns % 1000000, ns / 200000, ns % 200000 * 5, a.alive,
           zrts_state_digest(&a));
    return zrts_state_digest(&a) == UINT64_C(0x1eec68fbd55e64fb) && a.tick == 20 &&
           a.alive == 10000 && a.rng != 23 && zrts_playtest_run(&b, 23) &&
           zrts_state_digest(&a) == zrts_state_digest(&b);
}

int main(void)
{
    const struct {
        const char *name;
        bool (*run)(void);
    } tests[] = {{"wire", wire},         {"spatial", spatial},
                 {"path", path},         {"replication", replication},
                 {"replay", replay},     {"inspection", inspect},
                 {"capacity", capacity}, {"benchmark", benchmark}};
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
        if (!tests[i].run()) {
            fprintf(stderr, "FAIL %s\n", tests[i].name);
            return 1;
        }
        printf("PASS %s\n", tests[i].name);
    }
    return 0;
}
