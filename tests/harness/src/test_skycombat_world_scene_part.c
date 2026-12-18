/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Exercise signed scene delivery and frame history on loopback. */
#include "test/test_core.h"
#include "slhdsa/slhdsa_kat.h"
#include <math.h>
#include <time.h>
#include "../../../apps/skycombat/src/world_scene_part.c"

static bool push_scene(struct sky_world_live_rx *rx, const uint8_t *wire, size_t n)
{
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(rx->port),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return n && sendto((scene_socket)rx->fd, (const char *)wire, (int)n, 0,
                       (struct sockaddr *)&dst, sizeof(dst)) == (int)n;
}

static bool file_scene(struct sky_world_scene_slot *slot, const uint8_t *wire, size_t len)
{
    struct sky_world_file_rx file = {0};
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "scene");
    if (fd < 0)
        return false;
    bool ok = write(fd, wire, len) == (ssize_t)len;
    if (close(fd) || !ok || !sky_world_file_read(&file, path))
        ok = false;
    ok = ok && !sky_world_file_read(&file, path);
    unlink(path);
    return ok && sky_world_file_poll(&file, slot) &&
           !sky_world_file_poll(&file, slot);
}

static bool rejects(struct sky_world_live_rx *rx, struct sky_world_scene_slot *slot,
                    const uint8_t *wire, size_t n)
{
    unsigned char before[sizeof(*slot)];
    memcpy(before, slot, sizeof(before));
    return push_scene(rx, wire, n) && !sky_world_live_rx_poll(rx, slot) &&
           !memcmp(before, slot, sizeof(before));
}

static bool scene_key(uint8_t which, uint8_t *pk, uint8_t *sk)
{
    uint8_t seed[48] = {which};
    return zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_128S, seed, sizeof(seed),
                                      pk, 32, sk, 64) == ZCL_SLHDSA_OK;
}

static bool valid_bounds(struct sky_world_prop p)
{
    struct sky_world_scene s = {.revision = 1, .props = {p, p}, .count = 2};
    if (valid_scene(&s))
        return false;
    s.count = 65;
    if (valid_scene(&s))
        return false;
    float *fields[] = {p.pos, p.scale, p.vel, p.rgb, &p.alpha, &p.glow};
    const float low[] = {-1000001, 0, -10001, -0.1f, -0.1f, -0.1f};
    const float high[] = {1000001, 10001, 10001, 1.1f, 1.1f, 17};
    for (unsigned i = 0; i < 6; ++i) {
        float saved = *fields[i];
        const float invalid[] = {low[i], high[i], NAN, INFINITY, -INFINITY};
        for (unsigned j = 0; j < 5; ++j) {
            *fields[i] = invalid[j];
            if (valid_prop(&p))
                return false;
        }
        *fields[i] = saved;
    }
    p.id = 0;
    return !valid_prop(&p);
}

#define SCENE_CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "scene check failed at %d: %s\n", __LINE__, #expr); \
    goto done; } } while (0)

int test_skycombat_world_scene_part(void);
int test_skycombat_world_scene_part(void)
{
    struct sky_world_live_rx rx = {0};
    struct sky_world_scene_slot slot;
    uint8_t pk[32], sk[64], other[64], wire[SKY_WORLD_PACKET], first[SKY_WORLD_PACKET];
    int failure = 1;
    struct sky_world_prop cloud = {.kind = SKY_PROP_CLOUD, .id = 1, .pos = {0, 80, 120},
        .scale = {2, 3, 4}, .vel = {6, 0, 0}, .rgb = {1, 1, 1}, .alpha = 0.8f};
    struct sky_world_scene s = {.revision = 1, .count = 1, .props = {cloud}};
    SCENE_CHECK(valid_bounds(cloud));
    SCENE_CHECK(scene_key(2, pk, other));
    SCENE_CHECK(scene_key(1, pk, sk));
    SCENE_CHECK(sky_world_scene_slot_init(&slot, pk));
    SCENE_CHECK(!sky_world_scene_active(&slot)->revision);
    SCENE_CHECK(!sky_world_scene_slot_rollback(&slot));
    SCENE_CHECK(sky_world_live_rx_open(&rx, 0));
    SCENE_CHECK(rx.port);
    SCENE_CHECK(!sky_world_live_rx_poll(&rx, &slot));
    size_t one = sky_world_scene_encode(&s, sk, first, sizeof(first));
    SCENE_CHECK(one == 7964);
    SCENE_CHECK(first[0] == 1);
    SCENE_CHECK(first[8] == 1);
    SCENE_CHECK(first[27] == 0x42);
    SCENE_CHECK(push_scene(&rx, first, one));
    SCENE_CHECK(sky_world_live_rx_poll(&rx, &slot));
    const struct sky_world_scene *live = sky_world_scene_active(&slot);
    SCENE_CHECK(live->count == 1);
    SCENE_CHECK(live->revision == 1);
    SCENE_CHECK(!memcmp(live->props, &cloud, sizeof(cloud)));
    for (int i = 0; i < 60; ++i)
        sky_world_scene_step_drift(&slot, 1.0f / 60);
    struct sky_world_scene drifted = *sky_world_scene_active(&slot);
    SCENE_CHECK(fabsf(drifted.props[0].pos[0] - 6) < 0.0001f);
    s.revision = 2;
    s.count = 3;
    s.props[1] = s.props[2] = cloud;
    s.props[1].id = 2;
    s.props[1].kind = SKY_PROP_RING;
    s.props[1].glow = 4;
    s.props[2].id = 3;
    size_t n = sky_world_scene_encode(&s, sk, wire, sizeof(wire));
    SCENE_CHECK(push_scene(&rx, wire, n));
    SCENE_CHECK(sky_world_live_rx_poll(&rx, &slot));
    live = sky_world_scene_active(&slot);
    SCENE_CHECK(live->revision == 2 && live->count == 3 && live->props[1].kind == SKY_PROP_RING &&
                live->props[1].glow == 4 && live->props[2].kind == SKY_PROP_CLOUD);
    SCENE_CHECK(rejects(&rx, &slot, first, one));
    SCENE_CHECK(rejects(&rx, &slot, wire, n));
    memcpy(first, wire, n);
    size_t two = n;
    s.revision = 3;
    n = sky_world_scene_encode(&s, other, wire, sizeof(wire));
    SCENE_CHECK(rejects(&rx, &slot, wire, n));
    n = sky_world_scene_encode(&s, sk, wire, sizeof(wire));
    wire[n] = 0;
    SCENE_CHECK(n);
    SCENE_CHECK(rejects(&rx, &slot, wire, n - 1));
    SCENE_CHECK(rejects(&rx, &slot, wire, n + 1));
    wire[n - 1] ^= 1;
    SCENE_CHECK(rejects(&rx, &slot, wire, n));
    wire[n - 1] ^= 1;
    wire[20] ^= 1;
    SCENE_CHECK(rejects(&rx, &slot, wire, n));
    zcl_write_u32_le(wire + 20, 0x7fc00000);
    uint8_t *root = wire + n - TRAILER;
    zcl_sha3_256(wire, n - TRAILER, root);
    SCENE_CHECK(zcl_slhdsa_sign_deterministic(ZCL_SLHDSA_SHAKE_128S, sk, 64, root, 32,
                domain, sizeof(domain) - 1, root + 32, SIG) == ZCL_SLHDSA_OK);
    SCENE_CHECK(rejects(&rx, &slot, wire, n));
    SCENE_CHECK(sky_world_scene_slot_rollback(&slot));
    SCENE_CHECK(!memcmp(&drifted, sky_world_scene_active(&slot), sizeof(drifted)));
    SCENE_CHECK(rejects(&rx, &slot, first, two));
    s.props[0].scale[0] = INFINITY;
    SCENE_CHECK(!sky_world_scene_encode(&s, sk, wire, sizeof(wire)));
    s.props[0] = cloud;
    s.props[0].kind = 99;
    SCENE_CHECK(!sky_world_scene_encode(&s, sk, wire, sizeof(wire)));
    s.count = SKY_WORLD_SCENE_MAX_PROPS;
    for (unsigned i = 0; i < s.count; ++i) {
        s.props[i] = cloud;
        s.props[i].id = i + 1;
        s.props[i].kind = 1 + i % 5;
    }
    n = sky_world_scene_encode(&s, sk, wire, sizeof(wire));
    SCENE_CHECK(n == 11996);
    SCENE_CHECK(file_scene(&slot, wire, n));
    SCENE_CHECK(sky_world_scene_active(&slot)->count == 64);
    double total = 0;
    for (unsigned rev = 4; rev <= 12; ++rev) {
        s.revision = rev;
        n = sky_world_scene_encode(&s, sk, wire, sizeof(wire));
        struct timespec start, end;
        SCENE_CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
        SCENE_CHECK(sky_world_scene_slot_apply_signed(&slot, wire, n));
        SCENE_CHECK(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
        total += (end.tv_sec - start.tv_sec) * 1e6 + (end.tv_nsec - start.tv_nsec) / 1e3;
        sky_world_scene_step_drift(&slot, 0.1f);
    }
    printf("scene verify+apply mean %.2f us (64 props, 9 samples)\n", total / 9);
    for (unsigned rev = 11; rev >= 4; --rev) {
        SCENE_CHECK(sky_world_scene_slot_rollback(&slot));
        SCENE_CHECK(sky_world_scene_active(&slot)->revision == rev);
    }
    SCENE_CHECK(!sky_world_scene_slot_rollback(&slot));
    s.revision = 13;
    n = sky_world_scene_encode(&s, sk, wire, sizeof(wire));
    SCENE_CHECK(push_scene(&rx, wire, n));
    SCENE_CHECK(sky_world_live_rx_poll(&rx, &slot));
    SCENE_CHECK(sky_world_scene_active(&slot)->count == 64);
    SCENE_CHECK(sky_world_scene_slot_rollback(&slot));
    SCENE_CHECK(sky_world_scene_active(&slot)->revision == 4);
    failure = 0;
done:
    sky_world_live_rx_close(&rx);
    return failure;
}
