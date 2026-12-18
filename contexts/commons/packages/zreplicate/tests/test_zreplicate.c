/* SPDX-License-Identifier: Apache-2.0 */
#include "zreplicate/zreplicate.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zrep_state rest = {.rotation = {{0, 0, 0, 1}}};
static const zrep_config config = {{512, 20}, {128, 16}};

static double random_component(void)
{
    static uint32_t state = 527;
    state = state * 1664525u + 1013904223u;
    return 2.0 * state / UINT32_MAX - 1;
}

static double norm(zrep_rotation q)
{
    double sum = 0;
    for (int i = 0; i < 4; ++i) sum += q.v[i]*q.v[i];
    return sqrt(sum);
}

static double angle(zrep_rotation a, zrep_rotation b)
{
    double dot = 0;
    for (int i = 0; i < 4; ++i) dot += a.v[i]*b.v[i];
    return 2 * acos(fmin(1, fabs(dot)));
}

static void rotations(void)
{
    double worst = 0;
    uint32_t code;
    zrep_rotation q, decoded;
    for (int i = 0; i < 1000; ++i) {
        double n;
        do {
            for (int j = 0; j < 4; ++j) q.v[j] = random_component();
            n = norm(q);
        } while (n > 1 || n == 0);
        for (int j = 0; j < 4; ++j) q.v[j] /= n;
        assert(zrep_pack_quat(q, &code));
        assert(zrep_unpack_quat(code, &decoded));
        assert(fabs(norm(decoded) - 1) < 1e-6);
        worst = fmax(worst, angle(q, decoded));
        assert(worst < 0.002);
    }
    printf("1000 rotations max %.9f rad\n", worst);
    assert(!zrep_pack_quat((zrep_rotation){0}, &code));
    assert(!zrep_unpack_quat(UINT32_MAX, &decoded));
    for (int i = 0; i < 4; ++i) q.v[i] = DBL_TRUE_MIN;
    assert(zrep_pack_quat(q, &code) && zrep_unpack_quat(code, &decoded));
    assert(angle((zrep_rotation){{.5,.5,.5,.5}}, decoded) < 0.002);
}

static void vectors(void)
{
    uint8_t bytes[5] = {3};
    size_t bit = 2;
    zrep_range r = {10, 12};
    zrep_vec v = {{-10, 0, 10}}, out;
    assert(!zrep_pack_vec(bytes, 4, &bit, r, v) && bit == 2);
    assert(zrep_pack_vec(bytes, 5, &bit, r, v) && bit == 38);
    assert((bytes[0] & 3) == 3);
    bit = 2;
    assert(!zrep_unpack_vec(bytes, 4, &bit, r, &out) && bit == 2);
    assert(zrep_unpack_vec(bytes, 5, &bit, r, &out));
    assert(out.v[0] == -10 && out.v[2] == 10 && fabs(out.v[1]) < .003);
    bit = SIZE_MAX;
    assert(!zrep_pack_vec(bytes, 5, &bit, r, v));
    bit = 0;
    v.v[0] = NAN;
    assert(!zrep_pack_vec(bytes, 5, &bit, r, v));
}

static void check_scene(const zrep_state *s, const zrep_state *out)
{
    for (int i = 0; i < 256; ++i) {
        for (int j = 0; j < 3; ++j) {
            assert(fabs(s[i].position.v[j] - out[i].position.v[j]) < .00049);
            assert(fabs(s[i].velocity.v[j] - out[i].velocity.v[j]) < .00196);
        }
        assert(s[i].flags == out[i].flags);
        assert(angle(s[i].rotation, out[i].rotation) < .002);
    }
}

static void snapshots(void)
{
    zrep_state base[256], now[256], out[256];
    uint8_t packet[8192] = {0};
    zrep_context c = {NULL, 256, 0, config};
    uint32_t tick = 0;
    for (int i = 0; i < 256; ++i) {
        base[i] = rest;
        base[i].position.v[0] = i;
        now[i] = base[i];
        if (i % 7 == 0 || i == 2 || i == 3) {
            now[i].position.v[1] = .125;
            now[i].velocity.v[1] = 7.5;
            now[i].rotation = (zrep_rotation){{.6, 0, 0, .8}};
            now[i].flags = 1;
        }
    }
    size_t full = zrep_delta_encode(c, now, 99, packet, sizeof packet);
    assert(full && zrep_delta_decode(c, packet, full, out, &tick));
    check_scene(now, out);
    c.base = base;
    c.base_tick = 98;
    size_t n = zrep_delta_encode(c, now, 99, packet, sizeof packet);
    assert(n && 4*n <= full);
    printf("full=%zu delta=%zu ratio=%.2f\n", full, n, (double)full/n);
    out[0].flags = 19;
    tick = 17;
    for (size_t i = 0; i < n; ++i) {
        assert(!zrep_delta_decode(c, packet, i, out, &tick));
        packet[i] ^= 1;
        assert(!zrep_delta_decode(c, packet, n, out, &tick));
        packet[i] ^= 1;
        assert(out[0].flags == 19 && tick == 17);
    }
    c.base_tick--;
    assert(!zrep_delta_decode(c, packet, n, out, &tick));
    c.base_tick++;
    assert(zrep_delta_decode(c, packet, n, out, &tick) && tick == 99);
    check_scene(now, out);
    assert(!zrep_delta_encode(c, now, 99, packet, n-1));
    assert(zrep_delta_encode(c, base, 99, packet, sizeof packet) == 20);
}

static void step(zrep_state *s, zrep_vec input)
{
    s->velocity.v[0] += input.v[0] / 60;
    s->position.v[0] += s->velocity.v[0] / 60;
}

static void prediction(void)
{
    zrep_history h;
    zrep_state server = rest, ack = rest, sample;
    zrep_init(&h, UINT32_MAX - 153, rest);
    for (int i = 1; i <= 160; ++i) {
        zrep_vec input = {{i%5 - 2.0}};
        assert(zrep_predict(&h, input, step));
        step(&server, input);
        if (i == 148) {
            server.velocity.v[0] += 3;
            ack = server;
        }
    }
    assert(zrep_reconcile(&h, h.tick - 128, ack, 0, step) == -1);
    assert(zrep_reconcile(&h, h.tick - 12, ack, 1e-8, step) == 12);
    zrep_state current = h.frames[h.tick % ZREP_HISTORY].state;
    assert(fabs(current.position.v[0] - server.position.v[0]) < 1e-6);
    assert(zrep_reconcile(&h, h.tick - 12, ack, 1e-8, step) == 0);
    server = rest;
    server.position.v[0] = 1;
    server.rotation = (zrep_rotation){{0,0,-.6,-.8}};
    assert(zrep_interpolate(rest, server, .1, .25, &sample));
    assert(fabs(sample.position.v[0] - .15625) < 1e-9);
    assert(fabs(sample.rotation.v[2] - sin(.25*acos(.8))) < 1e-9);
    assert(!zrep_interpolate(rest, server, 0, .5, &sample));
}

static void interest(void)
{
    zrep_state world[256], base[256], selected[256];
    zrep_budget budget[256];
    size_t indices[256];
    uint8_t packets[2560] = {0};
    size_t used = 0;
    for (int i = 0; i < 256; ++i) {
        world[i] = base[i] = rest;
        world[i].position.v[0] = i + .5;
        world[i].velocity.v[0] = i < 6 ? 80 : 1;
        budget[i] = (zrep_budget){0, i < 6 ? 2 : 1, 16};
    }
    for (uint32_t t = 1; t <= 10; ++t) {
        size_t n = zrep_interest(world, budget, 256, (zrep_vec){0}, 180, 256-20, indices, 256);
        assert(n == 14);
        memcpy(selected, base, sizeof base);
        unsigned high = 0;
        for (size_t j = 0; j < n; ++j) {
            size_t i = indices[j];
            assert(i < 180 && !selected[i].position.v[0]);
            selected[i] = world[i];
            if (i < 6) high |= 1u << i;
        }
        assert(high == 63);
        zrep_context c = {base, 256, 0, config};
        size_t bytes = zrep_delta_encode(c, selected, t, packets + used, 256);
        assert(bytes == 244);
        used += bytes - 4;
    }
    uint32_t digest = zrep_digest(packets, used);
    assert(digest == 0x8d66c5ccu);
    printf("10 ticks 244 bytes/tick digest=%08" PRIx32 "\n", digest);
    assert(zrep_digest((const uint8_t *)"123456789", 9) == 0xcbf43926u);
}

/* Exercise the structural parser even when a malformed packet has a valid CRC. */
static void malformed(void)
{
    zrep_context c = {&rest, 1, 4, config};
    zrep_state now = rest, out = rest;
    now.flags = 1;
    uint32_t tick = 7;
    uint8_t p[27] = {0};
    assert(!zrep_delta_encode(c, &now, 3, p, sizeof p));
    assert(zrep_delta_encode(c, &now, 5, p, sizeof p) == sizeof p);
    assert(p[18] == 0x18);
    const unsigned offsets[] = {14, 16, 18, 22};
    const unsigned toggles[] = {1, 1, 8, 128};
    for (int i = 0; i < 4; ++i) {
        p[offsets[i]] ^= toggles[i];
        uint32_t crc = zrep_digest(p, 23);
        for (int j = 0; j < 4; ++j) p[23+j] = (uint8_t)(crc >> (8*j));
        assert(!zrep_delta_decode(c, p, sizeof p, &out, &tick));
        assert(tick == 7 && out.flags == 0);
        p[offsets[i]] ^= toggles[i];
    }
}

static void jitter(void)
{
    const double times[] = {0, .038, .102, .146, .205};
    for (int i = 1; i < 5; ++i) {
        zrep_state a = rest, b = rest, s;
        a.position.v[0] = 10 * times[i-1];
        b.position.v[0] = 10 * times[i];
        a.velocity.v[0] = b.velocity.v[0] = 10;
        b.rotation.v[3] = -1;
        double dt = times[i] - times[i-1];
        for (int j = 0; j <= 10; ++j) {
            double t = j / 10.0;
            assert(zrep_interpolate(a, b, dt, t, &s));
            assert(fabs(s.position.v[0] - 10*(times[i-1] + t*dt)) < 1e-10);
            assert(fabs(s.velocity.v[0] - 10) < 1e-10);
            assert(s.rotation.v[3] == 1);
        }
    }
}

#include "record_tests.h"

int main(void)
{
    rotations();
    vectors();
    snapshots();
    malformed();
    prediction();
    jitter();
    interest();
    return record_tests();
}
