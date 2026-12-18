/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsoundworld/zsoundworld.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zsw_world world;
static double pcm[ZSW_MAX_FRAMES * 2];
static const uint64_t k_golden = UINT64_C(0xba2fe4be6fb177da);

#define NEED(c) do { \
    if (!(c)) { fprintf(stderr, "fail %d\n", __LINE__); return __LINE__; } \
} while (0)

static zsw_listener ear_at(double x, double y, double z)
{
    zsw_listener ear;
    memset(&ear, 0, sizeof ear);
    ear.pos = (zsw_v3){x, y, z};
    ear.forward = (zsw_v3){1, 0, 0};
    ear.up = (zsw_v3){0, 0, 1};
    return ear;
}

static zsw_emitter_desc tone(zsw_kind kind, double x, double gain)
{
    zsw_emitter_desc em;
    memset(&em, 0, sizeof em);
    em.active = 1;
    em.kind = kind;
    em.pos = (zsw_v3){x, 1.5, 1.4};
    em.gain = gain;
    em.surface = ZSW_TILE;
    return em;
}

static int house(double street_open)
{
    zsw_room_desc room;
    zsw_portal_desc door = {0};
    uint32_t id = 0;
    NEED(zsw_init(&world, 48000) == ZSW_OK);
    room = (zsw_room_desc){{0, 0, 0}, {6, 5, 3}, ZSW_CARPET, 0};
    NEED(zsw_add_room(&world, &room, &id) == ZSW_OK && id == 0);
    room = (zsw_room_desc){{6, 0, 0}, {12, 3, 3}, ZSW_TILE, 0};
    NEED(zsw_add_room(&world, &room, &id) == ZSW_OK);
    room = (zsw_room_desc){{12, -2, 0}, {36, 6, 4}, ZSW_STONE, 1};
    NEED(zsw_add_room(&world, &room, &id) == ZSW_OK);
    door = (zsw_portal_desc){0, 1, 0, 6, 0.4, 2.4, 0.1, 2.3, 1, {0.50, 0.22, 0.07, 0.02}};
    NEED(zsw_add_portal(&world, &door, &id) == ZSW_OK);
    door.room_a = 1;
    door.room_b = 2;
    door.plane = 12;
    door.aperture = street_open;
    NEED(zsw_add_portal(&world, &door, &id) == ZSW_OK && id == 1);
    return 0;
}

static int render_n(size_t frames, zsw_meters *meters)
{
    NEED(zsw_render(&world, pcm, frames, meters) == ZSW_OK);
    for (size_t i = 0; i < frames * 2; ++i) NEED(fabs(pcm[i]) < 1.0);
    return 0;
}

static int reject_bad(void)
{
    zsw_meters meters;
    zsw_listener ear = ear_at(9, 1.5, 1.4);
    static unsigned char before[sizeof world];
    uint32_t id = UINT32_MAX;
    double mono[32];
    double bad = nan("");
    int rc = house(0);
    if (rc) return rc;
    NEED(zsw_init(NULL, 48000) == ZSW_ERR_ARG);
    NEED(zsw_init(&world, bad) == ZSW_ERR_ARG);
    NEED(zsw_init(&world, INFINITY) == ZSW_ERR_ARG);
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    memcpy(before, &world, sizeof world);
    NEED(zsw_add_room(&world, NULL, &id) == ZSW_ERR_ARG);
    NEED(id == UINT32_MAX && memcmp(before, &world, sizeof world) == 0);
    NEED(zsw_set_aperture(&world, 9, 1) == ZSW_ERR_ID);
    NEED(zsw_set_aperture(&world, 0, NAN) == ZSW_ERR_ARG);
    NEED(zsw_set_aperture(&world, 0, 1.5) == ZSW_ERR_RANGE);
    ear.pos.x = INFINITY;
    NEED(zsw_set_listener(&world, &ear) == ZSW_ERR_ARG);
    NEED(memcmp(before, &world, sizeof world) == 0);
    NEED(zsw_render(&world, NULL, 32, &meters) == ZSW_ERR_ARG);
    NEED(zsw_render(&world, pcm, 0, &meters) == ZSW_ERR_RANGE);
    NEED(zsw_footstep(ZSW_CARPET, bad, mono, 32) == ZSW_ERR_ARG);
    NEED(zsw_footstep((zsw_surface)9, 48000, mono, 32) == ZSW_ERR_ARG);
    NEED(zsw_propagate(&world, (zsw_v3){bad, 0, 0}, (zsw_v3){1, 1, 1}, NULL) ==
         ZSW_ERR_ARG);
    NEED(zsw_room_decay(&world, 9, &mono[0], &mono[1], &mono[2]) == ZSW_ERR_ID);
    NEED(zsw_add_emitter(&world, NULL, &id) == ZSW_ERR_ARG);
    NEED(id == UINT32_MAX && memcmp(before, &world, sizeof world) == 0);
    NEED(zsw_trigger_step(&world, 3) == ZSW_ERR_ID);
    return 0;
}

static int reject_render(void)
{
    zsw_emitter_desc motor = tone(ZSW_ENGINE, 10, 0.7);
    zsw_listener ear = ear_at(9, 1.5, 1.4);
    zsw_meters meters;
    uint32_t id;
    int rc = house(1);
    if (rc) return rc;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &motor, &id) == ZSW_OK);
    world.emitters[id].rpm = NAN;
    pcm[0] = 0.25;
    NEED(zsw_render(&world, pcm, 32, &meters) == ZSW_ERR_STATE);
    NEED(world.tuned[0] == -1 && world.tuned[1] == -1 && world.blend == 0);
    NEED(world.wet[0].cursor == 0 && world.wet[1].cursor == 0 && pcm[0] == 0.25);
    return 0;
}

static int measure(double open, zsw_meters *meters)
{
    zsw_listener ear = ear_at(9, 1.5, 1.4);
    zsw_emitter_desc rain = tone(ZSW_AMBIENT, 22, 0.9);
    uint32_t id = 0;
    int rc = house(open);
    zsw_meters warm;
    if (rc) return rc;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &rain, &id) == ZSW_OK);
    rc = render_n(2048, &warm);
    if (rc) return rc;
    return render_n(2048, meters);
}

static int door(void)
{
    zsw_meters shut, open, again;
    zsw_path path;
    int rc = measure(0, &shut);
    if (rc) return rc;
    rc = measure(1, &open);
    if (rc) return rc;
    NEED(open.rms > shut.rms * 1.4);
    NEED(open.dry_rms > shut.dry_rms * 1.4);
    NEED(open.high_ratio > shut.high_ratio * 1.8);
    NEED(zsw_set_aperture(&world, 1, 0) == ZSW_OK);
    rc = render_n(2048, &again);
    if (rc) return rc;
    rc = render_n(2048, &again);
    if (rc) return rc;
    NEED(again.dry_rms < open.dry_rms * 0.75);
    NEED(again.high_ratio < open.high_ratio * 0.7);
    NEED(zsw_propagate(&world, (zsw_v3){9, 1.5, 1.4}, (zsw_v3){22, 1.5, 1.4},
                       &path) == ZSW_OK);
    NEED(path.hops == 1 && path.gain[3] < path.gain[0]);
    return 0;
}

static double jump(const double *s, size_t frames)
{
    double m = 0;
    size_t i;
    for (i = 1; i < frames; ++i) {
        double dl = fabs(s[2 * i] - s[2 * i - 2]);
        double dr = fabs(s[2 * i + 1] - s[2 * i - 1]);
        if (dl > m) m = dl;
        if (dr > m) m = dr;
    }
    return m;
}

static int walk(void)
{
    zsw_listener ear = ear_at(3, 2.2, 1.4);
    zsw_emitter_desc voice = tone(ZSW_VOICE, 4.2, 0.8);
    zsw_meters carpet, tile, fade;
    uint32_t id = 0;
    int rc = house(0);
    double low_c, high_c, early_c, low_t, high_t, early_t;
    if (rc) return rc;
    NEED(zsw_room_decay(&world, 0, &low_c, &high_c, &early_c) == ZSW_OK);
    NEED(zsw_room_decay(&world, 1, &low_t, &high_t, &early_t) == ZSW_OK);
    NEED(low_t > low_c * 2 && early_t > early_c);
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &voice, &id) == ZSW_OK);
    rc = render_n(4096, &carpet);
    if (rc) return rc;
    rc = render_n(4096, &carpet);
    if (rc) return rc;
    ear = ear_at(9, 1.5, 1.4);
    voice.pos.x = 10.2;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_set_emitter(&world, id, &voice) == ZSW_OK);
    rc = render_n(4096, &fade);
    if (rc) return rc;
    NEED(jump(pcm, 4096) < 0.08);
    rc = render_n(4096, &tile);
    if (rc) return rc;
    NEED(tile.wet_rms > carpet.wet_rms * 1.25);
    return 0;
}

static int enter_with_voice(double x, uint32_t id, zsw_emitter_desc *voice)
{
    zsw_listener ear = ear_at(x, 1.5, 1.4);
    voice->pos.x = x + 1;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_set_emitter(&world, id, voice) == ZSW_OK);
    return 0;
}

static int rapid_walk(void)
{
    enum { FORTY_MS = 1920 };
    zsw_emitter_desc voice = tone(ZSW_VOICE, 4, 1);
    zsw_meters meters;
    uint32_t id;
    int rc = house(1);
    if (rc) return rc;
    NEED(zsw_add_emitter(&world, &voice, &id) == ZSW_OK);
    if ((rc = enter_with_voice(3, id, &voice)) || (rc = render_n(FORTY_MS, &meters)) ||
        (rc = enter_with_voice(9, id, &voice)) || (rc = render_n(FORTY_MS, &meters)))
        return rc;
    NEED(world.blend > 0.49 && world.blend < 0.51 && meters.wet_rms > 0.02);
    double left = pcm[2 * FORTY_MS - 2], right = pcm[2 * FORTY_MS - 1];
    if ((rc = enter_with_voice(15, id, &voice))) return rc;
    const size_t chunks[] = {FORTY_MS - 8, 16, 2 * FORTY_MS + 1};
    for (size_t i = 0; i < 3; ++i) {
        size_t n = chunks[i];
        if ((rc = render_n(n, &meters))) return rc;
        NEED(fabs(left - pcm[0]) < 0.03 && fabs(right - pcm[1]) < 0.03);
        NEED(jump(pcm, n) < 0.03);
        if (i == 0) NEED(world.tuned[0] == 0 && world.tuned[1] == 1);
        left = pcm[2 * n - 2];
        right = pcm[2 * n - 1];
    }
    int slot = world.tuned[1] == 2;
    NEED(world.blend == slot && world.tuned[slot] == 2);
    return 0;
}

static int voice_side(double facing, double energy[2])
{
    enum { FRAMES = 128 };
    zsw_listener ear = ear_at(3, 0.5, 1.4);
    zsw_emitter_desc voice = tone(ZSW_VOICE, 3, 0.8);
    zsw_meters meters;
    uint32_t id;
    int rc = house(1);
    if (rc) return rc;
    ear.forward.x = facing;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &voice, &id) == ZSW_OK);
    if ((rc = render_n(FRAMES, &meters))) return rc;
    for (size_t i = 0; i < FRAMES; ++i) {
        energy[0] += pcm[2 * i] * pcm[2 * i];
        energy[1] += pcm[2 * i + 1] * pcm[2 * i + 1];
    }
    return 0;
}

static int voice_dist(double x, zsw_meters *m)
{
    zsw_listener ear = ear_at(1.0, 1.5, 1.4);
    zsw_emitter_desc v = tone(ZSW_VOICE, x, 0.8);
    uint32_t id = 0;
    int rc = house(1);
    if (rc) return rc;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK && zsw_add_emitter(&world, &v, &id) == ZSW_OK);
    return (rc = render_n(1024, m)) ? rc : render_n(256, m);
}

static int voice_turn(void)
{
    double front[2] = {0}, back[2] = {0};
    zsw_meters m_near, m_far;
    int rc = voice_side(1, front);
    if (rc || (rc = voice_side(-1, back))) return rc;
    NEED(front[1] > 10 * front[0] && back[0] > 10 * back[1]);
    if ((rc = voice_dist(3.0, &m_near)) || (rc = voice_dist(5.0, &m_far))) return rc;
    NEED(m_far.dry_rms > 0 && m_near.dry_rms > m_far.dry_rms * 1.7 && m_near.dry_rms < m_far.dry_rms * 2.3);
    return 0;
}

static double edge(const double *s, size_t n)
{
    double e = 0;
    size_t i;
    for (i = 1; i < n; ++i) e += (s[i] - s[i - 1]) * (s[i] - s[i - 1]);
    return e;
}

static int steps(void)
{
    double carpet[512];
    double tile[512];
    double gravel[512];
    size_t i;
    NEED(zsw_footstep(ZSW_CARPET, 48000, carpet, 512) == ZSW_OK);
    NEED(zsw_footstep(ZSW_TILE, 48000, tile, 512) == ZSW_OK);
    NEED(zsw_footstep(ZSW_GRAVEL, 48000, gravel, 512) == ZSW_OK);
    for (i = 0; i < 512; ++i)
        NEED(fabs(carpet[i]) < 1.0 && fabs(tile[i]) < 1.0 && fabs(gravel[i]) < 1.0);
    NEED(edge(tile, 512) > edge(carpet, 512) * 2);
    NEED(edge(gravel, 512) > 1e-6);
    NEED(fabs(edge(gravel, 512) - edge(carpet, 512)) > 1e-6);
    NEED(fabs(edge(gravel, 512) - edge(tile, 512)) > 1e-6);
    return 0;
}

static int engine(void)
{
    zsw_listener ear = ear_at(16, 1.5, 1.4);
    zsw_emitter_desc motor = tone(ZSW_ENGINE, 26, 0.7);
    zsw_tone slow, fast, receding;
    zsw_meters meters;
    uint32_t id = 0;
    int rc = house(1);
    if (rc) return rc;
    motor.rpm = 1000;
    motor.throttle = 0.2;
    NEED(zsw_set_listener(&world, &ear) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &motor, &id) == ZSW_OK);
    NEED(zsw_engine_probe(&world, id, &slow) == ZSW_OK);
    motor.rpm = 4500;
    motor.throttle = 0.9;
    motor.vel.x = -28;
    NEED(zsw_set_emitter(&world, id, &motor) == ZSW_OK);
    NEED(zsw_engine_probe(&world, id, &fast) == ZSW_OK);
    NEED(fast.hz > slow.hz * 3);
    NEED(fast.energy > slow.energy * 1.5);
    NEED(fast.doppler > 1.02);
    rc = render_n(1024, &meters);
    if (rc) return rc;
    NEED(meters.dominant_hz > slow.hz * 2);
    motor.vel.x = 28;
    NEED(zsw_set_emitter(&world, id, &motor) == ZSW_OK);
    NEED(zsw_engine_probe(&world, id, &receding) == ZSW_OK);
    NEED(receding.doppler < 1.0 && receding.hz < fast.hz);
    return 0;
}

static int fingerprint(uint64_t *digest)
{
    zsw_meters meters;
    zsw_emitter_desc motor = tone(ZSW_ENGINE, 26, 0.7);
    zsw_emitter_desc voice = tone(ZSW_VOICE, 10, 0.5);
    uint32_t id;
    int rc = measure(0, &meters);
    if (rc) return rc;
    NEED(zsw_set_aperture(&world, 1, 1) == ZSW_OK);
    if ((rc = render_n(2048, &meters)) || (rc = render_n(2048, &meters)))
        return rc;
    motor.rpm = 4500;
    motor.throttle = 0.9;
    motor.vel.x = -28;
    NEED(zsw_add_emitter(&world, &motor, &id) == ZSW_OK);
    NEED(zsw_add_emitter(&world, &voice, &id) == ZSW_OK);
    if ((rc = render_n(1024, &meters))) return rc;
    *digest = meters.digest;
    return 0;
}

int main(void)
{
    int (*const cases[])(void) = {reject_bad, reject_render, door, walk,
                                  rapid_walk, voice_turn, steps, engine};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        if (cases[i]()) return 1;
    uint64_t digest = 0;
    if (fingerprint(&digest)) return 1;
    if (digest != k_golden) { fprintf(stderr, "digest %016" PRIx64 "\n", digest); return 2; }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
