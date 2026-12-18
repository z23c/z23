/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zworldsim/zworldsim.h>
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool cleared(const void *data, size_t size)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < size; ++i)
        if (p[i])
            return false;
    return true;
}

static void failures(void)
{
    zws_world w;
    zws_snapshot s;
    zws_frame f;
    assert(!zws_world_init(NULL));
    assert(!zws_qualify_60hz(NULL));
    assert(zws_world_init(&w));
    assert(zws_snapshot_save(&w, &s));
    s.words[7] ^= 1;
    assert(!zws_snapshot_restore(&w, &s));
    assert(cleared(&w, sizeof w));
    assert(!zws_snapshot_save(&w, &s));
    assert(cleared(&s, sizeof s));
    assert(zws_world_init(&w));
    w.bodies[ZWS_PLAYER].velocity.y = NAN;
    memset(&f, 1, sizeof f);
    assert(!zws_world_step(&w, &f));
    assert(cleared(&f, sizeof f) && cleared(&w, sizeof w));
    assert(zws_world_init(&w));
    w.bodies[ZWS_VEHICLE].velocity.x = 1000;
    assert(!zws_world_step(&w, &f));
    assert(cleared(&w, sizeof w));
    assert(zws_world_init(&w));
    assert(!zws_world_step(&w, NULL));
    assert(cleared(&w, sizeof w));
}

static void check_scene(const zws_world *w)
{
    assert(zscene_node_count(&w->scene) == ZWS_COUNT+1);
    for (unsigned i = 0; i < ZWS_COUNT; ++i) {
        float p[3], q[4], scale[3];
        assert(zscene_node_parent(&w->scene, w->nodes[i]) == w->root);
        assert(zscene_node_get_world_trs(&w->scene, w->nodes[i], p, q, scale));
        zphysics_vec3 v = w->bodies[i].position;
        assert(p[0] == (float)v.x && p[1] == (float)v.y && p[2] == (float)v.z);
        if (i < ZWS_GROUND)
            assert(fabsf(p[0]) <= 5.5f && p[1] >= scale[1]/2);
    }
}

static void rewind_world(void)
{
    zws_world w;
    zws_snapshot start, finish, replay;
    zws_frame f;
    float audio[60][2 * ZWS_FRAMES];
    assert(zws_world_init(&w));
    for (unsigned i = 0; i < 20; ++i)
        assert(zws_world_step(&w, &f));
    assert(zws_snapshot_save(&w, &start));
    for (unsigned i = 0; i < 60; ++i) {
        assert(zws_world_step(&w, &f));
        check_scene(&w);
        memcpy(audio[i], f.stereo, sizeof f.stereo);
        for (unsigned j = 0; j < f.count; ++j) {
            assert(f.contacts[j].impulse > 0);
            if (f.contacts[j].surface == ZWS_EAST)
                assert(w.bodies[ZWS_VEHICLE].velocity.x < 0);
        }
    }
    assert(w.building_hits && w.ground_hits && w.tick == 80);
    assert(zws_snapshot_save(&w, &finish));
    assert(zws_snapshot_restore(&w, &start));
    assert(w.tick == 20);
    check_scene(&w);
    for (unsigned i = 0; i < 60; ++i) {
        assert(zws_world_step(&w, &f));
        assert(memcmp(audio[i], f.stereo, sizeof f.stereo) == 0);
    }
    assert(zws_snapshot_save(&w, &replay));
    assert(memcmp(finish.words, replay.words, sizeof finish.words) == 0);
}

int main(void)
{
    failures();
    rewind_world();
    zws_report r;
    assert(zws_qualify_60hz(&r));
    assert(r.ticks == 300 && r.worst_seconds <= 1.0/60);
    assert(r.ground_hits == 6 && r.building_hits == 1);
    assert(r.final_energy < r.initial_energy);
    assert(r.audio_digest == UINT64_C(0xbf7bd432f7552126));
    assert(r.digest == UINT64_C(0xe5c7e4d2b02974de));
    printf("PASS audio=%016" PRIx64 " fnv=%016" PRIx64 "\n",
           r.audio_digest, r.digest);
    return 0;
}
