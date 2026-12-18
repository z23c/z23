/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zanimlod/zanimlod.h"

enum { NPCS = 200, BONES = 64 };
static const zanim_trs bind = {{0, 0, 0}, {0, 0, 0, 1}, {1, 1, 1}};
static const struct zal_config config = {
    .tiers = {{6, 0.04}, {21, 0.03}, {81, 0.012}, {201, 0.005}},
    .hysteresis = 0.2, .blend_duration_s = 0.25, .near_ik = true,
};

static struct zal_rig make_rig(void)
{
    static zanim_bone bones[BONES];
    static zanim_channel channels[BONES];
    static const zanim_key root[] = {
        {0, {{0, 0, 0}, {0, 0, 0, 1}, {1, 1, 1}}},
        {2, {{2, 0, 0}, {0, 0, 0, 1}, {1, 1, 1}}},
    };
    static const zanim_key detail[] = {
        {0, {{0, 0, 0}, {0, 0, 0.70710678f, 0.70710678f}, {1, 1, 1}}},
    };
    for (int i = 0; i < BONES; ++i) {
        bones[i] = (zanim_bone){.parent_idx = i - 1, .bind = bind};
        channels[i] = (zanim_channel){detail, 1};
    }
    channels[0] = (zanim_channel){root, 2};
    const struct zal_rig description = {
        .bones = bones, .channels = channels, .bone_count = BONES,
        .tier_bones = {BONES, 24, 12, 6}, .duration_s = 4.0,
    };
    struct zal_rig rig;
    assert(zal_rig_init(&rig, &description) == ZCONTRACT_OK);
    return rig;
}

static void hash_int(struct zcontract_digest *digest, uint64_t number)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(number >> (8u * i));
    assert(zcontract_digest_update(digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static void hash_stats(struct zcontract_digest *digest, struct zal_frame_stats stats)
{
    hash_int(digest, stats.actors_total);
    hash_int(digest, stats.actors_evaluated);
    hash_int(digest, stats.actors_interpolated);
    hash_int(digest, stats.actors_culled);
    hash_int(digest, stats.bones_evaluated);
    hash_int(digest, stats.bones_full_equivalent);
}

static enum zal_lod crowd_tier(size_t i)
{
    if (i < 4) return ZAL_LOD0_HERO;
    if (i < 16) return ZAL_LOD1_NEAR;
    if (i < 64) return ZAL_LOD2_MID;
    if (i >= 160 || (i >= 100 && i < 104)) return ZAL_LOD_CULLED;
    return ZAL_LOD3_FAR;
}

static void check_crowd_frame(const struct zal_actor actors[NPCS], uint64_t frame,
                              struct zal_frame_stats stats)
{
    size_t expected = 0;
    for (size_t i = 0; i < NPCS; ++i) {
        const struct zal_actor *actor = &actors[i];
        assert(actor->lod == crowd_tier(i));
        assert(actor->phase_s == (double)(frame + 1) / 64.0);
        if (actor->lod == ZAL_LOD_CULLED) {
            assert(!actor->evaluated && !actor->ik_enabled);
            assert(actor->pose[0].t.x == 0.0f);
            continue;
        }
        const unsigned stride[] = {1, 1, 2, 4};
        assert(actor->evaluated == ((frame + i) % stride[actor->lod] == 0));
        if (actor->evaluated)
            expected += actor->rig->tier_bones[actor->lod];
    }
    assert(stats.bones_evaluated == expected);
    assert(stats.actors_culled == 44);
    assert(stats.actors_total == NPCS && stats.bones_full_equivalent == NPCS * BONES);
    assert(stats.actors_evaluated + stats.actors_culled + stats.actors_interpolated == NPCS);
}

static void check_crowd(const struct zal_rig *rig, struct zcontract_digest *digest)
{
    static zanim_trs poses[NPCS][4 * BONES];
    struct zal_actor actors[NPCS];
    struct zal_view views[NPCS];
    for (size_t i = 0; i < NPCS; ++i) {
        views[i] = (struct zal_view){2.0 + 248.0 * (double)i / (NPCS - 1),
                                     1.0 / (double)(i + 1), i < 100 || i >= 104};
        assert(zal_actor_init(&actors[i], rig, i, 0, poses[i], 4 * BONES) == ZCONTRACT_OK);
    }
    size_t evaluated = 0, full = 0, min_eval = NPCS, max_eval = 0;
    for (uint64_t frame = 0; frame < 24; ++frame) {
        struct zal_frame_stats stats;
        float prev_mid = actors[16].pose[0].t.x;
        float prev_far = actors[64].pose[0].t.x;
        assert(zal_step(&config, frame, 1.0 / 64.0, actors, NPCS,
                        views, NPCS, &stats) == ZCONTRACT_OK);
        check_crowd_frame(actors, frame, stats);
        if (frame >= 5 && frame % 2 != 0)
            assert(actors[16].pose[0].t.x > prev_mid);
        if (frame >= 5 && frame % 4 != 0)
            assert(actors[64].pose[0].t.x > prev_far);
        evaluated += stats.bones_evaluated;
        full += stats.bones_full_equivalent;
        if (stats.actors_evaluated < min_eval) min_eval = stats.actors_evaluated;
        if (stats.actors_evaluated > max_eval) max_eval = stats.actors_evaluated;
        hash_stats(digest, stats);
    }
    assert(evaluated * 10 <= 3 * full);
    assert(max_eval - min_eval <= 2);
    printf("crowd bones %zu/%zu, actors per frame %zu..%zu\n", evaluated, full, min_eval, max_eval);

    views[101].visible = true;
    struct zal_frame_stats stats;
    assert(zal_step(&config, 24, 1.0 / 64.0, actors, NPCS, views, NPCS, &stats)
           == ZCONTRACT_OK);
    assert(actors[101].lod == ZAL_LOD3_FAR && actors[101].evaluated);
    assert(actors[101].pose[0].t.x == 25.0f / 64.0f);
    assert(stats.actors_culled == 43);
    hash_stats(digest, stats);
}

static void step_one(struct zal_actor *actor, uint64_t frame, struct zal_view view)
{
    struct zal_frame_stats stats;
    assert(zal_step(&config, frame, 1.0 / 64.0, actor, 1, &view, 1, &stats) == ZCONTRACT_OK);
    assert(stats.bones_evaluated == (actor->evaluated ? actor->rig->tier_bones[actor->lod] : 0));
}

static void check_hysteresis(const struct zal_rig *rig, struct zcontract_digest *digest)
{
    struct zal_actor actor;
    zanim_trs poses[4 * BONES];
    assert(zal_actor_init(&actor, rig, 0, 0, poses, 4 * BONES) == ZCONTRACT_OK);
    step_one(&actor, 0, (struct zal_view){5.9, 0.05, true});
    for (unsigned frame = 1; frame <= 8; ++frame) {
        const struct zal_view view = {frame % 2 ? 6.4 : 5.9, 0.039, true};
        step_one(&actor, frame, view);
        assert(actor.lod == ZAL_LOD0_HERO && actor.ik_enabled);
        hash_int(digest, actor.lod);
    }
    step_one(&actor, 9, (struct zal_view){5.9, 0.031, true});
    assert(actor.lod == ZAL_LOD1_NEAR && actor.ik_enabled);
    step_one(&actor, 10, (struct zal_view){6.4, 0.05, true});
    assert(actor.lod == ZAL_LOD1_NEAR);
    step_one(&actor, 11, (struct zal_view){5.9, 0.05, true});
    assert(actor.lod == ZAL_LOD0_HERO);
}

static double dot(zanim_quat a, zanim_quat b)
{
    return (double)a.w * b.w + (double)a.x * b.x
        + (double)a.y * b.y + (double)a.z * b.z;
}

static void check_fade(const struct zal_rig *rig, struct zcontract_digest *digest)
{
    struct zal_actor actor;
    zanim_trs poses[4 * BONES];
    assert(zal_actor_init(&actor, rig, 0, 0, poses, 4 * BONES) == ZCONTRACT_OK);
    const struct zal_view far = {150, 0.01, true};
    const struct zal_view hero = {2, 0.1, true};
    for (uint64_t frame = 0; frame < 8; ++frame)
        step_one(&actor, frame, far);
    assert(actor.lod == ZAL_LOD3_FAR && !actor.ik_enabled);

    for (uint64_t frame = 8; frame <= 42; ++frame) {
        zanim_quat before = actor.pose[63].r;
        const bool promoting = frame < 26;
        step_one(&actor, frame, promoting ? hero : far);
        assert(actor.lod == (promoting ? ZAL_LOD0_HERO : ZAL_LOD3_FAR));
        assert(actor.ik_enabled == promoting);
        for (size_t bone = 0; bone < BONES; ++bone)
            assert(fabs(dot(actor.pose[bone].r, actor.pose[bone].r) - 1.0) < 1e-6);
        zanim_quat after = actor.pose[63].r;
        assert(fabs(dot(before, after)) > cos(0.08));
        if (frame == 8 || frame == 26)
            assert(before.z == after.z);
        hash_int(digest, (uint64_t)lround((double)after.z * 1000.0));
    }
    assert(actor.pose[63].r.w == 1.0f && actor.pose[63].r.z == 0.0f);
}

static void check_interrupted_fade(const struct zal_rig *rig)
{
    struct zal_actor actor;
    zanim_trs poses[4 * BONES];
    assert(zal_actor_init(&actor, rig, 0, 0, poses, 4 * BONES) == ZCONTRACT_OK);
    const struct zal_view hero = {2, 0.1, true};
    const struct zal_view far = {150, 0.01, true};
    step_one(&actor, 0, hero);
    step_one(&actor, 1, far);
    for (uint64_t frame = 2; frame <= 5; ++frame)
        step_one(&actor, frame, far);
    const float reverse = actor.pose[63].r.z;
    assert(reverse > 0.0f && reverse < 0.70710678f);
    step_one(&actor, 6, hero);
    assert(actor.pose[63].r.z == reverse);
    step_one(&actor, 7, hero);
    assert(actor.pose[63].r.z > reverse);
}

static void check_frame_wrap(const struct zal_rig *rig)
{
    struct zal_actor actor;
    zanim_trs poses[4 * BONES];
    assert(zal_actor_init(&actor, rig, 1, 0, poses, 4 * BONES) == ZCONTRACT_OK);
    const struct zal_view far = {150, 0.01, true};
    step_one(&actor, UINT64_MAX, far);
    assert(actor.evaluated);
    step_one(&actor, 0, far);
    assert(!actor.evaluated && actor.pose[0].t.x > 0.0f);
}

static void check_loop(const struct zal_rig *rig)
{
    struct zal_actor actor;
    zanim_trs poses[4 * BONES];
    assert(zal_actor_init(&actor, rig, 0, 3.0, poses, 4 * BONES) == ZCONTRACT_OK);
    const struct zal_view view = {1, 1, true};
    struct zal_frame_stats stats;
    assert(zal_step(&config, 0, 0.5, &actor, 1, &view, 1, &stats) == ZCONTRACT_OK);
    assert(actor.phase_s == 3.5 && actor.pose[0].t.x == 0.5f);
    assert(zal_step(&config, 1, 1, &actor, 1, &view, 1, &stats) == ZCONTRACT_OK);
    assert(actor.phase_s == 4.5 && actor.pose[0].t.x == 0.5f);
}

#include "validation.h"

int main(void)
{
    const struct zal_rig rig = make_rig();
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    check_crowd(&rig, &digest);
    check_hysteresis(&rig, &digest);
    check_fade(&rig, &digest);
    check_interrupted_fade(&rig);
    check_frame_wrap(&rig);
    check_loop(&rig);
    check_invalid_rigs();
    check_unordered_buffers(&rig);

    struct zal_actor actors[2];
    zanim_trs poses[8 * BONES];
    for (size_t i = 0; i < 2; ++i)
        assert(zal_actor_init(&actors[i], &rig, i, 0, poses + i * 4 * BONES, 4 * BONES)
               == ZCONTRACT_OK);
    check_invalid_values(actors, poses);
    check_invalid_buffers(&rig, actors, poses);

    const uint64_t result = zcontract_digest_finish(&digest);
    assert(result == UINT64_C(0x0fcfc0b15c0d0a3d));
    printf("%016" PRIx64 "\n", result);
    return 0;
}
