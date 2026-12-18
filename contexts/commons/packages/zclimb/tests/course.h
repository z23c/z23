/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLIMB_COURSE_H
#define ZCLIMB_COURSE_H

#include "zclimb/zclimb.h"
#include <math.h>
#include <string.h>

#define COURSE_CHECK(test) do { if (!(test)) return #test; } while (0)

enum course_case {
    COURSE_STAIR, COURSE_VAULT, COURSE_MANTLE, COURSE_LOW_MANTLE,
    COURSE_LADDER, COURSE_DROP, COURSE_LEDGE, COURSE_COUNT
};

static const char *const course_names[] = {
    "stair step", "0.9 m vault", "1.8 m mantle", "1.8 m low-ceiling mantle",
    "4 m ladder", "ladder drop", "ledge end stop"
};

static const float course_lanes[] = {-12, -8, -4, 0, 4, 4, 8};
static const struct zcol_aabb course_boxes[] = {
    {{-5, -1, -16}, {5, 0, 12}},
    {{0, 0, -13}, {2, 0.2f, -11}},
    {{0, 0, -9}, {0.6f, 0.9f, -7}},
    {{0, 0, -5}, {2, 1.8f, -3}},
    {{0, 0, -1}, {2, 1.8f, 1}},
    {{-0.6f, 2.8f, -1}, {2, 3.1f, 1}},
    {{0, 0, 3}, {2, 4, 5}},
    {{0, 0, 6}, {2, 2.5f, 10}}
};

static const struct zclimb_ladder course_ladder = {
    .first_rung = {-0.08f, 0.25f, 4},
    .axis = {0, 1, 0}, .normal = {-1, 0, 0},
    .rung_spacing = 0.4f, .width = 0.6f, .rung_count = 10
};

static const struct zclimb_ledge course_ledge = {
    .first = {0, 2.5f, 6.5f}, .last = {0, 2.5f, 9.5f}, .normal = {-1, 0, 0}
};

static const struct zclimb_world course_world = {
    .boxes = course_boxes, .box_count = sizeof(course_boxes) / sizeof(course_boxes[0]),
    .ladders = &course_ladder, .ladder_count = 1,
    .ledges = &course_ledge, .ledge_count = 1
};

struct course_run {
    struct zclimb_state state;
    struct zclimb_pose pose;
    struct zchar_controller character;
    unsigned phases;
};

static enum zcontract_err course_start(enum course_case which, struct course_run *run)
{
    static const enum zclimb_mode modes[] = {
        ZCLIMB_AUTO, ZCLIMB_AUTO, ZCLIMB_AUTO, ZCLIMB_MANTLE,
        ZCLIMB_LADDER, ZCLIMB_LADDER, ZCLIMB_LEDGE_SHIMMY
    };
    const struct zclimb_intent intent = {modes[which], {1, 0, 0}};
    zchar_controller_init(&run->character, 0.3, 1.7);
    run->character.position[0] = -0.45;
    run->character.position[2] = course_lanes[which];
    run->character.grounded = true;
    if (which == COURSE_LEDGE) {
        run->character.position[1] = 0.9;
        run->character.grounded = false;
    }
    return zclimb_begin(&run->state, &course_world, &run->character, &intent, &run->pose);
}

/* FNV-1a over ordered, signed millimetres and scalar flags, encoded as
 * little-endian 32-bit words. No native float bytes or structure padding. */
static void course_word(uint64_t *digest, uint32_t word)
{
    for (unsigned byte = 0; byte < 4; ++byte) {
        *digest = (*digest ^ (word & 255u)) * UINT64_C(1099511628211);
        word >>= 8;
    }
}

static void course_vec(uint64_t *digest, float x, float y, float z)
{
    course_word(digest, (uint32_t)lroundf(x * 1000));
    course_word(digest, (uint32_t)lroundf(y * 1000));
    course_word(digest, (uint32_t)lroundf(z * 1000));
}

static void course_pose(uint64_t *digest, const struct zclimb_pose *pose)
{
    course_word(digest, (uint32_t)pose->mode);
    course_word(digest, (uint32_t)pose->phase);
    course_word(digest, (uint32_t)pose->character_state);
    course_word(digest, pose->grounded);
    course_word(digest, pose->edge_stop);
    course_vec(digest, pose->bottom.x, pose->bottom.y, pose->bottom.z);
    course_vec(digest, pose->pelvis.t.x, pose->pelvis.t.y, pose->pelvis.t.z);
    course_vec(digest, pose->pelvis.r.x, pose->pelvis.r.y, pose->pelvis.r.z);
    course_word(digest, (uint32_t)lroundf(pose->pelvis.r.w * 1000));
    course_vec(digest, pose->pelvis.s.x, pose->pelvis.s.y, pose->pelvis.s.z);
    const struct zclimb_anchor anchors[] = {
        pose->left_hand, pose->right_hand, pose->left_foot, pose->right_foot
    };
    for (size_t i = 0; i < sizeof(anchors) / sizeof(anchors[0]); ++i) {
        course_word(digest, anchors[i].planted);
        course_vec(digest, anchors[i].point.x, anchors[i].point.y, anchors[i].point.z);
        course_vec(digest, anchors[i].normal.x, anchors[i].normal.y, anchors[i].normal.z);
    }
}

static bool course_clear(const struct course_run *run)
{
    const struct zcol_vec3 p = run->pose.bottom;
    if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) return false;
    const double r = run->character.radius;
    const double top = p.y + run->character.height - r;
    for (size_t i = 0; i < course_world.box_count; ++i) {
        const struct zcol_aabb box = course_boxes[i];
        const double dx = fmax(0.0, fmax(box.min.x - p.x, p.x - box.max.x));
        const double dy = fmax(0.0, fmax(box.min.y - top, p.y + r - box.max.y));
        const double dz = fmax(0.0, fmax(box.min.z - p.z, p.z - box.max.z));
        if (dx * dx + dy * dy + dz * dz < (r - 0.001) * (r - 0.001)) return false;
    }
    return true;
}

static bool course_sample(struct course_run *run, uint64_t *digest)
{
    zanim_dq pelvis;
    if (zanim_dq_from_trs(run->pose.pelvis, &pelvis) != 0) return false;
    if (!course_clear(run)) return false;
    run->phases |= 1u << run->pose.phase;
    course_pose(digest, &run->pose);
    return true;
}

static const char *course_over(enum course_case which, struct course_run *run, uint64_t *digest)
{
    static const enum zclimb_mode modes[] = {ZCLIMB_STAIR_STEP, ZCLIMB_VAULT, ZCLIMB_MANTLE};
    static const float heights[] = {0.2f, 0, 1.8f};
    const struct zclimb_input input = {1, 1, false};
    COURSE_CHECK(run->pose.mode == modes[which]);
    for (unsigned tick = 0; tick < 600 && run->pose.phase != ZCLIMB_RELEASE; ++tick) {
        COURSE_CHECK(zclimb_tick(&run->state, &course_world, &input, 1.0 / 60, &run->pose)
                     == ZCONTRACT_OK);
        COURSE_CHECK(course_sample(run, digest));
    }
    COURSE_CHECK(run->pose.phase == ZCLIMB_RELEASE && run->pose.grounded);
    COURSE_CHECK(fabsf(run->pose.bottom.y - heights[which]) < 0.001f);
    COURSE_CHECK(run->pose.bottom.x > (which == COURSE_VAULT ? 0.9f : 0.3f));
    COURSE_CHECK((run->phases & (1u << ZCLIMB_TRAVERSE)) != 0);
    COURSE_CHECK(zclimb_handoff(&run->pose, &run->character) == ZCONTRACT_OK);
    COURSE_CHECK(run->character.position[0] == run->pose.bottom.x);
    return NULL;
}

static bool course_rung(struct zclimb_anchor anchor)
{
    const float rung = (anchor.point.y - course_ladder.first_rung.y)
        / course_ladder.rung_spacing;
    return fabsf(rung - roundf(rung)) < 0.001f
        && rung >= -0.001f && rung < course_ladder.rung_count - 0.5f
        && fabsf(anchor.point.x - course_ladder.first_rung.x) < 0.001f
        && fabsf(anchor.point.z - course_ladder.first_rung.z) <= course_ladder.width / 2
        && anchor.normal.x == -1;
}

static const char *course_ladder_release(struct course_run *run, bool drop)
{
    COURSE_CHECK(run->pose.phase == ZCLIMB_RELEASE);
    COURSE_CHECK(run->pose.grounded == !drop);
    if (drop) {
        COURSE_CHECK(run->pose.character_state == ZCHAR_FALL);
        COURSE_CHECK(run->pose.bottom.y >= 1.2f && run->pose.bottom.y < 2);
    } else {
        COURSE_CHECK(fabsf(run->pose.bottom.y - 4) < 0.001f && run->pose.bottom.x >= 0.3f);
        COURSE_CHECK((run->phases & (1u << ZCLIMB_TOP_OUT)) != 0);
    }
    COURSE_CHECK(zclimb_handoff(&run->pose, &run->character) == ZCONTRACT_OK);
    COURSE_CHECK(run->character.grounded == !drop);
    return NULL;
}

static bool course_limbs_distinct(const struct zclimb_pose *p)
{
    return p->left_hand.point.y > p->left_foot.point.y + 0.01f
        && p->right_hand.point.y > p->right_foot.point.y + 0.01f
        && fabsf(p->left_hand.point.z - p->right_hand.point.z) > 0.01f
        && fabsf(p->left_foot.point.z - p->right_foot.point.z) > 0.01f;
}

static unsigned course_plants(const struct zclimb_pose *pose)
{
    const bool left = pose->left_hand.planted && pose->right_foot.planted;
    const bool right = pose->right_hand.planted && pose->left_foot.planted;
    /* A diagonal pair must support the climber at every sample. */
    return left + 2u * right;
}

static const char *course_up(struct course_run *run, uint64_t *digest, bool drop)
{
    const struct zclimb_input advance = {1, 1, false};
    const struct zclimb_input tired = {1, 0, false};
    bool left_higher = false;
    bool right_higher = false;
    unsigned plant_patterns = 0;
    for (unsigned tick = 0; tick < 900 && run->pose.phase != ZCLIMB_RELEASE; ++tick) {
        const struct zclimb_pose previous = run->pose;
        const struct zclimb_input *input = drop && previous.bottom.y >= 1.2f ? &tired : &advance;
        COURSE_CHECK(zclimb_tick(&run->state, &course_world, input, 1.0 / 60, &run->pose)
                     == ZCONTRACT_OK);
        COURSE_CHECK(course_sample(run, digest));
        COURSE_CHECK(run->pose.bottom.y >= previous.bottom.y - 0.001f);
        if (input == &tired) {
            COURSE_CHECK(run->pose.phase == ZCLIMB_RELEASE);
            COURSE_CHECK(run->pose.bottom.x == previous.bottom.x);
            COURSE_CHECK(run->pose.bottom.y == previous.bottom.y);
            COURSE_CHECK(run->pose.bottom.z == previous.bottom.z);
        }
        if (run->pose.phase == ZCLIMB_TRAVERSE) {
            COURSE_CHECK(course_rung(run->pose.left_hand) && course_rung(run->pose.right_hand));
            COURSE_CHECK(course_rung(run->pose.left_foot) && course_rung(run->pose.right_foot));
            COURSE_CHECK(course_limbs_distinct(&run->pose));
            const unsigned plants = course_plants(&run->pose);
            COURSE_CHECK(plants != 0);
            plant_patterns |= 1u << plants;
            left_higher |= run->pose.left_hand.point.y > run->pose.right_hand.point.y
                && run->pose.right_foot.point.y > run->pose.left_foot.point.y;
            right_higher |= run->pose.right_hand.point.y > run->pose.left_hand.point.y
                && run->pose.left_foot.point.y > run->pose.right_foot.point.y;
        }
    }
    COURSE_CHECK(left_higher && right_higher);
    COURSE_CHECK(plant_patterns == 0xEu);
    return course_ladder_release(run, drop);
}

static bool course_rim(struct zclimb_anchor anchor)
{
    return anchor.planted && anchor.point.x == course_ledge.first.x
        && anchor.point.y == course_ledge.first.y
        && anchor.point.z >= course_ledge.first.z && anchor.point.z <= course_ledge.last.z
        && anchor.normal.x == -1;
}

static bool course_wall(struct zclimb_anchor anchor)
{
    return anchor.planted && anchor.point.x == course_ledge.first.x
        && anchor.point.y > 0 && anchor.point.y < course_ledge.first.y
        && anchor.point.z >= course_ledge.first.z && anchor.point.z <= course_ledge.last.z
        && anchor.normal.x == -1;
}

static const char *course_shimmy(struct course_run *run, uint64_t *digest)
{
    const struct zclimb_input input = {1, 1, false};
    bool retained = false;
    bool replanted = false;
    for (unsigned tick = 0; tick < 600 && !run->pose.edge_stop; ++tick) {
        const struct zclimb_pose before = run->pose;
        COURSE_CHECK(zclimb_tick(&run->state, &course_world, &input, 1.0 / 60, &run->pose)
                     == ZCONTRACT_OK);
        COURSE_CHECK(course_sample(run, digest));
        COURSE_CHECK(run->pose.bottom.z >= before.bottom.z - 0.001f);
        if (before.phase == ZCLIMB_TRAVERSE && run->pose.bottom.z > before.bottom.z) {
            const bool left = run->pose.left_hand.point.z == before.left_hand.point.z;
            const bool right = run->pose.right_hand.point.z == before.right_hand.point.z;
            retained |= left && right && course_plants(&run->pose) == 3;
            replanted |= !left || !right;
            COURSE_CHECK(course_plants(&run->pose) != 0);
        }
    }
    COURSE_CHECK(retained && replanted);
    COURSE_CHECK(run->pose.edge_stop && run->pose.phase == ZCLIMB_TRAVERSE);
    COURSE_CHECK(course_rim(run->pose.left_hand) && course_rim(run->pose.right_hand));
    COURSE_CHECK(course_wall(run->pose.left_foot) && course_wall(run->pose.right_foot));
    COURSE_CHECK(run->pose.bottom.z > 9 && run->pose.bottom.z <= course_ledge.last.z);
    const float end = run->pose.bottom.z;
    COURSE_CHECK(zclimb_tick(&run->state, &course_world, &input, 1.0 / 60, &run->pose)
                 == ZCONTRACT_OK);
    COURSE_CHECK(run->pose.edge_stop && run->pose.bottom.z == end);
    COURSE_CHECK(course_sample(run, digest));
    return NULL;
}

static const char *course_case_run(enum course_case which, uint64_t *digest)
{
    struct course_run run = {0};
    run.pose.bottom = (struct zcol_vec3){7, -8, 9};
    unsigned char state_before[sizeof(run.state)], pose_before[sizeof(run.pose)];
    memcpy(state_before, &run.state, sizeof(run.state));
    memcpy(pose_before, &run.pose, sizeof(run.pose));
    course_word(digest, (uint32_t)which);
    const enum zcontract_err status = course_start(which, &run);
    course_word(digest, (uint32_t)status);
    if (which == COURSE_LOW_MANTLE) {
        COURSE_CHECK(status == ZCONTRACT_DENIED);
        COURSE_CHECK(memcmp(state_before, &run.state, sizeof(run.state)) == 0);
        COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
        return NULL;
    }
    COURSE_CHECK(status == ZCONTRACT_OK && run.pose.phase == ZCLIMB_APPROACH);
    COURSE_CHECK(course_sample(&run, digest));
    switch (which) {
    case COURSE_STAIR:
    case COURSE_VAULT:
    case COURSE_MANTLE:
        return course_over(which, &run, digest);
    case COURSE_LADDER:
    case COURSE_DROP:
        return course_up(&run, digest, which == COURSE_DROP);
    case COURSE_LEDGE:
        return course_shimmy(&run, digest);
    default:
        return "unknown course case";
    }
}
#endif
