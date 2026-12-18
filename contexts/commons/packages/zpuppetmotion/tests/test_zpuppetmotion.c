/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: analytical checks, replay and failure atomicity. */
#include "zpuppetmotion/zpuppetmotion.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void check(int *errors, bool ok, const char *what, int line)
{
    if (!ok) {
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, what);
        ++*errors;
    }
}

#define CHECK(x) check(errors, (x), #x, __LINE__)
#define NEAR(a, b) CHECK(fabsf((a) - (b)) < .00001f)

static void springs(int *errors)
{
    struct zpm_spring s = {0};
    for (int j = 0; j < 180; ++j) {
        float old = s.value;
        CHECK(zpm_spring_step(&s, 1, 10, 1.f / 60));
        CHECK(s.value >= old);
        CHECK(s.value <= 1);
    }
    NEAR(s.value, 1);
    NEAR(s.velocity, 0);
    s = (struct zpm_spring){2, -1};
    CHECK(zpm_spring_step(&s, 1, 4, .25f));
    NEAR(s.value, 1 + 1.75f * expf(-1));
    NEAR(s.velocity, -4 * expf(-1));
    CHECK(zpm_spring_step(&s, -1, 10000, .25f));
    NEAR(s.value, -1);
    s = (struct zpm_spring){0};
    CHECK(zpm_spring_step(&s, 1, 10, 1e-9f));
    CHECK(s.value >= 0 && s.value <= 1 && s.velocity >= 0);
    s = (struct zpm_spring){0};
    CHECK(zpm_spring_step(&s, 1, .000105f, 1.f / 60));
    CHECK(s.value >= 0 && s.value <= 1 && s.velocity >= 0);
}

static void legs(int *errors)
{
    float h, k;
    CHECK(zpm_leg_ik_2bone(1, 1, 1, 1, &h, &k));
    NEAR(h, acosf(0));
    NEAR(k, acosf(0));
    CHECK(zpm_leg_ik_2bone(2, 0, 1, 1, &h, &k));
    NEAR(h, 0);
    NEAR(k, 0);
    CHECK(zpm_leg_ik_2bone(3, 0, 1, 1, &h, &k));
    NEAR(k, 0);
    NEAR(h, 0);
    CHECK(zpm_leg_ik_2bone(0, 0, 1, 1, &h, &k));
    NEAR(k, acosf(-1));
    CHECK(isfinite(h));
    struct zpm_state s;
    struct zpm_input i = {.ground_y_left = .08f};
    struct zpm_pose p;
    CHECK(zpm_init(&s));
    CHECK(zpm_step(&s, &i, .016f, &p));
    NEAR(p.knee_flex[0] - p.knee_flex[1], 2 * (acosf(.77f / .9f) - acosf(.85f / .9f)));
    NEAR(p.foot_contact[0], 1);
    NEAR(p.foot_contact[1], 1);
}

static float forward(const struct zpm_pose *p)
{
    return .45f * (sinf(p->hip_pitch[0]) + sinf(p->hip_pitch[0] - p->knee_flex[0]));
}

static void planted(int *errors)
{
    struct zpm_state s;
    struct zpm_input i = {.move_z = 1.5f};
    struct zpm_pose p;
    CHECK(zpm_init(&s));
    for (int t = 0; t < 120; ++t)
        CHECK(zpm_step(&s, &i, 1.f / 60, &p));
    s.gait_phase = .15f;
    CHECK(zpm_step(&s, &i, 1.f / 60, &p));
    float start = forward(&p);
    CHECK(zpm_step(&s, &i, 1.f / 60, &p));
    NEAR(forward(&p) - start, -1.5f / 60);
    NEAR(p.foot_contact[0], 1);
    float before = forward(&p);
    i.move_z = -1.5f;
    CHECK(zpm_step(&s, &i, 1.f / 60, &p));
    CHECK(fabsf(forward(&p) - before) < .04f);
    i.move_z = 0;
    i.move_x = 1.5f;
    i.body_yaw = .1f;
    i.crouch_target = 1;
    CHECK(zpm_step(&s, &i, .1f, &p));
    CHECK(s.turn_bank.value < 0);
    CHECK(p.pelvis_bob_m < -.07f);
    CHECK(fabsf(p.hip_roll[0]) > .05f);
}

static void range(int *errors, float x, float lo, float hi, const char *name, int line)
{
    check(errors, x >= lo && x <= hi, name, line);
}

#define RANGE(x, a, b) range(errors, p->x, a, b, #x, __LINE__)
#define UNIT(x) RANGE(x, 0, 1)

static void anatomy(int *errors, const struct zpm_pose *p)
{
    CHECK(zpm_pose_digest(p) != 0);
    RANGE(pelvis_bob_m, -.5f, .05f);
    RANGE(pelvis_sway_m, -.05f, .05f);
    RANGE(pelvis_pitch, -.3f, .3f);
    RANGE(pelvis_yaw, -.2f, .2f);
    RANGE(pelvis_roll, -.2f, .2f);
    RANGE(spine_pitch, -.4f, .4f);
    RANGE(spine_yaw, -.2f, .2f);
    RANGE(spine_roll, -.3f, .3f);
    RANGE(chest_pitch, -.2f, .2f);
    RANGE(chest_yaw, -.2f, .2f);
    UNIT(chest_breath);
    RANGE(neck_pitch, -.35f, .35f);
    RANGE(neck_yaw, -.5f, .5f);
    RANGE(head_pitch, -.6f, .6f);
    RANGE(head_yaw, -.9f, .9f);
    RANGE(head_roll, -.2f, .2f);
    UNIT(blink);
    UNIT(brow_up);
    UNIT(smile);
    UNIT(frown);
    UNIT(pucker);
    UNIT(press);
    for (int j = 0; j < 2; ++j) {
        RANGE(clavicle_lift[j], 0, .35f);
        RANGE(shoulder_pitch[j], -.9f, 2.8f);
        RANGE(shoulder_roll[j], -1, 1);
        RANGE(shoulder_yaw[j], -.7f, .7f);
        RANGE(elbow_flex[j], 0, 2.3f);
        RANGE(wrist_pitch[j], -.6f, .6f);
        RANGE(wrist_roll[j], -.8f, .8f);
        RANGE(hip_pitch[j], -.6f, 2.2f);
        RANGE(hip_roll[j], -.8f, .8f);
        RANGE(knee_flex[j], 0, 2.5f);
        RANGE(ankle_pitch[j], -.8f, .85f);
        RANGE(toe_flex[j], 0, .55f);
        UNIT(foot_contact[j]);
        UNIT(finger_spread[j]);
        for (int k = 0; k < 5; ++k)
            UNIT(finger_curl[j][k]);
    }
}

static struct zpm_input cue(int t)
{
    struct zpm_input i = {.emotion_weight = 1};
    if (t >= 18 && t < 52)
        i.move_z = 1.7f;
    if (t >= 52 && t < 69)
        i.move_z = 7;
    if (t >= 69 && t < 75)
        i.air_height = .32f;
    if (t >= 84 && t < 164) {
        i.gesture = (enum zpm_gesture)(1 + (t - 84) / 16);
        i.emotion = (enum zpm_emotion)(1 + ((t - 84) / 16) % 3);
    }
    if (t >= 164) {
        i.has_look_target = true;
        i.root_pos[0] = 2;
        i.look_target[0] = 5;
        i.look_target[1] = 2;
        i.look_target[2] = 3;
    }
    return i;
}

static void expression(int *errors, int t, const struct zpm_pose *p)
{
    switch (t) {
    case 99:
        CHECK(p->finger_spread[1] > .85f);
        CHECK(p->shoulder_roll[1] > .8f);
        NEAR(p->smile, 1);
        break;
    case 115:
        CHECK(p->finger_curl[1][1] < .02f);
        CHECK(p->finger_curl[1][2] > .8f);
        CHECK(p->press > .8f);
        CHECK(p->frown > .5f);
        break;
    case 131:
        CHECK(p->elbow_flex[1] > 1.8f);
        CHECK(p->finger_curl[1][2] < .2f);
        CHECK(p->pucker > .7f);
        NEAR(p->brow_up, 1);
        break;
    case 147:
        for (int j = 0; j < 2; ++j) {
            CHECK(p->shoulder_pitch[j] > 2.5f);
            for (int k = 0; k < 5; ++k)
                CHECK(p->finger_curl[j][k] > .93f);
        }
        break;
    case 163:
        CHECK(p->pelvis_bob_m < -.4f);
        CHECK(p->knee_flex[0] > 1.5f);
        break;
    case 179:
        CHECK(p->head_yaw > .4f);
        CHECK(p->neck_pitch > .1f);
        break;
    }
}

static uint64_t replay(int *errors)
{
    struct zpm_state s;
    struct zpm_pose p;
    bool left = false, right = false;
    uint64_t hash = UINT64_C(14695981039346656037);
    CHECK(zpm_init(&s));
    for (int t = 0; t < 180; ++t) {
        struct zpm_input i = cue(t);
        CHECK(zpm_step(&s, &i, 1.f / 30, &p));
        anatomy(errors, &p);
        expression(errors, t, &p);
        uint64_t d = zpm_pose_digest(&p);
        CHECK(d == zpm_pose_digest(&s.last_pose));
        for (int b = 0; b < 8; ++b)
            hash = (hash ^ ((d >> (8 * b)) & 255)) * UINT64_C(1099511628211);
        if (t == 6) {
            CHECK(p.blink > .9f);
            CHECK(p.chest_breath > .6f);
        }
        if (t == 18) {
            CHECK(s.speed.value > 0);
            CHECK(s.speed.value < .3f);
        }
        if (t >= 25 && t < 52) {
            CHECK(p.pelvis_yaw * p.chest_yaw <= 0);
            left |= p.foot_contact[0] - p.foot_contact[1] > .9f;
            right |= p.foot_contact[1] - p.foot_contact[0] > .9f;
        }
        if (t == 68) {
            CHECK(p.spine_pitch > .15f);
            CHECK(p.finger_curl[0][4] > .85f);
        }
        if (t == 70)
            NEAR(p.foot_contact[0] + p.foot_contact[1], 0);
        if (t == 76) {
            CHECK(p.pelvis_bob_m < -.1f);
            CHECK(p.knee_flex[0] > 1);
        }
        if (t == 83)
            CHECK(p.pelvis_bob_m > -.03f);
    }
    CHECK(left);
    CHECK(right);
    return hash;
}

static void reject(int *errors, struct zpm_state *s, const struct zpm_input *i, float dt)
{
    unsigned char before[sizeof *s];
    memcpy(before, s, sizeof before);
    struct zpm_pose p = s->last_pose, zero = {0};
    CHECK(!zpm_step(s, i, dt, &p));
    CHECK(memcmp(&p, &zero, sizeof p) == 0);
    CHECK(memcmp(s, before, sizeof before) == 0);
}

static void failures(int *errors)
{
    struct zpm_state s;
    struct zpm_input i = {0};
    struct zpm_pose p, zero = {0};
    CHECK(!zpm_init(NULL));
    CHECK(zpm_init(&s));
    CHECK(zpm_step(&s, &i, .25f, &p));
    CHECK(!zpm_step(NULL, &i, .1f, &p));
    CHECK(memcmp(&p, &zero, sizeof p) == 0);
    CHECK(!zpm_step(&s, &i, .1f, NULL));
    reject(errors, &s, NULL, .1f);
    const float sub = FLT_MIN * .5f;
    const float bad[] = {0, -1, sub, .251f, INFINITY, NAN};
    for (int j = 0; j < 6; ++j) {
        reject(errors, &s, &i, bad[j]);
        struct zpm_spring spring = {1, 2};
        CHECK(!zpm_spring_step(&spring, 0, 1, bad[j]));
        NEAR(spring.value, 0);
        NEAR(spring.velocity, 0);
    }
    const struct zpm_input invalid[] = {{.gesture = ZPM_GESTURE_COUNT},
                                        {.emotion = ZPM_EMOTION_COUNT},
                                        {.gesture = (enum zpm_gesture) - 1},
                                        {.emotion = (enum zpm_emotion) - 1},
                                        {.move_z = NAN},
                                        {.body_yaw = INFINITY},
                                        {.ground_y_right = NAN},
                                        {.look_target = {0, NAN}},
                                        {.root_pos = {INFINITY}},
                                        {.crouch_target = 1.1f},
                                        {.air_height = -.1f},
                                        {.emotion_weight = NAN},
                                        {.emotion_weight = -1}};
    for (size_t j = 0; j < sizeof invalid / sizeof *invalid; ++j)
        reject(errors, &s, &invalid[j], .1f);
    struct zpm_spring spring = {1, 2};
    CHECK(!zpm_spring_step(NULL, 0, 1, .1f));
    CHECK(!zpm_spring_step(&spring, NAN, 1, .1f));
    CHECK(!zpm_spring_step(&spring, 0, 0, .1f));
    CHECK(!zpm_spring_step(&spring, 0, sub, .1f));
    CHECK(!zpm_spring_step(&spring, 0, INFINITY, .1f));
    float h = 1, k = 1;
    CHECK(!zpm_leg_ik_2bone(NAN, 0, 1, 1, &h, &k));
    NEAR(h, 0);
    NEAR(k, 0);
    CHECK(!zpm_leg_ik_2bone(1, 0, 0, 1, &h, &k));
    CHECK(!zpm_leg_ik_2bone(1, 0, sub, 1, &h, &k));
    CHECK(!zpm_leg_ik_2bone(1, 0, 1, sub, &h, &k));
    CHECK(!zpm_leg_ik_2bone(1, 0, 1, 1, NULL, &k));
    CHECK(!zpm_pose_digest(NULL));
    CHECK(zpm_pose_digest(&zero) == UINT64_C(0xe7f6c4b09523c5e5));
    s.velocity_z.value = NAN;
    reject(errors, &s, &i, .1f);
    p.finger_curl[1][4] = INFINITY;
    CHECK(!zpm_pose_digest(&p));
}

int main(void)
{
    int count = 0, *errors = &count;
    springs(errors);
    legs(errors);
    planted(errors);
    failures(errors);
    uint64_t digest = replay(errors);
    CHECK(digest == replay(errors));
    if (count)
        return 1;
    return printf("zpuppetmotion: all tests passed digest=%016llx\n", (unsigned long long)digest) < 0;
}
