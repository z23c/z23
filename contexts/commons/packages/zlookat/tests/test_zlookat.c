/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat/zlookat.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define DEG 0.01745329251994329577
#define DT (1.0 / 60)
#define REQUIRE(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return false; } } while (0)
#define OK(expr) REQUIRE((expr) == ZCONTRACT_OK)

static const zdq_pose root = {.real = {.w = 1}};

static bool init_default(zlookat_state *s, size_t capacity)
{
    zlookat_config c;
    OK(zlookat_defaults(&c));
    OK(zlookat_init(s, &c, capacity));
    return true;
}

static zlookat_target target(uint64_t id, double yaw_deg, double range)
{
    double a = yaw_deg * DEG;
    return (zlookat_target){
        .id = id, .kind = ZLOOKAT_POINT, .priority = 1, .salience = 1,
        .world = {range * sin(a), 0, -range * cos(a)}
    };
}

static void joint_array(zlookat_output o, zlookat_joint_pose joints[ZLOOKAT_JOINT_COUNT])
{
    joints[ZLOOKAT_TORSO] = o.torso;
    joints[ZLOOKAT_NECK] = o.neck;
    joints[ZLOOKAT_HEAD] = o.head;
    joints[ZLOOKAT_EYE_LEFT] = o.eye_left;
    joints[ZLOOKAT_EYE_RIGHT] = o.eye_right;
}

static bool check_joint(zlookat_joint_pose joint, zlookat_joint_pose prev, zlookat_limits l)
{
    zanim_quat q = joint.delta, p = prev.delta;
    double norm = hypot(hypot(q.x, q.y), hypot(q.z, q.w));
    REQUIRE(fabs(norm - 1) < 1e-7);
    double yaw = -joint.angles.yaw / 2, pitch = joint.angles.pitch / 2;
    zdq_quat expected = {cos(yaw) * cos(pitch), cos(yaw) * sin(pitch),
                         sin(yaw) * cos(pitch), -sin(yaw) * sin(pitch)};
    REQUIRE(hypot(hypot(q.w - expected.w, q.x - expected.x),
                  hypot(q.y - expected.y, q.z - expected.z)) < 1e-7);
    REQUIRE(joint.angles.yaw >= l.min.yaw && joint.angles.yaw <= l.max.yaw);
    REQUIRE(joint.angles.pitch >= l.min.pitch && joint.angles.pitch <= l.max.pitch);
    double angle_step = hypot(joint.angles.yaw - prev.angles.yaw,
                              joint.angles.pitch - prev.angles.pitch);
    REQUIRE(angle_step <= l.speed_rad_s * DT + 1e-12);
    double chord = hypot(hypot(q.x - p.x, q.y - p.y), hypot(q.z - p.z, q.w - p.w));
    REQUIRE(4 * asin(chord / 2) <= l.speed_rad_s * DT + 2e-7);
    return true;
}

static void hash_number(struct zcontract_digest *digest, double number)
{
    if (!digest) return;
    uint64_t bits = (uint64_t)llround(number * 1000000);
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(bits >> (8 * i));
    zcontract_digest_update(digest, bytes, sizeof(bytes));
}

static bool check_frame(struct zcontract_digest *digest, const zlookat_state *s,
                        zlookat_output out, zlookat_output previous)
{
    zlookat_joint_pose joints[ZLOOKAT_JOINT_COUNT], prev[ZLOOKAT_JOINT_COUNT];
    joint_array(out, joints);
    joint_array(previous, prev);
    for (size_t i = 0; i < ZLOOKAT_JOINT_COUNT; ++i) {
        REQUIRE(check_joint(joints[i], prev[i], s->config.limits[i]));
        hash_number(digest, joints[i].angles.yaw);
        hash_number(digest, joints[i].angles.pitch);
    }
    REQUIRE(isfinite(out.gaze_error_rad) && out.gaze_error_rad >= 0);
    REQUIRE(out.blend_weight >= 0 && out.blend_weight <= 1);
    hash_number(digest, out.gaze_error_rad);
    hash_number(digest, out.blend_weight);
    hash_number(digest, (double)out.active_target_id);
    return true;
}

static bool step_frame(struct zcontract_digest *digest, zlookat_state *s, zlookat_output *out)
{
    zlookat_output previous = *out;
    OK(zlookat_step(s, &root, DT, out));
    return check_frame(digest, s, *out, previous);
}

static bool saccade(struct zcontract_digest *digest)
{
    zlookat_state s;
    zlookat_output out;
    REQUIRE(init_default(&s, 2));
    zlookat_target t = target(1, 0, 10);
    OK(zlookat_set_target(&s, &t));
    OK(zlookat_step(&s, &root, DT, &out));
    t = target(1, 50, 10);
    OK(zlookat_set_target(&s, &t));
    int acquired = 0;
    for (int frame = 1; frame <= 90; ++frame) {
        REQUIRE(step_frame(digest, &s, &out));
        if (frame == 1) {
            REQUIRE(out.eye_left.angles.yaw > out.neck.angles.yaw + out.head.angles.yaw);
            REQUIRE(out.eye_left.angles.yaw > out.torso.angles.yaw);
        }
        if (!acquired && out.gaze_error_rad < 0.5 * DEG) acquired = frame;
    }
    REQUIRE(acquired > 0 && acquired <= 6);
    REQUIRE(out.gaze_error_rad < 0.5 * DEG);
    REQUIRE(fabs(out.torso.angles.yaw / DEG - 10) < 0.1);
    REQUIRE(fabs((out.neck.angles.yaw + out.head.angles.yaw) / DEG - 25) < 0.1);
    return true;
}

static bool vergence(struct zcontract_digest *digest)
{
    zlookat_state s;
    zlookat_output out;
    REQUIRE(init_default(&s, 1));
    OK(zlookat_step(&s, &root, DT, &out));
    const double ranges[] = {10, 0.5, 0.05};
    for (size_t i = 0; i < sizeof(ranges) / sizeof(*ranges); ++i) {
        zlookat_target t = target(2, 0, ranges[i]);
        OK(zlookat_set_target(&s, &t));
        for (int frame = 0; frame < 12; ++frame) REQUIRE(step_frame(digest, &s, &out));
        double expected = atan2(s.config.ipd_m / 2, fmax(0.25, ranges[i]));
        REQUIRE(fabs(out.eye_left.angles.yaw - expected) < s.config.deadband_rad);
        REQUIRE(fabs(out.eye_right.angles.yaw + expected) < s.config.deadband_rad);
        REQUIRE(out.gaze_error_rad < s.config.deadband_rad);
    }
    return true;
}

static bool disengage(struct zcontract_digest *digest)
{
    zlookat_state s;
    zlookat_output out;
    REQUIRE(init_default(&s, 1));
    zlookat_target t = target(3, 60, 10);
    OK(zlookat_set_target(&s, &t));
    for (int i = 0; i < 60; ++i) OK(zlookat_step(&s, &root, DT, &out));
    for (int i = 0; i < 120; ++i) {
        double yaw = fmod(340 + i, 360.0) - 180;
        t = target(3, i < 40 ? yaw : -160, 10);
        OK(zlookat_set_target(&s, &t));
        zlookat_output previous = out;
        REQUIRE(step_frame(digest, &s, &out));
        REQUIRE(out.active_target_id == 0);
        REQUIRE(out.blend_weight <= previous.blend_weight + 1e-12);
        REQUIRE(out.eye_left.angles.yaw >= 0);
        if (i == 0) REQUIRE(out.blend_weight > 0 && out.blend_weight < 1);
    }
    REQUIRE(out.blend_weight == 0);
    REQUIRE(fabs(out.torso.angles.yaw) < 0.01 * DEG);
    REQUIRE(fabs(out.head.angles.yaw) < 0.01 * DEG);
    REQUIRE(fabs(out.eye_left.angles.yaw) < 0.01 * DEG);
    return true;
}

static bool attention(struct zcontract_digest *digest)
{
    zlookat_state s;
    zlookat_output out;
    REQUIRE(init_default(&s, 2));
    zlookat_target a = target(4, -20, 10), b = target(5, 20, 10);
    OK(zlookat_set_target(&s, &b));
    OK(zlookat_set_target(&s, &a));
    OK(zlookat_step(&s, &root, DT, &out));
    REQUIRE(out.active_target_id == 4);
    for (int i = 0; i < 24; ++i) {
        a.salience = i % 2 ? 1 : 0.98;
        b.salience = i % 2 ? 0.98 : 1;
        OK(zlookat_set_target(&s, &a));
        OK(zlookat_set_target(&s, &b));
        REQUIRE(step_frame(digest, &s, &out));
        REQUIRE(out.active_target_id == 4);
    }
    a.decay_per_s = 1;
    OK(zlookat_set_target(&s, &a));
    for (int i = 0; i < 10; ++i) OK(zlookat_step(&s, &root, DT, &out));
    REQUIRE(out.active_target_id == 5);
    OK(zlookat_remove_target(&s, 5));
    OK(zlookat_step(&s, &root, DT, &out));
    REQUIRE(out.active_target_id == 4);
    zdq_pose rotated, inverse;
    zdq_vec ignored;
    a.world = (zdq_vec){DBL_MAX, DBL_MAX, 0};
    REQUIRE(zdq_make((zdq_quat){1, 0, 0, tan(22.5 * DEG)}, (zdq_vec){0}, &rotated));
    REQUIRE(zdq_inverse(rotated, &inverse) && !zdq_point(inverse, a.world, &ignored));
    OK(zlookat_set_target(&s, &a));
    b = target(5, 0, 10);
    OK(zlookat_set_target(&s, &b));
    OK(zlookat_step(&s, &rotated, DT, &out));
    REQUIRE(out.active_target_id == 5);
    return true;
}

static bool envelope_and_switch(int limit)
{
    zlookat_config c;
    zlookat_state s;
    zlookat_output out;
    OK(zlookat_defaults(&c));
    c.max_total_yaw = limit * DEG;
    OK(zlookat_init(&s, &c, 1));
    zlookat_target t = target(7, -fmin(limit - 10, 100), 10);
    OK(zlookat_step(&s, &root, DT, &out));
    OK(zlookat_set_target(&s, &t));
    for (int i = 0; i < 90; ++i) REQUIRE(step_frame(NULL, &s, &out));
    double old_yaw = out.eye_left.angles.yaw;
    OK(zlookat_remove_target(&s, 7));
    t = target(8, limit - 10, 10);
    OK(zlookat_set_target(&s, &t));
    REQUIRE(step_frame(NULL, &s, &out));
    REQUIRE(out.active_target_id == 8 && out.eye_left.angles.yaw > old_yaw);
    for (int yaw = limit - 9; yaw <= limit + 20; ++yaw) {
        double old_weight = out.blend_weight;
        t = target(8, yaw, 10);
        OK(zlookat_set_target(&s, &t));
        REQUIRE(step_frame(NULL, &s, &out));
        REQUIRE(out.blend_weight <= old_weight + 1e-12);
        REQUIRE(old_weight - out.blend_weight <= 4 * DT + 1e-12);
        if (yaw != limit) REQUIRE(out.active_target_id == (yaw < limit ? 8 : 0));
        if (yaw == limit - 5) REQUIRE(out.blend_weight < 1);
        if (yaw == limit + 1) REQUIRE(out.blend_weight > 0);
    }
    REQUIRE(out.blend_weight == 0);
    return true;
}

static bool check_focus_ray(zlookat_output out, zdq_pose pose, zdq_vec world)
{
    zdq_pose inverse, chain = root;
    zdq_vec focus, ray;
    REQUIRE(zdq_inverse(pose, &inverse) && zdq_direction(inverse, world, &focus));
    double scale = hypot(hypot(focus.x, focus.y), focus.z);
    zlookat_joint_pose joints[ZLOOKAT_JOINT_COUNT];
    joint_array(out, joints);
    for (size_t i = 0; i < ZLOOKAT_JOINT_COUNT; ++i) {
        zanim_quat q = joints[i].delta;
        zdq_pose joint;
        REQUIRE(zdq_make((zdq_quat){q.w, q.x, q.y, q.z}, (zdq_vec){0}, &joint));
        REQUIRE(zdq_mul(chain, joint, &joint));
        if (i < ZLOOKAT_EYE_LEFT) {
            chain = joint;
            continue;
        }
        REQUIRE(zdq_direction(joint, (zdq_vec){0, 0, -1}, &ray));
        REQUIRE(hypot(hypot(ray.x - focus.x / scale, ray.y - focus.y / scale),
                      ray.z - focus.z / scale) < 2 * sin(0.1 * DEG));
    }
    return true;
}

static bool direction_and_jitter(struct zcontract_digest *digest)
{
    zlookat_config c;
    zlookat_state s, replay, stable;
    OK(zlookat_defaults(&c));
    c.jitter_rad = 0.1 * DEG;
    c.eye_center_m = (zdq_vec){0, 1.6, 0};
    OK(zlookat_init(&s, &c, 1));
    zlookat_target t = {.id = 6, .kind = ZLOOKAT_DIRECTION, .world = {0.3, 0.2, -1},
                        .priority = 1, .salience = 1};
    OK(zlookat_set_target(&s, &t));
    c.jitter_rad = 0;
    OK(zlookat_init(&stable, &c, 1));
    OK(zlookat_set_target(&stable, &t));
    zlookat_output out, same, quiet;
    zdq_pose rotated;
    REQUIRE(zdq_make((zdq_quat){1, 0, 0.2, 0}, (zdq_vec){12, -20, 3}, &rotated));
    OK(zlookat_step(&s, &rotated, DT, &out));
    replay = s;
    OK(zlookat_step(&stable, &rotated, DT, &quiet));
    bool jittered = false;
    for (int i = 0; i < 90; ++i) {
        zlookat_output previous = out;
        OK(zlookat_step(&s, &rotated, DT, &out));
        OK(zlookat_step(&replay, &rotated, DT, &same));
        OK(zlookat_step(&stable, &rotated, DT, &quiet));
        REQUIRE(check_frame(digest, &s, out, previous));
        REQUIRE(out.eye_left.angles.yaw == same.eye_left.angles.yaw);
        REQUIRE(out.eye_left.angles.pitch == same.eye_left.angles.pitch);
        REQUIRE(out.eye_left.angles.yaw == out.eye_right.angles.yaw);
        if (i > 60 && fabs(out.eye_left.angles.yaw - quiet.eye_left.angles.yaw) > 0.025 * DEG)
            jittered = true;
    }
    REQUIRE(out.gaze_error_rad < 0.2 * DEG);
    REQUIRE(jittered);
    return check_focus_ray(out, rotated, t.world);
}

static bool validation(void)
{
    zlookat_state s;
    REQUIRE(init_default(&s, 1));
    zlookat_output out = {0};
    unsigned char before[sizeof(s)], before_out[sizeof(out)];
    memcpy(before, &s, sizeof(before));
    memcpy(before_out, &out, sizeof(before_out));
    REQUIRE(zlookat_step(NULL, &root, DT, &out) == ZCONTRACT_INVALID_ARG);
    REQUIRE(zlookat_step(&s, &root, DT, NULL) == ZCONTRACT_INVALID_ARG);
    const zdq_pose bad_real = {.real = {.w = NAN}};
    const zdq_pose bad_dual = {.real = {.w = 1}, .dual = {.x = INFINITY}};
    const struct { const zdq_pose *pose; double dt; } cases[] = {
        {NULL, DT}, {&root, 0}, {&root, -DT}, {&root, NAN}, {&root, INFINITY},
        {&bad_real, DT}, {&bad_dual, DT}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        REQUIRE(zlookat_step(&s, cases[i].pose, cases[i].dt, &out) == ZCONTRACT_INVALID_ARG);
        REQUIRE(memcmp(before, &s, sizeof(before)) == 0);
        REQUIRE(memcmp(before_out, &out, sizeof(before_out)) == 0);
    }
    return true;
}

static bool validation_queue(void)
{
    zlookat_config c;
    zlookat_state s;
    OK(zlookat_defaults(&c));
    OK(zlookat_init(&s, &c, 1));
    zlookat_target t = target(1, 0, 2);
    OK(zlookat_set_target(&s, &t));
    unsigned char before[sizeof(s)];
    memcpy(before, &s, sizeof(before));
    const struct { double *field; double value; } configs[] = {
        {&c.eye_center_m.x, NAN}, {&c.ipd_m, 0}, {&c.ipd_m, -1}, {&c.ipd_m, INFINITY},
        {&c.max_total_yaw, 180 * DEG}, {&c.max_total_pitch, 91 * DEG},
        {&c.deadband_rad, -DEG}, {&c.jitter_rad, 2 * DEG}, {&c.hysteresis, NAN},
        {&c.limits[ZLOOKAT_HEAD].min.yaw, 2}, {&c.limits[ZLOOKAT_NECK].speed_rad_s, 0}
    };
    for (size_t i = 0; i < sizeof(configs) / sizeof(*configs); ++i) {
        double saved = *configs[i].field;
        *configs[i].field = configs[i].value;
        REQUIRE(zlookat_init(&s, &c, 1) == ZCONTRACT_INVALID_ARG);
        REQUIRE(memcmp(before, &s, sizeof(before)) == 0);
        *configs[i].field = saved;
    }
    REQUIRE(zlookat_init(&s, &c, 0) == ZCONTRACT_CAPACITY && !memcmp(before, &s, sizeof(before)));
    REQUIRE(zlookat_init(&s, &c, ZLOOKAT_MAX_TARGETS + 1) == ZCONTRACT_CAPACITY &&
            !memcmp(before, &s, sizeof(before)));
    REQUIRE(zlookat_set_target(&s, NULL) == ZCONTRACT_INVALID_ARG && !memcmp(before, &s, sizeof(before)));
    t.id = 2;
    REQUIRE(zlookat_set_target(&s, &t) == ZCONTRACT_CAPACITY && !memcmp(before, &s, sizeof(before)));
    const zlookat_target invalid[] = {
        {.id = 0}, {.id = 1, .world = {0, 0, NAN}}, {.id = 1, .world = {0, 0, INFINITY}},
        {.id = 1, .priority = -0.1}, {.id = 1, .salience = 1.1}, {.id = 1, .decay_per_s = NAN},
        {.id = 1, .kind = ZLOOKAT_DIRECTION}, {.id = 1, .kind = (enum zlookat_target_kind)99}
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        REQUIRE(zlookat_set_target(&s, &invalid[i]) == ZCONTRACT_INVALID_ARG);
        REQUIRE(memcmp(before, &s, sizeof(before)) == 0);
    }
    REQUIRE(zlookat_remove_target(&s, 0) == ZCONTRACT_INVALID_ARG && !memcmp(before, &s, sizeof(before)));
    REQUIRE(zlookat_remove_target(&s, 2) == ZCONTRACT_NOT_FOUND);
    REQUIRE(memcmp(before, &s, sizeof(before)) == 0);
    return true;
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!saccade(&digest) || !vergence(&digest) || !disengage(&digest) ||
        !attention(&digest) || !direction_and_jitter(&digest) ||
        !envelope_and_switch(140) || !envelope_and_switch(90) || !validation() || !validation_queue()) return 1;
    uint64_t value = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", value);
    return value == UINT64_C(0x3117a218e6b0188e) ? 0 : 1;
}
