/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: procedural gait, grounded legs and expressive upper body. */
#include "zpuppetmotion/zpuppetmotion.h"

#include <math.h>
#include <stddef.h>

#define TAU 6.283185307179586f

static float limit(float x, float low, float high)
{
    return fmaxf(low, fminf(high, x));
}

static bool pos_normal(float x)
{
    return isnormal(x) && x > 0;
}

static bool time_ok(float dt)
{
    return pos_normal(dt) && dt <= 0.25f;
}

bool zpm_spring_step(struct zpm_spring *s, float target, float omega, float dt)
{
    if (!s)
        return false;
    double value = s->value, d = value - target, v = s->velocity;
    *s = (struct zpm_spring){0};
    if (!time_ok(dt) || !isfinite(d) || !isfinite(v) || !pos_normal(omega))
        return false;
    double u = (double)omega * dt, e = exp(-u), c = v + omega * d;
    double decay = fmin(0.0, expm1(-u) + u * e);
    double x = value + d * decay + v * dt * e;
    double speed = (v - omega * c * dt) * e;
    if (fabs(x) > 0x1.fffffep127 || fabs(speed) > 0x1.fffffep127)
        return false;
    *s = (struct zpm_spring){(float)x, (float)speed};
    return true;
}

static double angle(double cosine)
{
    return acos(fmin(1, fmax(-1, cosine)));
}

bool zpm_leg_ik_2bone(float y, float z, float thigh, float shin, float *hip, float *knee)
{
    if (hip)
        *hip = 0;
    if (knee)
        *knee = 0;
    if (!hip || !knee || hip == knee || !isfinite(y) || !isfinite(z) || !pos_normal(thigh) ||
        !pos_normal(shin))
        return false;
    double a = thigh, b = shin, r = fmax(fabs(a - b), fmin(a + b, hypot(y, z)));
    double bend = angle((r * r - a * a - b * b) / (2 * a * b));
    double lift = r == 0 ? TAU / 4 : angle((r * r + a * a - b * b) / (2 * r * a));
    *hip = (float)(lift + (y == 0 && z == 0 ? 0 : atan2(z, y)));
    *knee = (float)bend;
    return true;
}

/* Encode signed ten-thousandths least significant byte first, excluding padding. */
uint64_t zpm_pose_digest(const struct zpm_pose *p)
{
    if (!p)
        return 0;
    const float values[] = {
        p->pelvis_bob_m,
        p->pelvis_sway_m,
        p->pelvis_yaw,
        p->pelvis_roll,
        p->pelvis_pitch,
        p->spine_pitch,
        p->spine_yaw,
        p->spine_roll,
        p->chest_pitch,
        p->chest_yaw,
        p->chest_breath,
        p->neck_yaw,
        p->neck_pitch,
        p->head_yaw,
        p->head_pitch,
        p->head_roll,
        p->clavicle_lift[0],
        p->clavicle_lift[1],
        p->shoulder_pitch[0],
        p->shoulder_pitch[1],
        p->shoulder_roll[0],
        p->shoulder_roll[1],
        p->shoulder_yaw[0],
        p->shoulder_yaw[1],
        p->elbow_flex[0],
        p->elbow_flex[1],
        p->wrist_pitch[0],
        p->wrist_pitch[1],
        p->wrist_roll[0],
        p->wrist_roll[1],
        p->hip_pitch[0],
        p->hip_pitch[1],
        p->hip_roll[0],
        p->hip_roll[1],
        p->knee_flex[0],
        p->knee_flex[1],
        p->ankle_pitch[0],
        p->ankle_pitch[1],
        p->toe_flex[0],
        p->toe_flex[1],
        p->foot_contact[0],
        p->foot_contact[1],
        p->finger_curl[0][0],
        p->finger_curl[0][1],
        p->finger_curl[0][2],
        p->finger_curl[0][3],
        p->finger_curl[0][4],
        p->finger_curl[1][0],
        p->finger_curl[1][1],
        p->finger_curl[1][2],
        p->finger_curl[1][3],
        p->finger_curl[1][4],
        p->finger_spread[0],
        p->finger_spread[1],
        p->blink,
        p->brow_up,
        p->smile,
        p->frown,
        p->pucker,
        p->press,
    };
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        if (!isfinite(values[i]))
            return 0;
        double q = round((double)values[i] * 10000);
        uint32_t word = (uint32_t)(int32_t)fmin(INT32_MAX, fmax(INT32_MIN, q));
        for (int j = 0; j < 4; ++j) {
            h = (h ^ (word & 255u)) * UINT64_C(1099511628211);
            word >>= 8;
        }
    }
    return h;
}

static bool input_ok(const struct zpm_input *i)
{
    if (!i || (unsigned)i->gesture >= ZPM_GESTURE_COUNT || (unsigned)i->emotion >= ZPM_EMOTION_COUNT)
        return false;
    const float values[] = {i->move_x,         i->move_z,         i->body_yaw,       i->ground_y_left,
                            i->ground_y_right, i->look_target[0], i->look_target[1], i->look_target[2],
                            i->root_pos[0],    i->root_pos[1],    i->root_pos[2],    i->air_height};
    for (size_t k = 0; k < sizeof values / sizeof *values; ++k)
        if (!isfinite(values[k]))
            return false;
    return i->air_height >= 0 && i->crouch_target >= 0 && i->crouch_target <= 1 &&
           i->emotion_weight >= 0 && i->emotion_weight <= 1;
}

static float wrap(float yaw)
{
    return remainderf(yaw, TAU);
}

static bool gaze(struct zpm_state *s, const struct zpm_input *i, float dt)
{
    double x = (double)i->look_target[0] - i->root_pos[0];
    double y = (double)i->look_target[1] - i->root_pos[1];
    double z = (double)i->look_target[2] - i->root_pos[2];
    double horizontal = hypot(x, z);
    float yaw = 0, pitch = 0;
    if (i->has_look_target && (horizontal > 0 || y != 0)) {
        if (horizontal > 0)
            yaw = limit(wrap((float)atan2(x, z) - wrap(i->body_yaw)), -1.25f, 1.25f);
        pitch = limit((float)atan2(y, horizontal), -.72f, .72f);
    }
    return zpm_spring_step(&s->head_yaw, .65f * yaw, 16, dt) &&
           zpm_spring_step(&s->head_pitch, .65f * pitch, 16, dt) &&
           zpm_spring_step(&s->neck_yaw, .35f * yaw, 10, dt) &&
           zpm_spring_step(&s->neck_pitch, .35f * pitch, 10, dt);
}

static bool history_ok(const struct zpm_state *s)
{
    return isfinite(s->prev_yaw) && isfinite(s->prev_air_height) && isfinite(s->blink_timer) &&
           isfinite(s->breath_phase) && isfinite(s->gait_phase) && isfinite(s->landing.velocity);
}

static bool advance(struct zpm_state *s, const struct zpm_input *i, float dt)
{
    double turn = wrap(wrap(i->body_yaw) - wrap(s->prev_yaw));
    double length = hypot(i->move_x, i->move_z);
    double scale = 9 / fmax(9, length);
    float speed = (float)fmin(9, length);
    if (!zpm_spring_step(&s->velocity_x, (float)(i->move_x * scale), 12, dt) ||
        !zpm_spring_step(&s->velocity_z, (float)(i->move_z * scale), 12, dt))
        return false;
    if (s->prev_air_height > 0 && i->air_height == 0)
        s->landing.velocity = 5;
    s->prev_yaw = i->body_yaw;
    s->prev_air_height = i->air_height;
    s->blink_timer = fmodf(s->blink_timer + dt, 3.4f);
    s->breath_phase = fmodf(s->breath_phase + 1.8f * dt, TAU);
    for (int k = 0; k < ZPM_GESTURE_COUNT; ++k) {
        float w = s->gesture_w[k];
        if (!(w >= 0 && w <= 1))
            return false;
        s->gesture_w[k] += ((k == (int)i->gesture) - w) * (1 - expf(-14 * dt));
    }
    return zpm_spring_step(&s->speed, speed, 12, dt) &&
           zpm_spring_step(&s->lean_pitch, .04f * speed, 9, dt) &&
           zpm_spring_step(&s->turn_bank, (float)fmax(-.24, fmin(.24, -.045 * turn / dt)), 11, dt) &&
           zpm_spring_step(&s->crouch, i->crouch_target, 14, dt) &&
           zpm_spring_step(&s->landing, 0, 15, dt) && gaze(s, i, dt);
}

static bool torso(struct zpm_state *s, struct zpm_pose *p, float drive, float sit, float dt)
{
    float swing = sinf(TAU * s->gait_phase) * drive;
    if (dt > 0 && !zpm_spring_step(&s->pelvis_sway, .037f * swing, 22, dt))
        return false;
    float breath = sinf(s->breath_phase);
    p->pelvis_sway_m = s->pelvis_sway.value;
    p->pelvis_bob_m = -.035f * fabsf(swing) - .44f * sit -
                      (1 - sit) * (.23f * s->crouch.value + limit(s->landing.value, 0, .14f));
    p->pelvis_roll = .055f * swing + .45f * s->turn_bank.value;
    p->pelvis_pitch = .4f * s->lean_pitch.value + .13f * s->crouch.value;
    p->pelvis_yaw = .14f * cosf(TAU * s->gait_phase) * drive;
    p->spine_pitch = .6f * s->lean_pitch.value + .12f * s->crouch.value;
    p->spine_yaw = -.5f * p->pelvis_yaw;
    p->spine_roll = s->turn_bank.value - p->pelvis_roll;
    p->chest_pitch = .021f * breath + .09f * sit;
    p->chest_yaw = -.85f * p->pelvis_yaw;
    p->chest_breath = .5f + .5f * breath;
    p->head_roll = -.34f * s->turn_bank.value;
    p->neck_yaw = s->neck_yaw.value;
    p->head_yaw = s->head_yaw.value;
    p->neck_pitch = s->neck_pitch.value;
    p->head_pitch = s->head_pitch.value + .012f * breath;
    return true;
}

/* During stance, displacement decreases at root speed. Shorten support at
 * higher speeds to keep the stride inside the leg's reach. */
static bool leg(const struct zpm_state *s, const struct zpm_input *i, struct zpm_pose *p, int side,
                float cadence, float drive)
{
    float phase = fmodf(s->gait_phase + side * .5f, 1);
    float speed = s->speed.value;
    float support = limit(.53f * cadence / fmaxf(speed, .01f), .14f, .56f);
    float swing = limit((phase - support) / (1 - support), 0, 1);
    float lift = sinf(swing * TAU * .5f) * drive;
    float offset = phase < support ? (.5f * support - phase) : -.5f * support * cosf(TAU * .5f * swing);
    double sn = sin(i->body_yaw), cs = cos(i->body_yaw);
    double vx = s->velocity_x.value, vz = s->velocity_z.value;
    float sit = s->gesture_w[ZPM_GESTURE_SIT];
    float stride = offset * (1 - sit) / cadence;
    float x = stride * (float)(vx * cs - vz * sn) - p->pelvis_sway_m;
    float z = stride * (float)(vz * cs + vx * sn) + .42f * sit;
    float ground = side ? i->ground_y_right : i->ground_y_left;
    float y = limit(.85f + p->pelvis_bob_m - ground - (.065f + .065f * limit(speed / 6, 0, 1)) * lift -
                        .56f * limit(i->air_height, 0, .25f),
                    .32f, .9f);
    p->hip_roll[side] = atan2f(x, y);
    if (!zpm_leg_ik_2bone(hypotf(y, x), z, .45f, .45f, &p->hip_pitch[side], &p->knee_flex[side]))
        return false;
    p->ankle_pitch[side] = limit(p->knee_flex[side] - p->hip_pitch[side] - .32f * lift, -.8f, .85f);
    p->toe_flex[side] = .42f * lift;
    p->foot_contact[side] = i->air_height > 0 ? 0 : 1 - limit(5 * lift, 0, 1);
    return true;
}

static void hand(const struct zpm_state *s, struct zpm_pose *p, int side)
{
    const float *w = s->gesture_w;
    float wave = side * w[ZPM_GESTURE_WAVE], point = side * w[ZPM_GESTURE_POINT];
    float tap = side * w[ZPM_GESTURE_VISOR_TAP], cheer = w[ZPM_GESTURE_CHEER];
    float sit = w[ZPM_GESTURE_SIT], rest = 1 - wave - point - tap - cheer - sit;
    float fist = limit(s->speed.value / 6, 0, 1);
    p->finger_spread[side] =
        limit(.16f * rest * (1 - fist) + .92f * wave + .24f * point + .1f * tap, 0, 1);
    for (int j = 0; j < 5; ++j) {
        float curl = rest * (.12f + .045f * j + .63f * fist) + .04f * wave + .96f * cheer + .32f * sit;
        curl += point * (j == 1 ? 0 : .86f) + tap * (j == 1 || j == 2 ? .16f : .68f);
        p->finger_curl[side][j] = limit(curl, 0, 1);
    }
}

static void arm(const struct zpm_state *s, struct zpm_pose *p, int side, float drive)
{
    const float *w = s->gesture_w;
    float wave = side * w[ZPM_GESTURE_WAVE], point = side * w[ZPM_GESTURE_POINT];
    float tap = side * w[ZPM_GESTURE_VISOR_TAP], cheer = w[ZPM_GESTURE_CHEER];
    float sit = w[ZPM_GESTURE_SIT], rest = 1 - wave - point - tap - cheer - sit;
    float effort = drive * (.48f + .52f * limit(s->speed.value / 6, 0, 1));
    float sign = side ? 1 : -1, arc = sign * effort * cosf(TAU * s->gait_phase);
    p->clavicle_lift[side] = .21f * wave + .28f * cheer + .12f * tap;
    p->shoulder_pitch[side] =
        rest * .68f * arc + 1.7f * wave + 1.48f * point + 1.12f * tap + 2.64f * cheer + .54f * sit;
    p->shoulder_roll[side] = sign * (.12f + .77f * wave + .34f * cheer + .18f * tap);
    p->shoulder_yaw[side] = .12f * arc * rest - .54f * tap;
    p->elbow_flex[side] = rest * (.22f + .75f * effort + .22f * arc) + 1.3f * wave + .06f * point +
                          1.92f * tap + .3f * cheer + .71f * sit;
    p->wrist_pitch[side] = -.19f * arc * rest + .32f * tap - .2f * point;
    p->wrist_roll[side] = .55f * wave * sinf(7 * s->breath_phase) + .16f * arc * rest + .45f * tap;
    hand(s, p, side);
}

static void face(const struct zpm_state *s, const struct zpm_input *i, struct zpm_pose *p)
{
    float happy = (i->emotion == ZPM_EMOTION_HAPPY) * i->emotion_weight;
    float focus = (i->emotion == ZPM_EMOTION_FOCUSED) * i->emotion_weight;
    float surprise = (i->emotion == ZPM_EMOTION_SURPRISED) * i->emotion_weight;
    p->blink = limit(1 - fabsf(s->blink_timer - .24f) / .09f, 0, 1);
    p->brow_up = surprise + .33f * happy;
    p->smile = happy;
    p->frown = .61f * focus;
    p->pucker = .72f * surprise;
    p->press = .83f * focus;
}

static bool render(struct zpm_state *state, const struct zpm_input *i, float dt, struct zpm_pose *out)
{
    if (!out)
        return false;
    *out = (struct zpm_pose){0};
    if (!state || !input_ok(i))
        return false;
    struct zpm_state s = *state;
    if (dt > 0 && (!history_ok(&s) || !advance(&s, i, dt)))
        return false;
    float cadence = .86f + .26f * s.speed.value;
    float sit = s.gesture_w[ZPM_GESTURE_SIT];
    float drive = limit(s.speed.value * 1.5f, 0, 1) * (1 - sit);
    s.gait_phase = fmodf(s.gait_phase + dt * cadence * limit(s.speed.value * 10, 0, 1) * (1 - sit), 1);
    struct zpm_pose p = {0};
    if (!torso(&s, &p, drive, sit, dt))
        return false;
    for (int j = 0; j < 2; ++j) {
        if (!leg(&s, i, &p, j, cadence, drive))
            return false;
        arm(&s, &p, j, drive);
    }
    face(&s, i, &p);
    if (!isfinite(s.blink_timer) || !isfinite(p.hip_roll[0]) || !isfinite(p.hip_roll[1]))
        return false;
    s.last_pose = p;
    *state = s;
    *out = p;
    return true;
}

bool zpm_init(struct zpm_state *state)
{
    if (!state)
        return false;
    *state = (struct zpm_state){0};
    state->gesture_w[ZPM_GESTURE_NONE] = 1;
    struct zpm_input rest = {0};
    struct zpm_pose pose;
    return render(state, &rest, 0, &pose);
}

bool zpm_step(struct zpm_state *state, const struct zpm_input *i, float dt, struct zpm_pose *out)
{
    if (!time_ok(dt)) {
        if (out)
            *out = (struct zpm_pose){0};
        return false;
    }
    return render(state, i, dt, out);
}
