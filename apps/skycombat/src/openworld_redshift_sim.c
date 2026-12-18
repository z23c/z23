/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static const float rad = .01745329252f;
static const float tau = 6.28318530718f;
static const float gameplay_roll_range = 7.6f;

enum {
    REPLAY_RECORDED = 1, REPLAY_BRIDGE = 2, REPLAY_CAMERA_SHIFT = 2,
    REPLAY_CAMERA_MASK = 3, REPLAY_FREE_RESET = 16, REPLAY_ASSIST = 32,
    REPLAY_BOOST = 64, REPLAY_BOOST_CHANGED = 128,
};

static enum rs_cam_mode recorded_camera(struct rs_input_rec input)
{
    return (enum rs_cam_mode)((input.flags >> REPLAY_CAMERA_SHIFT) & REPLAY_CAMERA_MASK);
}

static float bound(float value, float low, float high)
{
    return fminf(high, fmaxf(low, value));
}

static float lerp(float a, float b, float t)
{
    return a + (b - a) * t;
}

static float ramp(float t, float a, float b)
{
    float u = bound((t - a) / (b - a), 0, 1);
    return u * u * (3 - 2 * u);
}

static float pulse(float t, float a, float b, float c, float d)
{
    return ramp(t, a, b) * (1 - ramp(t, c, d));
}

static float sq(float x)
{
    return x * x;
}

struct rs_vec3 rs_v3(float x, float y, float z)
{
    return (struct rs_vec3){x, y, z};
}

struct rs_vec3 rs_v3_add(struct rs_vec3 a, struct rs_vec3 b)
{
    return rs_v3(a.x + b.x, a.y + b.y, a.z + b.z);
}

struct rs_vec3 rs_v3_sub(struct rs_vec3 a, struct rs_vec3 b)
{
    return rs_v3(a.x - b.x, a.y - b.y, a.z - b.z);
}

struct rs_vec3 rs_v3_mul(struct rs_vec3 a, float scale)
{
    return rs_v3(a.x * scale, a.y * scale, a.z * scale);
}

struct rs_vec3 rs_v3_mad(struct rs_vec3 a, struct rs_vec3 b, float scale)
{
    return rs_v3_add(a, rs_v3_mul(b, scale));
}

float rs_v3_dot(struct rs_vec3 a, struct rs_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

struct rs_vec3 rs_v3_cross(struct rs_vec3 a, struct rs_vec3 b)
{
    return rs_v3(a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x);
}

float rs_v3_len(struct rs_vec3 a)
{
    return sqrtf(rs_v3_dot(a, a));
}

struct rs_vec3 rs_v3_norm(struct rs_vec3 a)
{
    float length = rs_v3_len(a);
    return length > 0 ? rs_v3_mul(a, 1 / length) : a;
}

struct rs_vec3 rs_v3_mix(struct rs_vec3 a, struct rs_vec3 b, float t)
{
    return rs_v3_mad(a, rs_v3_sub(b, a), t);
}

struct rs_vec3 rs_basis_local(struct rs_basis b, float x, float y, float z)
{
    return rs_v3_mad(rs_v3_mad(rs_v3_mad(b.o, b.x, x), b.y, y), b.z, z);
}

struct rs_basis rs_basis_facing(struct rs_vec3 pos, struct rs_vec3 fwd, float roll)
{
    struct rs_vec3 z = rs_v3_norm(fwd);
    if (rs_v3_dot(z, z) == 0)
        z = rs_v3(0, 0, 1);
    struct rs_vec3 right = rs_v3_norm(rs_v3(z.z, 0, -z.x));
    if (rs_v3_dot(right, right) == 0)
        right = rs_v3(1, 0, 0);
    struct rs_vec3 up = rs_v3_cross(z, right);
    float c = cosf(roll), s = sinf(roll);
    return (struct rs_basis){
        pos, rs_v3_add(rs_v3_mul(right, c), rs_v3_mul(up, s)),
        rs_v3_add(rs_v3_mul(up, c), rs_v3_mul(right, -s)), z,
    };
}

static struct rs_vec3 forward(struct rs_flight a)
{
    return rs_v3(sinf(a.yaw) * cosf(a.flight), sinf(a.flight), cosf(a.yaw) * cosf(a.flight));
}

struct rs_basis rs_sim_flight_basis(struct rs_flight a, bool apply_roll)
{
    return rs_basis_facing(a.pos, forward(a), apply_roll ? a.roll : 0);
}

static struct rs_flight advance(struct rs_flight a, struct rs_control c, bool boost)
{
    const float d = 1.f / RS_SIM_HZ, g = 9.81f;
    float q = sq(a.speed / 43.f);
    float want = bound((c.roll - a.roll) * 5, -2.76f, 2.76f);
    a.rate += bound((want - a.rate) * 9, -11, 11) * d;
    a.roll += a.rate * d;
    float lift = bound(cosf(a.flight) / fmaxf(cosf(a.roll), .45f) +
                       (c.pitch - a.flight) * 7.6f, -.36f, fminf(3.9f, q * 2.35f));
    if (cosf(a.roll) < .2f)
        lift = .16f;
    a.load += (lift - a.load) * 6 * d;
    float drag = .82f * q + .29f * sq(a.load) / fmaxf(.32f, q);
    float speed = a.speed + d * (c.power * 1.55f - drag - g * sinf(a.flight));
    if (boost)
        speed += fminf(d * 8.8f, fmaxf(0, 78 - speed));
    a.speed = bound(speed, 19, 82);
    a.yaw -= g * sinf(a.roll) * a.load * d / (a.speed * fmaxf(.36f, cosf(a.flight)));
    a.flight = bound(a.flight + (a.load * cosf(a.roll) - cosf(a.flight)) * g * d / a.speed,
                     -1.2f, 1.2f);
    a.pos = rs_v3_mad(a.pos, forward(a), a.speed * d);
    return a;
}

struct rs_flight rs_sim_advance(struct rs_flight a, struct rs_control c)
{
    return advance(a, c, false);
}

struct pilot_key {
    float time, roll, pitch, power;
};

static const struct pilot_key standard_keys[] = {
    {0,16,0,.71f}, {1,-14,1,.8f}, {2.4f,0,0,.9f}, {3,5,2,1},
    {4.6f,-52,-5,.9f}, {5.8f,-60,-9,.8f}, {6.7f,-27,-8,.6f}, {7.6f,48,-15,.36f},
    {9,63,-19,.22f}, {10.5f,49,-16,.34f}, {11.7f,-49,-13,.5f}, {12.6f,-35,-10,.5f},
    {13.6f,0,-6,.55f}, {14.2f,0,0,.78f}, {16.55f,0,0,1}, {17.8f,-23,12,1},
    {18.6f,-8,29,1}, {19.15f,0,39,1}, {19.7f,72,33,1}, {21.32f,340,14,1},
    {21.68f,360,14,1}, {22.8f,299,10,1}, {23.6f,302,7,1}, {25,385,-2,1},
    {26.6f,414,-7,1}, {27.6f,408,-8,.9f}, {28.7f,351,-8,.9f}, {29.65f,313,0,1},
    {31,328,19,1}, {32,355,16,1}, {33,363,7,1}, {34,360,3,1}, {36,315,8,1}, {41,360,0,1},
};

static const struct pilot_key extended_keys[] = {
    /* Return down the valley, then reverse heading in a climbing turn. */
    {33,363,7,1}, {35,415,0,1}, {41,421,-8,1}, {44,421,-11,.75f},
    {45.4f,360,-11,.75f}, {49,360,-11,.8f}, {51,360,-7,.85f},
    {53,357,-1,1}, {54,352,0,1}, {55.2f,314,18,1}, {57.3f,297,22,1},
    {59.5f,299,14,1}, {61.5f,303,6,1}, {63,325,-3,1}, {64.3f,335,-8,1},
    /* Close the loop and cross the viaduct deck southbound before the rift. */
    {65.5f,309,-9,1}, {67,298,-4,1}, {71,300,0,1}, {72.8f,311,-1.5f,1},
    {74,360,-3.4f,1}, {80,360,-1.3f,1}, {84,361,4,1}, {87.3f,360,12,1},
    {90,363,3,1}, {96,360,0,1},
};

static struct rs_control controls_at(const struct pilot_key *keys, size_t count, float t)
{
    for (size_t i = 1; i < count; ++i) {
        const struct pilot_key *a = &keys[i - 1], *b = &keys[i];
        if (t <= b->time) {
            float u = ramp(t, a->time, b->time);
            return (struct rs_control){rad * lerp(a->roll, b->roll, u),
                                       rad * lerp(a->pitch, b->pitch, u), lerp(a->power, b->power, u)};
        }
    }
    return (struct rs_control){0, 0, .7f};
}

struct rs_control rs_sim_pilot_program(float t, int duration_secs)
{
    if (duration_secs == RS_EXT_SECS && t > 33)
        return controls_at(extended_keys, sizeof extended_keys / sizeof *extended_keys, t);
    return controls_at(standard_keys, sizeof standard_keys / sizeof *standard_keys, t);
}

static struct rs_flight mix_flight(struct rs_flight a, struct rs_flight b, float alpha)
{
    return (struct rs_flight){
        .pos = rs_v3_mix(a.pos, b.pos, alpha),
        .speed = lerp(a.speed, b.speed, alpha),
        .yaw = lerp(a.yaw, b.yaw, alpha),
        .flight = lerp(a.flight, b.flight, alpha),
        .roll = lerp(a.roll, b.roll, alpha),
        .rate = lerp(a.rate, b.rate, alpha),
        .load = lerp(a.load, b.load, alpha),
    };
}

struct rs_flight rs_sim_sample_path(const struct rs_session *s, float t)
{
    int last = (s->duration_secs + 6) * RS_SIM_HZ;
    float tick = bound(t * RS_SIM_HZ, 0, (float)last);
    int i = (int)tick;
    if (i == last)
        return s->path[i];
    return mix_flight(s->path[i], s->path[i + 1], tick - i);
}

struct rs_flight rs_sim_interp_pilot(const struct rs_session *s, float alpha)
{
    return mix_flight(s->prev_pilot, s->pilot, bound(alpha, 0, 1));
}

static float scripted_prop_angle(float t)
{
    return fmodf(tau * (15.78f * t + .33f * sinf(t * 2.16f)), tau);
}

static float cloud_random(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return (*state >> 8) * (1.f / 16777216);
}

static void init_clouds(struct rs_session *s)
{
    static const struct rs_cloud_puff landmarks[] = {
        {{119, 82, 1005}, 32, 21, 39, .41f},
        {{82, 133, 1230}, 43, 18, 46, .81f},
        {{-65, 109, 1322}, 52, 22, 42, .38f},
        {{238, 114, 1250}, 70, 29, 54, .76f},
        {{-320, 132, 1273}, 66, 24, 53, .29f},
        {{-497, 96, 903}, 65, 22, 63, .65f},
        {{420, 145, 540}, 93, 33, 77, .09f},
        {{49, 166, 164}, 70, 33, 62, .88f},
    };
    memset(s->clouds, 0, sizeof s->clouds);
    memcpy(s->clouds, landmarks, sizeof landmarks);
    s->cloud_count = (int)(sizeof landmarks / sizeof *landmarks);
    uint32_t seed = UINT32_C(1940);
    for (int i = 0; i < 32; ++i) {
        float x = -1270 + (i % 8) * 350 + 150 * cloud_random(&seed);
        float z = 125 + (i / 8) * 575 + 210 * cloud_random(&seed);
        float y = 108 + 102 * cloud_random(&seed);
        float width = 44 + 44 * cloud_random(&seed);
        float height = 18 + 17 * cloud_random(&seed);
        float depth = 41 + 38 * cloud_random(&seed);
        s->clouds[s->cloud_count++] = (struct rs_cloud_puff){
            rs_v3(x, y, z), width, height, depth, cloud_random(&seed),
        };
    }
}

float rs_sim_cloud_density(const struct rs_session *s, struct rs_vec3 pos)
{
    float transmission = 1;
    for (int i = 0; i < s->cloud_count; ++i) {
        const struct rs_cloud_puff *puff = &s->clouds[i];
        struct rs_vec3 d = rs_v3_sub(pos, puff->pos);
        float radius_sq = sq(d.x / puff->radius_x) + sq(d.y / puff->radius_y) +
                          sq(d.z / puff->radius_z);
        transmission *= 1 - ramp(1 - radius_sq, 0, .95f);
    }
    return 1 - transmission;
}

static void reset_race(struct rs_session *s)
{
    for (int i = 0; i < s->ring_count; ++i) {
        s->rings[i].cleared = false;
        s->rings[i].clear_time = 0;
    }
    s->rings_cleared = 0;
    s->next_ring = 0;
    s->score = 0;
    s->combo = 0;
    s->last_ring_points = 0;
    s->crossed_ring_index = -1;
    s->crossed_ring_offset_m = 0;
    s->crossed_ring_radius_m = 0;
    s->race_time = 0;
    s->rival_lead_m = 0;
    s->ring_just_cleared = false;
    s->ring_flash_timer = 0;
    s->ring_burst_timer = 0;
    s->ring_burst_strength = 0;
    s->ring_callout[0] = '\0';
    s->boosting = false;
    s->boost_cmd = false;
    s->boost_charge = 1;
}

static void init_rings(struct rs_session *s)
{
    static const struct rs_vec3 gates[RS_MAX_RINGS] = {
        {82, 47, 578}, {0, 0, 0}, {115, 72, 1000}, {117, 135, 1210},
        {-85, 118, 1318}, {-351, 133, 1272}, {-523, 110, 1109}, {-568, 84, 887},
        {-495, 70, 681}, {-292, 66, 514}, {-53, 66, 415}, {91, 65, 465},
    };
    static const float radius[RS_MAX_RINGS] = {14, 8, 16, 22, 24, 25, 24, 23, 22, 22, 20, 18};
    s->ring_count = RS_MAX_RINGS;
    for (int i = 0; i < s->ring_count; ++i)
        s->rings[i] = (struct rs_ring){.pos = gates[i], .radius = radius[i]};
    s->rings[1].pos = rs_basis_local(s->viaduct, 0, 15.5f, -21);
    for (int i = 0; i < s->ring_count; ++i) {
        struct rs_vec3 before = s->rings[(i + s->ring_count - 1) % s->ring_count].pos;
        struct rs_vec3 after = s->rings[(i + 1) % s->ring_count].pos;
        s->rings[i].fwd = rs_v3_norm(rs_v3_sub(after, before));
    }
    s->rings[1].fwd = s->viaduct.z;
    s->rings[2].fwd = rs_v3_norm(rs_v3(-.1f, .42f, 1));
}

static void seek(struct rs_session *s, int tick)
{
    float t = tick / (float)RS_SIM_HZ;
    struct rs_control cmd = rs_sim_pilot_program(t, s->duration_secs);
    s->tick = tick;
    s->pilot = s->path[tick];
    s->prev_pilot = s->pilot;
    s->cmd_roll = cmd.roll;
    s->cmd_pitch = cmd.pitch;
    s->cmd_power = cmd.power;
    s->prop_angle = scripted_prop_angle(t);
    s->wind_phase = t;
    s->rival_damage = 0;
    s->free_pos = rs_v3(0, 0, 0);
    s->free_yaw = 0;
    s->free_pitch = 0;
    s->failed = false;
    s->passed = false;
    s->completed = false;
    s->menu_open = false;
}

void rs_sim_reset(struct rs_session *s)
{
    seek(s, 0);
    s->manual = false;
    s->auto_ring_race = false;
    s->gameplay_demo = false;
    s->end_tick = s->duration_secs * RS_SIM_HZ;
    s->replaying_input = false;
    s->bridge_challenge = false;
    s->ring_race = false;
    s->easy_assist = true;
    s->mouse_steer = false;
    s->mission_mode = false;
    s->mission_won = false;
    s->mission_ai_vs_ai = false;
    s->controlling_rival = false;
    s->mission_time_left = 0;
    s->pursuit_lock_secs = 0;
    s->mission_arch_passes = 0;
    s->mission_rival_score = 0;
    s->rival_flight = (struct rs_flight){0};
    s->prev_rival_flight = (struct rs_flight){0};
    s->rival_next_ring = 0;
    reset_race(s);
    s->cam_mode = RS_CAM_DIRECTOR;
    s->replay_len = 0;
    memset(s->replay, 0, sizeof s->replay);
}

void rs_sim_init(struct rs_session *s, int duration_secs)
{
    s->duration_secs = duration_secs == RS_EXT_SECS ? RS_EXT_SECS : RS_STD_SECS;
    int last = (s->duration_secs + 6) * RS_SIM_HZ;
    s->path[0] = (struct rs_flight){.speed = 48, .roll = .24f, .load = 1};
    for (int i = 0; i < last; ++i) {
        struct rs_control c = rs_sim_pilot_program(i / (float)RS_SIM_HZ, s->duration_secs);
        s->path[i + 1] = rs_sim_advance(s->path[i], c);
    }
    struct rs_flight arch = s->path[16 * RS_SIM_HZ];
    float y0 = 13 - arch.pos.y;
    for (int i = 0; i <= last; ++i)
        s->path[i].pos.y += y0;
    s->viaduct = rs_basis_facing(rs_v3(arch.pos.x, 0, arch.pos.z),
                                 rs_v3(sinf(arch.yaw), 0, cosf(arch.yaw)), 0);
    init_clouds(s);
    init_rings(s);
    rs_sim_reset(s);
}

void rs_sim_take_control(struct rs_session *s)
{
    if (s->manual && !s->replaying_input)
        return;
    if (s->replaying_input) {
        int end = s->tick;
        while (end < s->end_tick && (s->replay[end].flags & REPLAY_RECORDED))
            ++end;
        memset(s->replay + s->tick, 0, (size_t)(end - s->tick) * sizeof *s->replay);
        s->replay_len -= end - s->tick;
        s->completed = s->tick == s->end_tick;
    }
    s->rival_damage = 0;
    s->manual = true;
    s->replaying_input = false;
    if (s->cam_mode == RS_CAM_DIRECTOR)
        s->cam_mode = RS_CAM_CHASE;
}

void rs_sim_start_bridge_challenge(struct rs_session *s)
{
    rs_sim_reset(s);
    seek(s, (int)roundf(14.08f * RS_SIM_HZ));
    s->bridge_challenge = true;
    rs_sim_take_control(s);
}

void rs_sim_start_ring_race(struct rs_session *s)
{
    rs_sim_reset(s);
    seek(s, RS_GAMEPLAY_START);
    rs_sim_take_control(s);
    s->ring_race = true;
    s->end_tick = RS_MAX_TICKS;
}

void rs_sim_start_auto_race(struct rs_session *s)
{
    rs_sim_start_ring_race(s);
    s->auto_ring_race = true;
    s->manual = false;
    s->cam_mode = RS_CAM_CHASE;
}

void rs_sim_toggle_autopilot(struct rs_session *s)
{
    bool mission_finished = s->mission_mode && s->mission_time_left <= 0.0f;
    if (!mission_finished) {
        s->completed = false;
        s->failed = false;
    }
    if (!s->ring_race) {
        rs_sim_take_control(s);
        s->ring_race = true;
        s->end_tick = RS_MAX_TICKS;
        if (!mission_finished)
            s->completed = false;
        return;
    }
    if (s->auto_ring_race) {
        s->auto_ring_race = false;
        s->manual = true;
    } else {
        s->auto_ring_race = true;
        s->manual = false;
    }
    if (s->cam_mode == RS_CAM_DIRECTOR)
        s->cam_mode = RS_CAM_CHASE;
}

void rs_sim_start_mission(struct rs_session *s, bool ai_vs_ai)
{
    rs_sim_reset(s);
    seek(s, RS_GAMEPLAY_START);
    s->mission_mode = true;
    s->mission_ai_vs_ai = ai_vs_ai;
    s->mission_time_left = 90.0f;
    s->mission_won = false;
    s->pursuit_lock_secs = 0.0f;
    s->mission_arch_passes = 0;
    s->mission_rival_score = 0;
    s->controlling_rival = false;
    s->ring_race = true;
    s->auto_ring_race = ai_vs_ai;
    s->manual = !ai_vs_ai;
    s->cam_mode = RS_CAM_CHASE;
    s->end_tick = RS_MAX_TICKS;
    s->rival_flight = s->path[RS_GAMEPLAY_START + RS_SIM_HZ];
    s->prev_rival_flight = s->rival_flight;
    struct rs_vec3 rel0 = rs_v3_sub(s->rival_flight.pos, s->rings[0].pos);
    s->rival_next_ring = rs_v3_dot(rel0, s->rings[0].fwd) >= 0.0f ? 1 : 0;
}

void rs_sim_swap_aircraft(struct rs_session *s)
{
    if (!s->mission_mode && !s->ring_race)
        return;
    if (!s->mission_mode && s->rival_flight.speed < 1.0f) {
        float t = s->tick / (float)RS_SIM_HZ;
        struct rs_basis rb = rs_sim_rival_basis(s, t);
        s->rival_flight = (struct rs_flight){
            .pos = rb.o,
            .speed = 49.0f,
            .yaw = atan2f(rb.z.x, rb.z.z),
            .flight = asinf(bound(rb.z.y, -0.95f, 0.95f)),
            .roll = atan2f(rb.x.y, rb.y.y),
            .load = 1.0f,
        };
        s->prev_rival_flight = s->rival_flight;
        s->rival_next_ring = s->next_ring;
    }
    struct rs_flight tmp = s->pilot;
    s->pilot = s->rival_flight;
    s->rival_flight = tmp;
    struct rs_flight prev_tmp = s->prev_pilot;
    s->prev_pilot = s->prev_rival_flight;
    s->prev_rival_flight = prev_tmp;
    int ring_tmp = s->next_ring;
    s->next_ring = s->rival_next_ring;
    s->rival_next_ring = ring_tmp;
    s->controlling_rival = !s->controlling_rival;
    for (int i = 0; i < s->ring_count; ++i)
        s->rings[i].cleared = i < s->next_ring;
}

void rs_sim_start_gameplay(struct rs_session *s, int duration_secs)
{
    rs_sim_reset(s);
    seek(s, RS_GAMEPLAY_START);
    rs_sim_take_control(s);
    s->gameplay_demo = true;
    s->bridge_challenge = true;
    s->ring_race = true;
    init_rings(s);
    duration_secs = duration_secs > 0 && duration_secs <= RS_EXT_SECS ? duration_secs : RS_GAMEPLAY_SECS;
    s->end_tick = RS_GAMEPLAY_START + duration_secs * RS_SIM_HZ;
}

void rs_sim_gameplay_camera(struct rs_session *s)
{
    float elapsed = (s->tick - RS_GAMEPLAY_START) / (float)RS_SIM_HZ;
    s->cam_mode = elapsed >= 3.2f && elapsed < 7.6f ? RS_CAM_COCKPIT : RS_CAM_CHASE;
}

static struct rs_control arch_approach(const struct rs_session *s, float t)
{
    struct rs_flight a = s->pilot;
    struct rs_vec3 aim = rs_v3_sub(rs_v3(s->viaduct.o.x, 12.5f, s->viaduct.o.z), a.pos);
    float d = rs_v3_dot(aim, s->viaduct.z);
    float lateral = rs_v3_dot(aim, s->viaduct.x);
    float yaw = atan2f(s->viaduct.z.x, s->viaduct.z.z) + atan2f(lateral, fmaxf(d, 28));
    float bank = -3.8f * remainderf(yaw - a.yaw, tau);
    float weave = 1.25f * pulse(t, -.5f, 0, .88f, 1.5f) -
                   1.05f * pulse(t, .95f, 1.65f, 2.45f, 3.2f);
    float angle = atan2f(aim.y, fmaxf(d, 28));
    float pitch = angle + .85f * (angle - a.flight);
    float power = .04f + .12f * ramp(t, 4.6f, 6.2f);
    return (struct rs_control){bound(bank + weave, -1.08f, 1.08f), pitch, power};
}

static struct rs_control gameplay_departure(float t)
{
    float climb = pulse(t, 6.75f, 7.95f, 9.2f, 12.1f);
    float roll = tau * ramp(t, 9.8f, 13.05f) + 1.05f * pulse(t, 12.65f, 13.55f, 14.5f, 16.5f);
    return (struct rs_control){roll, .08f + .45f * climb, 1};
}

void rs_sim_step_gameplay(struct rs_session *s)
{
    float t = (s->tick - RS_GAMEPLAY_START) / (float)RS_SIM_HZ;
    struct rs_control c = s->passed ? gameplay_departure(t) : arch_approach(s, t);
    rs_sim_set_boost(s, (t >= 7 && t < 9.6f) || (t >= 11.2f && t < 12.1f));
    rs_sim_step_frame(s, c.roll / gameplay_roll_range, c.pitch / .56f, c.power);
    if (!s->replaying_input)
        rs_sim_gameplay_camera(s);
}

void rs_sim_toggle_easy_assist(struct rs_session *s)
{
    s->easy_assist = !s->easy_assist;
}

void rs_sim_set_boost(struct rs_session *s, bool active)
{
    if (s->replaying_input)
        return;
    s->boost_cmd = active;
    s->boosting = active && s->boost_charge > .05f;
    if (s->tick < RS_MAX_REPLAY_STEPS) {
        /* Keep this tick's request even with an empty charge. */
        struct rs_input_rec *pending = &s->replay[s->tick];
        pending->flags &= (uint8_t)~REPLAY_BOOST;
        pending->flags |= REPLAY_BOOST_CHANGED | (active ? REPLAY_BOOST : 0);
    }
}

float rs_sim_engine_hz(float airspeed, float throttle)
{
    return 15.5f + 10.5f * throttle + .094f * (airspeed - 38);
}

static void enter_free_camera(struct rs_session *s)
{
    struct rs_basis b = rs_sim_flight_basis(s->pilot, false);
    s->free_pos = rs_basis_local(b, .07f, 3.31f, -12.84f);
    s->free_yaw = s->pilot.yaw;
    s->free_pitch = s->pilot.flight;
    s->cam_mode = RS_CAM_FREE;
}

static void replay_camera(struct rs_session *s, struct rs_input_rec input)
{
    enum rs_cam_mode mode = recorded_camera(input);
    if (mode == RS_CAM_FREE && (s->cam_mode != mode || (input.flags & REPLAY_FREE_RESET)))
        enter_free_camera(s);
    s->cam_mode = mode;
}

void rs_sim_start_replay(struct rs_session *s)
{
    if (s->replay_len == 0) {
        rs_sim_reset(s);
        return;
    }
    /* The first record owns the absolute takeover tick; playback uses tick directly. */
    int start = 0;
    while (start < s->end_tick && !(s->replay[start].flags & REPLAY_RECORDED))
        ++start;
    if (start == s->end_tick) {
        rs_sim_reset(s);
        return;
    }
    seek(s, start);
    reset_race(s);
    s->manual = true;
    s->replaying_input = true;
    s->bridge_challenge = (s->replay[start].flags & REPLAY_BRIDGE) != 0;
    s->easy_assist = (s->replay[start].flags & REPLAY_ASSIST) != 0;
    s->cam_mode = RS_CAM_CHASE;
    replay_camera(s, s->replay[start]);
}

void rs_sim_cycle_camera(struct rs_session *s)
{
    if (s->replaying_input)
        return;
    switch (s->cam_mode) {
    case RS_CAM_DIRECTOR:
        s->cam_mode = RS_CAM_CHASE;
        break;
    case RS_CAM_CHASE:
        s->cam_mode = RS_CAM_COCKPIT;
        break;
    case RS_CAM_COCKPIT:
        if (s->manual) {
            enter_free_camera(s);
            if (s->tick < RS_MAX_REPLAY_STEPS)
                s->replay[s->tick].flags |= REPLAY_FREE_RESET;
        } else {
            s->cam_mode = RS_CAM_DIRECTOR;
        }
        break;
    case RS_CAM_FREE:
        s->cam_mode = RS_CAM_CHASE;
        break;
    }
}

float rs_sim_arch_distance(const struct rs_session *s, struct rs_vec3 p)
{
    return rs_v3_dot(rs_v3_sub(s->viaduct.o, p), s->viaduct.z);
}

static void check_arch(struct rs_session *s, struct rs_flight old)
{
    struct rs_vec3 p = s->pilot.pos;
    if (p.y < rs_sim_terrain_height(p.x, p.z) + 1.7f) {
        s->failed = true;
        s->passed = false;
        return;
    }

    float distance = rs_sim_arch_distance(s, p);
    float x = rs_v3_dot(rs_v3_sub(p, s->viaduct.o), s->viaduct.x);
    if (fabsf(distance) < 5.75f && p.y < 36.7f && fabsf(x) < 310) {
        float bay = remainderf(x, 48);
        if (sq(fabsf(bay) + 4.95f) + sq(fmaxf(0, p.y + 1.5f - 7)) > sq(20)) {
            s->failed = true;
            s->passed = false;
            return;
        }
    }

    float previous = rs_sim_arch_distance(s, old.pos);
    if (s->bridge_challenge && !s->passed && previous >= 0 && distance < 0) {
        s->passed = fabsf(x) < 15 && p.y < 25;
        s->failed = !s->passed;
    }
}

static void fly_free_camera(struct rs_session *s, struct rs_input_rec input)
{
    const float dt = 1.f / RS_SIM_HZ;
    s->free_yaw += input.roll * dt * 1.8f;
    s->free_pitch = bound(s->free_pitch + input.pitch * dt * 1.4f, -1.5f, 1.5f);
    struct rs_vec3 dir = forward((struct rs_flight){.yaw = s->free_yaw, .flight = s->free_pitch});
    s->free_pos = rs_v3_mad(s->free_pos, dir, (input.power - .5f) * 160 * dt);
}

static float church_safe_alt(float x, float z)
{
    static const float churches[4][2] = {
        {255.0f, 581.0f}, {-182.0f, 397.0f}, {333.0f, 940.0f}, {-176.0f, 1245.0f},
    };
    float need = 0.0f;
    for (int i = 0; i < 4; ++i) {
        if (sq(x - churches[i][0]) + sq(z - churches[i][1]) < sq(38.0f))
            need = fmaxf(need, rs_sim_terrain_height(x, z) + 46.0f);
    }
    return need;
}

static float lookahead_safe_alt(const struct rs_session *s, struct rs_flight a,
                                bool arch_corridor, float land_margin)
{
    static const float horizons[4] = {0.0f, 0.6f, 1.4f, 2.4f};
    struct rs_vec3 fwd = forward(a);
    float max_terr = 0.0f;
    float max_church = 0.0f;
    for (int i = 0; i < 4; ++i) {
        struct rs_vec3 p = rs_v3_mad(a.pos, fwd, a.speed * horizons[i]);
        max_terr = fmaxf(max_terr, rs_sim_terrain_height(p.x, p.z));
        max_church = fmaxf(max_church, church_safe_alt(p.x, p.z));
    }
    float safe_alt = fmaxf(max_terr + land_margin, max_church);
    bool over_river = rs_sim_shore_dist(a.pos.x, a.pos.z) < 10.0f;
    if (arch_corridor && over_river)
        safe_alt = fmaxf(max_terr + 13.5f, 13.5f);
    float d_arch = rs_sim_arch_distance(s, a.pos);
    float x_lat = rs_v3_dot(rs_v3_sub(a.pos, s->viaduct.o), s->viaduct.x);
    bool off_center = (!arch_corridor && fabsf(d_arch) < 110.0f && fabsf(x_lat) > 10.0f) ||
                      (arch_corridor && fabsf(d_arch) < 60.0f && fabsf(x_lat) > 11.0f);
    if (off_center)
        safe_alt = fmaxf(safe_alt, 50.0f);
    return safe_alt;
}

static struct rs_control assisted_control(const struct rs_session *s, struct rs_flight a,
                                          struct rs_control cmd, float level)
{
    float bank = cmd.roll - level;
    cmd.roll = level + bank * ramp(fabsf(bank), .06f, .17f);
    float slow = 1 - ramp(a.speed, 28, 35);
    cmd.power = fmaxf(cmd.power, slow);
    cmd.pitch = fminf(cmd.pitch, lerp(.56f, -.08f, slow));

    float x_lat = rs_v3_dot(rs_v3_sub(a.pos, s->viaduct.o), s->viaduct.x);
    bool in_arch_lane = fabsf(x_lat) < 11.0f && rs_sim_shore_dist(a.pos.x, a.pos.z) < 10.0f;
    float floor_alt = lookahead_safe_alt(s, a, in_arch_lane, 22.0f);
    if (in_arch_lane)
        floor_alt = rs_sim_terrain_height(a.pos.x, a.pos.z) + 3.0f;
    float ahead_y = a.pos.y + sinf(a.flight) * a.speed * 1.4f;
    float clearance = fminf(a.pos.y, ahead_y) - floor_alt;
    float pull = 1 - ramp(clearance, 0, 8);
    cmd.roll = lerp(cmd.roll, level, pull);
    cmd.pitch = fmaxf(cmd.pitch, lerp(-.38f, .36f, pull));
    cmd.power = fmaxf(cmd.power, pull);
    return cmd;
}

static bool crossed_ring(const struct rs_ring *ring, struct rs_vec3 from,
                         struct rs_vec3 to, float *offset_out)
{
    struct rs_vec3 a = rs_v3_sub(from, ring->pos), b = rs_v3_sub(to, ring->pos);
    float before = rs_v3_dot(a, ring->fwd), after = rs_v3_dot(b, ring->fwd);
    if (before >= 0 || after < 0)
        return false;
    struct rs_vec3 hit = rs_v3_mix(a, b, -before / (after - before));
    float d2 = rs_v3_dot(hit, hit);
    if (d2 > sq(ring->radius))
        return false;
    if (offset_out)
        *offset_out = sqrtf(d2);
    return true;
}

static struct rs_vec3 course_point(const struct rs_session *s, int i)
{
    return i == 0 ? s->path[RS_GAMEPLAY_START].pos : s->rings[i - 1].pos;
}

static float rival_course_distance(const struct rs_session *s, float elapsed)
{
    float scale = s->live_rules_active ? s->live_rival_speed_scale : 1.0f;
    return 32 + elapsed * 49 * scale;
}

static bool standalone_race(const struct rs_session *s)
{
    return s->ring_race && !s->gameplay_demo;
}

static bool wraps_rings(const struct rs_session *s)
{
    return s->auto_ring_race || (s->ring_race && !s->gameplay_demo && !s->replaying_input);
}

static bool continuous_ring_race(const struct rs_session *s)
{
    return (s->auto_ring_race || s->ring_race) &&
           !s->gameplay_demo && !s->replaying_input && !s->mission_mode;
}

static float course_lap_length(const struct rs_session *s)
{
    float total = 0.0f;
    for (int i = 0; i < s->ring_count; ++i)
        total += rs_v3_len(rs_v3_sub(course_point(s, i + 1), course_point(s, i)));
    return total;
}

static float course_lead(const struct rs_session *s, float rival)
{
    float distance = 0, pilot = 0;
    for (int i = 0; i < s->ring_count; ++i) {
        struct rs_vec3 from = course_point(s, i);
        struct rs_vec3 segment = rs_v3_sub(course_point(s, i + 1), from);
        float length = rs_v3_len(segment);
        if (i == s->next_ring) {
            float progress = rs_v3_dot(rs_v3_sub(s->pilot.pos, from), segment) / length;
            pilot = distance + bound(progress, 0, length);
        }
        distance += length;
    }
    int laps = s->ring_count > 0 ? s->rings_cleared / s->ring_count : 0;
    return rival - ((float)laps * distance + pilot);
}

static void update_race(struct rs_session *s, struct rs_flight old)
{
    const float dt = 1.f / RS_SIM_HZ;
    s->ring_flash_timer = fmaxf(0, s->ring_flash_timer - dt);
    s->ring_burst_timer = fmaxf(0, s->ring_burst_timer - dt);
    if (s->next_ring >= s->ring_count || s->failed)
        return;
    s->race_time += dt;
    float t = (s->tick + 1) / (float)RS_SIM_HZ;
    if (standalone_race(s) && !s->mission_mode) {
        s->rival_lead_m = course_lead(s, rival_course_distance(s, t - RS_GAMEPLAY_START * dt));
    } else {
        struct rs_vec3 rival = rs_v3_sub(rs_sim_rival_pos(s, t), s->pilot.pos);
        s->rival_lead_m = rs_v3_dot(rival, forward(s->pilot));
    }
    int idx = s->next_ring;
    struct rs_ring *ring = &s->rings[idx];
    float offset_m = 0;
    if (!crossed_ring(ring, old.pos, s->pilot.pos, &offset_m))
        return;
    ring->cleared = true;
    ring->clear_time = s->race_time;
    ++s->rings_cleared;
    ++s->next_ring;
    s->crossed_ring_index = idx;
    s->crossed_ring_offset_m = offset_m;
    s->crossed_ring_radius_m = ring->radius;
    if (s->on_ring_crossed) {
        s->on_ring_crossed(s, idx, offset_m, ring->radius, s->on_ring_crossed_ctx);
    } else {
        int pts = 250 + (int)(5 * fmaxf(0, s->pilot.speed - 48));
        s->score += pts;
        s->combo += 1;
        s->last_ring_points = pts;
        s->ring_burst_timer = 1.15f;
        s->ring_burst_strength = 1.0f;
        s->ring_burst_pos = ring->pos;
        s->ring_burst_rgb = rs_v3(0.65f, 0.95f, 0.71f);
        snprintf(s->ring_callout, sizeof s->ring_callout, "RING CLEARED!");
    }
    s->ring_just_cleared = true;
    s->ring_flash_timer = 1.25f;
    if (wraps_rings(s) && s->next_ring >= s->ring_count) {
        for (int i = 0; i < s->ring_count; ++i)
            s->rings[i].cleared = false;
        s->next_ring = 0;
    }
}

static struct rs_input_rec auto_arch_controls(const struct rs_session *s, struct rs_flight a,
                                              int idx, float d_arch, float x_lat)
{
    float arch_yaw = atan2f(s->viaduct.z.x, s->viaduct.z.z);
    float x_dot = a.speed * cosf(a.flight) * sinf(a.yaw - arch_yaw);
    float x_pred = x_lat + x_dot * 1.05f;
    float desired_yaw = arch_yaw + bound(-x_pred * 0.022f, -0.56f, 0.56f);
    float yaw_err = remainderf(desired_yaw - a.yaw, tau);
    float max_roll = lerp(0.55f, 0.98f, ramp(a.speed, 34.0f, 43.0f));
    float roll_cmd = bound(-3.3f * yaw_err, -max_roll, max_roll);

    float glide_y = 14.5f;
    if (idx == 1) {
        glide_y = 14.5f + 3.0f * ramp(d_arch, 45.0f, 110.0f) +
                  27.0f * ramp(d_arch, 110.0f, 222.0f);
    }
    float safe_alt = lookahead_safe_alt(s, a, true, 26.0f);
    glide_y = fmaxf(glide_y, safe_alt);
    float ff_slope = idx == 1 ? -0.15f * ramp(d_arch, 45.0f, 130.0f) : 0.0f;
    float alt_slope = (glide_y - a.pos.y) / fmaxf(26.0f, a.speed * 0.72f);
    float min_pitch = (fabsf(a.roll) > 0.55f && d_arch > 105.0f) ? -0.04f : -0.38f;
    float desired_pitch = bound(ff_slope + alt_slope, min_pitch, 0.36f);
    float pitch_cmd = bound((desired_pitch + 0.88f * (desired_pitch - a.flight)) / 0.56f,
                            -0.90f, 0.90f);
    float power = a.speed < 48.0f ? 1.0f : (a.speed > 55.0f ? 0.35f : 0.72f);
    uint8_t flags = (uint8_t)(s->cam_mode << REPLAY_CAMERA_SHIFT);
    return (struct rs_input_rec){roll_cmd, pitch_cmd, power, flags};
}

static struct rs_vec3 auto_ring_target(const struct rs_session *s, struct rs_flight a, int idx)
{
    if (idx == 1)
        return rs_basis_local(s->viaduct, 0.0f, 54.0f, -190.0f);
    const struct rs_ring *ring = &s->rings[idx];
    struct rs_vec3 aim = ring->pos;
    if (idx == 10)
        aim.z -= 10.0f;
    else if (idx == 11)
        aim = rs_v3(82.0f, 58.0f, 470.0f);
    struct rs_vec3 rel = rs_v3_sub(a.pos, aim);
    float along = rs_v3_dot(rel, ring->fwd);
    if (along > -2.0f)
        return rs_v3_mad(ring->pos, ring->fwd, -175.0f);
    struct rs_vec3 lat = rs_v3_mad(rel, ring->fwd, -along);
    float lat_d = rs_v3_len(lat);
    if (idx == 11)
        return (along > -26.0f && lat_d < 10.0f) ? s->rings[0].pos : aim;
    if (along > -40.0f && lat_d < ring->radius * 0.65f)
        return rs_v3_mad(aim, ring->fwd, 40.0f + along);
    float dist = rs_v3_len(rel);
    float lead = bound(lat_d * 0.45f, 0.0f, 38.0f) * ramp(dist, 30.0f, 95.0f);
    return rs_v3_mad(aim, ring->fwd, -lead);
}

static float auto_power_cmd(float speed, float desired_pitch, float yaw_err, int idx)
{
    bool hairpin = idx == 9 || idx == 10 || idx == 11 || idx == 0;
    float target_spd = hairpin ? 43.5f : (fabsf(yaw_err) > 0.25f ? 45.0f : 56.0f);
    if (speed < 42.5f || desired_pitch > 0.08f)
        return 1.0f;
    if (speed > target_spd + 3.0f)
        return 0.12f;
    if (speed > target_spd)
        return 0.50f;
    return 0.96f;
}

static bool auto_wants_boost(struct rs_flight a, float boost_charge,
                             int idx, float horiz, float yaw_err)
{
    if (a.speed < 40.5f && boost_charge > 0.12f)
        return true;
    bool fast_leg = idx >= 2 && idx <= 8 && idx != 4;
    return fast_leg && horiz > 130.0f && fabsf(yaw_err) < 0.16f &&
           a.speed < 57.0f && boost_charge > 0.45f;
}

static bool in_arch_corridor(int idx, float d_arch, float x_lat)
{
    if (idx == 1)
        return d_arch >= 18.0f && (d_arch > 60.0f || fabsf(x_lat) <= 11.0f);
    return idx == 2 && d_arch > -22.0f && fabsf(x_lat) < 16.0f;
}

static struct rs_input_rec auto_flight_input(const struct rs_session *s, struct rs_flight a,
                                             int ring_idx, float boost_charge, float agility)
{
    int idx = ring_idx < s->ring_count ? ring_idx : 0;
    float d_arch = rs_sim_arch_distance(s, a.pos);
    float x_lat = rs_v3_dot(rs_v3_sub(a.pos, s->viaduct.o), s->viaduct.x);
    if (in_arch_corridor(idx, d_arch, x_lat))
        return auto_arch_controls(s, a, idx, d_arch, x_lat);

    struct rs_vec3 target = auto_ring_target(s, a, idx);
    float safe_alt = lookahead_safe_alt(s, a, false, 26.0f);
    target.y = fmaxf(target.y, safe_alt);

    struct rs_vec3 to = rs_v3_sub(target, a.pos);
    float horiz = fmaxf(12.0f, sqrtf(to.x * to.x + to.z * to.z));
    float yaw_err = remainderf(atan2f(to.x, to.z) - a.yaw, tau);
    float alt_bank = ramp(a.pos.y - safe_alt, 0.0f, 8.0f);
    float max_roll = lerp(0.55f, 0.98f, ramp(a.speed, 36.0f, 43.0f)) *
                     lerp(0.25f, 1.0f, alt_bank) * agility;
    float roll_cmd = bound(-2.9f * agility * yaw_err, -max_roll, max_roll);
    float min_pitch = fabsf(a.roll) > 0.65f ? -0.14f : -0.40f;
    float desired_pitch = bound(atan2f(to.y, horiz), min_pitch, 0.42f);
    if (fabsf(yaw_err) > 0.40f && a.speed > 43.0f && a.pos.y <= target.y + 4.0f)
        desired_pitch = fmaxf(desired_pitch, a.flight + 0.08f);
    if (a.pos.y < safe_alt) {
        float climb = (safe_alt - a.pos.y) / fmaxf(24.0f, a.speed * 1.1f);
        desired_pitch = fmaxf(desired_pitch, bound(climb, 0.0f, 0.42f));
    }
    float pitch_cmd = bound((desired_pitch + 0.72f * (desired_pitch - a.flight)) / 0.56f,
                            -0.88f, 0.92f);
    float power = auto_power_cmd(a.speed, desired_pitch, yaw_err, idx);
    uint8_t flags = (uint8_t)(s->cam_mode << REPLAY_CAMERA_SHIFT);
    if (auto_wants_boost(a, boost_charge, idx, horiz, yaw_err))
        flags |= REPLAY_BOOST;
    return (struct rs_input_rec){roll_cmd, pitch_cmd, power, flags};
}

static struct rs_input_rec auto_race_input(const struct rs_session *s)
{
    return auto_flight_input(s, s->pilot, s->next_ring, s->boost_charge, 1.0f);
}

static void check_mission_arch_pass(struct rs_session *s, struct rs_flight old)
{
    float prev_d = rs_sim_arch_distance(s, old.pos);
    float cur_d = rs_sim_arch_distance(s, s->pilot.pos);
    bool crossed = (prev_d >= 0.0f && cur_d < 0.0f) || (prev_d <= 0.0f && cur_d > 0.0f);
    if (!crossed)
        return;
    float x = rs_v3_dot(rs_v3_sub(s->pilot.pos, s->viaduct.o), s->viaduct.x);
    if (fabsf(x) < 16.0f && s->pilot.pos.y < 26.0f) {
        ++s->mission_arch_passes;
        s->score += 1000;
        s->ring_burst_timer = 1.35f;
        s->ring_burst_strength = 1.35f;
        s->ring_burst_pos = s->pilot.pos;
        s->ring_burst_rgb = rs_v3(1.0f, 0.84f, 0.28f);
        snprintf(s->ring_callout, sizeof s->ring_callout, "ARCH PASS +1000!");
    }
}

static void update_mission_pursuit_lock(struct rs_session *s, float dt)
{
    struct rs_vec3 to_rival = rs_v3_sub(s->rival_flight.pos, s->pilot.pos);
    float dist = rs_v3_len(to_rival);
    float ahead = rs_v3_dot(to_rival, forward(s->pilot));
    if (dist < 85.0f && ahead >= -25.0f) {
        int prev_sec = (int)floorf(s->pursuit_lock_secs);
        s->pursuit_lock_secs += dt;
        int next_sec = (int)floorf(s->pursuit_lock_secs);
        if (next_sec > prev_sec)
            s->score += 120 * (next_sec - prev_sec);
    }
}

static void step_mission_rival(struct rs_session *s)
{
    struct rs_flight old = s->rival_flight;
    float agility = s->live_rules_active ? bound(s->live_rival_agility_scale, 0.5f, 1.4f) : 1.0f;
    float speed_scale = s->live_rules_active ? bound(s->live_rival_speed_scale, 0.5f, 1.4f) : 1.0f;
    struct rs_input_rec in = auto_flight_input(s, old, s->rival_next_ring, 0.6f, agility);
    float level = old.roll - remainderf(old.roll, tau);
    struct rs_control cmd = {
        level + in.roll * 1.08f,
        in.pitch * .56f,
        bound(in.power * speed_scale, 0.10f, 1.45f),
    };
    bool rival_boost = (in.flags & REPLAY_BOOST) != 0 && speed_scale >= 0.9f;
    s->rival_flight = advance(old, cmd, rival_boost);
    if (speed_scale != 1.0f) {
        float delta = (speed_scale - 1.0f) * 6.0f / RS_SIM_HZ;
        s->rival_flight.speed = bound(s->rival_flight.speed + delta, 24.0f, 92.0f);
    }
    float floor_y = rs_sim_terrain_height(s->rival_flight.pos.x, s->rival_flight.pos.z) + 10.0f;
    if (s->rival_flight.pos.y < floor_y)
        s->rival_flight.pos.y = floor_y;
    int idx = s->rival_next_ring < s->ring_count ? s->rival_next_ring : 0;
    if (crossed_ring(&s->rings[idx], old.pos, s->rival_flight.pos, NULL)) {
        s->mission_rival_score += 250;
        s->rival_next_ring = (idx + 1) % s->ring_count;
    }
}

static void update_mission(struct rs_session *s, struct rs_flight old)
{
    const float dt = 1.0f / RS_SIM_HZ;
    s->mission_time_left = fmaxf(0.0f, s->mission_time_left - dt);
    if (s->mission_time_left < 0.001f)
        s->mission_time_left = 0.0f;
    step_mission_rival(s);
    check_mission_arch_pass(s, old);
    update_mission_pursuit_lock(s, dt);
}

static struct rs_control live_manual_cmd(const struct rs_session *s,
                                         struct rs_flight old,
                                         struct rs_input_rec input, float level)
{
    float rscale = s->live_rules_active ? s->live_roll_scale : 1.0f;
    float pscale = s->live_rules_active ? s->live_pitch_scale : 1.0f;
    float tscale = s->live_rules_active ? s->live_thrust_scale : 1.0f;
    struct rs_control cmd = {
        level + input.roll * 1.08f * rscale,
        input.pitch * .56f * pscale,
        bound(input.power * tscale, 0.05f, 1.45f),
    };
    if (s->gameplay_demo)
        cmd.roll = input.roll * gameplay_roll_range;
    else if (s->easy_assist && !s->bridge_challenge && !s->auto_ring_race)
        cmd = assisted_control(s, old, cmd, level);
    if (recorded_camera(input) == RS_CAM_FREE)
        cmd = (struct rs_control){level, 0, 1};
    return cmd;
}

static void update_boost_charge(struct rs_session *s, bool boost_requested)
{
    if (s->live_rules_active && s->boosting && s->live_boost_power_scale != 1.0f) {
        float extra = (s->live_boost_power_scale - 1.0f) * 9.0f / RS_SIM_HZ;
        s->pilot.speed = bound(s->pilot.speed + extra, 18.0f, 115.0f);
    }
    float charge_rate = s->boosting ? -.30f : boost_requested ? 0 : .18f;
    s->boost_charge = bound(s->boost_charge + charge_rate / RS_SIM_HZ, 0, 1);
    if (s->boost_charge <= .05f)
        s->boosting = false;
}

static void fly_manual(struct rs_session *s, struct rs_input_rec input)
{
    struct rs_flight old = s->pilot;
    float level = old.roll - remainderf(old.roll, tau);
    struct rs_control cmd = live_manual_cmd(s, old, input, level);
    bool boost_requested = (input.flags & REPLAY_BOOST) != 0;
    s->boosting = boost_requested && s->boost_charge > .05f;
    s->pilot = advance(old, cmd, s->boosting);
    update_boost_charge(s, boost_requested);
    check_arch(s, old);
    if (s->auto_ring_race && s->failed) {
        s->failed = false;
        s->pilot.pos.y = fmaxf(s->pilot.pos.y, rs_sim_terrain_height(s->pilot.pos.x, s->pilot.pos.z) + 16.0f);
    }
    if (!s->bridge_challenge || s->gameplay_demo)
        update_race(s, old);
    if (s->mission_mode)
        update_mission(s, old);
    s->cmd_roll = cmd.roll;
    s->cmd_pitch = cmd.pitch;
    s->cmd_power = cmd.power;
}

static uint8_t live_boost_flag(const struct rs_session *s, uint8_t pending, uint8_t previous)
{
    if (s->tick >= RS_MAX_REPLAY_STEPS)
        return s->boost_cmd ? REPLAY_BOOST : 0;
    if (pending & REPLAY_BOOST_CHANGED)
        return pending & REPLAY_BOOST;
    if (previous & REPLAY_RECORDED)
        return previous & REPLAY_BOOST;
    return s->boost_cmd ? REPLAY_BOOST : 0;
}

static struct rs_input_rec read_live_input(struct rs_session *s, float roll, float pitch, float power)
{
    uint8_t previous = (s->tick > 0 && s->tick - 1 < RS_MAX_REPLAY_STEPS)
                           ? s->replay[s->tick - 1].flags
                           : 0;
    if (!(previous & REPLAY_RECORDED))
        previous = 0;
    uint8_t pending = s->tick < RS_MAX_REPLAY_STEPS ? s->replay[s->tick].flags : 0;
    struct rs_input_rec input = {bound(roll, -1, 1), bound(pitch, -1, 1), bound(power, 0, 1),
                                 (uint8_t)(REPLAY_RECORDED | (s->cam_mode << REPLAY_CAMERA_SHIFT))};
    if (s->bridge_challenge)
        input.flags |= REPLAY_BRIDGE;
    if (s->cam_mode == RS_CAM_FREE)
        input.flags |= pending & REPLAY_FREE_RESET;
    if (s->easy_assist)
        input.flags |= REPLAY_ASSIST;
    input.flags |= live_boost_flag(s, pending, previous);

    if (s->tick < RS_MAX_REPLAY_STEPS) {
        s->replay[s->tick] = input;
        ++s->replay_len;
    }
    return input;
}

static bool step_active_flight(struct rs_session *s, float roll, float pitch, float *power)
{
    struct rs_input_rec input;
    if (s->auto_ring_race) {
        input = auto_race_input(s);
        *power = input.power;
    } else if (s->replaying_input) {
        if (s->tick >= RS_MAX_REPLAY_STEPS) {
            s->completed = true;
            return false;
        }
        input = s->replay[s->tick];
        if (!(input.flags & REPLAY_RECORDED)) {
            s->completed = true;
            return false;
        }
        replay_camera(s, input);
        s->easy_assist = (input.flags & REPLAY_ASSIST) != 0;
        *power = input.power;
    } else {
        input = read_live_input(s, roll, pitch, *power);
    }
    if (s->cam_mode == RS_CAM_FREE)
        fly_free_camera(s, input);
    fly_manual(s, input);
    return true;
}

static void update_completion(struct rs_session *s)
{
    if (s->mission_mode) {
        if (s->mission_time_left <= 0.0f) {
            bool beat_rival = s->score >= s->mission_rival_score && s->rings_cleared >= 3;
            bool arch_ace = s->score >= 3000 && s->mission_arch_passes >= 1;
            s->mission_won = beat_rival || arch_ace;
            s->completed = true;
        }
        return;
    }
    if (continuous_ring_race(s)) {
        s->completed = false;
        return;
    }
    bool race_done = standalone_race(s) && s->next_ring >= s->ring_count;
    s->completed = s->tick >= s->end_tick || race_done;
}

static void step(struct rs_session *s, float roll, float pitch, float power)
{
    if (s->completed || s->failed || s->menu_open)
        return;
    if (s->manual || s->auto_ring_race) {
        if (!step_active_flight(s, roll, pitch, &power))
            return;
    } else {
        float t = s->tick / (float)RS_SIM_HZ;
        struct rs_control cmd = rs_sim_pilot_program(t, s->duration_secs);
        s->cmd_roll = cmd.roll;
        s->cmd_pitch = cmd.pitch;
        s->cmd_power = cmd.power;
        s->rival_damage = ramp(t, 26.01f, 27.02f);
        s->pilot = s->path[s->tick + 1];
    }
    ++s->tick;
    s->wind_phase = s->tick / (float)RS_SIM_HZ;
    if (s->gameplay_demo)
        s->prop_angle = fmodf(s->prop_angle + tau * rs_sim_engine_hz(s->pilot.speed, power) / RS_SIM_HZ, tau);
    else if (s->manual || s->auto_ring_race)
        s->prop_angle = fmodf(s->prop_angle + tau * (10 + 5.78f * s->cmd_power) / RS_SIM_HZ, tau);
    else
        s->prop_angle = scripted_prop_angle(s->wind_phase);
    update_completion(s);
}

void rs_sim_step_substep(struct rs_session *s, float roll, float pitch, float power)
{
    s->prev_pilot = s->pilot;
    s->prev_rival_flight = s->rival_flight;
    s->ring_just_cleared = false;
    step(s, roll, pitch, power);
}

void rs_sim_step_frame(struct rs_session *s, float roll, float pitch, float power)
{
    s->prev_pilot = s->pilot;
    s->prev_rival_flight = s->rival_flight;
    s->ring_just_cleared = false;
    for (int i = 0; i < RS_SIM_HZ / RS_RENDER_FPS; ++i)
        step(s, roll, pitch, power);
}

static struct rs_vec3 rival_on_course(const struct rs_session *s, float t)
{
    float distance = rival_course_distance(s, t - RS_GAMEPLAY_START / (float)RS_SIM_HZ);
    float total_len = course_lap_length(s);
    if (standalone_race(s) && total_len > 1.0f)
        distance = fmodf(fmaxf(0.0f, distance), total_len);
    for (int i = 0; i < s->ring_count; ++i) {
        struct rs_vec3 a = course_point(s, i), b = course_point(s, i + 1);
        float length = rs_v3_len(rs_v3_sub(b, a));
        if (distance <= length) {
            float u = bound(distance / length, 0, 1);
            struct rs_vec3 dir = i == 0 ? forward(s->path[RS_GAMEPLAY_START]) : s->rings[i - 1].fwd;
            struct rs_vec3 position = rs_v3_mix(a, b, u * u * (3 - 2 * u));
            position = rs_v3_mad(position, dir, length * u * sq(1 - u));
            return rs_v3_mad(position, s->rings[i].fwd, -length * (1 - u) * sq(u));
        }
        distance -= length;
    }
    const struct rs_ring *finish = &s->rings[s->ring_count - 1];
    return rs_v3_mad(finish->pos, finish->fwd, fminf(distance, 180));
}

struct rs_vec3 rs_sim_rival_pos(const struct rs_session *s, float t)
{
    if (s->mission_mode)
        return s->rival_flight.pos;
    if (standalone_race(s))
        return rival_on_course(s, t);
    float over = ramp(t, 16, 22.7f);
    float offs = -.64f + .16f * sinf(.74f * t) + 1.33f * over;
    float lat = 7 + 6 * sinf(t * 1.21f) + 6 * pulse(t, 15, 17.6f, 20, 22) - 10 * over;
    float dy = 4.4f + 3.7f * cosf(t * 1.55f) + 32 * pulse(t, 12.44f, 16.25f, 16.48f, 19.41f) - 2 * over;
    float loss = s->gameplay_demo ? 0 : bound(t - 27, 0, 4);
    lat += sq(loss) * 4.52f;
    dy -= sq(loss) * 5.6f;
    struct rs_basis b = rs_sim_flight_basis(rs_sim_sample_path(s, t + offs), false);
    struct rs_vec3 p = rs_basis_local(b, lat, dy, 0);
    if (s->gameplay_demo) {
        float elapsed = t - RS_GAMEPLAY_START / (float)RS_SIM_HZ;
        return rs_v3_mad(p, rs_v3(-30, 4, -13), pulse(elapsed, 7, 9.5f, 11.8f, 15.5f));
    }
    float departure = fmaxf(0, t - 31);
    if (s->duration_secs == RS_EXT_SECS) {
        departure /= 1 + .09f * departure;
        b = rs_sim_flight_basis(rs_sim_sample_path(s, t + 1.05f), false);
        struct rs_vec3 rejoin = rs_basis_local(b, -12 + 8 * sinf(t * .44f),
                                               9 + 6 * cosf(t * .73f), 0);
        p = rs_v3_mad(p, rs_v3(2, .35f, 1), 42 * departure);
        return rs_v3_mix(p, rejoin, ramp(t, 34, 52));
    }
    return rs_v3_mad(p, rs_v3(2, -.25f, 1), 42 * departure);
}

struct rs_basis rs_sim_rival_basis(const struct rs_session *s, float t)
{
    if (s->mission_mode)
        return rs_sim_flight_basis(s->rival_flight, true);
    struct rs_vec3 f = rs_v3_sub(rs_sim_rival_pos(s, t + .108f), rs_sim_rival_pos(s, t - .108f));
    if (standalone_race(s)) {
        struct rs_vec3 p = rs_sim_rival_pos(s, t);
        struct rs_vec3 incoming = rs_v3_norm(rs_v3_sub(p, rs_sim_rival_pos(s, t - .45f)));
        struct rs_vec3 outgoing = rs_v3_norm(rs_v3_sub(rs_sim_rival_pos(s, t + .45f), p));
        float roll = bound(-5.5f * rs_v3_cross(incoming, outgoing).y, -1, 1);
        return rs_basis_facing(p, f, roll);
    }
    float blend = ramp(t, 17, 19);
    float roll = rs_sim_sample_path(s, t).roll * .63f * (1 - blend) +
                 blend * (.73f * sinf(1.68f * t) + .38f) + .31f * cosf(t * 2.47f);
    roll -= ramp(t, 27.05f, 29.8f) * 2.81f;
    if (s->duration_secs == RS_EXT_SECS)
        roll = lerp(roll, remainderf(rs_sim_sample_path(s, t).roll, tau) * .75f, ramp(t, 34, 52));
    return rs_basis_facing(rs_sim_rival_pos(s, t), f, roll);
}

struct rs_basis rs_sim_crossing_basis(const struct rs_session *s, float t, float when, int dir)
{
    struct rs_basis b = rs_sim_flight_basis(rs_sim_sample_path(s, when), false);
    struct rs_vec3 vel = rs_v3_norm(rs_v3_mad(rs_v3_mul(b.z, -1), b.x, -.89f * dir));
    struct rs_vec3 p = rs_v3_mad(rs_basis_local(b, dir * 4.63f, 3.47f, 0), vel, 67 * (t - when));
    return rs_basis_facing(p, vel, dir * (.68f + .49f * (t - when)));
}

float rs_sim_stream_x(float z)
{
    float d = z - 798;
    return 110 + .132f * d + 58 * sinf(d * .007f) * ramp(fabsf(d), 105, 296);
}

float rs_sim_shore_dist(float x, float z)
{
    float scallop = 5.5f * sinf(.04f * x + sinf(.046f * z)) * cosf(.028f * z);
    return fabsf(x - rs_sim_stream_x(z)) - 38 - 10 * sinf(z * .021f) - scallop;
}

float rs_sim_terrain_height(float x, float z)
{
    static const float village[][2] = {{238,612}, {-165,428}, {316,909}, {-159,1276}, {507,1346}};
    float floodplain = ramp(rs_sim_shore_dist(x, z), 24, 154);
    float bridge = ramp(fabsf(z - 798.21f), 57, 120);
    float clear = floodplain * bridge;
    for (size_t i = 0; i < sizeof village / sizeof *village; ++i) {
        float distance = sq(x - village[i][0]) + sq(z - village[i][1]);
        clear *= ramp(distance, sq(152), sq(230));
    }
    float hills = 4 + 13 * sq(sinf(.0078f * x + .0037f * z)) +
                  10 * sq(cosf(.0046f * z - .0061f * x)) + 5 * sq(sinf(.016f * x - .007f * z));
    return clear * hills;
}
