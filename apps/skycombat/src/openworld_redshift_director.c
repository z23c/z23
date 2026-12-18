/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"

#include <math.h>

static const float tau = 6.28318530718f;

static float square(float x)
{
    return x * x;
}

static float ramp(float t, float a, float b)
{
    float u = fminf(1, fmaxf(0, (t - a) / (b - a)));
    return u * u * (3 - 2 * u);
}

static float pulse(float t, float a, float b, float c, float d)
{
    return ramp(t, a, b) * (1 - ramp(t, c, d));
}

static bool is_future(float t, int duration)
{
    return t < 2.835f || t > duration - 2.525f;
}

static float return_rift(int duration)
{
    return duration == RS_EXT_SECS ? 87.3f : 33.31f;
}

static struct rs_basis path_basis(const struct rs_session *s, float t, bool bank)
{
    return rs_sim_flight_basis(rs_sim_sample_path(s, t), bank);
}

struct shot {
    struct rs_vec3 eye, target;
    float zoom, bank;
    bool cockpit, closeup;
};

struct shot_context {
    struct rs_basis plane, flat;
    struct rs_vec3 rival;
    float t, roll;
};

static struct shot introduction(int cut, struct shot_context c)
{
    struct rs_basis a = c.plane, m = c.flat;
    float t = c.t, roll = c.roll;
    switch (cut) {
    case 0: {
        float u = ramp(t, 0, 1.6f);
        return (struct shot){rs_basis_local(a, .97f + .93f * u, .916f + .13f * u, .491f + .215f * u),
                             rs_basis_local(a, 0, .744f, -.323f), 1.15f - .18f * u, roll * .28f, false, true};
    }
    case 1: {
        float u = ramp(t, 1.34f, 2.67f);
        return (struct shot){rs_basis_local(m, 7.7f - 7 * u, 3.89f - .93f * u, -9 - 5 * u),
                             rs_basis_local(m, 0, 1.02f, 3.1f), .84f - .08f * u, roll * .30f, false, false};
    }
    case 2: {
        float u = ramp(t, 3.05f, 5.48f);
        return (struct shot){rs_basis_local(m, -6 + 9 * u, 2.9f - 1.53f * u, 9.66f + 2.45f * u),
                             rs_v3_mix(rs_basis_local(m, 0, .46f, 0), c.rival, .125f),
                             .86f, -roll * .39f, false, false};
    }
    case 3:
        return (struct shot){rs_basis_local(a, 1.19f, .965f, .248f),
                             rs_basis_local(a, 0, .752f, -.28f), 1.19f, .14f, false, true};
    case 4:
        return (struct shot){rs_basis_local(a, 1.28f, 1.14f, -1.01f),
                             rs_v3_mix(rs_basis_local(m, 0, 1, -18), c.rival, .7f),
                             .89f, -roll * .46f, false, false};
    default:
        return (struct shot){rs_basis_local(m, .31f, 3.78f, -11.93f),
                             rs_basis_local(m, -.50f, 1.43f, 4.5f), .768f, roll * .43f, false, false};
    }
}

static struct shot viaduct_sequence(const struct rs_session *s, int cut, struct shot_context c)
{
    struct rs_basis a = c.plane, m = c.flat;
    float t = c.t, roll = c.roll;
    switch (cut) {
    case 6: {
        float u = ramp(t, 10.1f, 12);
        return (struct shot){rs_basis_local(m, -10 - .76f * u, 6 - 3 * u, 6 + 7 * u),
                             rs_v3_mix(a.o, c.rival, .255f), .87f, .14f, false, false};
    }
    case 7:
        return (struct shot){rs_basis_local(m, -.73f, 4.1f, -12.35f),
                             rs_basis_local(m, 0, 1.35f, 4.5f), .74f, roll * .43f, false, false};
    case 8:
        return (struct shot){rs_basis_local(a, 0, .919f, -.478f),
                             rs_basis_local(a, 0, .122f, 19.3f), .504f, roll, true, false};
    case 9:
        return (struct shot){rs_basis_local(path_basis(s, 17.06f, false), -13, -5.8f, 3.3f),
                             rs_v3_mix(a.o, c.rival, .088f), .587f, 0, false, false};
    case 10: {
        float u = ramp(t, 17.67f, 19.74f);
        return (struct shot){rs_basis_local(m, -24.36f + 6.2f * u, 15.2f - 6.1f * u, -15.23f + 9 * u),
                             rs_v3_mix(a.o, c.rival, .471f), .566f + .034f * u, roll * .16f, false, false};
    }
    default: {
        float u = ramp(t, 19.74f, 22.97f);
        return (struct shot){rs_basis_local(m, -1.9f + 2.6f * u, 3.45f, -13.74f),
                             rs_v3_mix(rs_basis_local(m, 0, 1.21f, 2), c.rival, .17f),
                             .84f, .18f * sinf(t * 3), false, false};
    }
    }
}

static struct shot finale(int cut, struct shot_context c)
{
    struct rs_basis a = c.plane, m = c.flat;
    float t = c.t, roll = c.roll;
    switch (cut) {
    case 12:
        return (struct shot){rs_basis_local(m, 1.1f, 2.94f, -10.71f),
                             rs_v3_mix(rs_basis_local(m, 0, 1.2f, .5f), c.rival, .25f),
                             .821f, (roll - tau) * .59f, false, false};
    case 13:
        return (struct shot){rs_basis_local(a, 0, .938f, -.46f),
                             rs_v3_mix(rs_basis_local(m, 0, .69f, 18), c.rival, .58f),
                             .579f, roll - tau, true, false};
    case 14:
        return (struct shot){rs_v3_add(c.rival, rs_v3(-14, -1.6f, 10)),
                             rs_v3_mix(a.o, c.rival, .927f),
                             .964f - .14f * ramp(t, 28.53f, 29.48f), -.195f, false, false};
    case 15:
        return (struct shot){rs_basis_local(m, -2.37f, 2.82f, -10.57f),
                             rs_basis_local(m, 0, 1.13f, 3), .74f, (roll - tau) * .33f, false, false};
    case 16:
        return (struct shot){rs_basis_local(m, 6 - 6 * ramp(t, 31.72f, 33.39f), 3.2f, -12.7f),
                             rs_basis_local(m, 0, 1.15f, 4), .79f, .11f, false, false};
    default: {
        float u = ramp(t, 33.76f, 36.5f);
        return (struct shot){rs_basis_local(m, 7.12f + 3 * u, 1.1f + 2 * u, 8.48f - 4 * u),
                             rs_basis_local(m, -1.7f, -.19f, .16f), .741f, .03f, false, false};
    }
    }
}

static struct shot reference_shot(const struct rs_session *s, struct shot_context c)
{
    static const float ends[] = {1.34f, 3.05f, 5.48f, 6.46f, 7.79f, 10.1f, 11.96f, 14.04f,
                                 16.29f, 17.67f, 19.74f, 22.97f, 24.97f, 27.43f, 29.48f, 31.72f, 33.76f};
    int cut = 0;
    while (cut < (int)(sizeof ends / sizeof *ends) && c.t >= ends[cut])
        ++cut;
    if (cut < 6)
        return introduction(cut, c);
    if (cut < 12)
        return viaduct_sequence(s, cut, c);
    return finale(cut, c);
}

static struct shot cockpit_shot(struct rs_basis a, float roll)
{
    return (struct shot){rs_basis_local(a, 0, .92f, -.47f), rs_basis_local(a, 0, .122f, 19),
                         .506f, remainderf(roll, tau), true, false};
}

static struct shot showcase_shot(const struct rs_session *s, struct shot_context c)
{
    struct rs_basis a = c.plane, m = c.flat;
    float t = c.t, bank = remainderf(c.roll, tau);
    if (t < 34.5f)
        return finale(16, c);
    if (t < 43.8f) {
        float u = ramp(t, 34.5f, 43.8f);
        return (struct shot){rs_basis_local(m, -19 - 13 * u, 10 + 18 * u, -17 + 23 * u),
                             rs_basis_local(m, 0, 0, 9), .64f, bank * .24f, false, false};
    }
    if (t < 49.8f) {
        struct rs_vec3 anchor = rs_sim_sample_path(s, 47.2f).pos;
        float x = anchor.x - 37, z = anchor.z - 18;
        return (struct shot){rs_v3(x, rs_sim_terrain_height(x, z) + 3, z), a.o,
                             .94f, -.05f, false, false};
    }
    if (t < 55.4f)
        return cockpit_shot(a, c.roll);
    if (t < 58.1f)
        return (struct shot){rs_basis_local(a, -1.16f, .98f, .55f),
                             rs_basis_local(a, 0, .75f, -.31f), 1.14f, bank * .30f, false, true};
    if (t < 62.1f)
        return (struct shot){rs_basis_local(m, 15, -5.6f, -14),
                             rs_v3_mix(a.o, c.rival, .45f), .72f, bank * .38f, false, false};
    if (t < 65.8f)
        return (struct shot){rs_basis_local(path_basis(s, 64.4f, false), 23, -8, 31),
                             a.o, .89f, .02f, false, false};
    if (t < 71.6f)
        return (struct shot){rs_basis_local(m, .2f, 4, -14), rs_basis_local(m, 0, 1.4f, 5),
                             .74f, bank * .44f, false, false};
    if (t < 77.9f) {
        float u = ramp(t, 71.6f, 77.9f);
        return (struct shot){rs_basis_local(m, 18 - 26 * u, 11 + 21 * u, 8),
                             rs_v3_mix(a.o, c.rival, .43f), .65f, -bank * .24f, false, false};
    }
    if (t < 84.6f)
        return (struct shot){rs_basis_local(s->viaduct, 30, 41.2f, 31), a.o, .73f, -.02f, false, false};
    c.t = t - (RS_EXT_SECS - RS_STD_SECS);
    return finale(t < 87.76f ? 16 : 17, c);
}

static struct shot chase_shot(const struct rs_session *s, struct shot_context c)
{
    float bank_sway = !s->gameplay_demo ? -sinf(c.roll) * 1.45f - s->pilot.rate * 0.42f : 0.0f;
    float load_lag = !s->gameplay_demo ? (s->pilot.load - 1.0f) * 0.42f : 0.0f;
    float speed_pull = !s->gameplay_demo ? fmaxf(0.0f, (s->pilot.speed - 45.0f) * 0.06f) + (s->boosting ? 1.35f : 0.0f) : 0.0f;
    struct shot shot = {rs_basis_local(c.flat, .07f + bank_sway, 3.31f + load_lag, -12.84f - speed_pull),
                        rs_basis_local(c.flat, -bank_sway * 0.25f, 1.24f, 4.2f),
                        .77f, sinf(c.roll) * .38f, false, false};
    if (!s->gameplay_demo) return shot;

    float t = c.t - RS_GAMEPLAY_START / (float)RS_SIM_HZ;
    struct rs_vec3 away = rs_v3_sub(c.flat.o, s->viaduct.o);
    float rear = atan2f(-c.flat.z.x, -c.flat.z.z);
    float bridge = atan2f(away.x, away.z);
    /* Swing around the outside of the turn so the aircraft stays in frame
     * as the bridge comes back into view behind it. */
    float arc = fmodf(bridge - rear - tau, tau);
    float orbit = rear + arc * pulse(t, 8.65f, 14.7f, 15, 18);
    struct rs_vec3 eye = rs_v3_add(c.flat.o, rs_v3(17 * sinf(orbit), 4.2f, 17 * cosf(orbit)));
    float blend = ramp(t, 8.65f, 9.7f);
    shot.eye = rs_v3_mix(shot.eye, eye, blend);
    shot.target = rs_v3_mix(shot.target, rs_basis_local(c.flat, 0, .6f, 0), blend);
    return shot;
}

static struct shot manual_shot(const struct rs_session *s, struct shot_context c)
{
    if (s->gameplay_demo && s->cam_mode != RS_CAM_FREE) {
        const float t = c.t - RS_GAMEPLAY_START / (float)RS_SIM_HZ;
        const float blend = pulse(t, 2.85f, 3.55f, 7.28f, 7.92f);
        struct shot chase = chase_shot(s, c), cockpit = cockpit_shot(c.plane, c.roll);
        chase.eye = rs_v3_mix(chase.eye, cockpit.eye, blend);
        chase.target = rs_v3_mix(chase.target, cockpit.target, blend);
        chase.zoom += blend * (cockpit.zoom - chase.zoom);
        chase.bank += blend * remainderf(cockpit.bank - chase.bank, tau);
        chase.cockpit = s->cam_mode == RS_CAM_COCKPIT;
        return chase;
    }
    if (s->cam_mode == RS_CAM_COCKPIT)
        return cockpit_shot(c.plane, c.roll);
    if (s->cam_mode == RS_CAM_FREE) {
        float y = s->free_yaw, p = s->free_pitch;
        struct rs_vec3 dir = rs_v3(sinf(y) * cosf(p), sinf(p), cosf(y) * cosf(p));
        return (struct shot){s->free_pos, rs_v3_mad(s->free_pos, dir, 20), .65f, 0, false, false};
    }
    return chase_shot(s, c);
}

static float airframe_buffet(const struct rs_session *s, struct rs_flight f, float speed)
{
    struct rs_vec3 offset = rs_v3_sub(f.pos, s->viaduct.o);
    float arch = (1 - ramp(fabsf(rs_sim_arch_distance(s, f.pos)), 2, 18)) *
                 (1 - ramp(fabsf(rs_v3_dot(offset, s->viaduct.x)), 6, 16)) *
                 (1 - ramp(f.pos.y, 20, 27));
    float dive = speed * ramp(-f.flight, .09f, .5f);
    float load = ramp(fabsf(f.load), 1.35f, 3.15f);
    return fminf(1, .36f * dive + .42f * load + .30f * s->boosting + .6f * arch);
}

static float apply_buffet(struct shot *shot, struct rs_basis plane, float amount, float t)
{
    float meters = amount * (shot->cockpit ? .017f : .035f);
    float sway = sinf(31 * t + .6f * sinf(9 * t)) + .35f * sinf(67 * t);
    float bob = cosf(37 * t + .4f * sinf(7 * t));
    shot->eye = rs_v3_mad(rs_v3_mad(shot->eye, plane.x, meters * sway), plane.y, meters * bob);
    shot->bank += amount * .003f * sinf(23 * t);
    return meters;
}

static void camera_shake(struct shot *shot, float t, int duration)
{
    float thump = expf(-square((t - 6.51f) * 5)) + expf(-square((t - 9.19f) * 3)) +
                  expf(-square((t - 26.9f) * 4)) + expf(-square((t - 30.52f) * 3));
    if (duration == RS_EXT_SECS)
        thump += expf(-square((t - 59.1f) * 4)) + expf(-square((t - 87.3f) * 3));
    float magnitude = shot->closeup ? .0008f : shot->cockpit ? .0075f : .018f;
    magnitude += .115f * thump;
    shot->eye = rs_v3_mad(shot->eye, rs_v3(sinf(83 * t), cosf(79 * t), cosf(67 * t)), magnitude);
    shot->bank += .002f * sinf(t * 46) + thump * .023f * sinf(38 * t);
}

void rs_director_eval_camera(const struct rs_session *s, float alpha, struct rs_camera_state *out)
{
    float t = s->tick / (float)RS_SIM_HZ;
    struct rs_flight f = rs_sim_interp_pilot(s, alpha);
    struct shot_context c = {
        .plane = rs_sim_flight_basis(f, true), .flat = rs_sim_flight_basis(f, false),
        .t = t, .roll = f.roll,
    };
    struct shot shot;
    if (s->manual || s->auto_ring_race || s->cam_mode != RS_CAM_DIRECTOR) {
        shot = manual_shot(s, c);
    } else {
        c.rival = rs_sim_rival_pos(s, t);
        shot = s->duration_secs == RS_EXT_SECS && t >= 33.76f ?
               showcase_shot(s, c) : reference_shot(s, c);
        camera_shake(&shot, t, s->duration_secs);
    }

    bool future = !s->manual && !s->auto_ring_race && is_future(t, s->duration_secs);
    float speed = fminf(1, fmaxf(0, (f.speed - 48) / 30 + .25f * s->boosting));
    float dive = ramp(-f.flight, .08f, .52f);
    float widening = 6 * speed * fmaxf(dive, s->boosting ? 1.f : .35f);
    float shake = 0;
    if (s->cam_mode == RS_CAM_FREE)
        widening = 0;
    else if (!shot.closeup)
        shake = apply_buffet(&shot, c.plane, airframe_buffet(s, f, speed), t);

    struct rs_vec3 look = rs_v3_sub(shot.target, shot.eye);
    struct rs_basis view = rs_basis_facing(shot.eye, look, shot.bank);
    /* Zoom is focal length in viewport heights. */
    *out = (struct rs_camera_state){
        .eye = shot.eye, .target = shot.target, .up = view.y,
        .fov_deg = 2 * atanf(.5f / shot.zoom) * (360 / tau) + widening, .bank = shot.bank,
        .dof_strength = shot.closeup ? .86f : shot.cockpit ? 0 : .12f,
        .dof_focus_m = rs_v3_len(look), .cockpit = shot.cockpit, .closeup = shot.closeup,
        .future_era = future, .speed_factor = speed, .shake = shake,
        .cloud_mist = rs_sim_cloud_density(s, shot.eye),
    };
}

float rs_director_flash_intensity(float t, int duration_secs)
{
    return expf(-square(6.7f * (t - 2.83f))) +
           expf(-square(8.4f * (t - (duration_secs - 2.52f))));
}

void rs_director_eval_title(const struct rs_session *s, float t, struct rs_title_card *out)
{
    *out = (struct rs_title_card){0};
    if (s->manual || s->auto_ring_race)
        return;
    if (t < 2.32f) {
        float alpha = pulse(t, .12f, .44f, 1.99f, 2.31f);
        *out = (struct rs_title_card){alpha > 0, alpha, "Z23 / TIME FLIGHT", "2087", true, false};
    } else if (t >= 3.07f && t < 5.45f) {
        float alpha = pulse(t, 3.12f, 3.34f, 5.07f, 5.39f);
        *out = (struct rs_title_card){alpha > 0, alpha, "SOUTHERN ENGLAND", "1940", false, false};
    } else if (t > s->duration_secs - 2.34f) {
        float end = t - (s->duration_secs - RS_STD_SECS);
        float alpha = pulse(end, 33.66f, 34, 35.5f, 35.95f);
        *out = (struct rs_title_card){alpha > 0, alpha, "Z23 / FLYOVER", "REDSHIFT", false, true};
    }
}

static float rand1(uint32_t key)
{
    key ^= key >> 16;
    key *= UINT32_C(0x7feb352d);
    key ^= key >> 15;
    key *= UINT32_C(0x846ca68b);
    key ^= key >> 16;
    return (key >> 8) * (1.f / 16777216);
}

static struct rs_vec3 color(float r, float g, float b)
{
    return rs_v3_mul(rs_v3(r, g, b), 1.f / 255);
}

static void emit(struct rs_vfx_list *out, struct rs_vfx_item item)
{
    if (out->count < RS_MAX_VFX)
        out->items[out->count++] = item;
}

static void sprite(struct rs_vfx_list *out, enum rs_vfx_kind kind, struct rs_vec3 p,
                   float radius, struct rs_vec3 rgb, float alpha, uint32_t key)
{
    if (alpha > 0 && radius > 0)
        emit(out, (struct rs_vfx_item){p, p, rgb, radius, alpha, rand1(key), (uint8_t)kind});
}

static void beam(struct rs_vfx_list *out, enum rs_vfx_kind kind, struct rs_vec3 a,
                 struct rs_vec3 b, float radius, struct rs_vec3 rgb, float alpha)
{
    if (alpha > 0)
        emit(out, (struct rs_vfx_item){a, b, rgb, radius, alpha, 0, (uint8_t)kind});
}

static struct rs_vec3 drift(struct rs_vec3 origin, float age, float rise, uint32_t key)
{
    float sway = (rand1(key + 17) - .5f) * sqrtf(age);
    return rs_v3_add(origin, rs_v3(2.5f * age + sway, rise * age, 1.3f * age - sway));
}

static void chimney_smoke(float t, struct rs_vfx_list *out)
{
    static const struct rs_vec3 stacks[] = {
        {-217, 29, 558}, {259, 34, 516}, {410, 38, 1041}, {30, 32, 1497},
    };
    for (size_t k = 0; k < sizeof stacks / sizeof *stacks; ++k) {
        float emission = t * 3.6f + .51f * (float)k;
        uint32_t latest = (uint32_t)floorf(emission + 128);
        for (uint32_t i = 0; i < 32; ++i) {
            uint32_t seed = latest - i + (uint32_t)k * 179;
            float age = (i + emission - floorf(emission)) / 3.6f;
            struct rs_vec3 p = drift(stacks[k], age, 4.3f, seed);
            p.z += sinf(age * .7f + (float)k) * age * .36f;
            sprite(out, RS_VFX_SMOKE, p, 1.6f + age * .84f, color(64, 61, 57),
                   .55f * pulse(age, 0, .23f, 3.2f, 8.8f), seed);
        }
    }
}

static float train_loop_time(float t)
{
    if (t <= 37.9f)
        return t;
    float cycle = fmodf(t - 15.9f + 22.0f, 44.0f);
    if (cycle < 0.0f)
        cycle += 44.0f;
    return cycle - 22.0f + 15.9f;
}

static void train_smoke(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    float lt = train_loop_time(t);
    float emission = t * 9.0f;
    for (uint32_t i = 0; i < 72; ++i) {
        float age = (i + emission - floorf(emission)) / 9.0f;
        float x = 8.85f + (lt - age - 15.9f) * 16.0f;
        if (fabsf(x) > 312.0f)
            continue;
        uint32_t seed = (uint32_t)floorf(emission + 128.0f) - i;
        struct rs_vec3 stack = rs_basis_local(s->viaduct, x, 40.35f, 0);
        struct rs_vec3 pos = drift(stack, age, 4.4f, seed);
        pos.y += age * 1.15f;
        float shade = 176.0f + 38.0f * ramp(age, 0.0f, 2.2f);
        sprite(out, RS_VFX_SMOKE, pos, 1.35f + age * 1.35f,
               color(shade, shade - 3.0f, shade - 10.0f),
               .74f * pulse(age, 0, .10f, 2.9f, 8.0f), seed);
    }
}

static void exhaust_smoke(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    struct rs_basis live = rs_sim_flight_basis(s->pilot, true);
    float emission = t * 18;
    struct rs_vec3 ex_rgb = s->live_rules_active ? s->live_exhaust_rgb : color(116, 112, 108);
    float ex_int = s->live_rules_active ? s->live_exhaust_intensity : 1.0f;
    for (uint32_t i = 0; i < 20; ++i) {
        float age = (i + emission - floorf(emission)) / 18;
        struct rs_basis b = live;
        if (s->manual || s->auto_ring_race)
            b.o = rs_v3_mad(b.o, b.z, -age * s->pilot.speed);
        else
            b = path_basis(s, t - age, true);
        uint32_t seed = (uint32_t)floorf(emission + 128) - i;
        float side = seed % 2 ? .69f : -.69f;
        struct rs_vec3 p = drift(rs_basis_local(b, side, .02f, .39f), age, 1.2f, seed);
        sprite(out, RS_VFX_SMOKE, p, .23f + age * .42f, ex_rgb,
               .23f * ex_int * pulse(age, 0, .07f, .24f, 1.1f), seed);
    }
    if (s->live_rules_active && s->live_boost_flame > 0.05f) {
        float fstr = s->live_boost_flame * (s->boosting ? 1.5f : 0.65f);
        for (int side = -1; side <= 1; side += 2) {
            struct rs_vec3 p = rs_basis_local(live, side * 0.69f, 0.02f, 0.25f);
            sprite(out, RS_VFX_GLOW, p, 0.52f * fstr,
                   rs_v3(1.8f * ex_rgb.x + 0.6f, 0.9f * ex_rgb.y + 0.3f, 0.25f * ex_rgb.z + 0.1f),
                   0.75f * fstr, (uint32_t)(side + 3));
        }
    }
}

static void cloud_puffs(const struct rs_session *s, struct rs_vfx_list *out)
{
    static const struct rs_vec3 lobes[] = {
        {0, 0, 0}, {-.51f, -.15f, -.16f}, {.47f, -.18f, .18f},
        {-.12f, .05f, .53f}, {.14f, .17f, -.51f},
    };
    struct rs_vec3 ct = s->live_rules_active ? s->live_cloud_tint : rs_v3(1, 1, 1);
    for (int i = 0; i < s->cloud_count; ++i) {
        const struct rs_cloud_puff *puff = &s->clouds[i];
        for (size_t k = 0; k < sizeof lobes / sizeof *lobes; ++k) {
            struct rs_vec3 lobe = lobes[k];
            float sun = .5f + lobe.y - .5f * lobe.x;
            struct rs_vec3 tint = rs_v3_mix(color(183, 202, 222), color(255, 248, 225), sun);
            tint = rs_v3(tint.x * ct.x, tint.y * ct.y, tint.z * ct.z);
            struct rs_vec3 p = rs_v3_add(puff->pos, rs_v3(lobe.x * puff->radius_x,
                                             lobe.y * puff->radius_y, lobe.z * puff->radius_z));
            float radius = puff->radius_y * (1 - .22f * (fabsf(lobe.x) + fabsf(lobe.z)));
            uint32_t seed = (uint32_t)(puff->seed * 65535) + 23 * (uint32_t)k;
            sprite(out, RS_VFX_CLOUD_PUFF, p, radius, tint, .29f, seed);
        }
    }
}

static struct rs_flight recent_manual_flight(struct rs_flight flight, float age)
{
    /* Estimate a short curved wake from the current turn and roll rates. */
    float turn = -9.81f * sinf(flight.roll) * flight.load /
                 (fmaxf(19, flight.speed) * fmaxf(.36f, cosf(flight.flight)));
    struct rs_flight midpoint = flight;
    midpoint.yaw -= .5f * age * turn;
    struct rs_basis b = rs_sim_flight_basis(midpoint, false);
    flight.pos = rs_v3_mad(flight.pos, b.z, -age * flight.speed);
    flight.yaw -= age * turn;
    flight.roll -= age * flight.rate;
    return flight;
}

static void vortex_pair_styled(struct rs_vfx_list *out, struct rs_basis b,
                               float span, float age, float strength,
                               uint32_t seed, struct rs_vec3 rgb,
                               float width_scale, float intensity)
{
    float fade = strength * intensity * (1 - ramp(age, .10f, .48f));
    for (int side = -1; side <= 1; side += 2) {
        float phase = 24 * age + side * .9f;
        float tip = side * (span + .43f * age);
        float curl = .29f * ramp(age, 0, .26f);
        struct rs_vec3 p = rs_basis_local(b, tip + side * curl * cosf(phase),
                                          .5f + curl * sinf(phase), -.2f);
        p.y -= .75f * age;
        sprite(out, RS_VFX_CONTRAIL, p, (.24f + age * 1.32f) * width_scale, rgb,
               .46f * fade, seed + (uint32_t)(side + 1) * 331);
    }
}

static void vortex_pair(struct rs_vfx_list *out, struct rs_basis b, float span,
                        float age, float strength, uint32_t seed)
{
    vortex_pair_styled(out, b, span, age, strength, seed, color(231, 241, 255),
                       1.0f, 1.0f);
}

static void hero_contrails(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    float emission = t * 90;
    float latest = floorf(emission);
    struct rs_vec3 rgb = s->live_rules_active ? s->live_trail_rgb : color(231, 241, 255);
    float wscale = s->live_rules_active ? s->live_trail_width : 1.0f;
    float intensity = s->live_rules_active ? s->live_trail_intensity : 1.0f;
    float floor_str = s->live_rules_active ? s->live_trail_always_on : 0.0f;
    bool live_phys = s->manual || s->auto_ring_race;
    for (uint32_t i = 0; i < 44; ++i) {
        float age = (i + emission - latest) / 90;
        struct rs_flight f = live_phys ? recent_manual_flight(s->pilot, age)
                                       : rs_sim_sample_path(s, t - age);
        float bank = ramp(fabsf(remainderf(f.roll, tau)), .45f, .85f);
        float load = ramp(fabsf(f.load), 1.35f, 2.2f);
        float strength = fmaxf(fmaxf(bank, load), fmaxf(s->boosting ? .9f : 0, floor_str));
        if (strength > 0)
            vortex_pair_styled(out, rs_sim_flight_basis(f, true), 5.5f, age, strength,
                               (uint32_t)latest + 128 - i, rgb, wscale, intensity);
    }
}

static void ring_burst_vfx(const struct rs_session *s, struct rs_vfx_list *out)
{
    if (s->ring_burst_timer <= 0.0f || s->ring_burst_strength <= 0.01f)
        return;
    float age = 1.35f - s->ring_burst_timer;
    if (age < 0.0f)
        age = 0.0f;
    float decay = 1.0f - ramp(age, 0.15f, 1.35f);
    struct rs_vec3 rgb = rs_v3_mul(s->ring_burst_rgb, 2.6f * s->ring_burst_strength);
    sprite(out, RS_VFX_GLOW, s->ring_burst_pos, 8.0f + age * 28.0f, rgb,
           2.2f * decay * s->ring_burst_strength, 9001);
    for (uint32_t i = 0; i < 48; ++i) {
        float a = (float)i * (tau / 48.0f);
        float r = 4.0f + age * (24.0f + 12.0f * rand1(i + 501));
        struct rs_vec3 dir = rs_v3(cosf(a), sinf(a) * 0.85f, sinf(a * 2.0f) * 0.45f);
        struct rs_vec3 p = rs_v3_mad(s->ring_burst_pos, dir, r);
        beam(out, RS_VFX_SPARK, p, rs_v3_mad(p, dir, 1.8f + s->ring_burst_strength),
             0.08f, rgb, decay);
    }
}

static void rival_contrails(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    if (t >= 31 && s->duration_secs != RS_EXT_SECS && !s->ring_race)
        return;
    float emission = t * 90;
    float latest = floorf(emission);
    for (uint32_t i = 0; i < 44; ++i) {
        float age = (i + emission - latest) / 90;
        struct rs_basis b = s->mission_mode
                                ? rs_sim_flight_basis(recent_manual_flight(s->rival_flight, age), true)
                                : rs_sim_rival_basis(s, t - age);
        float roll = atan2f(b.x.y, b.y.y);
        float strength = ramp(fabsf(roll), .45f, .85f);
        if (strength > 0)
            vortex_pair(out, b, 5.1f, age, strength, (uint32_t)latest + 2341 - i);
    }
}

static void explosion(struct rs_vfx_list *out, struct rs_vec3 origin, float age,
                      float size, uint32_t key, bool flame)
{
    if (age < 0 || age > 6.4f)
        return;
    float spread = size * (.22f + sqrtf(age) * .83f);
    for (uint32_t i = 0; i < 21; ++i) {
        uint32_t k = i * 713 + key;
        struct rs_vec3 dir = rs_v3(rand1(k) - .5f, rand1(k + 23) - .38f, rand1(k + 34) - .5f);
        struct rs_vec3 p = rs_v3_mad(drift(origin, age, 1.55f, k), dir, 2 * spread);
        float f = 1 - ramp(age, .027f, flame ? .78f : .32f);
        struct rs_vec3 rgb = rs_v3_mix(rs_v3_mul(color(64, 60, 56), .61f + rand1(k + 45)),
                                      color(490, 155 + rand1(k) * 193, 39), f * rand1(k + 29));
        sprite(out, flame && f > .55f ? RS_VFX_FLAME : RS_VFX_SMOKE, p,
               spread * (.42f + rand1(k + 2) * .58f), rgb, .81f * (1 - ramp(age, 1.3f, 6)), k);
    }
    if (age >= .62f)
        return;
    sprite(out, RS_VFX_GLOW, origin, size * (1 + age * 4), color(500, 215, 25),
           4.85f * square(1 - age / .62f), key);
    for (uint32_t i = 0; i < 44; ++i) {
        struct rs_vec3 d = rs_v3_norm(rs_v3(rand1(i + key) - .5f, rand1(i + key * 3) - .5f,
                                           rand1(i + key * 5) - .5f));
        struct rs_vec3 p = rs_v3_mad(origin, d, age * size * (1.3f + rand1(i + 61) * 4));
        beam(out, RS_VFX_SPARK, p, rs_v3_mad(p, d, size * .27f), .026f,
             color(640, 341, 61), 1 - age / .66f);
    }
}

struct flak_cue {
    float t, x, y, size;
};

static void flak(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    static const struct flak_cue cues[] = {
        {3.73f,13,4,6}, {4.6f,-15,5,5}, {7.1f,7,3,3}, {8.54f,11,3,7}, {9.22f,-10,-1,6},
        {10.83f,-17,6,9}, {12.7f,14,-4,6}, {13.4f,-16,2,7}, {15.41f,19,-4,8},
        {17.38f,-19,6,6}, {19.73f,-11,-8,5}, {22.02f,19,6,7}, {24.74f,-11,4,6},
        {29.3f,18,5,8}, {30.51f,-11,2,7}, {52.4f,14,6,7}, {56.8f,-16,5,8},
        {59.1f,15,9,6}, {63.2f,-23,-12,7}, {74.1f,18,6,8}, {83.9f,-13,6,6},
    };
    for (uint32_t i = 0; i < sizeof cues / sizeof *cues; ++i) {
        const struct flak_cue *c = &cues[i];
        float age = t - c->t + .17f;
        if (age >= 0 && age <= 6.4f) {
            struct rs_vec3 p = rs_basis_local(path_basis(s, c->t, false), c->x, c->y, 4);
            explosion(out, p, age, c->size, 61 + i * 53, false);
        }
    }
}

static void tracers(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    static const float cues[] = {
        3.51f, 4.16f, 5.01f, 6.63f, 7.98f, 8.65f, 10.34f, 12.39f, 13.28f, 14.93f,
        23.32f, 24.1f, 25.65f, 26.54f, 30.04f, 54.1f, 56.34f, 59.05f, 60.2f, 74.4f, 76.4f,
    };
    for (size_t k = 0; k < sizeof cues / sizeof *cues; ++k) {
        float dt = t - cues[k];
        if (dt < 0 || dt > .78f)
            continue;
        for (uint32_t i = 0; i < 11; ++i) {
            float when = cues[k] + i * .043f, u = (t - when) * 4.9f;
            if (u < 0 || u > 1)
                continue;
            struct rs_basis a = path_basis(s, when, true), b = rs_sim_rival_basis(s, when);
            if (k >= 10 && k != 14) {
                struct rs_basis swap = a;
                a = b;
                b = swap;
            }
            float side = i % 2 ? -1.f : 1.f;
            struct rs_vec3 end = rs_basis_local(a, side * (2.8f + rand1(i + 27) * 6),
                                                1 + 4 * sinf(i * 4.15f), k >= 10 ? 23 : 26);
            struct rs_vec3 start = rs_basis_local(b, side * .49f, .38f, 1.92f);
            struct rs_vec3 p = rs_v3_mix(start, end, u);
            beam(out, RS_VFX_TRACER, p, rs_v3_mix(start, end, fmaxf(0, u - .111f)), .046f,
                 color(920, 510, 107), 1);
            sprite(out, RS_VFX_GLOW, p, .43f, color(700, 381, 57), 1.12f, i);
        }
    }
}

static void sparks(struct rs_vfx_list *out, struct rs_basis b, struct rs_vec3 local,
                   float age, uint32_t key)
{
    if (age < 0 || age > .82f)
        return;
    struct rs_vec3 o = rs_basis_local(b, local.x, local.y, local.z);
    for (uint32_t i = 0; i < 65; ++i) {
        uint32_t n = key + i * 31;
        float life = age - rand1(n + 52) * .12f;
        if (life < 0)
            continue;
        struct rs_vec3 spread = rs_v3(rand1(n) - .5f, rand1(n + 1) - .5f, rand1(n + 2) - .5f);
        struct rs_vec3 d = rs_v3_mad(rs_v3_mul(spread, 18), b.z, 26 * rand1(n + 12));
        struct rs_vec3 p = rs_v3_mad(o, d, life);
        p.y -= life * life * 5;
        beam(out, RS_VFX_SPARK, p, rs_v3_mad(p, d, .021f), .021f,
             color(533, 261, 27), 1 - ramp(age, .19f, .8f));
    }
    sprite(out, RS_VFX_GLOW, o, 2.14f, color(485, 165, 25), 2.7f * (1 - age * 5), key);
}

static void spark_cues(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    static const struct {
        float time;
        struct rs_vec3 local;
        uint32_t key;
        bool rival;
    } cues[] = {
        {6.58f, {-1.47f, 1.32f, .77f}, 17, false}, {9.12f, {3.18f, -.34f, .82f}, 29, false},
        {13.49f, {-2.3f, -.34f, .52f}, 78, false}, {26.12f, {.44f, .1f, 1.51f}, 49, true},
        {59.21f, {-2.3f, -.34f, .52f}, 97, false}, {74.64f, {.44f, .1f, 1.51f}, 113, true},
    };
    for (size_t i = 0; i < sizeof cues / sizeof *cues; ++i) {
        float age = t - cues[i].time;
        if (age < 0 || age > .82f)
            continue;
        struct rs_basis b = cues[i].rival ? rs_sim_rival_basis(s, cues[i].time) :
                            path_basis(s, cues[i].time, true);
        sparks(out, b, cues[i].local, age, cues[i].key);
    }
}

static void damaged_rival(const struct rs_session *s, float t, float hit, struct rs_vfx_list *out)
{
    if (t < hit - .92f || t > hit + 6.4f)
        return;
    if (t >= hit)
        explosion(out, rs_sim_rival_pos(s, hit), t - hit, 5.4f, 128, true);
    for (uint32_t i = 0; i < 212; ++i) {
        float when = hit - .92f + i * .022f, age = t - when;
        if (age < 0 || age > 3.36f)
            continue;
        struct rs_vec3 p = drift(rs_sim_rival_pos(s, when), age, 3 + rand1(i) * 3, i);
        float radius = (.82f + sqrtf(age) * (2 + rand1(i + 905) * 2.8f)) *
                       ramp(when, hit - 1.01f, hit - .12f);
        bool flame = age < .135f && when >= hit - .02f;
        struct rs_vec3 rgb = flame ? color(539, 178, 23) :
                            rs_v3_mul(color(48, 47, 46), .5f + rand1(i + 125));
        sprite(out, flame ? RS_VFX_FLAME : RS_VFX_SMOKE, p, radius, rgb,
               .76f * (1 - ramp(age, 1.45f, 3.36f)), i);
    }
}

static struct rs_vec3 rift_point(struct rs_basis b, float a, float r, float z)
{
    return rs_basis_local(b, sinf(a) * r, cosf(a) * r, z);
}

static void rift_rings(struct rs_vfx_list *out, struct rs_basis b, float t, float decay)
{
    for (uint32_t k = 0; k < 7; ++k) {
        struct rs_vec3 last = b.o;
        for (uint32_t i = 0; i <= 164; ++i) {
            float f = i / 164.f, a = f * tau + t * (.32f + .13f * k);
            float r = 18 + 2 * sinf(a * 5 + k * 4 + t * 6) + 1.52f * cosf(a * 9 + t * 4) +
                      .82f * rand1(k * 235 + i % 164) + k * 1.09f;
            struct rs_vec3 p = rift_point(b, a, r, sinf(a * 5 + t * 6 + k) * 3.7f);
            if (i && decay > .1f) {
                struct rs_vec3 rgb = k % 2 ? color(85, 321, 615) : color(350, 429, 685);
                beam(out, RS_VFX_RIFT_ARC, last, p, (k == 0 ? .19f : .07f) * decay, rgb, decay);
            }
            if (i % 5 == 0)
                sprite(out, RS_VFX_GLOW, p, 6.1f, color(48, 125, 318), .195f * decay, k * 235 + i);
            last = p;
        }
    }
}

static void rift(const struct rs_session *s, float t, float when, struct rs_vfx_list *out)
{
    float age = t - when;
    if (age < -3.42f || age > 2.4f)
        return;
    float decay = ramp(age, -3.42f, -2.9f) * (1 - ramp(age, .48f, 2.44f));
    struct rs_basis b = path_basis(s, when, false);
    rift_rings(out, b, t, decay);
    for (uint32_t i = 0; i < 458; ++i) {
        float a = rand1(i + 234) * tau + t * (.6f + rand1(i) * 1.9f);
        float z = rand1(i + 223) * 67 - 34, r = 13.7f + 18 * rand1(i + 57);
        beam(out, RS_VFX_RIFT_ARC, rift_point(b, a, r, z), rift_point(b, a + .093f, r + .43f, z + 1.3f),
             .052f * decay, color(155, 431, 753), decay);
    }
    sprite(out, RS_VFX_GLOW, b.o, 27, color(68, 161, 239), .49f * decay, 0);
}

void rs_director_eval_vfx(const struct rs_session *s, float t, struct rs_vfx_list *out)
{
    out->count = 0;
    bool live_phys = s->manual || s->auto_ring_race;
    t = live_phys ? fmaxf(0.0f, t) : fminf((float)s->duration_secs, fmaxf(0.0f, t));
    exhaust_smoke(s, t, out);
    if (live_phys || !is_future(t, s->duration_secs)) {
        chimney_smoke(t, out);
        train_smoke(s, t, out);
        cloud_puffs(s, out);
        rival_contrails(s, t, out);
    }
    hero_contrails(s, t, out);
    ring_burst_vfx(s, out);
    if (live_phys)
        return;
    rift(s, t, 2.675f, out);
    rift(s, t, return_rift(s->duration_secs), out);
    if (is_future(t, s->duration_secs))
        return;
    flak(s, t, out);
    tracers(s, t, out);
    spark_cues(s, t, out);
    damaged_rival(s, t, 27.02f, out);
    if (s->duration_secs == RS_EXT_SECS)
        damaged_rival(s, t, 74.92f, out);
}
