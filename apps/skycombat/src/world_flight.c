/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "sky_combat/world_flight.h"

#include <limits.h>
#include <math.h>

static const float tau = 6.28318530718f;
static const float step_dt = 1.f / 120.f;
static const float x_min = -1500.f, x_max = 1700.f;
static const float z_min = -800.f, z_max = 2500.f;

static float bound(float value, float low, float high)
{
    return fminf(high, fmaxf(low, value));
}

static float sq(float value)
{
    return value * value;
}

static float ramp(float value, float low, float high)
{
    float u = bound((value - low) / (high - low), 0, 1);
    return u * u * (3 - 2 * u);
}

static void forward(float yaw, float pitch, float out[3])
{
    float horizontal = cosf(pitch);
    out[0] = sinf(yaw) * horizontal;
    out[1] = sinf(pitch);
    out[2] = cosf(yaw) * horizontal;
}

/* Redshift's rs_sim_terrain_height and river elevation, kept here because
 * the authoritative simulation links independently of the Redshift client. */
static float world_floor(float x, float z)
{
    static const float village[][2] = {
        {238, 612}, {-165, 428}, {316, 909}, {-159, 1276}, {507, 1346},
    };
    float d = z - 798;
    float stream = 110 + .132f * d + 58 * sinf(d * .007f) * ramp(fabsf(d), 105, 296);
    float scallop = 5.5f * sinf(.04f * x + sinf(.046f * z)) * cosf(.028f * z);
    float shore = fabsf(x - stream) - 38 - 10 * sinf(z * .021f) - scallop;
    float clear = ramp(shore, 24, 154) * ramp(fabsf(z - 798.21f), 57, 120);
    for (size_t i = 0; i < sizeof village / sizeof *village; ++i) {
        float distance = sq(x - village[i][0]) + sq(z - village[i][1]);
        clear *= ramp(distance, sq(152), sq(230));
    }
    float hills = 4 + 13 * sq(sinf(.0078f * x + .0037f * z)) +
                  10 * sq(cosf(.0046f * z - .0061f * x)) + 5 * sq(sinf(.016f * x - .007f * z));
    return fmaxf(.07f, clear * hills) + 4.f;
}

static void steer_inward(struct world_aircraft *ac)
{
    const float margin = 300.f;
    float x = ramp(x_min + margin - ac->pos[0], 0, margin) -
              ramp(ac->pos[0] - (x_max - margin), 0, margin);
    float z = ramp(z_min + margin - ac->pos[2], 0, margin) -
              ramp(ac->pos[2] - (z_max - margin), 0, margin);
    float strength = fmaxf(fabsf(x), fabsf(z));
    if (strength > 0) {
        float error = remainderf(atan2f(x, z) - ac->yaw, tau);
        ac->yaw += bound(error * 2.f, -1.6f, 1.6f) * strength * step_dt;
    }
}

/* Redshift advance() with the server boost envelope and world limits. */
static void flight_substep(struct world_aircraft *ac, float roll, float pitch,
                           float power, bool boost)
{
    const float g = 9.81f;
    float q = sq(ac->speed / 43.f);
    float want = bound((roll - ac->roll) * 5, -2.76f, 2.76f);
    ac->roll_rate += bound((want - ac->roll_rate) * 9, -11, 11) * step_dt;
    ac->roll += ac->roll_rate * step_dt;
    float bank = cosf(ac->roll), climb = cosf(ac->pitch);
    float lift = bound(climb / fmaxf(bank, .45f) + (pitch - ac->pitch) * 7.6f,
                       -.36f, fminf(3.9f, q * 2.35f));
    if (bank < .2f)
        lift = .16f;
    ac->load += (lift - ac->load) * 6 * step_dt;
    float drag = .82f * q + .29f * sq(ac->load) / fmaxf(.32f, q);
    float speed = ac->speed + step_dt * (power * 1.55f - drag - g * sinf(ac->pitch));
    if (boost)
        speed += fminf(step_dt * 8.8f, fmaxf(0, 115.f - speed));
    ac->speed = bound(speed, boost ? 18.f : 19.f, boost ? 115.f : 82.f);
    ac->yaw -= g * sinf(ac->roll) * ac->load * step_dt /
               (ac->speed * fmaxf(.36f, climb));
    ac->pitch = bound(ac->pitch + (ac->load * bank - climb) * g * step_dt / ac->speed,
                      -1.2f, 1.2f);
    steer_inward(ac);
    if (fabsf(ac->yaw) > tau)
        ac->yaw = remainderf(ac->yaw, tau);
    float dir[3];
    forward(ac->yaw, ac->pitch, dir);
    for (size_t i = 0; i < 3; ++i)
        ac->pos[i] += dir[i] * (ac->speed * step_dt);
    ac->pos[0] = bound(ac->pos[0], x_min, x_max);
    ac->pos[2] = bound(ac->pos[2], z_min, z_max);
    ac->pos[1] = fmaxf(ac->pos[1], world_floor(ac->pos[0], ac->pos[2]));
}

void world_flight_step(struct world_aircraft *ac, const struct world_pilot_cmd *cmd)
{
    float roll = (float)cmd->roll_mrad / 1000.f;
    float pitch = (float)cmd->pitch_mrad / 1000.f;
    float power = fminf((float)cmd->throttle_permille, 1000.f) / 1000.f;
    flight_substep(ac, roll, pitch, power, cmd->boost);
    flight_substep(ac, roll, pitch, power, cmd->boost);
    if (ac->fire_cooldown > 0)
        --ac->fire_cooldown;
    if (cmd->fire && ac->fire_cooldown == 0)
        ac->fire_cooldown = WORLD_FLIGHT_FIRE_TICKS;
}

static int32_t milli(double value)
{
    if (!isfinite(value))
        return 0;
    double scaled = value * 1000.;
    if (scaled >= INT32_MAX)
        return INT32_MAX;
    if (scaled <= INT32_MIN)
        return INT32_MIN;
    return (int32_t)round(scaled);
}

void world_flight_to_entity_state(const struct world_aircraft *ac, uint32_t entity_id,
                                  uint16_t hp, uint8_t team, uint32_t flags,
                                  struct znetplay_entity_state *out)
{
    *out = (struct znetplay_entity_state){
        .entity_id = entity_id, .flags = flags, .hp = hp, .team = team,
    };
    znetplay_quantize_angle_u16(ac->yaw, &out->yaw_u16);
    znetplay_quantize_angle_u16(ac->pitch, &out->pitch_u16);
    znetplay_quantize_angle_u16(ac->roll, &out->roll_u16);
    for (size_t i = 0; i < 3; ++i)
        out->pos_mm[i] = milli(ac->pos[i]);
    if (!isfinite(ac->yaw) || !isfinite(ac->pitch) || !isfinite(ac->speed))
        return;
    float dir[3];
    forward(ac->yaw, ac->pitch, dir);
    for (size_t i = 0; i < 3; ++i)
        out->vel_mms[i] = milli((double)dir[i] * ac->speed);
}

struct ring_gate {
    float center[3];
    float radius;
};

static const struct ring_gate gates[WORLD_FLIGHT_RING_COUNT] = {
    {{82, 47, 578}, 14},
    /* rs_sim_init viaduct basis, local (0, 15.5, -21). */
    {{0x1.ad22c8p+6f, 0x1.f00004p+3f, 0x1.84b232p+9f}, 8},
    {{115, 72, 1000}, 16}, {{117, 135, 1210}, 22}, {{-85, 118, 1318}, 24},
    {{-351, 133, 1272}, 25}, {{-523, 110, 1109}, 24}, {{-568, 84, 887}, 23},
    {{-495, 70, 681}, 22}, {{-292, 66, 514}, 22}, {{-53, 66, 415}, 20},
    {{91, 65, 465}, 18},
};

static double dot(const double a[3], const double b[3])
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static void ring_normal(size_t index, double normal[3])
{
    size_t before = (index + WORLD_FLIGHT_RING_COUNT - 1) % WORLD_FLIGHT_RING_COUNT;
    size_t after = (index + 1) % WORLD_FLIGHT_RING_COUNT;
    for (size_t i = 0; i < 3; ++i)
        normal[i] = (double)gates[after].center[i] - gates[before].center[i];
    if (index == 1) {
        normal[0] = 0x1.0cc5b4p-3;
        normal[1] = 0;
        normal[2] = 0x1.fb9262p-1;
    } else if (index == 2) {
        normal[0] = -.1f;
        normal[1] = .42f;
        normal[2] = 1;
    }
}

static bool crossed_gate(size_t index, const float from[3], const float to[3])
{
    const struct ring_gate *gate = &gates[index];
    double a[3], b[3], normal[3];
    ring_normal(index, normal);
    for (size_t i = 0; i < 3; ++i) {
        a[i] = (double)from[i] - gate->center[i];
        b[i] = (double)to[i] - gate->center[i];
    }
    double before = dot(a, normal), after = dot(b, normal);
    if (!(before < 0 && after >= 0))
        return false;
    double t = -before / (after - before);
    double hit[3];
    for (size_t i = 0; i < 3; ++i)
        hit[i] = a[i] + (b[i] - a[i]) * t;
    return dot(hit, hit) <= sq(gate->radius);
}

bool world_flight_check_ring(struct world_aircraft *ac, const float prev_pos[3],
                             uint32_t *out_ring_id, uint32_t *out_laps)
{
    uint8_t index = ac->next_ring;
    if (index >= WORLD_FLIGHT_RING_COUNT || !crossed_gate(index, prev_pos, ac->pos))
        return false;
    ++ac->rings_cleared;
    ac->next_ring = (index + 1u) % WORLD_FLIGHT_RING_COUNT;
    if (ac->next_ring == 0)
        ++ac->laps_completed;
    if (out_ring_id)
        *out_ring_id = index;
    if (out_laps)
        *out_laps = ac->laps_completed;
    return true;
}

static double gun_entry(const struct world_aircraft *shooter,
                        const struct world_aircraft *target, const double dir[3])
{
    double offset[3];
    for (size_t i = 0; i < 3; ++i)
        offset[i] = (double)target->pos[i] - shooter->pos[i];
    double depth = dot(offset, dir);
    if (!(depth > 0))
        return INFINITY;
    /* Five-meter target envelope and one degree of aim tolerance. */
    double radius = 5. + .017455064928 * depth;
    double radial_sq = dot(offset, offset) - depth * depth;
    double chord_sq = radius * radius - radial_sq;
    if (!(chord_sq >= 0))
        return INFINITY;
    return fmax(0., depth - sqrt(chord_sq));
}

int world_flight_check_gun_hit(const struct world_aircraft *shooter, uint8_t shooter_team,
                              const struct world_aircraft *targets, const uint8_t *teams,
                              const bool *alive, size_t count, int shooter_idx)
{
    if (shooter->fire_cooldown != 0 && shooter->fire_cooldown != WORLD_FLIGHT_FIRE_TICKS)
        return -1;
    if (!isfinite(shooter->yaw) || !isfinite(shooter->pitch))
        return -1;
    double horizontal = cos((double)shooter->pitch);
    double dir[3] = {sin((double)shooter->yaw) * horizontal, sin((double)shooter->pitch),
                     cos((double)shooter->yaw) * horizontal};
    double nearest = 450.;
    int best = -1;
    for (size_t i = 0; i < count && i <= INT_MAX; ++i) {
        if ((int)i == shooter_idx || !alive[i] || teams[i] == shooter_team)
            continue;
        double entry = gun_entry(shooter, &targets[i], dir);
        if (entry < nearest || (entry == nearest && best < 0)) {
            nearest = entry;
            best = (int)i;
        }
    }
    return best;
}
