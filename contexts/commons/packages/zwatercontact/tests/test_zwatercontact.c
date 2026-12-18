/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include <zwatercontact/zwatercontact.h>
#include <zocean/zocean.h>

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define COUNT 6
#define DT (1.0 / 120)
#define WEIGHT (1200 * 9.81)
#define GOLDEN UINT64_C(0x15e536859a653d25)

static const zwc_station stations[COUNT] = {
    {{-0.9, -0.48, -1.7}, 0.32, 0.52, 0.42, 0.48, 0.12},
    {{ 0.9, -0.48, -1.7}, 0.32, 0.52, 0.42, 0.48, 0.12},
    {{-0.9, -0.48,  0.0}, 0.32, 0.52, 0.42, 0.48, 0.12},
    {{ 0.9, -0.48,  0.0}, 0.32, 0.52, 0.42, 0.48, 0.12},
    {{-0.9, -0.48,  1.7}, 0.32, 0.52, 0.42, 0.48, 0.12},
    {{ 0.9, -0.48,  1.7}, 0.32, 0.52, 0.42, 0.48, 0.12}
};

static const zwc_hull hull = {stations, COUNT, 1200, {0, 0, 0}, {2400, 2900, 780}};
static const zwc_load unloaded = {0};

static bool calm(double x, double z, double time, zwc_surface *surface, void *ctx)
{
    (void)x;
    (void)z;
    (void)time;
    (void)ctx;
    *surface = (zwc_surface){.normal = {0, 1, 0}};
    return true;
}

static const zwc_water still = {1000, 9.81, calm, NULL};

static zwc_body upright(double y)
{
    return (zwc_body){.pos = {0, y, 0}, .quat = {1, 0, 0, 0}};
}

static void hash_value(struct zcontract_digest *hash, double value)
{
    /* Signed fixed-point samples, least significant byte first. */
    uint64_t bits = (uint64_t)llround(value * 10000);
    unsigned char bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (unsigned char)(bits >> (8 * i));
    assert(zcontract_digest_update(hash, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static double equilibrium(struct zcontract_digest *hash)
{
    zwc_body body = upright(0.91);
    const double half_roll = 0.1308996938995747;
    body.quat = (struct zcontract_quatd){cos(half_roll), 0, 0, sin(half_roll)};
    double history[COUNT] = {0}, scratch[COUNT], submerged[COUNT];
    zwc_result result;
    zwc_body perturbed = body;
    perturbed.pos.y = 0.41;
    assert(zwc_solve(&hull, &still, &perturbed, history, submerged, scratch, COUNT,
                     &result) == ZCONTRACT_OK);
    assert(result.water_load.torque_nm.z < 0);
    perturbed.quat = (struct zcontract_quatd){cos(half_roll), sin(half_roll), 0, 0};
    assert(zwc_solve(&hull, &still, &perturbed, history, submerged, scratch, COUNT,
                     &result) == ZCONTRACT_OK);
    assert(result.water_load.torque_nm.x < 0);

    for (unsigned i = 0; i < 960; ++i) {
        assert(zwc_step(&hull, &still, &body, &unloaded, DT, history, scratch, COUNT,
                        &result) == ZCONTRACT_OK);
        assert(fabs(body.velocity.y) < 4 && fabs(body.omega.z) < 4);
        if (i % 120 == 119) {
            hash_value(hash, body.pos.y);
            hash_value(hash, body.velocity.y);
            hash_value(hash, body.quat.z);
        }
    }

    assert(fabs(result.buoyancy_n - WEIGHT) < 0.02 * WEIGHT);
    assert(fabs(2 * atan2(body.quat.z, body.quat.w)) < 0.03490658503988659);
    assert(fabs(body.velocity.y) < 0.05);
    assert(fabs(result.buoyancy_n - 9810 * result.displacement_m3) < 1e-8);
    printf("equilibrium %.3f N, roll %.4f rad, heave %.4f m/s\n",
           result.buoyancy_n, 2 * atan2(body.quat.z, body.quat.w), body.velocity.y);
    return body.pos.y;
}

static void underway(struct zcontract_digest *hash, double rest_height)
{
    zwc_body body = upright(rest_height + 0.5);
    const zwc_load thrust = {.force_n = {0, 0, -11000}, .torque_nm = {4400, 0, 0}};
    double history[COUNT] = {0}, scratch[COUNT], spray = 0;
    zwc_result result;
    for (unsigned i = 0; i < 720; ++i) {
        const zwc_load *load = i < 90 ? &unloaded : &thrust;
        assert(zwc_step(&hull, &still, &body, load, DT, history, scratch, COUNT,
                        &result) == ZCONTRACT_OK);
        spray = fmax(spray, result.wake.bow_spray_m_s);
        if (i == 239)
            assert(body.velocity.z < -2);
        if (i % 120 == 119) {
            hash_value(hash, body.pos.y);
            hash_value(hash, body.velocity.z);
            hash_value(hash, result.planing_lift_n);
            hash_value(hash, result.wake.width_m);
        }
    }
    zwc_hull bow = hull;
    bow.count = 2;
    assert(zwc_solve(&bow, &still, &body, history, (double[COUNT]){0}, scratch, COUNT,
                     &result) == ZCONTRACT_OK);
    double bow_lift = result.planing_lift_n;
    assert(zwc_solve(&hull, &still, &body, history, (double[COUNT]){0}, scratch, COUNT,
                     &result) == ZCONTRACT_OK);
    assert(body.velocity.z < -4 && body.pos.y > rest_height + 0.05);
    assert(bow_lift > 0 && result.planing_lift_n > 0 && spray > 0.2);
    assert(result.displacement_m3 < 0.9 * hull.mass_kg / still.density_kg_m3);
    assert(result.wake.width_m > 0 && result.wake.foam > 0 && result.wake.direction.z > 0.9);
    assert(fabs(result.wake.half_angle_rad * 180 / acos(-1) - 19.47) < 0.01);

    zwc_body sideways = upright(rest_height);
    for (size_t i = 0; i < COUNT; ++i)
        history[i] = 0.625;
    sideways.velocity.x = 3;
    for (unsigned i = 0; i < 120; ++i)
        assert(zwc_step(&hull, &still, &sideways, &unloaded, DT, history, scratch, COUNT,
                        &result) == ZCONTRACT_OK);
    assert(fabs(sideways.velocity.x) < 0.9);
    hash_value(hash, sideways.velocity.x);
    hash_value(hash, spray);
    printf("underway %.3f m/s, draft reduction %.3f m, bow lift %.1f N, spray %.3f m/s\n",
           -body.velocity.z, body.pos.y - rest_height, bow_lift, spray);
}

typedef struct { double omega; unsigned calls; } swell_state;

static bool swell(double x, double z, double time, zwc_surface *surface, void *ctx)
{
    swell_state *state = ctx;
    double phase = 0.25*x + 0.85*z - state->omega*time;
    double gradient = 0.88 * cos(phase);
    ++state->calls;
    *surface = (zwc_surface){
        .elevation_m = 0.88 * sin(phase),
        .normal = {-0.25 * gradient, 1, -0.85 * gradient},
        .velocity_m_s = {1.3, -state->omega * gradient, 0}
    };
    return true;
}

static void waves(struct zcontract_digest *hash, double rest_height)
{
    swell_state state = {.omega = zoc_dispersion(hypot(0.25, 0.85))};
    const zwc_water moving = {1000, 9.81, swell, &state};
    zwc_body body = upright(rest_height + 0.25);
    double history[COUNT] = {0}, scratch[COUNT], min_y = body.pos.y, max_y = body.pos.y;
    double max_pitch = 0, impulse = 0;
    zwc_result result;
    for (unsigned i = 0; i < 1200; ++i) {
        assert(zwc_step(&hull, &moving, &body, &unloaded, DT, history, scratch, COUNT,
                        &result) == ZCONTRACT_OK);
        min_y = fmin(min_y, body.pos.y);
        max_y = fmax(max_y, body.pos.y);
        max_pitch = fmax(max_pitch, fabs(body.quat.x));
        if (i >= 120)
            impulse = fmax(impulse, result.slam_ns.y);
        if (i % 120 == 119) {
            hash_value(hash, body.pos.x);
            hash_value(hash, body.pos.y);
            hash_value(hash, body.quat.x);
        }
    }
    assert(max_y - min_y > 0.3 && max_pitch > 0.05);
    assert(body.pos.x > 5 && body.velocity.x > 0.6 && body.velocity.x < 1.8);
    assert(impulse > 0.05);
    assert(state.calls >= COUNT * 1200);
    hash_value(hash, impulse);
    printf("swells heave %.3f m, current drift %.3f m/s, entry impulse %.3f N s\n",
           max_y - min_y, body.velocity.x, impulse);
}

static bool inclined(double x, double z, double time, zwc_surface *surface, void *ctx)
{
    calm(x, z, time, surface, ctx);
    surface->elevation_m = 0.75 * x;
    surface->normal = (struct zcontract_vec3d){-3, 4, 0};
    return true;
}

static void single_station(void)
{
    zwc_station sample = {{0}, 1.2, 1, 0.4, 1, 1};
    const zwc_hull boat = {&sample, 1, 1200, {0, 0, 0}, {200, 200, 200}};
    const zwc_water slope = {1000, 9.81, inclined, NULL};
    zwc_body body = upright(0);
    body.velocity.y = -2;
    double previous = 0, scratch, wet;
    zwc_result result;
    assert(zwc_solve(&boat, &slope, &body, &previous, &wet, &scratch, 1, &result) == ZCONTRACT_OK);
    assert(wet == 0.5 && fabs(result.buoyancy_n - WEIGHT / 2) < 1e-8);
    assert(result.water_load.force_n.x == 0);
    assert(result.slam_ns.x < 0 && result.slam_ns.y > 0);
    assert(fabs(result.slam_ns.x / result.slam_ns.y + 0.75) < 1e-12);
    previous = wet;
    assert(zwc_solve(&boat, &slope, &body, &previous, &wet, &scratch, 1, &result) == ZCONTRACT_OK);
    assert(result.slam_ns.y == 0);

    sample.drag_coeff = 1e6;
    body = upright(-0.6);
    body.velocity.x = 5;
    previous = 1;
    assert(zwc_step(&boat, &still, &body, &unloaded, DT, &previous, &scratch, 1,
                    &result) == ZCONTRACT_OK);
    assert(body.velocity.x > 0 && body.velocity.x < 1);
    assert(fabs(body.velocity.y) < 1e-12 && previous == 1);
}

static double drop_impulse(double dt)
{
    const zwc_station sample = {{0}, 1.2, 1, 0.4, 0, 0.1};
    const zwc_hull boat = {&sample, 1, 1200, {0, 0, 0}, {200, 200, 200}};
    zwc_body body = upright(0.57);
    body.velocity.y = -2;
    double previous = 0, scratch;
    zwc_result result;
    for (unsigned i = 0; i < 120; ++i) {
        assert(zwc_step(&boat, &still, &body, &unloaded, dt, &previous, &scratch, 1,
                        &result) == ZCONTRACT_OK);
        if (result.slam_ns.y > 0)
            return result.slam_ns.y;
    }
    return 0;
}

typedef struct { unsigned calls, fail_after; bool invalid_normal; } failing_state;

static bool failing(double x, double z, double time, zwc_surface *surface, void *ctx)
{
    failing_state *state = ctx;
    calm(x, z, time, surface, NULL);
    if (state->calls++ < state->fail_after)
        return true;
    if (state->invalid_normal) {
        surface->normal.y = 0;
        return true;
    }
    return false;
}

typedef struct {
    zwc_hull boat;
    zwc_station samples[COUNT];
    zwc_body body;
    zwc_water water;
    zwc_load load;
    double dt, history[COUNT], scratch[COUNT];
    failing_state callback;
} invalid_case;

#define SET_BAD(member, value) .offset = offsetof(invalid_case, member), .bad = value

static void invalid_inputs(void)
{
    const struct { size_t offset; double bad; } cases[] = {
        {SET_BAD(boat.mass_kg, 0)}, {SET_BAD(boat.mass_kg, NAN)},
        {SET_BAD(boat.inertia_kg_m2.y, -1)}, {SET_BAD(boat.inertia_kg_m2.z, INFINITY)},
        {SET_BAD(boat.center_of_mass_local.x, NAN)}, {SET_BAD(water.density_kg_m3, 0)},
        {SET_BAD(water.density_kg_m3, INFINITY)}, {SET_BAD(water.gravity_m_s2, NAN)},
        {SET_BAD(dt, 0)}, {SET_BAD(dt, INFINITY)}, {SET_BAD(dt, 2)},
        {SET_BAD(body.pos.x, NAN)}, {SET_BAD(body.velocity.y, INFINITY)},
        {SET_BAD(body.omega.z, NAN)}, {SET_BAD(body.quat.w, 0.9)},
        {SET_BAD(body.time_s, NAN)}, {SET_BAD(load.force_n.x, NAN)},
        {SET_BAD(load.torque_nm.z, INFINITY)}, {SET_BAD(history[1], 1.1)},
        {SET_BAD(history[1], NAN)}, {SET_BAD(samples[2].radius_m, 0)},
        {SET_BAD(samples[2].area_m2, -1)}, {SET_BAD(samples[2].volume_m3, NAN)},
        {SET_BAD(samples[2].drag_coeff, INFINITY)}, {SET_BAD(samples[2].slam_coeff, -1)}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        invalid_case c = {.boat = hull, .water = still, .body = upright(0.4), .dt = DT};
        memcpy(c.samples, stations, sizeof(stations));
        c.boat.stations = c.samples;
        memcpy((unsigned char *)&c + cases[i].offset, &cases[i].bad, sizeof(double));
        unsigned char before[sizeof(c)];
        memcpy(before, &c, sizeof(c));
        zwc_result output;
        memset(&output, 0xa5, sizeof(output));
        unsigned char old_output[sizeof(output)];
        memcpy(old_output, &output, sizeof(output));
        assert(zwc_step(&c.boat, &c.water, &c.body, &c.load, c.dt, c.history, c.scratch,
                        COUNT, &output) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(before, &c, sizeof(c)) == 0);
        assert(memcmp(old_output, &output, sizeof(output)) == 0);
    }
}

static void transaction_failures(void)
{
    zwc_body body = upright(0.4);
    const zwc_hull empty = {0};
    double history[COUNT] = {0}, scratch[COUNT], submerged[COUNT] = {-1};
    zwc_result result;
    unsigned char saved_body[sizeof(body)], saved_result[sizeof(result)];
    double saved_submerged[COUNT];
    memset(&result, 0x5a, sizeof(result));
    memcpy(saved_body, &body, sizeof(body));
    memcpy(saved_result, &result, sizeof(result));
    memcpy(saved_submerged, submerged, sizeof(submerged));

    assert(zwc_solve(NULL, &still, &body, history, submerged, scratch, COUNT, &result) ==
           ZCONTRACT_INVALID_ARG);
    assert(zwc_solve(&empty, &still, &body, history, submerged, scratch, COUNT, &result) ==
           ZCONTRACT_INVALID_ARG);
    assert(zwc_solve(&hull, &still, &body, history, submerged, scratch, COUNT-1, &result) ==
           ZCONTRACT_CAPACITY);
    assert(zwc_step(&hull, &still, NULL, &unloaded, DT, history, scratch, COUNT, &result) ==
           ZCONTRACT_INVALID_ARG);
    failing_state state = {.fail_after = COUNT-1, .invalid_normal = true};
    const zwc_water bad_water = {1000, 9.81, failing, &state};
    assert(zwc_solve(&hull, &bad_water, &body, history, submerged, scratch, COUNT, &result) ==
           ZCONTRACT_CORRUPT);
    state = (failing_state){.fail_after = COUNT+2};
    assert(zwc_step(&hull, &bad_water, &body, &unloaded, DT, history, scratch, COUNT, &result) ==
           ZCONTRACT_CORRUPT);
    assert(state.calls == COUNT+3);
    assert(memcmp(saved_body, &body, sizeof(body)) == 0);
    body.time_s = nextafter(0x1p46, 0);
    memcpy(saved_body, &body, sizeof(body));
    assert(zwc_step(&hull, &still, &body, &unloaded, 1, history, scratch, COUNT, &result) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(saved_body, &body, sizeof(body)) == 0);
    assert(memcmp(saved_result, &result, sizeof(result)) == 0);
    assert(memcmp(saved_submerged, submerged, sizeof(submerged)) == 0);
    assert(memcmp(history, (double[COUNT]){0}, sizeof(history)) == 0);
}

int main(void)
{
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    double rest_height = equilibrium(&hash);
    underway(&hash, rest_height);
    waves(&hash, rest_height);
    single_station();
    const double coarse = drop_impulse(DT), fine = drop_impulse(DT / 8);
    assert(fine > 50 && fabs(coarse - fine) < 0.05 * fine);
    invalid_inputs();
    transaction_failures();
    uint64_t digest = zcontract_digest_finish(&hash);
    printf("%016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest == GOLDEN);
    return 0;
}
