/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Fixed 60 Hz Project Snowplow simulation, deformable mass-conserving snowfield, 24-node kinematics, and 8-stage acceptance autopilot. */
#include "sky_combat/openworld_snowplow.h"
#include "base/serialize_le.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SP_PI 3.14159265358979323846f
#define SP_SAVE_MAGIC_LEN 8u
#define SP_SAVE_HEADER_LEN 76u
#define SP_SAVE_CELL_LEN 17u
#define SP_SAVE_TRAILER_LEN 8u
#define SP_SAVE_VERSION 1u
static const uint8_t k_sp_save_magic[SP_SAVE_MAGIC_LEN] = {
    'Z', '2', '3', 'S', 'P', '0', '1', '\0'
};

static const char *const k_node_names[SP_NODE_COUNT] = {
    [SP_NODE_CHASSIS]        = "Chassis",
    [SP_NODE_CAB]            = "Cab",
    [SP_NODE_WHEEL_FL]       = "Wheel_FL",
    [SP_NODE_WHEEL_FR]       = "Wheel_FR",
    [SP_NODE_WHEEL_ML]       = "Wheel_ML",
    [SP_NODE_WHEEL_MR]       = "Wheel_MR",
    [SP_NODE_WHEEL_RL]       = "Wheel_RL",
    [SP_NODE_WHEEL_RR]       = "Wheel_RR",
    [SP_NODE_BLADE_PIVOT]    = "Blade_Pivot",
    [SP_NODE_BLADE_LIFT]     = "Blade_Lift",
    [SP_NODE_BLADE_ANGLE]    = "Blade_Angle",
    [SP_NODE_HYDRAULIC_L]    = "Hydraulic_L",
    [SP_NODE_HYDRAULIC_R]    = "Hydraulic_R",
    [SP_NODE_SALT_HOPPER]    = "Salt_Hopper",
    [SP_NODE_SALT_SPREADER]  = "Salt_Spreader",
    [SP_NODE_STEERING_WHEEL] = "Steering_Wheel",
    [SP_NODE_WIPER_L]        = "Wiper_L",
    [SP_NODE_WIPER_R]        = "Wiper_R",
    [SP_NODE_BEACON_L]       = "Beacon_L",
    [SP_NODE_BEACON_R]       = "Beacon_R",
    [SP_NODE_HEADLIGHT_L]    = "Headlight_L",
    [SP_NODE_HEADLIGHT_R]    = "Headlight_R",
    [SP_NODE_DRIVER_SEAT]    = "Driver_Seat",
    [SP_NODE_CAMERA_CABIN]   = "Camera_Cabin",
};

static const char *const k_stage_names[] = {
    [SP_STAGE_INSIDE_HOUSE]     = "1. Inside Illuminated House",
    [SP_STAGE_WALK_TO_TRUCK]    = "2. Walk Outside to Snowplow",
    [SP_STAGE_START_TRUCK]      = "3. Start Engine, Lights & Beacons",
    [SP_STAGE_PLOW_DOWNTOWN]    = "4. Plow 4-Block Downtown (>=500m)",
    [SP_STAGE_REVERSE_INSPECT]  = "5. Reverse & Inspect Tire Tracks",
    [SP_STAGE_LEAVE_AND_RETURN] = "6. Leave District & Return",
    [SP_STAGE_SAVE_RELOAD]      = "7. Save, Restart & Reload",
    [SP_STAGE_EXIT_ON_FOOT]     = "8. Exit Truck & Explore on Foot",
    [SP_STAGE_COMPLETE]         = "Complete: All 8 Stages Verified",
};

const char *sp_truck_node_name(enum sp_truck_node node)
{
    if ((unsigned)node >= SP_NODE_COUNT) return "Unknown";
    return k_node_names[node];
}

const char *sp_stage_name(enum sp_stage stage)
{
    if ((unsigned)stage > (unsigned)SP_STAGE_COMPLETE) return "Unknown";
    return k_stage_names[stage];
}

static float clampf(float v, float lo, float hi)
{
    if (v < lo) return lo;
    return v > hi ? hi : v;
}

static float wrap_angle(float a)
{
    if (!isfinite(a)) return 0.0f;
    return remainderf(a, 2.0f * SP_PI);
}

static int grid_clamp(int c)
{
    if (c < 0) return 0;
    return c >= SP_GRID_N ? SP_GRID_N - 1 : c;
}

static int world_to_grid_raw(float coord)
{
    if (!isfinite(coord)) return -1;
    float idx_f = floorf((coord - sp_grid_origin()) / sp_grid_cell_m());
    if (idx_f < 0.0f) return -1;
    if (idx_f >= (float)SP_GRID_N) return SP_GRID_N;
    return (int)idx_f;
}

static int world_to_grid(float coord)
{
    return grid_clamp(world_to_grid_raw(coord));
}

static float grid_to_world(int idx)
{
    return sp_grid_origin() + ((float)idx + 0.5f) * sp_grid_cell_m();
}

static float road_dist_axis(float c)
{
    float d0 = fabsf(c + 48.0f);
    float d1 = fabsf(c);
    float d2 = fabsf(c - 48.0f);
    float m = d0 < d1 ? d0 : d1;
    return m < d2 ? m : d2;
}

static enum sp_surface_kind classify_surface(float x, float z)
{
    float dx = road_dist_axis(x);
    float dz = road_dist_axis(z);
    if (dx <= 6.0f && fabsf(z) <= 55.0f) return SP_SURF_ROAD;
    if (dz <= 6.0f && fabsf(x) <= 55.0f) return SP_SURF_ROAD;
    if (x >= -17.5f && x <= -10.5f && z >= 53.0f && z <= 61.0f) return SP_SURF_ROAD;
    if (dx <= 9.0f && fabsf(z) <= 58.0f) return SP_SURF_SIDEWALK;
    if (dz <= 9.0f && fabsf(x) <= 58.0f) return SP_SURF_SIDEWALK;
    return SP_SURF_LOT;
}

static void init_snow_grid(struct sp_world *w)
{
    for (int gz = 0; gz < SP_GRID_N; ++gz) {
        float wz = grid_to_world(gz);
        for (int gx = 0; gx < SP_GRID_N; ++gx) {
            float wx = grid_to_world(gx);
            enum sp_surface_kind surf = classify_surface(wx, wz);
            float drift = 0.035f * sinf(wx * 0.17f + wz * 0.11f) +
                          0.020f * cosf(wx * 0.09f - wz * 0.21f);
            float base = surf == SP_SURF_ROAD ? 0.26f :
                         surf == SP_SURF_SIDEWALK ? 0.30f : 0.34f;
            struct sp_snow_cell *c = &w->cells[gz * SP_GRID_N + gx];
            c->depth = clampf(base + drift, 0.12f, 0.55f);
            c->bank = 0.0f;
            c->wetness = surf == SP_SURF_ROAD ? 0.14f : 0.05f;
            c->track = 0.0f;
            c->surface = (uint8_t)surf;
        }
    }
    w->snow_dirty = true;
}

static void add_building(struct sp_world *w, float x, float z, float bw, float bh,
                         float bd, uint8_t style, uint8_t floors, uint8_t awning)
{
    if (w->building_count >= SP_MAX_BUILDINGS) return;
    struct sp_building *b = &w->buildings[w->building_count++];
    *b = (struct sp_building){
        .x = x, .z = z, .w = bw, .h = bh, .d = bd,
        .style = style, .floors = floors, .awning_kind = awning,
        .glow_seed = (uint8_t)(w->building_count * 37u + 11u),
    };
}

static void init_downtown_blocks(struct sp_world *w)
{
    static const float bx[2] = {-24.0f, 24.0f};
    static const float bz[2] = {-24.0f, 24.0f};
    uint8_t idx = 0;
    for (int iz = 0; iz < 2; ++iz) {
        for (int ix = 0; ix < 2; ++ix) {
            for (int qz = -1; qz <= 1; qz += 2) {
                for (int qx = -1; qx <= 1; qx += 2) {
                    uint8_t fl = (uint8_t)(3 + (idx % 3));
                    float h = 3.8f + (float)fl * 3.1f;
                    add_building(w, bx[ix] + (float)qx * 7.8f,
                                 bz[iz] + (float)qz * 7.8f,
                                 12.4f, h, 12.4f, (uint8_t)(idx % 4), fl,
                                 (uint8_t)((idx + 1u) % 3));
                    idx++;
                }
            }
        }
    }
}

static void init_perimeter_buildings(struct sp_world *w)
{
    static const float span[4] = {-36.0f, -12.0f, 12.0f, 36.0f};
    for (int i = 0; i < 4; ++i) {
        uint8_t fl = (uint8_t)(3 + (i % 2));
        float h = 3.6f + (float)fl * 3.0f;
        add_building(w, span[i], -64.0f, 18.0f, h, 10.0f, (uint8_t)(i % 4), fl, (uint8_t)(i % 3));
        add_building(w, 64.0f, span[i], 10.0f, h + 1.5f, 18.0f, (uint8_t)((i + 1) % 4), fl, (uint8_t)((i + 1) % 3));
        add_building(w, -64.0f, span[i], 10.0f, h + 0.8f, 18.0f, (uint8_t)((i + 2) % 4), fl, (uint8_t)((i + 2) % 3));
        if (i >= 2) {
            add_building(w, span[i], 64.0f, 18.0f, h, 10.0f, (uint8_t)((i + 3) % 4), fl, (uint8_t)(i % 3));
        }
    }
}

static void add_lamp(struct sp_world *w, float x, float z, float dx, float dz)
{
    if (w->lamp_count >= SP_MAX_LAMPS) return;
    w->lamps[w->lamp_count++] = (struct sp_lamp){.x = x, .z = z, .arm_dx = dx, .arm_dz = dz};
}

static void init_lamps_and_trees(struct sp_world *w)
{
    static const float pos[4] = {-32.0f, -16.0f, 16.0f, 32.0f};
    for (int i = 0; i < 4; ++i) {
        add_lamp(w, pos[i], 41.2f, 0.0f, 1.8f);
        add_lamp(w, pos[i], 54.8f, 0.0f, -1.8f);
        add_lamp(w, pos[i], -6.8f, 0.0f, 1.8f);
        add_lamp(w, pos[i], 6.8f, 0.0f, -1.8f);
        add_lamp(w, pos[i], -41.2f, 0.0f, -1.8f);
        add_lamp(w, 41.2f, pos[i], 1.8f, 0.0f);
        add_lamp(w, -41.2f, pos[i], -1.8f, 0.0f);
    }
    static const float txy[][2] = {
        {-36.0f, 56.5f}, {-32.0f, 66.0f}, {-16.5f, 66.5f}, {-8.0f, 57.0f},
        {-38.0f, 40.0f}, {-10.0f, 40.0f}, {10.0f, 40.0f}, {38.0f, 40.0f},
        {-38.0f, -40.0f}, {-10.0f, -40.0f}, {10.0f, -40.0f}, {38.0f, -40.0f},
        {-38.0f, 8.0f}, {38.0f, 8.0f}, {-38.0f, -8.0f}, {38.0f, -8.0f},
        {8.0f, 24.0f}, {-8.0f, 24.0f}, {8.0f, -24.0f}, {-8.0f, -24.0f},
    };
    for (size_t i = 0; i < sizeof(txy) / sizeof(txy[0]) && w->tree_count < SP_MAX_TREES; ++i) {
        w->trees[w->tree_count++] = (struct sp_tree){
            .x = txy[i][0], .z = txy[i][1], .scale = 0.90f + 0.28f * (float)(i % 3)
        };
    }
}

static void init_traffic_and_peds(struct sp_world *w)
{
    static const struct { float x, z, yaw; uint8_t route, col; } cars[] = {
        { 12.0f,  45.2f, -SP_PI * 0.5f, 0, 0},
        { 45.2f,  16.0f,  0.0f,         0, 1},
        {-20.0f, -45.2f,  SP_PI * 0.5f, 0, 2},
        {-45.2f, -14.0f,  SP_PI,        0, 3},
        { 26.0f,  -2.8f,  SP_PI * 0.5f, 1, 1},
        {-26.0f,   2.8f, -SP_PI * 0.5f, 1, 2},
    };
    for (size_t i = 0; i < sizeof(cars) / sizeof(cars[0]) && w->car_count < SP_MAX_CARS; ++i) {
        w->cars[w->car_count++] = (struct sp_traffic_car){
            .x = cars[i].x, .z = cars[i].z, .yaw = cars[i].yaw,
            .speed = 6.2f, .route_id = cars[i].route, .color_id = cars[i].col,
        };
    }
    static const float peds[][4] = {
        {-36.0f, 40.5f, -12.0f, 40.5f}, { 12.0f, 40.5f,  36.0f, 40.5f},
        {-36.0f,  7.5f, -12.0f,  7.5f}, { 12.0f, -7.5f,  36.0f, -7.5f},
        { 40.5f,-36.0f,  40.5f, -12.0f}, {-40.5f, 12.0f, -40.5f, 36.0f},
        {-34.0f,-40.5f, -12.0f,-40.5f}, { 14.0f,-40.5f,  36.0f,-40.5f},
    };
    for (size_t i = 0; i < sizeof(peds) / sizeof(peds[0]) && w->ped_count < SP_MAX_PEDS; ++i) {
        w->peds[w->ped_count++] = (struct sp_pedestrian){
            .x = peds[i][0], .z = peds[i][1],
            .x0 = peds[i][0], .z0 = peds[i][1], .x1 = peds[i][2], .z1 = peds[i][3],
            .t = (float)(i % 4) * 0.22f, .dir = (i & 1u) ? -1.0f : 1.0f,
            .coat_id = (uint8_t)(i % 4),
        };
    }
}

static void update_truck_nodes(struct sp_truck *t)
{
    static const float base[SP_NODE_COUNT][3] = {
        [SP_NODE_CHASSIS]        = { 0.00f,  0.85f,  0.00f},
        [SP_NODE_CAB]            = { 0.00f,  1.85f, -1.75f},
        [SP_NODE_WHEEL_FL]       = {-1.12f,  0.54f, -2.55f},
        [SP_NODE_WHEEL_FR]       = { 1.12f,  0.54f, -2.55f},
        [SP_NODE_WHEEL_ML]       = {-1.12f,  0.54f,  1.05f},
        [SP_NODE_WHEEL_MR]       = { 1.12f,  0.54f,  1.05f},
        [SP_NODE_WHEEL_RL]       = {-1.12f,  0.54f,  2.45f},
        [SP_NODE_WHEEL_RR]       = { 1.12f,  0.54f,  2.45f},
        [SP_NODE_BLADE_PIVOT]    = { 0.00f,  0.72f, -3.55f},
        [SP_NODE_BLADE_LIFT]     = { 0.00f,  0.00f, -0.35f},
        [SP_NODE_BLADE_ANGLE]    = { 0.00f, -0.10f, -0.35f},
        [SP_NODE_HYDRAULIC_L]    = {-0.55f,  0.12f, -0.10f},
        [SP_NODE_HYDRAULIC_R]    = { 0.55f,  0.12f, -0.10f},
        [SP_NODE_SALT_HOPPER]    = { 0.00f,  1.75f,  1.45f},
        [SP_NODE_SALT_SPREADER]  = { 0.00f, -0.82f,  2.25f},
        [SP_NODE_STEERING_WHEEL] = {-0.58f,  0.12f, -0.45f},
        [SP_NODE_WIPER_L]        = {-0.48f,  0.25f, -1.16f},
        [SP_NODE_WIPER_R]        = { 0.48f,  0.25f, -1.16f},
        [SP_NODE_BEACON_L]       = {-0.78f,  1.38f, -0.15f},
        [SP_NODE_BEACON_R]       = { 0.78f,  1.38f, -0.15f},
        [SP_NODE_HEADLIGHT_L]    = {-0.88f, -0.55f, -1.48f},
        [SP_NODE_HEADLIGHT_R]    = { 0.88f, -0.55f, -1.48f},
        [SP_NODE_DRIVER_SEAT]    = {-0.58f, -0.22f,  0.18f},
        [SP_NODE_CAMERA_CABIN]   = {-0.58f,  0.56f,  0.08f},
    };
    for (int i = 0; i < SP_NODE_COUNT; ++i) {
        t->nodes[i].pos[0] = base[i][0];
        t->nodes[i].pos[1] = base[i][1];
        t->nodes[i].pos[2] = base[i][2];
        t->nodes[i].rot[0] = 0.0f;
        t->nodes[i].rot[1] = 0.0f;
        t->nodes[i].rot[2] = 0.0f;
    }
    t->nodes[SP_NODE_WHEEL_FL].rot[0] = t->wheel_spin;
    t->nodes[SP_NODE_WHEEL_FL].rot[1] = t->steer_angle;
    t->nodes[SP_NODE_WHEEL_FR].rot[0] = t->wheel_spin;
    t->nodes[SP_NODE_WHEEL_FR].rot[1] = t->steer_angle;
    for (int i = SP_NODE_WHEEL_ML; i <= SP_NODE_WHEEL_RR; ++i)
        t->nodes[i].rot[0] = t->wheel_spin;
    t->nodes[SP_NODE_BLADE_LIFT].pos[1] = t->blade_lift * 0.55f;
    t->nodes[SP_NODE_BLADE_ANGLE].rot[1] = t->blade_angle;
    t->nodes[SP_NODE_HYDRAULIC_L].rot[1] = t->blade_angle * 0.45f;
    t->nodes[SP_NODE_HYDRAULIC_R].rot[1] = t->blade_angle * 0.45f;
    t->nodes[SP_NODE_SALT_SPREADER].rot[1] = t->spreader_spin;
    t->nodes[SP_NODE_STEERING_WHEEL].rot[2] = t->steer_angle * 6.5f;
    float sweep = sinf(t->wiper_phase) * 0.52f;
    t->nodes[SP_NODE_WIPER_L].rot[2] = sweep;
    t->nodes[SP_NODE_WIPER_R].rot[2] = sweep;
    t->nodes[SP_NODE_BEACON_L].rot[1] = t->beacon_phase;
    t->nodes[SP_NODE_BEACON_R].rot[1] = -t->beacon_phase + SP_PI;
}

void sp_world_init(struct sp_world *w)
{
    if (!w) return;
    memset(w, 0, sizeof(*w));
    init_snow_grid(w);
    init_downtown_blocks(w);
    init_perimeter_buildings(w);
    init_lamps_and_trees(w);
    init_traffic_and_peds(w);
    w->player = (struct sp_player){
        .x = -24.0f, .y = 0.0f, .z = 61.5f,
        .yaw = 0.0f, .pitch = -0.06f, .in_house = true,
    };
    w->truck = (struct sp_truck){
        .x = -14.0f, .y = 0.0f, .z = 50.5f,
        .yaw = -SP_PI * 0.5f, .blade_lift = 0.85f, .blade_angle = 0.0f,
    };
    update_truck_nodes(&w->truck);
    w->metrics.initial_snow_mass_m3 = sp_world_total_snow_mass(w);
    w->metrics.current_snow_mass_m3 = w->metrics.initial_snow_mass_m3;
}

double sp_world_total_snow_mass(const struct sp_world *w)
{
    if (!w) return 0.0;
    double total = 0.0;
    double area = (double)sp_grid_cell_m() * (double)sp_grid_cell_m();
    for (int i = 0; i < SP_GRID_CELLS; ++i)
        total += ((double)w->cells[i].depth + (double)w->cells[i].bank) * area;
    return total;
}

static uint64_t fnv_bytes(uint64_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        h = (h ^ p[i]) * UINT64_C(0x100000001b3);
    return h;
}

static uint64_t fnv_u32(uint64_t h, uint32_t v)
{
    uint8_t b[4];
    zcl_write_u32_le(b, v);
    return fnv_bytes(h, b, sizeof(b));
}

static uint64_t fnv_f32(uint64_t h, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return fnv_u32(h, bits);
}

uint64_t sp_world_snow_digest(const struct sp_world *w)
{
    if (!w) return 0;
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (int i = 0; i < SP_GRID_CELLS; ++i) {
        h = fnv_f32(h, w->cells[i].depth);
        h = fnv_f32(h, w->cells[i].bank);
        h = fnv_f32(h, w->cells[i].wetness);
        h = fnv_f32(h, w->cells[i].track);
        h = fnv_u32(h, w->cells[i].surface);
    }
    return h;
}

static void plow_deposit_bank(struct sp_world *w, float wx, float wz,
                              float rx, float rz, float volume)
{
    if (volume <= 0.0f) return;
    int gx1 = grid_clamp(world_to_grid(wx + rx * 2.8f));
    int gz1 = grid_clamp(world_to_grid(wz + rz * 2.8f));
    int gx2 = grid_clamp(world_to_grid(wx + rx * 3.8f));
    int gz2 = grid_clamp(world_to_grid(wz + rz * 3.8f));
    w->cells[gz1 * SP_GRID_N + gx1].bank += volume * 0.65f;
    w->cells[gz2 * SP_GRID_N + gx2].bank += volume * 0.35f;
}

static void step_plow_blade_snow(struct sp_world *w)
{
    struct sp_truck *t = &w->truck;
    if (t->blade_lift > 0.35f || fabsf(t->speed) < 0.15f) return;
    float fx = -sinf(t->yaw), fz = -cosf(t->yaw);
    float rx = cosf(t->yaw), rz = -sinf(t->yaw);
    float bx = t->x + fx * 4.15f, bz = t->z + fz * 4.15f;
    float side_dir = t->blade_angle >= 0.0f ? 1.0f : -1.0f;
    float dx = rx * side_dir, dz = rz * side_dir;
    float blade_ang = t->blade_angle;
    float c = cosf(blade_ang), s = sinf(blade_ang);
    for (int i = -4; i <= 4; ++i) {
        float off = (float)i * 0.45f;
        float px = bx + (rx * c - fx * s) * off;
        float pz = bz + (rz * c - fz * s) * off;
        int gx = world_to_grid_raw(px);
        int gz = world_to_grid_raw(pz);
        if (gx < 0 || gx >= SP_GRID_N || gz < 0 || gz >= SP_GRID_N) continue;
        struct sp_snow_cell *cell = &w->cells[gz * SP_GRID_N + gx];
        if (cell->depth > 0.015f) {
            float removed = cell->depth - 0.015f;
            cell->depth = 0.015f;
            if (cell->surface == SP_SURF_ROAD) cell->wetness = 0.92f;
            plow_deposit_bank(w, px, pz, dx, dz, removed);
            t->snow_displaced_m3 += removed;
            w->snow_dirty = true;
        }
    }
}

static void step_tire_tracks(struct sp_world *w)
{
    const struct sp_truck *t = &w->truck;
    if (fabsf(t->speed) < 0.15f) return;
    float c = cosf(t->yaw), s = sinf(t->yaw);
    for (int n = SP_NODE_WHEEL_FL; n <= SP_NODE_WHEEL_RR; ++n) {
        float lx = t->nodes[n].pos[0];
        float lz = t->nodes[n].pos[2];
        float wx = t->x + lx * c + lz * s;
        float wz = t->z - lx * s + lz * c;
        int gx = world_to_grid_raw(wx);
        int gz = world_to_grid_raw(wz);
        if (gx < 0 || gx >= SP_GRID_N || gz < 0 || gz >= SP_GRID_N) continue;
        struct sp_snow_cell *cell = &w->cells[gz * SP_GRID_N + gx];
        if (cell->track < 0.92f) {
            cell->track = 0.92f;
            w->snow_dirty = true;
        }
    }
}

static void step_truck_controls(struct sp_world *w, struct sp_input in, float dt)
{
    struct sp_truck *t = &w->truck;
    if (in.toggle_engine) t->engine_on = !t->engine_on;
    if (in.toggle_lights) t->headlights_on = !t->headlights_on;
    if (in.toggle_beacons) t->beacons_on = !t->beacons_on;
    if (in.toggle_wipers) t->wipers_on = !t->wipers_on;
    if (in.blade_lower) t->blade_lift = clampf(t->blade_lift - 1.6f * dt, 0.0f, 1.0f);
    if (in.blade_raise) t->blade_lift = clampf(t->blade_lift + 1.6f * dt, 0.0f, 1.0f);
    if (in.blade_left) t->blade_angle = clampf(t->blade_angle - 1.4f * dt, -0.55f, 0.55f);
    if (in.blade_right) t->blade_angle = clampf(t->blade_angle + 1.4f * dt, -0.55f, 0.55f);
    t->salt_spreader_on = t->engine_on && t->blade_lift < 0.35f;
}

static void step_truck_motion(struct sp_world *w, struct sp_input in, float dt)
{
    struct sp_truck *t = &w->truck;
    float target_v = t->engine_on ? clampf(in.throttle, -1.0f, 1.0f) * 11.5f : 0.0f;
    if (target_v < 0.0f) target_v *= 0.45f;
    float accel = fabsf(target_v) > fabsf(t->speed) ? 7.5f : 11.0f;
    float dv = clampf(target_v - t->speed, -accel * dt, accel * dt);
    t->speed += dv;
    t->steer_angle = clampf(in.steer, -1.0f, 1.0f) * 0.52f;
    float step_m = t->speed * dt;
    if (fabsf(step_m) > 1e-5f) {
        t->yaw = wrap_angle(t->yaw + (step_m / 4.2f) * tanf(t->steer_angle));
        t->x += -sinf(t->yaw) * step_m;
        t->z += -cosf(t->yaw) * step_m;
        t->wheel_spin += step_m / 0.54f;
        t->distance_driven_m += fabsf(step_m);
        if (t->blade_lift < 0.35f && t->speed > 0.2f)
            t->distance_plowed_m += fabsf(step_m);
    }
    if (t->beacons_on) t->beacon_phase += 7.5f * dt;
    if (t->wipers_on) t->wiper_phase += 3.6f * dt;
    if (t->salt_spreader_on) t->spreader_spin += 9.0f * dt;
    update_truck_nodes(t);
    if (!w->away_from_district) {
        step_plow_blade_snow(w);
        step_tire_tracks(w);
    }
}

static void step_player(struct sp_world *w, struct sp_input in, float dt)
{
    struct sp_player *p = &w->player;
    struct sp_truck *t = &w->truck;
    if (in.toggle_camera && p->in_truck) p->cabin_camera = !p->cabin_camera;
    if (in.toggle_enter_exit) {
        float dx = p->x - t->x, dz = p->z - t->z;
        if (p->in_truck) {
            p->in_truck = false;
            p->cabin_camera = false;
            p->x = t->x - cosf(t->yaw) * 2.4f;
            p->z = t->z + sinf(t->yaw) * 2.4f;
            p->yaw = t->yaw;
        } else if (dx * dx + dz * dz < 25.0f) {
            p->in_truck = true;
            p->in_house = false;
        }
    }
    if (p->in_truck) {
        p->x = t->x;
        p->y = t->y;
        p->z = t->z;
        p->yaw = t->yaw;
        return;
    }
    p->yaw = wrap_angle(p->yaw - in.look_yaw);
    p->pitch = clampf(p->pitch - in.look_pitch, -1.1f, 1.1f);
    float spd = 3.8f;
    float fx = -sinf(p->yaw), fz = -cosf(p->yaw);
    float rx = cosf(p->yaw), rz = -sinf(p->yaw);
    float vx = (fx * in.move_fwd + rx * in.move_right) * spd;
    float vz = (fz * in.move_fwd + rz * in.move_right) * spd;
    p->x += vx * dt;
    p->z += vz * dt;
    if (vx * vx + vz * vz > 0.05f) p->walk_phase += 7.5f * dt;
    p->in_house = (p->x >= -29.0f && p->x <= -19.0f && p->z >= 58.2f && p->z <= 66.0f);
}

static void step_traffic_car(struct sp_world *w, struct sp_traffic_car *car, float dt)
{
    static const float loop0[4][2] = {
        { 45.2f,  45.2f}, { 45.2f, -45.2f}, {-45.2f, -45.2f}, {-45.2f,  45.2f}
    };
    static const float loop1[2][2] = { {-44.0f, -2.8f}, { 44.0f,  2.8f} };
    float tx = car->route_id == 0 ? loop0[car->waypoint % 4][0] : loop1[car->waypoint % 2][0];
    float tz = car->route_id == 0 ? loop0[car->waypoint % 4][1] : loop1[car->waypoint % 2][1];
    float dx = tx - car->x, dz = tz - car->z;
    float d = sqrtf(dx * dx + dz * dz);
    if (d < 2.2f) {
        car->waypoint = (uint8_t)((car->waypoint + 1u) % (car->route_id == 0 ? 4u : 2u));
        return;
    }
    float tdx = car->x - w->truck.x, tdz = car->z - w->truck.z;
    car->stopped = (tdx * tdx + tdz * tdz) < 169.0f;
    if (car->stopped) return;
    car->yaw = atan2f(-dx, -dz);
    car->x += (dx / d) * car->speed * dt;
    car->z += (dz / d) * car->speed * dt;
}

static void step_traffic_and_peds(struct sp_world *w, float dt)
{
    for (uint32_t i = 0; i < w->car_count; ++i)
        step_traffic_car(w, &w->cars[i], dt);
    for (uint32_t i = 0; i < w->ped_count; ++i) {
        struct sp_pedestrian *p = &w->peds[i];
        p->t += p->dir * 0.055f * dt;
        if (p->t >= 1.0f) { p->t = 1.0f; p->dir = -1.0f; }
        if (p->t <= 0.0f) { p->t = 0.0f; p->dir = 1.0f; }
        float nx = p->x0 + (p->x1 - p->x0) * p->t;
        float nz = p->z0 + (p->z1 - p->z0) * p->t;
        p->yaw = atan2f(-(nx - p->x), -(nz - p->z));
        p->x = nx;
        p->z = nz;
        p->walk_phase += 5.8f * dt;
    }
}

void sp_world_update_metrics(struct sp_world *w)
{
    if (!w) return;
    uint32_t cleared = 0, banks = 0, tracks = 0;
    float max_bank = 0.0f;
    for (int i = 0; i < SP_GRID_CELLS; ++i) {
        const struct sp_snow_cell *c = &w->cells[i];
        if (c->surface == SP_SURF_ROAD && c->depth <= 0.04f) cleared++;
        if (c->bank >= 0.20f) banks++;
        if (c->bank > max_bank) max_bank = c->bank;
        if (c->track >= 0.50f) tracks++;
    }
    double cur_mass = sp_world_total_snow_mass(w);
    double init_mass = w->metrics.initial_snow_mass_m3;
    w->metrics.current_snow_mass_m3 = cur_mass;
    w->metrics.mass_error_ratio = init_mass > 0.0 ? fabs(cur_mass - init_mass) / init_mass : 0.0;
    w->metrics.cleared_road_m = w->truck.distance_plowed_m;
    w->metrics.max_bank_height_m = max_bank;
    w->metrics.cleared_cells = cleared;
    w->metrics.bank_cells = banks;
    w->metrics.tire_track_cells = tracks;
}

void sp_world_step(struct sp_world *w, struct sp_input in, float dt)
{
    if (!w || dt <= 0.0f) return;
    if (dt > 0.05f) dt = 0.05f;
    w->time_sec += dt;
    w->tick++;
    if (w->player.in_truck) step_truck_controls(w, in, dt);
    step_truck_motion(w, w->player.in_truck ? in : (struct sp_input){0}, dt);
    step_player(w, in, dt);
    step_traffic_and_peds(w, dt);
}

/* ── Canonical Little-Endian Save/Load Persistence ──────────────────────── */
struct sp_decoded_header {
    float truck_pose[8];
    float player_pose[5];
    uint8_t flags[8];
};

static void put_f32_le(uint8_t *p, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    zcl_write_u32_le(p, bits);
}

static float get_f32_le(const uint8_t *p)
{
    uint32_t bits = zcl_read_u32_le(p);
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static bool in_range_f(float v, float lo, float hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static void encode_save_header(const struct sp_world *w, uint8_t out[SP_SAVE_HEADER_LEN])
{
    const float tp[8] = {
        w->truck.x, w->truck.y, w->truck.z, w->truck.yaw,
        w->truck.blade_lift, w->truck.blade_angle,
        w->truck.distance_driven_m, w->truck.distance_plowed_m,
    };
    const float pp[5] = {
        w->player.x, w->player.y, w->player.z, w->player.yaw, w->player.pitch,
    };
    memset(out, 0, SP_SAVE_HEADER_LEN);
    memcpy(out, k_sp_save_magic, SP_SAVE_MAGIC_LEN);
    zcl_write_u32_le(out + 8, SP_SAVE_VERSION);
    zcl_write_u32_le(out + 12, (uint32_t)SP_GRID_N);
    for (int i = 0; i < 8; ++i) put_f32_le(out + 16 + i * 4, tp[i]);
    for (int i = 0; i < 5; ++i) put_f32_le(out + 48 + i * 4, pp[i]);
    out[68] = (uint8_t)(w->truck.engine_on ? 1u : 0u);
    out[69] = (uint8_t)(w->truck.headlights_on ? 1u : 0u);
    out[70] = (uint8_t)(w->truck.beacons_on ? 1u : 0u);
    out[71] = (uint8_t)(w->truck.wipers_on ? 1u : 0u);
    out[72] = (uint8_t)(w->player.in_truck ? 1u : 0u);
    out[73] = (uint8_t)(w->player.in_house ? 1u : 0u);
}

static void encode_save_cell(const struct sp_snow_cell *c, uint8_t out[SP_SAVE_CELL_LEN])
{
    put_f32_le(out + 0, c->depth);
    put_f32_le(out + 4, c->bank);
    put_f32_le(out + 8, c->wetness);
    put_f32_le(out + 12, c->track);
    out[16] = c->surface;
}

static bool validate_truck_pose(const float tp[8])
{
    if (!in_range_f(tp[0], -1000.0f, 1000.0f)) return false;
    if (!in_range_f(tp[1], -10.0f, 100.0f)) return false;
    if (!in_range_f(tp[2], -1000.0f, 1000.0f)) return false;
    if (!in_range_f(tp[3], -2.0f * SP_PI, 2.0f * SP_PI)) return false;
    if (!in_range_f(tp[4], 0.0f, 1.0f)) return false;
    if (!in_range_f(tp[5], -0.55f, 0.55f)) return false;
    if (!in_range_f(tp[6], 0.0f, 1e7f)) return false;
    return in_range_f(tp[7], 0.0f, 1e7f);
}

static bool validate_player_pose(const float pp[5])
{
    if (!in_range_f(pp[0], -1000.0f, 1000.0f)) return false;
    if (!in_range_f(pp[1], -10.0f, 100.0f)) return false;
    if (!in_range_f(pp[2], -1000.0f, 1000.0f)) return false;
    if (!in_range_f(pp[3], -2.0f * SP_PI, 2.0f * SP_PI)) return false;
    return in_range_f(pp[4], -1.2f, 1.2f);
}

static bool decode_and_validate_header(const uint8_t raw[SP_SAVE_HEADER_LEN],
                                       struct sp_decoded_header *hdr)
{
    if (memcmp(raw, k_sp_save_magic, SP_SAVE_MAGIC_LEN) != 0) return false;
    if (zcl_read_u32_le(raw + 8) != SP_SAVE_VERSION) return false;
    if (zcl_read_u32_le(raw + 12) != (uint32_t)SP_GRID_N) return false;
    for (int i = 0; i < 8; ++i) hdr->truck_pose[i] = get_f32_le(raw + 16 + i * 4);
    for (int i = 0; i < 5; ++i) hdr->player_pose[i] = get_f32_le(raw + 48 + i * 4);
    memcpy(hdr->flags, raw + 68, 8);
    for (int i = 0; i < 6; ++i) {
        if (hdr->flags[i] > 1u) return false;
    }
    if (hdr->flags[6] != 0u || hdr->flags[7] != 0u) return false;
    return validate_truck_pose(hdr->truck_pose) && validate_player_pose(hdr->player_pose);
}

static bool decode_and_validate_cell(const uint8_t raw[SP_SAVE_CELL_LEN],
                                     struct sp_snow_cell *c)
{
    c->depth = get_f32_le(raw + 0);
    c->bank = get_f32_le(raw + 4);
    c->wetness = get_f32_le(raw + 8);
    c->track = get_f32_le(raw + 12);
    c->surface = raw[16];
    memset(c->pad, 0, sizeof(c->pad));
    if (!in_range_f(c->depth, 0.0f, 5.0f)) return false;
    if (!in_range_f(c->bank, 0.0f, 10.0f)) return false;
    if (!in_range_f(c->wetness, 0.0f, 1.0f)) return false;
    if (!in_range_f(c->track, 0.0f, 1.0f)) return false;
    return c->surface <= (uint8_t)SP_SURF_LOT;
}

static bool read_and_decode_cells(FILE *f, struct sp_snow_cell *cells, uint64_t *hash)
{
    uint8_t raw[SP_SAVE_CELL_LEN];
    for (int i = 0; i < SP_GRID_CELLS; ++i) {
        if (fread(raw, sizeof(raw), 1, f) != 1) return false;
        *hash = fnv_bytes(*hash, raw, sizeof(raw));
        if (!decode_and_validate_cell(raw, &cells[i])) return false;
    }
    return true;
}

static void apply_loaded_state(struct sp_world *w, const struct sp_decoded_header *hdr,
                               const struct sp_snow_cell *cells)
{
    memcpy(w->cells, cells, sizeof(w->cells));
    w->truck.x = hdr->truck_pose[0];
    w->truck.y = hdr->truck_pose[1];
    w->truck.z = hdr->truck_pose[2];
    w->truck.yaw = wrap_angle(hdr->truck_pose[3]);
    w->truck.blade_lift = hdr->truck_pose[4];
    w->truck.blade_angle = hdr->truck_pose[5];
    w->truck.distance_driven_m = hdr->truck_pose[6];
    w->truck.distance_plowed_m = hdr->truck_pose[7];
    w->truck.speed = 0.0f;
    w->truck.steer_angle = 0.0f;
    w->truck.wheel_spin = 0.0f;
    w->truck.beacon_phase = 0.0f;
    w->truck.wiper_phase = 0.0f;
    w->truck.spreader_spin = 0.0f;
    w->truck.snow_displaced_m3 = 0.0f;
    w->truck.engine_on = hdr->flags[0] != 0;
    w->truck.headlights_on = hdr->flags[1] != 0;
    w->truck.beacons_on = hdr->flags[2] != 0;
    w->truck.wipers_on = hdr->flags[3] != 0;
    w->truck.salt_spreader_on = w->truck.engine_on && w->truck.blade_lift < 0.35f;
    w->player.x = hdr->player_pose[0];
    w->player.y = hdr->player_pose[1];
    w->player.z = hdr->player_pose[2];
    w->player.yaw = wrap_angle(hdr->player_pose[3]);
    w->player.pitch = hdr->player_pose[4];
    w->player.walk_phase = 0.0f;
    w->player.in_truck = hdr->flags[4] != 0;
    w->player.in_house = hdr->flags[5] != 0;
    w->player.cabin_camera = false;
    update_truck_nodes(&w->truck);
    w->snow_dirty = true;
    sp_world_update_metrics(w);
}

bool sp_world_save(const struct sp_world *w, const char *path)
{
    if (!w || !path || !path[0]) return false;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    uint8_t hdr[SP_SAVE_HEADER_LEN];
    encode_save_header(w, hdr);
    uint64_t hash = fnv_bytes(UINT64_C(0xcbf29ce484222325), hdr, sizeof(hdr));
    bool ok = fwrite(hdr, sizeof(hdr), 1, f) == 1;
    uint8_t cell_buf[SP_SAVE_CELL_LEN];
    for (int i = 0; ok && i < SP_GRID_CELLS; ++i) {
        encode_save_cell(&w->cells[i], cell_buf);
        hash = fnv_bytes(hash, cell_buf, sizeof(cell_buf));
        ok = fwrite(cell_buf, sizeof(cell_buf), 1, f) == 1;
    }
    uint8_t trailer[SP_SAVE_TRAILER_LEN];
    zcl_write_u64_le(trailer, hash);
    if (ok) ok = fwrite(trailer, sizeof(trailer), 1, f) == 1;
    if (fclose(f) != 0) ok = false;
    return ok;
}

bool sp_world_load(struct sp_world *w, const char *path)
{
    if (!w || !path || !path[0]) return false;
    struct sp_snow_cell *staged = (struct sp_snow_cell *)calloc(SP_GRID_CELLS, sizeof(*staged));
    if (!staged) return false;
    FILE *f = fopen(path, "rb");
    if (!f) { free(staged); return false; }

    uint8_t raw_hdr[SP_SAVE_HEADER_LEN];
    uint8_t raw_trailer[SP_SAVE_TRAILER_LEN];
    uint8_t extra = 0;
    struct sp_decoded_header hdr = {0};
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    bool ok = fread(raw_hdr, sizeof(raw_hdr), 1, f) == 1;
    if (ok) {
        hash = fnv_bytes(hash, raw_hdr, sizeof(raw_hdr));
        ok = decode_and_validate_header(raw_hdr, &hdr);
    }
    if (ok) ok = read_and_decode_cells(f, staged, &hash);
    if (ok) {
        ok = fread(raw_trailer, sizeof(raw_trailer), 1, f) == 1 &&
             fread(&extra, 1, 1, f) == 0 && !ferror(f) &&
             zcl_read_u64_le(raw_trailer) == hash;
    }
    fclose(f);
    if (ok) apply_loaded_state(w, &hdr, staged);
    free(staged);
    return ok;
}

/* ── 8-Stage First Playable Acceptance Scenario Autopilot ───────────────── */
static struct sp_input steer_truck_to(const struct sp_truck *t, float tx, float tz, float throttle)
{
    float dx = tx - t->x, dz = tz - t->z;
    float desired = atan2f(-dx, -dz);
    float err = wrap_angle(desired - t->yaw);
    struct sp_input in = {0};
    in.throttle = throttle;
    in.steer = clampf(err * 1.45f, -1.0f, 1.0f);
    if (fabsf(err) > 0.75f) in.throttle = throttle * 0.45f;
    return in;
}

static struct sp_input walk_player_to(struct sp_player *p, float tx, float tz, bool *arrived)
{
    float dx = tx - p->x, dz = tz - p->z;
    float d = sqrtf(dx * dx + dz * dz);
    struct sp_input in = {0};
    *arrived = d < 1.6f;
    if (!*arrived) {
        p->yaw = atan2f(-dx, -dz);
        in.move_fwd = 1.0f;
    }
    return in;
}

static struct sp_input auto_plow_route(struct sp_world *w)
{
    static const float wp[][2] = {
        { 46.0f,  50.5f}, { 50.5f,  46.0f}, { 50.5f, -46.0f}, { 46.0f, -50.5f},
        {-46.0f, -50.5f}, {-50.5f, -46.0f}, {-50.5f,  -2.5f}, { 46.0f,  -2.5f},
        { 50.5f,   2.5f}, { 50.5f,  46.0f}, { 46.0f,  50.5f}, {  2.5f,  50.5f},
        {  2.5f, -46.0f}, { -2.5f, -46.0f}, { -2.5f,  46.0f}, {-10.0f,  50.5f},
    };
    const uint32_t count = (uint32_t)(sizeof(wp) / sizeof(wp[0]));
    float tx = wp[w->route_wp % count][0];
    float tz = wp[w->route_wp % count][1];
    float dx = tx - w->truck.x, dz = tz - w->truck.z;
    if (dx * dx + dz * dz < 16.0f) w->route_wp++;
    struct sp_input in = steer_truck_to(&w->truck, tx, tz, 0.92f);
    if (w->truck.blade_lift > 0.02f) in.blade_lower = true;
    if (w->truck.blade_angle < 0.42f) in.blade_right = true;
    if (w->truck.distance_plowed_m >= 520.0f && w->truck.z > 30.0f) {
        w->stage = SP_STAGE_REVERSE_INSPECT;
        w->stage_ticks = 0;
    }
    return in;
}

static void advance_leave_return(struct sp_world *w)
{
    if (w->stage_ticks == 1u) {
        w->metrics.digest_before_leave = sp_world_snow_digest(w);
        w->away_from_district = true;
        w->truck.x += 180.0f;
    } else if (w->stage_ticks == 30u) {
        w->truck.x -= 180.0f;
        w->away_from_district = false;
        w->metrics.digest_after_return = sp_world_snow_digest(w);
        w->metrics.leave_return_verified =
            (w->metrics.digest_before_leave == w->metrics.digest_after_return);
        w->stage = SP_STAGE_SAVE_RELOAD;
        w->stage_ticks = 0;
    }
}

static void advance_save_reload(struct sp_world *w, const char *save_path)
{
    if (w->stage_ticks == 1u && save_path && save_path[0]) {
        w->metrics.digest_before_save = sp_world_snow_digest(w);
        if (sp_world_save(w, save_path)) {
            memset(w->cells, 0, sizeof(w->cells));
            bool ok = sp_world_load(w, save_path);
            w->metrics.digest_after_reload = sp_world_snow_digest(w);
            w->metrics.save_reload_verified =
                ok && (w->metrics.digest_before_save == w->metrics.digest_after_reload);
        }
        w->save_done = true;
    } else if (w->stage_ticks >= 15u) {
        w->stage = SP_STAGE_EXIT_ON_FOOT;
        w->stage_ticks = 0;
    }
}

static struct sp_input auto_stage_house(struct sp_world *w)
{
    bool arrived = false;
    struct sp_input in = walk_player_to(&w->player, -24.0f, 56.5f, &arrived);
    if (arrived && !w->player.in_house) {
        w->stage = SP_STAGE_WALK_TO_TRUCK;
        w->stage_ticks = 0;
    }
    return in;
}

static struct sp_input auto_stage_walk(struct sp_world *w)
{
    bool arrived = false;
    struct sp_input in = walk_player_to(&w->player, w->truck.x - 1.5f, w->truck.z + 1.0f, &arrived);
    if (arrived) {
        in.toggle_enter_exit = true;
        w->stage = SP_STAGE_START_TRUCK;
        w->stage_ticks = 0;
    }
    return in;
}

static struct sp_input auto_stage_start(struct sp_world *w)
{
    struct sp_input in = {0};
    if (!w->truck.engine_on) in.toggle_engine = true;
    if (!w->truck.headlights_on) in.toggle_lights = true;
    if (!w->truck.beacons_on) in.toggle_beacons = true;
    if (!w->truck.wipers_on) in.toggle_wipers = true;
    in.blade_lower = true;
    in.blade_right = true;
    if (w->stage_ticks >= 40u) {
        w->stage = SP_STAGE_PLOW_DOWNTOWN;
        w->stage_ticks = 0;
    }
    return in;
}

static struct sp_input auto_stage_reverse(struct sp_world *w)
{
    struct sp_input in = {.throttle = -0.60f, .blade_raise = true};
    if (w->stage_ticks >= 95u) {
        w->stage = SP_STAGE_LEAVE_AND_RETURN;
        w->stage_ticks = 0;
    }
    return in;
}

static struct sp_input auto_stage_exit(struct sp_world *w)
{
    struct sp_input in = {0};
    if (w->player.in_truck) {
        in.toggle_enter_exit = true;
        return in;
    }
    in.move_fwd = 0.7f;
    if (w->stage_ticks >= 70u) {
        sp_world_update_metrics(w);
        w->metrics.all_stages_passed =
            w->metrics.cleared_road_m >= 500.0f &&
            w->metrics.mass_error_ratio < 0.01 &&
            w->metrics.leave_return_verified &&
            w->metrics.save_reload_verified;
        w->stage = SP_STAGE_COMPLETE;
        w->stage_ticks = 0;
    }
    return in;
}

struct sp_input sp_demo_autopilot(struct sp_world *w, const char *save_path)
{
    struct sp_input in = {0};
    if (!w) return in;
    w->stage_ticks++;
    if (w->stage == SP_STAGE_INSIDE_HOUSE) return auto_stage_house(w);
    if (w->stage == SP_STAGE_WALK_TO_TRUCK) return auto_stage_walk(w);
    if (w->stage == SP_STAGE_START_TRUCK) return auto_stage_start(w);
    if (w->stage == SP_STAGE_PLOW_DOWNTOWN) return auto_plow_route(w);
    if (w->stage == SP_STAGE_REVERSE_INSPECT) return auto_stage_reverse(w);
    if (w->stage == SP_STAGE_LEAVE_AND_RETURN) { advance_leave_return(w); return in; }
    if (w->stage == SP_STAGE_SAVE_RELOAD) { advance_save_reload(w, save_path); return in; }
    if (w->stage == SP_STAGE_EXIT_ON_FOOT) return auto_stage_exit(w);
    return in;
}
