// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"

static const struct zqw_profile profiles[ZQW_WORLD_COUNT] = {
    [ZQW_HOUSE] = {"Photorealistic House", {
        {"avatar",{0,0,0}}, {"sofa",{-2,0,2}}, {"GI doorway",{0,1,4}},
        {"TV surface",{1,1,9}}, {"room portal",{0,1,7}}},
        {0,1.65,0}, {0,1.65,8}, 1.1, {8000,4096,2048,16667,20000}},
    [ZQW_SWIM_HALL] = {"Industrial Swimming Hall", {
        {"multi-bounce skylight",{0,12,8}}, {"planar water",{2,0,14}},
        {"rubble",{-4,0,12}}, {"weathered tile",{-3,1,20}}, {"pool end",{0,0,26}}},
        {-2,2,0}, {-2,1,24}, 1.2, {8000,6144,3072,16667,22000}},
    [ZQW_RAINY_CITY] = {"Rainy City", {
        {"wet specular road",{0,0,15}}, {"dynamic streetlight",{3,6,36}},
        {"stream cell",{0,0,64}}, {"traffic lights",{2,4,80}}, {"vehicle",{-2,0,96}}},
        {0,2,0}, {0,2,120}, 1.3, {8000,8192,4096,18000,24000}},
    [ZQW_BOWLING] = {"Bowling Alley", {
        {"asymmetric inertia ball",{0,0.11,0}}, {"oil transition",{0,0,12}},
        {"head pin",{0,0,18.29}}, {"ten-pin rack",{0,0,18.82}}, {"backstop",{0,0,20}}},
        {0,0.5,-1}, {0,0.3,18}, 1, {8000,3072,1536,12000,16667}},
    [ZQW_WILDERNESS] = {"Natural Wilderness", {
        {"terrain LOD",{0,0,128}}, {"vegetation instances",{4,0,64}},
        {"scattering haze",{0,50,500}}, {"shallow water",{0,0,200}}, {"ridge",{0,30,350}}},
        {0,5,0}, {0,40,300}, 1.25, {8000,8192,4096,20000,26000}},
    [ZQW_AIRPORT] = {"Airport and Flight Region", {
        {"flight envelope",{0,1200,8000}}, {"cockpit instruments",{0,2,1}},
        {"volumetric clouds",{0,800,5000}}, {"stream cell",{0,600,4096}}, {"runway",{0,0,900}}},
        {0,2,0}, {0,1500,10000}, 1.4, {8000,12288,6144,22000,30000}}
};

bool zqw_describe(enum zqw_world world, struct zqw_profile *out)
{
    if (!out || (unsigned)world >= ZQW_WORLD_COUNT) return false;
    *out = profiles[world];
    return true;
}

bool zqw_camera(enum zqw_world world, uint64_t tick, struct zqw_pose *out)
{
    struct zqw_profile p;
    if (!out || !zqw_describe(world, &p)) return false;
    unsigned phase = tick % 198;
    double u = (phase <= 99 ? phase : 198 - phase) / 99.0;
    double s = u * u * (3 - 2 * u);
    // Rational half-angle parameter gives a unit horizontal look vector.
    double a = (s - 0.5) * (world + 1) / 16;
    double q = 1 + a * a;
    *out = (struct zqw_pose){
        .forward = {2*a/q, 0, (1-a*a)/q}, .up = {0,1,0}, .fov_rad = p.fov_rad,
        .throttle = 4.0 * s * (1.0 - s), .steer = a, .pitch = world == ZQW_AIRPORT ? s : 0,
        .action = phase == 10 + 7 * (unsigned)world
    };
    for (int i = 0; i < 3; ++i)
        out->pos[i] = p.start[i] + s * (p.end[i] - p.start[i]);
    return true;
}
