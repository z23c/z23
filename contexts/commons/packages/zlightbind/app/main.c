// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zlightbind/zlightbind.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <time.h>

#define V(x, y, z) ((zlb_vec3){{(x), (y), (z)}})

enum { PROBES = 4, TARGETS = 5, FRAMES = 195, QUERIES = 1000000 };

typedef struct {
    float door;
    zlb_probe probes[PROBES];
    zlb_aperture_link links[TARGETS];
    zlb_aperture_target targets[TARGETS];
    zlb_apertures apertures;
    zlb_occluder character;
    zlb_world world;
} room;

typedef struct {
    float closed;
    float half;
    float open;
    float shadow;
    float bounce;
    uint64_t digest;
} audit;

static const zlb_light lights[] = {
    {.kind = ZLB_DIRECTIONAL, .direction = {{0.8f, -0.6f, 0}}, .intensity = {{4, 3.4f, 2.8f}}},
    {.kind = ZLB_POINT, .position = {{0.9f, 2.7f, 0}}, .intensity = {{12, 8, 5}},
     .range = 8, .source_radius = 0.1f},
};

static zlb_rgb room_cubemap(const void *user, zlb_vec3 direction, float mip)
{
    (void)user;
    float sky = 0.15f + 0.05f * direction.v[1] / (1 + mip);
    return V(sky, sky * 0.9f, sky * 0.8f);
}

static const zlb_reflection reflection = {
    .min = {{0, -0.1f, -1.8f}}, .max = {{4, 3, 1.8f}}, .capture = {{2, 1.5f, 0}},
    .fade = 0.5f, .mip_count = 6, .sample = room_cubemap,
};

static float room_shadow(const void *user, size_t light, zlb_vec3 point,
                         zlb_vec3 ray, float distance)
{
    (void)distance;
    if (light != 0)
        return 1;
    float t = -point.v[0] / ray.v[0];
    float height = point.v[1] + ray.v[1] * t;
    float lateral = point.v[2] + ray.v[2] * t;
    float opening = *(const float *)user;
    return opening > 0 && height > 0 && height < 2.5f && fabsf(lateral) < opening ? 1 : 0;
}

static void setup(room *r)
{
    *r = (room){0};
    for (size_t i = 0; i < PROBES; i++) {
        // The lamp's baked bounce remains available with the exterior shutter closed.
        r->probes[i].radiance.coefficient[0] = V(0.35f, 0.27f, 0.20f);
        r->probes[i].mean_distance = 8;
        r->probes[i].aperture_target = (uint32_t)i + 1;
        float throughput = (i % 2 == 0) ? 1 : 0.6f;
        r->links[i].probe_irradiance = V(throughput, throughput * 1.15f, throughput * 1.4f);
    }
    r->links[PROBES].lightmap_weight = 0.7f;
    for (size_t i = 0; i < TARGETS; i++)
        r->targets[i] = (zlb_aperture_target){.first_link = i, .link_count = 1};
    r->apertures = (zlb_apertures){.open_ratios = &r->door, .aperture_count = 1,
                                   .links = r->links, .link_count = TARGETS,
                                   .targets = r->targets, .target_count = TARGETS};
    r->character = (zlb_occluder){.radius = 0.25f, .softness = 0.18f, .opacity = 0.9f};
    r->world = (zlb_world){
        .grid = {.probes = r->probes, .count = PROBES, .size = {2, 1, 2},
                 .origin = {{0.5f, 0.5f, -1}}, .spacing = {{2.5f, 1, 2}}},
        .lights = lights, .light_count = sizeof lights / sizeof lights[0],
        .occluders = &r->character, .occluder_count = 1,
        .reflections = &reflection, .reflection_count = 1,
        .apertures = &r->apertures, .shadow = room_shadow, .shadow_user = &r->door,
    };
}

static zlb_surface floor_sample(float x, float z)
{
    return (zlb_surface){
        .position = {{x, 0, z}}, .normal = {{0, 1, 0}}, .to_view = {{0.3f, 1, -0.2f}},
        .lightmap = {{0.55f, 0.41f, 0.25f}}, .lightmap_bounce = {{0.7f, 0.8f, 1}},
        .lightmap_mix = 0.2f, .aperture_target = TARGETS, .roughness = 0.35f,
    };
}

static uint64_t digest_rgb(uint64_t hash, zlb_rgb color)
{
    for (size_t i = 0; i < 3; i++) {
        uint64_t quantized = (uint64_t)(color.v[i] * 10000 + 0.5f);
        hash = (hash ^ quantized) * UINT64_C(1099511628211);
    }
    return hash;
}

static bool step_frame(room *r, unsigned frame, audit *summary)
{
    float ratio = (float)(frame / 3) / 64;
    float walk = 2 * (float)frame / (FRAMES - 1) - 1;
    r->character.a = V(1.9f, 0.21f, walk);
    r->character.b = V(1.9f, 1.57f, walk);
    size_t updated;
    if (!zlb_aperture_set(&r->apertures, 0, ratio) ||
        !zlb_aperture_step(&r->apertures, 2, &updated) || updated > 2)
        return false;

    zlb_surface floor = floor_sample(2.1f, 0);
    zlb_lighting moving, clear;
    zlb_world unoccluded = r->world;
    unoccluded.occluder_count = 0;
    if (!zlb_eval_surface(&r->world, &floor, &moving) ||
        !zlb_eval_surface(&unoccluded, &floor, &clear))
        return false;

    summary->digest = digest_rgb(summary->digest, moving.direct);
    summary->digest = digest_rgb(summary->digest, moving.indirect);
    summary->digest = digest_rgb(summary->digest, moving.specular);
    if (frame % 3 == 2) {
        if (r->apertures.pending || clear.indirect.v[0] < summary->open)
            return false;
        summary->open = clear.indirect.v[0];
    }
    if (frame == 0)
        summary->closed = clear.indirect.v[0];
    if (frame == FRAMES / 2) {
        summary->shadow = moving.direct.v[0] / clear.direct.v[0];
        summary->bounce = moving.indirect.v[0] / clear.indirect.v[0];
    }
    if (frame == FRAMES / 2 + 1)
        summary->half = clear.indirect.v[0];
    return true;
}

static bool check_closed(room *r, float expected)
{
    size_t updated;
    r->world.occluder_count = 0;
    zlb_surface floor = floor_sample(2.1f, 0);
    zlb_lighting light;
    if (!zlb_aperture_set(&r->apertures, 0, 0) ||
        !zlb_aperture_step(&r->apertures, TARGETS, &updated) || updated != TARGETS ||
        !zlb_eval_surface(&r->world, &floor, &light) || light.indirect.v[0] != expected)
        return false;
    for (size_t i = 0; i < TARGETS; i++)
        if (r->targets[i].probe_irradiance.v[0] != 0 || r->targets[i].lightmap_weight != 0)
            return false;
    return true;
}

static bool run(audit *summary)
{
    room r;
    setup(&r);
    *summary = (audit){.digest = UINT64_C(14695981039346656037)};
    for (unsigned frame = 0; frame < FRAMES; frame++)
        if (!step_frame(&r, frame, summary))
            return false;
    return summary->closed < summary->half && summary->half < summary->open &&
           summary->shadow < 0.65f && summary->bounce < 0.5f &&
           check_closed(&r, summary->closed);
}

static double benchmark(void)
{
    room r;
    setup(&r);
    audit summary = {0};
    for (unsigned frame = 0; frame <= FRAMES / 2; frame++)
        if (!step_frame(&r, frame, &summary))
            return -1;
    zlb_surface floor = floor_sample(2.1f, 0);
    zlb_lighting light;
    float sum = 0;
    clock_t start = clock();
    for (unsigned i = 0; i < QUERIES; i++) {
        floor.position.v[2] = (float)(i % 32) / 32 - 0.5f;
        if (!zlb_eval_surface(&r.world, &floor, &light))
            return -1;
        sum += light.indirect.v[0];
    }
    clock_t end = clock();
    if (start == (clock_t)-1 || end <= start || !(sum > 0))
        return -1;
    return (double)(end - start) * 1e9 / CLOCKS_PER_SEC / QUERIES;
}

int main(void)
{
    audit first, second;
    if (!run(&first) || !run(&second) || first.digest != second.digest) {
        fputs("Room lighting acceptance failed\n", stderr);
        return 1;
    }
    double ns = benchmark();
    if (ns <= 0) {
        fputs("Surface evaluation benchmark failed\n", stderr);
        return 1;
    }
    printf("195 frames; digest %016" PRIx64 "\n", first.digest);
    printf("Interior indirect red, closed / half / open: %.6f / %.6f / %.6f\n",
           (double)first.closed, (double)first.half, (double)first.open);
    printf("Mid-stride direct and bounce fractions: %.3f / %.3f\n",
           (double)first.shadow, (double)first.bounce);
    printf("Surface query: %.1f ns CPU average over %d samples\n", ns, QUERIES);
    return 0;
}
