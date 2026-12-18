/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdfgi/zsdfgi.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    WALLS = 6,
    OBJECTS = WALLS + 1,
    CARD_SIDE = 4,
    FINE_SIDE = 25,
    COARSE_SIDE = 17,
    CARDS = OBJECTS * 6 * CARD_SIDE * CARD_SIDE,
    FINE_CELLS = FINE_SIDE * FINE_SIDE * FINE_SIDE,
    COARSE_CELLS = COARSE_SIDE * COARSE_SIDE * COARSE_SIDE,
    DEFAULT_FRAMES = 4,
    MAX_FRAMES = 120,
    BOUNCE_PASSES = 2
};

typedef struct {
    zsdf_scene scene;
    zsdf_clipmap clipmap;
    zsdf_clipmap_level levels[2];
    zsdf_card_atlas atlas;
    zsdf_vec3 scratch[CARDS];
    zsdf_texel texels[CARDS];
    float fine[FINE_CELLS], coarse[COARSE_CELLS];
} demo;

typedef struct {
    zsdf_vec3 red, green, center;
    float direct_visibility;
} readings;

static const zsdf_light lamp = {{0, 2.95f, 0}, {28, 28, 28}};
static const zsdf_settings transport = {
    .trace = {8.0f, 0.003f, 160},
    .rays = 8,
    .seed = 1453
};

static double cpu_ms(void)
{
    return 1000.0 * (double)clock() / (double)CLOCKS_PER_SEC;
}

static zsdf_object wall(zsdf_vec3 center, zsdf_vec3 half, zsdf_vec3 albedo)
{
    return (zsdf_object){
        .shape = ZSDF_BOX, .center = center, .half = half, .material.albedo = albedo
    };
}

static void make_room(zsdf_object objects[static OBJECTS])
{
    const zsdf_vec3 white = {0.8f, 0.8f, 0.8f};
    const zsdf_vec3 red = {0.85f, 0.06f, 0.05f};
    const zsdf_vec3 green = {0.06f, 0.85f, 0.05f};
    objects[0] = wall((zsdf_vec3){-2.05f, 1.7f, 0}, (zsdf_vec3){0.05f, 1.8f, 2.1f}, red);
    objects[1] = wall((zsdf_vec3){ 2.05f, 1.7f, 0}, (zsdf_vec3){0.05f, 1.8f, 2.1f}, green);
    objects[2] = wall((zsdf_vec3){0, -0.05f, 0}, (zsdf_vec3){2.1f, 0.05f, 2.1f}, white);
    objects[3] = wall((zsdf_vec3){0, 3.45f, 0}, (zsdf_vec3){2.1f, 0.05f, 2.1f}, white);
    objects[4] = wall((zsdf_vec3){0, 1.7f, -2.05f}, (zsdf_vec3){2, 1.7f, 0.05f}, white);
    objects[5] = wall((zsdf_vec3){0, 1.7f,  2.05f}, (zsdf_vec3){2, 1.7f, 0.05f}, white);
    objects[WALLS] = (zsdf_object){
        .shape = ZSDF_SPHERE, .center = {0, 1.35f, 0},
        .half = {0.43f, 0.43f, 0.43f}, .material.albedo = {0.22f, 0.22f, 0.22f}
    };
}

static void demo_init(demo *state, const zsdf_object objects[static OBJECTS])
{
    state->levels[0] = (zsdf_clipmap_level){
        .origin = {-2.4f, -0.4f, -2.4f}, .spacing = 0.2f, .band = 0.7f,
        .side = FINE_SIDE, .samples = state->fine, .count = FINE_CELLS
    };
    state->levels[1] = (zsdf_clipmap_level){
        .origin = {-3.2f, -1.4f, -3.2f}, .spacing = 0.4f, .band = 1.4f,
        .side = COARSE_SIDE, .samples = state->coarse, .count = COARSE_CELLS
    };
    state->clipmap = (zsdf_clipmap){.levels = state->levels, .count = 2};
    state->scene = (zsdf_scene){
        .objects = objects, .count = OBJECTS, .clipmap = &state->clipmap
    };
    state->atlas = (zsdf_card_atlas){.texels = state->texels, .count = CARDS, .side = CARD_SIDE};
}

static zsdf_bounds move_occluder(zsdf_object *occluder, unsigned frame)
{
    const zsdf_bounds old = zsdf_object_bounds(occluder);
    const float positions[] = {0, -1.15f, -0.7f, -0.35f};
    occluder->center.z = positions[frame % 4];
    const zsdf_bounds next = zsdf_object_bounds(occluder);
    return (zsdf_bounds){
        .min = {old.min.x, old.min.y, fminf(old.min.z, next.min.z)},
        .max = {old.max.x, old.max.y, fmaxf(old.max.z, next.max.z)}
    };
}

static zsdf_vec3 floor_gi(const demo *state, float x, float z)
{
    zsdf_settings probe = transport;
    probe.rays = 128;
    const zsdf_vec3 up = {0, 1, 0};
    const zsdf_gi gi = zsdf_solve_gi(&state->scene, &state->atlas,
                                    (zsdf_vec3){x, 0, z}, up, up, 1.0f, probe);
    /* All probes are on the same white floor material. */
    return (zsdf_vec3){0.8f * gi.diffuse.x, 0.8f * gi.diffuse.y, 0.8f * gi.diffuse.z};
}

static bool sample_room(const demo *state, readings *out)
{
    zsdf_trace_opts shadow = transport.trace;
    const float floor_offset = 4.0f * shadow.epsilon;
    shadow.distance = lamp.position.y - floor_offset - shadow.epsilon;
    const zsdf_hit hit = zsdf_trace_ray(&state->scene, (zsdf_vec3){0, floor_offset, 0},
                                        (zsdf_vec3){0, 1, 0}, shadow);
    if (hit.status != ZSDF_HIT && hit.status != ZSDF_MISS)
        return false;
    *out = (readings){
        .red = floor_gi(state, -1.55f, 0.65f),
        .green = floor_gi(state, 1.55f, 0.65f),
        .center = floor_gi(state, 0, 0),
        .direct_visibility = hit.status == ZSDF_MISS ? 1.0f : 0.0f
    };
    return true;
}

static bool bake_lighting(demo *state, unsigned frame, readings *first, readings *final)
{
    /* The wall cards stay in place. Re-capture the sphere and refresh lighting. */
    const size_t start = frame == 0 ? 0 : WALLS;
    for (size_t i = start; i < OBJECTS; ++i) {
        if (!zsdf_capture_cards(&state->atlas, &state->scene, i, transport.trace.epsilon))
            return false;
    }
    if (!zsdf_inject_direct(&state->atlas, &state->scene, &lamp, 1, transport.trace))
        return false;
    if (!sample_room(state, first))
        return false;
    for (unsigned i = 0; i < BOUNCE_PASSES; ++i) {
        if (!zsdf_bounce_cards(&state->atlas, &state->scene, state->scratch,
                               state->atlas.count, transport))
            return false;
    }
    return sample_room(state, final);
}

static float energy(zsdf_vec3 rgb)
{
    return rgb.x + rgb.y + rgb.z;
}

static void print_readings(unsigned frame, double sdf_ms, double gi_ms,
                           const readings *first, const readings *final)
{
    printf("frame %u  clipmap %s %.3f cpu-ms  lighting %.3f cpu-ms\n",
           frame, frame == 0 ? "full" : "dirty", sdf_ms, gi_ms);
    printf("  red-side floor RGB %.5f %.5f %.5f  green-side floor RGB %.5f %.5f %.5f\n",
           final->red.x, final->red.y, final->red.z,
           final->green.x, final->green.y, final->green.z);
    printf("  indirect RGB sum (red and green floor probes, 1 -> %u bounces) %.5f -> %.5f  "
           "center indirect %.5f  light visible %.0f\n",
           (unsigned)(BOUNCE_PASSES + 1),
           energy(first->red) + energy(first->green),
           energy(final->red) + energy(final->green),
           energy(final->center), final->direct_visibility);
}

static bool check_dirty_clipmap(const zsdf_clipmap *clipmap, zsdf_vec3 old_center,
                                zsdf_vec3 new_center, float initial)
{
    const float old = zsdf_clipmap_distance(clipmap, old_center);
    const float moved = zsdf_clipmap_distance(clipmap, new_center);
    printf("  old center SDF %.5f -> %.5f  new center SDF %.5f\n", initial, old, moved);
    return initial < 0.0f && old > 0.0f && moved < 0.0f;
}

static bool run_demo(demo *state, zsdf_object *occluder, unsigned frames)
{
    readings initial = {0};
    float gain = 0.0f, red_bias = 0.0f, green_bias = 0.0f, gi_change = 0.0f;
    const zsdf_vec3 first_center = occluder->center;
    float initial_sdf = 0.0f;
    bool shadow_cleared = false, dirty_applied = false;
    for (unsigned frame = 0; frame < frames; ++frame) {
        const zsdf_bounds dirty = move_occluder(occluder, frame);
        const double start = cpu_ms();
        if (!zsdf_clipmap_update(&state->clipmap, state->scene.objects,
                                  state->scene.count, frame == 0 ? NULL : &dirty)) {
            fprintf(stderr, "frame %u: clipmap update failed\n", frame);
            return false;
        }
        const double clip_ms = cpu_ms() - start;
        const double gi_start = cpu_ms();
        readings first, final;
        if (!bake_lighting(state, frame, &first, &final)) {
            fprintf(stderr, "frame %u: card lighting failed\n", frame);
            return false;
        }
        print_readings(frame, clip_ms, cpu_ms() - gi_start, &first, &final);
        if (frame == 0) {
            initial = final;
            initial_sdf = zsdf_clipmap_distance(&state->clipmap, first_center);
            red_bias = final.red.x - final.red.y;
            green_bias = final.green.y - final.green.x;
            gain = energy(final.red) + energy(final.green) -
                   energy(first.red) - energy(first.green);
        }
        if (frame == 1) {
            shadow_cleared = initial.direct_visibility == 0.0f && final.direct_visibility == 1.0f;
            gi_change = fabsf(energy(final.center) - energy(initial.center));
            dirty_applied = check_dirty_clipmap(&state->clipmap, first_center,
                                                occluder->center, initial_sdf);
        }
    }
    const float minimum = 0.001f;
    const bool pass = red_bias > minimum && green_bias > minimum && gain > minimum &&
                      shadow_cleared && gi_change > minimum && dirty_applied;
    printf("proof %s  red bias %.5f  green bias %.5f  added bounce %.5f  "
           "shadow cleared %s  center GI change %.5f\n",
           pass ? "PASS" : "FAIL", red_bias, green_bias, gain,
           shadow_cleared ? "yes" : "no", gi_change);
    return pass;
}

static void usage(FILE *out)
{
    fprintf(out, "Usage: zsdfgi [--frames N]\n"
                 "Show Cornell-box indirect lighting and incremental SDF updates.\n"
                 "N is 2 to %u (default %u).\n",
            (unsigned)MAX_FRAMES, (unsigned)DEFAULT_FRAMES);
}

int main(int argc, char **argv)
{
    unsigned frames = DEFAULT_FRAMES;
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return EXIT_SUCCESS;
    }
    if (argc == 3 && strcmp(argv[1], "--frames") == 0) {
        const char *value = argv[2];
        char *end;
        const unsigned long requested = strtoul(value, &end, 10);
        if (*value >= '0' && *value <= '9' && *end == '\0' &&
            requested >= 2 && requested <= MAX_FRAMES)
            frames = (unsigned)requested;
        else
            frames = 0;
    } else if (argc != 1) {
        frames = 0;
    }
    if (!frames) {
        usage(stderr);
        return EXIT_FAILURE;
    }
    zsdf_object objects[OBJECTS];
    make_room(objects);
    static demo state;
    demo_init(&state, objects);
    return run_demo(&state, &objects[WALLS], frames) ? EXIT_SUCCESS : EXIT_FAILURE;
}
