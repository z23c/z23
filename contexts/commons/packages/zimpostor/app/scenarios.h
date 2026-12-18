/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIMP_SCENARIOS_H
#define ZIMP_SCENARIOS_H

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>
#include <string.h>
#include "zimpostor/zimpostor.h"

typedef struct zcontract_vec3d fixture_vec;
enum { GRID = 8, TILE = 8, FRAMES = GRID*GRID, TEXELS = FRAMES*TILE*TILE };

static void check_direction(zimp_mapping mapping, fixture_vec dir)
{
    fixture_vec back;
    zimp_oct oct;
    assert(zimp_dir_to_oct(mapping, dir, &oct) == ZCONTRACT_OK);
    assert(zimp_oct_to_dir(mapping, oct, &back) == ZCONTRACT_OK);
    assert(hypot(hypot(back.x-dir.x, back.y-dir.y), back.z-dir.z) < 1e-6);
}

static void weights(zimp_grid grid, fixture_vec dir, double dense[FRAMES])
{
    zimp_views views;
    memset(dense, 0, FRAMES*sizeof *dense);
    assert(zimp_select_views(grid, dir, &views) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 3; ++i) {
        assert(views.frame[i] < FRAMES && views.weight[i] >= 0 && views.weight[i] <= 1);
        dense[views.frame[i]] += views.weight[i];
    }
    assert(views.weight[0] + views.weight[1] + views.weight[2] == 1);
}

static void check_orbit(zimp_grid grid, double y)
{
    const unsigned steps = 3600;
    double previous[FRAMES];
    weights(grid, (fixture_vec){1,y,0}, previous);
    for (unsigned i = 1; i <= steps; ++i) {
        double angle = i*6.2831853071795864769/steps;
        double current[FRAMES];
        weights(grid, (fixture_vec){cos(angle), y, sin(angle)}, current);
        double delta = 0;
        for (unsigned j = 0; j < FRAMES; ++j)
            delta += fabs(previous[j] - current[j]);
        assert(delta < 0.03);
        memcpy(previous, current, sizeof previous);
    }
}

static void check_mapping(void)
{
    for (unsigned i = 0; i < 500; ++i) {
        double y = 1 - 2.0*i/499;
        double r = sqrt(1 - y*y), angle = i*2.39996322972865332;
        fixture_vec dir = {r*cos(angle), y, r*sin(angle)};
        double dense[FRAMES];
        check_direction(FULL_OCTAHEDRON, dir);
        weights((zimp_grid){FULL_OCTAHEDRON, GRID}, dir, dense);
        dir.y = fabs(y);
        check_direction(HEMI_OCTAHEDRON, dir);
        weights((zimp_grid){HEMI_OCTAHEDRON, GRID}, dir, dense);
    }
    check_orbit((zimp_grid){HEMI_OCTAHEDRON, GRID}, 0.32);
    check_orbit((zimp_grid){FULL_OCTAHEDRON, GRID}, -0.46);
    zimp_oct oct;
    assert(zimp_dir_to_oct(FULL_OCTAHEDRON, (fixture_vec){DBL_MAX,0,DBL_MAX}, &oct) == ZCONTRACT_OK);
    assert(oct.u == 0.5 && oct.v == 0.5);
    assert(zimp_dir_to_oct(HEMI_OCTAHEDRON, (fixture_vec){0,DBL_TRUE_MIN,0}, &oct) == ZCONTRACT_OK);
    assert(oct.u == 0 && oct.v == 0);
}

static zimp_proxy fixture_proxy(zimp_shape shape)
{
    return (zimp_proxy){
        .shape = shape,
        .bounds = {{110, 3, -5}, 3},
        .half_extents = {1.25f, 2, 1.25f},
        .surface = {.base_color = {0.25f, 0.7f, 0.375f, 1}, .roughness = 0.8f},
        .trunk = {.base_color = {0.3f, 0.125f, 0.08f, 1}, .roughness = 0.9f}
    };
}

static double brightness(zimp_shaded s)
{
    assert(s.alpha > 0 && s.alpha <= 1);
    assert(isfinite(s.depth) && fabs(s.depth) <= s.alpha + 1e-12);
    double result = 0;
    for (unsigned c = 0; c < 3; ++c) {
        assert(isfinite(s.radiance[c]) && s.radiance[c] >= 0 && s.radiance[c] <= s.alpha);
        result += s.radiance[c];
    }
    return result;
}

static void check_lighting(zimp_atlas_layout layout, const zimp_texel atlas[TEXELS])
{
    const fixture_vec views[] = {{1,0.7,0.3}, {0.4,0.9,1}, {-1,0.8,0.5}, {0.6,0.6,-1}};
    for (unsigned i = 0; i < 4; ++i) {
        fixture_vec d = views[i];
        zimp_sample s = {.view = d, .light = {0.2*d.x,1,0.2*d.z}};
        zimp_shaded noon, sunset, shadow;
        assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &noon) == ZCONTRACT_OK);
        s.light = (fixture_vec){d.x,0.12,d.z};
        assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &sunset) == ZCONTRACT_OK);
        s.light = (fixture_vec){-d.x,-0.12,-d.z};
        assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &shadow) == ZCONTRACT_OK);
        double noon_lit = brightness(noon), sunset_lit = brightness(sunset);
        double dark = brightness(shadow);
        assert(sunset_lit > dark && noon_lit > dark && fabs(noon_lit - sunset_lit) > 1e-4);
        assert(noon.alpha == sunset.alpha && noon.depth == sunset.depth);
    }
}

static void check_billboard(void)
{
    zins_sphere sphere = {0,0,100,3};
    zins_view camera = {.near_z = 0.1f, .focal_pixels = 600};
    zins_geometry quad = {6,36,-4};
    zimp_billboard b;
    assert(zimp_make_billboard(sphere, &camera, 50, 150, quad, 20, &b) == ZCONTRACT_OK);
    assert(b.impostor_weight == 0.5 && b.diameter_pixels == 36 && b.forward.z == -1);
    assert(b.draw.index_count == 6 && b.draw.instance_count == 1 && b.draw.first_index == 36);
    assert(b.draw.vertex_offset == -4 && b.draw.first_instance == 20);
    sphere.z = 50;
    assert(zimp_make_billboard(sphere, &camera, 50, 150, quad, 20, &b) == ZCONTRACT_OK);
    assert(b.impostor_weight == 0 && b.draw.instance_count == 0);
    sphere = (zins_sphere){0,-150,0,3};
    assert(zimp_make_billboard(sphere, &camera, 50, 150, quad, 20, &b) == ZCONTRACT_OK);
    assert(b.impostor_weight == 1 && b.forward.y == 1);
    assert(b.right.x == 1 && b.up.z == -1);
}

static void check_invalid(zimp_atlas_layout layout, zimp_texel atlas[TEXELS])
{
    zimp_oct oct = {0.125, 0.25};
    fixture_vec dir = {0,1,0};
    zimp_views views = {{9,8,7},{0.1,0.2,0.7}};
    assert(zimp_dir_to_oct(FULL_OCTAHEDRON, (fixture_vec){NAN,0,0}, &oct) == ZCONTRACT_INVALID_ARG);
    assert(zimp_dir_to_oct(FULL_OCTAHEDRON, (fixture_vec){0,0,0}, &oct) == ZCONTRACT_INVALID_ARG);
    assert(zimp_dir_to_oct(FULL_OCTAHEDRON, dir, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zimp_oct_to_dir(FULL_OCTAHEDRON, (zimp_oct){INFINITY,0}, &dir) == ZCONTRACT_INVALID_ARG);
    assert(zimp_select_views((zimp_grid){HEMI_OCTAHEDRON,1}, dir, &views) == ZCONTRACT_INVALID_ARG);
    assert(zimp_select_views((zimp_grid){HEMI_OCTAHEDRON,33}, dir, &views) == ZCONTRACT_INVALID_ARG);
    assert(oct.u == 0.125 && oct.v == 0.25 && dir.y == 1 && views.frame[0] == 9);

    unsigned char original[TEXELS*sizeof *atlas];
    memcpy(original, atlas, sizeof original);
    zimp_proxy p = fixture_proxy(ZIMP_BUILDING);
    assert(zimp_bake_atlas(layout, &p, atlas, TEXELS-1) == ZCONTRACT_CAPACITY);
    assert(zimp_bake_atlas(layout, nullptr, atlas, TEXELS) == ZCONTRACT_INVALID_ARG);
    p.bounds.radius = -1;
    assert(zimp_bake_atlas(layout, &p, atlas, TEXELS) == ZCONTRACT_INVALID_ARG);
    p.bounds.radius = 3;
    p.bounds.center.z = INFINITY;
    assert(zimp_bake_atlas(layout, &p, atlas, TEXELS) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(original, atlas, sizeof original) == 0);

    zimp_sample s = {.view = {1,1,1}, .light = {0,INFINITY,0}};
    zimp_shaded out = {.alpha = 0.25, .depth = -0.75};
    assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &out) == ZCONTRACT_INVALID_ARG);
    s.light.y = 0;
    assert(zimp_sample_shade(layout, atlas, TEXELS, &s, &out) == ZCONTRACT_INVALID_ARG);
    assert(zimp_sample_shade(layout, atlas, TEXELS-1, &s, &out) == ZCONTRACT_CAPACITY);
    assert(out.alpha == 0.25 && out.depth == -0.75);
}

static uint64_t digest_texel(uint64_t digest, const zimp_texel *p)
{
    uint8_t bytes[] = {p->albedo[0], p->albedo[1], p->albedo[2], p->alpha,
                       p->normal_oct[0], p->normal_oct[1], (uint8_t)p->depth,
                       (uint8_t)(p->depth >> 8)};
    for (unsigned i = 0; i < sizeof bytes; ++i)
        digest = (digest ^ bytes[i])*UINT64_C(1099511628211);
    return digest;
}

static uint64_t run_scenarios(void)
{
    zimp_atlas_layout layout = {{HEMI_OCTAHEDRON, GRID}, TILE};
    zimp_texel atlas[TEXELS];
    uint64_t digest = UINT64_C(14695981039346656037);
    check_mapping();
    check_billboard();
    const zimp_shape shapes[] = {ZIMP_CONIFER, ZIMP_BUILDING};
    for (unsigned i = 0; i < 2; ++i) {
        zimp_proxy p = fixture_proxy(shapes[i]);
        assert(zimp_bake_atlas(layout, &p, atlas, TEXELS) == ZCONTRACT_OK);
        check_lighting(layout, atlas);
        for (unsigned j = 0; j < TEXELS; ++j)
            digest = digest_texel(digest, &atlas[j]);
    }
    check_invalid(layout, atlas);
    return digest;
}

#endif
