// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zlightbind/zlightbind.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define V(x,y,z) ((zlb_vec3){{x,y,z}})
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
static bool near(float a, float b) { return fabsf(a - b) < 0.0002f; }
static void rgb(zlb_rgb a, float r, float g, float b)
{
    CHECK(near(a.v[0], r)); CHECK(near(a.v[1], g)); CHECK(near(a.v[2], b));
}
static zlb_surface surface(void)
{
    return (zlb_surface){.normal = V(0,0,1), .to_view = V(0,0,1)};
}
static zlb_probe probe(float value)
{
    zlb_probe p = {.mean_distance = 100};
    p.radiance.coefficient[0] = V(value / 0.886226925f, 0, 0);
    return p;
}
static zlb_lighting evaluate(zlb_world *w, zlb_surface *s)
{
    zlb_lighting out;
    CHECK(zlb_eval_surface(w, s, &out));
    return out;
}
static void sh_test(void)
{
    zlb_sh sh = {0}, rotated;
    zlb_rgb a, b;
    zlb_vec3 turn[3] = {V(0,1,0), V(-1,0,0), V(0,0,1)};
    CHECK(zlb_sh_project(&sh, V(1,0,0), V(1,2,3), 1));
    CHECK(near(sh.coefficient[0].v[0], 0.282094792f));
    CHECK(zlb_sh_rotate(&sh, turn, &rotated));
    CHECK(zlb_sh_irradiance(&sh, V(1,0,0), &a));
    CHECK(zlb_sh_irradiance(&rotated, V(0,1,0), &b));
    rgb(b, a.v[0], a.v[1], a.v[2]);
    CHECK(near(rotated.coefficient[0].v[0], sh.coefficient[0].v[0]));
    float sum = 0;
    for (unsigned i = 0; i < 6; i++) {
        zlb_vec3 n = V(0,0,0);
        n.v[i / 2] = (i & 1) ? 1 : -1;
        CHECK(zlb_sh_irradiance(&sh, n, &a));
        CHECK(a.v[0] >= 0); CHECK(a.v[1] >= 0); CHECK(a.v[2] >= 0);
        sum += a.v[0];
    }
    CHECK(near(sum / 6, 0.25f));
    zlb_sh uniform = {0};
    uniform.coefficient[0] = V(3.544907702f,3.544907702f,3.544907702f);
    CHECK(zlb_sh_irradiance(&uniform, V(1,2,3), &a));
    rgb(a, 3.141592654f, 3.141592654f, 3.141592654f);
}
static bool wall(const void *user, zlb_vec3 from, zlb_vec3 to)
{
    (void)from; (void)to;
    return *(const bool *)user;
}
static void grid_test(void)
{
    zlb_probe p[8];
    for (size_t i = 0; i < 8; i++) p[i] = probe((float)i);
    zlb_world w = {.grid = {.probes = p, .count = 8, .size = {2,2,2}, .spacing = V(1,1,1)}};
    zlb_surface s = surface();
    s.position = V(0.25f,0.5f,0.75f);
    rgb(evaluate(&w, &s).indirect, 4.25f, 0, 0);
    p[0] = probe(8);
    w.grid.count = 1;
    w.grid.size[0] = w.grid.size[1] = w.grid.size[2] = 1;
    s.position = V(0,0,3);
    p[0].mean_distance = 1;
    p[0].distance_variance = 4;
    rgb(evaluate(&w, &s).indirect, 1, 0, 0);
    p[0].distance_variance = 0;
    rgb(evaluate(&w, &s).indirect, 0, 0, 0);
    p[0].mean_distance = 100;
    p[0].region = 1;
    rgb(evaluate(&w, &s).indirect, 0, 0, 0);
    s.region = 1;
    bool visible = false;
    w.grid.visible = wall; w.grid.user = &visible;
    rgb(evaluate(&w, &s).indirect, 0, 0, 0);
    visible = true;
    rgb(evaluate(&w, &s).indirect, 8, 0, 0);
}
static void aperture_test(void)
{
    float ratios[1] = {0};
    zlb_aperture_link link = {.probe_irradiance = V(8,4,2), .lightmap_weight = 0.8f};
    zlb_aperture_target targets[3] = {{.link_count = 1}, {.link_count = 1}, {.link_count = 1}};
    zlb_apertures state = {.open_ratios = ratios, .aperture_count = 1, .links = &link,
        .link_count = 1, .targets = targets, .target_count = 3};
    size_t updated = 99;
    CHECK(zlb_aperture_step(&state, 3, &updated)); CHECK(updated == 0);
    CHECK(zlb_aperture_set(&state, 0, 0.5f));
    CHECK(zlb_aperture_step(&state, 0, &updated)); CHECK(updated == 0);
    CHECK(zlb_aperture_step(&state, 1, &updated)); CHECK(updated == 1);
    rgb(targets[0].probe_irradiance, 4,2,1);
    rgb(targets[1].probe_irradiance, 0,0,0);
    CHECK(zlb_aperture_set(&state, 0, 1));
    CHECK(zlb_aperture_step(&state, 1, &updated));
    rgb(targets[1].probe_irradiance, 8,4,2);
    CHECK(zlb_aperture_set(&state, 0, 0.75f));
    CHECK(zlb_aperture_step(&state, 1, &updated));
    rgb(targets[2].probe_irradiance, 6,3,1.5f);
    CHECK(zlb_aperture_set(&state, 0, 1));
    CHECK(zlb_aperture_step(&state, 99, &updated)); CHECK(updated == 3);
    zlb_probe p = probe(0); p.aperture_target = 1;
    zlb_world w = {.apertures = &state, .grid = {.probes = &p, .count = 1,
        .size = {1,1,1}, .spacing = V(1,1,1)}};
    zlb_surface s = surface();
    rgb(evaluate(&w, &s).indirect, 8,4,2);
    s.lightmap_mix = 1; s.lightmap = V(1,1,1);
    s.lightmap_bounce = V(10,5,0); s.aperture_target = 1;
    rgb(evaluate(&w, &s).indirect, 9,5,1);
    CHECK(zlb_aperture_set(&state, 0, 0));
    CHECK(zlb_aperture_step(&state, 3, &updated));
    rgb(evaluate(&w, &s).indirect, 1,1,1);
    s.lightmap_mix = 0;
    rgb(evaluate(&w, &s).indirect, 0,0,0);
}
static void capsule_test(void)
{
    zlb_light light = {.kind = ZLB_POINT, .position = V(0,0,4), .intensity = V(16,8,4),
        .range = 100, .source_radius = 0.1f};
    zlb_occluder body = {.a = V(-0.25f,0,2), .b = V(0.25f,0,2), .radius = 0.5f, .opacity = 1};
    zlb_world w = {.lights = &light, .light_count = 1};
    zlb_surface s = surface();
    s.lightmap_mix = 1; s.lightmap = V(2,2,2);
    zlb_lighting baseline = evaluate(&w, &s);
    CHECK(baseline.direct.v[0] > 0.99f);
    w.occluders = &body; w.occluder_count = 1;
    zlb_lighting blocked = evaluate(&w, &s);
    rgb(blocked.direct, 0,0,0);
    CHECK(blocked.ambient_visibility <= baseline.ambient_visibility);
    CHECK(blocked.bounce_visibility < baseline.bounce_visibility);
    CHECK(blocked.indirect.v[0] < baseline.indirect.v[0]);
    CHECK(near(blocked.indirect.v[0], 2 * blocked.ambient_visibility * blocked.bounce_visibility));
    body.a = V(-0.25f,0,7); body.b = V(0.25f,0,7);
    rgb(evaluate(&w, &s).direct, baseline.direct.v[0], baseline.direct.v[1], baseline.direct.v[2]);
    body.a = V(10,0,2); body.b = V(11,0,2);
    zlb_lighting moved = evaluate(&w, &s);
    rgb(moved.direct, baseline.direct.v[0], baseline.direct.v[1], baseline.direct.v[2]);
    rgb(moved.indirect, 2,2,2);
    body.a = body.b = V(0,0,0.25f);
    CHECK(evaluate(&w, &s).ambient_visibility < 0.1f);
}

static void near_parallel_shadow_test(void)
{
    zlb_light light = {.kind = ZLB_DIRECTIONAL, .direction = V(0,0,-1), .intensity = V(1,1,1)};
    zlb_occluder body = {.a = V(1,0,10), .b = V(0,0,10010), .radius = 0.1f, .opacity = 1};
    zlb_world w = {.lights = &light, .light_count = 1, .occluders = &body, .occluder_count = 1};
    zlb_surface s = surface();
    rgb(evaluate(&w, &s).direct, 0, 0, 0);
    body.b = V(-1,0,10010);
    rgb(evaluate(&w, &s).direct, 0, 0, 0);
}

static float shadow_value(const void *user, size_t light, zlb_vec3 point,
                          zlb_vec3 direction, float distance)
{
    (void)light;
    (void)point;
    (void)direction;
    (void)distance;
    return *(const float *)user;
}

static void spot_test(void)
{
    zlb_light light = {.kind = ZLB_SPOT, .position = V(0,0,2), .direction = V(0,0,-1),
        .intensity = V(4,4,4), .range = 100, .source_radius = 0.1f,
        .inner_cos = 0.9f, .outer_cos = 0.7f};
    float shadow = 1;
    zlb_world w = {.lights = &light, .light_count = 1, .shadow = shadow_value, .shadow_user = &shadow};
    zlb_surface s = surface();
    CHECK(near(evaluate(&w, &s).direct.v[0], 1));
    s.position = V(1.5f,0,0);
    float cone = evaluate(&w, &s).direct.v[0];
    light.kind = ZLB_POINT;
    CHECK(near(cone, evaluate(&w, &s).direct.v[0] * 0.5f));
    shadow = 0.2f;
    CHECK(near(cone * 0.4f, evaluate(&w, &s).direct.v[0]));
    light.kind = ZLB_SPOT;
    s.position = V(3,0,0);
    rgb(evaluate(&w, &s).direct, 0, 0, 0);
    s.position = V(0,0,-98);
    rgb(evaluate(&w, &s).direct, 0, 0, 0);
}

typedef struct { zlb_vec3 direction; float mip; size_t calls; zlb_rgb color; } cube;
static zlb_rgb sample_cube(const void *user, zlb_vec3 direction, float mip)
{
    cube *c = (cube *)user;
    c->direction = direction; c->mip = mip; c->calls++;
    return c->color;
}
static void reflection_test(void)
{
    cube c[2] = {{.color = V(1,0,0)}, {.color = V(0,0,1)}};
    zlb_reflection p[2] = {
        {.min = V(-2,-2,-2), .max = V(2,2,2), .capture = V(0,0,0),
         .fade = 1, .mip_count = 5, .sample = sample_cube, .user = &c[0]},
        {.min = V(2,-2,-2), .max = V(6,2,2), .capture = V(4,0,0),
         .fade = 1, .mip_count = 5, .sample = sample_cube, .user = &c[1]}};
    zlb_world w = {.reflections = p, .reflection_count = 2};
    zlb_surface s = surface(); s.position = V(1,0,0); s.roughness = 0.75f;
    rgb(evaluate(&w, &s).specular, 1,0,0);
    CHECK(near(c[0].direction.v[0], 1 / sqrtf(5)));
    CHECK(near(c[0].direction.v[2], 2 / sqrtf(5)));
    CHECK(near(c[0].mip, 3)); CHECK(c[1].calls == 0);
    s.position = V(1.5f,0,0);
    rgb(evaluate(&w, &s).specular, 0.5f,0,0);
    s.position = V(2,0,0);
    rgb(evaluate(&w, &s).specular, 0,0,0);
    s.position = V(2.5f,0,0);
    rgb(evaluate(&w, &s).specular, 0,0,0.5f);
    s.position = V(3,0,0); s.roughness = 0;
    rgb(evaluate(&w, &s).specular, 0,0,1); CHECK(c[1].mip == 0);

    p[1].min.v[0] = 0;
    p[0].fade = p[1].fade = 2;
    s.position.v[0] = 0.5f;
    rgb(evaluate(&w, &s).specular, 0.84375f, 0, 0.15625f);
    s.position.v[0] = 1.5f;
    rgb(evaluate(&w, &s).specular, 0.15625f, 0, 0.84375f);
    p[0].fade = p[1].fade = 0.5f;
    s.position.v[0] = 1;
    rgb(evaluate(&w, &s).specular, 0.5f, 0, 0.5f);
}
static void rejected(zlb_world *w, zlb_surface *s)
{
    zlb_lighting out = {.direct = V(9,9,9), .ambient_visibility = 9};
    CHECK(!zlb_eval_surface(w, s, &out));
    rgb(out.direct, 0,0,0); rgb(out.indirect, 0,0,0); rgb(out.specular, 0,0,0);
    CHECK(out.ambient_visibility == 0); CHECK(out.bounce_visibility == 0);
}
static void invalid_test(void)
{
    zlb_world w = {0}; zlb_surface s = surface();
    s.position.v[0] = NAN; rejected(&w, &s); s = surface();
    w.light_count = ZLB_MAX_LIGHTS + 1; rejected(&w, &s); w = (zlb_world){0};
    w.occluder_count = ZLB_MAX_OCCLUDERS + 1; rejected(&w, &s); w = (zlb_world){0};
    w.reflection_count = ZLB_MAX_REFLECTIONS + 1; rejected(&w, &s); w = (zlb_world){0};
    zlb_probe p = probe(1); p.distance_variance = NAN;
    w.grid = (zlb_grid){.probes = &p, .count = 1, .size = {1,1,1}, .spacing = V(1,1,1)};
    rejected(&w, &s); p.distance_variance = 0; w.grid.size[0] = ZLB_MAX_GRID_AXIS + 1;
    rejected(&w, &s);
    zlb_sh sh = {0}; zlb_rgb out = V(1,1,1);
    CHECK(!zlb_sh_project(&sh, V(0,0,1), V(NAN,0,0), 1));
    CHECK(!zlb_sh_irradiance(&sh, V(0,0,0), &out)); rgb(out,0,0,0);
    float ratio = 0;
    zlb_apertures a = {.open_ratios = &ratio, .aperture_count = 1};
    CHECK(!zlb_aperture_set(&a, 0, NAN)); CHECK(ratio == 0);
    a.aperture_count = ZLB_MAX_APERTURES + 1;
    CHECK(!zlb_aperture_set(&a, 0, 1));
}

static void invalid_shadow_test(void)
{
    zlb_light light = {.kind = ZLB_DIRECTIONAL, .direction = V(0,0,-1), .intensity = V(1,1,1)};
    float shadow = NAN;
    zlb_world w = {.lights = &light, .light_count = 1, .shadow = shadow_value, .shadow_user = &shadow};
    zlb_surface s = surface();
    rejected(&w, &s);
}

int main(void)
{
    sh_test();
    grid_test();
    aperture_test();
    capsule_test();
    near_parallel_shadow_test();
    spot_test();
    reflection_test();
    invalid_test();
    invalid_shadow_test();
    puts("zlightbind: all tests passed");
    return 0;
}
