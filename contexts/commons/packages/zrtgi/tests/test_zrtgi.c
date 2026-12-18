/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../app/cornell.h"

#include <assert.h>
#include <stdio.h>

enum { TRIANGLES = 288 };

static const zrtgi_vec3 white = {{1, 1, 1}};

static zrtgi_trace_result brute_force(const zrtgi_triangle *t, const zrtgi_ray *ray,
                                      zrtgi_hit *out)
{
    out->triangle = UINT32_MAX;
    for (uint32_t i = 0; i < TRIANGLES; ++i) {
        zrtgi_hit hit;
        if (zrtgi_intersect(&t[i], ray, &hit) != ZRTGI_HIT) continue;
        if (out->triangle == UINT32_MAX || hit.t < out->t) {
            hit.triangle = i;
            *out = hit;
        }
    }
    return out->triangle == UINT32_MAX ? ZRTGI_MISS : ZRTGI_HIT;
}

static void compare_ray(const zrtgi_bvh *bvh, zrtgi_ray ray)
{
    zrtgi_hit expected = {0}, actual = {0};
    zrtgi_trace_result want = brute_force(bvh->triangles, &ray, &expected);
    assert(zrtgi_closest(bvh, &ray, &actual) == want);
    assert(zrtgi_any(bvh, &ray) == want);
    if (want == ZRTGI_HIT) {
        assert(actual.triangle == expected.triangle && actual.t == expected.t);
        assert(actual.u == expected.u && actual.v == expected.v);
    }
}

static void test_bvh(void)
{
    zrtgi_triangle triangles[TRIANGLES];
    zrtgi_bvh_node nodes[2 * TRIANGLES - 1];
    uint32_t indices[TRIANGLES];
    zrtgi_bvh bvh;
    for (unsigned i = 0; i < TRIANGLES; ++i) {
        float x = (float)(i % 16), y = (float)(i / 16 % 9);
        float z = (float)(i / 144) + (float)(i % 7) * 0.0625f;
        triangles[i] = (zrtgi_triangle){
            zr_vec(x, y, z), zr_vec(x + 0.8f, y, z), zr_vec(x, y + 0.8f, z), white};
    }
    triangles[TRIANGLES - 1] = triangles[0];
    for (unsigned arity = 2; arity <= 4; arity += 2) {
        assert(zrtgi_bvh_build(&bvh, triangles, TRIANGLES, arity, nodes,
                               2 * TRIANGLES - 1, indices, TRIANGLES));
        assert(nodes[0].arity == arity && bvh.node_count > 20);
        for (unsigned i = 0; i < TRIANGLES; ++i) {
            float x = (float)(i % 16), y = (float)(i / 16 % 9);
            compare_ray(&bvh, (zrtgi_ray){zr_vec(x + 0.2f, y + 0.2f, -2),
                         zr_vec(0, 0, 1), 0, 10});
            compare_ray(&bvh, (zrtgi_ray){zr_vec(x + 0.9f, y + 0.9f, 3),
                         zr_vec(-0.17f, -0.25f, -1), 0, 8});
            compare_ray(&bvh, (zrtgi_ray){zr_vec(x + 0.2f, y + 0.2f, -2),
                         zr_vec(0, 0, 1), 0, 1.99f});
        }
        compare_ray(&bvh, (zrtgi_ray){zr_vec(0, 0, -1), zr_vec(0, 0, 1), 1, 1});
    }
    zrtgi_hit known;
    zrtgi_ray ray = {zr_vec(0, 0, -1), zr_vec(0, 0, 1), 1, 1};
    assert(zrtgi_closest(&bvh, &ray, &known) == ZRTGI_HIT);
    assert(known.triangle == 0 && known.t == 1 && known.u == 0 && known.v == 0);
}

static void test_reservoir(void)
{
    const unsigned trials = 32768;
    zrtgi_sample a = {zr_vec(0, 0, 0), zr_vec(0, 0, 1), zr_vec(2, 0, 0)};
    zrtgi_sample b = {zr_vec(0, 0, 0), zr_vec(0, 0, 1), zr_vec(6, 0, 0)};
    uint32_t rng = 23;
    double sum = 0;
    for (unsigned i = 0; i < trials; ++i) {
        zrtgi_reservoir r = {0};
        rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
        float u = (float)(rng >> 8) * 0x1p-24f;
        assert(zrtgi_reservoir_update(&r, &a, 1, 1, 1, 0));
        assert(zrtgi_reservoir_update(&r, NULL, 0, 0, 1, 0));
        assert(zrtgi_reservoir_update(&r, &b, 2, 2, 1, u));
        assert(r.count == 3 && r.weight_sum == 3);
        sum += r.sample.radiance.v[0] * zrtgi_reservoir_weight(&r);
    }
    assert(fabs(sum / trials - 8.0 / 3.0) < 0.025);
    assert(zrtgi_jacobian(&a, zr_vec(0, 0, 2), zr_vec(0, 0, 1)) == 4);
    assert(zrtgi_jacobian(&a, zr_vec(0, 0, 100), zr_vec(0, 0, 1)) == 8);
    assert(zrtgi_jacobian(&a, zr_vec(0, 0, 1), zr_vec(0, 0, 100)) == 0.125f);
    assert(zrtgi_jacobian(&a, zr_vec(0, 0, 1), zr_vec(0, 0, -1)) == 0);
    assert(zrtgi_jacobian(&a, zr_vec(0, 0, 1), a.position) == 0);
}

static zrtgi_surface surface(void)
{
    return (zrtgi_surface){zr_vec(0, 0, 0), zr_vec(0, 0, 1), white, 2, 0, 0};
}

static void test_reprojection(void)
{
    zrtgi_surface current[3] = {surface(), surface(), surface()};
    zrtgi_surface previous[3] = {surface(), surface(), surface()};
    size_t match = SIZE_MAX;
    current[1].motion_x = -1;
    assert(zrtgi_reproject(current, previous, 3, 1, 1, &match) && match == 0);
    previous[0].normal = zr_vec(0, 0, -1);
    assert(!zrtgi_reproject(current, previous, 3, 1, 1, &match));
    previous[0] = surface();
    previous[0].depth = 2.2f;
    assert(!zrtgi_reproject(current, previous, 3, 1, 1, &match));
    current[1].motion_x = -2;
    assert(!zrtgi_reproject(current, previous, 3, 1, 1, &match));
    current[1].motion_x = NAN;
    assert(!zrtgi_reproject(current, previous, 3, 1, 1, &match));
}

static void test_denoiser(bool depth_edge)
{
    zrtgi_surface surfaces[16];
    zrtgi_vec3 ping[16], pong[16];
    float var[16];
    for (unsigned i = 0; i < 16; ++i) {
        surfaces[i] = surface();
        var[i] = 4;
        float noise = i % 2 ? 0.2f : 0;
        ping[i] = i < 8 ? zr_vec(1 + noise, 0, 0) : zr_vec(0, 1 + noise, 0);
        if (i < 8) continue;
        if (depth_edge) surfaces[i].depth *= 2;
        else surfaces[i].normal = zr_vec(0, 1, 0);
    }
    assert(zrtgi_denoise(surfaces, var, 16, 1, ping, pong, 16, 3));
    for (unsigned i = 0; i < 16; ++i) {
        unsigned channel = i < 8 ? 0 : 1;
        assert(pong[i].v[1 - channel] == 0);
        assert(fabsf(pong[i].v[channel] - 1.1f) < 0.06f);
    }
}

static void test_bvh_invalid(void)
{
    zrtgi_triangle triangles[] = {{zr_vec(0, 0, 0), zr_vec(1, 0, 0),
                                  zr_vec(0, 1, 0), white}};
    zrtgi_bvh_node nodes[1];
    uint32_t indices[1];
    zrtgi_bvh bvh;
    assert(!zrtgi_bvh_build(&bvh, triangles, 1, 2, nodes, 1, indices, 0));
    assert(!zrtgi_bvh_build(&bvh, triangles, 1, 2, nodes, 0, indices, 1));
    assert(!zrtgi_bvh_build(NULL, triangles, 1, 2, nodes, 1, indices, 1));
    assert(!zrtgi_bvh_build(&bvh, NULL, 1, 2, nodes, 1, indices, 1));
    assert(zrtgi_bvh_build(&bvh, triangles, 1, 2, nodes, 1, indices, 1));
    zrtgi_ray ray = {zr_vec(0.25f, 0.25f, -1), zr_vec(0, 0, 1), 0, 2};
    assert(zrtgi_any(&bvh, &ray) == ZRTGI_HIT);
    assert(zrtgi_closest(&bvh, &ray, NULL) == ZRTGI_INVALID);
    assert(zrtgi_any(NULL, &ray) == ZRTGI_INVALID);
    ray.t_max = INFINITY;
    assert(zrtgi_any(&bvh, &ray) == ZRTGI_INVALID);
    ray.t_max = 2;
    ray.direction.v[0] = NAN;
    assert(zrtgi_any(&bvh, &ray) == ZRTGI_INVALID);
    triangles[0].a.v[0] = INFINITY;
    assert(!zrtgi_bvh_build(&bvh, triangles, 1, 2, nodes, 1, indices, 1));
    assert(bvh.node_count == 0 && bvh.nodes == NULL);
}

static void test_filter_invalid(void)
{
    zrtgi_surface s = surface();
    zrtgi_vec3 ping = zr_vec(1, 1, 1), pong = {0};
    float v = 1;
    assert(!zrtgi_denoise(&s, &v, 1, 1, &ping, &pong, 0, 1));
    assert(!zrtgi_denoise(&s, &v, 1, 1, &ping, &ping, 1, 1));
    assert(!zrtgi_denoise(NULL, &v, 1, 1, &ping, &pong, 1, 1));
    assert(!zrtgi_denoise(&s, &v, SIZE_MAX, 1, &ping, &pong, 1, 1));
    ping.v[1] = NAN;
    assert(!zrtgi_denoise(&s, &v, 1, 1, &ping, &pong, 1, 1));
    ping = white;
    v = INFINITY;
    assert(!zrtgi_denoise(&s, &v, 1, 1, &ping, &pong, 1, 1));
    assert(pong.v[0] == 0);
}

static void test_reservoir_invalid(void)
{
    zrtgi_reservoir r = {0};
    zrtgi_sample s = {zr_vec(0, 0, 0), zr_vec(0, 0, 1), white};
    assert(!zrtgi_reservoir_update(NULL, &s, 1, 1, 1, 0));
    assert(!zrtgi_reservoir_update(&r, NULL, 1, 1, 1, 0));
    assert(!zrtgi_reservoir_update(&r, &s, NAN, 1, 1, 0));
    assert(!zrtgi_reservoir_update(&r, &s, 1, INFINITY, 1, 0));
    assert(!zrtgi_reservoir_update(&r, &s, 1, 1, 1, NAN));
    assert(r.count == 0 && r.weight_sum == 0);
    assert(zrtgi_reservoir_update(&r, &s, 1, 1, UINT32_MAX, 0));
    assert(!zrtgi_reservoir_update(&r, &s, 1, 1, 1, 0));
    assert(r.count == UINT32_MAX && r.weight_sum == 1);
}

static void test_frame_invalid(cornell_workspace *w)
{
    zrtgi_light light = cornell_scene(w->triangles);
    zrtgi_frame f = {w->surfaces, NULL, NULL, BOX_SIDE, BOX_SIDE, 1, 1};
    zrtgi_buffers b = {w->spatial, w->histories[0], w->raw, w->ping, w->pong,
                        w->variance, BOX_PIXELS - 1};
    uint64_t rays = 5;
    assert(!zrtgi_trace_frame(&w->bvh, &light, &f, &b, &rays));
    assert(rays == 0);
    b.capacity = BOX_PIXELS;
    assert(!zrtgi_trace_frame(&w->bvh, &light, NULL, &b, &rays));
    f.previous_surfaces = w->surfaces;
    assert(!zrtgi_trace_frame(&w->bvh, &light, &f, &b, &rays));
    f.previous_history = w->histories[1];
    w->histories[1][0].weight_sum = INFINITY;
    assert(!zrtgi_trace_frame(&w->bvh, &light, &f, &b, &rays));
    f.previous_surfaces = NULL;
    f.previous_history = NULL;
    w->surfaces[BOX_PIXELS - 1].depth = NAN;
    assert(!zrtgi_trace_frame(&w->bvh, &light, &f, &b, &rays));
    assert(rays == 0);
}

static void test_material_target(cornell_workspace *w)
{
    zrtgi_light light = cornell_scene(w->triangles);
    zrtgi_frame f = {w->surfaces, NULL, NULL, BOX_SIDE, BOX_SIDE, 87, 0};
    zrtgi_buffers b = {w->spatial, w->histories[0], w->raw, w->ping, w->pong,
                        w->variance, BOX_PIXELS};
    assert(zrtgi_trace_frame(&w->bvh, &light, &f, &b, NULL));
    for (size_t i = 0; i < BOX_PIXELS; ++i) w->surfaces[i].albedo = zr_vec(0, 0, 0);
    b.history = w->histories[1];
    assert(zrtgi_trace_frame(&w->bvh, &light, &f, &b, NULL));
    unsigned lit = 0;
    for (size_t i = 0; i < BOX_PIXELS; ++i) {
        const zrtgi_reservoir *a = &w->histories[0][i], *black = &w->histories[1][i];
        assert(a->weight_sum == black->weight_sum && a->count == black->count);
        assert(zr_luma(w->ping[i]) == 0);
        lit += black->weight_sum > 0;
    }
    assert(lit > 10);
}

static void test_cornell(void)
{
    static cornell_workspace workspace;
    cornell_result r, repeat, scaled;
    assert(cornell_run(&workspace, &r, 1));
    if (!cornell_passed(&r))
        fprintf(stderr, "Cornell R/G %.5f/%.5f %.5f/%.5f variance %.6f %.6f %.6f\n",
                r.left_red, r.left_green, r.right_red, r.right_green,
                r.variance[0], r.variance[1], r.variance[2]);
    assert(cornell_passed(&r));
    assert(cornell_run(&workspace, &repeat, 1));
    assert(r.digest == repeat.digest && r.rays == repeat.rays);
    assert(r.rays > BOX_FRAMES * BOX_PIXELS);
    test_material_target(&workspace);
    test_frame_invalid(&workspace);
    assert(cornell_run(&workspace, &scaled, 4096));
    assert(cornell_passed(&scaled));
    assert(fabs(scaled.left_red - r.left_red) < r.left_red * 0.10);
    assert(fabs(scaled.right_green - r.right_green) < r.right_green * 0.10);
}

int main(void)
{
    test_bvh();
    test_reservoir();
    test_reprojection();
    test_denoiser(false);
    test_denoiser(true);
    test_bvh_invalid();
    test_filter_invalid();
    test_reservoir_invalid();
    test_cornell();
    puts("zrtgi: all tests passed");
    return 0;
}
