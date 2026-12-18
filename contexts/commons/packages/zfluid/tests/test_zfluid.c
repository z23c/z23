/* SPDX-License-Identifier: Apache-2.0 */
#include "zfluid/zfluid.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static uint32_t index2d(const zfl_grid2d *g, uint32_t x, uint32_t y)
{
    return y * g->width + x;
}

static uint32_t index3d(const zfl_grid3d *g, uint32_t x, uint32_t y, uint32_t z)
{
    return (z * g->height + y) * g->width + x;
}

static void check(int condition, const char *label)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", label);
        ++failures;
    }
}

static int finite2d(const zfl_grid2d *g)
{
    int ok = 1;
    for (uint32_t i = 0u; i < g->width * g->height; ++i)
        ok = ok && isfinite(g->u[i]) && isfinite(g->v[i]) &&
             isfinite(g->density[i]) && isfinite(g->temperature[i]) &&
             isfinite(g->fuel[i]);
    return ok;
}

static int finite3d(const zfl_grid3d *g)
{
    int ok = 1;
    for (uint32_t i = 0u; i < g->width * g->height * g->depth; ++i)
        ok = ok && isfinite(g->u[i]) && isfinite(g->v[i]) &&
             isfinite(g->w[i]) && isfinite(g->density[i]) &&
             isfinite(g->temperature[i]) && isfinite(g->fuel[i]);
    return ok;
}

static float center_y2d(const zfl_grid2d *g)
{
    float weighted = 0.0f;
    float total = 0.0f;
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x) {
            float d = g->density[index2d(g, x, y)];
            weighted += d * (float)y;
            total += d;
        }
    return (total > 0.0f) ? weighted / total : 0.0f;
}

static void test_projection(void)
{
    zfl_grid2d g;
    float before, after;
    check(zfl_init2d(&g, 24u, 24u) == ZFL_OK, "projection init");
    g.pressure_iterations = 80u;
    for (uint32_t y = 1u; y + 1u < g.height; ++y)
        for (uint32_t x = 1u; x + 1u < g.width; ++x) {
            uint32_t i = index2d(&g, x, y);
            g.u[i] = 0.015f * ((float)x - 11.5f) +
                     0.003f * ((float)y - 11.5f);
            g.v[i] = -0.012f * ((float)y - 11.5f) +
                     0.002f * ((float)x - 11.5f);
        }
    before = zfl_divergence2d(&g);
    check(zfl_project2d(&g) == ZFL_OK, "projection status");
    after = zfl_divergence2d(&g);
    printf("projection: before=%g after=%g reduction=%gx\n",
           (double)before, (double)after, (double)(before / after));
    check(before > 0.1f, "projection input diverges");
    check(after * 10.0f < before, "projection reduces divergence over tenfold");
}

static void seed_plume(zfl_grid2d *g)
{
    for (uint32_t y = 4u; y < 14u; ++y)
        for (uint32_t x = 9u; x < 19u; ++x) {
            float dx = (float)x - 13.5f;
            float dy = (float)y - 8.5f;
            float r2 = dx * dx + dy * dy;
            uint32_t i = index2d(g, x, y);
            if (r2 < 16.0f) {
                float falloff = 1.0f - r2 / 16.0f;
                g->density[i] = falloff;
                g->temperature[i] = 2.0f * falloff;
                g->fuel[i] = 0.2f * falloff;
            }
        }
}

static void test_hot_plume(uint64_t *digest)
{
    zfl_grid2d g;
    float previous, initial, final;
    int monotonic = 1;
    int finite = 1;
    check(zfl_init2d(&g, 28u, 36u) == ZFL_OK, "plume init");
    g.pressure_iterations = 56u;
    g.buoyancy_alpha = 0.0f;
    g.buoyancy_beta = 0.08f;
    g.vorticity = 0.0f;
    g.density_dissipation = 0.0f;
    g.cooling = 0.0f;
    seed_plume(&g);
    initial = previous = center_y2d(&g);
    for (uint32_t frame = 0u; frame < 200u; ++frame) {
        float current;
        check(zfl_step2d(&g, 0.016f) == ZFL_OK, "plume step");
        current = center_y2d(&g);
        monotonic = monotonic && current > previous;
        finite = finite && finite2d(&g);
        previous = current;
    }
    final = previous;
    *digest = zfl_digest2d(&g);
    printf("plume: start_y=%g end_y=%g\n", (double)initial, (double)final);
    check(monotonic, "hot plume center rises monotonically");
    check(final > initial + 0.05f, "hot plume rise is measurable");
    check(finite, "hot plume remains finite for two hundred steps");
}

static float adjacent_divergence(const zfl_grid2d *g)
{
    float peak = 0.0f;
    for (uint32_t y = 1u; y + 1u < g->height; ++y)
        for (uint32_t x = 1u; x + 1u < g->width; ++x) {
            uint32_t i = index2d(g, x, y);
            if (g->solid[i] || !(g->solid[i - 1] || g->solid[i + 1] ||
                                g->solid[i - g->width] || g->solid[i + g->width]))
                continue;
            float div = g->u[i + 1] - g->u[i] + g->v[i + g->width] - g->v[i];
            peak = fmaxf(peak, fabsf(div));
        }
    return peak;
}

static void test_obstacle(void)
{
    zfl_grid2d g;
    int clear = 1;
    float u = 1.0f, v = 1.0f;
    check(zfl_init2d(&g, 24u, 24u) == ZFL_OK, "obstacle init");
    for (uint32_t i = 0u; i < g.width * g.height; ++i) {
        g.u[i] = 0.25f;
        g.v[i] = 0.1f;
        g.density[i] = 1.0f;
        g.temperature[i] = 3.0f;
        g.fuel[i] = 0.5f;
    }
    for (uint32_t y = 7u; y < 17u; ++y)
        for (uint32_t x = 10u; x < 13u; ++x)
            check(zfl_set_solid2d(&g, x, y, 1) == ZFL_OK, "obstacle set");
    for (uint32_t frame = 0u; frame < 20u; ++frame)
        check(zfl_step2d(&g, 0.025f) == ZFL_OK, "obstacle step");
    for (uint32_t y = 7u; y < 17u; ++y)
        for (uint32_t x = 10u; x < 13u; ++x) {
            uint32_t i = index2d(&g, x, y);
            clear = clear && g.u[i] == 0.0f && g.v[i] == 0.0f &&
                    g.density[i] == 0.0f && g.temperature[i] == 0.0f &&
                    g.fuel[i] == 0.0f;
        }
    zfl_sample_velocity2d(&g, 11.0f, 11.0f, &u, &v);
    check(clear, "blocked cells keep all fields at zero");
    check(zfl_sample_density2d(&g, 11.0f, 11.0f) == 0.0f,
          "blocked density sample is zero");
    check(u == 0.0f && v == 0.0f, "blocked velocity sample is zero");
    check(finite2d(&g), "obstacle flow remains finite");
    float peak = adjacent_divergence(&g);
    printf("obstacle: peak adjacent divergence=%g\n", (double)peak);
    check(peak < 1.0e-4f, "fluid beside obstacle is divergence-free");
    check(g.u[index2d(&g, 13u, 10u)] == 0.0f &&
          g.v[index2d(&g, 11u, 17u)] == 0.0f, "no flux through obstacle");
}

static void fill_vortex(zfl_grid2d *g)
{
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x) {
            float dx = (float)x - 11.5f;
            float dy = (float)y - 11.5f;
            float r2 = dx * dx + dy * dy;
            uint32_t i = index2d(g, x, y);
            if (r2 < 64.0f) {
                float scale = 1.0f - sqrtf(r2) / 8.0f;
                g->u[i] = -0.08f * dy * scale;
                g->v[i] = 0.08f * dx * scale;
            }
        }
}

static void test_vorticity(void)
{
    zfl_grid2d plain, confined;
    float plain_peak, confined_peak;
    check(zfl_init2d(&plain, 24u, 24u) == ZFL_OK, "vorticity init");
    fill_vortex(&plain);
    plain.buoyancy_alpha = plain.buoyancy_beta = 0.0f;
    plain.density_dissipation = plain.cooling = 0.0f;
    plain.pressure_iterations = 56u;
    plain.vorticity = 0.0f;
    memcpy(&confined, &plain, sizeof confined);
    confined.vorticity = 3.0f;
    for (uint32_t frame = 0u; frame < 4u; ++frame) {
        check(zfl_step2d(&plain, 0.04f) == ZFL_OK, "plain vortex step");
        check(zfl_step2d(&confined, 0.04f) == ZFL_OK, "confined vortex step");
    }
    plain_peak = zfl_peak_curl2d(&plain);
    confined_peak = zfl_peak_curl2d(&confined);
    printf("vorticity: plain=%g confined=%g\n",
           (double)plain_peak, (double)confined_peak);
    check(confined_peak > plain_peak * 1.001f,
          "confinement increases peak curl");
    check(finite2d(&plain) && finite2d(&confined), "vortices remain finite");
}

static void seed_3d(zfl_grid3d *g)
{
    for (uint32_t z = 3u; z < 12u; ++z)
        for (uint32_t y = 2u; y < 11u; ++y)
            for (uint32_t x = 3u; x < 12u; ++x) {
                float dx = (float)x - 7.0f;
                float dy = (float)y - 6.0f;
                float dz = (float)z - 7.0f;
                float r2 = dx * dx + dy * dy + dz * dz;
                uint32_t i = index3d(g, x, y, z);
                if (r2 < 16.0f) {
                    float falloff = 1.0f - r2 / 16.0f;
                    g->density[i] = falloff;
                    g->temperature[i] = 2.5f * falloff;
                    g->fuel[i] = 0.3f * falloff;
                    g->u[i] = -0.03f * dy;
                    g->v[i] = 0.02f * dx;
                    g->w[i] = 0.01f * dz;
                }
            }
}

static void test_3d(uint64_t *digest)
{
    static zfl_grid3d a, b;
    uint64_t initial;
    int identical = 1;
    int finite = 1;
    float u, v, w;
    check(zfl_init3d(&a, 16u, 16u, 16u) == ZFL_OK, "3d init");
    a.pressure_iterations = 28u;
    a.density[index3d(&a, 2u, 2u, 2u)] = 8.0f;
    a.u[index3d(&a, 2u, 2u, 2u)] = 1.0f;
    a.v[index3d(&a, 2u, 2u, 2u)] = 2.0f;
    a.w[index3d(&a, 2u, 2u, 2u)] = 3.0f;
    check(fabsf(zfl_sample_density3d(&a, 2.5f, 2.0f, 2.0f) - 4.0f) < 1.0e-6f,
          "trilinear density sample");
    zfl_sample_velocity3d(&a, 2.0f, 2.0f, 2.0f, &u, &v, &w);
    check(u == 1.0f && v == 2.0f && w == 3.0f, "trilinear velocity sample");
    seed_3d(&a);
    for (uint32_t z = 7u; z < 9u; ++z)
        for (uint32_t y = 4u; y < 7u; ++y)
            for (uint32_t x = 10u; x < 12u; ++x)
                check(zfl_set_solid3d(&a, x, y, z, 1) == ZFL_OK, "3d obstacle");
    memcpy(&b, &a, sizeof b);
    initial = zfl_digest3d(&a);
    for (uint32_t frame = 0u; frame < 12u; ++frame) {
        check(zfl_step3d(&a, 0.025f) == ZFL_OK, "3d first step");
        check(zfl_step3d(&b, 0.025f) == ZFL_OK, "3d second step");
        identical = identical && zfl_digest3d(&a) == zfl_digest3d(&b);
        finite = finite && finite3d(&a) && finite3d(&b);
    }
    *digest = zfl_digest3d(&a);
    check(identical, "3d digests match bit for bit at every step");
    check(*digest != initial, "3d state evolves");
    check(finite && isfinite(zfl_divergence3d(&a)), "3d flow remains finite");
    uint32_t i = index3d(&a, 10u, 5u, 9u);
    float div = a.u[i + 1] - a.u[i] + a.v[i + a.width] - a.v[i] +
                a.w[i + a.width * a.height] - a.w[i];
    check(a.w[i] == 0.0f && fabsf(div) < 1.0e-4f, "3d obstacle projection");
    check(zfl_init3d(&a, ZFL3D_MAX, ZFL3D_MAX, ZFL3D_MAX) == ZFL_OK,
          "maximum 3d grid initializes");
}

static void test_sampling_and_args(void)
{
    zfl_grid2d g;
    float u, v;
    check(zfl_init2d(NULL, 8u, 8u) == ZFL_ERR_ARGS, "null init");
    check(zfl_init2d(&g, ZFL2D_MAX + 1u, 8u) == ZFL_ERR_BOUNDS,
          "oversized grid rejected");
    check(zfl_init2d(&g, 4u, 4u) == ZFL_OK, "sampling init");
    g.density[index2d(&g, 1u, 1u)] = 1.0f;
    g.density[index2d(&g, 2u, 1u)] = 2.0f;
    g.u[index2d(&g, 1u, 1u)] = 2.0f;
    g.v[index2d(&g, 1u, 1u)] = 4.0f;
    check(fabsf(zfl_sample_density(&g, 1.5f, 1.0f) - 1.5f) < 1.0e-6f,
          "bilinear density sample");
    zfl_sample_velocity(&g, 1.0f, 1.0f, &u, &v);
    check(u == 2.0f && v == 4.0f, "bilinear velocity sample");
    check(zfl_step(&g, 0.0f) == ZFL_ERR_ARGS, "zero timestep rejected");
    check(zfl_set_solid2d(&g, 4u, 1u, 1) == ZFL_ERR_BOUNDS,
          "out of range obstacle rejected");
}

static void rejected2d(zfl_grid2d *g, float dt)
{
    zfl_grid2d before;
    memcpy(&before, g, sizeof before);
    check(zfl_step2d(g, dt) == ZFL_ERR_ARGS, "invalid 2d step rejected");
    check(memcmp(&before, g, sizeof before) == 0, "rejected 2d step is atomic");
}

static void rejected3d(zfl_grid3d *g)
{
    static zfl_grid3d before;
    memcpy(&before, g, sizeof before);
    check(zfl_step3d(g, 0.1f) == ZFL_ERR_ARGS, "invalid 3d step rejected");
    check(memcmp(&before, g, sizeof before) == 0, "rejected 3d step is atomic");
}

static void test_invalid_steps(void)
{
    zfl_grid2d a;
    static zfl_grid3d b;
    check(zfl_init2d(&a, 4u, 4u) == ZFL_OK, "invalid step 2d init");
    check(zfl_init3d(&b, 4u, 4u, 4u) == ZFL_OK, "invalid step 3d init");
    a.u[5] = b.w[21] = 1.0f;
    rejected2d(&a, NAN);
    a.pressure_iterations = b.pressure_iterations = 0u;
    rejected2d(&a, 0.1f);
    rejected3d(&b);
    a.pressure_iterations = b.pressure_iterations = 1u;
    a.density_dissipation = b.cooling = -0.1f;
    rejected2d(&a, 0.1f);
    rejected3d(&b);
    a.density_dissipation = b.cooling = 0.0f;
    a.buoyancy_beta = INFINITY;
    b.vorticity = NAN;
    rejected2d(&a, 0.1f);
    rejected3d(&b);
    a.buoyancy_beta = b.vorticity = 0.0f;
    a.temperature[5] = b.w[21] = NAN;
    rejected2d(&a, 0.1f);
    rejected3d(&b);
}

int main(void)
{
    uint64_t digest2d, digest3d;
    test_projection();
    test_hot_plume(&digest2d);
    test_obstacle();
    test_vorticity();
    test_3d(&digest3d);
    test_sampling_and_args();
    test_invalid_steps();
    printf("digest2d=%016" PRIx64 " digest3d=%016" PRIx64 "\n",
           digest2d, digest3d);
    printf("zfluid tests: %s (%d failures)\n",
           failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
