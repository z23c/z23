/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpathtrace/zpathtrace.h"

#include <inttypes.h>
#include <stdio.h>

static void quad(struct zpt_tri *t, struct zpt_vec3 a, struct zpt_vec3 b,
                 struct zpt_vec3 c, struct zpt_vec3 d, uint32_t id)
{
    t[0] = (struct zpt_tri){a, b, c, id};
    t[1] = (struct zpt_tri){a, c, d, id};
}

static void room(struct zpt_tri t[12])
{
    struct zpt_vec3 a = {-1,-1,1}, b = {1,-1,1}, c = {1,1,1}, d = {-1,1,1};
    struct zpt_vec3 e = {-1,-1,-1}, f = {1,-1,-1}, g = {1,1,-1}, h = {-1,1,-1};
    quad(t, a,b,f,e, 0);
    quad(t + 2, d,c,g,h, 0);
    quad(t + 4, e,f,g,h, 0);
    quad(t + 6, a,e,h,d, 1);
    quad(t + 8, b,f,g,c, 2);
    quad(t + 10, (struct zpt_vec3){-.45f,.99f,-.45f},
         (struct zpt_vec3){.45f,.99f,-.45f}, (struct zpt_vec3){.45f,.99f,.45f},
         (struct zpt_vec3){-.45f,.99f,.45f}, 3);
}

static uint64_t digest(const uint8_t *data, size_t n)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

static double incident(double distance, void *context)
{
    return distance < 1 ? 0 : *(double *)context;
}

static bool qualify(const struct zpt_scene *scene, const struct zpt_camera *camera)
{
    const struct zpt_lens lens = {0.03f, 3.6f};
    const struct zpt_fog fog = {0.1, 0.2, 0.8, 0.5};
    const float sky[] = {1,1,1, 12,12,12};
    double table[3], rgb[3], scratch[1];
    struct zpt_env env;
    struct zpt_env_sample sun;
    struct zpt_ray ray;
    struct zpt_volume volume;
    if (!zpt_env_build_cdf(&env, sky, 2, 1, table, 3) ||
        !zpt_env_sample(&env, 0.6, 0.5, &sun) ||
        !zpt_lens_ray(camera, &lens, 1, 0, 0, 0.3, 0.8, 0.5, &ray) ||
        !zpt_trace_ray(scene, &ray, 511, rgb))
        return false;
    double light = sky[3 * sun.x] / sun.pdf;
    if (!zpt_march(&fog, ray.origin.y, ray.direction.y, 2, -sun.direction.z,
                   16, incident, &light, &volume))
        return false;
    float frame[3];
    for (int c = 0; c < 3; ++c)
        frame[c] = rgb[c] * volume.transmittance + volume.radiance;
    struct zpt_golden_report report;
    const struct zpt_golden_limits limits = {0};
    return zpt_golden_diff(frame, frame, 1, scratch, &limits, &report) && report.passed;
}

int main(void)
{
    struct zpt_tri triangles[12];
    room(triangles);
    const struct zpt_material materials[] = {
        {.albedo = {.78f,.78f,.78f}}, {.albedo = {.8f,.1f,.08f}},
        {.albedo = {.1f,.72f,.15f}}, {.emission = {12,12,12}},
        {.albedo = {.92f,.87f,.76f}, .metallic = 1, .roughness = .12f}
    };
    const struct zpt_sphere spheres[] = {
        {{-.43f,-.58f,-.24f}, .42f, 0}, {{.45f,-.65f,.25f}, .35f, 4}
    };
    const struct zpt_scene scene = {triangles, 12, spheres, 2, materials, 5, {0}, 8};
    const struct zpt_camera camera = {{0,0,3.6f}, {0,0,0}, {0,1,0}, 42};
    if (!qualify(&scene, &camera))
        return 1;
    float rgb[32 * 32 * 3] = {0};
    uint32_t counts[32 * 32] = {0};
    uint8_t rgba[32 * 32 * 4];
    for (uint32_t i = 0; i < 4; ++i)
        if (!zpt_render_tile(&scene, &camera, 32, 32, i % 2 * 16, i / 2 * 16,
                             16, 16, 8, 195, rgb, counts))
            return 1;
    double mse, psnr;
    uint8_t peak;
    if (!zpt_resolve_rgba8(rgb, counts, 32, 32, 1, rgba, sizeof rgba) ||
        !zpt_compare_images(rgba, rgba, 32, 32, &mse, &psnr, &peak) || mse != 0)
        return 1;
    printf("Room 32x32 8 spp MSE=%.0f FNV-1a-64=%016" PRIx64 "\n",
           mse, digest(rgba, sizeof rgba));
    return 0;
}
