/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvl_internal.h"

static double phase_hg(double mu, double g)
{
    /* Equivalent to 1 + g*g - 2*g*mu, stable near either peak. */
    double magnitude = fabs(g);
    double residual = 1.0 - magnitude;
    double angle = g < 0 ? 1.0 + mu : 1.0 - mu;
    double base = residual * residual + 2.0 * magnitude * angle;
    return (residual * (1.0 + magnitude)) / (12.566370614359172954 * base * sqrt(base));
}

bool zvl_phase_hg(double cos_theta, double g, double *phase)
{
    if (!phase || !(cos_theta >= -1 && cos_theta <= 1) || !(g > -1 && g < 1)) {
        return false;
    }
    *phase = phase_hg(cos_theta, g);
    return true;
}

bool zvl_light_valid(zvl_light light)
{
    if (!zvl_rgba_valid((zvl_rgba){{light.rgb[0], light.rgb[1], light.rgb[2]}, 0}, 1)) {
        return false;
    }
    if (light.type == ZVL_DIRECTIONAL) {
        return zvl_unit(light.direction);
    }
    if (!zvl_position(light.position) || !isfinite(light.range) || light.range <= 0) {
        return false;
    }
    if (light.type == ZVL_POINT) {
        return true;
    }
    return light.type == ZVL_SPOT && zvl_unit(light.direction)
        && light.outer_cos >= -1 && light.inner_cos <= 1
        && light.outer_cos < light.inner_cos;
}

static double light_ray(const zvl_light *light, zvl_vec3 world,
                        zvl_vec3 *to_light, double *distance)
{
    if (light->type == ZVL_DIRECTIONAL) {
        *to_light = zvl_scale(light->direction, -1);
        *distance = INFINITY;
        return 1;
    }
    zvl_vec3 delta = zvl_sub(light->position, world);
    double d2 = zvl_dot(delta, delta);
    *distance = sqrt(d2);
    if (*distance == 0 || *distance >= light->range) {
        return 0;
    }
    *to_light = zvl_scale(delta, 1.0 / *distance);
    double radius_fraction = *distance / light->range;
    double fade = 1.0 - radius_fraction * radius_fraction;
    double attenuation = fade * fade / (1.0 + d2);
    if (light->type == ZVL_SPOT) {
        double cone = -zvl_dot(*to_light, light->direction);
        double t = zvl_clamp((cone - light->outer_cos)
                             / ((double)light->inner_cos - light->outer_cos), 0, 1);
        attenuation *= t * t * (3.0 - 2.0 * t);
    }
    return attenuation;
}

bool zvl_lighting(const zvl_scene *scene, const zvl_grid *grid, zvl_vec3 world,
                  zvl_wide_rgba medium, zvl_rgba *cell)
{
    zvl_vec3 ray = zvl_sub(world, grid->origin);
    double length = sqrt(zvl_dot(ray, ray));
    if (length == 0) {
        return false;
    }
    ray = zvl_scale(ray, 1.0 / length);
    zvl_wide_rgba sum = {.a = medium.a};
    for (size_t i = 0; i < scene->light_count; ++i) {
        const zvl_light *light = &scene->lights[i];
        zvl_vec3 to_light;
        double distance;
        double strength = light_ray(light, world, &to_light, &distance);
        if (strength == 0) {
            continue;
        }
        if (scene->visibility) {
            float visibility = scene->visibility(scene->visibility_user, i, world,
                                                 to_light, distance);
            if (!(visibility >= 0 && visibility <= 1)) {
                return false;
            }
            strength *= visibility;
        }
        double mu = zvl_clamp(zvl_dot(to_light, ray), -1, 1);
        strength *= phase_hg(mu, scene->anisotropy);
        for (size_t c = 0; c < 3; ++c) {
            sum.rgb[c] += medium.rgb[c] * light->rgb[c] * strength;
        }
    }
    return zvl_pack(sum, cell);
}
