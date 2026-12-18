// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static bool occluder_valid(const zlb_occluder *o)
{
    return zlb_vec_valid(o->a) && zlb_vec_valid(o->b) &&
           zlb_between(o->radius, 1e-6f, ZLB_LIMIT) &&
           zlb_between(o->softness, 0, ZLB_LIMIT) && zlb_between(o->opacity, 0, 1);
}

static double axis_parameter(double numerator, double squared_length)
{
    return squared_length > 0 ? fmin(fmax(numerator / squared_length, 0), 1) : 0;
}

static double dot3(const double a[3], const double b[3])
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static float shadow_distance(const zlb_occluder *o, zlb_vec3 point,
                             zlb_vec3 direction, float length)
{
    double axis[3], offset[3], ray[3], axis_cross[3], offset_cross[3];
    for (size_t i = 0; i < 3; i++) {
        axis[i] = (double)o->b.v[i] - o->a.v[i];
        offset[i] = (double)o->a.v[i] - point.v[i];
        ray[i] = direction.v[i];
    }
    // Cross products retain the perpendicular component of near-parallel segments.
    for (size_t i = 0; i < 3; i++) {
        size_t j = (i + 1) % 3, k = (i + 2) % 3;
        axis_cross[i] = axis[j] * ray[k] - axis[k] * ray[j];
        offset_cross[i] = offset[j] * ray[k] - offset[k] * ray[j];
    }
    double s = axis_parameter(-dot3(offset_cross, axis_cross), dot3(axis_cross, axis_cross));
    double projection = dot3(axis, ray);
    double t = (dot3(offset, ray) + s * projection) / dot3(ray, ray);
    if (t < 0 || t > length) {
        t = fmin(fmax(t, 0), length);
        s = axis_parameter(t * projection - dot3(offset, axis), dot3(axis, axis));
    }
    double separation[3];
    for (size_t i = 0; i < 3; i++)
        separation[i] = offset[i] + s * axis[i] - t * ray[i];
    return (float)sqrt(dot3(separation, separation));
}

static float ray_visibility(const zlb_world *world, zlb_vec3 point,
                            zlb_vec3 direction, float distance)
{
    float visibility = 1;
    for (size_t i = 0; i < world->occluder_count; i++) {
        const zlb_occluder *o = &world->occluders[i];
        float separation = shadow_distance(o, point, direction, distance);
        float penumbra = (separation - o->radius) / fmaxf(o->softness, 1e-12f);
        visibility *= 1 - o->opacity * (1 - zlb_smooth(penumbra));
    }
    return visibility;
}

static bool light_ray(const zlb_light *light, zlb_vec3 point, zlb_vec3 *ray,
                      float *distance, float *attenuation)
{
    if (!zlb_rgb_valid(light->intensity))
        return false;
    *attenuation = 1;
    if (light->kind == ZLB_DIRECTIONAL) {
        *ray = zlb_scale(light->direction, -1);
        *distance = FLT_MAX;
        return zlb_vec_valid(*ray) && zlb_unit(ray);
    }
    if (!zlb_vec_valid(light->position) || !zlb_between(light->range, 1e-6f, ZLB_LIMIT) ||
        !zlb_between(light->source_radius, 1e-6f, light->range))
        return false;
    *ray = zlb_sub(light->position, point);
    *distance = sqrtf(zlb_dot(*ray, *ray));
    float relative = fminf(*distance / light->range, 1);
    float relative2 = relative * relative;
    float window = fmaxf(0, 1 - relative2 * relative2);
    float near = fmaxf(*distance, light->source_radius);
    *attenuation = window * window / (near * near);
    if (*distance > 0)
        *ray = zlb_scale(*ray, 1 / *distance);
    return true;
}

static bool cone(const zlb_light *light, zlb_vec3 ray, float *factor)
{
    *factor = 1;
    switch (light->kind) {
    case ZLB_DIRECTIONAL:
    case ZLB_POINT:
        return true;
    case ZLB_SPOT: {
        zlb_vec3 forward = light->direction;
        if (!zlb_vec_valid(forward) || !zlb_unit(&forward) ||
            !zlb_between(light->inner_cos, -1, 1) ||
            !zlb_between(light->outer_cos, -1, light->inner_cos) ||
            light->inner_cos == light->outer_cos)
            return false;
        float cosine = -zlb_dot(forward, ray);
        *factor = zlb_smooth((cosine - light->outer_cos) / (light->inner_cos - light->outer_cos));
        return true;
    }
    }
    return false;
}

static bool direct_light(const zlb_world *world, const zlb_surface *s, size_t index, zlb_rgb *out)
{
    const zlb_light *light = &world->lights[index];
    zlb_vec3 ray;
    float distance, attenuation, angular;
    if (!light_ray(light, s->position, &ray, &distance, &attenuation) ||
        !cone(light, ray, &angular))
        return false;
    float energy = attenuation * angular * fmaxf(zlb_dot(s->normal, ray), 0);
    if (energy == 0)
        return true;
    float shadow = 1;
    if (world->shadow) {
        shadow = world->shadow(world->shadow_user, index, s->position, ray, distance);
        if (!zlb_between(shadow, 0, 1))
            return false;
    }
    if (shadow > 0)
        shadow *= ray_visibility(world, s->position, ray, distance);
    *out = zlb_add(*out, zlb_scale(light->intensity, energy * shadow));
    return true;
}

bool zlb_direct(const zlb_world *world, const zlb_surface *surface, zlb_rgb *out)
{
    *out = ZLB_ZERO;
    for (size_t i = 0; i < world->light_count; i++)
        if (!direct_light(world, surface, i, out))
            return false;
    return true;
}

bool zlb_ambient(const zlb_world *world, const zlb_surface *s, zlb_lighting *out)
{
    out->ambient_visibility = 1;
    out->bounce_visibility = 1;
    for (size_t i = 0; i < world->occluder_count; i++) {
        const zlb_occluder *o = &world->occluders[i];
        if (!occluder_valid(o))
            return false;
        zlb_vec3 a = zlb_sub(o->a, s->position), b = zlb_sub(o->b, s->position);
        if (fmaxf(zlb_dot(s->normal, a), zlb_dot(s->normal, b)) <= -o->radius)
            continue;
        zlb_vec3 axis = zlb_sub(b, a);
        float s_axis = (float)axis_parameter(-zlb_dot(a, axis), zlb_dot(axis, axis));
        zlb_vec3 closest = zlb_add(a, zlb_scale(axis, s_axis));
        float relative = sqrtf(zlb_dot(closest, closest)) / o->radius;
        out->ambient_visibility *= 1 - o->opacity * (1 - zlb_smooth(relative / 3));
        out->bounce_visibility *= 1 - o->opacity * (1 - zlb_smooth(relative / 6));
    }
    return true;
}

static bool reflection_valid(const zlb_reflection *probe)
{
    if (!probe->sample || !probe->mip_count || !zlb_between(probe->fade, 1e-6f, ZLB_LIMIT) ||
        !zlb_vec_valid(probe->min) || !zlb_vec_valid(probe->max) || !zlb_vec_valid(probe->capture))
        return false;
    for (size_t i = 0; i < 3; i++)
        if (probe->capture.v[i] - probe->min.v[i] < 1e-6f ||
            probe->max.v[i] - probe->capture.v[i] < 1e-6f)
            return false;
    return true;
}

static float blend_weight(const zlb_reflection *probe, zlb_vec3 point)
{
    float edge = FLT_MAX;
    for (size_t i = 0; i < 3; i++) {
        edge = fminf(edge, point.v[i] - probe->min.v[i]);
        edge = fminf(edge, probe->max.v[i] - point.v[i]);
    }
    return zlb_smooth(edge / probe->fade);
}

static zlb_vec3 box_direction(const zlb_reflection *probe, zlb_vec3 point, zlb_vec3 ray)
{
    float exit = FLT_MAX;
    for (size_t i = 0; i < 3; i++) {
        float direction = ray.v[i];
        if (fabsf(direction) < 1e-12f)
            continue;
        float face = direction > 0 ? probe->max.v[i] : probe->min.v[i];
        exit = fminf(exit, (face - point.v[i]) / direction);
    }
    return zlb_add(zlb_sub(point, probe->capture), zlb_scale(ray, exit));
}

bool zlb_specular(const zlb_world *world, const zlb_surface *s, zlb_rgb *out)
{
    *out = ZLB_ZERO;
    float sum = 0;
    float facing = zlb_dot(s->normal, s->to_view);
    zlb_vec3 ray = zlb_sub(zlb_scale(s->normal, 2 * facing), s->to_view);
    for (size_t i = 0; i < world->reflection_count; i++) {
        const zlb_reflection *probe = &world->reflections[i];
        if (!reflection_valid(probe))
            return false;
        float weight = blend_weight(probe, s->position);
        if (weight == 0 || facing <= 0)
            continue;
        zlb_vec3 direction = box_direction(probe, s->position, ray);
        if (!zlb_unit(&direction))
            return false;
        float mip = s->roughness * (float)(probe->mip_count - 1);
        zlb_rgb sample = probe->sample(probe->user, direction, mip);
        if (!zlb_rgb_valid(sample))
            return false;
        *out = zlb_add(*out, zlb_scale(sample, weight));
        sum += weight;
    }
    *out = zlb_scale(*out, 1 / fmaxf(1, sum));
    return true;
}
