// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static bool world_valid(const zlb_world *world)
{
    return world && zlb_span(world->lights, world->light_count, ZLB_MAX_LIGHTS) &&
           zlb_span(world->occluders, world->occluder_count, ZLB_MAX_OCCLUDERS) &&
           zlb_span(world->reflections, world->reflection_count, ZLB_MAX_REFLECTIONS) &&
           zlb_apertures_valid(world->apertures);
}

static bool surface_valid(zlb_surface *s)
{
    return zlb_vec_valid(s->position) && zlb_vec_valid(s->normal) && zlb_unit(&s->normal) &&
           zlb_vec_valid(s->to_view) && zlb_unit(&s->to_view) &&
           zlb_rgb_valid(s->lightmap) && zlb_rgb_valid(s->lightmap_bounce) &&
           zlb_between(s->lightmap_mix, 0, 1) && zlb_between(s->roughness, 0, 1);
}

static bool indirect(const zlb_world *world, const zlb_surface *s, zlb_lighting *out)
{
    zlb_rgb probes, unused;
    float weight;
    if (!zlb_grid_sample(world, s, &probes) ||
        !zlb_aperture_sample(world->apertures, s->aperture_target, &unused, &weight))
        return false;
    zlb_rgb baked = zlb_add(s->lightmap, zlb_scale(s->lightmap_bounce, weight));
    zlb_rgb diffuse = zlb_add(zlb_scale(probes, 1 - s->lightmap_mix),
                              zlb_scale(baked, s->lightmap_mix));
    out->indirect = zlb_scale(diffuse, out->ambient_visibility * out->bounce_visibility);
    return true;
}

bool zlb_eval_surface(const zlb_world *world, const zlb_surface *surface, zlb_lighting *out)
{
    if (!out)
        return false;
    *out = (zlb_lighting){0};
    if (!surface || !world_valid(world))
        return false;
    zlb_surface sample = *surface;
    zlb_lighting result;
    if (!surface_valid(&sample) || !zlb_ambient(world, &sample, &result) ||
        !indirect(world, &sample, &result) || !zlb_direct(world, &sample, &result.direct) ||
        !zlb_specular(world, &sample, &result.specular))
        return false;
    *out = result;
    return true;
}
