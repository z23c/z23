// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "internal.h"

bool zlb_apertures_valid(const zlb_apertures *s)
{
    if (!s)
        return true;
    return zlb_span(s->open_ratios, s->aperture_count, ZLB_MAX_APERTURES) &&
           zlb_span(s->targets, s->target_count, ZLB_MAX_TARGETS) &&
           zlb_span(s->links, s->link_count, ZLB_MAX_TARGETS * ZLB_MAX_TARGET_LINKS) &&
           s->cursor <= s->target_count && s->pending <= s->target_count;
}

bool zlb_aperture_set(zlb_apertures *s, size_t aperture, float ratio)
{
    if (!s || !zlb_apertures_valid(s) || aperture >= s->aperture_count ||
        !zlb_between(ratio, 0, 1))
        return false;
    if (s->open_ratios[aperture] != ratio) {
        s->open_ratios[aperture] = ratio;
        s->pending = s->target_count;
    }
    return true;
}

static bool refresh(const zlb_apertures *s, zlb_aperture_target *target)
{
    if (target->link_count > ZLB_MAX_TARGET_LINKS || target->first_link > s->link_count ||
        target->link_count > s->link_count - target->first_link)
        return false;
    zlb_rgb irradiance = ZLB_ZERO;
    float weight = 0;
    for (size_t i = 0; i < target->link_count; i++) {
        const zlb_aperture_link *link = &s->links[target->first_link + i];
        if (link->aperture >= s->aperture_count || !zlb_rgb_valid(link->probe_irradiance) ||
            !zlb_between(link->lightmap_weight, 0, 1))
            return false;
        float ratio = s->open_ratios[link->aperture];
        if (!zlb_between(ratio, 0, 1))
            return false;
        irradiance = zlb_add(irradiance, zlb_scale(link->probe_irradiance, ratio));
        weight += link->lightmap_weight * ratio;
    }
    target->probe_irradiance = irradiance;
    target->lightmap_weight = fminf(weight, 1);
    return true;
}

bool zlb_aperture_step(zlb_apertures *s, size_t budget, size_t *updated)
{
    if (!updated)
        return false;
    *updated = 0;
    if (!s || !zlb_apertures_valid(s))
        return false;
    while (*updated < budget && s->pending) {
        size_t index = s->cursor == s->target_count ? 0 : s->cursor;
        if (!refresh(s, &s->targets[index]))
            return false;
        s->cursor = index + 1;
        s->pending--;
        (*updated)++;
    }
    return true;
}

bool zlb_aperture_sample(const zlb_apertures *s, uint32_t id, zlb_rgb *rgb, float *weight)
{
    *rgb = ZLB_ZERO;
    *weight = 0;
    if (!id)
        return true;
    if (!s || id > s->target_count)
        return false;
    const zlb_aperture_target *target = &s->targets[id - 1];
    if (!zlb_vec_between(target->probe_irradiance, 0, ZLB_LIMIT * ZLB_MAX_TARGET_LINKS) ||
        !zlb_between(target->lightmap_weight, 0, 1))
        return false;
    *rgb = target->probe_irradiance;
    *weight = target->lightmap_weight;
    return true;
}
