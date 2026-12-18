/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

bool zme_ready(const zme_session *session)
{
    return session && session->initialized;
}

const zme_state *zme_committed(const zme_session *session)
{
    return zme_ready(session) ? &session->history[session->cursor] : NULL;
}

const zme_state *zme_staged(const zme_session *session)
{
    return zme_ready(session) ? &session->staged : NULL;
}

const zme_preview *zme_viewport(const zme_session *session)
{
    return zme_ready(session) ? &session->viewport : NULL;
}

static bool material_valid(const zme_material *material)
{
    return zmat_pbr_validate(&material->pbr) &&
           material->pbr.roughness >= ZME_ROUGHNESS_MIN &&
           material->ior >= 1.0f && material->ior <= 3.0f &&
           material->clearcoat >= 0.0f && material->clearcoat <= 1.0f;
}

static bool preset_material(zmat_preset preset, zme_material *material)
{
    *material = (zme_material){.ior = 1.5f};
    if (!zmat_pbr_preset(preset, &material->pbr))
        return false;
    if (material->pbr.roughness < ZME_ROUGHNESS_MIN)
        material->pbr.roughness = ZME_ROUGHNESS_MIN;
    return true;
}

zme_status zme_init(zme_session *session, const zme_material *material)
{
    if (!session || !material)
        return ZME_ARGUMENT;
    if (!material_valid(material))
        return ZME_RANGE;
    zme_state initial = {.material = *material};
    memset(initial.inputs, ZME_DISCONNECTED, sizeof initial.inputs);
    memset(initial.channels, ZME_DISCONNECTED, sizeof initial.channels);
    zme_preview preview;
    if (!zme_render(&initial, &preview))
        return ZME_RANGE;
    *session = (zme_session){
        .staged = initial, .viewport = preview, .history = {initial},
        .initialized = true
    };
    return ZME_OK;
}

zme_status zme_init_preset(zme_session *session, zmat_preset preset)
{
    zme_material material;
    if (!session)
        return ZME_ARGUMENT;
    if (!preset_material(preset, &material))
        return ZME_RANGE;
    return zme_init(session, &material);
}

zme_status zme_publish_stage(zme_session *session, const zme_state *state)
{
    zme_preview preview;
    if (!zme_render(state, &preview))
        return ZME_RANGE;
    session->staged = *state;
    session->viewport = preview;
    return ZME_OK;
}

zme_status zme_stage_material(zme_session *session, const zme_material *material)
{
    if (!zme_ready(session) || !material)
        return ZME_ARGUMENT;
    if (!material_valid(material))
        return ZME_RANGE;
    zme_state state = session->staged;
    state.material = *material;
    return zme_publish_stage(session, &state);
}

zme_status zme_stage_preset(zme_session *session, zmat_preset preset)
{
    zme_material material;
    if (!zme_ready(session))
        return ZME_ARGUMENT;
    if (!preset_material(preset, &material))
        return ZME_RANGE;
    return zme_stage_material(session, &material);
}

zme_status zme_stage_scalar(zme_session *session, zme_field field, float value)
{
    if (!zme_ready(session))
        return ZME_ARGUMENT;
    zme_material material = session->staged.material;
    switch (field) {
    case ZME_METALLIC: material.pbr.metallic = value; break;
    case ZME_ROUGHNESS: material.pbr.roughness = value; break;
    case ZME_REFLECTANCE: material.pbr.reflectance = value; break;
    case ZME_NORMAL_SCALE: material.pbr.normal_scale = value; break;
    case ZME_AO_STRENGTH: material.pbr.ao_strength = value; break;
    case ZME_IOR: material.ior = value; break;
    case ZME_CLEARCOAT: material.clearcoat = value; break;
    default: return ZME_TYPE;
    }
    return zme_stage_material(session, &material);
}

bool zme_unit_rgb(zrc_vec3 color)
{
    return color.x >= 0.0 && color.x <= 1.0 &&
           color.y >= 0.0 && color.y <= 1.0 &&
           color.z >= 0.0 && color.z <= 1.0;
}

static bool linear_channel(double value)
{
    return value >= -32 * DBL_EPSILON && value <= 1.0 + 32 * DBL_EPSILON;
}

static float clamp_channel(double value)
{
    return (float)fmin(1.0, fmax(0.0, value));
}

zme_status zme_stage_color(zme_session *session, zme_field field,
                           zrc_space space, zrc_vec3 rgb)
{
    if (!zme_ready(session))
        return ZME_ARGUMENT;
    if (field != ZME_ALBEDO && field != ZME_EMISSIVE)
        return ZME_TYPE;
    zrc_vec3 linear;
    if (!zme_unit_rgb(rgb) || !zrc_convert(space, ZRC_REC709, rgb, &linear))
        return ZME_RANGE;
    if (!linear_channel(linear.x) || !linear_channel(linear.y) || !linear_channel(linear.z))
        return ZME_RANGE;
    zme_material material = session->staged.material;
    float *target = field == ZME_ALBEDO ? material.pbr.base_color : material.pbr.emissive;
    target[0] = clamp_channel(linear.x);
    target[1] = clamp_channel(linear.y);
    target[2] = clamp_channel(linear.z);
    return zme_stage_material(session, &material);
}

static double render_albedo(float channel)
{
    /* Match the render profile's decimal endpoints to the material precision. */
    if (channel == 0.02f)
        return 0.02;
    if (channel == 0.98f)
        return 0.98;
    return channel;
}

uint32_t zme_warnings(const zme_material *material)
{
    const zmat_pbr *p = &material->pbr;
    zrc_material surface = {
        .albedo = {render_albedo(p->base_color[0]), render_albedo(p->base_color[1]),
                   render_albedo(p->base_color[2])},
        .normal = {0, 0, 1}, .emissive = {p->emissive[0], p->emissive[1], p->emissive[2]},
        .roughness = p->roughness == ZME_ROUGHNESS_MIN ? 0.04 : p->roughness,
        .metallic = p->metallic, .ao = p->ao_strength
    };
    zrc_vec3 a = surface.albedo;
    double luminance = 0.2126 * a.x + 0.7152 * a.y + 0.0722 * a.z;
    uint32_t warnings = zrc_material_valid(&surface) ? 0 : ZME_WARN_RENDER_ALBEDO;
    if (p->metallic == 0.0f && (luminance < 0.02f || luminance > 0.90f))
        warnings |= ZME_WARN_DIELECTRIC_LUMINANCE;
    return warnings;
}
