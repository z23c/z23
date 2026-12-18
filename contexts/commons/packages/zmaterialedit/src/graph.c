/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool has_node(const zme_state *state, unsigned id)
{
    return id > 0 && id <= ZME_MAX_NODES && state->nodes[id - 1].kind != ZME_UNUSED;
}

static bool node_valid(const zme_node *node)
{
    return (node->kind == ZME_SCALAR || node->kind == ZME_RGB) &&
           node->cells >= 1 && node->cells <= ZME_SIDE &&
           zme_unit_rgb(node->even) && zme_unit_rgb(node->odd);
}

zme_status zme_add_node(zme_session *session, const zme_node *node, unsigned *id)
{
    if (!zme_ready(session) || !node || !id)
        return ZME_ARGUMENT;
    if (!node_valid(node))
        return ZME_RANGE;
    zme_state state = session->staged;
    for (unsigned i = 0; i < ZME_MAX_NODES; ++i) {
        if (state.nodes[i].kind != ZME_UNUSED)
            continue;
        state.nodes[i] = *node;
        zme_status status = zme_publish_stage(session, &state);
        if (status == ZME_OK)
            *id = i + 1;
        return status;
    }
    return ZME_CAPACITY;
}

zme_status zme_update_node(zme_session *session, unsigned id, const zme_node *node)
{
    if (!zme_ready(session) || !node || !has_node(&session->staged, id))
        return ZME_ARGUMENT;
    if (!node_valid(node))
        return ZME_RANGE;
    zme_state state = session->staged;
    if (node->kind != state.nodes[id - 1].kind)
        return ZME_TYPE;
    state.nodes[id - 1] = *node;
    return zme_publish_stage(session, &state);
}

zme_status zme_remove_node(zme_session *session, unsigned id)
{
    if (!zme_ready(session) || !has_node(&session->staged, id))
        return ZME_ARGUMENT;
    zme_state state = session->staged;
    state.nodes[id - 1] = (zme_node){0};
    state.slots[id - 1] = (zme_texture_slot){0};
    state.inputs[id - 1] = ZME_DISCONNECTED;
    for (unsigned i = 0; i < ZME_MAX_NODES; ++i)
        if (state.inputs[i] == id)
            state.inputs[i] = ZME_DISCONNECTED;
    for (unsigned i = 0; i < ZME_CHANNEL_COUNT; ++i)
        if (state.channels[i] == id)
            state.channels[i] = ZME_DISCONNECTED;
    return zme_publish_stage(session, &state);
}

static bool depends_on(const zme_state *state, unsigned source, unsigned target,
                       uint32_t *visited)
{
    if (source == ZME_DISCONNECTED)
        return false;
    if (source == target)
        return true;
    uint32_t bit = UINT32_C(1) << source;
    if (*visited & bit)
        return false;
    *visited |= bit;
    /* Only roughness feeds back out of the material as a scalar output. */
    if (source != ZME_MATERIAL)
        return depends_on(state, state->inputs[source - 1], target, visited);
    return depends_on(state, state->channels[ZME_ROUGHNESS], target, visited);
}

static zme_kind channel_kind(zme_field field)
{
    return field == ZME_ALBEDO || field == ZME_EMISSIVE ? ZME_RGB : ZME_SCALAR;
}

static zme_kind source_kind(const zme_state *state, unsigned source)
{
    return source == ZME_MATERIAL ? ZME_SCALAR : state->nodes[source - 1].kind;
}

zme_status zme_connect(zme_session *session, unsigned source, unsigned target,
                       zme_field field)
{
    if (!zme_ready(session))
        return ZME_ARGUMENT;
    zme_state state = session->staged;
    if (target == ZME_MATERIAL ? (unsigned)field >= ZME_CHANNEL_COUNT :
        !has_node(&state, target))
        return ZME_ARGUMENT;
    if (source != ZME_DISCONNECTED) {
        if (source != ZME_MATERIAL && !has_node(&state, source))
            return ZME_ARGUMENT;
        zme_kind kind = target == ZME_MATERIAL ? channel_kind(field) :
                                               state.nodes[target - 1].kind;
        if (source_kind(&state, source) != kind)
            return ZME_TYPE;
        uint32_t visited = 0;
        if ((target != ZME_MATERIAL || field == ZME_ROUGHNESS) &&
            depends_on(&state, source, target, &visited))
            return ZME_CYCLE;
    }
    uint8_t *input = target == ZME_MATERIAL ? &state.channels[field] :
                                             &state.inputs[target - 1];
    *input = (uint8_t)source;
    return zme_publish_stage(session, &state);
}

zme_status zme_bind_texture(zme_session *session, unsigned id,
                            const struct zshader_module *modules, size_t count,
                            uint32_t set, uint32_t binding,
                            enum zshader_descriptor_type type)
{
    if (!zme_ready(session) || !modules || !has_node(&session->staged, id))
        return ZME_ARGUMENT;
    zme_texture_slot slot = {.bound = true, .set = set, .binding = binding, .type = type};
    zme_status status = zme_find_slot(modules, count, slot);
    if (status != ZME_OK)
        return status;
    zme_state state = session->staged;
    for (unsigned i = 0; i < ZME_MAX_NODES; ++i) {
        zme_texture_slot other = state.slots[i];
        if (i + 1 != id && other.bound && other.set == set && other.binding == binding)
            return ZME_BINDING;
    }
    state.slots[id - 1] = slot;
    return zme_publish_stage(session, &state);
}

zme_status zme_unbind_texture(zme_session *session, unsigned id)
{
    if (!zme_ready(session) || !has_node(&session->staged, id))
        return ZME_ARGUMENT;
    zme_state state = session->staged;
    state.slots[id - 1] = (zme_texture_slot){0};
    return zme_publish_stage(session, &state);
}

static float modulate_roughness(float roughness, double factor)
{
    return ZME_ROUGHNESS_MIN + (roughness - ZME_ROUGHNESS_MIN) * (float)factor;
}

typedef struct {
    zrc_vec3 values[ZME_MAX_NODES + 1];
    uint32_t evaluated;
    unsigned x, y;
} sample_cache;

static zrc_vec3 evaluate(const zme_state *state, unsigned source, sample_cache *cache);

static zrc_vec3 checker(const zme_state *state, unsigned index, sample_cache *cache)
{
    const zme_node *node = &state->nodes[index];
    unsigned u = cache->x * node->cells / ZME_SIDE;
    unsigned v = cache->y * node->cells / ZME_SIDE;
    zrc_vec3 color = (u + v) % 2 ? node->odd : node->even;
    if (node->kind == ZME_SCALAR)
        color.y = color.z = color.x;
    zrc_vec3 input = evaluate(state, state->inputs[index], cache);
    return (zrc_vec3){color.x * input.x, color.y * input.y, color.z * input.z};
}

static zrc_vec3 material_output(const zme_state *state, sample_cache *cache)
{
    zrc_vec3 factor = evaluate(state, state->channels[ZME_ROUGHNESS], cache);
    float value = modulate_roughness(state->material.pbr.roughness, factor.x);
    return (zrc_vec3){value, value, value};
}

static zrc_vec3 evaluate(const zme_state *state, unsigned source, sample_cache *cache)
{
    if (source == ZME_DISCONNECTED)
        return (zrc_vec3){1, 1, 1};
    uint32_t bit = UINT32_C(1) << source;
    if (!(cache->evaluated & bit)) {
        cache->values[source] = source == ZME_MATERIAL ? material_output(state, cache) :
                                                        checker(state, source - 1, cache);
        cache->evaluated |= bit;
    }
    return cache->values[source];
}

static void modulate_color(float *color, zrc_vec3 factor)
{
    color[0] *= (float)factor.x;
    color[1] *= (float)factor.y;
    color[2] *= (float)factor.z;
}

static void modulate(zme_material *m, zme_field field, zrc_vec3 f)
{
    switch (field) {
    case ZME_ALBEDO: modulate_color(m->pbr.base_color, f); break;
    case ZME_EMISSIVE: modulate_color(m->pbr.emissive, f); break;
    case ZME_METALLIC: m->pbr.metallic *= (float)f.x; break;
    case ZME_ROUGHNESS: m->pbr.roughness = modulate_roughness(m->pbr.roughness, f.x); break;
    case ZME_REFLECTANCE: m->pbr.reflectance *= (float)f.x; break;
    case ZME_NORMAL_SCALE: m->pbr.normal_scale *= (float)f.x; break;
    case ZME_AO_STRENGTH: m->pbr.ao_strength *= (float)f.x; break;
    case ZME_IOR: m->ior = 1.0f + (m->ior - 1.0f) * (float)f.x; break;
    case ZME_CLEARCOAT: m->clearcoat *= (float)f.x; break;
    default: break;
    }
}

zme_material zme_sample(const zme_state *state, unsigned x, unsigned y)
{
    zme_material material = state->material;
    sample_cache cache = {.x = x, .y = y};
    for (unsigned field = 0; field < ZME_CHANNEL_COUNT; ++field) {
        unsigned source = state->channels[field];
        if (source != ZME_DISCONNECTED)
            modulate(&material, (zme_field)field, evaluate(state, source, &cache));
    }
    return material;
}
