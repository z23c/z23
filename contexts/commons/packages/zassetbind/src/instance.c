/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"
#include <stdio.h>

static bool set_integer(struct zscene *scene, zscene_node_t node,
                        const char *name, int64_t value)
{
    union zscene_prop_value property = {.i64 = value};
    return zscene_prop_set(scene, node, name, ZSCENE_PROP_I64, &property);
}

static bool create_root(zab_instance *instance, const zab_instance_desc *desc)
{
    instance->root = zscene_node_create(desc->scene, "zab_instance", desc->parent);
    if (!instance->root)
        return false;
    if (!zscene_node_set_local_trs(desc->scene, instance->root, desc->translation,
                                   desc->rotation, desc->scale))
        return false;
    int64_t digest;
    memcpy(&digest, &instance->asset->digest, sizeof digest);
    return set_integer(desc->scene, instance->root, "zab.asset", digest);
}

static bool create_asset_nodes(zab_instance *instance)
{
    zab_template *asset = instance->asset;
    for (uint32_t i = 0; i < asset->node_count; ++i) {
        char name[32];
        int length = snprintf(name, sizeof name, "node%u", i);
        if (length < 0 || (size_t)length >= sizeof name)
            return false;
        instance->nodes[i] = zscene_node_create(instance->scene, name, instance->root);
        if (!instance->nodes[i])
            return false;
        zab_node *source = asset->storage.nodes + i;
        instance->local[i] = source->local;
        float position[3], rotation[4], scale[3];
        memcpy(position, &source->local.t, sizeof position);
        memcpy(rotation, &source->local.r, sizeof rotation);
        memcpy(scale, &source->local.s, sizeof scale);
        if (!zscene_node_set_local_trs(instance->scene, instance->nodes[i],
                                       position, rotation, scale))
            return false;
        if (source->mesh != ZAB_NO_INDEX &&
            !set_integer(instance->scene, instance->nodes[i], "zab.mesh", source->mesh))
            return false;
    }
    return true;
}

static bool parent_asset_nodes(zab_instance *instance)
{
    for (uint32_t i = 0; i < instance->asset->node_count; ++i) {
        uint32_t parent = instance->asset->storage.nodes[i].parent;
        if (parent == ZAB_NO_INDEX)
            continue;
        if (parent >= instance->asset->node_count || !instance->nodes[parent] ||
            !zscene_node_reparent(instance->scene, instance->nodes[i],
                                  instance->nodes[parent]))
            return false;
    }
    return true;
}

static bool create_primitive_node(zab_instance *instance, uint32_t index)
{
    const zab_primitive *primitive = instance->asset->storage.primitives + index;
    if (primitive->node >= instance->asset->node_count)
        return false;
    char name[32];
    int length = snprintf(name, sizeof name, "primitive%u", index);
    if (length < 0 || (size_t)length >= sizeof name)
        return false;
    zscene_node_t node = zscene_node_create(instance->scene, name,
                                             instance->nodes[primitive->node]);
    if (!node || !set_integer(instance->scene, node, "zab.primitive", index))
        return false;
    int64_t material = primitive->material == ZAB_NO_INDEX ? -1 : (int64_t)primitive->material;
    int64_t skin = primitive->skin == ZAB_NO_INDEX ? -1 : (int64_t)primitive->skin;
    return set_integer(instance->scene, node, "zab.material", material) &&
           set_integer(instance->scene, node, "zab.skin", skin);
}

static bool create_primitive_nodes(zab_instance *instance)
{
    for (uint32_t i = 0; i < instance->asset->primitive_count; ++i)
        if (!create_primitive_node(instance, i))
            return false;
    return true;
}

static bool valid_desc(zab_registry *registry, zab_asset_id id,
                       const zab_instance_desc *desc, zab_instance *out)
{
    if (!registry || !desc || !desc->scene || !out)
        return false;
    const zab_template *asset = zab_registry_get(registry, id);
    if (!asset || (desc->clip != ZAB_NO_INDEX && desc->clip >= asset->clip_count) ||
        (desc->sample_mode != ZANIM_SAMPLE_CLAMP && desc->sample_mode != ZANIM_SAMPLE_LOOP) ||
        desc->vertex_capacity < asset->vertex_count)
        return false;
    return !asset->vertex_count || (desc->positions && desc->normals);
}

bool zab_instantiate(zab_registry *registry, zab_asset_id id,
                     const zab_instance_desc *desc, zab_instance *out)
{
    if (out)
        *out = (zab_instance){0};
    if (!valid_desc(registry, id, desc, out))
        return false;
    zab_template *asset = (zab_template *)zab_registry_get(registry, id);
    if (asset->refcount == UINT32_MAX)
        return false;
    *out = (zab_instance){.registry = registry, .asset = asset, .scene = desc->scene,
                          .positions = desc->positions, .normals = desc->normals,
                          .vertex_count = asset->vertex_count, .clip = desc->clip,
                          .time = desc->time, .sample_mode = desc->sample_mode};
    if (!create_root(out, desc) || !create_asset_nodes(out) ||
        !parent_asset_nodes(out) || !create_primitive_nodes(out)) {
        if (out->root)
            (void)zscene_node_destroy(out->scene, out->root);
        *out = (zab_instance){0};
        return false;
    }
    out->live = true;
    if (!zab_instance_evaluate(out, desc->time)) {
        (void)zscene_node_destroy(out->scene, out->root);
        *out = (zab_instance){0};
        return false;
    }
    ++asset->refcount;
    return true;
}

bool zab_instance_destroy(zab_instance *instance)
{
    if (!instance || !instance->live || !instance->asset || !instance->scene ||
        !instance->asset->refcount)
        return false;
    if (!zscene_node_destroy(instance->scene, instance->root))
        return false;
    --instance->asset->refcount;
    instance->live = false;
    instance->root = ZSCENE_NODE_NULL;
    instance->scene = NULL;
    return true;
}

const zab_template *zab_instance_asset(const zab_instance *instance)
{
    return instance && instance->live ? instance->asset : NULL;
}

zscene_node_t zab_instance_node(const zab_instance *instance, uint32_t asset_node)
{
    if (!instance || !instance->live || asset_node >= instance->asset->node_count)
        return ZSCENE_NODE_NULL;
    return instance->nodes[asset_node];
}
