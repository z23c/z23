/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

zab_asset_id zab_content_digest(const uint8_t *bytes, size_t length)
{
    zab_asset_id id = {0};
    (void)zab_sha3_256(bytes, length, id.bytes);
    return id;
}

bool zab_registry_init(zab_registry *registry, zab_template *templates, uint32_t capacity)
{
    if (!registry || !templates || !capacity)
        return false;
    size_t bytes = (size_t)capacity * sizeof *templates;
    if (bytes / capacity != sizeof *templates)
        return false;
    memset(templates, 0, bytes);
    *registry = (zab_registry){templates, capacity, 0};
    return true;
}

const zab_template *zab_registry_get(const zab_registry *registry, zab_asset_id id)
{
    if (!registry || !registry->templates)
        return NULL;
    for (uint32_t i = 0; i < registry->capacity; ++i)
        if (registry->templates[i].used &&
            !memcmp(registry->templates[i].digest.bytes, id.bytes, sizeof id.bytes))
            return registry->templates + i;
    return NULL;
}

uint32_t zab_registry_refcount(const zab_registry *registry, zab_asset_id id)
{
    const zab_template *asset = zab_registry_get(registry, id);
    return asset ? asset->refcount : 0;
}

bool zab_import_scratch_init(zab_import_scratch *scratch, uint8_t *texture_scratch,
                             size_t texture_scratch_capacity)
{
    if (!scratch || (texture_scratch_capacity && !texture_scratch))
        return false;
    memset(scratch, 0, sizeof *scratch);
    scratch->texture_scratch = texture_scratch;
    scratch->texture_scratch_capacity = texture_scratch_capacity;
    scratch->magic = ZAB_SCRATCH_MAGIC;
    return true;
}

static struct zassetio_gltf_limits scratch_limits(void)
{
    return (struct zassetio_gltf_limits){
        .tokens = ZAB_MAX_JSON_TOKENS, .views = ZAB_MAX_VIEWS,
        .accessors = ZAB_MAX_ACCESSORS, .meshes = ZAB_MAX_MESHES,
        .primitives = ZAB_MAX_PRIMITIVES, .targets = ZAB_MAX_TARGETS,
        .materials = ZAB_MAX_MATERIALS, .nodes = ZAB_MAX_NODES,
        .skins = ZAB_MAX_SKINS, .joints = ZAB_MAX_JOINTS,
        .animations = ZAB_MAX_CLIPS, .samplers = ZAB_MAX_SAMPLERS,
        .channels = ZAB_MAX_TRACKS, .images = ZAB_MAX_IMAGES,
        .textures = ZAB_MAX_IMAGES, .weights = ZAB_MAX_WEIGHTS};
}

static void bind_scratch(zab_import_scratch *s)
{
    s->scene = (struct zassetio_gltf_scene){0};
    struct zassetio_gltf_buffers buffers = {
        .tokens = s->tokens, .views = s->views, .accessors = s->accessors,
        .meshes = s->meshes, .primitives = s->primitives, .targets = s->targets,
        .materials = s->materials, .nodes = s->nodes, .skins = s->skins,
        .joints = s->joints, .animations = s->animations, .samplers = s->samplers,
        .channels = s->channels, .images = s->images, .textures = s->textures,
        .weights = s->weights};
    struct zassetio_gltf_limits limits = scratch_limits();
    s->scene.data = buffers;
    s->scene.count = limits;
}

static bool parse(zab_import_scratch *scratch, const uint8_t *bytes, size_t length)
{
    struct zassetio_glb_view view;
    if (!zassetio_glb_unpack(bytes, length, &view))
        return false;
    struct zassetio_gltf_limits limits = scratch_limits();
    struct zassetio_gltf_buffers buffers = scratch->scene.data;
    return zassetio_parse_gltf(&view, &limits, &buffers, &scratch->scene);
}

static zab_template *unused_template(zab_registry *registry)
{
    for (uint32_t i = 0; i < registry->capacity; ++i)
        if (!registry->templates[i].used)
            return registry->templates + i;
    return NULL;
}

bool zab_import_glb(zab_registry *registry, const uint8_t *bytes, size_t length,
                    zab_import_scratch *scratch, zab_asset_id *out)
{
    if (out)
        *out = (zab_asset_id){0};
    if (!registry || !registry->templates || !scratch || !out ||
        scratch->magic != ZAB_SCRATCH_MAGIC)
        return false;
    bind_scratch(scratch);
    if (!parse(scratch, bytes, length))
        return false;
    zab_asset_id id = zab_content_digest(bytes, length);
    const zab_template *cached = zab_registry_get(registry, id);
    if (cached) {
        *out = id;
        return true;
    }
    zab_template *asset = unused_template(registry);
    if (!asset)
        return false;
    memset(asset, 0, sizeof *asset);
    if (!zab_import_geometry(asset, &scratch->scene, scratch) ||
        !zab_import_textures(asset, &scratch->scene, scratch) ||
        !zab_import_animations(asset, &scratch->scene, scratch))
        return false;
    asset->digest = id;
    asset->used = true;
    ++registry->count;
    *out = id;
    return true;
}
