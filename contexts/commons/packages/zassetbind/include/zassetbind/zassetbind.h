/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZASSETBIND_H
#define ZASSETBIND_H

#include "zanim/zanim.h"
#include "zassetio/zassetio.h"
#include "zktx2/zktx2.h"
#include "zmaterial/zmaterial.h"
#include "zpngdec/zpngdec.h"
#include "zscene/zscene.h"
#include "zskinmesh/zskinmesh.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZAB_NO_INDEX = UINT32_MAX,
    ZAB_MAX_VERTICES = 4096,
    ZAB_MAX_INDICES = 16384,
    ZAB_MAX_MESHES = 32,
    ZAB_MAX_PRIMITIVES = 64,
    ZAB_MAX_MATERIALS = 64,
    ZAB_MAX_NODES = 128,
    ZAB_MAX_SKINS = 8,
    ZAB_MAX_JOINTS = 64,
    ZAB_MAX_IMAGES = 32,
    ZAB_MAX_CLIPS = 16,
    ZAB_MAX_TRACKS = 256,
    ZAB_MAX_NODE_CHANNELS = 1024,
    ZAB_MAX_ANIMATION_KEYS = 16384,
    ZAB_MAX_ANIMATION_FLOATS = 65536,
    ZAB_MAX_CLIP_TIMES = 2048,
    ZAB_TEXTURE_BYTES = 4 * 1024 * 1024,
    ZAB_MAX_JSON_TOKENS = 8192,
    ZAB_MAX_VIEWS = 256,
    ZAB_MAX_ACCESSORS = 256,
    ZAB_MAX_TARGETS = 64,
    ZAB_MAX_SAMPLERS = 256,
    ZAB_MAX_WEIGHTS = 256
};

typedef struct {
    uint8_t bytes[32];
} zab_asset_id;

typedef enum {
    ZAB_TEXTURE_NONE = 0,
    ZAB_TEXTURE_RGBA8,
    ZAB_TEXTURE_KTX2
} zab_texture_kind;

typedef struct {
    uint32_t first_primitive, primitive_count;
} zab_mesh;

typedef struct {
    uint32_t node, material, skin;
    uint32_t first_vertex, vertex_count;
    uint32_t first_index, index_count;
} zab_primitive;

typedef struct {
    zmat_pbr pbr;
    uint32_t alpha_mode;
    float alpha_cutoff;
    bool double_sided;
    uint32_t base_color_image, metallic_roughness_image;
    uint32_t normal_image, occlusion_image, emissive_image;
} zab_material;

typedef struct {
    zab_texture_kind kind;
    uint32_t width, height;
    const uint8_t *bytes;
    size_t byte_count;
    zktx2_image container;
    zktx2_slice view;
} zab_texture;

typedef struct {
    uint32_t parent, mesh, skin;
    zanim_trs local;
} zab_node;

typedef struct {
    uint32_t node;
    zanim_trs inverse_bind;
} zab_joint;

typedef struct {
    uint32_t skeleton_node, first_joint, joint_count;
} zab_skin;

typedef struct {
    uint32_t node, path, interpolation, count;
    size_t first_time, first_value;
} zab_track;

typedef struct {
    uint32_t node;
    zanim_channel channel;
} zab_node_channel;

typedef struct {
    uint32_t first_track, track_count;
    uint32_t first_channel, channel_count;
    float start_time, end_time;
} zab_clip;

typedef struct {
    zsk_vec3 positions[ZAB_MAX_VERTICES];
    zsk_vec3 normals[ZAB_MAX_VERTICES];
    zsk_uv uvs[ZAB_MAX_VERTICES];
    zsk_influence influences[ZAB_MAX_VERTICES];
    uint32_t indices[ZAB_MAX_INDICES];
    zab_mesh meshes[ZAB_MAX_MESHES];
    zab_primitive primitives[ZAB_MAX_PRIMITIVES];
    zab_material materials[ZAB_MAX_MATERIALS];
    zab_texture textures[ZAB_MAX_IMAGES];
    zab_node nodes[ZAB_MAX_NODES];
    zab_joint joints[ZAB_MAX_JOINTS];
    zab_skin skins[ZAB_MAX_SKINS];
    zab_clip clips[ZAB_MAX_CLIPS];
    zab_track tracks[ZAB_MAX_TRACKS];
    zab_node_channel channels[ZAB_MAX_NODE_CHANNELS];
    zanim_key keys[ZAB_MAX_ANIMATION_KEYS];
    float animation_floats[ZAB_MAX_ANIMATION_FLOATS];
    uint8_t texture_bytes[ZAB_TEXTURE_BYTES];
} zab_template_storage;

typedef struct {
    zab_template_storage storage;
    zab_asset_id digest;
    uint32_t refcount;
    uint32_t vertex_count, index_count, mesh_count, primitive_count;
    uint32_t material_count, texture_count, node_count, joint_count;
    uint32_t skin_count, clip_count, track_count, channel_count;
    size_t key_used, animation_float_used, texture_byte_used;
    bool used;
} zab_template;

typedef struct {
    zab_template *templates;
    uint32_t capacity, count;
} zab_registry;

typedef struct {
    struct zassetio_gltf_token tokens[ZAB_MAX_JSON_TOKENS];
    struct zassetio_gltf_view views[ZAB_MAX_VIEWS];
    struct zassetio_gltf_accessor accessors[ZAB_MAX_ACCESSORS];
    struct zassetio_gltf_mesh meshes[ZAB_MAX_MESHES];
    struct zassetio_gltf_primitive primitives[ZAB_MAX_PRIMITIVES];
    struct zassetio_gltf_target targets[ZAB_MAX_TARGETS];
    struct zassetio_gltf_material materials[ZAB_MAX_MATERIALS];
    struct zassetio_gltf_node nodes[ZAB_MAX_NODES];
    struct zassetio_gltf_skin skins[ZAB_MAX_SKINS];
    uint32_t joints[ZAB_MAX_JOINTS];
    struct zassetio_gltf_animation animations[ZAB_MAX_CLIPS];
    struct zassetio_gltf_sampler samplers[ZAB_MAX_SAMPLERS];
    struct zassetio_gltf_channel channels[ZAB_MAX_TRACKS];
    struct zassetio_gltf_image images[ZAB_MAX_IMAGES];
    uint32_t textures[ZAB_MAX_IMAGES];
    float weights[ZAB_MAX_WEIGHTS];
    float attribute[ZAB_MAX_VERTICES * 4];
    float timeline[ZAB_MAX_CLIP_TIMES];
    uint8_t *texture_scratch;
    size_t texture_scratch_capacity;
    struct zassetio_gltf_scene scene;
    uint32_t magic;
} zab_import_scratch;

typedef struct {
    struct zscene *scene;
    zscene_node_t parent;
    float translation[3], rotation[4], scale[3];
    uint32_t clip;
    float time;
    int sample_mode;
    zsk_vec3 *positions, *normals;
    uint32_t vertex_capacity;
} zab_instance_desc;

typedef struct {
    zab_registry *registry;
    zab_template *asset;
    struct zscene *scene;
    zscene_node_t root;
    zscene_node_t nodes[ZAB_MAX_NODES];
    zanim_trs local[ZAB_MAX_NODES];
    zsk_bone bones[ZAB_MAX_JOINTS];
    zsk_vec3 *positions, *normals;
    uint32_t vertex_count, clip;
    float time;
    int sample_mode;
    bool live;
} zab_instance;

zab_asset_id zab_content_digest(const uint8_t *bytes, size_t length);
bool zab_registry_init(zab_registry *registry, zab_template *templates, uint32_t capacity);
const zab_template *zab_registry_get(const zab_registry *, zab_asset_id);
uint32_t zab_registry_refcount(const zab_registry *, zab_asset_id);

bool zab_import_scratch_init(zab_import_scratch *, uint8_t *texture_scratch,
                             size_t texture_scratch_capacity);
bool zab_import_glb(zab_registry *, const uint8_t *bytes, size_t length,
                    zab_import_scratch *, zab_asset_id *out);

bool zab_instantiate(zab_registry *, zab_asset_id, const zab_instance_desc *,
                     zab_instance *out);
bool zab_instance_set_clip(zab_instance *, uint32_t clip, float time);
bool zab_instance_evaluate(zab_instance *, float time);
bool zab_instance_destroy(zab_instance *);
const zab_template *zab_instance_asset(const zab_instance *);
zscene_node_t zab_instance_node(const zab_instance *, uint32_t asset_node);

#ifdef __cplusplus
}
#endif

#endif
