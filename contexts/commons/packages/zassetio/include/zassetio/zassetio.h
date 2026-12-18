/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZASSETIO_H
#define ZASSETIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZASSETIO_GLTF_NONE UINT32_MAX
enum zassetio_component {
    ZASSETIO_BYTE = 5120,
    ZASSETIO_UBYTE,
    ZASSETIO_SHORT,
    ZASSETIO_USHORT,
    ZASSETIO_UINT = 5125,
    ZASSETIO_FLOAT
};
enum zassetio_element {
    ZASSETIO_SCALAR = 1,
    ZASSETIO_VEC2,
    ZASSETIO_VEC3,
    ZASSETIO_VEC4,
    ZASSETIO_MAT4 = 16
};
enum zassetio_alpha { ZASSETIO_OPAQUE, ZASSETIO_MASK, ZASSETIO_BLEND };
enum zassetio_path { ZASSETIO_TRANSLATION, ZASSETIO_ROTATION, ZASSETIO_SCALE, ZASSETIO_WEIGHTS };
enum zassetio_interpolation { ZASSETIO_LINEAR, ZASSETIO_STEP, ZASSETIO_CUBICSPLINE };
enum zassetio_mime { ZASSETIO_PNG, ZASSETIO_JPEG, ZASSETIO_KTX2, ZASSETIO_WEBP };

struct zassetio_glb_view {
    const uint8_t *json, *bin;
    size_t json_length, bin_length;
};
struct zassetio_gltf_view {
    uint32_t offset, length, stride;
};
struct zassetio_gltf_accessor {
    uint32_t view, offset, count, component_type, components;
    bool normalized;
};
struct zassetio_gltf_target {
    uint32_t position, normal, tangent;
};
struct zassetio_gltf_primitive {
    uint32_t position, normal, texcoord_0, joints_0, weights_0;
    uint32_t indices, material, mode, first_target, target_count;
};
struct zassetio_gltf_mesh {
    uint32_t first_primitive, primitive_count, first_weight, weight_count;
};
struct zassetio_gltf_material {
    float base_color_factor[4], metallic_factor, roughness_factor, emissive_factor[3];
    uint32_t base_color_texture, metallic_roughness_texture, normal_texture;
    uint32_t occlusion_texture, emissive_texture, alpha_mode;
    float alpha_cutoff;
    bool double_sided;
};
struct zassetio_gltf_node {
    float translation[3], rotation[4], scale[3], matrix[16];
    uint32_t mesh, skin, parent, first_weight, weight_count;
    bool has_matrix;
};
struct zassetio_gltf_skin {
    uint32_t inverse_bind_matrices, skeleton, first_joint, joint_count;
};
struct zassetio_gltf_animation {
    uint32_t first_sampler, sampler_count, first_channel, channel_count;
};
struct zassetio_gltf_sampler {
    uint32_t input, output, interpolation;
};
struct zassetio_gltf_channel {
    uint32_t sampler, node, path;
};
struct zassetio_gltf_image {
    uint32_t view, mime_type, length;
    const uint8_t *data;
};
/* Parser scratch. One token per value and per object key. */
struct zassetio_gltf_token {
    const uint8_t *start;
    uint32_t length, next, count;
    float number;
};
struct zassetio_gltf_limits {
    uint32_t tokens, views, accessors, meshes, primitives, targets, materials;
    uint32_t nodes, skins, joints, animations, samplers, channels, images, textures, weights;
};
struct zassetio_gltf_buffers {
    struct zassetio_gltf_token *tokens;
    struct zassetio_gltf_view *views;
    struct zassetio_gltf_accessor *accessors;
    struct zassetio_gltf_mesh *meshes;
    struct zassetio_gltf_primitive *primitives;
    struct zassetio_gltf_target *targets;
    struct zassetio_gltf_material *materials;
    struct zassetio_gltf_node *nodes;
    struct zassetio_gltf_skin *skins;
    uint32_t *joints;
    struct zassetio_gltf_animation *animations;
    struct zassetio_gltf_sampler *samplers;
    struct zassetio_gltf_channel *channels;
    struct zassetio_gltf_image *images;
    uint32_t *textures; /* image indices */
    float *weights; /* mesh defaults and node overrides */
};
struct zassetio_gltf_scene {
    struct zassetio_gltf_limits count;
    struct zassetio_gltf_buffers data;
    const uint8_t *bin;
    size_t bin_length;
};

/* Supply disjoint storage. Keep BIN and descriptor arrays alive and unchanged
 * through all reads. Failure clears the output view or scene. */
bool zassetio_glb_unpack(const uint8_t *, size_t, struct zassetio_glb_view *);
bool zassetio_parse_gltf(const struct zassetio_glb_view *, const struct zassetio_gltf_limits *,
                         const struct zassetio_gltf_buffers *, struct zassetio_gltf_scene *);
/* Read one complete accessor. Capacity counts individual output scalars. */
bool zassetio_gltf_read_floats(const struct zassetio_gltf_scene *, uint32_t, float *, size_t);
bool zassetio_gltf_read_indices(const struct zassetio_gltf_scene *, uint32_t, uint32_t *, size_t);
uint64_t zassetio_gltf_digest(const struct zassetio_gltf_scene *);

enum {
    ZASSETIO_NAME_MAX = 63,
    ZASSETIO_NO_ATTRIBUTE = 0xffffffffu
};

struct zassetio_vertex {
    float position[3];
    float normal[3];
    float uv[2];
    uint32_t position_index;
    uint32_t normal_index;
    uint32_t uv_index;
};

struct zassetio_mesh {
    float *position_data;
    size_t position_capacity;
    size_t position_count;
    float *normal_data;
    size_t normal_capacity;
    size_t normal_count;
    float *uv_data;
    size_t uv_capacity;
    size_t uv_count;
    struct zassetio_vertex *vertices;
    size_t vertex_capacity;
    size_t vertex_count;
    uint32_t *indices;
    size_t index_capacity;
    size_t index_count;
};

/* All capacities are in records, not bytes: three floats per position or
 * normal, two per UV. The raw attribute arrays are caller-provided scratch
 * used while importing. Final vertices deduplicate (position, UV, normal)
 * index triples in first-seen order; missing attributes use
 * ZASSETIO_NO_ATTRIBUTE and zero-valued components. Indices form triangles,
 * with quads and n-gons fan-triangulated. On failure every count is zero;
 * caller buffer contents are unspecified. */
bool zassetio_parse_obj(const char *text, size_t length,
                        struct zassetio_mesh *mesh);

struct zassetio_material {
    char name[ZASSETIO_NAME_MAX + 1];
    float diffuse[3];
    float specular[3];
    float ambient[3];
    float shininess;
    float dissolve;
};

struct zassetio_material_table {
    struct zassetio_material *materials;
    size_t capacity;
    size_t count;
};

/* Defaults for each newmtl are diffuse=(1,1,1), ambient/specular=(0,0,0),
 * Ns=0 and d=1. Tr is stored as dissolve=1-Tr. Color and transparency values
 * must be in [0,1], and Ns in [0,1000]. Unknown statements are ignored. */
bool zassetio_parse_mtl(const char *text, size_t length,
                        struct zassetio_material_table *table);

struct zassetio_wav {
    int16_t *samples;
    size_t sample_capacity;
    size_t sample_count;
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t bits_per_sample;
};

/* sample_count is the number of interleaved sample values, not frame count.
 * PCM8 is converted from unsigned bytes with (value-128)*256. PCM16 is decoded
 * from little-endian bytes. The complete RIFF declaration and every chunk,
 * including odd-byte padding, are validated before samples are written. */
bool zassetio_parse_wav(const uint8_t *bytes, size_t length,
                        struct zassetio_wav *wav);

#ifdef __cplusplus
}
#endif

#endif
