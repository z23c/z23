/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATGRAPH_H
#define ZMATGRAPH_H

#include <zcontract/zcontract.h>
#include <zmaterial/zmaterial.h>
#include <zrendercfg/zrendercfg.h>
#include <zshader/zshader.h>

enum { ZMG_MAX_NODES = 128, ZMG_MAX_PARAMETERS = 64, ZMG_MAX_TEXTURES = 63 };
typedef uint16_t zmg_socket; /* One-based index in the source node array. */
typedef enum { ZMG_SURFACE, ZMG_SCALAR, ZMG_VEC2, ZMG_VEC3, ZMG_VEC4 } zmg_type;
typedef enum {
    ZMG_CONST, ZMG_PARAM, ZMG_UV, ZMG_WORLD_POS, ZMG_WORLD_NORMAL, ZMG_VIEW_DIR,
    ZMG_ADD, ZMG_SUB, ZMG_MUL, ZMG_DIV, ZMG_LERP, ZMG_CLAMP, ZMG_POW,
    ZMG_DOT, ZMG_NORMALIZE, ZMG_FRESNEL, ZMG_UV_TRANSFORM, ZMG_CHECKER,
    ZMG_NOISE, ZMG_TEXTURE, ZMG_TRIPLANAR, ZMG_COLOR_CONVERT, ZMG_OUTPUT
} zmg_op;

typedef enum {
    ZMG_BASE_COLOR, ZMG_METALLIC, ZMG_ROUGHNESS, ZMG_IOR, ZMG_CLEARCOAT,
    ZMG_CLEARCOAT_ROUGHNESS, ZMG_SUBSURFACE, ZMG_TRANSMISSION, ZMG_ANISOTROPY,
    ZMG_EMISSIVE, ZMG_NORMAL, ZMG_AO, ZMG_SURFACE_PORTS
} zmg_port;

enum zmg_extension {
    ZMG_EXT_IOR = 1u << 0, ZMG_EXT_CLEARCOAT = 1u << 1,
    ZMG_EXT_SUBSURFACE = 1u << 2, ZMG_EXT_TRANSMISSION = 1u << 3,
    ZMG_EXT_ANISOTROPY = 1u << 4
};

typedef struct { double v[4]; } zmg_value;

typedef struct {
    zmg_op op;
    zmg_type type;
    zmg_socket input[ZMG_SURFACE_PORTS];
    zmg_value value; /* Constant or parameter default. */
    uint32_t slot;  /* Parameter slot, texture slot, or noise seed. */
    uint8_t channel; /* First sampled channel for texture operations. */
    zrc_space from_space, to_space; /* Color conversion only. */
} zmg_node;

/* Zero-initialize before first use. Successful compilation owns a copy of the
 * reachable nodes. Treat the compiled graph as immutable while in use. */
typedef struct {
    uint64_t pipeline_key;
    uint32_t extensions;
    uint16_t count;
    zmg_socket order[ZMG_MAX_NODES];
    zmg_socket parameters[ZMG_MAX_PARAMETERS];
    zmg_socket ior_parameter;
    zmg_node nodes[ZMG_MAX_NODES];
    struct zshader_reflection reflection;
} zmg_graph;

typedef struct {
    uint32_t slot;
    zmg_type type;
    zmg_value value;
} zmg_override;

/* Overrides are borrowed and immutable for the lifetime of the instance. */
typedef struct {
    const zmg_graph *graph;
    const zmg_override *overrides;
    size_t count;
    uint64_t overridden;
} zmg_instance;

typedef enum zcontract_err (*zmg_sample_fn)(void *context, zcontract_handle textures,
                                           uint32_t slot, const double uv[2],
                                           zmg_value *rgba);
typedef struct {
    double uv[2];
    zrc_vec3 world_pos, world_normal, view_dir;
    zmg_sample_fn sample;
    void *sample_context;
    zcontract_handle textures;
} zmg_context;

typedef struct { zmg_value values[ZMG_MAX_NODES]; } zmg_workspace;

typedef struct {
    zmat_pbr pbr;
    zrc_material material;
    double ior, dielectric_f0, clearcoat, clearcoat_roughness, clearcoat_f0;
    double subsurface, transmission, anisotropy;
    /* Linear RGB directional lobe weights. Their sum is at most one per channel. */
    zrc_vec3 diffuse_weight, specular_weight, subsurface_weight, transmission_weight;
} zmg_result;

/* Results and initialized descriptors are unchanged on failure. Use disjoint
 * storage. The source has one output node with optional, defaulted sockets. */
enum zcontract_err zmg_compile(const zmg_node *nodes, size_t count, zmg_graph *out);
enum zcontract_err zmg_instance_init(const zmg_graph *graph,
                                    const zmg_override *overrides, size_t count,
                                    zmg_instance *out);
enum zcontract_err zmg_eval(const zmg_graph *graph, const zmg_instance *instance,
                           const zmg_context *context, zmg_workspace *work,
                           zmg_result *out);

#endif
