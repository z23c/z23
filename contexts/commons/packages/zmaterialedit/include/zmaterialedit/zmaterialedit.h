/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATERIALEDIT_H
#define ZMATERIALEDIT_H

#include "zmaterial/zmaterial.h"
#include "zrendercfg/zrendercfg.h"
#include "zshader/zshader.h"

enum {
    ZME_SIDE = 16, ZME_MAX_NODES = 16, ZME_HISTORY = 16,
    ZME_MATERIAL = 0, ZME_DISCONNECTED = 255
};

typedef enum {
    ZME_OK, ZME_ARGUMENT, ZME_RANGE, ZME_TYPE, ZME_CYCLE,
    ZME_CAPACITY, ZME_BINDING, ZME_PENDING, ZME_EMPTY
} zme_status;

typedef enum {
    ZME_ALBEDO, ZME_METALLIC, ZME_ROUGHNESS, ZME_REFLECTANCE, ZME_EMISSIVE,
    ZME_NORMAL_SCALE, ZME_AO_STRENGTH, ZME_IOR, ZME_CLEARCOAT,
    ZME_CHANNEL_COUNT,
    ZME_NODES = ZME_CHANNEL_COUNT, ZME_LINKS, ZME_TEXTURE_SLOTS
} zme_field;

enum {
    ZME_CHANGED_ALBEDO = 1u << ZME_ALBEDO,
    ZME_CHANGED_METALLIC = 1u << ZME_METALLIC,
    ZME_CHANGED_ROUGHNESS = 1u << ZME_ROUGHNESS,
    ZME_CHANGED_REFLECTANCE = 1u << ZME_REFLECTANCE,
    ZME_CHANGED_EMISSIVE = 1u << ZME_EMISSIVE,
    ZME_CHANGED_NORMAL_SCALE = 1u << ZME_NORMAL_SCALE,
    ZME_CHANGED_AO_STRENGTH = 1u << ZME_AO_STRENGTH,
    ZME_CHANGED_IOR = 1u << ZME_IOR,
    ZME_CHANGED_CLEARCOAT = 1u << ZME_CLEARCOAT,
    ZME_CHANGED_NODES = 1u << ZME_NODES,
    ZME_CHANGED_LINKS = 1u << ZME_LINKS,
    ZME_CHANGED_TEXTURE_SLOTS = 1u << ZME_TEXTURE_SLOTS
};

enum {
    ZME_WARN_DIELECTRIC_LUMINANCE = 1u << 0,
    ZME_WARN_RENDER_ALBEDO = 1u << 1
};

typedef struct {
    zmat_pbr pbr;
    float ior, clearcoat;
} zme_material;

typedef enum { ZME_UNUSED, ZME_SCALAR, ZME_RGB } zme_kind;

typedef struct {
    zme_kind kind;
    zrc_vec3 even, odd;
    unsigned cells;
} zme_node;

typedef struct {
    bool bound;
    uint32_t set, binding;
    enum zshader_descriptor_type type;
} zme_texture_slot;

typedef struct {
    zme_material material;
    zme_node nodes[ZME_MAX_NODES];
    zme_texture_slot slots[ZME_MAX_NODES];
    uint8_t inputs[ZME_MAX_NODES];
    uint8_t channels[ZME_CHANNEL_COUNT];
} zme_state;

typedef struct {
    uint32_t changed_field_mask;
    zme_state before, after;
} zme_diff;

typedef struct {
    float radiance[ZME_SIDE][ZME_SIDE][3];
    uint64_t digest;
    uint32_t warnings;
} zme_preview;

/* Caller-owned storage. Initialize before use and edit only through the API.
 * A session has no borrowed storage. Accessor results are valid until mutation.
 * Keep output arguments disjoint from the session. */
typedef struct {
    zme_state staged;
    zme_preview viewport;
    zme_state history[ZME_HISTORY + 1];
    unsigned cursor, tip;
    bool initialized;
} zme_session;

zme_status zme_init(zme_session *session, const zme_material *material);
zme_status zme_init_preset(zme_session *session, zmat_preset preset);
const zme_state *zme_committed(const zme_session *session);
const zme_state *zme_staged(const zme_session *session);
const zme_preview *zme_viewport(const zme_session *session);

zme_status zme_stage_material(zme_session *session, const zme_material *material);
zme_status zme_stage_preset(zme_session *session, zmat_preset preset);
zme_status zme_stage_scalar(zme_session *session, zme_field field, float value);
zme_status zme_stage_color(zme_session *session, zme_field field,
                           zrc_space space, zrc_vec3 rgb);

zme_status zme_add_node(zme_session *session, const zme_node *node, unsigned *id);
zme_status zme_update_node(zme_session *session, unsigned id, const zme_node *node);
zme_status zme_remove_node(zme_session *session, unsigned id);
/* Edges replace the destination input. ZME_DISCONNECTED clears it.
 * A node has one input. For ZME_MATERIAL, field selects the input channel.
 * The material exposes its effective roughness as a scalar output. */
zme_status zme_connect(zme_session *session, unsigned source, unsigned target,
                       zme_field field);
/* Bind a procedural node to a reflected, single sampled texture slot. */
zme_status zme_bind_texture(zme_session *session, unsigned id,
                            const struct zshader_module *modules, size_t count,
                            uint32_t set, uint32_t binding,
                            enum zshader_descriptor_type type);
zme_status zme_unbind_texture(zme_session *session, unsigned id);

zme_status zme_get_diff(const zme_session *session, zme_diff *out);
zme_status zme_commit(zme_session *session);
zme_status zme_discard(zme_session *session);
zme_status zme_undo(zme_session *session);
zme_status zme_redo(zme_session *session);
/* Drop retained undo/redo while retaining the committed and staged states. */
zme_status zme_clear_history(zme_session *session);

#endif
