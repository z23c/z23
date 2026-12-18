/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATINSTANCE_H
#define ZMATINSTANCE_H

#include "zcontract/zcontract.h"
#include "zmaterial/zmaterial.h"

enum {
    ZMI_BASE_COLOR   = 1u << 0,
    ZMI_EMISSIVE     = 1u << 1,
    ZMI_METALLIC     = 1u << 2,
    ZMI_ROUGHNESS    = 1u << 3,
    ZMI_REFLECTANCE  = 1u << 4,
    ZMI_NORMAL_SCALE = 1u << 5,
    ZMI_AO_STRENGTH  = 1u << 6,
    ZMI_ALBEDO_TEX   = 1u << 7,
    ZMI_NORMAL_TEX   = 1u << 8,
    ZMI_ORM_TEX      = 1u << 9,
    ZMI_ALL          = (1u << 10) - 1,
    ZMI_MAX_DEPTH    = 8
};

typedef struct {
    zmat_pbr pbr;
    uint64_t albedo_tex, normal_tex, orm_tex;
} zmi_resolved;

/* Table entries are caller-owned and managed exclusively through the pool API. */
typedef struct {
    zmi_resolved state;
    zcontract_handle handle;
    uint32_t first_child, next_free;
    bool live;
} zmi_template;

typedef struct {
    zcontract_handle handle, parent;
    uint32_t first_child, next_sibling, first_override;
    uint16_t mask;
    bool dirty;
} zmi_instance;

typedef struct {
    union {
        float channels[4];
        uint64_t texture;
    } value;
    uint32_t next;
    uint16_t property;
} zmi_override_slot;

typedef struct {
    zmi_template *templates;
    zmi_instance *instances;
    zmi_override_slot *overrides;
    uint32_t template_capacity, instance_capacity, override_free;
    uint32_t template_free, instance_free, overrides_available;
    uint64_t template_epoch;
} zmi_pool;

typedef struct {
    zcontract_handle *handles;
    size_t capacity, count;
} zmi_dirty_list;

/* Use disjoint, non-null storage for inputs, outputs and backing tables.
 * A zero capacity accepts a non-null placeholder. Handles belong to one pool
 * lifetime. Serialize access to a pool. Errors leave pool and outputs intact. */
enum zcontract_err zmi_pool_init(zmi_pool *pool,
    zmi_template *templates, size_t template_capacity,
    zmi_instance *instances, size_t instance_capacity,
    zmi_override_slot *overrides, size_t override_capacity);

enum zcontract_err zmi_template_create(zmi_pool *pool, const zmi_resolved *state,
                                       zcontract_handle *out);
/* Each successful update advances template_epoch. */
enum zcontract_err zmi_template_update(zmi_pool *pool, zcontract_handle handle,
                                       const zmi_resolved *state);
enum zcontract_err zmi_template_destroy(zmi_pool *pool, zcontract_handle handle);

/* Parent links are fixed at creation. Depth counts instances on the path. */
enum zcontract_err zmi_instance_create(zmi_pool *pool, zcontract_handle parent,
                                       zcontract_handle *out);
enum zcontract_err zmi_instance_destroy(zmi_pool *pool, zcontract_handle handle);
/* Values outside mask are ignored. Each active field uses one override slot. */
enum zcontract_err zmi_set_overrides(zmi_pool *pool, zcontract_handle handle,
                                     uint16_t mask, const zmi_resolved *values);
/* Clear a single property. Clearing an absent override succeeds. */
enum zcontract_err zmi_clear_override(zmi_pool *pool, zcontract_handle handle,
                                      uint16_t property);
enum zcontract_err zmi_resolve(const zmi_pool *pool, zcontract_handle handle,
                               zmi_resolved *out);

/* Hash order follows the property bits. Floats are binary32, signed zeros
 * share an encoding, and every scalar and texture ID is fed least byte first. */
enum zcontract_err zmi_content_hash(const zmi_resolved *state, uint64_t *out);
enum zcontract_err zmi_sort_key(const zmi_pool *pool, zcontract_handle handle, uint64_t *out);

/* In ascending slot order, report new instances and instances whose effective
 * state changed since the last successful collection, then acknowledge them.
 * On capacity failure, all entries stay pending and the list stays intact.
 * A successful empty collection sets count to zero. A single consumer owns
 * collection and should retain the list until its uploads complete. */
enum zcontract_err zmi_collect_dirty(zmi_pool *pool, zmi_dirty_list *out);

#endif
