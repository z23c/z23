/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSI_INTERNAL_H
#define ZSI_INTERNAL_H

#include "zsceneinspect/zsceneinspect.h"

#include <math.h>
#include <string.h>

#define ZSI_NIL UINT32_MAX
#define ZSI_SCENE_MAGIC UINT32_C(0x5a53434e)

/* Read-only mirror of the pinned zscene storage records. */
struct zsi_raw_trs {
    float pos[3];
    float rot[4];
    float scale[3];
};

struct zsi_raw_node {
    uint32_t generation;
    uint32_t free_next;
    uint32_t parent;
    uint32_t first_child;
    uint32_t last_child;
    uint32_t prev_sibling;
    uint32_t next_sibling;
    uint32_t prop_head;
    struct zsi_raw_trs local;
    struct zsi_raw_trs world;
    char name[ZSCENE_NAME_MAX + 1];
    bool alive;
    bool dirty;
    bool world_valid;
    bool walk_changed;
    unsigned char visit;
};

struct zsi_raw_prop {
    uint32_t owner;
    uint32_t next;
    uint32_t free_next;
    enum zscene_prop_type type;
    union zscene_prop_value value;
    char name[ZSCENE_PROP_NAME_MAX + 1];
    bool used;
};

static inline struct zsi_raw_node zsi_raw_node(const struct zscene *s, uint32_t i)
{
    struct zsi_raw_node node;
    memcpy(&node, (const unsigned char *)s->nodes + (size_t)i * sizeof node,
           sizeof node);
    return node;
}

static inline struct zsi_raw_prop zsi_raw_prop(const struct zscene *s, uint32_t i)
{
    struct zsi_raw_prop prop;
    memcpy(&prop, (const unsigned char *)s->props + (size_t)i * sizeof prop,
           sizeof prop);
    return prop;
}

static inline zscene_node_t zsi_handle_at(const struct zscene *s, uint32_t i)
{
    return ((zscene_node_t)zsi_raw_node(s, i).generation << 32) | i;
}

static inline bool zsi_text_terminated(const char *text, size_t capacity)
{
    return memchr(text, '\0', capacity) != NULL;
}

static inline bool zsi_floats_finite(const float *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(values[i]))
            return false;
    return true;
}

static inline bool zsi_disjoint(const void *a, size_t an,
                                const void *b, size_t bn)
{
    if (!a || !b || !an || !bn)
        return true;
    uintptr_t ai = (uintptr_t)a;
    uintptr_t bi = (uintptr_t)b;
    if (an - 1u > UINTPTR_MAX - ai || bn - 1u > UINTPTR_MAX - bi)
        return false;
    return ai + an <= bi || bi + bn <= ai;
}

bool zsi_scene_valid(const struct zscene *scene);
bool zsi_scene_output(const struct zscene *scene, const void *out, size_t bytes);
bool zsi_lookup(const struct zscene *scene, zscene_node_t handle, uint32_t *index);
uint32_t zsi_depth(const struct zscene *scene, uint32_t index);
uint32_t zsi_child_count(const struct zscene *scene, uint32_t index);
uint32_t zsi_prop_count(const struct zscene *scene, uint32_t index);
uint32_t zsi_branch_size(const struct zscene *scene, uint32_t index);
bool zsi_prop_find(const struct zscene *scene, uint32_t owner,
                   const char *name, struct zsi_raw_prop *out);
bool zsi_prop_equal(const struct zsi_raw_prop *a, const struct zsi_raw_prop *b);
bool zsi_trs_equal(const struct zsi_raw_trs *a, const struct zsi_raw_trs *b);
struct zsi_trs zsi_export_trs(const struct zsi_raw_trs *raw);
void zsi_fill_record(const struct zscene *scene, uint32_t index,
                     struct zsi_node_record *out);
bool zsi_prefix_valid(const char *prefix, size_t capacity);
void zsi_digest_entry(struct zcontract_digest *digest,
                      const struct zsi_diff_entry *entry);
size_t zsi_float_text(char output[64], float value);

#endif
