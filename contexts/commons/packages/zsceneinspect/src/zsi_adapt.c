/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

static bool zsi_index_live(const struct zscene *s, uint32_t i)
{
    return i < s->max_nodes && zsi_raw_node(s, i).alive;
}

static bool zsi_raw_trs_valid(const struct zsi_raw_trs *trs)
{
    return zsi_floats_finite(trs->pos, 3u) &&
           zsi_floats_finite(trs->rot, 4u) &&
           zsi_floats_finite(trs->scale, 3u);
}

static bool zsi_value_valid(const struct zsi_raw_prop *prop)
{
    switch (prop->type) {
    case ZSCENE_PROP_BOOL:
    case ZSCENE_PROP_I64:
        return true;
    case ZSCENE_PROP_F32:
        return isfinite(prop->value.f32);
    case ZSCENE_PROP_VEC3:
        return zsi_floats_finite(prop->value.vec3, 3u);
    case ZSCENE_PROP_STR:
        return zsi_text_terminated(prop->value.str, sizeof prop->value.str);
    default:
        return false;
    }
}

static bool zsi_node_basic(const struct zscene *s, uint32_t i)
{
    struct zsi_raw_node node = zsi_raw_node(s, i);
    if (!node.alive)
        return true;
    if (!node.generation || !zsi_text_terminated(node.name, sizeof node.name) ||
        !zsi_raw_trs_valid(&node.local) || !zsi_raw_trs_valid(&node.world))
        return false;
    if (node.parent != ZSI_NIL &&
        (!zsi_index_live(s, node.parent) ||
         zsi_raw_node(s, node.parent).first_child == ZSI_NIL))
        return false;
    if (node.parent == ZSI_NIL && node.prev_sibling == ZSI_NIL &&
        s->root_first != i)
        return false;
    return node.first_child == ZSI_NIL || zsi_index_live(s, node.first_child);
}

static bool zsi_children_valid(const struct zscene *s, uint32_t owner)
{
    struct zsi_raw_node node = zsi_raw_node(s, owner);
    uint32_t current = node.first_child;
    uint32_t previous = ZSI_NIL;
    uint32_t count = 0;
    while (current != ZSI_NIL) {
        if (count == s->live_nodes || !zsi_index_live(s, current))
            return false;
        ++count;
        struct zsi_raw_node child = zsi_raw_node(s, current);
        if (child.parent != owner || child.prev_sibling != previous)
            return false;
        previous = current;
        current = child.next_sibling;
    }
    return node.last_child == previous;
}

static bool zsi_props_valid(const struct zscene *s, uint32_t owner,
                            uint32_t *total)
{
    uint32_t current = zsi_raw_node(s, owner).prop_head;
    uint32_t previous = ZSI_NIL;
    uint32_t count = 0;
    while (current != ZSI_NIL) {
        if (++count > s->live_props || current >= s->max_props)
            return false;
        struct zsi_raw_prop prop = zsi_raw_prop(s, current);
        if (!prop.used || prop.owner != owner ||
            !zsi_text_terminated(prop.name, sizeof prop.name))
            return false;
        if (previous != ZSI_NIL &&
            strcmp(zsi_raw_prop(s, previous).name, prop.name) >= 0)
            return false;
        previous = current;
        current = prop.next;
    }
    *total += count;
    return true;
}

static bool zsi_roots_valid(const struct zscene *s)
{
    uint32_t current = s->root_first;
    uint32_t previous = ZSI_NIL;
    uint32_t count = 0;
    while (current != ZSI_NIL) {
        if (count == s->live_nodes || !zsi_index_live(s, current))
            return false;
        ++count;
        struct zsi_raw_node root = zsi_raw_node(s, current);
        if (root.parent != ZSI_NIL || root.prev_sibling != previous)
            return false;
        previous = current;
        current = root.next_sibling;
    }
    return s->root_last == previous;
}

static bool zsi_used_props_valid(const struct zscene *s, uint32_t *used)
{
    *used = 0;
    for (uint32_t i = 0; i < s->max_props; ++i) {
        struct zsi_raw_prop prop = zsi_raw_prop(s, i);
        if (!prop.used)
            continue;
        if (!zsi_index_live(s, prop.owner) || !zsi_value_valid(&prop))
            return false;
        ++*used;
    }
    return *used == s->live_props;
}

static bool zsi_scene_header_valid(const struct zscene *s)
{
    return s && s->magic == ZSI_SCENE_MAGIC && s->nodes && s->max_nodes &&
           s->live_nodes <= s->max_nodes && s->live_props <= s->max_props &&
           (!s->max_props || s->props);
}

static bool zsi_nodes_valid(const struct zscene *s, uint32_t *alive)
{
    for (uint32_t i = 0; i < s->max_nodes; ++i) {
        if (zsi_raw_node(s, i).alive)
            ++*alive;
        if (!zsi_node_basic(s, i))
            return false;
    }
    return true;
}

static bool zsi_links_valid(const struct zscene *s, uint32_t *linked_props)
{
    for (uint32_t i = 0; i < s->max_nodes; ++i) {
        if (!zsi_raw_node(s, i).alive)
            continue;
        if (!zsi_children_valid(s, i) ||
            !zsi_props_valid(s, i, linked_props))
            return false;
    }
    return true;
}

/* Walk a forest or stop on the way out of one branch. Validated child and
 * sibling links give each reached node one entry, so no visited array is needed. */
static uint32_t zsi_walk_size(const struct zscene *s, uint32_t current,
                              uint32_t branch_root)
{
    uint32_t reached = 0, ascents = 0;
    while (current != ZSI_NIL) {
        if (reached == s->live_nodes || !zsi_index_live(s, current))
            return 0;
        ++reached;
        struct zsi_raw_node node = zsi_raw_node(s, current);
        if (node.first_child != ZSI_NIL) {
            current = node.first_child;
            continue;
        }
        while (current != branch_root && node.next_sibling == ZSI_NIL &&
               node.parent != ZSI_NIL) {
            if (ascents == s->live_nodes || !zsi_index_live(s, node.parent))
                return 0;
            ++ascents;
            current = node.parent;
            node = zsi_raw_node(s, current);
        }
        if (current == branch_root)
            break;
        current = node.next_sibling;
    }
    return reached;
}

bool zsi_scene_valid(const struct zscene *s)
{
    if (!zsi_scene_header_valid(s))
        return false;
    uint32_t alive = 0, linked_props = 0, used_props = 0;
    if (!zsi_nodes_valid(s, &alive) || alive != s->live_nodes ||
        !zsi_links_valid(s, &linked_props))
        return false;
    return linked_props == s->live_props && zsi_roots_valid(s) &&
           zsi_walk_size(s, s->root_first, ZSI_NIL) == s->live_nodes &&
           zsi_used_props_valid(s, &used_props) && used_props == linked_props;
}

bool zsi_scene_output(const struct zscene *s, const void *out, size_t bytes)
{
    return zsi_disjoint(s, sizeof *s, out, bytes) &&
           zsi_disjoint(s->storage, s->storage_bytes, out, bytes);
}

bool zsi_lookup(const struct zscene *s, zscene_node_t handle, uint32_t *index)
{
    uint32_t i = (uint32_t)handle;
    if (!handle || i >= s->max_nodes)
        return false;
    struct zsi_raw_node node = zsi_raw_node(s, i);
    if (!node.alive || node.generation != (uint32_t)(handle >> 32))
        return false;
    if (index)
        *index = i;
    return true;
}

uint32_t zsi_depth(const struct zscene *s, uint32_t index)
{
    uint32_t depth = 0;
    while (depth < s->live_nodes && zsi_index_live(s, index)) {
        uint32_t parent = zsi_raw_node(s, index).parent;
        if (parent == ZSI_NIL)
            break;
        index = parent;
        ++depth;
    }
    return depth;
}

uint32_t zsi_child_count(const struct zscene *s, uint32_t index)
{
    uint32_t count = 0;
    uint32_t child = zsi_raw_node(s, index).first_child;
    while (child != ZSI_NIL) {
        ++count;
        child = zsi_raw_node(s, child).next_sibling;
    }
    return count;
}

uint32_t zsi_prop_count(const struct zscene *s, uint32_t index)
{
    uint32_t count = 0;
    uint32_t prop = zsi_raw_node(s, index).prop_head;
    while (prop != ZSI_NIL) {
        ++count;
        prop = zsi_raw_prop(s, prop).next;
    }
    return count;
}

uint32_t zsi_branch_size(const struct zscene *s, uint32_t index)
{
    return zsi_walk_size(s, index, index);
}

bool zsi_prop_find(const struct zscene *s, uint32_t owner,
                   const char *name, struct zsi_raw_prop *out)
{
    uint32_t current = zsi_raw_node(s, owner).prop_head;
    while (current != ZSI_NIL) {
        struct zsi_raw_prop prop = zsi_raw_prop(s, current);
        if (strcmp(prop.name, name) == 0) {
            *out = prop;
            return true;
        }
        current = prop.next;
    }
    return false;
}

bool zsi_prop_equal(const struct zsi_raw_prop *a, const struct zsi_raw_prop *b)
{
    if (a->type != b->type)
        return false;
    switch (a->type) {
    case ZSCENE_PROP_BOOL: return a->value.boolean == b->value.boolean;
    case ZSCENE_PROP_I64: return a->value.i64 == b->value.i64;
    case ZSCENE_PROP_F32:
        return memcmp(&a->value.f32, &b->value.f32, sizeof a->value.f32) == 0;
    case ZSCENE_PROP_VEC3:
        return memcmp(a->value.vec3, b->value.vec3, sizeof a->value.vec3) == 0;
    case ZSCENE_PROP_STR: return strcmp(a->value.str, b->value.str) == 0;
    default: return false;
    }
}

bool zsi_trs_equal(const struct zsi_raw_trs *a, const struct zsi_raw_trs *b)
{
    return memcmp(a->pos, b->pos, sizeof a->pos) == 0 &&
           memcmp(a->rot, b->rot, sizeof a->rot) == 0 &&
           memcmp(a->scale, b->scale, sizeof a->scale) == 0;
}

struct zsi_trs zsi_export_trs(const struct zsi_raw_trs *raw)
{
    struct zsi_trs out = {0};
    memcpy(out.position, raw->pos, sizeof out.position);
    memcpy(out.rotation, raw->rot, sizeof out.rotation);
    memcpy(out.scale, raw->scale, sizeof out.scale);
    return out;
}

void zsi_fill_record(const struct zscene *s, uint32_t i,
                     struct zsi_node_record *out)
{
    struct zsi_raw_node node = zsi_raw_node(s, i);
    struct zsi_node_record record = {0};
    record.handle = zsi_handle_at(s, i);
    record.parent = node.parent == ZSI_NIL ? ZSCENE_NODE_NULL :
                    zsi_handle_at(s, node.parent);
    record.depth = zsi_depth(s, i);
    record.child_count = zsi_child_count(s, i);
    record.property_count = zsi_prop_count(s, i);
    memcpy(record.name, node.name, strlen(node.name) + 1u);
    record.world = zsi_export_trs(&node.world);
    *out = record;
}

bool zsi_prefix_valid(const char *prefix, size_t capacity)
{
    return prefix && zsi_text_terminated(prefix, capacity);
}
