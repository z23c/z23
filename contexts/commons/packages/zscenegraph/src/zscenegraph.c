/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsg_internal.h"

#include <math.h>
#include <string.h>

bool zsg__overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a || !b || !a_size || !b_size) return false;
    uintptr_t ai = (uintptr_t)a;
    uintptr_t bi = (uintptr_t)b;
    if (a_size - 1u > UINTPTR_MAX - ai || b_size - 1u > UINTPTR_MAX - bi) {
        return true;
    }
    return ai <= bi + b_size - 1u && bi <= ai + a_size - 1u;
}

bool zsg__ok(const zsg_scene *scene)
{
    return scene && scene->magic == ZSG_MAGIC && scene->nodes &&
           scene->traversal && scene->capacity &&
           scene->traversal_capacity >= scene->capacity;
}

bool zsg__null_handle(zsg_handle handle)
{
    return handle.index == ZSG_NIL && handle.generation == 0;
}

const zsg_node *zsg__lookup_const(const zsg_scene *scene, zsg_handle handle)
{
    if (!zsg__ok(scene) || handle.index >= scene->capacity) return NULL;
    const zsg_node *node = &scene->nodes[handle.index];
    if (!node->alive || handle.generation != node->generation) return NULL;
    return node;
}

zsg_node *zsg__lookup(zsg_scene *scene, zsg_handle handle)
{
    return (zsg_node *)zsg__lookup_const(scene, handle);
}

zsg_handle zsg__handle(const zsg_scene *scene, uint32_t index)
{
    if (index == ZSG_NIL) return ZSG_HANDLE_NULL;
    zsg_handle result = {index, scene->nodes[index].generation};
    return result;
}

bool zsg_init(zsg_scene *scene, zsg_node *nodes, uint32_t capacity,
              uint32_t *traversal, uint32_t traversal_capacity)
{
    if (!scene || !nodes || !traversal || !capacity ||
        traversal_capacity < capacity) return false;
    size_t node_bytes = (size_t)capacity * sizeof(*nodes);
    size_t traversal_bytes = (size_t)capacity * sizeof(*traversal);
    if (node_bytes / sizeof(*nodes) != capacity ||
        traversal_bytes / sizeof(*traversal) != capacity) return false;
    if (zsg__overlap(scene, sizeof(*scene), nodes, node_bytes) ||
        zsg__overlap(scene, sizeof(*scene), traversal, traversal_bytes) ||
        zsg__overlap(nodes, node_bytes, traversal, traversal_bytes)) return false;
    memset(scene, 0, sizeof(*scene));
    memset(nodes, 0, node_bytes);
    scene->nodes = nodes;
    scene->traversal = traversal;
    scene->capacity = capacity;
    scene->traversal_capacity = traversal_capacity;
    scene->root_first = scene->root_last = scene->free_head = ZSG_NIL;
    for (uint32_t i = 0; i < capacity; i++) {
        nodes[i].parent = i + 1u < capacity ? i + 1u : ZSG_NIL;
    }
    scene->free_head = 0;
    scene->magic = ZSG_MAGIC;
    return true;
}

uint32_t zsg_node_count(const zsg_scene *scene)
{
    return zsg__ok(scene) ? scene->live_count : 0;
}

bool zsg_node_exists(const zsg_scene *scene, zsg_handle handle)
{
    return zsg__lookup_const(scene, handle) != NULL;
}

bool zsg_node_parent(const zsg_scene *scene, zsg_handle handle, zsg_handle *out)
{
    if (!out) return false;
    const zsg_node *node = zsg__lookup_const(scene, handle);
    if (!node) return false;
    zsg_handle parent = zsg__handle(scene, node->parent);
    *out = parent;
    return true;
}

void zsg__attach(zsg_scene *scene, uint32_t index, uint32_t parent)
{
    zsg_node *node = &scene->nodes[index];
    uint32_t last = parent == ZSG_NIL ? scene->root_last
                                      : scene->nodes[parent].last_child;
    node->parent = parent;
    node->prev_sibling = last;
    node->next_sibling = ZSG_NIL;
    if (last == ZSG_NIL) {
        if (parent == ZSG_NIL) scene->root_first = index;
        else scene->nodes[parent].first_child = index;
    } else {
        scene->nodes[last].next_sibling = index;
    }
    if (parent == ZSG_NIL) scene->root_last = index;
    else scene->nodes[parent].last_child = index;
}

void zsg__detach(zsg_scene *scene, uint32_t index)
{
    zsg_node *node = &scene->nodes[index];
    uint32_t parent = node->parent;
    uint32_t previous = node->prev_sibling;
    uint32_t next = node->next_sibling;
    if (previous == ZSG_NIL) {
        if (parent == ZSG_NIL) scene->root_first = next;
        else scene->nodes[parent].first_child = next;
    } else {
        scene->nodes[previous].next_sibling = next;
    }
    if (next == ZSG_NIL) {
        if (parent == ZSG_NIL) scene->root_last = previous;
        else scene->nodes[parent].last_child = previous;
    } else {
        scene->nodes[next].prev_sibling = previous;
    }
    node->parent = node->prev_sibling = node->next_sibling = ZSG_NIL;
}

void zsg__mark_bounds(zsg_scene *scene, uint32_t root)
{
    uint32_t current = root;
    for (uint32_t steps = 0; current != ZSG_NIL && steps <= scene->capacity;
         steps++) {
        scene->nodes[current].bounds_dirty = true;
        scene->nodes[current].subtree_bounds_dirty = true;
        current = scene->nodes[current].parent;
    }
}

void zsg__mark_transform(zsg_scene *scene, uint32_t root)
{
    uint32_t head = 0;
    uint32_t tail = 1;
    scene->traversal[0] = root;
    while (head < tail) {
        uint32_t index = scene->traversal[head++];
        zsg_node *node = &scene->nodes[index];
        node->dirty = node->subtree_dirty = true;
        node->bounds_dirty = node->subtree_bounds_dirty = true;
        for (uint32_t child = node->first_child; child != ZSG_NIL;
             child = scene->nodes[child].next_sibling) {
            scene->traversal[tail++] = child;
        }
    }
    for (uint32_t parent = scene->nodes[root].parent; parent != ZSG_NIL;
         parent = scene->nodes[parent].parent) {
        scene->nodes[parent].subtree_dirty = true;
        scene->nodes[parent].bounds_dirty = true;
        scene->nodes[parent].subtree_bounds_dirty = true;
    }
}

bool zsg_node_create(zsg_scene *scene, zsg_handle parent, zsg_handle *out)
{
    if (!zsg__ok(scene) || !out) return false;
    uint32_t parent_index = ZSG_NIL;
    if (!zsg__null_handle(parent)) {
        if (!zsg__lookup(scene, parent)) return false;
        parent_index = parent.index;
    }
    if (scene->free_head == ZSG_NIL) return false;
    uint32_t index = scene->free_head;
    zsg_node *node = &scene->nodes[index];
    uint32_t next_free = node->parent;
    uint32_t generation = node->generation;
    memset(node, 0, sizeof(*node));
    node->generation = generation;
    node->parent = node->first_child = node->last_child = ZSG_NIL;
    node->prev_sibling = node->next_sibling = ZSG_NIL;
    node->local = zsg_trs_identity();
    node->world = zsg__mat_identity();
    node->local_bounds = node->world_bounds = zsg_aabb_empty();
    node->alive = true;
    scene->free_head = next_free;
    scene->live_count++;
    zsg__attach(scene, index, parent_index);
    zsg__mark_transform(scene, index);
    zsg_handle result = zsg__handle(scene, index);
    *out = result;
    return true;
}

bool zsg_node_destroy(zsg_scene *scene, zsg_handle handle)
{
    zsg_node *root = zsg__lookup(scene, handle);
    if (!root) return false;
    uint32_t root_index = handle.index;
    uint32_t old_parent = root->parent;
    uint32_t head = 0;
    uint32_t tail = 1;
    scene->traversal[0] = root_index;
    while (head < tail) {
        zsg_node *node = &scene->nodes[scene->traversal[head++]];
        for (uint32_t child = node->first_child; child != ZSG_NIL;
             child = scene->nodes[child].next_sibling) {
            scene->traversal[tail++] = child;
        }
    }
    zsg__detach(scene, root_index);
    if (old_parent != ZSG_NIL) zsg__mark_bounds(scene, old_parent);
    for (uint32_t i = 0; i < tail; i++) {
        uint32_t index = scene->traversal[i];
        zsg_node *node = &scene->nodes[index];
        uint32_t generation = node->generation;
        memset(node, 0, sizeof(*node));
        node->generation = generation;
        if (generation != UINT32_MAX) {
            node->generation++;
            node->parent = scene->free_head;
            scene->free_head = index;
        }
        scene->live_count--;
    }
    return true;
}

static bool zsg__cycle(const zsg_scene *scene, uint32_t index, uint32_t parent)
{
    uint32_t current = parent;
    for (uint32_t steps = 0; current != ZSG_NIL && steps <= scene->capacity;
         steps++) {
        if (current == index) return true;
        current = scene->nodes[current].parent;
    }
    return current != ZSG_NIL;
}

static bool zsg__preserved_local(const zsg_scene *scene, const zsg_node *node,
                                 uint32_t parent, zsg_trs *out)
{
    if (node->subtree_dirty) return false;
    zsg_mat4 desired = node->world;
    if (parent != ZSG_NIL) {
        if (scene->nodes[parent].dirty) return false;
        zsg_mat4 inverse;
        if (!zsg__mat_inverse(&scene->nodes[parent].world, &inverse) ||
            !zsg__mat_multiply(&inverse, &desired, &desired)) return false;
    }
    return zsg__mat_to_trs(&desired, out);
}

bool zsg_node_reparent(zsg_scene *scene, zsg_handle handle, zsg_handle parent,
                       zsg_reparent_mode mode)
{
    zsg_node *node = zsg__lookup(scene, handle);
    if (!node || (mode != ZSG_REPARENT_PRESERVE_LOCAL &&
                  mode != ZSG_REPARENT_PRESERVE_WORLD)) return false;
    uint32_t parent_index = ZSG_NIL;
    if (!zsg__null_handle(parent)) {
        if (!zsg__lookup(scene, parent)) return false;
        parent_index = parent.index;
    }
    if (zsg__cycle(scene, handle.index, parent_index)) return false;
    uint32_t old_parent = node->parent;
    if (old_parent == parent_index) return true;
    zsg_trs local = node->local;
    if (mode == ZSG_REPARENT_PRESERVE_WORLD &&
        !zsg__preserved_local(scene, node, parent_index, &local)) return false;
    zsg__detach(scene, handle.index);
    if (old_parent != ZSG_NIL) zsg__mark_bounds(scene, old_parent);
    zsg__attach(scene, handle.index, parent_index);
    node->local = local;
    zsg__mark_transform(scene, handle.index);
    return true;
}

bool zsg_set_local(zsg_scene *scene, zsg_handle handle, const zsg_trs *local)
{
    if (!zsg__ok(scene) || !local) return false;
    zsg_trs copy = *local;
    if (!zsg__trs_normalize(&copy)) return false;
    zsg_node *node = zsg__lookup(scene, handle);
    if (!node) return false;
    if (zsg__trs_equal(&node->local, &copy)) return true;
    node->local = copy;
    zsg__mark_transform(scene, handle.index);
    return true;
}

bool zsg_get_local(const zsg_scene *scene, zsg_handle handle, zsg_trs *out)
{
    if (!out) return false;
    const zsg_node *node = zsg__lookup_const(scene, handle);
    if (!node) return false;
    zsg_trs result = node->local;
    *out = result;
    return true;
}

bool zsg_get_world(const zsg_scene *scene, zsg_handle handle, zsg_mat4 *out)
{
    if (!out) return false;
    const zsg_node *node = zsg__lookup_const(scene, handle);
    if (!node || node->dirty) return false;
    zsg_mat4 result = node->world;
    *out = result;
    return true;
}

static bool zsg__aabb_valid(const zsg_aabb *bounds)
{
    if (!bounds->valid) return true;
    for (size_t i = 0; i < 3; i++) {
        if (!isfinite(bounds->min[i]) || !isfinite(bounds->max[i]) ||
            bounds->min[i] > bounds->max[i]) return false;
    }
    return true;
}

bool zsg_set_local_bounds(zsg_scene *scene, zsg_handle handle,
                          const zsg_aabb *bounds)
{
    if (!zsg__ok(scene) || !bounds) return false;
    zsg_aabb copy = *bounds;
    if (!zsg__aabb_valid(&copy)) return false;
    zsg_node *node = zsg__lookup(scene, handle);
    if (!node) return false;
    if (!copy.valid) copy = zsg_aabb_empty();
    node->local_bounds = copy;
    zsg__mark_bounds(scene, handle.index);
    return true;
}

bool zsg_get_world_bounds(const zsg_scene *scene, zsg_handle handle,
                          zsg_aabb *out)
{
    if (!out) return false;
    const zsg_node *node = zsg__lookup_const(scene, handle);
    if (!node || node->bounds_dirty) return false;
    zsg_aabb result = node->world_bounds;
    *out = result;
    return true;
}
