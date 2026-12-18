/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsg_internal.h"

static void zsg__sat_increment(uint64_t *value)
{
    if (*value != UINT64_MAX) (*value)++;
}

static bool zsg__enqueue_roots(zsg_scene *scene, bool bounds, uint32_t *count)
{
    uint32_t tail = 0;
    for (uint32_t root = scene->root_first; root != ZSG_NIL;
         root = scene->nodes[root].next_sibling) {
        bool pending = bounds ? scene->nodes[root].subtree_bounds_dirty
                              : scene->nodes[root].subtree_dirty;
        if (pending) {
            if (tail == scene->traversal_capacity) return false;
            scene->traversal[tail++] = root;
        }
    }
    *count = tail;
    return true;
}

bool zsg_update_transforms(zsg_scene *scene)
{
    if (!zsg__ok(scene)) return false;
    uint32_t head = 0;
    uint32_t tail;
    if (!zsg__enqueue_roots(scene, false, &tail)) return false;
    while (head < tail) {
        uint32_t index = scene->traversal[head++];
        zsg_node *node = &scene->nodes[index];
        if (node->dirty) {
            zsg_mat4 local;
            zsg_mat4 world;
            if (!zsg__mat_from_trs(&node->local, &local)) return false;
            if (node->parent == ZSG_NIL) {
                world = local;
            } else if (!zsg__mat_multiply(&scene->nodes[node->parent].world,
                                          &local, &world)) {
                return false;
            }
            node->world = world;
            node->dirty = false;
            zsg__sat_increment(&scene->matrix_updates);
        }
        for (uint32_t child = node->first_child; child != ZSG_NIL;
             child = scene->nodes[child].next_sibling) {
            if (scene->nodes[child].subtree_dirty) {
                if (tail == scene->traversal_capacity) return false;
                scene->traversal[tail++] = child;
            }
        }
    }
    for (uint32_t i = 0; i < tail; i++) {
        scene->nodes[scene->traversal[i]].subtree_dirty = false;
    }
    return true;
}

static bool zsg__push_dirty_children(zsg_scene *scene, uint32_t index,
                                     uint32_t *stack_size)
{
    for (uint32_t child = scene->nodes[index].first_child; child != ZSG_NIL;
         child = scene->nodes[child].next_sibling) {
        if (scene->nodes[child].subtree_bounds_dirty) {
            if (*stack_size == scene->traversal_capacity) return false;
            scene->traversal[(*stack_size)++] = child;
        }
    }
    return true;
}

static bool zsg__recompute_bounds(zsg_scene *scene, uint32_t index)
{
    zsg_node *node = &scene->nodes[index];
    if (node->subtree_dirty) return false;
    zsg_aabb result = zsg_aabb_empty();
    if (node->local_bounds.valid &&
        !zsg__aabb_transform(&node->local_bounds, &node->world, &result)) {
        return false;
    }
    for (uint32_t child = node->first_child; child != ZSG_NIL;
         child = scene->nodes[child].next_sibling) {
        zsg__aabb_union(&result, &scene->nodes[child].world_bounds);
    }
    node->world_bounds = result;
    node->bounds_dirty = false;
    zsg__sat_increment(&scene->bounds_updates);
    return true;
}

static void zsg__clear_visits(zsg_scene *scene, uint32_t stack_size)
{
    for (uint32_t i = 0; i < stack_size; i++) {
        scene->nodes[scene->traversal[i]].visit = false;
    }
}

bool zsg_update_bounds(zsg_scene *scene)
{
    if (!zsg__ok(scene)) return false;
    uint32_t stack_size;
    if (!zsg__enqueue_roots(scene, true, &stack_size)) return false;
    while (stack_size) {
        uint32_t index = scene->traversal[stack_size - 1u];
        zsg_node *node = &scene->nodes[index];
        if (!node->visit) {
            node->visit = true;
            if (!zsg__push_dirty_children(scene, index, &stack_size)) {
                zsg__clear_visits(scene, stack_size);
                return false;
            }
            continue;
        }
        stack_size--;
        if (node->bounds_dirty && !zsg__recompute_bounds(scene, index)) {
            scene->traversal[stack_size] = index;
            zsg__clear_visits(scene, stack_size + 1u);
            return false;
        }
        node->subtree_bounds_dirty = false;
        node->visit = false;
    }
    return true;
}
