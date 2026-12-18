/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSG_INTERNAL_H
#define ZSG_INTERNAL_H

#include "zscenegraph/zscenegraph.h"

#include <stddef.h>

#define ZSG_NIL UINT32_MAX
#define ZSG_MAGIC UINT32_C(0x5a534731)

bool zsg__ok(const zsg_scene *scene);
bool zsg__null_handle(zsg_handle handle);
zsg_node *zsg__lookup(zsg_scene *scene, zsg_handle handle);
const zsg_node *zsg__lookup_const(const zsg_scene *scene, zsg_handle handle);
zsg_handle zsg__handle(const zsg_scene *scene, uint32_t index);
bool zsg__overlap(const void *a, size_t a_size, const void *b, size_t b_size);

void zsg__mark_transform(zsg_scene *scene, uint32_t root);
void zsg__mark_bounds(zsg_scene *scene, uint32_t root);
void zsg__attach(zsg_scene *scene, uint32_t index, uint32_t parent);
void zsg__detach(zsg_scene *scene, uint32_t index);

bool zsg__trs_normalize(zsg_trs *trs);
bool zsg__trs_equal(const zsg_trs *a, const zsg_trs *b);
zsg_mat4 zsg__mat_identity(void);
bool zsg__mat_finite(const zsg_mat4 *matrix);
bool zsg__mat_from_trs(const zsg_trs *trs, zsg_mat4 *out);
bool zsg__mat_multiply(const zsg_mat4 *a, const zsg_mat4 *b, zsg_mat4 *out);
bool zsg__mat_inverse(const zsg_mat4 *matrix, zsg_mat4 *out);
bool zsg__mat_to_trs(const zsg_mat4 *matrix, zsg_trs *out);

bool zsg__aabb_transform(const zsg_aabb *bounds, const zsg_mat4 *matrix,
                         zsg_aabb *out);
void zsg__aabb_union(zsg_aabb *target, const zsg_aabb *other);

#endif
