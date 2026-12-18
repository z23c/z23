/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDECALS_H
#define ZDECALS_H

#include <stddef.h>
#include <stdint.h>

enum { ZDEC_VERTICES = 9, ZDEC_PLANES = 6 };

typedef struct { float x, y, z; } zdec_vec;
typedef struct { float x, y, z, w; } zdec_quat;
typedef struct {
    zdec_vec center, half;
    zdec_quat rot;
    float cos_max_angle, depth_fade;
    uint64_t lifetime, fade_out;
    uint32_t layer, material_id;
    uint64_t clusters;
    bool pinned;
} zdec_decal;

typedef struct { double u, v, weight; } zdec_hit;
typedef struct {
    double position[3], local[3];
    zdec_hit hit;
} zdec_vertex;
typedef struct {
    size_t count;
    zdec_vertex vertices[ZDEC_VERTICES];
} zdec_polygon;

bool zdec_valid(const zdec_decal *d);
bool zdec_project(const zdec_decal *d, zdec_vec point, zdec_vec normal,
                  uint64_t age, zdec_hit *hit);
/* Winding defines the face normal. Bias affects only position. */
bool zdec_clip(const zdec_decal *d, const zdec_vec triangle[3], float eps,
               uint64_t age, zdec_polygon *out);

typedef struct {
    zdec_decal decal;
    uint64_t born, spawn_seq;
} zdec_slot;
typedef struct {
    zdec_slot *slots;
    size_t cap, cursor, count;
    uint64_t now, sequence;
} zdec_pool;
typedef struct { zdec_vec normal; float offset; } zdec_plane;
typedef struct {
    zdec_plane planes[ZDEC_PLANES];
    size_t count;
    uint64_t clusters;
} zdec_view;

bool zdec_init(zdec_pool *pool, zdec_slot *storage, size_t cap);
bool zdec_tick(zdec_pool *pool, uint64_t now);
bool zdec_spawn(zdec_pool *pool, const zdec_decal *d);
/* Supply cap indices. Returns SIZE_MAX on error. */
size_t zdec_visible(const zdec_pool *pool, const zdec_view *view,
                    size_t *indices, size_t capacity);
uint64_t zdec_digest(const zdec_pool *pool);

#endif
