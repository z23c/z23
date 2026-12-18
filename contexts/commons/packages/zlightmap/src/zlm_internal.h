/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLM_INTERNAL_H
#define ZLM_INTERNAL_H
#include <zlightmap/zlightmap.h>
#include <math.h>
typedef zlm_vec vec;
typedef zlm_triangle tri;
static inline vec add(vec a, vec b) { return (vec){a.x + b.x, a.y + b.y, a.z + b.z}; }
static inline vec sub(vec a, vec b) { return (vec){a.x - b.x, a.y - b.y, a.z - b.z}; }
static inline vec mul(vec a, vec b) { return (vec){a.x * b.x, a.y * b.y, a.z * b.z}; }
static inline vec scale(vec a, double b) { return (vec){a.x * b, a.y * b, a.z * b}; }
static inline double dot(vec a, vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline vec cross(vec a, vec b)
{
    return (vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static inline vec unit(vec a) { return scale(a, 1 / sqrt(dot(a, a))); }
static inline vec edge(const tri *t, int i) { return sub(t->vertex[i].pos, t->vertex[0].pos); }
static inline vec face(const tri *t) { return cross(edge(t, 1), edge(t, 2)); }
static inline double peak(vec a) { return fmax(a.x, fmax(a.y, a.z)); }
#define ZLM_SCALE 0x1p24
size_t zlm_size(zlm_tile t);
bool zlm_ok(zlm_buffer b);
bool zlm_disjoint(const void *a, size_t n, const void *b, size_t m);
bool zlm_check(zlm_scene s, zlm_tile t, void *out, size_t capacity, size_t stride);
zlm_texel zlm_surface(const tri *t, size_t id, double u, double v);
zlm_texel zlm_at(zlm_scene s, zlm_tile t, uint32_t x, uint32_t y);
size_t zlm_nearest(zlm_scene s, vec p, vec d, double minimum, double *distance);
vec zlm_diffuse_direction(uint64_t *state, vec normal);
#endif
