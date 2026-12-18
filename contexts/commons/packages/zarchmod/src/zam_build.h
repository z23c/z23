/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: internal emission helpers shared by the zarchmod generators.
 */
#ifndef ZAM_BUILD_H
#define ZAM_BUILD_H

#include "zarchmod/zarchmod.h"

int zam_finite(float v);
int zam_segments(float length, float tile, uint32_t *out);
float zam_lerp(float a, float b, uint32_t i, uint32_t n);
int zam_unit3(double x, double y, double z, float *ox, float *oy, float *oz);

int zam_emit_mark(const struct zam_mesh *mesh, uint32_t *vertex_mark,
                  uint32_t *index_mark);
void zam_emit_undo(struct zam_mesh *mesh, uint32_t vertex_mark,
                   uint32_t index_mark);

int zam_emit_vert(struct zam_mesh *mesh, float px, float py, float pz,
                  float nx, float ny, float nz, float u, float v);
int zam_emit_tri(struct zam_mesh *mesh, uint32_t a, uint32_t b, uint32_t c);

/* Four sequential corners. The stored normal is the unit geometric normal
 * of triangle 0-1-2. */
int zam_emit_poly(struct zam_mesh *mesh, float x0, float y0, float z0,
                  float x1, float y1, float z1, float x2, float y2, float z2,
                  float x3, float y3, float z3);

/* Same corners, wound so the geometric normal has a positive dot with want. */
int zam_emit_sided(struct zam_mesh *mesh, float x0, float y0, float z0,
                   float x1, float y1, float z1, float x2, float y2, float z2,
                   float x3, float y3, float z3, float wx, float wy, float wz);

/* Closed box, x1>x0, y1>y0, z1>z0, outward normals. */
int zam_emit_box(struct zam_mesh *mesh, float x0, float y0, float z0, float x1,
                 float y1, float z1);

/* AABB of vertices written at and after vertex_mark. */
int zam_emit_bounds(const struct zam_mesh *mesh, uint32_t vertex_mark,
                    struct zam_aabb *bounds);

#endif
