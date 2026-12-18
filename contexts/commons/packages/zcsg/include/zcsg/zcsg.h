/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCSG_H
#define ZCSG_H
#include <stddef.h>
typedef struct {
  double x, y, z;
} zcsg_vec;
typedef struct {
  zcsg_vec v[3];
} zcsg_triangle;
typedef struct {
  zcsg_triangle *tri;
  size_t count, capacity;
} zcsg_mesh;
typedef struct {
  double volume_m3, area_m2, centroid[3], mass_kg, inertia_kg_m2[9];
} zcsg_mass;
typedef enum { ZCSG_OP_UNION, ZCSG_OP_INTERSECT, ZCSG_OP_SUBTRACT } zcsg_op;
typedef struct {
  zcsg_vec normal, origin;
  size_t child[2];
} zcsg_node;
typedef struct {
  zcsg_vec v[64];
  size_t count, node;
  bool second;
} zcsg_polygon;
typedef struct {
  zcsg_node *nodes;
  size_t node_cap;
  zcsg_polygon *polys;
  size_t poly_cap;
} zcsg_workspace;

/* All buffers are caller-owned, disjoint and sized in elements. Failure clears
   output counts/records. Empty Boolean results succeed with count zero. */
bool zcsg_make_box(double cx, double cy, double cz, double sx, double sy,
                   double sz, zcsg_mesh *out);
bool zcsg_make_prism(double radius, double height, size_t sides,
                     zcsg_mesh *out);
bool zcsg_transform(zcsg_mesh *mesh, double rx, double ry, double rz, double tx,
                    double ty, double tz);
bool zcsg_validate_manifold(const zcsg_mesh *mesh);
bool zcsg_mass_properties(const zcsg_mesh *mesh, double density,
                          zcsg_mass *out);
bool zcsg_boolean(zcsg_op op, const zcsg_mesh *a, const zcsg_mesh *b,
                  zcsg_workspace *work, zcsg_mesh *out);
bool zcsg_export_stl_binary(const zcsg_mesh *mesh, const char *tag,
                            unsigned char *buf, size_t cap, size_t *len);
bool zcsg_export_stl_ascii(const zcsg_mesh *mesh, const char *name,
                           double tol_mm, char *buf, size_t cap, size_t *len);
#endif
