/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMESHER_H
#define ZMESHER_H
#include <stddef.h>

typedef struct {
    double x, y;
} zmsh_point;
typedef struct {
    double x, y, z;
} zmsh_point3;
typedef struct {
    size_t v[3];
} zmsh_tri;
typedef struct {
    size_t v[4];
} zmsh_tet;
typedef struct {
    double signed_area_m2, min_angle_rad, max_angle_rad, aspect_ratio;
} zmsh_tri_metrics;
typedef struct {
    double signed_volume_m3, min_dihedral_rad, radius_ratio;
} zmsh_tet_metrics;
typedef struct {
    zmsh_tri face;
    size_t from, to;
} zmsh_work;
typedef struct {
    const zmsh_point *points;
    size_t n;
    const zmsh_tri *faces;
    size_t count;
} zmsh_mesh;

// All buffers are disjoint. Return zero/false and clear outputs on failure.
// Supply 2*n+1 work entries. Output capacity need only fit the final faces.
size_t zmsh_delaunay_2d(const zmsh_point *p, size_t n, zmsh_tri *out, size_t cap, zmsh_work *work,
                        size_t slots);
bool zmsh_tri_quality(zmsh_point a, zmsh_point b, zmsh_point c, zmsh_tri_metrics *out);
// One sequential sweep in vertex order, keeping boundary and unsafe vertices fixed.
bool zmsh_laplacian_smooth(zmsh_mesh mesh, zmsh_point *out, size_t cap);
bool zmsh_refine_max_area(zmsh_mesh mesh, double max_area_m2, zmsh_point *p, size_t pcap, size_t *n,
                          zmsh_tri *t, size_t tcap, size_t *count);
// Lower loop 0..3 CCW as seen from above, corresponding upper loop 4..7.
size_t zmsh_hex_to_tets(const zmsh_point3 *hex, size_t n, zmsh_tet *out, size_t cap);
bool zmsh_tet_quality(zmsh_point3 a, zmsh_point3 b, zmsh_point3 c, zmsh_point3 d,
                      zmsh_tet_metrics *out);
#endif
