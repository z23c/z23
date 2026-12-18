// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZCAD_H
#define ZCAD_H
#include <stddef.h>
#include <stdint.h>

enum { ZCAD_PARAMS = 32, ZCAD_POINTS = 32, ZCAD_CONSTRAINTS = 64,
       ZCAD_PROFILE = 128, ZCAD_TRIANGLES = 4096 };

struct zcad_param {
    char name[24];
    double value, min_val, max_val;
    uint64_t revision;
};
struct zcad_param_table {
    size_t count;
    struct zcad_param entries[ZCAD_PARAMS];
};
bool zcad_param_add(struct zcad_param_table *, const char *name, double value,
                    double min_val, double max_val);
bool zcad_param_set(struct zcad_param_table *, const char *name, double value);

struct zcad_point { double x, y; bool fixed; };
enum zcad_kind {
    ZCAD_CON_FIXED_XY, ZCAD_CON_COINCIDENT, ZCAD_CON_HORIZONTAL,
    ZCAD_CON_VERTICAL, ZCAD_CON_DISTANCE, ZCAD_CON_PERPENDICULAR,
    ZCAD_CON_PARALLEL, ZCAD_CON_POINT_ON_CIRCLE
};
// FIXED_XY fixes a to (value,y). Circle uses point a, center b, radius value.
// Angular constraints compare directed segments ab and cd.
struct zcad_constraint {
    enum zcad_kind kind;
    size_t a, b, c, d;
    double value, y;
};
struct zcad_sketch {
    size_t point_count, constraint_count;
    struct zcad_point points[ZCAD_POINTS];
    struct zcad_constraint constraints[ZCAD_CONSTRAINTS];
};
struct zcad_result { bool converged; unsigned iterations; double max_residual; };
struct zcad_result zcad_sketch_solve(struct zcad_sketch *);

struct zcad_xy { double x, y; };
struct zcad_vec { double x, y, z; };
struct zcad_triangle { struct zcad_vec v0, v1, v2; };
struct zcad_mesh {
    size_t count;
    struct zcad_triangle triangles[ZCAD_TRIANGLES];
};
// Simple CCW polygon without a repeated closing vertex.
bool zcad_extrude_profile(const struct zcad_xy *, size_t n, double height_m,
                          struct zcad_mesh *);
// Positive radii, strictly increasing z. Both ends capped to the Z axis.
bool zcad_revolve_profile(const struct zcad_xy *, size_t n, size_t segments,
                          struct zcad_mesh *);

// Axis intersects the perpendicular face at origin. Row-major p' = R p + t.
struct zcad_face { struct zcad_vec origin, axis; };
struct zcad_transform { double rot[9], trans[3]; };
bool zcad_mate_coaxial_planar(struct zcad_face a, struct zcad_face b,
                             struct zcad_transform *);
#endif
