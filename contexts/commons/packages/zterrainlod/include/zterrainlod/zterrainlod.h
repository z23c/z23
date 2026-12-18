// SPDX-License-Identifier: Apache-2.0
#ifndef ZTERRAINLOD_H
#define ZTERRAINLOD_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const double *height;
    size_t count;
    unsigned cells;
    double spacing;
} ztl_grid;

typedef struct {
    double x, z, clearance, focal_pixels, tolerance_pixels;
    double error_per_step, far_distance;
    unsigned patch_cells, max_lod;
} ztl_view;

enum { ZTL_LEFT = 1, ZTL_RIGHT = 2, ZTL_TOP = 4, ZTL_BOTTOM = 8 };
typedef struct {
    unsigned x, z, lod, stitch;
} ztl_patch;

typedef struct { double x, y, z; } ztl_vec;
typedef struct { double height; ztl_vec normal; } ztl_surface;
typedef struct { double t; ztl_vec normal; } ztl_hit;
typedef enum { ZTL_INVALID, ZTL_MISS, ZTL_HIT } ztl_result;

// Output buffers must be disjoint from all inputs. On capacity failure
// the patch buffer is scratch and count remains unchanged.
bool ztl_select(const ztl_grid *grid, const ztl_view *view,
                ztl_patch *patches, size_t capacity, size_t *count);
double ztl_screen_error(double error, double focal, double distance);
double ztl_alpha(double distance, double start, double end);
// Local vertex coordinates range from zero through patch_cells inclusive.
double ztl_vertex(const ztl_grid *grid, const ztl_view *view,
                  const ztl_patch *patch, unsigned i, unsigned j);
// Row-major remap for the two triangles per cell. Skip degenerate triples.
size_t ztl_index(unsigned cells, unsigned stitch, unsigned i, unsigned j);
bool ztl_sample(const ztl_grid *grid, double x, double z, ztl_surface *surface);
double ztl_bilinear(const ztl_grid *grid, double x, double z);
ztl_result ztl_ray(const ztl_grid *grid, ztl_vec origin, ztl_vec direction,
                   double limit, ztl_hit *hit);
uint64_t ztl_digest(const ztl_grid *grid);
#endif
