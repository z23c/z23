/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIGHTGRID_H
#define ZLIGHTGRID_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} zlg_vec;
typedef struct {
    uint32_t nx, ny, nz;
    double near_z, far_z, tan_x, tan_y;
} zlg_view;
typedef struct {
    zlg_vec lo, hi;
    size_t offset, count;
} zlg_cell;
typedef enum { ZLG_POINT, ZLG_SPOT, ZLG_SPHERE, ZLG_TUBE } zlg_type;
typedef struct {
    zlg_type type;
    zlg_vec position, axis, end;
    double range, softening, lumens;
    double inner_cos, outer_cos, radius;
} zlg_light;
typedef struct {
    zlg_view view;
    zlg_cell *cells;
    size_t count, max_lights;
    uint32_t *indices;
    size_t used;
    bool ready;
} zlg_grid;
typedef struct {
    double illuminance;
    zlg_vec representative;
    double specular_scale;
} zlg_sample;

bool zlg_build(zlg_grid *grid, zlg_view view, zlg_cell *cells, size_t capacity, size_t max_lights);
const zlg_cell *zlg_lookup(const zlg_grid *grid, zlg_vec probe);
bool zlg_assign(zlg_grid *grid, const zlg_light *lights, size_t n, uint32_t *indices,
                size_t capacity);
double zlg_attenuation(double distance, double range, double softening);
bool zlg_evaluate(const zlg_light *light, zlg_vec probe, zlg_vec reflection, double roughness,
                  zlg_sample *out);
uint64_t zlg_digest(const zlg_grid *grid);
#endif
