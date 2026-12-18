/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLUID_H
#define ZFLUID_H

#include <stdint.h>

#define ZFL2D_MAX 64u
#define ZFL3D_MAX 24u
#define ZFL2D_CELLS (ZFL2D_MAX * ZFL2D_MAX)
#define ZFL3D_CELLS (ZFL3D_MAX * ZFL3D_MAX * ZFL3D_MAX)

typedef enum {
    ZFL_OK = 0,
    ZFL_ERR_ARGS = 1,
    ZFL_ERR_BOUNDS = 2
} zfl_status;

typedef struct zfl_grid2d {
    uint32_t width;
    uint32_t height;
    uint32_t pressure_iterations;
    float ambient_temperature;
    float buoyancy_alpha;
    float buoyancy_beta;
    float vorticity;
    float density_dissipation;
    float cooling;
    float u[ZFL2D_CELLS];
    float v[ZFL2D_CELLS];
    float density[ZFL2D_CELLS];
    float temperature[ZFL2D_CELLS];
    float fuel[ZFL2D_CELLS];
    float u_next[ZFL2D_CELLS];
    float v_next[ZFL2D_CELLS];
    float density_next[ZFL2D_CELLS];
    float temperature_next[ZFL2D_CELLS];
    float fuel_next[ZFL2D_CELLS];
    float pressure[ZFL2D_CELLS];
    float divergence[ZFL2D_CELLS];
    uint8_t solid[ZFL2D_CELLS];
} zfl_grid2d;

typedef struct zfl_grid3d {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
    uint32_t pressure_iterations;
    float ambient_temperature;
    float buoyancy_alpha;
    float buoyancy_beta;
    float vorticity;
    float density_dissipation;
    float cooling;
    float u[ZFL3D_CELLS];
    float v[ZFL3D_CELLS];
    float w[ZFL3D_CELLS];
    float density[ZFL3D_CELLS];
    float temperature[ZFL3D_CELLS];
    float fuel[ZFL3D_CELLS];
    float u_next[ZFL3D_CELLS];
    float v_next[ZFL3D_CELLS];
    float w_next[ZFL3D_CELLS];
    float density_next[ZFL3D_CELLS];
    float temperature_next[ZFL3D_CELLS];
    float fuel_next[ZFL3D_CELLS];
    float pressure[ZFL3D_CELLS];
    float divergence[ZFL3D_CELLS];
    uint8_t solid[ZFL3D_CELLS];
} zfl_grid3d;

int zfl_init2d(zfl_grid2d *grid, uint32_t width, uint32_t height);
int zfl_init3d(zfl_grid3d *grid, uint32_t width, uint32_t height,
               uint32_t depth);
int zfl_set_solid2d(zfl_grid2d *grid, uint32_t x, uint32_t y, int solid);
int zfl_set_solid3d(zfl_grid3d *grid, uint32_t x, uint32_t y, uint32_t z,
                    int solid);

int zfl_step2d(zfl_grid2d *grid, float dt);
int zfl_step3d(zfl_grid3d *grid, float dt);
int zfl_step(zfl_grid2d *grid, float dt);
int zfl_project2d(zfl_grid2d *grid);
int zfl_project3d(zfl_grid3d *grid);

float zfl_sample_density2d(const zfl_grid2d *grid, float x, float y);
float zfl_sample_density3d(const zfl_grid3d *grid, float x, float y, float z);
float zfl_sample_density(const zfl_grid2d *grid, float x, float y);
void zfl_sample_velocity2d(const zfl_grid2d *grid, float x, float y,
                           float *out_u, float *out_v);
void zfl_sample_velocity3d(const zfl_grid3d *grid, float x, float y, float z,
                           float *out_u, float *out_v, float *out_w);
void zfl_sample_velocity(const zfl_grid2d *grid, float x, float y,
                         float *out_u, float *out_v);

float zfl_divergence2d(const zfl_grid2d *grid);
float zfl_divergence3d(const zfl_grid3d *grid);
float zfl_peak_curl2d(const zfl_grid2d *grid);
uint64_t zfl_digest2d(const zfl_grid2d *grid);
uint64_t zfl_digest3d(const zfl_grid3d *grid);

#endif
