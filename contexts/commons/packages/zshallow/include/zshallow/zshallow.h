#ifndef ZSHALLOW_H
#define ZSHALLOW_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double h, hu, hv; } zshw_cell;
typedef struct {
    size_t nx, nz;
    double dx, gravity;
    const double *bed;
    zshw_cell *cells;
} zshw_grid;

typedef struct { double x, y, z; } zshw_vec;
typedef struct {
    double eta, u, v;
    zshw_vec normal;
} zshw_surface;
typedef struct {
    zshw_vec center, velocity, omega;
    double density, drag, angular_drag; /* water density and drag coefficients */
} zshw_body;
typedef struct {
    zshw_vec center; /* world coordinates */
    double area, height;
} zshw_voxel;
typedef struct {
    zshw_vec force, torque;
    double volume;
} zshw_load;

/* Arrays hold nx*nz entries, x fastest. Scratch must be disjoint. */
bool zshw_limit(const zshw_grid *grid, double *dt);
bool zshw_step(zshw_grid *grid, double dt, zshw_cell *scratch, size_t count);
double zshw_volume(const zshw_grid *grid);
uint64_t zshw_digest(const zshw_grid *grid);

/* Coordinates span [0,nx*dx] x [0,nz*dx]. Impulse is added velocity. */
bool zshw_wake(zshw_grid *grid, double x, double z, double radius, double du, double dv);
bool zshw_sample(const zshw_grid *grid, double x, double z, zshw_surface *out);
bool zshw_buoyancy(const zshw_grid *grid, const zshw_body *body,
                   const zshw_voxel *voxels, size_t count, zshw_load *out);
#endif
