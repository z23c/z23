/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: single-scattering sky and spherical harmonic light probes. */
#ifndef ZGI_H
#define ZGI_H

#include <stdbool.h>
#include <stdint.h>

#define ZGI_MAX_X 8
#define ZGI_MAX_Y 4
#define ZGI_MAX_Z 8
#define ZGI_MAX_PROBES (ZGI_MAX_X * ZGI_MAX_Y * ZGI_MAX_Z)
#define ZGI_SH_COUNT 9

/* A point, a direction or linear RGB (x red, y green, z blue). Y is up. */
struct zgi_vec3 {
    float x, y, z;
};

struct zgi_vec3 zgi_v3(float x, float y, float z);
struct zgi_vec3 zgi_add(struct zgi_vec3 a, struct zgi_vec3 b);
struct zgi_vec3 zgi_sub(struct zgi_vec3 a, struct zgi_vec3 b);
struct zgi_vec3 zgi_mul(struct zgi_vec3 a, struct zgi_vec3 b); /* per component */
struct zgi_vec3 zgi_scale(struct zgi_vec3 a, float s);
float zgi_dot(struct zgi_vec3 a, struct zgi_vec3 b);

struct zgi_sky {
    struct zgi_vec3 sun_dir; /* unit vector toward the sun */
    float sun_irradiance;    /* above the atmosphere, facing the sun */
    float haze;              /* aerosol density multiplier, 1 is clear air */
    float eye_height_m;
};

/* Second-order (nine term) spherical harmonic radiance, one RGB per term. */
struct zgi_sh9 {
    struct zgi_vec3 c[ZGI_SH_COUNT];
};

struct zgi_probe_grid {
    uint32_t nx, ny, nz;
    struct zgi_vec3 origin, spacing; /* probe (0,0,0) and step, metres */
    struct zgi_sh9 probes[ZGI_MAX_PROBES];
};

/* A small one-sided surface that emits and reflects light. */
struct zgi_patch {
    struct zgi_vec3 pos, normal;
    struct zgi_vec3 emission; /* emitted radiance */
    struct zgi_vec3 albedo;   /* diffuse reflectance, each in [0,1] */
    float area_m2;
};

/* Sky. Angles are radians; azimuth 0 faces +Z and grows toward +X. */
bool zgi_sky_init(struct zgi_sky *sky, float sun_elevation, float sun_azimuth);
/* Finite sun direction, non-negative finite irradiance and haze, eye 0..50 km. */
bool zgi_sky_valid(const struct zgi_sky *sky);
/* Radiance along view, including the sun disk. Invalid input gives black. */
struct zgi_vec3 zgi_sky_eval(const struct zgi_sky *sky, struct zgi_vec3 view);
/* Direct sun irradiance at the eye after atmospheric extinction. */
struct zgi_vec3 zgi_sun_at_eye(const struct zgi_sky *sky);
/* Blend a surface color with in-scattered light over distance_m metres. */
struct zgi_vec3 zgi_aerial_fog(const struct zgi_sky *sky, struct zgi_vec3 scene,
                               struct zgi_vec3 view, float distance_m);
/* Filmic curve, each channel in [0,1). NaN and negatives map to 0. */
struct zgi_vec3 zgi_tonemap_aces(struct zgi_vec3 hdr);

/* Probes. Adders accumulate and return false, unchanged, on invalid input. */
bool zgi_sh9_add_dir_light(struct zgi_sh9 *sh, struct zgi_vec3 toward_light,
                           struct zgi_vec3 irradiance);
/* Adds the sky dome and the direct sun. */
bool zgi_sh9_project_sky(struct zgi_sh9 *sh, const struct zgi_sky *sky);
struct zgi_vec3 zgi_sh9_eval_irradiance(const struct zgi_sh9 *sh, struct zgi_vec3 normal);

/* Clears the grid. Counts are 1..ZGI_MAX_*, spacing is positive. */
bool zgi_grid_init(struct zgi_probe_grid *g, uint32_t nx, uint32_t ny, uint32_t nz,
                   struct zgi_vec3 origin, struct zgi_vec3 spacing);
/* Adds the same radiance, such as a projected sky, to every probe. */
bool zgi_grid_add_sh(struct zgi_probe_grid *g, const struct zgi_sh9 *sh);
bool zgi_grid_add_point_light(struct zgi_probe_grid *g, struct zgi_vec3 pos,
                              struct zgi_vec3 intensity);
/* One bounce: emission plus albedo times the irradiance arriving on the patch. */
bool zgi_grid_add_patch(struct zgi_probe_grid *g, const struct zgi_patch *patch,
                        struct zgi_vec3 incident);
/* Trilinear blend of the eight nearest probes, clamped to the grid bounds. */
bool zgi_grid_sample(const struct zgi_probe_grid *g, struct zgi_vec3 pos, struct zgi_sh9 *out);
/* Counts in range, finite origin, finite positive spacing. */
bool zgi_grid_valid(const struct zgi_probe_grid *g);
/* FNV-1a-64 of the layout and active probes. Invalid grid gives 0. */
uint64_t zgi_digest(const struct zgi_probe_grid *g);

/* Nearby cubic voxels. Zero initialize empty/absorbing cells. */
struct zgi_cell {
    struct zgi_vec3 emission, albedo, axis; /* L1-normalized surface normal */
};

bool zgi_inject(struct zgi_cell *cell, struct zgi_vec3 normal,
                struct zgi_vec3 emission, struct zgi_vec3 albedo);

/* links as produced by zl_visibility (+X,-X,+Y,-Y,+Z,-Z, UINT32_MAX miss).
 * All four arrays are disjoint, nx*ny*nz entries each. Returns emission
 * plus orders 1..bounces in out. Zero bounces returns only emission. */
bool zgi_near(uint32_t nx, uint32_t ny, uint32_t nz, const uint32_t (*links)[6],
              const struct zgi_cell *cells, unsigned bounces,
              struct zgi_vec3 *scratch, struct zgi_vec3 *out);

extern const char zgi_near_frag330[];
extern const char zgi_near_comp450[];

#endif
