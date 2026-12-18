/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBIOME_H
#define ZBIOME_H

#include <stdint.h>
#include <stddef.h>

enum zbio_kind {
    ZBIO_OCEAN = 0, ZBIO_BEACH = 1, ZBIO_DESERT = 2, ZBIO_SAVANNA = 3,
    ZBIO_GRASSLAND = 4, ZBIO_TEMPERATE_FOREST = 5, ZBIO_RAINFOREST = 6,
    ZBIO_TAIGA = 7, ZBIO_TUNDRA = 8, ZBIO_ALPINE = 9, ZBIO_RIVER = 10,
    ZBIO_COUNT = 11
};

struct zbio_climate {
    float elevation; /* [-1, 1] */
    float temperature, moisture, river_factor; /* [0, 1] */
};

struct zbio_sample {
    enum zbio_kind primary, secondary;
    float primary_weight, secondary_weight;
    float surface_rgb[3];
    float tree_density;
};

struct zbio_world_cfg {
    uint64_t seed;
    float scale_m, sea_level, temp_lapse_rate, river_threshold;
};

bool zbio_eval_climate(const struct zbio_world_cfg *cfg, double world_x, double world_z,
                       struct zbio_climate *out);
bool zbio_classify(const struct zbio_climate *clim, float sea_level, float river_threshold,
                   struct zbio_sample *out);

/* Row-major, increasing x within rows and z between rows. Up to 65536 cells. */
bool zbio_sample_region(const struct zbio_world_cfg *cfg, double origin_x, double origin_z,
                        double step_m, uint32_t width, uint32_t height,
                        enum zbio_kind *out_grid, uint32_t biome_histogram[ZBIO_COUNT]);

/* Surface IDs extend the region palette without resizing legacy histograms. */
enum { ZBIO_ALPINE_CLIFF = ZBIO_ALPINE, ZBIO_SNOW_PEAK = ZBIO_COUNT,
       ZBIO_SURFACE_COUNT };
struct zbio_surface {
    unsigned kind;
    double sand, vegetation, rock, snow;
};

bool zbio_surface_eval(double elevation, double temperature, double moisture,
                       double slope, struct zbio_surface *out);

struct zbio_point { double x, z; };
struct zbio_frame { struct zbio_point position, tangent, normal; };
struct zbio_knot { struct zbio_point point, velocity; double arc; };
struct zbio_road {
    const struct zbio_knot *knots;
    size_t count;
    double half_width, shoulder;
};

/* Supply count writable knots. Keep them unchanged while using the road. */
bool zbio_road_init(struct zbio_road *road, const struct zbio_point *points,
                    size_t count, double half_width, double shoulder,
                    struct zbio_knot *knots);
bool zbio_road_eval(const struct zbio_road *road, double arc, struct zbio_frame *out);
/* Signed clearance from outer shoulder, including round ends. */
bool zbio_road_distance(const struct zbio_road *road, struct zbio_point p,
                        double *clearance, double *flatten);

struct zbio_site { double elevation, temperature, moisture, slope; };
struct zbio_scatter {
    struct zbio_point min, max;
    double min_dist;
    uint64_t seed;
    const struct zbio_road *roads;
    size_t road_count;
    bool (*sample)(struct zbio_point p, void *context, struct zbio_site *site);
    void *context;
    double min_elevation, max_elevation, max_slope;
    uint32_t biome_mask;
};

/* Zero indicates invalid bounds. Active and points each need capacity entries. */
size_t zbio_grid_size(const struct zbio_scatter *cfg);
bool zbio_scatter_points(const struct zbio_scatter *cfg, struct zbio_point *points,
                         size_t capacity, size_t *active, size_t *grid,
                         size_t grid_size, size_t *count);
uint64_t zbio_digest(const struct zbio_point *points, size_t count);

#endif
