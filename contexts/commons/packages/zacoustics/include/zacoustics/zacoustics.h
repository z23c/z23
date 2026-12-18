/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZACOUSTICS_H
#define ZACOUSTICS_H

#include <stddef.h>
#include <stdint.h>

enum { ZACO_BANDS = 4, ZACO_FACES = 6, ZACO_MAX_TAPS = 25 };
typedef enum {
    ZACO_CARPET, ZACO_WOOD_PANEL, ZACO_DRYWALL,
    ZACO_CONCRETE_WET, ZACO_CERAMIC_TILE, ZACO_WATER_SURFACE
} zaco_material;

typedef struct { double x, y, z; } zaco_point;
typedef struct { double band[ZACO_BANDS]; } zaco_spectrum;
typedef struct {
    zaco_point size;
    zaco_spectrum face[ZACO_FACES]; /* low then high for x, y, z */
    zaco_spectrum air_per_m;
} zaco_room;

typedef struct {
    double delay_s, gain_4band[ZACO_BANDS], azimuth_rad, elevation_rad;
    unsigned order;
    zaco_point image;
} zaco_tap;
typedef struct {
    size_t count;
    zaco_tap taps[ZACO_MAX_TAPS];
} zaco_response;

typedef struct {
    double y_min, y_max, z_min, z_max; /* opening in x = 0 */
    double aperture;
    zaco_spectrum wall_gain;
} zaco_portal;
typedef struct {
    zaco_point crossing;
    double distance_m, bend_rad;
    zaco_spectrum gain;
} zaco_path;

/* Frequencies in Hz are 125, 500, 2000 and 8000, in that order.
 * Return false without writing on error. Outputs must be disjoint from inputs. */
bool zaco_preset(zaco_material material, zaco_spectrum *out);
bool zaco_rt60(const zaco_room *room, zaco_spectrum *seconds);
bool zaco_reflections(const zaco_room *room, zaco_point source, zaco_point listener,
                      unsigned order, zaco_response *out);
bool zaco_propagate(const zaco_portal *door, zaco_point source, zaco_point listener,
                    zaco_path *out);
/* Non-cryptographic fingerprint of an ordered binary64 sequence. */
bool zaco_digest(const double *values, size_t count, uint64_t *out);

#endif
