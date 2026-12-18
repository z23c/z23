/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZACOUSTICRAY_H
#define ZACOUSTICRAY_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zar_vec;
typedef struct { double band[3]; } zar_energy;
typedef struct {
    zar_vec normal;
    double offset;
    zar_energy absorption;
} zar_wall;
typedef struct {
    zar_vec source, listener;
    zar_energy air;
    unsigned order;
} zar_room;
typedef struct {
    zar_vec image;
    double distance;
    zar_energy energy;
    unsigned order;
    size_t wall[3];
} zar_path;
typedef struct {
    zar_vec a, b, c;
    zar_energy absorption;
} zar_triangle;
typedef struct {
    zar_vec source;
    zar_energy air;
    double speed, interval;
    uint64_t seed;
    unsigned rays, bounces;
} zar_trace;
typedef struct { double sabine, eyring; } zar_times;
typedef struct { double itd, left, right; } zar_stereo;

/* Outward unit planes bound n dot x <= offset. Returns zero without writes on error. */
size_t zar_images(zar_room room, const zar_wall *walls, size_t count,
                  zar_path *paths, size_t capacity);
/* Bin i samples remaining energy at i times interval seconds. Discard on failure. */
bool zar_decay(zar_trace trace, const zar_triangle *mesh, size_t count,
               zar_energy *curve, size_t bins);
bool zar_rt60(double volume, double surface, double absorption, zar_times *times);
/* Positive azimuth in radians points right. Positive ITD delays the left ear. */
bool zar_head(double azimuth, double radius, double speed, double hz, zar_stereo *ears);
/* Positive height in metres obstructs the direct path. Invalid inputs yield NaN. */
double zar_loss_db(double before, double after, double height, double wavelength);
#endif
