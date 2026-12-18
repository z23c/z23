/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMAGNET_H
#define ZMAGNET_H
#include <stddef.h>

typedef struct { double x, y, z; } zm_vec;
typedef struct { zm_vec position, velocity; } zm_particle;
typedef struct { zm_vec first, last; double current, core; } zm_segment;

/* SI units. Displacements point from the source to the observation point. */
bool zm_dipole(zm_vec moment, zm_vec r, zm_vec *field);
bool zm_pair(zm_vec source, zm_vec target, zm_vec r, zm_vec *force, zm_vec *torque);
bool zm_filament(const zm_segment *segments, size_t count, size_t capacity,
                 zm_vec point, zm_vec *field);
/* Center at the origin, axis +z. Current is total ampere-turns.
   Length zero selects a single circular loop. */
bool zm_coil(double radius, double length, double current, zm_vec r, zm_vec *field);
/* Supply fields at the midpoint after a half drift. */
bool zm_boris(zm_particle *particle, double charge, double mass, double dt,
              zm_vec electric, zm_vec magnetic);
bool zm_eddy(zm_vec velocity, zm_vec magnetic, double area, double conductivity,
             double thickness, zm_vec *force);
bool zm_brake(zm_vec *velocity, zm_vec magnetic, double area, double conductivity,
              double thickness, double mass, double dt);
#endif
