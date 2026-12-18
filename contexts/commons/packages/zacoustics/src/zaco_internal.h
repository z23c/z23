/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZACO_INTERNAL_H
#define ZACO_INTERNAL_H

#include "zacoustics/zacoustics.h"
#include <math.h>

#define ZACO_SPEED 343.0

bool zaco_disjoint(const void *a, size_t n, const void *b, size_t m);
bool zaco_valid_room(const zaco_room *room);
bool zaco_valid_point(zaco_point p);
double zaco_distance(zaco_point a, zaco_point b);

#endif
