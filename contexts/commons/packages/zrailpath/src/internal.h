/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRP_INTERNAL_H
#define ZRP_INTERNAL_H

#include "zrailpath/zrailpath.h"
#include <math.h>

#define ZRP_ARC_TOL 1e-9
#define ZRP_GRAVITY 9.80665
#define ZRP_CLEARANCE 0.05
#define ZRP_MAX_SPEED 200.0
#define ZRP_MAX_LENGTH 1e7

typedef struct { uint32_t blocks[ZRP_MAX_SEGMENTS]; } zrp_footprint;

double zrp_norm(zs_vec v);
zs_vec zrp_sub(zs_vec a, zs_vec b);
bool zrp_valid_segment(const zrp_network *n, size_t id);
bool zrp_valid_train(const zrp_network *n, size_t id);
bool zrp_valid_location(const zrp_network *n, zrp_location p);
size_t zrp_next(const zrp_network *n, size_t id, zrp_direction dir);
double zrp_boundary(const zrp_segment *segment, unsigned edge);
unsigned zrp_block(const zrp_segment *segment, double s);
enum zcontract_err zrp_walk(const zrp_network *n, zrp_location *p, double distance);
enum zcontract_err zrp_layout(const zrp_network *n, zrp_train *train);
enum zcontract_err zrp_occupancy(const zrp_network *n, const zrp_train *train, size_t id,
                                zrp_footprint *body);
void zrp_mark(zrp_network *n, size_t id, const zrp_footprint *body);

#endif
