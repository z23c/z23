/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVORONOI_H
#define ZVORONOI_H

#include <stddef.h>
#include <stdint.h>

enum { ZV_SITES = 64, ZV_DOMAIN = 64, ZV_VERTICES = ZV_DOMAIN + ZV_SITES };
enum { ZV_BOUNDARY = -1 };
typedef struct { double x, y; } zv_point;
typedef struct {
    zv_point p;
    double weight, value;
} zv_site;

typedef struct {
    size_t count, corners;
    zv_site sites[ZV_SITES];
    zv_point domain[ZV_DOMAIN];
} zv_input;

typedef struct {
    size_t count;
    zv_point vertex[ZV_VERTICES];
    int incoming[ZV_VERTICES]; /* Neighbor across edge ending at this vertex. */
    double area;
    zv_point centroid;
} zv_cell;

typedef struct {
    zv_cell cells[ZV_SITES];
    double energy;
    uint64_t digest;
} zv_diagram;

/* Objects must be disjoint. Discard output on failure. */
bool zv_build(const zv_input *in, zv_diagram *out);
/* One unweighted step. Scratch receives the diagram before movement. */
bool zv_lloyd(zv_input *in, zv_diagram *scratch);
/* Uses only unweighted samples, including the boundary of their convex hull. */
bool zv_sibson(const zv_input *in, zv_point q, double *value);

#endif
