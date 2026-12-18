/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSUBDIV_H
#define ZSUBDIV_H

enum { ZS_POINTS = 4096, ZS_CORNERS = 12288, ZS_RING = 1024 };
typedef struct { double x, y, z; } zs_vec;
typedef enum { ZS_CATMARK, ZS_LOOP, ZS_WARREN } zs_scheme;
typedef struct {
    int vertices, faces, corners;
    zs_vec point[ZS_POINTS];
    int offset[ZS_POINTS+1], index[ZS_CORNERS];
    double sharp[ZS_CORNERS];
} zs_mesh;

typedef struct {
    int edges, boundary, euler;
} zs_stats;

typedef struct {
    zs_vec position, u, v, normal;
    bool regular_frame;
} zs_sample;

typedef struct {
    int n;
    bool open;
    zs_vec p, neighbor[ZS_RING], face[ZS_RING], next[ZS_RING];
    double sharp[ZS_RING];
} zs_star;

typedef struct {
    int next[ZS_CORNERS], prev[ZS_CORNERS], twin[ZS_CORNERS];
    int face[ZS_CORNERS], edge[ZS_CORNERS], table[ZS_CORNERS*2];
    int first[ZS_POINTS], count[ZS_POINTS];
    zs_vec center[ZS_POINTS];
    zs_star star;
} zs_work;

bool zs_validate(const zs_mesh *, zs_scheme, zs_work *, zs_stats *);
bool zs_refine(const zs_mesh *, zs_scheme, zs_work *, zs_mesh *);
bool zs_limit(const zs_mesh *, zs_scheme, zs_work *, int vertex, zs_sample *);

#endif
