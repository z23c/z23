/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOM_INTERNAL_H
#define ZOM_INTERNAL_H

#include "zobjmesh/zobjmesh.h"

enum { ZOM_NAME = 64, ZOM_POLY = 64 };

typedef struct {
    const char *data;
    size_t len;
} zom_span;

typedef struct zom_job {
    zom_span src;
    zom_buffers buf;
    zom_mesh mesh;
    size_t seen_positions;
    size_t seen_texcoords;
    size_t seen_normals;
    char object[ZOM_NAME];
    char group_name[ZOM_NAME];
    char mtl_name[ZOM_NAME];
    uint32_t material_id;
    size_t span_begin;
    int span_live;
} zom_job;

int zom_is_ws(char c);
int zom_next_line(zom_span *src, zom_span *line);
int zom_next_tok(zom_span *line, zom_span *tok);
int zom_tok_is(zom_span tok, const char *lit);
int zom_parse_f32(zom_span tok, float *out);
int zom_parse_index(zom_span tok, int64_t *out);
int zom_take_f32s(zom_span *line, float *out, size_t n);
void zom_copy_trunc(char *dst, size_t cap, const char *s, size_t n);
void zom_trim_comment(zom_span *line);

int zom_parse_records(zom_job *job);
int zom_build_mesh(zom_job *job);

void zom_add_poly_normal(double *smooth, const float *pos, const zom_corner *c,
                         uint32_t n);
void zom_unit_vec(const double *in, float *out);
void zom_accum_tangents(zom_vertex *verts, const uint32_t *index, size_t nidx);
void zom_finish_tangents(zom_vertex *verts, size_t n);

void zom_material_reset(zom_material *m, const char *name, size_t nlen);

#endif
