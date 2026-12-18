/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOBJMESH_H
#define ZOBJMESH_H

#include <stddef.h>
#include <stdint.h>

/*
 * Caller-owned OBJ and MTL reader. No heap: every array belongs to the
 * caller. Faces with 3..64 corners are fanned from corner 0. Identical
 * corners (position slot, uv slot, normal slot, material) weld into one
 * vertex. When a corner omits vn, the mesh stores the area-weighted smooth
 * normal of that position. UV tangents and a handedness of -1 or +1 are
 * filled when a corner carries a uv. Absolute indices may refer to records
 * later in the file. Relative indices use only records seen before the face.
 * Position records may all carry RGB or all omit it.
 *
 * On failure the mesh is zeroed and supplied pools clear unless they
 * overlap the input text or their byte sizes cannot be represented.
 * material_count is the number of materials already stored; a usemtl name
 * that is not present is appended. A failing call sets *material_count to 0.
 */

enum zom_status {
    ZOM_OK = 0,
    ZOM_ERR_ARG = 1,
    ZOM_ERR_SYNTAX = 2,
    ZOM_ERR_NONFINITE = 3,
    ZOM_ERR_INDEX = 4,
    ZOM_ERR_CAPACITY = 5
};

enum { ZOM_NO_ATTR = -1 };

typedef struct zom_vertex {
    float pos[3];
    float nrm[3];
    float uv[2];
    union {
        struct {
            float tan[4];   /* xyz unit tangent, w handedness -1, 0 or +1 */
            float bitan[3]; /* handedness * cross(normal, tangent) */
        };
        struct { double t[3], b[3]; } sums; /* scratch until frame emission */
    };
    uint32_t material;
    int32_t attr_v;
    int32_t attr_vt; /* ZOM_NO_ATTR when the face omitted vt */
    int32_t attr_vn; /* ZOM_NO_ATTR when the face omitted vn */
} zom_vertex;

typedef struct zom_material {
    char name[64];
    float ka[3];
    float kd[3];
    float ks[3];
    float ke[3];
    float ns;
    float d;
    float tr;
    float ni;
    char map_kd[96];
    char map_bump[96];
    char map_roughness[96];
} zom_material;

typedef struct zom_group {
    char object[64];
    char group[64];
    char material[64];
    uint32_t material_id;
    uint32_t index_begin;
    uint32_t index_count;
} zom_group;

typedef struct zom_corner {
    int32_t v;
    int32_t vt;
    int32_t vn;
    uint32_t material;
} zom_corner;

typedef struct zom_buffers {
    float *pos;          size_t pos_cap;     /* vec3 */
    float *uv;           size_t uv_cap;      /* vec2 */
    float *nrm;          size_t nrm_cap;     /* vec3 */
    double *smooth;                           /* vec3, one per pos_cap */
    zom_corner *corners; size_t corner_cap;
    zom_vertex *verts;   size_t vert_cap;
    uint32_t *index;     size_t index_cap;
    zom_material *materials; size_t material_cap;
    zom_group *groups;   size_t group_cap;
    float *rgb;                               /* optional vec3, one per pos_cap */
} zom_buffers;

typedef struct zom_mesh {
    size_t positions;
    size_t texcoords;
    size_t normals;
    size_t corners;
    size_t vertices;
    size_t indices;
    size_t materials;
    size_t groups;
    int generated_normals;
    int has_colors;
} zom_mesh;

int zom_parse_obj(const char *text, size_t len, const zom_buffers *buf,
                  size_t *material_count, zom_mesh *mesh);

int zom_parse_mtl(const char *text, size_t len, zom_material *out, size_t cap,
                  size_t *count);

const char *zom_status_text(int status);

#endif
