/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

#include <stdint.h>
#include <string.h>

static int key_eq(const zom_vertex *a, const zom_corner *c)
{
    if (a->material != c->material) return 0;
    if (a->attr_v != c->v || a->attr_vt != c->vt) return 0;
    return a->attr_vn == c->vn;
}

static int find_vert(const zom_vertex *v, size_t n, const zom_corner *c, size_t *out)
{
    for (size_t i = 0; i < n; i++) {
        if (!key_eq(&v[i], c)) continue;
        *out = i;
        return 1;
    }
    return 0;
}

static int fill_new(zom_job *j, const zom_corner *c, zom_vertex *v)
{
    memset(v, 0, sizeof *v);
    if ((size_t)c->v >= j->mesh.positions) return ZOM_ERR_INDEX;
    memcpy(v->pos, j->buf.pos + 3 * c->v, 3 * sizeof(float));
    if (c->vn >= 0) {
        if ((size_t)c->vn >= j->mesh.normals) return ZOM_ERR_INDEX;
        const float *n = j->buf.nrm + 3 * c->vn;
        zom_unit_vec((double[3]){n[0], n[1], n[2]}, v->nrm);
    } else {
        j->mesh.generated_normals = 1;
        zom_unit_vec(j->buf.smooth + 3 * c->v, v->nrm);
    }
    if (c->vt >= 0) {
        if ((size_t)c->vt >= j->mesh.texcoords) return ZOM_ERR_INDEX;
        memcpy(v->uv, j->buf.uv + 2 * c->vt, 2 * sizeof(float));
    }
    v->material = c->material;
    v->attr_v = c->v;
    v->attr_vt = c->vt;
    v->attr_vn = c->vn;
    return ZOM_OK;
}

static int push_corner(zom_job *j, const zom_corner *c)
{
    size_t found = 0;
    uint32_t id;
    if (j->mesh.indices >= j->buf.index_cap) return ZOM_ERR_CAPACITY;
    if (find_vert(j->buf.verts, j->mesh.vertices, c, &found)) {
        id = (uint32_t)found;
    } else {
        if (j->mesh.vertices >= j->buf.vert_cap) return ZOM_ERR_CAPACITY;
        if (j->mesh.vertices > UINT32_MAX) return ZOM_ERR_CAPACITY;
        id = (uint32_t)j->mesh.vertices;
        int st = fill_new(j, c, &j->buf.verts[id]);
        if (st != ZOM_OK) return st;
        j->mesh.vertices++;
    }
    j->buf.index[j->mesh.indices++] = id;
    return ZOM_OK;
}

int zom_build_mesh(zom_job *j)
{
    for (size_t i = 0; i < j->mesh.corners; i++) {
        int st = push_corner(j, &j->buf.corners[i]);
        if (st != ZOM_OK) return st;
    }
    zom_accum_tangents(j->buf.verts, j->buf.index, j->mesh.indices);
    zom_finish_tangents(j->buf.verts, j->mesh.vertices);
    return ZOM_OK;
}
