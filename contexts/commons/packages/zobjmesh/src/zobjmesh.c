/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

#include <stdint.h>
#include <string.h>

typedef struct zom_mem {
    const void *p;
    size_t n;
} zom_mem;

enum { ZOM_RGB_POOL = 10, ZOM_MEM_COUNT };

static int bytes_ok(size_t count, size_t width, size_t *out)
{
    if (width && count > SIZE_MAX / width) return 0;
    *out = count * width;
    return 1;
}

static void wipe(void *p, size_t n)
{
    if (p && n) memset(p, 0, n);
}

static int overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t ua, ub;
    if (!a || !b || an == 0 || bn == 0) return 0;
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua > UINTPTR_MAX - an || ub > UINTPTR_MAX - bn) return 1;
    return ua < ub + bn && ub < ua + an;
}

static int any_alias(const zom_mem *s, int n)
{
    for (int i = 0; i < n; i++) {
        for (int k = i + 1; k < n; k++) {
            if (overlap(s[i].p, s[i].n, s[k].p, s[k].n)) return 1;
        }
    }
    return 0;
}

static int need_ptr(const void *p, size_t n)
{
    return n == 0 || p != NULL;
}

static int fill_mem(const char *text, size_t len, const zom_buffers *b, zom_mem *m)
{
    size_t pos_n, smooth_n, uv_n, nrm_n, cor_n, ver_n, idx_n, mat_n, grp_n;
    if (!bytes_ok(b->pos_cap, 3 * sizeof(float), &pos_n)) return 0;
    if (!bytes_ok(b->pos_cap, 3 * sizeof(double), &smooth_n)) return 0;
    if (!bytes_ok(b->uv_cap, 2 * sizeof(float), &uv_n)) return 0;
    if (!bytes_ok(b->nrm_cap, 3 * sizeof(float), &nrm_n)) return 0;
    if (!bytes_ok(b->corner_cap, sizeof(zom_corner), &cor_n)) return 0;
    if (!bytes_ok(b->vert_cap, sizeof(zom_vertex), &ver_n)) return 0;
    if (!bytes_ok(b->index_cap, sizeof(uint32_t), &idx_n)) return 0;
    if (!bytes_ok(b->material_cap, sizeof(zom_material), &mat_n)) return 0;
    if (!bytes_ok(b->group_cap, sizeof(zom_group), &grp_n)) return 0;
    m[0] = (zom_mem){text, len};
    m[1] = (zom_mem){b->pos, pos_n};
    m[2] = (zom_mem){b->uv, uv_n};
    m[3] = (zom_mem){b->nrm, nrm_n};
    m[4] = (zom_mem){b->smooth, smooth_n};
    m[5] = (zom_mem){b->corners, cor_n};
    m[6] = (zom_mem){b->verts, ver_n};
    m[7] = (zom_mem){b->index, idx_n};
    m[8] = (zom_mem){b->materials, mat_n};
    m[9] = (zom_mem){b->groups, grp_n};
    m[ZOM_RGB_POOL] = (zom_mem){b->rgb, b->rgb ? pos_n : 0};
    return 1;
}

static int ptrs_ok(const zom_buffers *b, const zom_mem *m)
{
    if (!need_ptr(b->pos, b->pos_cap) || !need_ptr(b->smooth, b->pos_cap)) return 0;
    if (!need_ptr(b->uv, b->uv_cap) || !need_ptr(b->nrm, b->nrm_cap)) return 0;
    if (!need_ptr(b->corners, b->corner_cap) || !need_ptr(b->verts, b->vert_cap))
        return 0;
    if (!need_ptr(b->index, b->index_cap)) return 0;
    if (!need_ptr(b->materials, b->material_cap)) return 0;
    if (!need_ptr(b->groups, b->group_cap)) return 0;
    return !any_alias(m, ZOM_MEM_COUNT);
}

static void wipe_work(const zom_mem *m)
{
    for (int i = 1; i <= 7; i++) wipe((void *)m[i].p, m[i].n);
    wipe((void *)m[9].p, m[9].n);
    wipe((void *)m[ZOM_RGB_POOL].p, m[ZOM_RGB_POOL].n);
}

static void wipe_all(const zom_mem *m)
{
    for (int i = 1; i < ZOM_MEM_COUNT; i++) {
        if (!overlap(m[0].p, m[0].n, m[i].p, m[i].n))
            wipe((void *)m[i].p, m[i].n);
    }
}

static int reject_inputs(const char *text, size_t len, const zom_buffers *buf,
                         size_t material_count, zom_mem *mem)
{
    if ((!text && len) || material_count > buf->material_cap) return 1;
    if (!fill_mem(text, len, buf, mem) || !ptrs_ok(buf, mem)) return 1;
    return 0;
}

const char *zom_status_text(int status)
{
    switch (status) {
    case ZOM_OK: return "ok";
    case ZOM_ERR_ARG: return "invalid argument";
    case ZOM_ERR_SYNTAX: return "malformed line";
    case ZOM_ERR_NONFINITE: return "non-finite value";
    case ZOM_ERR_INDEX: return "index out of range";
    case ZOM_ERR_CAPACITY: return "buffer capacity exceeded";
    default: return "unknown status";
    }
}

int zom_parse_obj(const char *text, size_t len, const zom_buffers *buf,
                  size_t *material_count, zom_mesh *mesh)
{
    zom_mem mem[ZOM_MEM_COUNT];
    zom_job job;
    int st;
    if (mesh) memset(mesh, 0, sizeof *mesh);
    if (!buf || !material_count || !mesh) return ZOM_ERR_ARG;
    if (reject_inputs(text, len, buf, *material_count, mem)) {
        if (fill_mem(text ? text : "", text ? len : 0, buf, mem)) wipe_all(mem);
        *material_count = 0;
        return ZOM_ERR_ARG;
    }
    if (!text) text = "";
    memset(&job, 0, sizeof job);
    job.src.data = text;
    job.src.len = len;
    job.buf = *buf;
    job.mesh.materials = *material_count;
    job.material_id = UINT32_MAX;
    wipe_work(mem);
    st = zom_parse_records(&job);
    if (st == ZOM_OK) st = zom_build_mesh(&job);
    if (st != ZOM_OK) {
        wipe_all(mem);
        *material_count = 0;
        return st;
    }
    *mesh = job.mesh;
    *material_count = job.mesh.materials;
    return ZOM_OK;
}
