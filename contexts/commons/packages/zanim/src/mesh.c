/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
static int mul_u32(uint32_t a, uint32_t b, uint32_t *out)
{
    if (a != 0u && b > UINT32_MAX / a)
        return 0;
    *out = a * b;
    return 1;
}

static int caps_ok(uint32_t need_v, uint32_t need_i, uint32_t vert_cap,
                   uint32_t index_cap, zmesh_vertex *verts, uint32_t *indices,
                   uint32_t *out_verts, uint32_t *out_indices)
{
    if (!verts || !indices || !out_verts || !out_indices)
        return 0;
    if (vert_cap < need_v || index_cap < need_i)
        return 0;
    return 1;
}

struct box_face {
    float nx, ny, nz;
    float ux, uy, uz;
    float vx, vy, vz;
};

static void box_corners(zmesh_vertex *dst, const struct box_face *f,
                        float hx, float hy, float hz)
{
    static const float su[4] = {-1.f, 1.f, 1.f, -1.f};
    static const float sv[4] = {-1.f, -1.f, 1.f, 1.f};
    static const float tu[4] = {0.f, 1.f, 1.f, 0.f};
    static const float tv[4] = {1.f, 1.f, 0.f, 0.f};
    int c;
    for (c = 0; c < 4; c++) {
        zmesh_vertex *v = &dst[c];
        v->px = f->nx * hx + f->ux * su[c] * hx + f->vx * sv[c] * hx;
        v->py = f->ny * hy + f->uy * su[c] * hy + f->vy * sv[c] * hy;
        v->pz = f->nz * hz + f->uz * su[c] * hz + f->vz * sv[c] * hz;
        v->nx = f->nx;
        v->ny = f->ny;
        v->nz = f->nz;
        v->u = tu[c];
        v->v = tv[c];
    }
}

static const struct box_face k_box_faces[6] = {
    {1.f, 0.f, 0.f, 0.f, 0.f, -1.f, 0.f, 1.f, 0.f},
    {-1.f, 0.f, 0.f, 0.f, 0.f, 1.f, 0.f, 1.f, 0.f},
    {0.f, 1.f, 0.f, 1.f, 0.f, 0.f, 0.f, 0.f, -1.f},
    {0.f, -1.f, 0.f, 1.f, 0.f, 0.f, 0.f, 0.f, 1.f},
    {0.f, 0.f, 1.f, 1.f, 0.f, 0.f, 0.f, 1.f, 0.f},
    {0.f, 0.f, -1.f, 1.f, 0.f, 0.f, 0.f, -1.f, 0.f}
};

static void box_write(zmesh_vertex *verts, uint32_t *indices,
                      float hx, float hy, float hz)
{
    uint32_t f;
    for (f = 0; f < 6u; f++) {
        uint32_t base = f * 4u;
        box_corners(verts + base, &k_box_faces[f], hx, hy, hz);
        indices[f * 6u + 0u] = base + 0u;
        indices[f * 6u + 1u] = base + 1u;
        indices[f * 6u + 2u] = base + 2u;
        indices[f * 6u + 3u] = base + 0u;
        indices[f * 6u + 4u] = base + 2u;
        indices[f * 6u + 5u] = base + 3u;
    }
}

int zmesh_gen_box(float sx, float sy, float sz,
                  zmesh_vertex *verts, uint32_t vert_cap,
                  uint32_t *indices, uint32_t index_cap,
                  uint32_t *out_verts, uint32_t *out_indices)
{
    if (!finf(sx) || !finf(sy) || !finf(sz))
        return -1;
    if (!(sx > 0.f) || !(sy > 0.f) || !(sz > 0.f))
        return -1;
    if (!caps_ok(24u, 36u, vert_cap, index_cap, verts, indices, out_verts,
                 out_indices))
        return -1;
    box_write(verts, indices, sx * 0.5f, sy * 0.5f, sz * 0.5f);
    *out_verts = 24u;
    *out_indices = 36u;
    return 0;
}

static int sphere_counts(uint32_t stacks, uint32_t slices,
                         uint32_t *nv, uint32_t *ni)
{
    uint32_t rows;
    uint32_t cols;
    uint32_t tris;
    if (stacks < 2u || slices < 3u)
        return 0;
    if (stacks == UINT32_MAX || slices == UINT32_MAX)
        return 0;
    rows = stacks + 1u;
    cols = slices + 1u;
    if (!mul_u32(rows, cols, nv))
        return 0;
    if (!mul_u32(stacks, slices, &tris))
        return 0;
    if (!mul_u32(tris, 2u, &tris))
        return 0;
    if (!mul_u32(tris, 3u, ni))
        return 0;
    return 1;
}

static void sphere_vert(zmesh_vertex *v, float radius, float u, float phi,
                        float sp, float cp)
{
    float theta = u * 6.28318530718f;
    v->nx = sp * cosf(theta);
    v->ny = cp;
    v->nz = sp * sinf(theta);
    v->px = v->nx * radius;
    v->py = v->ny * radius;
    v->pz = v->nz * radius;
    v->u = u;
    v->v = phi / 3.14159265359f;
}

static void sphere_fill(zmesh_vertex *verts, uint32_t *indices, float radius,
                        uint32_t stacks, uint32_t slices)
{
    uint32_t cols = slices + 1u;
    uint32_t y;
    uint32_t w = 0;
    for (y = 0; y <= stacks; y++) {
        float phi = ((float)y / (float)stacks) * 3.14159265359f;
        float sp, cp;
        uint32_t x;
        if (y == 0u) {
            sp = 0.0f;
            cp = 1.0f;
        } else if (y == stacks) {
            sp = 0.0f;
            cp = -1.0f;
        } else {
            sp = sinf(phi);
            cp = cosf(phi);
        }
        for (x = 0; x <= slices; x++)
            sphere_vert(&verts[y * cols + x], radius,
                        (float)x / (float)slices, phi, sp, cp);
    }
    for (y = 0; y < stacks; y++) {
        uint32_t x;
        for (x = 0; x < slices; x++) {
            uint32_t a = y * cols + x;
            uint32_t b = a + cols;
            indices[w++] = a;
            indices[w++] = a + 1u;
            indices[w++] = b;
            indices[w++] = a + 1u;
            indices[w++] = b + 1u;
            indices[w++] = b;
        }
    }
}

int zmesh_gen_uv_sphere(float radius, uint32_t stacks, uint32_t slices,
                        zmesh_vertex *verts, uint32_t vert_cap,
                        uint32_t *indices, uint32_t index_cap,
                        uint32_t *out_verts, uint32_t *out_indices)
{
    uint32_t nv = 0;
    uint32_t ni = 0;
    if (!finf(radius) || !(radius > 0.f))
        return -1;
    if (!sphere_counts(stacks, slices, &nv, &ni))
        return -1;
    if (!caps_ok(nv, ni, vert_cap, index_cap, verts, indices, out_verts,
                 out_indices))
        return -1;
    sphere_fill(verts, indices, radius, stacks, slices);
    *out_verts = nv;
    *out_indices = ni;
    return 0;
}

static int grid_counts(uint32_t seg_x, uint32_t seg_z, uint32_t *nv, uint32_t *ni)
{
    uint32_t cols;
    uint32_t rows;
    uint32_t quads;
    if (seg_x < 1u || seg_z < 1u)
        return 0;
    if (seg_x == UINT32_MAX || seg_z == UINT32_MAX)
        return 0;
    cols = seg_x + 1u;
    rows = seg_z + 1u;
    if (!mul_u32(cols, rows, nv))
        return 0;
    if (!mul_u32(seg_x, seg_z, &quads))
        return 0;
    if (!mul_u32(quads, 6u, ni))
        return 0;
    return 1;
}

static void grid_fill(zmesh_vertex *verts, uint32_t *indices,
                      float width, float depth, uint32_t seg_x, uint32_t seg_z)
{
    uint32_t cols = seg_x + 1u;
    uint32_t z;
    uint32_t w = 0;
    for (z = 0; z <= seg_z; z++) {
        uint32_t x;
        float fz = (float)z / (float)seg_z;
        for (x = 0; x <= seg_x; x++) {
            float fx = (float)x / (float)seg_x;
            zmesh_vertex *v = &verts[z * cols + x];
            v->px = (fx - 0.5f) * width;
            v->py = 0.f;
            v->pz = (fz - 0.5f) * depth;
            v->nx = 0.f;
            v->ny = 1.f;
            v->nz = 0.f;
            v->u = fx;
            v->v = fz;
        }
    }
    for (z = 0; z < seg_z; z++) {
        uint32_t x;
        for (x = 0; x < seg_x; x++) {
            uint32_t a = z * cols + x;
            uint32_t b = a + 1u;
            uint32_t c = a + cols;
            uint32_t d = c + 1u;
            indices[w++] = a;
            indices[w++] = c;
            indices[w++] = b;
            indices[w++] = b;
            indices[w++] = c;
            indices[w++] = d;
        }
    }
}

int zmesh_gen_grid(float width, float depth, uint32_t seg_x, uint32_t seg_z,
                   zmesh_vertex *verts, uint32_t vert_cap,
                   uint32_t *indices, uint32_t index_cap,
                   uint32_t *out_verts, uint32_t *out_indices)
{
    uint32_t nv = 0;
    uint32_t ni = 0;
    if (!finf(width) || !finf(depth) || !(width > 0.f) || !(depth > 0.f))
        return -1;
    if (!grid_counts(seg_x, seg_z, &nv, &ni))
        return -1;
    if (!caps_ok(nv, ni, vert_cap, index_cap, verts, indices, out_verts,
                 out_indices))
        return -1;
    grid_fill(verts, indices, width, depth, seg_x, seg_z);
    *out_verts = nv;
    *out_indices = ni;
    return 0;
}
