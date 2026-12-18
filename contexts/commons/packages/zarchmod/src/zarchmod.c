/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: mesh emission, exact AABB, unit-normal validation, and zam_digest.
 */
#include "zam_build.h"

#include <math.h>
#include <string.h>

static_assert(sizeof(struct zam_vertex) == 32, "vertex is 8 floats");

int zam_finite(float v)
{
    return isfinite((double)v) ? 1 : 0;
}

int zam_segments(float length, float tile, uint32_t *out)
{
    double n;
    uint32_t k;

    if (out == NULL) {
        return ZAM_ERR_ARG;
    }
    if (!(length > 0.0f) || !(tile > 0.0f) || !zam_finite(length) ||
        !zam_finite(tile)) {
        return ZAM_ERR_ARG;
    }
    n = (double)length / (double)tile;
    if (!(n > 0.0) || n > (double)ZAM_MAX_TILES) {
        return ZAM_ERR_ARG;
    }
    k = (uint32_t)n;
    if ((double)k < n) {
        k += 1u;
    }
    if (k == 0u) {
        k = 1u;
    }
    *out = k;
    return ZAM_OK;
}

float zam_lerp(float a, float b, uint32_t i, uint32_t n)
{
    if (i == 0u) {
        return a;
    }
    if (i >= n) {
        return b;
    }
    return a + (b - a) * ((float)i / (float)n);
}

int zam_unit3(double x, double y, double z, float *ox, float *oy, float *oz)
{
    double len = sqrt(x * x + y * y + z * z);
    if (!isfinite(len) || !(len > 1.0e-20) || ox == NULL || oy == NULL || oz == NULL) {
        return ZAM_ERR_AREA;
    }
    *ox = (float)(x / len);
    *oy = (float)(y / len);
    *oz = (float)(z / len);
    return ZAM_OK;
}

int zam_emit_mark(const struct zam_mesh *mesh, uint32_t *vertex_mark,
                  uint32_t *index_mark)
{
    if (mesh == NULL || vertex_mark == NULL || index_mark == NULL) {
        return ZAM_ERR_ARG;
    }
    if (mesh->vertex == NULL || mesh->index == NULL) {
        return ZAM_ERR_ARG;
    }
    if (mesh->vertex_count > mesh->vertex_capacity ||
        mesh->index_count > mesh->index_capacity) {
        return ZAM_ERR_ARG;
    }
    *vertex_mark = mesh->vertex_count;
    *index_mark = mesh->index_count;
    return ZAM_OK;
}

void zam_emit_undo(struct zam_mesh *mesh, uint32_t vertex_mark,
                   uint32_t index_mark)
{
    mesh->vertex_count = vertex_mark;
    mesh->index_count = index_mark;
}

int zam_emit_vert(struct zam_mesh *mesh, float px, float py, float pz,
                  float nx, float ny, float nz, float u, float v)
{
    struct zam_vertex *dst;

    if (mesh->vertex_count >= mesh->vertex_capacity) {
        return ZAM_ERR_CAPACITY;
    }
    dst = &mesh->vertex[mesh->vertex_count];
    dst->px = px;
    dst->py = py;
    dst->pz = pz;
    dst->nx = nx;
    dst->ny = ny;
    dst->nz = nz;
    dst->u = u;
    dst->v = v;
    mesh->vertex_count += 1u;
    return ZAM_OK;
}

int zam_emit_tri(struct zam_mesh *mesh, uint32_t a, uint32_t b, uint32_t c)
{
    uint32_t n = mesh->index_count;

    if (n > mesh->index_capacity || mesh->index_capacity - n < 3u) {
        return ZAM_ERR_CAPACITY;
    }
    mesh->index[n] = a;
    mesh->index[n + 1u] = b;
    mesh->index[n + 2u] = c;
    mesh->index_count = n + 3u;
    return ZAM_OK;
}

static void uv_for(float nx, float ny, float nz, float x, float y, float z,
                   float *u, float *v)
{
    float ax = fabsf(nx);
    float ay = fabsf(ny);
    float az = fabsf(nz);

    if (ay >= ax && ay >= az) {
        *u = x;
        *v = z;
        return;
    }
    if (ax >= az) {
        *u = z;
        *v = y;
        return;
    }
    *u = x;
    *v = y;
}

static int emit_vert_uv(struct zam_mesh *mesh, float x, float y, float z,
                        float nx, float ny, float nz)
{
    float u;
    float v;

    uv_for(nx, ny, nz, x, y, z, &u, &v);
    return zam_emit_vert(mesh, x, y, z, nx, ny, nz, u, v);
}

int zam_emit_poly(struct zam_mesh *mesh, float x0, float y0, float z0,
                  float x1, float y1, float z1, float x2, float y2, float z2,
                  float x3, float y3, float z3)
{
    double e1x = (double)x1 - (double)x0;
    double e1y = (double)y1 - (double)y0;
    double e1z = (double)z1 - (double)z0;
    double e2x = (double)x2 - (double)x0;
    double e2y = (double)y2 - (double)y0;
    double e2z = (double)z2 - (double)z0;
    float nx;
    float ny;
    float nz;
    uint32_t base;
    int rc = zam_unit3(e1y * e2z - e1z * e2y, e1z * e2x - e1x * e2z,
                       e1x * e2y - e1y * e2x, &nx, &ny, &nz);

    if (rc != ZAM_OK) {
        return rc;
    }
    base = mesh->vertex_count;
    rc = emit_vert_uv(mesh, x0, y0, z0, nx, ny, nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_vert_uv(mesh, x1, y1, z1, nx, ny, nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_vert_uv(mesh, x2, y2, z2, nx, ny, nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_vert_uv(mesh, x3, y3, z3, nx, ny, nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_tri(mesh, base, base + 1u, base + 2u);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_tri(mesh, base, base + 2u, base + 3u);
}

int zam_emit_sided(struct zam_mesh *mesh, float x0, float y0, float z0,
                   float x1, float y1, float z1, float x2, float y2, float z2,
                   float x3, float y3, float z3, float wx, float wy, float wz)
{
    double e1x = (double)x1 - (double)x0;
    double e1y = (double)y1 - (double)y0;
    double e1z = (double)z1 - (double)z0;
    double e2x = (double)x2 - (double)x0;
    double e2y = (double)y2 - (double)y0;
    double e2z = (double)z2 - (double)z0;
    double cx = e1y * e2z - e1z * e2y;
    double cy = e1z * e2x - e1x * e2z;
    double cz = e1x * e2y - e1y * e2x;
    double dot = cx * (double)wx + cy * (double)wy + cz * (double)wz;

    if (dot < 0.0) {
        return zam_emit_poly(mesh, x0, y0, z0, x3, y3, z3, x2, y2, z2, x1, y1,
                             z1);
    }
    return zam_emit_poly(mesh, x0, y0, z0, x1, y1, z1, x2, y2, z2, x3, y3, z3);
}

static int box_z(struct zam_mesh *mesh, float x0, float y0, float z0, float x1,
                 float y1, float z1)
{
    int rc = zam_emit_sided(mesh, x0, y0, z0, x1, y0, z0, x1, y1, z0, x0, y1,
                            z0, 0.0f, 0.0f, -1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1,
                          0.0f, 0.0f, 1.0f);
}

static int box_y(struct zam_mesh *mesh, float x0, float y0, float z0, float x1,
                 float y1, float z1)
{
    int rc = zam_emit_sided(mesh, x0, y0, z0, x0, y0, z1, x1, y0, z1, x1, y0,
                            z0, 0.0f, -1.0f, 0.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, x0, y1, z0, x1, y1, z0, x1, y1, z1, x0, y1, z1,
                          0.0f, 1.0f, 0.0f);
}

static int box_x(struct zam_mesh *mesh, float x0, float y0, float z0, float x1,
                 float y1, float z1)
{
    int rc = zam_emit_sided(mesh, x0, y0, z0, x0, y1, z0, x0, y1, z1, x0, y0,
                            z1, -1.0f, 0.0f, 0.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, x1, y0, z0, x1, y0, z1, x1, y1, z1, x1, y1, z0,
                          1.0f, 0.0f, 0.0f);
}

int zam_emit_box(struct zam_mesh *mesh, float x0, float y0, float z0, float x1,
                 float y1, float z1)
{
    int rc;

    if (!(x1 > x0) || !(y1 > y0) || !(z1 > z0)) {
        return ZAM_ERR_ARG;
    }
    rc = box_x(mesh, x0, y0, z0, x1, y1, z1);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = box_y(mesh, x0, y0, z0, x1, y1, z1);
    if (rc != ZAM_OK) {
        return rc;
    }
    return box_z(mesh, x0, y0, z0, x1, y1, z1);
}

static void bounds_init(struct zam_aabb *b, const struct zam_vertex *v)
{
    b->min_x = v->px;
    b->max_x = v->px;
    b->min_y = v->py;
    b->max_y = v->py;
    b->min_z = v->pz;
    b->max_z = v->pz;
}

static void bounds_grow(struct zam_aabb *b, const struct zam_vertex *v)
{
    if (v->px < b->min_x) {
        b->min_x = v->px;
    }
    if (v->px > b->max_x) {
        b->max_x = v->px;
    }
    if (v->py < b->min_y) {
        b->min_y = v->py;
    }
    if (v->py > b->max_y) {
        b->max_y = v->py;
    }
    if (v->pz < b->min_z) {
        b->min_z = v->pz;
    }
    if (v->pz > b->max_z) {
        b->max_z = v->pz;
    }
}

int zam_emit_bounds(const struct zam_mesh *mesh, uint32_t vertex_mark,
                    struct zam_aabb *bounds)
{
    uint32_t i;

    if (bounds == NULL || mesh == NULL || mesh->vertex == NULL) {
        return ZAM_ERR_ARG;
    }
    if (vertex_mark >= mesh->vertex_count ||
        mesh->vertex_count > mesh->vertex_capacity) {
        return ZAM_ERR_ARG;
    }
    bounds_init(bounds, &mesh->vertex[vertex_mark]);
    for (i = vertex_mark + 1u; i < mesh->vertex_count; i++) {
        bounds_grow(bounds, &mesh->vertex[i]);
    }
    return ZAM_OK;
}

int zam_mesh_bounds(const struct zam_mesh *mesh, struct zam_aabb *bounds)
{
    if (mesh == NULL || mesh->vertex_count == 0u) {
        return ZAM_ERR_ARG;
    }
    return zam_emit_bounds(mesh, 0u, bounds);
}

static int normal_ok(float x, float y, float z)
{
    double len = sqrt((double)x * (double)x + (double)y * (double)y +
                      (double)z * (double)z);
    if (!(len >= 0.999 && len <= 1.001)) {
        return 0;
    }
    return 1;
}

static int tri_area_ok(const struct zam_vertex *a, const struct zam_vertex *b,
                       const struct zam_vertex *c)
{
    double e1x = (double)b->px - (double)a->px;
    double e1y = (double)b->py - (double)a->py;
    double e1z = (double)b->pz - (double)a->pz;
    double e2x = (double)c->px - (double)a->px;
    double e2y = (double)c->py - (double)a->py;
    double e2z = (double)c->pz - (double)a->pz;
    double cx = e1y * e2z - e1z * e2y;
    double cy = e1z * e2x - e1x * e2z;
    double cz = e1x * e2y - e1y * e2x;
    return (cx * cx + cy * cy + cz * cz) > 1.0e-16;
}

static int validate_indices(const struct zam_mesh *mesh)
{
    uint32_t i;

    if ((mesh->index_count % 3u) != 0u) {
        return ZAM_ERR_INDEX;
    }
    for (i = 0u; i < mesh->index_count; i++) {
        if (mesh->index[i] >= mesh->vertex_count) {
            return ZAM_ERR_INDEX;
        }
    }
    return ZAM_OK;
}

static int validate_area(const struct zam_mesh *mesh)
{
    uint32_t i;

    for (i = 0u; i < mesh->index_count; i += 3u) {
        const struct zam_vertex *a = &mesh->vertex[mesh->index[i]];
        const struct zam_vertex *b = &mesh->vertex[mesh->index[i + 1u]];
        const struct zam_vertex *c = &mesh->vertex[mesh->index[i + 2u]];
        if (!tri_area_ok(a, b, c)) {
            return ZAM_ERR_AREA;
        }
    }
    return ZAM_OK;
}

static int validate_normals(const struct zam_mesh *mesh)
{
    uint32_t i;

    for (i = 0u; i < mesh->vertex_count; i++) {
        const struct zam_vertex *v = &mesh->vertex[i];
        if (!zam_finite(v->px) || !zam_finite(v->py) || !zam_finite(v->pz)) {
            return ZAM_ERR_ARG;
        }
        if (!normal_ok(v->nx, v->ny, v->nz)) {
            return ZAM_ERR_NORMAL;
        }
    }
    return ZAM_OK;
}

static int aabb_same(const struct zam_aabb *a, const struct zam_aabb *b)
{
    if (a->min_x != b->min_x || a->min_y != b->min_y || a->min_z != b->min_z) {
        return 0;
    }
    if (a->max_x != b->max_x || a->max_y != b->max_y || a->max_z != b->max_z) {
        return 0;
    }
    return 1;
}

int zam_mesh_validate(const struct zam_mesh *mesh, const struct zam_aabb *bounds)
{
    struct zam_aabb got;
    int rc;

    if (mesh == NULL || bounds == NULL || mesh->vertex == NULL ||
        mesh->index == NULL) {
        return ZAM_ERR_ARG;
    }
    if (mesh->vertex_count == 0u || mesh->index_count == 0u) {
        return ZAM_ERR_ARG;
    }
    if (mesh->vertex_count > mesh->vertex_capacity ||
        mesh->index_count > mesh->index_capacity) {
        return ZAM_ERR_ARG;
    }
    rc = validate_indices(mesh);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = validate_area(mesh);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = validate_normals(mesh);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_mesh_bounds(mesh, &got);
    if (rc != ZAM_OK) {
        return rc;
    }
    if (!aabb_same(&got, bounds)) {
        return ZAM_ERR_AABB;
    }
    return ZAM_OK;
}

static void hash_byte(uint64_t *h, uint8_t b)
{
    *h ^= (uint64_t)b;
    *h *= UINT64_C(1099511628211);
}

static void hash_u32(uint64_t *h, uint32_t v)
{
    hash_byte(h, (uint8_t)v);
    hash_byte(h, (uint8_t)(v >> 8));
    hash_byte(h, (uint8_t)(v >> 16));
    hash_byte(h, (uint8_t)(v >> 24));
}

static void hash_f32(uint64_t *h, float v)
{
    uint32_t bits;
    memcpy(&bits, &v, sizeof bits);
    hash_u32(h, bits);
}

static void hash_vert(uint64_t *h, const struct zam_vertex *v)
{
    hash_f32(h, v->px);
    hash_f32(h, v->py);
    hash_f32(h, v->pz);
    hash_f32(h, v->nx);
    hash_f32(h, v->ny);
    hash_f32(h, v->nz);
    hash_f32(h, v->u);
    hash_f32(h, v->v);
}

uint64_t zam_digest(const struct zam_mesh *mesh)
{
    uint64_t h = UINT64_C(14695981039346656037);
    uint32_t i;

    hash_byte(&h, (uint8_t)'z');
    hash_byte(&h, (uint8_t)'a');
    hash_byte(&h, (uint8_t)'m');
    hash_byte(&h, (uint8_t)'1');
    if (mesh == NULL) {
        return 0u;
    }
    if ((mesh->vertex_count > 0u && mesh->vertex == NULL) ||
        (mesh->index_count > 0u && mesh->index == NULL)) {
        return 0u;
    }
    if (mesh->vertex_count > mesh->vertex_capacity ||
        mesh->index_count > mesh->index_capacity) {
        return 0u;
    }
    hash_u32(&h, mesh->vertex_count);
    hash_u32(&h, mesh->index_count);
    for (i = 0u; i < mesh->vertex_count; i++) {
        hash_vert(&h, &mesh->vertex[i]);
    }
    for (i = 0u; i < mesh->index_count; i++) {
        hash_u32(&h, mesh->index[i]);
    }
    return h;
}
