/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: exercise pool, colonnade, window, and stair meshes and zam_digest.
 */
#include "zarchmod/zarchmod.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum { VERT_CAP = 16384, INDEX_CAP = 65536, COL_CAP = 32 };

static struct zam_vertex g_vert[VERT_CAP];
static struct zam_vertex g_copy[VERT_CAP];
static uint32_t g_index[INDEX_CAP];
static struct zam_collider g_col[COL_CAP];

static void mesh_reset(struct zam_mesh *m)
{
    m->vertex = g_vert;
    m->vertex_count = 0u;
    m->vertex_capacity = VERT_CAP;
    m->index = g_index;
    m->index_count = 0u;
    m->index_capacity = INDEX_CAP;
}

static int expect_int(const char *name, int got, int want)
{
    if (got != want) {
        fprintf(stderr, "%s: got %d want %d\n", name, got, want);
        return 1;
    }
    return 0;
}

static int expect_u32(const char *name, uint32_t got, uint32_t want)
{
    if (got != want) {
        fprintf(stderr, "%s: got %u want %u\n", name, got, want);
        return 1;
    }
    return 0;
}

static int expect_u64(const char *name, uint64_t got, uint64_t want)
{
    if (got != want) {
        fprintf(stderr, "%s: got %llu want %llu\n", name,
                (unsigned long long)got, (unsigned long long)want);
        return 1;
    }
    return 0;
}

static void fill_pool(struct zam_pool_desc *d)
{
    d->length_m = 4.0f;
    d->width_m = 2.0f;
    d->shallow_m = 1.0f;
    d->deep_m = 2.0f;
    d->wall_m = 0.2f;
    d->deck_m = 0.6f;
    d->deck_thick_m = 0.15f;
    d->tile_m = 0.5f;
    d->step_count = 3u;
    d->step_run_m = 0.3f;
}

static void fill_colonnade(struct zam_colonnade_desc *d)
{
    d->columns = 3u;
    d->spacing_m = 2.4f;
    d->height_m = 3.2f;
    d->radius_m = 0.22f;
    d->flute_depth = 0.18f;
    d->flutes = 8u;
    d->arch_segments = 6u;
    d->arch_rise_m = 0.8f;
    d->rib_m = 0.12f;
    d->beam_height_m = 0.35f;
    d->beam_depth_m = 0.4f;
}

static void fill_window(struct zam_window_desc *d)
{
    d->width_m = 2.4f;
    d->height_m = 1.6f;
    d->depth_m = 0.12f;
    d->frame_m = 0.08f;
    d->mullion_m = 0.04f;
    d->panes_x = 4u;
    d->panes_y = 3u;
}

static void fill_stair(struct zam_stair_desc *d)
{
    d->steps = 6u;
    d->rise_m = 0.18f;
    d->run_m = 0.28f;
    d->width_m = 1.0f;
    d->stringer_thick_m = 0.05f;
    d->stringer_depth_m = 0.22f;
    d->balusters_per_tread = 2u;
    d->baluster_m = 0.04f;
    d->handrail_height_m = 0.9f;
    d->handrail_m = 0.06f;
}

static int has_xyz(const struct zam_mesh *m, float x, float y, float z)
{
    uint32_t i;

    for (i = 0u; i < m->vertex_count; i++) {
        const struct zam_vertex *v = &m->vertex[i];
        if (v->px == x && v->py == y && v->pz == z) {
            return 1;
        }
    }
    return 0;
}

static int has_deck_uv(const struct zam_mesh *m, float x, float z)
{
    uint32_t i;

    for (i = 0u; i < m->vertex_count; i++) {
        const struct zam_vertex *v = &m->vertex[i];
        if (v->px == x && v->py == 0.0f && v->pz == z && v->ny == 1.0f) {
            if (v->u == x && v->v == z) {
                return 1;
            }
        }
    }
    return 0;
}

static int aabb_is(const struct zam_aabb *a, float x0, float y0, float z0,
                   float x1, float y1, float z1)
{
    if (a->min_x != x0 || a->min_y != y0 || a->min_z != z0) {
        return 0;
    }
    if (a->max_x != x1 || a->max_y != y1 || a->max_z != z1) {
        return 0;
    }
    return 1;
}

static int bounds_match(const struct zam_mesh *m, const struct zam_aabb *b)
{
    struct zam_aabb got;
    int rc = zam_mesh_bounds(m, &got);

    if (rc != ZAM_OK) {
        return 0;
    }
    return aabb_is(&got, b->min_x, b->min_y, b->min_z, b->max_x, b->max_y,
                   b->max_z);
}

static int col_has(const struct zam_collider *c, uint32_t n, uint32_t part,
                   float x0, float y0, float z0, float x1, float y1, float z1)
{
    uint32_t i;

    for (i = 0u; i < n; i++) {
        if (c[i].part != part) {
            continue;
        }
        if (aabb_is(&c[i].box, x0, y0, z0, x1, y1, z1)) {
            return 1;
        }
    }
    return 0;
}

static uint32_t count_part(const struct zam_collider *c, uint32_t n,
                           uint32_t part)
{
    uint32_t i;
    uint32_t k = 0u;

    for (i = 0u; i < n; i++) {
        if (c[i].part == part) {
            k += 1u;
        }
    }
    return k;
}

static int pool_rejects(void)
{
    struct zam_mesh mesh;
    struct zam_pool_desc desc;
    struct zam_aabb box;
    uint32_t cols = 5u;
    int n = 0;

    mesh_reset(&mesh);
    mesh.vertex_count = 7u;
    fill_pool(&desc);
    n += expect_int("pool null", zam_pool_build(NULL, &mesh, g_col, COL_CAP, &cols, &box),
                    ZAM_ERR_ARG);
    n += expect_u32("pool null count", mesh.vertex_count, 7u);
    n += expect_u32("pool null cols", cols, 5u);
    desc.step_count = 0u;
    n += expect_int("pool steps", zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box),
                    ZAM_ERR_ARG);
    n += expect_u32("pool steps count", mesh.vertex_count, 7u);
    fill_pool(&desc);
    desc.deep_m = desc.shallow_m;
    n += expect_int("flat pool", zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box),
                    ZAM_ERR_ARG);
    fill_pool(&desc);
    desc.tile_m = 0.01f;
    n += expect_int("pool tiles", zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box),
                    ZAM_ERR_ARG);
    fill_pool(&desc);
    desc.length_m = -1.0f;
    n += expect_int("pool length", zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box),
                    ZAM_ERR_ARG);
    mesh_reset(&mesh);
    fill_pool(&desc);
    cols = 9u;
    n += expect_int("pool cap", zam_pool_build(&desc, &mesh, g_col, 4u, &cols, &box),
                    ZAM_ERR_CAPACITY);
    n += expect_u32("pool cap verts", mesh.vertex_count, 0u);
    n += expect_u32("pool cap cols", cols, 9u);
    return n;
}

static int pool_corners(const struct zam_mesh *m)
{
    float rise = 1.0f / 3.0f;
    float y0 = -rise * 3.0f;
    float x0 = 3.0f * 0.3f;
    int n = 0;

    n += expect_int("floor deep", has_xyz(m, 4.0f, -2.0f, 0.0f), 1);
    n += expect_int("floor deep far", has_xyz(m, 4.0f, -2.0f, 2.0f), 1);
    n += expect_int("floor slope", has_xyz(m, x0, y0, 0.0f), 1);
    n += expect_int("tread", has_xyz(m, 0.0f, -rise, 0.0f), 1);
    return n;
}

static int pool_extent(const struct zam_mesh *m, const struct zam_aabb *b)
{
    float ox0 = -(0.2f + 0.6f);
    float ox1 = 4.0f + 0.2f + 0.6f;
    float oz1 = 2.0f + 0.2f + 0.6f;
    struct zam_aabb bad = *b;
    int n = 0;

    n += expect_int("pool bounds", bounds_match(m, b), 1);
    n += expect_int("pool aabb", aabb_is(b, ox0, -2.0f, ox0, ox1, 0.0f, oz1), 1);
    n += expect_int("deck uv", has_deck_uv(m, ox0, ox0), 1);
    bad.max_x = b->max_x + 1.0f;
    n += expect_int("pool aabb bump", zam_mesh_validate(m, &bad), ZAM_ERR_AABB);
    return n;
}

static int pool_boxes(uint32_t cols)
{
    float rise = 1.0f / 3.0f;
    float y0 = -rise * 3.0f;
    float x_step = 3.0f * 0.3f;
    float ox0 = -(0.2f + 0.6f);
    float ox1 = 4.0f + 0.2f + 0.6f;
    float oz0 = ox0;
    int n = 0;

    n += expect_u32("col count", cols, 12u);
    n += expect_u32("col floor", count_part(g_col, cols, ZAM_PART_FLOOR), 1u);
    n += expect_u32("col step", count_part(g_col, cols, ZAM_PART_STEP), 3u);
    n += expect_u32("col wall", count_part(g_col, cols, ZAM_PART_WALL), 4u);
    n += expect_u32("col deck", count_part(g_col, cols, ZAM_PART_DECK), 4u);
    n += expect_int("floor box",
                    col_has(g_col, cols, ZAM_PART_FLOOR, x_step, -2.0f, 0.0f, 4.0f, y0,
                            2.0f),
                    1);
    n += expect_int("step box",
                    col_has(g_col, cols, ZAM_PART_STEP, 0.0f, -2.0f * rise, 0.0f, 0.3f,
                            -rise, 2.0f),
                    1);
    n += expect_int("deck box",
                    col_has(g_col, cols, ZAM_PART_DECK, ox0, -0.15f, oz0, ox1, 0.0f,
                            -0.2f),
                    1);
    return n;
}

static int pool_digest(struct zam_mesh *m)
{
    uint64_t first;
    uint64_t second;
    uint32_t nvert;
    struct zam_aabb box;
    struct zam_pool_desc desc;
    uint32_t cols = 0u;
    int n = 0;

    first = zam_digest(m);
    nvert = m->vertex_count;
    memcpy(g_copy, m->vertex, sizeof(struct zam_vertex) * nvert);
    mesh_reset(m);
    fill_pool(&desc);
    n += expect_int("pool rebuild",
                    zam_pool_build(&desc, m, g_col, COL_CAP, &cols, &box), ZAM_OK);
    second = zam_digest(m);
    n += expect_u64("pool digest", second, first);
    n += expect_int("pool bytes",
                    memcmp(g_copy, m->vertex, sizeof(struct zam_vertex) * nvert) == 0, 1);
    /* Verify interior pool step risers face +x (into the water void). */
    {
        uint32_t riser_verts = 0u;
        uint32_t bad_riser = 0u;
        float steps_end_x = (float)desc.step_count * desc.step_run_m + 1e-4f;
        for (uint32_t vi = 0u; vi < m->vertex_count; ++vi) {
            const struct zam_vertex *v = &m->vertex[vi];
            if (v->px >= -1e-4f && v->px <= steps_end_x && v->py < -1e-4f &&
                v->py >= -desc.shallow_m - 1e-4f && v->pz >= -1e-4f &&
                v->pz <= desc.width_m + 1e-4f && fabsf(v->nx) > 0.9f) {
                riser_verts++;
                if (v->nx <= 0.0f) {
                    bad_riser++;
                }
            }
        }
        n += expect_int("pool riser count > 0", riser_verts > 0u, 1);
        n += expect_int("pool riser +x normal", (int)bad_riser, 0);
    }
    m->vertex[0].px += 1.0f;
    n += expect_int("pool mutate", zam_digest(m) != first, 1);
    n += expect_u64("pool kat", first, UINT64_C(15712915238924130388));
    n += expect_u64("digest null", zam_digest(NULL), 0u);
    return n;
}

static int large_pool_normals(void)
{
    const struct zam_pool_desc desc = {2e19, 2e19, 1, 2, 1e13, 1e13, 1, 2e19, 1, 1};
    struct zam_mesh mesh;
    struct zam_aabb box;
    uint32_t cols = 0;

    mesh_reset(&mesh);
    int rc = zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box);
    if (rc != ZAM_OK) {
        return expect_int("large pool build", rc, ZAM_OK);
    }
    for (uint32_t i = 0; i < mesh.vertex_count; ++i) {
        const struct zam_vertex *v = &mesh.vertex[i];
        if (!isfinite(v->nx) || !isfinite(v->ny) || !isfinite(v->nz)) {
            fprintf(stderr, "large pool vertex %u has a non-finite normal\n", i);
            return 1;
        }
    }
    return expect_int("large pool valid", zam_mesh_validate(&mesh, &box), ZAM_OK);
}

static int test_pool(void)
{
    struct zam_mesh mesh;
    struct zam_pool_desc desc;
    struct zam_aabb box;
    uint32_t cols = 0u;
    int n = 0;

    n += pool_rejects();
    n += large_pool_normals();
    mesh_reset(&mesh);
    fill_pool(&desc);
    n += expect_int("pool build",
                    zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box), ZAM_OK);
    n += expect_int("pool valid", zam_mesh_validate(&mesh, &box), ZAM_OK);
    n += pool_corners(&mesh);
    n += pool_extent(&mesh, &box);
    n += pool_boxes(cols);
    n += pool_digest(&mesh);
    return n;
}

static void put_vert(struct zam_mesh *m, uint32_t i, float x, float y, float z,
                     float nx, float ny, float nz)
{
    m->vertex[i].px = x;
    m->vertex[i].py = y;
    m->vertex[i].pz = z;
    m->vertex[i].nx = nx;
    m->vertex[i].ny = ny;
    m->vertex[i].nz = nz;
    m->vertex[i].u = 0.0f;
    m->vertex[i].v = 0.0f;
}

static int fault_area(void)
{
    struct zam_mesh mesh;
    struct zam_aabb box = {0};

    mesh_reset(&mesh);
    put_vert(&mesh, 0u, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    put_vert(&mesh, 1u, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    put_vert(&mesh, 2u, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    mesh.vertex_count = 3u;
    mesh.index[0] = 0u;
    mesh.index[1] = 1u;
    mesh.index[2] = 2u;
    mesh.index_count = 3u;
    return expect_int("area", zam_mesh_validate(&mesh, &box), ZAM_ERR_AREA);
}

static int fault_normal(void)
{
    struct zam_mesh mesh;
    struct zam_aabb box = {.max_x = 1.0f, .max_y = 1.0f};

    mesh_reset(&mesh);
    put_vert(&mesh, 0u, 0.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f);
    put_vert(&mesh, 1u, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    put_vert(&mesh, 2u, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    mesh.vertex_count = 3u;
    mesh.index[0] = 0u;
    mesh.index[1] = 1u;
    mesh.index[2] = 2u;
    mesh.index_count = 3u;
    int n = expect_int("normal", zam_mesh_validate(&mesh, &box), ZAM_ERR_NORMAL);
    mesh.vertex[0].nx = NAN;
    n += expect_int("NaN normal", zam_mesh_validate(&mesh, &box), ZAM_ERR_NORMAL);
    return n;
}

static int fault_index(void)
{
    struct zam_mesh mesh;
    struct zam_aabb box = {0};

    mesh_reset(&mesh);
    put_vert(&mesh, 0u, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    put_vert(&mesh, 1u, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    put_vert(&mesh, 2u, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    mesh.vertex_count = 3u;
    mesh.index[0] = 0u;
    mesh.index[1] = 1u;
    mesh.index[2] = 3u;
    mesh.index_count = 3u;
    return expect_int("index", zam_mesh_validate(&mesh, &box), ZAM_ERR_INDEX);
}

static int fault_empty(void)
{
    struct zam_mesh mesh;
    struct zam_aabb box = {0};
    int n = 0;

    mesh_reset(&mesh);
    n += expect_int("empty", zam_mesh_validate(&mesh, &box), ZAM_ERR_ARG);
    n += expect_int("null mesh", zam_mesh_validate(NULL, &box), ZAM_ERR_ARG);
    return n;
}

static int test_faults(void)
{
    int n = 0;

    n += fault_area();
    n += fault_normal();
    n += fault_index();
    n += fault_empty();
    return n;
}

static int shaft_groove(const struct zam_mesh *m, float radius, float limit)
{
    uint32_t i;
    int saw = 0;

    for (i = 0u; i < m->vertex_count; i++) {
        const struct zam_vertex *v = &m->vertex[i];
        float r;
        if (v->ny != 0.0f || !(v->py > radius)) {
            continue;
        }
        r = hypotf(v->px, v->pz);
        if (r < limit) {
            saw = 1;
        }
    }
    return saw;
}

static int test_colonnade(void)
{
    struct zam_mesh mesh;
    struct zam_colonnade_desc desc;
    struct zam_aabb box;
    float half;
    int n = 0;

    mesh_reset(&mesh);
    fill_colonnade(&desc);
    desc.columns = 1u;
    n += expect_int("columns", zam_colonnade_build(&desc, &mesh, &box), ZAM_ERR_ARG);
    n += expect_u32("columns count", mesh.vertex_count, 0u);
    fill_colonnade(&desc);
    n += expect_int("colonnade", zam_colonnade_build(&desc, &mesh, &box), ZAM_OK);
    n += expect_int("colonnade valid", zam_mesh_validate(&mesh, &box), ZAM_OK);
    half = 0.22f * 1.15f;
    n += expect_int("base corner", has_xyz(&mesh, -half, 0.0f, -half), 1);
    n += expect_int("groove", shaft_groove(&mesh, 0.22f, 0.22f * (1.0f - 0.5f * 0.18f)),
                    1);
    n += expect_u64("colonnade kat", zam_digest(&mesh), UINT64_C(12818248228154355380));
    return n;
}

static int window_uv(const struct zam_mesh *m, float depth)
{
    uint32_t i;

    for (i = 0u; i < m->vertex_count; i++) {
        const struct zam_vertex *v = &m->vertex[i];
        if (v->px == 0.0f && v->py == 0.0f && v->pz == depth && v->nz == 1.0f) {
            if (v->u == 0.0f && v->v == 0.0f) {
                return 1;
            }
        }
    }
    return 0;
}

static int test_window(void)
{
    struct zam_mesh mesh;
    struct zam_window_desc desc;
    struct zam_aabb box;
    uint64_t wide;
    uint64_t other;
    uint32_t frame_verts;
    int n = 0;

    mesh_reset(&mesh);
    fill_window(&desc);
    desc.panes_x = 1u;
    n += expect_int("panes", zam_window_build(&desc, &mesh, &box), ZAM_ERR_ARG);
    fill_window(&desc);
    n += expect_int("window", zam_window_build(&desc, &mesh, &box), ZAM_OK);
    n += expect_int("window valid", zam_mesh_validate(&mesh, &box), ZAM_OK);
    n += expect_int("window uv", window_uv(&mesh, 0.12f), 1);
    frame_verts = mesh.vertex_count;
    wide = zam_digest(&mesh);
    mesh_reset(&mesh);
    fill_window(&desc);
    desc.panes_x = 3u;
    desc.panes_y = 2u;
    n += expect_int("window other", zam_window_build(&desc, &mesh, &box), ZAM_OK);
    other = zam_digest(&mesh);
    n += expect_int("window differ", wide != other, 1);
    n += expect_int("window grew", frame_verts > 24u, 1);
    n += expect_u64("window kat", wide, UINT64_C(18273562714134255787));
    return n;
}

static int dir_close(float x0, float y0, float z0, float x1, float y1, float z1,
                     float ux, float uy)
{
    float ex = x1 - x0;
    float ey = y1 - y0;
    float ez = z1 - z0;
    float el = hypotf(ex, hypotf(ey, ez));
    float dot;

    if (!(el > 0.5f)) {
        return 0;
    }
    dot = (ex / el) * ux + (ey / el) * uy;
    if (dot > 0.999f || dot < -0.999f) {
        return 1;
    }
    return 0;
}

static int tri_pitch(const struct zam_vertex *a, const struct zam_vertex *b,
                     const struct zam_vertex *c, float ux, float uy)
{
    if (dir_close(a->px, a->py, a->pz, b->px, b->py, b->pz, ux, uy)) {
        return 1;
    }
    if (dir_close(b->px, b->py, b->pz, c->px, c->py, c->pz, ux, uy)) {
        return 1;
    }
    return dir_close(c->px, c->py, c->pz, a->px, a->py, a->pz, ux, uy);
}

static int any_pitch(const struct zam_mesh *m, float ux, float uy)
{
    uint32_t i;

    for (i = 0u; i + 2u < m->index_count; i += 3u) {
        const struct zam_vertex *a = &m->vertex[m->index[i]];
        const struct zam_vertex *b = &m->vertex[m->index[i + 1u]];
        const struct zam_vertex *c = &m->vertex[m->index[i + 2u]];
        if (tri_pitch(a, b, c, ux, uy)) {
            return 1;
        }
    }
    return 0;
}

static int vert_edge(float x0, float y0, float z0, float x1, float y1, float z1)
{
    float ex = x1 - x0;
    float ey = y1 - y0;
    float ez = z1 - z0;

    if (ex > 0.0001f || ex < -0.0001f) {
        return 0;
    }
    if (ez > 0.0001f || ez < -0.0001f) {
        return 0;
    }
    if (ey > 0.5f || ey < -0.5f) {
        return 1;
    }
    return 0;
}

static int any_vertical(const struct zam_mesh *m)
{
    uint32_t i;

    for (i = 0u; i + 2u < m->index_count; i += 3u) {
        const struct zam_vertex *a = &m->vertex[m->index[i]];
        const struct zam_vertex *b = &m->vertex[m->index[i + 1u]];
        const struct zam_vertex *c = &m->vertex[m->index[i + 2u]];
        if (vert_edge(a->px, a->py, a->pz, b->px, b->py, b->pz)) {
            return 1;
        }
        if (vert_edge(b->px, b->py, b->pz, c->px, c->py, c->pz)) {
            return 1;
        }
    }
    return 0;
}

static int test_stairs(void)
{
    struct zam_mesh mesh;
    struct zam_stair_desc desc;
    struct zam_aabb box;
    double len = hypot(0.28, 0.18);
    float ux = (float)(0.28 / len);
    float uy = (float)(0.18 / len);
    int n = 0;

    mesh_reset(&mesh);
    fill_stair(&desc);
    desc.steps = 0u;
    n += expect_int("stair steps", zam_stair_build(&desc, &mesh, &box), ZAM_ERR_ARG);
    fill_stair(&desc);
    n += expect_int("stair", zam_stair_build(&desc, &mesh, &box), ZAM_OK);
    n += expect_int("stair valid", zam_mesh_validate(&mesh, &box), ZAM_OK);
    n += expect_int("stair pitch", any_pitch(&mesh, ux, uy), 1);
    n += expect_int("stair post", any_vertical(&mesh), 1);
    n += expect_int("nosing", has_xyz(&mesh, 0.0f, 0.18f, 0.0f), 1);
    n += expect_u64("stair kat", zam_digest(&mesh), UINT64_C(6262050815431397756));
    return n;
}

int main(void)
{
    int failed = 0;

    failed += test_pool();
    failed += test_faults();
    failed += test_colonnade();
    failed += test_window();
    failed += test_stairs();
    if (failed != 0) {
        fprintf(stderr, "failed %d\n", failed);
        return 1;
    }
    return 0;
}
