/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: print one pool, colonnade, window, and stair mesh.
 */
#include "zarchmod/zarchmod.h"

#include <stdio.h>

enum { VERT_CAP = 16384, INDEX_CAP = 65536, COL_CAP = 32 };

static struct zam_vertex g_vert[VERT_CAP];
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

static int run_pool(void)
{
    struct zam_mesh mesh;
    struct zam_pool_desc desc;
    struct zam_aabb box;
    uint32_t cols = 0u;
    int rc;

    mesh_reset(&mesh);
    fill_pool(&desc);
    rc = zam_pool_build(&desc, &mesh, g_col, COL_CAP, &cols, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_mesh_validate(&mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    printf("pool verts=%u indices=%u colliders=%u digest=%016llx\n",
           mesh.vertex_count, mesh.index_count, cols,
           (unsigned long long)zam_digest(&mesh));
    return ZAM_OK;
}

static int run_colonnade(void)
{
    struct zam_mesh mesh;
    struct zam_colonnade_desc desc;
    struct zam_aabb box;
    int rc;

    mesh_reset(&mesh);
    fill_colonnade(&desc);
    rc = zam_colonnade_build(&desc, &mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_mesh_validate(&mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    printf("colonnade verts=%u indices=%u digest=%016llx\n", mesh.vertex_count,
           mesh.index_count, (unsigned long long)zam_digest(&mesh));
    return ZAM_OK;
}

static int run_window(void)
{
    struct zam_mesh mesh;
    struct zam_window_desc desc;
    struct zam_aabb box;
    int rc;

    mesh_reset(&mesh);
    fill_window(&desc);
    rc = zam_window_build(&desc, &mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_mesh_validate(&mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    printf("window verts=%u indices=%u digest=%016llx\n", mesh.vertex_count,
           mesh.index_count, (unsigned long long)zam_digest(&mesh));
    return ZAM_OK;
}

static int run_stair(void)
{
    struct zam_mesh mesh;
    struct zam_stair_desc desc;
    struct zam_aabb box;
    int rc;

    mesh_reset(&mesh);
    fill_stair(&desc);
    rc = zam_stair_build(&desc, &mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_mesh_validate(&mesh, &box);
    if (rc != ZAM_OK) {
        return rc;
    }
    printf("stair verts=%u indices=%u digest=%016llx\n", mesh.vertex_count,
           mesh.index_count, (unsigned long long)zam_digest(&mesh));
    return ZAM_OK;
}

int main(void)
{
    int rc = run_pool();

    if (rc != ZAM_OK) {
        fprintf(stderr, "pool failed %d\n", rc);
        return 1;
    }
    rc = run_colonnade();
    if (rc != ZAM_OK) {
        fprintf(stderr, "colonnade failed %d\n", rc);
        return 1;
    }
    rc = run_window();
    if (rc != ZAM_OK) {
        fprintf(stderr, "window failed %d\n", rc);
        return 1;
    }
    rc = run_stair();
    if (rc != ZAM_OK) {
        fprintf(stderr, "stair failed %d\n", rc);
        return 1;
    }
    return 0;
}
