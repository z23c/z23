/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesh/zmesh.h"

#include <math.h>
#include <stdio.h>

static void bind(zmesh_buf *mesh, zmesh_vertex *verts, uint32_t vc,
                 uint32_t *idx, uint32_t ic)
{
    mesh->verts = verts;
    mesh->vert_cap = vc;
    mesh->vert_count = 0;
    mesh->indices = idx;
    mesh->index_cap = ic;
    mesh->index_count = 0;
}

static void print_hex(uint64_t value)
{
    static const char digits[] = "0123456789abcdef";
    char out[16];
    int i;

    for (i = 15; i >= 0; i--) {
        out[i] = digits[value & 15u];
        value >>= 4;
    }
    fwrite(out, 1, 16, stdout);
}

static int build_sphere(zmesh_buf *mesh, float ratio)
{
    if (zmesh_gen_uv_sphere(mesh, 1.0f, 8, 12) != 0) {
        return -1;
    }
    if (zmesh_weld_vertices(mesh, 1.0e-4f) != 0) {
        return -1;
    }
    if (zmesh_compute_normals(mesh) != 0) {
        return -1;
    }
    if (zmesh_compute_tangents(mesh) != 0) {
        return -1;
    }
    if (ratio < 1.0f && zmesh_simplify_lod(mesh, ratio) != 0) {
        return -1;
    }
    return 0;
}

static int one_mesh(zmesh_buf *mesh, int kind)
{
    zmesh_bounds box;

    if (kind == 0 && zmesh_gen_box(mesh, 1, 1, 1) != 0) {
        return -1;
    }
    if (kind == 1 && zmesh_gen_uv_sphere(mesh, 1, 8, 12) != 0) {
        return -1;
    }
    if (kind == 2 && zmesh_gen_torus(mesh, 1.0f, 0.25f, 16, 8) != 0) {
        return -1;
    }
    if (zmesh_weld_vertices(mesh, 1.0e-4f) != 0) {
        return -1;
    }
    if (zmesh_compute_normals(mesh) != 0) {
        return -1;
    }
    if (zmesh_compute_bounds(mesh, &box) != 0) {
        return -1;
    }
    if (!isfinite(box.radius)) {
        return -1;
    }
    return 0;
}

int main(void)
{
    zmesh_vertex verts[2048];
    uint32_t indices[8192];
    zmesh_buf mesh;
    uint32_t box_tris;
    uint32_t sphere_tris;
    uint32_t torus_tris;
    uint32_t lod0;
    uint32_t lod1;
    uint32_t lod2;
    uint64_t digest;

    bind(&mesh, verts, 2048, indices, 8192);
    if (one_mesh(&mesh, 0) != 0) {
        return 1;
    }
    box_tris = zmesh_triangle_count(&mesh);
    digest = zmesh_digest(&mesh);
    if (one_mesh(&mesh, 1) != 0) {
        return 1;
    }
    sphere_tris = zmesh_triangle_count(&mesh);
    digest ^= zmesh_digest(&mesh);
    if (one_mesh(&mesh, 2) != 0) {
        return 1;
    }
    torus_tris = zmesh_triangle_count(&mesh);
    digest ^= zmesh_digest(&mesh);
    if (build_sphere(&mesh, 1.0f) != 0) {
        return 1;
    }
    lod0 = zmesh_triangle_count(&mesh);
    if (build_sphere(&mesh, 0.5f) != 0) {
        return 1;
    }
    lod1 = zmesh_triangle_count(&mesh);
    if (build_sphere(&mesh, 0.25f) != 0) {
        return 1;
    }
    lod2 = zmesh_triangle_count(&mesh);
    digest ^= zmesh_digest(&mesh);
    printf("box_tris %u\n", box_tris);
    printf("sphere_tris %u\n", sphere_tris);
    printf("torus_tris %u\n", torus_tris);
    printf("lod0 %u\n", lod0);
    printf("lod1 %u\n", lod1);
    printf("lod2 %u\n", lod2);
    printf("digest ");
    print_hex(digest);
    printf("\n");
    return 0;
}
