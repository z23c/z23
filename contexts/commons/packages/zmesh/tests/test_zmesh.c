/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesh/zmesh.h"

#include <float.h>
#include <math.h>
#include <stdio.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_fails++;
    }
}

static int near(float a, float b)
{
    float d = a - b;

    if (d < 0.0f) {
        d = -d;
    }
    return d < 1.0e-4f;
}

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

static void test_reject(void)
{
    zmesh_vertex verts[8];
    uint32_t idx[8];
    zmesh_buf mesh;
    zmesh_bounds box;
    uint32_t before;

    bind(&mesh, verts, 8, idx, 8);
    before = mesh.vert_count;
    expect(zmesh_gen_box(NULL, 1, 1, 1) != 0, "null box");
    expect(zmesh_gen_box(&mesh, 1, 1, 1) != 0, "small box");
    expect(mesh.vert_count == before, "box unchanged");
    expect(zmesh_gen_box(&mesh, 0, 1, 1) != 0, "zero box");
    expect(zmesh_gen_uv_sphere(&mesh, 1, 1, 8) != 0, "stacks");
    expect(zmesh_gen_cylinder(&mesh, 1, 1, 2) != 0, "slices");
    expect(zmesh_gen_plane(&mesh, 1, 1, 0, 1) != 0, "plane segs");
    expect(zmesh_gen_torus(&mesh, 1, 2, 8, 8) != 0, "torus radii");
    expect(zmesh_compute_normals(NULL) != 0, "null nrm");
    expect(zmesh_compute_bounds(&mesh, &box) != 0, "empty bounds");
    expect(zmesh_weld_vertices(&mesh, 0) != 0, "eps");
    expect(zmesh_simplify_lod(&mesh, 0) != 0, "ratio");
    expect(zmesh_simplify_lod(&mesh, 1.5f) != 0, "ratio high");
}

static void test_box(void)
{
    zmesh_vertex verts[32];
    uint32_t idx[48];
    zmesh_buf mesh;
    zmesh_bounds box;

    bind(&mesh, verts, 32, idx, 48);
    expect(zmesh_gen_box(&mesh, 2, 4, 6) == 0, "box gen");
    expect(mesh.vert_count == 24, "box verts");
    expect(mesh.index_count == 36, "box idx");
    expect(zmesh_triangle_count(&mesh) == 12, "box tris");
    expect(zmesh_compute_bounds(&mesh, &box) == 0, "box bounds");
    expect(near(box.aabb_min[0], -1) && near(box.aabb_max[0], 1), "box x");
    expect(near(box.aabb_min[1], -2) && near(box.aabb_max[1], 2), "box y");
    expect(near(box.aabb_min[2], -3) && near(box.aabb_max[2], 3), "box z");
    expect(near(box.center[0], 0) && near(box.radius, sqrtf(1 + 4 + 9)),
           "box sphere");
    expect(zmesh_weld_vertices(&mesh, 1.0e-5f) == 0, "box weld");
    expect(mesh.vert_count == 8, "welded corners");
    expect(zmesh_triangle_count(&mesh) == 12, "weld keeps tris");
}

static void test_sphere(void)
{
    zmesh_vertex verts[64];
    uint32_t idx[256];
    zmesh_buf mesh;
    zmesh_bounds box;
    uint32_t i;

    bind(&mesh, verts, 64, idx, 256);
    expect(zmesh_gen_uv_sphere(&mesh, 2.0f, 4, 6) == 0, "sphere");
    expect(mesh.vert_count == 20, "sphere verts");
    expect(mesh.index_count == 108, "sphere idx");
    expect(zmesh_compute_normals(&mesh) == 0, "sphere nrm");
    for (i = 0; i < mesh.vert_count; i++) {
        float len = sqrtf(verts[i].nrm[0] * verts[i].nrm[0] +
                          verts[i].nrm[1] * verts[i].nrm[1] +
                          verts[i].nrm[2] * verts[i].nrm[2]);

        if (!near(len, 1.0f)) {
            expect(0, "unit normal");
            break;
        }
    }
    expect(zmesh_compute_bounds(&mesh, &box) == 0, "sphere bounds");
    expect(near(box.center[1], 0) && box.radius > 1.9f && box.radius < 2.1f,
           "sphere radius");
}

static void test_tangent(void)
{
    zmesh_vertex verts[16];
    uint32_t idx[16];
    zmesh_buf mesh;
    float dot;
    uint32_t i;

    bind(&mesh, verts, 16, idx, 16);
    expect(zmesh_gen_plane(&mesh, 2, 2, 1, 1) == 0, "plane");
    expect(mesh.vert_count == 4 && mesh.index_count == 6, "plane counts");
    expect(zmesh_compute_normals(&mesh) == 0, "plane nrm");
    for (i = 0; i < mesh.vert_count; i++) {
        if (!(verts[i].nrm[1] > 0.99f)) {
            expect(0, "plane +Y");
            break;
        }
    }
    expect(zmesh_compute_tangents(&mesh) == 0, "plane tan");
    for (i = 0; i < mesh.vert_count; i++) {
        dot = verts[i].tan[0] * verts[i].nrm[0] +
              verts[i].tan[1] * verts[i].nrm[1] +
              verts[i].tan[2] * verts[i].nrm[2];
        if (!near(dot, 0.0f)) {
            expect(0, "ortho tangent");
            break;
        }
        if (!near(verts[i].tan[3], 1.0f) && !near(verts[i].tan[3], -1.0f)) {
            expect(0, "handedness");
            break;
        }
    }
}

static int edge_hit(uint32_t i0, uint32_t i1, uint32_t i2, uint32_t a,
                    uint32_t b)
{
    if ((i0 == a && i1 == b) || (i0 == b && i1 == a)) {
        return 1;
    }
    if ((i1 == a && i2 == b) || (i1 == b && i2 == a)) {
        return 1;
    }
    if ((i2 == a && i0 == b) || (i2 == b && i0 == a)) {
        return 1;
    }
    return 0;
}

static int indices_in_range(const zmesh_buf *mesh)
{
    uint32_t i;

    if ((mesh->index_count % 3u) != 0u) {
        return 0;
    }
    for (i = 0; i < mesh->index_count; i++) {
        if (mesh->indices[i] >= mesh->vert_count) {
            return 0;
        }
    }
    return 1;
}

static int tris_share_edge(const zmesh_buf *mesh, uint32_t t, uint32_t u)
{
    uint32_t a[3];
    uint32_t b[3];
    uint32_t i;
    uint32_t n = 0;

    for (i = 0; i < 3u; i++) {
        a[i] = mesh->indices[t * 3u + i];
        b[i] = mesh->indices[u * 3u + i];
    }
    for (i = 0; i < 3u; i++) {
        if (a[i] == b[0] || a[i] == b[1] || a[i] == b[2]) {
            n++;
        }
    }
    return n >= 2u;
}

static int fan_at(const zmesh_buf *mesh, uint32_t v)
{
    uint32_t ntri = mesh->index_count / 3u;
    uint32_t list[128];
    uint8_t seen[128];
    uint32_t queue[128];
    uint32_t n = 0;
    uint32_t t;
    uint32_t qh = 0;
    uint32_t qt = 0;
    uint32_t reached = 0;

    for (t = 0; t < ntri; t++) {
        uint32_t i0 = mesh->indices[t * 3u];
        uint32_t i1 = mesh->indices[t * 3u + 1u];
        uint32_t i2 = mesh->indices[t * 3u + 2u];

        if (i0 != v && i1 != v && i2 != v) {
            continue;
        }
        if (n >= 128u) {
            return 0;
        }
        list[n] = t;
        seen[n] = 0;
        n++;
    }
    if (n <= 1u) {
        return 1;
    }
    seen[0] = 1;
    queue[0] = 0;
    qt = 1;
    while (qh < qt) {
        uint32_t cur = queue[qh];
        uint32_t k;

        qh++;
        reached++;
        for (k = 0; k < n; k++) {
            if (seen[k]) {
                continue;
            }
            if (tris_share_edge(mesh, list[cur], list[k])) {
                seen[k] = 1;
                queue[qt] = k;
                qt++;
            }
        }
    }
    return reached == n;
}

static int fans_connected(const zmesh_buf *mesh)
{
    uint32_t v;

    for (v = 0; v < mesh->vert_count; v++) {
        if (!fan_at(mesh, v)) {
            return 0;
        }
    }
    return 1;
}

static int manifold(const zmesh_buf *mesh)
{
    uint32_t ntri = mesh->index_count / 3u;
    uint32_t t;
    uint32_t u;

    if (!indices_in_range(mesh) || !fans_connected(mesh)) {
        return 0;
    }
    for (t = 0; t < ntri; t++) {
        uint32_t e;
        uint32_t a = mesh->indices[t * 3u];
        uint32_t b = mesh->indices[t * 3u + 1u];
        uint32_t c = mesh->indices[t * 3u + 2u];
        uint32_t edge[3][2];

        if (a == b || b == c || a == c) {
            return 0;
        }
        edge[0][0] = a;
        edge[0][1] = b;
        edge[1][0] = b;
        edge[1][1] = c;
        edge[2][0] = c;
        edge[2][1] = a;
        for (e = 0; e < 3u; e++) {
            uint32_t uses = 0;

            for (u = 0; u < ntri; u++) {
                if (edge_hit(mesh->indices[u * 3u], mesh->indices[u * 3u + 1u],
                             mesh->indices[u * 3u + 2u], edge[e][0],
                             edge[e][1])) {
                    uses++;
                }
            }
            if (uses > 2u) {
                return 0;
            }
        }
    }
    return 1;
}

static void test_shapes(void)
{
    zmesh_vertex verts[256];
    uint32_t idx[1024];
    zmesh_buf mesh;

    bind(&mesh, verts, 256, idx, 1024);
    expect(zmesh_gen_cylinder(&mesh, 1, 2, 8) == 0, "cyl");
    expect(mesh.vert_count == 4u * 9u + 2u, "cyl verts");
    expect(mesh.index_count == 8u * 12u, "cyl idx");
    expect(manifold(&mesh), "cyl manifold");
    expect(near(verts[0].uv[1], 0.0f) && near(verts[9].uv[1], 1.0f),
           "cyl side v");
    expect(zmesh_gen_torus(&mesh, FLT_MAX, FLT_MAX / 2.0f, 8, 8) != 0,
           "torus overflow");
    expect(mesh.vert_count == 4u * 9u + 2u, "torus reject keeps");
    expect(zmesh_gen_torus(&mesh, 2, 0.4f, 8, 6) == 0, "torus");
    expect(mesh.vert_count == 48, "torus verts");
    expect(mesh.index_count == 288, "torus idx");
    expect(manifold(&mesh), "torus manifold");
}

static void put_fan_vert(zmesh_vertex *v, float x, float y, float z)
{
    v->pos[0] = x;
    v->pos[1] = y;
    v->pos[2] = z;
    v->nrm[0] = 0.0f;
    v->nrm[1] = 1.0f;
    v->nrm[2] = 0.0f;
    v->uv[0] = 0.0f;
    v->uv[1] = 0.0f;
    v->tan[0] = 1.0f;
    v->tan[1] = 0.0f;
    v->tan[2] = 0.0f;
    v->tan[3] = 1.0f;
}

static void fill_grid(zmesh_buf *mesh, uint32_t base, uint32_t n)
{
    uint32_t z;
    uint32_t x;
    uint32_t cols = n + 1u;

    for (z = 0; z <= n; z++) {
        for (x = 0; x <= n; x++) {
            put_fan_vert(&mesh->verts[base + z * cols + x], (float)x, 0.0f,
                         (float)z);
        }
    }
    for (z = 0; z < n; z++) {
        for (x = 0; x < n; x++) {
            uint32_t a = base + z * cols + x;
            uint32_t *q = &mesh->indices[mesh->index_count];

            q[0] = a;
            q[1] = a + cols;
            q[2] = a + cols + 1u;
            q[3] = a;
            q[4] = a + cols + 1u;
            q[5] = a + 1u;
            mesh->index_count += 6u;
        }
    }
    mesh->vert_count = base + cols * cols;
}

static void test_fan(void)
{
    zmesh_vertex verts[512];
    uint32_t idx[4096];
    zmesh_buf mesh;

    bind(&mesh, verts, 512, idx, 4096);
    put_fan_vert(&verts[0], 8, 3, 8);
    put_fan_vert(&verts[1], 10, 3, 8);
    put_fan_vert(&verts[2], 8, 3, 10);
    put_fan_vert(&verts[3], 6, 3, 8);
    put_fan_vert(&verts[4], 8, 3, 6);
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 2;
    idx[3] = 0;
    idx[4] = 2;
    idx[5] = 3;
    idx[6] = 0;
    idx[7] = 3;
    idx[8] = 4;
    idx[9] = 0;
    idx[10] = 4;
    idx[11] = 1;
    mesh.index_count = 12;
    mesh.vert_count = 5;
    fill_grid(&mesh, 5, 16);
    expect(zmesh_simplify_lod(&mesh, 0.5f) == 0, "fan lod");
    expect(zmesh_triangle_count(&mesh) >= 4u, "fan kept");
    expect(manifold(&mesh), "fan manifold");
    {
        int saw = 0;
        uint32_t k;

        for (k = 0; k < mesh.index_count; k++) {
            if (mesh.indices[k] == 0u) {
                saw = 1;
            }
        }
        expect(saw && near(verts[0].pos[0], 8.0f) &&
                   near(verts[0].pos[1], 3.0f) && near(verts[0].pos[2], 8.0f),
               "fan center");
    }

    bind(&mesh, verts, 512, idx, 4096);
    put_fan_vert(&verts[0], 0, 8, 0);
    put_fan_vert(&verts[1], 2, 8, 0);
    put_fan_vert(&verts[2], 0, 8, 2);
    put_fan_vert(&verts[3], -2, 8, 0);
    put_fan_vert(&verts[4], 0, 10, 0);
    put_fan_vert(&verts[5], 0, 8, -2);
    put_fan_vert(&verts[6], 2, 10, 0);
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 2;
    idx[3] = 0;
    idx[4] = 2;
    idx[5] = 3;
    idx[6] = 0;
    idx[7] = 4;
    idx[8] = 5;
    idx[9] = 0;
    idx[10] = 5;
    idx[11] = 6;
    mesh.index_count = 12;
    mesh.vert_count = 7;
    fill_grid(&mesh, 7, 16);
    expect(zmesh_simplify_lod(&mesh, 0.5f) == 0, "bowtie lod");
    expect(manifold(&mesh), "bowtie dropped");

    bind(&mesh, verts, 512, idx, 4096);
    put_fan_vert(&verts[0], 0, 8, 0);
    put_fan_vert(&verts[1], 2, 8, 0);
    put_fan_vert(&verts[2], 0, 8, 2);
    put_fan_vert(&verts[3], -2, 8, 0);
    put_fan_vert(&verts[4], 0, 10, 0);
    put_fan_vert(&verts[5], 0, 8, -2);
    put_fan_vert(&verts[6], 2, 10, 0);
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 2;
    idx[3] = 0;
    idx[4] = 2;
    idx[5] = 3;
    idx[6] = 0;
    idx[7] = 4;
    idx[8] = 5;
    idx[9] = 0;
    idx[10] = 5;
    idx[11] = 6;
    mesh.index_count = 12;
    mesh.vert_count = 7;
    expect(zmesh_simplify_lod(&mesh, 1.0f) == 0, "bowtie ratio one");
    expect(zmesh_triangle_count(&mesh) == 2u, "bowtie stripped");
    expect(manifold(&mesh), "bowtie ratio manifold");
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 99;
    mesh.index_count = 3;
    mesh.vert_count = 3;
    expect(!manifold(&mesh), "index bounds");
}

static void test_axis_tangent(void)
{
    zmesh_vertex verts[4];
    uint32_t idx[3];
    zmesh_buf mesh;
    float dot;
    uint32_t i;

    bind(&mesh, verts, 4, idx, 3);
    put_fan_vert(&verts[0], 0, 0, 0);
    put_fan_vert(&verts[1], 0, 1, 0);
    put_fan_vert(&verts[2], 0, 0, 1);
    for (i = 0; i < 3u; i++) {
        verts[i].nrm[0] = 1.0f;
        verts[i].nrm[1] = 0.0f;
        verts[i].nrm[2] = 0.0f;
        verts[i].uv[0] = 0.0f;
        verts[i].uv[1] = 0.0f;
    }
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 2;
    mesh.vert_count = 3;
    mesh.index_count = 3;
    expect(zmesh_compute_tangents(&mesh) == 0, "axis tan");
    for (i = 0; i < 3u; i++) {
        dot = verts[i].tan[0] * verts[i].nrm[0] +
              verts[i].tan[1] * verts[i].nrm[1] +
              verts[i].tan[2] * verts[i].nrm[2];
        if (dot < 0.0f) {
            dot = -dot;
        }
        if (!(dot < 1.0e-5f)) {
            expect(0, "axis ortho");
            break;
        }
    }
}

static void test_lod(void)
{
    zmesh_vertex a[512];
    zmesh_vertex b[512];
    uint32_t ia[4096];
    uint32_t ib[4096];
    zmesh_buf ma;
    zmesh_buf mb;
    uint32_t full;
    uint32_t lod;
    uint64_t da;
    uint64_t db;

    bind(&ma, a, 512, ia, 4096);
    bind(&mb, b, 512, ib, 4096);
    expect(zmesh_gen_uv_sphere(&ma, 1, 8, 12) == 0, "lod sphere");
    expect(zmesh_gen_uv_sphere(&mb, 1, 8, 12) == 0, "lod sphere b");
    full = zmesh_triangle_count(&ma);
    expect(zmesh_simplify_lod(&ma, 1.0f) == 0, "lod1");
    expect(zmesh_triangle_count(&ma) == full, "ratio one");
    expect(manifold(&ma), "ratio one manifold");
    expect(zmesh_simplify_lod(&ma, 0.25f) == 0, "lod quarter");
    lod = zmesh_triangle_count(&ma);
    expect(lod >= 1 && lod <= full / 4u, "lod cap");
    expect(manifold(&ma), "lod manifold");
    expect(zmesh_simplify_lod(&mb, 0.25f) == 0, "lod again");
    da = zmesh_digest(&ma);
    db = zmesh_digest(&mb);
    expect(da == db && da != 0, "lod digest");
}

static int normals_agree(zmesh_buf *mesh, zmesh_vertex *saved)
{
    uint32_t i;

    for (i = 0; i < mesh->vert_count; i++) {
        saved[i] = mesh->verts[i];
    }
    if (zmesh_compute_normals(mesh) != 0) {
        return 0;
    }
    for (i = 0; i < mesh->vert_count; i++) {
        float dot = saved[i].nrm[0] * mesh->verts[i].nrm[0] +
                    saved[i].nrm[1] * mesh->verts[i].nrm[1] +
                    saved[i].nrm[2] * mesh->verts[i].nrm[2];

        if (!(dot > 0.9f)) {
            return 0;
        }
    }
    return 1;
}

static void test_outward(void)
{
    zmesh_vertex verts[128];
    zmesh_vertex saved[128];
    uint32_t idx[1024];
    zmesh_buf mesh;

    bind(&mesh, verts, 128, idx, 1024);
    expect(zmesh_gen_box(&mesh, 2, 4, 6) == 0, "out box");
    expect(normals_agree(&mesh, saved), "out box nrm");
    expect(zmesh_gen_plane(&mesh, 2, 2, 1, 1) == 0, "out plane");
    expect(normals_agree(&mesh, saved), "out plane nrm");
    expect(zmesh_gen_uv_sphere(&mesh, 2.0f, 4, 6) == 0, "out sphere");
    expect(normals_agree(&mesh, saved), "out sphere nrm");
    expect(zmesh_gen_cylinder(&mesh, 1, 2, 8) == 0, "out cyl");
    expect(normals_agree(&mesh, saved), "out cyl nrm");
    expect(zmesh_gen_torus(&mesh, 2, 0.4f, 8, 6) == 0, "out torus");
    expect(normals_agree(&mesh, saved), "out torus nrm");
}

static void test_plane_ratio(void)
{
    zmesh_vertex verts[6];
    uint32_t idx[12];
    zmesh_buf mesh;
    uint32_t i;

    bind(&mesh, verts, 6, idx, 12);
    for (i = 0; i < 6u; i++) {
        put_fan_vert(&verts[i], (float)(i % 2u), 0.0f, (float)(i / 2u));
    }
    idx[0] = 0;
    idx[1] = 2;
    idx[2] = 3;
    idx[3] = 0;
    idx[4] = 3;
    idx[5] = 1;
    idx[6] = 2;
    idx[7] = 4;
    idx[8] = 5;
    idx[9] = 2;
    idx[10] = 5;
    idx[11] = 3;
    mesh.vert_count = 6;
    mesh.index_count = 12;
    expect(zmesh_simplify_lod(&mesh, 1.0f) == 0, "plane ratio");
    expect(zmesh_triangle_count(&mesh) == 4u, "plane kept");
    expect(manifold(&mesh), "plane manifold");
}

static void test_extreme_bounds(void)
{
    zmesh_vertex verts[2];
    uint32_t idx[3];
    zmesh_buf mesh;
    zmesh_bounds box;

    bind(&mesh, verts, 2, idx, 3);
    put_fan_vert(&verts[0], -FLT_MAX, 0.0f, 0.0f);
    put_fan_vert(&verts[1], FLT_MAX, 0.0f, 0.0f);
    mesh.vert_count = 2;
    expect(zmesh_compute_bounds(&mesh, &box) != 0, "extreme radius");
}

static void test_huge_normals(void)
{
    zmesh_vertex verts[32];
    zmesh_vertex saved[32];
    uint32_t idx[48];
    zmesh_buf mesh;

    bind(&mesh, verts, 32, idx, 48);
    expect(zmesh_gen_box(&mesh, 1.0e20f, 1.0e20f, 1.0e20f) == 0, "huge nrm box");
    expect(normals_agree(&mesh, saved), "huge cube nrm");
    expect(zmesh_gen_box(&mesh, 1.0e20f, 1.0f, 1.0f) == 0, "flat nrm box");
    expect(normals_agree(&mesh, saved), "flat box nrm");
}

/* Two perpendicular faces, areas 100 and 1, share vertex 0. The smooth
 * normal's Y:Z weights follow that ratio (larger face is +Z). */
static void test_area_weight(void)
{
    zmesh_vertex verts[5];
    uint32_t idx[6];
    zmesh_buf mesh;
    float len;
    uint32_t i;

    bind(&mesh, verts, 5, idx, 6);
    put_fan_vert(&verts[0], 0.0f, 0.0f, 0.0f);
    put_fan_vert(&verts[1], 20.0f, 0.0f, 0.0f);
    put_fan_vert(&verts[2], 0.0f, 10.0f, 0.0f);
    put_fan_vert(&verts[3], 2.0f, 0.0f, 0.0f);
    put_fan_vert(&verts[4], 0.0f, 0.0f, -1.0f);
    idx[0] = 0;
    idx[1] = 1;
    idx[2] = 2;
    idx[3] = 0;
    idx[4] = 3;
    idx[5] = 4;
    mesh.vert_count = 5;
    mesh.index_count = 6;
    expect(zmesh_compute_normals(&mesh) == 0, "area nrm");
    len = sqrtf(100.0f * 100.0f + 1.0f);
    expect(near(verts[0].nrm[0], 0.0f) && near(verts[0].nrm[1], 1.0f / len) &&
               near(verts[0].nrm[2], 100.0f / len),
           "area 100:1");
    expect(verts[0].nrm[2] > verts[0].nrm[1] * 99.0f &&
               verts[0].nrm[2] < verts[0].nrm[1] * 101.0f,
           "area ratio");
    for (i = 1; i <= 2u; i++) {
        if (!near(verts[i].nrm[2], 1.0f) || !near(verts[i].nrm[1], 0.0f)) {
            expect(0, "large face");
            break;
        }
    }
    for (i = 3; i <= 4u; i++) {
        if (!near(verts[i].nrm[1], 1.0f) || !near(verts[i].nrm[2], 0.0f)) {
            expect(0, "small face");
            break;
        }
    }
}

/* Production window step. Not a mesh API entry. */
uint32_t zmesh_nrm_span(uint32_t base, uint32_t vcount);

/* Walk the same advance accumulate_normal uses. Counts near UINT32_MAX
 * start at the last aligned window so the check does not allocate. */
static void expect_span_cover(uint32_t vcount, const char *msg)
{
    uint32_t base = 0;
    uint32_t guard = 0;

    if (vcount > 64u) {
        base = vcount & ~31u;
        if (base == vcount && base >= 32u) {
            base -= 32u;
        }
    }
    while (base < vcount) {
        uint32_t nwin = zmesh_nrm_span(base, vcount);
        uint32_t next;

        if (nwin == 0 || base > UINT32_MAX - nwin) {
            expect(0, msg);
            return;
        }
        next = base + nwin;
        if (next <= base || next > vcount) {
            expect(0, msg);
            return;
        }
        base = next;
        guard++;
        if (guard > 8u) {
            expect(0, msg);
            return;
        }
    }
    expect(base == vcount, msg);
}

static void test_normal_span_bounds(void)
{
    uint32_t v;

    expect(zmesh_nrm_span(0, 0) == 0, "span empty");
    expect(zmesh_nrm_span(1, 1) == 0, "span past end");
    expect_span_cover(0, "cover 0");
    expect_span_cover(1, "cover 1");
    expect_span_cover(32, "cover 32");
    expect_span_cover(33, "cover 33");
    expect_span_cover(64, "cover 64");
    for (v = 4294967264u; v != 0u; v++) {
        expect_span_cover(v, "cover tail");
    }
    expect(zmesh_nrm_span(4294967264u, 4294967295u) == 31u, "tail span 31");
    expect(zmesh_nrm_span(4294967264u, 4294967265u) == 1u, "tail span 1");
}

static void test_huge_bounds(void)
{
    zmesh_vertex verts[32];
    uint32_t idx[48];
    zmesh_buf mesh;
    zmesh_bounds box;

    bind(&mesh, verts, 32, idx, 48);
    expect(zmesh_gen_box(&mesh, 1.0e20f, 1.0e20f, 1.0e20f) == 0, "huge box");
    expect(zmesh_compute_bounds(&mesh, &box) == 0, "huge bounds");
    expect(isfinite(box.radius) && box.radius > 1.0e19f, "huge radius");
    expect(isfinite(box.center[0]) && isfinite(box.center[1]) &&
               isfinite(box.center[2]),
           "huge center");
    expect(isfinite(box.aabb_min[0]) && isfinite(box.aabb_max[0]), "huge aabb");
}

int main(void)
{
    test_reject();
    test_box();
    test_sphere();
    test_tangent();
    test_shapes();
    test_axis_tangent();
    test_fan();
    test_lod();
    test_outward();
    test_plane_ratio();
    test_extreme_bounds();
    test_huge_normals();
    test_area_weight();
    test_normal_span_bounds();
    test_huge_bounds();
    if (g_fails != 0) {
        fprintf(stderr, "%d failed\n", g_fails);
        return 1;
    }
    printf("ok\n");
    return 0;
}
