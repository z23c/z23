/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "zobjmesh/zobjmesh.h"

enum { CAP = 128 };

static float g_pos[CAP * 3], g_uv[CAP * 2], g_nrm[CAP * 3];
static double g_smooth[CAP * 3];
static zom_corner g_cor[CAP * 8];
static zom_vertex g_vert[CAP * 8];
static uint32_t g_idx[CAP * 8];
static zom_material g_mat[16];
static zom_group g_grp[16];

static const char *CUBE =
    "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\n"
    "v 0 0 1\nv 1 0 1\nv 1 1 1\nv 0 1 1\n"
    "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\n"
    "vt 0 0.25\nvt 1 0.25\nvt 1 0.75\nvt 0 0.75\n"
    "f 5/5 6/6 7/7 8/8\nf 1/1 4/4 3/3 2/2\n"
    "f 4/4 8/8 7/7 3/3\nf 1/1 2/2 6/6 5/5\n"
    "f 2/2 3/3 7/7 6/6\nf 1/1 5/5 8/8 4/4\n";

static const char *CUBE_NEG =
    "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\n"
    "v 0 0 1\nv 1 0 1\nv 1 1 1\nv 0 1 1\n"
    "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\n"
    "vt 0 0.25\nvt 1 0.25\nvt 1 0.75\nvt 0 0.75\n"
    "f -4/-4 -3/-3 -2/-2 -1/-1\nf -8/-8 -5/-5 -6/-6 -7/-7\n"
    "f -5/-5 -1/-1 -2/-2 -6/-6\nf -8/-8 -7/-7 -3/-3 -4/-4\n"
    "f -7/-7 -6/-6 -2/-2 -3/-3\nf -8/-8 -4/-4 -1/-1 -5/-5\n";

static const char *QUAD =
    "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\n"
    "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\n"
    "f -4/-4 -3/-3 -2/-2 -1/-1\n";

static const char *PENT =
    "v 0 0 0\nv 1 0 0\nv 1.5 1 0\nv 0.5 1.5 0\nv 0 1 0\n"
    "f 1 2 3 4 5\n";

static const char *MIX =
    "# mix\r\n"
    "v 0 0 0\r\nv 1 0 0\r\nv 0 1 0\r\n"
    "vt 0 0\nvt 1 0\nvt 0 1\nvn 0 0 1\n"
    "s off\nmtllib x.mtl\n"
    "f 1/1/1 2/2/1 3/3/1\n"
    "f 1//1 2//1 3//1\n"
    "f -3/-3 -2/-2 -1/-1\n";

static const char *GROUPS =
    "o body\ng top\nusemtl red\n"
    "v 0 0 0\nv 1 0 0\nv 0 1 0\n"
    "f 1 2 3\n"
    "g side\nusemtl blue\n"
    "f -3 -2 -1\n";

static const char *OCTA =
    "v 1 0 0\nv -1 0 0\nv 0 1 0\nv 0 -1 0\nv 0 0 1\nv 0 0 -1\n"
    "vt 1 0.5\nvt 0 0.5\nvt 0.5 1\nvt 0.5 0\nvt 0.5 0.75\nvt 0.5 0.25\n"
    "f 1/1 3/3 5/5\nf 3/3 2/2 5/5\nf 2/2 4/4 5/5\nf 4/4 1/1 5/5\n"
    "f 1/1 4/4 6/6\nf 4/4 2/2 6/6\nf 2/2 3/3 6/6\nf 3/3 1/1 6/6\n";

static const char *MTL =
    "newmtl paint\n"
    "Ka 0.25 0.5 0.75\n"
    "Kd 1 0.5 0.25\n"
    "Ks 0.125 0.25 0.5\n"
    "Ke 0.25 0 0.5\n"
    "Ns 64\nd 0.5\nTr 0.25\nNi 1.5\n"
    "map_Kd albedo.png\nmap_Bump bump.png\nmap_Roughness rough.png\n"
    "newmtl other\nKd 0 0.5 1\n";

static zom_buffers bufs(void)
{
    zom_buffers b = {
        .pos = g_pos, .pos_cap = CAP, .uv = g_uv, .uv_cap = CAP,
        .nrm = g_nrm, .nrm_cap = CAP, .smooth = g_smooth,
        .corners = g_cor, .corner_cap = CAP * 8, .verts = g_vert,
        .vert_cap = CAP * 8, .index = g_idx, .index_cap = CAP * 8,
        .materials = g_mat, .material_cap = 16, .groups = g_grp, .group_cap = 16,
    };
    return b;
}

static int load(const char *t, size_t *mc, zom_mesh *m)
{
    zom_buffers b = bufs();
    return zom_parse_obj(t, strlen(t), &b, mc, m);
}

static int near(float a, float b)
{
    float d = a - b;
    return d < 1e-4f && d > -1e-4f;
}

static int all_ok(const int *v, int n)
{
    for (int i = 0; i < n; i++) if (!v[i]) return 0;
    return 1;
}

static int all_zero(const void *p, size_t n)
{
    const unsigned char *c = p;
    for (size_t i = 0; i < n; i++)
        if (c[i]) return 0;
    return 1;
}

static int unit_out(const zom_vertex *v, float cx, float cy, float cz)
{
    float len = v->nrm[0] * v->nrm[0] + v->nrm[1] * v->nrm[1] + v->nrm[2] * v->nrm[2];
    float dot = v->nrm[0] * (v->pos[0] - cx) + v->nrm[1] * (v->pos[1] - cy) +
                v->nrm[2] * (v->pos[2] - cz);
    return near(len, 1.f) && dot > 0.2f;
}

static int frame_ok(const zom_vertex *v)
{
    float tl = v->tan[0] * v->tan[0] + v->tan[1] * v->tan[1] + v->tan[2] * v->tan[2];
    float dot = v->tan[0] * v->nrm[0] + v->tan[1] * v->nrm[1] + v->tan[2] * v->nrm[2];
    if (tl < 0.25f) return 0;
    return near(tl, 1.f) && near(dot, 0.f) && (v->tan[3] == 1.f || v->tan[3] == -1.f);
}

static zom_vertex *find_pos(size_t n, float x, float y, float z)
{
    for (size_t i = 0; i < n; i++) {
        if (near(g_vert[i].pos[0], x) && near(g_vert[i].pos[1], y) &&
            near(g_vert[i].pos[2], z))
            return &g_vert[i];
    }
    return NULL;
}

static void test_counts(void)
{
    zom_mesh m;
    size_t mc = 0;
    static const uint32_t pent_idx[] = {0, 1, 2, 0, 2, 3, 0, 3, 4};
    assert(load(CUBE, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.positions == 8, m.indices == 36, m.vertices == 8}, 3));
    assert(all_ok((int[]){m.indices / 3 == 12, m.generated_normals == 1, mc == 0}, 3));
    assert(load(QUAD, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 4, m.indices == 6, m.indices / 3 == 2}, 3));
    assert(all_ok((int[]){g_idx[0] == 0, g_idx[1] == 1, g_idx[2] == 2}, 3));
    assert(all_ok((int[]){g_idx[3] == 0, g_idx[4] == 2, g_idx[5] == 3}, 3));
    assert(load(PENT, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 5, m.indices == 9, m.indices / 3 == 3}, 3));
    assert(memcmp(g_idx, pent_idx, sizeof pent_idx) == 0);
    assert(load(MIX, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 9, m.indices == 9, m.indices / 3 == 3}, 3));
    assert(load("v 0 0 0\nv 1 0 0\nv 0 1 0\nvn 0 0 1\n"
                "f 1/1/1 2/1/1 3/1/1\nf 1/1/1 2/1/1 3/1/1\n",
                &mc, &m) == ZOM_ERR_INDEX);
    assert(load("v 0 0 0\nv 1 0 0\nv 0 1 0\nvt 0 0\nvt 1 0\nvt 0 1\nvn 0 0 1\n"
                "f 1/1/1 2/2/1 3/3/1\nf 1/1/1 2/2/1 3/3/1\n",
                &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 3, m.indices == 6}, 2));
    assert(load(GROUPS, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 6, m.indices == 6, m.groups == 2, mc == 2}, 4));
    assert(all_ok((int[]){strcmp(g_grp[0].object, "body") == 0,
                          strcmp(g_grp[0].group, "top") == 0}, 2));
    assert(all_ok((int[]){strcmp(g_grp[0].material, "red") == 0, g_grp[0].index_count == 3}, 2));
    assert(all_ok((int[]){strcmp(g_grp[1].material, "blue") == 0, g_grp[1].index_count == 3}, 2));
    assert(all_ok((int[]){g_vert[0].material == 0, g_vert[3].material == 1}, 2));
}

static void test_negative_same(void)
{
    zom_mesh a, b;
    size_t mc = 0;
    zom_vertex saved[64];
    uint32_t idx[64];
    size_t nv, ni;
    assert(load(CUBE, &mc, &a) == ZOM_OK);
    nv = a.vertices;
    ni = a.indices;
    memcpy(saved, g_vert, nv * sizeof *saved);
    memcpy(idx, g_idx, ni * sizeof *idx);
    assert(load(CUBE_NEG, &mc, &b) == ZOM_OK);
    assert(b.vertices == nv && b.indices == ni);
    assert(memcmp(g_vert, saved, nv * sizeof *saved) == 0);
    assert(memcmp(g_idx, idx, ni * sizeof *idx) == 0);
}

static void test_frames(void)
{
    zom_mesh m;
    size_t mc = 0;
    int frames = 0;
    zom_vertex *pole;
    assert(load(CUBE, &mc, &m) == ZOM_OK);
    for (size_t i = 0; i < m.vertices; i++) {
        assert(unit_out(&g_vert[i], 0.5f, 0.5f, 0.5f));
        if (frame_ok(&g_vert[i])) frames++;
        else assert(g_vert[i].tan[0] * g_vert[i].tan[0] +
                    g_vert[i].tan[1] * g_vert[i].tan[1] +
                    g_vert[i].tan[2] * g_vert[i].tan[2] < 0.25f);
    }
    assert(frames >= 4);
    assert(load(QUAD, &mc, &m) == ZOM_OK);
    for (size_t i = 0; i < m.vertices; i++) {
        assert(all_ok((int[]){near(g_vert[i].nrm[0], 0), near(g_vert[i].nrm[1], 0),
                              near(g_vert[i].nrm[2], 1), frame_ok(&g_vert[i]),
                              near(g_vert[i].tan[0], 1), near(g_vert[i].tan[1], 0),
                              near(g_vert[i].tan[2], 0), g_vert[i].tan[3] == 1.f}, 8));
    }
    assert(load(OCTA, &mc, &m) == ZOM_OK);
    assert(all_ok((int[]){m.vertices == 6, m.indices == 24, m.generated_normals == 1}, 3));
    pole = find_pos(m.vertices, 0, 0, 1);
    assert(pole);
    assert(all_ok((int[]){near(pole->nrm[0], 0), near(pole->nrm[1], 0), near(pole->nrm[2], 1)}, 3));
    pole = find_pos(m.vertices, 1, 0, 0);
    assert(pole);
    assert(all_ok((int[]){near(pole->nrm[0], 1), near(pole->nrm[1], 0), near(pole->nrm[2], 0)}, 3));
    frames = 0;
    for (size_t i = 0; i < m.vertices; i++) {
        assert(unit_out(&g_vert[i], 0, 0, 0));
        if (frame_ok(&g_vert[i])) frames++;
    }
    assert(frames >= 1);
}

static void test_mtl(void)
{
    zom_material m[4];
    size_t n = 99;
    zom_mesh mesh;
    size_t mc;
    char big[160];
    assert(zom_parse_mtl(MTL, strlen(MTL), m, 4, &n) == ZOM_OK);
    assert(all_ok((int[]){n == 2, strcmp(m[0].name, "paint") == 0}, 2));
    assert(all_ok((int[]){m[0].ka[0] == 0.25f, m[0].ka[1] == 0.5f, m[0].ka[2] == 0.75f}, 3));
    assert(all_ok((int[]){m[0].kd[0] == 1.f, m[0].kd[1] == 0.5f, m[0].kd[2] == 0.25f}, 3));
    assert(all_ok((int[]){m[0].ks[0] == 0.125f, m[0].ks[1] == 0.25f, m[0].ks[2] == 0.5f}, 3));
    assert(all_ok((int[]){m[0].ke[0] == 0.25f, m[0].ke[1] == 0.f, m[0].ke[2] == 0.5f}, 3));
    assert(all_ok((int[]){m[0].ns == 64.f, m[0].d == 0.5f, m[0].tr == 0.25f, m[0].ni == 1.5f}, 4));
    assert(strcmp(m[0].map_kd, "albedo.png") == 0);
    assert(strcmp(m[0].map_bump, "bump.png") == 0);
    assert(strcmp(m[0].map_roughness, "rough.png") == 0);
    assert(all_ok((int[]){m[0].ns == 64.f, m[1].kd[0] == 0.f, m[1].kd[1] == 0.5f}, 3));
    assert(all_ok((int[]){m[1].d == 1.f, m[1].ni == 1.f, m[1].ns == 0.f}, 3));
    memcpy(g_mat, m, sizeof m);
    mc = 2;
    assert(load("usemtl paint\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n", &mc, &mesh) == ZOM_OK);
    assert(all_ok((int[]){mc == 2, g_vert[0].material == 0, g_mat[0].ns == 64.f}, 3));
    memset(big, 'b', sizeof big);
    memcpy(big, "newmtl x\nmap_Kd ", 16);
    big[116] = '\n';
    assert(zom_parse_mtl(big, 117, m, 4, &n) == ZOM_OK);
    assert(all_ok((int[]){strlen(m[0].map_kd) == 95, m[0].map_kd[0] == 'b',
                          m[0].map_kd[94] == 'b'}, 3));
    assert(m[0].map_kd[95] == '\0');
}

static void test_large_frame(void)
{
    /* Small U span also takes the unnormalized tangent beyond FLT_MAX. */
    const char obj[] = "v 0 0 0\nv 1e25 0 0\nv 0 1e25 0\n"
                       "vt 0 0\nvt 1e-15 0\nvt 0 1\nf 1/1 2/2 3/3\n";
    zom_mesh m;
    size_t mc = 0;
    assert(load(obj, &mc, &m) == ZOM_OK);
    assert(m.vertices == 3);
    assert(g_pos[3] == 1e25f);
    for (size_t i = 0; i < m.vertices; i++) {
        const zom_vertex *v = &g_vert[i];
        for (int k = 0; k < 3; k++) {
            assert(v->nrm[k] == (k == 2));
            assert(v->tan[k] == (k == 0));
            assert(v->bitan[k] == (k == 1));
        }
        assert(v->tan[3] == 1.f);
    }
}

static void test_index_limits(void)
{
    zom_mesh m;
    size_t mc = 0;
    assert(load("f 9223372036854775807 1 2\n", &mc, &m) == ZOM_ERR_INDEX);
    assert(load("f -9223372036854775808 1 2\n", &mc, &m) == ZOM_ERR_INDEX);
    assert(load("f 9223372036854775808 1 2\n", &mc, &m) == ZOM_ERR_SYNTAX);
    assert(load("f -9223372036854775809 1 2\n", &mc, &m) == ZOM_ERR_SYNTAX);
}

static void test_reject(void)
{
    zom_mesh m;
    size_t mc = 0;
    zom_buffers b;
    zom_material mats[2];
    size_t n = 3;
    const char *bad_syn[] = {"v 1 2\n", "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2\n",
                             "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1/ 2 3\n",
                             "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1// 2 3\n",
                             "v 0 0 0\nvt 1 2 3\n"};
    const char *bad_idx[] = {"v 0 0 0\nv 1 0 0\nv 0 1 0\nf 0 1 2\n",
                             "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 9\n",
                             "v 0 0 0\nv 1 0 0\nv 0 1 0\nf -4 -1 -2\n"};
    const char *bad_num[] = {"v nan 0 0\n", "v inf 0 0\n", "v 1e39 0 0\n"};
    for (size_t i = 0; i < 5; i++) {
        memset(g_vert, 0x5a, sizeof g_vert);
        assert(load(bad_syn[i], &mc, &m) == ZOM_ERR_SYNTAX);
        assert(m.vertices == 0 && all_zero(g_vert, sizeof g_vert));
    }
    for (size_t i = 0; i < 3; i++)
        assert(load(bad_idx[i], &mc, &m) == ZOM_ERR_INDEX && m.indices == 0);
    for (size_t i = 0; i < 3; i++)
        assert(load(bad_num[i], &mc, &m) == ZOM_ERR_NONFINITE);
    b = bufs();
    b.pos_cap = 2;
    assert(zom_parse_obj(CUBE, strlen(CUBE), &b, &mc, &m) == ZOM_ERR_CAPACITY);
    b = bufs();
    b.vert_cap = 3;
    memset(g_vert, 0x5a, sizeof g_vert);
    assert(zom_parse_obj(QUAD, strlen(QUAD), &b, &mc, &m) == ZOM_ERR_CAPACITY);
    assert(all_zero(g_vert, 3 * sizeof(zom_vertex)) && m.vertices == 0);
    b = bufs();
    b.uv = g_pos;
    assert(zom_parse_obj(QUAD, strlen(QUAD), &b, &mc, &m) == ZOM_ERR_ARG);
    assert(zom_parse_obj(NULL, 4, &b, &mc, &m) == ZOM_ERR_ARG);
    assert(zom_parse_obj(QUAD, 4, NULL, &mc, &m) == ZOM_ERR_ARG);
    assert(zom_parse_obj(QUAD, 4, &b, NULL, &m) == ZOM_ERR_ARG);
    assert(zom_parse_obj(QUAD, 4, &b, &mc, NULL) == ZOM_ERR_ARG);
    assert(zom_parse_mtl("Kd 1 0 0\n", strlen("Kd 1 0 0\n"), mats, 2, &n) == ZOM_ERR_SYNTAX);
    assert(zom_parse_mtl("newmtl\n", strlen("newmtl\n"), mats, 2, &n) == ZOM_ERR_SYNTAX);
    assert(zom_parse_mtl("newmtl a\nKd nan 0 0\n", strlen("newmtl a\nKd nan 0 0\n"), mats, 2, &n) ==
           ZOM_ERR_NONFINITE);
    assert(zom_parse_mtl("newmtl a\nNs 1e39\n", strlen("newmtl a\nNs 1e39\n"), mats, 2, &n) ==
           ZOM_ERR_NONFINITE);
    assert(zom_parse_mtl("newmtl a\nnewmtl b\n", strlen("newmtl a\nnewmtl b\n"), mats, 1, &n) ==
           ZOM_ERR_CAPACITY);
    assert(n == 0 && all_zero(mats, sizeof mats));
    assert(zom_parse_mtl(NULL, 3, mats, 2, &n) == ZOM_ERR_ARG);
    assert(zom_parse_mtl("newmtl a\n", strlen("newmtl a\n"), NULL, 1, &n) == ZOM_ERR_ARG);
    assert(zom_parse_mtl("newmtl a\n", strlen("newmtl a\n"), mats, 1, NULL) == ZOM_ERR_ARG);
    memcpy(mats, "newmtl a\n", 9);
    assert(zom_parse_mtl((char *)mats, 9, mats, 2, &n) == ZOM_ERR_ARG);
    assert(zom_status_text(ZOM_OK) != NULL);
}

static void test_legacy_obj(void)
{
    static const char obj[] =
        "f 1/1/1 2/2/1 3/3/1\n"
        "v 0 0 0 1 0 0\nv 1 0 0 0 1 0\nv 0 1 0 0 0 1\n"
        "vt 0 0\nvt 1 0\nvt 0 1\nvn 0 0 2\n"
        "f -3/-3/-1 -2/-2/-1 -1/-1/-1\n"
        "v 1 1 0 1 1 1\nvt 1 1\nvn 0 0 -2\n";
    float rgb[CAP * 3];
    zom_buffers b = bufs();
    zom_mesh m;
    size_t mc = 0;
    b.rgb = rgb;
    assert(zom_parse_obj(obj, sizeof obj - 1, &b, &mc, &m) == ZOM_OK);
    assert(m.has_colors && m.vertices == 3 && m.indices == 6);
    for (size_t i = 0; i < 3; i++) {
        assert(g_idx[i] == g_idx[i + 3]);
        const zom_vertex *v = &g_vert[g_idx[i]];
        assert(v->attr_v == (int32_t)i && v->nrm[2] == 1);
        for (size_t c = 0; c < 3; c++)
            assert(rgb[3 * (size_t)v->attr_v + c] == (float)(c == i));
    }
    assert(load(obj, &mc, &m) == ZOM_OK && m.has_colors);
    assert(zom_parse_obj(QUAD, strlen(QUAD), &b, &mc, &m) == ZOM_OK);
    assert(!m.has_colors && all_zero(rgb, sizeof rgb));

    static const char mixed[] = "v 0 0 0 1 0 0\nv 1 0 0\n";
    assert(zom_parse_obj(mixed, sizeof mixed - 1, &b, &mc, &m) == ZOM_ERR_SYNTAX);
    assert(!m.has_colors && all_zero(rgb, sizeof rgb));
    assert(load("f -1 2 3\nv 0 0 0\nv 1 0 0\nv 0 1 0\n", &mc, &m) == ZOM_ERR_INDEX);
    assert(load("v 0 0 0 1 nan 0\n", &mc, &m) == ZOM_ERR_NONFINITE);
    b.rgb = b.pos;
    assert(zom_parse_obj(obj, sizeof obj - 1, &b, &mc, &m) == ZOM_ERR_ARG);
    static const alignas(float) char read_only[] = "v 0 0 0 1 0 0\n";
    b.rgb = (float *)(void *)read_only;
    b.pos_cap = 1;
    assert(zom_parse_obj(read_only, sizeof read_only - 1, &b, &mc, &m) == ZOM_ERR_ARG);
    assert(memcmp(read_only, "v 0 0 0 1 0 0\n", sizeof read_only) == 0);
}

static uint64_t fnv_word(uint64_t h, uint32_t w)
{
    for (int i = 0; i < 4; i++) {
        h ^= (uint8_t)(w >> (8 * i));
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t digest(void)
{
    zom_mesh m;
    size_t mc = 0;
    zom_material mat[2];
    size_t n = 0;
    uint64_t h = UINT64_C(14695981039346656037);
    assert(load(CUBE, &mc, &m) == ZOM_OK);
    h = fnv_word(h, (uint32_t)m.vertices);
    h = fnv_word(h, (uint32_t)m.indices);
    assert(load(QUAD, &mc, &m) == ZOM_OK);
    h = fnv_word(h, (uint32_t)m.vertices);
    h = fnv_word(h, g_idx[4]);
    assert(load(PENT, &mc, &m) == ZOM_OK);
    h = fnv_word(h, (uint32_t)m.indices);
    assert(load(GROUPS, &mc, &m) == ZOM_OK);
    h = fnv_word(h, (uint32_t)mc);
    h = fnv_word(h, g_grp[1].index_count);
    assert(zom_parse_mtl(MTL, strlen(MTL), mat, 2, &n) == ZOM_OK);
    h = fnv_word(h, (uint32_t)mat[0].ns);
    h = fnv_word(h, (uint32_t)(mat[0].ni * 2.f));
    return h;
}

int main(void)
{
    test_counts();
    test_negative_same();
    test_frames();
    test_large_frame();
    test_index_limits();
    test_mtl();
    test_reject();
    test_legacy_obj();
    printf("%016" PRIx64 "\n", digest());
    return 0;
}
