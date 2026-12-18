/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zassetio/zassetio.h"

#include <stdio.h>
#include <string.h>

static int g_failures;

static void expect_true(int condition, const char *name)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        g_failures++;
    }
}

struct obj_fixture {
    float positions[24];
    float normals[12];
    float uvs[16];
    struct zassetio_vertex vertices[16];
    uint32_t indices[36];
    struct zassetio_mesh mesh;
};

static void obj_init(struct obj_fixture *fixture)
{
    fixture->mesh = (struct zassetio_mesh){
        .position_data = fixture->positions, .position_capacity = 8u,
        .normal_data = fixture->normals, .normal_capacity = 4u,
        .uv_data = fixture->uvs, .uv_capacity = 8u,
        .vertices = fixture->vertices, .vertex_capacity = 16u,
        .indices = fixture->indices, .index_capacity = 36u
    };
}

static bool obj_text(struct obj_fixture *fixture, const char *text)
{
    obj_init(fixture);
    return zassetio_parse_obj(text, strlen(text), &fixture->mesh);
}

static void test_obj_quad_and_negative(void)
{
    static const char text[] =
        "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\n"
        "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\nvn 0 0 1\n"
        "f 1/1/1 2/2/1 3/3/1 4/4/1\n"
        "f -4/-4/-1 -2/-2/-1 -1/-1/-1\n";
    static const uint32_t expected[] = { 0, 1, 2, 0, 2, 3, 0, 2, 3 };
    struct obj_fixture f;
    expect_true(obj_text(&f, text), "OBJ quad and negative indices parse");
    expect_true(f.mesh.position_count == 4u, "OBJ position count");
    expect_true(f.mesh.normal_count == 1u, "OBJ normal count");
    expect_true(f.mesh.uv_count == 4u, "OBJ UV count");
    expect_true(f.mesh.vertex_count == 4u, "OBJ deduplicated vertex count");
    expect_true(f.mesh.index_count == 9u, "OBJ fan triangle index count");
    expect_true(memcmp(f.mesh.indices, expected, sizeof expected) == 0,
                "OBJ fan triangle order");
    expect_true(f.mesh.vertices[2].position[0] == 1.0f
                && f.mesh.vertices[2].position[1] == 1.0f,
                "OBJ position data");
    expect_true(f.mesh.vertices[3].uv[1] == 1.0f
                && f.mesh.vertices[3].normal[2] == 1.0f,
                "OBJ UV and normal data");
    expect_true(f.mesh.vertices[0].position_index == 0u
                && f.mesh.vertices[0].normal_index == 0u
                && f.mesh.vertices[0].uv_index == 0u,
                "OBJ source indices");
}

static void test_obj_position_only(void)
{
    static const char text[] =
        "# positions only\r\nv -1 0 2\r\nv 1 0 2\r\nv 0 1 2\r\n"
        "o ignored\r\nf -3 -2 -1";
    struct obj_fixture f;
    expect_true(obj_text(&f, text), "OBJ position-only face parses");
    expect_true(f.mesh.vertex_count == 3u && f.mesh.index_count == 3u,
                "OBJ position-only counts");
    expect_true(f.mesh.vertices[0].position[0] == -1.0f
                && f.mesh.vertices[0].position[2] == 2.0f,
                "OBJ negative float");
    expect_true(f.mesh.vertices[0].normal_index == ZASSETIO_NO_ATTRIBUTE
                && f.mesh.vertices[0].uv_index == ZASSETIO_NO_ATTRIBUTE,
                "OBJ absent attribute markers");
    expect_true(f.mesh.vertices[0].normal[0] == 0.0f
                && f.mesh.vertices[0].uv[0] == 0.0f,
                "OBJ absent attribute zero values");
}

static void test_obj_uv_only(void)
{
    static const char text[] =
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nvt 0.25 0.5\nvt 1 1\n"
        "f 1/1 2/2 3/1\n";
    struct obj_fixture f;
    expect_true(obj_text(&f, text), "OBJ v/vt parses");
    expect_true(f.mesh.vertex_count == 3u, "OBJ v/vt vertex count");
    expect_true(f.mesh.vertices[1].uv[0] == 1.0f
                && f.mesh.vertices[1].uv[1] == 1.0f,
                "OBJ v/vt values");
    expect_true(f.mesh.vertices[0].normal_index == ZASSETIO_NO_ATTRIBUTE,
                "OBJ v/vt missing normal");
}

static void test_obj_normal_only(void)
{
    static const char text[] =
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nvn 0 0 -1\n"
        "f 1//1 2//1 3//1\n";
    struct obj_fixture f;
    expect_true(obj_text(&f, text), "OBJ v//vn parses");
    expect_true(f.mesh.vertex_count == 3u, "OBJ v//vn vertex count");
    expect_true(f.mesh.vertices[2].normal[2] == -1.0f,
                "OBJ v//vn values");
    expect_true(f.mesh.vertices[0].uv_index == ZASSETIO_NO_ATTRIBUTE,
                "OBJ v//vn missing UV");
}

static void test_obj_ngon_and_tuple_dedup(void)
{
    static const char ngon[] =
        "v 0 0 0\nv 1 0 0\nv 2 1 0\nv 1 2 0\nv 0 1 0\n"
        "f 1 2 3 4 5\n";
    static const char tuples[] =
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nvt 0 0\nvt 1 1\n"
        "f 1/1 2/1 3/1 1/2\n";
    static const uint32_t expected_ngon[] = { 0, 1, 2, 0, 2, 3, 0, 3, 4 };
    static const uint32_t expected_tuples[] = { 0, 1, 2, 0, 2, 3 };
    struct obj_fixture f;
    expect_true(obj_text(&f, ngon), "OBJ pentagon parses");
    expect_true(f.mesh.vertex_count == 5u && f.mesh.index_count == 9u,
                "OBJ pentagon triangulation counts");
    expect_true(memcmp(f.mesh.indices, expected_ngon, sizeof expected_ngon) == 0,
                "OBJ pentagon fan order");
    expect_true(obj_text(&f, tuples), "OBJ distinct UV tuple parses");
    expect_true(f.mesh.vertex_count == 4u && f.mesh.index_count == 6u,
                "OBJ tuple deduplication counts");
    expect_true(memcmp(f.mesh.indices, expected_tuples, sizeof expected_tuples) == 0,
                "OBJ tuple deduplication indices");
    expect_true(f.mesh.vertices[3].position_index == 0u
                && f.mesh.vertices[3].uv_index == 1u,
                "OBJ distinct tuple source indices");
}

static void test_obj_malformed_indices(void)
{
    static const char *const cases[] = {
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 0 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 4\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf -4 -2 -1\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 999999999999999999999 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1/ 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1// 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nvt 0 0\nf 1/1/ 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nvt 0 0\nvn 0 0 1\nf 1/1/1/1 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1/1 2 3\n",
        "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1//1 2 3\n",
        "f 1 2 3\nv 0 0 0\nv 1 0 0\nv 0 1 0\n"
    };
    struct obj_fixture f;
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
        expect_true(!obj_text(&f, cases[i]), "OBJ malformed index rejection");
}

static void test_obj_malformed_numbers(void)
{
    static const char *const cases[] = {
        "v nan 0 0\n", "v inf 0 0\n", "v -inf 0 0\n",
        "v 1e9999 0 0\n", "v 0x1p0 0 0\n", "v . 0 0\n",
        "v 1e 0 0\n", "v 1 0\n", "v 1 0 0 1\n",
        "vt 0 0 0\n", "vn 0 nope 1\n"
    };
    struct obj_fixture f;
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
        expect_true(!obj_text(&f, cases[i]), "OBJ malformed number rejection");
}

static void test_obj_capacities(void)
{
    static const char quad[] =
        "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\nf 1 2 3 4\n";
    static const char tri[] = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n";
    struct obj_fixture f;
    obj_init(&f);
    f.mesh.vertex_capacity = 3u;
    expect_true(!zassetio_parse_obj(quad, strlen(quad), &f.mesh),
                "OBJ vertex capacity rejection");
    expect_true(f.mesh.vertex_count == 0u && f.mesh.index_count == 0u,
                "OBJ capacity failure resets counts");
    obj_init(&f);
    f.mesh.index_capacity = 5u;
    expect_true(!zassetio_parse_obj(quad, strlen(quad), &f.mesh),
                "OBJ index capacity rejection");
    obj_init(&f);
    f.mesh.position_capacity = 2u;
    expect_true(!zassetio_parse_obj(tri, strlen(tri), &f.mesh),
                "OBJ raw attribute capacity rejection");
    expect_true(f.mesh.position_count == 0u, "OBJ raw count reset");
}

static void test_obj_bad_arguments(void)
{
    static const char tri[] = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n";
    static const char nul_text[] = { 'v', ' ', '0', ' ', '0', '\0', '\n' };
    struct obj_fixture f;
    obj_init(&f);
    expect_true(!zassetio_parse_obj(NULL, 3u, &f.mesh), "OBJ null text rejection");
    expect_true(!zassetio_parse_obj(tri, strlen(tri), NULL), "OBJ null mesh rejection");
    obj_init(&f);
    f.mesh.vertices = NULL;
    expect_true(!zassetio_parse_obj(tri, strlen(tri), &f.mesh),
                "OBJ null vertex storage rejection");
    obj_init(&f);
    f.mesh.indices = NULL;
    expect_true(!zassetio_parse_obj(tri, strlen(tri), &f.mesh),
                "OBJ null index storage rejection");
    obj_init(&f);
    f.mesh.position_data = NULL;
    expect_true(!zassetio_parse_obj(tri, strlen(tri), &f.mesh),
                "OBJ inconsistent raw storage rejection");
    obj_init(&f);
    expect_true(!zassetio_parse_obj(nul_text, sizeof nul_text, &f.mesh),
                "OBJ embedded null rejection");
    obj_init(&f);
    expect_true(zassetio_parse_obj("", 0u, &f.mesh), "OBJ empty bounded input");
}

static void mtl_init(struct zassetio_material *materials,
                     struct zassetio_material_table *table, size_t capacity)
{
    table->materials = materials;
    table->capacity = capacity;
    table->count = 99u;
}

static void test_mtl_values(void)
{
    static const char text[] =
        "map_ignored ignored\nnewmtl first\nKa 0.1 0.2 0.3\n"
        "Kd 0.8 0.7 0.6\nKs 1 0.5 0\nNs 32\nd 0.75\n"
        "newmtl second\r\nTr 0.2";
    struct zassetio_material materials[3];
    struct zassetio_material_table table;
    mtl_init(materials, &table, 3u);
    expect_true(zassetio_parse_mtl(text, sizeof text - 1u, &table),
                "MTL values parse");
    expect_true(table.count == 2u, "MTL material count");
    expect_true(strcmp(materials[0].name, "first") == 0
                && strcmp(materials[1].name, "second") == 0,
                "MTL names");
    expect_true(materials[0].ambient[1] == 0.2f
                && materials[0].diffuse[0] == 0.8f
                && materials[0].specular[1] == 0.5f,
                "MTL colors");
    expect_true(materials[0].shininess == 32.0f
                && materials[0].dissolve == 0.75f,
                "MTL shininess and dissolve");
    expect_true(materials[1].diffuse[0] == 1.0f
                && materials[1].ambient[0] == 0.0f
                && materials[1].specular[0] == 0.0f
                && materials[1].shininess == 0.0f,
                "MTL defaults");
    expect_true(materials[1].dissolve > 0.799999f
                && materials[1].dissolve < 0.800001f,
                "MTL transparency inversion");
}

static void test_mtl_malformed(void)
{
    static const char *const cases[] = {
        "Kd 1 1 1\n", "newmtl\n", "newmtl a\nnewmtl a\n",
        "newmtl a\nnewmtl a", "newmtl a\nKd -0.1 0 0\n",
        "newmtl a\nKd 1.1 0 0\n", "newmtl a\nKd nan 0 0\n",
        "newmtl a\nKd 0 0\n", "newmtl a\nKd 0 0 0 0\n",
        "newmtl a\nNs 1001\n", "newmtl a\nNs -1\n",
        "newmtl a\nd -0.1\n", "newmtl a\nd 1.1\n",
        "newmtl a\nTr 1.1\n", "newmtl a\nd 0.5 extra\n",
        "newmtl abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl\n"
    };
    struct zassetio_material materials[3];
    struct zassetio_material_table table;
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        mtl_init(materials, &table, 3u);
        expect_true(!zassetio_parse_mtl(cases[i], strlen(cases[i]), &table),
                    "MTL malformed input rejection");
        expect_true(table.count == 0u, "MTL failure count reset");
    }
}

static void test_mtl_capacity_and_arguments(void)
{
    static const char text[] = "newmtl one\nnewmtl two\n";
    static const char nul_text[] = { 'n', 'e', 'w', 'm', 't', 'l', '\0' };
    struct zassetio_material materials[2];
    struct zassetio_material_table table;
    mtl_init(materials, &table, 1u);
    expect_true(!zassetio_parse_mtl(text, sizeof text - 1u, &table),
                "MTL capacity rejection");
    mtl_init(materials, &table, 2u);
    expect_true(!zassetio_parse_mtl(NULL, 1u, &table), "MTL null text rejection");
    expect_true(!zassetio_parse_mtl(text, sizeof text - 1u, NULL),
                "MTL null table rejection");
    mtl_init(materials, &table, 2u);
    table.materials = NULL;
    expect_true(!zassetio_parse_mtl(text, sizeof text - 1u, &table),
                "MTL null material storage rejection");
    mtl_init(materials, &table, 2u);
    expect_true(!zassetio_parse_mtl(nul_text, sizeof nul_text, &table),
                "MTL embedded null rejection");
}

#include "wav.h"
#include "gltf.h"

int main(void)
{
    test_obj_quad_and_negative();
    test_obj_position_only();
    test_obj_uv_only();
    test_obj_normal_only();
    test_obj_ngon_and_tuple_dedup();
    test_obj_malformed_indices();
    test_obj_malformed_numbers();
    test_obj_capacities();
    test_obj_bad_arguments();
    test_mtl_values();
    test_mtl_malformed();
    test_mtl_capacity_and_arguments();
    test_wav8();
    test_wav16();
    test_wav_skipped_chunks();
    test_wav_truncation();
    test_wav_mutations_safe();
    test_wav_bad_format();
    test_wav_bad_extents();
    test_wav_capacity_and_arguments();
    test_scene();
    test_components();
    test_container();
    test_rejections();
    test_json();
    if (g_failures != 0) {
        fprintf(stderr, "zassetio: %d test failure(s)\n", g_failures);
        return 1;
    }
    puts("zassetio tests passed");
    return 0;
}
