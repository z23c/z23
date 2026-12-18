/* SPDX-License-Identifier: Apache-2.0 */
#include "../app/fixture.h"

static void test_values(struct fixture *f)
{
    static const struct {
        unsigned n;
        float values[16];
    } expected[] = {{9, {0, 0, 0, 1, 0, 0, 0, 1, 0}},
                    {9, {0, 0, 1, 0, 0, 1, 0, 0, 1}},
                    {6, {0, 0, 1, 0, 0, 1}},
                    {12, {0}},
                    {12, {1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}},
                    {3, {0, 1, 2}},
                    {9, {0, 0, 1}},
                    {16, {[0] = 1, [5] = 1, [10] = 1, [15] = 1}},
                    {2, {0, 1}},
                    {6, {0, 0, 0, 0, 1, 0}}};
    const struct zassetio_gltf_scene *s = &f->scene;
    float v[16];
    uint32_t ix[3];
    for (unsigned i = 0; i < 10; i++) {
        unsigned n = expected[i].n;
        expect_true(zassetio_gltf_read_floats(s, i, v, n) &&
                        !memcmp(v, expected[i].values, n * sizeof(float)),
                    "exact accessor");
        expect_true(!zassetio_gltf_read_floats(s, i, v, n - 1), "short value capacity");
    }
    expect_true(zassetio_gltf_read_indices(s, 5, ix, 3) && !memcmp(ix, (uint32_t[]){0, 1, 2}, 12),
                "indices");
    expect_true(!zassetio_gltf_read_indices(s, 5, ix, 2), "short index capacity");
    expect_true(!zassetio_gltf_read_indices(s, 0, ix, 3), "wrong index type");
    expect_true(!zassetio_gltf_read_floats(s, 10, v, 16), "missing accessor");
}
static void test_properties(const struct fixture *f)
{
    const struct zassetio_gltf_material *m = f->materials;
    expect_true(!memcmp(m->base_color_factor, (float[]){1, .5f, 0, 1}, 16), "base color");
    expect_true(m->metallic_factor == .25f && m->roughness_factor == .75f, "surface");
    expect_true(m->base_color_texture == 0 && m->emissive_factor[2] == .5f, "texture");
    expect_true(m->alpha_mode == ZASSETIO_MASK && m->double_sided && m->alpha_cutoff == .25f,
                "alpha");
    expect_true(f->nodes[1].parent == 0 && f->nodes[0].parent == UINT32_MAX, "parents");
    expect_true(f->nodes[0].skin == 0 && f->nodes[0].mesh == 0, "node");
    expect_true(f->nodes[1].translation[1] == 1 && f->nodes[1].rotation[3] == 1, "TRS");
    expect_true(f->skins[0].skeleton == 1 && f->skins[0].inverse_bind_matrices == 7, "skin");
    expect_true(f->skins[0].joint_count == 1 && f->joints[0] == 1, "joint");
    expect_true(f->channels[0].path == ZASSETIO_TRANSLATION && f->channels[0].node == 1, "channel");
    expect_true(f->samplers[0].input == 8 && f->samplers[0].output == 9, "sampler");
    expect_true(f->samplers[0].interpolation == ZASSETIO_STEP, "step");
}
static void test_scene(void)
{
    struct fixture f;
    make_fixture(&f);
    if (!import_fixture(&f)) {
        expect_true(false, "scene import");
        return;
    }
    expect_true(f.scene.bin == f.bytes + bin_start && f.scene.bin_length == 328, "borrowed BIN");
    expect_true(f.scene.count.views == 7 && f.scene.count.accessors == 10, "tables");
    expect_true(f.meshes[0].primitive_count == 1 && f.views[0].stride == 40, "mesh");
    const struct zassetio_gltf_primitive *r = f.primitives;
    expect_true(r->position == 0 && r->normal == 1 && r->texcoord_0 == 2, "attributes");
    expect_true(r->joints_0 == 3 && r->weights_0 == 4 && r->indices == 5, "bindings");
    expect_true(r->mode == 4 && r->material == 0, "draw");
    expect_true(r->target_count == 1 && f.targets[0].position == 6, "morph target");
    expect_true(f.images[0].mime_type == ZASSETIO_PNG && f.images[0].length == 68, "image");
    expect_true(f.images[0].data == f.scene.bin + 260, "image slice");
    expect_true(zassetio_gltf_digest(&f.scene) == UINT64_C(0xc12e9f0d84f97054),
                "structural digest");
    expect_true(f.weights[0] == 0.25f && f.weights[1] == 0.5f, "mesh and node weights");
    test_values(&f);
    test_properties(&f);
}
static void test_container(void)
{
    struct fixture f;
    struct zassetio_glb_view v;
    make_fixture(&f);
    for (size_t n = 0; n < file_size; n++)
        expect_true(!zassetio_glb_unpack(f.bytes, n, &v) && !v.json, "truncated");
    const size_t offsets[] = {0, 4, 8, 12, 16, bin_start - 8, bin_start - 4};
    for (size_t i = 0; i < sizeof offsets / sizeof *offsets; i++) {
        make_fixture(&f);
        put_word(f.bytes + offsets[i], UINT32_MAX - 3);
        expect_true(!zassetio_glb_unpack(f.bytes, file_size, &v), "bad header or chunk");
    }
    make_fixture(&f);
    put_word(f.bytes + 8, bin_start - 8);
    expect_true(zassetio_glb_unpack(f.bytes, bin_start - 8, &v) && !v.bin, "optional BIN");
    expect_true(!import_view(&f, &v, limits), "missing declared buffer");
}
static void test_rejections(void)
{
    static const struct {
        const char *from, *to;
    } changes[] = {{"260", "264"},
                   {"120,\"byteStride", "119,\"byteStride"},
                   {"Stride\":40", "Stride\":38"},
                   {"Offset\":36", "Offset\":39"},
                   {"count\":3", "count\":4"},
                   {"5126", "5124"},
                   {"children\":[1", "children\":[0"},
                   {"joints\":[1", "joints\":[2"},
                   {"output\":9", "output\":8"},
                   {"index\":0", "index\":1"},
                   {"STEP", "NONE"},
                   {"VEC3", "VEC4"}};
    struct fixture f;
    for (size_t i = 0; i < sizeof changes / sizeof *changes; i++) {
        make_fixture(&f);
        const char *at = strstr(fixture_json, changes[i].from);
        if (!at || strlen(changes[i].from) != strlen(changes[i].to)) {
            expect_true(false, "mutation");
            continue;
        }
        memcpy(f.bytes + 20 + (at - fixture_json), changes[i].to, strlen(changes[i].to));
        expect_true(!import_fixture(&f) && !f.scene.count.views, changes[i].from);
    }
    make_fixture(&f);
    put_word(f.bytes + bin_start, 0x7fc00000);
    expect_true(!import_fixture(&f), "NaN component");
    make_fixture(&f);
    f.bytes[bin_start + 120] = 3;
    expect_true(!import_fixture(&f), "vertex overrun");
    make_fixture(&f);
    f.bytes[bin_start + 32] = 1;
    expect_true(!import_fixture(&f), "joint overrun");
    make_fixture(&f);
    put_word(f.bytes + bin_start + 232, 0);
    expect_true(!import_fixture(&f), "duplicate time");
}
static void test_json(void)
{
    static const char *const bad[] = {"{\"children\":[1]},{\"children\":[0]}",
                                      "{\"translation\":[1e999,0,0]}",
                                      "{\"translation\":[NaN,0,0]}",
                                      "{\"translation\":[01,0,0]}",
                                      "{\"mesh\":-1}",
                                      "{\"children\":[1,1]},{}",
                                      "{\"mesh\":4294967296}",
                                      "{\"scale\":[1,2]}",
                                      "{\"rotation\":[0,0,0,0]}",
                                      "{\"name\":\"\\ud800\"}",
                                      "{\"name\":\"\xc0\x80\"}",
                                      "{\"x\":0,\"\\u0078\":1}",
                                      "{\"x\":true,}",
                                      "{\"x\":[null false]}",
                                      "{\"x\":0.}",
                                      "{\"x\":1e}",
                                      "{},"};
    struct fixture f;
    char buf[256];
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        int n =
            snprintf(buf, sizeof buf, "{\"asset\":{\"version\":\"2.0\"},\"nodes\":[%s]}", bad[i]);
        struct zassetio_glb_view v = {.json = (const uint8_t *)buf, .json_length = (size_t)n};
        expect_true(n > 0 && (size_t)n < sizeof buf && !import_view(&f, &v, limits), bad[i]);
    }
    make_fixture(&f);
    struct zassetio_glb_view v;
    if (!zassetio_glb_unpack(f.bytes, file_size, &v)) {
        expect_true(false, "unpack");
        return;
    }
    struct zassetio_gltf_limits cap = limits;
    cap.channels = 0;
    expect_true(!import_view(&f, &v, cap) && !f.scene.count.nodes, "short channel storage");
    cap = limits;
    cap.tokens = 2;
    expect_true(!import_view(&f, &v, cap) && !f.scene.bin, "short scratch");
    for (size_t i = 0; i < sizeof fixture_json - 1; i++) {
        v.json_length = i;
        expect_true(!import_view(&f, &v, limits), "truncated JSON");
    }
}

static void test_components(void)
{
    static const uint8_t bin[] = {128, 127, 0, 0, 0, 128, 255, 127, 1, 0, 0, 128};
    static const uint8_t json[] =
        "{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":12}],"
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":12}],\"accessors\":["
        "{\"bufferView\":0,\"type\":\"VEC2\",\"componentType\":5120,\"count\":1,\"normalized\":"
        "true},"
        "{\"bufferView\":0,\"type\":\"VEC2\",\"componentType\":5122,\"count\":1,\"byteOffset\":4},"
        "{\"bufferView\":0,\"type\":\"SCALAR\",\"componentType\":5125,\"count\":1,\"byteOffset\":8}"
        "],"
        "\"nodes\":[{\"matrix\":[1,0,0,0,0,1,0,0,0,0,1,0,1,2,3,1]}]}";
    struct zassetio_glb_view v = {json, bin, sizeof json - 1, sizeof bin};
    struct fixture f;
    if (!import_view(&f, &v, limits)) {
        expect_true(false, "separate JSON and BIN");
        return;
    }
    float x[2];
    uint32_t i;
    expect_true(f.nodes->has_matrix && f.nodes->matrix[14] == 3, "matrix");
    expect_true(zassetio_gltf_read_floats(&f.scene, 0, x, 2) && x[0] == -1 && x[1] == 1,
                "signed bytes");
    expect_true(zassetio_gltf_read_floats(&f.scene, 1, x, 2) && x[0] == -32768 && x[1] == 32767,
                "shorts");
    expect_true(zassetio_gltf_read_indices(&f.scene, 2, &i, 1) && i == 0x80000001,
                "full width index");
    f.accessors[0].offset = UINT32_MAX;
    expect_true(!zassetio_gltf_read_floats(&f.scene, 0, x, 2), "reader checks layout");
}
