/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include <inttypes.h>

static zab_template zab_bad_templates[1];
static zab_import_scratch zab_bad_scratch;
static uint8_t zab_bad_png_scratch[4096];

static bool reject(zab_registry *registry, zab_fixture *fixture, size_t length)
{
    zab_asset_id id = {.bytes = {1}};
    ZAB_CHECK(!zab_import_glb(registry, fixture->bytes, length, &zab_bad_scratch, &id));
    ZAB_CHECK(registry->count == 0);
    ZAB_CHECK(!memcmp(id.bytes, &(zab_asset_id){0}.bytes, sizeof id.bytes));
    ZAB_CHECK(zab_registry_refcount(registry, (zab_asset_id){0}) == 0);
    return true;
}

static bool sha3_binding(void)
{
    static const uint8_t empty[32] = {
        0xa7,0xff,0xc6,0xf8,0xbf,0x1e,0xd7,0x66,0x51,0xc1,0x47,0x56,0xa0,0x61,0xd6,0x62,
        0xf5,0x80,0xff,0x4d,0xe4,0x3b,0x49,0xfa,0x82,0xd8,0x0a,0x4b,0x80,0xf8,0x43,0x4a};
    static const uint8_t abc[32] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32};
    // FIPS 202 SHA3-256 of 200 zero bytes, from openssl dgst -sha3-256.
    static const uint8_t multi_block[32] = {
        0x2b,0x43,0x03,0x6c,0x22,0x9b,0xa5,0x12,0x99,0x5f,0x91,0xfd,0xb4,0x6f,0xcd,0x53,
        0x27,0xa4,0xdc,0x83,0x4d,0x86,0xd6,0xe0,0xf5,0x8a,0x08,0x05,0x33,0x46,0xdc,0x2e};
    static const uint8_t zeros[200] = {0};
    zab_asset_id id = zab_content_digest(NULL, 0);
    ZAB_CHECK(!memcmp(id.bytes, empty, sizeof id.bytes));
    id = zab_content_digest((const uint8_t *)"abc", 3);
    ZAB_CHECK(!memcmp(id.bytes, abc, sizeof id.bytes));
    id = zab_content_digest(zeros, sizeof zeros);
    ZAB_CHECK(!memcmp(id.bytes, multi_block, sizeof id.bytes));
    return true;
}

static bool reject_sampler_times(zab_registry *registry)
{
    const float bad_times[] = {0.0f, 3.0f, INFINITY, NAN};
    for (size_t i = 0; i < sizeof bad_times / sizeof *bad_times; ++i) {
        zab_fixture fixture;
        zab_fixture_make(&fixture);
        zab_fixture_float(fixture.bytes + ZAB_FIXTURE_BIN_START + 324, bad_times[i]);
        ZAB_CHECK(reject(registry, &fixture, fixture.length));
    }
    return true;
}

static bool malformed(void)
{
    zab_fixture fixture;
    zab_fixture_make(&fixture);
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_bad_templates, 1));
    ZAB_CHECK(zab_import_scratch_init(&zab_bad_scratch, zab_bad_png_scratch,
                                      sizeof zab_bad_png_scratch));
    ZAB_CHECK(reject_sampler_times(&registry));
    const size_t lengths[] = {0, 1, 11, 20, ZAB_FIXTURE_BIN_START - 1,
                              ZAB_FIXTURE_BIN_START, fixture.length - 1};
    for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; ++i)
        ZAB_CHECK(reject(&registry, &fixture, lengths[i]));

    fixture.bytes[ZAB_FIXTURE_BIN_START + 96] = 3;
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));
    zab_fixture_make(&fixture);
    fixture.bytes[ZAB_FIXTURE_BIN_START + 108] = 0;
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));
    zab_fixture_make(&fixture);
    fixture.bytes[ZAB_FIXTURE_BIN_START + 380] ^= 1;
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));

    zab_fixture_make(&fixture);
    zab_fixture_short(fixture.bytes + ZAB_FIXTURE_BIN_START + 120, 3);
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));

    zab_fixture_make(&fixture);
    const char *count = strstr(zab_fixture_json, "\"count\":3");
    ZAB_CHECK(count != NULL);
    memcpy(fixture.bytes + 20 + (count - zab_fixture_json), "\"count\":4", 9);
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));

    zab_fixture_make(&fixture);
    const char *inverse = strstr(zab_fixture_json, "\"count\":3,\"type\":\"MAT4\"");
    ZAB_CHECK(inverse != NULL);
    memcpy(fixture.bytes + 20 + (inverse - zab_fixture_json),
           "\"count\":2,\"type\":\"MAT4\"", sizeof "\"count\":2,\"type\":\"MAT4\"" - 1);
    ZAB_CHECK(reject(&registry, &fixture, fixture.length));

    zab_fixture_make(&fixture);
    zab_asset_id id, cached;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length, &zab_bad_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && zab_import_glb(&registry, fixture.bytes, fixture.length,
                                      &zab_bad_scratch, &cached));
    ZAB_CHECK(!memcmp(cached.bytes, id.bytes, sizeof id.bytes) &&
              zab_registry_get(&registry, cached) == asset && registry.count == 1);
    fixture.bytes[ZAB_FIXTURE_BIN_START + 332] ^= 1;
    zab_asset_id changed = zab_content_digest(fixture.bytes, fixture.length);
    ZAB_CHECK(memcmp(changed.bytes, id.bytes, sizeof id.bytes) != 0);
    ZAB_CHECK(!zab_import_glb(&registry, fixture.bytes, fixture.length, &zab_bad_scratch, &cached));
    ZAB_CHECK(zab_registry_get(&registry, id) == asset && asset->refcount == 0);
    return true;
}

static bool ktx2_binding(void)
{
    zab_test_fixture fixture;
    ZAB_CHECK(zab_fixture_make_ktx2(&fixture));
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_bad_templates, 1));
    ZAB_CHECK(zab_import_scratch_init(&zab_bad_scratch, zab_bad_png_scratch,
                                      sizeof zab_bad_png_scratch));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length, &zab_bad_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && asset->texture_count == 1 && asset->texture_byte_used == 240);
    const zab_texture *texture = asset->storage.textures;
    ZAB_CHECK(texture->kind == ZAB_TEXTURE_KTX2 && texture->width == 2 && texture->height == 2);
    ZAB_CHECK(texture->container.level_count == 2 && texture->view.size == 16);
    ZAB_CHECK(texture->bytes == asset->storage.texture_bytes);
    ZAB_CHECK(texture->view.data == asset->storage.texture_bytes + 224);
    ZAB_CHECK(texture->view.data[0] == 0x11 && texture->view.data[15] == 0x11);
    ZAB_CHECK(zab_registry_init(&registry, zab_bad_templates, 1));
    fixture.bytes[fixture.bin_start + 380] ^= 1;
    ZAB_CHECK(!zab_import_glb(&registry, fixture.bytes, fixture.length, &zab_bad_scratch, &id));
    return true;
}

static bool make_rollback_fixture(zab_test_fixture *fixture)
{
    zab_fixture base;
    zab_fixture_make(&base);
    uint8_t *bin = base.bytes + ZAB_FIXTURE_BIN_START;
    // Rotate around X so the failed pose changes the skinned normals as well.
    for (unsigned key = 1; key < 3; ++key) {
        uint8_t *rotation = bin + 332 + key * 16;
        memcpy(rotation, rotation + 8, 4);
        zab_fixture_float(rotation + 8, 0);
    }
    char json[4096];
    memcpy(json, zab_fixture_json, sizeof zab_fixture_json);
    // The second clip uses the position accessor as scale keys for a static
    // primitive. A zero scale component fails after the first primitive skins.
    return zab_fixture_replace(json, sizeof json, "\"material\":0}]}]",
                               "\"material\":0}]},"
                               "{\"primitives\":[{\"attributes\":{\"POSITION\":0,\"NORMAL\":1},"
                               "\"indices\":5}]}]") &&
           zab_fixture_replace(json, sizeof json, "{\"translation\":[0,1,0]}],",
                               "{\"translation\":[0,1,0]},{\"mesh\":1}],") &&
           zab_fixture_replace(json, sizeof json, "\"nodes\":[0,1]", "\"nodes\":[0,1,4]") &&
           zab_fixture_replace(json, sizeof json, "\"path\":\"rotation\"}}]}],",
                               "\"path\":\"rotation\"}}]},"
                               "{\"samplers\":[{\"input\":7,\"output\":8,\"interpolation\":\"STEP\"},"
                               "{\"input\":7,\"output\":0,\"interpolation\":\"STEP\"}],"
                               "\"channels\":[{\"sampler\":0,\"target\":{\"node\":2,\"path\":\"rotation\"}},"
                               "{\"sampler\":1,\"target\":{\"node\":4,\"path\":\"scale\"}}]}],") &&
           zab_fixture_pack(fixture, json, &base, ZAB_FIXTURE_BIN_SIZE);
}

enum { ROLLBACK_VERTICES = 6 };

typedef struct {
    zsk_bone bones[ZAB_MAX_JOINTS];
    zsk_vec3 positions[ROLLBACK_VERTICES], normals[ROLLBACK_VERTICES];
    float local[ZAB_MAX_NODES + 1][10];
    int64_t clip;
    float time;
} rollback_pose;

static bool read_rollback_pose(const zab_instance *instance, rollback_pose *pose)
{
    memcpy(pose->bones, instance->bones, sizeof pose->bones);
    memcpy(pose->positions, instance->positions, sizeof pose->positions);
    memcpy(pose->normals, instance->normals, sizeof pose->normals);
    for (uint32_t i = 0; i <= instance->asset->node_count; ++i) {
        zscene_node_t node = i ? zab_instance_node(instance, i - 1) : instance->root;
        float *trs = pose->local[i];
        ZAB_CHECK(zscene_node_get_local_trs(instance->scene, node, trs, trs + 3, trs + 7));
    }
    union zscene_prop_value clip, time;
    ZAB_CHECK(zscene_prop_get(instance->scene, instance->root, "zab.clip", ZSCENE_PROP_I64,
                              &clip));
    ZAB_CHECK(zscene_prop_get(instance->scene, instance->root, "zab.time", ZSCENE_PROP_F32,
                              &time));
    pose->clip = clip.i64;
    memcpy(&pose->time, &time.f32, sizeof pose->time);
    return true;
}

static bool rollback_outputs(void)
{
    zab_test_fixture fixture;
    ZAB_CHECK(make_rollback_fixture(&fixture));
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_bad_templates, 1));
    ZAB_CHECK(zab_import_scratch_init(&zab_bad_scratch, zab_bad_png_scratch,
                                      sizeof zab_bad_png_scratch));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length, &zab_bad_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && asset->clip_count == 2 && asset->primitive_count == 2 &&
              asset->vertex_count == ROLLBACK_VERTICES);
    struct zscene scene;
    ZAB_CHECK(zscene_init(&scene, zab_scenario_scene_memory,
                          sizeof zab_scenario_scene_memory, 32, 128, 0));
    zsk_vec3 positions[ROLLBACK_VERTICES], normals[ROLLBACK_VERTICES];
    zab_instance_desc desc = zab_desc(&scene, positions, normals);
    desc.vertex_capacity = ROLLBACK_VERTICES;
    desc.time = 0.5f;
    zab_instance instance;
    ZAB_CHECK(zab_instantiate(&registry, id, &desc, &instance));
    ZAB_CHECK(zab_instance_evaluate(&instance, desc.time));
    rollback_pose before = {0}, after = {0};
    ZAB_CHECK(read_rollback_pose(&instance, &before));
    ZAB_CHECK(!zab_instance_set_clip(&instance, 1, 1.0f));
    ZAB_CHECK(read_rollback_pose(&instance, &after));
    ZAB_CHECK(!memcmp(before.bones, after.bones, sizeof before.bones));
    ZAB_CHECK(!memcmp(before.positions, after.positions, sizeof before.positions));
    ZAB_CHECK(!memcmp(before.normals, after.normals, sizeof before.normals));
    ZAB_CHECK(!memcmp(before.local, after.local, sizeof before.local));
    ZAB_CHECK(!memcmp(&before.clip, &after.clip, sizeof before.clip));
    ZAB_CHECK(!memcmp(&before.time, &after.time, sizeof before.time));
    ZAB_CHECK(instance.clip == desc.clip && !memcmp(&instance.time, &desc.time, sizeof desc.time));
    ZAB_CHECK(zab_instance_evaluate(&instance, desc.time));
    ZAB_CHECK(zab_instance_destroy(&instance));
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!zab_acceptance(&digest) || !sha3_binding() || !malformed() || !ktx2_binding() ||
        !rollback_outputs() ||
        digest != UINT64_C(0x9acdd7cfec97c356))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
