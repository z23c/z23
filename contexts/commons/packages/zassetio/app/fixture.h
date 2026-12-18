/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIO_FIXTURE_H
#define ZIO_FIXTURE_H
#include "zassetio/zassetio.h"
#include <string.h>

static const char fixture_json[] =
    "{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":328}],"
    "\"bufferViews\":[{\"buffer\":0,\"byteLength\":120,\"byteStride\":40},"
    "{\"buffer\":0,\"byteOffset\":120,\"byteLength\":6},"
    "{\"buffer\":0,\"byteOffset\":128,\"byteLength\":36},"
    "{\"buffer\":0,\"byteOffset\":164,\"byteLength\":64},"
    "{\"buffer\":0,\"byteOffset\":228,\"byteLength\":8},"
    "{\"buffer\":0,\"byteOffset\":236,\"byteLength\":24},"
    "{\"buffer\":0,\"byteOffset\":260,\"byteLength\":68}],"
    "\"accessors\":["
    "{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\","
    "\"min\":[0,0,0],\"max\":[1,1,0]},"
    "{\"bufferView\":0,\"byteOffset\":12,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"},"
    "{\"bufferView\":0,\"byteOffset\":24,\"componentType\":5126,\"count\":3,\"type\":\"VEC2\"},"
    "{\"bufferView\":0,\"byteOffset\":32,\"componentType\":5121,\"count\":3,\"type\":\"VEC4\"},"
    "{\"bufferView\":0,\"byteOffset\":36,\"componentType\":5121,\"count\":3,\"type\":\"VEC4\","
    "\"normalized\":true},"
    "{\"bufferView\":1,\"componentType\":5123,\"count\":3,\"type\":\"SCALAR\"},"
    "{\"bufferView\":2,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\","
    "\"min\":[0,0,0],\"max\":[0,0,1]},"
    "{\"bufferView\":3,\"componentType\":5126,\"count\":1,\"type\":\"MAT4\"},"
    "{\"bufferView\":4,\"componentType\":5126,\"count\":2,\"type\":\"SCALAR\","
    "\"min\":[0],\"max\":[1]},"
    "{\"bufferView\":5,\"componentType\":5126,\"count\":2,\"type\":\"VEC3\"}],"
    "\"meshes\":[{\"weights\":[0.25],\"primitives\":[{\"attributes\":{\"POSITION\":0,\"NORMAL\":1,"
    "\"TEXCOORD_0\":2,\"JOINTS_0\":3,\"WEIGHTS_0\":4},\"indices\":5,\"material\":0,"
    "\"targets\":[{\"POSITION\":6}]}]}],"
    "\"nodes\":[{\"mesh\":0,\"skin\":0,\"weights\":[0.5],\"children\":[1]},"
    "{\"translation\":[0,1,0],\"rotation\":[0,0,0,1],\"scale\":[1,1,1]}],"
    "\"skins\":[{\"joints\":[1],\"skeleton\":1,\"inverseBindMatrices\":7}],"
    "\"animations\":[{\"samplers\":[{\"input\":8,\"output\":9,\"interpolation\":\"STEP\"}],"
    "\"channels\":[{\"sampler\":0,\"target\":{\"node\":1,\"path\":\"translation\"}}]}],"
    "\"materials\":[{\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0.5,0,1],"
    "\"metallicFactor\":0.25,\"roughnessFactor\":0.75,\"baseColorTexture\":{\"index\":0}},"
    "\"emissiveFactor\":[0,0,0.5],\"alphaMode\":\"MASK\",\"alphaCutoff\":0.25,"
    "\"doubleSided\":true}],\"textures\":[{\"source\":0}],"
    "\"images\":[{\"bufferView\":6,\"mimeType\":\"image/png\"}]}";

enum {
    json_size = (sizeof fixture_json + 2) & ~3,
    bin_start = 28 + json_size,
    file_size = bin_start + 328
};
struct fixture {
    uint8_t bytes[file_size];
    struct zassetio_gltf_token tokens[512];
    struct zassetio_gltf_view views[7];
    struct zassetio_gltf_accessor accessors[10];
    struct zassetio_gltf_mesh meshes[1];
    struct zassetio_gltf_primitive primitives[1];
    struct zassetio_gltf_target targets[1];
    struct zassetio_gltf_material materials[1];
    struct zassetio_gltf_node nodes[2];
    struct zassetio_gltf_skin skins[1];
    uint32_t joints[1];
    struct zassetio_gltf_animation animations[1];
    struct zassetio_gltf_sampler samplers[1];
    struct zassetio_gltf_channel channels[1];
    struct zassetio_gltf_image images[1];
    uint32_t textures[1];
    float weights[2];
    struct zassetio_gltf_scene scene;
};
static const struct zassetio_gltf_limits limits = {512, 7, 10, 1, 1, 1, 1, 2,
                                                   1,   1, 1,  1, 1, 1, 1, 2};
static bool import_view(struct fixture *f, const struct zassetio_glb_view *v,
                        struct zassetio_gltf_limits cap)
{
    struct zassetio_gltf_buffers b = {f->tokens,     f->views,   f->accessors,  f->meshes,
                                      f->primitives, f->targets, f->materials,  f->nodes,
                                      f->skins,      f->joints,  f->animations, f->samplers,
                                      f->channels,   f->images,  f->textures,   f->weights};
    return zassetio_parse_gltf(v, &cap, &b, &f->scene);
}
static void put_word(uint8_t *b, uint32_t n)
{
    for (unsigned j = 0; j < 4; j++)
        b[j] = (uint8_t)(n >> (8 * j));
}
static void make_fixture(struct fixture *f)
{
    static const uint8_t png[68] = {137, 80,  78,  71,  13, 10, 26, 10, 0,   0,  0,  13, 73,  72,
                                    68,  82,  0,   0,   0,  1,  0,  0,  0,   1,  8,  4,  0,   0,
                                    0,   181, 28,  12,  2,  0,  0,  0,  11,  73, 68, 65, 84,  120,
                                    218, 99,  100, 248, 15, 0,  1,  5,  1,   1,  39, 24, 227, 102,
                                    0,   0,   0,   0,   73, 69, 78, 68, 174, 66, 96, 130};
    uint8_t *b = f->bytes, *bin = b + bin_start;
    memset(b, 0, file_size);
    memcpy(b, "glTF", 4);
    put_word(b + 4, 2);
    put_word(b + 8, file_size);
    put_word(b + 12, json_size);
    memcpy(b + 16, "JSON", 4);
    memset(b + 20, ' ', json_size);
    memcpy(b + 20, fixture_json, sizeof fixture_json - 1);
    put_word(bin - 8, 328);
    memcpy(bin - 4, "BIN", 3);
    const uint32_t one = 0x3f800000;
    for (unsigned i = 0; i < 3; i++) {
        put_word(bin + 40 * i + 20, one);
        bin[40 * i + 36] = 255;
        bin[120 + i * 2] = (uint8_t)i;
    }
    put_word(bin + 40, one);
    put_word(bin + 84, one);
    put_word(bin + 64, one);
    put_word(bin + 108, one);
    put_word(bin + 136, one);
    for (unsigned i = 0; i < 4; i++)
        put_word(bin + 164 + i * 20, one);
    put_word(bin + 232, one);
    put_word(bin + 252, one);
    memcpy(bin + 260, png, sizeof png);
}
static bool import_fixture(struct fixture *f)
{
    struct zassetio_glb_view v;
    return zassetio_glb_unpack(f->bytes, file_size, &v) && import_view(f, &v, limits);
}
#endif
