/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAB_FIXTURE_H
#define ZAB_FIXTURE_H

#include "zassetbind/zassetbind.h"
#include <string.h>

static const char zab_fixture_json[] =
    "{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":448}],"
    "\"bufferViews\":["
    "{\"buffer\":0,\"byteLength\":36},"
    "{\"buffer\":0,\"byteOffset\":36,\"byteLength\":36},"
    "{\"buffer\":0,\"byteOffset\":72,\"byteLength\":24},"
    "{\"buffer\":0,\"byteOffset\":96,\"byteLength\":12},"
    "{\"buffer\":0,\"byteOffset\":108,\"byteLength\":12},"
    "{\"buffer\":0,\"byteOffset\":120,\"byteLength\":6},"
    "{\"buffer\":0,\"byteOffset\":128,\"byteLength\":192},"
    "{\"buffer\":0,\"byteOffset\":320,\"byteLength\":12},"
    "{\"buffer\":0,\"byteOffset\":332,\"byteLength\":48},"
    "{\"buffer\":0,\"byteOffset\":380,\"byteLength\":68}],"
    "\"accessors\":["
    "{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\","
    "\"min\":[0,0,0],\"max\":[1,1,0]},"
    "{\"bufferView\":1,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"},"
    "{\"bufferView\":2,\"componentType\":5126,\"count\":3,\"type\":\"VEC2\"},"
    "{\"bufferView\":3,\"componentType\":5121,\"count\":3,\"type\":\"VEC4\"},"
    "{\"bufferView\":4,\"componentType\":5121,\"count\":3,\"type\":\"VEC4\",\"normalized\":true},"
    "{\"bufferView\":5,\"componentType\":5123,\"count\":3,\"type\":\"SCALAR\"},"
    "{\"bufferView\":6,\"componentType\":5126,\"count\":3,\"type\":\"MAT4\"},"
    "{\"bufferView\":7,\"componentType\":5126,\"count\":3,\"type\":\"SCALAR\","
    "\"min\":[0],\"max\":[1]},"
    "{\"bufferView\":8,\"componentType\":5126,\"count\":3,\"type\":\"VEC4\"}],"
    "\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0,\"NORMAL\":1,"
    "\"TEXCOORD_0\":2,\"JOINTS_0\":3,\"WEIGHTS_0\":4},\"indices\":5,\"material\":0}]}],"
    "\"nodes\":[{\"mesh\":0,\"skin\":0},{\"children\":[2]},"
    "{\"translation\":[0,1,0],\"children\":[3]},{\"translation\":[0,1,0]}],"
    "\"skins\":[{\"joints\":[1,2,3],\"skeleton\":1,\"inverseBindMatrices\":6}],"
    "\"animations\":[{\"samplers\":[{\"input\":7,\"output\":8,\"interpolation\":\"LINEAR\"}],"
    "\"channels\":[{\"sampler\":0,\"target\":{\"node\":2,\"path\":\"rotation\"}}]}],"
    "\"materials\":[{\"pbrMetallicRoughness\":{\"baseColorFactor\":[0.8,0.7,0.6,1],"
    "\"metallicFactor\":0.2,\"roughnessFactor\":0.75,\"baseColorTexture\":{\"index\":0}},"
    "\"emissiveFactor\":[0,0,0],\"doubleSided\":true}],"
    "\"textures\":[{\"source\":0}],"
    "\"images\":[{\"bufferView\":9,\"mimeType\":\"image/png\"}],"
    "\"scene\":0,\"scenes\":[{\"nodes\":[0,1]}]}";

enum {
    ZAB_FIXTURE_JSON_SIZE = (sizeof zab_fixture_json + 2) & ~3u,
    ZAB_FIXTURE_BIN_START = 28 + ZAB_FIXTURE_JSON_SIZE,
    ZAB_FIXTURE_BIN_SIZE = 448,
    ZAB_FIXTURE_SIZE = ZAB_FIXTURE_BIN_START + ZAB_FIXTURE_BIN_SIZE
};

typedef struct {
    uint8_t bytes[ZAB_FIXTURE_SIZE];
    size_t length;
} zab_fixture;

typedef struct {
    uint8_t bytes[ZAB_FIXTURE_SIZE + 512];
    size_t length, bin_start;
} zab_test_fixture;

static void zab_fixture_word(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (i * 8));
}

static void zab_fixture_short(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

static void zab_fixture_float(uint8_t *out, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    zab_fixture_word(out, bits);
}

static void zab_fixture_vec(uint8_t *bin, size_t offset,
                            float x, float y, float z)
{
    zab_fixture_float(bin + offset, x);
    zab_fixture_float(bin + offset + 4, y);
    zab_fixture_float(bin + offset + 8, z);
}

static void zab_fixture_geometry(uint8_t *bin)
{
    zab_fixture_vec(bin, 12, 1, 0, 0);
    zab_fixture_vec(bin, 24, 0, 1, 0);
    for (unsigned i = 0; i < 3; ++i) {
        zab_fixture_float(bin + 36 + i * 12 + 8, 1);
        zab_fixture_float(bin + 72 + i * 8, i == 1 ? 1.0f : 0.0f);
        zab_fixture_float(bin + 72 + i * 8 + 4, i == 2 ? 1.0f : 0.0f);
        bin[96 + i * 4] = 1;
        bin[108 + i * 4] = 255;
        zab_fixture_short(bin + 120 + i * 2, (uint16_t)i);
    }
    for (unsigned joint = 0; joint < 3; ++joint) {
        size_t at = 128 + joint * 64;
        zab_fixture_float(bin + at, 1);
        zab_fixture_float(bin + at + 20, 1);
        zab_fixture_float(bin + at + 40, 1);
        zab_fixture_float(bin + at + 60, 1);
    }
}

static void zab_fixture_animation(uint8_t *bin)
{
    zab_fixture_float(bin + 320, 0);
    zab_fixture_float(bin + 324, 1);
    zab_fixture_float(bin + 328, 2);
    zab_fixture_float(bin + 332 + 12, 1);
    zab_fixture_float(bin + 332 + 16 + 8, 0.7071067811865475244f);
    zab_fixture_float(bin + 332 + 16 + 12, 0.7071067811865475244f);
    zab_fixture_float(bin + 332 + 32 + 8, 1);
}

static void zab_fixture_make(zab_fixture *fixture)
{
    static const uint8_t png[68] = {
        137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,1,0,0,0,1,
        8,4,0,0,0,181,28,12,2,0,0,0,11,73,68,65,84,120,218,99,100,248,
        15,0,1,5,1,1,39,24,227,102,0,0,0,0,73,69,78,68,174,66,96,130};
    memset(fixture, 0, sizeof *fixture);
    fixture->length = ZAB_FIXTURE_SIZE;
    memcpy(fixture->bytes, "glTF", 4);
    zab_fixture_word(fixture->bytes + 4, 2);
    zab_fixture_word(fixture->bytes + 8, ZAB_FIXTURE_SIZE);
    zab_fixture_word(fixture->bytes + 12, ZAB_FIXTURE_JSON_SIZE);
    memcpy(fixture->bytes + 16, "JSON", 4);
    memset(fixture->bytes + 20, ' ', ZAB_FIXTURE_JSON_SIZE);
    memcpy(fixture->bytes + 20, zab_fixture_json, sizeof zab_fixture_json - 1);
    uint8_t *bin = fixture->bytes + ZAB_FIXTURE_BIN_START;
    zab_fixture_word(bin - 8, ZAB_FIXTURE_BIN_SIZE);
    zab_fixture_word(bin - 4, UINT32_C(0x004e4942));
    zab_fixture_geometry(bin);
    zab_fixture_animation(bin);
    memcpy(bin + 380, png, sizeof png);
}

static bool zab_fixture_replace(char *json, size_t capacity, const char *from,
                                const char *to)
{
    char *at = strstr(json, from);
    size_t old_size = strlen(from), new_size = strlen(to);
    if (!at || strlen(json) + new_size - old_size >= capacity)
        return false;
    memmove(at + new_size, at + old_size, strlen(at + old_size) + 1);
    memcpy(at, to, new_size);
    return true;
}

static bool zab_fixture_pack(zab_test_fixture *out, const char *json,
                             const zab_fixture *base, uint32_t bin_size)
{
    size_t json_size = (strlen(json) + 3) & ~(size_t)3;
    out->bin_start = 28 + json_size;
    out->length = out->bin_start + bin_size;
    if (out->length > sizeof out->bytes || bin_size < ZAB_FIXTURE_BIN_SIZE)
        return false;
    memset(out->bytes, 0, sizeof out->bytes);
    memcpy(out->bytes, "glTF", 4);
    zab_fixture_word(out->bytes + 4, 2);
    zab_fixture_word(out->bytes + 8, (uint32_t)out->length);
    zab_fixture_word(out->bytes + 12, (uint32_t)json_size);
    memcpy(out->bytes + 16, "JSON", 4);
    memset(out->bytes + 20, ' ', json_size);
    memcpy(out->bytes + 20, json, strlen(json));
    uint8_t *bin = out->bytes + out->bin_start;
    zab_fixture_word(bin - 8, bin_size);
    zab_fixture_word(bin - 4, UINT32_C(0x004e4942));
    memcpy(bin, base->bytes + ZAB_FIXTURE_BIN_START, ZAB_FIXTURE_BIN_SIZE);
    return true;
}

static bool zab_fixture_make_animation(zab_test_fixture *out, uint32_t interpolation)
{
    zab_fixture base;
    zab_fixture_make(&base);
    char json[4096];
    memcpy(json, zab_fixture_json, sizeof zab_fixture_json);
    const char *mode = interpolation == ZASSETIO_STEP ? "STEP" : "CUBICSPLINE";
    bool cubic = interpolation == ZASSETIO_CUBICSPLINE;
    uint32_t bin_size = cubic ? 544 : 448;
    if (!zab_fixture_replace(json, sizeof json, "LINEAR", mode) ||
        (cubic && (!zab_fixture_replace(json, sizeof json, "\"byteLength\":448",
                                        "\"byteLength\":544") ||
                   !zab_fixture_replace(json, sizeof json,
                                        "\"byteOffset\":332,\"byteLength\":48",
                                        "\"byteOffset\":332,\"byteLength\":144") ||
                   !zab_fixture_replace(json, sizeof json,
                                        "\"bufferView\":8,\"componentType\":5126,\"count\":3",
                                        "\"bufferView\":8,\"componentType\":5126,\"count\":9") ||
                   !zab_fixture_replace(json, sizeof json,
                                        "\"byteOffset\":380,\"byteLength\":68",
                                        "\"byteOffset\":476,\"byteLength\":68"))))
        return false;
    if (!zab_fixture_pack(out, json, &base, bin_size))
        return false;
    if (!cubic)
        return true;
    uint8_t *bin = out->bytes + out->bin_start;
    memset(bin + 332, 0, 144);
    memcpy(bin + 476, base.bytes + ZAB_FIXTURE_BIN_START + 380, 68);
    for (unsigned key = 0; key < 3; ++key) {
        size_t value = 332 + (key * 3 + 1) * 16;
        zab_fixture_float(bin + value, key == 1 ? 0 : 1);
        zab_fixture_float(bin + value + 12, key == 1 ? 1 : 0);
    }
    zab_fixture_float(bin + 332 + 2 * 16, 0.5f);
    zab_fixture_float(bin + 332 + 2 * 16 + 12, 0.25f);
    zab_fixture_float(bin + 332 + 3 * 16, -0.25f);
    zab_fixture_float(bin + 332 + 3 * 16 + 12, 0.75f);
    return true;
}

static void zab_fixture_qword(uint8_t *out, uint64_t value)
{
    zab_fixture_word(out, (uint32_t)value);
    zab_fixture_word(out + 4, (uint32_t)(value >> 32));
}

static uint32_t zab_fixture_dfd(uint8_t *out)
{
    const uint32_t descriptor_size = 24 + 16 * 4;
    zab_fixture_word(out, 4 + descriptor_size);
    out[8] = 2;
    out[10] = (uint8_t)descriptor_size;
    out[12] = 1;
    out[13] = 1;
    out[14] = 1;
    out[20] = 4;
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t *sample = out + 28 + i * 16;
        sample[0] = (uint8_t)(i * 8);
        sample[2] = 7;
        sample[3] = (uint8_t)(i == 3 ? 15 : i);
        zab_fixture_word(sample + 12, 255);
    }
    return 4 + descriptor_size;
}

static void zab_fixture_ktx2(uint8_t out[240])
{
    static const uint8_t identifier[12] = {
        0xab, 0x4b, 0x54, 0x58, 0x20, 0x32, 0x30, 0xbb, 0x0d, 0x0a, 0x1a, 0x0a};
    memset(out, 0, 240);
    memcpy(out, identifier, sizeof identifier);
    zab_fixture_word(out + 16, 1);
    zab_fixture_word(out + 20, 2);
    zab_fixture_word(out + 24, 2);
    zab_fixture_word(out + 36, 1);
    zab_fixture_word(out + 40, 2);
    zab_fixture_word(out + 48, 128);
    zab_fixture_word(out + 52, zab_fixture_dfd(out + 128));
    zab_fixture_qword(out + 80, 224);
    zab_fixture_qword(out + 88, 16);
    zab_fixture_qword(out + 96, 16);
    zab_fixture_qword(out + 104, 220);
    zab_fixture_qword(out + 112, 4);
    zab_fixture_qword(out + 120, 4);
    memset(out + 220, 0x22, 4);
    memset(out + 224, 0x11, 16);
}

static bool zab_fixture_make_ktx2(zab_test_fixture *out)
{
    zab_fixture base;
    zab_fixture_make(&base);
    char json[4096];
    memcpy(json, zab_fixture_json, sizeof zab_fixture_json);
    if (!zab_fixture_replace(json, sizeof json, "\"byteLength\":448", "\"byteLength\":620") ||
        !zab_fixture_replace(json, sizeof json, "\"byteLength\":68", "\"byteLength\":240") ||
        !zab_fixture_replace(json, sizeof json, "image/png", "image/ktx2") ||
        !zab_fixture_pack(out, json, &base, 620))
        return false;
    zab_fixture_ktx2(out->bytes + out->bin_start + 380);
    return true;
}

#endif
