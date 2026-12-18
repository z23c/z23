/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zassetio/zassetio.h"
#include "fixture.h"

#include <stdio.h>
#include <string.h>

static const char k_obj[] =
    "v 0 0 0\n"
    "v 1 0 0\n"
    "v 1 1 0\n"
    "v 0 1 0\n"
    "vn 0 0 1\n"
    "vt 0 0\n"
    "vt 1 0\n"
    "vt 1 1\n"
    "vt 0 1\n"
    "f -4/-4/-1 -3/-3/-1 -2/-2/-1 -1/-1/-1\n";

static const char k_mtl[] =
    "newmtl demo\n"
    "Ka 0.1 0.2 0.3\n"
    "Kd 0.8 0.7 0.6\n"
    "Ks 1 1 1\n"
    "Ns 32\n"
    "d 0.75\n";

static const uint8_t k_wav[] = {
    'R', 'I', 'F', 'F', 0x34, 0, 0, 0, 'W', 'A', 'V', 'E',
    'J', 'U', 'N', 'K', 3, 0, 0, 0, 0x11, 0x22, 0x33, 0,
    'f', 'm', 't', ' ', 16, 0, 0, 0, 1, 0, 1, 0,
    0x40, 0x1f, 0, 0, 0x40, 0x1f, 0, 0, 1, 0, 8, 0,
    'd', 'a', 't', 'a', 4, 0, 0, 0, 0, 128, 255, 64
};

static uint64_t hash_bytes(uint64_t hash, const void *data, size_t length)
{
    const uint8_t *bytes = data;
    size_t i;
    for (i = 0; i < length; i++) {
        hash ^= bytes[i];
        hash *= UINT64_C(0x100000001b3);
    }
    return hash;
}

static uint64_t hash_u32(uint64_t hash, uint32_t value)
{
    uint8_t bytes[4];
    size_t i;
    for (i = 0; i < 4u; i++)
        bytes[i] = (uint8_t)(value >> (i * 8u));
    return hash_bytes(hash, bytes, sizeof bytes);
}

static uint64_t hash_u64(uint64_t hash, uint64_t value)
{
    hash = hash_u32(hash, (uint32_t)value);
    return hash_u32(hash, (uint32_t)(value >> 32));
}

static uint64_t hash_float(uint64_t hash, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    return hash_u32(hash, bits);
}

static uint64_t hash_mesh(uint64_t hash, const struct zassetio_mesh *mesh)
{
    size_t i, j;
    hash = hash_u64(hash, mesh->vertex_count);
    hash = hash_u64(hash, mesh->index_count);
    for (i = 0; i < mesh->vertex_count; i++) {
        const struct zassetio_vertex *v = &mesh->vertices[i];
        for (j = 0; j < 3u; j++) {
            hash = hash_float(hash, v->position[j]);
            hash = hash_float(hash, v->normal[j]);
        }
        hash = hash_float(hash, v->uv[0]);
        hash = hash_float(hash, v->uv[1]);
        hash = hash_u32(hash, v->position_index);
        hash = hash_u32(hash, v->normal_index);
        hash = hash_u32(hash, v->uv_index);
    }
    for (i = 0; i < mesh->index_count; i++)
        hash = hash_u32(hash, mesh->indices[i]);
    return hash;
}

static uint64_t hash_material(uint64_t hash,
                              const struct zassetio_material *material)
{
    size_t i;
    hash = hash_u64(hash, strlen(material->name));
    hash = hash_bytes(hash, material->name, strlen(material->name));
    for (i = 0; i < 3u; i++) {
        hash = hash_float(hash, material->diffuse[i]);
        hash = hash_float(hash, material->specular[i]);
        hash = hash_float(hash, material->ambient[i]);
    }
    hash = hash_float(hash, material->shininess);
    return hash_float(hash, material->dissolve);
}

static uint64_t hash_wav(uint64_t hash, const struct zassetio_wav *wav)
{
    size_t i;
    hash = hash_u32(hash, wav->sample_rate);
    hash = hash_u32(hash, wav->channels);
    hash = hash_u32(hash, wav->bits_per_sample);
    hash = hash_u64(hash, wav->sample_count);
    for (i = 0; i < wav->sample_count; i++)
        hash = hash_u32(hash, (uint16_t)wav->samples[i]);
    return hash;
}

int main(void)
{
    float positions[12], normals[3], uvs[8];
    struct zassetio_vertex vertices[8];
    uint32_t indices[12];
    struct zassetio_material materials[2];
    int16_t samples[8];
    struct zassetio_mesh mesh = {
        .position_data = positions, .position_capacity = 4u,
        .normal_data = normals, .normal_capacity = 1u,
        .uv_data = uvs, .uv_capacity = 4u,
        .vertices = vertices, .vertex_capacity = 8u,
        .indices = indices, .index_capacity = 12u
    };
    struct zassetio_material_table table = { materials, 2u, 0u };
    struct zassetio_wav wav = { samples, 8u, 0u, 0u, 0u, 0u };
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!zassetio_parse_obj(k_obj, sizeof k_obj - 1u, &mesh)
        || !zassetio_parse_mtl(k_mtl, sizeof k_mtl - 1u, &table)
        || !zassetio_parse_wav(k_wav, sizeof k_wav, &wav)) {
        fputs("zassetio: embedded fixture rejected\n", stderr);
        return 1;
    }
    if (mesh.vertex_count != 4u || mesh.index_count != 6u
        || table.count != 1u || wav.sample_count != 4u) {
        fputs("zassetio: unexpected fixture count\n", stderr);
        return 1;
    }
    struct fixture f;
    make_fixture(&f);
    if (!import_fixture(&f)) {
        fputs("embedded scene rejected\n", stderr);
        return 1;
    }
    printf("gltf_primitives=%u\ngltf_digest=%016llx\n", f.scene.count.primitives,
           (unsigned long long)zassetio_gltf_digest(&f.scene));
    hash = hash_bytes(hash, "zassetio-demo-v1", sizeof "zassetio-demo-v1" - 1u);
    hash = hash_mesh(hash, &mesh);
    hash = hash_u64(hash, table.count);
    hash = hash_material(hash, &materials[0]);
    hash = hash_wav(hash, &wav);
    printf("obj_vertices=%zu\n", mesh.vertex_count);
    printf("obj_triangles=%zu\n", mesh.index_count / 3u);
    printf("materials=%zu\n", table.count);
    printf("wav_samples=%zu\n", wav.sample_count);
    printf("fnv1a64=%016llx\n", (unsigned long long)hash);
    return fflush(stdout) == 0 ? 0 : 1;
}
