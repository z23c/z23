/* SPDX-License-Identifier: Apache-2.0 */
#include "zshader/zshader.h"

static size_t fixture(unsigned char *p, uint32_t model)
{
    const uint32_t prefix[] = {
        0x07230203, 0x10400, 0, 13, 0, 0x20011, 1, 0x3000e, 0, 1,
        0x8000f, model, 8, 0x6e69616d, 0, 7, 6, 11
    };
    const uint32_t local[] = {0x60010, 8, 17, 8, 8, 1};
    const uint32_t origin[] = {0x30010, 8, 7};
    const uint32_t body[] = {
        0x30047, 4, 2, 0x50048, 4, 0, 35, 16,
        0x40047, 6, 33, 1, 0x40047, 6, 34, 0,
        0x40047, 7, 34, 0, 0x40047, 7, 33, 0,
        0x20013, 1, 0x30021, 2, 1, 0x30016, 3, 32,
        0x40017, 12, 3, 4, 0x3001e, 4, 12,
        0x40020, 5, 2, 4, 0x4003b, 5, 6, 2, 0x4003b, 5, 7, 2,
        0x40020, 10, 9, 4, 0x4003b, 10, 11, 9,
        0x50036, 1, 8, 0, 2, 0x200f8, 9, 0x100fd, 0x10038
    };
    encode(p, prefix, sizeof prefix/4);
    size_t n = sizeof prefix;
    if (model == 5 || model == 5364 || model == 5365) {
        encode(p+n, local, sizeof local/4);
        n += sizeof local;
    } else if (model == 4) {
        encode(p+n, origin, sizeof origin/4);
        n += sizeof origin;
    }
    encode(p+n, body, sizeof body/4);
    return n + sizeof body;
}

static struct zshader_module reflect_stage(uint32_t model, unsigned stage)
{
    unsigned char bytes[512];
    size_t n = fixture(bytes, model);
    struct zshader_module m;
    assert(zshader_spirv_validate(bytes, n, &m));
    assert(m.layout.stages == stage && m.layout.count == 2);
    assert(m.layout.push_offset == 16 && m.layout.push_size == 16);
    for (unsigned i = 0; i < 2; ++i) {
        struct zshader_descriptor d = m.layout.bindings[i];
        assert(d.set == 0 && d.binding == i && d.stages == stage);
        assert(d.type == ZSHADER_UNIFORM_BUFFER && d.count == 1);
        assert(m.reflection.bindings[i].id == 7-i);
    }
    return m;
}

static void reject_modules(void)
{
    unsigned char data[513], *p = data+1;
    size_t n = fixture(p, 5);
    struct zshader_module m;
    assert(zshader_spirv_validate(p, n, &m));
    assert(m.reflection.workgroup_x == 8 && m.reflection.workgroup_y == 8 &&
           m.reflection.workgroup_z == 1);
    for (size_t i = 0; i < n; ++i)
        assert(!zshader_spirv_validate(p, i, &m));
    const uint32_t invalid[][2] = {
        {0, 0}, {1, 0x10700}, {3, 12}, {3, 4097}, {4, 1}, {5, 17},
        {10, 0xffff000f}, {11, 99}, {12, 13}, {18, 0x50010}, {19, 7},
        {21, 0}, {28, 13}, {31, 0xfffffff8}, {33, 13}, {35, 0}, {55, 0}
    };
    for (size_t i = 0; i < sizeof invalid/sizeof invalid[0]; ++i) {
        fixture(p, 5);
        encode(p+4*invalid[i][0], invalid[i]+1, 1);
        assert(!zshader_spirv_validate(p, n, &m));
        assert(!m.layout.count && !m.reflection.entry_id);
    }
    fixture(p, 5);
    const uint32_t invalid_add[] = {0x50080, 1, 13, 1, 1, 0x100fd, 0x10038};
    p[12] = 14;
    encode(p+n-8, invalid_add, 7);
    assert(!zshader_spirv_validate(p, n+20, &m));
    for (size_t i = 0; i < n; ++i) {
        fixture(p, 5);
        p[i] ^= 0xff;
        (void)zshader_spirv_validate(p, n, &m);
    }
}

static void pipeline_keys(struct zshader_layout l)
{
    struct zshader_pipeline s = {.shader_key = 123, .layout = l, .target_count = 1,
        .attribute_count = 2, .attributes = {{.location = 3}, {.location = 1}}};
    uint64_t k = zshader_pso_key(&s);
    assert(zshader_variant_key(123, 0) == UINT64_C(0xb402c35dab655977));
    assert(k && zshader_variant_key(123, 0) != zshader_variant_key(123, ZSHADER_HAS_SSS));
    s.attributes[0].location = 1;
    s.attributes[1].location = 3;
    assert(k == zshader_pso_key(&s));
    uint32_t *fields[] = {&s.blend, &s.depth, &s.raster, &s.formats[0],
                          &s.attributes[0].stride, &s.layout.bindings[1].count};
    for (size_t i = 0; i < sizeof fields/sizeof fields[0]; ++i) {
        ++*fields[i];
        assert(k != zshader_pso_key(&s));
        --*fields[i];
    }
    s.features = ZSHADER_HAS_SKINNING | ZSHADER_HAS_INSTANCING;
    assert(k != zshader_pso_key(&s));
    s.attributes[0].location = 3;
    assert(!zshader_pso_key(&s));
}

static void matrix_test(void)
{
    unsigned char p[512];
    size_t n = fixture(p, 5);
    const uint32_t decorations[] = {
        0x30005, 4, 0x42, 0x40048, 4, 0, 5, 0x50048, 4, 0, 7, 16
    };
    const uint32_t matrix[] = {0x40018, 13, 12, 4};
    /* Replace the vec4 member with a column-major matrix of four vec4s. */
    p[12] = 14;
    p[62*4] = 13;
    memmove(p+64*4, p+60*4, n-60*4);
    encode(p+60*4, matrix, 4);
    n += sizeof matrix;
    memmove(p+24*4+sizeof decorations, p+24*4, n-24*4);
    encode(p+24*4, decorations, sizeof decorations/4);
    n += sizeof decorations;
    struct zshader_module m;
    assert(zshader_spirv_validate(p, n, &m));
    assert(m.layout.push_size == 64 && m.layout.push_offset == 16);
    p[35*4] = 8;
    assert(!zshader_spirv_validate(p, n, &m));
}

static void flow_test(void)
{
    unsigned char p[512];
    size_t n = fixture(p, 5)-8;
    const uint32_t tail[] = {
        0x40039, 1, 13, 14, 0x200f9, 15, 0x200f8, 15, 0x100fd, 0x10038,
        0x50036, 1, 14, 0, 2, 0x200f8, 16, 0x100fd, 0x10038
    };
    p[12] = 17;
    encode(p+n, tail, sizeof tail/4);
    struct zshader_module m;
    assert(zshader_spirv_validate(p, n+sizeof tail, &m));
    p[n+5*4] = 16; /* Branch into the helper function. */
    assert(!zshader_spirv_validate(p, n+sizeof tail, &m));
    p[n+5*4] = 1; /* Type in place of a label. */
    assert(!zshader_spirv_validate(p, n+sizeof tail, &m));
}

static void pipeline_test(void)
{
    reject_modules();
    matrix_test();
    flow_test();
    unsigned char bytes[sizeof module];
    encode(bytes, module, sizeof module/4);
    struct zshader_module storage;
    assert(zshader_spirv_validate(bytes, sizeof bytes, &storage));
    assert(storage.layout.bindings[0].type == ZSHADER_STORAGE_BUFFER);
    struct zshader_module m[3];
    m[0] = reflect_stage(0, ZSHADER_STAGE_VERT);
    m[1] = reflect_stage(4, ZSHADER_STAGE_FRAG);
    struct zshader_layout l;
    assert(zshader_merge_stages(m, 2, &l));
    assert(l.count == 2 && l.bindings[0].stages == (ZSHADER_STAGE_VERT | ZSHADER_STAGE_FRAG));
    pipeline_keys(l);
    m[1].layout.bindings[1].type = ZSHADER_STORAGE_BUFFER;
    assert(!zshader_merge_stages(m, 2, &l) && !l.count);
    m[0] = reflect_stage(5364, ZSHADER_STAGE_TASK);
    m[1] = reflect_stage(5365, ZSHADER_STAGE_MESH);
    m[2] = reflect_stage(4, ZSHADER_STAGE_FRAG);
    assert(zshader_merge_stages(m, 3, &l));
    m[0] = reflect_stage(5, ZSHADER_STAGE_COMP);
    assert(zshader_merge_stages(m, 1, &l));
    assert(!zshader_merge_stages(m, 2, &l));
    reflect_stage(5313, ZSHADER_STAGE_RAYGEN);
    reflect_stage(5316, ZSHADER_STAGE_CLOSEST_HIT);
    reflect_stage(5317, ZSHADER_STAGE_MISS);
}

static void pso_test(void)
{
    struct zshader_pso_slot slots[64];
    struct zshader_pso_cache c;
    unsigned char storage[64*64], wire[4096], copy[4096], blobs[64][64];
    for (unsigned i = 0; i < 64; ++i)
        for (unsigned j = 0; j <= i; ++j)
            blobs[i][j] = (unsigned char)(i*31 + j);
    assert(zshader_pso_init(&c, slots, 64, storage, sizeof storage, 64));
    for (uint32_t i = 1; i <= 64; ++i)
        assert(zshader_pso_put(&c, i, blobs[i-1], i));
    size_t n = zshader_pso_serialize(&c, NULL, 0);
    assert(n == 2888 && !zshader_pso_serialize(&c, wire, n-1));
    assert(zshader_pso_serialize(&c, wire, sizeof wire) == n);
    memset(storage, 0, sizeof storage);
    assert(zshader_pso_deserialize(&c, wire, n));
    assert(zshader_pso_serialize(&c, copy, sizeof copy) == n && !memcmp(copy, wire, n));
    for (size_t j = 0; j < n; ++j) {
        wire[j] ^= 1u << (j%8);
        assert(!zshader_pso_deserialize(&c, wire, n));
        wire[j] ^= 1u << (j%8);
        assert(!zshader_pso_deserialize(&c, wire, j));
    }
    size_t size;
    for (uint32_t i = 1; i <= 64; ++i) {
        const void *value = zshader_pso_get(&c, i, &size);
        assert(value && size == i && !memcmp(value, blobs[i-1], size));
    }
    assert(c.hits == 64 && !c.misses);
    assert(zshader_pso_get(&c, 1, &size));
    assert(zshader_pso_put(&c, 65, "new", 3));
    assert(!zshader_pso_get(&c, 2, &size) && !size);
    assert(c.evictions == 1 && c.misses == 1);
    assert(zshader_pso_put(&c, 1, "update", 6) && c.evictions == 1);
    assert(!memcmp(zshader_pso_get(&c, 1, &size), "update", 6) && size == 6);
}
