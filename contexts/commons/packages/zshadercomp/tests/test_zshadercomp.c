/* SPDX-License-Identifier: Apache-2.0 */
#include "zshadercomp/zshadercomp.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void layouts(void)
{
    const zsc_member m[] = {
        {ZSC_FLOAT, 1, false}, {ZSC_VEC3, 1, false}, {ZSC_FLOAT, 1, false},
        {ZSC_FLOAT, 4, true}, {ZSC_VEC2, 2, true}, {ZSC_UINT, 1, false},
        {ZSC_VEC4, 1, false}, {ZSC_MAT4, 2, true}
    };
    const uint32_t offsets[2][8] = {
        {0, 16, 28, 32, 96, 128, 144, 160}, {0, 16, 28, 32, 48, 64, 80, 96}
    };
    const uint32_t strides[2][8] = {
        {0, 0, 0, 16, 16, 0, 0, 64}, {0, 0, 0, 4, 8, 0, 0, 64}
    };
    zsc_layout l;
    for (unsigned s = 0; s < 2; ++s) {
        assert(zsc_reflect(s, m, 8, &l) == ZSC_OK);
        for (size_t i = 0; i < 8; ++i) {
            assert(l.fields[i].offset == offsets[s][i]);
            assert(l.fields[i].stride == strides[s][i]);
        }
        assert(l.alignment == 16);
        assert(l.size == (s ? 224 : 288));
    }
    assert(zsc_reflect(ZSC_STD430, m, 1, &l) == ZSC_OK);
    assert(l.size == 4);
    assert(zsc_reflect(ZSC_STD140, m, 1, &l) == ZSC_OK);
    assert(l.size == 16);
    zsc_member bad = {ZSC_FLOAT, 0, true};
    assert(zsc_reflect(ZSC_STD140, &bad, 1, &l) == ZSC_ERR_INVALID);
    bad.count = UINT32_MAX;
    assert(zsc_reflect(ZSC_STD430, &bad, 1, &l) == ZSC_ERR_OVERFLOW);
    assert(zsc_reflect(ZSC_STD140, m, 0, &l) == ZSC_ERR_INVALID);
    assert(zsc_reflect(ZSC_STD140, m, 65, &l) == ZSC_ERR_INVALID);
    assert(l.size == 16);
}

static void gbuffer(void)
{
    zsc_varying out[] = {{0, ZSC_VEC3}, {1, ZSC_VEC2}};
    zsc_varying in[] = {{1, ZSC_VEC2}, {0, ZSC_VEC3}};
    zsc_binding b[] = {{0, 0, ZSC_UNIFORM, 3}, {1, 0, ZSC_SAMPLER, ZSC_FRAGMENT}};
    zsc_push ranges[] = {{0, 64, ZSC_VERTEX}, {64, 64, ZSC_FRAGMENT}};
    zsc_resources r = {b, 2, ranges, 2};
    zsc_pipeline p = {ZSC_VERTEX | ZSC_FRAGMENT, out, 2, in, 2, r, r};
    assert(zsc_link(&p) == ZSC_OK);
    in[1].location = 2;
    assert(zsc_link(&p) == ZSC_ERR_LOCATION);
    in[1] = (zsc_varying){0, ZSC_VEC4};
    assert(zsc_link(&p) == ZSC_ERR_TYPE);
    in[1] = out[0];
    b[1].set = 0;
    assert(zsc_link(&p) == ZSC_ERR_DUPLICATE);
    b[1].set = 1;
    ranges[1].offset = 60;
    assert(zsc_link(&p) == ZSC_ERR_PUSH);
    ranges[1].offset = 68;
    assert(zsc_link(&p) == ZSC_ERR_PUSH);
    ranges[1].offset = UINT32_MAX - 3;
    assert(zsc_link(&p) == ZSC_ERR_PUSH);
}

static void lighting(void)
{
    zsc_varying uv = {0, ZSC_VEC2};
    zsc_binding required[] = {{0, 0, ZSC_SAMPLER, 2}, {0, 1, ZSC_STORAGE, 2}};
    zsc_binding target[] = {{0, 1, ZSC_STORAGE, 6}, {0, 0, ZSC_SAMPLER, 6}};
    zsc_pipeline p = {3, &uv, 1, &uv, 1, {required, 2, NULL, 0}, {target, 2, NULL, 0}};
    assert(zsc_link(&p) == ZSC_OK);
    p.stages = ZSC_COMPUTE;
    assert(zsc_link(&p) == ZSC_ERR_INVALID);
    p.input_count = p.output_count = 0;
    required[0].stage_mask = required[1].stage_mask = ZSC_COMPUTE;
    assert(zsc_link(&p) == ZSC_OK);
    target[0].stage_mask = ZSC_FRAGMENT;
    assert(zsc_link(&p) == ZSC_ERR_BINDING);
    target[0].stage_mask = ZSC_COMPUTE;
    target[0].kind = ZSC_UNIFORM;
    assert(zsc_link(&p) == ZSC_ERR_BINDING);
    p.target.binding_count = 0;
    assert(zsc_link(&p) == ZSC_ERR_BINDING);
    p.required.bindings = NULL;
    assert(zsc_link(&p) == ZSC_ERR_INVALID);
}

static void expect_hex(zsc_hash hash, const char *expected)
{
    char hex[65];
    for (size_t i = 0; i < 32; ++i)
        snprintf(hex + 2*i, 3, "%02x", (unsigned)hash.bytes[i]);
    assert(strcmp(hex, expected) == 0);
}

static void vectors(void)
{
    zsc_hash h, a, b;
    uint8_t zeros[136] = {0};
    assert(zsc_digest(NULL, 1, &h) == ZSC_ERR_INVALID);
    assert(zsc_digest(NULL, 0, &h) == ZSC_OK);
    expect_hex(h, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert(zsc_digest("abc", 3, &h) == ZSC_OK);
    expect_hex(h, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    assert(zsc_digest(zeros, sizeof zeros, &h) == ZSC_OK);
    expect_hex(h, "e772c9cf9eb9c991cdfcf125001b454fdbc0a95f188d1b4c844aa032ad6e075e");
    zsc_key k = {.target_profile_id = 0x01020304};
    assert(zsc_shader_key(&k, &h) == ZSC_OK);
    expect_hex(h, "dac399553802362119303362aa57e29acdaf7abf06ff32d779ca6b2fa44a270c");
    assert(zsc_pipeline_key(&h, &h, &h, &a) == ZSC_OK);
    assert(zsc_pipeline_key(&h, &h, &h, &b) == ZSC_OK);
    assert(!memcmp(a.bytes, b.bytes, 32));
    assert(zsc_pipeline_key(&h, NULL, &h, &b) == ZSC_OK);
    assert(memcmp(a.bytes, b.bytes, 32));
}

static void cache_tests(void)
{
    zsc_cache c;
    uint8_t slab[16], before[128], after[128];
    const uint8_t *hit;
    size_t n;
    zsc_key k = {0};
    zsc_hash a, b, d;
    assert(zsc_pipeline_key(&k.source_sha3, NULL, &k.defines_hash, &a) == ZSC_OK);
    expect_hex(a, "5495416dda3f9b6c8974cdd9eca5dcce0cdfc153a7ae0615473090632479439c");
    assert(zsc_cache_init(&c, slab, 16, 0) == ZSC_ERR_INVALID);
    assert(zsc_cache_init(&c, slab, 16, 2) == ZSC_OK);
    assert(zsc_shader_key(&k, &a) == ZSC_OK);
    assert(zsc_put(&c, &a, "artifact", 9) == ZSC_ERR_CAPACITY);
    assert(zsc_put(&c, &a, "artifact", 8) == ZSC_OK);
    for (int i = 0; i < 100; ++i) {
        assert(zsc_shader_key(&k, &b) == ZSC_OK);
        assert(zsc_get(&c, &b, &hit, &n) == ZSC_OK);
        assert(n == 8);
        assert(!memcmp(hit, "artifact", n));
    }
    k.defines_hash.bytes[0] = 1;
    assert(zsc_shader_key(&k, &b) == ZSC_OK);
    k.defines_hash.bytes[0] = 0;
    k.driver_abi_hash.bytes[0] = 1;
    assert(zsc_shader_key(&k, &d) == ZSC_OK);
    assert(zsc_get(&c, &b, &hit, &n) == ZSC_ERR_MISS);
    assert(zsc_get(&c, &d, &hit, &n) == ZSC_ERR_MISS);
    assert(zsc_put(&c, &b, "b", 1) == ZSC_OK);
    assert(zsc_manifest(&c, before, 127, &n) == ZSC_ERR_CAPACITY);
    assert(zsc_manifest(&c, before, 128, &n) == ZSC_OK);
    assert(n == 128);
    assert(memcmp(before, before + 64, 32) < 0);
    assert(zsc_get(&c, &a, &hit, &n) == ZSC_OK);
    assert(zsc_manifest(&c, after, 128, &n) == ZSC_OK);
    assert(!memcmp(before, after, 128));
    assert(zsc_put(&c, &d, "d", 1) == ZSC_OK);
    assert(zsc_get(&c, &b, &hit, &n) == ZSC_ERR_MISS);
    assert(zsc_get(&c, &d, &hit, &n) == ZSC_OK);
    assert(zsc_get(&c, &a, &hit, &n) == ZSC_OK);
    slab[hit - slab] ^= 1;
    assert(zsc_get(&c, &a, &hit, &n) == ZSC_ERR_CORRUPT);
    assert(!hit && !n);
    assert(zsc_manifest(&c, after, 128, &n) == ZSC_ERR_CORRUPT);
    assert(!n);
    assert(zsc_put(&c, &a, "fixed", 5) == ZSC_OK);
    assert(zsc_get(&c, &a, &hit, &n) == ZSC_OK);
    assert(n == 5 && !memcmp(hit, "fixed", 5));
}

int main(void)
{
    layouts();
    gbuffer();
    lighting();
    vectors();
    cache_tests();
    puts("zshadercomp qualification passed");
    return 0;
}
