/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zmeshpack/zmeshpack.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t v)
{
    digest ^= v;
    digest *= UINT64_C(1099511628211);
}

static float tsqrt(float v)
{
    float g;
    int i;
    if (!(v > 0.f)) return 0.f;
    g = (v > 1.f) ? v : 1.f;
    for (i = 0; i < 6; i++) {
        float q = v / g;
        g = (g + q) * 0.5f;
    }
    return g;
}

static void check_dir(float x, float y, float z)
{
    float inv;
    float len2;
    float dx, dy, dz, chord;
    struct zmp_qnorm q;
    struct zmp_vec3 n;
    inv = 1.f / tsqrt(x * x + y * y + z * z);
    x *= inv;
    y *= inv;
    z *= inv;
    assert(zmp_norm_encode(x, y, z, &q) == ZMP_OK);
    assert(zmp_norm_decode(&q, &n) == ZMP_OK);
    len2 = n.x * n.x + n.y * n.y + n.z * n.z;
    assert(len2 > 0.999999f);
    assert(len2 < 1.000001f);
    dx = n.x - x;
    dy = n.y - y;
    dz = n.z - z;
    chord = dx * dx + dy * dy + dz * dz;
    /* 0.05 degree chord length, squared, on the unit sphere. */
    assert(chord < 7.6e-7f);
    mix(q.u);
    mix(q.v);
}

static void test_norm(void)
{
    int x, y, z;
    struct zmp_qnorm q;
    struct zmp_vec3 n;
    uint32_t bits = 0x7fc00000u;
    float bad;
    static const float pole[6][3] = {
        {1.f, 0.f, 0.f}, {-1.f, 0.f, 0.f}, {0.f, 1.f, 0.f},
        {0.f, -1.f, 0.f}, {0.f, 0.f, 1.f}, {0.f, 0.f, -1.f}
    };
    static const float oct[8][3] = {
        {1.f, 1.f, 1.f}, {1.f, 1.f, -1.f}, {1.f, -1.f, 1.f}, {1.f, -1.f, -1.f},
        {-1.f, 1.f, 1.f}, {-1.f, 1.f, -1.f}, {-1.f, -1.f, 1.f}, {-1.f, -1.f, -1.f}
    };
    for (x = 0; x < 6; x++) check_dir(pole[x][0], pole[x][1], pole[x][2]);
    for (x = 0; x < 8; x++) check_dir(oct[x][0], oct[x][1], oct[x][2]);
    for (z = -6; z <= 6; z++) {
        for (y = -6; y <= 6; y++) {
            for (x = -6; x <= 6; x++) {
                if (x == 0 && y == 0 && z == 0) continue;
                check_dir((float)x, (float)y, (float)z);
            }
        }
    }
    assert(zmp_norm_encode(0.f, 0.f, 0.f, &q) == ZMP_ERR_RANGE);
    assert(zmp_norm_encode(0.f, 0.f, 1.f, 0) == ZMP_ERR_NULL);
    assert(zmp_norm_decode(0, &n) == ZMP_ERR_NULL);
    assert(zmp_norm_decode(&q, (struct zmp_vec3 *)&q) == ZMP_ERR_ALIAS);
    memcpy(&bad, &bits, sizeof bad);
    assert(zmp_norm_encode(bad, 0.f, 0.f, &q) == ZMP_ERR_RANGE);
    bits = 0x7f800000u;
    memcpy(&bad, &bits, sizeof bad);
    assert(zmp_norm_encode(0.f, bad, 0.f, &q) == ZMP_ERR_RANGE);
}

static void test_pos(void)
{
    struct zmp_aabb box = {0.f, 0.f, 0.f, 4.f, 8.f, 16.f};
    struct zmp_aabb flat = {2.f, 3.f, 4.f, 2.f, 3.f, 4.f};
    struct zmp_qpos q;
    struct zmp_vec3 p;
    float lim2;
    int k;
    uint32_t bits = 0x7fc00000u;
    float bad;
    unsigned char raw[32];
    lim2 = (16.f / 65534.f) * (16.f / 65534.f);
    assert(zmp_pos_encode(&box, 0.f, 0.f, 0.f, &q) == ZMP_OK);
    assert(q.x == 0 && q.y == 0 && q.z == 0);
    assert(zmp_pos_encode(&box, 4.f, 8.f, 16.f, &q) == ZMP_OK);
    assert(q.x == 65535 && q.y == 65535 && q.z == 65535);
    mix(q.x);
    mix(q.y);
    mix(q.z);
    for (k = 0; k <= 65534; k++) {
        float t = ((float)k + 0.5f) / 65535.f;
        float x = t * 4.f;
        float y = t * 8.f;
        float z = t * 16.f;
        float d2;
        assert(zmp_pos_encode(&box, x, y, z, &q) == ZMP_OK);
        assert(zmp_pos_decode(&box, &q, &p) == ZMP_OK);
        d2 = (p.x - x) * (p.x - x) + (p.y - y) * (p.y - y) + (p.z - z) * (p.z - z);
        assert(d2 <= lim2);
    }
    assert(zmp_pos_encode(&flat, 2.f, 3.f, 4.f, &q) == ZMP_OK);
    assert(zmp_pos_decode(&flat, &q, &p) == ZMP_OK);
    assert(!(p.x < 2.f) && !(p.x > 2.f));
    assert(!(p.y < 3.f) && !(p.y > 3.f));
    assert(!(p.z < 4.f) && !(p.z > 4.f));
    assert(zmp_pos_encode(&box, -0.01f, 0.f, 0.f, &q) == ZMP_ERR_RANGE);
    assert(zmp_pos_encode(0, 0.f, 0.f, 0.f, &q) == ZMP_ERR_NULL);
    assert(zmp_pos_decode(&box, 0, &p) == ZMP_ERR_NULL);
    assert(zmp_pos_decode(&box, (struct zmp_qpos *)raw, (struct zmp_vec3 *)raw) ==
           ZMP_ERR_ALIAS);
    memcpy(&bad, &bits, sizeof bad);
    assert(zmp_pos_encode(&box, bad, 0.f, 0.f, &q) == ZMP_ERR_RANGE);
    box.max_z = -1.f;
    assert(zmp_pos_encode(&box, 0.f, 0.f, 0.f, &q) == ZMP_ERR_RANGE);
}

static void fill_grid(uint32_t *idx, size_t *count)
{
    uint32_t y;
    uint32_t x;
    uint32_t t = 0;
    for (y = 0; y < 64u; y++) {
        for (x = 0; x < 32u; x++) {
            uint32_t i0 = y * 33u + x;
            idx[t++] = i0;
            idx[t++] = i0 + 1u;
            idx[t++] = i0 + 33u;
            idx[t++] = i0 + 1u;
            idx[t++] = i0 + 34u;
            idx[t++] = i0 + 33u;
        }
    }
    *count = t;
}

static void test_index(void)
{
    static uint32_t idx[12288];
    static uint32_t back[12288];
    static uint8_t comp[12288u * 5u];
    uint32_t seq[3] = {0u, 0u, 0u};
    uint32_t got[3];
    uint32_t one = 0;
    uint8_t enc[8];
    uint8_t under[1] = {0x01};
    uint8_t cut[1] = {0x80};
    uint8_t trail[2] = {0x00, 0x7f};
    size_t n = 0;
    size_t cn;
    size_t count = 0;
    size_t i;
    size_t raw;
    assert(zmp_index_encode(seq, 3, enc, sizeof enc, &n) == ZMP_OK);
    assert(n == 3u);
    assert(enc[0] == 0u && enc[1] == 1u && enc[2] == 1u);
    assert(zmp_index_decode(enc, n, got, 3, &count) == ZMP_OK);
    assert(count == 3u);
    assert(got[0] == 0u && got[1] == 0u && got[2] == 0u);
    mix(enc[0]);
    mix(enc[1]);
    mix(enc[2]);
    fill_grid(idx, &count);
    assert(count == 12288u);
    assert(zmp_index_encode(idx, count, comp, sizeof comp, &n) == ZMP_OK);
    raw = count * 4u;
    assert(n * 5u <= raw * 2u);
    assert(zmp_index_decode(comp, n, back, count, &count) == ZMP_OK);
    assert(count == 12288u);
    assert(memcmp(idx, back, 12288u * sizeof idx[0]) == 0);
    for (i = 0; i < n; i++) mix(comp[i]);
    mix(n);
    cn = n;
    assert(zmp_index_decode(under, 1, got, 1, &n) == ZMP_ERR_FORMAT);
    assert(zmp_index_decode(cut, 1, got, 1, &n) == ZMP_ERR_FORMAT);
    assert(zmp_index_decode(trail, 2, got, 1, &n) == ZMP_ERR_FORMAT);
    assert(cn > 1u && cn + 1u < sizeof comp);
    assert(zmp_index_decode(comp, cn - 1u, back, 12288u, &count) == ZMP_ERR_FORMAT);
    assert(zmp_index_decode(comp, cn + 1u, back, 12288u, &count) == ZMP_ERR_FORMAT);
    assert(zmp_index_encode(0, 1, enc, sizeof enc, &n) == ZMP_ERR_NULL);
    assert(zmp_index_encode(seq, 1, enc, sizeof enc, 0) == ZMP_ERR_NULL);
    assert(zmp_index_encode(seq, 3, (uint8_t *)seq, sizeof seq, &n) == ZMP_ERR_ALIAS);
    assert(zmp_index_decode(enc, 1, (uint32_t *)enc, 1, &n) == ZMP_ERR_ALIAS);
    assert(zmp_index_encode(&one, SIZE_MAX, enc, sizeof enc, &n) == ZMP_ERR_OVERFLOW);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_f32(uint8_t *p, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof bits);
    put_u32(p, bits);
}

static void test_stream(void)
{
    uint8_t buf[64];
    uint8_t over[5] = {0x80, 0x80, 0x80, 0x80, 0x10};
    uint8_t soft[2] = {0x80, 0x00};
    struct zmp_reader r;
    struct zmp_aabb box;
    struct zmp_vec3 pos;
    struct zmp_vec3 nrm;
    uint32_t idx[3];
    uint32_t vc = 0;
    uint32_t ic = 0;
    uint32_t v = 0;
    uint16_t u = 0;
    memset(buf, 0, sizeof buf);
    assert(zmp_reader_open(&r, over, 5) == ZMP_OK);
    assert(zmp_read_varint(&r, &v) == ZMP_ERR_FORMAT);
    assert(zmp_reader_open(&r, soft, 2) == ZMP_OK);
    assert(zmp_read_varint(&r, &v) == ZMP_ERR_FORMAT);
    assert(zmp_reader_open(&r, soft, 1) == ZMP_OK);
    assert(zmp_read_u16(&r, &u) == ZMP_ERR_FORMAT);
    assert(zmp_reader_open(&r, soft, 1) == ZMP_OK);
    assert(zmp_read_bits(&r, 0u, &v) == ZMP_ERR_RANGE);
    assert(zmp_read_bits(0, 8u, &v) == ZMP_ERR_NULL);
    assert(zmp_reader_open(0, soft, 1) == ZMP_ERR_NULL);
    put_u32(buf, (uint32_t)ZMP_MAGIC);
    put_u32(buf + 4, 1u);
    put_u32(buf + 8, 1u);
    put_f32(buf + 12, 0.f);
    put_f32(buf + 16, 0.f);
    put_f32(buf + 20, 0.f);
    put_f32(buf + 24, 1.f);
    put_f32(buf + 28, 1.f);
    put_f32(buf + 32, 1.f);
    assert(zmp_unpack(buf, 36, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_FORMAT);
    put_u32(buf + 8, 3u);
    buf[46] = 0x02;
    buf[47] = 0x00;
    buf[48] = 0x00;
    assert(zmp_unpack(buf, 49, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_RANGE);
    buf[46] = 0x00;
    assert(zmp_unpack(buf, 47, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_FORMAT);
    buf[46] = 0x80;
    assert(zmp_unpack(buf, 47, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_FORMAT);
    buf[46] = 0x00;
    buf[47] = 0x01;
    buf[48] = 0x01;
    buf[49] = 0x00;
    assert(zmp_unpack(buf, 50, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_FORMAT);
    buf[0] ^= 0x01;
    assert(zmp_unpack(buf, 49, &box, &pos, 1, &nrm, 1, idx, 3, &vc, &ic) ==
           ZMP_ERR_FORMAT);
    assert(vc == 0u && ic == 0u);
}

static void test_pack(void)
{
    struct zmp_aabb box = {-1.f, -1.f, -1.f, 1.f, 1.f, 1.f};
    struct zmp_vec3 pos[3] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {0.f, 1.f, 0.f}
    };
    struct zmp_vec3 nrm[3] = {
        {0.f, 0.f, 1.f}, {0.f, 0.f, 1.f}, {0.f, 0.f, 1.f}
    };
    struct zmp_vec3 op[3];
    struct zmp_vec3 on[3];
    struct zmp_aabb ob;
    uint32_t ix[3] = {0u, 1u, 2u};
    uint32_t oi[3];
    uint32_t vc = 0;
    uint32_t ic = 0;
    uint8_t dst[128];
    unsigned char blob[160];
    size_t n = 0;
    size_t packed;
    size_t bound;
    int i;
    assert(zmp_pack(&box, pos, nrm, 3, ix, 3, dst, sizeof dst, &n) == ZMP_OK);
    assert(n >= 36u);
    assert(dst[0] == 0x5a && dst[1] == 0x4d && dst[2] == 0x50 && dst[3] == 0x31);
    assert(zmp_unpack(dst, n, &ob, op, 3, on, 3, oi, 3, &vc, &ic) == ZMP_OK);
    assert(vc == 3u && ic == 3u);
    assert(oi[0] == 0u && oi[1] == 1u && oi[2] == 2u);
    for (i = 0; i < 3; i++) {
        float d2 = (op[i].x - pos[i].x) * (op[i].x - pos[i].x);
        d2 += (op[i].y - pos[i].y) * (op[i].y - pos[i].y);
        d2 += (op[i].z - pos[i].z) * (op[i].z - pos[i].z);
        assert(d2 <= (2.f / 65534.f) * (2.f / 65534.f));
        assert(on[i].z > 0.9f);
    }
    packed = n;
    mix(n);
    assert(zmp_pack(&box, pos, nrm, 3, ix, 3, dst, 8, &n) == ZMP_ERR_NOSPACE);
    assert(zmp_pack(&box, pos, nrm, 3, ix, 3, 0, 0, &n) == ZMP_ERR_NOSPACE);
    assert(zmp_pack(0, pos, nrm, 3, ix, 3, dst, sizeof dst, &n) == ZMP_ERR_NULL);
    assert(zmp_pack(&box, pos, nrm, 3, ix, 1, dst, sizeof dst, &n) == ZMP_ERR_RANGE);
    assert(zmp_pack(&box, (struct zmp_vec3 *)blob, nrm, 1, ix, 3, blob,
                    sizeof blob, &n) == ZMP_ERR_ALIAS);
    assert(zmp_unpack(0, 4, &ob, op, 3, on, 3, oi, 3, &vc, &ic) == ZMP_ERR_NULL);
    assert(zmp_unpack(dst, 36, &ob, op, 3, on, 3, oi, 3, 0, &ic) == ZMP_ERR_NULL);
    bound = zmp_pack_bound(0u, 0u);
    assert(bound == (size_t)ZMP_HEADER_BYTES);
    assert(zmp_pack_bound(3u, 3u) >= packed);
    mix(bound);
}

static void test_huge_box(void)
{
    struct zmp_aabb box = {-3e38f, -3e38f, -3e38f, 3e38f, 3e38f, 3e38f};
    struct zmp_vec3 p = {-3e38f, 0.f, 3e38f};
    struct zmp_vec3 normal = {3e38f, 3e38f, 0.f};
    struct zmp_aabb got;
    struct zmp_vec3 op, on;
    uint8_t dst[64];
    size_t n;
    uint32_t vc, ic;
    assert(zmp_pack(&box, &p, &normal, 1, 0, 0, dst, sizeof dst, &n) == ZMP_OK);
    assert(zmp_unpack(dst, n, &got, &op, 1, &on, 1, 0, 0, &vc, &ic) == ZMP_OK);
    assert(vc == 1 && ic == 0);
    assert(op.x == box.min_x && op.z == box.max_z);
    assert(op.y >= -5e33f && op.y <= 5e33f);
    assert(on.x > 0.7f && on.y > 0.7f);
}

static void test_alias(void)
{
    struct zmp_aabb box = {-1.f, -1.f, -1.f, 1.f, 1.f, 1.f};
    uint8_t before[sizeof box];
    uint32_t src[12] = {ZMP_MAGIC};
    uint32_t count = 42;
    size_t n = 7;
    memcpy(before, &box, sizeof box);
    assert(zmp_pack(&box, 0, 0, 0, 0, 0, (uint8_t *)&box, sizeof box, &n) ==
           ZMP_ERR_ALIAS);
    assert(n == 0 && memcmp(before, &box, sizeof box) == 0);
    n = 7;
    assert(zmp_pack(&box, 0, 0, 0, 0, 0, (uint8_t *)&n, sizeof n, &n) ==
           ZMP_ERR_ALIAS);
    assert(n == 7);
    assert(zmp_unpack((uint8_t *)src, sizeof src, &box, 0, 0, 0, 0, 0, 0,
                      src, &count) == ZMP_ERR_ALIAS);
    assert(src[0] == ZMP_MAGIC && count == 42);
    assert(zmp_unpack((uint8_t *)src, sizeof src, &box, 0, 0, 0, 0, 0, 0,
                      &count, &count) == ZMP_ERR_ALIAS);
    assert(count == 42);
}

int main(void)
{
    test_norm();
    test_pos();
    test_index();
    test_stream();
    test_pack();
    test_huge_box();
    test_alias();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
