/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack2d/zpack2d.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

/* FNV-1a over little-endian 32-bit field values, independent of struct padding. */
static uint64_t mix(uint64_t hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= value & 255u;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

static uint64_t digest(uint64_t hash, struct zp2_rect_out r)
{
    const uint32_t fields[] = {r.id, r.x, r.y, r.w, r.h, r.rotated, r.packed,
                               r.u0 * 65536, r.v0 * 65536, r.u1 * 65536, r.v1 * 65536};
    for (unsigned i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        hash = mix(hash, fields[i]);
    return hash;
}

static void check_sprite(struct zp2_rect_in src, struct zp2_rect_out r, struct zp2_cfg cfg)
{
    assert(r.packed && r.id == src.id);
    assert(r.w == (r.rotated ? src.h : src.w));
    assert(r.h == (r.rotated ? src.w : src.h));
    assert(r.u0 == (float)r.x / cfg.atlas_w);
    assert(r.v0 == (float)r.y / cfg.atlas_h);
    assert(r.u1 == (float)(r.x + r.w) / cfg.atlas_w);
    assert(r.v1 == (float)(r.y + r.h) / cfg.atlas_h);
}

static uint64_t glyphs(void)
{
    struct zp2_rect_in in[64];
    struct zp2_rect_out out[64];
    struct zp2_stats stats;
    struct zp2_cfg cfg = {128, 128, 1, true};
    uint64_t total = 0;
    for (unsigned i = 0; i < 64; ++i) {
        in[i] = (struct zp2_rect_in){1000 - i, 10 + i % 8, 10 + i / 8};
        total += in[i].w * in[i].h;
    }
    bool ok;
    assert(zp2_pack(&cfg, in, 64, out, &stats));
    assert(zp2_verify_disjoint(128, 128, 1, out, 64, &ok) && ok);
    assert(stats.packed_count == 64 && !stats.failed_count);
    assert(stats.atlas_area == 16384 && stats.used_area == total);
    assert(stats.occupancy == (float)total / 16384 && stats.occupancy > 0.70f);
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 64; ++i) {
        check_sprite(in[i], out[i], cfg);
        hash = digest(hash, out[i]);
        for (unsigned j = 0; j < i; ++j) {
            struct zp2_rect_out a = out[i], b = out[j];
            assert(a.x + a.w < b.x || b.x + b.w < a.x ||
                   a.y + a.h < b.y || b.y + b.h < a.y);
        }
    }
    return hash;
}

static void rotation_and_partial(void)
{
    const struct zp2_rect_in in[] = {{1, 3, 12}, {2, 33, 33}, {3, 3, 3}};
    struct zp2_cfg cfg = {16, 3, 1, false};
    struct zp2_rect_out out[3];
    struct zp2_stats s;
    bool ok;
    assert(zp2_pack(&cfg, in, 3, out, &s));
    assert(!out[0].packed && !out[1].packed && out[2].packed);
    cfg.allow_rotate = true;
    assert(zp2_pack(&cfg, in, 3, out, &s));
    assert(out[0].rotated && out[0].w == 12 && out[0].h == 3);
    assert(out[1].id == 2 && !out[1].packed && !out[1].w && !out[1].u1);
    assert(out[2].packed && out[2].x == 13 && out[2].u1 == 1 && out[2].v1 == 1);
    assert(s.used_area == 45 && s.packed_count == 2 && s.failed_count == 1);
    assert(zp2_verify_disjoint(16, 3, 1, out, 3, &ok) && ok);
}

static void bad_layouts(void)
{
    bool ok;
    struct zp2_rect_out out[3] = {
        {.w = 12, .h = 3, .packed = true}, {0},
        {.x = 13, .w = 3, .h = 3, .packed = true}
    };
    assert(zp2_verify_disjoint(16, 3, 2, out, 3, &ok) && !ok);
    out[2].x = 11;
    assert(zp2_verify_disjoint(16, 3, 0, out, 3, &ok) && !ok);
    out[2].x = UINT16_MAX;
    assert(zp2_verify_disjoint(UINT16_MAX, 3, 0, out, 3, &ok) && !ok);
    out[2].w = 0;
    assert(zp2_verify_disjoint(UINT16_MAX, 3, 0, out, 3, &ok) && !ok);
}

static void powers(void)
{
    const struct zp2_rect_in in[] = {{1, 8, 4}, {2, 8, 4}};
    uint16_t w, h;
    assert(zp2_min_pow2_atlas(in, 2, 0, false, 16, &w, &h));
    assert(w == 8 && h == 8);
    assert(zp2_min_pow2_atlas(in, 2, 1, false, 16, &w, &h));
    assert(w == 8 && h == 16);
    assert(!zp2_min_pow2_atlas(in, 2, 1, false, 15, &w, &h));
    assert(!w && !h);
    const struct zp2_rect_in large = {0, 32768, 1};
    assert(zp2_min_pow2_atlas(&large, 1, UINT16_MAX, true, UINT16_MAX, &w, &h));
    assert(w == 1 && h == 32768);
}

static void limits(void)
{
    struct zp2_rect_in in[512];
    struct zp2_rect_out out[512];
    struct zp2_stats s;
    struct zp2_cfg cfg = {513, 1, 0, false};
    for (unsigned i = 0; i < 512; ++i)
        in[i] = (struct zp2_rect_in){i, 1, 1};
    assert(zp2_pack(&cfg, in, 512, out, &s));
    assert(s.packed_count == 512 && out[511].x == 511);
    bool ok;
    assert(zp2_verify_disjoint(513, 1, 0, out, 512, &ok) && ok);
    cfg = (struct zp2_cfg){UINT16_MAX, UINT16_MAX, UINT16_MAX, true};
    in[1] = (struct zp2_rect_in){0, UINT16_MAX, UINT16_MAX};
    assert(zp2_pack(&cfg, in, 2, out, &s));
    assert(s.used_area == UINT64_C(4294836225) && s.occupancy == 1);
    assert(out[1].packed && !out[0].packed);
}

static void invalid(void)
{
    struct zp2_cfg cfg = {4, 4, 0, false};
    struct zp2_rect_in in = {1, 1, 1};
    struct zp2_rect_out r = {.packed = true};
    struct zp2_stats s = {.used_area = 4};
    assert(!zp2_pack(NULL, &in, 1, &r, &s));
    assert(!r.packed && !s.used_area);
    assert(!zp2_pack(&cfg, NULL, 1, &r, &s));
    assert(!zp2_pack(&cfg, &in, 1, NULL, &s));
    assert(!zp2_pack(&cfg, &in, 1, &r, NULL));
    assert(!zp2_pack(&cfg, &in, 0, &r, &s));
    assert(!zp2_pack(&cfg, &in, 513, &r, &s));
    cfg.atlas_w = 0;
    assert(!zp2_pack(&cfg, &in, 1, &r, &s));
    cfg.atlas_w = 4;
    in.h = 0;
    assert(!zp2_pack(&cfg, &in, 1, &r, &s));
}

static void invalid_queries(void)
{
    bool ok = true;
    struct zp2_rect_out r = {0};
    uint16_t w = 4, h = 4;
    struct zp2_rect_in in = {1, 1, 1};
    assert(!zp2_verify_disjoint(1, 1, 0, NULL, 1, &ok));
    assert(!ok);
    assert(!zp2_verify_disjoint(1, 1, 0, &r, 1, NULL));
    assert(!zp2_verify_disjoint(1, 0, 0, &r, 1, &ok));
    assert(!zp2_verify_disjoint(1, 1, 0, &r, 513, &ok));
    assert(!zp2_min_pow2_atlas(NULL, 1, 0, false, 4, &w, &h));
    assert(!w && !h);
    assert(!zp2_min_pow2_atlas(&in, 1, 0, false, 0, &w, &h));
    assert(!zp2_min_pow2_atlas(&in, 1, 0, false, 4, NULL, &h));
    assert(!zp2_min_pow2_atlas(&in, 1, 0, false, 4, &w, &w));
}

int main(void)
{
    rotation_and_partial();
    bad_layouts();
    powers();
    limits();
    invalid();
    invalid_queries();
    uint64_t hash = glyphs();
    assert(hash == UINT64_C(0x3650a38b622cba18));
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
