/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zfontatlas/zfontatlas.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t mix_u32(uint64_t h, uint32_t v)
{
    uint8_t b[4];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    return zfa_fnv64(h, b, 4);
}

static double ref_signed(const uint8_t *bin, int w, int h, int x, int y)
{
    int ink = bin[y * w + x] >= 128;
    double best = 1.0e300;
    int any = 0;
    for (int j = 0; j < h; j++) {
        for (int i = 0; i < w; i++) {
            double dx;
            double dy;
            double d2;
            if ((bin[j * w + i] >= 128) == ink)
                continue;
            dx = (double)i - (double)x;
            dy = (double)j - (double)y;
            d2 = dx * dx + dy * dy;
            if (d2 < best)
                best = d2;
            any = 1;
        }
    }
    if (!any)
        return ink ? -1.0e150 : 1.0e150;
    return ink ? -sqrt(best) : sqrt(best);
}

static void check_distances(const uint8_t *bin, int w, int h, double spread)
{
    double dist[21 * 21];
    double scratch[21 * 21 + 3 * 21 + 1];
    int iv[21];
    uint8_t sdf[21 * 21];
    uint32_t nd = zfa_sdf_scratch_doubles((uint32_t)w, (uint32_t)h);
    uint32_t ni = zfa_sdf_scratch_ints((uint32_t)w, (uint32_t)h);
    int rc = zfa_sdf_map(bin, (uint32_t)w, (uint32_t)h, 128u, spread, dist, sdf,
                         scratch, nd, iv, ni);
    assert(rc == ZFA_OK);
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            double got = dist[y * w + x];
            double exp = ref_signed(bin, w, h, x, y);
            assert(fabs(got - exp) < 1.0e-6);
        }
    }
}

static void paint_circle(uint8_t *p, int n, int cx, int cy, int r2)
{
    for (int y = 0; y < n; y++) {
        for (int x = 0; x < n; x++) {
            int dx = x - cx;
            int dy = y - cy;
            p[y * n + x] = (dx * dx + dy * dy <= r2) ? 255 : 0;
        }
    }
}

static void paint_box(uint8_t *p, int w, int h, int x0, int x1, int y0, int y1)
{
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            int on = x >= x0 && x < x1 && y >= y0 && y < y1;
            p[y * w + x] = on ? 255 : 0;
        }
    }
}

static uint32_t axis_gap(uint32_t a0, uint32_t a1, uint32_t b0, uint32_t b1)
{
    if (a1 <= b0)
        return b0 - a1;
    if (b1 <= a0)
        return a0 - b1;
    return 0;
}

static void check_clearance(const zfa_rect *r, uint32_t n, uint32_t aw,
                            uint32_t ah, uint32_t pad)
{
    for (uint32_t i = 0; i < n; i++) {
        uint64_t x1 = (uint64_t)r[i].x + r[i].w;
        uint64_t y1 = (uint64_t)r[i].y + r[i].h;
        assert(x1 <= aw && y1 <= ah);
        for (uint32_t j = i + 1; j < n; j++) {
            uint32_t gx = axis_gap(r[i].x, r[i].x + r[i].w, r[j].x, r[j].x + r[j].w);
            uint32_t gy = axis_gap(r[i].y, r[i].y + r[i].h, r[j].y, r[j].y + r[j].h);
            uint32_t gap = gx > gy ? gx : gy;
            assert(gx != 0 || gy != 0);
            assert(gap >= pad);
        }
    }
}

static void check_pack(uint64_t *hash)
{
    enum { N = 64, AW = 256, AH = 256, PAD = 2 };
    zfa_sprite sp[N];
    zfa_rect a[N];
    zfa_rect b[N];
    zfa_sky_node nodes[N + 1];
    zfa_pack_info info;
    zfa_pack_info again;
    uint64_t used = 0;
    double expect;
    zfa_sprite huge = { 9, 100, 100 };
    zfa_rect one;
    zfa_pack_info none;
    int rc;
    for (uint32_t i = 0; i < N; i++) {
        sp[i].id = i + 1u;
        sp[i].w = 3u + (i % 5u);
        sp[i].h = 2u + (i % 7u);
    }
    rc = zfa_skyline_pack(AW, AH, PAD, sp, N, a, nodes, N + 1, &info);
    assert(rc == ZFA_OK && info.placed == N);
    rc = zfa_skyline_pack(AW, AH, PAD, sp, N, b, nodes, N + 1, &again);
    assert(rc == ZFA_OK && memcmp(a, b, sizeof a) == 0);
    check_clearance(a, N, AW, AH, PAD);
    for (uint32_t i = 0; i < N; i++)
        used += (uint64_t)a[i].w * a[i].h;
    expect = (double)used / ((double)AW * (double)AH);
    assert(info.occupancy == expect);
    rc = zfa_skyline_pack(16, 16, 0, &huge, 1, &one, nodes, 2, &none);
    assert(rc == ZFA_ERR_NOSPACE && none.placed == 0 && none.occupancy == 0.0);
    assert(zfa_skyline_pack(8, 8, 0, 0, 0, 0, 0, 0, &none) == ZFA_OK);
    assert(zfa_skyline_pack(0, 8, 0, sp, 1, a, nodes, 2, &none) == ZFA_ERR_RANGE);
    assert(zfa_skyline_pack(8, 8, 0, 0, 1, a, nodes, 2, &none) == ZFA_ERR_NULL);
    for (uint32_t i = 0; i < N; i++) {
        *hash = mix_u32(*hash, a[i].x);
        *hash = mix_u32(*hash, a[i].y);
        *hash = mix_u32(*hash, a[i].w);
        *hash = mix_u32(*hash, a[i].h);
    }
}

static void font_init(zfa_font *font, zfa_metric *m, zfa_kern *k)
{
    m[0].cp = 32;
    m[0].advance = 2.f;
    m[1].cp = 65;
    m[1].advance = 4.f;
    m[2].cp = 66;
    m[2].advance = 4.f;
    m[3].cp = 86;
    m[3].advance = 4.f;
    m[4].cp = ZFA_REPLACEMENT_CP;
    m[4].advance = 4.f;
    k[0].left = 65;
    k[0].right = 86;
    k[0].dx = -2.f;
    k[1].left = 66;
    k[1].right = 65;
    k[1].dx = -1.f;
    font->metrics = m;
    font->metric_count = 5;
    font->kerns = k;
    font->kern_count = 2;
    font->replacement = ZFA_REPLACEMENT_CP;
}

static void check_lines(const zfa_line *lines, uint32_t n, float max_w)
{
    for (uint32_t i = 0; i < n; i++)
        assert(!(lines[i].width > max_w));
}

static void check_kern(const zfa_kern *kerns)
{
    float dx = 0.f;
    int rc = zfa_kern_lookup(kerns, 2, 65, 86, &dx);
    assert(rc == ZFA_OK && dx == -2.f);
    dx = 1.f;
    rc = zfa_kern_lookup(kerns, 2, 65, 65, &dx);
    assert(rc == ZFA_OK && dx == 0.f);
}

static void check_align(const zfa_font *font, zfa_glyph *glyphs, zfa_line *lines)
{
    zfa_bounds box;
    const uint8_t *av = (const uint8_t *)"AV";
    int rc = zfa_layout(font, av, 2, 20.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(box.lines == 1 && box.width == 6.f);
    assert(glyphs[0].x == 0.f && glyphs[1].x == 2.f);
    rc = zfa_layout(font, av, 2, 10.f, 8.f, ZFA_ALIGN_RIGHT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(glyphs[0].x == 4.f && glyphs[1].x == 6.f);
    rc = zfa_layout(font, av, 2, 10.f, 8.f, ZFA_ALIGN_CENTER, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(glyphs[0].x == 2.f && glyphs[1].x == 4.f);
}

static void check_wrap(const zfa_font *font, zfa_glyph *glyphs, zfa_line *lines)
{
    zfa_bounds box;
    const uint8_t *wrap = (const uint8_t *)"AV AV";
    const uint8_t *nl = (const uint8_t *)"AV\nB";
    int rc = zfa_layout(font, wrap, 5, 10.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(box.lines == 2 && box.width == 6.f);
    assert(box.height == 16.f);
    check_lines(lines, box.lines, 10.f);
    assert(lines[0].count == 2 && lines[1].count == 2);
    rc = zfa_layout(font, nl, 4, 20.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(box.lines == 2 && lines[1].y == 8.f);
    assert(lines[1].count == 1 && glyphs[lines[1].begin].cp == 66);
    rc = zfa_layout(font, (const uint8_t *)"A", 1, 3.f, 8.f, ZFA_ALIGN_LEFT,
                    glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_ERR_OVERFLOW);
    rc = zfa_layout(font, (const uint8_t *)"AV", 2, 4.f, 8.f, ZFA_ALIGN_LEFT,
                    glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK && box.lines == 2 && box.glyphs == 2 && box.width == 4.f);
    assert(lines[0].count == 1 && lines[1].count == 1);
    assert(glyphs[0].cp == 'A' && glyphs[1].cp == 'V');
    assert(glyphs[1].x == 0.f && glyphs[1].y == 8.f);
}

static void check_bad_text(const zfa_font *font, zfa_glyph *glyphs, zfa_line *lines)
{
    zfa_bounds box;
    const uint8_t *av = (const uint8_t *)"AV";
    const uint8_t *bad = (const uint8_t *)"\xff\xc2";
    int rc = zfa_layout(font, bad, 2, 20.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK && box.glyphs == 2);
    assert(glyphs[0].cp == ZFA_REPLACEMENT_CP);
    assert(glyphs[1].cp == ZFA_REPLACEMENT_CP);
    rc = zfa_layout(font, (const uint8_t *)"", 0, 10.f, 8.f, ZFA_ALIGN_LEFT,
                    glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_OK);
    assert(box.lines == 0 && box.width == 0.f);
    rc = zfa_layout(font, av, 2, 10.f, 8.f, ZFA_ALIGN_LEFT, 0, 0, lines, 8, &box);
    assert(rc == ZFA_ERR_OVERFLOW);
    rc = zfa_layout(0, av, 2, 10.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_ERR_NULL);
    rc = zfa_layout(font, av, 2, 0.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_ERR_RANGE);
}

static void check_shape(uint64_t *hash)
{
    zfa_metric metrics[5];
    zfa_kern kerns[2];
    zfa_font font;
    zfa_glyph glyphs[16];
    zfa_line lines[8];
    zfa_bounds box;
    const uint8_t *av = (const uint8_t *)"AV";
    int rc;
    font_init(&font, metrics, kerns);
    check_kern(kerns);
    check_align(&font, glyphs, lines);
    check_wrap(&font, glyphs, lines);
    check_bad_text(&font, glyphs, lines);
    metrics[1].cp = 10;
    rc = zfa_layout(&font, av, 2, 10.f, 8.f, ZFA_ALIGN_LEFT, glyphs, 16, lines, 8, &box);
    assert(rc == ZFA_ERR_STATE);
    *hash = mix_u32(*hash, box.glyphs);
}

static void check_utf8(void)
{
    uint32_t cp = 0;
    uint32_t adv = 0;
    const uint8_t cent[] = { 0xC2u, 0xA2u };
    const uint8_t snow[] = { 0xE2u, 0x98u, 0x83u };
    const uint8_t face[] = { 0xF0u, 0x9Fu, 0x98u, 0x80u };
    const uint8_t cut[] = { 0xC2u };
    const uint8_t surr[] = { 0xEDu, 0xA0u, 0x80u };
    assert(zfa_utf8_next(0, 0, 0, &cp, &adv) == ZFA_ERR_NULL);
    assert(zfa_utf8_next(cent, 2, 3, &cp, &adv) == ZFA_ERR_RANGE);
    assert(zfa_utf8_next(cent, 2, 2, &cp, &adv) == ZFA_OK && adv == 0);
    assert(zfa_utf8_next((const uint8_t *)"A", 1, 0, &cp, &adv) == ZFA_OK);
    assert(cp == 65 && adv == 1);
    assert(zfa_utf8_next(cent, 2, 0, &cp, &adv) == ZFA_OK && cp == 0xA2u && adv == 2);
    assert(zfa_utf8_next(snow, 3, 0, &cp, &adv) == ZFA_OK && cp == 0x2603u && adv == 3);
    assert(zfa_utf8_next(face, 4, 0, &cp, &adv) == ZFA_OK && cp == 0x1F600u && adv == 4);
    assert(zfa_utf8_next(cut, 1, 0, &cp, &adv) == ZFA_OK && cp == ZFA_REPLACEMENT_CP && adv == 1);
    assert(zfa_utf8_next(surr, 3, 0, &cp, &adv) == ZFA_OK && adv == 1);
}

static void check_sdf_guards(uint64_t *hash)
{
    uint8_t circle[21 * 21];
    uint8_t box[18 * 14];
    uint8_t img[16];
    uint8_t copy[16];
    uint8_t hard[16];
    uint8_t soft_sdf[16];
    uint8_t hard_sdf[16];
    double dist[21 * 21];
    double scratch[21 * 21 + 3 * 21 + 8];
    int iv[21];
    uint8_t sdf[21 * 21];
    uint32_t nd = zfa_sdf_scratch_doubles(21, 21);
    uint32_t ni = zfa_sdf_scratch_ints(21, 21);
    int rc;
    paint_circle(circle, 21, 10, 10, 36);
    check_distances(circle, 21, 21, 4.0);
    paint_box(box, 18, 14, 4, 14, 3, 10);
    check_distances(box, 18, 14, 3.0);
    rc = zfa_sdf_map(circle, 21, 21, 128u, 4.0, dist, sdf, scratch, nd, iv, ni);
    assert(rc == ZFA_OK);
    *hash = zfa_fnv64(*hash, sdf, 21u * 21u);
    memset(img, 0, sizeof img);
    rc = zfa_sdf_map(img, 4, 4, 128u, 2.0, dist, sdf, scratch, nd, iv, ni);
    assert(rc == ZFA_OK);
    for (int i = 0; i < 16; i++)
        assert(sdf[i] == 0);
    memset(img, 255, sizeof img);
    rc = zfa_sdf_map(img, 4, 4, 128u, 2.0, dist, sdf, scratch, nd, iv, ni);
    assert(rc == ZFA_OK);
    for (int i = 0; i < 16; i++)
        assert(sdf[i] == 255);
    for (uint8_t i = 0; i < 16; i++)
        img[i] = (uint8_t)(i * 17u);
    for (int i = 0; i < 16; i++)
        hard[i] = img[i] >= 128 ? 255 : 0;
    rc = zfa_sdf_map(img, 4, 4, 128u, 2.0, dist, soft_sdf, scratch, nd, iv, ni);
    assert(rc == ZFA_OK);
    rc = zfa_sdf_map(hard, 4, 4, 128u, 2.0, dist, hard_sdf, scratch, nd, iv, ni);
    assert(rc == ZFA_OK && memcmp(soft_sdf, hard_sdf, 16) == 0);
    memcpy(copy, img, 16);
    rc = zfa_sdf_map(copy, 4, 4, 128u, 2.0, dist, copy, scratch, nd, iv, ni);
    assert(rc == ZFA_OK && memcmp(copy, soft_sdf, 16) == 0);
    assert(zfa_sdf_map(0, 4, 4, 128u, 2.0, dist, sdf, scratch, nd, iv, ni) == ZFA_ERR_NULL);
    assert(zfa_sdf_map(img, 0, 4, 128u, 2.0, dist, sdf, scratch, nd, iv, ni) == ZFA_ERR_RANGE);
    assert(zfa_sdf_map(img, 4, 4, 128u, -1.0, dist, sdf, scratch, nd, iv, ni) == ZFA_ERR_RANGE);
    assert(zfa_sdf_map(img, 4, 4, 128u, 2.0, dist, sdf, scratch, 1, iv, ni) == ZFA_ERR_OVERFLOW);
    assert(zfa_sdf_map((const uint8_t *)iv, 4, 4, 128u, 2.0, dist, sdf,
                       scratch, nd, iv, ni) == ZFA_ERR_RANGE);
    assert(zfa_sdf_map(img, 4, 4, 128u, 2.0, dist, sdf,
                       scratch, nd, (int *)dist, ni) == ZFA_ERR_RANGE);
}

int main(void)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    check_sdf_guards(&hash);
    check_pack(&hash);
    check_utf8();
    check_shape(&hash);
    printf("%016" PRIx64 "\n", hash);
    return 0;
}
