// SPDX-License-Identifier: Apache-2.0
// purpose: Independent geometry, determinism, accounting and UV checks.
#include "zatlas/zatlas.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 200, WORK = 8 * N };

static void geometry(const zatl_rect *input, const zatl_placement *out, zatl_stats s)
{
    bool seen[N] = {false};
    uint64_t area = 0, reserved = 0;
    for (size_t i = 0; i < N; ++i) {
        zatl_placement p = out[i];
        assert(p.id < N && !seen[p.id]);
        seen[p.id] = true;
        zatl_rect r = input[p.id];
        assert(p.w == (p.rotated_90 ? r.h : r.w));
        assert(p.h == (p.rotated_90 ? r.w : r.h));
        assert(p.page_index == 0 && p.x >= 2 && p.y >= 2);
        assert(p.x <= 1022 - p.w && p.y <= 1022 - p.h);
        area += r.w * r.h;
        reserved += (r.w + 4) * (r.h + 4);
        for (size_t j = 0; j < i; ++j) {
            zatl_placement q = out[j];
            assert(p.x + p.w + 4 <= q.x || q.x + q.w + 4 <= p.x ||
                   p.y + p.h + 4 <= q.y || q.y + q.h + 4 <= p.y);
        }
    }
    assert(s.pages == 1 && s.chart_px == area);
    assert(s.gutter_px == reserved - area && s.free_px == 1048576 - reserved);
    assert(s.wasted_px == 1048576 - area && s.occupancy == area / 1048576.0);
    assert(s.occupancy >= 0.75);
}

static void qualify(void)
{
    zatl_config c = {1024, 1024, 2, 1, true};
    zatl_rect input[N], shuffled[N];
    zatl_placement a[N], b[N];
    zatl_space scratch[WORK];
    zatl_stats s;
    for (uint32_t i = 0; i < N; ++i) {
        input[i] = (zatl_rect){i, 32 + i * 23 % 65, 32 + i * 43 % 67};
        shuffled[(i * 73 + 19) % N] = input[i];
    }
    assert(zatl_pack(c, input, N, a, N, scratch, WORK, &s) == ZATL_OK);
    geometry(input, a, s);
    assert(zatl_pack(c, shuffled, N, b, N, scratch, WORK, &s) == ZATL_OK);
    assert(memcmp(a, b, sizeof a) == 0);
    assert(zatl_digest(a, N) == zatl_digest(b, N));
    assert(zatl_digest(a, N) == UINT64_C(0xb7174278694eb9cc));
    printf("200 charts, occupancy %.4f%%, digest %016" PRIx64 "\n",
           100 * s.occupancy, zatl_digest(a, N));
}

static void transforms(void)
{
    zatl_config c = {128, 64, 2, 1, true};
    zatl_placement p = {4, 8, 16, 40, 24, 0, 0};
    zatl_transform t;
    for (unsigned i = 0; i < 400; ++i) {
        p.rotated_90 = i % 2;
        bool inset = (i / 2) % 2;
        assert(zatl_make_transform(c, &p, inset, &t));
        double d = inset ? 0.5 : 0;
        zatl_uv corner = zatl_forward(t, (zatl_uv){0, 0});
        assert(corner.u * 128 == (p.rotated_90 ? 48 - d : 8 + d));
        assert(corner.v * 64 == 16 + d);
        zatl_uv point = {(i / 4) / 99.0, (i / 4 * 37 % 100) / 99.0};
        zatl_uv result = zatl_inverse(t, zatl_forward(t, point));
        assert(fabs(result.u - point.u) < 1e-6 && fabs(result.v - point.v) < 1e-6);
    }
    p.w = 1;
    assert(!zatl_make_transform(c, &p, true, &t));
    assert(zatl_make_transform(c, &p, false, &t));
    p.x = UINT32_MAX;
    assert(!zatl_make_transform(c, &p, false, &t));
}

static void pages(void)
{
    zatl_config c = {64, 32, 0, 1, false};
    zatl_rect r[] = {{1, 32, 64}, {2, 32, 64}};
    zatl_placement out[2];
    zatl_space scratch[4];
    zatl_stats s;
    assert(zatl_pack(c, r, 1, out, 2, scratch, 4, &s) == ZATL_NO_SPACE);
    c.allow_rotation = true;
    assert(zatl_pack(c, r, 2, out, 2, scratch, 4, &s) == ZATL_NO_SPACE);
    c.max_pages = 2;
    assert(zatl_pack(c, r, 2, out, 2, scratch, 4, &s) == ZATL_OK);
    assert(out[0].id == 2 && out[0].page_index == 0 && out[1].page_index == 1);
    assert(out[0].rotated_90 && out[0].w == 64 && out[0].h == 32);
    assert(s.pages == 2 && s.occupancy == 1 && !s.wasted_px);
}

static void backfill(void)
{
    zatl_config c = {64, 64, 0, 2, false};
    zatl_rect r[] = {{1, 16, 48}, {2, 48, 48}, {3, 48, 48}};
    zatl_placement out[3];
    zatl_space scratch[8];
    zatl_stats s;
    assert(zatl_pack(c, r, 3, out, 3, scratch, 8, &s) == ZATL_OK);
    assert(out[0].id == 3 && out[1].id == 2 && out[2].id == 1);
    assert(out[1].page_index == 1 && out[2].page_index == 0);
    assert(out[2].x == 48 && out[2].y == 0 && !out[2].rotated_90);
}

static void invalid(void)
{
    zatl_config c = {64, 64, 2, 1, false};
    zatl_rect r[] = {{1, 8, 8}, {1, 7, 7}};
    zatl_placement out[2];
    zatl_space scratch[4];
    zatl_stats s = {.pages = 99};
    assert(zatl_pack(c, r, 2, out, 2, scratch, 4, &s) == ZATL_INVALID);
    assert(zatl_pack(c, r, 1, out, 0, scratch, 4, &s) == ZATL_INVALID);
    assert(zatl_pack(c, r, 1, out, 2, scratch, 1, &s) == ZATL_SCRATCH_FULL);
    assert(zatl_pack(c, NULL, 1, out, 2, scratch, 4, &s) == ZATL_INVALID);
    r[0].w = 0;
    assert(zatl_pack(c, r, 1, out, 2, scratch, 4, &s) == ZATL_INVALID);
    r[0].w = UINT32_MAX;
    assert(zatl_pack(c, r, 1, out, 2, scratch, 4, &s) == ZATL_NO_SPACE);
    c.atlas_w = 63;
    assert(zatl_pack(c, r, 1, out, 2, scratch, 4, &s) == ZATL_INVALID);
    assert(s.pages == 99);
}

int main(void)
{
    invalid();
    pages();
    backfill();
    transforms();
    qualify();
    return 0;
}
