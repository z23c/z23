// SPDX-License-Identifier: Apache-2.0
#include "zvtex/zvtex.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

static void fallback(void)
{
    zvtx_cache c;
    size_t pages[42];
    zvtx_slot slots[4];
    zvtx_config config = {2, 2, 2, 2, 2};
    assert(zvtx_init(&c, config, pages, 42, slots, 4));
    zvtx_tile fine = {1, 0, 3, 2}, parent = {1, 1, 1, 1};
    zvtx_mapping m = zvtx_resolve_indirection(&c, fine, 1);
    assert(m.valid && m.resident_mip == 2 && m.phys_x == 1 && !m.phys_y);
    assert(zvtx_publish(&c, parent, 2));
    m = zvtx_resolve_indirection(&c, fine, 3);
    assert(m.valid && m.resident_mip == 1);
    zvtx_mapping target = zvtx_target(&c, fine);
    assert(zvtx_publish(&c, fine, 4));
    m = zvtx_resolve_indirection(&c, fine, 4);
    assert(m.valid && !m.resident_mip && m.phys_x == target.phys_x &&
           m.phys_y == target.phys_y);
    zvtx_request scratch[2], out[2];
    assert(zvtx_plan(&c, 5, &parent, 1, scratch, 2, out, 2) == 0);
    assert(zvtx_publish(&c, (zvtx_tile){0, 0, 2, 2}, 6));
    assert(zvtx_resolve_indirection(&c, fine, 7).resident_mip == 1);
    assert(zvtx_digest(&c) == UINT64_C(0xe9c80634b4f2baa4));
    printf("fallback digest %016" PRIx64 "\n", zvtx_digest(&c));
}

static zvtx_tile request(unsigned i)
{
    return (zvtx_tile){0, i / 32, i % 8, (i % 32) / 8};
}

static void feedback(void)
{
    zvtx_cache c;
    size_t pages[341];
    zvtx_slot slots[81];
    zvtx_config config = {1, 4, 9, 9, 37};
    assert(zvtx_init(&c, config, pages, 341, slots, 81));
    static zvtx_tile raw[4096];
    size_t n = 0;
    for (unsigned i = 0; i < 64; ++i)
        for (unsigned j = 0; j < 1 + 2 * i; ++j)
            raw[n++] = request(i);
    assert(n == 4096);
    zvtx_request scratch[64], out[64];
    assert(zvtx_plan(&c, 1, raw, n, scratch, 64, out, 64) == 37);
    config.max_uploads_per_frame = 64;
    for (unsigned i = 0; i < 37; ++i)
        assert(out[i].count == 127 - 2 * i);
    assert(zvtx_init(&c, config, pages, 341, slots, 81));
    assert(zvtx_plan(&c, 1, raw, n, scratch, 64, out, 64) == 64);
    for (unsigned i = 0; i < 64; ++i) {
        zvtx_tile t = request(63 - i);
        assert(out[i].count == 127 - 2 * i);
        assert(out[i].tile.mip == t.mip && out[i].tile.tx == t.tx &&
               out[i].tile.ty == t.ty);
    }
    zvtx_tile ties[] = {request(9), request(9), request(35), request(32)};
    assert(zvtx_plan(&c, 2, ties, 4, scratch, 64, out, 2) == 2);
    assert(out[0].tile.tx == 0 && out[1].tile.tx == 3);
}

static void check_links(const zvtx_cache *c, size_t expected)
{
    size_t seen = 0;
    assert(c->pages[0] == 1 && c->slots[0].tile.mip == 3);
    for (size_t i = 0; i < c->page_count; ++i) {
        if (!c->pages[i])
            continue;
        assert(c->pages[i] <= c->slot_count);
        zvtx_slot s = c->slots[c->pages[i] - 1];
        assert(s.valid);
        if (i)
            assert(!s.tile.mip && i == 21 + s.tile.ty * 8 + s.tile.tx);
        ++seen;
    }
    assert(seen == expected);
    for (size_t i = 1; i < c->slot_count; ++i) {
        zvtx_slot s = c->slots[i];
        if (s.valid)
            assert(c->pages[21 + s.tile.ty * 8 + s.tile.tx] == i + 1);
    }
}

static void pressure(void)
{
    zvtx_cache c;
    size_t pages[85];
    zvtx_slot slots[8];
    assert(zvtx_init(&c, (zvtx_config){1, 3, 4, 2, 7}, pages, 85, slots, 8));
    for (unsigned i = 0; i < 16; ++i) {
        assert(zvtx_publish(&c, request(i), i + 1));
        check_links(&c, i < 7 ? i + 2 : 8);
        if (i >= 7)
            assert(zvtx_resolve_indirection(&c, request(i - 7), i + 1).resident_mip == 3);
    }
}

static void batch(void)
{
    zvtx_cache c;
    size_t pages[85];
    zvtx_slot slots[4];
    assert(zvtx_init(&c, (zvtx_config){1, 3, 2, 2, 3}, pages, 85, slots, 4));
    for (unsigned i = 0; i < 3; ++i)
        assert(zvtx_publish(&c, request(i), 1));
    for (unsigned i = 0; i < 3; ++i)
        assert(zvtx_resolve_indirection(&c, request(i), 2).valid);
    for (unsigned i = 3; i < 6; ++i)
        assert(zvtx_publish(&c, request(i), 2));
    for (unsigned i = 3; i < 6; ++i)
        assert(zvtx_resolve_indirection(&c, request(i), 2).resident_mip == 0);
}

static void invalid(void)
{
    zvtx_cache c;
    size_t pages[85];
    zvtx_slot slots[2];
    zvtx_config config = {1, 3, 0, 1, 1};
    assert(!zvtx_init(&c, config, pages, 85, slots, 2));
    config.phys_slots_x = 2;
    assert(!zvtx_init(&c, config, pages, 84, slots, 2));
    assert(!zvtx_init(&c, config, (size_t *)slots, 85, slots, 2));
    assert(zvtx_init(&c, config, pages, 85, slots, 2));
    uint64_t before = zvtx_digest(&c);
    zvtx_tile bad[] = {{0, 4, 0, 0}, {0, 1, 4, 0}, {0, 0, 0, 8}, {1, 0, 0, 0}};
    for (size_t i = 0; i < 4; ++i) {
        assert(!zvtx_resolve_indirection(&c, bad[i], 1).valid);
        assert(!zvtx_publish(&c, bad[i], 1));
    }
    zvtx_request scratch[2], out[1];
    zvtx_tile raw[] = {request(1), request(2)};
    assert(zvtx_plan(&c, 1, raw, 2, scratch, 1, out, 1) == SIZE_MAX);
    assert(zvtx_plan(&c, 1, raw, 2, scratch, 2, scratch + 1, 1) == SIZE_MAX);
    assert(zvtx_plan(&c, 1, raw, 2, (zvtx_request *)pages, 2, out, 1) == SIZE_MAX);
    raw[1] = bad[0];
    assert(zvtx_plan(&c, 1, raw, 2, scratch, 2, out, 1) == SIZE_MAX);
    assert(zvtx_digest(&c) == before);
}

int main(void)
{
    fallback();
    feedback();
    pressure();
    batch();
    invalid();
    puts("zvtex passed");
    return 0;
}
