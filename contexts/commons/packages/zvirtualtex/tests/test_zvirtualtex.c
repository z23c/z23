/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvirtualtex/zvirtualtex.h>

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdio.h>

typedef struct {
    zvt_atlas atlas;
    zvt_page_table tables[2];
    zvt_slot slots[8];
    uint32_t hash[16], entries[2][96];
} fixture;

static void setup(fixture *f, uint32_t columns, uint32_t rows, uint32_t gutter)
{
    assert(zvt_atlas_init(&f->atlas, columns, rows, 4, gutter, f->slots, 8, f->hash, 16));
    for (uint32_t id = 0; id < 2; id++)
        assert(zvt_page_table_init(&f->tables[id], id, 23, 17, 4, f->entries[id], 96));
}

static uint32_t install(fixture *f, zvt_tile tile, bool pin)
{
    zvt_upload_cmd cmd;
    assert(zvt_plan_upload(&f->atlas, f->tables, 2, tile, pin, &cmd));
    assert(zvt_apply_upload(&f->atlas, f->tables, 2, &cmd));
    assert(zvt_atlas_find(&f->atlas, tile) == cmd.slot);
    assert(!zvt_apply_upload(&f->atlas, f->tables, 2, &cmd));
    return cmd.slot;
}

static zvt_tile root(const fixture *f, uint32_t id)
{
    return (zvt_tile){id, f->tables[id].mip_count - 1, 0, 0};
}

static uint32_t page(const fixture *f, zvt_tile tile)
{
    uint32_t value;
    assert(zvt_page_read(&f->tables[tile.tex_id], tile, &value));
    return value;
}

static uint32_t expected_page(const fixture *f, uint32_t slot)
{
    const zvt_slot *s = &f->slots[slot];
    uint8_t flags = ZVT_PAGE_VALID | (s->pinned ? ZVT_PAGE_PINNED : 0);
    return zvt_page_pack((uint8_t)(slot % f->atlas.columns), (uint8_t)(slot / f->atlas.columns),
                         (uint8_t)s->tile.mip, flags);
}

static void verify_page(const fixture *f, zvt_tile tile)
{
    uint32_t value = page(f, tile);
    for (; tile.mip < f->tables[tile.tex_id].mip_count; tile.mip++) {
        uint32_t slot = zvt_atlas_find(&f->atlas, tile);
        if (slot != ZVT_NO_SLOT) {
            assert(value == expected_page(f, slot));
            return;
        }
        tile.x /= 2;
        tile.y /= 2;
    }
    assert(value == 0);
}

static void verify_table(const fixture *f, uint32_t id)
{
    const zvt_page_table *t = &f->tables[id];
    for (uint32_t mip = 0; mip < t->mip_count; mip++) {
        zvt_level l = t->levels[mip];
        for (uint32_t y = 0; y < l.rows; y++)
            for (uint32_t x = 0; x < l.columns; x++)
                verify_page(f, (zvt_tile){id, mip, x, y});
    }
}

static void verify_atlas(const fixture *f)
{
    for (uint32_t slot = 0; slot < f->atlas.used; slot++)
        assert(zvt_atlas_find(&f->atlas, f->slots[slot].tile) == slot);
    verify_table(f, 0);
    verify_table(f, 1);
}

static void lru_and_fallback(void)
{
    fixture f;
    setup(&f, 2, 2, 1);
    assert(install(&f, root(&f, 0), true) == 0);
    zvt_tile parent = {0, 1, 1, 0}, child = {0, 0, 2, 0}, sibling = {0, 0, 3, 1};
    zvt_tile pinned = {0, 2, 0, 0}, next = {0, 0, 0, 0}, last = {0, 0, 5, 4};
    assert(install(&f, child, false) == 1);
    assert(install(&f, parent, false) == 2);
    assert(install(&f, pinned, true) == 3);
    assert(page(&f, child) == expected_page(&f, 1));
    assert(page(&f, sibling) == expected_page(&f, 2));

    zvt_upload_cmd stale;
    assert(zvt_plan_upload(&f.atlas, f.tables, 2, next, false, &stale) && stale.slot == 1);
    assert(zvt_atlas_touch(&f.atlas, 1));
    assert(!zvt_apply_upload(&f.atlas, f.tables, 2, &stale));
    assert(install(&f, next, false) == 2);
    assert(zvt_atlas_find(&f.atlas, parent) == ZVT_NO_SLOT);
    assert(page(&f, sibling) == expected_page(&f, 3));
    assert(page(&f, child) == expected_page(&f, 1));
    assert(install(&f, last, false) == 1);
    assert(page(&f, child) == expected_page(&f, 3));
    verify_atlas(&f);
}

static void dirty_rectangles(void)
{
    fixture f;
    setup(&f, 2, 1, 0);
    install(&f, root(&f, 0), true);
    zvt_rect rect;
    assert(zvt_page_dirty(&f.tables[0], 0, &rect) && rect.x0 == 0 && rect.y0 == 0 &&
           rect.x1 == 6 && rect.y1 == 5);
    for (uint32_t mip = 0; mip < f.tables[0].mip_count; mip++)
        assert(zvt_page_clear_dirty(&f.tables[0], mip));
    install(&f, (zvt_tile){0, 1, 2, 2}, false);
    assert(zvt_page_dirty(&f.tables[0], 0, &rect) && rect.x0 == 4 && rect.y0 == 4 &&
           rect.x1 == 6 && rect.y1 == 5);
    assert(!zvt_page_dirty(&f.tables[0], 2, &rect));
    assert(!zvt_page_dirty(&f.tables[1], 0, &rect));
    install(&f, (zvt_tile){0, 0, 0, 1}, false);
    assert(zvt_page_dirty(&f.tables[0], 0, &rect) && rect.x0 == 0 && rect.y0 == 1 &&
           rect.x1 == 6 && rect.y1 == 5);
    verify_atlas(&f);
}

static void assert_uv(float actual, float expected)
{
    assert(fabsf(actual - expected) < 1e-6f);
}

static void sampler(void)
{
    fixture f;
    setup(&f, 2, 2, 1);
    install(&f, root(&f, 0), true);
    install(&f, (zvt_tile){0, 1, 1, 0}, false);
    install(&f, (zvt_tile){0, 0, 2, 0}, false);
    zvt_sample s;
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 12.0f / 23, 3.0f / 17, &s));
    assert(s.slot == 1 && s.resident_mip == 1);
    assert_uv(s.u, 9.0f / 12);
    assert_uv(s.v, 2.5f / 12);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 8.0f / 23, 0, &s));
    assert(s.slot == 2 && s.resident_mip == 0);
    assert_uv(s.u, 1.0f / 12);
    assert_uv(s.v, 7.0f / 12);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, -10, 2, &s));
    assert(s.slot == 0 && s.resident_mip == root(&f, 0).mip);
    assert_uv(s.u, 1.0f / 12);
    assert_uv(s.v, (1 + 17.0f / 32) / 12);

    setup(&f, 2, 1, 0);
    install(&f, root(&f, 0), true);
    install(&f, (zvt_tile){0, 0, 2, 0}, false);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 8.0f / 23, 0, &s));
    assert_uv(s.u, 4.5f / 8);
    assert_uv(s.v, 0.5f / 4);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 11.99f / 23, 3.99f / 17, &s));
    assert_uv(s.u, 7.5f / 8);
    assert_uv(s.v, 3.5f / 4);
}

static void float_page_boundary(void)
{
    fixture f;
    zvt_sample s;
    assert(zvt_atlas_init(&f.atlas, 2, 1, 1, 1, f.slots, 8, f.hash, 16));
    assert(zvt_page_table_init(&f.tables[0], 0, 10, 1, 1, f.entries[0], 96));
    install(&f, root(&f, 0), true);
    install(&f, (zvt_tile){0, 0, 7, 0}, false);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 0.7f, 0, &s) && s.slot == 1);
    assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 0.6999999f, 0, &s) && s.slot == 0);
}

/* Sample a linear world-space ramp stored at mip texel centers, including gutters. */
static float ramp(const fixture *f, zvt_sample sample)
{
    uint32_t stride = f->atlas.tile_size + 2 * f->atlas.gutter;
    zvt_tile resident = f->slots[sample.slot].tile;
    float position = sample.u * (f->atlas.columns * stride) -
                     (sample.slot % f->atlas.columns) * stride - f->atlas.gutter;
    return (position + resident.x * f->atlas.tile_size) * (UINT32_C(1) << resident.mip);
}

static void seam_parity(void)
{
    fixture f;
    setup(&f, 4, 1, 1);
    install(&f, root(&f, 0), true);
    install(&f, (zvt_tile){0, 1, 1, 0}, false);
    install(&f, (zvt_tile){0, 0, 2, 0}, false);
    for (int i = -8; i <= 8; i++) {
        float px = 12.0f + (float)i / 16;
        zvt_sample s;
        assert(zvt_sample_virtual(&f.atlas, &f.tables[0], 0, px / 23, 0, &s));
        assert(s.resident_mip == (i >= 0 ? 1u : 0u));
        assert(fabsf(ramp(&f, s) - px) < 2e-6f);
    }
}

static void feedback_convergence(void)
{
    fixture f;
    setup(&f, 4, 1, 1);
    install(&f, root(&f, 0), true);
    zvt_tile raw[] = {{0, 0, 0, 1}, {0, 1, 1, 1}, {0, 0, 3, 0}, {0, 0, 0, 1},
                      {0, 0, 3, 0}, {0, 1, 1, 1}, {0, 0, 0, 1}, {0, 0, 100, 1},
                      {1, 0, 0, 0}, {99, 0, 0, 0}};
    zvt_request scratch[10];
    zvt_upload_cmd commands[2];
    const size_t expected[] = {2, 1, 0};
    for (size_t frame = 0; frame < 3; frame++) {
        size_t written;
        assert(zvt_feedback(&f.atlas, f.tables, 2, raw, 10, scratch, 10, commands, 2, 2, &written));
        assert(written == expected[frame]);
        if (frame == 0) {
            assert(commands[0].tile.mip == 0 && commands[0].tile.y == 1);
            assert(commands[1].tile.mip == 1);
            assert(zvt_atlas_find(&f.atlas, raw[0]) == ZVT_NO_SLOT);
            assert(!zvt_apply_upload(&f.atlas, f.tables, 2, &commands[1]));
        }
        for (size_t i = 0; i < written; i++)
            assert(zvt_apply_upload(&f.atlas, f.tables, 2, &commands[i]));
    }
    verify_atlas(&f);
}

static void feedback_evictions(void)
{
    fixture f;
    setup(&f, 4, 1, 1);
    install(&f, root(&f, 0), true);
    install(&f, root(&f, 1), true);
    zvt_tile first = {0, 0, 1, 1}, second = {0, 0, 1, 2};
    install(&f, first, false);
    install(&f, second, false);
    zvt_tile raw[3] = {{1, 0, 1, 2}, {1, 0, 1, 1}, {1, 0, 0, 0}};
    zvt_request scratch[3];
    zvt_upload_cmd commands[3];
    size_t written;
    assert(zvt_feedback(&f.atlas, f.tables, 2, raw, 3, scratch, 3, commands, 3, 3, &written));
    assert(written == 2 && commands[0].has_eviction && commands[1].has_eviction);
    assert(commands[0].slot == 2 && commands[1].slot == 3);
    assert(commands[0].tile.y == 0 && commands[1].tile.y == 1);
    for (size_t i = 0; i < written; i++)
        assert(zvt_apply_upload(&f.atlas, f.tables, 2, &commands[i]));
    assert(zvt_atlas_find(&f.atlas, first) == ZVT_NO_SLOT);
    assert(zvt_atlas_find(&f.atlas, second) == ZVT_NO_SLOT);
    verify_atlas(&f);
}

static void streaming_churn(void)
{
    fixture f;
    setup(&f, 4, 2, 1);
    install(&f, root(&f, 0), true);
    install(&f, root(&f, 1), true);
    uint32_t rng = 19;
    for (uint32_t i = 0; i < 1024; i++) {
        rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
        uint32_t id = rng >> 31;
        uint32_t mip = (rng >> 16) % (f.tables[id].mip_count - 1);
        zvt_level l = f.tables[id].levels[mip];
        zvt_tile tile = {id, mip, (rng >> 8) % l.columns, rng % l.rows};
        uint32_t slot = zvt_atlas_find(&f.atlas, tile);
        if (slot == ZVT_NO_SLOT)
            install(&f, tile, false);
        else
            assert(zvt_atlas_touch(&f.atlas, slot));
        verify_atlas(&f);
    }
    assert(zvt_atlas_find(&f.atlas, root(&f, 0)) == 0);
    assert(zvt_atlas_find(&f.atlas, root(&f, 1)) == 1);
}

static void invalid_geometry(void)
{
    zvt_atlas atlas;
    zvt_slot slot;
    zvt_page_table table;
    uint32_t hash[2], words[2];
    assert(zvt_atlas_hash_count(256, 256) == 131072);
    assert(!zvt_atlas_hash_count(257, 1));
    assert(!zvt_atlas_init(&atlas, 1, 1, 3, 0, &slot, 1, hash, 2));
    assert(!zvt_atlas_init(&atlas, 1, 1, 4, 5, &slot, 1, hash, 2));
    assert(!zvt_atlas_init(&atlas, 1, 1, 4, 0, &slot, 1, hash, 1));
    assert(zvt_page_table_count(ZVT_MAX_EXTENT, ZVT_MAX_EXTENT, 128) == 1398108);
    assert(!zvt_page_table_count(ZVT_MAX_EXTENT + 1, 1, 128));
    assert(!zvt_page_table_count(0, 1, 128));
    assert(!zvt_page_table_count(1, 1, 0));
    assert(!zvt_page_table_init(&table, 0, 2, 2, 4, words, 1));
    assert(zvt_page_pack(0x12, 0x34, 0x56, 0x78) == UINT32_C(0x78563412));
}

static void invalid_transitions(void)
{
    fixture f;
    setup(&f, 1, 1, 0);
    zvt_sample s;
    zvt_upload_cmd cmd;
    zvt_tile fine = {0, 0, 0, 0};
    assert(!zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 0, 0, &s));
    assert(!zvt_plan_upload(&f.atlas, f.tables, 2, fine, false, &cmd));
    assert(!zvt_plan_upload(&f.atlas, f.tables, 2, root(&f, 0), false, &cmd));
    install(&f, root(&f, 0), true);
    assert(!zvt_plan_upload(&f.atlas, f.tables, 2, root(&f, 1), true, &cmd));
    assert(!zvt_plan_upload(&f.atlas, f.tables, 2, fine, false, &cmd));
    cmd = (zvt_upload_cmd){.tile = fine, .has_eviction = true, .evicted = root(&f, 0)};
    assert(!zvt_apply_upload(&f.atlas, f.tables, 2, &cmd));
    assert(!zvt_atlas_touch(&f.atlas, ZVT_NO_SLOT));
    assert(!zvt_sample_virtual(&f.atlas, &f.tables[0], 0, NAN, 0, &s));
    assert(!zvt_sample_virtual(&f.atlas, &f.tables[0], 0, 0, INFINITY, &s));
    assert(!zvt_sample_virtual(&f.atlas, &f.tables[0], UINT32_MAX, 0, 0, &s));
    size_t written = 1;
    assert(!zvt_feedback(&f.atlas, f.tables, 2, &fine, 1, NULL, 0, &cmd, 1, 1, &written));
    assert(written == 0);
    zvt_request scratch;
    assert(zvt_feedback(&f.atlas, f.tables, 2, &fine, 1, &scratch, 1, &cmd, 1, 1, &written));
    assert(written == 0);
    verify_atlas(&f);
}

static void foreign_atlas(void)
{
    fixture a, b;
    setup(&a, 2, 1, 0);
    setup(&b, 2, 1, 0);
    install(&a, root(&a, 0), true);
    zvt_tile fine = {0, 0, 0, 0};
    zvt_upload_cmd command;
    zvt_sample sample;
    assert(!zvt_plan_upload(&b.atlas, a.tables, 2, fine, false, &command));
    assert(!zvt_plan_upload(&b.atlas, a.tables, 2, root(&a, 0), true, &command));
    assert(!zvt_sample_virtual(&b.atlas, &a.tables[0], 0, 0, 0, &sample));
}

int main(void)
{
    lru_and_fallback();
    dirty_rectangles();
    sampler();
    float_page_boundary();
    seam_parity();
    feedback_convergence();
    feedback_evictions();
    streaming_churn();
    invalid_geometry();
    invalid_transitions();
    foreign_atlas();
    puts("zvirtualtex tests passed");
    return 0;
}
