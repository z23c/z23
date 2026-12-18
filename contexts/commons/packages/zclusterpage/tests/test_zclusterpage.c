/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

static bool tight_quantization(void)
{
    struct zcp_cluster in = {
        .bounds = {.triangles = 1}, .vertex_count = 3,
        .positions = {{0, 0, 0}, {1, 0, 0}, {0.0001f, 1, 0}},
        .normals = {{1, 0, 0}, {0, 0, -1}, {-1, -1, -1}},
        .indices = {0, 1, 2}
    };
    struct zcp_cluster out;
    uint8_t page[256];
    struct zcp_page_info info;
    double max_err = fabs((double)in.positions[2].x - (float)(7.0 / 65535));
    CHECK(zcp_page_encode(&in, 1, max_err, page, sizeof(page), &info) == ZCONTRACT_OK);
    CHECK(zcp_page_decode(page, info.page_bytes, &out, 1, &info) == ZCONTRACT_OK);
    CHECK(fabs((double)in.positions[2].x - out.positions[2].x) == max_err);
    CHECK(zcp_page_encode(&in, 1, nextafter(max_err, 0), page, sizeof(page), &info) ==
        ZCONTRACT_OUT_OF_RANGE);
    return true;
}

static bool request_next(struct scenario *s, unsigned id)
{
    uint64_t next = 0;
    CHECK(zcp_cache_request(&s->cache, id, 30) == ZGS_OK);
    CHECK(zcp_cache_next(&s->cache, &next) == ZGS_OK && next == id);
    return true;
}

static bool reject_admit(struct scenario *s)
{
    struct zcp_cache before;
    struct zcp_slot old_slots[PAGE_COUNT];
    memcpy(&before, &s->cache, sizeof(before));
    memcpy(old_slots, s->slots, sizeof(old_slots));
    uint64_t ids[PAGE_COUNT];
    size_t n = SIZE_MAX;
    const struct fixture_page *wrong = &s->pages[5];
    CHECK(zcp_cache_admit(&s->cache, 7, wrong->bytes, wrong->info.page_bytes, ids,
        PAGE_COUNT, &n) == ZGS_ERR_INVALID);
    CHECK(admit(s, 7, ids, &n) == ZGS_ERR_BUDGET);
    CHECK(n == SIZE_MAX && memcmp(&before, &s->cache, sizeof(before)) == 0);
    CHECK(memcmp(old_slots, s->slots, sizeof(old_slots)) == 0);
    return true;
}

static bool variable_budget(struct scenario *s)
{
    struct zcp_cache *c = &s->cache;
    s->catalog[5].page.uncompressed_vram_bytes = 2 * s->page_vram;
    s->catalog[6].page.uncompressed_vram_bytes = 2 * s->page_vram;
    CHECK(zcp_cache_init(c, s->slots, s->catalog, PAGE_COUNT, &s->edge, 1,
        4 * s->page_vram) == ZGS_OK);
    CHECK(load_page(s, 1, 1, 0));
    CHECK(load_page(s, 2, 10, 0));
    CHECK(load_page(s, 4, 10, 0));
    CHECK(load_page(s, 3, 10, 0));
    CHECK(request_next(s, 7));
    CHECK(reject_admit(s) && zcp_cache_cancel(c, 7) == ZGS_OK);
    CHECK(request_next(s, 6));
    uint64_t ids[PAGE_COUNT];
    size_t n = 0;
    CHECK(admit(s, 6, ids, &n) == ZGS_OK);
    CHECK(n == 2 && ids[0] == 4 && ids[1] == 2);
    CHECK(zcp_cache_evict(c, 3) == ZGS_ERR_STATE && invariant(s));
    CHECK(zcp_cache_complete(c, 6, false) == ZGS_OK && invariant(s));
    CHECK(zcp_cache_evict(c, 3) == ZGS_OK && invariant(s));
    return true;
}

static bool invalid_topology(const struct scenario *s)
{
    struct fixture_page bad = s->pages[0];
    /* First cluster, after the schema, count, frame and 64 seven-byte vertices. */
    size_t first_index = ZCONTRACT_SCHEMA_BYTES + 4 + 56 + 64 * 7;
    bad.bytes[first_index] = bad.bytes[first_index + 1];
    size_t trailer = bad.info.page_bytes - 8;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    CHECK(zcontract_digest_update(&digest, bad.bytes, trailer) == ZCONTRACT_OK);
    uint64_t checksum = zcontract_digest_finish(&digest);
    for (unsigned i = 0; i < 8; ++i) bad.bytes[trailer + i] = (uint8_t)(checksum >> (8 * i));
    struct zcp_page_info info;
    CHECK(zcp_page_inspect(bad.bytes, bad.info.page_bytes, &info) == ZCONTRACT_CORRUPT);
    return true;
}

int main(void)
{
    struct scenario s = {0};
    if (!run_scenarios(&s) || !tight_quantization() || !invalid_topology(&s) ||
        !variable_budget(&s)) return 1;
    uint64_t golden = zcontract_digest_finish(&s.digest);
    if (golden != UINT64_C(0xcff2c3f0a38f2515)) {
        fprintf(stderr, "Unexpected page digest %016" PRIx64 "\n", golden);
        return 1;
    }
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
