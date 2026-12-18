/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_SCENARIO_H
#define ZCP_SCENARIO_H

#include "zclusterpage/zclusterpage.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { PAGE_COUNT = 7, CLUSTER_COUNT = 2, PAGE_CAP = 2048 };

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); return false; } \
} while (0)

struct fixture_page {
    uint8_t bytes[PAGE_CAP];
    struct zcp_page_info info;
};

struct scenario {
    struct fixture_page pages[PAGE_COUNT];
    struct zcp_page_spec catalog[PAGE_COUNT];
    struct zcp_slot slots[PAGE_COUNT];
    struct zcp_cache cache;
    struct zcontract_digest digest;
    size_t edge, page_vram;
    double ratio, position_error, normal_error;
};

static void fixture_mesh(struct zcp_cluster *c, unsigned id, unsigned part, float error, float parent)
{
    float origin = 2.0f * id + part;
    *c = (struct zcp_cluster){ .bounds = {
        .center = {origin + 0.5f, 0.5f, 0}, .radius = 1, .error = error,
        .triangles = 98, .page = id
    }, .parent_error = parent, .vertex_count = 64 };
    for (unsigned y = 0; y < 8; ++y) {
        for (unsigned x = 0; x < 8; ++x) {
            unsigned i = y * 8 + x;
            c->positions[i] = (struct zmsh_vec3){
                origin + (float)x / 7, (float)y / 7, (float)((x * y) % 5) / 31
            };
            c->normals[i] = (struct zmsh_vec3){
                (float)x - 3.5f, (float)y - 3.5f, (float)(i % 5) - 2.0f
            };
        }
    }
    uint8_t *p = c->indices;
    for (unsigned y = 0; y < 7; ++y) {
        for (unsigned x = 0; x < 7; ++x, p += 6) {
            uint8_t i = (uint8_t)(y * 8 + x);
            p[0] = i;
            p[1] = i + 1;
            p[2] = i + 8;
            p[3] = i + 1;
            p[4] = i + 9;
            p[5] = i + 8;
        }
    }
}

static double norm(struct zmsh_vec3 v)
{
    return sqrt((double)v.x * v.x + (double)v.y * v.y + (double)v.z * v.z);
}

static bool fidelity(struct scenario *s, const struct zcp_cluster *a, const struct zcp_cluster *b)
{
    CHECK(a->vertex_count == b->vertex_count && a->bounds.triangles == b->bounds.triangles);
    CHECK(a->bounds.page == b->bounds.page && a->bounds.error == b->bounds.error);
    CHECK(a->parent_error == b->parent_error && b->bounds.radius >= a->bounds.radius);
    CHECK(memcmp(a->indices, b->indices, 3u * a->bounds.triangles) == 0);
    double diag = sqrt(2.0 + (4.0 / 31) * (4.0 / 31));
    for (unsigned i = 0; i < a->vertex_count; ++i) {
        struct zmsh_vec3 p = a->positions[i], q = b->positions[i];
        double relative = norm((struct zmsh_vec3){p.x - q.x, p.y - q.y, p.z - q.z}) / diag;
        struct zmsh_vec3 n = a->normals[i], m = b->normals[i];
        double dot = (double)n.x * m.x + (double)n.y * m.y + (double)n.z * m.z;
        double deg = acos(fmin(1, dot / (norm(n) * norm(m)))) * (180 / acos(-1));
        CHECK(relative < 1e-3 && relative * diag <= 0.0006);
        CHECK(fabs(norm(m) - 1) < 1e-6 && deg < 2);
        s->position_error = fmax(s->position_error, relative);
        s->normal_error = fmax(s->normal_error, deg);
    }
    return true;
}

static bool codec_scenario(struct scenario *s)
{
    static const unsigned parents[] = {0, 1, 1, 2, 2, 3, 3};
    size_t raw = 0, packed = 0;
    zcontract_digest_init(&s->digest);
    for (unsigned i = 0; i < PAGE_COUNT; ++i) {
        struct zcp_cluster in[CLUSTER_COUNT], out[CLUSTER_COUNT];
        struct fixture_page *p = s->pages + i;
        float err = i == 0 ? 4 : (i < 3 ? 2 : 0);
        for (unsigned c = 0; c < CLUSTER_COUNT; ++c)
            fixture_mesh(in + c, i + 1, c, err, i < 3 ? 4 : 2);
        CHECK(zcp_page_encode(in, CLUSTER_COUNT, 0.0006, p->bytes,
            sizeof(p->bytes), &p->info) == ZCONTRACT_OK);
        struct zcp_page_info decoded;
        CHECK(zcp_page_decode(p->bytes, p->info.page_bytes, out, CLUSTER_COUNT, &decoded) ==
            ZCONTRACT_OK);
        CHECK(decoded.checksum == p->info.checksum && decoded.cluster_count == CLUSTER_COUNT);
        for (unsigned c = 0; c < CLUSTER_COUNT; ++c) CHECK(fidelity(s, in + c, out + c));
        CHECK(zcontract_digest_update(&s->digest, p->bytes, p->info.page_bytes) == ZCONTRACT_OK);
        CHECK(p->info.compression_ratio >= 2.5);
        raw += p->info.raw_bytes;
        packed += p->info.page_bytes;
        s->catalog[i].page = (struct zgs_page_desc){
            .page_id = i + 1, .parent_page_id = parents[i], .compressed_bytes = p->info.page_bytes,
            .uncompressed_vram_bytes = p->info.raw_bytes, .screen_error_metric = err,
            .pinned = i == 0
        };
        s->catalog[i].checksum = p->info.checksum;
    }
    s->catalog[6].extra_parents = 1;
    s->edge = 1;
    s->page_vram = s->pages[0].info.raw_bytes;
    s->ratio = (double)raw / packed;
    return true;
}

static bool page_invariant(const struct scenario *s, size_t i)
{
    const struct zcp_slot *slot = &s->slots[i];
    if (i == 0 || (slot->state != ZGS_PAGE_RESIDENT && slot->state != ZGS_PAGE_UPLOADING))
        return true;
    CHECK(s->slots[s->catalog[i].page.parent_page_id - 1].state == ZGS_PAGE_RESIDENT);
    CHECK(i != 6 || s->slots[s->edge].state == ZGS_PAGE_RESIDENT);
    return true;
}

static bool invariant(const struct scenario *s)
{
    size_t count = 0;
    uint64_t resident = 0, uploading = 0, raw = 0, packed = 0;
    for (size_t i = 0; i < PAGE_COUNT; ++i) {
        const struct zgs_page_desc *p = &s->catalog[i].page;
        enum zgs_page_state state = s->slots[i].state;
        if (state == ZGS_PAGE_UPLOADING) uploading += p->uncompressed_vram_bytes;
        if (state == ZGS_PAGE_RESIDENT) {
            ++count;
            resident += p->uncompressed_vram_bytes;
            packed += p->compressed_bytes;
            raw += s->pages[i].info.raw_bytes;
        }
        CHECK(page_invariant(s, i));
    }
    const struct zcp_telemetry *t = &s->cache.stats;
    CHECK(resident + uploading <= s->cache.page_budget_bytes);
    CHECK(count == t->resident_pages && resident == t->resident_bytes);
    CHECK(uploading == t->uploading_bytes && raw == t->raw_bytes && packed == t->compressed_bytes);
    CHECK(t->compression_ratio == (packed ? (double)raw / packed : 0));
    CHECK(s->slots[0].state == ZGS_PAGE_RESIDENT || count == 0);
    return true;
}

static enum zgs_status admit(struct scenario *s, unsigned id, uint64_t *evicted, size_t *n)
{
    const struct fixture_page *p = &s->pages[id - 1];
    return zcp_cache_admit(&s->cache, id, p->bytes, p->info.page_bytes, evicted, PAGE_COUNT, n);
}

static bool load_page(struct scenario *s, unsigned id, double sse, unsigned expected_victim)
{
    uint64_t next = 0, evicted[PAGE_COUNT];
    size_t n;
    CHECK(zcp_cache_request(&s->cache, id, sse) == ZGS_OK);
    CHECK(invariant(s));
    CHECK(zcp_cache_next(&s->cache, &next) == ZGS_OK && next == id);
    CHECK(admit(s, id, evicted, &n) == ZGS_OK);
    CHECK(n == (size_t)(expected_victim != 0));
    if (n) CHECK(evicted[0] == expected_victim);
    CHECK(invariant(s));
    CHECK(zcp_cache_complete(&s->cache, id, true) == ZGS_OK);
    CHECK(invariant(s));
    return true;
}

static bool cache_scenario(struct scenario *s)
{
    struct zcp_cache *c = &s->cache;
    CHECK(zcp_cache_init(c, s->slots, s->catalog, PAGE_COUNT, &s->edge, 1,
        4 * s->page_vram) == ZGS_OK);
    CHECK(zcp_cache_request(c, 4, 90) == ZGS_OK);
    uint64_t next = 0;
    CHECK(zcp_cache_next(c, &next) == ZGS_ERR_DEFERRED);
    CHECK(load_page(s, 1, 1, 0));
    CHECK(zcp_cache_unpin(c, 1) == ZGS_OK);
    CHECK(zcp_cache_evict(c, 1) == ZGS_ERR_STATE && invariant(s));
    CHECK(load_page(s, 2, 20, 0));
    CHECK(load_page(s, 4, 90, 0));
    CHECK(load_page(s, 5, 60, 0));
    CHECK(zcp_cache_evict(c, 2) == ZGS_ERR_STATE && invariant(s));
    CHECK(zcp_cache_request(c, 4, 1) == ZGS_OK && invariant(s));
    CHECK(zcp_cache_request(c, 5, 2) == ZGS_OK && invariant(s));
    CHECK(load_page(s, 3, 40, 4));
    CHECK(load_page(s, 6, 60, 5));
    CHECK(load_page(s, 7, 80, 6));
    CHECK(zcp_cache_pin(c, 7) == ZGS_OK);
    CHECK(zcp_cache_evict(c, 7) == ZGS_ERR_STATE && invariant(s));
    CHECK(zcp_cache_unpin(c, 7) == ZGS_OK);
    CHECK(c->stats.evictions == 3 && c->stats.cache_hits == 2 && c->stats.cache_misses == 8);
    return true;
}

static bool invalid_encode(const struct fixture_page *page)
{
    struct fixture_page bad = *page;
    struct zcp_cluster in;
    struct zcp_page_info info = {0};
    fixture_mesh(&in, 1, 0, 4, 4);
    CHECK(zcp_page_encode(nullptr, 1, 1, bad.bytes, PAGE_CAP, &info) == ZCONTRACT_INVALID_ARG);
    CHECK(zcp_page_encode(&in, 1, 1, (uint8_t *)&in, sizeof(in), &info) == ZCONTRACT_INVALID_ARG);
    in.positions[0].x = NAN;
    CHECK(zcp_page_encode(&in, 1, 1, bad.bytes, PAGE_CAP, &info) == ZCONTRACT_INVALID_ARG);
    in.positions[0].x = 2;
    in.bounds.radius = INFINITY;
    CHECK(zcp_page_encode(&in, 1, 1, bad.bytes, PAGE_CAP, &info) == ZCONTRACT_INVALID_ARG);
    in.bounds.radius = 1;
    in.indices[0] = 64;
    CHECK(zcp_page_encode(&in, 1, 1, bad.bytes, PAGE_CAP, &info) == ZCONTRACT_INVALID_ARG);
    in.indices[0] = in.indices[1];
    CHECK(zcp_page_encode(&in, 1, 1, bad.bytes, PAGE_CAP, &info) == ZCONTRACT_INVALID_ARG);
    CHECK(!info.page_bytes && memcmp(bad.bytes, page->bytes, PAGE_CAP) == 0);
    return true;
}

static bool invalid_decode(const struct fixture_page *page)
{
    struct fixture_page bad = *page;
    struct zcp_cluster out[CLUSTER_COUNT];
    struct zcp_page_info info = {0};
    memset(out, 0x44, sizeof(out));
    CHECK(zcp_page_decode(bad.bytes, bad.info.page_bytes - 1, out, CLUSTER_COUNT, &info) ==
        ZCONTRACT_CORRUPT);
    bad.bytes[bad.info.page_bytes / 2] ^= 1;
    CHECK(zcp_page_decode(bad.bytes, bad.info.page_bytes, out, CLUSTER_COUNT, &info) ==
        ZCONTRACT_CORRUPT);
    const uint8_t *bytes = (const uint8_t *)out;
    for (size_t i = 0; i < sizeof(out); ++i) CHECK(bytes[i] == 0x44);
    CHECK(info.page_bytes == 0);
    return true;
}

static bool invalid_cache(struct scenario *s)
{
    struct zcp_cache before;
    struct zcp_slot old_slots[PAGE_COUNT];
    memcpy(&before, &s->cache, sizeof(before));
    memcpy(old_slots, s->slots, sizeof(old_slots));
    CHECK(zcp_cache_init(&s->cache, s->slots, s->catalog, PAGE_COUNT, &s->edge, 1, 0) ==
        ZGS_ERR_BUDGET);
    CHECK(zcp_cache_request(&s->cache, 4, NAN) == ZGS_ERR_INVALID);
    CHECK(zcp_cache_request(nullptr, 4, 2) == ZGS_ERR_INVALID);
    CHECK(memcmp(&before, &s->cache, sizeof(before)) == 0);
    CHECK(memcmp(old_slots, s->slots, sizeof(old_slots)) == 0);
    return true;
}

static bool run_scenarios(struct scenario *s)
{
    return codec_scenario(s) && cache_scenario(s) &&
        invalid_encode(s->pages) && invalid_decode(s->pages) && invalid_cache(s);
}

#endif
