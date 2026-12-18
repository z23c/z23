/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zworldgen/zworldgen.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int fail(const char *msg)
{
    fprintf(stderr, "zworldgen test: %s\n", msg);
    return 1;
}

static int test_edge_pair(uint32_t seed, int32_t cx, int32_t cy, int size)
{
    static int16_t a[128 * 128];
    static int16_t b[128 * 128];
    static int16_t again[128 * 128];
    if (!zterrain_generate_chunk(seed, cx, cy, size, 5, a)) return fail("gen a");
    if (!zterrain_generate_chunk(seed, cx + 1, cy, size, 5, b)) return fail("gen b");
    if (!zterrain_generate_chunk(seed, cx, cy, size, 5, again)) return fail("gen again");
    for (int y = 0; y < size; y++) {
        if (a[y * size + (size - 1)] != b[y * size]) return fail("x edge");
        if (a[y * size + (size - 1)] != again[y * size + (size - 1)]) return fail("det x");
    }
    if (!zterrain_generate_chunk(seed, cx, cy + 1, size, 5, b)) return fail("gen up");
    for (int x = 0; x < size; x++) {
        if (a[(size - 1) * size + x] != b[x]) return fail("y edge");
    }
    for (int i = 0; i < size * size; i++) {
        if (a[i] != again[i]) return fail("determinism");
    }
    return 0;
}

static int test_biomes(void)
{
    if (zterrain_biome_at(-8000) != ZTERRAIN_WATER) return fail("water");
    if (zterrain_biome_at(-3000) != ZTERRAIN_BEACH) return fail("beach");
    if (zterrain_biome_at(0) != ZTERRAIN_GRASS) return fail("grass");
    if (zterrain_biome_at(4000) != ZTERRAIN_FOREST) return fail("forest");
    if (zterrain_biome_at(9000) != ZTERRAIN_ROCK) return fail("rock");
    if (zterrain_biome_at(20000) != ZTERRAIN_SNOW) return fail("snow");
    return 0;
}

static int test_summary(void)
{
    static int16_t grid[8 * 8];
    char json[512];
    if (!zterrain_generate_chunk(7u, 1, 2, 8, 4, grid)) return fail("sum gen");
    size_t n = zterrain_chunk_summary(7u, 1, 2, 8, 4, grid, json, sizeof json);
    if (n == 0) return fail("json empty");
    if (!strstr(json, "\"WATER\":") || !strstr(json, "\"SNOW\":")) return fail("json");
    if (zterrain_chunk_summary(7u, 1, 2, 8, 4, grid, json, 8) != 0) return fail("json cap");
    char shortb[48];
    memset(shortb, 'Z', sizeof shortb);
    if (zterrain_chunk_summary(7u, 1, 2, 8, 4, grid, shortb, sizeof shortb) != 0)
        return fail("json short");
    for (size_t i = 0; i < sizeof shortb; i++) {
        if (shortb[i] != 'Z') return fail("json untouched");
    }
    return 0;
}

static int test_terrain(void)
{
    if (test_edge_pair(42u, 3, -2, 8)) return 1;
    if (test_edge_pair(99u, -5, 4, 17)) return 1;
    if (test_edge_pair(1u, 0, 0, 2)) return 1;
    static int16_t h[4];
    if (zterrain_generate_chunk(1u, 0, 0, 1, 1, h)) return fail("size");
    if (zterrain_generate_chunk(1u, 0, 0, 8, 0, h)) return fail("octaves");
    if (zterrain_generate_chunk(1u, 0, 0, 8, 1, NULL)) return fail("null heights");
    if (test_biomes() || test_summary()) return 1;
    return 0;
}

static int test_world(void)
{
    struct zworld_pos p = {1000000, -4, 7, 1024.f + 3.5f, -0.25f, 10.f};
    if (!zworld_pos_normalize(&p)) return fail("normalize");
    if (p.sector_x != 1000001 || p.local_x != 3.5f) return fail("sector x");
    if (p.sector_y != -5 || p.local_y != 1023.75f) return fail("sector y");
    if (p.sector_z != 7 || p.local_z != 10.f) return fail("sector z");
    struct zworld_pos q = {1000000, -4, 7, 0.f, 0.f, 10.f};
    float dx, dy, dz;
    if (!zworld_pos_delta(&p, &q, &dx, &dy, &dz)) return fail("delta");
    if (dx != 1027.5f || dy != -0.25f || dz != 0.f) return fail("precision");
    struct zworld_pos overflow = {2147483647, 0, 0, 2048.f, 0.f, 0.f};
    if (zworld_pos_normalize(&overflow)) return fail("overflow");
    struct zworld_pos bad = {0, 0, 0, NAN, 0.f, 0.f};
    if (zworld_pos_normalize(&bad)) return fail("nan local");
    if (zworld_pos_delta(NULL, &q, &dx, &dy, &dz)) return fail("null delta");
    return 0;
}

static int test_world_edges(void)
{
    struct zworld_pos tiny = {4, 1, 2, -0x1p-16f, 0.f, 0.f};
    if (!zworld_pos_normalize(&tiny)) return fail("tiny");
    if (tiny.sector_x != 4 || tiny.local_x != 0.f) return fail("tiny carry");
    if (tiny.sector_y != 1 || tiny.local_y != 0.f || tiny.sector_z != 2) return fail("tiny yz");
    struct zworld_pos partial = {4, 8, INT32_MAX, -0x1p-16f, 3.f, 1024.f};
    struct zworld_pos partial_copy = partial;
    if (zworld_pos_normalize(&partial)) return fail("later axis");
    if (memcmp(&partial, &partial_copy, sizeof partial) != 0) return fail("partial write");
    struct zworld_pos hi = {INT32_MAX, 0, INT32_MIN, 0.f, 0.f, 0.f};
    struct zworld_pos lo = {INT32_MIN, 0, INT32_MAX, 0.f, 0.f, 0.f};
    float dx, dy, dz;
    double span = ((double)INT32_MAX - (double)INT32_MIN) * 1024.0;
    if (!zworld_pos_delta(&hi, &lo, &dx, &dy, &dz)) return fail("extreme delta");
    if (dx != (float)span || dy != 0.f || dz != (float)(-span)) return fail("extreme value");
    return 0;
}

/* 2^41 / 1024 = 2^31 sectors. That step must land inside int32, and one
 * more sector past either end must fail closed without writing. */
static int expect_axis(int32_t sector, float local, int32_t es, float el, const char *msg)
{
    if (sector != es || local != el) return fail(msg);
    return 0;
}

static int test_world_span(void)
{
    struct zworld_pos from_min = {INT32_MIN, 3, -8, 0x1p41f, 1.5f, 2.5f};
    if (!zworld_pos_normalize(&from_min)) return fail("min span");
    if (expect_axis(from_min.sector_x, from_min.local_x, 0, 0.f, "min span x")) return 1;
    if (expect_axis(from_min.sector_y, from_min.local_y, 3, 1.5f, "min span y")) return 1;
    if (expect_axis(from_min.sector_z, from_min.local_z, -8, 2.5f, "min span z")) return 1;

    struct zworld_pos from_max = {INT32_MAX, -2, 9, -0x1p41f, 4.f, 5.f};
    if (!zworld_pos_normalize(&from_max)) return fail("max span");
    if (expect_axis(from_max.sector_x, from_max.local_x, -1, 0.f, "max span x")) return 1;
    if (expect_axis(from_max.sector_y, from_max.local_y, -2, 4.f, "max span y")) return 1;
    if (expect_axis(from_max.sector_z, from_max.local_z, 9, 5.f, "max span z")) return 1;

    struct zworld_pos span_over = {INT32_MAX, 0, 0, 0x1p41f, 0.f, 0.f};
    struct zworld_pos span_over_copy = span_over;
    if (zworld_pos_normalize(&span_over)) return fail("span overflow");
    if (memcmp(&span_over, &span_over_copy, sizeof span_over) != 0) return fail("span overflow write");
    struct zworld_pos q_over = {0, 0, 0, 0x1p44f, 0.f, 0.f};
    if (zworld_pos_normalize(&q_over)) return fail("quotient bound");
    return 0;
}

static int rect_overlap(struct zprocgen_rect a, struct zprocgen_rect b)
{
    if (a.x + a.w <= b.x || b.x + b.w <= a.x) return 0;
    if (a.y + a.h <= b.y || b.y + b.h <= a.y) return 0;
    return 1;
}

static int rect_touch(struct zprocgen_rect a, struct zprocgen_rect b)
{
    if (a.x + a.w < b.x || b.x + b.w < a.x) return 0;
    if (a.y + a.h < b.y || b.y + b.h < a.y) return 0;
    return 1;
}

static struct zprocgen_rect node_rect(const struct zprocgen_rect *rooms, uint32_t nr,
                                      const struct zprocgen_rect *roads, uint32_t i)
{
    if (i < nr) return rooms[i];
    return roads[i - nr];
}

static int rooms_connected(const struct zprocgen_rect *rooms, uint32_t nr,
                           const struct zprocgen_rect *roads, uint32_t nd)
{
    if (nr == 0 || nr + nd > 2048u) return 0;
    uint8_t seen[2048];
    uint32_t queue[2048];
    for (uint32_t i = 0; i < nr + nd; i++) seen[i] = 0;
    queue[0] = 0;
    seen[0] = 1;
    uint32_t qe = 1;
    uint32_t found = 1;
    for (uint32_t qs = 0; qs < qe; qs++) {
        struct zprocgen_rect ru = node_rect(rooms, nr, roads, queue[qs]);
        for (uint32_t v = 0; v < nr + nd; v++) {
            if (seen[v]) continue;
            if (!rect_touch(ru, node_rect(rooms, nr, roads, v))) continue;
            seen[v] = 1;
            queue[qe++] = v;
            if (v < nr) found++;
        }
    }
    return found == nr;
}

static int rooms_disjoint(const struct zprocgen_rect *rooms, uint32_t n, int32_t width, int32_t height)
{
    for (uint32_t i = 0; i < n; i++) {
        if (rooms[i].w <= 0 || rooms[i].h <= 0) return 0;
        if (rooms[i].x < 0 || rooms[i].y < 0) return 0;
        if (rooms[i].x + rooms[i].w > width || rooms[i].y + rooms[i].h > height) return 0;
        for (uint32_t j = i + 1u; j < n; j++) {
            if (rect_overlap(rooms[i], rooms[j])) return 0;
        }
    }
    return 1;
}

static int test_procgen(void)
{
    struct zprocgen_rect rooms[256];
    struct zprocgen_rect roads[1024];
    struct zprocgen_layout_out out = {rooms, 256, 0, roads, 1024, 0};
    if (!zprocgen_layout_generate(1234u, 80, 60, &out)) return fail("layout");
    if (out.room_count < 2u || out.road_count < 2u) return fail("counts");
    if (!rooms_disjoint(rooms, out.room_count, 80, 60)) return fail("overlap");
    if (!rooms_connected(rooms, out.room_count, roads, out.road_count)) return fail("connect");
    struct zprocgen_rect rooms2[256];
    struct zprocgen_rect roads2[1024];
    struct zprocgen_layout_out again = {rooms2, 256, 0, roads2, 1024, 0};
    if (!zprocgen_layout_generate(1234u, 80, 60, &again)) return fail("layout2");
    if (again.room_count != out.room_count) return fail("room det");
    if (memcmp(rooms, rooms2, sizeof(rooms[0]) * out.room_count) != 0) return fail("room bytes");
    if (zprocgen_layout_generate(1u, 0, 40, &out)) return fail("width");
    if (zprocgen_layout_generate(1u, 40, -5, &out)) return fail("height");
    if (zprocgen_layout_generate(1u, 40, 40, NULL)) return fail("null layout");
    out.room_cap = 0;
    if (zprocgen_layout_generate(1u, 40, 40, &out)) return fail("cap");
    return 0;
}

enum { ZPARTICLE_N = 100000 };

static float g_px[ZPARTICLE_N], g_py[ZPARTICLE_N], g_pz[ZPARTICLE_N];
static float g_vx[ZPARTICLE_N], g_vy[ZPARTICLE_N], g_vz[ZPARTICLE_N];
static float g_life[ZPARTICLE_N], g_maxl[ZPARTICLE_N];
static uint8_t g_kind[ZPARTICLE_N];
static uint32_t g_rgba[ZPARTICLE_N];

static int bind_bench(struct zparticle_soa *pool)
{
    pool->pos_x = g_px;
    pool->pos_y = g_py;
    pool->pos_z = g_pz;
    pool->vel_x = g_vx;
    pool->vel_y = g_vy;
    pool->vel_z = g_vz;
    pool->life_ms = g_life;
    pool->max_life_ms = g_maxl;
    pool->kind = g_kind;
    pool->rgba = g_rgba;
    pool->capacity = ZPARTICLE_N;
    pool->count = 0;
    return zparticle_bind(pool) ? 0 : fail("bind");
}

static int spawn_bench(struct zparticle_soa *pool)
{
    for (uint32_t i = 0; i < ZPARTICLE_N; i++) {
        float life = (i & 1u) ? 1000.f : 10.f;
        if (!zparticle_spawn(pool, 0.f, 1.f, 2.f, 0.f, 3.f, 0.f, life, life, 1u, 0xFFFFFFFFu))
            return fail("spawn");
    }
    if (zparticle_spawn(pool, 0.f, 0.f, 0.f, 0.f, 0.f, 0.f, 1.f, 1.f, 1u, 0u)) return fail("full");
    return 0;
}

static int test_particles(void)
{
    struct zparticle_soa pool;
    if (bind_bench(&pool) || spawn_bench(&pool)) return 1;
    uint32_t expired = 0;
    clock_t t0 = clock();
    if (!zparticle_step(&pool, 20.f, -9.8f, 0.1f, &expired)) return fail("step");
    clock_t t1 = clock();
    long us = (long)((t1 - t0) * 1000000L / CLOCKS_PER_SEC);
    if (expired != 50000u || pool.count != 50000u) return fail("expiry");
    printf("zparticle bench count=100000 expired=%u us=%ld\n", expired, us);
    pool.count = 0;
    if (zparticle_spawn(&pool, NAN, 0.f, 0.f, 0.f, 0.f, 0.f, 5.f, 5.f, 1u, 0u)) return fail("nan spawn");
    if (zparticle_spawn(&pool, 0.f, 0.f, 0.f, 0.f, 0.f, INFINITY, 5.f, 5.f, 1u, 0u)) return fail("inf spawn");
    if (pool.count != 0u) return fail("rejected count");
    if (!zparticle_spawn(&pool, 0.f, 0.f, 0.f, 0.f, 0.f, 0.f, 30.f, 30.f, 2u, 1u)) return fail("one");
    if (zparticle_step(&pool, NAN, 0.f, 0.f, &expired)) return fail("nan step");
    if (pool.count != 1u) return fail("step closed");
    return 0;
}

static int test_particle_closed(void)
{
    uint32_t expired = 77u;
    struct zparticle_soa unbound = {0};
    unbound.capacity = 4;
    unbound.count = 2;
    if (zparticle_spawn(&unbound, 0.f, 0.f, 0.f, 0.f, 0.f, 0.f, 5.f, 5.f, 1u, 1u))
        return fail("unbound spawn");
    if (zparticle_step(&unbound, 1.f, 0.f, 0.f, &expired)) return fail("unbound step");
    if (unbound.count != 2u || expired != 77u) return fail("unbound mutate");

    float px[2] = {1.f, 8.f}, py[2] = {2.f, 9.f}, pz[2] = {3.f, 10.f};
    float vx[2] = {4.f, 0.f}, vy[2] = {5.f, 0.f}, vz[2] = {6.f, 0.f};
    float life[2] = {10.f, 1000.f}, maxl[2] = {10.f, 1000.f};
    uint8_t kind[2] = {7u, 9u};
    uint32_t rgba[2] = {0x11111111u, 0x22222222u};
    struct zparticle_soa small = {
        px, py, pz, vx, vy, vz, life, maxl, kind, rgba, 2u, 0u
    };
    if (!zparticle_bind(&small)) return fail("small bind");
    small.rgba = NULL;
    if (zparticle_spawn(&small, 0.f, 0.f, 0.f, 0.f, 0.f, 0.f, 5.f, 5.f, 1u, 1u))
        return fail("null rgba spawn");
    if (zparticle_step(&small, 1.f, 0.f, 0.f, &expired)) return fail("null rgba step");
    if (small.count != 0u) return fail("null rgba count");
    small.rgba = rgba;
    small.count = 3u;
    expired = 41u;
    if (zparticle_spawn(&small, 0.f, 0.f, 0.f, 0.f, 0.f, 0.f, 5.f, 5.f, 1u, 1u))
        return fail("count cap spawn");
    if (zparticle_step(&small, 1.f, 0.f, 0.f, &expired)) return fail("count cap step");
    if (small.count != 3u || expired != 41u) return fail("count cap mutate");
    if (px[0] != 1.f || rgba[1] != 0x22222222u) return fail("count cap bytes");
    return 0;
}

static int expect3(float a, float ea, float b, float eb, float c, float ec, const char *msg)
{
    if (a != ea || b != eb || c != ec) return fail(msg);
    return 0;
}

static int test_particle_identity(void)
{
    float px[2], py[2], pz[2], vx[2], vy[2], vz[2], life[2], maxl[2];
    uint8_t kind[2];
    uint32_t rgba[2];
    struct zparticle_soa small = {
        px, py, pz, vx, vy, vz, life, maxl, kind, rgba, 2u, 0u
    };
    if (!zparticle_bind(&small)) return fail("id bind");
    uint32_t expired = 0;
    if (!zparticle_spawn(&small, 1.f, 2.f, 3.f, 4.f, 5.f, 6.f, 10.f, 10.f, 7u, 0x11111111u))
        return fail("id a");
    if (!zparticle_spawn(&small, 8.f, 9.f, 10.f, 0.f, 0.f, 0.f, 1000.f, 1000.f, 9u, 0x22222222u))
        return fail("id b");
    if (!zparticle_step(&small, 20.f, 0.f, 0.f, &expired)) return fail("id step");
    if (expired != 1u || small.count != 1u) return fail("id expiry");
    if (expect3(px[0], 8.f, py[0], 9.f, pz[0], 10.f, "id pos")) return 1;
    if (expect3(vx[0], 0.f, vy[0], 0.f, vz[0], 0.f, "id vel")) return 1;
    if (life[0] != 980.f || maxl[0] != 1000.f) return fail("id life");
    if (kind[0] != 9u || rgba[0] != 0x22222222u) return fail("id tag");
    return 0;
}

int main(void)
{
    int rc = 0;
    rc |= test_terrain();
    rc |= test_world();
    rc |= test_world_edges();
    rc |= test_world_span();
    rc |= test_procgen();
    rc |= test_particles();
    rc |= test_particle_closed();
    rc |= test_particle_identity();
    if (rc == 0) printf("zworldgen tests ok\n");
    return rc;
}
