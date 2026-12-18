/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialidx/zspatialidx.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { N = 4096, QUERIES = 2000, CMAX = ZSPATIALIDX_CELL_MAX };

static uint64_t digest = UINT64_C(14695981039346656037);
static uint64_t state = UINT64_C(0x9e3779b97f4a7c15);
static struct zspatialidx_entry entries[N], scratch[N], input[N];
static uint32_t hits[N], truth[N];
static struct zspatialidx_index ix = {entries, N};
static const struct zspatialidx_index empty = {NULL, 0}, bad = {NULL, 1};
static const uint64_t top = UINT64_C(1) << 63;

/* FNV-1a over the eight bytes of word. */
static void mix(uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (word & 255u)) * UINT64_C(1099511628211);
        word >>= 8;
    }
}

/* xorshift64* step. Draw one value per statement: argument order is unspecified. */
static uint32_t below(uint32_t bound)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return (uint32_t)(state * UINT64_C(0x2545f4914f6cdd1d) % bound);
}

static bool in_domain(int64_t v) { return v >= 0 && v <= CMAX; }
static uint64_t square(int64_t d) { uint64_t m = (uint64_t)(d < 0 ? -d : d); return m * m; }
static uint32_t back(uint32_t v, uint32_t d) { return v > d ? v - d : 0; }
/* Identities are the input index under a self-inverse scramble. */
static uint32_t source(uint32_t id) { return id ^ UINT32_C(0xa5a5a5a5); }

static struct zspatialidx_cell cell(uint32_t x, uint32_t y, uint32_t z)
{
    return (struct zspatialidx_cell){x, y, z};
}

static struct zspatialidx_box region(uint32_t x0, uint32_t y0, uint32_t z0,
                                     uint32_t x1, uint32_t y1, uint32_t z1)
{
    return (struct zspatialidx_box){{x0, y0, z0}, {x1, y1, z1}};
}

static struct zspatialidx_sphere sphere(int32_t x, int32_t y, int32_t z, uint32_t radius)
{
    return (struct zspatialidx_sphere){x, y, z, radius};
}

/* Corners, edges and faces at both axis ends, a dense 20 x 20 x 6 block and a
 * sparse cloud in [0, 256)^3; every sixteenth entry repeats its predecessor. */
static struct zspatialidx_cell make_cell(uint32_t i)
{
    if (i < 64) {
        uint32_t low = i % 8, high = CMAX - low;
        return cell(i & 1 ? high : low, i & 2 ? high : low, i & 4 ? high : low);
    }
    if (i < N / 2)
        return cell(900 + i % 20, 900 + (i / 20) % 20, 900 + i / 400);
    uint32_t x = below(256), y = below(256);
    return cell(x, y, below(256));
}

static void fill(void)
{
    for (uint32_t i = 0; i < N; ++i) {
        struct zspatialidx_cell at = make_cell(i);
        if (i % 16 == 10)
            at = zspatialidx_decode(input[i - 1].morton_code);
        input[i] = (struct zspatialidx_entry){zspatialidx_encode(at), i ^ UINT32_C(0xa5a5a5a5)};
    }
}

/* Known answers. Coordinates past an axis wrap into the domain. */
static void test_codec_known(void)
{
    static const struct { uint32_t x, y, z; uint64_t code; } known[] = {
        {0, 0, 0, 0}, {1, 0, 0, 1}, {0, 1, 0, 2}, {0, 0, 1, 4}, {1, 1, 1, 7},
        {CMAX, 0, 0, 0x1249249249249249}, {0, CMAX, 0, 0x2492492492492492},
        {0, 0, CMAX, 0x4924924924924924}, {CMAX + 1, 0, 0, 0}, {0, UINT32_MAX, 0, 0x2492492492492492},
        {UINT32_MAX, UINT32_MAX, UINT32_MAX, 0x7fffffffffffffff}};
    struct zspatialidx_cell last = zspatialidx_decode(UINT64_C(0x7fffffffffffffff));
    for (uint32_t i = 0; i < sizeof known / sizeof *known; ++i)
        assert(zspatialidx_encode(cell(known[i].x, known[i].y, known[i].z)) == known[i].code);
    assert(last.x == CMAX && last.y == CMAX && last.z == CMAX);
    assert(zspatialidx_cell_valid(cell(CMAX, 0, CMAX)));
    assert(!zspatialidx_cell_valid(cell(CMAX + 1, 0, 0)));
}

/* Every axis value against a bit-loop reference, then random 63-bit codes.
 * Encode is injective, so both round trips below prove decode as well; bit 63
 * is ignored on the way in. */
static void test_codec_exhaustive(void)
{
    for (uint32_t v = 0; v <= CMAX; ++v) {
        uint64_t spread = 0;
        for (unsigned i = 0; i < ZSPATIALIDX_AXIS_BITS; ++i)
            spread |= (uint64_t)((v >> i) & 1u) << (3 * i);
        assert(zspatialidx_encode(cell(v, v, v)) == 7 * spread);
        assert(zspatialidx_encode(zspatialidx_decode(7 * spread)) == 7 * spread);
    }
    for (uint32_t i = 0; i < N; ++i) {
        uint64_t high = below(UINT32_MAX);
        uint64_t code = high << 31 | below(UINT32_C(1) << 31);
        assert(zspatialidx_encode(zspatialidx_decode(code | top)) == code);
    }
}

/* Ascending codes, every identity still bound to its code, and equal codes in
 * input order: the sort is a stable permutation. */
static void check_sorted(void)
{
    for (uint32_t i = 0; i < N; ++i) {
        uint32_t src = source(entries[i].entity_id);
        assert(entries[i].morton_code == input[src].morton_code);
        assert(i == 0 || entries[i - 1].morton_code <= entries[i].morton_code);
        if (src % 16 == 10) /* entry src repeats the cell of entry src - 1 */
            assert(i > 0 && source(entries[i - 1].entity_id) + 1 == src);
    }
    mix(entries[0].morton_code ^ entries[N - 1].morton_code ^ entries[N / 2].entity_id);
}

/* Empty, aliased and full sorts. A zero count succeeds with null arrays,
 * refused calls leave the bytes untouched, and adjacent buffers are disjoint. */
static void test_sort(void)
{
    struct zspatialidx_entry quad[4] = {{9, 1}, {4, 2}, {0, 0}, {0, 0}};
    struct zspatialidx_entry small[5] = {{5, 3}, {1, 9}, {5, 1}, {5, 7}, {0, 4}}, spare[5];
    const struct zspatialidx_entry want[5] = {{0, 4}, {1, 9}, {5, 3}, {5, 1}, {5, 7}};
    assert(zspatialidx_sort(NULL, 0, NULL, 0, 0)); /* an empty sort succeeds */
    assert(!zspatialidx_sort(entries, N, entries, N, N));                 /* the same array twice */
    assert(!zspatialidx_sort(entries, N - 1, entries + 1, N - 1, N - 1)); /* shifted by one entry */
    assert(!zspatialidx_sort(entries + 3, N - 3, entries, N - 3, N - 3)); /* the other way round */
    assert(!zspatialidx_sort(NULL, N, scratch, N, N));
    assert(!zspatialidx_sort(entries, N - 1, scratch, N, N)); /* a short capacity */
    assert(!zspatialidx_sort(entries, N, scratch, N / 2, N));
    assert(memcmp(entries, input, sizeof entries) == 0); /* every refused call left the bytes */
    assert(zspatialidx_sort(small, 5, spare, 5, 5));     /* equal codes keep their input order */
    for (uint32_t i = 0; i < 5; ++i) /* fields only: padding bytes are unspecified */
        assert(small[i].morton_code == want[i].morton_code &&
               small[i].entity_id == want[i].entity_id);
    assert(zspatialidx_sort(quad, 2, quad + 2, 2, 2)); /* adjacent, not overlapping */
    assert(quad[0].morton_code == 4 && quad[0].entity_id == 2 && quad[1].morton_code == 9);
    assert(zspatialidx_sort(entries, N, scratch, N, N));
    check_sorted();
}

static void test_range_fixed(void)
{
    uint32_t b, e;
    assert(zspatialidx_range(&empty, 0, UINT64_MAX, &b, &e) && b == 0 && e == 0);
    assert(zspatialidx_range(&ix, 0, UINT64_MAX, &b, &e) && b == 0 && e == N); /* whole space */
    assert(zspatialidx_range(&ix, top, UINT64_MAX, &b, &e) && b == N && e == N); /* above all */
    assert(zspatialidx_range(&ix, UINT64_MAX, 0, &b, &e) && b == e); /* inverted */
    assert(!zspatialidx_range(NULL, 0, 1, &b, &e));
    assert(!zspatialidx_range(&ix, 0, 1, NULL, &e));
    assert(!zspatialidx_range(&ix, 0, 1, &b, NULL));
    assert(!zspatialidx_range(&bad, 0, 1, &b, &e));
}

/* Brute force over raw coordinates: a query past the domain is judged against
 * the cells that exist, so equality means zero false negatives and no extras. */
static uint32_t oracle_aabb(struct zspatialidx_box q)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < N; ++i) {
        struct zspatialidx_cell c = zspatialidx_decode(ix.entries[i].morton_code);
        if (q.min.x <= c.x && c.x <= q.max.x && q.min.y <= c.y && c.y <= q.max.y &&
            q.min.z <= c.z && c.z <= q.max.z)
            truth[n++] = ix.entries[i].entity_id;
    }
    return n;
}

/* Runs the index and the oracle on one box; returns the match count. */
static uint32_t check_aabb(struct zspatialidx_box q)
{
    uint32_t total, n = oracle_aabb(q);
    assert(zspatialidx_query_aabb(&ix, q, hits, N, &total));
    assert(total == n);
    assert(memcmp(hits, truth, (size_t)n * sizeof *hits) == 0);
    mix(total);
    return total;
}

static void test_aabb_fixed(void)
{
    struct zspatialidx_box whole = region(0, 0, 0, CMAX, CMAX, CMAX);
    uint32_t total;
    assert(zspatialidx_query_aabb(&empty, whole, hits, N, &total) && total == 0);
    assert(check_aabb(whole) == N); /* the full capacity is written */
    assert(zspatialidx_query_aabb(&ix, whole, hits, 10, &total) && total == N);
    assert(memcmp(hits, truth, 10 * sizeof *hits) == 0); /* the leading matches */
    assert(zspatialidx_query_aabb(&ix, whole, NULL, 0, &total) && total == N); /* count only */
    assert(check_aabb(region(0, 0, 0, 0, 0, 0)) == 8); /* eight entries share the corner */
    check_aabb(region(900, 900, 900, 919, 919, 905));   /* the dense block */
    check_aabb(region(5, 7, 9, 3, 7, 9));               /* inverted */
    check_aabb(region(CMAX + 2, 0, 0, CMAX + 9, 5, 5)); /* beyond the domain */
    assert(!zspatialidx_query_aabb(&ix, whole, (uint32_t *)entries, 4, &total)); /* aliased */
    assert(!zspatialidx_query_aabb(&ix, whole, NULL, 4, &total));
    assert(!zspatialidx_query_aabb(&ix, whole, hits, 4, NULL));
    assert(!zspatialidx_query_aabb(NULL, whole, hits, 4, &total));
    assert(!zspatialidx_query_aabb(&bad, whole, hits, 4, &total));
}

static uint32_t oracle_sphere(struct zspatialidx_sphere s)
{
    uint64_t radius2 = (uint64_t)s.radius * s.radius;
    uint32_t n = 0;
    for (uint32_t i = 0; i < N; ++i) {
        struct zspatialidx_cell c = zspatialidx_decode(ix.entries[i].morton_code);
        uint64_t d2 = square((int64_t)c.x - s.x) + square((int64_t)c.y - s.y) +
                      square((int64_t)c.z - s.z);
        if (d2 <= radius2)
            truth[n++] = ix.entries[i].entity_id;
    }
    return n;
}

/* Runs the index and the oracle on one sphere; returns the match count. */
static uint32_t check_sphere(struct zspatialidx_sphere s)
{
    uint32_t total, n = oracle_sphere(s);
    assert(zspatialidx_query_sphere(&ix, s, hits, N, &total));
    assert(total == n);
    assert(memcmp(hits, truth, (size_t)n * sizeof *hits) == 0);
    mix(total);
    return total;
}

static void test_sphere_fixed(void)
{
    struct zspatialidx_sphere all = sphere(0, 0, 0, UINT32_MAX);
    uint32_t total;
    assert(zspatialidx_query_sphere(&empty, all, hits, N, &total) && total == 0);
    assert(check_sphere(all) == N);
    assert(check_sphere(sphere(INT32_MIN, INT32_MIN, INT32_MIN, UINT32_MAX)) == N); /* widest span */
    assert(check_sphere(sphere(INT32_MIN, INT32_MIN, INT32_MIN, 1)) == 0);
    assert(check_sphere(sphere(-3, -4, 0, 5)) == 8); /* distance exactly five: on the surface */
    assert(!zspatialidx_query_sphere(&ix, all, (uint32_t *)entries, 4, &total)); /* aliased */
}

/* Random rounds around existing entries, so most queries hit: boxes with half
 * sides up to 31, spheres about jittered centers, cubes and code ranges. */
static void test_oracles(void)
{
    static const uint32_t radii[] = {0, 1, 2, 3, 5, 8, 13, 30, 100, 300, 1000, 5000};
    uint32_t b, e, k;
    for (uint32_t q = 0; q < QUERIES; ++q) {
        uint64_t code = ix.entries[below(N)].morton_code;
        uint64_t lo = back(code, below(UINT32_C(1) << 20));
        uint64_t hi = lo + below(UINT32_C(1) << 24);
        struct zspatialidx_cell at = zspatialidx_decode(code);
        uint32_t r = below(32), side = UINT32_C(1) << below(21);
        int32_t jitter = (int32_t)below(7) - 3;
        check_aabb(region(back(at.x, r), back(at.y, r), back(at.z, r), at.x + r, at.y + r, at.z + r));
        check_aabb(region(0, 0, 0, side - 1, side - 1, side - 1));
        check_aabb(region(CMAX - side + 1, 0, 0, CMAX, side - 1, side - 1));
        check_sphere(sphere((int32_t)at.x + jitter, (int32_t)at.y - jitter, (int32_t)at.z + jitter,
                            radii[below((uint32_t)(sizeof radii / sizeof *radii))]));
        assert(zspatialidx_range(&ix, lo, hi, &b, &e));
        for (uint32_t i = k = 0; i < N; ++i)
            if (lo <= ix.entries[i].morton_code && ix.entries[i].morton_code <= hi)
                assert(b + k++ == i);
        assert(e - b == k);
    }
}

/* A shared cell returns every entry in it through all three lookups. */
static void test_duplicates(void)
{
    uint32_t b, e, total;
    for (uint32_t i = 10; i < N; i += 16) {
        uint64_t code = input[i].morton_code;
        struct zspatialidx_cell at = zspatialidx_decode(code);
        struct zspatialidx_box one = {at, at};
        struct zspatialidx_sphere here = sphere((int32_t)at.x, (int32_t)at.y, (int32_t)at.z, 0);
        assert(check_aabb(one) >= 2);
        assert(zspatialidx_range(&ix, code, code, &b, &e) && e - b >= 2);
        assert(zspatialidx_query_sphere(&ix, here, hits, N, &total) && total == e - b);
    }
}

/* Brute force over the 27-cell neighborhood. */
static uint32_t ref_neighbors(struct zspatialidx_cell at, uint64_t *codes)
{
    uint32_t n = 0;
    for (int32_t dz = -1; dz < 2; ++dz)
        for (int32_t dy = -1; dy < 2; ++dy)
            for (int32_t dx = -1; dx < 2; ++dx) {
                int64_t x = (int64_t)at.x + dx, y = (int64_t)at.y + dy, z = (int64_t)at.z + dz;
                if ((dx || dy || dz) && in_domain(x) && in_domain(y) && in_domain(z))
                    codes[n++] = zspatialidx_encode(cell((uint32_t)x, (uint32_t)y, (uint32_t)z));
            }
    return n;
}

/* The same cells as the brute force, in ascending code order. */
static void check_neighbors(struct zspatialidx_cell at, uint32_t want)
{
    uint64_t codes[ZSPATIALIDX_NEIGHBORS], ref[ZSPATIALIDX_NEIGHBORS];
    uint32_t n = zspatialidx_neighbors(at, codes, ZSPATIALIDX_NEIGHBORS);
    assert(n == want && n == ref_neighbors(at, ref));
    for (uint32_t i = 0; i < n; ++i) {
        bool found = false;
        for (uint32_t j = 0; j < n; ++j)
            found = found || codes[j] == ref[i];
        assert(found && (i == 0 || codes[i - 1] < codes[i]));
    }
}

static void test_neighbors(void)
{
    static const struct { uint32_t x, y, z, count; } spots[] = {
        {5, 5, 5, 26}, {1, 1, 1, 26},                             /* inside */
        {0, 0, 0, 7}, {CMAX, CMAX, CMAX, 7}, {CMAX, 0, CMAX, 7}, /* three faces meet */
        {0, 5, 0, 11}, {0, CMAX, 7, 11},                          /* two faces meet */
        {5, 0, 5, 17}, {CMAX, 7, 7, 17}, {CMAX - 1, 5, CMAX, 17}}; /* one face */
    const uint64_t mark = UINT64_C(0xabcdef0123456789);
    uint64_t codes[ZSPATIALIDX_NEIGHBORS + 2], a[ZSPATIALIDX_NEIGHBORS], b[ZSPATIALIDX_NEIGHBORS];
    for (uint32_t i = 0; i < sizeof spots / sizeof *spots; ++i)
        check_neighbors(cell(spots[i].x, spots[i].y, spots[i].z), spots[i].count);
    assert(zspatialidx_neighbors(cell(5, 5, 5), NULL, 0) == 26); /* count only */
    for (uint32_t i = 0; i < ZSPATIALIDX_NEIGHBORS + 2; ++i)
        codes[i] = mark;
    assert(zspatialidx_neighbors(cell(5, 5, 5), codes, 5) == 26); /* a short buffer */
    for (uint32_t i = 5; i < ZSPATIALIDX_NEIGHBORS + 2; ++i)
        assert(codes[i] == mark);
    assert(zspatialidx_neighbors(cell(CMAX + 2, 5, 5), a, ZSPATIALIDX_NEIGHBORS) == 26);
    assert(zspatialidx_neighbors(cell(1, 5, 5), b, ZSPATIALIDX_NEIGHBORS) == 26);
    assert(memcmp(a, b, sizeof a) == 0); /* wrapped into the domain */
}

int main(void)
{
    fill();
    memcpy(entries, input, sizeof entries);
    test_codec_known();
    test_codec_exhaustive();
    test_sort();
    test_range_fixed();
    test_aabb_fixed();
    test_sphere_fixed();
    test_duplicates();
    test_neighbors();
    test_oracles();
    printf("zspatialidx: %u entries, %u oracle rounds, FNV-1a-64 %016" PRIx64 "\n",
           (unsigned)N, (unsigned)QUERIES, digest);
    return 0;
}
