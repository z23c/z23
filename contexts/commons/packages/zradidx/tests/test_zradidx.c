/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zradidx/zradidx.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 1536, MAX_K = 40, OVERLAP_QUERIES = 300, KNN_QUERIES = 60, CLUSTERS = 32 };
static const struct zradidx_box domain = {{0, 0, 0}, {64, 64, 64}};
static struct zradidx_box scene[N], mirror[N];
static struct zradidx_node nodes[2 * N];
static struct zradidx_entry entries[N], temp[N];
static struct zradidx_workspace work = {entries, temp, N};
static struct zradidx_tree tree, other;
static uint8_t expected[N], actual[N], indegree[2 * N], taken[N];
static uint64_t keys[N];
static uint32_t ids[N], best[MAX_K], next_slot, object_count = N;
static double distances[N], best_distance[MAX_K];
static uint64_t digest = UINT64_C(14695981039346656037), rng = UINT64_C(0x9E3779B97F4A7C15);

static uint32_t rnd(void)
{
    rng += UINT64_C(0x9E3779B97F4A7C15);
    uint64_t z = rng;
    z = (z ^ z >> 30) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ z >> 27) * UINT64_C(0x94D049BB133111EB);
    return (uint32_t)(z ^ z >> 31);
}

/* Multiples of 2^-6 inside [0, 64): every box, point and squared distance
   below is exact in binary64, so two compilers cannot disagree. */
static double unit(void) { return (double)(rnd() % 4096u) / 64.0; }

static void mix(uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= word & 255u;
        digest *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

static void mix_double(double value) { uint64_t w; memcpy(&w, &value, sizeof w); mix(w); }

#include "zradidx_oracle.h"

static void decode(unsigned bits, uint64_t code, uint32_t axis[3])
{
    if (bits == ZRADIDX_BITS_63) zradidx_morton63_decode(code, axis);
    else zradidx_morton30_decode((uint32_t)code, axis);
}

static uint64_t encode(unsigned bits, uint32_t x, uint32_t y, uint32_t z)
{
    return bits == ZRADIDX_BITS_63 ? zradidx_morton63_encode(x, y, z) : zradidx_morton30_encode(x, y, z);
}

/* Every cell value on one axis exhaustively, the other axes strided, then
   the extreme code, masking, a null output and random triples. */
static void morton(unsigned bits, uint32_t stride, uint32_t trials)
{
    uint32_t axis[3] = {0, 0, 0};
    uint32_t cells = 1u << (bits / 3);
    uint64_t top = bits == ZRADIDX_BITS_63 ? UINT64_C(0x7FFFFFFFFFFFFFFF) : 0x3FFFFFFFu;
    for (uint32_t v = 0; v < cells; ++v) {
        uint64_t code = encode(bits, v, 0, 0);
        assert(code == reference(bits, v, 0, 0));
        decode(bits, code, axis);
        assert(axis[0] == v); assert(axis[1] == 0); assert(axis[2] == 0);
        if (v % stride == 0) {
            assert(encode(bits, 0, v, 0) == reference(bits, 0, v, 0));
            assert(encode(bits, 0, 0, v) == reference(bits, 0, 0, v));
        }
    }
    assert(encode(bits, cells - 1, cells - 1, cells - 1) == top);
    decode(bits, UINT64_MAX, axis);
    assert(axis[0] == cells - 1); assert(axis[1] == cells - 1); assert(axis[2] == cells - 1);
    assert(encode(bits, cells, cells + 1, 2 * cells + 7) == encode(bits, 0, 1, 7));
    decode(bits, 0, NULL);
    for (uint32_t t = 0; t < trials; ++t) {
        uint32_t x = rnd() % cells; uint32_t y = rnd() % cells; uint32_t z = rnd() % cells;
        uint64_t code = encode(bits, x, y, z);
        decode(bits, code, axis);
        assert(code == reference(bits, x, y, z));
        assert(axis[0] == x); assert(axis[1] == y); assert(axis[2] == z);
        mix(code);
    }
}

static void quantize(void)
{
    uint32_t cell[3] = {0, 0, 0};
    const struct zradidx_box flat = {{0, 0, 0}, {0, 64, 64}}, inverted = {{1, 0, 0}, {0, 1, 1}};
    const struct zradidx_box widest = {{-DBL_MAX, -DBL_MAX, -DBL_MAX}, {DBL_MAX, DBL_MAX, DBL_MAX}};
    const double centre[3] = {32, 32, 32}, outside[3] = {-5, 100, 32}, inside[3] = {7, 1, 64};
    const double nan_point[3] = {0, NAN, 0}, edge[3] = {DBL_MAX, -DBL_MAX, 0};
    assert(zradidx_quantize(domain, centre, ZRADIDX_BITS_30, cell));
    assert(cell[0] == 511); assert(cell[1] == 511); assert(cell[2] == 511);
    assert(zradidx_quantize(domain, centre, ZRADIDX_BITS_63, cell));
    assert(cell[0] == 1048575); assert(cell[1] == 1048575); assert(cell[2] == 1048575);
    assert(zradidx_quantize(domain, outside, ZRADIDX_BITS_30, cell));
    assert(cell[0] == 0); assert(cell[1] == 1023); assert(cell[2] == 511);
    assert(zradidx_quantize(flat, inside, ZRADIDX_BITS_30, cell));
    assert(cell[0] == 0); assert(cell[1] == 15); assert(cell[2] == 1023);
    assert(zradidx_quantize(widest, edge, ZRADIDX_BITS_30, cell));
    assert(cell[0] == 1023); assert(cell[1] == 0); assert(cell[2] == 511);
    assert(!zradidx_quantize(domain, centre, 29, cell));
    assert(!zradidx_quantize(domain, NULL, ZRADIDX_BITS_30, cell));
    assert(!zradidx_quantize(domain, centre, ZRADIDX_BITS_30, NULL)); assert(!zradidx_quantize(domain, nan_point, ZRADIDX_BITS_30, cell));
    assert(!zradidx_quantize(inverted, centre, ZRADIDX_BITS_30, cell));
}

/* Records with unique ids have exactly one correct order, and each id must
   keep its own key. Random ids may repeat a full (morton, id) pair. Widths 1
   and 8 give an odd pass count, 64 the full key. */
static void sorted_records(unsigned bits, unsigned alphabet_bits, bool random_ids)
{
    uint64_t mask = bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
    for (uint32_t i = 0; i < N; ++i) {
        uint64_t high = rnd(); uint64_t low = rnd();
        keys[i] = (high << 31 | low) >> (63 - alphabet_bits) & mask;
        entries[i].morton = keys[i];
        entries[i].id = random_ids ? rnd() % N : i;
    }
    assert(zradidx_radix_sort(entries, N, bits, temp, N));
    for (uint32_t i = 1; i < N; ++i) assert(before(entries[i - 1], entries[i], !random_ids));
    for (uint32_t i = 0; i < N; ++i)
        if (!random_ids) assert(entries[i].morton == keys[entries[i].id]);
    mix(entries[0].morton); mix(entries[N - 1].morton); mix(entries[N / 3].id);
}

/* Equal distances: two groups of eight identical boxes on either side of a
   point. The group with the lower Morton code is visited first, yet the
   answer must be the other group, which carries the smaller ids. */
static void knn_ties(void)
{
    const double middle[3] = {32, 32, 32};
    uint32_t exact[8]; /* exactly k wide: any stray write is out of bounds */
    double exact_distance[8];
    object_count = 16;
    for (uint32_t i = 0; i < 16; ++i) {
        double c = i < 8 ? 48 : 16;
        scene[i] = (struct zradidx_box){{c, c, c}, {c, c, c}};
    }
    build(ZRADIDX_BITS_30);
    assert(zradidx_query_knn(&tree, middle, 8, exact, exact_distance) == 8);
    for (uint32_t j = 0; j < 8; ++j) { assert(exact[j] == j); assert(exact_distance[j] == 768.0); }
    assert(zradidx_query_knn(&tree, middle, 16, ids, distances) == 16);
    for (uint32_t j = 0; j < 16; ++j) assert(ids[j] == j);
    assert(zradidx_query_overlap(&tree, scene[0], ids, N) == 8);
    object_count = N;
    mix(16);
}

/* Every refused build must clear the tree it was given. */
static void refuse(uint32_t count, unsigned bits, struct zradidx_box box_domain)
{
    other = (struct zradidx_tree){nodes, 1, 1, 0};
    assert(!zradidx_build(&other, nodes, 2 * N, &work, scene, count, bits, box_domain));
    assert(other.node_count == 0);
}

static void guard_build(void)
{
    static const unsigned widths[] = {0, 1, 29, 31, 32, 62, 64};
    const struct zradidx_box nan_box = {{0, 0, 0}, {NAN, 1, 1}}, inf_box = {{0, -INFINITY, 0}, {1, 1, 1}};
    const struct zradidx_box inverted = {{1, 0, 0}, {0, 1, 1}}, huge = {{0, 0, 0}, {DBL_MAX, 1, 1}};
    for (unsigned i = 0; i < 7; ++i) refuse(8, widths[i], domain);
    refuse(UINT32_MAX, ZRADIDX_BITS_30, domain);
    refuse(ZRADIDX_MAX_OBJECTS + 1, ZRADIDX_BITS_63, domain);
    refuse(8, ZRADIDX_BITS_30, inverted);
    assert(!zradidx_build(&other, nodes, 16, &work, scene, 9, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build(&other, nodes, 2 * N, &work, &nan_box, 1, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build(&other, nodes, 2 * N, &work, &inf_box, 1, ZRADIDX_BITS_63, domain));
    assert(!zradidx_build(&other, nodes, 2 * N, &work, &inverted, 1, ZRADIDX_BITS_30, domain));
    /* A box at the top of the range clamps into the outer cell instead of failing. */
    assert(zradidx_build(&other, nodes, 2 * N, &work, &huge, 1, ZRADIDX_BITS_30, domain));
    assert(other.node_count == 1);
    assert(zradidx_build(&other, nodes, 2 * N, &work, &huge, 1, ZRADIDX_BITS_63,
                         (struct zradidx_box){{-DBL_MAX, 0, 0}, {DBL_MAX, 1, 1}}));
    assert(other.node_count == 1);
    work.capacity = 3;
    refuse(4, ZRADIDX_BITS_30, domain);
    work.capacity = N;
    assert(!zradidx_radix_sort(entries, 8, 0, temp, N)); assert(!zradidx_radix_sort(entries, 8, 65, temp, N));
}

static void guard_null_alias(void)
{
    struct zradidx_node saved;
    struct zradidx_box saved_scene;
    build(ZRADIDX_BITS_30);
    saved = nodes[0];
    assert(!zradidx_build(NULL, nodes, 2 * N, &work, scene, 8, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build(&other, NULL, 2 * N, &work, scene, 8, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build(&other, nodes, 2 * N, NULL, scene, 8, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build(&other, nodes, 2 * N, &work, NULL, 8, ZRADIDX_BITS_30, domain));
    work.temp = NULL;
    refuse(8, ZRADIDX_BITS_30, domain);
    work.temp = entries;
    refuse(8, ZRADIDX_BITS_30, domain);
    work = (struct zradidx_workspace){entries, temp, N};
    assert(!zradidx_build(&other, nodes, 2 * N, &work, (struct zradidx_box *)nodes, 8, ZRADIDX_BITS_30, domain));
    assert(!zradidx_build((struct zradidx_tree *)nodes, nodes, 2 * N, &work, scene, 8, ZRADIDX_BITS_30, domain));
    assert(memcmp(&saved, &nodes[0], sizeof saved) == 0);
    assert(!zradidx_build((struct zradidx_tree *)&work, nodes, 2 * N, &work, scene, 8, ZRADIDX_BITS_30, domain));
    assert(work.entries == entries); assert(work.temp == temp); assert(work.capacity == N);
    /* the tree struct over the boxes it is built from is refused before the clear */
    saved_scene = scene[0];
    assert(!zradidx_build((struct zradidx_tree *)scene, nodes, 2 * N, &work, scene, 8, ZRADIDX_BITS_30, domain));
    assert(memcmp(&saved_scene, &scene[0], sizeof saved_scene) == 0);
    /* records or the workspace struct inside the node array */
    struct zradidx_workspace over = {(struct zradidx_entry *)nodes, temp, N};
    work = over;
    refuse(8, ZRADIDX_BITS_30, domain);
    memcpy(nodes, &over, sizeof over);
    work = (struct zradidx_workspace){entries, temp, N};
    assert(!zradidx_build(&other, nodes, 2 * N, (struct zradidx_workspace *)nodes, scene, 8, ZRADIDX_BITS_30, domain));
    assert(memcmp(nodes, &over, sizeof over) == 0);
    assert(!zradidx_radix_sort(NULL, 8, ZRADIDX_BITS_30, temp, N));
    assert(!zradidx_radix_sort(entries, 8, ZRADIDX_BITS_30, NULL, N));
    assert(!zradidx_radix_sort(entries, 8, ZRADIDX_BITS_30, temp, 7));
    assert(!zradidx_radix_sort(entries, 8, ZRADIDX_BITS_30, entries + 1, N));
    assert(zradidx_radix_sort(NULL, 0, ZRADIDX_BITS_30, NULL, 0));
    assert(!zradidx_refit(NULL, scene)); assert(!zradidx_refit(&tree, NULL));
}

static void guard_queries(void)
{
    static const double bad[3][3] = {{NAN, 0, 0}, {INFINITY, 0, 0}, {0, -INFINITY, 0}};
    const struct zradidx_box inverted = {{1, 0, 0}, {0, 1, 1}}, nan_box = {{0, 0, 0}, {NAN, 1, 1}};
    const struct zradidx_box everywhere = {{-1e9, -1e9, -1e9}, {1e9, 1e9, 1e9}};
    const double origin[3] = {0, 0, 0};
    uint64_t before;
    build(ZRADIDX_BITS_30);
    assert(zradidx_query_overlap(&tree, inverted, ids, N) == UINT32_MAX);
    assert(zradidx_query_overlap(&tree, nan_box, ids, N) == UINT32_MAX);
    assert(zradidx_query_overlap(&tree, domain, NULL, 4) == UINT32_MAX);
    assert(zradidx_query_overlap(NULL, domain, ids, N) == UINT32_MAX);
    /* outputs over the node array are refused and leave the tree untouched */
    before = zradidx_digest(&tree);
    assert(zradidx_query_overlap(&tree, domain, (uint32_t *)nodes, 4) == UINT32_MAX);
    assert(zradidx_query_overlap(&tree, domain, (uint32_t *)nodes, 0) == object_count);
    assert(zradidx_query_knn(&tree, origin, 3, (uint32_t *)nodes, distances) == UINT32_MAX);
    assert(zradidx_query_knn(&tree, origin, 3, ids, (double *)nodes) == UINT32_MAX);
    assert(zradidx_digest(&tree) == before);
    for (unsigned i = 0; i < 3; ++i) assert(zradidx_query_knn(&tree, bad[i], 3, ids, distances) == UINT32_MAX);
    assert(zradidx_query_knn(&tree, NULL, 3, ids, distances) == UINT32_MAX);
    assert(zradidx_query_knn(&tree, origin, 3, NULL, distances) == UINT32_MAX);
    assert(zradidx_query_knn(&tree, origin, 3, ids, NULL) == UINT32_MAX);
    assert(zradidx_query_knn(NULL, origin, 3, ids, distances) == UINT32_MAX);
    assert(zradidx_digest(NULL) == 0);
    /* full: the domain and any larger box match every object */
    assert(zradidx_query_overlap(&tree, domain, ids, N) == object_count);
    assert(zradidx_query_overlap(&tree, everywhere, NULL, 0) == object_count);
}

static void guard_refit(void)
{
    uint64_t before = zradidx_digest(&tree);
    memcpy(mirror, scene, sizeof mirror);
    scene[1].lo[0] = NAN;
    assert(!zradidx_refit(&tree, scene));
    assert(zradidx_digest(&tree) == before);
    scene[1].lo[0] = mirror[1].lo[0];
    assert(!zradidx_refit(&tree, (const struct zradidx_box *)nodes));
    assert(zradidx_digest(&tree) == before);
    assert(zradidx_refit(&tree, mirror));
    assert(zradidx_digest(&tree) == before);
    for (uint32_t i = 0; i < object_count; i += 3) scene[i] = random_box(8);
    assert(zradidx_refit(&tree, scene));
    assert(zradidx_digest(&tree) != before);
    check_tree();
    check_overlap();
    check_knn();
    mix(zradidx_digest(&tree));
}

/* empty and single */
static void guard_small(void)
{
    const double far[3] = {64, 64, 64}, inside[3] = {1, 2, 3};
    assert(zradidx_build(&other, NULL, 0, NULL, NULL, 0, ZRADIDX_BITS_30, domain));
    assert(other.node_count == 0); assert(other.nodes == NULL);
    assert(zradidx_query_overlap(&other, domain, ids, N) == 0);
    assert(zradidx_query_knn(&other, far, 4, ids, distances) == 0);
    assert(zradidx_refit(&other, NULL));
    mix(zradidx_digest(&other));
    scene[0] = (struct zradidx_box){{1, 2, 3}, {1, 2, 3}};
    assert(zradidx_build(&other, nodes, 2 * N, &work, scene, 1, ZRADIDX_BITS_63, domain));
    assert(other.node_count == 1); assert(other.root == 0);
    assert(nodes[0].right == UINT32_MAX); assert(nodes[0].left == 0);
    assert(same_box(&nodes[0], &scene[0]));
    assert(zradidx_query_overlap(&other, scene[0], ids, N) == 1); assert(ids[0] == 0);
    assert(zradidx_query_overlap(&other, (struct zradidx_box){{1, 2, 3.5}, {9, 9, 9}}, ids, N) == 0);
    assert(zradidx_query_overlap(&other, (struct zradidx_box){{1, 2, 3}, {5, 5, 5}}, ids, N) == 1);
    assert(zradidx_query_knn(&other, far, 5, ids, distances) == 1); assert(ids[0] == 0);
    assert(distances[0] == 63.0 * 63.0 + 62.0 * 62.0 + 61.0 * 61.0);
    assert(zradidx_query_knn(&other, inside, 1, ids, distances) == 1); assert(distances[0] == 0);
    assert(zradidx_query_knn(&other, inside, 0, NULL, NULL) == 0);
    assert(zradidx_build(&other, nodes, 1, &work, scene, 1, ZRADIDX_BITS_63, domain));
    assert(!zradidx_build(&other, nodes, 0, &work, scene, 1, ZRADIDX_BITS_63, domain)); assert(other.node_count == 0);
}

/* Rebuilding the same scene gives the same digest; another width does not. */
static void deterministic(void)
{
    uint64_t first;
    for (uint32_t i = 0; i < N; ++i) scene[i] = random_box(48);
    build(ZRADIDX_BITS_30);
    first = zradidx_digest(&tree);
    build(ZRADIDX_BITS_30);
    assert(zradidx_digest(&tree) == first);
    build(ZRADIDX_BITS_63);
    assert(zradidx_digest(&tree) != first);
    mix(first);
    mix(zradidx_digest(&tree));
}

int main(void)
{
    static const unsigned widths[2] = {ZRADIDX_BITS_30, ZRADIDX_BITS_63};
    static void (*const scenes[3])(void) = {scene_random, scene_clustered, scene_identical};
    morton(ZRADIDX_BITS_30, 3, 20000);
    morton(ZRADIDX_BITS_63, 97, 200000);
    quantize();
    sorted_records(1, 1, false);
    sorted_records(8, 8, true);
    sorted_records(ZRADIDX_BITS_30, 30, false);
    sorted_records(ZRADIDX_BITS_30, 11, false);
    sorted_records(ZRADIDX_BITS_63, 63, false);
    sorted_records(ZRADIDX_BITS_63, 9, true);
    sorted_records(64, 63, false);
    deterministic();
    knn_ties();
    for (unsigned w = 0; w < 2; ++w) {
        for (unsigned s = 0; s < 3; ++s) {
            scenes[s]();
            build(widths[w]);
            check_overlap();
            check_knn();
            mix(zradidx_digest(&tree));
        }
    }
    guard_build();
    guard_null_alias();
    guard_queries();
    guard_refit();
    guard_small();
    puts("zradidx: morton 30/63, quantize, radix sort, radix tree, overlap, k-nearest ok");
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
