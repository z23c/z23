/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <zbroadphase/zbroadphase.h>
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 256, S = 2*N-1, M = N*(N-1)/2 };
static zb_tree tree;
static zb_node nodes[S];
static zb_id ids[N];
static zb_box boxes[N];
static zb_pair pairs[M];
static unsigned expected[M], actual[M];
static const zb_vec still = {{0,0,0}};

static zb_box cube(double x, double y, double z)
{
    return (zb_box){{x,y,z},{x+2,y+2,z+2}};
}

static unsigned inspect(uint32_t i, uint32_t parent, unsigned *leaves)
{
    assert(i < S);
    const zb_node *p = nodes+i;
    assert(p->parent == parent);
    if (!p->height) {
        ++*leaves;
        return 0;
    }
    unsigned a = inspect(p->child[0], i, leaves);
    unsigned b = inspect(p->child[1], i, leaves);
    assert(a <= b+1 && b <= a+1);
    assert(p->height == 1+(a > b ? a : b));
    return p->height;
}

static void balanced(void)
{
    unsigned leaves = 0, bound = 0;
    while ((1u << bound) < tree.count+1) ++bound;
    zb_quality q = zb_measure(&tree);
    assert(q.height <= 2*bound);
    assert(q.height == inspect(tree.root, ZB_NONE, &leaves));
    assert(leaves == tree.count && q.ratio >= 1);
}

static void ordered(void)
{
    assert(zb_init(&tree, nodes, S, 0, 1));
    for (unsigned i = 0; i < N; ++i) {
        ids[i] = zb_insert(&tree, cube(i*3,0,0), still);
        assert(ids[i].slot != ZB_NONE);
        balanced();
    }
    assert(zb_pairs(&tree, NULL, 0) == 0);
    for (unsigned i = 0; i < N; ++i) {
        assert(zb_remove(&tree, ids[i]));
        if (tree.count) balanced();
    }
    assert(tree.root == ZB_NONE);
}

static void sorted_add(unsigned *values, size_t count, unsigned a, unsigned b)
{
    unsigned key = a < b ? a*S+b : b*S+a;
    while (count && values[count-1] > key) {
        values[count] = values[count-1];
        --count;
    }
    values[count] = key;
}

static bool touches(zb_box a, zb_box b)
{
    for (int k = 0; k < 3; ++k)
        if (fabs(a.lo[k]-b.lo[k]) > 2) return false;
    return true;
}

static void compare_pairs(void)
{
    size_t count = 0;
    for (unsigned i = 0; i < N; ++i)
        for (unsigned j = 0; j < i; ++j)
            if (touches(boxes[i], boxes[j]))
                sorted_add(expected, count++, ids[i].slot, ids[j].slot);
    assert(count > 1);
    assert(zb_pairs(&tree, NULL, 0) == count);
    pairs[1].a.slot = ZB_NONE;
    assert(zb_pairs(&tree, pairs, 1) == count && pairs[1].a.slot == ZB_NONE);
    assert(zb_pairs(&tree, pairs, M) == count);
    for (size_t i = 0; i < count; ++i) {
        zb_pair p = pairs[i];
        assert(p.a.slot < p.b.slot && p.b.slot < S);
        assert(nodes[p.a.slot].generation == p.a.generation);
        assert(nodes[p.b.slot].generation == p.b.generation);
        sorted_add(actual, i, p.a.slot, p.b.slot);
    }
    for (size_t i = 0; i < count; ++i) assert(actual[i] == expected[i]);
}

/* Integral boxes and signed unit steps give integral interval endpoints. */
static bool sampled(zb_box box, zb_ray r)
{
    for (int t = 0; t <= r.limit; ++t) {
        int k = 0;
        for (; k < 3; ++k) {
            double x = r.origin.v[k] + t*r.direction.v[k];
            if (x < box.lo[k] || x > box.hi[k]) break;
        }
        if (k == 3) return true;
    }
    return false;
}

static bool corners(zb_box b, zb_frustum view)
{
    for (int i = 0; i < 6; ++i) {
        zb_plane p = view.planes[i];
        int mask = 0;
        for (; mask < 8; ++mask) {
            double dot = p.offset;
            for (int j = 0; j < 3; ++j)
                dot += p.n[j] * ((mask >> j) & 1 ? b.hi[j] : b.lo[j]);
            if (dot >= 0) break;
        }
        if (mask == 8) return false;
    }
    return true;
}

static void check_hits(zb_query c, const bool *wanted)
{
    bool seen[S] = {false};
    assert(c.tree == &tree);
    for (;;) {
        zb_id hit = zb_next(&c);
        if (hit.slot == ZB_NONE) break;
        assert(hit.slot < S && !seen[hit.slot]);
        assert(!nodes[hit.slot].height && hit.generation == nodes[hit.slot].generation);
        seen[hit.slot] = true;
    }
    for (int i = 0; i < N; ++i) assert(seen[ids[i].slot] == wanted[i]);
}

static void queries(void)
{
    zb_ray rays[] = {
        {{{-1,2,2}}, {{1,0,0}}, 40}, {{{40,0,0}}, {{-1,0,0}}, 40},
        {{{2,2,2}}, {{0,-1,0}}, 0}, {{{0,0,0}}, {{1,1,1}}, 20},
        {{{0,-1,0}}, {{1,0,0}}, 40}, {{{22,8,0}}, {{-1,0,1}}, 16}
    };
    bool wanted[N];
    for (size_t j = 0; j < sizeof rays / sizeof rays[0]; ++j) {
        for (int i = 0; i < N; ++i) wanted[i] = sampled(boxes[i], rays[j]);
        check_hits(zb_cast(&tree, rays[j]), wanted);
    }
    zb_frustum f = {{{{1,1,0},-8},{{-1,-1,0},26},{{0,1,0},-4},
                     {{0,-1,0},18},{{0,0,1},-2},{{0,0,-1},8}}};
    for (int i = 0; i < N; ++i) wanted[i] = corners(boxes[i], f);
    check_hits(zb_cull(&tree, f), wanted);
}

static uint64_t simulate(void)
{
    assert(zb_init(&tree, nodes, S, 0.5, 2));
    for (int i = 0; i < N; ++i) {
        boxes[i] = cube(i%16*2, i/16*2, i%5);
        ids[i] = zb_insert(&tree, boxes[i], still);
        assert(ids[i].slot < S);
    }
    queries();
    for (int frame = 0; frame < 20; ++frame) {
        for (int i = 0; i < N; ++i) {
            zb_vec v = {{i%3-1, (i/3)%3-1, (i/9)%3-1}};
            for (int k = 0; k < 3; ++k) {
                double x = boxes[i].lo[k] + v.v[k];
                if (x < 0) x += 24;
                boxes[i].lo[k] = x >= 24 ? x-24 : x;
                boxes[i].hi[k] = boxes[i].lo[k]+2;
            }
            assert(zb_move(&tree, ids[i], boxes[i], v) != ZB_INVALID);
            if ((i+frame)%13 == 0) {
                assert(zb_remove(&tree, ids[i]));
                ids[i] = zb_insert(&tree, boxes[i], v);
                assert(ids[i].slot < S);
            }
        }
        balanced();
        compare_pairs();
        queries();
    }
    return zb_digest(&tree);
}

static void guards(void)
{
    zb_box b = cube(0,0,0), bad = b;
    assert(!zb_init(NULL, nodes, S, 0, 0));
    assert(!zb_init(&tree, NULL, S, 0, 0));
    assert(!zb_init(&tree, nodes, SIZE_MAX, 0, 0));
    assert(!zb_init(&tree, (void *)&tree, 1, 0, 0));
    assert(!zb_init(&tree, nodes, S, NAN, 0));
    assert(zb_init(&tree, nodes, 1, 0.5, 2));
    zb_vec v = {{-1,0,0}};
    zb_id id = zb_insert(&tree, b, v);
    assert(id.slot == 0 && nodes[0].fat.lo[0] == -2.5);
    assert(zb_insert(&tree, b, still).slot == ZB_NONE);
    zb_query c = zb_cast(&tree, (zb_ray){{{0,0,0}},{{1,0,0}},3});
    assert(zb_move(&tree, id, cube(-2,0,0), v) == ZB_CONTAINED);
    assert(nodes[0].fat.lo[0] == -2.5 && zb_next(&c).slot == ZB_NONE);
    assert(zb_move(&tree, id, cube(-3,0,0), v) == ZB_REINSERTED);
    assert(zb_remove(&tree, id));
    zb_id fresh = zb_insert(&tree, b, v);
    assert(fresh.slot == id.slot && fresh.generation != id.generation);
    uint64_t h = zb_digest(&tree);
    assert(!zb_remove(&tree, id));
    assert(zb_move(&tree, id, b, v) == ZB_INVALID);
    bad.lo[0] = 3;
    assert(zb_move(&tree, fresh, bad, v) == ZB_INVALID);
    bad.lo[0] = NAN;
    assert(zb_move(&tree, fresh, bad, v) == ZB_INVALID);
    assert(zb_move(&tree, fresh, b, (zb_vec){{DBL_MAX,0,0}}) == ZB_INVALID);
    assert(zb_pairs(&tree, NULL, 1) == SIZE_MAX);
    assert(zb_pairs(&tree, pairs, SIZE_MAX) == SIZE_MAX);
    assert(zb_pairs(&tree, (void *)nodes, 1) == SIZE_MAX);
    assert(zb_pairs(&tree, (void *)&tree, 1) == SIZE_MAX);
    assert(zb_pairs(NULL, NULL, 0) == SIZE_MAX);
    assert(zb_next(NULL).slot == ZB_NONE);
    assert(!zb_cast(&tree, (zb_ray){0}).tree);
    assert(!zb_cull(&tree, (zb_frustum){0}).tree);
    assert(zb_digest(&tree) == h);
}

static void exhaustion(void)
{
    assert(zb_init(&tree, nodes, 1, 0, 0));
    nodes[0].generation = UINT32_MAX-1;
    zb_id last = zb_insert(&tree, cube(0,0,0), still);
    assert(last.generation == UINT32_MAX && zb_remove(&tree, last));
    assert(zb_insert(&tree, cube(0,0,0), still).slot == ZB_NONE);
    assert(zb_init(&tree, nodes, 1, 0, 0));
    tree.revision = UINT64_MAX-1;
    last = zb_insert(&tree, cube(0,0,0), still);
    assert(last.slot == 0 && !zb_remove(&tree, last));
    assert(zb_move(&tree, last, cube(1,1,1), still) == ZB_INVALID);
}

static void dense(void)
{
    static bool seen[S][S];
    assert(zb_init(&tree, nodes, S, 0, 0));
    for (int i = 0; i < N; ++i)
        assert(zb_insert(&tree, cube(0,0,0), still).slot < S);
    balanced();
    assert(zb_pairs(&tree, pairs, M) == M);
    for (int i = 0; i < M; ++i) {
        unsigned a = pairs[i].a.slot, b = pairs[i].b.slot;
        assert(a < b && b < S && !seen[a][b]);
        seen[a][b] = true;
    }
}

static void choose_sibling(void)
{
    assert(zb_init(&tree, nodes, S, 0, 0));
    zb_id a = zb_insert(&tree, cube(0,0,0), still);
    zb_id b = zb_insert(&tree, cube(100,0,0), still);
    zb_id c = zb_insert(&tree, cube(99,0,0), still);
    assert(a.slot < S && b.slot < S && c.slot < S);
    assert(nodes[b.slot].parent == nodes[c.slot].parent);
    assert(nodes[a.slot].parent == tree.root);
    assert(zb_measure(&tree).ratio > 1);
}

int main(void)
{
    guards();
    exhaustion();
    choose_sibling();
    ordered();
    dense();
    uint64_t digest = simulate();
    assert(digest && simulate() == digest);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
