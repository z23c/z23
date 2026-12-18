/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Brute-force reference model, included once by test_zradidx.c after its
 * shared declarations: scene generators, closed-box overlap and squared
 * distance oracles, and structural checks over the built tree. Nothing here
 * calls the query function it is compared with.
 */

/* A box at a random position with a side length below spread / 16. */
static struct zradidx_box random_box(unsigned spread)
{
    double x = unit(); double y = unit(); double z = unit();
    double s = (double)(1 + rnd() % spread) / 16.0;
    return (struct zradidx_box){{x, y, z}, {x + s, y + s, z + s}};
}

static void scene_random(void)
{
    for (uint32_t i = 0; i < N; ++i) scene[i] = random_box(48);
}

/* Thirty-two tight clusters; a fifth of each cluster sits exactly on its
   centre, so many Morton codes repeat and tie-breaking decides the shape. */
static void scene_clustered(void)
{
    struct zradidx_box centres[CLUSTERS];
    for (unsigned c = 0; c < CLUSTERS; ++c) {
        double x = unit(); double y = unit(); double z = unit();
        centres[c] = (struct zradidx_box){{x, y, z}, {x, y, z}};
    }
    for (uint32_t i = 0; i < N; ++i) {
        double r = (double)(rnd() % 5u) / 16.0;
        for (unsigned k = 0; k < 3; ++k) {
            scene[i].lo[k] = centres[i % CLUSTERS].lo[k] - r;
            scene[i].hi[k] = centres[i % CLUSTERS].lo[k] + r;
        }
    }
}

/* Every object in one box: all codes tie and the tree orders by id alone. */
static void scene_identical(void)
{
    for (uint32_t i = 0; i < N; ++i) scene[i] = (struct zradidx_box){{10, 10, 10}, {12, 11, 10.5}};
}

/* Reference encoder: a plain bit loop over the axis width, no magic constants. */
static uint64_t reference(unsigned bits, uint32_t x, uint32_t y, uint32_t z)
{
    uint64_t code = 0;
    for (unsigned i = 0; i < bits / 3; ++i) {
        code |= (uint64_t)(x >> i & 1u) << (3 * i);
        code |= (uint64_t)(y >> i & 1u) << (3 * i + 1);
        code |= (uint64_t)(z >> i & 1u) << (3 * i + 2);
    }
    return code;
}

/* Reference cell of a box centre: integer arithmetic on the 2^-7 grid the
   scene lives on, over the 64-wide domain, clamped to its outer cells. */
static uint32_t reference_cell(struct zradidx_box b, unsigned axis, uint32_t cells)
{
    int64_t c128 = (int64_t)(b.lo[axis] * 64.0) + (int64_t)(b.hi[axis] * 64.0);
    if (c128 < 0) return 0;
    if (c128 >= 8192) return cells - 1;
    return (uint32_t)(c128 * (int64_t)(cells - 1) / 8192);
}

static uint64_t reference_code(struct zradidx_box b, unsigned bits)
{
    uint32_t cells = 1u << (bits / 3);
    uint32_t x = reference_cell(b, 0, cells); uint32_t y = reference_cell(b, 1, cells);
    uint32_t z = reference_cell(b, 2, cells);
    return reference(bits, x, y, z);
}

/* Ascending by (morton, id); strict mode separates equal codes by id. */
static bool before(struct zradidx_entry a, struct zradidx_entry b, bool strict)
{
    if (a.morton != b.morton) return a.morton < b.morton;
    return strict ? a.id < b.id : a.id <= b.id;
}

static bool overlaps(const struct zradidx_box *a, const struct zradidx_box *b)
{
    for (unsigned k = 0; k < 3; ++k)
        if (a->lo[k] > b->hi[k] || b->lo[k] > a->hi[k]) return false;
    return true;
}

static double distance2(const struct zradidx_box *b, const double p[3])
{
    double sum = 0;
    for (unsigned k = 0; k < 3; ++k) {
        double d = fmax(fmax(b->lo[k] - p[k], p[k] - b->hi[k]), 0.0);
        sum += d * d;
    }
    return sum;
}

static bool tight(const struct zradidx_node *parent, const struct zradidx_node *a,
                  const struct zradidx_node *b)
{
    for (unsigned k = 0; k < 3; ++k) {
        if (parent->lo[k] != (a->lo[k] < b->lo[k] ? a->lo[k] : b->lo[k])) return false;
        if (parent->hi[k] != (a->hi[k] > b->hi[k] ? a->hi[k] : b->hi[k])) return false;
    }
    return true;
}

static bool same_box(const struct zradidx_node *n, const struct zradidx_box *b)
{
    for (unsigned k = 0; k < 3; ++k)
        if (n->lo[k] != b->lo[k] || n->hi[k] != b->hi[k]) return false;
    return true;
}

/* In-order walk: leaves appear in sorted order at their fixed slots and every
   parent is exactly the union of its two children. */
static uint32_t walk(uint32_t index)
{
    const struct zradidx_node *n = &nodes[index];
    uint32_t after_left, after_right;
    if (n->right == UINT32_MAX) {
        assert(index == object_count - 1 + next_slot);
        assert(n->left == work.entries[next_slot].id);
        assert(n->left < object_count);
        assert(same_box(n, &scene[n->left]));
        return ++next_slot;
    }
    after_left = walk(n->left);
    after_right = walk(n->right);
    assert(after_left < after_right);
    assert(tight(n, &nodes[n->left], &nodes[n->right]));
    return after_right;
}

/* Shape of the tree: one root, every other node claimed exactly once as a
   child, leaves in sorted order, every box tight against the scene. */
static void check_tree(void)
{
    memset(indegree, 0, sizeof indegree);
    assert(tree.object_count == object_count);
    assert(tree.node_count == 2 * object_count - 1);
    assert(tree.nodes == nodes);
    for (uint32_t i = 0; i + 1 < object_count; ++i) {
        ++indegree[nodes[i].left];
        ++indegree[nodes[i].right];
    }
    for (uint32_t i = 0; i < tree.node_count; ++i) assert(indegree[i] == (i == tree.root ? 0u : 1u));
    next_slot = 0;
    assert(walk(tree.root) == object_count);
}

/* The sorted records behind the tree carry the reference codes, ascending. */
static void check_codes(unsigned bits)
{
    for (uint32_t i = 0; i < object_count; ++i) {
        struct zradidx_entry e = work.entries[i];
        assert(e.morton == reference_code(scene[e.id], bits));
        assert(i == 0 || before(work.entries[i - 1], e, true));
    }
}

static void build(unsigned bits)
{
    assert(zradidx_build(&tree, nodes, 2 * N, &work, scene, object_count, bits, domain));
    check_codes(bits);
    check_tree();
}

/* Every overlap result must equal a closed-box scan of the whole scene, as a
   set without duplicates, in full, count-only and capped modes. */
static void check_overlap(void)
{
    for (unsigned q = 0; q < OVERLAP_QUERIES; ++q) {
        struct zradidx_box query = random_box(16);
        uint32_t want = 0, got;
        for (uint32_t i = 0; i < object_count; ++i) want += expected[i] = overlaps(&scene[i], &query);
        memset(actual, 0, sizeof actual);
        got = zradidx_query_overlap(&tree, query, ids, N);
        assert(got == want);
        for (uint32_t j = 0; j < got; ++j) {
            assert(ids[j] < object_count);
            assert(!actual[ids[j]]);
            actual[ids[j]] = 1;
        }
        assert(memcmp(actual, expected, object_count) == 0);
        assert(zradidx_query_overlap(&tree, query, NULL, 0) == want);
        assert(zradidx_query_overlap(&tree, query, ids, 7) == want);
        for (uint32_t j = 0; j < 7 && j < want; ++j) assert(expected[ids[j]]);
        mix(want);
    }
}

/* The k nearest by (squared distance, id), against a full selection scan. */
static void check_knn(void)
{
    for (unsigned q = 0; q < KNN_QUERIES; ++q) {
        double point[3];
        uint32_t wanted = 1 + rnd() % MAX_K;
        for (unsigned k = 0; k < 3; ++k) point[k] = unit();
        if (wanted > object_count) wanted = object_count;
        for (uint32_t i = 0; i < object_count; ++i) distances[i] = distance2(&scene[i], point);
        memset(taken, 0, sizeof taken);
        for (uint32_t j = 0; j < wanted; ++j) {
            uint32_t pick = N;
            for (uint32_t i = 0; i < object_count; ++i)
                if (!taken[i] && (pick == N || distances[i] < distances[pick])) pick = i;
            assert(pick < object_count);
            taken[pick] = 1;
            best[j] = pick;
            best_distance[j] = distances[pick];
        }
        assert(zradidx_query_knn(&tree, point, wanted, ids, distances) == wanted);
        for (uint32_t j = 0; j < wanted; ++j) {
            assert(ids[j] == best[j]);
            assert(distances[j] == best_distance[j]);
            mix_double(best_distance[j]);
        }
    }
}
