/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialhash/zspatialhash.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 256 };
typedef struct {
    bool seen[N][N];
    uint64_t last, count;
} matches;

static void record(uint32_t i, uint32_t j, void *context)
{
    matches *m = context;
    assert(i < N && j < N && i != j);
    uint64_t key = (uint64_t)i * N + j;
    assert(!m->seen[i][j] && (!m->count || key > m->last));
    m->seen[i][j] = true;
    m->last = key;
    ++m->count;
}

static bool oracle(zsh_point a, zsh_point b)
{
    double dx = a.x - b.x, dy = a.y - b.y, dz = a.z - b.z;
    return dx*dx + dy*dy + dz*dz <= 1;
}

static uint64_t compare(const zsh_grid *g)
{
    matches neighbors = {0}, pairs = {0};
    zsh_result all = zsh_pairs(g, 1, record, &pairs);
    assert(all.ok && all.count == pairs.count && all.count > 0);
    for (unsigned i = 0; i < N; ++i) {
        uint64_t before = neighbors.count;
        zsh_result row = zsh_neighbors(g, i, 1, record, &neighbors);
        assert(row.ok && row.count == neighbors.count - before);
        for (unsigned j = 0; j < N; ++j) {
            bool near = oracle(g->points[i], g->points[j]);
            assert(neighbors.seen[i][j] == (i != j && near));
            assert(pairs.seen[i][j] == (i < j && near));
        }
    }
    assert(neighbors.count == 2 * all.count);
    return all.digest;
}

static uint64_t cloud(void)
{
    zsh_point p[N];
    uint32_t ids[N];
    zsh_bucket b[521];
    zsh_grid g;
    for (int i = 0; i < N; ++i) {
        double scale = i % 3 ? 0.125 : 0.003;
        p[i] = (zsh_point){(i*37%97-48)*scale, (i*71%89-44)*scale, (i*13%53-26)*scale};
    }
    assert(zsh_build(&g, p, N, 1, b, 16, ids, N));
    assert(g.load_factor == 16 && g.collisions == N - g.occupied && g.max_bucket >= 16);
    assert(b[0].start == 0 && b[15].end == N);
    for (unsigned k = 1; k < 16; ++k) assert(b[k].start == b[k-1].end);
    uint64_t digest = compare(&g);
    assert(digest == UINT64_C(0xba5ac252a0c066c9));
    assert(zsh_build(&g, p, N, 1, b, 1, ids, N));
    assert(g.max_bucket == N && g.collisions == N-1 && compare(&g) == digest);
    assert(zsh_build(&g, p, N, 1, b, 521, ids, N));
    assert(compare(&g) == digest);
    return digest;
}

static void boundaries(void)
{
    zsh_grid g;
    zsh_point p[] = {{-1,0,0}, {0,0,0}, {1e-9,0,0}, {-1,0,0}};
    zsh_bucket b[31];
    uint32_t ids[4];
    assert(zsh_build(&g, p, 4, 1, b, 31, ids, 4));
    matches m = {0};
    assert(zsh_neighbors(&g, 0, 1, record, &m).count == 2);
    assert(m.seen[0][1] && !m.seen[0][2] && m.seen[0][3]);
    assert(zsh_pairs(&g, 1, NULL, NULL).count == 4);
    assert(zsh_pairs(&g, 0.25, NULL, NULL).count == 2);
    p[0].x = INT32_MIN;
    p[1].x = INT32_MAX;
    assert(zsh_build(&g, p, 2, 1, b, 31, ids, 4));
    assert(zsh_pairs(&g, 1, NULL, NULL).count == 0);
    p[0].x = 0;
    p[1].x = DBL_MIN;
    assert(zsh_build(&g, p, 2, DBL_MIN, b, 31, ids, 4));
    assert(zsh_pairs(&g, DBL_MIN / 2, NULL, NULL).count == 0);
}

static void rounded_face(void)
{
    zsh_point p[] = {{-DBL_TRUE_MIN,0,0}, {1,0,0}};
    zsh_bucket b[521];
    uint32_t ids[2];
    zsh_grid g;
    assert(oracle(p[0], p[1]));
    for (unsigned m = 1; m <= 521; m += 520) {
        assert(zsh_build(&g, p, 2, 1, b, m, ids, 2));
        assert(zsh_neighbors(&g, 0, 1, NULL, NULL).count == 1);
        assert(zsh_neighbors(&g, 1, 1, NULL, NULL).count == 1);
        assert(zsh_pairs(&g, 1, NULL, NULL).count == 1);
    }
}

static void guards(void)
{
    zsh_grid g;
    zsh_point p[2] = {0};
    zsh_bucket b[2];
    uint32_t ids[2];
    assert(zsh_build(&g, NULL, 0, 1, b, 2, NULL, 0));
    zsh_result empty = zsh_pairs(&g, 1, NULL, NULL);
    assert(empty.ok && !empty.count && empty.digest == UINT64_C(14695981039346656037));
    assert(!zsh_neighbors(&g, 0, 1, NULL, NULL).ok);
    assert(zsh_build(&g, p, 1, 1, b, 2, ids, 1));
    assert(zsh_neighbors(&g, 0, 1, NULL, NULL).ok);
    assert(!zsh_pairs(&g, 1, NULL, NULL).count);
    assert(!zsh_pairs(NULL, 1, NULL, NULL).ok);
    assert(!zsh_neighbors(&g, 1, 1, NULL, NULL).ok);
    assert(!zsh_pairs(&g, 1.1, NULL, NULL).ok);
    double invalid[] = {0, -1, NAN, INFINITY};
    for (unsigned k = 0; k < 4; ++k) {
        assert(!zsh_pairs(&g, invalid[k], NULL, NULL).ok);
        assert(!zsh_build(&g, p, 2, invalid[k], b, 2, ids, 2));
    }
    assert(!zsh_build(NULL, p, 2, 1, b, 2, ids, 2));
    assert(!zsh_build(&g, NULL, 2, 1, b, 2, ids, 2));
    assert(!zsh_build(&g, p, 2, 1, NULL, 2, ids, 2));
    assert(!zsh_build(&g, p, 2, 1, b, 0, ids, 2));
    assert(!zsh_build(&g, p, 2, 1, b, 2, NULL, 2));
    assert(!zsh_build(&g, p, 2, 1, b, 2, ids, 1));
    assert(!zsh_build(&g, p, 2, 1, b, 2, &b[1].start, 2));
    assert(!zsh_build(&g, p, 2, 1, b, 2, (uint32_t *)&p[1], 2));
    double bad[] = {NAN, INFINITY, DBL_MAX, -0x1p31-0.5, 0x1p31};
    for (unsigned k = 0; k < 5; ++k) {
        p[1].z = bad[k];
        assert(!zsh_build(&g, p, 2, 1, b, 2, ids, 2));
    }
    assert(!zsh_build(&g, p, 2, DBL_MIN, b, 2, ids, 2));
}

int main(void)
{
    guards();
    boundaries();
    rounded_face();
    printf("%016" PRIx64 "\n", cloud());
    return 0;
}
