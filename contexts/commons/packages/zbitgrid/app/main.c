/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbitgrid/zbitgrid.h>

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { EDGE = 64, LEAVES = 4096, ROOT = 64, RAYS = 384 };

/* Caller storage for one grid. */
struct arena {
    uint64_t leaves[LEAVES], alloc[LEAVES / 64], root[ROOT];
    uint32_t map[LEAVES];
};

static struct arena source_box, grown_box, worn_box;
static struct zbitgrid grid, grown, worn;
static uint8_t dense[EDGE * EDGE * EDGE];
static struct zbitgrid_ray rays[RAYS];
static uint64_t hash = UINT64_C(14695981039346656037);

static void mix(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= value & 255u;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
    }
}

static uint32_t draw(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state >> 8;
}

static bool dense_at(int32_t x, int32_t y, int32_t z)
{
    return dense[((size_t)x * EDGE + (size_t)y) * EDGE + (size_t)z] != 0;
}

static void dense_put(int32_t x, int32_t y, int32_t z)
{
    dense[((size_t)x * EDGE + (size_t)y) * EDGE + (size_t)z] = 1;
}

static bool open(struct zbitgrid *g, struct arena *a)
{
    struct zbitgrid_store st = {0};
    st.leaves = a->leaves;
    st.leaf_cap = LEAVES;
    st.alloc = a->alloc;
    st.alloc_cap = LEAVES / 64;
    st.map = a->map;
    st.map_cap = LEAVES;
    st.root = a->root;
    st.root_cap = ROOT;
    return zbitgrid_init(g, &st, EDGE, EDGE, EDGE, ZBITGRID_LEVELS_3) == ZBITGRID_OK;
}

/* A shell of radius 19 to 21 around the centre, a solid bar and scattered dots. */
static void shape(void)
{
    uint32_t state = UINT32_C(64);
    for (int32_t x = 0; x < EDGE; ++x)
        for (int32_t y = 0; y < EDGE; ++y)
            for (int32_t z = 0; z < EDGE; ++z) {
                double dx = x - 31.5, dy = y - 31.5, dz = z - 31.5;
                double r = sqrt(dx * dx + dy * dy + dz * dz);
                if (r >= 19.0 && r <= 21.0)
                    dense_put(x, y, z);
            }
    for (int32_t x = 6; x < 22; ++x)
        for (int32_t y = 6; y < 22; ++y)
            for (int32_t z = 6; z < 22; ++z)
                dense_put(x, y, z);
    for (uint32_t i = 0; i < 600u; ++i) {
        int32_t x = (int32_t)(draw(&state) % EDGE);
        int32_t y = (int32_t)(draw(&state) % EDGE);
        int32_t z = (int32_t)(draw(&state) % EDGE);
        dense_put(x, y, z);
    }
}

static bool load(void)
{
    for (int32_t x = 0; x < EDGE; ++x)
        for (int32_t y = 0; y < EDGE; ++y)
            for (int32_t z = 0; z < EDGE; ++z)
                if (dense_at(x, y, z) &&
                    zbitgrid_set(&grid, (uint32_t)x, (uint32_t)y, (uint32_t)z) != ZBITGRID_OK)
                    return false;
    return true;
}

/* Dense walk: every voxel on the ray is tested, one axis at a time. */
static bool start(struct zbitgrid_ray ray, int32_t pos[3], int32_t step[3])
{
    bool moving = false;
    for (unsigned a = 0; a < 3; ++a) {
        double o = ray.origin[a], d = ray.dir[a];
        if (!isfinite(o) || !isfinite(d) || !(o >= 0.0 && o < (double)EDGE))
            return false;
        moving = moving || d != 0.0;
        step[a] = (int32_t)((d > 0.0) - (d < 0.0));
        pos[a] = (int32_t)floor(o);
    }
    return moving;
}

static unsigned pick(const int32_t step[3], const double crossing[3])
{
    unsigned a = 2;
    if (step[0] != 0)
        a = 0;
    else if (step[1] != 0)
        a = 1;
    for (unsigned i = 0; i < 3; ++i)
        if (crossing[i] < crossing[a])
            a = i;
    return a;
}

static bool inside(const int32_t pos[3])
{
    return pos[0] >= 0 && pos[1] >= 0 && pos[2] >= 0 && pos[0] < EDGE && pos[1] < EDGE &&
           pos[2] < EDGE;
}

static bool walk(struct zbitgrid_ray ray, struct zbitgrid_hit *out)
{
    struct zbitgrid_hit hit = {{0, 0, 0}, 0.0, 0, 0};
    int32_t pos[3], step[3];
    double arrival = 0.0;
    bool found = false;
    if (!start(ray, pos, step)) {
        *out = hit;
        return false;
    }
    while (inside(pos)) {
        if (dense_at(pos[0], pos[1], pos[2])) {
            found = true;
            hit.t = arrival;
            for (unsigned a = 0; a < 3; ++a)
                hit.voxel[a] = (uint32_t)pos[a];
            break;
        }
        double crossing[3];
        for (unsigned a = 0; a < 3; ++a)
            crossing[a] = (step[a] == 0)
                              ? INFINITY
                              : ((double)(pos[a] + (step[a] > 0)) - ray.origin[a]) / ray.dir[a];
        unsigned a = pick(step, crossing);
        arrival = crossing[a];
        pos[a] += step[a];
        ++hit.steps;
    }
    *out = hit;
    return found;
}

/* Six axis rays from the face centres, eight space diagonals, then random rays. */
static unsigned make_rays(uint32_t *state)
{
    unsigned n = 0;
    for (unsigned s = 0; s < 6; ++s) {
        struct zbitgrid_ray r = {{32.0, 32.0, 32.0}, {0.0, 0.0, 0.0}};
        r.origin[s / 2u] = (s & 1u) ? EDGE - 0.5 : 0.5;
        r.dir[s / 2u] = (s & 1u) ? -1.0 : 1.0;
        rays[n++] = r;
    }
    for (unsigned s = 0; s < 8; ++s) {
        struct zbitgrid_ray r = {{32.0, 32.0, 32.0}, {0.0, 0.0, 0.0}};
        for (unsigned a = 0; a < 3; ++a)
            r.dir[a] = (s & (1u << a)) ? -1.0 : 1.0;
        rays[n++] = r;
    }
    while (n < RAYS) {
        struct zbitgrid_ray r;
        for (unsigned a = 0; a < 3; ++a) {
            r.origin[a] = (double)(draw(state) % (EDGE * 1024u)) / 1024.0;
            r.dir[a] = (double)(draw(state) % 2001u) / 1000.0 - 1.0;
        }
        if (r.dir[0] == 0.0 && r.dir[1] == 0.0 && r.dir[2] == 0.0)
            continue;
        rays[n++] = r;
    }
    return n;
}

static bool parity(unsigned n, uint32_t *hits, uint32_t *saved)
{
    for (unsigned i = 0; i < n; ++i) {
        struct zbitgrid_hit want, got;
        bool hit = walk(rays[i], &want);
        if (zbitgrid_raycast(&grid, rays[i], &got) != hit)
            return false;
        for (unsigned a = 0; a < 3; ++a)
            if (want.voxel[a] != got.voxel[a])
                return false;
        if (want.t != got.t || got.steps > want.steps)
            return false;
        *hits += (uint32_t)hit;
        *saved += want.steps - got.steps;
        mix(hit);
        mix(got.steps);
        mix(got.skips);
    }
    return true;
}

/* Dilate and erode the scene: the dilation covers it, the erosion lies inside it. */
static bool morphology(void)
{
    if (zbitgrid_dilate(&grid, &grown) != ZBITGRID_OK)
        return false;
    if (zbitgrid_erode(&grid, &worn) != ZBITGRID_OK)
        return false;
    for (int32_t x = 0; x < EDGE; ++x)
        for (int32_t y = 0; y < EDGE; ++y)
            for (int32_t z = 0; z < EDGE; ++z) {
                bool on = dense_at(x, y, z);
                if (on != zbitgrid_test(&grid, (uint32_t)x, (uint32_t)y, (uint32_t)z))
                    return false;
                if (on && !zbitgrid_test(&grown, (uint32_t)x, (uint32_t)y, (uint32_t)z))
                    return false;
                if (!on && zbitgrid_test(&worn, (uint32_t)x, (uint32_t)y, (uint32_t)z))
                    return false;
            }
    printf("dilate: %u voxels on %u leaves, FNV-1a-64 %016" PRIx64
           "; erode: %u voxels on %u leaves, FNV-1a-64 %016" PRIx64 "\n",
           zbitgrid_count(&grown), zbitgrid_active_bricks(&grown), zbitgrid_digest(&grown),
           zbitgrid_count(&worn), zbitgrid_active_bricks(&worn), zbitgrid_digest(&worn));
    mix(zbitgrid_digest(&grown));
    mix(zbitgrid_digest(&worn));
    return true;
}

int main(void)
{
    struct zbitgrid_aabb box;
    uint32_t state = UINT32_C(2026), hits = 0, saved = 0;
    unsigned n;
    shape();
    if (!open(&grid, &source_box) || !open(&grown, &grown_box) || !open(&worn, &worn_box) || !load())
        return 1;
    zbitgrid_aabb(&grid, &box);
    printf("%ux%ux%u grid on three levels: %u voxels on %u leaves, bounds (%u,%u,%u)-(%u,%u,%u), "
           "FNV-1a-64 %016" PRIx64 "\n",
           EDGE, EDGE, EDGE, zbitgrid_count(&grid), zbitgrid_active_bricks(&grid), box.min[0],
           box.min[1], box.min[2], box.max[0], box.max[1], box.max[2], zbitgrid_digest(&grid));
    mix(zbitgrid_count(&grid));
    mix(zbitgrid_active_bricks(&grid));
    mix(zbitgrid_digest(&grid));
    if (!morphology())
        return 1;
    n = make_rays(&state);
    if (!parity(n, &hits, &saved)) {
        fputs("ray parity failure\n", stderr);
        return 1;
    }
    printf("%u rays agree with the dense walk: %u hits, %u voxel steps saved, FNV-1a-64 %016" PRIx64 "\n",
           n, hits, saved, hash);
    return 0;
}
