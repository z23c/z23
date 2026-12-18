// SPDX-License-Identifier: Apache-2.0
#ifndef ZINS_WORLD_H
#define ZINS_WORLD_H
#include "zinstancing/zinstancing.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

enum { limit = 1000000, cells = 256, side = 512, samples = (4*side*side-1)/3,
       meshes = 5, materials = 3, buckets = meshes * materials * 4 };

static float x[limit], y[limit], z[limit], radius[limit], depth[samples];
static uint32_t mesh[limit], material[limit], start[cells+1], ids[limit];
static struct zins_item items[limit];
static zins_sphere clusters[cells];
static zins_geometry geometry[meshes*4];
static uint32_t cursor[buckets], keys[buckets];
static zins_draw_indirect draw[buckets];
static zins_world world = {
    0, cells, meshes, materials, x, y, z, radius, mesh, material, clusters, start, geometry
};
static zins_view view = {
    .plane = {{1,0,1,0},{-1,0,1,0},{0,1,1,0},{0,-1,1,0},{0,0,1,-1},{0,0,-1,160}},
    .near_z = 1, .focal_pixels = side/2, .lod_pixels = {14,6,2},
    .side = side, .hiz = depth, .samples = samples
};
static zins_output out = {
    .capacity = limit, .buckets = buckets, .ids = ids, .items = items,
    .cursor = cursor, .draw_key = keys, .draw = draw
};

static bool author(uint32_t n)
{
    world.count = n;
    for (unsigned k = 0; k < meshes*4; ++k)
        geometry[k] = (zins_geometry){3u * (k/4+1) * (4096u >> (3*(k%4))),
                                      k*65536u, -(int32_t)k};
    for (unsigned c = 0; c < cells; ++c) {
        float cx = (2*(int)(c%16)-15)*20, cz = 25 + 10*(c/16);
        clusters[c] = (zins_sphere){cx, 0, cz, 4};
        start[c] = c*n/cells;
        for (unsigned i = start[c]; i < (c+1)*n/cells; ++i) {
            x[i] = cx + (int)(i%17)*0.125f - 1;
            y[i] = (int)(i/17%17)*0.125f - 1;
            z[i] = cz + (int)(i/289%17)*0.125f - 1;
            radius[i] = (1u << (i%4))*0.125f;
            mesh[i] = i%meshes;
            material[i] = i%materials;
        }
    }
    start[cells] = n;
    for (unsigned i = 0; i < side*side; ++i)
        depth[i] = i%side < side/2 ? 1.0f/70 : 0;
    return zins_build_hiz(depth, samples, side);
}

// Every sphere is strictly separated from the clipping planes and wall edge.
// Thus a center ray gives the exact answer for this authored scene.
static bool oracle(unsigned i)
{
    return x[i] >= -z[i] && x[i] <= z[i] && y[i] >= -z[i] && y[i] <= z[i] &&
           z[i] >= 1 && z[i] <= 160 && (x[i] > 0 || z[i] < 70);
}

static unsigned expected_key(unsigned i)
{
    double pixels = side * radius[i] / (double)z[i];
    unsigned lod = (pixels < 14) + (pixels < 6) + (pixels < 2);
    return (mesh[i]*materials + material[i])*4 + lod;
}

static bool seen[limit];

static bool matches_geometry(uint32_t key, zins_draw_indirect d)
{
    zins_geometry g = geometry[key/4/materials*4 + key%4];
    return g.index_count == d.index_count && g.first_index == d.first_index &&
           g.vertex_offset == d.vertex_offset;
}

static bool check_batch(unsigned j, uint32_t first)
{
    zins_draw_indirect d = draw[j];
    if (keys[j] >= buckets || (j && keys[j-1] >= keys[j]) || d.first_instance != first ||
        !d.instance_count || d.instance_count > world.count-first)
        return false;
    if (!matches_geometry(keys[j], d))
        return false;
    for (unsigned k = first; k < first+d.instance_count; ++k) {
        unsigned i = ids[k];
        if (i >= world.count || seen[i] || expected_key(i) != keys[j] ||
            (k > first && ids[k-1] >= i))
            return false;
        seen[i] = true;
    }
    return true;
}

static bool verify(void)
{
    uint32_t total = 0;
    uint64_t authored = 0, submitted = 0;
    for (unsigned i = 0; i < world.count; ++i)
        seen[i] = false;
    for (unsigned j = 0; j < out.draws; ++j) {
        if (!check_batch(j, total))
            return false;
        total += draw[j].instance_count;
    }
    for (unsigned i = 0; i < world.count; ++i) {
        if (seen[i] != oracle(i))
            return false;
        authored += (mesh[i]+1)*4096;
        if (seen[i])
            submitted += (mesh[i]+1)*(4096 >> (3*(expected_key(i)%4)));
    }
    return total && total == out.visible && authored == out.authored_triangles &&
           submitted == out.submitted_triangles && 10*submitted < authored &&
           out.clusters_skipped && out.tested < world.count;
}

static bool qualify(uint32_t n)
{
    if (!author(n))
        return false;
    clock_t begin = clock();
    if (!zins_cull(&world, &view, &out))
        return false;
    clock_t end = clock();
    uint8_t hash[32];
    if (begin == (clock_t)-1 || end == (clock_t)-1 || !verify() || !zins_digest(&out, hash))
        return false;
    fprintf(stderr, "CPU %.3f ms\n", 1000.0*(end-begin)/CLOCKS_PER_SEC);
    printf("%u instances, %u clusters skipped, %u tested, %u visible, %u draws, "
           "triangles %" PRIu64 " -> %" PRIu64 ", false culls 0, SHA3-256 ",
           n, out.clusters_skipped, out.tested, out.visible, out.draws,
           out.authored_triangles, out.submitted_triangles);
    for (unsigned i = 0; i < 32; ++i)
        printf("%02x", hash[i]);
    puts("");
    return true;
}
#endif
