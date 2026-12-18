/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scene.h"
#include <time.h>
#include "zvirtualmesh/zvirtualmesh.h"
#include <inttypes.h>
#include <stdio.h>

static int small_mesh(void)
{
    const zvm_cluster clusters[] = {
        {{-1,0,0},1,0,64,1}, {{1,0,0},1,0,64,2}, {{0,0,0},2,1,48,3}
    };
    const zvm_group_spec groups[] = {{1,0,0}, {1,0,0}, {1,0,2}};
    zvm_hierarchy mesh;
    zvm_view view = {.eye = {0,0,10}, .scale = 100, .threshold = 2};
    zvm_cut cut;
    zvm_cache cache = {.budget = 2};
    if (!zvm_build_hierarchy(&mesh, clusters, 3, groups, 3) ||
        !zvm_select_detail(&cut, &mesh, &view)) return 1;
    for (unsigned i = 0; i < cut.count; ++i)
        if (!zvm_request_page(&cache, mesh.cluster[cut.index[i]].page, 1, true)) return 1;
    uint32_t loaded;
    while (cache.pending)
        if (!zvm_stream(&cache, &loaded)) return 1;
    printf("clusters=%u pages=%u digest=%016" PRIx64 "\n",
           cut.count, zvm_resident_pages(&cache), zvm_digest(&cache));
    return 0;
}

static double measure(struct scene *s)
{
    enum { FRAMES = 1000 };
    clock_t begin = clock();
    for (unsigned i = 0; i < FRAMES; ++i)
        if (!draw(s)) return -1;
    clock_t end = clock();
    if (begin == (clock_t)-1 || end < begin) return -1;
    return (double)(end-begin)*1000 / CLOCKS_PER_SEC / FRAMES;
}

int main(void)
{
    static struct scene s;
    if (small_mesh() || !scene_init(&s) || !draw(&s)) return 1;
    size_t cold = s.frame.pending;
    int fine = coverage(&s,LEAVES);
    for (unsigned i = 1; i < BUDGET; ++i) {
        if (fine < 0 || !s.frame.pending || !load_page(&s,s.requests[0].page_id) ||
            !draw(&s)) return 1;
        fine = coverage(&s,LEAVES);
    }
    if (fine <= 0) return 1;
    double ms = measure(&s);
    if (ms < 0) return 1;
    printf("clusters=%d levels=5 pages=%d resident=%zu bytes=%" PRIu64
           " cold_requests=%zu pending=%zu fine_regions=%d/%d holes=0 "
           "fallbacks=%zu visible=%zu cpu_ms/frame=%.6f\n",
           CLUSTERS, LEAVES, s.cache.resident, s.cache.vram_bytes, cold,
           s.frame.pending, fine, LEAVES, s.frame.fallbacks, s.frame.count, ms);
    restrict_view(&s);
    ms = measure(&s);
    if (ms < 0 || coverage(&s,32) < 0) return 1;
    printf("culled_regions=%d/%d visited_nodes=%zu/%d cpu_ms/frame=%.6f\n",
           LEAVES-32,LEAVES,s.frame.visited,GROUPS,ms);
    return 0;
}
