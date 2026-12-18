/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scene.h"
#include "zvirtualmesh/zvirtualmesh.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

static bool blank(const void *ptr, size_t n)
{
    const unsigned char *bytes = ptr;
    for (size_t i = 0; i < n; ++i)
        if (bytes[i]) return false;
    return true;
}

static int geometry_invalid(zvm_hierarchy *m, zvm_cluster *input, zvm_group_spec *groups)
{
    zvm_cut cut;
    zvm_view v = {.eye = {-4,0,11}, .scale = NAN, .threshold = 1};
    memset(&cut, 1, sizeof cut);
    CHECK(!zvm_select_detail(&cut, m, &v) && blank(&cut, sizeof cut));
    groups[3].first_child = 0;
    CHECK(!zvm_build_hierarchy(m, input, 6, groups, 5) && blank(m, sizeof *m));
    groups[3].first_child = 1;
    input[5].radius = -1;
    CHECK(!zvm_build_hierarchy(m, input, 6, groups, 5) && blank(m, sizeof *m));
    CHECK(!zvm_build_hierarchy(m, input, ZVM_MAX+1, groups, 5));
    return 0;
}

static int geometry(void)
{
    zvm_cluster input[] = {
        {{-4,0,0},1,0,120,1}, {{4,0,0},1,0,120,2},
        {{-4,0,0},1,1,32,3}, {{-4,0,0},1,0,32,4},
        {{4,0,0},1,2,64,5}, {{0,0,0},0,0.5f,64,6}
    };
    zvm_group_spec groups[] = {{1,0,0},{1,0,0},{2,0,1},{1,1,1},{1,2,2}};
    zvm_hierarchy m;
    zvm_cut cut;
    zvm_view v = {.eye = {-4,0,11}, .scale = 10, .threshold = 1};
    CHECK(zvm_build_hierarchy(&m, input, 6, groups, 5));
    CHECK(m.group[4].error == 2 && m.group[4].radius == 5);
    CHECK(m.group[0].parent == 2 && m.group[2].parent == 4);
    CHECK(zvm_select_detail(&cut, &m, &v));
    CHECK(cut.count == 3 && cut.index[0] == 1 && cut.index[1] == 2 && cut.index[2] == 3);
    v.eye[0] = 0;
    v.eye[2] = 25;
    CHECK(zvm_select_detail(&cut, &m, &v) && cut.count == 1 && cut.index[0] == 5);
    v.eye[2] = 0;
    v.threshold = 0;
    CHECK(zvm_select_detail(&cut, &m, &v) && cut.count == 2);
    CHECK(cut.index[0] == 0 && cut.index[1] == 1);
    v.planes = 1;
    v.plane[0][0] = 2;
    v.plane[0][3] = -10;
    CHECK(zvm_select_detail(&cut, &m, &v) && cut.count == 1 && cut.index[0] == 1);
    v.plane[0][3] = -11;
    CHECK(zvm_select_detail(&cut, &m, &v) && cut.count == 0);
    return geometry_invalid(&m, input, groups);
}

static int residency_evict(zvm_cache *c, uint64_t digest)
{
    uint32_t id;
    CHECK(!zvm_stream(c, &id) && !id && zvm_digest(c) == digest);
    CHECK(zvm_unpin(c, 5) && !zvm_evict(c, &id) && !id);
    CHECK(zvm_unpin(c, 5) && !zvm_unpin(c, 5));
    CHECK(zvm_stream(c, &id) && id == 9 && c->lru[0].id == 3);
    CHECK(zvm_unpin(c, 3) && zvm_unpin(c, 9));
    CHECK(zvm_request_page(c, 3, 0, false));
    CHECK(zvm_evict(c, &id) && id == 9);
    for (unsigned i = 0; i < ZVM_PAGES; ++i)
        CHECK(zvm_request_page(c, i+10, i, false));
    CHECK(!zvm_request_page(c, 0, 100, true));
    CHECK(zvm_request_page(c, 10, UINT32_MAX, true) && c->queue[0].id == 10);
    CHECK(zvm_unpin(c, 10) && zvm_stream(c, &id) && id == 10);
    return 0;
}

static int residency(uint64_t *digest)
{
    zvm_cache c = {.budget = 2};
    uint32_t id;
    CHECK(zvm_request_page(&c, 9, 4, true));
    CHECK(zvm_request_page(&c, 3, 4, true));
    CHECK(zvm_request_page(&c, 5, 1, false));
    CHECK(c.queue[0].id == 3 && c.queue[1].id == 9);
    CHECK(zvm_request_page(&c, 5, 7, true) && c.pending == 3);
    CHECK(zvm_stream(&c, &id) && id == 5);
    CHECK(zvm_stream(&c, &id) && id == 3 && zvm_resident_pages(&c) == 2);
    CHECK(zvm_request_page(&c, 5, 0, true));
    *digest = zvm_digest(&c);
    CHECK(*digest == UINT64_C(0xff5f00caee6d328d));
    return residency_evict(&c, *digest);
}

static int budgets(void)
{
    struct zvm_page_slot slots[4];
    struct zvm_page_cache c = {.slots=slots,.max_resident_pages=4,.max_vram_bytes=12};
    for (unsigned i = 0; i < 4; ++i)
        CHECK(zvm_cache_install(&c,i,i+10,3,i == 0));
    CHECK(zvm_cache_pin(&c,0) && zvm_cache_unpin(&c,0));
    CHECK(zvm_cache_pin(&c,1) && zvm_cache_pin(&c,1) && zvm_cache_unpin(&c,1));
    CHECK(zvm_cache_touch(&c,2) && zvm_cache_install(&c,4,14,3,false));
    CHECK(!zvm_cache_touch(&c,3) && slots[2].page_id == 2);
    CHECK(!zvm_cache_install(&c,4,15,3,false));
    CHECK(!zvm_cache_install(&c,5,15,7,false));
    CHECK(c.resident == 4 && c.vram_bytes == 12 && slots[3].digest == 14);
    CHECK(zvm_cache_install(&c,5,15,6,false));
    CHECK(c.resident == 3 && c.vram_bytes == 12 && slots[2].page_id == 5);
    CHECK(zvm_cache_unpin(&c,1) && zvm_cache_install(&c,6,16,9,false));
    CHECK(c.resident == 2 && slots[0].root && slots[0].page_id == 0);
    return 0;
}

static int large_group(void)
{
    enum { N = 65537 };
    static struct zvm_cluster_desc clusters[N];
    static size_t visible[N];
    for (size_t i = 0; i < N; ++i)
        clusters[i] = (struct zvm_cluster_desc){.page_id=7,.tri_count=1,
                                              .parent_group_id=ZVM_NO_GROUP};
    clusters[N-1].center[0] = 10;
    clusters[N-1].page_id = 8;
    struct zvm_group_desc group = {.cluster_count=N};
    struct zvm_bvh_node node;
    struct zvm_paged_dag dag = {clusters,N,&group,&node,1};
    struct zvm_page_slot slots[2];
    struct zvm_page_cache cache = {.slots=slots,.max_resident_pages=2,.max_vram_bytes=2};
    struct zvm_stack_entry stack;
    struct zvm_frame frame = {.stack=&stack,.stack_capacity=1,
                              .visible=visible,.visible_capacity=N};
    zvm_view view = {.scale=1,.planes=1,.plane={{-1,0,0,5}}};
    CHECK(zvm_paged_build(&dag) && node.radius == 5);
    CHECK(zvm_cache_install(&cache,7,1,1,true));
    CHECK(zvm_paged_select(&dag,&view,&cache,&frame) && frame.count == N-1);
    view.planes = 0;
    CHECK(!zvm_paged_select(&dag,&view,&cache,&frame) && !frame.count);
    CHECK(zvm_cache_install(&cache,8,2,1,true));
    CHECK(zvm_paged_select(&dag,&view,&cache,&frame) && frame.count == N);
    CHECK(visible[N-1] == N-1);
    return 0;
}

static int replay(struct scene *s)
{
    static size_t indices[CLUSTERS];
    struct zvm_page_request q[LEAVES];
    size_t count = s->frame.count, pending = s->frame.pending;
    memcpy(indices,s->visible,count*sizeof *indices);
    memcpy(q,s->requests,pending*sizeof *q);
    CHECK(draw(s) && count == s->frame.count && pending == s->frame.pending);
    CHECK(!memcmp(indices,s->visible,count*sizeof *indices));
    bool seen[LEAVES] = {false};
    for (size_t i = 0; i < pending; ++i) {
        CHECK(q[i].page_id == s->requests[i].page_id && q[i].page_id < LEAVES);
        CHECK(!seen[q[i].page_id]);
        seen[q[i].page_id] = true;
        CHECK(!memcmp(&q[i].priority,&s->requests[i].priority,sizeof(double)));
        if (i) CHECK(q[i-1].priority > q[i].priority ||
                     (q[i-1].priority == q[i].priority && q[i-1].page_id < q[i].page_id));
    }
    return 0;
}

static int boundaries(struct scene *s)
{
    s->view.eye[0] = 128;
    s->view.eye[2] = 384;
    s->view.scale = 1;
    CHECK(draw(s) && !s->frame.pending && s->frame.count == 1);
    s->view.threshold = 0.99f;
    CHECK(draw(s) && s->frame.pending == 1 && s->requests[0].page_id == 1);
    CHECK(load_page(s,1) && draw(s) && s->frame.count == 8 && !s->frame.pending);
    s->frame.visible_capacity = 3;
    CHECK(!draw(s) && !s->frame.count);
    s->frame.stack_capacity = 1;
    CHECK(!draw(s) && !s->frame.count);
    s->clusters[1].parent_group_id = 1;
    CHECK(!zvm_paged_build(&s->dag));
    return 0;
}

static int partial_group(struct scene *s)
{
    CHECK(scene_init(s));
    s->clusters[8].page_id = 99; /* Last peer of the fourth child. */
    CHECK(zvm_paged_build(&s->dag) && load_page(s,1));
    s->view.eye[0] = 128;
    s->view.eye[2] = 384;
    s->view.scale = 1;
    s->view.threshold = 0.99f;
    CHECK(draw(s) && s->frame.count == 1 && s->visible[0] == 0);
    CHECK(s->frame.pending == 1 && s->requests[0].page_id == 99);
    CHECK(load_page(s,99) && draw(s) && s->frame.count == 8);
    CHECK(coverage(s,LEAVES) == 0 && !s->frame.pending);
    return 0;
}

static int pressure(struct scene *s);

static int stream_scene(void)
{
    static struct scene s;
    CHECK(!partial_group(&s));
    CHECK(scene_init(&s) && draw(&s) && s.frame.pending == 255);
    CHECK(s.frame.count == 1 && s.visible[0] == 0 && coverage(&s,LEAVES) == 0);
    CHECK(!replay(&s));
    s.frame.request_capacity = 3;
    CHECK(draw(&s) && s.frame.pending == 3);
    for (unsigned i = 0; i < 3; ++i) CHECK(s.requests[i].page_id == i+1);
    s.frame.request_capacity = LEAVES;
    int fine = 0;
    for (unsigned i = 1; i < BUDGET; ++i) {
        CHECK(s.frame.pending && load_page(&s,s.requests[0].page_id) && draw(&s));
        int next = coverage(&s,LEAVES);
        CHECK(next >= fine && s.cache.vram_bytes == (i+1)*PAGE_BYTES);
        fine = next;
    }
    CHECK(fine == 32 && !replay(&s));
    return pressure(&s);
}

static int pressure(struct scene *s)
{
    restrict_view(s);
    s->frame.occluded = NULL;
    CHECK(draw(s) && coverage(s,128) >= 0);
    s->frame.occluded = hidden;
    CHECK(draw(s) && coverage(s,32) >= 0 && s->frame.visited*100 < GROUPS*15);
    s->frame.occluded = NULL;
    s->view.planes = 0;
    for (unsigned i = 4; i < LEAVES; ++i) {
        CHECK(load_page(s,i) && draw(s) && coverage(s,LEAVES) >= 0);
        CHECK(s->cache.resident == BUDGET && s->cache.vram_bytes == BUDGET*PAGE_BYTES);
    }
    CHECK(zvm_cache_touch(&s->cache,0) && scene_init(s));
    return boundaries(s);
}

int main(void)
{
    uint64_t digest = 0;
    int line = geometry();
    if (!line) line = residency(&digest);
    if (!line) line = budgets();
    if (!line) line = large_group();
    if (!line) line = stream_scene();
    if (line) {
        fprintf(stderr, "check failed at line %d\n", line);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
