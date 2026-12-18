/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVM_SCENE_H
#define ZVM_SCENE_H
#include "zvirtualmesh/zvirtualmesh.h"

enum { GROUPS = 341, LEAVES = 256, FIRST_LEAF = 85, CLUSTERS = 16384,
       BUDGET = 32, PAGE_BYTES = 4096 };

struct scene {
    struct zvm_cluster_desc clusters[CLUSTERS];
    struct zvm_group_desc groups[GROUPS];
    struct zvm_bvh_node nodes[GROUPS];
    struct zvm_page_slot slots[BUDGET];
    struct zvm_stack_entry stack[5];
    struct zvm_page_request requests[LEAVES];
    size_t visible[CLUSTERS];
    struct zvm_paged_dag dag;
    struct zvm_page_cache cache;
    struct zvm_frame frame;
    zvm_view view;
};

/* Level-order four-way subdivision. Each leaf spans one unit. */
static unsigned span_of(unsigned group, unsigned *start)
{
    unsigned first = 0, width = LEAVES;
    while (group >= 4*first+1) {
        first = 4*first+1;
        width /= 4;
    }
    *start = (group-first)*width;
    return width;
}

static size_t populate(struct scene *s, unsigned i, size_t offset)
{
    unsigned start;
    unsigned width = span_of(i,&start);
    bool leaf = i >= FIRST_LEAF;
    size_t count = leaf ? 63 + (start < LEAVES-(2*FIRST_LEAF-1)) : 1 + (i != 0);
    unsigned page = leaf ? 4 + start%252 : i >= 21 ? 3 : i >= 5 ? 2 : i != 0;
    s->groups[i] = (struct zvm_group_desc){offset,count,4*i+1,leaf ? 0 : 4};
    for (size_t j = 0; j < count; ++j) {
        s->clusters[offset++] = (struct zvm_cluster_desc){
            .center = {start + width*0.5f,0,0}, .radius = width*0.5f,
            .lod_error = leaf ? 0 : width, .page_id = page,
            .group_id = i, .parent_group_id = i ? (i-1)/4 : ZVM_NO_GROUP,
            .tri_count = 32
        };
    }
    return offset;
}

static bool load_page(struct scene *s, uint32_t page)
{
    /* Synthetic tags stand in for a verified page directory. */
    return zvm_cache_install(&s->cache,page,page+1,PAGE_BYTES,page == 0);
}

static bool scene_init(struct scene *s)
{
    size_t offset = 0;
    for (unsigned i = 0; i < GROUPS; ++i) offset = populate(s,i,offset);
    s->dag = (struct zvm_paged_dag){s->clusters,offset,s->groups,s->nodes,GROUPS};
    s->cache = (struct zvm_page_cache){.slots=s->slots,.max_resident_pages=BUDGET,
                                       .max_vram_bytes=BUDGET*PAGE_BYTES};
    s->frame = (struct zvm_frame){.stack=s->stack,.stack_capacity=5,
        .visible=s->visible,.visible_capacity=CLUSTERS,
        .requests=s->requests,.request_capacity=LEAVES};
    s->view = (zvm_view){.eye={0,0,300},.scale=1000,.threshold=1};
    return offset == CLUSTERS && zvm_paged_build(&s->dag) && load_page(s,0);
}

static bool draw(struct scene *s)
{
    return zvm_paged_select(&s->dag,&s->view,&s->cache,&s->frame);
}

static bool hidden(void *context, const double p[3], double radius)
{
    (void)context;
    return p[0]-radius >= 32;
}

static void restrict_view(struct scene *s)
{
    s->view = (zvm_view){.eye={0,0,300},.scale=1000,.threshold=1,.planes=6,
        .plane={{1,0,0,0},{-2,0,0,255},{0,1,0,1},{0,-1,0,1},{0,0,1,1},{0,0,-1,1}}};
    s->frame.occluded = hidden;
}

static bool resident(const struct scene *s, uint32_t id)
{
    for (size_t i = 0; i < s->cache.resident; ++i)
        if (s->slots[i].page_id == id) return true;
    return false;
}

/* Verify resident, ordered complete peers and an exact partition of the view. */
static int coverage(const struct scene *s, unsigned expected)
{
    unsigned cursor = 0;
    int fine = 0;
    for (size_t j = 0; j < s->frame.count;) {
        if (s->visible[j] >= CLUSTERS) return -1;
        unsigned group = s->clusters[s->visible[j]].group_id;
        const struct zvm_group_desc *g = s->groups+group;
        unsigned start;
        unsigned width = span_of(group,&start);
        if (start != cursor || g->cluster_count > s->frame.count-j) return -1;
        for (size_t k = 0; k < g->cluster_count; ++k)
            if (s->visible[j++] != g->first_cluster+k ||
                !resident(s,s->clusters[g->first_cluster+k].page_id)) return -1;
        cursor += width;
        fine += width == 1;
    }
    return cursor == expected ? fine : -1;
}
#endif
