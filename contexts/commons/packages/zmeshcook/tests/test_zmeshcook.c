/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmc_checks.h"
#include "zmc_boundaries.h"

#include <inttypes.h>
#include <string.h>

static struct zmc_cluster decoded[CLUSTERS];
static uint32_t page_ids[CLUSTERS], old_clusters[CLUSTERS], group_page[GROUPS];
static struct zvm_group_desc vm_groups[GROUPS];
static struct zvm_bvh_node nodes[GROUPS];
static struct zvm_cluster_desc vm_clusters[CLUSTERS];
static struct zvm_page_slot slots[CLUSTERS];
static struct zgs_page_desc streams[CLUSTERS];
static uint8_t tampered[BUDGET];

struct page_check {
    uint64_t digest;
    uint32_t count, lossy;
};

static double distance(struct zmsh_vec3 a, struct zmsh_vec3 b)
{
    return hypot(hypot((double)a.x-b.x, (double)a.y-b.y), (double)a.z-b.z);
}

static bool verify_cluster(uint32_t id, uint32_t *lossy)
{
    const struct zmc_cluster *a = clusters+id;
    struct zmc_cluster *b = decoded+id;
    if (a->group != b->group || a->vertex_count != b->vertex_count ||
        a->triangle_count != b->triangle_count || (a->exact & ~b->exact) ||
        memcmp(a->triangle, b->triangle, 3*a->triangle_count) != 0) return false;
    for (uint32_t k = 0; k < a->vertex_count; ++k) {
        double delta = distance(a->position[k], b->position[k]);
        double quant = 0.001*a->bounds.radius +
            0x1p-20*(fabs(a->position[k].x)+fabs(a->position[k].y)+fabs(a->position[k].z));
        if (!isfinite(delta) || delta > quant ||
            (((b->exact >> k) & 1u) && delta != 0) ||
            (groups[a->group].level == 0 && delta != 0) ||
            distance(a->normal[k], b->normal[k]) > 0.0005) return false;
        if (fabs(distance(a->normal[k], (struct zmsh_vec3){0}) - 1) > 1e-6) return false;
        *lossy += delta != 0;
        b->vertex_id[k] = a->vertex_id[k];
    }
    return true;
}

static bool rejects_damage(const struct zmc_page *p, const uint8_t *bytes)
{
    enum { HEADER_BYTES = 24 };
    struct zmc_cluster unused[16];
    struct zmc_page rejected;
    if (p->cluster_count > sizeof unused/sizeof *unused) return false;
    size_t digest = p->bytes-ZMC_DIGEST_BYTES;
    const size_t offsets[] = {
        0, 4, 8, 12, 16, 20,
        HEADER_BYTES, (HEADER_BYTES+digest)/2, digest-1,
        digest, digest+ZMC_DIGEST_BYTES/2, p->bytes-1
    };
    memcpy(tampered, bytes, p->bytes);
    for (size_t i = 0; i < sizeof offsets/sizeof *offsets; ++i) {
        size_t k = offsets[i];
        tampered[k] ^= 1u;
        if (zmc_unpack_page(tampered, p->bytes, &rejected, unused, p->cluster_count) ||
            rejected.id) {
            fprintf(stderr, "page %u accepted damage at byte %zu\n", p->id, k);
            return false;
        }
        tampered[k] ^= 1u;
    }
    return !zmc_unpack_page(bytes, p->bytes-1, &rejected, unused, 16) && !rejected.id &&
           !zmc_unpack_page(bytes, p->bytes, &rejected, unused, 0) && !rejected.id;
}

static bool verify_page_header(const struct zmc_page *p, const struct zmc_page *copy)
{
    return memcmp(copy->digest, p->digest, ZMC_DIGEST_BYTES) == 0 &&
           copy->first_cluster == p->first_cluster && copy->cluster_count == p->cluster_count;
}

static bool page(void *context, const struct zmc_page *p, const uint8_t *bytes)
{
    struct page_check *check = context;
    struct zmc_page copy;
    if (p->bytes > BUDGET || p->id != check->count+1 ||
        !zmc_unpack_page(bytes, p->bytes, &copy, decoded+p->first_cluster, p->cluster_count) ||
        !verify_page_header(p, &copy)) return false;
    if (!rejects_damage(p, bytes)) return false;
    if (!group_page[p->group]) group_page[p->group] = p->id;
    uint32_t parent = groups[p->group].parent;
    uint32_t prerequisite = parent == ZMC_NONE ? 0 : group_page[parent];
    if ((parent != ZMC_NONE && !prerequisite) ||
        !zmc_stream_page(&mesh, p, prerequisite, streams+check->count)) return false;
    for (uint32_t i = p->first_cluster; i < p->first_cluster+p->cluster_count; ++i) {
        if (page_ids[i] || !verify_cluster(i, &check->lossy)) return false;
        page_ids[i] = p->id;
    }
    ++check->count;
    check->digest = digest_step(check->digest, copy.digest);
    return true;
}

static bool verify_cut(const uint32_t *cut, size_t count)
{
    return verify_cut_border(cut, count, decoded);
}

static bool install(struct zvm_page_cache *c, uint32_t page_count, bool roots)
{
    for (uint32_t i = 0; i < page_count; ++i) {
        const struct zgs_page_desc *p = streams+i;
        if (p->pinned != roots) continue;
        if (!zvm_cache_install(c, (uint32_t)p->page_id, p->page_id,
                               p->uncompressed_vram_bytes, p->pinned)) return false;
    }
    return true;
}

static bool compare_runtime(const zvm_view *view, const struct zvm_frame *frame)
{
    size_t count;
    if (!zmc_select_cut(&mesh, view, visible, CLUSTERS, &count) || count != frame->count) return false;
    bool found[CLUSTERS] = {0};
    for (size_t i = 0; i < count; ++i) found[visible[i]] = true;
    for (size_t i = 0; i < count; ++i)
        if (!found[old_clusters[frame->visible[i]]]) return false;
    return true;
}

static bool verify_runtime_nodes(const struct zvm_paged_dag *dag)
{
    for (uint32_t i = 0; i < dag->group_count; ++i) {
        const struct zmc_group *g = groups+clusters[old_clusters[vm_groups[i].first_cluster]].group;
        const struct zvm_bvh_node *n = dag->nodes+i;
        double parent_error = g->parent == ZMC_NONE ? INFINITY : groups[g->parent].bounds.error;
        for (unsigned a = 0; a < 3; ++a)
            if (n->center[a] != g->bounds.center[a]) return false;
        if (n->radius != g->bounds.radius || n->error != g->bounds.error ||
            n->parent_error != parent_error) return false;
    }
    return true;
}

static bool verify_runtime(uint32_t page_count)
{
    struct zvm_paged_dag dag;
    if (!zmc_export_paged(&mesh, page_ids, &scratch, vm_clusters, vm_groups, nodes, old_clusters,
                          &dag) || !verify_runtime_nodes(&dag)) return false;
    struct zvm_page_cache cache = {.slots = slots, .max_resident_pages = CLUSTERS,
                                  .max_vram_bytes = UINT64_MAX};
    struct zvm_stack_entry stack[ZMC_MAX_LEVELS];
    size_t result[CLUSTERS];
    struct zvm_page_request requests[CLUSTERS];
    struct zvm_frame frame = {
        .stack = stack, .stack_capacity = ZMC_MAX_LEVELS, .visible = result,
        .visible_capacity = CLUSTERS, .requests = requests, .request_capacity = CLUSTERS
    };
    zvm_view view = {.eye = {SIDE/2, SIDE/2, 10}, .scale = 720, .threshold = 0};
    if (!install(&cache, page_count, true) || !zvm_paged_select(&dag, &view, &cache, &frame) ||
        frame.count != groups[mesh.group_count-1].cluster_count || !frame.fallbacks ||
        !frame.pending) return false;
    if (!install(&cache, page_count, false) || !zvm_paged_select(&dag, &view, &cache, &frame) ||
        frame.fallbacks || frame.pending) return false;
    return compare_runtime(&view, &frame);
}

struct tile_check {
    struct zmsh_vec3 seam[9];
    unsigned side, samples;
};

static bool tile_page(void *context, const struct zmc_page *p, const uint8_t *bytes)
{
    struct tile_check *t = context;
    struct zmc_cluster unpacked[16];
    struct zmc_page copy;
    if (!zmc_unpack_page(bytes, p->bytes, &copy, unpacked, 16) || !rejects_damage(p, bytes))
        return false;
    for (uint32_t i = 0; i < p->cluster_count; ++i) {
        const struct zmc_cluster *c = clusters+p->first_cluster+i;
        for (uint32_t j = 0; j < c->vertex_count; ++j) {
            uint32_t id = c->vertex_id[j];
            if (id % 9 != t->side) continue;
            if (!same_point(unpacked[i].position[j], t->seam[id/9]) ||
                !((unpacked[i].exact >> j) & 1u)) return false;
            ++t->samples;
        }
    }
    return true;
}

static bool verify_tiles(void)
{
    if (!cook_tile(8, 0, false)) return false;
    struct tile_check t = {.side = 8};
    for (unsigned i = 0; i < 9; ++i) t.seam[i] = positions[9*i+8];
    if (!zmc_pack_pages(&mesh, 1, page_buffer, BUDGET, tile_page, &t) || t.samples < 9 ||
        !cook_tile(8, 1, false)) return false;
    t.side = t.samples = 0;
    return zmc_pack_pages(&mesh, 1, page_buffer, BUDGET, tile_page, &t) && t.samples >= 9;
}

static bool verify_rejections(void)
{
    grid(8, 0, true);
    struct zmc_mesh input = {positions, indices, 81, 128, NULL};
    struct zmc_hierarchy small = mesh;
    small.cluster_capacity = 1;
    if (zmc_cook_hierarchy(&input, &scratch, &small) || small.cluster_count) return false;
    indices[0] = input.vertex_count;
    if (zmc_cook_hierarchy(&input, &scratch, &small) || small.group_count) return false;
    return true;
}

static bool verify_locked_vertices(void)
{
    const uint32_t locked_ids[] = {8*(SIDE+1)+8, 19*(SIDE+1)+23, 31*(SIDE+1)+29};
    uint8_t locks[VERTICES] = {0};
    uint8_t seen[GROUPS] = {0}, leaves = 0;
    for (size_t i = 0; i < sizeof locked_ids/sizeof *locked_ids; ++i)
        locks[locked_ids[i]] = (uint8_t)(1u << i);
    grid(SIDE, 0, false);
    if (!cook_grid(SIDE, locks) || !verify_hierarchy()) return false;
    for (uint32_t i = 0; i < mesh.cluster_count; ++i) {
        const struct zmc_cluster *c = clusters+i;
        for (uint32_t j = 0; j < c->vertex_count; ++j) {
            uint32_t id = c->vertex_id[j];
            if (!locks[id]) continue;
            if (!same_point(c->position[j], positions[id]) || !((c->exact >> j) & 1u))
                return false;
            seen[c->group] |= locks[id];
        }
    }
    /* A singleton may pass through a round without creating a new group. */
    for (uint32_t i = 0; i < mesh.group_count; ++i) {
        if (!groups[i].child_count) leaves |= seen[i];
        uint32_t parent = groups[i].parent;
        if (parent != ZMC_NONE && (seen[i] & ~seen[parent])) {
            fprintf(stderr, "explicit vertex lock lost from group %u to %u\n", i, parent);
            return false;
        }
    }
    return leaves == (1u << (sizeof locked_ids/sizeof *locked_ids))-1u;
}

int main(void)
{
    struct page_check check = {.digest = UINT64_C(14695981039346656037)};
    if (!cook_tile(SIDE, 0, false)) {
        fputs("terrain cook failed\n", stderr);
        return 1;
    }
    if (!verify_hierarchy()) {
        fputs("hierarchy invariant failed\n", stderr);
        return 1;
    }
    if (!verify_group_borders(clusters)) {
        fputs("hierarchy or cooked boundary invariant failed\n", stderr);
        return 1;
    }
    if (!zmc_pack_pages(&mesh, 1, page_buffer, BUDGET, page, &check)) {
        fputs("packing or page callback failed\n", stderr);
        return 1;
    }
    if (check.count < 2 || !check.lossy || !verify_group_borders(decoded)) {
        fputs("page round-trip or decoded boundary invariant failed\n", stderr);
        return 1;
    }
    if (!verify_sweep(verify_cut) || !verify_runtime(check.count) ||
        !verify_tiles() || !verify_rejections()) {
        fputs("cut, runtime, tile, or rejection invariant failed\n", stderr);
        return 1;
    }
    if (!verify_locked_vertices()) {
        fputs("explicit vertex lock invariant failed\n", stderr);
        return 1;
    }
    const uint64_t golden = UINT64_C(0xedd07d949539af2b);
    if (check.digest != golden) {
        fprintf(stderr, "page digest %016" PRIx64 ", expected %016" PRIx64 "\n",
                check.digest, golden);
        return 1;
    }
    printf("%016" PRIx64 "\n", check.digest);
    return 0;
}
