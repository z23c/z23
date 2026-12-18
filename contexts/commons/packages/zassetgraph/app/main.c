/*
 * Demo: cook a small scene through the asset graph and print the canonical
 * cook order, the digest, a minimal recook set and a conservative lighting
 * invalidation. Everything lives in static caller-owned storage.
 */
#include "zassetgraph/zassetgraph.h"

#include <stdio.h>
#include <string.h>

static zag_node g_nodes[10];
static zag_arc g_arcs[16];
static uint8_t g_work[128];
static uint32_t g_order[10];
static zag_tile_slot g_tiles[6];
static zag_binding g_binds[4];
static zag_tile_link g_links[7];
static zag_invalid g_invalid[6];

static const char *const g_kind_name[ZAG_KIND_COUNT] = {
    "mesh", "material", "texture", "light", "probe", "prefab",
};

/* The content hash of an asset is SHA3-256 over its id and kind. */
static zag_status add_asset(zag_dag *d, uint32_t id, zag_kind kind) {
    uint8_t raw[8] = { 0 };
    zag_asset a = { .asset_id = id, .version = 1u, .kind = (uint8_t)kind };
    raw[0] = (uint8_t)id;
    raw[1] = (uint8_t)kind;
    zag_status st = zag_sha3_256(raw, sizeof raw, a.content_hash);
    if (st != ZAG_OK) return st;
    return zag_add_node(d, &a);
}

static void put_hex(const uint8_t *h, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", h[i]);
}

static zag_status build_scene(zag_dag *d) {
    /* 0,1 textures -> 2,3 materials -> 4,5 meshes -> 8,9 prefabs; 6 light, 7 probe. */
    static const uint32_t parent[] = { 0, 1, 1, 2, 3, 3, 6, 7, 4, 5, 6 };
    static const uint32_t child[] = { 2, 2, 3, 4, 4, 5, 5, 8, 8, 9, 9 };
    static const zag_kind kind[10] = {
        ZAG_KIND_TEXTURE, ZAG_KIND_TEXTURE, ZAG_KIND_MATERIAL, ZAG_KIND_MATERIAL, ZAG_KIND_MESH,
        ZAG_KIND_MESH, ZAG_KIND_LIGHT, ZAG_KIND_PROBE, ZAG_KIND_PREFAB, ZAG_KIND_PREFAB,
    };
    zag_status st = zag_dag_init(d, g_nodes, 10, g_arcs, 16, g_work, sizeof g_work);
    if (st != ZAG_OK) return st;
    for (uint32_t i = 0; i < 10 && st == ZAG_OK; i++) st = add_asset(d, i, kind[i]);
    for (uint32_t i = 0; i < 11 && st == ZAG_OK; i++) st = zag_add_edge(d, parent[i], child[i]);
    return st;
}

static void print_order(const uint32_t *order, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        printf("  %u %s\n", (unsigned)order[i], g_kind_name[g_nodes[order[i]].asset.kind]);
}

/* Six tiles in two regions; a straight corridor 0-1-2 and a room 3-4-5. */
static zag_status build_lighting(zag_lightdep *lx) {
    static const uint32_t a[] = { 0, 1, 3, 4 };
    static const uint32_t b[] = { 1, 2, 4, 5 };
    zag_status st = zag_lightdep_init(lx, g_tiles, 6, g_binds, 4, g_links, 7);
    if (st != ZAG_OK) return st;
    for (uint32_t i = 0; i < 6 && st == ZAG_OK; i++) {
        zag_tile t = { .region_id = i / 3u, .lightmap_tile_id = i, .probe_id = i % 3u };
        st = zag_lightdep_add_tile(lx, i, t);
    }
    for (uint32_t i = 0; i < 4 && st == ZAG_OK; i++) st = zag_lightdep_link(lx, a[i], b[i]);
    if (st == ZAG_OK) st = zag_lightdep_link(lx, 2, 5); /* the doorway between corridor and room */
    if (st == ZAG_OK) st = zag_lightdep_bind(lx, 6, 3); /* the light sits in the room */
    if (st == ZAG_OK) st = zag_lightdep_bind(lx, 5, 1); /* the corridor mesh spans tile 1 */
    return st;
}

static int report(const char *what, zag_status st) {
    if (st == ZAG_OK) return 0;
    printf("%s: %s\n", what, zag_status_name(st));
    return 1;
}

int main(void) {
    static zag_dag dag;
    static zag_lightdep lx;
    static const uint32_t changed[] = { 1 };
    uint8_t digest[ZAG_HASH_LEN];
    uint32_t n = 0, lit = 0;
    int failed = 0;

    failed += report("scene", build_scene(&dag));
    failed += report("cook order", zag_topo_sort(&dag, g_order, 10, &n));
    if (failed == 0) {
        printf("canonical cook order (%u assets):\n", (unsigned)n);
        print_order(g_order, n);
    }
    failed += report("digest", zag_digest(&dag, digest));
    if (failed == 0) {
        printf("scene digest: ");
        put_hex(digest, sizeof digest);
        printf("\n");
    }
    failed += report("dirty propagation", zag_dirty_recook(&dag, changed, 1, g_order, 10, &n));
    if (failed == 0) {
        printf("recook after texture 1 changes (%u assets):\n", (unsigned)n);
        print_order(g_order, n);
    }
    /* Everything that recooks may change lighting: feed the recook set to the index. */
    failed += report("lighting index", build_lighting(&lx));
    failed += report("lighting invalidation", zag_lightdep_invalidate(&lx, g_order, n, 1, g_invalid, 6, &lit));
    if (failed == 0) {
        printf("lighting tiles invalidated by the recook set (%u tiles):\n", (unsigned)lit);
        for (uint32_t i = 0; i < lit; i++)
            printf("  tile %u region %u lightmap %u probe %u %s\n", (unsigned)g_invalid[i].tile_id,
                   (unsigned)g_invalid[i].region_id, (unsigned)g_invalid[i].lightmap_tile_id,
                   (unsigned)g_invalid[i].probe_id, g_invalid[i].direct ? "direct" : "bounce");
    }
    return failed ? 1 : 0;
}
