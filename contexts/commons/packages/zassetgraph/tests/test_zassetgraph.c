/* Qualification suite for zassetgraph: canonical cook order, fail-closed cycle
 * rejection, minimal dirty recook sets, conservative lighting invalidation,
 * argument rejection and bit-exact digests. */
#include "zassetgraph/zassetgraph.h"
#include <stdio.h>
#include <string.h>
static int g_failed, g_checks;
static zag_node g_nodes[64];
static zag_arc g_arcs[256];
static uint8_t g_work[1024];
static uint32_t g_order[64];

static void check(int ok, const char *what) {
    g_checks++;
    if (!ok) {
        g_failed++;
        printf("FAIL: %s\n", what);
    }
}
static void expect(zag_status got, zag_status want, const char *what) {
    char msg[96];
    snprintf(msg, sizeof msg, "%s: got %s want %s", what, zag_status_name(got), zag_status_name(want));
    check(got == want, msg);
}
static void dag_open(zag_dag *d, uint32_t max_nodes, uint32_t max_arcs) {
    expect(zag_dag_init(d, g_nodes, max_nodes, g_arcs, max_arcs, g_work, sizeof g_work), ZAG_OK, "dag init");
}
static void add(zag_dag *d, uint32_t id, zag_kind kind, uint32_t version) {
    zag_asset a = { .asset_id = id, .version = version, .kind = (uint8_t)kind };
    for (uint32_t i = 0; i < ZAG_HASH_LEN; i++) a.content_hash[i] = (uint8_t)(id * 7u + i);
    expect(zag_add_node(d, &a), ZAG_OK, "add node");
}
static void edge(zag_dag *d, uint32_t parent, uint32_t child) {
    expect(zag_add_edge(d, parent, child), ZAG_OK, "add edge");
}
/* 64-node multi-root diamond: 8 textures -> 16 materials -> 32 meshes -> 8 prefabs. */
static uint32_t diamond_edges(uint32_t *p, uint32_t *c) {
    uint32_t n = 0;
    for (uint32_t j = 0; j < 16; j++) { p[n] = j % 8u; c[n++] = 8u + j; p[n] = (3u * j + 1u) % 8u; c[n++] = 8u + j; }
    for (uint32_t k = 0; k < 32; k++) { p[n] = 8u + k % 16u; c[n++] = 24u + k; p[n] = 8u + (k + 5u) % 16u; c[n++] = 24u + k; }
    for (uint32_t q = 0; q < 32; q++) { p[n] = 24u + q; c[n++] = 56u + q / 4u; }
    return n;
}
static zag_kind layer_kind(uint32_t id) {
    if (id < 8u) return ZAG_KIND_TEXTURE;
    if (id < 24u) return ZAG_KIND_MATERIAL;
    return (id < 56u) ? ZAG_KIND_MESH : ZAG_KIND_PREFAB;
}
static void build_diamond(zag_dag *d, int reverse) {
    uint32_t p[128], c[128], n = diamond_edges(p, c);
    dag_open(d, 64, 256);
    for (uint32_t i = 0; i < 64; i++) {
        uint32_t id = reverse ? 63u - i : i;
        add(d, id, layer_kind(id), 1u);
    }
    for (uint32_t i = 0; i < n; i++) edge(d, p[reverse ? n - 1u - i : i], c[reverse ? n - 1u - i : i]);
}
/* bit 0: some parent of id has its flag set; bit 1: some parent has it clear. */
static unsigned parent_flags(const zag_dag *d, uint32_t id, const uint8_t *flags) {
    unsigned r = 0;
    for (uint32_t a = 0; a < d->arc_count; a++)
        if (d->arcs[a].child == id) r |= 1u << (flags[d->arcs[a].parent] ? 0 : 1);
    return r;
}
/* Independent reference: repeatedly place the smallest id whose parents are placed. */
static void reference_order(const zag_dag *d, uint32_t *order) {
    uint8_t placed[64] = { 0 };
    for (uint32_t n = 0; n < 64u; n++) {
        uint32_t best = ZAG_NIL;
        for (uint32_t i = 0; i < 64u && best == ZAG_NIL; i++)
            if (!placed[i] && !(parent_flags(d, i, placed) & 2u)) best = i;
        placed[best] = 1;
        order[n] = best;
    }
}
/* order must be duplicate-free with every in-set parent before its child; with a
 * start it must also be exactly the dependents of start. */
static int set_ok(const zag_dag *d, uint32_t start, const uint32_t *order, uint32_t n) {
    uint8_t in[64] = { 0 };
    uint32_t pos[64];
    for (uint32_t i = 0; i < n; i++) {
        if (order[i] >= 64u || in[order[i]]) return 0;
        in[order[i]] = 1;
        pos[order[i]] = i;
    }
    for (uint32_t a = 0; a < d->arc_count; a++) {
        uint32_t p = d->arcs[a].parent, c = d->arcs[a].child;
        if (in[p] && (!in[c] || pos[p] >= pos[c])) return 0;
    }
    if (start == ZAG_NIL) return 1;
    if (!in[start]) return 0;
    for (uint32_t i = 0; i < n; i++)
        if (order[i] != start && !(parent_flags(d, order[i], in) & 1u)) return 0;
    return 1;
}
static unsigned nib(char c) {
    return (c <= '9') ? (unsigned)(c - '0') : (unsigned)(c - 'a' + 10);
}
static int hex_eq(const uint8_t *out, const char *hex) {
    for (uint32_t i = 0; i < ZAG_HASH_LEN; i++)
        if (out[i] != (uint8_t)(nib(hex[2u * i]) * 16u + nib(hex[2u * i + 1u]))) return 0;
    return 1;
}
static int ids_are(const zag_invalid *out, uint32_t n, const uint32_t *ids) {
    for (uint32_t i = 0; i < n; i++)
        if (out[i].tile_id != ids[i]) return 0;
    return 1;
}
static uint32_t direct_mask(const zag_invalid *out, uint32_t n) {
    uint32_t m = 0;
    for (uint32_t i = 0; i < n; i++)
        if (out[i].direct) m |= 1u << out[i].tile_id;
    return m;
}
static void test_sha3(void) {
    static const char *const empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
    uint8_t out[32], block[200];
    memset(block, 0xA3, sizeof block);
    check(zag_sha3_256("", 0, out) == ZAG_OK && hex_eq(out, empty), "sha3-256 of the empty string matches the standard vector");
    check(zag_sha3_256("abc", 3, out) == ZAG_OK && hex_eq(out, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"), "sha3-256 of a short message matches the standard vector");
    check(zag_sha3_256(block, 107, out) == ZAG_OK && hex_eq(out, "1e6ce3fad78c378ae0e545d969dd8ef112b84bea6339b47910c316aca57f2172"), "sha3-256 at the padding-byte boundary matches the standard vector");
    check(zag_sha3_256(block, sizeof block, out) == ZAG_OK && hex_eq(out, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"), "sha3-256 of a 200-byte message matches the standard vector");
    expect(zag_sha3_256("abc", 3, NULL), ZAG_ERR_ARG, "sha3 null output");
    expect(zag_sha3_256(NULL, 1, out), ZAG_ERR_ARG, "sha3 null input with length");
}
static void test_topo(void) {
    static zag_dag a, b;
    uint32_t ra[64], rb[64], ref[64], n = 0, ok;
    uint8_t da[32], db[32];
    build_diamond(&a, 0); build_diamond(&b, 1);
    check(zag_topo_sort(&a, ra, 64, &n) == ZAG_OK && n == 64, "topological sort covers all 64 nodes");
    check(zag_topo_sort(&b, rb, 64, &n) == ZAG_OK && memcmp(ra, rb, sizeof ra) == 0, "order is independent of the insertion order");
    reference_order(&a, ref);
    check(memcmp(ra, ref, sizeof ref) == 0, "order equals the independent smallest-available-id reference");
    check(set_ok(&a, ZAG_NIL, ra, 64), "every dependency appears strictly before every dependent");
    ok = zag_digest(&a, da) == ZAG_OK && zag_digest(&b, db) == ZAG_OK;
    check(ok && memcmp(da, db, 32) == 0, "digest is independent of the insertion order");
}
static void test_chain_cycle(const char *what, uint32_t n) {
    static zag_dag d;
    uint8_t before[32], after[32];
    uint32_t arcs, count = 0;
    dag_open(&d, n, n + 1u);
    for (uint32_t i = 0; i < n; i++) add(&d, i, ZAG_KIND_MESH, 1u);
    for (uint32_t i = 1; i < n; i++) edge(&d, i - 1u, i);
    check(zag_digest(&d, before) == ZAG_OK, "digest before the cycle attempt");
    arcs = d.arc_count;
    expect(zag_add_edge(&d, n - 1u, 0), ZAG_ERR_CYCLE, what);
    check(d.arc_count == arcs, "rejected arc leaves the arc count unchanged");
    check(zag_digest(&d, after) == ZAG_OK && memcmp(before, after, 32) == 0, "rejected arc leaves the stored graph bit-identical");
    check(zag_topo_sort(&d, g_order, n, &count) == ZAG_OK && count == n, "dag still sorts after the rejection");
}
static void test_diamond_cycle(void) {
    zag_dag d;
    uint32_t n = 0;
    dag_open(&d, 4, 5);
    for (uint32_t i = 0; i < 4; i++) add(&d, i, ZAG_KIND_MESH, 1);
    edge(&d, 0, 1); edge(&d, 0, 2);
    edge(&d, 1, 3); edge(&d, 2, 3);
    expect(zag_add_edge(&d, 3, 0), ZAG_ERR_CYCLE, "diamond back edge");
    check(d.arc_count == 4 && zag_topo_sort(&d, g_order, 4, &n) == ZAG_OK && n == 4 &&
          set_ok(&d, 0, g_order, n), "diamond still sorts after cycle rejection");
}
static void test_dirty(void) {
    static zag_dag d;
    static const uint32_t tex0[] = { 0 }, tex4[] = { 4 }, top[] = { 3 }, both[] = { 4, 0 };
    uint32_t n = 0;
    dag_open(&d, 8, 16);
    add(&d, 0, ZAG_KIND_TEXTURE, 1u); add(&d, 1, ZAG_KIND_MATERIAL, 1u); add(&d, 2, ZAG_KIND_MESH, 1u);
    add(&d, 3, ZAG_KIND_PREFAB, 1u); add(&d, 4, ZAG_KIND_TEXTURE, 1u); add(&d, 5, ZAG_KIND_MATERIAL, 1u);
    add(&d, 6, ZAG_KIND_LIGHT, 1u); add(&d, 7, ZAG_KIND_PROBE, 1u);
    edge(&d, 0, 1); edge(&d, 1, 2); edge(&d, 2, 3); edge(&d, 4, 5);
    check(zag_dirty_recook(&d, tex0, 1, g_order, 64, &n) == ZAG_OK && n == 4 && memcmp(g_order, (uint32_t[]){ 0, 1, 2, 3 }, 4 * sizeof n) == 0, "a changed texture recooks exactly its dependent chain, 0 unrelated assets");
    check(zag_dirty_recook(&d, tex4, 1, g_order, 64, &n) == ZAG_OK && n == 2 && g_order[0] == 4 && g_order[1] == 5, "an unrelated chain is the only output for the other texture");
    check(zag_dirty_recook(&d, top, 1, g_order, 64, &n) == ZAG_OK && n == 1 && g_order[0] == 3, "an asset without dependents recooks only itself");
    check(zag_dirty_recook(&d, both, 2, g_order, 64, &n) == ZAG_OK && n == 6 && memcmp(g_order, (uint32_t[]){ 0, 1, 2, 3, 4, 5 }, 6 * sizeof n) == 0, "a multi-change set is canonically ordered");
    check(zag_dirty_recook(&d, tex0, 1, g_order, 3, &n) == ZAG_ERR_FULL && n == 0, "recook output capacity overflow fails closed");
    build_diamond(&d, 0);
    check(zag_dirty_recook(&d, tex0, 1, g_order, 64, &n) == ZAG_OK && set_ok(&d, 0, g_order, n) && n < 64, "diamond recook set is exactly the transitive dependents, topologically ordered");
}
static void setup_light_grid(zag_lightdep *lx, zag_tile_slot tiles[9],
                             zag_binding binds[6], zag_tile_link links[12],
                             uint8_t before[32]) {
    uint32_t ok = 1;
    expect(zag_lightdep_init(lx, tiles, 9, binds, 6, links, 12), ZAG_OK, "lightdep init");
    for (uint32_t i = 0; i < 9; i++) {
        zag_tile t = { .region_id = i / 3u, .lightmap_tile_id = i, .probe_id = i % 3u };
        ok &= zag_lightdep_add_tile(lx, i, t) == ZAG_OK;
    }
    for (uint32_t i = 0; i < 9; i++) {
        if (i % 3u != 2u) ok &= zag_lightdep_link(lx, i, i + 1u) == ZAG_OK;
        if (i < 6u) ok &= zag_lightdep_link(lx, i, i + 3u) == ZAG_OK;
    }
    check(ok, "3x3 tile grid with orthogonal 1-ring links");
    expect(zag_lightdep_bind(lx, 7, 4), ZAG_OK, "bind wall");
    expect(zag_lightdep_bind(lx, 9, 0), ZAG_OK, "bind door 0");
    expect(zag_lightdep_bind(lx, 9, 8), ZAG_OK, "bind door 8");
    expect(zag_lightdep_bind(lx, 12, 1), ZAG_OK, "bind prop 1");
    expect(zag_lightdep_bind(lx, 12, 3), ZAG_OK, "bind prop 3");
    expect(zag_lightdep_digest(lx, before), ZAG_OK, "digest before");
}
static void test_light_rings(zag_lightdep *lx, zag_invalid out[9]) {
    static const uint32_t wall[] = { 7 }, door[] = { 9 }, both[] = { 9, 7 }, pair[] = { 12, 7 };
    uint32_t n = 0;
    expect(zag_lightdep_invalidate(lx, wall, 1, 1, out, 9, &n), ZAG_OK, "wall 1-ring");
    check(n == 5, "wall 1-ring count");
    check(ids_are(out, n, (uint32_t[]){ 1, 3, 4, 5, 7 }), "wall 1-ring ids");
    check(direct_mask(out, n) == (1u << 4), "wall direct mask");
    expect(zag_lightdep_invalidate(lx, door, 1, 1, out, 9, &n), ZAG_OK, "door 1-ring");
    check(n == 6, "door 1-ring count");
    check(ids_are(out, n, (uint32_t[]){ 0, 1, 3, 5, 7, 8 }), "door 1-ring ids");
    check(direct_mask(out, n) == ((1u << 0) | (1u << 8)), "door direct mask");
    expect(zag_lightdep_invalidate(lx, both, 2, 0, out, 9, &n), ZAG_OK, "both direct");
    check(n == 3, "both direct count");
    check(ids_are(out, n, (uint32_t[]){ 0, 4, 8 }), "both direct ids");
    expect(zag_lightdep_invalidate(lx, pair, 2, 1, out, 9, &n), ZAG_OK, "pair 1-ring");
    check(n == 8, "pair 1-ring count");
    check(ids_are(out, n, (uint32_t[]){ 0, 1, 2, 3, 4, 5, 6, 7 }), "pair 1-ring ids");
    check(direct_mask(out, n) == ((1u << 1) | (1u << 3) | (1u << 4)), "pair direct mask");
}
static void test_light(void) {
    static zag_tile_slot tiles[9];
    static zag_binding binds[6];
    static zag_tile_link links[12];
    static zag_invalid out[9];
    static zag_lightdep lx;
    static const uint32_t wall[] = { 7 };
    uint8_t before[32], after[32];
    uint32_t n = 0;
    setup_light_grid(&lx, tiles, binds, links, before);
    expect(zag_lightdep_invalidate(&lx, wall, 1, 0, out, 9, &n), ZAG_OK, "wall direct");
    check(n == 1, "wall direct count");
    check(out[0].tile_id == 4, "wall direct tile");
    check(out[0].direct == 1, "wall direct flag");
    check(out[0].region_id == 1, "wall direct region");
    check(out[0].lightmap_tile_id == 4, "wall direct lm");
    check(out[0].probe_id == 1, "wall direct probe");
    test_light_rings(&lx, out);
    expect(zag_lightdep_invalidate(&lx, wall, 1, 1, out, 4, &n), ZAG_ERR_FULL, "overflow");
    check(n == 0, "overflow zero count");
    expect(zag_lightdep_link(&lx, 4, 1), ZAG_ERR_DUPLICATE, "dup link");
    expect(zag_lightdep_digest(&lx, after), ZAG_OK, "digest after");
    check(memcmp(before, after, 32) == 0, "rejected link leaves index bit-identical");
}
static void test_light_digest(void) {
    zag_tile_slot tiles[3];
    zag_binding binds[3];
    zag_tile_link links[2];
    zag_lightdep lx;
    uint8_t digest[2][ZAG_HASH_LEN] = { 0 };
    for (uint32_t pass = 0; pass < 2; pass++) {
        expect(zag_lightdep_init(&lx, tiles, 3, binds, 3, links, 2), ZAG_OK, "digest index");
        for (uint32_t i = 0; i < 3; i++) {
            uint32_t id = pass ? 2 - i : i;
            expect(zag_lightdep_add_tile(&lx, id, (zag_tile){ .region_id = id }), ZAG_OK, "digest tile");
            expect(zag_lightdep_bind(&lx, id / 2, id), ZAG_OK, "digest binding");
        }
        expect(zag_lightdep_link(&lx, 1, pass ? 2 : 0), ZAG_OK, "first link");
        expect(zag_lightdep_link(&lx, 1, pass ? 0 : 2), ZAG_OK, "second link");
        expect(zag_lightdep_digest(&lx, digest[pass]), ZAG_OK, "lighting digest");
    }
    check(memcmp(digest[0], digest[1], ZAG_HASH_LEN) == 0, "lighting digest ignores insertion order");
}
static void test_span_counts(void) {
    zag_dag d;
    zag_lightdep lx;
    zag_tile_slot tile;
    zag_binding binding;
    zag_tile_link link;
    zag_invalid out;
    uint32_t id = 0, n = 1;
    const size_t too_many = SIZE_MAX / sizeof id + 1;
    dag_open(&d, 1, 1);
    check(zag_topo_sort(&d, g_order, 1, &n) == ZAG_OK && n == 0, "empty DAG");
    add(&d, id, ZAG_KIND_MESH, 1);
    n = 1;
    check(zag_dirty_recook(&d, NULL, 0, g_order, 1, &n) == ZAG_OK && n == 0, "no changes");
    n = 1;
    check(zag_topo_sort(&d, g_order, too_many, &n) == ZAG_ERR_ARG && n == 0, "wrapped sort capacity");
    n = 1;
    check(zag_dirty_recook(&d, &id, 1, g_order, too_many, &n) == ZAG_ERR_ARG && n == 0,
          "wrapped recook capacity");
    n = 1;
    check(zag_dirty_recook(&d, &id, too_many, g_order, 1, &n) == ZAG_ERR_ARG && n == 0,
          "wrapped change count");
    expect(zag_lightdep_init(&lx, &tile, 1, &binding, 1, &link, 1), ZAG_OK, "span index");
    expect(zag_lightdep_add_tile(&lx, id, (zag_tile){ 0 }), ZAG_OK, "span tile");
    expect(zag_lightdep_bind(&lx, id, id), ZAG_OK, "span binding");
    expect(zag_lightdep_bind(&lx, id, id), ZAG_ERR_DUPLICATE, "duplicate binding at capacity");
    n = 1;
    check(zag_lightdep_invalidate(&lx, NULL, 0, 1, &out, 1, &n) == ZAG_OK && n == 0, "no subjects");
    n = 1;
    check(zag_lightdep_invalidate(&lx, &id, 1, 1, &out, SIZE_MAX / sizeof out + 1, &n) == ZAG_ERR_ARG &&
          n == 0, "wrapped invalidation capacity");
    n = 1;
    check(zag_lightdep_invalidate(&lx, &id, too_many, 1, &out, 1, &n) == ZAG_ERR_ARG && n == 0,
          "wrapped subject count");
}
static void test_reject(void) {
    static zag_dag d;
    static zag_tile_slot tiles[2];
    static zag_binding binds[1];
    static zag_tile_link links[1];
    static zag_invalid out[2];
    static zag_lightdep lx;
    static const uint32_t one[] = { 0 }, outside[] = { 9 };
    uint32_t n = 1;
    zag_asset a = { .asset_id = 0, .version = 1u, .kind = ZAG_KIND_MESH };
    expect(zag_dag_init(NULL, g_nodes, 4, g_arcs, 4, g_work, 64), ZAG_ERR_ARG, "init null dag");
    expect(zag_dag_init(&d, g_nodes, 0, g_arcs, 4, g_work, 64), ZAG_ERR_ARG, "init zero node capacity");
    expect(zag_dag_init(&d, g_nodes, 4, g_arcs, 0, g_work, 64), ZAG_ERR_ARG, "init zero arc capacity");
    expect(zag_dag_init(&d, g_nodes, 4, g_arcs, 4, g_work, 35), ZAG_ERR_ARG, "init undersized work area");
    expect(zag_dag_init(&d, g_nodes, 4, (zag_arc *)(void *)g_nodes, 4, g_work, 64), ZAG_ERR_ARG, "init aliased node and arc storage");
    expect(zag_dag_init(&d, g_nodes, 4, g_arcs, 4, g_work + 1, 63), ZAG_ERR_ARG, "init misaligned work area");
    memset(&d, 0, sizeof d);
    expect(zag_add_node(&d, &a), ZAG_ERR_STATE, "uninitialized dag rejects nodes");
    dag_open(&d, 4, 2);
    expect(zag_add_node(&d, NULL), ZAG_ERR_ARG, "null asset");
    expect(zag_add_node(&d, &((zag_asset){ .asset_id = 4, .version = 1u, .kind = ZAG_KIND_MESH })), ZAG_ERR_RANGE, "node id out of range");
    expect(zag_add_node(&d, &((zag_asset){ .asset_id = 0, .version = 1u, .kind = ZAG_KIND_COUNT })), ZAG_ERR_ARG, "unknown asset kind");
    expect(zag_add_node(&d, &a), ZAG_OK, "first node");
    expect(zag_add_node(&d, &a), ZAG_ERR_DUPLICATE, "duplicate node");
    expect(zag_add_node(&d, &d.nodes[0].asset), ZAG_ERR_ARG, "asset aliases node storage");
    add(&d, 1, ZAG_KIND_MATERIAL, 1u); add(&d, 2, ZAG_KIND_TEXTURE, 1u);
    expect(zag_add_edge(&d, 0, 4), ZAG_ERR_RANGE, "arc id out of range");
    expect(zag_add_edge(&d, 1, 1), ZAG_ERR_SELF_LOOP, "self loop");
    expect(zag_add_edge(&d, 0, 3), ZAG_ERR_NOT_FOUND, "arc to absent node");
    edge(&d, 0, 1); edge(&d, 0, 2);
    expect(zag_add_edge(&d, 0, 1), ZAG_ERR_DUPLICATE, "duplicate arc");
    expect(zag_add_edge(&d, 1, 2), ZAG_ERR_FULL, "arc capacity overflow");
    expect(zag_topo_sort(&d, NULL, 4, &n), ZAG_ERR_ARG, "sort null output");
    expect(zag_topo_sort(&d, g_order, 2, &n), ZAG_ERR_FULL, "sort capacity overflow");
    expect(zag_topo_sort(&d, (uint32_t *)(void *)d.nodes, 4, &n), ZAG_ERR_ARG, "sort output aliases node storage");
    expect(zag_dirty_recook(&d, NULL, 1, g_order, 4, &n), ZAG_ERR_ARG, "dirty null changes");
    expect(zag_dirty_recook(&d, outside, 1, g_order, 4, &n), ZAG_ERR_RANGE, "dirty id out of range");
    expect(zag_dirty_recook(&d, g_order, 1, g_order, 4, &n), ZAG_ERR_ARG, "dirty output aliases changes");
    expect(zag_lightdep_init(NULL, tiles, 2, binds, 1, links, 1), ZAG_ERR_ARG, "lightdep init null index");
    expect(zag_lightdep_init(&lx, tiles, 2, binds, 1, links, 1), ZAG_OK, "lightdep init");
    expect(zag_lightdep_add_tile(&lx, 0, (zag_tile){ 0 }), ZAG_OK, "add tile");
    expect(zag_lightdep_bind(&lx, 5, 1), ZAG_ERR_NOT_FOUND, "bind to absent tile");
    expect(zag_lightdep_bind(&lx, 5, 0), ZAG_OK, "bind");
    expect(zag_lightdep_bind(&lx, 6, 0), ZAG_ERR_FULL, "binding capacity overflow");
    expect(zag_lightdep_link(&lx, 0, 0), ZAG_ERR_SELF_LOOP, "tile self link");
    expect(zag_lightdep_invalidate(&lx, NULL, 1, 0, out, 2, &n), ZAG_ERR_ARG, "invalidate null subjects");
    expect(zag_lightdep_invalidate(&lx, one, 1, 0, (zag_invalid *)(void *)tiles, 2, &n), ZAG_ERR_ARG, "invalidate output aliases tile storage");
}
static void test_digest(void) {
    static zag_dag a, b;
    uint8_t da[32], db[32];
    uint32_t ok;
    dag_open(&a, 3, 4);
    add(&a, 0, ZAG_KIND_TEXTURE, 1u); add(&a, 1, ZAG_KIND_MATERIAL, 1u); add(&a, 2, ZAG_KIND_MESH, 1u);
    edge(&a, 0, 1); edge(&a, 1, 2); edge(&a, 0, 2);
    ok = zag_digest(&a, da) == ZAG_OK && hex_eq(da, "c1eb1f626134e9eae6115576daebc7119f394bbc6e71f4f61c47d7e34dfa463a");
    check(ok, "digest matches the pinned golden value");
    dag_open(&b, 3, 4);
    add(&b, 2, ZAG_KIND_MESH, 1u); add(&b, 1, ZAG_KIND_MATERIAL, 2u); add(&b, 0, ZAG_KIND_TEXTURE, 1u);
    edge(&b, 0, 2); edge(&b, 1, 2); edge(&b, 0, 1);
    ok = zag_digest(&b, db) == ZAG_OK && memcmp(da, db, 32) != 0;
    check(ok, "a version change changes the digest");
}
int main(void) {
    test_sha3();
    test_topo();
    test_chain_cycle("2-node cycle rejected", 2u);
    test_chain_cycle("3-node cycle rejected", 3u);
    test_chain_cycle("deep 16-node cycle rejected", 16u);
    test_diamond_cycle();
    test_span_counts();
    test_light_digest();
    test_dirty();
    test_light();
    test_reject();
    test_digest();
    printf("%s: %d checks, %d failed\n", g_failed ? "FAIL" : "PASS", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
