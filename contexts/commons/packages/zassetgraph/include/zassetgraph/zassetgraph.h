/*
 * zassetgraph: bounded content-addressed asset dependency DAG, canonical
 * topological cook ordering, fail-closed cycle rejection, incremental dirty
 * propagation and a conservative reverse asset-to-lighting-region
 * invalidation index.
 *
 * All digests use FIPS 202 SHA3-256.
 *
 * All storage is caller-owned. The library allocates nothing, starts no
 * threads and loads no code at runtime. Every entry point validates its
 * arguments and fails closed with a zag_status; on any error the output
 * count is 0 and the stored graph is unchanged.
 */
#ifndef ZASSETGRAPH_H
#define ZASSETGRAPH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { ZAG_HASH_LEN = 32 };
enum { ZAG_KIND_COUNT = 6 };
enum { ZAG_NIL = 0x7FFFFFFFu }; /* empty list marker; arc indexes stay below it */

typedef enum zag_kind {
    ZAG_KIND_MESH = 0,
    ZAG_KIND_MATERIAL = 1,
    ZAG_KIND_TEXTURE = 2,
    ZAG_KIND_LIGHT = 3,
    ZAG_KIND_PROBE = 4,
    ZAG_KIND_PREFAB = 5
} zag_kind;

typedef enum zag_status {
    ZAG_OK = 0,
    ZAG_ERR_ARG = 1,       /* NULL, zero capacity, bad kind, aliased storage */
    ZAG_ERR_STATE = 2,     /* owner not initialized */
    ZAG_ERR_RANGE = 3,     /* id outside [0, capacity) */
    ZAG_ERR_NOT_FOUND = 4, /* id in range but absent */
    ZAG_ERR_DUPLICATE = 5, /* node, arc, tile, binding or link already present */
    ZAG_ERR_SELF_LOOP = 6, /* arc or link from an id to itself */
    ZAG_ERR_CYCLE = 7,     /* arc would close a dependency cycle */
    ZAG_ERR_FULL = 8       /* storage or output capacity exhausted */
} zag_status;

typedef struct zag_asset {
    uint32_t asset_id;
    uint32_t version;
    uint8_t kind;
    uint8_t content_hash[ZAG_HASH_LEN];
} zag_asset;

/* One slot per asset id; asset ids are dense in [0, max_nodes). */
typedef struct zag_node {
    zag_asset asset;
    uint32_t first_out; /* smallest child's arc, or ZAG_NIL */
    uint32_t first_in;  /* smallest parent's arc, or ZAG_NIL */
    uint32_t out_degree;
    uint32_t in_degree;
    uint8_t present;
} zag_node;

/* A directed dependency arc: parent is cooked strictly before child. */
typedef struct zag_arc {
    uint32_t parent;
    uint32_t child;
    uint32_t next_out;
    uint32_t next_in;
} zag_arc;

typedef struct zag_dag {
    zag_node *nodes;
    zag_arc *arcs;
    uint8_t *work;
    size_t work_bytes;
    uint32_t max_nodes;
    uint32_t max_arcs;
    uint32_t node_count;
    uint32_t arc_count;
    uint32_t state;
} zag_dag;

/* Work bytes a DAG of max_nodes nodes needs (pass to zag_dag_init). */
size_t zag_work_bytes(uint32_t max_nodes);

zag_status zag_dag_init(zag_dag *dag, zag_node *nodes, uint32_t max_nodes,
                        zag_arc *arcs, uint32_t max_arcs,
                        void *work, size_t work_bytes);
zag_status zag_add_node(zag_dag *dag, const zag_asset *asset);
/* Adds parent -> child. Rejects ZAG_ERR_CYCLE without touching the graph. */
zag_status zag_add_edge(zag_dag *dag, uint32_t parent, uint32_t child);
zag_status zag_find_node(const zag_dag *dag, uint32_t asset_id, zag_asset *out);

/* Canonical cook order: the lexicographically smallest topological order,
 * ties broken by ascending asset_id. order_out needs node_count entries. */
zag_status zag_topo_sort(const zag_dag *dag, uint32_t *order_out, size_t cap,
                         uint32_t *count_out);

/* Exact minimal recook set: the changed assets plus every transitive
 * dependent, in canonical topological order. order_out needs at most
 * node_count entries. */
zag_status zag_dirty_recook(const zag_dag *dag, const uint32_t *changed,
                            size_t changed_count, uint32_t *order_out,
                            size_t cap, uint32_t *count_out);

/* SHA3-256 of the canonical DAG serialization; independent of insertion order. */
zag_status zag_digest(const zag_dag *dag, uint8_t out[ZAG_HASH_LEN]);

/* Standalone FIPS 202 SHA3-256. */
zag_status zag_sha3_256(const void *data, size_t len, uint8_t out[ZAG_HASH_LEN]);

/* A spatial lighting tile: region, lightmap tile and probe it belongs to. */
typedef struct zag_tile {
    uint32_t region_id;
    uint32_t lightmap_tile_id;
    uint32_t probe_id;
} zag_tile;

typedef struct zag_tile_slot {
    zag_tile tile;
    uint8_t present;
} zag_tile_slot;

/* subject_id (asset, light or geometry id) affects tile_id. */
typedef struct zag_binding {
    uint32_t subject_id;
    uint32_t tile_id;
} zag_binding;

/* 1-ring adjacency; tile_a < tile_b. */
typedef struct zag_tile_link {
    uint32_t tile_a;
    uint32_t tile_b;
} zag_tile_link;

typedef struct zag_invalid {
    uint32_t tile_id;
    uint32_t region_id;
    uint32_t lightmap_tile_id;
    uint32_t probe_id;
    uint8_t direct; /* 1: bound to a changed subject; 0: bounce neighbor only */
} zag_invalid;

typedef struct zag_lightdep {
    zag_tile_slot *tiles;
    zag_binding *bindings;
    zag_tile_link *links;
    uint32_t max_tiles;
    uint32_t max_bindings;
    uint32_t max_links;
    uint32_t tile_count;
    uint32_t binding_count;
    uint32_t link_count;
    uint32_t state;
} zag_lightdep;

zag_status zag_lightdep_init(zag_lightdep *lx, zag_tile_slot *tiles,
                             uint32_t max_tiles, zag_binding *bindings,
                             uint32_t max_bindings, zag_tile_link *links,
                             uint32_t max_links);
zag_status zag_lightdep_add_tile(zag_lightdep *lx, uint32_t tile_id, zag_tile tile);
zag_status zag_lightdep_bind(zag_lightdep *lx, uint32_t subject_id, uint32_t tile_id);
zag_status zag_lightdep_link(zag_lightdep *lx, uint32_t tile_a, uint32_t tile_b);

/* Reverse lookup: the tiles invalidated by the changed subjects, ascending
 * tile_id, deduplicated. expand_indirect_neighbors != 0 also invalidates the
 * 1-ring tiles that can receive one indirect bounce from a bound tile. */
zag_status zag_lightdep_invalidate(const zag_lightdep *lx, const uint32_t *subjects,
                                   size_t subject_count, int expand_indirect_neighbors,
                                   zag_invalid *out, size_t cap, uint32_t *count_out);

/* SHA3-256 of the canonical index serialization; independent of insertion order. */
zag_status zag_lightdep_digest(const zag_lightdep *lx, uint8_t out[ZAG_HASH_LEN]);

const char *zag_status_name(zag_status st);

#ifdef __cplusplus
}
#endif

#endif /* ZASSETGRAPH_H */
