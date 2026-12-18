/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTERRIDX_H
#define ZTERRIDX_H

#include <stddef.h>
#include <stdint.h>

/*
 * zterridx: terrain tile neighbor connectivity and crack-free edge
 * metadata for a restricted quadtree.
 *
 * zterridx_store is a caller-owned value type: define it statically or
 * inside another object, call zterridx_init once, and it never allocates.
 * Nothing in it points outside it, so it can be copied or moved whole.
 *
 * Tiles are keyed by (lod, tx, ty). Level 0 holds one root tile covering
 * [0, extent] x [0, extent] in world units. Every level doubles the tiles
 * per axis, so tile (lod, tx, ty) is the square cell [tx, tx + 1] x
 * [ty, ty + 1] in units of extent / 2^lod, with tx and ty below 2^lod and
 * y growing north. A tile is a leaf until zterridx_split replaces it with
 * four children; only leaves cover the terrain and only leaves have
 * neighbors.
 *
 * Splitting is balanced automatically: two leaves that share an edge never
 * differ by more than one level. No tile corner therefore meets the middle
 * of a neighbor edge, which removes the cracks such T-junctions produce.
 * The stitch mask reports, per edge, whether the neighbors are finer (this
 * tile supplies the midpoint), coarser (the neighbor supplies it) or at
 * the same level.
 *
 * Every entry point returns ZTERRIDX_OK or a negative ZTERRIDX_E_* code
 * and leaves caller outputs untouched on failure. Tile indices address
 * store->tiles and stay valid until the next split or reset.
 */

constexpr uint32_t ZTERRIDX_MAX_LOD    = 15u;        /* finest level                */
constexpr uint32_t ZTERRIDX_MAX_TILES  = 4096u;      /* slots in zterridx_store     */
constexpr uint32_t ZTERRIDX_NONE       = UINT32_MAX; /* no tile has this index      */
constexpr uint32_t ZTERRIDX_EDGE_MAX   = 2u;         /* leaves sharing one edge     */
constexpr uint32_t ZTERRIDX_CORNER_MAX = 3u;         /* leaves touching one corner  */
constexpr uint32_t ZTERRIDX_SECTORS    = 8u;         /* ring sectors, from north    */
constexpr uint32_t ZTERRIDX_RING_MAX   = 12u;        /* 4 edges x 2 + 4 corners     */
constexpr uint32_t ZTERRIDX_LEAVES     = 1u;         /* query only leaf tiles       */
constexpr uint32_t ZTERRIDX_MAGIC      = 0x5A544944u; /* marks an initialized store  */

constexpr int ZTERRIDX_OK         = 0;
constexpr int ZTERRIDX_E_ARGS     = -1; /* null pointer or invalid argument      */
constexpr int ZTERRIDX_E_STATE    = -2; /* store not initialized, tile not a leaf */
constexpr int ZTERRIDX_E_RANGE    = -3; /* tile index out of range or deepest level */
constexpr int ZTERRIDX_E_CAPACITY = -4; /* store or output capacity exceeded       */
constexpr int ZTERRIDX_E_ALIAS    = -5; /* an output overlaps another object      */

static_assert(ZTERRIDX_RING_MAX == 4u * ZTERRIDX_EDGE_MAX + 4u, "ring holds every sector");

/* Edge directions, clockwise. Corner k lies between edge k and edge (k + 1) % 4. */
enum { ZTERRIDX_NORTH = 0, ZTERRIDX_EAST = 1, ZTERRIDX_SOUTH = 2, ZTERRIDX_WEST = 3 };
enum { ZTERRIDX_NORTHEAST = 0, ZTERRIDX_SOUTHEAST = 1, ZTERRIDX_SOUTHWEST = 2,
       ZTERRIDX_NORTHWEST = 3 };

/* Stitch code of one edge: the level step from a leaf to the leaves across it. */
enum { ZTERRIDX_STITCH_SAME = 0, ZTERRIDX_STITCH_FINER = 1, ZTERRIDX_STITCH_COARSER = 2,
       ZTERRIDX_STITCH_BORDER = 3 };

typedef struct {
    uint8_t  max_lod;      /* deepest level, 0..ZTERRIDX_MAX_LOD                      */
    uint32_t capacity;     /* slots in use, 1..ZTERRIDX_MAX_TILES; 0 selects all      */
    double   extent;       /* world edge length of the root tile, finite and above 0  */
    uint32_t root_payload; /* payload of the root leaf created by init and reset     */
} zterridx_config;

typedef struct {
    uint32_t x, y;     /* column and row at lod                                   */
    uint32_t payload;  /* caller metadata; the library copies it to children only  */
    uint8_t  lod;      /* 0 = root                                                */
    uint8_t  leaf;     /* 1 = covers terrain, 0 = split into children             */
    uint8_t  reserved[2];
} zterridx_tile;

/* Caller-owned value type. It holds no pointer and allocates nothing. */
typedef struct {
    uint32_t magic;       /* ZTERRIDX_MAGIC once zterridx_init has run            */
    zterridx_config cfg;  /* resolved configuration; capacity is never 0              */
    uint32_t count;       /* tiles in use, sorted by level, then row, then column     */
    zterridx_tile tiles[ZTERRIDX_MAX_TILES]; /* the root is always index 0            */
} zterridx_store;

typedef struct {
    double x0, y0, x1, y1; /* closed world box, x0 <= x1 and y0 <= y1                */
} zterridx_rect;

/* Validate cfg, then make *s a store holding only the root leaf. *s is
 * unchanged on failure; a cfg inside *s is refused. */
int zterridx_init(zterridx_store *s, const zterridx_config *cfg);

/* Drop every tile but the root leaf. The configuration is kept. */
int zterridx_reset(zterridx_store *s);

/* Exact keyed lookup; ZTERRIDX_NONE when absent or out of range. */
uint32_t zterridx_find(const zterridx_store *s, unsigned lod, uint32_t tx, uint32_t ty);

/* NULL when tile is out of range. */
const zterridx_tile *zterridx_at(const zterridx_store *s, uint32_t tile);

/* Change the one field of a tile that belongs to the caller. */
int zterridx_set_payload(zterridx_store *s, uint32_t tile, uint32_t payload);

/* Split a leaf into four leaf children and split every coarser leaf that
 * the new children would leave more than one level behind. added, when not
 * NULL, receives the number of tiles inserted. The store is unchanged when
 * the result would exceed its capacity. */
int zterridx_split(zterridx_store *s, uint32_t tile, uint32_t *added);

/* Leaf tiles sharing the north, east, south or west edge of leaf `tile`,
 * ascending along that edge: none at the border, one at the same or a
 * coarser level, two at the finer level. out holds ZTERRIDX_EDGE_MAX. */
int zterridx_edge(const zterridx_store *s, uint32_t tile, unsigned dir,
                  uint32_t *out, uint32_t *count);

/* Distinct leaves touching corner `corner` of leaf `tile`: the tile at that
 * end of edge `corner`, the tile at that end of edge (corner + 1) % 4, then
 * the tile across the corner when it is neither of them. out holds
 * ZTERRIDX_CORNER_MAX. */
int zterridx_corner(const zterridx_store *s, uint32_t tile, unsigned corner,
                    uint32_t *out, uint32_t *count);

/* Eight-neighborhood of a leaf, clockwise. Sectors 0, 2, 4 and 6 hold the
 * tiles across its north, east, south and west edges as zterridx_edge lists
 * them. Sectors 1, 3, 5 and 7 hold the leaf across each corner when it
 * shares no edge with the tile. out holds ZTERRIDX_RING_MAX tiles grouped by
 * sector; sector[k] is the index of the first entry of sector k in out and
 * sector[ZTERRIDX_SECTORS] the total. */
int zterridx_ring(const zterridx_store *s, uint32_t tile, uint32_t *out, uint8_t *sector);

/* Stitch mask of a leaf: two bits per edge, north in bits 0..1, east in
 * bits 2..3, south in bits 4..5 and west in bits 6..7. */
int zterridx_stitch(const zterridx_store *s, uint32_t tile, uint8_t *mask);

/* Stitch code of one edge of a mask; 0xFF for any other direction. */
uint8_t zterridx_stitch_edge(uint8_t mask, unsigned dir);

/* Store-order indices of the tiles whose closed world box meets a closed
 * region. Touching counts. flags selects ZTERRIDX_LEAVES or every tile.
 * out and cap bound the result; out may be NULL only with cap 0, which
 * only counts. count receives the number of matches. */
int zterridx_query_rect(const zterridx_store *s, const zterridx_rect *rect, uint32_t flags,
                        uint32_t *out, uint32_t cap, uint32_t *count);
int zterridx_query_radius(const zterridx_store *s, double cx, double cy, double radius,
                          uint32_t flags, uint32_t *out, uint32_t cap, uint32_t *count);

/* FNV-1a 64-bit over len bytes; hashing zero bytes returns h unchanged. */
uint64_t zterridx_fnv1a(uint64_t h, const void *data, size_t len);

/* Digest of the configuration and every tile in store order, field by
 * field so padding never enters; 0 for a store that is not initialized.
 * Equal stores always digest alike on every target with a 64-bit double. */
uint64_t zterridx_digest(const zterridx_store *s);

/* Short static description of a zterridx return code. */
const char *zterridx_strerror(int code);

#endif
