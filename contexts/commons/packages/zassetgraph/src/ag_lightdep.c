/*
 * Conservative reverse asset-to-lighting-region invalidation index.
 * Subjects (asset, light or geometry ids) bind to lighting tiles; tiles form
 * a 1-ring adjacency. A changed subject invalidates its bound tiles and,
 * conservatively, every tile that can receive one indirect bounce from them.
 */
#include "zag_internal.h"

#include <string.h>

static zag_status lx_live(const zag_lightdep *lx) {
    if (lx == NULL) return ZAG_ERR_ARG;
    return (lx->state == ZAG_LIVE) ? ZAG_OK : ZAG_ERR_STATE;
}

static int lx_storage_rejected(const void *lx, const zag_tile_slot *tiles, uint32_t max_tiles,
                               const zag_binding *bindings, uint32_t max_bindings,
                               const zag_tile_link *links, uint32_t max_links) {
    if (!zag_span_fits(max_tiles, sizeof *tiles) || !zag_span_fits(max_bindings, sizeof *bindings) ||
        !zag_span_fits(max_links, sizeof *links)) return 1;
    zag_span s[4] = {
        { lx, sizeof(zag_lightdep) },
        { tiles, sizeof *tiles * (size_t)max_tiles },
        { bindings, sizeof *bindings * (size_t)max_bindings },
        { links, sizeof *links * (size_t)max_links },
    };
    if (!zag_aligned(tiles, _Alignof(zag_tile_slot)) || !zag_aligned(bindings, _Alignof(zag_binding)) ||
        !zag_aligned(links, _Alignof(zag_tile_link)))
        return 1;
    return zag_spans_disjoint(4, s) != ZAG_OK;
}

zag_status zag_lightdep_init(zag_lightdep *lx, zag_tile_slot *tiles, uint32_t max_tiles,
                             zag_binding *bindings, uint32_t max_bindings,
                             zag_tile_link *links, uint32_t max_links) {
    if (lx == NULL || tiles == NULL || bindings == NULL || links == NULL) return ZAG_ERR_ARG;
    if (max_tiles == 0u || max_bindings == 0u || max_links == 0u) return ZAG_ERR_ARG;
    if (lx_storage_rejected(lx, tiles, max_tiles, bindings, max_bindings, links, max_links))
        return ZAG_ERR_ARG;
    memset(tiles, 0, sizeof *tiles * (size_t)max_tiles);
    memset(bindings, 0, sizeof *bindings * (size_t)max_bindings);
    memset(links, 0, sizeof *links * (size_t)max_links);
    *lx = (zag_lightdep){
        .tiles = tiles, .bindings = bindings, .links = links,
        .max_tiles = max_tiles, .max_bindings = max_bindings, .max_links = max_links,
        .state = ZAG_LIVE,
    };
    return ZAG_OK;
}

/* The index's three storage spans plus up to four caller spans must not overlap. */
static zag_status lx_alias_ok(const zag_lightdep *lx, const zag_span *extra, uint32_t n_extra) {
    zag_status st = lx_live(lx);
    if (st != ZAG_OK) return st;
    if (!zag_span_fits(lx->max_tiles, sizeof *lx->tiles) ||
        !zag_span_fits(lx->max_bindings, sizeof *lx->bindings) ||
        !zag_span_fits(lx->max_links, sizeof *lx->links)) return ZAG_ERR_ARG;
    zag_span s[7] = {
        { lx->tiles, sizeof *lx->tiles * (size_t)lx->max_tiles },
        { lx->bindings, sizeof *lx->bindings * (size_t)lx->max_bindings },
        { lx->links, sizeof *lx->links * (size_t)lx->max_links },
    };
    for (uint32_t i = 0; i < n_extra; i++) s[3u + i] = extra[i];
    return zag_spans_disjoint(3u + n_extra, s);
}

zag_status zag_lightdep_add_tile(zag_lightdep *lx, uint32_t tile_id, zag_tile tile) {
    zag_status st = lx_live(lx);
    if (st != ZAG_OK) return st;
    if (tile_id >= lx->max_tiles) return ZAG_ERR_RANGE;
    if (lx->tiles[tile_id].present) return ZAG_ERR_DUPLICATE;
    lx->tiles[tile_id].tile = tile;
    lx->tiles[tile_id].present = 1;
    lx->tile_count++;
    return ZAG_OK;
}

/* First binding position >= (subject, tile); bindings stay sorted by both keys. */
static uint32_t bind_pos(const zag_lightdep *lx, uint32_t subject_id, uint32_t tile_id) {
    uint32_t pos = 0;
    while (pos < lx->binding_count) {
        const zag_binding *b = &lx->bindings[pos];
        if (b->subject_id > subject_id || (b->subject_id == subject_id && b->tile_id >= tile_id))
            break;
        pos++;
    }
    return pos;
}

static int bind_is(const zag_lightdep *lx, uint32_t pos, uint32_t subject_id, uint32_t tile_id) {
    return pos < lx->binding_count && lx->bindings[pos].subject_id == subject_id &&
           lx->bindings[pos].tile_id == tile_id;
}

zag_status zag_lightdep_bind(zag_lightdep *lx, uint32_t subject_id, uint32_t tile_id) {
    zag_status st = lx_live(lx);
    if (st != ZAG_OK) return st;
    if (tile_id >= lx->max_tiles) return ZAG_ERR_RANGE;
    if (!lx->tiles[tile_id].present) return ZAG_ERR_NOT_FOUND;
    uint32_t pos = bind_pos(lx, subject_id, tile_id);
    if (bind_is(lx, pos, subject_id, tile_id)) return ZAG_ERR_DUPLICATE;
    if (lx->binding_count >= lx->max_bindings) return ZAG_ERR_FULL;
    memmove(&lx->bindings[pos + 1u], &lx->bindings[pos],
            (lx->binding_count - pos) * sizeof *lx->bindings);
    lx->bindings[pos] = (zag_binding){ .subject_id = subject_id, .tile_id = tile_id };
    lx->binding_count++;
    return ZAG_OK;
}

/* First link position >= (tile_a, tile_b); links stay sorted and undirected. */
static uint32_t link_pos(const zag_lightdep *lx, uint32_t tile_a, uint32_t tile_b) {
    uint32_t pos = 0;
    while (pos < lx->link_count) {
        const zag_tile_link *l = &lx->links[pos];
        if (l->tile_a > tile_a || (l->tile_a == tile_a && l->tile_b >= tile_b)) break;
        pos++;
    }
    return pos;
}

zag_status zag_lightdep_link(zag_lightdep *lx, uint32_t tile_a, uint32_t tile_b) {
    zag_status st = lx_live(lx);
    if (st != ZAG_OK) return st;
    if (tile_a >= lx->max_tiles || tile_b >= lx->max_tiles) return ZAG_ERR_RANGE;
    if (tile_a == tile_b) return ZAG_ERR_SELF_LOOP;
    if (!lx->tiles[tile_a].present || !lx->tiles[tile_b].present) return ZAG_ERR_NOT_FOUND;
    if (tile_a > tile_b) {
        uint32_t t = tile_a;
        tile_a = tile_b;
        tile_b = t;
    }
    uint32_t pos = link_pos(lx, tile_a, tile_b);
    if (pos < lx->link_count && lx->links[pos].tile_a == tile_a && lx->links[pos].tile_b == tile_b)
        return ZAG_ERR_DUPLICATE;
    if (lx->link_count >= lx->max_links) return ZAG_ERR_FULL;
    memmove(&lx->links[pos + 1u], &lx->links[pos], (lx->link_count - pos) * sizeof *lx->links);
    lx->links[pos] = (zag_tile_link){ .tile_a = tile_a, .tile_b = tile_b };
    lx->link_count++;
    return ZAG_OK;
}

/* Keeps the output sorted by tile_id and deduplicated; a direct mark wins. */
static zag_status out_mark(zag_invalid *out, size_t cap, uint32_t *n, uint32_t tile_id, int direct) {
    uint32_t lo = 0, hi = *n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (out[mid].tile_id < tile_id) lo = mid + 1u;
        else hi = mid;
    }
    if (lo < *n && out[lo].tile_id == tile_id) {
        if (direct) out[lo].direct = 1;
        return ZAG_OK;
    }
    if ((size_t)*n >= cap) return ZAG_ERR_FULL;
    memmove(&out[lo + 1u], &out[lo], (size_t)(*n - lo) * sizeof *out);
    out[lo] = (zag_invalid){ .tile_id = tile_id, .direct = (uint8_t)(direct != 0) };
    (*n)++;
    return ZAG_OK;
}

static zag_status mark_ring(const zag_lightdep *lx, uint32_t tile_id, zag_invalid *out, size_t cap,
                            uint32_t *n) {
    for (uint32_t k = 0; k < lx->link_count; k++) {
        const zag_tile_link *l = &lx->links[k];
        uint32_t other = ZAG_NIL;
        if (l->tile_a == tile_id) other = l->tile_b;
        if (l->tile_b == tile_id) other = l->tile_a;
        if (other == ZAG_NIL) continue;
        zag_status st = out_mark(out, cap, n, other, 0);
        if (st != ZAG_OK) return st;
    }
    return ZAG_OK;
}

/* Marks every tile bound to a subject (ring == 0) or that tile's 1-ring (ring != 0). */
static zag_status mark_bound(const zag_lightdep *lx, const uint32_t *subjects, size_t n_subjects,
                             int ring, zag_invalid *out, size_t cap, uint32_t *n) {
    for (size_t i = 0; i < n_subjects; i++) {
        for (uint32_t b = 0; b < lx->binding_count; b++) {
            if (lx->bindings[b].subject_id != subjects[i]) continue;
            uint32_t tile_id = lx->bindings[b].tile_id;
            zag_status st = ring ? mark_ring(lx, tile_id, out, cap, n)
                                 : out_mark(out, cap, n, tile_id, 1);
            if (st != ZAG_OK) return st;
        }
    }
    return ZAG_OK;
}

zag_status zag_lightdep_invalidate(const zag_lightdep *lx, const uint32_t *subjects,
                                   size_t subject_count, int expand_indirect_neighbors,
                                   zag_invalid *out, size_t cap, uint32_t *count_out) {
    if (out == NULL || cap == 0 || count_out == NULL) return ZAG_ERR_ARG;
    if (subjects == NULL && subject_count != 0) return ZAG_ERR_ARG;
    *count_out = 0;
    if (!zag_span_fits(cap, sizeof *out) ||
        !zag_span_fits(subject_count, sizeof *subjects)) return ZAG_ERR_ARG;
    zag_span extra[3] = {
        { out, cap * sizeof *out },
        { subjects, subject_count * sizeof *subjects },
        { count_out, sizeof *count_out },
    };
    zag_status st = lx_alias_ok(lx, extra, 3);
    if (st != ZAG_OK) return st;
    uint32_t n = 0;
    st = mark_bound(lx, subjects, subject_count, 0, out, cap, &n);
    if (st == ZAG_OK && expand_indirect_neighbors)
        st = mark_bound(lx, subjects, subject_count, 1, out, cap, &n);
    for (uint32_t i = 0; st == ZAG_OK && i < n; i++) {
        const zag_tile *t = &lx->tiles[out[i].tile_id].tile;
        out[i].region_id = t->region_id;
        out[i].lightmap_tile_id = t->lightmap_tile_id;
        out[i].probe_id = t->probe_id;
    }
    *count_out = (st == ZAG_OK) ? n : 0;
    return st;
}

zag_status zag_lightdep_digest(const zag_lightdep *lx, uint8_t out[ZAG_HASH_LEN]) {
    if (out == NULL) return ZAG_ERR_ARG;
    zag_span extra[1] = { { out, ZAG_HASH_LEN } };
    zag_status st = lx_alias_ok(lx, extra, 1);
    if (st != ZAG_OK) return st;
    zag_sha3 s;
    zag_sha3_init(&s);
    zag_sha3_absorb(&s, "ZAL1", 4);
    zag_sha3_u32(&s, lx->tile_count);
    zag_sha3_u32(&s, lx->binding_count);
    zag_sha3_u32(&s, lx->link_count);
    for (uint32_t i = 0; i < lx->max_tiles; i++) {
        if (!lx->tiles[i].present) continue;
        zag_tile t = lx->tiles[i].tile;
        zag_sha3_u32(&s, i);
        zag_sha3_u32(&s, t.region_id);
        zag_sha3_u32(&s, t.lightmap_tile_id);
        zag_sha3_u32(&s, t.probe_id);
    }
    for (uint32_t b = 0; b < lx->binding_count; b++) {
        zag_sha3_u32(&s, lx->bindings[b].subject_id);
        zag_sha3_u32(&s, lx->bindings[b].tile_id);
    }
    for (uint32_t k = 0; k < lx->link_count; k++) {
        zag_sha3_u32(&s, lx->links[k].tile_a);
        zag_sha3_u32(&s, lx->links[k].tile_b);
    }
    zag_sha3_final(&s, out);
    return ZAG_OK;
}
