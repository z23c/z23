/*
 * Shared internals of the zassetgraph translation units. Not installed.
 */
#ifndef ZAG_INTERNAL_H
#define ZAG_INTERNAL_H

#include "zassetgraph/zassetgraph.h"

enum { ZAG_LIVE = 0x5A414731u }; /* "ZAG1", written by a successful init */
enum { ZAG_SHA3_RATE = 136 };    /* SHA3-256 rate: 1088 bits */

typedef struct zag_sha3 {
    uint64_t st[25];
    uint8_t buf[ZAG_SHA3_RATE];
    size_t fill;
} zag_sha3;

/* View of the caller's DAG work area: one mark bitset, an in-degree scratch
 * array and a queue/heap array sized max_nodes. */
typedef struct zag_work {
    uint8_t *mark;
    uint32_t *count;
    uint32_t *stage;
    uint32_t mark_bytes;
} zag_work;

typedef struct zag_span {
    const void *ptr;
    size_t bytes;
} zag_span;

static inline int zag_span_fits(size_t count, size_t width) {
    return count <= SIZE_MAX / width;
}

/* ag_dag.c */
zag_status zag_live(const zag_dag *dag);
int zag_aligned(const void *p, size_t align);
zag_status zag_spans_disjoint(uint32_t n, const zag_span *s);
zag_status zag_dag_alias_ok(const zag_dag *dag, const zag_span *extra, uint32_t n_extra);
uint32_t zag_cap_u32(size_t cap);

/* ag_dirty.c */
void zag_work_view(const zag_dag *dag, zag_work *w);
int zag_bit_test(const uint8_t *bits, uint32_t i);
uint32_t zag_reach_out(const zag_dag *dag, zag_work *w, const uint32_t *start, size_t n_start);
zag_status zag_peel_order(const zag_dag *dag, const zag_work *w, int marked_only,
                    uint32_t *order, uint32_t cap, uint32_t *count_out);

/* zassetgraph.c */
void zag_sha3_init(zag_sha3 *s);
void zag_sha3_absorb(zag_sha3 *s, const void *data, size_t len);
void zag_sha3_u32(zag_sha3 *s, uint32_t v);
void zag_sha3_final(zag_sha3 *s, uint8_t out[ZAG_HASH_LEN]);

#endif /* ZAG_INTERNAL_H */
