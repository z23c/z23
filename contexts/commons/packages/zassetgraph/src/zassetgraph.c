/*
 * FIPS 202 SHA3-256 and the canonical digests of a DAG and of a lighting
 * index.
 */
#include "zag_internal.h"

#include <string.h>

/* Round constants and rotation offsets of the FIPS 202 permutation. */
static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const uint8_t rot[25] = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
};

static uint64_t rotl64(uint64_t x, unsigned n) {
    return (n == 0u) ? x : (x << n) | (x >> (64u - n));
}

static void perm_theta(uint64_t st[25]) {
    uint64_t c[5], d[5];
    for (unsigned i = 0; i < 5; i++)
        c[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (unsigned i = 0; i < 5; i++) d[i] = c[(i + 4) % 5] ^ rotl64(c[(i + 1) % 5], 1);
    for (unsigned i = 0; i < 25; i++) st[i] ^= d[i % 5];
}

static void perm_rho_pi(const uint64_t st[25], uint64_t b[25]) {
    for (unsigned i = 0; i < 25; i++) {
        unsigned x = i % 5, y = i / 5;
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(st[i], rot[i]);
    }
}

static void perm_chi_iota(uint64_t st[25], const uint64_t b[25], unsigned round) {
    for (unsigned i = 0; i < 25; i++) {
        unsigned x = i % 5, y = i / 5;
        st[i] = b[i] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
    }
    st[0] ^= rc[round];
}

static void perm_f(uint64_t st[25]) {
    uint64_t b[25];
    for (unsigned round = 0; round < 24; round++) {
        perm_theta(st);
        perm_rho_pi(st, b);
        perm_chi_iota(st, b, round);
    }
}

/* Bytes are little-endian within each 64-bit lane of the state. */
static void sha3_block(zag_sha3 *s) {
    for (size_t i = 0; i < ZAG_SHA3_RATE; i++)
        s->st[i / 8] ^= (uint64_t)s->buf[i] << (8u * (i % 8));
    perm_f(s->st);
    memset(s->buf, 0, sizeof s->buf);
    s->fill = 0;
}

void zag_sha3_init(zag_sha3 *s) {
    memset(s, 0, sizeof *s);
}

void zag_sha3_absorb(zag_sha3 *s, const void *data, size_t len) {
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++) {
        s->buf[s->fill++] = p[i];
        if (s->fill == ZAG_SHA3_RATE) sha3_block(s);
    }
}

void zag_sha3_u32(zag_sha3 *s, uint32_t v) {
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    zag_sha3_absorb(s, b, 4);
}

void zag_sha3_final(zag_sha3 *s, uint8_t out[ZAG_HASH_LEN]) {
    s->buf[s->fill] ^= 0x06; /* SHA3 domain separation and padding start */
    s->buf[ZAG_SHA3_RATE - 1] |= 0x80; /* padding end; the buffer is zero past fill */
    sha3_block(s);
    for (size_t i = 0; i < ZAG_HASH_LEN; i++)
        out[i] = (uint8_t)(s->st[i / 8] >> (8u * (i % 8)));
}

zag_status zag_sha3_256(const void *data, size_t len, uint8_t out[ZAG_HASH_LEN]) {
    if (out == NULL || (data == NULL && len != 0)) return ZAG_ERR_ARG;
    zag_sha3 s;
    zag_sha3_init(&s);
    zag_sha3_absorb(&s, data, len);
    zag_sha3_final(&s, out);
    return ZAG_OK;
}

/* Canonical serialization: "ZAG1", counts, every node by ascending id, then
 * every arc as (parent, child) with parents ascending and children ascending. */
zag_status zag_digest(const zag_dag *dag, uint8_t out[ZAG_HASH_LEN]) {
    if (out == NULL) return ZAG_ERR_ARG;
    zag_span extra[1] = { { out, ZAG_HASH_LEN } };
    zag_status st = zag_dag_alias_ok(dag, extra, 1);
    if (st != ZAG_OK) return st;
    zag_sha3 s;
    zag_sha3_init(&s);
    zag_sha3_absorb(&s, "ZAG1", 4);
    zag_sha3_u32(&s, dag->node_count);
    zag_sha3_u32(&s, dag->arc_count);
    for (uint32_t i = 0; i < dag->max_nodes; i++) {
        if (!dag->nodes[i].present) continue;
        const zag_asset *a = &dag->nodes[i].asset;
        zag_sha3_u32(&s, a->asset_id);
        zag_sha3_u32(&s, a->version);
        zag_sha3_u32(&s, a->kind);
        zag_sha3_absorb(&s, a->content_hash, ZAG_HASH_LEN);
    }
    for (uint32_t i = 0; i < dag->max_nodes; i++) {
        for (uint32_t a = dag->nodes[i].first_out; a != ZAG_NIL; a = dag->arcs[a].next_out) {
            zag_sha3_u32(&s, dag->arcs[a].parent);
            zag_sha3_u32(&s, dag->arcs[a].child);
        }
    }
    zag_sha3_final(&s, out);
    return ZAG_OK;
}

const char *zag_status_name(zag_status st) {
    static const char *const names[ZAG_ERR_FULL + 1] = {
        "ZAG_OK", "ZAG_ERR_ARG", "ZAG_ERR_STATE", "ZAG_ERR_RANGE", "ZAG_ERR_NOT_FOUND",
        "ZAG_ERR_DUPLICATE", "ZAG_ERR_SELF_LOOP", "ZAG_ERR_CYCLE", "ZAG_ERR_FULL",
    };
    return ((unsigned)st < sizeof names / sizeof names[0]) ? names[st] : "ZAG_UNKNOWN";
}
