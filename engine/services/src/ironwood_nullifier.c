/* purpose: Derive Orchard/Ironwood note nullifiers via Poseidon P128Pow5T3 and Sinsemilla witnesses. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_nullifier.h"
#include "services/ironwood_merkle_crh.h"
#include "services/ironwood_resident_params.h"
#include "ironwood_fq.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include <pthread.h>
#include <stdbool.h>
#include <string.h>

/* Orchard NoteCommit-M (Q), NoteCommit-r (R), and NullifierK (K). */
static const uint8_t note_q[32] = {
    0x5d,0x74,0xa8,0x40,0x09,0xba,0x0e,0x32,0x2a,0xdd,0x46,0xfd,0x5a,0x0f,0x96,0xc5,
    0x5d,0xed,0xb0,0x79,0xb4,0xf2,0x9f,0xf7,0x0d,0xcd,0xfb,0x56,0xa0,0x07,0x80,0x97
};
static const uint8_t note_r[32] = {
    0x13,0x6e,0xfc,0x0f,0x48,0x2c,0x02,0x2c,0x7c,0xa4,0x14,0xfc,0x5c,0xc5,0x9e,0x23,
    0xf2,0x3d,0x6f,0x93,0xab,0x9f,0x23,0xcd,0x33,0x45,0xa9,0x28,0xc3,0x06,0xb2,0xa6
};
static const uint8_t nullifier_k[32] = {
    0x75,0xca,0x47,0xe4,0xa7,0x6a,0x6f,0xd3,0x9b,0xdb,0xb5,0xcc,0x92,0xb1,0x7e,0x5e,
    0xcf,0xc9,0xf4,0xfa,0x71,0x55,0x37,0x2e,0x8d,0x19,0xa8,0x9c,0x16,0xaa,0xe7,0x25
};

struct grain_lfsr { uint8_t st[80]; };

static uint8_t grain_step(struct grain_lfsr *g)
{
    uint8_t b = (uint8_t)(g->st[62] ^ g->st[51] ^ g->st[38] ^ g->st[23] ^ g->st[13] ^ g->st[0]);
    memmove(g->st, g->st + 1, 79);
    g->st[79] = b;
    return b;
}

static uint8_t grain_bit(struct grain_lfsr *g)
{
    for (;;) {
        uint8_t b1 = grain_step(g);
        uint8_t b2 = grain_step(g);
        if (b1) return b2;
    }
}

static void grain_seed_p128pow5t3(struct grain_lfsr *g)
{
    static const uint32_t fields[6] = { 1u, 0u, 255u, 3u, 8u, 56u };
    static const int widths[6] = { 2, 4, 12, 12, 10, 10 };
    size_t idx = 0;
    for (size_t f = 0; f < 6; ++f) {
        for (int b = widths[f] - 1; b >= 0; --b)
            g->st[idx++] = (uint8_t)((fields[f] >> b) & 1u);
    }
    while (idx < 80) g->st[idx++] = 1u;
    for (size_t i = 0; i < 160; ++i) (void)grain_step(g);
}

static void grain_fp(struct grain_lfsr *g, struct pallas_fp *out)
{
    for (;;) {
        uint8_t bytes[32] = {0};
        for (int bit = 254; bit >= 0; --bit)
            bytes[bit / 8] |= (uint8_t)(grain_bit(g) << (bit % 8));
        if (pallas_fp_read(out, bytes).ok) return;
    }
}

struct poseidon_params {
    bool ready;
    struct pallas_fp rc[64][3];
    struct pallas_fp mds[3][3];
};

static struct poseidon_params g_poseidon;
static pthread_once_t g_poseidon_once = PTHREAD_ONCE_INIT;

static void poseidon_init_impl(void)
{
    struct grain_lfsr g;
    grain_seed_p128pow5t3(&g);
    for (size_t r = 0; r < 64; ++r)
        for (size_t c = 0; c < 3; ++c)
            grain_fp(&g, &g_poseidon.rc[r][c]);
    /* Pallas P128Pow5T3 MDS matrix (halo2_poseidon fp.rs, canonical limbs). */
    static const struct pallas_fp pallas_mds[3][3] = {
        {
            {{ UINT64_C(0x323f2486d7e11b63), UINT64_C(0x97d7a0ab23850b56), UINT64_C(0xb3d59fbdc8c9ead4), UINT64_C(0x0ab5e5b874a68de7) }},
            {{ UINT64_C(0x8eca5596e996ab5e), UINT64_C(0x240d4a7cbf735736), UINT64_C(0x293f0f0d886c7954), UINT64_C(0x31916628e58a5abb) }},
            {{ UINT64_C(0x19d1cf25d8e8345d), UINT64_C(0xa0a3b71a5fb15735), UINT64_C(0xd803952bbb364fdf), UINT64_C(0x07c045d5f5e9e5a6) }}
        },
        {
            {{ UINT64_C(0xd049cdc8d085167c), UINT64_C(0x3a0a464048bd770a), UINT64_C(0xf8e24f66822c2d9f), UINT64_C(0x233162630ebf9ed7) }},
            {{ UINT64_C(0x402270113e047a2e), UINT64_C(0x78f8365c85bbab07), UINT64_C(0xb36664548d60957d), UINT64_C(0x25cae2599892a8b0) }},
            {{ UINT64_C(0xf84d806f685f747a), UINT64_C(0x9aad3d8262efd83f), UINT64_C(0x74938717989a1957), UINT64_C(0x22f5b5e1e6081c97) }}
        },
        {
            {{ UINT64_C(0xfee7a9944f84dbe4), UINT64_C(0x21680eabc56bc15d), UINT64_C(0xf333aa91c3833464), UINT64_C(0x2e29dd59c64b1037) }},
            {{ UINT64_C(0xc771effa43263664), UINT64_C(0xcbeaf48b3a0624c3), UINT64_C(0x92d15e7dceef1665), UINT64_C(0x1d1aab4ec1cd6788) }},
            {{ UINT64_C(0x15639415f6e85ef1), UINT64_C(0x75872c39b59a31f6), UINT64_C(0x51e0cbead65516b9), UINT64_C(0x3bf763086a189364) }}
        }
    };
    memcpy(g_poseidon.mds, pallas_mds, sizeof pallas_mds);
    g_poseidon.ready = true;
}

static bool poseidon_init_once(void)
{
    pthread_once(&g_poseidon_once, poseidon_init_impl);
    return g_poseidon.ready;
}

static void fp_pow5(struct pallas_fp *out, const struct pallas_fp *x)
{
    struct pallas_fp x2, x4;
    pallas_fp_mul(&x2, x, x);
    pallas_fp_mul(&x4, &x2, &x2);
    pallas_fp_mul(out, &x4, x);
    memory_cleanse(&x2, sizeof x2);
    memory_cleanse(&x4, sizeof x4);
}

static void poseidon_mds_mul(struct pallas_fp st[3])
{
    struct pallas_fp nxt[3] = {{{0}}, {{0}}, {{0}}}, prod;
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = 0; j < 3; ++j) {
            pallas_fp_mul(&prod, &g_poseidon.mds[i][j], &st[j]);
            pallas_fp_add(&nxt[i], &nxt[i], &prod);
        }
    }
    memcpy(st, nxt, sizeof nxt);
    memory_cleanse(nxt, sizeof nxt);
    memory_cleanse(&prod, sizeof prod);
}

struct zcl_result ironwood_poseidon_hash2(const uint8_t left[32],
                                          const uint8_t right[32],
                                          uint8_t out[32])
{
    if (!left || !right || !out) return ZCL_ERR(-1, "Missing Poseidon input");
    if (!poseidon_init_once()) return ZCL_ERR(-1, "Poseidon parameter init failed");
    struct pallas_fp st[3] = { {{0}}, {{0}}, {{0, 2, 0, 0}} };
    struct zcl_result r = pallas_fp_read(&st[0], left);
    if (r.ok) r = pallas_fp_read(&st[1], right);
    if (r.ok) {
        for (size_t rnd = 0; rnd < 64; ++rnd) {
            for (size_t c = 0; c < 3; ++c) pallas_fp_add(&st[c], &st[c], &g_poseidon.rc[rnd][c]);
            if (rnd < 4 || rnd >= 60) {
                for (size_t c = 0; c < 3; ++c) fp_pow5(&st[c], &st[c]);
            } else {
                fp_pow5(&st[0], &st[0]);
            }
            poseidon_mds_mul(st);
        }
        pallas_fp_write(out, &st[0]);
    }
    memory_cleanse(st, sizeof st);
    return r;
}

static void append_bits_le(uint8_t *dst, size_t *offset, const uint8_t *src, size_t count)
{
    for (size_t i = 0; i < count; ++i, ++*offset)
        dst[*offset / 8] |= (uint8_t)(((src[i / 8] >> (i % 8)) & 1u) << (*offset % 8));
}

static void note_commit_pieces(const struct ironwood_note_commitment_public *in, uint16_t pieces[109])
{
    uint8_t bits[137] = {0}, value[8];
    size_t offset = 0;
    zcl_write_u64_le(value, in->value);
    append_bits_le(bits, &offset, in->gd, 256);
    append_bits_le(bits, &offset, in->pkd, 256);
    append_bits_le(bits, &offset, value, 64);
    append_bits_le(bits, &offset, in->rho, 255);
    append_bits_le(bits, &offset, in->psi, 255);
    for (size_t i = 0; i < 109; ++i) {
        unsigned v = 0;
        for (size_t j = 0; j < 10; ++j) {
            size_t b = i * 10 + j;
            v |= ((bits[b / 8] >> (b % 8)) & 1u) << j;
        }
        pieces[i] = (uint16_t)v;
    }
    memory_cleanse(bits, sizeof bits);
    memory_cleanse(value, sizeof value);
}

static bool jac_same_x(const struct pallas_point *a, const struct pallas_point *b)
{
    struct pallas_fp za2, zb2, xa, xb;
    pallas_fp_mul(&za2, &a->z, &a->z);
    pallas_fp_mul(&zb2, &b->z, &b->z);
    pallas_fp_mul(&xa, &a->x, &zb2);
    pallas_fp_mul(&xb, &b->x, &za2);
    uint64_t d = 0;
    for (size_t i = 0; i < 4; ++i) d |= xa.limb[i] ^ xb.limb[i];
    return d == 0;
}

static bool jac_inf(const struct pallas_point *p)
{
    return (p->z.limb[0] | p->z.limb[1] | p->z.limb[2] | p->z.limb[3]) == 0;
}

static bool incomplete_add(struct pallas_point *out, const struct pallas_point *a,
                           const struct pallas_point *b)
{
    if (jac_inf(a) || jac_inf(b) || jac_same_x(a, b)) return false;
    pallas_point_add(out, a, b);
    return !jac_inf(out);
}

static struct zcl_result note_commit_point(const struct ironwood_note_commitment_public *in,
                                           struct pallas_point *cm_out)
{
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    struct zcl_result r = ironwood_merkle_parameters_validate(params, psize);
    struct pallas_point acc = {0}, s_pt = {0}, tmp = {0}, r_base = {0}, blind = {0};
    struct pallas_fq rcm_s = {{0}};
    uint16_t pieces[109] = {0};
    if (r.ok) r = pallas_fq_read(&rcm_s, in->rcm);
    if (r.ok) r = ironwood_pallas_decode_jacobian(note_q, &acc);
    if (r.ok) r = ironwood_pallas_decode_jacobian(note_r, &r_base);
    if (r.ok) note_commit_pieces(in, pieces);
    for (size_t i = 0; r.ok && i < 109; ++i) {
        r = ironwood_pallas_decode_jacobian(params + (pieces[i] + 1u) * 32u, &s_pt);
        if (r.ok && (!incomplete_add(&tmp, &acc, &s_pt) || !incomplete_add(&acc, &tmp, &acc)))
            r = ZCL_ERR(-1, "NoteCommit Sinsemilla bottom");
    }
    if (r.ok) {
        pallas_point_multiply(&blind, &r_base, in->rcm);
        pallas_point_add(cm_out, &acc, &blind);
    }
    memory_cleanse(pieces, sizeof pieces);
    memory_cleanse(&acc, sizeof acc);
    memory_cleanse(&s_pt, sizeof s_pt);
    memory_cleanse(&tmp, sizeof tmp);
    memory_cleanse(&blind, sizeof blind);
    memory_cleanse(&rcm_s, sizeof rcm_s);
    return r;
}

struct zcl_result ironwood_derive_nullifier(const uint8_t nk[32],
                                            const struct ironwood_note_commitment_public *note,
                                            uint8_t nf_out[32])
{
    if (!nk || !note || !nf_out) return ZCL_ERR(-1, "Missing Ironwood nullifier input");
    uint8_t prf_bytes[32] = {0}, scalar_bytes[32] = {0}, encoded[32] = {0};
    struct pallas_fp prf_f = {{0}}, psi_f = {{0}}, sum_f = {{0}};
    struct pallas_point cm_pt = {0}, k_pt = {0}, k_mul = {0}, nf_pt = {0};
    struct zcl_result r = ironwood_poseidon_hash2(nk, note->rho, prf_bytes);
    if (r.ok) r = pallas_fp_read(&prf_f, prf_bytes);
    if (r.ok) r = pallas_fp_read(&psi_f, note->psi);
    if (r.ok) r = note_commit_point(note, &cm_pt);
    if (r.ok) r = ironwood_pallas_decode_jacobian(nullifier_k, &k_pt);
    if (r.ok) {
        pallas_fp_add(&sum_f, &prf_f, &psi_f);
        pallas_fp_write(scalar_bytes, &sum_f);
        pallas_point_multiply(&k_mul, &k_pt, scalar_bytes);
        pallas_point_add(&nf_pt, &k_mul, &cm_pt);
        r = ironwood_pallas_encode_jacobian(&nf_pt, true, encoded);
    }
    if (r.ok) {
        encoded[31] &= 0x7fu;
        memcpy(nf_out, encoded, 32);
    }
    memory_cleanse(prf_bytes, sizeof prf_bytes);
    memory_cleanse(scalar_bytes, sizeof scalar_bytes);
    memory_cleanse(encoded, sizeof encoded);
    memory_cleanse(&prf_f, sizeof prf_f);
    memory_cleanse(&psi_f, sizeof psi_f);
    memory_cleanse(&sum_f, sizeof sum_f);
    memory_cleanse(&cm_pt, sizeof cm_pt);
    memory_cleanse(&k_mul, sizeof k_mul);
    memory_cleanse(&nf_pt, sizeof nf_pt);
    return r;
}

static uint8_t g_empty_roots[IRONWOOD_NOTE_TREE_DEPTH][32];
static bool g_empty_roots_ok;
static pthread_once_t g_empty_roots_once = PTHREAD_ONCE_INIT;

static void empty_roots_init_impl(void)
{
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    if (!ironwood_merkle_parameters_validate(params, psize).ok) return;
    memset(g_empty_roots[0], 0, 32);
    g_empty_roots[0][0] = 2u;
    for (unsigned lvl = 0; lvl + 1 < IRONWOOD_NOTE_TREE_DEPTH; ++lvl) {
        if (!ironwood_merkle_crh(lvl, g_empty_roots[lvl], g_empty_roots[lvl],
                                 params, psize, g_empty_roots[lvl + 1]).ok)
            return;
    }
    g_empty_roots_ok = true;
}

static bool empty_roots_ready(void)
{
    pthread_once(&g_empty_roots_once, empty_roots_init_impl);
    return g_empty_roots_ok;
}

struct zcl_result ironwood_witness_init(struct ironwood_note_witness *w,
                                        const struct ironwood_note_frontier *frontier_before,
                                        const uint8_t cmx[32])
{
    if (!w || !frontier_before || !cmx) return ZCL_ERR(-1, "Missing Ironwood witness init input");
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    struct zcl_result r = ironwood_merkle_parameters_validate(params, psize);
    if (!r.ok || !empty_roots_ready()) return ZCL_ERR(-1, "Ironwood Merkle parameters unavailable");
    struct ironwood_note_witness next = {0};
    next.position = frontier_before->count;
    memcpy(next.leaf, cmx, 32);
    next.frontier = *frontier_before;
    for (unsigned lvl = 0; lvl < IRONWOOD_NOTE_TREE_DEPTH; ++lvl) {
        if ((frontier_before->count >> lvl) & 1u)
            memcpy(next.auth_path[lvl], frontier_before->slots[lvl], 32);
        else
            memcpy(next.auth_path[lvl], g_empty_roots[lvl], 32);
    }
    uint8_t one[1][32], anchor[32];
    memcpy(one[0], cmx, 32);
    r = ironwood_note_frontier_extend(&next.frontier, one, 1, params, psize, anchor);
    if (r.ok) *w = next;
    return r;
}

struct zcl_result ironwood_witness_append(struct ironwood_note_witness *w,
                                          const uint8_t cmx[32])
{
    if (!w || !cmx) return ZCL_ERR(-1, "Invalid witness append arguments");
    uint64_t new_pos = w->frontier.count;
    if (new_pos <= w->position || new_pos >= (UINT64_C(1) << IRONWOOD_NOTE_TREE_DEPTH))
        return ZCL_ERR(-1, "Witness frontier position out of range");
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    if (!params || psize == 0 || !empty_roots_ready()) return ZCL_ERR(-1, "Missing Ironwood Merkle parameters");
    struct ironwood_note_witness next = *w;
    uint64_t diff = next.position ^ new_pos;
    int split = 63 - __builtin_clzll(diff);
    uint8_t cur[32];
    memcpy(cur, cmx, 32);
    for (int lvl = 0; lvl < split; ++lvl) {
        uint8_t merged[32];
        struct zcl_result r;
        if ((new_pos >> lvl) & 1u)
            r = ironwood_merkle_crh((unsigned)lvl, next.frontier.slots[lvl], cur, params, psize, merged);
        else
            r = ironwood_merkle_crh((unsigned)lvl, cur, g_empty_roots[lvl], params, psize, merged);
        if (!r.ok) return r;
        memcpy(cur, merged, 32);
    }
    memcpy(next.auth_path[split], cur, 32);
    uint8_t one[1][32], anchor[32];
    memcpy(one[0], cmx, 32);
    struct zcl_result r = ironwood_note_frontier_extend(&next.frontier, one, 1, params, psize, anchor);
    if (!r.ok) return r;
    *w = next;
    return ZCL_OK;
}

struct zcl_result ironwood_witness_root(const struct ironwood_note_witness *w,
                                        uint8_t root_out[32])
{
    if (!w || !root_out) return ZCL_ERR(-1, "Missing Ironwood witness root input");
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    struct zcl_result r = ironwood_merkle_parameters_validate(params, psize);
    if (!r.ok) return r;
    uint8_t cur[32];
    memcpy(cur, w->leaf, 32);
    for (unsigned lvl = 0; lvl < IRONWOOD_NOTE_TREE_DEPTH; ++lvl) {
        const uint8_t *left = ((w->position >> lvl) & 1u) ? w->auth_path[lvl] : cur;
        const uint8_t *right = ((w->position >> lvl) & 1u) ? cur : w->auth_path[lvl];
        r = ironwood_merkle_crh(lvl, left, right, params, psize, cur);
        if (!r.ok) return r;
    }
    memcpy(root_out, cur, 32);
    return ZCL_OK;
}



struct zcl_result ironwood_witness_serialize(const struct ironwood_note_witness *w,
                                             uint8_t *out, size_t cap, size_t *written)
{
    if (!w || !out || !written)
        return ZCL_ERR(-1, "ironwood_witness_serialize: null argument");
    size_t hdr = 1u + 8u + 32u + (size_t)IRONWOOD_NOTE_TREE_DEPTH * 32u;
    if (cap <= hdr)
        return ZCL_ERR(-1, "ironwood_witness_serialize: buffer too small");
    size_t flen = 0;
    struct zcl_result r = ironwood_frontier_encode(&w->frontier, out + hdr, cap - hdr, &flen);
    if (!r.ok) return r;
    out[0] = 1u;
    zcl_write_u64_le(out + 1, w->position);
    memcpy(out + 9, w->leaf, 32);
    memcpy(out + 41, w->auth_path, (size_t)IRONWOOD_NOTE_TREE_DEPTH * 32u);
    *written = hdr + flen;
    return ZCL_OK;
}

static struct zcl_result decode_frontier_raw(const uint8_t *buf, size_t len,
                                             struct ironwood_note_frontier *out)
{
    if (len < 9u || buf[0] != 1u)
        return ZCL_ERR(-1, "ironwood_witness_deserialize: invalid frontier header");
    uint64_t count = zcl_read_u64_le(buf + 1);
    if (count > (UINT64_C(1) << IRONWOOD_NOTE_TREE_DEPTH))
        return ZCL_ERR(-1, "ironwood_witness_deserialize: frontier count exceeds 2^32");
    struct ironwood_note_frontier f;
    memset(&f, 0, sizeof f);
    f.count = count;
    size_t off = 9u;
    for (size_t lvl = 0; lvl <= IRONWOOD_NOTE_TREE_DEPTH; lvl++) {
        if (((count >> lvl) & 1u) == 0) continue;
        if (off + 32u > len)
            return ZCL_ERR(-1, "ironwood_witness_deserialize: truncated frontier");
        memcpy(f.slots[lvl], buf + off, 32);
        off += 32u;
    }
    if (off != len)
        return ZCL_ERR(-1, "ironwood_witness_deserialize: trailing frontier bytes");
    *out = f;
    return ZCL_OK;
}

struct zcl_result ironwood_witness_deserialize(const uint8_t *data, size_t len,
                                               struct ironwood_note_witness *out)
{
    if (!data || !out)
        return ZCL_ERR(-1, "ironwood_witness_deserialize: null argument");
    size_t hdr = 1u + 8u + 32u + (size_t)IRONWOOD_NOTE_TREE_DEPTH * 32u;
    if (len < hdr + 9u || data[0] != 1u)
        return ZCL_ERR(-1, "ironwood_witness_deserialize: invalid header or length");
    struct ironwood_note_witness tmp;
    memset(&tmp, 0, sizeof tmp);
    tmp.position = zcl_read_u64_le(data + 1);
    memcpy(tmp.leaf, data + 9, 32);
    memcpy(tmp.auth_path, data + 41, (size_t)IRONWOOD_NOTE_TREE_DEPTH * 32u);
    struct zcl_result r = decode_frontier_raw(data + hdr, len - hdr, &tmp.frontier);
    if (!r.ok) return r;
    if (tmp.frontier.count <= tmp.position)
        return ZCL_ERR(-1, "ironwood_witness_deserialize: frontier count <= position");
    *out = tmp;
    return ZCL_OK;
}

void ironwood_poseidon_p128_params(struct pallas_fp rc[64][3], struct pallas_fp mds[3][3])
{
    pthread_once(&g_poseidon_once, poseidon_init_impl);
    if (rc) memcpy(rc, g_poseidon.rc, sizeof g_poseidon.rc);
    if (mds) memcpy(mds, g_poseidon.mds, sizeof g_poseidon.mds);
}
