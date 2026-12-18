/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Portable self-verifying signed equivocation proofs for P2P
 *          gossip and instant peer quarantine of forking proof issuers. */

#include "proof_reuse_priv.h"

#include "base/bytes.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"

#include <stdlib.h>
#include <string.h>

#define PEQ_LOG "vcs.proof_equivocation"
#define PEQ_MAGIC "Z23PEQ1\0"
#define PEQ_VERSION 1u
#define PEQ_ROOT_DOMAIN "zcl.proof_equivocation_root.v1"

static void peq_fraud_root(const uint8_t *wire, size_t wire_len,
                           uint8_t out[VCS_PROOF_ROOT_BYTES])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)PEQ_ROOT_DOMAIN,
                   sizeof(PEQ_ROOT_DOMAIN) - 1u);
    sha3_256_write(&sha, wire, wire_len);
    sha3_256_finalize(&sha, out);
}

static bool peq_parse_header(const uint8_t *wire, size_t wire_len,
                             enum vcs_proof_equivocation_kind *kind_out,
                             size_t *item_len_out)
{
    if (!wire || wire_len < VCS_PROOF_EQUIVOCATION_HEADER_BYTES)
        LOG_RETURN(false, PEQ_LOG, "Cannot read conflict evidence: the data is missing or incomplete. Fetch the complete evidence and retry.");
    if (memcmp(wire, PEQ_MAGIC, 8) != 0 ||
        zcl_read_u32_le(wire + 8) != PEQ_VERSION ||
        wire[13] != 0 || wire[14] != 0 || wire[15] != 0)
        LOG_RETURN(false, PEQ_LOG, "Cannot read conflict evidence: its header is invalid or unsupported. Check that the source provides a supported evidence format.");
    if (wire[12] == VCS_PROOF_EQUIVOCATION_TICKET_SEQ &&
        wire_len == VCS_PROOF_EQUIVOCATION_TICKET_WIRE_BYTES) {
        *kind_out = VCS_PROOF_EQUIVOCATION_TICKET_SEQ;
        *item_len_out = VCS_PROOF_TICKET_WIRE_BYTES;
        return true;
    }
    if (wire[12] == VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK &&
        wire_len == VCS_PROOF_EQUIVOCATION_CHECKPOINT_WIRE_BYTES) {
        *kind_out = VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK;
        *item_len_out = VCS_PROOF_CHECKPOINT_WIRE_BYTES;
        return true;
    }
    LOG_RETURN(false, PEQ_LOG, "Cannot read conflict evidence: its type or size is unsupported. Check the evidence format and fetch a complete copy.");
}

static bool peq_verify_tickets(const uint8_t *w0, const uint8_t *w1,
                               struct vcs_proof_equivocation_v1 *out)
{
    struct vcs_proof_ticket_v1 t0, t1;
    if (!vcs_proof_ticket_decode(w0, VCS_PROOF_TICKET_WIRE_BYTES, &t0) ||
        !vcs_proof_ticket_decode(w1, VCS_PROOF_TICKET_WIRE_BYTES, &t1) ||
        !vcs_proof_ticket_observation_root(w0, VCS_PROOF_TICKET_WIRE_BYTES,
                                           out->first_root) ||
        !vcs_proof_ticket_observation_root(w1, VCS_PROOF_TICKET_WIRE_BYTES,
                                           out->second_root))
        LOG_RETURN(false, PEQ_LOG, "equivocation: undecodable ticket pair");
    if (memcmp(out->first_root, out->second_root, VCS_PROOF_ROOT_BYTES) >= 0)
        LOG_RETURN(false, PEQ_LOG, "equivocation: non-canonical ticket order");
    if (!zcl_bytes_any_set(t0.producer_pubkey, VCS_PROOF_PUBKEY_BYTES) ||
        memcmp(t0.producer_pubkey, t1.producer_pubkey,
               VCS_PROOF_PUBKEY_BYTES) != 0 ||
        t0.issuer_seq != t1.issuer_seq)
        LOG_RETURN(false, PEQ_LOG, "equivocation: tickets do not conflict");
    if (!vcs_proof_ticket_signature_valid(&t0) ||
        !vcs_proof_ticket_signature_valid(&t1))
        LOG_RETURN(false, PEQ_LOG, "equivocation: invalid ticket signature");
    memcpy(out->issuer_pubkey, t0.producer_pubkey, VCS_PROOF_PUBKEY_BYTES);
    memcpy(out->first_wire, w0, VCS_PROOF_TICKET_WIRE_BYTES);
    memcpy(out->second_wire, w1, VCS_PROOF_TICKET_WIRE_BYTES);
    return true;
}

/* Aligned with pr_classify(): an honest log may emit consecutive no-growth
 * checkpoints at the same leaf_count and identical MMR/peaks roots chained
 * via prev_checkpoint_root. A fork requires either two distinct checkpoints
 * sharing a parent, or equal leaf_count with differing MMR/peaks roots. */
static bool peq_checkpoints_conflict(const struct vcs_proof_checkpoint_v1 *c0,
                                     const struct vcs_proof_checkpoint_v1 *c1)
{
    if (memcmp(c0->prev_checkpoint_root, c1->prev_checkpoint_root,
               VCS_PROOF_ROOT_BYTES) == 0)
        return true;
    return c0->leaf_count == c1->leaf_count &&
           (memcmp(c0->mmr_root, c1->mmr_root, VCS_PROOF_ROOT_BYTES) != 0 ||
            memcmp(c0->peaks_root, c1->peaks_root, VCS_PROOF_ROOT_BYTES) != 0);
}

static bool peq_verify_checkpoints(const uint8_t *w0, const uint8_t *w1,
                                   struct vcs_proof_equivocation_v1 *out)
{
    struct vcs_proof_checkpoint_v1 c0, c1;
    if (!vcs_proof_checkpoint_decode(w0, VCS_PROOF_CHECKPOINT_WIRE_BYTES, &c0) ||
        !vcs_proof_checkpoint_decode(w1, VCS_PROOF_CHECKPOINT_WIRE_BYTES, &c1) ||
        !vcs_proof_checkpoint_root(w0, VCS_PROOF_CHECKPOINT_WIRE_BYTES,
                                   out->first_root) ||
        !vcs_proof_checkpoint_root(w1, VCS_PROOF_CHECKPOINT_WIRE_BYTES,
                                   out->second_root))
        LOG_RETURN(false, PEQ_LOG, "equivocation: undecodable checkpoint pair");
    if (memcmp(out->first_root, out->second_root, VCS_PROOF_ROOT_BYTES) >= 0)
        LOG_RETURN(false, PEQ_LOG, "equivocation: non-canonical cp order");
    if (!zcl_bytes_any_set(c0.issuer_pubkey, VCS_PROOF_PUBKEY_BYTES) ||
        memcmp(c0.issuer_pubkey, c1.issuer_pubkey,
               VCS_PROOF_PUBKEY_BYTES) != 0 ||
        !peq_checkpoints_conflict(&c0, &c1))
        LOG_RETURN(false, PEQ_LOG, "equivocation: checkpoints do not conflict");
    if (!vcs_proof_checkpoint_signature_valid(&c0) ||
        !vcs_proof_checkpoint_signature_valid(&c1))
        LOG_RETURN(false, PEQ_LOG, "equivocation: invalid cp signature");
    memcpy(out->issuer_pubkey, c0.issuer_pubkey, VCS_PROOF_PUBKEY_BYTES);
    memcpy(out->first_wire, w0, VCS_PROOF_CHECKPOINT_WIRE_BYTES);
    memcpy(out->second_wire, w1, VCS_PROOF_CHECKPOINT_WIRE_BYTES);
    return true;
}

bool vcs_proof_equivocation_verify_wire(
    const uint8_t *wire, size_t wire_len,
    struct vcs_proof_equivocation_v1 *out,
    uint8_t fraud_root[VCS_PROOF_ROOT_BYTES])
{
    if (out) memset(out, 0, sizeof(*out));
    if (fraud_root) memset(fraud_root, 0, VCS_PROOF_ROOT_BYTES);
    struct vcs_proof_equivocation_v1 local;
    memset(&local, 0, sizeof(local));
    if (!peq_parse_header(wire, wire_len, &local.kind, &local.item_len))
        return false;
    const uint8_t *w0 = wire + VCS_PROOF_EQUIVOCATION_HEADER_BYTES;
    const uint8_t *w1 = w0 + local.item_len;
    bool ok = local.kind == VCS_PROOF_EQUIVOCATION_TICKET_SEQ
        ? peq_verify_tickets(w0, w1, &local)
        : peq_verify_checkpoints(w0, w1, &local);
    if (!ok) return false;
    if (out) *out = local;
    if (fraud_root) peq_fraud_root(wire, wire_len, fraud_root);
    return true;
}

/* ── Canonical export (O(N) signature verification) ─────────────────── */

struct peq_pair {
    bool found;
    uint64_t seq;
    uint8_t r0[VCS_PROOF_ROOT_BYTES];
    uint8_t r1[VCS_PROOF_ROOT_BYTES];
    const uint8_t *w0;
    const uint8_t *w1;
};

static bool peq_pair_earlier(const struct peq_pair *best,
                             const uint8_t lo[VCS_PROOF_ROOT_BYTES],
                             const uint8_t hi[VCS_PROOF_ROOT_BYTES])
{
    if (!best->found) return true;
    int c = memcmp(lo, best->r0, VCS_PROOF_ROOT_BYTES);
    return c < 0 || (c == 0 && memcmp(hi, best->r1, VCS_PROOF_ROOT_BYTES) < 0);
}

static void peq_consider_pair(struct peq_pair *best, bool use_seq, uint64_t seq,
                              const uint8_t ra[VCS_PROOF_ROOT_BYTES],
                              const uint8_t *wa,
                              const uint8_t rb[VCS_PROOF_ROOT_BYTES],
                              const uint8_t *wb)
{
    int ord = memcmp(ra, rb, VCS_PROOF_ROOT_BYTES);
    if (ord == 0) return;
    const uint8_t *lo_r = ord < 0 ? ra : rb;
    const uint8_t *hi_r = ord < 0 ? rb : ra;
    const uint8_t *lo_w = ord < 0 ? wa : wb;
    const uint8_t *hi_w = ord < 0 ? wb : wa;
    if (use_seq && best->found && seq > best->seq) return;
    if (use_seq && best->found && seq < best->seq) {
        best->found = false;
    } else if (!peq_pair_earlier(best, lo_r, hi_r)) {
        return;
    }
    best->found = true;
    best->seq = seq;
    memcpy(best->r0, lo_r, VCS_PROOF_ROOT_BYTES);
    memcpy(best->r1, hi_r, VCS_PROOF_ROOT_BYTES);
    best->w0 = lo_w;
    best->w1 = hi_w;
}

static bool peq_entry_signed(const struct pr_entry *e,
                             const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES])
{
    struct vcs_proof_ticket_v1 t;
    return memcmp(e->producer, issuer, VCS_PROOF_PUBKEY_BYTES) == 0 &&
           vcs_proof_ticket_decode(e->wire, sizeof(e->wire), &t) &&
           vcs_proof_ticket_signature_valid(&t) &&
           memcmp(t.producer_pubkey, issuer, VCS_PROOF_PUBKEY_BYTES) == 0;
}

static void peq_chain_two_smallest(const struct vcs_proof_receiver *r,
                                   size_t head,
                                   const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES],
                                   const struct pr_entry **lo0,
                                   const struct pr_entry **lo1)
{
    *lo0 = NULL;
    *lo1 = NULL;
    for (size_t one = head; one; one = r->entries[one - 1u].next_seq) {
        const struct pr_entry *e = &r->entries[one - 1u];
        if (!peq_entry_signed(e, issuer)) continue;
        if (!*lo0 ||
            memcmp(e->observation_root, (*lo0)->observation_root, 32) < 0) {
            *lo1 = *lo0;
            *lo0 = e;
        } else if (memcmp(e->observation_root, (*lo0)->observation_root,
                          32) != 0 &&
                   (!*lo1 || memcmp(e->observation_root,
                                    (*lo1)->observation_root, 32) < 0)) {
            *lo1 = e;
        }
    }
}

static void peq_find_ticket_pair(const struct vcs_proof_receiver *r,
                                 const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES],
                                 struct peq_pair *best)
{
    for (size_t i = 0; i < r->count; i++) {
        const struct pr_entry *head = &r->entries[i];
        if (!head->next_seq ||
            memcmp(head->producer, issuer, VCS_PROOF_PUBKEY_BYTES) != 0 ||
            pr_entry_seq_first(r, head->producer, head->issuer_seq) != i + 1u)
            continue;
        if (best->found && head->issuer_seq > best->seq) continue;
        const struct pr_entry *lo0 = NULL, *lo1 = NULL;
        peq_chain_two_smallest(r, i + 1u, issuer, &lo0, &lo1);
        if (lo0 && lo1)
            peq_consider_pair(best, true, head->issuer_seq,
                              lo0->observation_root, lo0->wire,
                              lo1->observation_root, lo1->wire);
    }
}

struct peq_cp_verified {
    struct vcs_proof_checkpoint_v1 parsed;
    const struct pr_checkpoint *cp;
};

static bool peq_cp_signed(const struct pr_checkpoint *cp,
                          const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES],
                          struct vcs_proof_checkpoint_v1 *out)
{
    return vcs_proof_checkpoint_decode(cp->wire, sizeof(cp->wire), out) &&
           vcs_proof_checkpoint_signature_valid(out) &&
           memcmp(out->issuer_pubkey, issuer, VCS_PROOF_PUBKEY_BYTES) == 0;
}

static int peq_cp_cmp_prev(const void *a, const void *b)
{
    const struct peq_cp_verified *x = a, *y = b;
    int c = memcmp(x->parsed.prev_checkpoint_root,
                   y->parsed.prev_checkpoint_root, VCS_PROOF_ROOT_BYTES);
    return c ? c : memcmp(x->cp->root, y->cp->root, VCS_PROOF_ROOT_BYTES);
}

static int peq_cp_cmp_count(const void *a, const void *b)
{
    const struct peq_cp_verified *x = a, *y = b;
    if (x->parsed.leaf_count != y->parsed.leaf_count)
        return x->parsed.leaf_count < y->parsed.leaf_count ? -1 : 1;
    return memcmp(x->cp->root, y->cp->root, VCS_PROOF_ROOT_BYTES);
}

static bool peq_cp_roots_differ(const struct vcs_proof_checkpoint_v1 *a,
                                const struct vcs_proof_checkpoint_v1 *b)
{
    return memcmp(a->mmr_root, b->mmr_root, VCS_PROOF_ROOT_BYTES) != 0 ||
           memcmp(a->peaks_root, b->peaks_root, VCS_PROOF_ROOT_BYTES) != 0;
}

static void peq_scan_same_prev(struct peq_cp_verified *valid, size_t n,
                               struct peq_pair *best)
{
    qsort(valid, n, sizeof(*valid), peq_cp_cmp_prev);
    for (size_t lo = 0; lo < n;) {
        size_t hi = lo + 1u;
        while (hi < n &&
               memcmp(valid[hi].parsed.prev_checkpoint_root,
                      valid[lo].parsed.prev_checkpoint_root,
                      VCS_PROOF_ROOT_BYTES) == 0)
            hi++;
        if (hi - lo >= 2u)
            peq_consider_pair(best, false, 0, valid[lo].cp->root,
                              valid[lo].cp->wire, valid[lo + 1u].cp->root,
                              valid[lo + 1u].cp->wire);
        lo = hi;
    }
}

static void peq_scan_same_count(struct peq_cp_verified *valid, size_t n,
                                struct peq_pair *best)
{
    qsort(valid, n, sizeof(*valid), peq_cp_cmp_count);
    for (size_t lo = 0; lo < n;) {
        size_t hi = lo + 1u;
        while (hi < n &&
               valid[hi].parsed.leaf_count == valid[lo].parsed.leaf_count)
            hi++;
        for (size_t k = lo + 1u; k < hi; k++) {
            if (!peq_cp_roots_differ(&valid[lo].parsed, &valid[k].parsed))
                continue;
            peq_consider_pair(best, false, 0, valid[lo].cp->root,
                              valid[lo].cp->wire, valid[k].cp->root,
                              valid[k].cp->wire);
            break;
        }
        lo = hi;
    }
}

static bool peq_find_checkpoint_pair(const struct pr_issuer *is,
                                     struct peq_pair *best)
{
    if (is->cp_count < 2u) return true;
    struct peq_cp_verified *valid = zcl_calloc(
        is->cp_count, sizeof(*valid), "proof_equivocation_cp_valid");
    if (!valid) LOG_RETURN(false, PEQ_LOG, "export: out of memory");
    size_t n = 0;
    for (size_t i = 0; i < is->cp_count; i++) {
        if (peq_cp_signed(&is->cps[i], is->pubkey, &valid[n].parsed))
            valid[n++].cp = &is->cps[i];
    }
    if (n >= 2u) {
        peq_scan_same_prev(valid, n, best);
        peq_scan_same_count(valid, n, best);
    }
    free(valid);
    return true;
}

static bool peq_encode_pair(enum vcs_proof_equivocation_kind kind,
                            const struct peq_pair *pair, size_t item_len,
                            uint8_t out_wire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES],
                            size_t *out_len,
                            uint8_t fraud_root[VCS_PROOF_ROOT_BYTES])
{
    size_t total = VCS_PROOF_EQUIVOCATION_HEADER_BYTES + 2u * item_len;
    memset(out_wire, 0, VCS_PROOF_EQUIVOCATION_HEADER_BYTES);
    memcpy(out_wire, PEQ_MAGIC, 8);
    zcl_write_u32_le(out_wire + 8, PEQ_VERSION);
    out_wire[12] = (uint8_t)kind;
    memcpy(out_wire + VCS_PROOF_EQUIVOCATION_HEADER_BYTES, pair->w0, item_len);
    memcpy(out_wire + VCS_PROOF_EQUIVOCATION_HEADER_BYTES + item_len, pair->w1,
           item_len);
    if (out_len) *out_len = total;
    if (fraud_root) peq_fraud_root(out_wire, total, fraud_root);
    return true;
}

bool vcs_proof_receiver_export_equivocation(
    const struct vcs_proof_receiver *r,
    const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES],
    uint8_t out_wire[VCS_PROOF_EQUIVOCATION_MAX_WIRE_BYTES],
    size_t *out_len, uint8_t fraud_root[VCS_PROOF_ROOT_BYTES])
{
    if (out_len) *out_len = 0;
    if (fraud_root) memset(fraud_root, 0, VCS_PROOF_ROOT_BYTES);
    if (!r || !issuer || !out_wire)
        LOG_RETURN(false, PEQ_LOG, "export: null argument");
    const struct pr_issuer *is = pr_issuer_find(r, issuer);
    if (!is || !is->equivocating)
        LOG_RETURN(false, PEQ_LOG, "export: issuer is not equivocating");
    struct peq_pair best;
    memset(&best, 0, sizeof(best));
    peq_find_ticket_pair(r, issuer, &best);
    if (best.found)
        return peq_encode_pair(VCS_PROOF_EQUIVOCATION_TICKET_SEQ, &best,
                               VCS_PROOF_TICKET_WIRE_BYTES, out_wire, out_len,
                               fraud_root);
    if (!peq_find_checkpoint_pair(is, &best)) return false;
    if (best.found)
        return peq_encode_pair(VCS_PROOF_EQUIVOCATION_CHECKPOINT_FORK, &best,
                               VCS_PROOF_CHECKPOINT_WIRE_BYTES, out_wire,
                               out_len, fraud_root);
    LOG_RETURN(false, PEQ_LOG, "export: no verifiable conflicting pair found");
}

/* ── Atomic peer ingestion & instant quarantine ─────────────────────── */

static bool peq_cp_present(const struct pr_issuer *is,
                           const uint8_t root[VCS_PROOF_ROOT_BYTES])
{
    for (size_t i = 0; i < is->cp_count; i++)
        if (memcmp(is->cps[i].root, root, VCS_PROOF_ROOT_BYTES) == 0)
            return true;
    return false;
}

static bool peq_ingest_tickets(struct vcs_proof_receiver *r,
                               const struct vcs_proof_equivocation_v1 *eq)
{
    struct vcs_proof_ticket_v1 t0, t1;
    if (!vcs_proof_ticket_decode(eq->first_wire, VCS_PROOF_TICKET_WIRE_BYTES,
                                 &t0) ||
        !vcs_proof_ticket_decode(eq->second_wire, VCS_PROOF_TICKET_WIRE_BYTES,
                                 &t1))
        LOG_RETURN(false, PEQ_LOG, "ingest: ticket decode failed");
    size_t missing = (pr_entry_find(r, eq->first_root) == NULL ? 1u : 0u) +
                     (pr_entry_find(r, eq->second_root) == NULL ? 1u : 0u);
    if (missing > 0 && !pr_entries_reserve(r, missing)) return false;
    struct pr_issuer *is = pr_issuer_get(r, eq->issuer_pubkey);
    if (!is) return false;
    if (!pr_entry_put(r, eq->first_wire, &t0, eq->first_root) ||
        !pr_entry_put(r, eq->second_wire, &t1, eq->second_root))
        return false;
    is->equivocating = true;
    return true;
}

static bool peq_ingest_checkpoints(struct vcs_proof_receiver *r,
                                   const struct vcs_proof_equivocation_v1 *eq)
{
    struct vcs_proof_checkpoint_v1 c0, c1;
    if (!vcs_proof_checkpoint_decode(eq->first_wire,
                                     VCS_PROOF_CHECKPOINT_WIRE_BYTES, &c0) ||
        !vcs_proof_checkpoint_decode(eq->second_wire,
                                     VCS_PROOF_CHECKPOINT_WIRE_BYTES, &c1))
        LOG_RETURN(false, PEQ_LOG, "ingest: checkpoint decode failed");
    bool existed = pr_issuer_find(r, eq->issuer_pubkey) != NULL;
    struct pr_issuer *is = pr_issuer_get(r, eq->issuer_pubkey);
    if (!is) return false;
    size_t missing = (peq_cp_present(is, eq->first_root) ? 0u : 1u) +
                     (peq_cp_present(is, eq->second_root) ? 0u : 1u);
    if (missing > 0 && !pr_checkpoints_reserve(is, missing)) {
        if (!existed) r->issuer_count--;
        return false;
    }
    if (!pr_checkpoint_keep(is, &c0, eq->first_root, eq->first_wire, false) ||
        !pr_checkpoint_keep(is, &c1, eq->second_root, eq->second_wire, false))
        return false;
    is->equivocating = true;
    return true;
}

bool vcs_proof_receiver_ingest_equivocation(
    struct vcs_proof_receiver *r, const uint8_t *wire, size_t wire_len,
    uint8_t issuer_out[VCS_PROOF_PUBKEY_BYTES],
    uint8_t fraud_root_out[VCS_PROOF_ROOT_BYTES])
{
    if (issuer_out) memset(issuer_out, 0, VCS_PROOF_PUBKEY_BYTES);
    if (fraud_root_out) memset(fraud_root_out, 0, VCS_PROOF_ROOT_BYTES);
    if (!r || !wire)
        LOG_RETURN(false, PEQ_LOG, "ingest: null argument");
    struct vcs_proof_equivocation_v1 eq;
    uint8_t froot[VCS_PROOF_ROOT_BYTES];
    if (!vcs_proof_equivocation_verify_wire(wire, wire_len, &eq, froot))
        return false;
    bool stored = eq.kind == VCS_PROOF_EQUIVOCATION_TICKET_SEQ
        ? peq_ingest_tickets(r, &eq)
        : peq_ingest_checkpoints(r, &eq);
    if (!stored) return false;
    LOG_WARN(PEQ_LOG, "quarantined equivocating proof issuer via portable fraud proof");
    if (issuer_out) memcpy(issuer_out, eq.issuer_pubkey, VCS_PROOF_PUBKEY_BYTES);
    if (fraud_root_out) memcpy(fraud_root_out, froot, VCS_PROOF_ROOT_BYTES);
    return true;
}
