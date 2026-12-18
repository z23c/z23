/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Pin each equivocating trusted proof issuer's minimal signed
 *          evidence, so compaction cannot make a restarted receiver trust it. */

#include "proof_reuse_priv.h"

#include "vcs/blob_store.h"
#include "vcs/package_store.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

#define PFE_LOG "vcs.proof_fork_evidence"

/* Per issuer: whether its evidence is wanted (equivocating and trusted),
 * the pair chosen for it, and whether some pair of its signed conflicting
 * blobs is already pinned (then nothing more is). */
struct pfe_issuer {
    bool wanted;
    bool durable;
    bool chosen;
    uint8_t pair[2][VCS_PROOF_ROOT_BYTES];
    bool pair_pinned[2];
};

struct pfe_member {
    uint8_t root[VCS_PROOF_ROOT_BYTES];
    bool pinned;
};

static bool pfe_pinned(struct vcs_package_store *store,
                       const uint8_t root[VCS_PROOF_ROOT_BYTES])
{
    struct vcs_package_store_status st;
    return vcs_package_store_package_status(store, root, &st) &&
           st.tracked && st.pinned;
}

static bool pfe_signed_ticket(const struct pr_entry *e)
{
    struct vcs_proof_ticket_v1 t;
    return vcs_proof_ticket_decode(e->wire, sizeof(e->wire), &t) &&
           vcs_proof_ticket_signature_valid(&t) &&
           memcmp(t.producer_pubkey, e->producer, VCS_PROOF_PUBKEY_BYTES) == 0;
}

static bool pfe_signed_checkpoint(const struct pr_checkpoint *cp,
                                  const uint8_t issuer[VCS_PROOF_PUBKEY_BYTES],
                                  struct vcs_proof_checkpoint_v1 *out)
{
    return vcs_proof_checkpoint_decode(cp->wire, sizeof(cp->wire), out) &&
           vcs_proof_checkpoint_signature_valid(out) &&
           memcmp(out->issuer_pubkey, issuer, VCS_PROOF_PUBKEY_BYTES) == 0;
}

/* One group of mutually conflicting blobs signed by one issuer. Two pinned
 * members already make the fork durable; otherwise the first group seen
 * supplies the pair, pinned members first so a pin is never wasted. */
static void pfe_consider(struct pfe_issuer *is, const struct pfe_member *m,
                         size_t count)
{
    size_t pinned = 0;
    for (size_t i = 0; i < count; i++)
        if (m[i].pinned) pinned++;
    if (pinned >= 2u) {
        is->durable = true;
        return;
    }
    if (is->chosen || count < 2u) return;
    size_t first = 0;
    for (size_t i = 0; i < count; i++)
        if (m[i].pinned) first = i;
    size_t second = first == 0 ? 1u : 0u;
    memcpy(is->pair[0], m[first].root, VCS_PROOF_ROOT_BYTES);
    memcpy(is->pair[1], m[second].root, VCS_PROOF_ROOT_BYTES);
    is->pair_pinned[0] = m[first].pinned;
    is->pair_pinned[1] = m[second].pinned;
    is->chosen = true;
}

static size_t pfe_issuer_index(const struct vcs_proof_receiver *view,
                               const uint8_t pubkey[VCS_PROOF_PUBKEY_BYTES])
{
    const struct pr_issuer *is = pr_issuer_find(view, pubkey);
    return is ? (size_t)(is - view->issuers) : SIZE_MAX;
}

/* The signature-valid tickets at one (issuer, sequence) chain. */
static bool pfe_ticket_chain(const struct vcs_proof_receiver *view,
                             struct vcs_package_store *store, size_t head,
                             struct pfe_member **members, size_t *cap,
                             size_t *count)
{
    *count = 0;
    for (size_t one = head; one; one = view->entries[one - 1u].next_seq) {
        const struct pr_entry *e = &view->entries[one - 1u];
        if (!pfe_signed_ticket(e)) continue;
        if (*count == *cap) {
            size_t grown_cap = *cap ? *cap * 2u : 8u;
            struct pfe_member *grown = zcl_realloc(
                *members, grown_cap * sizeof(*grown), "proof_fork_members");
            if (!grown)
                LOG_RETURN(false, PFE_LOG, "evidence: out of memory");
            *members = grown;
            *cap = grown_cap;
        }
        struct pfe_member *m = &(*members)[(*count)++];
        if (!vcs_blob_root(e->wire, sizeof(e->wire), m->root))
            LOG_RETURN(false, PFE_LOG, "evidence: ticket blob root failed");
        m->pinned = pfe_pinned(store, m->root);
    }
    return true;
}

/* Every (issuer, sequence) chain holding two signed tickets of an
 * equivocating trusted issuer, visited once from its head. */
static bool pfe_scan_tickets(const struct vcs_proof_receiver *view,
                             struct vcs_package_store *store,
                             struct pfe_issuer *state)
{
    struct pfe_member *members = NULL;
    size_t cap = 0, count = 0;
    bool ok = true;
    for (size_t i = 0; ok && i < view->count; i++) {
        const struct pr_entry *e = &view->entries[i];
        if (!e->next_seq ||
            pr_entry_seq_first(view, e->producer, e->issuer_seq) != i + 1u)
            continue;
        size_t k = pfe_issuer_index(view, e->producer);
        if (k == SIZE_MAX || !state[k].wanted ||
            state[k].durable)
            continue;
        ok = pfe_ticket_chain(view, store, i + 1u, &members, &cap, &count);
        if (ok) pfe_consider(&state[k], members, count);
    }
    free(members);
    return ok;
}

struct pfe_cp_ref {
    const struct pr_checkpoint *cp;
    struct vcs_proof_checkpoint_v1 parsed;
};

static int pfe_prev_compare(const void *a, const void *b)
{
    const struct pfe_cp_ref *x = a, *y = b;
    int c = memcmp(x->parsed.prev_checkpoint_root,
                   y->parsed.prev_checkpoint_root, VCS_PROOF_ROOT_BYTES);
    return c ? c : memcmp(x->cp->root, y->cp->root, VCS_PROOF_ROOT_BYTES);
}

static int pfe_size_compare(const void *a, const void *b)
{
    const struct pfe_cp_ref *x = a, *y = b;
    if (x->parsed.leaf_count != y->parsed.leaf_count)
        return x->parsed.leaf_count < y->parsed.leaf_count ? -1 : 1;
    int c = memcmp(x->parsed.mmr_root, y->parsed.mmr_root,
                   VCS_PROOF_ROOT_BYTES);
    if (c) return c;
    c = memcmp(x->parsed.peaks_root, y->parsed.peaks_root,
               VCS_PROOF_ROOT_BYTES);
    return c ? c : memcmp(x->cp->root, y->cp->root, VCS_PROOF_ROOT_BYTES);
}

static bool pfe_state_differs(const struct pfe_cp_ref *a,
                              const struct pfe_cp_ref *b)
{
    return memcmp(a->parsed.mmr_root, b->parsed.mmr_root,
                  VCS_PROOF_ROOT_BYTES) != 0 ||
           memcmp(a->parsed.peaks_root, b->parsed.peaks_root,
                  VCS_PROOF_ROOT_BYTES) != 0;
}

static bool pfe_members(struct vcs_package_store *store,
                        const struct pfe_cp_ref *refs, size_t count,
                        struct pfe_member *members)
{
    for (size_t i = 0; i < count; i++) {
        if (!vcs_blob_root(refs[i].cp->wire, sizeof(refs[i].cp->wire),
                           members[i].root))
            return false;
        members[i].pinned = pfe_pinned(store, members[i].root);
    }
    return true;
}

/* The size sort puts each MMR/peaks state next to its neighbors. First and
 * last therefore conflict whenever any two members of the run do. Prefer a
 * pinned member paired with the opposite state, and detect a durable pair. */
static void pfe_consider_size(struct pfe_issuer *is,
                              const struct pfe_cp_ref *refs,
                              const struct pfe_member *members, size_t count)
{
    if (count < 2u || !pfe_state_differs(&refs[0], &refs[count - 1u]))
        return;
    for (size_t i = 0; i < count && !is->durable; i++) {
        if (!members[i].pinned) continue;
        size_t other = pfe_state_differs(&refs[i], &refs[0]) ? 0u : count - 1u;
        struct pfe_member pair[2] = {members[i], members[other]};
        pfe_consider(is, pair, 2u);
    }
    if (!is->durable) {
        struct pfe_member pair[2] = {members[0], members[count - 1u]};
        pfe_consider(is, pair, 2u);
    }
}

static bool pfe_scan_prev(struct pfe_cp_ref *refs, size_t n,
                          struct vcs_package_store *store,
                          struct pfe_issuer *state,
                          struct pfe_member *members)
{
    qsort(refs, n, sizeof(*refs), pfe_prev_compare);
    for (size_t lo = 0; lo < n && !state->durable;) {
        size_t hi = lo + 1u;
        while (hi < n &&
               memcmp(refs[hi].parsed.prev_checkpoint_root,
                      refs[lo].parsed.prev_checkpoint_root,
                      VCS_PROOF_ROOT_BYTES) == 0)
            hi++;
        if (!pfe_members(store, refs + lo, hi - lo, members)) return false;
        pfe_consider(state, members, hi - lo);
        lo = hi;
    }
    return true;
}

static bool pfe_scan_size(struct pfe_cp_ref *refs, size_t n,
                          struct vcs_package_store *store,
                          struct pfe_issuer *state,
                          struct pfe_member *members)
{
    qsort(refs, n, sizeof(*refs), pfe_size_compare);
    for (size_t lo = 0; lo < n && !state->durable;) {
        size_t hi = lo + 1u;
        while (hi < n &&
               refs[hi].parsed.leaf_count == refs[lo].parsed.leaf_count)
            hi++;
        if (!pfe_members(store, refs + lo, hi - lo, members)) return false;
        pfe_consider_size(state, refs + lo, members, hi - lo);
        lo = hi;
    }
    return true;
}

/* Shared-parent and equal-size MMR/peaks contradictions both prove a fork. */
static bool pfe_scan_checkpoints(const struct pr_issuer *is,
                                 struct vcs_package_store *store,
                                 struct pfe_issuer *state)
{
    if (is->cp_count < 2u) return true;
    struct pfe_cp_ref *refs = zcl_calloc(is->cp_count, sizeof(*refs),
                                         "proof_fork_cp_refs");
    struct pfe_member *members = zcl_calloc(is->cp_count, sizeof(*members),
                                            "proof_fork_cp_members");
    if (!refs || !members) {
        free(refs);
        free(members);
        LOG_RETURN(false, PFE_LOG, "evidence: out of memory");
    }
    size_t n = 0;
    for (size_t i = 0; i < is->cp_count; i++)
        if (pfe_signed_checkpoint(&is->cps[i], is->pubkey, &refs[n].parsed))
            refs[n++].cp = &is->cps[i];
    bool ok = pfe_scan_prev(refs, n, store, state, members) &&
              pfe_scan_size(refs, n, store, state, members);
    free(members);
    free(refs);
    if (!ok) LOG_ERROR(PFE_LOG, "evidence: checkpoint blob root failed");
    return ok;
}

static size_t pfe_pin_chosen(const struct vcs_proof_receiver *view,
                             struct vcs_package_store *store,
                             const struct pfe_issuer *state)
{
    size_t pinned = 0;
    for (size_t k = 0; k < view->issuer_count; k++) {
        const struct pfe_issuer *is = &state[k];
        if (is->durable || !is->chosen) continue;
        bool both = true;
        for (int j = 0; j < 2; j++) {
            if (is->pair_pinned[j]) continue;
            enum vcs_package_store_result r =
                vcs_package_store_pin(store, is->pair[j], true);
            if (r != VCS_PACKAGE_STORE_OK) {
                LOG_ERROR(PFE_LOG, "Could not retain signed evidence of conflicting proofs: %s. Check the package store's availability and write permissions before retrying.",
                          vcs_package_store_result_string(r));
                both = false;
            }
        }
        if (both) pinned++;
    }
    return pinned;
}

static bool pfe_listed(const uint8_t (*keys)[VCS_PROOF_PUBKEY_BYTES],
                       size_t count, const uint8_t key[VCS_PROOF_PUBKEY_BYTES])
{
    for (size_t i = 0; keys && i < count; i++)
        if (memcmp(keys[i], key, VCS_PROOF_PUBKEY_BYTES) == 0) return true;
    return false;
}

/* Only a trusted, unrevoked verifier's ticket can ever be eligible, so only
 * its fork can ever matter to a HIT; a stranger cannot spend these pins. */
static size_t pfe_mark_wanted(const struct vcs_proof_receiver *view,
                              const struct vcs_proof_reuse_policy *trust,
                              struct pfe_issuer *state)
{
    size_t wanted = 0;
    for (size_t k = 0; k < view->issuer_count; k++) {
        const struct pr_issuer *is = &view->issuers[k];
        state[k].wanted =
            is->equivocating &&
            pfe_listed(trust->verifiers, trust->verifier_count, is->pubkey) &&
            !pfe_listed(trust->revoked, trust->revoked_count, is->pubkey);
        if (state[k].wanted) wanted++;
    }
    return wanted;
}

size_t pr_fork_evidence_pin(const struct vcs_proof_receiver *view,
                            struct vcs_package_store *store,
                            const struct vcs_proof_reuse_policy *trust)
{
    if (!view || !store || !trust || !view->issuer_count) return 0;
    struct pfe_issuer *state = zcl_calloc(view->issuer_count, sizeof(*state),
                                          "proof_fork_evidence");
    if (!state) LOG_RETURN(0, PFE_LOG, "evidence: out of memory");
    bool ok = pfe_mark_wanted(view, trust, state) > 0 &&
              pfe_scan_tickets(view, store, state);
    for (size_t k = 0; ok && k < view->issuer_count; k++)
        if (state[k].wanted && !state[k].durable)
            ok = pfe_scan_checkpoints(&view->issuers[k], store, &state[k]);
    size_t pinned = ok ? pfe_pin_chosen(view, store, state) : 0;
    free(state);
    if (pinned)
        LOG_WARN(PFE_LOG, "pinned signed equivocation evidence for %zu "
                          "trusted issuers", pinned);
    return pinned;
}
