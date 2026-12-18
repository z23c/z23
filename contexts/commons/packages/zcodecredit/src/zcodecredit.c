/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcodecredit/zcodecredit.h"
#include <string.h>

unsigned zcodecredit_value(unsigned x)
{
    return x;
}

static bool zcc_id_is_zero(const uint8_t id[ZCC_ID_BYTES])
{
    for (size_t i = 0; i < ZCC_ID_BYTES; ++i) {
        if (id[i] != 0u) return false;
    }
    return true;
}

static bool zcc_add_u64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b) return false;
    *out = a + b;
    return true;
}

static bool zcc_policy_valid(const struct zcc_policy *p)
{
    if (p->verifier_count == 0u || p->verifier_count > ZCC_MAX_VERIFIERS) return false;
    if (p->min_quorum == 0u || p->max_grants_per_epoch == 0u) return false;
    if (p->lease_epochs == 0u) return false;
    if (p->storage_per_pkg_bytes == 0u || p->storage_per_repro_bytes == 0u) return false;
    for (unsigned i = 0; i < p->verifier_count; ++i) {
        if (zcc_id_is_zero(p->verifier_ids[i])) return false;
    }
    return true;
}

enum zcc_status zcc_ledger_init(struct zcc_ledger *l, const struct zcc_policy *p)
{
    if (l == NULL) return ZCC_ERR_NULL;
    if (p == NULL || !zcc_policy_valid(p)) {
        memset(l, 0, sizeof *l);
        return p == NULL ? ZCC_ERR_NULL : ZCC_ERR_POLICY;
    }
    const struct zcc_policy policy = *p;
    memset(l, 0, sizeof *l);
    l->policy = policy;
    return ZCC_OK;
}

static enum zcc_status zcc_check_ledger(const struct zcc_ledger *l)
{
    if (l->count > ZCC_MAX_RECEIPTS) return ZCC_ERR_CAPACITY;
    if (!zcc_policy_valid(&l->policy)) return ZCC_ERR_POLICY;
    return ZCC_OK;
}

static bool zcc_is_trusted(const struct zcc_policy *p, const uint8_t id[ZCC_ID_BYTES])
{
    for (unsigned i = 0; i < p->verifier_count; ++i) {
        if (memcmp(p->verifier_ids[i], id, ZCC_ID_BYTES) == 0) return true;
    }
    return false;
}

static enum zcc_status zcc_check_fields(const struct zcc_policy *p, const struct zcc_receipt *r)
{
    if (zcc_id_is_zero(r->contributor_id) || zcc_id_is_zero(r->package_root)
        || zcc_id_is_zero(r->verifier_id)) {
        return ZCC_ERR_ZERO_ID;
    }
    if (r->kind < ZCC_KIND_C23_PACKAGE || r->kind > ZCC_KIND_TEST_FIX) return ZCC_ERR_KIND;
    if (!zcc_is_trusted(p, r->verifier_id)) return ZCC_ERR_UNKNOWN_VERIFIER;
    if (!r->tests_passed) return ZCC_ERR_TESTS_FAILED;
    if (r->quorum_count < p->min_quorum) return ZCC_ERR_QUORUM;
    return ZCC_OK;
}

static enum zcc_status zcc_grant_for(const struct zcc_policy *p, enum zcc_kind kind,
                                     uint64_t *storage, uint64_t *bw)
{
    switch (kind) {
    case ZCC_KIND_C23_PACKAGE:
        *storage = p->storage_per_pkg_bytes;
        *bw = p->bw_per_pkg_bytes;
        return ZCC_OK;
    case ZCC_KIND_REPRO_ATTEST:
    case ZCC_KIND_TEST_FIX:
        *storage = p->storage_per_repro_bytes;
        *bw = p->bw_per_repro_bytes;
        return ZCC_OK;
    default:
        return ZCC_ERR_KIND;
    }
}

static bool zcc_same_key(const struct zcc_receipt *a, const struct zcc_receipt *b)
{
    return a->kind == b->kind
        && memcmp(a->package_root, b->package_root, ZCC_ID_BYTES) == 0
        && memcmp(a->contributor_id, b->contributor_id, ZCC_ID_BYTES) == 0;
}

static bool zcc_has_duplicate(const struct zcc_ledger *l, const struct zcc_receipt *r)
{
    for (unsigned i = 0; i < l->count; ++i) {
        if (zcc_same_key(&l->grants[i].receipt, r)) return true;
    }
    return false;
}

/* Storage plus bandwidth already awarded to one contributor this epoch. */
static enum zcc_status zcc_epoch_usage(const struct zcc_ledger *l,
                                       const uint8_t contributor[ZCC_ID_BYTES],
                                       unsigned *count, uint64_t *credit)
{
    *count = 0u;
    *credit = 0u;
    for (unsigned i = 0; i < l->count; ++i) {
        const struct zcc_grant *g = &l->grants[i];
        if (g->receipt.epoch != l->epoch) continue;
        if (memcmp(g->receipt.contributor_id, contributor, ZCC_ID_BYTES) != 0) continue;
        (*count)++;
        if (!zcc_add_u64(*credit, g->storage_bytes, credit)) return ZCC_ERR_OVERFLOW;
        if (!zcc_add_u64(*credit, g->bandwidth_bytes, credit)) return ZCC_ERR_OVERFLOW;
    }
    return ZCC_OK;
}

/* Refuses a receipt that would exceed the per-epoch grant count or credit cap. */
static enum zcc_status zcc_epoch_check(const struct zcc_ledger *l, const struct zcc_receipt *r,
                                       uint64_t storage, uint64_t bw)
{
    unsigned used = 0u;
    uint64_t credit = 0u;
    uint64_t grant_credit = 0u;
    enum zcc_status st = zcc_epoch_usage(l, r->contributor_id, &used, &credit);
    if (st != ZCC_OK) return st;
    if (used >= l->policy.max_grants_per_epoch) return ZCC_ERR_EPOCH_CAP;
    if (!zcc_add_u64(storage, bw, &grant_credit)) return ZCC_ERR_OVERFLOW;
    if (!zcc_add_u64(credit, grant_credit, &credit)) return ZCC_ERR_OVERFLOW;
    if (credit > l->policy.epoch_credit_cap_bytes) return ZCC_ERR_EPOCH_CAP;
    return ZCC_OK;
}

enum zcc_status zcc_admit_receipt(struct zcc_ledger *l, const struct zcc_receipt *r)
{
    if (l == NULL || r == NULL) return ZCC_ERR_NULL;
    enum zcc_status st = zcc_check_ledger(l);
    if (st != ZCC_OK) return st;
    st = zcc_check_fields(&l->policy, r);
    if (st != ZCC_OK) return st;
    if (r->epoch != l->epoch) return ZCC_ERR_EPOCH;
    if (zcc_has_duplicate(l, r)) return ZCC_ERR_DUPLICATE;

    uint64_t storage = 0u;
    uint64_t bw = 0u;
    st = zcc_grant_for(&l->policy, r->kind, &storage, &bw);
    if (st != ZCC_OK) return st;
    st = zcc_epoch_check(l, r, storage, bw);
    if (st != ZCC_OK) return st;
    if (l->count >= ZCC_MAX_RECEIPTS) return ZCC_ERR_CAPACITY;

    struct zcc_grant *g = &l->grants[l->count];
    g->receipt = *r;
    g->storage_bytes = storage;
    g->bandwidth_bytes = bw;
    l->count++;
    return ZCC_OK;
}

enum zcc_status zcc_advance_epoch(struct zcc_ledger *l, uint64_t epoch)
{
    if (l == NULL) return ZCC_ERR_NULL;
    enum zcc_status st = zcc_check_ledger(l);
    if (st != ZCC_OK) return st;
    if (epoch <= l->epoch) return ZCC_ERR_EPOCH;
    l->epoch = epoch;
    return ZCC_OK;
}

/* A grant is live while fewer than lease_epochs have passed since its epoch.
 * Receipts are only admitted at the current epoch and the epoch never moves
 * backward, so the subtraction cannot wrap. */
static bool zcc_lease_active(const struct zcc_ledger *l, const struct zcc_receipt *r)
{
    return l->epoch - r->epoch < l->policy.lease_epochs;
}

static enum zcc_status zcc_accumulate(const struct zcc_ledger *l,
                                      const uint8_t id[ZCC_ID_BYTES],
                                      struct zcc_entitlement *e)
{
    for (unsigned i = 0; i < l->count; ++i) {
        const struct zcc_grant *g = &l->grants[i];
        if (memcmp(g->receipt.contributor_id, id, ZCC_ID_BYTES) != 0) continue;
        if (g->receipt.epoch > l->epoch) return ZCC_ERR_EPOCH;
        if (!zcc_lease_active(l, &g->receipt)) continue;
        if (!zcc_add_u64(e->storage_quota_bytes, g->storage_bytes, &e->storage_quota_bytes)) {
            return ZCC_ERR_OVERFLOW;
        }
        if (!zcc_add_u64(e->bandwidth_credit_bytes, g->bandwidth_bytes,
                         &e->bandwidth_credit_bytes)) {
            return ZCC_ERR_OVERFLOW;
        }
        e->active_grants++;
    }
    return ZCC_OK;
}

enum zcc_status zcc_query_entitlement(const struct zcc_ledger *l,
                                      const uint8_t contributor_id[ZCC_ID_BYTES],
                                      struct zcc_entitlement *out)
{
    if (out == NULL) return ZCC_ERR_NULL;
    memset(out, 0, sizeof *out);
    if (l == NULL || contributor_id == NULL) return ZCC_ERR_NULL;
    if (zcc_id_is_zero(contributor_id)) return ZCC_ERR_ZERO_ID;

    struct zcc_entitlement e = {0};
    enum zcc_status st = zcc_check_ledger(l);
    if (st != ZCC_OK) return st;
    st = zcc_accumulate(l, contributor_id, &e);
    if (st != ZCC_OK) return st;
    *out = e;
    return ZCC_OK;
}
