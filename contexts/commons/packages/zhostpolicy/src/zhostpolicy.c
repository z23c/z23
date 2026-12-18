/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhostpolicy/zhostpolicy.h"
#include <string.h>

typedef uint8_t zhp_id[ZHP_ID_BYTES];

static bool id_is_zero(const uint8_t *id)
{
    static const zhp_id zero;
    return memcmp(id, zero, ZHP_ID_BYTES) == 0;
}

static bool id_usable(const uint8_t *id)
{
    return id != NULL && !id_is_zero(id);
}

static bool id_listed(const zhp_id *list, size_t count, const uint8_t *id)
{
    for (size_t i = 0; i < count; ++i)
        if (memcmp(list[i], id, ZHP_ID_BYTES) == 0)
            return true;
    return false;
}

static enum zhp_status id_add(zhp_id *list, uint32_t *count, uint32_t cap,
                              const uint8_t *id)
{
    if (id_listed(list, *count, id))
        return ZHP_OK;
    if (*count >= cap)
        return ZHP_ERR_FULL;
    memmove(list[*count], id, ZHP_ID_BYTES);
    ++*count;
    return ZHP_OK;
}

static bool policy_sane(const struct zhp_policy *p)
{
    return p != NULL && p->trusted_count <= ZHP_MAX_ATTESTORS &&
           p->revoked_count <= ZHP_MAX_REVOKED &&
           p->suspended_count <= ZHP_MAX_SUSPENDED;
}

enum zhp_status zhp_init(struct zhp_policy *policy)
{
    if (policy == NULL)
        return ZHP_ERR_INVALID;
    memset(policy, 0, sizeof *policy);
    policy->require_family_safe = true;
    policy->require_code_credit = true;
    policy->allowed_license_mask = ZHP_LICENSE_ALL;
    policy->allowed_media_mask = ZHP_MEDIA_INERT;
    policy->min_safety_attestors = ZHP_DEFAULT_MIN_ATTESTORS;
    policy->max_asset_bytes = ZHP_DEFAULT_MAX_ASSET_BYTES;
    return ZHP_OK;
}

enum zhp_status zhp_trust_attestor(struct zhp_policy *policy,
                                   const uint8_t id[ZHP_ID_BYTES])
{
    if (!policy_sane(policy) || !id_usable(id))
        return ZHP_ERR_INVALID;
    return id_add(policy->trusted, &policy->trusted_count,
                  ZHP_MAX_ATTESTORS, id);
}

enum zhp_status zhp_suspend_uploader(struct zhp_policy *policy,
                                     const uint8_t id[ZHP_ID_BYTES])
{
    if (!policy_sane(policy) || !id_usable(id))
        return ZHP_ERR_INVALID;
    return id_add(policy->suspended, &policy->suspended_count,
                  ZHP_MAX_SUSPENDED, id);
}

static bool id_fits(const zhp_id *list, uint32_t count, uint32_t cap,
                    const uint8_t *id)
{
    return count < cap || id_listed(list, count, id);
}

static enum zhp_status record_revocation(struct zhp_policy *policy,
                                         const uint8_t *asset_root,
                                         const uint8_t *uploader_id)
{
    if (!policy_sane(policy) || !id_usable(asset_root))
        return ZHP_ERR_INVALID;
    if (uploader_id != NULL && id_is_zero(uploader_id))
        return ZHP_ERR_INVALID;
    if (!id_fits(policy->revoked, policy->revoked_count, ZHP_MAX_REVOKED,
                 asset_root))
        return ZHP_ERR_FULL;
    if (uploader_id != NULL &&
        !id_fits(policy->suspended, policy->suspended_count,
                 ZHP_MAX_SUSPENDED, uploader_id))
        return ZHP_ERR_FULL;
    /* Both fit, so neither add below can fail. */
    (void)id_add(policy->revoked, &policy->revoked_count, ZHP_MAX_REVOKED,
                 asset_root);
    if (uploader_id != NULL)
        (void)id_add(policy->suspended, &policy->suspended_count,
                     ZHP_MAX_SUSPENDED, uploader_id);
    return ZHP_OK;
}

enum zhp_status zhp_revoke_root(struct zhp_policy *policy,
                                const uint8_t asset_root[ZHP_ID_BYTES],
                                const uint8_t *uploader_id,
                                struct zhp_eviction *out)
{
    enum zhp_status status = record_revocation(policy, asset_root, uploader_id);
    if (out == NULL)
        return status;
    if (status != ZHP_OK) {
        memset(out, 0, sizeof *out);
        return status;
    }
    /* The caller may be replaying the previous eviction from out->root. */
    memmove(out->root, asset_root, ZHP_ID_BYTES);
    out->evict = true;
    out->uploader_suspended = uploader_id != NULL;
    return ZHP_OK;
}

bool zhp_is_revoked(const struct zhp_policy *policy,
                    const uint8_t asset_root[ZHP_ID_BYTES],
                    const uint8_t *uploader_id)
{
    if (!policy_sane(policy) || !id_usable(asset_root))
        return true;
    if (id_listed(policy->revoked, policy->revoked_count, asset_root))
        return true;
    return uploader_id != NULL &&
           (id_is_zero(uploader_id) ||
            id_listed(policy->suspended, policy->suspended_count, uploader_id));
}

static bool submission_valid(const struct zhp_submission *a)
{
    if (a == NULL || id_is_zero(a->asset_root) || id_is_zero(a->uploader_id))
        return false;
    if (a->attestor_count > ZHP_MAX_ATTESTORS)
        return false;
    if (a->attestor_count != 0 && a->attestor_ids == NULL)
        return false;
    return (unsigned)a->rating <= (unsigned)ZHP_RATING_MATURE && a->bytes != 0;
}

static bool one_bit(uint32_t v)
{
    return v != 0 && (v & (v - 1u)) == 0;
}

static enum zhp_decision check_content(const struct zhp_policy *p,
                                       const struct zhp_submission *a)
{
    if (p->require_family_safe && a->rating != ZHP_RATING_FAMILY_SAFE)
        return ZHP_REFUSE_NOT_FAMILY_SAFE;
    if ((a->license_bit & ZHP_LICENSE_ALL & p->allowed_license_mask) == 0)
        return ZHP_REFUSE_LICENSE;
    if ((a->media_bit & ZHP_MEDIA_ALL & p->allowed_media_mask) == 0)
        return ZHP_REFUSE_MEDIA_TYPE;
    if (a->bytes > p->max_asset_bytes)
        return ZHP_REFUSE_OVERSIZED;
    return ZHP_ADMIT;
}

static uint32_t distinct_trusted(const struct zhp_policy *p,
                                 const struct zhp_submission *a)
{
    uint32_t n = 0;
    for (size_t i = 0; i < a->attestor_count; ++i) {
        const uint8_t *id = a->attestor_ids[i];
        if (!id_is_zero(id) && !id_listed(a->attestor_ids, i, id) &&
            id_listed(p->trusted, p->trusted_count, id))
            ++n;
    }
    return n;
}

static enum zhp_decision check_uploader(const struct zhp_policy *p,
                                        const struct zhp_submission *a)
{
    uint64_t credit = a->uploader_credit_bytes;
    uint64_t used = a->uploader_used_bytes;
    if (p->require_code_credit && credit == 0)
        return ZHP_REFUSE_NO_CODE_CREDIT;
    if (credit == 0)
        credit = UINT64_MAX; /* Even unmetered usage must fit the counter. */
    if (used > credit || a->bytes > credit - used)
        return ZHP_REFUSE_QUOTA_EXCEEDED;
    return ZHP_ADMIT;
}

enum zhp_decision zhp_evaluate_asset(const struct zhp_policy *policy,
                                     const struct zhp_submission *asset)
{
    if (!policy_sane(policy) || !submission_valid(asset))
        return ZHP_REFUSE_INVALID;
    if (!one_bit(asset->license_bit) || !one_bit(asset->media_bit))
        return ZHP_REFUSE_INVALID;
    if (zhp_is_revoked(policy, asset->asset_root, asset->uploader_id))
        return ZHP_REFUSE_REVOKED;
    enum zhp_decision d = check_content(policy, asset);
    if (d != ZHP_ADMIT)
        return d;
    if (distinct_trusted(policy, asset) < policy->min_safety_attestors)
        return ZHP_REFUSE_INSUFFICIENT_ATTESTORS;
    return check_uploader(policy, asset);
}

const char *zhp_decision_name(enum zhp_decision decision)
{
    static const char *const names[] = {
        "REFUSE_INVALID", "ADMIT", "REFUSE_REVOKED",
        "REFUSE_NOT_FAMILY_SAFE", "REFUSE_LICENSE", "REFUSE_MEDIA_TYPE",
        "REFUSE_OVERSIZED", "REFUSE_INSUFFICIENT_ATTESTORS",
        "REFUSE_NO_CODE_CREDIT", "REFUSE_QUOTA_EXCEEDED"
    };
    unsigned i = (unsigned)decision;
    return i < sizeof names / sizeof names[0] ? names[i] : names[0];
}
