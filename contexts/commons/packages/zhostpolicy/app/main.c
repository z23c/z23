/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhostpolicy/zhostpolicy.h"
#include <stdio.h>

/* Walk one admission through revocation with placeholder identifiers. */
int main(void)
{
    static const uint8_t reviewers[2][ZHP_ID_BYTES] = {{1}, {2}};
    struct zhp_policy policy;
    struct zhp_eviction eviction;
    struct zhp_submission asset = {
        .asset_root = {3},
        .uploader_id = {4},
        .license_bit = ZHP_LICENSE_PUBLIC_DOMAIN,
        .media_bit = ZHP_MEDIA_VIDEO_MP4,
        .bytes = 4096,
        .rating = ZHP_RATING_FAMILY_SAFE,
        .attestor_ids = reviewers,
        .attestor_count = 2,
        .uploader_credit_bytes = 8192,
    };

    if (zhp_init(&policy) != ZHP_OK ||
        zhp_trust_attestor(&policy, reviewers[0]) != ZHP_OK ||
        zhp_trust_attestor(&policy, reviewers[1]) != ZHP_OK)
        return 1;
    printf("submit: %s\n",
           zhp_decision_name(zhp_evaluate_asset(&policy, &asset)));
    if (zhp_revoke_root(&policy, asset.asset_root, asset.uploader_id,
                        &eviction) != ZHP_OK)
        return 1;
    printf("revoked: evict=%d suspended=%d resubmit: %s\n", eviction.evict,
           eviction.uploader_suspended,
           zhp_decision_name(zhp_evaluate_asset(&policy, &asset)));
    return 0;
}
