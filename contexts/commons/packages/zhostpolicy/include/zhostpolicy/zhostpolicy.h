/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHOSTPOLICY_H
#define ZHOSTPOLICY_H

/* Receiver-sovereign admission and revocation for public asset hosting.
 *
 * The host owns the policy. This package is pure bookkeeping over facts the
 * caller has ALREADY verified: that asset_root names the bytes, that each
 * attestor ID really signed a review of that asset at that rating, and that
 * the license, media kind, size, credit and usage values are true. It does
 * not hash, check signatures or inspect content. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZHP_ID_BYTES 32u
#define ZHP_MAX_ATTESTORS 8u
#define ZHP_MAX_REVOKED 64u
#define ZHP_MAX_SUSPENDED 32u
#define ZHP_DEFAULT_MAX_ASSET_BYTES (UINT64_C(64) * 1024u * 1024u)
#define ZHP_DEFAULT_MIN_ATTESTORS 2u

enum zhp_license {
    ZHP_LICENSE_APACHE_2 = 1u << 0,
    ZHP_LICENSE_MIT = 1u << 1,
    ZHP_LICENSE_BSD_3 = 1u << 2,
    ZHP_LICENSE_CC0 = 1u << 3,
    ZHP_LICENSE_CC_BY = 1u << 4,
    ZHP_LICENSE_PUBLIC_DOMAIN = 1u << 5,
    ZHP_LICENSE_ALL = (1u << 6) - 1u
};

enum zhp_media {
    ZHP_MEDIA_C23_SRC = 1u << 0,
    ZHP_MEDIA_GLB_MESH = 1u << 1,
    ZHP_MEDIA_OBJ_MESH = 1u << 2,
    ZHP_MEDIA_PNG_TEX = 1u << 3,
    ZHP_MEDIA_VIDEO_MP4 = 1u << 4,
    ZHP_MEDIA_VIDEO_Y4M = 1u << 5,
    ZHP_MEDIA_AUDIO_PCM = 1u << 6,
    ZHP_MEDIA_SCENE_JSON = 1u << 7,
    ZHP_MEDIA_EXECUTABLE = 1u << 8,
    ZHP_MEDIA_ALL = (1u << 9) - 1u,
    /* Default: everything that is not executable. */
    ZHP_MEDIA_INERT = ZHP_MEDIA_ALL & ~ZHP_MEDIA_EXECUTABLE
};

/* Zero is UNRATED so that a cleared submission is never family safe. */
enum zhp_rating {
    ZHP_RATING_UNRATED = 0,
    ZHP_RATING_FAMILY_SAFE,
    ZHP_RATING_TEEN,
    ZHP_RATING_MATURE
};

/* Zero is a refusal so that a cleared decision never admits. */
enum zhp_decision {
    ZHP_REFUSE_INVALID = 0,
    ZHP_ADMIT,
    ZHP_REFUSE_REVOKED, /* revoked root or suspended uploader */
    ZHP_REFUSE_NOT_FAMILY_SAFE,
    ZHP_REFUSE_LICENSE,
    ZHP_REFUSE_MEDIA_TYPE,
    ZHP_REFUSE_OVERSIZED,
    ZHP_REFUSE_INSUFFICIENT_ATTESTORS,
    ZHP_REFUSE_NO_CODE_CREDIT,
    ZHP_REFUSE_QUOTA_EXCEEDED
};

enum zhp_status { ZHP_OK = 0, ZHP_ERR_INVALID, ZHP_ERR_FULL };

/* Host-owned state. After zhp_init the host may set the six rule fields
 * directly; change the ID tables only through the functions below. */
struct zhp_policy {
    bool require_family_safe;
    bool require_code_credit;
    uint32_t allowed_license_mask;
    uint32_t allowed_media_mask;
    uint32_t min_safety_attestors;
    uint64_t max_asset_bytes;
    uint32_t trusted_count;
    uint32_t revoked_count;
    uint32_t suspended_count;
    uint8_t trusted[ZHP_MAX_ATTESTORS][ZHP_ID_BYTES];
    uint8_t revoked[ZHP_MAX_REVOKED][ZHP_ID_BYTES];
    uint8_t suspended[ZHP_MAX_SUSPENDED][ZHP_ID_BYTES];
};

struct zhp_submission {
    uint8_t asset_root[ZHP_ID_BYTES];
    uint8_t uploader_id[ZHP_ID_BYTES];
    uint32_t license_bit; /* exactly one enum zhp_license bit */
    uint32_t media_bit;   /* exactly one enum zhp_media bit */
    uint64_t bytes;       /* must be nonzero */
    enum zhp_rating rating;
    const uint8_t (*attestor_ids)[ZHP_ID_BYTES];
    size_t attestor_count; /* at most ZHP_MAX_ATTESTORS */
    uint64_t uploader_credit_bytes; /* hosting allowance earned by code */
    uint64_t uploader_used_bytes;
};

/* What a revocation changed; the host must stop serving and evict `root`. */
struct zhp_eviction {
    bool evict;
    bool uploader_suspended;
    uint8_t root[ZHP_ID_BYTES];
};

/* Strict defaults: family safe and code credit required, all six licenses,
 * inert media only, 64 MiB, two attestors. No attestor is trusted yet, so
 * nothing is admitted until the host adds some. */
enum zhp_status zhp_init(struct zhp_policy *policy);

enum zhp_status zhp_trust_attestor(struct zhp_policy *policy,
                                   const uint8_t id[ZHP_ID_BYTES]);

/* First failing rule wins, in enum zhp_decision order. An attestor counts
 * once, and only if the host trusts it. The allowance is enforced when code
 * credit is required or the uploader presents a nonzero credit. The updated
 * usage must always fit in uint64_t. Admission
 * reserves nothing: the host must add `bytes` to the uploader's usage. */
enum zhp_decision zhp_evaluate_asset(const struct zhp_policy *policy,
                                     const struct zhp_submission *asset);

/* Revoke a root and, when uploader_id is not NULL, suspend that uploader.
 * All or nothing: on any error neither table changes and *out (optional) is
 * zero. After ZHP_ERR_FULL the host must not ignore the violation: retry each
 * half alone (uploader_id NULL, or zhp_suspend_uploader) and stop serving by
 * its own means whatever still cannot be recorded. Repeats are harmless. */
enum zhp_status zhp_revoke_root(struct zhp_policy *policy,
                                const uint8_t asset_root[ZHP_ID_BYTES],
                                const uint8_t *uploader_id,
                                struct zhp_eviction *out);

enum zhp_status zhp_suspend_uploader(struct zhp_policy *policy,
                                     const uint8_t id[ZHP_ID_BYTES]);

/* Serving gate: true when the root is revoked or the uploader (optional) is
 * suspended. Bad arguments or corrupt counts also answer true. */
bool zhp_is_revoked(const struct zhp_policy *policy,
                    const uint8_t asset_root[ZHP_ID_BYTES],
                    const uint8_t *uploader_id);

/* Stable machine-readable name, "REFUSE_INVALID" for unknown values. */
const char *zhp_decision_name(enum zhp_decision decision);

#endif
