/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhcc_internal.h"

const char *zhcc_status_str(enum zhcc_status status)
{
    static const char *const k_names[] = {
        "ok",
        "invalid_arg",
        "bounds",
        "overflow",
        "bad_magic",
        "abi_mismatch",
        "target_mismatch",
        "digest_mismatch",
        "corrupt_frame",
        "policy_denied",
        "budget_exceeded",
        "not_found",
        "capacity",
        "invalid_state"
    };
    unsigned idx = (unsigned)status;
    if (idx < sizeof(k_names) / sizeof(k_names[0]))
        return k_names[idx];
    return "unknown";
}

const char *zhcc_target_name(enum zhcc_target target)
{
    if (target == ZHCC_TARGET_LINUX_X64_SO)
        return "linux-x64-so";
    if (target == ZHCC_TARGET_WIN64_DLL)
        return "win64-dll";
    if (target == ZHCC_TARGET_MACOS_DYLIB)
        return "macos-dylib";
    return "none";
}

uint64_t zhcc_cache_state_digest(const struct zhcc_cache *cache)
{
    if (!cache)
        return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zhcc_fold_u64(&d, cache->count);
    zhcc_fold_u64(&d, cache->next_seq);
    for (uint32_t i = 0; i < ZHCC_CACHE_SLOTS; ++i) {
        const struct zhcc_cache_slot *s = &cache->slots[i];
        uint8_t occ = s->occupied ? 1u : 0u;
        (void)zcontract_digest_update(&d, &occ, 1u);
        if (!s->occupied)
            continue;
        zhcc_fold_u64(&d, (uint64_t)s->target);
        zhcc_fold_u64(&d, s->generation);
        zhcc_fold_u64(&d, s->seq);
        zhcc_fold_u64(&d, s->binary_len);
        (void)zcontract_digest_update(&d, s->abi_hash, ZHCC_DIGEST_LEN);
        (void)zcontract_digest_update(&d, s->source_digest, ZHCC_DIGEST_LEN);
        (void)zcontract_digest_update(&d, s->image_digest, ZHCC_DIGEST_LEN);
    }
    return zcontract_digest_finish(&d);
}

static size_t zhcc_strnlen(const char *s, size_t max_len)
{
    const char *nul = memchr(s, '\0', max_len);
    return nul ? (size_t)(nul - s) : max_len;
}

static void fold_bounded_str(struct zcontract_digest *d,
                             const char *s, size_t max_len)
{
    size_t len = zhcc_strnlen(s, max_len);
    uint8_t le[4];
    zhcc_put_u32_le(le, (uint32_t)len);
    (void)zcontract_digest_update(d, le, sizeof(le));
    if (len > 0)
        (void)zcontract_digest_update(d, s, len);
}

uint64_t zhcc_diag_digest(const struct zhcc_diag_list *diags)
{
    if (!diags)
        return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zhcc_fold_u64(&d, diags->count);
    zhcc_fold_u64(&d, diags->error_count);
    zhcc_fold_u64(&d, diags->warning_count);
    zhcc_fold_u64(&d, diags->note_count);
    zhcc_fold_u64(&d, diags->truncated_count);
    for (uint32_t i = 0; i < diags->count && i < ZHCC_DIAG_MAX; ++i) {
        const struct zhcc_diag *it = &diags->items[i];
        zhcc_fold_u64(&d, it->line);
        zhcc_fold_u64(&d, it->column);
        zhcc_fold_u64(&d, (uint64_t)it->severity);
        fold_bounded_str(&d, it->file, sizeof(it->file));
        fold_bounded_str(&d, it->message, sizeof(it->message));
    }
    return zcontract_digest_finish(&d);
}
