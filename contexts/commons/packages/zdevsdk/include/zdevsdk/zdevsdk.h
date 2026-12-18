/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: headless capture, hot-reload, scaffold, collab merge, and sandbox budget.
 *
 * Caller owns every buffer. No heap. No function-like macros.
 * Fail-closed writes leave *out_len and destination bytes untouched.
 */
#ifndef ZDEVSDK_H
#define ZDEVSDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zdevsdk_status {
    ZDEVSDK_OK = 0,
    ZDEVSDK_ERR_ARG = 1,
    ZDEVSDK_ERR_NOSPACE = 2,
    ZDEVSDK_ERR_FORMAT = 3,
    ZDEVSDK_ERR_CHECKSUM = 4,
    ZDEVSDK_ERR_DENIED = 5
};

enum zscaffold_kind {
    ZSCAFFOLD_GAME_2D = 1,
    ZSCAFFOLD_GAME_3D = 2,
    ZSCAFFOLD_DESKTOP_APP = 3,
    ZSCAFFOLD_SIMULATION = 4
};

/* Inclusive box. When changed_pixels is 0 the box fields are 0. */
struct zcapture_diff {
    uint32_t changed_pixels;
    uint32_t changed_ppm;
    uint32_t min_x;
    uint32_t min_y;
    uint32_t max_x;
    uint32_t max_y;
    uint8_t max_channel_delta;
};

/* Binary P6 (RGB, alpha dropped). *out_len is the exact byte count. */
int zcapture_write_ppm(const uint8_t *rgba, uint32_t width, uint32_t height,
                       uint8_t *out_buf, size_t out_cap, size_t *out_len);

/* channel_tol: a pixel changes when any channel delta is greater than tol.
 * max_channel_delta is the largest delta seen, including tolerated ones.
 * changed_ppm is floor(changed_pixels * 1000000 / pixels), range 0..1000000.
 */
int zcapture_diff_rgba(const uint8_t *a, const uint8_t *b,
                       uint32_t width, uint32_t height, uint8_t channel_tol,
                       struct zcapture_diff *report);

enum { ZRELOAD_HEADER_BYTES = 20 };

/* Wire: "ZRLD" | u32le schema | u32le payload_len | u64le fnv-1a 64 |
 * payload. The checksum covers schema_ver, payload_len, and payload.
 */
int zreload_pack(uint32_t schema_ver, const uint8_t *payload, uint32_t payload_len,
                 uint8_t *out_buf, size_t out_cap, size_t *out_len);

int zreload_unpack_verify(const uint8_t *buf, size_t len, uint32_t *schema_ver,
                          uint8_t *payload, size_t payload_cap, uint32_t *payload_len);

/* 0 accepts the candidate. Nonzero rejects it and leaves cur unchanged.
 * verify_fn must leave cur_state untouched.
 */
typedef int (*zreload_verify_fn)(const void *state, size_t len, void *ctx);

/* verify_fn must leave cur_state untouched. A nonzero verify result leaves
 * cur_state byte-exact. Acceptance copies candidate_state over cur_state.
 */
int zreload_supervised_swap(void *cur_state, const void *candidate_state, size_t len,
                            zreload_verify_fn verify_fn, void *ctx);

/* name and author: [a-z][a-z0-9_]{0,31}. kind is zscaffold_kind.
 * Manifest is compact ASCII JSON. *out_len excludes any NUL.
 */
int zscaffold_validate_spec(const char *name, const char *author, uint32_t kind,
                            uint32_t capabilities_mask, char *out_buf, size_t out_cap,
                            size_t *out_len);

struct zcollab_kv {
    const char *key;
    const char *value;
};

/* ours/theirs NULL means that side deleted the key. Conflicting keys are
 * omitted from merged (no silent overwrite) and listed here.
 */
struct zcollab_conflict {
    const char *key;
    const char *ours;
    const char *theirs;
};

/* Keys in each side are unique, non-empty, values non-NULL.
 * merged is sorted by key. Identical edits collapse to one entry.
 * merged and conflicts must be disjoint from base, ours, theirs, and from
 * each other: their byte ranges must not overlap. Overlap fails closed.
 */
int zcollab_merge_kv(const struct zcollab_kv *base, size_t base_n,
                     const struct zcollab_kv *ours, size_t ours_n,
                     const struct zcollab_kv *theirs, size_t theirs_n,
                     struct zcollab_kv *merged, size_t merged_cap, size_t *merged_n,
                     struct zcollab_conflict *conflicts, size_t conflicts_cap,
                     size_t *conflict_n);

struct zsandbox_budget {
    uint32_t allowed_caps_mask;
    uint64_t max_mem_bytes;
    uint64_t used_mem_bytes;
    uint64_t max_cpu_us;
    uint64_t used_cpu_us;
    uint64_t max_ops;
    uint64_t used_ops;
};

/* cap_bits must be non-zero and fully covered by allowed_caps_mask. */
int zsandbox_check_cap(const struct zsandbox_budget *budget, uint32_t cap_bits);

int zsandbox_charge_mem(struct zsandbox_budget *budget, uint64_t bytes);
int zsandbox_release_mem(struct zsandbox_budget *budget, uint64_t bytes);
int zsandbox_charge_cpu(struct zsandbox_budget *budget, uint64_t cpu_us);
int zsandbox_charge_op(struct zsandbox_budget *budget, uint64_t ops);

#ifdef __cplusplus
}
#endif

#endif /* ZDEVSDK_H */
