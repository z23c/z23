/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhcc_internal.h"
#include <math.h>

static enum zhcc_status verify_elf64_so(const uint8_t *image, size_t image_len)
{
    if (image_len < 64u)
        return ZHCC_ERR_BOUNDS;
    if (image[0] != 0x7fu || image[1] != 'E' || image[2] != 'L' || image[3] != 'F')
        return ZHCC_ERR_MAGIC;
    /* ELFCLASS64 (2), ELFDATA2LSB (1), EV_CURRENT (1). */
    if (image[4] != 2u || image[5] != 1u || image[6] != 1u)
        return ZHCC_ERR_TARGET;
    uint16_t e_type = zhcc_get_u16_le(image + 16u);
    uint16_t e_machine = zhcc_get_u16_le(image + 18u);
    /* ET_DYN (3) and EM_X86_64 (62). */
    if (e_type != 3u || e_machine != 62u)
        return ZHCC_ERR_TARGET;
    return ZHCC_OK;
}

static enum zhcc_status verify_pe64_dll(const uint8_t *image, size_t image_len)
{
    if (image_len < 64u)
        return ZHCC_ERR_BOUNDS;
    if (image[0] != 'M' || image[1] != 'Z')
        return ZHCC_ERR_MAGIC;
    uint32_t pe_off = zhcc_get_u32_le(image + 60u);
    if (pe_off < 64u || image_len < 24u || (size_t)pe_off > image_len - 24u)
        return ZHCC_ERR_CORRUPT;
    const uint8_t *pe = image + pe_off;
    if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0u || pe[3] != 0u)
        return ZHCC_ERR_MAGIC;
    uint16_t machine = zhcc_get_u16_le(pe + 4u);
    uint16_t chars = zhcc_get_u16_le(pe + 22u);
    /* IMAGE_FILE_MACHINE_AMD64 (0x8664) and IMAGE_FILE_DLL (0x2000). */
    if (machine != 0x8664u || (chars & 0x2000u) == 0u)
        return ZHCC_ERR_TARGET;
    return ZHCC_OK;
}

static enum zhcc_status verify_macho64_dylib(const uint8_t *image,
                                             size_t image_len)
{
    if (image_len < 32u)
        return ZHCC_ERR_BOUNDS;
    uint32_t magic = zhcc_get_u32_le(image);
    if (magic != 0xfeedfacfu)
        return ZHCC_ERR_MAGIC;
    uint32_t cputype = zhcc_get_u32_le(image + 4u);
    uint32_t filetype = zhcc_get_u32_le(image + 12u);
    bool cpu_ok = (cputype == 0x01000007u || cputype == 0x0100000cu);
    bool type_ok = (filetype == 6u || filetype == 8u);
    if (!cpu_ok || !type_ok)
        return ZHCC_ERR_TARGET;
    return ZHCC_OK;
}

enum zhcc_status zhcc_verify_binary_format(enum zhcc_target target,
                                           const uint8_t *image,
                                           size_t image_len)
{
    if (!image || image_len == 0)
        return ZHCC_ERR_INVALID;
    if (target == ZHCC_TARGET_LINUX_X64_SO)
        return verify_elf64_so(image, image_len);
    if (target == ZHCC_TARGET_WIN64_DLL)
        return verify_pe64_dll(image, image_len);
    if (target == ZHCC_TARGET_MACOS_DYLIB)
        return verify_macho64_dylib(image, image_len);
    return ZHCC_ERR_TARGET;
}

static enum zhcc_status verify_manifest_compat(
    const struct zhcc_bin_capsule *capsule,
    const struct zgm_manifest *manifest)
{
    if (manifest->abi_version != ZGM_ABI_VERSION)
        return ZHCC_ERR_ABI;
    if (manifest->generation == 0)
        return ZHCC_ERR_INVALID;
    if (manifest->generation != capsule->generation)
        return ZHCC_ERR_STATE;
    if (zsha256_compare(manifest->image_digest, capsule->image_digest) != 0)
        return ZHCC_ERR_DIGEST;
    if (manifest->state_bytes == 0 || manifest->state_align == 0 ||
        (manifest->state_align & (manifest->state_align - 1u)) != 0u)
        return ZHCC_ERR_INVALID;
    return ZHCC_OK;
}

enum zhcc_status zhcc_verify_capsule(const struct zhcc_bin_capsule *capsule,
                                     const struct zgm_manifest *manifest)
{
    if (!capsule || !capsule->binary || capsule->binary_len == 0)
        return ZHCC_ERR_INVALID;
    if (capsule->binary_len > ZHCC_MAX_BINARY_BYTES)
        return ZHCC_ERR_BOUNDS;
    if (capsule->abi_version != ZHCC_ABI_VERSION)
        return ZHCC_ERR_ABI;

    enum zhcc_status st = zhcc_verify_binary_format(capsule->target,
                                                    capsule->binary,
                                                    capsule->binary_len);
    if (st != ZHCC_OK)
        return st;

    uint8_t digest[ZHCC_DIGEST_LEN];
    zsha256(capsule->binary, capsule->binary_len, digest);
    if (zsha256_compare(digest, capsule->image_digest) != 0)
        return ZHCC_ERR_DIGEST;

    if (manifest)
        return verify_manifest_compat(capsule, manifest);
    return ZHCC_OK;
}

static bool sum_tier1_budget(uint64_t ack_us, uint64_t compile_total_us,
                             uint64_t shadow_us, uint64_t swap_us,
                             uint64_t *out_total)
{
    uint64_t a = 0;
    uint64_t b = 0;
    if (!zhcc_add_u64(ack_us, compile_total_us, &a))
        return false;
    if (!zhcc_add_u64(a, shadow_us, &b))
        return false;
    return zhcc_add_u64(b, swap_us, out_total);
}

enum zhcc_status zhcc_eval_deploy_receipt(
    const struct zhcc_bin_capsule *capsule,
    uint64_t request_ack_us,
    uint64_t shadow_verify_us,
    uint64_t swap_us,
    uint64_t frame_p95_us,
    uint64_t frame_p99_us,
    uint64_t dropped_frames,
    const struct zgm_deploy_receipt *baseline,
    double max_regression_ratio,
    struct zhcc_deploy_budget_result *out)
{
    if (!capsule || !out)
        return ZHCC_ERR_INVALID;
    if (baseline && (!isfinite(max_regression_ratio) || max_regression_ratio < 1.0))
        return ZHCC_ERR_INVALID;

    uint64_t compile_total = 0;
    uint64_t total_us = 0;
    if (!zhcc_add_u64(capsule->compile_us, capsule->link_us, &compile_total) ||
        !sum_tier1_budget(request_ack_us, compile_total, shadow_verify_us,
                          swap_us, &total_us))
        return ZHCC_ERR_OVERFLOW;

    struct zhcc_deploy_budget_result res;
    memset(&res, 0, sizeof(res));
    res.receipt.request_ack_us = request_ack_us;
    res.receipt.compile_us = compile_total;
    res.receipt.shadow_verify_us = shadow_verify_us;
    res.receipt.swap_us = swap_us;
    res.receipt.r1_proof_us = 0;
    res.receipt.frame_p95_us = frame_p95_us;
    res.receipt.frame_p99_us = frame_p99_us;
    res.receipt.dropped_frames = dropped_frames;
    res.receipt.rolled_back = false;
    res.receipt.digest = zgm_receipt_digest(&res.receipt);
    res.total_tier1_us = total_us;
    res.within_tier1_budget = (total_us < ZHCC_TIER1_BUDGET_US) &&
                              (dropped_frames == 0);

    if (baseline) {
        enum zgm_status zst = zgm_check_latency_regression(
            baseline, &res.receipt, max_regression_ratio, &res.regression_flags);
        if (zst != ZGM_OK)
            return ZHCC_ERR_INVALID;
    }

    *out = res;
    if (!res.within_tier1_budget || res.regression_flags != 0u)
        return ZHCC_ERR_BUDGET;
    return ZHCC_OK;
}
