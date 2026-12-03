/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Allocation-free BIP-173 Bech32 and BIP-350 Bech32m codecs.
 */
#ifndef ZCL_UTIL_BECH32M_H
#define ZCL_UTIL_BECH32M_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define ZCL_BECH32_HRP_MAX 83
#define ZCL_BECH32_DEFAULT_MAX_LEN 90

typedef enum {
    ZCL_BECH32_NONE = 0,
    ZCL_BECH32_V1 = 1,
    ZCL_BECH32_M = 2
} zcl_bech32_spec_t;
typedef enum {
    ZCL_BECH32_OK = 0,
    ZCL_BECH32_ERR_INVALID = -1,
    ZCL_BECH32_ERR_SYNTAX = -2,
    ZCL_BECH32_ERR_CHECKSUM = -3,
    ZCL_BECH32_ERR_BUFFER = -4,
    ZCL_BECH32_ERR_PADDING = -5
} zcl_bech32_err_t;

/* All input, output, and metadata objects must be disjoint (no overlap).
 * Length pointers are required. A NULL byte buffer is allowed only with zero
 * corresponding length/capacity. max_len == 0 selects the BIP limit of 90;
 * explicit bounds may exceed 1023 (including ZIP-173 strings beyond 90).
 * HRP length is always 1..83.
 * Encode accepts lowercase HRPs and 5-bit data; out_len excludes the NUL.
 * Decode accepts uniform case and returns lowercase HRP with a trailing NUL.
 * BUFFER reports exact required lengths and clears supplied output buffers.
 * Other failures set lengths to zero; decode also sets spec_out to NONE.
 */
zcl_bech32_err_t zcl_bech32_encode(zcl_bech32_spec_t spec,
    const char *hrp, size_t hrp_len, const uint8_t *data5, size_t data5_len,
    size_t max_len, char *out, size_t out_cap, size_t *out_len);
zcl_bech32_err_t zcl_bech32_decode(const char *str, size_t str_len,
    size_t max_len, zcl_bech32_spec_t *spec_out, char *hrp_out, size_t hrp_cap,
    size_t *hrp_len_out, uint8_t *data5_out, size_t data5_cap,
    size_t *data5_len_out);
/* from_bits and to_bits are 1..8. Unpadded conversion rejects nonzero or
 * excessive residual bits. No partial result is returned on any failure.
 */
zcl_bech32_err_t zcl_bech32_convert_bits(const uint8_t *in, size_t in_len,
    unsigned from_bits, unsigned to_bits, bool pad, uint8_t *out,
    size_t out_cap, size_t *out_len);
#endif
