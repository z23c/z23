/* purpose: Encode and decode native Bech32m Ironwood payment addresses. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_address.h"
#include "ironwood_fq.h"
#include "util/bech32m.h"
#include <string.h>

struct zcl_result ironwood_address_encode(const char *hrp,
                                          const struct ironwood_payment_address *addr,
                                          char *out, size_t out_cap)
{
    if (!hrp || !hrp[0] || !addr || !out || !out_cap)
        return ZCL_ERR(-1, "Missing Ironwood address encode input");
    struct pallas_point pt;
    struct zcl_result r = ironwood_pallas_decode_jacobian(addr->pk_d, &pt);
    if (!r.ok) return ZCL_ERR(-1, "Invalid Ironwood payment address pk_d");
    uint8_t raw[IRONWOOD_ADDRESS_RAW_LEN], data5[72];
    size_t data5_len = 0, out_len = 0;
    memcpy(raw, addr->d, 11);
    memcpy(raw + 11, addr->pk_d, 32);
    if (zcl_bech32_convert_bits(raw, sizeof raw, 8, 5, true, data5, sizeof data5, &data5_len) != ZCL_BECH32_OK)
        return ZCL_ERR(-1, "Ironwood address bit conversion failed");
    if (zcl_bech32_encode(ZCL_BECH32_M, hrp, strlen(hrp), data5, data5_len, 0, out, out_cap, &out_len) != ZCL_BECH32_OK)
        return ZCL_ERR(-1, "Ironwood address Bech32m encode failed");
    return ZCL_OK;
}

struct zcl_result ironwood_address_decode(const char *str,
                                          const char *expected_hrp,
                                          struct ironwood_payment_address *out)
{
    if (!str || !expected_hrp || !expected_hrp[0] || !out)
        return ZCL_ERR(-1, "Missing Ironwood address decode input");
    zcl_bech32_spec_t spec = ZCL_BECH32_NONE;
    char hrp[ZCL_BECH32_HRP_MAX + 1];
    uint8_t data5[90], raw[48];
    size_t hrp_len = 0, data5_len = 0, raw_len = 0;
    if (zcl_bech32_decode(str, strlen(str), 0, &spec, hrp, sizeof hrp, &hrp_len,
                          data5, sizeof data5, &data5_len) != ZCL_BECH32_OK)
        return ZCL_ERR(-1, "Invalid Ironwood Bech32m address");
    if (spec != ZCL_BECH32_M || strcmp(hrp, expected_hrp) != 0)
        return ZCL_ERR(-1, "Unexpected Ironwood address HRP or checksum version");
    if (zcl_bech32_convert_bits(data5, data5_len, 5, 8, false, raw, sizeof raw, &raw_len) != ZCL_BECH32_OK ||
        raw_len != IRONWOOD_ADDRESS_RAW_LEN)
        return ZCL_ERR(-1, "Invalid Ironwood address payload length");
    struct pallas_point pt;
    if (!ironwood_pallas_decode_jacobian(raw + 11, &pt).ok)
        return ZCL_ERR(-1, "Invalid Ironwood address pk_d point");
    memcpy(out->d, raw, 11);
    memcpy(out->pk_d, raw + 11, 32);
    return ZCL_OK;
}
