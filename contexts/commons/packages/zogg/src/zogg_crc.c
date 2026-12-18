/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Unreflected CRC-32, polynomial 0x04C11DB7, initial value 0, xor-out 0. */
#include "zogg_internal.h"

static uint32_t crc_byte(uint32_t crc, uint8_t b) {
    crc ^= (uint32_t)b << 24;
    for (int i = 0; i < 8; i++) {
        uint32_t top = crc & 0x80000000u;
        crc <<= 1;
        if (top)
            crc ^= 0x04C11DB7u;
    }
    return crc;
}

uint32_t zogg_crc32_masked(const uint8_t *data, uint32_t len,
                           uint32_t z0, uint32_t z1) {
    uint32_t crc = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (i >= z0 && i < z1)
            b = 0;
        crc = crc_byte(crc, b);
    }
    return crc;
}

int zogg_crc32(const uint8_t *data, uint32_t len, uint32_t *out) {
    if (!out || (len && !data))
        return ZOGG_ERR_NULL;
    *out = zogg_crc32_masked(data, len, 0, 0);
    return ZOGG_OK;
}
