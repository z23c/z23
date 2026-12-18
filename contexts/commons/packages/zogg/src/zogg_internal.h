/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOGG_INTERNAL_H
#define ZOGG_INTERNAL_H

#include "zogg/zogg.h"

/* Bytes in [z0, z1) are read as zero. z0 >= z1 masks nothing. */
uint32_t zogg_crc32_masked(const uint8_t *data, uint32_t len,
                           uint32_t z0, uint32_t z1);

int zogg_reasm_reserve(zogg_reasm *r, uint32_t bytes);

#endif
