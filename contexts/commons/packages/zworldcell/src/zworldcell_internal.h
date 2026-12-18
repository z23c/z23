/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDCELL_INTERNAL_H
#define ZWORLDCELL_INTERNAL_H

#include "zworldcell/zworldcell.h"

#define ZWC_INITIALIZED UINT64_C(0x9d3c7a25e18b64f0)

bool zwc_valid(const zwc_manager *manager);
bool zwc_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool zwc_output_alias(const zwc_manager *manager, const void *out,
                      size_t out_size);
int zwc_coord_compare(zwc_coord a, zwc_coord b);
uint64_t zwc_distance2(const zwc_manager *manager, zwc_coord coord);

#endif
