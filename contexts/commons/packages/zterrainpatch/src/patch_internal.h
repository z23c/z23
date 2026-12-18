// SPDX-License-Identifier: Apache-2.0
#ifndef ZTP_PATCH_INTERNAL_H
#define ZTP_PATCH_INTERNAL_H

#include "zterrainpatch/zterrainpatch.h"

#define ZTP_HANDLE_LIMIT ((uint64_t)ZCONTRACT_GENERATION_MAX << 32)

bool ztp_layer_valid(const ztp_layer *layer);
bool ztp_prepare_entry(const ztp_stamp *stamp, ztp_entry *entry);
zcontract_handle ztp_next_handle(ztp_layer *layer);

#endif
