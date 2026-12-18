/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHOTLOAD_INTERNAL_H
#define ZHOTLOAD_INTERNAL_H

#include "zhotload/zhotload.h"

#define ZHOTLOAD_MAGIC UINT32_C(0x5a484c31)

bool zhl_validating(const zhotload *manager);
zhotload_status zhl_mutable(const zhotload *manager);
bool zhl_ready(const zhotload *manager);
bool zhl_aliased(const zhotload *manager, const void *memory, size_t bytes);
size_t zhl_find_slot(const zhotload *manager, uint64_t asset_id);
size_t zhl_find_staged(const zhotload *manager, uint64_t asset_id);

#endif
