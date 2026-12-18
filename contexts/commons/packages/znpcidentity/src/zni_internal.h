/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNI_INTERNAL_H
#define ZNI_INTERNAL_H

#include "znpcidentity/znpcidentity.h"

#define ZNI_HANDLE_TYPE 0x6eu
#define ZNI_RETIRED_HANDLE UINT64_MAX
#define ZNI_SNAPSHOT_HEADER 32u
#define ZNI_RECORD_PREFIX 2u
#define ZNI_INDEX_EMPTY 0u
#define ZNI_INDEX_LIVE 1u
#define ZNI_INDEX_TOMBSTONE 2u

bool zni_shape(const zni_registry *registry);
zni_err zni_restore_slot(zni_registry *registry, size_t slot,
                         const zni_resident *resident,
                         zcontract_handle handle);

#endif
