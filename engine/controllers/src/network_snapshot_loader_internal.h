/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Shared snapshot-loader height coverage and bundle readiness predicates.
 */
#ifndef ZCL_NETWORK_SNAPSHOT_LOADER_INTERNAL_H
#define ZCL_NETWORK_SNAPSHOT_LOADER_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

static inline bool snapshot_loader_coins_cover(int32_t applied, int32_t hstar)
{
    return (int64_t)applied >= (int64_t)hstar + 1;
}

static inline bool snapshot_loader_bundle_bootable(bool bundle_present,
    bool path_ready, bool index_present, bool failed_marker)
{
    return bundle_present && path_ready && index_present && !failed_marker;
}

#endif
