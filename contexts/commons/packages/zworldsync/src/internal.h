/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDSYNC_INTERNAL_H
#define ZWORLDSYNC_INTERNAL_H

#include "zworldsync/zworldsync.h"

#define ZWORLDSYNC_MAGIC UINT32_C(0x5a575331)

bool zws_ready(const zworldsync *sync);
const zworldsync_asset *zws_asset(const zworldsync_revision *revision,
                                  uint32_t asset_id);
zworldsync_status zws_revision_valid(zworldsync *sync,
                                     const zworldsync_revision *revision);
zworldsync_status zws_collect_changed(zworldsync *sync,
                                     const zworldsync_revision *active,
                                     const zworldsync_revision *target);
zworldsync_status zws_active_matches(const zworldsync *sync);
void zws_unpin_exclusive(zworldsync *sync, const zworldsync_revision *from,
                         const zworldsync_revision *keep);
zworldsync_status zws_cache_chunk(zworldsync *sync,
                                  const zworldsync_revision *revision,
                                  size_t chunk_index, bool pin);
zworldsync_status zws_revision_cached(zworldsync *sync,
                                      const zworldsync_revision *revision,
                                      bool pin);
zworldsync_status zws_from_zcs(zcs_status status);
zworldsync_status zws_from_zcc(enum zcc_status status);
zworldsync_status zws_from_hotload(zhotload_status status);
void zws_mark_received(zcs_swarm *swarm, size_t chunk_index);
void zws_unmark_received(zcs_swarm *swarm, size_t chunk_index);

#endif
