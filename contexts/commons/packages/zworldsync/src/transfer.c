/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static zworldsync_status delivery_valid(zworldsync *sync, size_t peer_index,
                                        size_t chunk_index, const void *data,
                                        size_t length)
{
    if (!zws_ready(sync) || (!data && length)) return ZWORLDSYNC_ERR_ARG;
    if (sync->state != ZWORLDSYNC_STAGING) return ZWORLDSYNC_ERR_STATE;
    if (peer_index >= sync->swarm.peer_count ||
        chunk_index >= sync->target->chunk_count)
        return ZWORLDSYNC_ERR_ARG;
    const zcs_peer *peer = &sync->swarm.peers[peer_index];
    if (!peer->trusted || peer->banned ||
        zcs_swarm_received(&sync->swarm, chunk_index))
        return ZWORLDSYNC_ERR_STATE;
    return ZWORLDSYNC_OK;
}

static bool sha3_matches(const zworldsync *sync, size_t chunk_index,
                         const void *data, size_t length)
{
    uint8_t digest[ZAG_HASH_LEN];
    if (!length || length != sync->target->chunks[chunk_index].length ||
        zag_sha3_256(data, length, digest) != ZAG_OK)
        return false;
    return !memcmp(digest, sync->target->chunk_ids[chunk_index], sizeof(digest));
}

static zworldsync_status store_verified(zworldsync *sync, size_t peer_index,
                                        size_t chunk_index, const void *data,
                                        size_t length)
{
    zcs_status zcs = zcs_swarm_record_delivery(&sync->swarm, peer_index,
                                               chunk_index, data, length);
    if (zcs != ZCS_OK) return zws_from_zcs(zcs);
    enum zcc_status zcc = zcc_put(sync->cache, sync->target->chunk_ids[chunk_index],
                                  data, length, sync->target->revision_id, true, false);
    if (zcc != ZCC_OK) {
        zws_unmark_received(&sync->swarm, chunk_index);
        return zws_from_zcc(zcc);
    }
    ++sync->fetched_chunks;
    if (sync->swarm.received_count == sync->target->chunk_count)
        sync->state = ZWORLDSYNC_READY;
    return ZWORLDSYNC_OK;
}

zworldsync_status zworldsync_deliver(zworldsync *sync, size_t peer_index,
                                     size_t chunk_index, const void *data,
                                     size_t length)
{
    zworldsync_status status = delivery_valid(sync, peer_index, chunk_index,
                                              data, length);
    if (status != ZWORLDSYNC_OK) return status;
    if (!sha3_matches(sync, chunk_index, data, length)) {
        sync->swarm.peers[peer_index].banned = true;
        ++sync->rejected_chunks;
        return ZWORLDSYNC_ERR_DIGEST;
    }
    if (zcs_fnv1a64(data, length) != sync->target->chunks[chunk_index].digest)
        return ZWORLDSYNC_ERR_MANIFEST;
    return store_verified(sync, peer_index, chunk_index, data, length);
}
