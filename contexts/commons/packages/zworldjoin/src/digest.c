/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

static uint64_t hash_bytes(uint64_t hash, const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t hash32(uint64_t hash, uint32_t value)
{
    uint8_t data[4];
    zwj_write32(data, value);
    return hash_bytes(hash, data, sizeof data);
}

static uint64_t hash64(uint64_t hash, uint64_t value)
{
    uint8_t data[8];
    zwj_write64(data, value);
    return hash_bytes(hash, data, sizeof data);
}

static bool hash_state(uint64_t *hash, zrep_state state, zrep_config config)
{
    uint8_t packed[24] = {0};
    size_t bit = 0;
    uint32_t rotation;
    if (!zrep_pack_vec(packed, sizeof packed, &bit, config.position, state.position) ||
        !zrep_pack_vec(packed, sizeof packed, &bit, config.velocity, state.velocity) ||
        !zrep_pack_quat(state.rotation, &rotation))
        return false;
    *hash = hash_bytes(*hash, packed, (bit + 7) / 8);
    *hash = hash32(*hash, rotation);
    *hash = hash32(*hash, state.flags);
    return true;
}

uint64_t zworldjoin_world_digest(const zrep_state *states, const uint32_t *ids,
                                 const uint64_t *regions, size_t count,
                                 uint32_t tick, zrep_config replication)
{
    if (!states || !ids || !regions || !count || count > ZWORLDJOIN_MAX_ENTITIES ||
        !zwj_replication_valid(replication))
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = hash32(hash, tick);
    hash = hash32(hash, (uint32_t)count);
    for (size_t i = 0; i < count; ++i) {
        hash = hash32(hash, ids[i]);
        hash = hash64(hash, regions[i]);
        if (!hash_state(&hash, states[i], replication)) return 0;
    }
    return hash;
}

uint64_t zworldjoin_client_digest(const struct zworldjoin_client *client)
{
    if (!client) return 0;
    uint64_t hash = zworldjoin_world_digest(client->world, client->ids,
                                            client->regions, client->entity_count,
                                            client->tick, client->config.replication);
    if (!hash) return 0;
    hash = hash32(hash, client->baseline_tick);
    hash = hash64(hash, client->buffered_deltas);
    hash = hash64(hash, client->applied_deltas);
    hash = hash64(hash, client->corrections);
    hash = hash64(hash, client->snaps);
    hash = hash64(hash, client->handoffs);
    hash = hash64(hash, client->reconnects);
    if (client->authority_ready) {
        hash = hash64(hash, client->authority.owner_peer_id);
        hash = hash64(hash, client->authority.region_id);
        hash = hash64(hash, client->authority.auth_epoch);
    }
    return hash;
}
