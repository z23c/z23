/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

static bool config_valid(const struct zworldjoin_config *config)
{
    return config && zwj_replication_valid(config->replication) &&
           isfinite(config->epsilon) && config->epsilon >= 0 &&
           isfinite(config->snap_distance) && config->snap_distance >= 0 &&
           config->step;
}

bool zworldjoin_client_init(struct zworldjoin_client *client,
                            const struct zworldjoin_config *config)
{
    if (!client || !config_valid(config)) return false;
    memset(client, 0, sizeof *client);
    client->config = *config;
    client->phase = ZWORLDJOIN_IDLE;
    return true;
}

bool zworldjoin_join(struct zworldjoin_client *client,
                     struct zsession_lobby *lobby, uint64_t player_id,
                     uint32_t entity_id)
{
    if (!client || !lobby || !entity_id || client->phase != ZWORLDJOIN_IDLE)
        return false;
    struct zworldjoin_config config = client->config;
    memset(client, 0, sizeof *client);
    client->config = config;
    client->lobby = lobby;
    client->player_id = player_id;
    client->local_entity_id = entity_id;
    if (!zsession_join(lobby, player_id, &client->session_slot)) {
        client->phase = ZWORLDJOIN_ERROR;
        return false;
    }
    client->phase = ZWORLDJOIN_JOINING;
    return true;
}
