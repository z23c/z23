/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

bool zworldjoin_disconnect(struct zworldjoin_client *client, uint64_t token,
                           uint64_t now_ms)
{
    if (!client || !client->lobby ||
        (client->phase != ZWORLDJOIN_JOINING &&
         client->phase != ZWORLDJOIN_SYNCHRONIZED))
        return false;
    bool resume_valid = client->phase == ZWORLDJOIN_SYNCHRONIZED;
    if (!zsession_disconnect(client->lobby, client->session_slot, token, now_ms))
        return false;
    client->resume_valid = resume_valid;
    client->phase = ZWORLDJOIN_DISCONNECTED;
    return true;
}

bool zworldjoin_reconnect(struct zworldjoin_client *client, uint64_t token,
                          uint64_t now_ms)
{
    if (!client || !client->lobby || client->phase != ZWORLDJOIN_DISCONNECTED)
        return false;
    size_t slot = client->session_slot;
    if (!zsession_reconnect(client->lobby, client->player_id, token, now_ms, &slot))
        return false;
    if (slot != client->session_slot) return false;
    if (!client->resume_valid) {
        client->entity_count = 0;
        client->baseline_tick = 0;
        memset(client->present, 0, sizeof client->present);
        client->received_count = 0;
        client->pending_count = 0;
    }
    client->phase = client->resume_valid ? ZWORLDJOIN_SYNCHRONIZED : ZWORLDJOIN_JOINING;
    ++client->reconnects;
    return true;
}

void zworldjoin_session_tick(struct zworldjoin_client *client, uint64_t now_ms)
{
    if (!client || !client->lobby) return;
    zsession_tick(client->lobby, now_ms);
    size_t slot = client->session_slot;
    bool released = slot >= client->lobby->capacity ||
                    !client->lobby->slots[slot].player_id ||
                    client->lobby->slots[slot].player_id != client->player_id;
    if (client->phase == ZWORLDJOIN_DISCONNECTED && released) {
        client->phase = ZWORLDJOIN_IDLE;
        client->resume_valid = false;
        client->prediction_active = false;
        client->correcting = false;
    }
}
