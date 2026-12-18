/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Resolve an outbound game invite to a live local pairing. */
#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "base/safe_alloc.h"
#include "models/mesh_pairing.h"
#include "platform/rng.h"
#include "platform/time_compat.h"

#include <stdlib.h>
#include <string.h>

static bool game_pairing_page(const struct db_mesh_pairing *rows, int count,
                              const uint8_t zid[32], int64_t now,
                              struct db_mesh_pairing *match, bool *found)
{
    for (int i = 0; i < count; i++) {
        const struct db_mesh_pairing *row = &rows[i];
        if (memcmp(row->peer_master_pubkey, zid, 32) ||
            !mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now))
            continue;
        if (*found && memcmp(row->peer_noise_pubkey, match->peer_noise_pubkey, 32))
            return false;
        *match = *row;
        *found = true;
    }
    return true;
}

static bool game_resolve_peer(struct node_db *db, const uint8_t zid[32],
                              struct db_mesh_pairing *committed)
{
    struct db_mesh_pairing rows[32], match;
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool found = false;
    for (size_t offset = 0;; offset += 32) {
        int count = db_mesh_pairing_list_after_checked(db, rows, 32, offset);
        if (count < 0 || !game_pairing_page(rows, count, zid, now, &match, &found))
            return false;
        if (count < 32)
            break;
    }
    if (!found || !db_mesh_pairing_find_live_noise_committed(
            db, match.peer_noise_pubkey, now, committed) ||
        !mesh_pairing_allows(committed, MESH_PAIRING_CAP_STATUS_READ, now) ||
        memcmp(committed->peer_master_pubkey, zid, 32))
        return false;
    return true;
}


static enum mesh_game_refusal game_open_stream(struct mesh_game_session *s,
                                               const struct db_mesh_pairing *row)
{
    struct mesh_game_frame hello = { .kind = MESH_GAME_KIND_HELLO };
    memcpy(hello.body.hello.zid, s->local->zid, sizeof(hello.body.hello.zid));
    uint8_t wire[GAME_HELLO_BYTES + 1];
    if (mesh_game_compose(&hello, wire, sizeof(wire)) != GAME_HELLO_BYTES)
        return MESH_GAME_UNAVAILABLE;
    wire[GAME_HELLO_BYTES] = 1;
    switch (mesh_stream_open(MESH_GAME_SERVICE_NAME, row->peer_noise_pubkey, 0,
                            wire, sizeof(wire), s, NULL)) {
    case MESH_STREAM_OK:
        return MESH_GAME_OK;
    case MESH_STREAM_REFUSED_PEER_NOT_CONNECTED:
        return row->peer_endpoint[0] ? MESH_GAME_ROUTE_PENDING : MESH_GAME_PEER_OFFLINE;
    case MESH_STREAM_REFUSED_PEER_UNPAIRED:
        return MESH_GAME_PEER_UNPAIRED;
    default:
        return MESH_GAME_UNAVAILABLE;
    }
}

enum mesh_game_refusal boot_mesh_game_dial(struct mesh_game_local *local,
    const uint8_t peer_zid[32], const uint8_t settings[GAME_SETTINGS_BYTES])
{
    if (!local || !peer_zid || !settings || settings[8] > MESH_GAME_AIRSHIPS_MAX)
        return MESH_GAME_MALFORMED;
    struct db_mesh_pairing row;
    if (!game_resolve_peer(local->ndb, peer_zid, &row))
        return MESH_GAME_PEER_UNPAIRED;
    if (!atomic_load(&local->ready) || atomic_exchange(&local->busy, true))
        return MESH_GAME_UNAVAILABLE;

    enum mesh_game_refusal result = MESH_GAME_UNAVAILABLE;
    struct mesh_game_session *s = zcl_calloc(1, sizeof(*s), "outbound_mesh_game");
    if (!s)
        goto done;
    if (!rng_host_fill((uint8_t *)&s->match_id, sizeof(s->match_id)) || !s->match_id)
        goto done;
    s->local = local;
    memcpy(s->settings, settings, sizeof(s->settings));
    memcpy(s->peer_zid, peer_zid, sizeof(s->peer_zid));
    result = game_open_stream(s, &row);
    if (result == MESH_GAME_OK)
        return result;
done:
    free(s);
    atomic_store(&local->busy, false);
    return result;
}
