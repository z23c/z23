/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Pairing verification for negotiated stream features. */

#include "mesh_stream_internal.h"

#include "config/runtime.h"
#include "models/mesh_pairing.h"

#include <string.h>

bool mesh_stream_feature_pairing(const struct mesh_stream *st,
                                 const struct mesh_stream_service *service,
                                 int64_t now, struct db_mesh_pairing *row)
{
    if (!service->allow_extended_window ||
        service->priority != MESH_STREAM_PRIO_BULK ||
        !db_mesh_pairing_find_live_noise(app_runtime_node_db(), st->peer_static,
                                        now, row))
        return false;
    uint64_t cap = service->required_pairing_capability;
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
        service->owner_key_pairing_capability)
        cap = service->owner_key_pairing_capability;
    if (st->local_initiator && service->outbound_pairing_capability)
        cap = service->outbound_pairing_capability;
    if (cap == 0)
        cap = MESH_PAIRING_CAP_STATUS_READ;
    return mesh_pairing_allows(row, cap, now) &&
           (!st->feature_pairing_id[0] ||
            (strcmp(st->feature_pairing_id, row->pairing_id) == 0 &&
             st->feature_pairing_generation == row->revocation_generation));
}

void mesh_stream_record_feature(struct mesh_stream *st,
                                const struct db_mesh_pairing *row,
                                bool awaiting_ack)
{
    memcpy(st->feature_pairing_id, row->pairing_id, sizeof(st->feature_pairing_id));
    st->feature_pairing_generation = row->revocation_generation;
    st->feature_offer_pending = awaiting_ack;
    st->negotiated_features = awaiting_ack ? 0 : MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
}

void mesh_stream_clear_features(struct mesh_stream *st)
{
    st->feature_offer_pending = false;
    st->negotiated_features = 0;
    st->feature_pairing_id[0] = '\0';
    st->feature_pairing_generation = 0;
}
