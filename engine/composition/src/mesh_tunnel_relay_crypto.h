/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Private session setup and service selector for protected relay tunnels. */
#ifndef ZCL_MESH_TUNNEL_RELAY_CRYPTO_H
#define ZCL_MESH_TUNNEL_RELAY_CRYPTO_H

#include "config/mesh_stream_e2e.h"
#include "config/mesh_relay.h"
#include "models/mesh_pairing.h"

extern const uint8_t mesh_tunnel_relay_magic[MESH_RELAY_SERVICE_MAGIC_LEN];

struct rtun_setup {
    struct mesh_stream_e2e e2e;
    struct db_mesh_pairing row;
    struct node_db *ndb;
    uint64_t pairing_revision;
    uint8_t credential_hash[32];
};

bool mesh_tunnel_relay_start_session(struct rtun_setup *setup, bool initiator,
    const uint8_t local[32], const uint8_t peer[32], struct node_db *ndb,
    uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE]);

#endif
