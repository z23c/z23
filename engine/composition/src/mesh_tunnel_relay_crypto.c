/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Derive protected relay tunnel sessions from pairing credentials. */

#include "mesh_tunnel_relay_crypto.h"
#include "mesh_tunnel_internal.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/hmac_sha3.h"
#include "crypto/sha3.h"
#include "net/net.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <string.h>

#define RTUN_TAG "net.mesh_tunnel_relay"

const uint8_t mesh_tunnel_relay_magic[MESH_RELAY_SERVICE_MAGIC_LEN] = {'Z', 'T', 'R', '2'};

/* The pair identity and generation bind the handshake PSK. The envelope
 * binds the ordered endpoint keys and fresh session nonces. Relay handles
 * are local and need not agree at the two endpoints. */
static bool rtun_start_e2e(struct mesh_stream_e2e *session, bool initiator,
    const uint8_t local[32], const uint8_t peer[32],
    const struct mesh_pairing_relay_credential *credential,
    uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE])
{
    static const uint8_t domain[] = "Z23/relay-tunnel/pairing/v1";
    uint8_t generation[8], psk[32];
    zcl_write_u64_le(generation, credential->generation);
    struct hmac_sha3_256_ctx hmac;
    hmac_sha3_256_init(&hmac, credential->secret, sizeof(credential->secret));
    hmac_sha3_256_write(&hmac, domain, sizeof(domain) - 1u);
    hmac_sha3_256_write(&hmac, (const uint8_t *)credential->pairing_id, MESH_PAIRING_ID_HEX);
    hmac_sha3_256_write(&hmac, generation, sizeof(generation));
    hmac_sha3_256_finalize(&hmac, psk);
    bool ok = mesh_stream_e2e_start(session, initiator, local, peer,
                  zcl_read_u32_be(mesh_tunnel_relay_magic), psk, hello);
    memory_cleanse(&hmac, sizeof(hmac));
    memory_cleanse(psk, sizeof(psk));
    return ok;
}

bool mesh_tunnel_relay_start_session(struct rtun_setup *setup, bool initiator,
    const uint8_t local[32], const uint8_t peer[32], struct node_db *ndb,
    uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE])
{
    struct mesh_pairing_relay_credential credential = {0};
    int64_t now = mesh_tunnel_now_unix();
    setup->pairing_revision =
        atomic_load(&db_mesh_pairing_bandwidth_state()->revision);
    bool ok = db_mesh_pairing_relay_load(ndb, peer, now, &setup->row, &credential);
    if (!ok)
        LOG_WARN(RTUN_TAG, "Protected tunnel requires a live relay credential. Renew the pairing with a fresh private invite.");
    else
        ok = rtun_start_e2e(&setup->e2e, initiator, local, peer, &credential, hello);
    if (ok)
        sha3_256(credential.secret, sizeof(credential.secret), setup->credential_hash);
    setup->ndb = ndb;
    memory_cleanse(&credential, sizeof(credential));
    return ok;
}

#ifdef ZCL_TESTING
bool mesh_tunnel_relay_test_client(struct mesh_stream_e2e *session,
    const uint8_t local[32], const uint8_t peer[32],
    const struct mesh_pairing_relay_credential *credential, uint8_t *initial)
{
    memcpy(initial, mesh_tunnel_relay_magic, sizeof(mesh_tunnel_relay_magic));
    return rtun_start_e2e(session, true, local, peer, credential,
                          initial + sizeof(mesh_tunnel_relay_magic));
}
#endif
