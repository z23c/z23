/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Zero-chain-identity owner-key mesh status round trips and
 * fail-closed authorization, session, receipt, and persistence checks. */

#include "test/test_core.h"

#include "config/boot_mesh_status.h"
#include "../../../engine/composition/src/boot_mesh_status_internal.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "models/database.h"
#include "models/mesh_machine_observation.h"
#include "models/zid_identity.h"
#include "net/noise_transport.h"
#include "platform/private_directory.h"
#include "services/mesh_pairing_service.h"
#include "vcs/zcode_dht_identity.h"

#include <string.h>

#define OWNER_NOW UINT64_C(2500)

struct owner_fixture {
    struct node_db ndb;
    struct db_mesh_pairing requester;
    struct db_mesh_pairing responder;
    struct noise_transport_snapshot requester_session;
    struct noise_transport_snapshot responder_session;
    char responder_dir[320];
    uint8_t chain_genesis[32];
    uint8_t requester_noise[32];
    uint8_t responder_noise[32];
    uint8_t owner_master[32];
    uint8_t online_seed[32];
    uint8_t online_pub[32];
};

static bool owner_pairing_row(const uint8_t local_noise[32],
                              const uint8_t peer_noise[32],
                              const uint8_t owner_master[32],
                              struct db_mesh_pairing *row)
{
    memset(row, 0, sizeof(*row));
    row->auth_mode = MESH_PAIR_AUTH_OWNER_KEY;
    row->capability_mask = MESH_PAIRING_CAP_STATUS_READ;
    row->delegation_sequence = 1;
    row->paired_at = (int64_t)OWNER_NOW - 100;
    row->expires_at = (int64_t)OWNER_NOW + 2500;
    sha3_256(local_noise, 32, row->network_genesis);
    memcpy(row->peer_master_pubkey, owner_master, 32);
    memcpy(row->peer_noise_pubkey, peer_noise, 32);
    return mesh_pairing_id_derive(row->network_genesis, owner_master,
                                  peer_noise, row->pairing_id);
}

static void owner_session(struct noise_transport_snapshot *session,
                          const uint8_t remote_static[32])
{
    memset(session, 0, sizeof(*session));
    session->established = true;
    memcpy(session->remote_static, remote_static, 32);
    memset(session->transcript_hash, 0xA5, 32);
    session->connection_generation = 9;
}

static bool owner_fixture_open(struct owner_fixture *f, const char *dir)
{
    memset(f, 0, sizeof(*f));
    char path[320];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    snprintf(f->responder_dir, sizeof(f->responder_dir), "%s/responder", dir);
    if (!platform_private_directory_create(f->responder_dir))
        return false;
    memset(f->chain_genesis, 0x44, 32);
    memset(f->requester_noise, 0x11, 32);
    memset(f->responder_noise, 0x22, 32);
    memset(f->owner_master, 0x51, 32);
    if (!owner_pairing_row(f->requester_noise, f->responder_noise,
                           f->owner_master, &f->requester) ||
        !owner_pairing_row(f->responder_noise, f->requester_noise,
                           f->owner_master, &f->responder))
        return false;
    if (!node_db_open(&f->ndb, path))
        return false;
    if (!db_mesh_pairing_insert(&f->ndb, &f->requester) ||
        !db_mesh_pairing_insert(&f->ndb, &f->responder))
        return false;
    uint8_t master[32];
    if (!boot_mesh_status_owner_identity(f->responder_dir, &f->responder,
                                         master, f->online_pub,
                                         f->online_seed))
        return false;
    if (memcmp(master, f->owner_master, 32) != 0)
        return false;
    owner_session(&f->requester_session, f->responder_noise);
    owner_session(&f->responder_session, f->requester_noise);
    return true;
}

static void owner_fixture_close(struct owner_fixture *f)
{
    if (f->ndb.open)
        node_db_close(&f->ndb);
    memory_cleanse(f->online_seed, sizeof(f->online_seed));
}

static bool owner_request(const struct owner_fixture *f,
                          struct mesh_status_request_v1 *request)
{
    memset(request, 0, sizeof(*request));
    request->version = MESH_STATUS_PROTO_VERSION;
    request->flags = MESH_STATUS_PROTO_FLAGS_NONE;
    request->capability = MESH_STATUS_CAP_STATUS_READ;
    memset(request->request_id, 0xA7, 32);
    uint8_t pairing_id[32];
    if (!zcl_hex_decode_lower(f->requester.pairing_id, pairing_id, 32))
        return false;
    return boot_mesh_status_owner_request_fill(
        request, f->chain_genesis, f->requester_noise, &f->requester,
        pairing_id, &f->requester_session, OWNER_NOW - 10);
}

static bool owner_sign(const struct owner_fixture *f,
                       const struct mesh_status_request_v1 *request,
                       enum mesh_status_receipt_status status,
                       uint64_t revocation_generation,
                       struct mesh_status_receipt_v1 *receipt)
{
    static const char capsule[] =
        "{\"schema\":\"zcl.machine_mesh_identity.v1\",\"owner\":true}";
    const uint8_t *bytes = status == MESH_STATUS_RECEIPT_OK
                               ? (const uint8_t *)capsule
                               : NULL;
    size_t capsule_len = bytes ? sizeof(capsule) - 1 : 0;
    uint8_t signing_seed[32];
    memcpy(signing_seed, f->online_seed, 32);
    bool composed = boot_mesh_status_compose_receipt(
        request, &f->responder_session, status, f->chain_genesis,
        f->owner_master, f->online_pub, f->responder_noise,
        revocation_generation, OWNER_NOW, bytes, capsule_len, signing_seed,
        receipt);
    memory_cleanse(signing_seed, sizeof(signing_seed));
    if (!composed)
        return false;
    uint8_t wire[MESH_STATUS_RECEIPT_V1_MAX_WIRE_BYTES];
    size_t wire_len = 0;
    if (mesh_status_receipt_v1_encode(receipt, wire, sizeof(wire),
                                      &wire_len) != MESH_STATUS_PROTO_OK)
        return false;
    return mesh_status_receipt_v1_decode(receipt, wire, wire_len) ==
           MESH_STATUS_PROTO_OK;
}

static enum mesh_status_receipt_status owner_decide(
    struct owner_fixture *f, const struct mesh_status_request_v1 *request,
    const struct noise_transport_snapshot *session,
    struct db_mesh_pairing *owner_row, uint64_t *revocation_generation)
{
    return boot_mesh_status_decide(
        &f->ndb, request, session, NULL, 0, f->chain_genesis, OWNER_NOW,
        revocation_generation, f->responder_noise, owner_row);
}

static int owner_case_roundtrip(const char *dir)
{
    int failures = 0;
    struct owner_fixture f;
    TEST_CASE("mesh owner status: zero-ZID request, receipt, and machines view") {
        ASSERT(owner_fixture_open(&f, dir));
        ASSERT_EQ(db_zid_identity_count(&f.ndb), 0);
        struct vcs_zcode_dht_delegation local;
        char error[160];
        ASSERT(!vcs_zcode_dht_delegation_load(f.responder_dir, &local, error,
                                              sizeof(error)));
        struct mesh_status_request_v1 request;
        ASSERT(owner_request(&f, &request));
        uint8_t request_wire[MESH_STATUS_REQUEST_V1_WIRE_BYTES];
        ASSERT_EQ(mesh_status_request_v1_encode(&request, request_wire),
                  MESH_STATUS_PROTO_OK);
        ASSERT_EQ(mesh_status_request_v1_decode(&request, request_wire,
                                                sizeof(request_wire)),
                  MESH_STATUS_PROTO_OK);
        struct db_mesh_pairing owner_row;
        uint64_t revocation_generation = 99;
        ASSERT_EQ(owner_decide(&f, &request, &f.responder_session, &owner_row,
                               &revocation_generation),
                  MESH_STATUS_RECEIPT_OK);
        ASSERT_EQ(revocation_generation, 0);
        ASSERT_STR_EQ(owner_row.pairing_id, f.responder.pairing_id);
        ASSERT_EQ(mesh_pairing_service_authorize_terminal(
                      &f.ndb, NULL, f.responder.pairing_id, NULL,
                      f.requester_noise, (int64_t)OWNER_NOW),
                  MESH_PAIRING_CAPABILITY_UNAVAILABLE);
        struct mesh_status_receipt_v1 receipt;
        ASSERT(owner_sign(&f, &request, MESH_STATUS_RECEIPT_OK,
                          revocation_generation, &receipt));
        ASSERT(memcmp(receipt.responder_master_pubkey, f.owner_master, 32) == 0);
        ASSERT(boot_mesh_status_owner_receipt_accept(
            &receipt, &request, &f.requester_session, f.owner_master));
        ASSERT(boot_mesh_status_persist_observation(&f.ndb, &receipt));
        struct db_mesh_machine_view views[4];
        int count = db_mesh_machine_observation_list(&f.ndb, views, 4,
                                                     (int64_t)OWNER_NOW);
        ASSERT_EQ(count, 2);
        bool requester_observed = false;
        bool responder_observed = false;
        for (int i = 0; i < count; i++) {
            if (strcmp(views[i].pairing.pairing_id, f.requester.pairing_id) == 0)
                requester_observed = views[i].has_observation;
            if (strcmp(views[i].pairing.pairing_id, f.responder.pairing_id) == 0)
                responder_observed = views[i].has_observation;
        }
        ASSERT(requester_observed);
        ASSERT(!responder_observed);
        boot_mesh_status_wire(NULL);
        uint64_t service_generation = 0;
        (void)mesh_status_service(&service_generation);
        bool owner_admitted = mesh_status_pending_admit(
            &request, f.owner_master, NULL, service_generation, true);
        enum boot_mesh_status_poll_state pending =
            boot_mesh_status_poll(request.request_id, NULL);
        bool online_pin_refused = !mesh_status_pending_admit(
            &request, f.owner_master, f.online_pub, service_generation, true);
        bool missing_chain_pin_refused = !mesh_status_pending_admit(
            &request, f.owner_master, NULL, service_generation, false);
        boot_mesh_status_shutdown();
        ASSERT(owner_admitted);
        ASSERT_EQ(pending, MESH_STATUS_POLL_PENDING);
        ASSERT(online_pin_refused);
        ASSERT(missing_chain_pin_refused);
    } TEST_END
    owner_fixture_close(&f);
    return failures;
}

static int owner_case_refusals(const char *dir)
{
    int failures = 0;
    struct owner_fixture f;
    TEST_CASE("mesh owner status: session, master, and signature fail closed") {
        ASSERT(owner_fixture_open(&f, dir));
        struct mesh_status_request_v1 request;
        ASSERT(owner_request(&f, &request));
        struct db_mesh_pairing owner_row;
        uint64_t revocation_generation;
        struct noise_transport_snapshot bad_session = f.responder_session;
        bad_session.remote_static[0] ^= 1;
        ASSERT_EQ(owner_decide(&f, &request, &bad_session, &owner_row,
                               &revocation_generation),
                  MESH_STATUS_RECEIPT_SESSION_MISMATCH);
        struct mesh_status_request_v1 bad_request = request;
        bad_request.transcript_hash[0] ^= 1;
        ASSERT_EQ(owner_decide(&f, &bad_request, &f.responder_session,
                               &owner_row, &revocation_generation),
                  MESH_STATUS_RECEIPT_SESSION_MISMATCH);
        bad_request = request;
        bad_request.target_master_pubkey[0] ^= 1;
        ASSERT_EQ(owner_decide(&f, &bad_request, &f.responder_session,
                               &owner_row, &revocation_generation),
                  MESH_STATUS_RECEIPT_DELEGATION_INVALID);
        bad_request = request;
        bad_request.requester_master_pubkey[0] ^= 1;
        ASSERT_EQ(owner_decide(&f, &bad_request, &f.responder_session,
                               &owner_row, &revocation_generation),
                  MESH_STATUS_RECEIPT_DELEGATION_INVALID);
        struct mesh_status_receipt_v1 receipt;
        ASSERT(owner_sign(&f, &request, MESH_STATUS_RECEIPT_OK, 0, &receipt));
        bad_session = f.requester_session;
        bad_session.remote_static[0] ^= 1;
        ASSERT(!boot_mesh_status_owner_receipt_accept(
            &receipt, &request, &bad_session, f.owner_master));
        bad_session = f.requester_session;
        bad_session.transcript_hash[0] ^= 1;
        ASSERT(!boot_mesh_status_owner_receipt_accept(
            &receipt, &request, &bad_session, f.owner_master));
        struct mesh_status_receipt_v1 tampered = receipt;
        tampered.signature[0] ^= 1;
        ASSERT(!boot_mesh_status_owner_receipt_accept(
            &tampered, &request, &f.requester_session, f.owner_master));
        tampered = receipt;
        tampered.responder_master_pubkey[0] ^= 1;
        uint8_t signing_seed[32];
        memcpy(signing_seed, f.online_seed, 32);
        ASSERT_EQ(mesh_status_receipt_v1_sign(&tampered, signing_seed),
                  MESH_STATUS_PROTO_OK);
        memory_cleanse(signing_seed, sizeof(signing_seed));
        ASSERT(!boot_mesh_status_owner_receipt_accept(
            &tampered, &request, &f.requester_session, f.owner_master));
        tampered = receipt;
        memset(tampered.responder_online_pubkey, 0, 32);
        ASSERT(!boot_mesh_status_owner_receipt_accept(
            &tampered, &request, &f.requester_session, f.owner_master));
        uint8_t other_master[32];
        memcpy(other_master, f.owner_master, 32);
        other_master[0] ^= 1;
        struct db_mesh_pairing ambiguous;
        ASSERT(owner_pairing_row(f.responder_noise, f.requester_noise,
                                 other_master, &ambiguous));
        ASSERT(db_mesh_pairing_insert(&f.ndb, &ambiguous));
        ASSERT_EQ(owner_decide(&f, &request, &f.responder_session, &owner_row,
                               &revocation_generation),
                  MESH_STATUS_RECEIPT_DELEGATION_INVALID);
    } TEST_END
    owner_fixture_close(&f);
    return failures;
}

static int owner_case_revoked(const char *dir)
{
    int failures = 0;
    struct owner_fixture f;
    TEST_CASE("mesh owner status: revoked responder signs only a refusal") {
        ASSERT(owner_fixture_open(&f, dir));
        struct mesh_status_request_v1 request;
        ASSERT(owner_request(&f, &request));
        ASSERT_EQ(mesh_pairing_service_revoke(&f.ndb, f.responder.pairing_id,
                                              (int64_t)OWNER_NOW),
                  MESH_PAIRING_OK);
        struct db_mesh_pairing owner_row;
        uint64_t revocation_generation = 0;
        ASSERT_EQ(owner_decide(&f, &request, &f.responder_session, &owner_row,
                               &revocation_generation),
                  MESH_STATUS_RECEIPT_REVOKED);
        ASSERT_STR_EQ(owner_row.pairing_id, f.responder.pairing_id);
        ASSERT_EQ(revocation_generation, 0);
        struct mesh_status_receipt_v1 receipt;
        ASSERT(owner_sign(&f, &request, MESH_STATUS_RECEIPT_REVOKED, 0,
                          &receipt));
        ASSERT(boot_mesh_status_owner_receipt_accept(
            &receipt, &request, &f.requester_session, f.owner_master));
        ASSERT_EQ(receipt.status, MESH_STATUS_RECEIPT_REVOKED);
    } TEST_END
    owner_fixture_close(&f);
    return failures;
}

int mesh_status_owner_cases(void)
{
    char root[256], roundtrip[320], refusals[320], revoked[320];
    test_make_tmpdir(root, sizeof(root), "mesh_status_owner", "wire");
    snprintf(roundtrip, sizeof(roundtrip), "%s/roundtrip", root);
    snprintf(refusals, sizeof(refusals), "%s/refusals", root);
    snprintf(revoked, sizeof(revoked), "%s/revoked", root);
    bool dirs = platform_private_directory_create(roundtrip) &&
                platform_private_directory_create(refusals) &&
                platform_private_directory_create(revoked);
    int failures = 0;
    if (!dirs) {
        failures = 1;
    } else {
        failures += owner_case_roundtrip(roundtrip);
        failures += owner_case_refusals(refusals);
        failures += owner_case_revoked(revoked);
    }
    test_rm_rf_recursive(root);
    return failures;
}

int mesh_status_owner_machines_case(void)
{
    char root[256], dir[320];
    test_make_tmpdir(root, sizeof(root), "mesh_machines", "owner");
    snprintf(dir, sizeof(dir), "%s/roundtrip", root);
    if (!platform_private_directory_create(dir)) {
        test_rm_rf_recursive(root);
        return 1;
    }
    int failures = owner_case_roundtrip(dir);
    test_rm_rf_recursive(root);
    return failures;
}
