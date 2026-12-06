/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: End-to-end refusal tests for private-object offer admission. */

#include "test/test_core.h"

#include "base/hex.h"
#include "crypto/curve25519.h"
#include "crypto/ed25519.h"
#include "models/mesh_capability_grant.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "services/mesh_private_object_admission.h"
#include "validation/main_constants.h"

#include <stdio.h>
#include <string.h>

struct admission_fixture {
    struct node_db ndb;
    struct db_mesh_pairing pairing;
    struct db_mesh_capability_grant grant;
    struct vcs_zcode_dht_delegation delegation;
    struct mesh_private_object_offer_v1 offer;
    struct noise_transport_snapshot session;
    uint8_t local_master[32];
    uint8_t local_noise[32];
    uint8_t online_seed[32];
    uint8_t genesis[32];
};

static void admission_fill(uint8_t out[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(first + i);
}

/* raw-sql-ok:test-fixture -- connected blocks required by the production
 * chain-active delegation verifier. */
static bool admission_seed_block(struct node_db *ndb, int height,
                                 const uint8_t hash[32])
{
    sqlite3_stmt *st = NULL;
    static const char sql[] =
        "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,time,"
        "bits,nonce,solution,chain_work,status,num_tx) "
        "VALUES(?,?,zeroblob(32),4,zeroblob(32),1,1,zeroblob(32),"
        "X'00',zeroblob(32),3,0)";
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_blob(st, 1, hash, 32, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, height);
    bool saved = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return saved;
}

/* raw-sql-ok:test-fixture -- temporarily removes finality evidence to prove
 * that a valid signed delegation alone is insufficient for admission. */
static bool admission_remove_tip(struct node_db *ndb)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            ndb->db, "DELETE FROM blocks WHERE height=?", -1,
            &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, 2 * ZCL_FINALITY_DEPTH);
    bool removed = sqlite3_step(st) == SQLITE_DONE &&
                   sqlite3_changes(ndb->db) == 1;
    sqlite3_finalize(st);
    return removed;
}

struct admission_material {
    uint8_t genesis[32];
    uint8_t online_pub[32];
    uint8_t source_noise[32];
    uint8_t ephemeral_pub[32];
};

static bool admission_fixture_derive_material(
    struct admission_fixture *f, struct admission_material *m)
{
    uint8_t beacon[32], master_seed[32];
    uint8_t online_secret[32];
    uint8_t source_noise_secret[32], target_noise_secret[32];
    uint8_t ephemeral_secret[32];
    admission_fill(m->genesis, 0x11);
    admission_fill(beacon, 0x31);
    admission_fill(master_seed, 0x51);
    admission_fill(f->online_seed, 0x71);
    admission_fill(source_noise_secret, 0x91);
    admission_fill(target_noise_secret, 0xb1);
    admission_fill(ephemeral_secret, 0xd1);
    ed25519_keypair(m->online_pub, online_secret, f->online_seed);
    memset(online_secret, 0, sizeof(online_secret));
    if (!curve25519_scalarmult_base(m->source_noise,
                                    source_noise_secret) ||
        !curve25519_scalarmult_base(f->local_noise, target_noise_secret) ||
        !curve25519_scalarmult_base(m->ephemeral_pub, ephemeral_secret) ||
        vcs_zcode_dht_delegation_sign(
            &f->delegation, m->genesis, m->online_pub, m->source_noise,
            ZCL_FINALITY_DEPTH, beacon,
            1000, 4000, 7, master_seed) != VCS_ZCODE_DHT_DELEGATION_OK)
        return false;
    return true;
}

static bool admission_fixture_seed_identity(struct admission_fixture *f,
                                            const uint8_t genesis[32])
{
    uint8_t beacon[32], tip[32];
    admission_fill(beacon, 0x31);
    admission_fill(tip, 0x41);
    /* No genesis row is seeded: a locally-mining node never persists one,
     * and the authority must bind the caller-supplied genesis instead. */
    if (!admission_seed_block(&f->ndb, ZCL_FINALITY_DEPTH, beacon) ||
        !admission_seed_block(
            &f->ndb, 2 * ZCL_FINALITY_DEPTH, tip))
        return false;
    memcpy(f->genesis, genesis, 32);
    struct zid_identity identity = {0};
    memcpy(identity.master_pubkey, f->delegation.doc.master_pubkey, 32);
    admission_fill(identity.anchor_txid, 0x52);
    identity.anchor_height = 0;
    identity.updated_height = 0;
    snprintf(identity.status, sizeof(identity.status), "%s",
             ZID_IDENTITY_STATUS_ACTIVE);
    snprintf(identity.source, sizeof(identity.source), "%s",
             ZID_IDENTITY_SOURCE_ZID_OVERLAY);
    if (!db_zid_identity_save(&f->ndb, &identity))
        return false;
    admission_fill(f->local_master, 0xf1);
    return true;
}

static bool admission_fixture_pairing_insert(
    struct admission_fixture *f, const struct admission_material *m)
{
    memcpy(f->pairing.network_genesis, m->genesis, 32);
    memcpy(f->pairing.peer_master_pubkey,
           f->delegation.doc.master_pubkey, 32);
    memcpy(f->pairing.peer_noise_pubkey, m->source_noise, 32);
    f->pairing.capability_mask = MESH_PAIRING_CAP_STATUS_READ |
        MESH_PAIRING_CAP_PRIVATE_OBJECT;
    f->pairing.delegation_sequence = 7;
    f->pairing.paired_at = 2000;
    f->pairing.expires_at = 4000;
    if (!mesh_pairing_id_derive(
            m->genesis, f->pairing.peer_master_pubkey,
            f->pairing.peer_noise_pubkey, f->pairing.pairing_id) ||
        !db_mesh_pairing_insert(&f->ndb, &f->pairing))
        return false;
    return true;
}

static bool admission_fixture_grant_insert(struct admission_fixture *f)
{
    memcpy(f->grant.pairing_id, f->pairing.pairing_id,
           sizeof(f->grant.pairing_id));
    memcpy(f->grant.target_master_pubkey, f->local_master, 32);
    memcpy(f->grant.target_noise_static, f->local_noise, 32);
    f->grant.operation = MESH_CAPABILITY_PRIVATE_OBJECT_RECEIVE;
    admission_fill(f->grant.plaintext_root, 0x22);
    admission_fill(f->grant.ciphertext_root, 0x42);
    f->grant.object_size_bytes =
        MESH_CAPABILITY_GRANT_CHUNK_PAYLOAD_BYTES + 3u;
    f->grant.chunk_count = 2;
    f->grant.ciphertext_size_bytes = f->grant.object_size_bytes + 32u;
    f->grant.storage_limit_bytes = f->grant.object_size_bytes +
                                   f->grant.ciphertext_size_bytes;
    f->grant.transfer_limit_bytes = f->grant.ciphertext_size_bytes;
    f->grant.max_chunk_bytes = MESH_CAPABILITY_GRANT_CHUNK_BYTES;
    f->grant.wall_limit_seconds = 200;
    admission_fill(f->grant.nonce, 0x62);
    f->grant.deny_mask = MESH_CAPABILITY_DENY_MANDATORY;
    f->grant.issued_at = 2100;
    f->grant.not_before = 2100;
    f->grant.expires_at = 2600;
    if (!mesh_capability_grant_id_derive(&f->grant, f->grant.grant_id) ||
        !db_mesh_capability_grant_insert(&f->ndb, &f->grant))
        return false;
    return true;
}

static bool admission_fixture_offer_sign(
    struct admission_fixture *f, const struct admission_material *m)
{
    f->offer.version = MESH_PRIVATE_OBJECT_PROTO_VERSION;
    memcpy(f->offer.network_genesis, m->genesis, 32);
    if (!zcl_hex_decode_lower(f->pairing.pairing_id,
                              f->offer.pairing_id, 32) ||
        !zcl_hex_decode_lower(f->grant.grant_id, f->offer.grant_id, 32))
        return false;
    memcpy(f->offer.source_master_pubkey,
           f->delegation.doc.master_pubkey, 32);
    memcpy(f->offer.source_noise_static, m->source_noise, 32);
    memcpy(f->offer.source_online_pubkey, m->online_pub, 32);
    memcpy(f->offer.target_master_pubkey, f->local_master, 32);
    memcpy(f->offer.target_noise_static, f->local_noise, 32);
    admission_fill(f->offer.transcript_hash, 0x82);
    f->offer.connection_generation = 9;
    memcpy(f->offer.plaintext_root, f->grant.plaintext_root, 32);
    memcpy(f->offer.ciphertext_root, f->grant.ciphertext_root, 32);
    f->offer.object_size_bytes = f->grant.object_size_bytes;
    f->offer.ciphertext_size_bytes = f->grant.ciphertext_size_bytes;
    f->offer.chunk_size = f->grant.max_chunk_bytes;
    f->offer.chunk_count = f->grant.chunk_count;
    memcpy(f->offer.ephemeral_x25519_pubkey, m->ephemeral_pub, 32);
    f->offer.issued_unix = 2150;
    f->offer.expires_unix = 2250;
    f->offer.deny_mask = f->grant.deny_mask;
    if (mesh_private_object_offer_request_id_v1_derive(
            &f->offer, f->grant.nonce, f->offer.request_id) !=
            MESH_PRIVATE_OBJECT_PROTO_OK ||
        mesh_private_object_offer_v1_sign(&f->offer, f->online_seed) !=
            MESH_PRIVATE_OBJECT_PROTO_OK)
        return false;
    f->session.established = true;
    memcpy(f->session.remote_static, m->source_noise, 32);
    memcpy(f->session.transcript_hash, f->offer.transcript_hash, 32);
    f->session.connection_generation = f->offer.connection_generation;
    return true;
}

static bool admission_fixture_open(struct admission_fixture *f,
                                   const char *path)
{
    memset(f, 0, sizeof(*f));
    if (!node_db_open(&f->ndb, path))
        return false;
    struct admission_material m;
    if (!admission_fixture_derive_material(f, &m))
        return false;
    if (!admission_fixture_seed_identity(f, m.genesis))
        return false;
    if (!admission_fixture_pairing_insert(f, &m))
        return false;
    if (!admission_fixture_grant_insert(f))
        return false;
    if (!admission_fixture_offer_sign(f, &m))
        return false;
    return true;
}

static int admission_expect_refusal(
    struct admission_fixture *f,
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session, uint64_t now,
    enum mesh_private_object_admission_reason expected)
{
    int failures = 0;
    TEST_CASE("private-object refusal leaves output and durable claim untouched") {
        struct db_mesh_capability_grant before, after;
        struct mesh_private_object_admission refused;
        const uint8_t zero[32] = {0};
        char grant_id[MESH_CAPABILITY_GRANT_ID_HEX + 1];
        zcl_hex_encode(offer->grant_id, 32, grant_id);
        ASSERT(db_mesh_capability_grant_find(&f->ndb, grant_id, &before));
        memset(&refused, 0xa5, sizeof(refused));
        struct zcl_result result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, offer, session, &f->delegation,
            f->local_master, f->local_noise, now, &refused);
        ASSERT(result.ok);
        ASSERT_EQ(refused.reason, expected);
        ASSERT(memcmp(refused.offer_root, zero, 32) == 0);
        ASSERT(memcmp(refused.transfer_id, zero, 32) == 0);
        ASSERT_EQ(refused.pairing_revocation_generation, 0u);
        ASSERT_EQ(refused.grant_revocation_generation, 0u);
        ASSERT(db_mesh_capability_grant_find(&f->ndb, grant_id, &after));
        ASSERT_EQ(after.claimed_at, before.claimed_at);
        ASSERT_EQ(after.consumed_at, before.consumed_at);
        ASSERT_EQ(after.revoked_at, before.revoked_at);
        ASSERT_EQ(after.revocation_generation, before.revocation_generation);
        ASSERT(memcmp(after.transfer_id, before.transfer_id, 32) == 0);
    } TEST_END
    return failures;
}

static int admission_resign_and_refuse(
    struct admission_fixture *f, struct mesh_private_object_offer_v1 *offer,
    uint64_t now, enum mesh_private_object_admission_reason expected)
{
    int failures = 0;
    TEST_CASE("adversarial offer has a valid request ID and signature") {
        ASSERT_EQ(mesh_private_object_offer_request_id_v1_derive(
                      offer, f->grant.nonce, offer->request_id),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_sign(offer, f->online_seed),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_validate(offer),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        failures += admission_expect_refusal(
            f, offer, &f->session, now, expected);
    } TEST_END
    return failures;
}

static int admission_unclaimed_refusals(struct admission_fixture *f)
{
    struct noise_transport_snapshot wrong_peer = f->session;
    wrong_peer.remote_static[0] ^= 1;
    int failures = admission_expect_refusal(
        f, &f->offer, &wrong_peer, 2200,
        MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH);

    struct mesh_private_object_offer_v1 trial = f->offer;
    trial.plaintext_root[31] ^= 1;
    failures += admission_resign_and_refuse(
        f, &trial, 2200, MESH_PRIVATE_OBJECT_ADMISSION_ROOT_MISMATCH);
    trial = f->offer;
    trial.ciphertext_root[31] ^= 1;
    failures += admission_resign_and_refuse(
        f, &trial, 2200, MESH_PRIVATE_OBJECT_ADMISSION_ROOT_MISMATCH);

    return failures;
}

static int admission_expiry_refused(struct admission_fixture *f)
{
    int failures = admission_expect_refusal(
        f, &f->offer, &f->session, f->offer.expires_unix,
        MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED);
    struct mesh_private_object_offer_v1 trial = f->offer;
    trial.issued_unix = (uint64_t)f->grant.expires_at - 100;
    trial.expires_unix = (uint64_t)f->grant.expires_at + 1;
    failures += admission_resign_and_refuse(
        f, &trial, (uint64_t)f->grant.expires_at,
        MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED);
    return failures;
}

static int admission_other_pairing_refused(struct admission_fixture *f)
{
    int failures = 0;
    TEST_CASE("an established paired peer cannot use another pairing's grant") {
        struct db_mesh_pairing other = f->pairing;
        struct db_mesh_capability_grant grant = f->grant;
        struct mesh_private_object_offer_v1 trial = f->offer;
        memcpy(other.peer_noise_pubkey, f->local_noise, 32);
        ASSERT(mesh_pairing_id_derive(
            other.network_genesis, other.peer_master_pubkey,
            other.peer_noise_pubkey, other.pairing_id));
        ASSERT(db_mesh_pairing_insert(&f->ndb, &other));
        memcpy(grant.pairing_id, other.pairing_id, sizeof(grant.pairing_id));
        ASSERT(mesh_capability_grant_id_derive(&grant, grant.grant_id));
        ASSERT(db_mesh_capability_grant_insert(&f->ndb, &grant));
        ASSERT(zcl_hex_decode_lower(grant.grant_id, trial.grant_id, 32));
        failures += admission_resign_and_refuse(
            f, &trial, 2200, MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH);
        trial = f->offer;
        ASSERT(zcl_hex_decode_lower(other.pairing_id, trial.pairing_id, 32));
        failures += admission_resign_and_refuse(
            f, &trial, 2200, MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH);
    } TEST_END
    return failures;
}

static int admission_quota_refused(struct admission_fixture *f,
                                  uint64_t transfer_slack,
                                  uint64_t storage_slack)
{
    int failures = 0;
    TEST_CASE("each byte limit independently refuses an oversized object") {
        struct db_mesh_capability_grant grant = f->grant;
        struct mesh_private_object_offer_v1 trial = f->offer;
        grant.transfer_limit_bytes += transfer_slack;
        grant.storage_limit_bytes += storage_slack;
        ASSERT(mesh_capability_grant_id_derive(&grant, grant.grant_id));
        ASSERT(db_mesh_capability_grant_insert(&f->ndb, &grant));
        ASSERT(zcl_hex_decode_lower(grant.grant_id, trial.grant_id, 32));
        trial.object_size_bytes++;
        trial.ciphertext_size_bytes++;
        failures += admission_resign_and_refuse(
            f, &trial, 2200, MESH_PRIVATE_OBJECT_ADMISSION_QUOTA_EXCEEDED);
    } TEST_END
    return failures;
}

static int admission_revocation_is_terminal(struct admission_fixture *f)
{
    int failures = 0;
    TEST_CASE("revocation denies resume even before the revocation timestamp") {
        ASSERT(db_mesh_capability_grant_revoke(
            &f->ndb, f->grant.grant_id, 2220));
        failures += admission_expect_refusal(
            f, &f->offer, &f->session, 2220,
            MESH_PRIVATE_OBJECT_ADMISSION_REVOKED);
        failures += admission_expect_refusal(
            f, &f->offer, &f->session, 2219,
            MESH_PRIVATE_OBJECT_ADMISSION_REVOKED);
    } TEST_END
    return failures;
}

static int admission_other_transfer_refused(struct admission_fixture *f)
{
    int failures = 0;
    TEST_CASE("a claimed grant never exposes a second transfer admission") {
        struct db_mesh_capability_grant grant = f->grant;
        struct mesh_private_object_offer_v1 trial = f->offer;
        uint8_t prior_transfer[32];
        admission_fill(prior_transfer, 0xa4);
        grant.wall_limit_seconds++;
        ASSERT(mesh_capability_grant_id_derive(&grant, grant.grant_id));
        ASSERT(db_mesh_capability_grant_insert(&f->ndb, &grant));
        ASSERT(zcl_hex_decode_lower(grant.grant_id, trial.grant_id, 32));
        ASSERT_EQ(db_mesh_capability_grant_claim(
                      &f->ndb, grant.grant_id, prior_transfer,
                      f->pairing.revocation_generation,
                      grant.revocation_generation, 2202),
                  MESH_CAPABILITY_CLAIM_NEW);
        failures += admission_resign_and_refuse(
            f, &trial, 2203, MESH_PRIVATE_OBJECT_ADMISSION_CLAIM_REFUSED);
    } TEST_END
    return failures;
}

static int admission_claim_and_refuse(struct admission_fixture *f)
{
    int failures = 0;
    TEST_CASE("private object admission claims once and resumes exactly") {
        struct mesh_private_object_admission admitted, resumed, reconnected;
        uint8_t tip[32];
        admission_fill(tip, 0x41);
        ASSERT(admission_remove_tip(&f->ndb));
        struct zcl_result result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &f->offer, &f->session, &f->delegation,
            f->local_master, f->local_noise, 2200, &admitted);
        ASSERT(result.ok);
        ASSERT_EQ(admitted.reason,
                  MESH_PRIVATE_OBJECT_ADMISSION_DELEGATION_INVALID);
        ASSERT(admission_seed_block(
            &f->ndb, 2 * ZCL_FINALITY_DEPTH, tip));
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &f->offer, &f->session, &f->delegation,
            f->local_master, f->local_noise, 2200, &admitted);
        ASSERT(result.ok);
        ASSERT_EQ(admitted.reason, MESH_PRIVATE_OBJECT_ADMISSION_NEW);
        failures += admission_expect_refusal(
            f, &f->offer, &f->session, 2199,
            MESH_PRIVATE_OBJECT_ADMISSION_TIME_MISMATCH);
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &f->offer, &f->session, &f->delegation,
            f->local_master, f->local_noise, 2201, &resumed);
        ASSERT(result.ok);
        ASSERT_EQ(resumed.reason, MESH_PRIVATE_OBJECT_ADMISSION_RESUME);
        ASSERT(memcmp(admitted.transfer_id, resumed.transfer_id, 32) == 0);

        struct mesh_private_object_offer_v1 reoffer = f->offer;
        reoffer.transcript_hash[0] ^= 1;
        reoffer.connection_generation++;
        reoffer.issued_unix += 10;
        reoffer.expires_unix += 10;
        ASSERT_EQ(mesh_private_object_offer_request_id_v1_derive(
                      &reoffer, f->grant.nonce, reoffer.request_id),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_sign(
                      &reoffer, f->online_seed),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        struct noise_transport_snapshot new_session = f->session;
        memcpy(new_session.transcript_hash, reoffer.transcript_hash, 32);
        new_session.connection_generation = reoffer.connection_generation;
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &reoffer, &new_session, &f->delegation,
            f->local_master, f->local_noise, 2202, &reconnected);
        ASSERT(result.ok);
        ASSERT_EQ(reconnected.reason, MESH_PRIVATE_OBJECT_ADMISSION_RESUME);
        ASSERT(memcmp(admitted.transfer_id,
                      reconnected.transfer_id, 32) == 0);
        ASSERT(memcmp(admitted.offer_root, reconnected.offer_root, 32) != 0);
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &f->offer, &new_session, &f->delegation,
            f->local_master, f->local_noise, 2202, &reconnected);
        ASSERT(result.ok);
        ASSERT_EQ(reconnected.reason,
                  MESH_PRIVATE_OBJECT_ADMISSION_SESSION_MISMATCH);

        struct mesh_private_object_offer_v1 trial = f->offer;
        uint8_t wrong_nonce[32];
        admission_fill(wrong_nonce, 0xa2);
        ASSERT_EQ(mesh_private_object_offer_request_id_v1_derive(
                      &trial, wrong_nonce, trial.request_id),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_sign(&trial, f->online_seed),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &trial, &f->session, &f->delegation,
            f->local_master, f->local_noise, 2201, &resumed);
        ASSERT(result.ok);
        ASSERT_EQ(resumed.reason, MESH_PRIVATE_OBJECT_ADMISSION_NONCE_MISMATCH);

        struct noise_transport_snapshot wrong_session = f->session;
        wrong_session.transcript_hash[0] ^= 1;
        result = mesh_private_object_admit_offer(
            &f->ndb, f->genesis, &f->offer, &wrong_session, &f->delegation,
            f->local_master, f->local_noise, 2201, &resumed);
        ASSERT(result.ok);
        ASSERT_EQ(resumed.reason,
                  MESH_PRIVATE_OBJECT_ADMISSION_SESSION_MISMATCH);
    } TEST_END
    return failures;
}

int test_mesh_private_object_admission(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "mesh_private_object", "admission");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct admission_fixture fixture;
    if (!admission_fixture_open(&fixture, path)) {
        failures++;
        goto done;
    }
    failures += admission_unclaimed_refusals(&fixture);
    failures += admission_other_pairing_refused(&fixture);
    failures += admission_quota_refused(&fixture, 1, 0);
    failures += admission_quota_refused(&fixture, 0, 2);
    failures += admission_claim_and_refuse(&fixture);
    failures += admission_other_transfer_refused(&fixture);
    failures += admission_expiry_refused(&fixture);
    failures += admission_revocation_is_terminal(&fixture);
done:
    if (fixture.ndb.open)
        node_db_close(&fixture.ndb);
    test_rm_rf_recursive(dir);
    return failures;
}
