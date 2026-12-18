/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Receiver composition acceptance for resume, pipeline, and cancel. */

#include "test/test_core.h"

#include "../../../engine/composition/src/boot_mesh_drop_internal.h"
#include "base/hex.h"
#include "config/boot_internal.h"
#include "crypto/curve25519.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "models/mesh_pairing.h"
#include "platform/directory_transaction.h"
#include "platform/time_compat.h"
#include "session/mesh_private_object_crypto.h"
#include "session/mesh_private_object_root.h"
#include "services/mesh_private_object_receiver.h"

#include <stdio.h>
#include <string.h>

struct receiver_fixture {
    struct mesh_private_object_offer_v1 offer;
    uint8_t target_secret[32];
    uint8_t online_seed[32];
    uint8_t grant_nonce[32];
    uint8_t sealed[2][MESH_PRIVATE_OBJECT_CHUNK_BYTES];
    size_t sealed_len[2];
};

static void receiver_fill(uint8_t out[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(first + i);
}

static bool receiver_fixture_plaintext_root(
    struct receiver_fixture *f,
    uint8_t plain[2][MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES])
{
    struct mesh_private_object_root_v1 root;
    return mesh_private_object_root_v1_init(
            &root, MESH_PRIVATE_OBJECT_ROOT_PLAINTEXT,
            f->offer.object_size_bytes, f->offer.ciphertext_size_bytes, 2) ==
            MESH_PRIVATE_OBJECT_ROOT_OK &&
        mesh_private_object_root_v1_update(
            &root, 0, plain[0], sizeof(plain[0])) ==
            MESH_PRIVATE_OBJECT_ROOT_OK &&
        mesh_private_object_root_v1_update(&root, 1, plain[1], 7) ==
            MESH_PRIVATE_OBJECT_ROOT_OK &&
        mesh_private_object_root_v1_finalize(
            &root, f->offer.plaintext_root) == MESH_PRIVATE_OBJECT_ROOT_OK;
}

static bool receiver_fixture_seal_chunks(
    struct receiver_fixture *f, uint8_t source_secret[32],
    uint8_t plain[2][MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES])
{
    if (mesh_private_object_chunk_seal_v1(
            &f->offer, source_secret, 0, plain[0], sizeof(plain[0]),
            f->sealed[0], sizeof(f->sealed[0]), &f->sealed_len[0]) !=
            MESH_PRIVATE_OBJECT_CHUNK_OK ||
        mesh_private_object_chunk_seal_v1(
            &f->offer, source_secret, 1, plain[1], 7,
            f->sealed[1], sizeof(f->sealed[1]), &f->sealed_len[1]) !=
            MESH_PRIVATE_OBJECT_CHUNK_OK)
        return false;
    return true;
}

static bool receiver_fixture_ciphertext_root(struct receiver_fixture *f)
{
    struct mesh_private_object_root_v1 root;
    if (mesh_private_object_root_v1_init(
            &root, MESH_PRIVATE_OBJECT_ROOT_CIPHERTEXT,
            f->offer.object_size_bytes, f->offer.ciphertext_size_bytes, 2) !=
            MESH_PRIVATE_OBJECT_ROOT_OK ||
        mesh_private_object_root_v1_update(
            &root, 0, f->sealed[0], f->sealed_len[0]) !=
            MESH_PRIVATE_OBJECT_ROOT_OK ||
        mesh_private_object_root_v1_update(
            &root, 1, f->sealed[1], f->sealed_len[1]) !=
            MESH_PRIVATE_OBJECT_ROOT_OK ||
        mesh_private_object_root_v1_finalize(
            &root, f->offer.ciphertext_root) != MESH_PRIVATE_OBJECT_ROOT_OK)
        return false;
    return true;
}

static bool receiver_fixture_derive_and_sign(struct receiver_fixture *f)
{
    return mesh_private_object_offer_request_id_v1_derive(
               &f->offer, f->grant_nonce, f->offer.request_id) ==
               MESH_PRIVATE_OBJECT_PROTO_OK &&
        mesh_private_object_offer_v1_sign(&f->offer, f->online_seed) ==
            MESH_PRIVATE_OBJECT_PROTO_OK;
}

static bool receiver_fixture_make_with_root(
    struct receiver_fixture *f, uint8_t tag, bool wrong_plaintext_root)
{
    memset(f, 0, sizeof(*f));
    uint8_t source_secret[32], ignored_secret[32];
    receiver_fill(source_secret, (uint8_t)(0x11u + tag));
    receiver_fill(f->target_secret, 0x31);
    receiver_fill(f->online_seed, (uint8_t)(0x51u + tag));
    receiver_fill(f->grant_nonce, (uint8_t)(0x71u + tag));
    if (!curve25519_scalarmult_base(
            f->offer.ephemeral_x25519_pubkey, source_secret) ||
        !curve25519_scalarmult_base(
            f->offer.target_noise_static, f->target_secret))
        return false;
    f->offer.version = MESH_PRIVATE_OBJECT_PROTO_VERSION;
    receiver_fill(f->offer.network_genesis, 0x01);
    receiver_fill(f->offer.pairing_id, 0x21);
    receiver_fill(f->offer.grant_id, (uint8_t)(0x41u + tag));
    receiver_fill(f->offer.source_master_pubkey, (uint8_t)(0x61u + tag));
    receiver_fill(f->offer.source_noise_static, (uint8_t)(0x81u + tag));
    ed25519_keypair(f->offer.source_online_pubkey, ignored_secret,
                    f->online_seed);
    memset(ignored_secret, 0, sizeof(ignored_secret));
    receiver_fill(f->offer.target_master_pubkey, 0xa1);
    receiver_fill(f->offer.transcript_hash, (uint8_t)(0xc1u + tag));
    f->offer.connection_generation = 9 + tag;
    f->offer.pairing_revocation_generation = 3;
    f->offer.object_size_bytes =
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES + 7u;
    f->offer.chunk_size = MESH_PRIVATE_OBJECT_CHUNK_BYTES;
    f->offer.chunk_count = 2;
    f->offer.ciphertext_size_bytes =
        f->offer.object_size_bytes + 2u * MESH_PRIVATE_OBJECT_TAG_BYTES;
    f->offer.issued_unix = UINT64_C(1800000000);
    f->offer.expires_unix = f->offer.issued_unix + 60;
    f->offer.deny_mask = MESH_PRIVATE_OBJECT_DENY_REQUIRED;

    uint8_t plain[2][MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES] = {{0}};
    for (size_t i = 0; i < sizeof(plain[0]); i++)
        plain[0][i] = (uint8_t)(i * 29u + 7u + tag);
    for (size_t i = 0; i < 7; i++)
        plain[1][i] = (uint8_t)(0xd0u + i + tag);
    if (!receiver_fixture_plaintext_root(f, plain))
        return false;
    if (wrong_plaintext_root)
        f->offer.plaintext_root[0] ^= 1u;
    if (!receiver_fixture_seal_chunks(f, source_secret, plain))
        return false;
    if (!receiver_fixture_ciphertext_root(f))
        return false;
    return receiver_fixture_derive_and_sign(f);
}

static bool receiver_fixture_make(struct receiver_fixture *f, uint8_t tag)
{
    return receiver_fixture_make_with_root(f, tag, false);
}

static bool receiver_admission_make(
    const struct mesh_private_object_offer_v1 *offer,
    struct mesh_private_object_admission *admission)
{
    memset(admission, 0, sizeof(*admission));
    admission->reason = MESH_PRIVATE_OBJECT_ADMISSION_NEW;
    admission->pairing_revocation_generation =
        offer->pairing_revocation_generation;
    admission->grant_revocation_generation = 1;
    return mesh_private_object_offer_v1_root(
               offer, admission->offer_root) == MESH_PRIVATE_OBJECT_PROTO_OK &&
        mesh_private_object_offer_transfer_id_v1(
            offer, admission->transfer_id) == MESH_PRIVATE_OBJECT_PROTO_OK;
}

struct receiver_emissions {
    struct mesh_private_object_chunk_request_v1 requests[8];
    size_t count;
};

static bool receiver_emit(
    const struct mesh_private_object_chunk_request_v1 *request, void *opaque)
{
    struct receiver_emissions *emissions = opaque;
    if (!request || !emissions || emissions->count >= 8) return false;
    emissions->requests[emissions->count++] = *request;
    return true;
}

static bool receiver_emit_refuse(
    const struct mesh_private_object_chunk_request_v1 *request, void *opaque)
{
    (void)request;
    (void)opaque;
    return false;
}

static bool receiver_no_payload_files(const char *path);

static int receiver_order_and_disconnect(void)
{
    int failures = 0;
    TEST_CASE("private receiver enforces chunk order and cleans up on disconnect") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "mesh_private_receiver", "resume");
        struct receiver_fixture f;
        ASSERT(receiver_fixture_make(&f, 0));
        struct mesh_private_object_admission admission;
        ASSERT(receiver_admission_make(&f.offer, &admission));
        struct mesh_private_object_receiver *receiver = NULL;
        struct zcl_result result = mesh_private_object_receiver_create(
            dir, f.target_secret, &receiver);
        ASSERT(result.ok);
        enum mesh_private_object_receiver_result outcome;
        struct mesh_private_object_admission unbound = admission;
        unbound.offer_root[0] ^= 1u;
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &unbound, 7, 100, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 0);
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 7, 100, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        struct receiver_emissions emitted = {0};
        size_t count = 0;
        result = mesh_private_object_receiver_drive(
            receiver, &admission, 7, 999, receiver_emit_refuse,
            NULL, &count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_BACKPRESSURE);
        ASSERT_EQ(count, 0);
        result = mesh_private_object_receiver_drive(
            receiver, &admission, 7, 1000, receiver_emit,
            &emitted, &count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        ASSERT_EQ(count, 2);
        ASSERT_EQ(emitted.count, 2);
        ASSERT_EQ(emitted.requests[0].chunk_index, 0);
        ASSERT_EQ(emitted.requests[1].chunk_index, 1);

        struct mesh_private_object_chunk_v1 chunk = {
            .chunk_request_id = emitted.requests[1].chunk_request_id,
            .chunk_index = 1,
            .sealed = f.sealed[1],
            .sealed_len = (uint32_t)f.sealed_len[1],
        };
        memcpy(chunk.transfer_id, admission.transfer_id, 32);
        memcpy(chunk.offer_request_id, f.offer.request_id, 32);
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 8, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
        chunk.chunk_request_id++;
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 7, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CORRELATION);
        chunk.chunk_request_id--;
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 7, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CORRELATION);
        chunk.chunk_request_id = emitted.requests[0].chunk_request_id;
        chunk.chunk_index = 0;
        chunk.sealed = f.sealed[0];
        chunk.sealed_len = (uint32_t)f.sealed_len[0];
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 7, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 7, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CORRELATION);
        ASSERT(mesh_private_object_receiver_disconnect(receiver, 8).ok);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 1);
        ASSERT(mesh_private_object_receiver_disconnect(receiver, 7).ok);
        ASSERT(receiver_no_payload_files(dir));
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 0);
        mesh_private_object_receiver_free(receiver);

        receiver = NULL;
        result = mesh_private_object_receiver_create(
            dir, f.target_secret, &receiver);
        ASSERT(result.ok);
        admission.reason = MESH_PRIVATE_OBJECT_ADMISSION_RESUME;
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 9,
            UINT64_MAX - f.offer.chunk_count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        memset(&emitted, 0, sizeof(emitted));
        result = mesh_private_object_receiver_drive(
            receiver, &admission, 9, 2000, receiver_emit,
            &emitted, &count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        ASSERT_EQ(count, 2);
        ASSERT_EQ(emitted.requests[0].chunk_index, 0);
        ASSERT_EQ(emitted.requests[0].chunk_request_id, UINT64_MAX - 2);
        ASSERT_EQ(emitted.requests[1].chunk_request_id, UINT64_MAX - 1);
        chunk.chunk_request_id = emitted.requests[0].chunk_request_id;
        chunk.chunk_index = 0;
        chunk.sealed = f.sealed[0];
        chunk.sealed_len = (uint32_t)f.sealed_len[0];
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 9, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        chunk.chunk_request_id = emitted.requests[1].chunk_request_id;
        chunk.chunk_index = 1;
        chunk.sealed = f.sealed[1];
        chunk.sealed_len = (uint32_t)f.sealed_len[1];
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 9, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_STAGED);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 0);
        struct mesh_private_object_cancel_v1 late_cancel = {.cancel_id = 7};
        memcpy(late_cancel.transfer_id, admission.transfer_id, 32);
        memcpy(late_cancel.offer_request_id, f.offer.request_id, 32);
        result = mesh_private_object_receiver_cancel(
            receiver, &late_cancel, 9, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 10, 300, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_STAGED);
        mesh_private_object_receiver_free(receiver);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static int receiver_capacity_and_cancel(void)
{
    int failures = 0;
    TEST_CASE("private receiver bounds active transfers and frees cancel slots") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "mesh_private_receiver", "cancel");
        struct receiver_fixture fixture;
        struct mesh_private_object_offer_v1 offers[5];
        struct mesh_private_object_admission admissions[5];
        uint8_t grant_nonces[5][32];
        for (uint8_t i = 0; i < 5; i++) {
            ASSERT(receiver_fixture_make(&fixture, (uint8_t)(i + 1u)));
            offers[i] = fixture.offer;
            memcpy(grant_nonces[i], fixture.grant_nonce, 32);
            ASSERT(receiver_admission_make(&offers[i], &admissions[i]));
        }
        struct mesh_private_object_receiver *receiver = NULL;
        struct zcl_result result = mesh_private_object_receiver_create(
            dir, fixture.target_secret, &receiver);
        ASSERT(result.ok);
        enum mesh_private_object_receiver_result outcome;
        for (uint8_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS;
             i++) {
            result = mesh_private_object_receiver_admit(
                receiver, &offers[i], &admissions[i], i + 1u, 100 + i,
                &outcome);
            ASSERT(result.ok);
            ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        }
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 4);
        result = mesh_private_object_receiver_admit(
            receiver, &offers[4], &admissions[4], 5, 105, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_BUSY);
        struct mesh_private_object_cancel_v1 cancel = {.cancel_id = 1};
        memcpy(cancel.transfer_id, admissions[0].transfer_id, 32);
        memcpy(cancel.offer_request_id, offers[0].request_id, 32);
        result = mesh_private_object_receiver_cancel(
            receiver, &cancel, 2, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
        cancel.offer_request_id[0] ^= 1u;
        result = mesh_private_object_receiver_cancel(
            receiver, &cancel, 1, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
        cancel.offer_request_id[0] ^= 1u;
        mesh_private_object_receiver_free(receiver);
        receiver = NULL;
        result = mesh_private_object_receiver_create(
            dir, fixture.target_secret, &receiver);
        ASSERT(result.ok);
        for (uint8_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS;
             i++) {
            result = mesh_private_object_receiver_admit(
                receiver, &offers[i], &admissions[i], i + 1u, 200 + i,
                &outcome);
            ASSERT(result.ok);
            ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        }
        result = mesh_private_object_receiver_cancel(
            receiver, &cancel, 1, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 3);
        result = mesh_private_object_receiver_admit(
            receiver, &offers[0], &admissions[0], 1, 200, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 3);
        result = mesh_private_object_receiver_admit(
            receiver, &offers[4], &admissions[4], 5, 105, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        mesh_private_object_receiver_free(receiver);
        receiver = NULL;
        result = mesh_private_object_receiver_create(
            dir, fixture.target_secret, &receiver);
        ASSERT(result.ok);
        result = mesh_private_object_receiver_admit(
            receiver, &offers[0], &admissions[0], 9, 300, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
        ASSERT_EQ(mesh_private_object_receiver_active(receiver), 0);

        struct mesh_private_object_offer_v1 reconnect = offers[0];
        reconnect.transcript_hash[0] ^= 1u;
        reconnect.connection_generation++;
        reconnect.issued_unix++;
        reconnect.expires_unix++;
        uint8_t reconnect_seed[32], ignored_secret[32];
        receiver_fill(reconnect_seed, 0xe3);
        ed25519_keypair(reconnect.source_online_pubkey, ignored_secret,
                        reconnect_seed);
        memset(ignored_secret, 0, sizeof(ignored_secret));
        ASSERT_EQ(mesh_private_object_offer_request_id_v1_derive(
                      &reconnect, grant_nonces[0], reconnect.request_id),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_sign(
                      &reconnect, reconnect_seed),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        struct mesh_private_object_admission reconnect_admission;
        ASSERT(receiver_admission_make(&reconnect, &reconnect_admission));
        ASSERT(memcmp(reconnect_admission.transfer_id,
                      admissions[0].transfer_id, 32) == 0);
        ASSERT(memcmp(reconnect.request_id, offers[0].request_id, 32) != 0);
        result = mesh_private_object_receiver_admit(
            receiver, &reconnect, &reconnect_admission, 10, 400, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
        struct receiver_emissions none = {0};
        size_t emitted_count = 99;
        result = mesh_private_object_receiver_drive(
            receiver, &reconnect_admission, 10, 6000, receiver_emit,
            &none, &emitted_count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
        ASSERT_EQ(emitted_count, 0);
        ASSERT_EQ(none.count, 0);
        mesh_private_object_receiver_free(receiver);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static int receiver_cancel_before_chunk(void)
{
    int failures = 0;
    TEST_CASE("private receiver cancellation wins an outstanding chunk race") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir),
                         "mesh_private_receiver", "cancel-race");
        struct receiver_fixture f;
        ASSERT(receiver_fixture_make(&f, 9));
        struct mesh_private_object_admission admission;
        ASSERT(receiver_admission_make(&f.offer, &admission));
        struct mesh_private_object_receiver *receiver = NULL;
        struct zcl_result result = mesh_private_object_receiver_create(
            dir, f.target_secret, &receiver);
        ASSERT(result.ok);
        enum mesh_private_object_receiver_result outcome;
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 31, 500, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        struct receiver_emissions emitted = {0};
        size_t count = 0;
        result = mesh_private_object_receiver_drive(
            receiver, &admission, 31, 5000, receiver_emit,
            &emitted, &count, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(count, 2);
        struct mesh_private_object_cancel_v1 cancel = {.cancel_id = 41};
        memcpy(cancel.transfer_id, admission.transfer_id, 32);
        memcpy(cancel.offer_request_id, f.offer.request_id, 32);
        result = mesh_private_object_receiver_cancel(
            receiver, &cancel, 31, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);

        struct mesh_private_object_chunk_v1 chunk = {
            .chunk_request_id = emitted.requests[0].chunk_request_id,
            .chunk_index = emitted.requests[0].chunk_index,
            .sealed = f.sealed[0],
            .sealed_len = (uint32_t)f.sealed_len[0],
        };
        memcpy(chunk.transfer_id, admission.transfer_id, 32);
        memcpy(chunk.offer_request_id, f.offer.request_id, 32);
        result = mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 31, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
        result = mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 31, 600, &outcome);
        ASSERT(result.ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
        mesh_private_object_receiver_free(receiver);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static bool receiver_no_payload_files(const char *path)
{
    struct platform_directory_transaction dir;
    struct platform_directory_names names = {0};
    platform_directory_transaction_init(&dir);
    bool ok = platform_directory_transaction_open(&dir, path) &&
        platform_directory_transaction_list_regular(&dir, &names);
    for (size_t i = 0; ok && i < names.count; i++) {
        const char *suffix = strrchr(names.items[i], '.');
        ok = suffix && strcmp(suffix, ".lock") == 0;
    }
    platform_directory_names_free(&names);
    platform_directory_transaction_close(&dir);
    return ok;
}

enum receiver_failure {
    RECEIVER_WRONG_CIPHERTEXT_ROOT,
    RECEIVER_WRONG_PLAINTEXT_ROOT,
    RECEIVER_OVERSIZED_CHUNK,
    RECEIVER_TRUNCATED_CHUNK,
    RECEIVER_TRUNCATED_STAGE,
    RECEIVER_SHUTDOWN,
};

static bool receiver_truncate_stage(
    const char *path, const uint8_t transfer_id[32])
{
    char leaf[sizeof("mpos-") + 64 + sizeof(".data") - 1];
    memcpy(leaf, "mpos-", 5);
    zcl_hex_encode(transfer_id, 32, leaf + 5);
    memcpy(leaf + 69, ".data", sizeof(".data"));
    struct platform_directory_transaction dir;
    struct platform_directory_child data;
    platform_directory_transaction_init(&dir);
    platform_directory_child_init(&data);
    bool ok = platform_directory_transaction_open(&dir, path) &&
        platform_directory_child_open(&dir, leaf, &data) &&
        platform_directory_child_truncate(&data, 0);
    platform_directory_child_close(&data);
    platform_directory_transaction_close(&dir);
    return ok;
}

static int receiver_transfer_failure(enum receiver_failure failure)
{
    int failures = 0;
    const char *cases[] = {
        [RECEIVER_WRONG_CIPHERTEXT_ROOT] = "private receiver discards a bad ciphertext root",
        [RECEIVER_WRONG_PLAINTEXT_ROOT] = "private receiver discards a bad plaintext root",
        [RECEIVER_OVERSIZED_CHUNK] = "private receiver discards an oversized chunk",
        [RECEIVER_TRUNCATED_CHUNK] = "private receiver discards a truncated chunk",
        [RECEIVER_TRUNCATED_STAGE] = "private receiver discards a truncated stage",
        [RECEIVER_SHUTDOWN] = "private receiver shutdown discards unfinished stages",
    };
    TEST_CASE(cases[failure]) {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "mesh_private_receiver", "discard");
        struct receiver_fixture f;
        ASSERT(receiver_fixture_make_with_root(
            &f, 10, failure == RECEIVER_WRONG_PLAINTEXT_ROOT));
        if (failure == RECEIVER_WRONG_CIPHERTEXT_ROOT) {
            f.offer.ciphertext_root[0] ^= 1u;
            ASSERT(receiver_fixture_derive_and_sign(&f));
        }
        struct mesh_private_object_admission admission;
        ASSERT(receiver_admission_make(&f.offer, &admission));
        struct mesh_private_object_receiver *receiver = NULL;
        ASSERT(mesh_private_object_receiver_create(
            dir, f.target_secret, &receiver).ok);
        enum mesh_private_object_receiver_result outcome;
        struct mesh_private_object_offer_v1 oversized = f.offer;
        oversized.object_size_bytes = MESH_PRIVATE_OBJECT_MAX_OBJECT_BYTES + 1;
        ASSERT(mesh_private_object_receiver_admit(
            receiver, &oversized, &admission, 31, 500, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
        oversized.object_size_bytes = UINT64_MAX;
        oversized.ciphertext_size_bytes = 0;
        oversized.chunk_count = UINT32_MAX;
        ASSERT(mesh_private_object_receiver_admit(
            receiver, &oversized, &admission, 31, 500, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
        ASSERT(mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 31, UINT64_MAX, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_EXHAUSTED);
        ASSERT(receiver_no_payload_files(dir));
        ASSERT(mesh_private_object_receiver_admit(
            receiver, &f.offer, &admission, 31, 500, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        struct receiver_emissions emitted = {0};
        size_t count = 0;
        ASSERT(mesh_private_object_receiver_drive(
            receiver, &admission, 31, 5000, receiver_emit,
            &emitted, &count, &outcome).ok);
        ASSERT_EQ(count, 2);
        struct mesh_private_object_chunk_v1 chunk = {
            .chunk_request_id = emitted.requests[0].chunk_request_id,
            .chunk_index = UINT32_MAX,
            .sealed = f.sealed[0],
            .sealed_len = (uint32_t)f.sealed_len[0],
        };
        memcpy(chunk.transfer_id, admission.transfer_id, 32);
        memcpy(chunk.offer_request_id, f.offer.request_id, 32);
        ASSERT(mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 31, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_CORRELATION);
        chunk.chunk_index = 0;
        ASSERT(mesh_private_object_receiver_chunk(
            receiver, &chunk, &admission, 31, &outcome).ok);
        ASSERT_EQ(outcome, MESH_PRIVATE_OBJECT_RECEIVER_OK);
        if (failure == RECEIVER_SHUTDOWN) {
            mesh_private_object_receiver_free(receiver);
            receiver = NULL;
        } else {
            chunk.chunk_request_id = emitted.requests[1].chunk_request_id;
            chunk.chunk_index = 1;
            chunk.sealed = f.sealed[1];
            chunk.sealed_len = (uint32_t)f.sealed_len[1];
            enum mesh_private_object_receiver_result expected =
                MESH_PRIVATE_OBJECT_RECEIVER_AUTH;
            if (failure == RECEIVER_OVERSIZED_CHUNK) {
                chunk.sealed_len = UINT32_MAX;
                expected = MESH_PRIVATE_OBJECT_RECEIVER_BINDING;
            }
            if (failure == RECEIVER_TRUNCATED_CHUNK) {
                chunk.sealed_len--;
                expected = MESH_PRIVATE_OBJECT_RECEIVER_BINDING;
            }
            if (failure == RECEIVER_TRUNCATED_STAGE) {
                ASSERT(receiver_truncate_stage(dir, admission.transfer_id));
                expected = MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT;
            }
            ASSERT(mesh_private_object_receiver_chunk(
                receiver, &chunk, &admission, 31, &outcome).ok);
            ASSERT_EQ(outcome, expected);
            ASSERT_EQ(mesh_private_object_receiver_active(receiver), 0);
        }
        ASSERT(receiver_no_payload_files(dir));
        mesh_private_object_receiver_free(receiver);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

struct receiver_grant_case {
    struct node_db ndb;
    struct db_service db;
    struct boot_svc_ctx svc;
    struct mesh_stream stream;
    struct mesh_drop_session session;
    struct mesh_drop_open open;
    struct db_mesh_pairing pairing;
    struct mesh_private_object_receiver *receiver;
};

static void receiver_grant_case_close(struct receiver_grant_case *c)
{
    mesh_private_object_receiver_free(c->receiver);
    c->receiver = NULL;
    db_service_stop(&c->db);
    zcl_cond_destroy(&c->db.queue_cond);
    zcl_mutex_destroy(&c->db.queue_mutex);
    if (c->ndb.open) node_db_close(&c->ndb);
}

static bool receiver_drop_grant_offer(struct receiver_grant_case *c,
                                      const struct receiver_fixture *fixture)
{
    c->open.offer = fixture->offer;
    memset(c->open.offer.grant_id, 0, 32);
    memset(c->open.sha256, 0xa7, 32);
    snprintf(c->open.name, sizeof(c->open.name), "hello.txt");
    uint8_t owner_master[32];
    memcpy(owner_master, c->open.offer.source_master_pubkey, 32);
    memcpy(c->open.offer.target_master_pubkey, owner_master, 32);
    sha3_256(c->open.offer.target_noise_static, 32,
             c->open.offer.network_genesis);
    c->open.offer.pairing_revocation_generation = 0;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (now < 120) return false;
    c->open.offer.issued_unix = (uint64_t)now - 1u;
    c->open.offer.expires_unix = (uint64_t)now + 59u;
    memcpy(c->pairing.network_genesis, c->open.offer.network_genesis, 32);
    memcpy(c->pairing.peer_master_pubkey, owner_master, 32);
    memcpy(c->pairing.peer_noise_pubkey, c->open.offer.source_noise_static, 32);
    c->pairing.auth_mode = MESH_PAIR_AUTH_OWNER_KEY;
    c->pairing.capability_mask = MESH_PAIRING_CAP_STATUS_READ |
        MESH_PAIRING_CAP_PRIVATE_OBJECT;
    c->pairing.delegation_sequence = 1;
    c->pairing.paired_at = now - 120;
    c->pairing.expires_at = now + 120;
    uint8_t wire[MESH_DROP_OPEN_MAX_BYTES];
    size_t wire_len = 0;
    return mesh_pairing_id_derive(
               c->pairing.network_genesis, owner_master,
               c->pairing.peer_noise_pubkey, c->pairing.pairing_id) &&
        zcl_hex_decode_lower(c->pairing.pairing_id,
                             c->open.offer.pairing_id, 32) &&
        mesh_drop_open_finalize(&c->open, fixture->online_seed, wire,
                                sizeof(wire), &wire_len);
}

static bool receiver_grant_case_open(struct receiver_grant_case *c,
    const char *dir, const char *name, const struct receiver_fixture *fixture)
{
    memset(c, 0, sizeof(*c));
    db_service_init(&c->db);
    if (!receiver_drop_grant_offer(c, fixture)) return false;
    char path[600];
    int wrote = snprintf(path, sizeof(path), "%s/%s.db", dir, name);
    bool ok = wrote > 0 && (size_t)wrote < sizeof(path) &&
        node_db_open(&c->ndb, path) && db_service_attach(&c->db, &c->ndb) &&
        db_service_start_test_worker(&c->db) &&
        db_mesh_pairing_insert(&c->ndb, &c->pairing) &&
        mesh_private_object_receiver_create(
            dir, fixture->target_secret, &c->receiver).ok;
    if (!ok) {
        receiver_grant_case_close(c);
        return false;
    }
    c->svc.runtime.db_service = &c->db;
    c->svc.datadir = dir;
    c->stream.id = 1;
    memcpy(c->stream.peer_static, c->open.offer.source_noise_static, 32);
    memcpy(c->stream.transcript_hash, c->open.offer.transcript_hash, 32);
    c->stream.connection_generation = c->open.offer.connection_generation;
    c->session.open = c->open;
    memcpy(c->session.target_master, c->open.offer.target_master_pubkey, 32);
    memcpy(c->session.target_noise, c->open.offer.target_noise_static, 32);
    memcpy(c->session.target_secret, fixture->target_secret, 32);
    c->session.receiver = c->receiver;
    return true;
}

/* raw-sql-ok:test-fixture -- read-only row count proves grant atomicity. */
static bool receiver_drop_grant_count(struct node_db *ndb, int64_t *count)
{
    sqlite3_stmt *st = NULL;
    *count = -1;
    if (sqlite3_prepare_v2(ndb->db,
            "SELECT count(*) FROM mesh_capability_grants", -1,
            &st, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_stmt_readonly(st) && sqlite3_step(st) == SQLITE_ROW;
    if (ok) *count = sqlite3_column_int64(st, 0);
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

static int receiver_drop_grant_admission(void)
{
    int failures = 0;
    TEST_CASE("drop grant admission persists only authorized offers") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "mesh_private_receiver", "grant");
        struct receiver_fixture fixture;
        ASSERT(receiver_fixture_make(&fixture, 12));
        struct receiver_grant_case c;
        ASSERT(receiver_grant_case_open(&c, dir, "valid", &fixture));
        int64_t count = -1;
        ASSERT(receiver_drop_grant_count(&c.ndb, &count));
        ASSERT_EQ(count, 0);
        ASSERT(boot_mesh_drop_test_grant_admit(
            &c.svc, &c.stream, &c.session));
        ASSERT_EQ(c.session.admission.reason,
                  MESH_PRIVATE_OBJECT_ADMISSION_NEW);
        ASSERT(receiver_drop_grant_count(&c.ndb, &count));
        ASSERT_EQ(count, 1);
        c.stream.id++;
        c.session.grant_saved = false;
        ASSERT(boot_mesh_drop_test_grant_admit(
            &c.svc, &c.stream, &c.session));
        ASSERT_EQ(c.session.admission.reason,
                  MESH_PRIVATE_OBJECT_ADMISSION_RESUME);
        ASSERT(receiver_drop_grant_count(&c.ndb, &count));
        ASSERT_EQ(count, 1);
        receiver_grant_case_close(&c);

        ASSERT(receiver_grant_case_open(&c, dir, "rejected", &fixture));
        c.open.offer.signature[0] ^= 1u;
        c.session.open = c.open;
        ASSERT(!boot_mesh_drop_test_grant_admit(
            &c.svc, &c.stream, &c.session));
        ASSERT(receiver_drop_grant_count(&c.ndb, &count));
        ASSERT_EQ(count, 0);
        receiver_grant_case_close(&c);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static int receiver_drop_protocol(void)
{
    int failures = 0;
    TEST_CASE("drop offer binds digest, safe name, size, grant, and signature") {
        struct receiver_fixture fixture;
        ASSERT(receiver_fixture_make(&fixture, 11));
        struct mesh_drop_open open = {0};
        open.offer = fixture.offer;
        memset(open.offer.grant_id, 0, 32);
        memset(open.sha256, 0xa7, 32);
        snprintf(open.name, sizeof(open.name), "hello.txt");
        uint8_t wire[MESH_DROP_OPEN_MAX_BYTES];
        size_t wire_len = 0;
        ASSERT(mesh_drop_open_finalize(&open, fixture.online_seed, wire,
                                       sizeof(wire), &wire_len));
        struct mesh_drop_open decoded;
        ASSERT(mesh_drop_open_decode(&decoded, wire, wire_len));
        ASSERT_STR_EQ(decoded.name, "hello.txt");
        ASSERT(memcmp(decoded.sha256, open.sha256, 32) == 0);
        ASSERT(memcmp(decoded.offer.ciphertext_root,
                      fixture.offer.ciphertext_root, 32) == 0);
        struct db_mesh_capability_grant grant;
        ASSERT(mesh_drop_grant_from_open(&decoded, &grant));
        uint8_t grant_id[32];
        ASSERT(zcl_hex_decode_lower(grant.grant_id, grant_id, 32));
        ASSERT(memcmp(grant_id, decoded.offer.grant_id, 32) == 0);

        uint8_t corrupted[MESH_DROP_OPEN_MAX_BYTES];
        memcpy(corrupted, wire, wire_len);
        corrupted[10] ^= 1u;
        ASSERT(!mesh_drop_open_decode(&decoded, corrupted, wire_len));
        struct mesh_drop_open invalid = open;
        snprintf(invalid.name, sizeof(invalid.name), "../evil");
        ASSERT(!mesh_drop_name_valid(invalid.name));
        ASSERT(!mesh_drop_open_finalize(&invalid, fixture.online_seed, wire,
                                        sizeof(wire), &wire_len));
        snprintf(invalid.name, sizeof(invalid.name), "CON");
        ASSERT(!mesh_drop_name_valid(invalid.name));
        ASSERT(!mesh_drop_name_valid("CON.txt"));
        ASSERT(!mesh_drop_name_valid("nul.bin"));
        ASSERT(!mesh_drop_name_valid("COM1.log"));
        ASSERT(mesh_drop_name_valid("console.txt"));
        ASSERT(mesh_drop_name_valid("COM10.txt"));
        invalid = open;
        invalid.offer.object_size_bytes = MESH_DROP_MAX_OBJECT_BYTES + 1u;
        ASSERT(!mesh_drop_open_finalize(&invalid, fixture.online_seed, wire,
                                        sizeof(wire), &wire_len));
    } TEST_END
    return failures;
}

int test_mesh_private_object_receiver(void)
{
    return receiver_order_and_disconnect() + receiver_capacity_and_cancel() +
           receiver_cancel_before_chunk() + receiver_drop_protocol() +
           receiver_drop_grant_admission() +
           receiver_transfer_failure(RECEIVER_WRONG_CIPHERTEXT_ROOT) +
           receiver_transfer_failure(RECEIVER_WRONG_PLAINTEXT_ROOT) +
           receiver_transfer_failure(RECEIVER_OVERSIZED_CHUNK) +
           receiver_transfer_failure(RECEIVER_TRUNCATED_CHUNK) +
           receiver_transfer_failure(RECEIVER_TRUNCATED_STAGE) +
           receiver_transfer_failure(RECEIVER_SHUTDOWN);
}
