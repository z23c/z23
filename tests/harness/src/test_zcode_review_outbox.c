/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verify durable signed review outbox recovery and refusal. */
#include "test/test_core.h"
#include "../../../engine/composition/src/boot_zcode_review_outbox.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "models/database.h"
#include "vcs/package_store.h"
#include "vcs/zcode_work_review_output.h"
#include <stdio.h>
#include <string.h>
static bool outbox_fixture(struct vcs_package_store *store,
    struct boot_review_outbox_item *item, const uint8_t *findings, size_t findings_len,
    uint8_t verdict, uint64_t request_id, uint64_t max_output,
    int64_t admission_deadline, int64_t finished)
{
    uint8_t seed[32], requester_secret[32], requester_key[32], worker_secret[32], worker_key[32];
    memset(seed, 1, sizeof(seed)); ed25519_keypair(requester_key, requester_secret, seed);
    memset(seed, 2, sizeof(seed)); ed25519_keypair(worker_key, worker_secret, seed);
    memset(item, 0, sizeof(*item)); struct vcs_zcode_work_request_v1 *q = &item->request;
    q->request_id = request_id; q->work_kind = VCS_ZCODE_WORK_REVIEW;
    q->target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
    q->max_cpu_seconds = 60; q->max_memory_bytes = 1024 * 1024;
    q->max_output_bytes = max_output; q->deadline_unix = 1100;
    memset(q->task_root, 3, 32); memset(q->candidate_root, 4, 32);
    memset(q->action_root, 5, 32); memset(q->input_root, 6, 32);
    memset(q->context_root, 7, 32); memset(q->proof_policy_root, 8, 32);
    memset(q->toolchain_capsule_root, 9, 32);
    if (!vcs_zcode_work_request_seal(q, requester_secret, requester_key)) return false;
    struct vcs_zcode_work_admission_v1 *a = &item->admission;
    a->request_id = q->request_id; memcpy(a->requester_pubkey, q->requester_pubkey, 32);
    memcpy(a->action_root, q->action_root, 32); a->lease_generation = 1;
    a->deadline_unix = admission_deadline; a->slot = 1; a->disposition = VCS_ZCODE_WORK_ADMISSION_GRANTED;
    if (!vcs_zcode_work_admission_seal(a, worker_secret, worker_key)) return false;
    struct vcs_zcode_review_v1 review = {.schema_version = VCS_ZCODE_DEV_VERSION,
        .verdict = verdict, .sequence = 1, .created_unix = 1001};
    memcpy(review.task_root, q->task_root, 32); memcpy(review.candidate_root, q->candidate_root, 32);
    memcpy(review.proof_policy_root, q->proof_policy_root, 32); memset(review.proof_set_root, 10, 32);
    memcpy(review.reviewer_pubkey, worker_key, 32); sha3_256(findings, findings_len, review.findings_root);
    uint8_t review_root[32];
    if (vcs_zcode_review_root(&review, review_root) != VCS_ZCODE_DEV_OK ||
        !vcs_zcode_work_review_output_put(store, q->action_root, &review, findings,
            findings_len, item->result.carrier_root)) return false;
    struct vcs_zcode_work_result_v1 *r = &item->result.result;
    r->request_id = q->request_id; memcpy(r->task_root, q->task_root, 32);
    memcpy(r->candidate_root, q->candidate_root, 32); memcpy(r->action_root, q->action_root, 32);
    memcpy(r->output_root, review_root, 32);
    struct vcs_zcode_work_receipt_v1 *w = &r->receipt;
    w->schema_version = VCS_ZCODE_DEV_VERSION; memcpy(w->task_root, q->task_root, 32);
    memcpy(w->candidate_root, q->candidate_root, 32); memcpy(w->action_root, q->action_root, 32);
    memcpy(w->input_root, q->input_root, 32); memcpy(w->output_root, review_root, 32);
    memcpy(w->proof_policy_root, q->proof_policy_root, 32);
    memcpy(w->toolchain_capsule_root, q->toolchain_capsule_root, 32);
    memcpy(w->evidence_root, review.proof_set_root, 32); memset(w->confinement_root, 11, 32);
    w->work_kind = VCS_ZCODE_WORK_REVIEW; w->status = VCS_ZCODE_WORK_PASS;
    w->started_unix = 1000; w->finished_unix = finished;
    return vcs_zcode_work_review_lease_id(q, a, worker_key, w->lease_id) &&
        vcs_zcode_work_receipt_seal(w, worker_secret, worker_key) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_review_result_seal(q, &item->result, worker_secret, worker_key);
}
int test_zcode_review_outbox(void)
{
    int failures = 0; struct node_db db = {0}; struct vcs_package_store *store = NULL;
    char dir[256] = "", dir2[256] = "", path[320];
    TEST("review outbox persists signed bytes and refuses conflicting decisions") {
        test_make_tmpdir(dir, sizeof(dir), "review_outbox", "restart");
        ASSERT(dir[0] && snprintf(path, sizeof(path), "%s/node.db", dir) > 0);
        ASSERT(node_db_open(&db, path)); store = vcs_package_store_open(dir, 64u * 1024u * 1024u);
        ASSERT(store);
        static const uint8_t findings[] = "checked"; struct boot_review_outbox_item in, saved, restored;
        ASSERT(outbox_fixture(store, &in, findings, sizeof(findings) - 1u, VCS_ZCODE_REVIEW_APPROVE, 123, 8192, 1090, 1001));
        unsigned slot = 99;
        ASSERT_EQ(boot_review_outbox_save(&db, store, &in, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_OK);
        ASSERT_EQ(slot, 0); node_db_close(&db); vcs_package_store_close(store); store = NULL;
        ASSERT(node_db_open(&db, path));
        test_make_tmpdir(dir2, sizeof(dir2), "review_outbox", "restored_store");
        ASSERT(dir2[0]); store = vcs_package_store_open(dir2, 64u * 1024u * 1024u); ASSERT(store);
        ASSERT_EQ(boot_review_outbox_load(&db, store, slot, &restored), BOOT_REVIEW_OUTBOX_OK);
        ASSERT(!memcmp(restored.result.signature, in.result.signature, 64));
        ASSERT(!memcmp(restored.request.signature, in.request.signature, 64));
        ASSERT(!memcmp(restored.admission.signature, in.admission.signature, 64));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &in, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_OK);
        uint8_t request_root[32];
        ASSERT(vcs_zcode_work_review_request_root(&in.request, request_root));
        ASSERT_EQ(boot_review_outbox_lookup(&db, store, request_root, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_OK);
        ASSERT(!memcmp(saved.result.signature, in.result.signature, 64));
        ASSERT_EQ(boot_review_outbox_lookup(&db, store, request_root, VCS_ZCODE_REVIEW_REJECT,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_CONFLICT);
        static const uint8_t changed[] = "different"; struct boot_review_outbox_item conflict;
        ASSERT(outbox_fixture(store, &conflict, changed, sizeof(changed) - 1u, VCS_ZCODE_REVIEW_REJECT, 123, 8192, 1090, 1001));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &conflict, VCS_ZCODE_REVIEW_REJECT,
            changed, sizeof(changed) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_CONFLICT);
        conflict.result.signature[0] ^= 1;
        ASSERT_EQ(boot_review_outbox_save(&db, store, &conflict, VCS_ZCODE_REVIEW_REJECT,
            changed, sizeof(changed) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_INVALID);
        struct boot_review_outbox_item boundary;
        const uint64_t exact = VCS_ZCODE_REVIEW_WIRE_BYTES + sizeof(findings) - 1u;
        ASSERT(outbox_fixture(store, &boundary, findings, sizeof(findings) - 1u,
            VCS_ZCODE_REVIEW_APPROVE, 125, exact, 1090, 1089));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &boundary, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_OK);
        ASSERT(outbox_fixture(store, &boundary, findings, sizeof(findings) - 1u,
            VCS_ZCODE_REVIEW_APPROVE, 126, exact - 1u, 1090, 1089));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &boundary, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_INVALID);
        ASSERT(outbox_fixture(store, &boundary, findings, sizeof(findings) - 1u,
            VCS_ZCODE_REVIEW_APPROVE, 127, exact, 1090, 1090));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &boundary, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_INVALID);
        ASSERT(outbox_fixture(store, &boundary, findings, sizeof(findings) - 1u,
            VCS_ZCODE_REVIEW_APPROVE, 128, exact, 1100, 1100));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &boundary, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_INVALID);
        uint8_t wire[8192]; size_t len = 0; bool present = false;
        ASSERT(node_db_state_read(&db, "zcode.review.outbox.v1.00", wire, sizeof(wire), &len, &present) && present);
        for (unsigned j = 1; j < BOOT_REVIEW_OUTBOX_SLOTS; j++) {
            char key[48]; ASSERT(snprintf(key, sizeof(key), "zcode.review.outbox.v1.%02u", j) > 0);
            ASSERT(node_db_state_set(&db, key, wire, len));
        }
        struct boot_review_outbox_item other;
        ASSERT(outbox_fixture(store, &other, findings, sizeof(findings) - 1u, VCS_ZCODE_REVIEW_APPROVE, 124, 8192, 1090, 1001));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &other, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_FULL);
        ASSERT(node_db_state_set(&db, "zcode.review.outbox.v1.63", "bad", 3));
        ASSERT_EQ(boot_review_outbox_save(&db, store, &other, VCS_ZCODE_REVIEW_APPROVE,
            findings, sizeof(findings) - 1u, &slot, &saved), BOOT_REVIEW_OUTBOX_INVALID);
        PASS();
    } _test_next:;
    if (store) vcs_package_store_close(store);
    if (db.open) node_db_close(&db);
    if (dir[0]) test_rm_rf(dir);
    if (dir2[0]) test_rm_rf(dir2);
    return failures;
}
