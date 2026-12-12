/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_vcs_devloop — the dev-loop <-> ZVCS auto-anchor glue
 * (contexts/commons/modules/vcs/src/vcs_devloop.c), the function tools/dev/devloop_cycle.c:
 * finish_cycle() calls on every "passed" verdict.
 *
 * Coverage:
 *   1. hex32_decode: valid decode + NULL/short-length/non-hex rejection.
 *   2. a finish_cycle-shaped anchor call (verdict struct + generation hex +
 *      repo root) lands a commit whose verdict fields and generation
 *      binding round-trip exactly, including the "generation unknown"
 *      (e.g. a docs-only "check" cycle) all-zero case.
 *   3. fail-open: a repo whose .zvcs/ cannot be created (a regular file
 *      occupies that path) returns VCS_DEVLOOP_ANCHOR_ERROR with a message,
 *      never crashes.
 *   4. sealed-path refusal: editing a sealed file surfaces
 *      VCS_DEVLOOP_ANCHOR_REFUSED without crashing, and does not advance
 *      HEAD (nothing commits for that cycle).
 *   5. the FIPS 205 SLH-DSA-SHAKE-192s signed accepted-work receipt
 *      (zcode_accepted_work_pq_sign/verify/binds_result): the canonical wire,
 *      fail-closed sign and verify, buffer disjointness, exact binding.
 *
 * All work happens under ./test-tmp/ (project no-/tmp convention). */

#include "test/test_core.h"

#include "command/native_command.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "devloop.h"
#include "json/json.h"
#include "models/database.h"
#include "platform/private_file.h"
#include "services/zcode_lane_service.h"
#include "vcs/vcs.h"
#include "vcs/vcs_devloop.h"
#include "vcs/vcs_index.h"
#include "vcs/vcs_object.h"
#include "vcs/package_deps.h"
#include "vcs/package_manifest.h"
#include "vcs/package_mapping.h"
#include "vcs/package_recipe.h"
#include "vcs/source_bundle.h"
#include "vcs/zcode_accepted_work.h"
#include "vcs/zcode_accepted_work_bundle.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_lane.h"
#include "vcs/zcode_task_authority.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define VD_CHECK(name, expr) do {                                       \
    if (expr) { printf("  vcs_devloop: %s... OK\n", (name)); }          \
    else { printf("  vcs_devloop: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* Write content to <dir>/<rel>, creating parent dirs. */
static bool vd_write(const char *dir, const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    for (char *p = full + strlen(dir) + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            /* 0700: the object store verifies its own directories are
             * owner-only, so a fixture that pre-creates .zvcs at the
             * ordinary 0755 makes vcs_open refuse the repo outright. */
            mkdir(full, 0700);
            *p = '/';
        }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    size_t n = content ? strlen(content) : 0;
    if (n) fwrite(content, 1, n, f);
    fclose(f);
    return true;
}

/* Deterministic 64-hex-char string derived from `seed` (avoids hand-counted
 * hex literals). */
static void make_hex64(char out[65], uint8_t seed)
{
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", (uint8_t)(seed + i));
    out[64] = 0;
}

static void vd_root(uint8_t out[32], uint8_t seed)
{
    for (size_t i = 0; i < 32; i++) out[i] = (uint8_t)(seed + i);
}

struct vd_accepted_fixture {
    struct vcs_zcode_accepted_work_v1 accepted;
    uint8_t signer_secret[32];
    uint8_t signer_pubkey[32];
};

static bool vd_put_object(const char *dir, const uint8_t root[32],
                          const uint8_t *wire, size_t len)
{
    return vcs_object_put_addressed(dir, root, wire, len);
}

static bool vd_poison_object(const char *dir, const uint8_t root[32])
{
    char hex[65], path[4096];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s",
                     dir, hex, hex + 2);
    const uint8_t poison[] = "interrupted-mapping-write";
    return n > 0 && (size_t)n < sizeof(path) && unlink(path) == 0 &&
        vcs_object_put_addressed(dir, root, poison, sizeof(poison));
}

static bool vd_replay_tree(const char *source, const char *receiver,
                           uint8_t root[32], uint8_t hash[32])
{
    static const uint8_t bytes[] = "shared source\n";
    uint8_t stored[32], *wire = NULL;
    size_t len = 0;
    struct vcs_manifest tree;
    vcs_manifest_init(&tree);
    bool ok = vcs_object_store_init(source) && vcs_object_store_init(receiver) &&
        vcs_object_put(source, bytes, sizeof(bytes) - 1u, VCS_TAG_BLOB, hash) &&
        vcs_object_put(receiver, bytes, sizeof(bytes) - 1u, VCS_TAG_BLOB, stored) &&
        memcmp(hash, stored, 32) == 0 &&
        vcs_manifest_add(&tree, "a.c", 0100644u, sizeof(bytes) - 1u, hash) &&
        vcs_manifest_add(&tree, "b.c", 0100644u, sizeof(bytes) - 1u, hash) &&
        vcs_manifest_tree_hash(&tree, root) &&
        vcs_manifest_serialize(&tree, &wire, &len) &&
        vd_put_object(source, root, wire, len);
    free(wire);
    vcs_manifest_free(&tree);
    return ok;
}

#if !defined(_WIN32)
static int vd_block_reused_shard(const char *receiver, const uint8_t root[32],
                                 const uint8_t hash[32], const uint8_t *wire, size_t len,
                                 const struct vcs_source_bundle_sharded *bundle)
{
    int failures = 0;
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%02x",
                     receiver, (unsigned)hash[0]);
    /* Keep the object accessible but refuse the directory's flush handle. */
    bool blocked = n > 0 && (size_t)n < sizeof(path) && chmod(path, 0300) == 0;
    VD_CHECK("source replay: blocked shard prevents manifest publication",
             blocked && vcs_object_has(receiver, hash) &&
             vcs_source_bundle_import(wire, len, root, receiver, NULL) ==
                 VCS_SOURCE_BUNDLE_ERR_STORE && !vcs_object_has(receiver, root));
    VD_CHECK("source replay: sharded retry cannot bypass the same barrier",
             blocked && vcs_source_bundle_sharded_import(bundle, root, receiver, NULL) ==
                 VCS_SOURCE_BUNDLE_ERR_STORE && !vcs_object_has(receiver, root));
    VD_CHECK("source replay: restore shard permissions", blocked && chmod(path, 0700) == 0);
    return failures;
}
#endif

static int vd_source_replay(const char *source, const char *receiver)
{
    int failures = 0;
    uint8_t root[32], hash[32], *wire = NULL;
    size_t len = 0;
    struct vcs_source_bundle_sharded bundle = {0};
    bool ready = vd_replay_tree(source, receiver, root, hash) &&
        vcs_source_bundle_create(source, root, &wire, &len, NULL) == VCS_SOURCE_BUNDLE_OK &&
        vcs_source_bundle_sharded_create(source, root, &bundle) == VCS_SOURCE_BUNDLE_OK;
    VD_CHECK("source replay: two paths share one verified object", ready);
    if (ready) {
#if !defined(_WIN32)
        failures += vd_block_reused_shard(receiver, root, hash, wire, len, &bundle);
#endif
        struct vcs_source_bundle_metrics m;
        VD_CHECK("source replay: retry publishes the tree after the barrier",
                 vcs_source_bundle_import(wire, len, root, receiver, &m) ==
                     VCS_SOURCE_BUNDLE_OK && !m.manifest_reused && m.reused_blobs == 2);
        /* Three store parents, one blob shard and its parent, two tree barriers. */
        unsigned long before = platform_private_flush_events();
        VD_CHECK("source replay: one barrier per touched directory in sharded import",
                 vcs_source_bundle_sharded_import(&bundle, root, receiver, &m) ==
                     VCS_SOURCE_BUNDLE_OK && m.manifest_reused && m.reused_blobs == 2 &&
                 platform_private_flush_events() - before == 7);
        before = platform_private_flush_events();
        VD_CHECK("source replay: compressed import shares the same barriers",
                 vcs_source_bundle_import(wire, len, root, receiver, NULL) ==
                     VCS_SOURCE_BUNDLE_OK && platform_private_flush_events() - before == 7);
    }
    free(wire);
    vcs_source_bundle_sharded_free(&bundle);
    return failures;
}

static int vd_test_accepted_bundle_retry(
    const char *consumer, const struct vd_accepted_fixture *fixture,
    const uint8_t source_root[32], const uint8_t *wire, size_t wire_len,
    int64_t accepted_now)
{
    int failures = 0;
    struct vcs_zcode_accepted_work_v1 imported, resolved;
    uint32_t objects = 0, receipts = 0;
    VD_CHECK("publication: interrupted consumer authority object is poisoned",
             vd_poison_object(
                 consumer, fixture->accepted.accepted_work_root));
    VD_CHECK("publication: exact accepted bundle retry repairs consumer CAS",
             wire &&
             vcs_zcode_accepted_work_bundle_import(
                 consumer, fixture->accepted.accepted_work_root,
                 source_root, wire, wire_len,
                 &imported, &objects, &receipts) ==
                 VCS_ZCODE_ACCEPTED_WORK_BUNDLE_OK &&
             objects >= 9 && receipts == 2 &&
             memcmp(imported.expected_signer,
                    fixture->signer_pubkey, 32) == 0);
    VD_CHECK("publication: repaired authority resolves at original root",
             vcs_zcode_accepted_work_resolve(
                 consumer, fixture->accepted.accepted_work_root,
                 accepted_now, &resolved));
    return failures;
}

static int vd_test_accepted_candidate_commit_retry(
    const char *authority, const char *candidate,
    const struct vd_accepted_fixture *fixture,
    const uint8_t source_root[32], int64_t accepted_now,
    const struct vcs_devloop_accepted_candidate_result *first)
{
    int failures = 0;
    VD_CHECK("publication: interrupted detached commit is poisoned",
             vd_poison_object(authority, first->vcs_commit_root));
    VD_CHECK("publication: logged detached job is poisoned for commit retry",
             vd_poison_object(authority, first->publication_job_root));
    struct vcs_devloop_accepted_candidate_result retried = {0};
    vcs_devloop_publication_bind_accepted_candidate(
        authority, candidate, fixture->accepted.accepted_work_root,
        source_root, accepted_now, &retried);
    VD_CHECK("publication: exact detached commit retry preserves job",
             retried.ok &&
             memcmp(retried.vcs_commit_root,
                    first->vcs_commit_root, 32) == 0 &&
             memcmp(retried.publication_job_root,
                    first->publication_job_root, 32) == 0);
    uint8_t *commit_wire = NULL;
    size_t commit_wire_len = 0;
    VD_CHECK("publication: exact detached commit CAS reloads after retry",
             retried.ok && vcs_object_get(
                 authority, first->vcs_commit_root, VCS_TAG_COMMIT,
                 &commit_wire, &commit_wire_len) == 0 &&
             commit_wire_len > 0);
    free(commit_wire);
    return failures;
}

static int vd_test_accepted_candidate_progress_retry(
    const char *authority, const char *candidate,
    const struct vd_accepted_fixture *fixture,
    const uint8_t source_root[32], int64_t accepted_now,
    const struct vcs_devloop_accepted_candidate_result *first)
{
    int failures = 0;
    VD_CHECK("publication: logged accepted progress is malformed",
             vd_poison_object(authority, first->publication_progress_root));
    struct vcs_devloop_publication_receipt invalid;
    VD_CHECK("publication: malformed accepted progress refuses reload",
             !vcs_devloop_publication_receipt_load(
                 authority, first->publication_progress_root, &invalid));
    struct vcs_devloop_accepted_candidate_result retried = {0};
    vcs_devloop_publication_bind_accepted_candidate(
        authority, candidate, fixture->accepted.accepted_work_root,
        source_root, accepted_now, &retried);
    VD_CHECK("publication: exact malformed progress retry reuses job",
             retried.ok && retried.reused &&
             memcmp(retried.publication_job_root,
                    first->publication_job_root, 32) == 0);
    struct vcs_devloop_publication_receipt repaired;
    VD_CHECK("publication: accepted progress reloads at original root",
             retried.ok &&
             memcmp(retried.publication_progress_root,
                    first->publication_progress_root, 32) == 0 &&
             vcs_devloop_publication_receipt_load(
                 authority, first->publication_progress_root, &repaired) &&
             repaired.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_ACCEPTED_LANE_BOUND);
    return failures;
}

static int vd_test_source_capture_retry(
    const char *candidate, const uint8_t source_root[32])
{
    int failures = 0;
    char store[512];
    test_make_tmpdir(store, sizeof(store),
                     "vcs_devloop", "source-capture-retry");
    uint8_t captured[32];
    struct vcs_manifest manifest = {0};
    bool staged = vcs_tree_capture_into(candidate, store, captured) == VCS_OK &&
        memcmp(captured, source_root, 32) == 0 &&
        vcs_tree_load(store, source_root, &manifest);
    VD_CHECK("publication: source capture stages in independent CAS",
             staged && manifest.count > 0);
    if (!staged) { test_rm_rf(store); return failures; }
    if (manifest.count == 0) {
        vcs_manifest_free(&manifest);
        test_rm_rf(store);
        return failures;
    }
    uint8_t blob_root[32];
    memcpy(blob_root, manifest.entries[0].blob, 32);
    vcs_manifest_free(&manifest);
    VD_CHECK("publication: interrupted source blob is poisoned",
             vd_poison_object(store, blob_root));
    VD_CHECK("publication: exact source blob capture retry preserves root",
             vcs_tree_capture_into(candidate, store, captured) == VCS_OK &&
             memcmp(captured, source_root, 32) == 0);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    VD_CHECK("publication: source blob reloads at exact CAS root",
             vcs_object_get(store, blob_root, VCS_TAG_BLOB,
                            &wire, &wire_len) == 0);
    free(wire);
    VD_CHECK("publication: interrupted source manifest is poisoned",
             vd_poison_object(store, source_root));
    VD_CHECK("publication: exact source manifest capture retry preserves root",
             vcs_tree_capture_into(candidate, store, captured) == VCS_OK &&
             memcmp(captured, source_root, 32) == 0);
    bool reloaded = vcs_tree_load(store, source_root, &manifest);
    VD_CHECK("publication: source manifest reloads at exact CAS root",
             reloaded);
    if (reloaded)
        vcs_manifest_free(&manifest);
    test_rm_rf(store);
    return failures;
}

static int vd_test_accepted_candidate_proof_retry(
    const char *authority, const char *candidate,
    const struct vd_accepted_fixture *fixture,
    const uint8_t source_root[32], int64_t accepted_now,
    const struct vcs_devloop_accepted_candidate_result *first)
{
    int failures = 0;
    VD_CHECK("publication: interrupted accepted proof is poisoned",
             vd_poison_object(authority, first->proof_receipt_root));
    VD_CHECK("publication: logged accepted job is poisoned for exact retry",
             vd_poison_object(authority, first->publication_job_root));
    struct vcs_devloop_accepted_candidate_result retried = {0};
    vcs_devloop_publication_bind_accepted_candidate(
        authority, candidate, fixture->accepted.accepted_work_root,
        source_root, accepted_now, &retried);
    VD_CHECK("publication: exact accepted proof retry preserves job",
             retried.ok &&
             memcmp(retried.proof_receipt_root,
                    first->proof_receipt_root, 32) == 0 &&
             memcmp(retried.publication_job_root,
                    first->publication_job_root, 32) == 0);
    uint8_t *proof_wire = NULL;
    size_t proof_wire_len = 0;
    VD_CHECK("publication: exact accepted proof CAS reloads after retry",
             retried.ok && vcs_object_get(
                 authority, first->proof_receipt_root, VCS_TAG_DEV_PROOF,
                 &proof_wire, &proof_wire_len) == 0 && proof_wire_len > 0);
    free(proof_wire);
    return failures;
}

static int vd_test_accepted_candidate_job_retry(
    const char *authority, const struct vcs_source_bundle_sharded *source,
    const struct vd_accepted_fixture *fixture,
    const uint8_t source_root[32], int64_t accepted_now)
{
    int failures = 0;
    char candidate[512];
    test_make_tmpdir(candidate, sizeof(candidate),
                     "vcs_devloop", "accepted-job-retry");
    bool staged = vcs_tree_materialize(
        authority, source_root, candidate,
        VCS_PACKAGE_MAX_TOTAL_BYTES, 0) == VCS_OK &&
        vcs_source_bundle_sharded_import(
            source, source_root, candidate, NULL) == VCS_SOURCE_BUNDLE_OK;
    VD_CHECK("publication: detached accepted candidate source stages", staged);
    struct vcs_devloop_accepted_candidate_result first = {0}, retried = {0};
    if (staged)
        vcs_devloop_publication_bind_accepted_candidate(
            authority, candidate, fixture->accepted.accepted_work_root,
            source_root, accepted_now, &first);
    VD_CHECK("publication: detached accepted job is durably queued",
             first.ok && !first.reused &&
             vcs_object_has(authority, first.publication_job_root));
    VD_CHECK("publication: interrupted accepted job is poisoned",
             first.ok && vd_poison_object(
                 authority, first.publication_job_root));
    if (first.ok)
        vcs_devloop_publication_bind_accepted_candidate(
            authority, candidate, fixture->accepted.accepted_work_root,
            source_root, accepted_now, &retried);
    VD_CHECK("publication: exact accepted job retry repairs CAS",
             retried.ok &&
             memcmp(retried.publication_job_root,
                    first.publication_job_root, 32) == 0 &&
             memcmp(retried.publication_progress_root,
                    first.publication_progress_root, 32) == 0);
    struct vcs_devloop_publication_job loaded;
    VD_CHECK("publication: repaired accepted job reloads by exact root",
             retried.ok && vcs_devloop_publication_job_load(
                 authority, first.publication_job_root, &loaded));
    if (retried.ok)
        failures += vd_test_accepted_candidate_proof_retry(
            authority, candidate, fixture, source_root, accepted_now,
            &first);
    if (retried.ok)
        failures += vd_test_accepted_candidate_commit_retry(
            authority, candidate, fixture, source_root, accepted_now,
            &first);
    if (retried.ok)
        failures += vd_test_accepted_candidate_progress_retry(
            authority, candidate, fixture, source_root, accepted_now,
            &first);
    if (staged)
        failures += vd_test_source_capture_retry(candidate, source_root);
    test_rm_rf(candidate);
    return failures;
}

static int vd_test_blob_map_retry(
    const char *dir, const uint8_t source_root[32],
    const uint8_t lane_root[32], const uint8_t expected_set_root[32],
    const struct vcs_package_mapping_set *set)
{
    int failures = 0;
    if (set->count == 0) {
        VD_CHECK("publication: blob mapping exists for retry", false);
        return failures;
    }
    uint8_t blob_map_root[32], repair_set_root[32] = {0};
    uint8_t *original_map = NULL, *repaired_map = NULL;
    size_t original_len = 0, repaired_len = 0;
    struct vcs_package_mapping_metrics repaired_metrics = {0};
    memcpy(blob_map_root, set->entries[0].mapping_root, 32);
    VD_CHECK("publication: blob mapping loads before interruption",
             vcs_object_get(dir, blob_map_root, VCS_TAG_PACKAGE_BLOB_MAP,
                            &original_map, &original_len) == 0);
    VD_CHECK("publication: interrupted blob mapping is seeded",
             vd_poison_object(dir, blob_map_root));
    VD_CHECK("publication: blob mapping retry rebuilds from source",
             vcs_package_mapping_set_build(
                 dir, source_root, lane_root,
                 &repaired_metrics, repair_set_root));
    VD_CHECK("publication: blob mapping retry preserves set root",
             memcmp(repair_set_root, expected_set_root, 32) == 0);
    VD_CHECK("publication: blob mapping retry records a miss",
             repaired_metrics.blob_misses == 1 &&
             repaired_metrics.bytes_scanned > 0);
    VD_CHECK("publication: blob mapping retry restores exact bytes",
             vcs_object_get(dir, blob_map_root, VCS_TAG_PACKAGE_BLOB_MAP,
                            &repaired_map, &repaired_len) == 0 &&
             repaired_len == original_len && original_map &&
             memcmp(repaired_map, original_map, original_len) == 0);
    free(repaired_map);
    free(original_map);
    return failures;
}

static int vd_test_publication_receipt_retry(
    const char *dir, const uint8_t job_root[32],
    const uint8_t expected_receipt_root[32])
{
    int failures = 0;
    uint8_t *original = NULL, *restored = NULL;
    size_t original_len = 0, restored_len = 0;
    uint8_t retry_root[32] = {0}, loaded_root[32] = {0};
    struct vcs_devloop_publication_receipt loaded;
    bool reused = true;
    VD_CHECK("publication: receipt bytes load before interruption",
             vcs_object_get(dir, expected_receipt_root,
                            VCS_TAG_PUBLICATION_RECEIPT,
                            &original, &original_len) == 0);
    VD_CHECK("publication: interrupted receipt is seeded",
             vd_poison_object(dir, expected_receipt_root));
    VD_CHECK("publication: interrupted waiting phase retries",
             vcs_devloop_publication_advance_waiting_acceptance(
                 dir, job_root, retry_root, &reused));
    VD_CHECK("publication: repaired receipt keeps exact root",
             memcmp(retry_root, expected_receipt_root, 32) == 0);
    VD_CHECK("publication: repaired receipt restores exact bytes",
             vcs_object_get(dir, expected_receipt_root,
                            VCS_TAG_PUBLICATION_RECEIPT,
                            &restored, &restored_len) == 0 &&
             restored_len == original_len && original &&
             memcmp(restored, original, original_len) == 0);
    VD_CHECK("publication: repaired receipt resumes progress",
             vcs_devloop_publication_progress_load(
                 dir, job_root, &loaded, loaded_root) &&
             memcmp(loaded_root, expected_receipt_root, 32) == 0);
    free(restored);
    free(original);
    return failures;
}

static bool vd_put_work_receipt(
    const char *dir, const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const uint8_t task_root[32], const uint8_t candidate_root[32],
    const uint8_t policy_root[32], uint8_t kind, uint8_t seed_byte,
    int64_t now, uint8_t root_out[32])
{
    struct vcs_zcode_work_receipt_v1 receipt = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .work_kind = kind,
        .status = VCS_ZCODE_WORK_PASS,
        .started_unix = now - 20,
        .finished_unix = now - 10,
    };
    memcpy(receipt.task_root, task_root, 32);
    memcpy(receipt.candidate_root, candidate_root, 32);
    memcpy(receipt.proof_policy_root, policy_root, 32);
    memcpy(receipt.toolchain_capsule_root,
           task->toolchain_capsule_root, 32);
    vd_root(receipt.action_root, (uint8_t)(seed_byte + 1));
    vd_root(receipt.input_root, (uint8_t)(seed_byte + 2));
    vd_root(receipt.output_root, 0xa0);
    vd_root(receipt.lease_id, (uint8_t)(seed_byte + 3));
    vd_root(receipt.evidence_root, (uint8_t)(seed_byte + 4));
    vd_root(receipt.confinement_root, (uint8_t)(seed_byte + 5));
    uint8_t seed[32], secret[32], pubkey[32];
    vd_root(seed, seed_byte);
    ed25519_keypair(pubkey, secret, seed);
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    bool ok = vcs_zcode_work_receipt_seal(
            &receipt, secret, pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_serialize(&receipt, wire) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_id(&receipt, root_out) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_validate_for_candidate(
            task, candidate, &receipt, now) == VCS_ZCODE_DEV_OK &&
        vd_put_object(dir, root_out, wire, sizeof(wire));
    memset(secret, 0, sizeof(secret));
    return ok;
}

static bool vd_put_lane(
    const char *dir, struct vcs_zcode_lane_receipt_v1 *lane,
    const uint8_t secret[32], const uint8_t pubkey[32], uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_LANE_WIRE_BYTES];
    memset(lane->signature, 0, sizeof(lane->signature));
    return vcs_zcode_lane_receipt_seal(lane, secret, pubkey) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_serialize(lane, wire) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_id(lane, root) == VCS_ZCODE_DEV_OK &&
        vd_put_object(dir, root, wire, sizeof(wire));
}

static bool vd_accepted_fixture_put_policy(
    const char *dir, struct vd_accepted_fixture *fixture)
{
    struct vcs_zcode_proof_policy_v1 *policy = &fixture->accepted.policy;
    *policy = (struct vcs_zcode_proof_policy_v1) {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .required_proofs = VCS_ZCODE_PROOF_COMPILE | VCS_ZCODE_PROOF_TEST,
        .minimum_compile_receipts = 1,
        .minimum_test_receipts = 1,
        .minimum_matching_receipts = 1,
        .maximum_proof_age_seconds = 3600,
    };
    uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    if (vcs_zcode_proof_policy_serialize(policy, policy_wire) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_policy_root(
            policy, fixture->accepted.proof_policy_root) !=
            VCS_ZCODE_DEV_OK ||
        !vd_put_object(dir, fixture->accepted.proof_policy_root,
                       policy_wire, sizeof(policy_wire)))
        return false;
    return true;
}

static bool vd_accepted_fixture_store_authority(
    const char *dir, const uint8_t source_root[32],
    struct vcs_zcode_task_v1 *task)
{
    struct vcs_package_lock lock;
    vcs_package_lock_init(&lock);
    lock.count = 1;
    memcpy(lock.nodes[0].root, source_root, 32);
    (void)snprintf(lock.nodes[0].name, sizeof(lock.nodes[0].name),
                   "test/source");
    (void)snprintf(lock.nodes[0].semver, sizeof(lock.nodes[0].semver),
                   "1.0.0");
    uint8_t *lock_wire = NULL;
    size_t lock_wire_len = 0;
    struct vcs_package_recipe recipe;
    vcs_package_recipe_init(&recipe);
    enum vcs_package_recipe_error recipe_error = VCS_PACKAGE_RECIPE_OK;
    bool task_authority =
        vcs_package_lock_serialize(&lock, &lock_wire, &lock_wire_len) ==
            VCS_PACKAGE_DEPS_OK &&
        vcs_package_recipe_add_source(
            &recipe, "engine/entry/main.c", &recipe_error);
    vcs_package_recipe_set_test_limits(
        &recipe, 0, 60, UINT64_C(64) * 1024u * 1024u);
    uint8_t *recipe_wire = NULL;
    size_t recipe_wire_len = 0;
    task_authority = task_authority &&
        vcs_package_recipe_serialize(
            &recipe, &recipe_wire, &recipe_wire_len) ==
            VCS_PACKAGE_RECIPE_OK &&
        vcs_zcode_task_authority_store(
            dir, lock_wire, lock_wire_len, recipe_wire, recipe_wire_len,
            task->dependency_lock_root, task->acceptance_tests_root) ==
            VCS_ZCODE_TASK_AUTHORITY_OK;
    free(recipe_wire);
    vcs_package_recipe_free(&recipe);
    free(lock_wire);
    return task_authority;
}

static bool vd_accepted_fixture_put_task(
    const char *dir, int64_t now, uint8_t signer_seed,
    struct vd_accepted_fixture *fixture)
{
    struct vcs_zcode_task_v1 *task = &fixture->accepted.task;
    vd_root(task->toolchain_capsule_root, 0x21);
    vd_root(task->write_scope_root, 0x31);
    memcpy(task->proof_policy_root,
           fixture->accepted.proof_policy_root, 32);
    vd_root(task->model_policy_root, 0x51);
    vd_root(task->goal_root, signer_seed);
    task->capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    task->max_changed_files = 8;
    task->max_patch_bytes = 1024 * 1024;
    task->max_context_bytes = 1024 * 1024;
    task->max_cpu_seconds = 60;
    task->max_memory_bytes = UINT64_C(256) * 1024 * 1024;
    task->max_output_bytes = UINT64_C(16) * 1024 * 1024;
    task->expires_unix = now + 3600;
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    if (vcs_zcode_task_serialize(task, task_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(task, fixture->accepted.task_root) !=
            VCS_ZCODE_DEV_OK ||
        !vd_put_object(dir, fixture->accepted.task_root,
                       task_wire, sizeof(task_wire)))
        return false;
    return true;
}

static bool vd_accepted_fixture_put_candidate(
    const char *dir, const uint8_t source_root[32], int64_t now,
    uint8_t signer_seed, struct vd_accepted_fixture *fixture)
{
    uint8_t seed[32];
    vd_root(seed, signer_seed);
    ed25519_keypair(fixture->signer_pubkey,
                    fixture->signer_secret, seed);
    struct vcs_zcode_candidate_v1 *candidate = &fixture->accepted.candidate;
    candidate->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(candidate->task_root, fixture->accepted.task_root, 32);
    memcpy(candidate->base_source_root, source_root, 32);
    vd_root(candidate->patch_root, 0x71);
    memcpy(candidate->candidate_source_root, source_root, 32);
    vd_root(candidate->adapter_policy_root, 0x81);
    memcpy(candidate->author_pubkey, fixture->signer_pubkey, 32);
    candidate->sequence = 1;
    candidate->created_unix = now - 100;
    uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    if (vcs_zcode_candidate_serialize(candidate, candidate_wire) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(
            candidate, fixture->accepted.candidate_root) !=
            VCS_ZCODE_DEV_OK ||
        !vd_put_object(dir, fixture->accepted.candidate_root,
                       candidate_wire, sizeof(candidate_wire)))
        return false;
    return true;
}

static bool vd_accepted_fixture_put_proof_set(
    const char *dir, int64_t now, struct vd_accepted_fixture *fixture)
{
    struct vcs_zcode_task_v1 *task = &fixture->accepted.task;
    struct vcs_zcode_candidate_v1 *candidate = &fixture->accepted.candidate;
    uint8_t receipt_roots[2][32];
    if (!vd_put_work_receipt(
            dir, task, candidate, fixture->accepted.task_root,
            fixture->accepted.candidate_root,
            fixture->accepted.proof_policy_root, VCS_ZCODE_WORK_BUILD,
            0x91, now, receipt_roots[0]) ||
        !vd_put_work_receipt(
            dir, task, candidate, fixture->accepted.task_root,
            fixture->accepted.candidate_root,
            fixture->accepted.proof_policy_root, VCS_ZCODE_WORK_TEST,
            0xb1, now, receipt_roots[1]))
        return false;
    if (memcmp(receipt_roots[0], receipt_roots[1], 32) > 0) {
        uint8_t swap[32];
        memcpy(swap, receipt_roots[0], 32);
        memcpy(receipt_roots[0], receipt_roots[1], 32);
        memcpy(receipt_roots[1], swap, 32);
    }
    uint8_t proof_wire[VCS_ZCODE_PROOF_SET_WIRE_MAX];
    size_t proof_len = 0;
    if (vcs_zcode_proof_set_serialize(
            (const uint8_t (*)[32])receipt_roots, 2,
            proof_wire, sizeof(proof_wire), &proof_len) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_set_root(
            (const uint8_t (*)[32])receipt_roots, 2,
            fixture->accepted.proof_set_root) != VCS_ZCODE_DEV_OK ||
        !vd_put_object(dir, fixture->accepted.proof_set_root,
                       proof_wire, proof_len))
        return false;
    return true;
}

static bool vd_accepted_fixture_put_lanes(
    const char *dir, const uint8_t source_root[32], int64_t now,
    struct vd_accepted_fixture *fixture)
{
    struct vcs_zcode_lane_receipt_v1 lane = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .lane = VCS_ZCODE_LANE_FRONTIER,
        .created_unix = now - 50,
    };
    memcpy(lane.source_root, source_root, 32);
    memcpy(lane.task_root, fixture->accepted.task_root, 32);
    memcpy(lane.candidate_root, fixture->accepted.candidate_root, 32);
    memcpy(lane.proof_policy_root,
           fixture->accepted.proof_policy_root, 32);
    if (!vd_put_lane(dir, &lane, fixture->signer_secret,
                     fixture->signer_pubkey,
                     fixture->accepted.frontier_root))
        return false;
    fixture->accepted.frontier = lane;
    lane.lane = VCS_ZCODE_LANE_CANDIDATE;
    lane.created_unix = now - 40;
    memcpy(lane.proof_set_root, fixture->accepted.proof_set_root, 32);
    memcpy(lane.prior_receipt_root,
           fixture->accepted.frontier_root, 32);
    if (!vd_put_lane(dir, &lane, fixture->signer_secret,
                     fixture->signer_pubkey,
                     fixture->accepted.candidate_lane_root))
        return false;
    fixture->accepted.candidate_lane = lane;
    lane.lane = VCS_ZCODE_LANE_PROVEN;
    lane.created_unix = now - 30;
    memcpy(lane.prior_receipt_root,
           fixture->accepted.candidate_lane_root, 32);
    if (!vd_put_lane(dir, &lane, fixture->signer_secret,
                     fixture->signer_pubkey,
                     fixture->accepted.accepted_work_root))
        return false;
    fixture->accepted.proven = lane;
    memcpy(fixture->accepted.expected_signer,
           fixture->signer_pubkey, 32);
    return true;
}

static bool vd_accepted_fixture_create(
    const char *dir, const uint8_t source_root[32], int64_t now,
    uint8_t signer_seed, struct vd_accepted_fixture *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    if (!vd_accepted_fixture_put_policy(dir, fixture)) return false;
    struct vcs_zcode_task_v1 *task = &fixture->accepted.task;
    task->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(task->source_root, source_root, 32);
    if (!vd_accepted_fixture_store_authority(dir, source_root, task))
        return false;
    if (!vd_accepted_fixture_put_task(dir, now, signer_seed, fixture))
        return false;
    if (!vd_accepted_fixture_put_candidate(dir, source_root, now,
                                           signer_seed, fixture))
        return false;
    if (!vd_accepted_fixture_put_proof_set(dir, now, fixture))
        return false;
    return vd_accepted_fixture_put_lanes(dir, source_root, now, fixture);
}

struct captured_commit {
    struct vcs_commit c;
    uint8_t            id[32];
    bool                got;
};

static bool capture_first_commit(const struct vcs_commit *c,
                                 const uint8_t commit_id[32], void *user)
{
    struct captured_commit *cap = user;
    cap->c = *c;
    memcpy(cap->id, commit_id, 32);
    cap->got = true;
    return false; /* newest-first log: stop after the first one */
}

/* ── test: hex32_decode ─────────────────────────────────────────── */
static int t_hex32(void)
{
    int failures = 0;

    char hex[65];
    make_hex64(hex, 0x10);
    uint8_t out[32];
    VD_CHECK("hex32: valid decode", vcs_devloop_hex32_decode(hex, out));
    VD_CHECK("hex32: first byte", out[0] == 0x10);
    VD_CHECK("hex32: last byte", out[31] == (uint8_t)(0x10 + 31));

    uint8_t scratch[32];
    VD_CHECK("hex32: NULL hex rejected",
             !vcs_devloop_hex32_decode(NULL, scratch));
    VD_CHECK("hex32: NULL out rejected",
             !vcs_devloop_hex32_decode(hex, NULL));
    VD_CHECK("hex32: short length rejected",
             !vcs_devloop_hex32_decode("abcd", scratch));

    char bad[65];
    make_hex64(bad, 0);
    bad[10] = 'z';
    VD_CHECK("hex32: non-hex char rejected",
             !vcs_devloop_hex32_decode(bad, scratch));

    return failures;
}

/* ── test: a green cycle lands a correctly-bound commit ───────────── */
static int t_anchor_ok(const char *dir)
{
    int failures = 0;

    vd_write(dir, "readme.txt", "hello\n");
    vd_write(dir, "engine/entry/main.c", "int main(void){return 0;}\n");

    char hex[65];
    make_hex64(hex, 0x42);

    struct vcs_devloop_verdict v = {0};
    v.verdict_status = 0;
    v.phase = "resident_commit";
    v.elapsed_ms = 1234;
    v.generation_hex = hex;
    v.agent_id = "agent-fable";
    v.session_id = "sess-abc";
    v.task_ref = "task/zvcs-2.3";

    struct vcs_devloop_anchor_result ar = {0};
    vcs_devloop_anchor_cycle(dir, &v, &ar);
    VD_CHECK("anchor: status OK", ar.status == VCS_DEVLOOP_ANCHOR_OK);

    struct vcs_repo *r = vcs_open(dir);
    VD_CHECK("anchor: reopen", r != NULL);
    if (!r) return failures + 1;

    struct captured_commit cap = {0};
    VD_CHECK("anchor: vcs_log ok",
             vcs_log(r, 1, capture_first_commit, &cap) == VCS_OK);
    VD_CHECK("anchor: commit captured", cap.got);
    VD_CHECK("anchor: commit id matches result",
             cap.got && memcmp(cap.id, ar.commit_id, 32) == 0);
    VD_CHECK("anchor: verdict_status bound",
             cap.got && cap.c.verdict_status == 0);
    VD_CHECK("anchor: phase bound",
             cap.got && strcmp(cap.c.phase, "resident_commit") == 0);
    VD_CHECK("anchor: elapsed_ms bound",
             cap.got && cap.c.elapsed_ms == 1234);
    uint8_t want_gen[32];
    vcs_devloop_hex32_decode(hex, want_gen);
    VD_CHECK("anchor: generation_sha256 bound",
             cap.got && memcmp(cap.c.generation_sha256, want_gen, 32) == 0);
    VD_CHECK("anchor: agent_id bound",
             cap.got && strcmp(cap.c.agent_id, "agent-fable") == 0);
    VD_CHECK("anchor: session_id bound",
             cap.got && strcmp(cap.c.session_id, "sess-abc") == 0);
    VD_CHECK("anchor: task_ref bound",
             cap.got && strcmp(cap.c.task_ref, "task/zvcs-2.3") == 0);
    vcs_close(r);

    /* A cycle with no known generation (e.g. a docs-only "check" cycle, or
     * a reload whose deploy-state file did not parse) still anchors — with
     * an all-zero generation_sha256, never a failure. */
    vd_write(dir, "readme.txt", "hello again\n");
    struct vcs_devloop_verdict v2 = {0};
    v2.verdict_status = 0;
    v2.phase = "check";
    v2.elapsed_ms = 5;
    struct vcs_devloop_anchor_result ar2 = {0};
    vcs_devloop_anchor_cycle(dir, &v2, &ar2);
    VD_CHECK("anchor: generation-absent cycle still OK",
             ar2.status == VCS_DEVLOOP_ANCHOR_OK);

    r = vcs_open(dir);
    struct captured_commit cap2 = {0};
    vcs_log(r, 1, capture_first_commit, &cap2);
    uint8_t zero32[32] = {0};
    VD_CHECK("anchor: absent generation binds all-zero",
             cap2.got && memcmp(cap2.c.generation_sha256, zero32, 32) == 0);
    vcs_close(r);

    return failures;
}

/* contexts/commons/modules/vcs never spawns a process to run the initial baseline (ZVCS
 * sovereignty — check-vcs-no-git); the detach mechanics live only in the
 * dev-only tools/dev/devloop_baseline.c, which this test suite does not
 * link. So this test drives both halves in-process and hermetically: (1)
 * the anchor path reports the baseline as REQUIRED without spawning
 * anything, then (2) vcs_devloop_run_initial_baseline() is called directly
 * to run it synchronously, and the next cycle anchors normally. No child
 * process, no polling loop. */
static int t_initial_anchor_deferred(const char *dir)
{
    int failures = 0;
    vd_write(dir, "engine/entry/main.c", "int main(void){return 0;}\n");

    struct vcs_devloop_verdict v = {0};
    v.phase = "resident_commit";
    v.defer_initial_snapshot = true;
    struct vcs_devloop_anchor_result first = {0};
    vcs_devloop_anchor_cycle(dir, &v, &first);
    VD_CHECK("deferred: first cycle leaves foreground",
             first.status == VCS_DEVLOOP_ANCHOR_DEFERRED);
    VD_CHECK("deferred: result names unanchored cycle",
             strstr(first.error, "unanchored") != NULL);
    VD_CHECK("deferred: caller told a baseline is required",
             first.baseline_needed);

    /* A second concurrent cycle before anyone has run the baseline still
     * reports baseline_needed — nothing has claimed it yet (no lock is
     * held, since contexts/commons/modules/vcs never launches anything on its own). */
    struct vcs_devloop_anchor_result concurrent = {0};
    vcs_devloop_anchor_cycle(dir, &v, &concurrent);
    VD_CHECK("deferred: second cycle also unanchored",
             concurrent.status == VCS_DEVLOOP_ANCHOR_DEFERRED);
    VD_CHECK("deferred: second cycle also told a baseline is required",
             concurrent.baseline_needed);

    /* Run the baseline synchronously, in-process — this is exactly what
     * tools/dev/devloop_baseline.c's grandchild worker calls. */
    struct vcs_devloop_anchor_result baseline = {0};
    vcs_devloop_run_initial_baseline(dir, &baseline);
    VD_CHECK("deferred: synchronous baseline completes",
             baseline.status == VCS_DEVLOOP_ANCHOR_OK);

    /* Once history exists, a defer_initial_snapshot cycle anchors normally
     * rather than deferring again. */
    struct vcs_devloop_anchor_result next = {0};
    vcs_devloop_anchor_cycle(dir, &v, &next);
    VD_CHECK("deferred: next warm cycle anchors synchronously",
             next.status == VCS_DEVLOOP_ANCHOR_OK);

    /* Once durable history exists, re-running the baseline directly is a
     * clean no-op path (lock acquires immediately, snapshot lands — no
     * "already running" collision since nothing else holds the lock). */
    struct vcs_devloop_anchor_result rerun = {0};
    vcs_devloop_run_initial_baseline(dir, &rerun);
    VD_CHECK("deferred: re-running baseline after history exists still OK",
             rerun.status == VCS_DEVLOOP_ANCHOR_OK);

    return failures;
}

static int vd_publication_check_drive_cycle(
    const char *dir, const char *source_id,
    struct vcs_devloop_anchor_result ar)
{
    int failures = 0;
    char drive_commit_hex[65], drive_proof_hex[65], drive_job_hex[65];
    zcl_hex_encode(ar.commit_id, 32, drive_commit_hex);
    zcl_hex_encode(ar.proof_receipt_root, 32, drive_proof_hex);
    zcl_hex_encode(ar.publication_job_root, 32, drive_job_hex);
    char drive_cycle[2048], drive_why[160] = {0};
    int drive_cycle_len = snprintf(
        drive_cycle, sizeof(drive_cycle),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"passed\",\"action\":\"verify\","
        "\"reason\":\"fixture\",\"phase\":\"verify\","
        "\"runtime_published\":false,\"elapsed_ms\":17,"
        "\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_id_sha256\":\"%s\",\"vcs_commit\":\"%s\","
        "\"proof_receipt_root\":\"%s\","
        "\"publication_status\":\"QUEUED\","
        "\"publication_job_root\":\"%s\","
        "\"publication_enqueue_us\":41,\"files\":[]}",
        source_id, drive_commit_hex, drive_proof_hex, drive_job_hex);
    VD_CHECK("drive: exact cycle fixture renders within bound",
             drive_cycle_len > 0 &&
             (size_t)drive_cycle_len < sizeof(drive_cycle));
    VD_CHECK("drive: exact cycle fixture persists",
             drive_cycle_len > 0 &&
             zcl_devloop_cycle_state_write(
                 dir, drive_cycle, (size_t)drive_cycle_len,
                 drive_why, sizeof(drive_why)));
    struct json_value drive_input;
    json_init(&drive_input);
    json_set_object(&drive_input);
    (void)json_push_kv_int(&drive_input, "after_epoch", 0);
    (void)json_push_kv_int(&drive_input, "timeout_ms", 1);
    struct zcl_command_context drive_context = {
        .source_root = dir,
        .authority_ceiling = ZCL_COMMAND_AUTH_OPERATOR,
        .dev_build = true,
    };
    struct zcl_command_request drive_request = {
        .context = &drive_context,
        .input = &drive_input,
    };
    struct zcl_command_reply drive_reply;
    zcl_command_reply_init(&drive_reply, "zcl.dev_drive.v1");
    zcl_native_handle_dev_drive(&drive_request, &drive_reply);
    VD_CHECK("drive: compact warm-service result passes",
             drive_reply.exit_code == ZCL_COMMAND_EXIT_OK);
    VD_CHECK("drive: exact proof is never dropped",
             json_get_bool(json_get(&drive_reply.data, "proof_complete")));
    VD_CHECK("drive: every fallback names why it was not live",
             strcmp(json_get_str(json_get(
                        &drive_reply.data, "why_not_live")),
                    "fixture") == 0);
    VD_CHECK("drive: exact ZVCS root is projected",
             strcmp(json_get_str(json_get(
                        &drive_reply.data, "zvcs_commit_root")),
                    drive_commit_hex) == 0);
    VD_CHECK("drive: job root moves without agent hash handling",
             strcmp(json_get_str(json_get(
                        &drive_reply.data, "publication_job_root")),
                    drive_job_hex) == 0);
    VD_CHECK("drive: restart-safe blocker is verified and compact",
             strcmp(json_get_str(json_get(&drive_reply.data, "blocker")),
                    "human_proven_work_and_offline_publisher_signature_required") == 0);
    VD_CHECK("drive: one exact next action is present",
             json_get_str(json_get(&drive_reply.data, "next_command")) != NULL);
    zcl_command_reply_free(&drive_reply);
    json_free(&drive_input);
    return failures;
}

static int vd_publication_check_accepted_bundle(
    const char *dir, struct vcs_devloop_publication_job job,
    int64_t accepted_now, struct vd_accepted_fixture *fixture)
{
    int failures = 0;
    uint8_t *accepted_wire = NULL;
    size_t accepted_wire_len = 0;
    struct vcs_zcode_accepted_work_v1 exported;
    VD_CHECK("publication: accepted work exports as closed authority bundle",
             vcs_zcode_accepted_work_bundle_export(
                 dir, fixture->accepted.accepted_work_root, accepted_now,
                 &accepted_wire, &accepted_wire_len, &exported) ==
                 VCS_ZCODE_ACCEPTED_WORK_BUNDLE_OK &&
             accepted_wire_len > 0 &&
             memcmp(exported.expected_signer,
                    fixture->signer_pubkey, 32) == 0);
    char accepted_consumer[512];
    test_make_tmpdir(accepted_consumer, sizeof(accepted_consumer),
                     "vcs_devloop", "accepted-authority-consumer");
    struct vcs_source_bundle_sharded accepted_source;
    vcs_source_bundle_sharded_init(&accepted_source);
    VD_CHECK("publication: accepted source stages without Git",
             vcs_source_bundle_sharded_create(
                 dir, job.source_tree_root, &accepted_source) ==
                 VCS_SOURCE_BUNDLE_OK &&
             vcs_source_bundle_sharded_import(
                 &accepted_source, job.source_tree_root, accepted_consumer,
                 NULL) == VCS_SOURCE_BUNDLE_OK);
    struct vcs_zcode_accepted_work_v1 imported;
    uint32_t authority_objects = 0, authority_receipts = 0;
    VD_CHECK("publication: fresh consumer rederives full accepted authority",
             accepted_wire &&
             vcs_zcode_accepted_work_bundle_import(
                 accepted_consumer, fixture->accepted.accepted_work_root,
                 job.source_tree_root, accepted_wire, accepted_wire_len,
                 &imported, &authority_objects, &authority_receipts) ==
                 VCS_ZCODE_ACCEPTED_WORK_BUNDLE_OK &&
             authority_objects >= 9 && authority_receipts == 2 &&
             memcmp(imported.expected_signer,
                    fixture->signer_pubkey, 32) == 0);
    failures += vd_test_accepted_bundle_retry(
        accepted_consumer, fixture, job.source_tree_root,
        accepted_wire, accepted_wire_len, accepted_now);
    failures += vd_test_accepted_candidate_job_retry(
        accepted_consumer, &accepted_source, fixture,
        job.source_tree_root, accepted_now);
    uint8_t wrong_accepted_root[32];
    memcpy(wrong_accepted_root, fixture->accepted.accepted_work_root, 32);
    wrong_accepted_root[0] ^= 1u;
    VD_CHECK("publication: caller-selected wrong accepted root is refused",
             vcs_zcode_accepted_work_bundle_import(
                 accepted_consumer, wrong_accepted_root,
                 job.source_tree_root, accepted_wire, accepted_wire_len,
                 NULL, NULL, NULL) ==
                 VCS_ZCODE_ACCEPTED_WORK_BUNDLE_SHAPE);
    if (accepted_wire_len > 0) accepted_wire[accepted_wire_len - 1u] ^= 1u;
    VD_CHECK("publication: corrupt task authority is refused",
             vcs_zcode_accepted_work_bundle_import(
                 accepted_consumer, fixture->accepted.accepted_work_root,
                 job.source_tree_root, accepted_wire, accepted_wire_len,
                 NULL, NULL, NULL) != VCS_ZCODE_ACCEPTED_WORK_BUNDLE_OK);
    free(accepted_wire);
    vcs_source_bundle_sharded_free(&accepted_source);
    return failures;
}

static int vd_publication_check_forged_contexts(
    const char *dir, struct vd_accepted_fixture *fixture,
    struct vcs_devloop_anchor_result ar, int64_t accepted_now,
    uint8_t rejected_progress_root[32], bool *reused)
{
    int failures = 0;
    struct vcs_zcode_lane_receipt_v1 forged;
    uint8_t forged_root[32];
    static const char *const context_names[] = {
        "correct source but different task refused",
        "correct source but different candidate refused",
        "changed proof policy refused",
        "changed proof set refused",
        "missing predecessor refused",
        "forged predecessor root refused",
    };
    for (size_t i = 0; i < sizeof(context_names) / sizeof(context_names[0]);
         i++) {
        forged = fixture->accepted.proven;
        if (i == 0) vd_root(forged.task_root, 0xe1);
        if (i == 1) vd_root(forged.candidate_root, 0xe2);
        if (i == 2) vd_root(forged.proof_policy_root, 0xe3);
        if (i == 3) vd_root(forged.proof_set_root, 0xe4);
        if (i == 4) vd_root(forged.prior_receipt_root, 0xe5);
        if (i == 5)
            memcpy(forged.prior_receipt_root,
                   fixture->accepted.frontier_root, 32);
        VD_CHECK("publication: forged-context receipt stores",
                 vd_put_lane(dir, &forged, fixture->signer_secret,
                             fixture->signer_pubkey, forged_root));
        *reused = true;
        VD_CHECK(context_names[i],
                 !vcs_devloop_publication_advance_proven_work(
                     dir, ar.publication_job_root, forged_root, accepted_now,
                     rejected_progress_root, reused));
    }
    return failures;
}

/* A complete source-wide proof becomes a small durable publication job. The
 * queue stores only immutable roots; package/network/wallet work is strictly
 * out of the foreground anchor path. */
static int t_publication_enqueue(const char *dir)
{
    int failures = 0;
    vd_write(dir, "engine/entry/main.c", "int main(void){return 0;}\n");

    char source_id[65], source_cas[65], generation[65];
    make_hex64(source_id, 0x11);
    make_hex64(source_cas, 0x31);
    make_hex64(generation, 0x51);
    struct vcs_devloop_verdict v = {
        .verdict_status = 0,
        .phase = "verify",
        .elapsed_ms = 17,
        .generation_hex = generation,
        .proof_complete = true,
        .proof_scope = "source_wide_compile_tests_lint_fast",
        .source_identity_hex = source_id,
        .source_cas_hex = source_cas,
    };
    struct vcs_devloop_anchor_result ar = {0};
    vcs_devloop_anchor_cycle(dir, &v, &ar);
    VD_CHECK("publication: source anchor committed",
             ar.status == VCS_DEVLOOP_ANCHOR_OK);
    VD_CHECK("publication: durable job queued",
             ar.publication_status == VCS_DEVLOOP_PUBLICATION_QUEUED);
    VD_CHECK("publication: enqueue latency measured",
             ar.publication_enqueue_us >= 0);

    struct vcs_devloop_publication_job job;
    VD_CHECK("publication: job reloads after writer closes",
             vcs_devloop_publication_job_load(
                 dir, ar.publication_job_root, &job));
    VD_CHECK("publication: job binds ZVCS commit",
             memcmp(job.vcs_commit_root, ar.commit_id, 32) == 0);
    VD_CHECK("publication: job binds proof receipt",
             memcmp(job.proof_receipt_root, ar.proof_receipt_root, 32) == 0);
    uint8_t expected_source[32], expected_cas[32];
    vcs_devloop_hex32_decode(source_id, expected_source);
    vcs_devloop_hex32_decode(source_cas, expected_cas);
    VD_CHECK("publication: job binds exact source identity",
             memcmp(job.source_identity_sha256, expected_source, 32) == 0);
    VD_CHECK("publication: job binds source CAS",
             memcmp(job.source_cas_sha3, expected_cas, 32) == 0);
    VD_CHECK("publication: queue survives reopen",
             vcs_devloop_publication_job_is_queued(
                 dir, ar.publication_job_root));

    bool reused = false;
    VD_CHECK("publication: exact retry succeeds",
             vcs_devloop_publication_job_requeue(
                 dir, ar.publication_job_root, &reused));
    VD_CHECK("publication: exact retry is idempotent", reused);

    struct vcs_devloop_publication_receipt progress;
    uint8_t progress_root[32], loaded_progress_root[32];
    VD_CHECK("publication: no phase receipt before worker advances",
             !vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    reused = true;
    VD_CHECK("publication: worker durably records waiting acceptance",
             vcs_devloop_publication_advance_waiting_acceptance(
                 dir, ar.publication_job_root, progress_root, &reused));
    VD_CHECK("publication: first phase receipt is new", !reused);
    VD_CHECK("publication: phase receipt reloads after writer closes",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: phase root survives restart",
             memcmp(progress_root, loaded_progress_root, 32) == 0);
    VD_CHECK("publication: worker names accepted-lane blocker",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_WAITING_ACCEPTANCE);
    VD_CHECK("publication: phase receipt binds immutable job",
             memcmp(progress.job_root, ar.publication_job_root, 32) == 0);
    failures += vd_test_publication_receipt_retry(
        dir, ar.publication_job_root, progress_root);
    reused = false;
    uint8_t retried_progress_root[32];
    VD_CHECK("publication: phase retry succeeds",
             vcs_devloop_publication_advance_waiting_acceptance(
                 dir, ar.publication_job_root, retried_progress_root,
                 &reused));
    VD_CHECK("publication: phase retry is idempotent", reused);
    VD_CHECK("publication: phase retry preserves exact receipt root",
             memcmp(progress_root, retried_progress_root, 32) == 0);

    failures += vd_publication_check_drive_cycle(dir, source_id, ar);

    const int64_t accepted_now = 1700000000;
    struct vd_accepted_fixture fixture;
    VD_CHECK("publication: complete accepted-work fixture stores",
             vd_accepted_fixture_create(
                 dir, job.source_tree_root, accepted_now, 0x66, &fixture));
    struct vcs_zcode_accepted_work_v1 resolved;
    VD_CHECK("publication: PROVEN accepted-work chain reconstructs",
             vcs_zcode_accepted_work_resolve(
                 dir, fixture.accepted.accepted_work_root,
                 accepted_now, &resolved));
    failures += vd_publication_check_accepted_bundle(
        dir, job, accepted_now, &fixture);
    uint8_t rejected_progress_root[32];
    reused = true;
    VD_CHECK("publication: valid compile/test CANDIDATE remains waiting",
             !vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root,
                 fixture.accepted.candidate_lane_root, accepted_now,
                 rejected_progress_root, &reused));
    VD_CHECK("publication: pre-human-accept refusal is not reuse", !reused);

    uint8_t attacker_seed[32], attacker_secret[32], attacker_pubkey[32];
    vd_root(attacker_seed, 0xd1);
    ed25519_keypair(attacker_pubkey, attacker_secret, attacker_seed);
    struct vcs_zcode_lane_receipt_v1 forged = fixture.accepted.candidate_lane;
    uint8_t forged_root[32];
    VD_CHECK("publication: arbitrary self-signed CANDIDATE stores",
             vd_put_lane(dir, &forged, attacker_secret, attacker_pubkey,
                         forged_root));
    reused = true;
    VD_CHECK("publication: arbitrary self-signed CANDIDATE refused",
             !vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root, forged_root, accepted_now,
                 rejected_progress_root, &reused));
    forged = fixture.accepted.proven;
    VD_CHECK("publication: arbitrary self-signed PROVEN stores",
             vd_put_lane(dir, &forged, attacker_secret, attacker_pubkey,
                         forged_root));
    reused = true;
    VD_CHECK("publication: arbitrary self-signed PROVEN refused",
             !vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root, forged_root, accepted_now,
                 rejected_progress_root, &reused));
    VD_CHECK("publication: signer rotation inside chain refused",
             !vcs_zcode_accepted_work_resolve(
                 dir, forged_root, accepted_now, &resolved));
    memset(attacker_secret, 0, sizeof(attacker_secret));

    failures += vd_publication_check_forged_contexts(
        dir, &fixture, ar, accepted_now, rejected_progress_root, &reused);
    VD_CHECK("publication: stale accepted work refused",
             !vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root,
                 fixture.accepted.accepted_work_root, accepted_now + 4000,
                 rejected_progress_root, &reused));

    uint8_t lane_root[32];
    memcpy(lane_root, fixture.accepted.accepted_work_root, 32);
    uint8_t accepted_progress_root[32];
    reused = true;
    VD_CHECK("publication: worker binds exact human PROVEN accepted work",
             vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root, lane_root, accepted_now,
                 accepted_progress_root, &reused));
    VD_CHECK("publication: accepted-lane phase is new", !reused);
    VD_CHECK("publication: accepted-lane phase reloads",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: accepted-lane phase named",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_ACCEPTED_LANE_BOUND);
    VD_CHECK("publication: scheduler binds authoritative accepted-work root",
             memcmp(progress.artifact_root, lane_root, 32) == 0);
    VD_CHECK("publication: receipt chain preserves waiting phase",
             memcmp(progress.predecessor_receipt_root,
                    progress_root, 32) == 0);
    reused = false;
    uint8_t accepted_retry_root[32];
    VD_CHECK("publication: accepted-work retry succeeds",
             vcs_devloop_publication_advance_proven_work(
                 dir, ar.publication_job_root, lane_root, accepted_now,
                 accepted_retry_root, &reused));
    VD_CHECK("publication: accepted-lane retry reuses receipt", reused);
    VD_CHECK("publication: accepted-lane retry preserves root",
             memcmp(accepted_progress_root, accepted_retry_root, 32) == 0);

    struct vcs_package_mapping_metrics first_map, warm_map;
    uint8_t mapping_root[32], warm_mapping_root[32];
    VD_CHECK("publication: worker derives content mapping cache",
             vcs_package_mapping_set_build(
                 dir, job.source_tree_root, lane_root,
                 &first_map, mapping_root));
    VD_CHECK("publication: cold mapping scans source bytes",
             first_map.bytes_scanned > 0);
    VD_CHECK("publication: cold mapping creates chunk hashes",
             first_map.new_chunks > 0 && first_map.reused_chunks == 0);
    VD_CHECK("publication: interrupted mapping set is seeded",
             vd_poison_object(dir, mapping_root));
    VD_CHECK("publication: exact mapping retry uses immutable cache",
             vcs_package_mapping_set_build(
                 dir, job.source_tree_root, lane_root,
                 &warm_map, warm_mapping_root));
    VD_CHECK("publication: warm mapping scans zero source bytes",
             warm_map.bytes_scanned == 0 && warm_map.new_chunks == 0);
    VD_CHECK("publication: warm mapping reuses every cold chunk",
             warm_map.reused_chunks == first_map.new_chunks);
    VD_CHECK("publication: warm mapping root is byte-stable",
             memcmp(mapping_root, warm_mapping_root, 32) == 0);
    struct vcs_package_mapping_set loaded_mapping;
    VD_CHECK("publication: mapping set reloads by exact root",
             vcs_package_mapping_set_load(
                 dir, mapping_root, &loaded_mapping));
    VD_CHECK("publication: mapping set binds source tree",
             memcmp(loaded_mapping.source_tree_root,
                    job.source_tree_root, 32) == 0);
    VD_CHECK("publication: mapping set binds accepted lane",
             memcmp(loaded_mapping.lane_receipt_root, lane_root, 32) == 0);
    failures += vd_test_blob_map_retry(
        dir, job.source_tree_root, lane_root, mapping_root, &loaded_mapping);
    vcs_package_mapping_set_free(&loaded_mapping);

    uint8_t wrong_mapping_root[32], wrong_lane[32];
    memcpy(wrong_lane, lane_root, 32);
    wrong_lane[0] ^= 0x80u;
    VD_CHECK("publication: wrong-lane mapping set can be represented",
             vcs_package_mapping_set_build(
                 dir, job.source_tree_root, wrong_lane,
                 &warm_map, wrong_mapping_root));
    reused = true;
    VD_CHECK("publication: wrong-lane mapping cannot advance job",
             !vcs_devloop_publication_advance_package_mapping(
                 dir, ar.publication_job_root, wrong_mapping_root,
                 warm_map.bytes_scanned, warm_map.new_chunks,
                 warm_map.reused_chunks, rejected_progress_root, &reused));
    VD_CHECK("publication: wrong mapping refusal is not reuse", !reused);

    uint8_t mapped_progress_root[32];
    reused = true;
    VD_CHECK("publication: worker records mapping-ready phase",
             vcs_devloop_publication_advance_package_mapping(
                 dir, ar.publication_job_root, mapping_root,
                 first_map.bytes_scanned, first_map.new_chunks,
                 first_map.reused_chunks, mapped_progress_root, &reused));
    VD_CHECK("publication: first mapping phase is new", !reused);
    VD_CHECK("publication: mapping phase reloads",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: mapping-ready phase named",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_PACKAGE_MAPPING_READY);
    VD_CHECK("publication: mapping phase binds exact set",
             memcmp(progress.artifact_root, mapping_root, 32) == 0);
    VD_CHECK("publication: mapping phase preserves accepted predecessor",
             memcmp(progress.predecessor_receipt_root,
                    accepted_progress_root, 32) == 0);
    VD_CHECK("publication: mapping receipt reports cold byte scan",
             progress.bytes_scanned == first_map.bytes_scanned);
    reused = false;
    VD_CHECK("publication: mapping phase retry succeeds",
             vcs_devloop_publication_advance_package_mapping(
                 dir, ar.publication_job_root, mapping_root,
                 warm_map.bytes_scanned, warm_map.new_chunks,
                 warm_map.reused_chunks, accepted_retry_root, &reused));
    VD_CHECK("publication: mapping phase retry reuses receipt", reused);
    VD_CHECK("publication: mapping retry preserves receipt root",
             memcmp(mapped_progress_root, accepted_retry_root, 32) == 0);
    char job_hex[65], mapping_hex[65];
    zcl_hex_encode(ar.publication_job_root, 32, job_hex);
    zcl_hex_encode(mapping_root, 32, mapping_hex);
    struct json_value advance_input;
    json_init(&advance_input);
    json_set_object(&advance_input);
    (void)json_push_kv_str(&advance_input, "job_root", job_hex);
    (void)json_push_kv_bool(&advance_input, "details", true);
    struct zcl_command_context command_context = {
        .source_root = dir,
        .authority_ceiling = ZCL_COMMAND_AUTH_OPERATOR,
        .dev_build = true,
    };
    struct zcl_command_request advance_request = {
        .context = &command_context,
        .input = &advance_input,
    };
    struct zcl_command_reply advance_reply;
    zcl_command_reply_init(&advance_reply,
                           "zcl.dev_publication_advance.v1");
    zcl_native_handle_dev_publication_advance(
        &advance_request, &advance_reply);
    VD_CHECK("publication: native worker resumes mapped job",
             advance_reply.exit_code == ZCL_COMMAND_EXIT_OK);
    VD_CHECK("publication: native worker reports mapping phase",
             strcmp(json_get_str(json_get(&advance_reply.data, "status")),
                    "PACKAGE_MAPPING_READY") == 0);
    VD_CHECK("publication: native worker reports exact mapping root",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "package_mapping_root")),
                    mapping_hex) == 0);
    VD_CHECK("publication: native worker reports durable cold scan",
             (uint64_t)json_get_int(json_get(
                 &advance_reply.data, "bytes_scanned")) ==
                 first_map.bytes_scanned);
    zcl_command_reply_free(&advance_reply);
    json_free(&advance_input);
    uint8_t release_root[32], released_progress_root[32];
    memcpy(release_root, mapping_root, 32);
    release_root[0] ^= 0x5au;
    reused = true;
    VD_CHECK("publication: release refuses the wrong mapping predecessor",
             !vcs_devloop_publication_advance_release(
                 dir, ar.publication_job_root, wrong_mapping_root,
                 release_root, rejected_progress_root, &reused));
    VD_CHECK("publication: wrong release predecessor is not reuse", !reused);
    reused = true;
    VD_CHECK("publication: signed release advances durable job",
             vcs_devloop_publication_advance_release(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, released_progress_root, &reused));
    VD_CHECK("publication: first release phase is new", !reused);
    VD_CHECK("publication: release phase reloads",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: release phase named",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED);
    VD_CHECK("publication: release phase binds authoritative root",
             memcmp(progress.artifact_root, release_root, 32) == 0);
    VD_CHECK("publication: release phase preserves mapping predecessor",
             memcmp(progress.predecessor_receipt_root,
                    mapped_progress_root, 32) == 0);
    VD_CHECK("publication: release phase preserves scan metrics",
             progress.bytes_scanned == first_map.bytes_scanned &&
             progress.new_chunks == first_map.new_chunks &&
             progress.reused_chunks == first_map.reused_chunks);
    reused = false;
    VD_CHECK("publication: release retry succeeds",
             vcs_devloop_publication_advance_release(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, accepted_retry_root, &reused));
    VD_CHECK("publication: release retry reuses receipt", reused);
    VD_CHECK("publication: release retry preserves receipt root",
             memcmp(released_progress_root,
                    accepted_retry_root, 32) == 0);
    reused = false;
    VD_CHECK("publication: mapping retry cannot regress release phase",
             vcs_devloop_publication_advance_package_mapping(
                 dir, ar.publication_job_root, mapping_root,
                 warm_map.bytes_scanned, warm_map.new_chunks,
                 warm_map.reused_chunks, accepted_retry_root, &reused));
    VD_CHECK("publication: mapping retry returns release receipt", reused);
    VD_CHECK("publication: mapping retry preserves release phase",
             memcmp(released_progress_root,
                    accepted_retry_root, 32) == 0);
    uint8_t passport_root[32], passport_progress_root[32];
    memcpy(passport_root, release_root, 32);
    passport_root[1] ^= 0xa5u;
    reused = true;
    VD_CHECK("publication: Passport refuses the wrong release predecessor",
             !vcs_devloop_publication_advance_passport(
                 dir, ar.publication_job_root, mapping_root,
                 wrong_mapping_root, passport_root,
                 rejected_progress_root, &reused));
    VD_CHECK("publication: wrong Passport predecessor is not reuse", !reused);
    reused = true;
    VD_CHECK("publication: signed Passport advances durable job",
             vcs_devloop_publication_advance_passport(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, passport_root, passport_progress_root,
                 &reused));
    VD_CHECK("publication: first Passport phase is new", !reused);
    VD_CHECK("publication: Passport phase reloads",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: Passport phase named",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_PASSPORT_PUBLISHED);
    VD_CHECK("publication: Passport phase binds authoritative root",
             memcmp(progress.artifact_root, passport_root, 32) == 0);
    VD_CHECK("publication: Passport phase preserves release predecessor",
             memcmp(progress.predecessor_receipt_root,
                    released_progress_root, 32) == 0);
    VD_CHECK("publication: Passport phase preserves scan metrics",
             progress.bytes_scanned == first_map.bytes_scanned &&
             progress.new_chunks == first_map.new_chunks &&
             progress.reused_chunks == first_map.reused_chunks);
    reused = false;
    VD_CHECK("publication: Passport retry succeeds",
             vcs_devloop_publication_advance_passport(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, passport_root, accepted_retry_root,
                 &reused));
    VD_CHECK("publication: Passport retry reuses receipt", reused);
    VD_CHECK("publication: Passport retry preserves receipt root",
             memcmp(passport_progress_root,
                    accepted_retry_root, 32) == 0);
    reused = false;
    VD_CHECK("publication: release retry cannot regress Passport phase",
             vcs_devloop_publication_advance_release(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, accepted_retry_root, &reused));
    VD_CHECK("publication: release retry returns Passport receipt", reused);
    VD_CHECK("publication: release retry preserves Passport phase",
             memcmp(passport_progress_root,
                    accepted_retry_root, 32) == 0);
    uint8_t workspace_root[32], workspace_progress_root[32];
    memcpy(workspace_root, passport_root, 32);
    workspace_root[2] ^= 0x3cu;
    reused = true;
    VD_CHECK("publication: workspace refuses wrong Passport predecessor",
             !vcs_devloop_publication_advance_workspace(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, wrong_mapping_root, workspace_root,
                 rejected_progress_root, &reused));
    VD_CHECK("publication: wrong workspace predecessor is not reuse", !reused);
    reused = true;
    VD_CHECK("publication: signed workspace advances durable job",
             vcs_devloop_publication_advance_workspace(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, passport_root, workspace_root,
                 workspace_progress_root, &reused));
    VD_CHECK("publication: first workspace phase is new", !reused);
    VD_CHECK("publication: workspace phase reloads",
             vcs_devloop_publication_progress_load(
                 dir, ar.publication_job_root, &progress,
                 loaded_progress_root));
    VD_CHECK("publication: workspace phase named",
             progress.phase ==
                 VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED);
    VD_CHECK("publication: workspace phase binds authoritative root",
             memcmp(progress.artifact_root, workspace_root, 32) == 0);
    VD_CHECK("publication: workspace phase preserves Passport predecessor",
             memcmp(progress.predecessor_receipt_root,
                    passport_progress_root, 32) == 0);
    reused = false;
    VD_CHECK("publication: workspace retry succeeds",
             vcs_devloop_publication_advance_workspace(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, passport_root, workspace_root,
                 accepted_retry_root, &reused));
    VD_CHECK("publication: workspace retry reuses receipt", reused);
    VD_CHECK("publication: workspace retry preserves receipt root",
             memcmp(workspace_progress_root,
                    accepted_retry_root, 32) == 0);
    reused = false;
    VD_CHECK("publication: Passport retry cannot regress workspace phase",
             vcs_devloop_publication_advance_passport(
                 dir, ar.publication_job_root, mapping_root,
                 release_root, passport_root, accepted_retry_root,
                 &reused));
    VD_CHECK("publication: Passport retry returns workspace receipt", reused);
    VD_CHECK("publication: Passport retry preserves workspace phase",
             memcmp(workspace_progress_root,
                    accepted_retry_root, 32) == 0);
    zcl_hex_encode(release_root, 32, mapping_hex);
    json_init(&advance_input);
    json_set_object(&advance_input);
    (void)json_push_kv_str(&advance_input, "job_root", job_hex);
    zcl_command_reply_init(&advance_reply,
                           "zcl.dev_publication_advance.v1");
    zcl_native_handle_dev_publication_advance(
        &advance_request, &advance_reply);
    VD_CHECK("publication: guided advance preserves workspace phase",
             advance_reply.exit_code == ZCL_COMMAND_EXIT_OK &&
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "status")),
                    "WORKSPACE_PUBLISHED") == 0);
    VD_CHECK("publication: guided advance names registered provider step",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "next_safe_command")),
                    "zcode network publish") == 0);
    VD_CHECK("publication: guided advance keeps workspace root hidden",
             json_get(&advance_reply.data, "workspace_root") == NULL);
    zcl_command_reply_free(&advance_reply);
    json_free(&advance_input);
    json_init(&advance_input);
    json_set_object(&advance_input);
    (void)json_push_kv_str(&advance_input, "job_root", job_hex);
    zcl_command_reply_init(&advance_reply,
                           "zcl.dev_publication_status.v1");
    zcl_native_handle_dev_publication_status(
        &advance_request, &advance_reply);
    VD_CHECK("publication: native status preserves workspace phase",
             advance_reply.exit_code == ZCL_COMMAND_EXIT_OK &&
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "status")),
                    "WORKSPACE_PUBLISHED") == 0);
    VD_CHECK("publication: native status reports exact release root",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "release_root")),
                    mapping_hex) == 0);
    zcl_hex_encode(passport_root, 32, mapping_hex);
    VD_CHECK("publication: native status reports exact Passport root",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "passport_root")),
                    mapping_hex) == 0);
    zcl_hex_encode(workspace_root, 32, mapping_hex);
    VD_CHECK("publication: native status reports exact workspace root",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "workspace_root")),
                    mapping_hex) == 0);
    VD_CHECK("publication: native status names P2P next step",
             strcmp(json_get_str(json_get(
                        &advance_reply.data, "next_command")),
                    "z23 discover search provider") == 0);
    zcl_command_reply_free(&advance_reply);
    json_free(&advance_input);
    memset(fixture.signer_secret, 0, sizeof(fixture.signer_secret));

    vd_write(dir, "engine/entry/main.c", "int main(void){return 1;}\n");
    v.proof_complete = false;
    struct vcs_devloop_anchor_result incomplete = {0};
    vcs_devloop_anchor_cycle(dir, &v, &incomplete);
    VD_CHECK("publication: incomplete proof still anchors",
             incomplete.status == VCS_DEVLOOP_ANCHOR_OK);
    VD_CHECK("publication: incomplete proof never queues",
             incomplete.publication_status == VCS_DEVLOOP_PUBLICATION_NONE);

    return failures;
}

/* ── test: fail-open when .zvcs/ cannot be created ─────────────────── */
static int t_fail_open(const char *dir)
{
    int failures = 0;

    vd_write(dir, "readme.txt", "hi\n");

    /* Block .zvcs/ from ever being created: put a regular file where the
     * directory needs to go, so vcs_object_store_init's mkdir() fails with
     * ENOTDIR (not EEXIST) and vcs_open() returns NULL. */
    char blocker[4096];
    snprintf(blocker, sizeof(blocker), "%s/.zvcs", dir);
    FILE *f = fopen(blocker, "wb");
    VD_CHECK("fail-open: blocker file created", f != NULL);
    if (f) fclose(f);

    struct vcs_devloop_verdict v = {0};
    v.verdict_status = 0;
    v.phase = "resident_commit";
    struct vcs_devloop_anchor_result ar = {0};
    vcs_devloop_anchor_cycle(dir, &v, &ar);
    VD_CHECK("fail-open: status ERROR (not a crash)",
             ar.status == VCS_DEVLOOP_ANCHOR_ERROR);
    VD_CHECK("fail-open: error message set", ar.error[0] != '\0');

    unlink(blocker);
    return failures;
}

static int t_accepted_work_ambiguity(const char *dir)
{
    int failures = 0;
    vd_write(dir, "engine/entry/main.c", "int main(void){return 0;}\n");
    uint8_t source_root[32];
    VD_CHECK("ambiguity: source tree captures",
             vcs_tree_capture_path(dir, source_root) == VCS_OK);
    struct vd_accepted_fixture first, second;
    const int64_t now = 1700000000;
    VD_CHECK("ambiguity: first accepted work stores",
             vd_accepted_fixture_create(
                 dir, source_root, now, 0x52, &first));
    VD_CHECK("ambiguity: distinct second accepted work stores",
             vd_accepted_fixture_create(
                 dir, source_root, now, 0x72, &second) &&
             memcmp(first.accepted.task_root,
                    second.accepted.task_root, 32) != 0);
    char ledger[4096];
    (void)snprintf(ledger, sizeof(ledger), "%s/ledger", dir);
    VD_CHECK("ambiguity: ledger directory creates",
             mkdir(ledger, 0700) == 0);
    (void)snprintf(ledger, sizeof(ledger), "%s/ledger/node.db", dir);
    struct node_db ndb = {0};
    VD_CHECK("ambiguity: ledger opens", node_db_open(&ndb, ledger));
    char source_hex[65];
    zcl_hex_encode(source_root, 32, source_hex);
    struct zcode_accepted_work_status accepted;
    struct zcl_result result = zcode_accepted_work_find(
        &ndb, dir, source_hex, now, true, &accepted);
    VD_CHECK("ambiguity: two accepted works for one source fail closed",
             !result.ok &&
             strcmp(result.message,
                    "accepted-work-source-ambiguous") == 0);
    node_db_close(&ndb);
    memset(first.signer_secret, 0, sizeof(first.signer_secret));
    memset(second.signer_secret, 0, sizeof(second.signer_secret));
    return failures;
}

/* ── test: sealed-path change is refused, and does not advance HEAD ── */
static int t_sealed_refusal(const char *dir)
{
    int failures = 0;

    vd_write(dir, ".zvcs/sealed_paths", "sealed/\n");
    vd_write(dir, "sealed/consensus.txt", "RULE=1\n");
    vd_write(dir, "readme.txt", "hi\n");

    struct vcs_devloop_verdict v = {0};
    v.verdict_status = 0;
    v.phase = "resident_commit";

    struct vcs_devloop_anchor_result ar1 = {0};
    vcs_devloop_anchor_cycle(dir, &v, &ar1);
    VD_CHECK("sealed: initial anchor pins OK",
             ar1.status == VCS_DEVLOOP_ANCHOR_OK);

    /* Edit the sealed file -> the next anchor is refused, not crashed. */
    vd_write(dir, "sealed/consensus.txt", "RULE=2\n");
    struct vcs_devloop_anchor_result ar2 = {0};
    vcs_devloop_anchor_cycle(dir, &v, &ar2);
    VD_CHECK("sealed: refusal surfaced",
             ar2.status == VCS_DEVLOOP_ANCHOR_REFUSED);
    VD_CHECK("sealed: refusal error set", ar2.error[0] != '\0');

    /* HEAD did not move: the refused cycle recorded nothing. */
    struct vcs_repo *r = vcs_open(dir);
    VD_CHECK("sealed: reopen", r != NULL);
    if (r) {
        uint8_t head[32];
        bool found = false;
        bool got_head = vcs_index_ref_get(vcs_repo_index(r), "HEAD", head,
                                          &found);
        VD_CHECK("sealed: HEAD readable", got_head && found);
        VD_CHECK("sealed: HEAD unchanged (refusal did not commit)",
                 got_head && found &&
                 memcmp(head, ar1.commit_id, 32) == 0);
        vcs_close(r);
    }

    return failures;
}

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed accepted-work receipt ───────────
 * Keys are deterministic and every secret is cleansed on every path. */

#define VD_PQ_FILL 0xa5u
#define VD_PQ_OUT_SLACK 66u
#define VD_PQ_OUT_CAP (ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES + VD_PQ_OUT_SLACK)
#define VD_PQ_LEN_SENTINEL (SIZE_MAX - 0x1234u)

struct vd_pq_key {
    uint8_t pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    uint8_t sk[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES];
};

struct vd_pq_random {
    uint8_t seed;
    size_t position;
};

/* Keygen randomness as a fixed byte stream, so test keys never vary. */
static bool vd_pq_seeded_random(void *ctx, uint8_t *out, size_t len)
{
    struct vd_pq_random *random = ctx;
    for (size_t i = 0u; i < len; i++)
        out[i] = (uint8_t)(random->seed +
                           0x31u * (uint8_t)(random->position + i));
    random->position += len;
    return true;
}

static bool vd_pq_keygen(struct vd_pq_key *key, uint8_t seed)
{
    struct vd_pq_random random = {seed, 0u};
    return zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, vd_pq_seeded_random,
                             &random, key->pk, sizeof key->pk, key->sk,
                             sizeof key->sk) == ZCL_SLHDSA_OK;
}

static void vd_pq_record_fill(struct zcode_accepted_work_pq *rec,
                              const struct vd_pq_key *acceptor,
                              const struct vd_pq_key *worker)
{
    static const char lane_name[] = "lane.a_9-x";
    memset(rec, 0, sizeof *rec);
    vd_root(rec->task_root, 0x11);
    vd_root(rec->candidate_root, 0x22);
    vd_root(rec->review_quorum_root, 0x33);
    vd_root(rec->repro_root, 0x44);
    memcpy(rec->acceptor_pk, acceptor->pk, sizeof rec->acceptor_pk);
    memcpy(rec->worker_pk, worker->pk, sizeof rec->worker_pk);
    rec->accepted_at_unix = 1700000000u;
    rec->accept_flags = ZCODE_ACCEPTED_WORK_PQ_ACCEPT_FLAG_MASK;
    memcpy(rec->lane_name, lane_name, sizeof lane_name);
}

/* Every field, the signature included. */
static bool vd_pq_records_equal(const struct zcode_accepted_work_pq *a,
                                const struct zcode_accepted_work_pq *b)
{
    return memcmp(a->task_root, b->task_root, sizeof a->task_root) == 0 &&
           memcmp(a->candidate_root, b->candidate_root,
                  sizeof a->candidate_root) == 0 &&
           memcmp(a->review_quorum_root, b->review_quorum_root,
                  sizeof a->review_quorum_root) == 0 &&
           memcmp(a->repro_root, b->repro_root, sizeof a->repro_root) == 0 &&
           memcmp(a->acceptor_pk, b->acceptor_pk,
                  sizeof a->acceptor_pk) == 0 &&
           memcmp(a->worker_pk, b->worker_pk, sizeof a->worker_pk) == 0 &&
           a->accepted_at_unix == b->accepted_at_unix &&
           a->accept_flags == b->accept_flags &&
           memcmp(a->lane_name, b->lane_name, sizeof a->lane_name) == 0 &&
           memcmp(a->sig, b->sig, ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES) == 0;
}

static int vd_pq_check_roundtrip(const struct vd_pq_key *acceptor,
                                 const struct vd_pq_key *worker,
                                 struct zcode_accepted_work_pq *rec,
                                 uint8_t *wire, size_t *wire_len)
{
    static struct zcode_accepted_work_pq decoded;
    static union {
        uint8_t bytes[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES];
        struct zcode_accepted_work_pq rec;
    } overlay;
    int failures = 0;
    vd_pq_record_fill(rec, acceptor, worker);
    VD_CHECK("accepted_work_pq: the acceptor signs a complete receipt",
             zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk,
                                         wire,
                                         ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES,
                                         wire_len));
    VD_CHECK("accepted_work_pq: the wire is exactly the canonical length",
             *wire_len == ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES);
    VD_CHECK("accepted_work_pq: the pinned acceptor verifies",
             zcode_accepted_work_pq_verify(wire, *wire_len, acceptor->pk,
                                           &decoded));
    memcpy(rec->sig, wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
           ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES);
    VD_CHECK("accepted_work_pq: decoding returns exactly the signed record",
             vd_pq_records_equal(&decoded, rec));
    VD_CHECK("accepted_work_pq: unpinned proves only the named acceptor",
             zcode_accepted_work_pq_verify(wire, *wire_len, nullptr, nullptr));
    VD_CHECK("accepted_work_pq: the receipt binds task, candidate and worker",
             zcode_accepted_work_pq_binds_result(&decoded, rec->task_root,
                                                 rec->candidate_root,
                                                 worker->pk));
    memcpy(overlay.bytes, wire, sizeof overlay.bytes);
    VD_CHECK("accepted_work_pq: the record may decode over the wire",
             zcode_accepted_work_pq_verify(overlay.bytes,
                                           sizeof overlay.bytes,
                                           acceptor->pk, &overlay.rec) &&
             vd_pq_records_equal(&overlay.rec, rec));
    VD_CHECK("accepted_work_pq: the signature is a FIPS 205 envelope signature",
             zcl_slhdsa_envelope_verify(
                 ZCL_SLHDSA_ENV_SHAKE_192S, ZCODE_ACCEPTED_WORK_PQ_DOMAIN,
                 wire, ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, acceptor->pk,
                 sizeof acceptor->pk,
                 wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
                 ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES));
    VD_CHECK("accepted_work_pq: no signature verifies under another domain",
             !zcl_slhdsa_envelope_verify(
                 ZCL_SLHDSA_ENV_SHAKE_192S, "z23.zcode.accepted_work.pq.v2",
                 wire, ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, acceptor->pk,
                 sizeof acceptor->pk,
                 wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
                 ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES));
    return failures;
}

/* The wire table in zcode_accepted_work.h, byte for byte. */
static int vd_pq_check_wire_layout(const uint8_t *wire,
                                   const struct zcode_accepted_work_pq *rec)
{
    static const uint8_t accepted_le[8] = {0x00, 0xf1, 0x53, 0x65,
                                           0x00, 0x00, 0x00, 0x00};
    const char lane_name[ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES] = "lane.a_9-x";
    int failures = 0;
    VD_CHECK("accepted_work_pq wire: magic at 0",
             memcmp(wire, "ZCAWPQ\r\n",
                    ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES) == 0);
    VD_CHECK("accepted_work_pq wire: version 1 at 8 and algorithm 1 at 9",
             wire[8] == ZCODE_ACCEPTED_WORK_PQ_VERSION &&
             wire[9] == ZCODE_ACCEPTED_WORK_PQ_ALG);
    VD_CHECK("accepted_work_pq wire: task_root at 10",
             memcmp(wire + 10, rec->task_root, sizeof rec->task_root) == 0);
    VD_CHECK("accepted_work_pq wire: candidate_root at 42",
             memcmp(wire + 42, rec->candidate_root,
                    sizeof rec->candidate_root) == 0);
    VD_CHECK("accepted_work_pq wire: review_quorum_root at 74",
             memcmp(wire + 74, rec->review_quorum_root,
                    sizeof rec->review_quorum_root) == 0);
    VD_CHECK("accepted_work_pq wire: repro_root at 106",
             memcmp(wire + 106, rec->repro_root, sizeof rec->repro_root) == 0);
    VD_CHECK("accepted_work_pq wire: acceptor_pk at 138",
             memcmp(wire + 138, rec->acceptor_pk,
                    sizeof rec->acceptor_pk) == 0);
    VD_CHECK("accepted_work_pq wire: worker_pk at 186",
             memcmp(wire + 186, rec->worker_pk, sizeof rec->worker_pk) == 0);
    VD_CHECK("accepted_work_pq wire: accepted_at_unix little-endian at 234",
             memcmp(wire + 234, accepted_le, sizeof accepted_le) == 0);
    VD_CHECK("accepted_work_pq wire: accept_flags little-endian at 242",
             wire[242] == ZCODE_ACCEPTED_WORK_PQ_ACCEPT_FLAG_MASK &&
             wire[243] == 0 && wire[244] == 0 && wire[245] == 0);
    VD_CHECK("accepted_work_pq wire: lane_name at 246 with a zero tail",
             memcmp(wire + 246, lane_name, sizeof lane_name) == 0);
    VD_CHECK("accepted_work_pq wire: signature at 310",
             memcmp(wire + 310, rec->sig,
                    ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES) == 0);
    return failures;
}

/* One byte of the wire at a time: each flip must void the receipt. */
struct vd_pq_wire_byte {
    size_t offset;
    const char *label;
};

static const struct vd_pq_wire_byte vd_pq_wire_bytes[] = {
    {0u, "accepted_work_pq verify: a flipped magic byte is refused"},
    {7u, "accepted_work_pq verify: a flipped magic line feed is refused"},
    {8u, "accepted_work_pq verify: another version is refused"},
    {9u, "accepted_work_pq verify: another algorithm is refused"},
    {10u, "accepted_work_pq verify: a flipped task_root byte is refused"},
    {42u, "accepted_work_pq verify: a flipped candidate_root byte is refused"},
    {74u,
     "accepted_work_pq verify: a flipped review_quorum_root byte is refused"},
    {106u, "accepted_work_pq verify: a flipped repro_root byte is refused"},
    {138u, "accepted_work_pq verify: a flipped acceptor_pk byte is refused"},
    {186u, "accepted_work_pq verify: a flipped worker_pk byte is refused"},
    {234u,
     "accepted_work_pq verify: a flipped accepted_at_unix byte is refused"},
    {242u, "accepted_work_pq verify: a flipped accept_flags byte is refused"},
    {246u, "accepted_work_pq verify: a flipped lane_name byte is refused"},
    {309u, "accepted_work_pq verify: a flipped lane_name tail byte is refused"},
    {ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
     "accepted_work_pq verify: a flipped first signature byte is refused"},
    {ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES + 8112u,
     "accepted_work_pq verify: a flipped middle signature byte is refused"},
    {ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES - 1u,
     "accepted_work_pq verify: a flipped last signature byte is refused"},
};

static int vd_pq_check_verify_bytes(uint8_t *wire, size_t wire_len,
                                    const struct vd_pq_key *acceptor)
{
    int failures = 0;
    size_t count = sizeof vd_pq_wire_bytes / sizeof vd_pq_wire_bytes[0];
    for (size_t i = 0u; i < count; i++) {
        const struct vd_pq_wire_byte *byte = &vd_pq_wire_bytes[i];
        wire[byte->offset] ^= 1u;
        VD_CHECK(byte->label,
                 !zcode_accepted_work_pq_verify(
                     wire, ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES, acceptor->pk,
                     nullptr));
        wire[byte->offset] ^= 1u;
    }
    VD_CHECK("accepted_work_pq verify: the restored wire verifies again",
             zcode_accepted_work_pq_verify(wire, wire_len, acceptor->pk,
                                           nullptr));
    return failures;
}

static int vd_pq_check_verify_refusals(
    const uint8_t *wire, size_t wire_len, const struct vd_pq_key *acceptor,
    const struct vd_pq_key *worker)
{
    static uint8_t longer[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES + 1u];
    static struct zcode_accepted_work_pq refused, twin;
    uint8_t pin[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    int failures = 0;
    VD_CHECK("accepted_work_pq verify: a wire one byte short is refused",
             !zcode_accepted_work_pq_verify(
                 wire, ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES - 1u, acceptor->pk,
                 nullptr));
    VD_CHECK("accepted_work_pq verify: a body without its signature is refused",
             !zcode_accepted_work_pq_verify(
                 wire, ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, acceptor->pk,
                 nullptr));
    VD_CHECK("accepted_work_pq verify: an empty wire is refused",
             !zcode_accepted_work_pq_verify(wire, 0u, acceptor->pk, nullptr));
    VD_CHECK("accepted_work_pq verify: a NULL wire is refused",
             !zcode_accepted_work_pq_verify(
                 nullptr, ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES, acceptor->pk,
                 nullptr));
    memcpy(longer, wire, ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES);
    longer[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES] = 0u;
    VD_CHECK("accepted_work_pq verify: a trailing byte is refused",
             !zcode_accepted_work_pq_verify(longer, sizeof longer,
                                            acceptor->pk, nullptr));
    VD_CHECK("accepted_work_pq verify: the worker's key is not the acceptor",
             !zcode_accepted_work_pq_verify(wire, wire_len, worker->pk,
                                            nullptr));
    memcpy(pin, acceptor->pk, sizeof pin);
    pin[0] ^= 1u;
    VD_CHECK("accepted_work_pq verify: a pin one bit off is refused",
             !zcode_accepted_work_pq_verify(wire, wire_len, pin, nullptr));
    memset(&twin, VD_PQ_FILL, sizeof twin);
    memset(&refused, VD_PQ_FILL, sizeof refused);
    VD_CHECK("accepted_work_pq verify: a refused pin leaves output untouched",
             !zcode_accepted_work_pq_verify(wire, wire_len, worker->pk,
                                            &refused) &&
             memcmp(&refused, &twin, sizeof refused) == 0);
    return failures;
}

/* The worker signs under its own key, naming itself acceptor and the real
 * acceptor as worker. The signature is valid; only the acceptor pin
 * distinguishes it from a real receipt. */
static int vd_pq_check_pin_authority(const struct vd_pq_key *acceptor,
                                     const struct vd_pq_key *worker,
                                     const struct zcode_accepted_work_pq *rec)
{
    static struct zcode_accepted_work_pq forged;
    static uint8_t wire[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES];
    size_t wire_len = 0u;
    int failures = 0;
    forged = *rec;
    memcpy(forged.acceptor_pk, worker->pk, sizeof forged.acceptor_pk);
    memcpy(forged.worker_pk, acceptor->pk, sizeof forged.worker_pk);
    VD_CHECK("accepted_work_pq pin: the worker can self-sign a receipt",
             zcode_accepted_work_pq_sign(&forged, worker->pk, worker->sk,
                                         wire, sizeof wire, &wire_len));
    VD_CHECK("accepted_work_pq pin: only the acceptor's pin refuses the worker",
             !zcode_accepted_work_pq_verify(wire, wire_len, acceptor->pk,
                                            nullptr) &&
             zcode_accepted_work_pq_verify(wire, wire_len, worker->pk,
                                           nullptr) &&
             zcode_accepted_work_pq_verify(wire, wire_len, nullptr, nullptr));
    return failures;
}

/* One refused sign: false, with the output bytes and length untouched. The
 * twin holds what an untouched output still looks like. */
static bool vd_pq_sign_refused_untouched(
    const struct zcode_accepted_work_pq *rec, const uint8_t *pk,
    const uint8_t *sk, size_t out_cap)
{
    static uint8_t out[VD_PQ_OUT_CAP], twin[VD_PQ_OUT_CAP];
    size_t out_len = 0u;
    memset(twin, VD_PQ_FILL, sizeof twin);
    memset(out, VD_PQ_FILL, sizeof out);
    out_len = VD_PQ_LEN_SENTINEL;
    return !zcode_accepted_work_pq_sign(rec, pk, sk, out, out_cap, &out_len) &&
           out_len == VD_PQ_LEN_SENTINEL &&
           memcmp(out, twin, sizeof out) == 0;
}

/* One way to break a record: copy `bytes` over `len` bytes at `offset`, or
 * fill them with `fill` when bytes is NULL. */
struct vd_pq_field_poison {
    size_t offset;
    const void *bytes;
    uint8_t fill;
    size_t len;
    const char *label;
};

#define VD_PQ_FIELD(member) (offsetof(struct zcode_accepted_work_pq, member))

static const struct vd_pq_field_poison vd_pq_field_poisons[] = {
    {VD_PQ_FIELD(task_root), nullptr, 0, ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES,
     "accepted_work_pq sign: a zero task_root is refused"},
    {VD_PQ_FIELD(candidate_root), nullptr, 0, ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES,
     "accepted_work_pq sign: a zero candidate_root is refused"},
    {VD_PQ_FIELD(review_quorum_root), nullptr, 0,
     ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES,
     "accepted_work_pq sign: a zero review_quorum_root is refused"},
    {VD_PQ_FIELD(repro_root), nullptr, 0, ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES,
     "accepted_work_pq sign: a zero repro_root is refused"},
    {VD_PQ_FIELD(acceptor_pk), nullptr, 0, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
     "accepted_work_pq sign: a zero acceptor_pk is refused"},
    {VD_PQ_FIELD(worker_pk), nullptr, 0, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
     "accepted_work_pq sign: a zero worker_pk is refused"},
    {VD_PQ_FIELD(accept_flags), nullptr, 0xff, 4u,
     "accepted_work_pq sign: an unknown accept_flags bit is refused"},
    {VD_PQ_FIELD(lane_name), nullptr, 0, 1u,
     "accepted_work_pq sign: an empty lane_name is refused"},
    {VD_PQ_FIELD(lane_name), nullptr, 'a',
     ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES,
     "accepted_work_pq sign: an unterminated lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "Lane", 0, 4u,
     "accepted_work_pq sign: an uppercase lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane name", 0, 9u,
     "accepted_work_pq sign: a space in lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane/name", 0, 9u,
     "accepted_work_pq sign: a slash in lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane:name", 0, 9u,
     "accepted_work_pq sign: a colon in lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane\n", 0, 5u,
     "accepted_work_pq sign: a control byte in lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane\xff", 0, 5u,
     "accepted_work_pq sign: a non-ASCII lane_name is refused"},
    {VD_PQ_FIELD(lane_name), "lane\0x", 0, 6u,
     "accepted_work_pq sign: bytes after the lane_name terminator are refused"},
};

static int vd_pq_check_sign_fields(const struct vd_pq_key *acceptor,
                                   const struct zcode_accepted_work_pq *rec)
{
    static struct zcode_accepted_work_pq broken;
    const size_t cap = ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES;
    size_t count = sizeof vd_pq_field_poisons / sizeof vd_pq_field_poisons[0];
    int failures = 0;
    for (size_t i = 0u; i < count; i++) {
        const struct vd_pq_field_poison *poison = &vd_pq_field_poisons[i];
        uint8_t *field = (uint8_t *)&broken + poison->offset;
        broken = *rec;
        if (poison->bytes)
            memcpy(field, poison->bytes, poison->len);
        else
            memset(field, poison->fill, poison->len);
        VD_CHECK(poison->label,
                 vd_pq_sign_refused_untouched(&broken, acceptor->pk,
                                              acceptor->sk, cap));
    }
    return failures;
}

static int vd_pq_check_sign_arguments(const struct vd_pq_key *acceptor,
                                      const struct vd_pq_key *worker,
                                      const struct zcode_accepted_work_pq *rec)
{
    static struct zcode_accepted_work_pq self_accepted;
    static uint8_t out[VD_PQ_OUT_CAP], twin[VD_PQ_OUT_CAP];
    uint8_t forged[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES];
    const size_t cap = ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES;
    size_t out_len = 0u;
    int failures = 0;
    memset(twin, VD_PQ_FILL, sizeof twin);
    self_accepted = *rec;
    memcpy(self_accepted.worker_pk, self_accepted.acceptor_pk,
           sizeof self_accepted.worker_pk);
    VD_CHECK("accepted_work_pq sign: accepting one's own work is refused",
             vd_pq_sign_refused_untouched(&self_accepted, acceptor->pk,
                                          acceptor->sk, cap));
    VD_CHECK("accepted_work_pq sign: a public key other than the record's "
             "acceptor is refused",
             vd_pq_sign_refused_untouched(rec, worker->pk, worker->sk, cap));
    VD_CHECK("accepted_work_pq sign: another key's secret is refused",
             vd_pq_sign_refused_untouched(rec, acceptor->pk, worker->sk, cap));
    /* The seed and prf of the worker under the acceptor's public key: both
     * key comparisons pass, so only the self-verification can refuse it. */
    memcpy(forged, worker->sk, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    memcpy(forged + ZCODE_ACCEPTED_WORK_PQ_PK_BYTES, acceptor->pk,
           ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    VD_CHECK("accepted_work_pq sign: a secret that merely claims the key "
             "is refused",
             vd_pq_sign_refused_untouched(rec, acceptor->pk, forged, cap));
    memory_cleanse(forged, sizeof forged);
    memset(out, VD_PQ_FILL, sizeof out);
    out_len = VD_PQ_LEN_SENTINEL;
    VD_CHECK("accepted_work_pq sign: a NULL record, key, output or "
             "length is refused",
             !zcode_accepted_work_pq_sign(nullptr, acceptor->pk, acceptor->sk,
                                          out, sizeof out, &out_len) &&
             !zcode_accepted_work_pq_sign(rec, nullptr, acceptor->sk,
                                          out, sizeof out, &out_len) &&
             !zcode_accepted_work_pq_sign(rec, acceptor->pk, nullptr,
                                          out, sizeof out, &out_len) &&
             !zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk,
                                          nullptr, sizeof out, &out_len) &&
             !zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk,
                                          out, sizeof out, nullptr) &&
             out_len == VD_PQ_LEN_SENTINEL &&
             memcmp(out, twin, sizeof out) == 0);
    VD_CHECK("accepted_work_pq sign: a capacity below the wire size is refused",
             !zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk, out,
                                          cap - 1u, &out_len) &&
             !zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk, out,
                                          0u, &out_len) &&
             out_len == VD_PQ_LEN_SENTINEL &&
             memcmp(out, twin, sizeof out) == 0);
    return failures;
}

/* One arena backs every argument so any two can be made to overlap. It is
 * one byte array, larger than any access through a pointer derived from it.
 * The slots are packed back to back, so the control sign below also proves
 * that spans which merely touch are disjoint. */
struct vd_pq_storage {
    struct zcode_accepted_work_pq rec;
    uint8_t pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    uint8_t sk[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES];
    uint8_t out[VD_PQ_OUT_CAP];
    size_t len;
};

enum {
    VD_PQ_PK = offsetof(struct vd_pq_storage, pk),
    VD_PQ_SK = offsetof(struct vd_pq_storage, sk),
    VD_PQ_OUT = offsetof(struct vd_pq_storage, out),
    VD_PQ_LEN = offsetof(struct vd_pq_storage, len),
    VD_PQ_ARENA_BYTES = 33792
};

union vd_pq_arena {
    uint8_t bytes[VD_PQ_ARENA_BYTES];
    struct vd_pq_storage slots;
};

static_assert(VD_PQ_PK == sizeof(struct zcode_accepted_work_pq),
              "the record slot is exactly the record");
static_assert(VD_PQ_SK == VD_PQ_PK + ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
              "the public key follows the record");
static_assert(VD_PQ_OUT == VD_PQ_SK + ZCODE_ACCEPTED_WORK_PQ_SK_BYTES,
              "the output follows the secret key");
static_assert(VD_PQ_LEN == VD_PQ_OUT + VD_PQ_OUT_CAP,
              "the length follows the whole output capacity");
static_assert(VD_PQ_LEN % _Alignof(size_t) == 0,
              "the length slot is aligned for size_t");
static_assert(VD_PQ_LEN + sizeof(size_t) <= VD_PQ_ARENA_BYTES,
              "the length slot ends inside the arena");

static union vd_pq_arena vd_pq_arena;
static union vd_pq_arena vd_pq_arena_before;

struct vd_pq_slots {
    struct zcode_accepted_work_pq *rec;
    const uint8_t *pk;
    const uint8_t *sk;
    uint8_t *out;
    size_t *out_len;
};

/* Valid arguments in disjoint slots. */
static struct vd_pq_slots vd_pq_slots_load(
    const struct zcode_accepted_work_pq *rec, const struct vd_pq_key *acceptor)
{
    memset(&vd_pq_arena, 0, sizeof vd_pq_arena);
    memcpy(&vd_pq_arena.slots.rec, rec, sizeof vd_pq_arena.slots.rec);
    memcpy(vd_pq_arena.bytes + VD_PQ_PK, acceptor->pk,
           ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    memcpy(vd_pq_arena.bytes + VD_PQ_SK, acceptor->sk,
           ZCODE_ACCEPTED_WORK_PQ_SK_BYTES);
    memset(vd_pq_arena.bytes + VD_PQ_OUT, VD_PQ_FILL, VD_PQ_OUT_CAP);
    vd_pq_arena.slots.len = VD_PQ_LEN_SENTINEL;
    return (struct vd_pq_slots){
        &vd_pq_arena.slots.rec,
        vd_pq_arena.bytes + VD_PQ_PK,
        vd_pq_arena.bytes + VD_PQ_SK,
        vd_pq_arena.bytes + VD_PQ_OUT,
        &vd_pq_arena.slots.len,
    };
}

/* One refused call leaves every arena byte as it was. */
static bool vd_pq_sign_refused_unchanged(struct vd_pq_slots slots)
{
    vd_pq_arena_before = vd_pq_arena;
    return !zcode_accepted_work_pq_sign(slots.rec, slots.pk, slots.sk,
                                        slots.out, VD_PQ_OUT_CAP,
                                        slots.out_len) &&
           memcmp(&vd_pq_arena, &vd_pq_arena_before,
                  sizeof vd_pq_arena) == 0;
}

static int vd_pq_check_sign_alias(const struct vd_pq_key *acceptor,
                                  const struct zcode_accepted_work_pq *rec,
                                  const uint8_t *wire)
{
    uint8_t *bytes = vd_pq_arena.bytes;
    struct vd_pq_slots slots = vd_pq_slots_load(rec, acceptor);
    struct vd_pq_slots alias = slots;
    uint8_t *moved = nullptr;
    int failures = 0;
    /* Control: slots packed back to back sign, reproduce the wire and stop
     * at it, leaving the unused part of the capacity as it was. */
    vd_pq_arena_before = vd_pq_arena;
    VD_CHECK("accepted_work_pq sign alias: packed arena slots sign",
             zcode_accepted_work_pq_sign(slots.rec, slots.pk, slots.sk,
                                         slots.out, VD_PQ_OUT_CAP,
                                         slots.out_len) &&
             *slots.out_len == ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES &&
             memcmp(slots.out, wire, ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES) == 0 &&
             memcmp(slots.out + ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES,
                    vd_pq_arena_before.bytes + VD_PQ_OUT +
                        ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES,
                    VD_PQ_OUT_SLACK) == 0);
    slots = vd_pq_slots_load(rec, acceptor);
    alias = slots;
    alias.pk = alias.sk + ZCODE_ACCEPTED_WORK_PQ_PK_BYTES;
    VD_CHECK("accepted_work_pq sign alias: public key read from inside the "
             "secret key is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.pk = bytes + 16000u;
    memcpy(bytes + 16000u, acceptor->pk, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    VD_CHECK("accepted_work_pq sign alias: public key inside the record "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.sk = bytes + 16100u;
    memcpy(bytes + 16100u, acceptor->sk, ZCODE_ACCEPTED_WORK_PQ_SK_BYTES);
    VD_CHECK("accepted_work_pq sign alias: secret key inside the record "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    /* Only the record's last byte lies under the output. The keys move to
     * the free tail of the arena, so no second pair overlaps. */
    alias = slots;
    alias.out = bytes + VD_PQ_PK - 1u;
    alias.pk = bytes + 33300u;
    alias.sk = bytes + 33400u;
    memcpy(bytes + 33300u, acceptor->pk, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    memcpy(bytes + 33400u, acceptor->sk, ZCODE_ACCEPTED_WORK_PQ_SK_BYTES);
    VD_CHECK("accepted_work_pq sign alias: output sharing the record's "
             "last byte is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.sk = moved = alias.out - ZCODE_ACCEPTED_WORK_PQ_SK_BYTES + 1u;
    memcpy(moved, acceptor->sk, ZCODE_ACCEPTED_WORK_PQ_SK_BYTES);
    VD_CHECK("accepted_work_pq sign alias: output sharing the secret key's "
             "last byte is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.pk = moved = alias.out + 100u;
    memcpy(moved, acceptor->pk, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES);
    VD_CHECK("accepted_work_pq sign alias: public key inside the output "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out_len = (size_t *)((uint8_t *)alias.rec + 304u);
    VD_CHECK("accepted_work_pq sign alias: length inside the record "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out_len = (size_t *)(bytes + VD_PQ_PK);
    VD_CHECK("accepted_work_pq sign alias: length over the public key "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out_len = (size_t *)(alias.sk + 88u);
    VD_CHECK("accepted_work_pq sign alias: length inside the secret key "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out_len = (size_t *)(alias.out + 64u);
    VD_CHECK("accepted_work_pq sign alias: length inside the output "
             "is refused",
             vd_pq_sign_refused_unchanged(alias));
    /* Past the written wire but inside out_cap: still an overlap. The
     * length moves to the free tail, so the secret key and the output are
     * the only overlapping pair. */
    alias = slots;
    alias.sk = moved = alias.out + ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES + 16u;
    memcpy(moved, acceptor->sk, ZCODE_ACCEPTED_WORK_PQ_SK_BYTES);
    alias.out_len = (size_t *)(bytes + 33504u);
    VD_CHECK("accepted_work_pq sign alias: an input in the unused part of "
             "the output capacity is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out = (uint8_t *)(UINTPTR_MAX - 31u);
    VD_CHECK("accepted_work_pq sign alias: an output running past the top of "
             "the address space is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.sk = (const uint8_t *)(UINTPTR_MAX -
                                 ZCODE_ACCEPTED_WORK_PQ_SK_BYTES + 1u);
    VD_CHECK("accepted_work_pq sign alias: a secret key ending exactly at the "
             "top of the address space is refused",
             vd_pq_sign_refused_unchanged(alias));
    alias = slots;
    alias.out_len = (size_t *)(UINTPTR_MAX - sizeof(size_t) + 1u);
    VD_CHECK("accepted_work_pq sign alias: a length ending exactly at the top "
             "of the address space is refused",
             vd_pq_sign_refused_unchanged(alias));
    memory_cleanse(&vd_pq_arena, sizeof vd_pq_arena);
    memory_cleanse(&vd_pq_arena_before, sizeof vd_pq_arena_before);
    return failures;
}

/* The shortest and the longest name, each through a real signature. */
static int vd_pq_check_lane_names(const struct vd_pq_key *acceptor,
                                  const struct vd_pq_key *worker,
                                  struct zcode_accepted_work_pq *rec)
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789._-";
    static const char *const labels[] = {
        "accepted_work_pq lane_name: a one-byte name signs and verifies",
        "accepted_work_pq lane_name: a 63-byte name signs and verifies",
    };
    static struct zcode_accepted_work_pq decoded;
    static uint8_t wire[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES];
    size_t wire_len = 0u;
    int failures = 0;
    for (size_t i = 0u; i < 2u; i++) {
        vd_pq_record_fill(rec, acceptor, worker);
        if (i == 0u) {
            memset(rec->lane_name, 0, sizeof rec->lane_name);
            rec->lane_name[0] = 'a';
        } else {
            for (size_t j = 0u; j < ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES - 1u;
                 j++)
                rec->lane_name[j] = alphabet[j % (sizeof alphabet - 1u)];
        }
        memset(&decoded, VD_PQ_FILL, sizeof decoded);
        VD_CHECK(labels[i],
                 zcode_accepted_work_pq_sign(rec, acceptor->pk, acceptor->sk,
                                             wire, sizeof wire, &wire_len) &&
                 zcode_accepted_work_pq_verify(wire, wire_len, acceptor->pk,
                                               &decoded) &&
                 memcmp(decoded.lane_name, rec->lane_name,
                        sizeof decoded.lane_name) == 0);
    }
    return failures;
}

static int vd_pq_check_binds(const struct zcode_accepted_work_pq *rec,
                             const struct vd_pq_key *acceptor)
{
    static struct zcode_accepted_work_pq other;
    uint8_t task_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t candidate_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t worker_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    int failures = 0;
    memcpy(task_root, rec->task_root, sizeof task_root);
    memcpy(candidate_root, rec->candidate_root, sizeof candidate_root);
    memcpy(worker_pk, rec->worker_pk, sizeof worker_pk);
    VD_CHECK("accepted_work_pq binds: the signed record binds its own result",
             zcode_accepted_work_pq_binds_result(rec, task_root,
                                                 candidate_root, worker_pk));
    task_root[31] ^= 1u;
    VD_CHECK("accepted_work_pq binds: a task root one bit off is not bound",
             !zcode_accepted_work_pq_binds_result(rec, task_root,
                                                  candidate_root, worker_pk));
    task_root[31] ^= 1u;
    candidate_root[0] ^= 1u;
    VD_CHECK("accepted_work_pq binds: a candidate root one bit off is "
             "not bound",
             !zcode_accepted_work_pq_binds_result(rec, task_root,
                                                  candidate_root, worker_pk));
    candidate_root[0] ^= 1u;
    worker_pk[47] ^= 1u;
    VD_CHECK("accepted_work_pq binds: a worker key one bit off is not bound",
             !zcode_accepted_work_pq_binds_result(rec, task_root,
                                                  candidate_root, worker_pk));
    worker_pk[47] ^= 1u;
    VD_CHECK("accepted_work_pq binds: the acceptor is never the bound worker",
             !zcode_accepted_work_pq_binds_result(rec, task_root,
                                                  candidate_root,
                                                  acceptor->pk));
    VD_CHECK("accepted_work_pq binds: a NULL argument is not bound",
             !zcode_accepted_work_pq_binds_result(nullptr, task_root,
                                                  candidate_root, worker_pk) &&
             !zcode_accepted_work_pq_binds_result(rec, nullptr,
                                                  candidate_root, worker_pk) &&
             !zcode_accepted_work_pq_binds_result(rec, task_root, nullptr,
                                                  worker_pk) &&
             !zcode_accepted_work_pq_binds_result(rec, task_root,
                                                  candidate_root, nullptr));
    other = *rec;
    other.review_quorum_root[0] ^= 1u;
    other.repro_root[0] ^= 1u;
    other.accepted_at_unix += 1u;
    other.accept_flags = 0u;
    other.lane_name[0] = 'z';
    VD_CHECK("accepted_work_pq binds: only task, candidate and worker decide",
             zcode_accepted_work_pq_binds_result(&other, task_root,
                                                 candidate_root, worker_pk));
    return failures;
}

/* ── test: FIPS 205 signed accepted-work receipt ─────────────────────── */
static int t_accepted_work_pq(void)
{
    static struct vd_pq_key acceptor, worker;
    static struct zcode_accepted_work_pq rec;
    static uint8_t wire[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES];
    size_t wire_len = 0u;
    int failures = 0;
    memset(&acceptor, 0, sizeof acceptor);
    memset(&worker, 0, sizeof worker);
    VD_CHECK("accepted_work_pq: deterministic acceptor and worker keys",
             vd_pq_keygen(&acceptor, 0xa1u) && vd_pq_keygen(&worker, 0x5cu) &&
             memcmp(acceptor.pk, worker.pk, sizeof acceptor.pk) != 0);
    failures += vd_pq_check_roundtrip(&acceptor, &worker, &rec, wire,
                                      &wire_len);
    failures += vd_pq_check_wire_layout(wire, &rec);
    failures += vd_pq_check_verify_bytes(wire, wire_len, &acceptor);
    failures += vd_pq_check_verify_refusals(wire, wire_len, &acceptor,
                                            &worker);
    failures += vd_pq_check_pin_authority(&acceptor, &worker, &rec);
    failures += vd_pq_check_sign_fields(&acceptor, &rec);
    failures += vd_pq_check_sign_arguments(&acceptor, &worker, &rec);
    failures += vd_pq_check_sign_alias(&acceptor, &rec, wire);
    failures += vd_pq_check_lane_names(&acceptor, &worker, &rec);
    failures += vd_pq_check_binds(&rec, &acceptor);
    memory_cleanse(acceptor.sk, sizeof acceptor.sk);
    memory_cleanse(worker.sk, sizeof worker.sk);
    return failures;
}

int test_vcs_devloop(void)
{
    printf("\n=== vcs_devloop: dev-loop auto-anchor glue ===\n");
    int failures = 0;

    failures += t_hex32();

    char dir[512];

    char receiver[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "replay-source");
    test_make_tmpdir(receiver, sizeof(receiver), "vcs_devloop", "replay-receiver");
    failures += vd_source_replay(dir, receiver);
    test_rm_rf_recursive(receiver);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "ok");
    failures += t_anchor_ok(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "deferred");
    failures += t_initial_anchor_deferred(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "publication");
    failures += t_publication_enqueue(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "ambiguity");
    failures += t_accepted_work_ambiguity(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "failopen");
    failures += t_fail_open(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_devloop", "sealed");
    failures += t_sealed_refusal(dir);
    test_rm_rf_recursive(dir);

    failures += t_accepted_work_pq();

    printf("=== vcs_devloop complete: %d failure(s) ===\n", failures);
    return failures;
}
