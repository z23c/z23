/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the build-fabric v42 schema, leases, and relationships. */

#include "test/test_core.h"
#include "test/accepted_work_fixture.h"
#include "test/build_release_regression_fixture.h"
#include "test/proof_ticket_fixture.h"

#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "models/database.h"
#include "services/build_fabric_service.h"
#include "services/build_fabric_async.h"
#include "services/build_fabric_runtime.h"
#include "services/build_fabric_proof_recovery.h"
#include "services/subordinate_work_admission.h"
#include "services/build_fabric_worker.h"
#include "../../../engine/services/src/build_fabric_worker_internal.h"
#include "services/build_fabric_worker_feedback.h"
#include <errno.h>
#include "services/build_fabric_worker_evidence.h"
#include "config/db_service.h"
#include "config/boot_internal.h"
#include "config/boot_zcode_async_proof.h"
#include "config/boot_zcode_swarm.h"
#include "config/c23_commons_build_profile.h"
#include "config/runtime.h"
#include "services/build_fabric_proof_context.h"
#include "base/hex.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/ed25519.h"
#include "platform/time_compat.h"
#include "platform/path_replace.h"
#include "command/native_command.h"
#include "command/native_zcode_work_map.h"
#include "controllers/api_controller.h"
#include "json/json.h"
#include "rpc/server.h"
#include "vcs/build_action.h"
#include "vcs/build_artifact_manifest.h"
#include "vcs/build_execution_observation.h"
#include "vcs/build_release_qualification.h"
#include "vcs/build_release_regressions.h"
#include "vcs/package_store.h"
#include "vcs/package_manifest.h"
#include "vcs/blob_store.h"
#include "vcs/package_build.h"
#include "vcs/proof_ticket.h"
#include "vcs/proof_reuse.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_work_node.h"
#include "crypto/sha3.h"
#include "sha3/sha3.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "util/safe_alloc.h"
#include "util/util.h"
#include "vcs/vcs.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_work_context.h"
#include "vcs/zcode_work_output.h"
#include "vcs/zcode_work_swarm.h"
#include "sync/sync_state.h"

#include <sqlite3.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char id_a[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char id_b[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char id_c[] =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static const char id_d[] =
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

static_assert(BUILD_FABRIC_PROOF_TICKET_WIRE_BYTES ==
              VCS_PROOF_TICKET_WIRE_BYTES);
static_assert(BUILD_FABRIC_PROOF_CHECKPOINT_WIRE_BYTES ==
              VCS_PROOF_CHECKPOINT_WIRE_BYTES);

static bool bf_open(struct node_db *ndb, char *dir, size_t dir_cap,
                    char *path, size_t path_cap, const char *tag)
{
    test_make_tmpdir(dir, dir_cap, "build_fabric", tag);
    (void)snprintf(path, path_cap, "%s/node.db", dir);
    memset(ndb, 0, sizeof(*ndb));
    return node_db_open(ndb, path);
}

static bool bf_fake_executable(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    if (fd < 0) return false;
    static const char bytes[] = "fixture\n";
    ssize_t written = write(fd, bytes, sizeof(bytes) - 1u);
    bool closed = close(fd) == 0;
    bool ok = written == (ssize_t)(sizeof(bytes) - 1u) && closed;
    if (!ok) (void)unlink(path);
    return ok;
}

static int test_bf_production_verifier_selection(void)
{
    int failures = 0;
    TEST("build_fabric: shipped node selects release verifier over dev sibling") {
        char dir[256], build[320], bin[384], release[448], development[448],
             selected[448];
        test_make_tmpdir(dir, sizeof(dir), "build_fabric", "verifier_role");
        ASSERT(snprintf(build, sizeof(build), "%s/build", dir) > 0 &&
               strlen(build) < sizeof(build) - 1u);
        ASSERT(snprintf(bin, sizeof(bin), "%s/bin", build) > 0 &&
               strlen(bin) < sizeof(bin) - 1u);
        ASSERT(mkdir(build, 0700) == 0 && mkdir(bin, 0700) == 0);
        ASSERT(snprintf(release, sizeof(release), "%s/z23-package-verify",
                        bin) > 0 && strlen(release) < sizeof(release) - 1u);
        ASSERT(snprintf(development, sizeof(development),
                        "%s/z23-package-verify-dev", bin) > 0 &&
               strlen(development) < sizeof(development) - 1u);
        ASSERT(bf_fake_executable(release) && bf_fake_executable(development));
        ASSERT(build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23", dir, selected, sizeof(selected)).ok);
        ASSERT_STR_EQ(selected, release);
        ASSERT(build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/zclassic23", dir, selected, sizeof(selected)).ok);
        ASSERT_STR_EQ(selected, release);
        ASSERT(build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23-dev", dir, selected, sizeof(selected)).ok);
        ASSERT_STR_EQ(selected, development);
        ASSERT(unlink(release) == 0);
        /* Isolate the current-directory fallback from the checkout's real
         * release verifier; restore cwd before any result assertion. */
        char cwd[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(chdir(dir) == 0);
        struct zcl_result missing = build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23", dir, selected, sizeof(selected));
        bool restored = chdir(cwd) == 0;
        ASSERT(restored);
        ASSERT(!missing.ok);
        ASSERT(build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23-dev", dir, selected, sizeof(selected)).ok);
        ASSERT_STR_EQ(selected, development);
        /* A release tree shipped before the z23-* rename carries only the
         * zclassic23-* names; both resolve. */
        char legacy[448];
        ASSERT(unlink(development) == 0);
        ASSERT(chdir(dir) == 0);
        struct zcl_result absent = build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23-dev", dir, selected, sizeof(selected));
        restored = chdir(cwd) == 0;
        ASSERT(restored);
        ASSERT(!absent.ok);
        ASSERT(!build_fabric_worker_verifier_check(NULL).ok);
        ASSERT(snprintf(legacy, sizeof(legacy), "%s/zclassic23-package-verify",
                        bin) > 0 && strlen(legacy) < sizeof(legacy) - 1u);
        ASSERT(bf_fake_executable(legacy));
        ASSERT(build_fabric_worker_verifier_path_for_test(
            "/isolated/bin/z23", dir, selected, sizeof(selected)).ok);
        ASSERT_STR_EQ(selected, legacy);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static void bf_job(struct db_build_job *row)
{
    memset(row, 0, sizeof(*row));
    (void)snprintf(row->job_id, sizeof(row->job_id), "%s", id_a);
    (void)snprintf(row->source_sha256, sizeof(row->source_sha256), "%s", id_b);
    (void)snprintf(row->source_cas_sha3, sizeof(row->source_cas_sha3), "%s", id_c);
    (void)snprintf(row->toolchain_sha3, sizeof(row->toolchain_sha3), "%s", id_d);
    (void)snprintf(row->profile, sizeof(row->profile), "dev-x86-64-v3");
    (void)snprintf(row->state, sizeof(row->state), "PLANNED");
    row->created_at = 100;
    row->updated_at = 100;
}

static void bf_action(struct db_build_action *row)
{
    memset(row, 0, sizeof(*row));
    (void)snprintf(row->action_id, sizeof(row->action_id), "%s", id_b);
    (void)snprintf(row->job_id, sizeof(row->job_id), "%s", id_a);
    row->sequence = 0;
    (void)snprintf(row->kind, sizeof(row->kind),
                   "c23.compile.preprocessed.v1");
    (void)snprintf(row->state, sizeof(row->state), "SNAPSHOTTED");
    (void)snprintf(row->input_root_sha3, sizeof(row->input_root_sha3), "%s",
                   id_c);
    (void)snprintf(row->target, sizeof(row->target), "%s",
                   VCS_BUILD_TARGET_V1);
    uint8_t fixed_flags[32], fixed_environment[32];
    vcs_build_action_v1_fixed_flags_root(fixed_flags);
    vcs_build_action_v1_fixed_environment_root(fixed_environment);
    zcl_hex_encode(fixed_flags, 32, row->flags_sha3);
    zcl_hex_encode(fixed_environment, 32, row->environment_sha3);
    (void)snprintf(row->virtual_workdir, sizeof(row->virtual_workdir),
                   "/zbuild/src");
    (void)snprintf(row->declared_outputs, sizeof(row->declared_outputs),
                   "unit.o");
    (void)snprintf(row->resource_policy, sizeof(row->resource_policy), "%s",
                   VCS_BUILD_RESOURCE_POLICY_V1);
    row->created_at = 101;
    row->updated_at = 101;
}

static void bf_worker(struct db_build_worker *row)
{
    memset(row, 0, sizeof(*row));
    (void)snprintf(row->worker_id, sizeof(row->worker_id), "%s", id_c);
    (void)snprintf(row->signer_pubkey, sizeof(row->signer_pubkey), "%s", id_d);
    (void)snprintf(row->capabilities, sizeof(row->capabilities),
                   "linux,x86-64-v3,gcc,%s,%s", VCS_BUILD_ACTION_KIND_V1,
                   VCS_BUILD_ACTION_KIND_TEST_V1);
    row->approved = 1;
    row->approved_at = 102;
    row->last_seen_at = 102;
}

static void bf_worker_id_from_pubkey(const uint8_t pubkey[32], char out[65])
{
    static const char domain[] = "zcl.build_worker.v1";
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, pubkey, 32);
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, 32, out);
}

static void bf_receipt(struct db_build_receipt *row)
{
    memset(row, 0, sizeof(*row));
    (void)snprintf(row->receipt_id, sizeof(row->receipt_id), "%s", id_d);
    (void)snprintf(row->action_id, sizeof(row->action_id), "%s", id_b);
    (void)snprintf(row->job_id, sizeof(row->job_id), "%s", id_a);
    (void)snprintf(row->worker_id, sizeof(row->worker_id), "%s", id_c);
    (void)snprintf(row->lease_id, sizeof(row->lease_id), "%s", id_d);
    (void)snprintf(row->action_sha3, sizeof(row->action_sha3), "%s", id_b);
    (void)snprintf(row->output_sha3, sizeof(row->output_sha3), "%s", id_c);
    memset(row->signature, 'e', BUILD_FABRIC_SIGNATURE_HEX);
    row->signature[BUILD_FABRIC_SIGNATURE_HEX] = '\0';
    (void)snprintf(row->confinement, sizeof(row->confinement),
                   "landlock=1,seccomp=1,network=0");
    (void)snprintf(row->trust_state, sizeof(row->trust_state),
                   "LOCAL_ACCEPTED");
    row->exit_status = 0;
    row->created_at = 103;
}

static bool bf_canonicalize(struct db_build_job *job,
                            struct db_build_action *action)
{
    char action_id[BUILD_FABRIC_ID_HEX + 1];
    char job_id[BUILD_FABRIC_ID_HEX + 1];
    if (!build_fabric_action_id(job, action, action_id).ok ||
        !build_fabric_job_id(job, action_id, job_id).ok)
        return false;
    (void)snprintf(action->action_id, sizeof(action->action_id), "%s",
                   action_id);
    (void)snprintf(job->job_id, sizeof(job->job_id), "%s", job_id);
    (void)snprintf(action->job_id, sizeof(action->job_id), "%s", job_id);
    return true;
}

static uint8_t *bf_read_fixture(const char *path, size_t *len_out)
{
    *len_out = 0;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        st.st_size > 1024 * 1024)
        return NULL;
    uint8_t *bytes = zcl_malloc((size_t)st.st_size, "test.build_fixture");
    if (!bytes) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) { free(bytes); return NULL; }
    size_t got = fread(bytes, 1, (size_t)st.st_size, f);
    bool read_ok = got == (size_t)st.st_size && ferror(f) == 0;
    bool ok = fclose(f) == 0 && read_ok;
    if (!ok) { free(bytes); return NULL; }
    *len_out = got;
    return bytes;
}

static int test_bf_migration(void)
{
    int failures = 0;
    TEST("build_fabric: v45 migration creates worker trust and lane index") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "migration"));
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_MAX_SCHEMA);
        sqlite3_stmt *st = NULL;
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
            "name IN ('build_jobs','build_actions','build_workers',"
            "'build_receipts','build_proof_events')",
            -1, &st, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 5);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM pragma_table_info('build_actions') WHERE "
            "name IN ('lease_id','lease_expires_at','lease_heartbeat_at',"
            "'attempt_count','claimed_at','started_at','finished_at')",
            -1, &st, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 7);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM pragma_table_info('build_receipts') "
            "WHERE name IN ('lease_id','observation_sha3')", -1, &st,
            NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 2);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM pragma_table_info('build_workers') "
            "WHERE name='proof_checkpoint_head_sha3'", -1, &st,
            NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 1);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
            "name='zcode_lane_receipts'", -1, &st, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 1);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name='idx_zcode_lane_source'", -1, &st, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 1);
        sqlite3_finalize(st);
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM pragma_table_info('build_receipts') "
            "WHERE name='trust_state'", -1, &st, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(st) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(st, 0), 1);
        sqlite3_finalize(st);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_lifecycle(void)
{
    int failures = 0;
    TEST("build_fabric: AR lifecycle preserves indexed relationships") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "lifecycle"));
        struct db_build_job job;
        struct db_build_action action;
        struct db_build_worker worker;
        struct db_build_receipt receipt;
        bf_job(&job);
        bf_action(&action);
        bf_worker(&worker);
        bf_receipt(&receipt);
        ASSERT(db_build_job_save(&ndb, &job));
        ASSERT(db_build_action_save(&ndb, &action));
        ASSERT(db_build_worker_save(&ndb, &worker));
        ASSERT(db_build_receipt_save(&ndb, &receipt));

        struct db_build_action actions[4];
        struct db_build_receipt receipts[4];
        struct db_build_worker workers[4];
        ASSERT_EQ(db_build_job_actions(&ndb, id_a, actions, 4), 1);
        ASSERT_STR_EQ(actions[0].action_id, id_b);
        ASSERT_EQ(db_build_job_receipts(&ndb, id_a, receipts, 4), 1);
        ASSERT_STR_EQ(receipts[0].worker_id, id_c);
        ASSERT_EQ(db_build_workers_list(&ndb, workers, 4), 1);
        ASSERT(workers[0].approved == 1 && workers[0].revoked == 0);

        /* Updating the parent is an UPSERT, not INSERT OR REPLACE: children
         * and receipts must survive the state transition. */
        (void)snprintf(job.state, sizeof(job.state), "QUEUED");
        job.updated_at = 104;
        ASSERT(db_build_job_save(&ndb, &job));
        ASSERT_EQ(db_build_job_actions(&ndb, id_a, actions, 4), 1);
        ASSERT_EQ(db_build_job_receipts(&ndb, id_a, receipts, 4), 1);

        (void)snprintf(action.state, sizeof(action.state), "ACCEPTED");
        (void)snprintf(action.outcome, sizeof(action.outcome), "ACCEPTED");
        (void)snprintf(action.output_root_sha3,
                       sizeof(action.output_root_sha3), "%s", id_d);
        (void)snprintf(action.worker_id, sizeof(action.worker_id), "%s", id_c);
        (void)snprintf(action.lease_id, sizeof(action.lease_id), "%s", id_b);
        action.lease_expires_at = 500;
        action.lease_heartbeat_at = 450;
        action.attempt_count = 2;
        action.claimed_at = 400;
        action.started_at = 410;
        action.finished_at = 490;
        action.updated_at = 105;
        ASSERT(db_build_action_save(&ndb, &action));
        ASSERT(db_build_action_find(&ndb, id_b, &action));
        ASSERT_STR_EQ(action.state, "ACCEPTED");
        ASSERT_STR_EQ(action.lease_id, id_b);
        ASSERT_EQ(action.attempt_count, 2);
        ASSERT_EQ(action.finished_at, 490);
        ASSERT_EQ(db_build_job_receipts(&ndb, id_a, receipts, 4), 1);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_head_cas(void)
{
    int failures = 0;
    TEST("build_fabric: issuer checkpoint head survives stale saves and restart") {
        struct node_db first, second;
        char dir[256], path[320];
        ASSERT(bf_open(&first, dir, sizeof(dir), path, sizeof(path),
                       "proof_head"));
        struct db_build_worker worker;
        bf_worker(&worker);
        ASSERT(db_build_worker_save(&first, &worker));
        memset(&second, 0, sizeof(second));
        ASSERT(node_db_open(&second, path));
        struct db_build_worker observed;
        ASSERT(db_build_worker_find(&second, id_c, &observed));
        ASSERT_STR_EQ(observed.proof_checkpoint_head_sha3, "");
        ASSERT(db_build_worker_proof_head_cas(&first, id_c, id_d, "", id_a));
        ASSERT(!db_build_worker_proof_head_cas(&second, id_c, id_d, "", id_b));
        ASSERT(db_build_worker_find(&second, id_c, &observed));
        ASSERT_STR_EQ(observed.proof_checkpoint_head_sha3, id_a);
        /* No receipts exist yet: the proof head itself must bar deletion. */
        ASSERT(sqlite3_exec(second.db,
            "DELETE FROM build_workers WHERE worker_id="
            "'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) != SQLITE_OK);
        ASSERT(sqlite3_exec(second.db,
            "UPDATE build_workers SET proof_checkpoint_head_sha3='' "
            "WHERE worker_id="
            "'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) != SQLITE_OK);
        worker.last_seen_at++;
        ASSERT(db_build_worker_save(&second, &worker));
        ASSERT(db_build_worker_find(&first, id_c, &observed));
        ASSERT_STR_EQ(observed.proof_checkpoint_head_sha3, id_a);
        (void)snprintf(worker.signer_pubkey, sizeof(worker.signer_pubkey),
                       "%s", id_b);
        ASSERT(!db_build_worker_save(&first, &worker));
        ASSERT(db_build_worker_find(&first, id_c, &observed));
        ASSERT_STR_EQ(observed.signer_pubkey, id_d);
        ASSERT_STR_EQ(observed.proof_checkpoint_head_sha3, id_a);
        ASSERT(db_build_worker_proof_head_cas(&second, id_c, id_d, id_a,
                                              id_b));
        ASSERT(!db_build_worker_proof_head_cas(&first, id_c, id_d, id_a,
                                               id_c));
        node_db_close(&second);
        node_db_close(&first);
        ASSERT(node_db_open(&first, path));
        ASSERT(db_build_worker_find(&first, id_c, &observed));
        ASSERT_STR_EQ(observed.proof_checkpoint_head_sha3, id_b);
        ASSERT_STR_EQ(observed.signer_pubkey, id_d);
        node_db_close(&first);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_head_snapshot(void)
{
    int failures = 0;
    TEST("build_fabric: proof head snapshot refuses incomplete catalog") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_heads_snapshot"));
        struct db_build_worker worker;
        bf_worker(&worker);
        ASSERT(db_build_worker_save(&ndb, &worker));
        ASSERT(db_build_worker_proof_head_cas(&ndb, id_c, id_d, "", id_a));
        bf_worker(&worker);
        (void)snprintf(worker.worker_id, sizeof(worker.worker_id), "%s", id_a);
        (void)snprintf(worker.signer_pubkey, sizeof(worker.signer_pubkey),
                       "%s", id_b);
        worker.revoked = 1;
        ASSERT(db_build_worker_save(&ndb, &worker));
        ASSERT(db_build_worker_proof_head_cas(&ndb, id_a, id_b, "", id_d));
        struct db_build_worker_proof_head heads[2];
        memset(heads, 0x7f, sizeof(heads));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 2), 2);
        ASSERT_STR_EQ(heads[0].worker_id, id_a);
        ASSERT_STR_EQ(heads[0].signer_pubkey, id_b);
        ASSERT_STR_EQ(heads[0].checkpoint_blob_root, id_d);
        ASSERT_STR_EQ(heads[1].worker_id, id_c);
        ASSERT_STR_EQ(heads[1].checkpoint_blob_root, id_a);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 1), -2);
        ASSERT_EQ(heads[0].worker_id[0], '\0');
        struct node_db peer;
        memset(&peer, 0, sizeof(peer));
        ASSERT(node_db_open(&peer, path));
        ASSERT(db_build_worker_proof_head_cas(&peer, id_c, id_d, id_a, id_b));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 2), 2);
        ASSERT_STR_EQ(heads[1].checkpoint_blob_root, id_b);
        node_db_close(&peer);
        node_db_close(&ndb);
        ASSERT(node_db_open(&ndb, path));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 2), 2);
        ASSERT_STR_EQ(heads[1].checkpoint_blob_root, id_b);
        ASSERT(sqlite3_exec(ndb.db, "PRAGMA ignore_check_constraints=ON",
                            NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(ndb.db,
            "UPDATE build_workers SET proof_checkpoint_head_sha3='bad' "
            "WHERE worker_id='cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) == SQLITE_OK);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 2), -1);
        ASSERT_EQ(heads[0].worker_id[0], '\0');
        ASSERT_EQ(heads[1].worker_id[0], '\0');
        ASSERT(sqlite3_exec(ndb.db, "DROP TABLE build_workers",
                            NULL, NULL, NULL) == SQLITE_OK);
        struct db_build_worker legacy[2];
        ASSERT_EQ(db_build_workers_list(&ndb, legacy, 2), 0);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 2), -1);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_pending_migration(void)
{
    int failures = 0;
    TEST("build_fabric: interrupted v86 pending-column migration resumes") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_pending_migrate"));
        node_db_close(&ndb);
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        /* Simulate a crash after the first ALTER, before the second column
         * and the v86 version stamp. Remove later migration artifacts too,
         * so the ledger describes that interrupted state consistently. */
        ASSERT(sqlite3_exec(raw,
            "DROP TRIGGER trg_build_worker_proof_pending_shape;"
            "DROP TRIGGER trg_build_worker_proof_pending_insert;"
            "DROP TRIGGER trg_build_worker_proof_pending_immutable;"
            "DROP TRIGGER trg_build_worker_proof_pending_signer;"
            "DROP TRIGGER trg_build_worker_proof_pending_delete;"
            "DROP TRIGGER trg_build_worker_proof_pending_head;"
            "ALTER TABLE build_workers DROP COLUMN "
            "proof_pending_checkpoint_wire;"
            "DROP INDEX idx_fleet_board_wiki_latest;"
            "DELETE FROM schema_migrations "
            "WHERE CAST(version AS INTEGER)>=86;"
            "UPDATE node_state SET value=X'55000000' "
            "WHERE key='schema_version'",
            NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_close(raw) == SQLITE_OK);
        ASSERT(node_db_open(&ndb, path));
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        sqlite3_stmt *index = NULL;
        ASSERT(sqlite3_prepare_v2(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name='idx_fleet_board_wiki_latest'", -1, &index, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(index) == SQLITE_ROW); /* raw-sql-ok:test-readonly-count */
        ASSERT_EQ(sqlite3_column_int(index, 0), 1);
        sqlite3_finalize(index);
        struct db_build_worker worker;
        bf_worker(&worker);
        ASSERT(db_build_worker_save(&ndb, &worker));
        struct db_build_worker_proof_pending staged = {0}, observed;
        (void)snprintf(staged.worker_id, sizeof(staged.worker_id), "%s", id_c);
        (void)snprintf(staged.signer_pubkey, sizeof(staged.signer_pubkey),
                       "%s", id_d);
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &staged));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, id_c, &observed), 1);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_pending(void)
{
    int failures = 0;
    TEST("build_fabric: pending proof survives restart and blocks incomplete heads") {
        struct node_db first, second;
        char dir[256], path[320];
        ASSERT(bf_open(&first, dir, sizeof(dir), path, sizeof(path),
                       "proof_pending"));
        struct db_build_worker worker;
        bf_worker(&worker);
        ASSERT(db_build_worker_save(&first, &worker));
        struct db_build_worker_proof_pending staged = {0}, observed;
        (void)snprintf(staged.worker_id, sizeof(staged.worker_id), "%s", id_c);
        (void)snprintf(staged.signer_pubkey, sizeof(staged.signer_pubkey),
                       "%s", id_d);
        memset(staged.ticket_wire, 0x7a, sizeof(staged.ticket_wire));
        memset(staged.checkpoint_wire, 0x5c, sizeof(staged.checkpoint_wire));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &first, id_c, &observed), 0);
        ASSERT(db_build_worker_proof_pending_stage(&first, &staged));
        memset(&second, 0, sizeof(second));
        ASSERT(node_db_open(&second, path));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &second, id_c, &observed), 1);
        ASSERT_EQ(memcmp(observed.ticket_wire, staged.ticket_wire,
                         sizeof(staged.ticket_wire)), 0);
        ASSERT_EQ(memcmp(observed.checkpoint_wire, staged.checkpoint_wire,
                         sizeof(staged.checkpoint_wire)), 0);
        ASSERT(!db_build_worker_proof_pending_stage(&second, &staged));
        ASSERT(!db_build_worker_proof_head_cas(&second, id_c, id_d, "", id_a));
        struct db_build_worker_proof_head head[1];
        memset(head, 0x7f, sizeof(head));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&second, head, 1), -1);
        ASSERT_EQ(head[0].worker_id[0], '\0');
        ASSERT(sqlite3_exec(second.db,
            "UPDATE build_workers SET signer_pubkey='"
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' "
            "WHERE worker_id='"
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) != SQLITE_OK);
        ASSERT(sqlite3_exec(second.db,
            "UPDATE build_workers SET proof_pending_checkpoint_wire=NULL "
            "WHERE worker_id='"
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) != SQLITE_OK);
        ASSERT(sqlite3_exec(second.db,
            "DELETE FROM build_workers WHERE worker_id='"
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'",
            NULL, NULL, NULL) != SQLITE_OK);
        worker.last_seen_at++;
        ASSERT(db_build_worker_save(&second, &worker));
        node_db_close(&second);
        node_db_close(&first);
        ASSERT(node_db_open(&first, path));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &first, id_c, &observed), 1);
        struct db_build_worker_proof_pending wrong = observed;
        wrong.ticket_wire[0] ^= 1u;
        ASSERT(!db_build_worker_proof_pending_finalize(&first, &wrong, id_a));
        ASSERT(db_build_worker_proof_pending_finalize(&first, &observed,
                                                       id_a));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &first, id_c, &observed), 0);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&first, head, 1), 1);
        ASSERT_STR_EQ(head[0].checkpoint_blob_root, id_a);
        ASSERT(!db_build_worker_proof_pending_finalize(&first, &staged,
                                                        id_b));
        (void)snprintf(staged.expected_head, sizeof(staged.expected_head),
                       "%s", id_a);
        staged.ticket_wire[0] ^= 1u;
        ASSERT(db_build_worker_proof_pending_stage(&first, &staged));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&first, head, 1), -1);
        node_db_close(&first);
        ASSERT(node_db_open(&first, path));
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &first, id_c, &observed), 1);
        ASSERT_STR_EQ(observed.expected_head, id_a);
        ASSERT(db_build_worker_proof_pending_finalize(&first, &observed,
                                                       id_b));
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&first, head, 1), 1);
        ASSERT_STR_EQ(head[0].checkpoint_blob_root, id_b);
        node_db_close(&first);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_pending_replay_quota(void)
{
    int failures = 0;
    TEST("build_fabric: incomplete transfer retains old history at quota") {
        struct ptf fixture;
        ASSERT(ptf_init(&fixture));
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_replay_quota"));
        struct vcs_package_store *store = vcs_package_store_open(dir, 3600);
        ASSERT(store != NULL);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(fixture.pub[PTF_A], 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));
        uint8_t first[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t first_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        uint8_t first_root[32], cp_root[32];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        first, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 13,
                                                first_cp));
        ASSERT(vcs_proof_ticket_store_put(store, first, sizeof(first),
                                          first_root));
        ASSERT(vcs_proof_ticket_store_put(store, first_cp, sizeof(first_cp),
                                          cp_root));
        ASSERT(vcs_package_store_set_class(store, first_root,
                    VCS_PACKAGE_STORE_CLASS_RARE, 1) == VCS_PACKAGE_STORE_OK);
        char first_head[65];
        zcl_hex_encode(cp_root, sizeof(cp_root), first_head);
        struct db_build_worker_proof_pending pending = {0};
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        memcpy(pending.ticket_wire, first, sizeof(first));
        memcpy(pending.checkpoint_wire, first_cp, sizeof(first_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        ASSERT(db_build_worker_proof_pending_finalize(&ndb, &pending,
                                                       first_head));
        uint8_t second[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t second_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        uint8_t second_root[32];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        second, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 14,
                                                second_cp));
        memset(&pending, 0, sizeof(pending));
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        (void)snprintf(pending.expected_head,
                       sizeof(pending.expected_head), "%s", first_head);
        memcpy(pending.ticket_wire, second, sizeof(second));
        memcpy(pending.checkpoint_wire, second_cp, sizeof(second_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        ASSERT(vcs_proof_ticket_store_put(store, second, sizeof(second),
                                          second_root));
        bool had_pending = true;
        char next_head[65] = "stale";
        ASSERT(!build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 4, 2,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        uint8_t resumed_root[32];
        ASSERT(!vcs_proof_ticket_store_put_no_evict(
            store, second_cp, sizeof(second_cp), resumed_root));
        uint8_t retained[VCS_PROOF_TICKET_WIRE_BYTES];
        size_t retained_len = 0;
        ASSERT(vcs_blob_get_from(store, first_root, retained,
                                 sizeof(retained), &retained_len) ==
               VCS_BLOB_OK);
        ASSERT_EQ(retained_len, sizeof(first));
        ASSERT_EQ(memcmp(retained, first, sizeof(first)), 0);
        struct db_build_worker checked;
        ASSERT_EQ(db_build_worker_find_checked(
                      &ndb, worker.worker_id, &checked), 1);
        ASSERT_STR_EQ(checked.proof_checkpoint_head_sha3, first_head);
        struct db_build_worker_proof_pending still_pending;
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, worker.worker_id, &still_pending), 1);
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ptf_free(&fixture);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_pending_replay(void)
{
    int failures = 0;
    TEST("build_fabric: restart replays exact staged proof after ticket-only transfer") {
        struct ptf fixture;
        ASSERT(ptf_init(&fixture));
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_replay"));
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        ASSERT(store != NULL);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(fixture.pub[PTF_A], 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t checkpoint[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        uint8_t root[32];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        ticket, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 11,
                                                checkpoint));
        struct db_build_worker_proof_pending pending = {0};
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        memcpy(pending.ticket_wire, ticket, sizeof(ticket));
        memcpy(pending.checkpoint_wire, checkpoint, sizeof(checkpoint));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        ASSERT(vcs_proof_ticket_store_put(store, ticket, sizeof(ticket), root));
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ASSERT(node_db_open(&ndb, path));
        store = vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        ASSERT(store != NULL);
        bool had_pending = true;
        char next_head[65] = "stale";
        ASSERT(!build_fabric_proof_pending_replay(
            &ndb, NULL, worker.worker_id, fixture.seed[PTF_A], 2, 1,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        ASSERT(!build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_B], 2, 1,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        uint8_t checkpoint_root[32];
        uint8_t checkpoint_read[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        size_t checkpoint_len = 0;
        ASSERT(vcs_blob_root(checkpoint, sizeof(checkpoint),
                             checkpoint_root));
        ASSERT(vcs_blob_get_from(store, checkpoint_root, checkpoint_read,
                                 sizeof(checkpoint_read), &checkpoint_len) !=
               VCS_BLOB_OK);
        ASSERT(build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 2, 1,
            &had_pending, next_head).ok);
        ASSERT(had_pending);
        ASSERT(vcs_blob_get_from(store, checkpoint_root, checkpoint_read,
                                 sizeof(checkpoint_read), &checkpoint_len) ==
               VCS_BLOB_OK);
        ASSERT_EQ(checkpoint_len, sizeof(checkpoint));
        ASSERT_EQ(memcmp(checkpoint_read, checkpoint,
                         sizeof(checkpoint)), 0);
        uint8_t retained[VCS_PROOF_TICKET_WIRE_BYTES];
        size_t retained_len = 0;
        ASSERT(vcs_blob_get_from(store, root, retained, sizeof(retained),
                                 &retained_len) == VCS_BLOB_OK);
        ASSERT_EQ(retained_len, sizeof(ticket));
        ASSERT_EQ(memcmp(retained, ticket, sizeof(ticket)), 0);
        ASSERT(!build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 1, 1,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        ASSERT(build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 2, 1,
            &had_pending, next_head).ok);
        ASSERT(had_pending);
        char first_head[65];
        (void)snprintf(first_head, sizeof(first_head), "%s", next_head);
        struct db_build_worker_proof_pending observed;
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, worker.worker_id, &observed), 1);
        struct db_build_worker_proof_head heads[1];
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 1), -1);
        ASSERT(build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 2, 1).ok);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 1), 1);
        ASSERT_STR_EQ(heads[0].checkpoint_blob_root, next_head);
        struct vcs_package_store_status ticket_status, checkpoint_status;
        ASSERT(vcs_package_store_package_status(store, root, &ticket_status));
        ASSERT(vcs_package_store_package_status(store, checkpoint_root,
                                               &checkpoint_status));
        ASSERT(ticket_status.pinned);
        ASSERT(checkpoint_status.pinned);
        had_pending = true;
        ASSERT(build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 2, 1,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        uint8_t second[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t second_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        second, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 12,
                                                second_cp));
        struct db_build_worker_proof_pending later = {0};
        (void)snprintf(later.worker_id, sizeof(later.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(later.signer_pubkey, sizeof(later.signer_pubkey),
                       "%s", worker.signer_pubkey);
        (void)snprintf(later.expected_head, sizeof(later.expected_head),
                       "%s", first_head);
        memcpy(later.ticket_wire, second, sizeof(second));
        memcpy(later.checkpoint_wire, second_cp, sizeof(second_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &later));
        uint8_t chunk[32];
        ASSERT(vcs_package_chunk_hash(ticket, sizeof(ticket), chunk));
        char chunk_hex[65], chunk_path[640];
        zcl_hex_encode(chunk, sizeof(chunk), chunk_hex);
        ASSERT(snprintf(chunk_path, sizeof(chunk_path),
                        "%s/zcode/cas/sha3/%.2s/%s", dir,
                        chunk_hex, chunk_hex) < (int)sizeof(chunk_path));
        ASSERT(unlink(chunk_path) == 0);
        ASSERT(!build_fabric_proof_pending_replay(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 4, 2,
            &had_pending, next_head).ok);
        ASSERT(!had_pending);
        ASSERT_EQ(next_head[0], '\0');
        ASSERT(!build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 4, 2).ok);
        struct db_build_worker checked;
        ASSERT_EQ(db_build_worker_find_checked(
                      &ndb, worker.worker_id, &checked), 1);
        ASSERT_STR_EQ(checked.proof_checkpoint_head_sha3, first_head);
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, worker.worker_id, &observed), 1);
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ptf_free(&fixture);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

struct bfpr_corrupt_ancestor {
    char path[640];
    bool corrupted;
};

static void bfpr_corrupt_ancestor_before_finalize(void *context)
{
    struct bfpr_corrupt_ancestor *race = context;
    FILE *file = fopen(race->path, "r+b");
    if (!file) return;
    int first = fgetc(file);
    race->corrupted = first != EOF && fseek(file, 0, SEEK_SET) == 0 &&
                      fputc(first ^ 1, file) != EOF && fflush(file) == 0;
    (void)fclose(file);
}

static int test_bf_proof_pending_publish_ancestor(void)
{
    int failures = 0;
    TEST("build_fabric: publication pins unpinned predecessor history") {
        struct ptf fixture;
        ASSERT(ptf_init(&fixture));
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_publish_ancestor"));
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        ASSERT(store != NULL);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(fixture.pub[PTF_A], 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));

        uint8_t first[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t first_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        uint8_t first_root[32], first_cp_root[32];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        first, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 21,
                                                first_cp));
        ASSERT(vcs_proof_ticket_store_put(store, first, sizeof(first),
                                          first_root));
        ASSERT(vcs_proof_ticket_store_put(store, first_cp, sizeof(first_cp),
                                          first_cp_root));
        struct db_build_worker_proof_pending pending = {0};
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        memcpy(pending.ticket_wire, first, sizeof(first));
        memcpy(pending.checkpoint_wire, first_cp, sizeof(first_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        char first_head[65];
        zcl_hex_encode(first_cp_root, sizeof(first_cp_root), first_head);
        ASSERT(db_build_worker_proof_pending_finalize(&ndb, &pending,
                                                       first_head));
        struct vcs_package_store_status status;
        ASSERT(vcs_package_store_package_status(store, first_root, &status));
        ASSERT(!status.pinned);

        uint8_t second[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t second_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        second, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 22,
                                                second_cp));
        memset(&pending, 0, sizeof(pending));
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        (void)snprintf(pending.expected_head,
                       sizeof(pending.expected_head), "%s", first_head);
        memcpy(pending.ticket_wire, second, sizeof(second));
        memcpy(pending.checkpoint_wire, second_cp, sizeof(second_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        ASSERT(build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 4, 2).ok);
        ASSERT(vcs_package_store_package_status(store, first_root, &status));
        ASSERT(status.pinned);
        ASSERT(vcs_package_store_package_status(store, first_cp_root,
                                               &status));
        ASSERT(status.pinned);
        struct db_build_worker_proof_head heads[1];
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 1), 1);
        ASSERT(strcmp(heads[0].checkpoint_blob_root, first_head) != 0);
        char second_head[65];
        (void)snprintf(second_head, sizeof(second_head), "%s",
                       heads[0].checkpoint_blob_root);
        uint8_t third[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t third_cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        third, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 25,
                                                third_cp));
        memset(&pending, 0, sizeof(pending));
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        (void)snprintf(pending.expected_head,
                       sizeof(pending.expected_head), "%s", second_head);
        memcpy(pending.ticket_wire, third, sizeof(third));
        memcpy(pending.checkpoint_wire, third_cp, sizeof(third_cp));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        uint8_t prior_chunk[32];
        char prior_hex[65];
        ASSERT(vcs_package_chunk_hash(first_cp, sizeof(first_cp),
                                      prior_chunk));
        zcl_hex_encode(prior_chunk, sizeof(prior_chunk), prior_hex);
        struct bfpr_corrupt_ancestor race = {0};
        ASSERT(snprintf(race.path, sizeof(race.path),
                        "%s/zcode/cas/sha3/%.2s/%s", dir,
                        prior_hex, prior_hex) < (int)sizeof(race.path));
        build_fabric_proof_test_before_finalize(
            bfpr_corrupt_ancestor_before_finalize, &race);
        ASSERT(!build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 6, 3).ok);
        ASSERT(race.corrupted);
        ASSERT_EQ(db_build_worker_proof_heads_snapshot(&ndb, heads, 1), -1);
        struct db_build_worker checked;
        ASSERT_EQ(db_build_worker_find_checked(
                      &ndb, worker.worker_id, &checked), 1);
        ASSERT_STR_EQ(checked.proof_checkpoint_head_sha3, second_head);
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ptf_free(&fixture);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

struct bfpr_race_fixture {
    struct vcs_package_store *writer;
    uint8_t fork[VCS_PROOF_TICKET_WIRE_BYTES];
    bool wrote;
};

static void bfpr_insert_fork_before_finalize(void *context)
{
    struct bfpr_race_fixture *race = context;
    uint8_t root[32];
    race->wrote = vcs_package_store_refresh(race->writer) &&
        vcs_proof_ticket_store_put(
        race->writer, race->fork, sizeof(race->fork), root);
}

static int test_bf_proof_pending_publish_race(void)
{
    int failures = 0;
    TEST("build_fabric: concurrent signed fork refuses pending publication") {
        struct ptf fixture;
        ASSERT(ptf_init(&fixture));
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_publish_race"));
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        struct vcs_package_store *writer =
            vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        ASSERT(store && writer);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(fixture.pub[PTF_A], 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t checkpoint[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        ticket, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 23,
                                                checkpoint));
        struct db_build_worker_proof_pending pending = {0};
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        memcpy(pending.ticket_wire, ticket, sizeof(ticket));
        memcpy(pending.checkpoint_wire, checkpoint, sizeof(checkpoint));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        struct vcs_proof_ticket_v1 fork;
        ASSERT(vcs_proof_ticket_decode(ticket, sizeof(ticket), &fork));
        fork.verdict = VCS_PROOF_VERDICT_FAIL;
        fork.checks_passed = fork.checks_run - 1u;
        memset(fork.artifact_root, 0, sizeof(fork.artifact_root));
        ASSERT(vcs_proof_ticket_sign(&fork, fixture.seed[PTF_A]));
        struct bfpr_race_fixture race = {.writer = writer};
        ASSERT(vcs_proof_ticket_encode(&fork, race.fork));
        build_fabric_proof_test_before_finalize(
            bfpr_insert_fork_before_finalize, &race);
        ASSERT(!build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 3, 1).ok);
        ASSERT(race.wrote);
        struct db_build_worker checked;
        ASSERT_EQ(db_build_worker_find_checked(
                      &ndb, worker.worker_id, &checked), 1);
        ASSERT_EQ(checked.proof_checkpoint_head_sha3[0], '\0');
        struct db_build_worker_proof_pending still_pending;
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, worker.worker_id, &still_pending), 1);
        vcs_package_store_close(writer);
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ptf_free(&fixture);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

struct bfpr_remove_fixture {
    char path[640];
    bool removed;
};

static void bfpr_remove_chunk_before_finalize(void *context)
{
    struct bfpr_remove_fixture *race = context;
    race->removed = unlink(race->path) == 0;
}

static int test_bf_proof_pending_publish_missing_chunk(void)
{
    int failures = 0;
    TEST("build_fabric: selected CAS loss refuses pending publication") {
        struct ptf fixture;
        ASSERT(ptf_init(&fixture));
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_publish_missing_chunk"));
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(8) * 1024 * 1024);
        ASSERT(store != NULL);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(fixture.pub[PTF_A], 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t checkpoint[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&fixture, PTF_A, &fixture.base, ptf_pass(),
                        ticket, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(fixture.logs[PTF_A], 24,
                                                checkpoint));
        struct db_build_worker_proof_pending pending = {0};
        (void)snprintf(pending.worker_id, sizeof(pending.worker_id),
                       "%s", worker.worker_id);
        (void)snprintf(pending.signer_pubkey,
                       sizeof(pending.signer_pubkey), "%s",
                       worker.signer_pubkey);
        memcpy(pending.ticket_wire, ticket, sizeof(ticket));
        memcpy(pending.checkpoint_wire, checkpoint, sizeof(checkpoint));
        ASSERT(db_build_worker_proof_pending_stage(&ndb, &pending));
        uint8_t chunk[32];
        char chunk_hex[65];
        ASSERT(vcs_package_chunk_hash(ticket, sizeof(ticket), chunk));
        zcl_hex_encode(chunk, sizeof(chunk), chunk_hex);
        struct bfpr_remove_fixture race = {0};
        ASSERT(snprintf(race.path, sizeof(race.path),
                        "%s/zcode/cas/sha3/%.2s/%s", dir,
                        chunk_hex, chunk_hex) < (int)sizeof(race.path));
        build_fabric_proof_test_before_finalize(
            bfpr_remove_chunk_before_finalize, &race);
        ASSERT(!build_fabric_proof_pending_publish(
            &ndb, store, worker.worker_id, fixture.seed[PTF_A], 2, 1).ok);
        ASSERT(race.removed);
        struct db_build_worker checked;
        ASSERT_EQ(db_build_worker_find_checked(
                      &ndb, worker.worker_id, &checked), 1);
        ASSERT_EQ(checked.proof_checkpoint_head_sha3[0], '\0');
        struct db_build_worker_proof_pending still_pending;
        ASSERT_EQ(db_build_worker_proof_pending_find_checked(
                      &ndb, worker.worker_id, &still_pending), 1);
        vcs_package_store_close(store);
        node_db_close(&ndb);
        ptf_free(&fixture);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_async_proof_events(void)
{
    int failures = 0;
    TEST("build_fabric: async proof events dedup and bind closed transitions") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "async"));
        struct db_build_job job;
        struct db_build_action action;
        bf_job(&job); bf_action(&action);
        (void)snprintf(action.task_root_sha3,
                       sizeof(action.task_root_sha3), "%s", id_a);
        (void)snprintf(action.candidate_root_sha3,
                       sizeof(action.candidate_root_sha3), "%s", id_b);
        (void)snprintf(action.proof_policy_root_sha3,
                       sizeof(action.proof_policy_root_sha3), "%s", id_c);
        ASSERT(bf_canonicalize(&job, &action));
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);

        struct db_build_proof_event requested, duplicate, event;
        bool created = false;
        ASSERT(build_fabric_proof_request(
            &ndb, action.action_id, "/tmp/project", 0, 17, 1000,
            &requested, &created).ok);
        ASSERT(created);
        ASSERT_STR_EQ(requested.state, "REQUESTED");
        ASSERT_STR_EQ(requested.source_root_sha3, job.source_cas_sha3);
        ASSERT(requested.request_id ==
               build_fabric_proof_request_id(action.action_id));
        ASSERT(build_fabric_proof_request(
            &ndb, action.action_id, "/tmp/project", 99, 18, 2000,
            &duplicate, &created).ok);
        ASSERT(!created);
        ASSERT_STR_EQ(duplicate.event_root, requested.event_root);
        ASSERT(duplicate.request_id == requested.request_id);
        ASSERT(!build_fabric_proof_transition(
            &ndb, action.action_id, "RUNNING", 9, requested.request_id,
            id_d, NULL, 1100, 10, 1001, &event).ok);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "PEER_DISCOVERED", 9,
            requested.request_id, id_d, NULL, 1100, 10, 1001, &event).ok);
        ASSERT_STR_EQ(event.prior_event_root, requested.event_root);
        char checked[65];
        ASSERT(db_build_proof_event_root(&event, checked));
        ASSERT_STR_EQ(event.event_root, checked);
        struct db_build_proof_event forked = event;
        forked.peer_id++;
        ASSERT(db_build_proof_event_root(&forked, forked.event_root));
        ASSERT(!db_build_proof_event_save(&ndb, &forked));
        struct db_build_proof_event tampered = event;
        tampered.peer_id++;
        struct ar_errors event_errors;
        ASSERT(!db_build_proof_event_validate(&tampered, &event_errors));
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "CONTEXT_READY", 9,
            requested.request_id, NULL, NULL, 0, 15, 1002, &event).ok);
        ASSERT_STR_EQ(event.source_root_sha3, job.source_cas_sha3);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "RUNNING", 9, requested.request_id,
            NULL, NULL, 0, 20, 1003, &event).ok);
        ASSERT(!build_fabric_proof_transition(
            &ndb, action.action_id, "REMOTE_GREEN", 9,
            requested.request_id, NULL, NULL, 0, 30, 1004, &event).ok);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "REMOTE_GREEN", 9,
            requested.request_id, NULL, id_a, 0, 30, 1004, &event).ok);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "RECEIPT_VERIFIED", 9,
            requested.request_id, NULL, NULL, 0, 40, 1005, &event).ok);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "REPRODUCED", 0,
            requested.request_id, NULL, NULL, 0, 50, 1006, &event).ok);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "READY_FOR_ACCEPTANCE", 0,
            requested.request_id, NULL, NULL, 0, 60, 1007, &event).ok);
        struct db_build_proof_event latest;
        ASSERT(db_build_proof_event_latest(&ndb, action.action_id, &latest));
        ASSERT_STR_EQ(latest.state, "READY_FOR_ACCEPTANCE");
        struct db_build_proof_event pending[4];
        ASSERT_EQ(db_build_proof_events_pending(&ndb, pending, 4), 0);
        struct build_fabric_proof_timings timings;
        ASSERT(build_fabric_proof_timings(
            &ndb, action.action_id, &timings).ok);
        ASSERT_EQ(timings.local_submit_us, 17);
        ASSERT_EQ(timings.peer_discovery_us, 10);
        ASSERT_EQ(timings.transfer_us, 15);
        ASSERT_EQ(timings.remote_queue_us, 20);
        ASSERT_EQ(timings.remote_execution_us, 30);
        ASSERT_EQ(timings.receipt_verification_us, 40);
        ASSERT_EQ(timings.total_background_proof_us, 60);
        ASSERT_EQ(timings.metric_local_submit.measured_count, 1);
        ASSERT_EQ(timings.metric_local_submit.min_us, 17);
        ASSERT_EQ(timings.metric_local_submit.max_us, 17);
        ASSERT_EQ(timings.metric_local_submit.mean_us, 17);
        ASSERT_EQ(timings.metric_local_submit.p50_us, 17);
        ASSERT_EQ(timings.metric_local_submit.p95_us, 17);
        ASSERT_EQ(timings.metric_local_submit.missing_count, 0);
        ASSERT_EQ(timings.total_events, 8);
        ASSERT_EQ(timings.failure_events, 0);

        struct db_service db_service;
        db_service_init(&db_service);
        ASSERT(db_service_attach(&db_service, &ndb));
        ASSERT(db_service_start_test_worker(&db_service));
        struct app_runtime_context runtime = {.db_service = &db_service};
        app_runtime_set_current(&runtime);
        struct json_value action_state;
        json_init(&action_state);
        ASSERT(build_fabric_dump_state_json(
            &action_state, action.action_id));
        ASSERT(json_get_bool(json_get(&action_state, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&action_state, "state")),
                      "READY_FOR_ACCEPTANCE");
        ASSERT_STR_EQ(json_get_str(json_get(&action_state, "candidate_root")),
                      action.candidate_root_sha3);
        ASSERT(json_get_bool(json_get(
            &action_state, "event_root_rederived")));
        json_free(&action_state);
        app_runtime_set_current(NULL);
        db_service_stop(&db_service);

        struct db_build_job newer_job;
        struct db_build_action newer_action;
        bf_job(&newer_job); bf_action(&newer_action);
        (void)snprintf(newer_job.source_cas_sha3,
                       sizeof(newer_job.source_cas_sha3), "%s", id_d);
        (void)snprintf(newer_action.input_root_sha3,
                       sizeof(newer_action.input_root_sha3), "%s", id_d);
        (void)snprintf(newer_action.task_root_sha3,
                       sizeof(newer_action.task_root_sha3), "%s", id_a);
        (void)snprintf(newer_action.candidate_root_sha3,
                       sizeof(newer_action.candidate_root_sha3), "%s", id_d);
        (void)snprintf(newer_action.proof_policy_root_sha3,
                       sizeof(newer_action.proof_policy_root_sha3), "%s",
                       id_c);
        ASSERT(bf_canonicalize(&newer_job, &newer_action));
        ASSERT(build_fabric_plan(&ndb, &newer_job, &newer_action).ok);
        ASSERT(build_fabric_proof_request(
            &ndb, newer_action.action_id, "/tmp/project", 0, 19, 1010,
            &requested, &created).ok);
        ASSERT(created);
        ASSERT(db_build_proof_event_latest(&ndb, action.action_id, &latest));
        ASSERT_STR_EQ(latest.state, "SUPERSEDED");
        ASSERT(db_build_proof_event_latest(
            &ndb, newer_action.action_id, &latest));
        ASSERT_STR_EQ(latest.state, "REQUESTED");
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_timing_request(struct node_db *ndb,
                              struct db_build_action *action,
                              struct db_build_proof_event *requested)
{
    struct db_build_job job;
    bf_job(&job); bf_action(action);
    (void)snprintf(action->task_root_sha3,
                   sizeof(action->task_root_sha3), "%s", id_a);
    (void)snprintf(action->candidate_root_sha3,
                   sizeof(action->candidate_root_sha3), "%s", id_b);
    (void)snprintf(action->proof_policy_root_sha3,
                   sizeof(action->proof_policy_root_sha3), "%s", id_c);
    bool created = false;
    return bf_canonicalize(&job, action) &&
        build_fabric_plan(ndb, &job, action).ok &&
        build_fabric_proof_request(ndb, action->action_id, "/tmp/project",
                                  0, 0, 1000, requested, &created).ok &&
        created;
}

static int test_bf_async_timing_samples(void)
{
    int failures = 0;
    TEST("build_fabric: timings include slow failures, retries and measured zero") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "timings"));
        struct db_build_action action;
        struct db_build_proof_event requested, event;
        ASSERT(bf_timing_request(&ndb, &action, &requested));
        struct build_fabric_proof_timings timings;
        ASSERT(build_fabric_proof_timings(&ndb, action.action_id, &timings).ok);
        ASSERT_EQ(timings.local_submit_us, 0);
        ASSERT_EQ(timings.metric_local_submit.measured_count, 1);
        ASSERT_EQ(timings.metric_local_submit.missing_count, 0);
        ASSERT_EQ(timings.remote_execution_us, 0);
        ASSERT_EQ(timings.metric_remote_execution.measured_count, 0);
        ASSERT_EQ(timings.metric_remote_execution.missing_count, 1);

        /* Deliberately unsorted, on both sides of the former ten-second
         * report filter. Failed attempts remain part of the distribution. */
        const int64_t execution_us[] = {10000001, 9999999, 10000000};
        const int64_t discovery_us[] = {0, 7, 11};
        for (size_t i = 0; i < 3; i++) {
            int64_t now = 1001 + (int64_t)i * 4;
            ASSERT(build_fabric_proof_transition(
                &ndb, action.action_id, "PEER_DISCOVERED", 9,
                requested.request_id, id_d, NULL, 1100,
                discovery_us[i], now, &event).ok);
            ASSERT(build_fabric_proof_transition(
                &ndb, action.action_id, "CONTEXT_READY", 9,
                requested.request_id, NULL, NULL, 0, 15, now + 1, &event).ok);
            ASSERT(build_fabric_proof_transition(
                &ndb, action.action_id, "RUNNING", 9,
                requested.request_id, NULL, NULL, 0, 20, now + 2, &event).ok);
            ASSERT(build_fabric_proof_transition(
                &ndb, action.action_id, i < 2 ? "REMOTE_RED" : "REMOTE_GREEN",
                9, requested.request_id, NULL, id_a, 0,
                execution_us[i], now + 3, &event).ok);
        }
        ASSERT(build_fabric_proof_timings(&ndb, action.action_id, &timings).ok);
        ASSERT_EQ(timings.total_events, 13);
        ASSERT_EQ(timings.failure_events, 2);
        ASSERT_EQ(timings.retry_events, 2);
        ASSERT_EQ(timings.peer_discovery_us, 0);
        ASSERT_EQ(timings.metric_peer_discovery.measured_count, 3);
        ASSERT_EQ(timings.metric_peer_discovery.missing_count, 0);
        ASSERT_EQ(timings.metric_peer_discovery.min_us, 0);
        ASSERT_EQ(timings.metric_peer_discovery.max_us, 11);
        ASSERT_EQ(timings.metric_peer_discovery.mean_us, 6);
        ASSERT_EQ(timings.metric_peer_discovery.p50_us, 7);
        ASSERT_EQ(timings.metric_peer_discovery.p95_us, 11);
        ASSERT_EQ(timings.remote_execution_us, 10000001);
        ASSERT_EQ(timings.metric_remote_execution.measured_count, 3);
        ASSERT_EQ(timings.metric_remote_execution.missing_count, 0);
        ASSERT_EQ(timings.metric_remote_execution.min_us, 9999999);
        ASSERT_EQ(timings.metric_remote_execution.max_us, 10000001);
        ASSERT_EQ(timings.metric_remote_execution.mean_us, 10000000);
        ASSERT_EQ(timings.metric_remote_execution.p50_us, 10000000);
        ASSERT_EQ(timings.metric_remote_execution.p95_us, 10000001);
        ASSERT_EQ(timings.metric_transfer.measured_count, 3);
        ASSERT_EQ(timings.metric_remote_queue.measured_count, 3);
        ASSERT_EQ(timings.metric_receipt_verification.measured_count, 0);
        ASSERT_EQ(timings.metric_receipt_verification.missing_count, 1);
        ASSERT_EQ(timings.metric_total_background_proof.measured_count, 0);
        ASSERT_EQ(timings.metric_total_background_proof.missing_count, 1);
        ASSERT_EQ(timings.metric_local_submit.measured_count +
                  timings.metric_peer_discovery.measured_count +
                  timings.metric_transfer.measured_count +
                  timings.metric_remote_queue.measured_count +
                  timings.metric_remote_execution.measured_count +
                  timings.metric_receipt_verification.measured_count +
                  timings.metric_total_background_proof.measured_count,
                  timings.total_events);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_async_timing_capacity(void)
{
    int failures = 0;
    TEST("build_fabric: timing chain accepts 64 events and refuses truncation") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "timing_bound"));
        struct db_build_action action;
        struct db_build_proof_event requested, event;
        ASSERT(bf_timing_request(&ndb, &action, &requested));
        for (int64_t i = 1; i < 64; i++) {
            ASSERT(build_fabric_proof_transition(
                &ndb, action.action_id, "PEER_DISCOVERED", 9,
                requested.request_id, id_d, NULL, 1100, 1,
                1000 + i, &event).ok);
        }
        struct build_fabric_proof_timings timings;
        ASSERT(build_fabric_proof_timings(&ndb, action.action_id, &timings).ok);
        ASSERT_EQ(timings.total_events, 64);
        ASSERT_EQ(timings.metric_peer_discovery.measured_count, 63);
        ASSERT_EQ(timings.metric_peer_discovery.mean_us, 1);
        ASSERT_EQ(timings.retry_events, 62);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "PEER_DISCOVERED", 9,
            requested.request_id, id_d, NULL, 1100, 1, 1064, &event).ok);
        struct zcl_result result = build_fabric_proof_timings(
            &ndb, action.action_id, &timings);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "capacity") != NULL);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_async_timing_overflow(void)
{
    int failures = 0;
    TEST("build_fabric: timings refuse sum overflow without wrapping") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "timing_sum"));
        struct db_build_action action;
        struct db_build_proof_event requested, event;
        ASSERT(bf_timing_request(&ndb, &action, &requested));
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "PEER_DISCOVERED", 9,
            requested.request_id, id_d, NULL, 1100,
            INT64_MAX, 1001, &event).ok);
        struct build_fabric_proof_timings timings;
        ASSERT(build_fabric_proof_timings(&ndb, action.action_id, &timings).ok);
        ASSERT_EQ(timings.metric_peer_discovery.mean_us, INT64_MAX);
        ASSERT_EQ(timings.metric_peer_discovery.p95_us, INT64_MAX);
        ASSERT(build_fabric_proof_transition(
            &ndb, action.action_id, "PEER_DISCOVERED", 9,
            requested.request_id, id_d, NULL, 1100, 1, 1002, &event).ok);
        struct zcl_result result = build_fabric_proof_timings(
            &ndb, action.action_id, &timings);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "overflow") != NULL);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_validation(void)
{
    int failures = 0;
    TEST("build_fabric: malformed ids and unnamed states fail validation") {
        struct ar_errors errors;
        struct db_build_job job;
        bf_job(&job);
        ASSERT(db_build_job_validate(&job, &errors));
        (void)snprintf(job.state, sizeof(job.state), "MAYBE");
        ASSERT(!db_build_job_validate(&job, &errors));
        bf_job(&job);
        (void)snprintf(job.source_cas_sha3, sizeof(job.source_cas_sha3), "abc");
        ASSERT(!db_build_job_validate(&job, &errors));
        struct db_build_worker worker;
        bf_worker(&worker);
        worker.revoked = 2;
        ASSERT(!db_build_worker_validate(&worker, &errors));
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_service(void)
{
    int failures = 0;
    TEST("build_fabric: service gates transitions and verifies signed receipts") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "service"));
        struct db_build_job job;
        struct db_build_action action;
        bf_job(&job);
        bf_action(&action);
        ASSERT(bf_canonicalize(&job, &action));
        char action_id[65], job_id[65];
        ASSERT(build_fabric_action_id(&job, &action, action_id).ok);
        ASSERT(build_fabric_job_id(&job, action_id, job_id).ok);
        ASSERT(strlen(action_id) == 64 && strlen(job_id) == 64);
        ASSERT(strcmp(action_id, job_id) != 0);
        struct db_build_job planned_job = job;
        struct db_build_action planned_action = action;
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok); /* idempotent */
        ASSERT(build_fabric_submit(&ndb, job.job_id, 110).ok);
        ASSERT(build_fabric_submit(&ndb, job.job_id, 111).ok); /* idempotent */
        ASSERT(build_fabric_plan(&ndb, &planned_job, &planned_action).ok);
        ASSERT(db_build_action_find(&ndb, planned_action.action_id, &action));
        ASSERT_STR_EQ(action.state, "QUEUED");
        ASSERT(db_build_job_find(&ndb, planned_job.job_id, &job));
        ASSERT_STR_EQ(job.state, "QUEUED");

        uint8_t seed[32], pubkey[32], secret[32];
        memset(seed, 7, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(pubkey, sizeof(pubkey), worker.signer_pubkey);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, 112).ok);
        bool claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, 113, 10,
                                  &action, &claimed).ok);
        ASSERT(claimed);
        ASSERT(build_fabric_start(&ndb, action.action_id, id_d, 114).ok);
        ASSERT(build_fabric_begin_verify(&ndb, action.action_id, id_d, 115).ok);
        struct db_build_receipt receipt;
        bf_receipt(&receipt);
        (void)snprintf(receipt.action_id, sizeof(receipt.action_id), "%s",
                       action.action_id);
        (void)snprintf(receipt.action_sha3, sizeof(receipt.action_sha3), "%s",
                       action.action_id);
        (void)snprintf(receipt.job_id, sizeof(receipt.job_id), "%s",
                       action.job_id);
        ASSERT(build_fabric_receipt_id(&receipt, receipt.receipt_id).ok);
        uint8_t receipt_id[32], signature[64];
        ASSERT(zcl_hex_decode_lower(receipt.receipt_id, receipt_id,
                                    sizeof(receipt_id)));
        ed25519_sign(signature, receipt_id, sizeof(receipt_id), secret, pubkey);
        zcl_hex_encode(signature, sizeof(signature), receipt.signature);
        ASSERT(build_fabric_receipt_accept(&ndb, &receipt, 116).ok);
        ASSERT(db_build_action_find(&ndb, planned_action.action_id, &action));
        ASSERT_STR_EQ(action.state, "ACCEPTED");
        ASSERT_STR_EQ(action.output_root_sha3, id_c);
        ASSERT_EQ(action.finished_at, 116);

        /* A fixed action's nonzero result is still authentic evidence. It is
         * stored atomically while the action and job finish FAILED. */
        struct db_build_job fail_job = planned_job;
        struct db_build_action fail_action = planned_action;
        (void)snprintf(fail_action.input_root_sha3,
                       sizeof(fail_action.input_root_sha3), "%s", id_a);
        fail_job.created_at = fail_job.updated_at = 117;
        fail_action.created_at = fail_action.updated_at = 117;
        ASSERT(bf_canonicalize(&fail_job, &fail_action));
        ASSERT(build_fabric_plan(&ndb, &fail_job, &fail_action).ok);
        ASSERT(build_fabric_submit(&ndb, fail_job.job_id, 117).ok);
        claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_b, 118, 10,
                                  &fail_action, &claimed).ok);
        ASSERT(claimed);
        ASSERT(build_fabric_start(
            &ndb, fail_action.action_id, id_b, 119).ok);
        ASSERT(build_fabric_begin_verify(
            &ndb, fail_action.action_id, id_b, 120).ok);
        struct db_build_receipt failed_receipt;
        bf_receipt(&failed_receipt);
        (void)snprintf(failed_receipt.action_id,
                       sizeof(failed_receipt.action_id), "%s",
                       fail_action.action_id);
        (void)snprintf(failed_receipt.action_sha3,
                       sizeof(failed_receipt.action_sha3), "%s",
                       fail_action.action_id);
        (void)snprintf(failed_receipt.job_id,
                       sizeof(failed_receipt.job_id), "%s",
                       fail_action.job_id);
        (void)snprintf(failed_receipt.lease_id,
                       sizeof(failed_receipt.lease_id), "%s", id_b);
        failed_receipt.exit_status = 23;
        failed_receipt.created_at = 121;
        ASSERT(build_fabric_receipt_id(
            &failed_receipt, failed_receipt.receipt_id).ok);
        ASSERT(zcl_hex_decode_lower(failed_receipt.receipt_id, receipt_id,
                                    sizeof(receipt_id)));
        ed25519_sign(signature, receipt_id, sizeof(receipt_id), secret, pubkey);
        zcl_hex_encode(signature, sizeof(signature), failed_receipt.signature);
        ASSERT(build_fabric_receipt_accept(&ndb, &failed_receipt, 121).ok);
        ASSERT(db_build_action_find(
            &ndb, fail_action.action_id, &fail_action));
        ASSERT_STR_EQ(fail_action.state, "FAILED");
        ASSERT_STR_EQ(fail_action.last_error,
                      "fixed-action-reported-failure");
        ASSERT(db_build_receipt_find(
            &ndb, failed_receipt.receipt_id, &failed_receipt));

        /* Revocation is durable and makes a newly bound receipt fail before
         * signature acceptance; old evidence remains queryable. */
        ASSERT(build_fabric_worker_revoke(&ndb, id_c, 122).ok);
        ASSERT(build_fabric_worker_revoke(&ndb, id_c, 123).ok);
        receipt.created_at = 124;
        ASSERT(build_fabric_receipt_id(&receipt, receipt.receipt_id).ok);
        ASSERT(!build_fabric_receipt_accept(&ndb, &receipt, 124).ok);
        struct db_build_receipt rows[2];
        ASSERT_EQ(db_build_job_receipts(&ndb, planned_job.job_id, rows, 2), 1);
        ASSERT(!build_fabric_cancel(&ndb, planned_job.job_id, 125).ok);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_reproduction_plan(void)
{
    int failures = 0;
    TEST("build_fabric: reproduction plan copies identity and owns no lifecycle") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "reproduction-plan"));
        struct db_build_job primary_job;
        struct db_build_action primary_action;
        bf_job(&primary_job);
        bf_action(&primary_action);
        ASSERT(bf_canonicalize(&primary_job, &primary_action));
        ASSERT(build_fabric_plan(&ndb, &primary_job, &primary_action).ok);

        char reproduction_action_id[BUILD_FABRIC_ID_HEX + 1];
        char reproduction_job_id[BUILD_FABRIC_ID_HEX + 1];
        ASSERT(build_fabric_plan_reproduction(
            &ndb, primary_action.action_id,
            VCS_BUILD_PACKAGE_PROFILE_STANDARD_B_V1, 110,
            reproduction_action_id, reproduction_job_id).ok);
        ASSERT(strcmp(reproduction_action_id,
                      primary_action.action_id) != 0);
        ASSERT(strcmp(reproduction_job_id, primary_job.job_id) != 0);

        struct db_build_job reproduction_job;
        struct db_build_action reproduction_action;
        ASSERT(db_build_job_find(
            &ndb, reproduction_job_id, &reproduction_job));
        ASSERT(db_build_action_find(
            &ndb, reproduction_action_id, &reproduction_action));
        ASSERT_STR_EQ(reproduction_job.profile,
                      VCS_BUILD_PACKAGE_PROFILE_STANDARD_B_V1);
        ASSERT_STR_EQ(reproduction_job.state, "PLANNED");
        ASSERT_STR_EQ(reproduction_action.state, "SNAPSHOTTED");
        ASSERT_EQ(reproduction_action.attempt_count, 0);
        ASSERT_EQ(reproduction_action.started_at, 0);
        ASSERT_STR_EQ(reproduction_action.worker_id, "");
        ASSERT_STR_EQ(reproduction_action.lease_id, "");
        ASSERT_STR_EQ(reproduction_job.source_sha256,
                      primary_job.source_sha256);
        ASSERT_STR_EQ(reproduction_job.source_cas_sha3,
                      primary_job.source_cas_sha3);
        ASSERT_STR_EQ(reproduction_job.toolchain_sha3,
                      primary_job.toolchain_sha3);
        ASSERT_STR_EQ(reproduction_action.input_root_sha3,
                      primary_action.input_root_sha3);
        ASSERT_STR_EQ(reproduction_action.target, primary_action.target);
        ASSERT_STR_EQ(reproduction_action.flags_sha3,
                      primary_action.flags_sha3);
        ASSERT_STR_EQ(reproduction_action.environment_sha3,
                      primary_action.environment_sha3);

        char repeated_action_id[BUILD_FABRIC_ID_HEX + 1];
        char repeated_job_id[BUILD_FABRIC_ID_HEX + 1];
        ASSERT(build_fabric_plan_reproduction(
            &ndb, primary_action.action_id,
            VCS_BUILD_PACKAGE_PROFILE_STANDARD_B_V1, 111,
            repeated_action_id, repeated_job_id).ok);
        ASSERT_STR_EQ(repeated_action_id, reproduction_action_id);
        ASSERT_STR_EQ(repeated_job_id, reproduction_job_id);
        ASSERT(!build_fabric_plan_reproduction(
            &ndb, primary_action.action_id, primary_job.profile, 112,
            repeated_action_id, repeated_job_id).ok);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}


/* A requester node runs no build worker, so nothing else enrolls its
 * operator identity, and without one the operator could not accept their own
 * work. Enrollment is first-use only: it never resurrects an identity the
 * operator already ruled on. */
static int bf_deny_worker_select(void *context, int operation,
                               const char *table, const char *column,
                               const char *database, const char *trigger)
{
    int *remaining = context;
    (void)table;
    (void)column;
    (void)database;
    (void)trigger;
    if (operation == SQLITE_SELECT && remaining && *remaining > 0) {
        --*remaining;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int test_bf_local_enrollment(void)
{
    int failures = 0;
    TEST("build_fabric: local enrollment admits a first-use identity and never revives a revoked one") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "enroll"));
        struct db_build_worker worker, stored;
        bf_worker(&worker);
        ASSERT(!db_build_worker_find(&ndb, worker.worker_id, &stored));

        /* First use: the identity is admitted on this node. */
        ASSERT(build_fabric_worker_enroll_local(&ndb, &worker, 130).ok);
        ASSERT(db_build_worker_find(&ndb, worker.worker_id, &stored));
        ASSERT_EQ(stored.approved, 1);
        ASSERT_EQ(stored.revoked, 0);

        /* Repeating it changes nothing: enrollment is not an approval loop. */
        ASSERT(build_fabric_worker_enroll_local(&ndb, &worker, 131).ok);
        ASSERT(db_build_worker_find(&ndb, worker.worker_id, &stored));
        ASSERT_EQ(stored.approved_at, worker.approved_at);

        /* The operator revokes it. Enrolling again still succeeds as a
         * call and MUST leave the refusal standing. */
        ASSERT(build_fabric_worker_revoke(&ndb, worker.worker_id, 132).ok);
        ASSERT(build_fabric_worker_enroll_local(&ndb, &worker, 133).ok);
        ASSERT(db_build_worker_find(&ndb, worker.worker_id, &stored));
        ASSERT_EQ(stored.revoked, 1);

        /* A concurrent first-use winner must remain authoritative. */
        bool already_exists = false;
        ASSERT(!db_build_worker_insert_if_absent(&ndb, &worker,
                                                  &already_exists));
        ASSERT(already_exists);
        ASSERT(db_build_worker_find(&ndb, worker.worker_id, &stored));
        ASSERT_EQ(stored.revoked, 1);

        /* An unreadable existing row must not be treated as a new identity.
         * Restart enrollment may never clear an operator revocation. */
        int denied_selects = 1;
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, bf_deny_worker_select,
                                         &denied_selects),
                  SQLITE_OK);
        struct zcl_result unreadable = build_fabric_worker_enroll_local(
            &ndb, &worker, 134);
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(denied_selects, 0);
        ASSERT(!unreadable.ok);
        ASSERT(db_build_worker_find(&ndb, worker.worker_id, &stored));
        ASSERT_EQ(stored.revoked, 1);

        /* An expired row is the same story: still expired afterwards. One
         * identity per key, so this second one carries its own. */
        struct db_build_worker expiring;
        bf_worker(&expiring);
        (void)snprintf(expiring.worker_id, sizeof(expiring.worker_id), "%s",
                       id_b);
        (void)snprintf(expiring.signer_pubkey, sizeof(expiring.signer_pubkey),
                       "%s", id_a);
        expiring.expires_at = 140;
        ASSERT(build_fabric_worker_enroll_local(&ndb, &expiring, 134).ok);
        ASSERT(build_fabric_worker_enroll_local(&ndb, &expiring, 150).ok);
        ASSERT(db_build_worker_find(&ndb, expiring.worker_id, &stored));
        ASSERT_EQ(stored.expires_at, 140);

        /* Nothing without an open ledger or an identity. */
        ASSERT(!build_fabric_worker_enroll_local(NULL, &worker, 135).ok);
        ASSERT(!build_fabric_worker_enroll_local(&ndb, NULL, 135).ok);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}
struct bf_renewal_race {
    struct node_db *other;
    char action_id[65];
    bool fired;
    bool renewed;
};

static bool bf_renew_before_recovery(void *record, void *context)
{
    const struct db_build_action *action = record;
    struct bf_renewal_race *race = context;
    if (!race->fired && strcmp(action->state, "QUEUED") == 0) {
        race->fired = true;
        race->renewed = build_fabric_heartbeat(race->other, race->action_id,
                                               id_d, 129, 20).ok;
    }
    return true;
}

static bool bf_prepare_renewal_race(struct node_db *ndb, char action_id[65],
                                   bool running)
{
    struct db_build_job job;
    struct db_build_action action;
    struct db_build_worker worker;
    bf_job(&job);
    bf_action(&action);
    bf_worker(&worker);
    if (!bf_canonicalize(&job, &action) ||
        !build_fabric_plan(ndb, &job, &action).ok ||
        !build_fabric_submit(ndb, job.job_id, 110).ok ||
        !build_fabric_worker_approve(ndb, &worker, 111).ok)
        return false;
    bool claimed = false;
    if (!build_fabric_claim(ndb, worker.worker_id, id_d, 120, 10,
                            &action, &claimed).ok || !claimed)
        return false;
    (void)snprintf(action_id, 65, "%s", action.action_id);
    return !running || build_fabric_start(ndb, action_id, id_d, 121).ok;
}

static int test_bf_recovery_renewal_race(void)
{
    int failures = 0;
    struct node_db ndb = {0}, other = {0};
    char dir[256] = {0}, path[320];
    TEST("build_fabric: recovery preserves a concurrently renewed same lease") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "renewal-race"));
        struct bf_renewal_race race = {.other = &other};
        ASSERT(bf_prepare_renewal_race(&ndb, race.action_id, true));
        ASSERT(node_db_open(&other, path));
        struct ar_callbacks *callbacks = db_build_action_callbacks();
        struct ar_callbacks saved = *callbacks;
        ASSERT(ar_register_before_save(callbacks, bf_renew_before_recovery));
        ar_callbacks_set_ctx(callbacks, &race);
        size_t requeued = 99;
        struct zcl_result result = build_fabric_recover_expired(&ndb, 131, &requeued);
        *callbacks = saved;
        ASSERT(result.ok && race.fired && race.renewed);
        ASSERT_EQ(requeued, 0);
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, "RUNNING");
        ASSERT_STR_EQ(job.state, "RUNNING");
        ASSERT_STR_EQ(action.lease_id, id_d);
        ASSERT_EQ(action.lease_expires_at, 149);
        ASSERT_EQ(action.attempt_count, 1);
        ASSERT(build_fabric_recover_expired(&ndb, 149, &requeued).ok);
        ASSERT_EQ(requeued, 1);
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT_STR_EQ(action.state, "QUEUED");
        ASSERT_EQ(action.attempt_count, 1);
        PASS();
    } _test_next:;
    node_db_close(&other);
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

/* The runtime ticks against a file-backed node.db installed as
 * app_runtime_node_db(), plus a second connection to the same file standing
 * in for a staged writer with its own handle. */
struct bf_tick_fixture {
    struct node_db ndb;
    struct node_db other;
    struct db_service service;
    struct app_runtime_context runtime;
    char dir[256];
    char path[320];
};

static bool bf_tick_fixture_open(struct bf_tick_fixture *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    db_service_init(&f->service);
    if (!bf_open(&f->ndb, f->dir, sizeof(f->dir), f->path, sizeof(f->path),
                 tag) || !sqlite3_db_mutex(f->ndb.db) ||
        !node_db_open(&f->other, f->path) ||
        !db_service_attach(&f->service, &f->ndb) ||
        !db_service_start_test_worker(&f->service))
        return false;
    f->runtime.db_service = &f->service;
    app_runtime_set_current(&f->runtime);
    return true;
}

static void bf_tick_fixture_close(struct bf_tick_fixture *f)
{
    app_runtime_set_current(NULL);
    db_service_stop(&f->service);
    node_db_close(&f->other);
    node_db_close(&f->ndb);
    if (f->dir[0]) test_rm_rf(f->dir);
}

/* Read and write authorizations on one connection. Build fabric queries
 * prepare per call, so each statement a tick runs reaches the authorizer. */
struct bf_sql_census {
    int reads;
    int writes;
};

static int bf_sql_census_count(void *context, int action, const char *a,
                               const char *b, const char *c, const char *d)
{
    (void)a; (void)b; (void)c; (void)d;
    struct bf_sql_census *census = context;
    if (action == SQLITE_INSERT || action == SQLITE_UPDATE ||
        action == SQLITE_DELETE || action == SQLITE_TRANSACTION ||
        action == SQLITE_SAVEPOINT)
        census->writes++;
    else if (action == SQLITE_SELECT || action == SQLITE_READ)
        census->reads++;
    return SQLITE_OK;
}

static int64_t bf_runtime_state_int(const char *key)
{
    struct json_value state;
    json_init(&state);
    int64_t value = build_fabric_dump_state_json(&state, NULL)
        ? json_get_int(json_get(&state, key)) : -1;
    json_free(&state);
    return value;
}

static int test_bf_requester_tick_idle_and_recovery(void)
{
    int failures = 0;
    struct bf_tick_fixture f = {0};
    TEST("build_fabric: an idle requester tick never writes; an expired lease still recovers") {
        ASSERT(bf_tick_fixture_open(&f, "tick-idle"));
        int64_t skips = bf_runtime_state_int("node_db_busy_skips");
        int64_t recovered = bf_runtime_state_int("leases_recovered");
        int64_t failed = bf_runtime_state_int("recovery_failures");
        int changes = sqlite3_total_changes(f.ndb.db);
        struct bf_sql_census census = {0};
        /* With the write lock held elsewhere, any write would wait out the
         * shared handle's 10 s busy timeout. */
        ASSERT_EQ(sqlite3_exec(f.other.db, "BEGIN IMMEDIATE", NULL, NULL,
                               NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, bf_sql_census_count,
                                         &census), SQLITE_OK);
        build_fabric_runtime_requester_tick_for_test();
        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(f.other.db, "ROLLBACK", NULL, NULL, NULL),
                  SQLITE_OK);
        ASSERT(census.reads > 0);
        ASSERT_EQ(census.writes, 0);
        ASSERT_EQ(sqlite3_total_changes(f.ndb.db), changes);
        ASSERT_EQ(sqlite3_txn_state(f.ndb.db, NULL), SQLITE_TXN_NONE);
        ASSERT_EQ(bf_runtime_state_int("node_db_busy_skips"), skips);
        ASSERT_EQ(bf_runtime_state_int("recovery_failures"), failed);

        char action_id[65];
        ASSERT(bf_prepare_renewal_race(&f.ndb, action_id, true));
        census = (struct bf_sql_census){0};
        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, bf_sql_census_count,
                                         &census), SQLITE_OK);
        build_fabric_runtime_requester_tick_for_test();
        ASSERT_EQ(sqlite3_set_authorizer(f.ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT(census.writes > 0);
        ASSERT_EQ(bf_runtime_state_int("leases_recovered"), recovered + 1);
        ASSERT_EQ(bf_runtime_state_int("recovery_failures"), failed);
        struct db_build_action action;
        ASSERT(db_build_action_find(&f.ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "QUEUED");
        ASSERT_STR_EQ(action.last_error, "lease-expired-requeued");
        ASSERT(action.lease_id[0] == '\0');
        PASS();
    } _test_next:;
    bf_tick_fixture_close(&f);
    return failures;
}

/* Another thread owns the shared connection's mutex, as a writer waiting out
 * another connection's write lock in its busy handler does, until the test
 * lets it go. The handshake is a condition variable, not a clock. */
struct bf_mutex_holder {
    sqlite3_mutex *mutex;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool held;
    bool release;
};

static void *bf_hold_connection_mutex(void *context)
{
    struct bf_mutex_holder *h = context;
    sqlite3_mutex_enter(h->mutex);
    pthread_mutex_lock(&h->lock);
    h->held = true;
    pthread_cond_broadcast(&h->changed);
    while (!h->release)
        pthread_cond_wait(&h->changed, &h->lock);
    pthread_mutex_unlock(&h->lock);
    sqlite3_mutex_leave(h->mutex);
    return NULL;
}

static void bf_mutex_holder_wait_held(struct bf_mutex_holder *h)
{
    pthread_mutex_lock(&h->lock);
    while (!h->held)
        pthread_cond_wait(&h->changed, &h->lock);
    pthread_mutex_unlock(&h->lock);
}

static void bf_mutex_holder_release(struct bf_mutex_holder *h)
{
    pthread_mutex_lock(&h->lock);
    h->release = true;
    pthread_cond_broadcast(&h->changed);
    pthread_mutex_unlock(&h->lock);
}

/* Both ticks return while another thread owns the connection. A tick that
 * waited for the mutex would never return, and the group's progress watchdog
 * fails the run; no wall-clock bound decides the verdict. */
static int test_bf_runtime_ticks_skip_held_connection(void)
{
    int failures = 0;
    struct bf_tick_fixture f = {0};
    struct bf_mutex_holder holder = {.lock = PTHREAD_MUTEX_INITIALIZER,
                                     .changed = PTHREAD_COND_INITIALIZER};
    pthread_t thread;
    bool holding = false;
    TEST("build_fabric: requester and worker ticks skip a held node.db connection") {
        ASSERT(bf_tick_fixture_open(&f, "tick-held"));
        holder.mutex = sqlite3_db_mutex(f.ndb.db);
        int64_t skips = bf_runtime_state_int("node_db_busy_skips");
        int64_t ticks = bf_runtime_state_int("requester_ticks");
        holding = pthread_create(&thread, NULL, bf_hold_connection_mutex,
                                 &holder) == 0;
        ASSERT(holding);
        bf_mutex_holder_wait_held(&holder);
        build_fabric_runtime_requester_tick_for_test();
        build_fabric_runtime_worker_tick_for_test();
        bf_mutex_holder_release(&holder);
        (void)pthread_join(thread, NULL);
        holding = false;
        ASSERT(bf_runtime_state_int("node_db_busy_skips") >= skips + 3);
        ASSERT_EQ(bf_runtime_state_int("requester_ticks"), ticks + 1);
        PASS();
    } _test_next:;
    if (holding) {
        bf_mutex_holder_release(&holder);
        (void)pthread_join(thread, NULL);
    }
    bf_tick_fixture_close(&f);
    return failures;
}

static bool bf_renew_before_heartbeat(void *record, void *context)
{
    (void)record;
    struct bf_renewal_race *race = context;
    if (!race->fired) {
        race->fired = true;
        race->renewed = build_fabric_heartbeat(race->other, race->action_id,
                                               id_d, 129, 30).ok;
    }
    return true;
}

static int test_bf_heartbeat_renewal_race(void)
{
    int failures = 0;
    struct node_db ndb = {0}, other = {0};
    char dir[256] = {0}, path[320];
    TEST("build_fabric: delayed heartbeat preserves a newer same-lease renewal") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "heartbeat-race"));
        struct bf_renewal_race race = {.other = &other};
        ASSERT(bf_prepare_renewal_race(&ndb, race.action_id, true));
        ASSERT(node_db_open(&other, path));
        struct ar_callbacks *callbacks = db_build_action_callbacks();
        struct ar_callbacks saved = *callbacks;
        ASSERT(ar_register_before_save(callbacks, bf_renew_before_heartbeat));
        ar_callbacks_set_ctx(callbacks, &race);
        struct zcl_result result = build_fabric_heartbeat(&ndb,
            race.action_id, id_d, 125, 20);
        *callbacks = saved;
        ASSERT(race.fired && race.renewed && !result.ok);
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, "RUNNING");
        ASSERT_STR_EQ(job.state, "RUNNING");
        ASSERT_STR_EQ(action.lease_id, id_d);
        ASSERT_EQ(action.lease_expires_at, 159);
        ASSERT_EQ(action.lease_heartbeat_at, 129);
        ASSERT_EQ(action.attempt_count, 1);
        ASSERT(build_fabric_heartbeat(&ndb, race.action_id, id_d, 130, 30).ok);
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT_EQ(action.lease_expires_at, 160);
        PASS();
    } _test_next:;
    node_db_close(&other);
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static struct zcl_result bf_transition_for_race(struct node_db *ndb,
    const char *action_id, bool start, const char *outcome, int64_t now)
{
    if (outcome)
        return build_fabric_finish_leased(ndb, action_id, id_d, outcome,
                                          "fixture-terminal-outcome", now);
    return start ? build_fabric_start(ndb, action_id, id_d, now)
                 : build_fabric_begin_verify(ndb, action_id, id_d, now);
}

static int test_bf_transition_renewal_race(bool start, const char *outcome)
{
    int failures = 0;
    struct node_db ndb = {0}, other = {0};
    char dir[256] = {0}, path[320], name[128];
    const char *prior = start ? "CLAIMED" : "RUNNING";
    const char *next = outcome ? outcome : start ? "RUNNING" : "VERIFYING";
    (void)snprintf(name, sizeof(name),
                   "build_fabric: %s to %s preserves a concurrent renewal", prior, next);
    TEST(name) {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "transition-race"));
        struct bf_renewal_race race = {.other = &other};
        ASSERT(bf_prepare_renewal_race(&ndb, race.action_id, !start));
        ASSERT(node_db_open(&other, path));
        struct ar_callbacks *callbacks = db_build_action_callbacks();
        struct ar_callbacks saved = *callbacks;
        ASSERT(ar_register_before_save(callbacks, bf_renew_before_heartbeat));
        ar_callbacks_set_ctx(callbacks, &race);
        struct zcl_result result = bf_transition_for_race(
            &ndb, race.action_id, start, outcome, 125);
        *callbacks = saved;
        ASSERT(race.fired && race.renewed && !result.ok);
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, prior);
        ASSERT_STR_EQ(job.state, prior);
        ASSERT_STR_EQ(action.lease_id, id_d);
        ASSERT_EQ(action.lease_expires_at, 159);
        ASSERT_EQ(action.lease_heartbeat_at, 129);
        ASSERT_EQ(action.attempt_count, 1);
        ASSERT_EQ(action.finished_at, 0);
        ASSERT(action.outcome[0] == '\0' && job.outcome[0] == '\0');
        ASSERT_EQ(job.cancel_requested, 0);
        size_t requeued = 99;
        ASSERT(build_fabric_recover_expired(&ndb, 131, &requeued).ok);
        ASSERT_EQ(requeued, 0);
        ASSERT(bf_transition_for_race(&ndb, race.action_id, start, outcome, 132).ok);
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, next);
        ASSERT_STR_EQ(job.state, next);
        ASSERT_EQ(action.lease_expires_at, 159);
        PASS();
    } _test_next:;
    node_db_close(&other);
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static void bf_attempt_worker(struct db_build_worker *worker, bool replacement,
                              uint8_t pubkey[32], uint8_t secret[32])
{
    uint8_t seed[32];
    memset(seed, replacement ? 8 : 7, sizeof(seed));
    ed25519_keypair(pubkey, secret, seed);
    bf_worker(worker);
    zcl_hex_encode(pubkey, 32, worker->signer_pubkey);
    if (replacement) bf_worker_id_from_pubkey(pubkey, worker->worker_id);
}

static bool bf_attempt_receipt(const struct db_build_action *action,
                               const uint8_t pubkey[32], const uint8_t secret[32],
                               int exit_status, int64_t now,
                               struct db_build_receipt *receipt)
{
    uint8_t digest[32], signature[64];
    bf_receipt(receipt);
    memcpy(receipt->worker_id, action->worker_id, sizeof(receipt->worker_id));
    memcpy(receipt->lease_id, action->lease_id, sizeof(receipt->lease_id));
    memcpy(receipt->action_id, action->action_id, sizeof(receipt->action_id));
    memcpy(receipt->action_sha3, action->action_id, sizeof(receipt->action_sha3));
    memcpy(receipt->job_id, action->job_id, sizeof(receipt->job_id));
    memcpy(receipt->observation_sha3, id_a, sizeof(id_a));
    receipt->exit_status = exit_status;
    receipt->created_at = now;
    if (!build_fabric_receipt_id(receipt, receipt->receipt_id).ok ||
        !zcl_hex_decode_lower(receipt->receipt_id, digest, sizeof(digest))) return false;
    ed25519_sign(signature, digest, sizeof(digest), secret, pubkey);
    zcl_hex_encode(signature, sizeof(signature), receipt->signature);
    return true;
}

static bool bf_signed_race_receipt(struct node_db *ndb, const char *action_id,
    int exit_status, struct db_build_receipt *receipt)
{
    uint8_t pubkey[32], secret[32];
    struct db_build_worker worker;
    struct db_build_action action;
    bf_attempt_worker(&worker, false, pubkey, secret);
    return build_fabric_worker_approve(ndb, &worker, 124).ok &&
           db_build_action_find(ndb, action_id, &action) &&
           bf_attempt_receipt(&action, pubkey, secret, exit_status, 125, receipt);
}

static int test_bf_running_job_lease(bool cancelled)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = {0}, path[320], action_id[65];
    TEST("build_fabric: verifying lease in a running job respects cancellation") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "running-lease"));
        ASSERT(bf_prepare_renewal_race(&ndb, action_id, true));
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        strcpy(action.state, "VERIFYING");
        ASSERT(db_build_action_save(&ndb, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(job.state, "RUNNING");
        if (cancelled) {
            job.cancel_requested = 1;
            ASSERT(db_build_job_save(&ndb, &job));
        }
        ASSERT_EQ(build_fabric_heartbeat(&ndb, action_id, id_d, 125, 20).ok, !cancelled);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "VERIFYING");
        ASSERT_EQ(action.lease_expires_at, cancelled ? 130 : 145);
        size_t recovered = 99;
        ASSERT(build_fabric_recover_expired(&ndb, 146, &recovered).ok);
        ASSERT_EQ(recovered, cancelled ? 0 : 1);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, cancelled ? "VERIFYING" : "QUEUED");
        ASSERT_STR_EQ(action.lease_id, cancelled ? id_d : "");
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_running_job_receipt(int exit_status, const char *expected_state)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = {0}, path[320], action_id[65];
    TEST("build_fabric: exact cache settles a verifying action in a running job") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "running-job"));
        ASSERT(bf_prepare_renewal_race(&ndb, action_id, true));
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(job.state, "RUNNING");
        strcpy(action.state, "VERIFYING");
        action.claimed_at = 0;
        action.lease_expires_at = 190;
        ASSERT(db_build_action_save(&ndb, &action));
        struct db_build_receipt receipt;
        ASSERT(bf_signed_race_receipt(&ndb, action_id, exit_status, &receipt));
        ASSERT(build_fabric_receipt_accept(&ndb, &receipt, 151).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, expected_state);
        ASSERT_STR_EQ(job.state, expected_state);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_receipt_renewal_race(int exit_status)
{
    int failures = 0;
    struct node_db ndb = {0}, other = {0};
    char dir[256] = {0}, path[320];
    TEST("build_fabric: receipt acceptance rolls back when the lease is renewed") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "receipt-race"));
        struct bf_renewal_race race = {.other = &other};
        ASSERT(bf_prepare_renewal_race(&ndb, race.action_id, true));
        ASSERT(build_fabric_begin_verify(&ndb, race.action_id, id_d, 122).ok);
        struct db_build_receipt receipt, stored;
        ASSERT(bf_signed_race_receipt(&ndb, race.action_id, exit_status, &receipt));
        ASSERT(node_db_open(&other, path));
        /* Renew before the receipt insert acquires the transaction's write lock. */
        struct ar_callbacks *callbacks = db_build_receipt_callbacks();
        struct ar_callbacks saved = *callbacks;
        ASSERT(ar_register_before_save(callbacks, bf_renew_before_heartbeat));
        ar_callbacks_set_ctx(callbacks, &race);
        struct zcl_result result = build_fabric_receipt_accept(&ndb, &receipt, 125);
        *callbacks = saved;
        ASSERT(race.fired && race.renewed && !result.ok);
        ASSERT(!db_build_receipt_find(&ndb, receipt.receipt_id, &stored));
        struct db_build_action action;
        struct db_build_job job;
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, "VERIFYING");
        ASSERT_STR_EQ(job.state, "VERIFYING");
        ASSERT_EQ(action.lease_expires_at, 159);
        ASSERT_EQ(action.lease_heartbeat_at, 129);
        ASSERT_EQ(action.attempt_count, 1);
        ASSERT_EQ(action.finished_at, 0);
        ASSERT(action.outcome[0] == '\0' && job.outcome[0] == '\0');
        ASSERT(action.output_root_sha3[0] == '\0');
        ASSERT(build_fabric_receipt_accept(&ndb, &receipt, 130).ok);
        ASSERT(db_build_receipt_find(&ndb, receipt.receipt_id, &stored));
        ASSERT(db_build_action_find(&ndb, race.action_id, &action));
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        ASSERT_STR_EQ(action.state, exit_status == 0 ? "ACCEPTED" : "FAILED");
        ASSERT_STR_EQ(job.state, action.state);
        ASSERT_EQ(action.lease_expires_at, 159);
        PASS();
    } _test_next:;
    node_db_close(&other);
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_interrupted_attempt(bool partition)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = {0}, path[320], action_id[65];
    TEST(partition ? "build_fabric: reconnect preserves observations and fences old reports"
                   : "build_fabric: replacement worker recovers a vanished running owner") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "interrupted"));
        ASSERT(bf_prepare_renewal_race(&ndb, action_id, true));
        struct db_build_action first, next, current;
        ASSERT(db_build_action_find(&ndb, action_id, &first));
        struct db_build_receipt old, result, rows[3];
        struct db_build_worker worker;
        uint8_t pubkey[32], secret[32];
        bf_attempt_worker(&worker, !partition, pubkey, secret);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, 122).ok);
        if (partition) {
            ASSERT(build_fabric_begin_verify(&ndb, action_id, id_d, 123).ok);
            ASSERT(bf_attempt_receipt(&first, pubkey, secret, 0, 124, &old));
            strcpy(old.trust_state, "REMOTE_OBSERVED");
            ASSERT(build_fabric_receipt_quarantine(&ndb, &old, 125).ok);
            strcpy(old.trust_state, "LOCAL_ACCEPTED");
        }
        node_db_close(&ndb);
        memset(&ndb, 0, sizeof(ndb));
        ASSERT(node_db_open(&ndb, path));
        size_t recovered;
        ASSERT(build_fabric_recover_expired(&ndb, 129, &recovered).ok);
        ASSERT_EQ(recovered, 0);
        ASSERT(!build_fabric_finish_leased(&ndb, action_id, id_d, "FAILED", "late", 130).ok);
        ASSERT(build_fabric_recover_expired(&ndb, 130, &recovered).ok);
        ASSERT_EQ(recovered, 1);
        ASSERT(build_fabric_recover_expired(&ndb, 131, &recovered).ok);
        ASSERT_EQ(recovered, 0);
        strcpy(first.state, "CLAIMED");
        bool miss = false;
        ASSERT(!db_build_action_claim_queued(&ndb, &first, &miss));
        ASSERT(miss);
        bool claimed;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, 132, 10, &next, &claimed).ok);
        ASSERT(claimed && next.attempt_count == 2);
        struct db_build_job plan;
        struct db_build_action request;
        bf_job(&plan);
        bf_action(&request);
        ASSERT(bf_canonicalize(&plan, &request));
        ASSERT(build_fabric_plan(&ndb, &plan, &request).ok);
        ASSERT(!build_fabric_submit(&ndb, plan.job_id, 133).ok);
        ASSERT_STR_EQ(next.action_id, action_id);
        ASSERT_STR_EQ(next.worker_id, worker.worker_id);
        ASSERT(strcmp(next.lease_id, first.lease_id) != 0);
        ASSERT(!build_fabric_start(&ndb, action_id, id_d, 133).ok);
        ASSERT(build_fabric_start(&ndb, action_id, next.lease_id, 133).ok);
        ASSERT(build_fabric_begin_verify(&ndb, action_id, next.lease_id, 134).ok);
        ASSERT(!build_fabric_heartbeat(&ndb, action_id, id_d, 135, 10).ok);
        ASSERT(!build_fabric_finish_leased(&ndb, action_id, id_d, "FAILED", "late", 135).ok);
        if (partition) ASSERT(!build_fabric_receipt_accept(&ndb, &old, 135).ok);
        ASSERT(bf_attempt_receipt(&next, pubkey, secret, 0, 136, &result));
        ASSERT(build_fabric_receipt_accept(&ndb, &result, 136).ok);
        ASSERT(build_fabric_receipt_accept(&ndb, &result, 150).ok);
        result.signature[0] = result.signature[0] == 'a' ? 'b' : 'a';
        ASSERT(!build_fabric_receipt_accept(&ndb, &result, 151).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &current));
        ASSERT_STR_EQ(current.state, "ACCEPTED");
        ASSERT_EQ(current.finished_at, 136);
        ASSERT_EQ(db_build_job_receipts_checked(&ndb, first.job_id, rows, 3), partition ? 2 : 1);
        ASSERT_STR_EQ(rows[partition ? 1 : 0].receipt_id, result.receipt_id);
        ASSERT_STR_EQ(rows[partition ? 1 : 0].trust_state, "LOCAL_ACCEPTED");
        if (partition) {
            ASSERT_STR_EQ(rows[0].receipt_id, old.receipt_id);
            ASSERT_STR_EQ(rows[0].trust_state, "REMOTE_OBSERVED");
            ASSERT_STR_EQ(rows[0].signature, old.signature);
        }
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_superseded_settlement(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = {0}, path[320];
    TEST("build_fabric: a new candidate fences an outstanding signed result") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "superseded"));
        struct db_build_job job;
        struct db_build_action action, claimed;
        struct db_build_worker worker;
        bf_job(&job);
        bf_action(&action);
        bf_worker(&worker);
        strcpy(action.task_root_sha3, id_a);
        strcpy(action.candidate_root_sha3, id_b);
        strcpy(action.proof_policy_root_sha3, id_c);
        ASSERT(bf_canonicalize(&job, &action));
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        struct db_build_proof_event event;
        bool created, owned;
        ASSERT(build_fabric_proof_request(&ndb, action.action_id, dir, 0,
                                           1, 109, &event, &created).ok && created);
        ASSERT(build_fabric_submit(&ndb, job.job_id, 110).ok);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, 111).ok);
        ASSERT(build_fabric_claim(&ndb, id_c, id_d, 120, 10, &claimed, &owned).ok && owned);
        ASSERT(build_fabric_start(&ndb, claimed.action_id, id_d, 121).ok);
        ASSERT(build_fabric_begin_verify(&ndb, claimed.action_id, id_d, 122).ok);
        struct db_build_receipt receipt, stored;
        ASSERT(bf_signed_race_receipt(&ndb, claimed.action_id, 0, &receipt));
        struct db_build_job changed;
        ASSERT(db_build_job_find(&ndb, claimed.job_id, &changed));
        struct db_build_job original = changed;
        memcpy(changed.source_cas_sha3, id_a, sizeof(id_a));
        ASSERT(db_build_job_save(&ndb, &changed));
        ASSERT(!build_fabric_receipt_accept(&ndb, &receipt, 125).ok);
        ASSERT(!db_build_receipt_find(&ndb, receipt.receipt_id, &stored));
        ASSERT(db_build_job_save(&ndb, &original));
        strcpy(action.candidate_root_sha3, id_d);
        strcpy(action.input_root_sha3, id_a);
        ASSERT(bf_canonicalize(&job, &action));
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        ASSERT(build_fabric_proof_request(&ndb, action.action_id, dir, 0,
                                           1, 126, &event, &created).ok && created);
        ASSERT(db_build_proof_event_latest(&ndb, claimed.action_id, &event));
        ASSERT_STR_EQ(event.state, "SUPERSEDED");
        ASSERT(!build_fabric_receipt_accept(&ndb, &receipt, 127).ok);
        ASSERT(!db_build_receipt_find(&ndb, receipt.receipt_id, &stored));
        ASSERT(!build_fabric_heartbeat(&ndb, claimed.action_id, id_d, 128, 10).ok);
        size_t recovered;
        ASSERT(build_fabric_recover_expired(&ndb, 130, &recovered).ok);
        ASSERT_EQ(recovered, 0);
        ASSERT(build_fabric_submit(&ndb, job.job_id, 131).ok);
        ASSERT(build_fabric_claim(&ndb, id_c, id_d, 132, 10, &claimed, &owned).ok && owned);
        ASSERT_STR_EQ(claimed.action_id, action.action_id);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_leases(void)
{
    int failures = 0;
    TEST("build_fabric: leases claim once, recover restart, and refuse stale owners") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "leases"));
        struct db_build_job job;
        struct db_build_action action;
        struct db_build_worker worker;
        bf_job(&job);
        bf_action(&action);
        bf_worker(&worker);
        ASSERT(bf_canonicalize(&job, &action));
        char job_id[BUILD_FABRIC_ID_HEX + 1];
        char action_id[BUILD_FABRIC_ID_HEX + 1];
        (void)snprintf(job_id, sizeof(job_id), "%s", job.job_id);
        (void)snprintf(action_id, sizeof(action_id), "%s", action.action_id);
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        ASSERT(build_fabric_submit(&ndb, job_id, 110).ok);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, 111).ok);

        struct db_build_action claimed_action;
        bool claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, 120, 10,
                                  &claimed_action, &claimed).ok);
        ASSERT(claimed);
        ASSERT_STR_EQ(claimed_action.action_id, action_id);
        ASSERT_STR_EQ(claimed_action.state, "CLAIMED");
        ASSERT_EQ(claimed_action.attempt_count, 1);
        ASSERT_EQ(claimed_action.lease_expires_at, 130);

        struct db_build_action no_action;
        claimed = true;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_b, 121, 10,
                                  &no_action, &claimed).ok);
        ASSERT(!claimed); /* the first compare-and-swap owns it */
        ASSERT(!build_fabric_start(&ndb, action_id, id_b, 121).ok);
        ASSERT(build_fabric_start(&ndb, action_id, id_d, 121).ok);
        ASSERT(build_fabric_heartbeat(&ndb, action_id, id_d, 125, 10).ok);
        ASSERT(build_fabric_begin_verify(&ndb, action_id, id_d, 126).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &claimed_action));
        ASSERT_STR_EQ(claimed_action.state, "VERIFYING");
        ASSERT_EQ(claimed_action.lease_expires_at, 135);

        /* A new process sees the same expired lease and requeues it. */
        node_db_close(&ndb);
        memset(&ndb, 0, sizeof(ndb));
        ASSERT(node_db_open(&ndb, path));
        size_t requeued = 99;
        ASSERT(build_fabric_recover_expired(&ndb, 136, &requeued).ok);
        ASSERT_EQ(requeued, 1);
        ASSERT(db_build_action_find(&ndb, action_id, &claimed_action));
        ASSERT_STR_EQ(claimed_action.state, "QUEUED");
        ASSERT_STR_EQ(claimed_action.last_error, "lease-expired-requeued");
        ASSERT(claimed_action.lease_id[0] == '\0');
        ASSERT_EQ(claimed_action.attempt_count, 1);
        ASSERT(!build_fabric_begin_verify(&ndb, action_id, id_d, 137).ok);

        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_b, 137, 10,
                                  &claimed_action, &claimed).ok);
        ASSERT(claimed && claimed_action.attempt_count == 2);
        ASSERT(strcmp(claimed_action.lease_id, id_b) != 0);
        ASSERT(build_fabric_start(&ndb, action_id, claimed_action.lease_id, 138).ok);
        ASSERT(build_fabric_cancel(&ndb, job_id, 139).ok);
        ASSERT(!build_fabric_heartbeat(&ndb, action_id, claimed_action.lease_id, 140, 10).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &claimed_action));
        ASSERT_STR_EQ(claimed_action.state, "CANCELLED");
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

/* Deterministic bytes are ONLY a reproducible test fixture, never entropy. */
static bool bf_pq_fixture_random(void *context, uint8_t *out, size_t len)
{
    uint8_t *counter = context;
    for (size_t i = 0; i < len; ++i) out[i] = (*counter)++;
    return true;
}

struct bf_pq_fixture {
    struct zcl_build_obs_pq observation;
    uint8_t pk[48], sk[96];
    uint8_t wire[ZCL_BUILD_OBS_PQ_WIRE_BYTES + 1u];
};

static bool bf_pq_fixture_init(struct bf_pq_fixture *f)
{
    uint8_t counter = 7;
    memset(f, 0, sizeof(*f));
    if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, bf_pq_fixture_random,
                         &counter, f->pk, sizeof(f->pk), f->sk,
                         sizeof(f->sk)) != ZCL_SLHDSA_OK) return false;
    memset(f->observation.source_root, 1, 32);
    memset(f->observation.recipe_lock_root, 2, 32);
    memset(f->observation.artifact_sha3, 3, 32);
    memcpy(f->observation.builder_pk, f->pk, 48);
    strcpy(f->observation.target_triple, "x86_64-linux-gnu");
    f->observation.elapsed_ms = UINT64_C(0x1020304050607080);
    f->observation.built_at_unix = UINT64_C(0x1122334455667788);
    return zcl_build_obs_pq_sign(&f->observation, f->pk, f->sk, f->wire);
}

static bool bf_pq_rejected(const uint8_t *wire, size_t len, const uint8_t *pin)
{
    struct zcl_build_obs_pq out, before;
    memset(&out, 0xa5, sizeof(out));
    before = out;
    return !zcl_build_obs_pq_verify(wire, len, pin, &out) &&
           memcmp(&out, &before, sizeof(out)) == 0;
}

static int bf_pq_roundtrip(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: PQ observation authenticates exact fields and request") {
        struct zcl_build_obs_pq out;
        ASSERT_EQ(ZCL_BUILD_OBS_PQ_VERSION, 1);
        ASSERT_EQ(ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES, 240);
        ASSERT_EQ(ZCL_BUILD_OBS_PQ_SIG_BYTES, 16224);
        ASSERT_EQ(ZCL_BUILD_OBS_PQ_WIRE_BYTES, 16464);
        ASSERT(zcl_build_obs_pq_verify(f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES,
                                      f->pk, &out));
        ASSERT(memcmp(out.source_root, f->observation.source_root, 32) == 0);
        ASSERT(memcmp(out.recipe_lock_root, f->observation.recipe_lock_root, 32) == 0);
        ASSERT(memcmp(out.artifact_sha3, f->observation.artifact_sha3, 32) == 0);
        ASSERT(memcmp(out.builder_pk, f->pk, 48) == 0);
        ASSERT_STR_EQ(out.target_triple, f->observation.target_triple);
        ASSERT_EQ(out.exit_code, 0);
        ASSERT_EQ(out.elapsed_ms, f->observation.elapsed_ms);
        ASSERT_EQ(out.built_at_unix, f->observation.built_at_unix);
        ASSERT(zcl_build_obs_pq_verify(f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES,
                                      NULL, &out));
        ASSERT(zcl_build_obs_pq_matches(&out, out.source_root,
                                        out.recipe_lock_root, out.target_triple));
        uint8_t mismatch[32] = {9};
        ASSERT(!zcl_build_obs_pq_matches(&out, mismatch, out.recipe_lock_root,
                                         out.target_triple));
        ASSERT(!zcl_build_obs_pq_matches(&out, out.source_root, mismatch,
                                         out.target_triple));
        ASSERT(!zcl_build_obs_pq_matches(&out, out.source_root,
                                         out.recipe_lock_root, "aarch64-linux-gnu"));
        out.exit_code = 17;
        ASSERT(!zcl_build_obs_pq_matches(&out, out.source_root,
                                         out.recipe_lock_root, out.target_triple));
    } TEST_END
    return failures;
}

static int bf_pq_tampering(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: PQ observation rejects tampering without output writes") {
        uint8_t wire[ZCL_BUILD_OBS_PQ_WIRE_BYTES + 1u], pin[48];
        static const size_t offsets[] = {
            0, 7, 8, 9, 10, 11, 12, 44, 76, 108, 172, 176, 184, 192,
            240, 263, 264, 1000, 8000, ZCL_BUILD_OBS_PQ_WIRE_BYTES - 1u
        };
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            memcpy(wire, f->wire, sizeof(wire));
            wire[offsets[i]] ^= 1u;
            ASSERT(bf_pq_rejected(wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES, f->pk));
        }
        static const size_t lengths[] = {0, 1, 239, 240, 241, 16463, 16465};
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
            ASSERT(bf_pq_rejected(f->wire, lengths[i], f->pk));
        memcpy(pin, f->pk, sizeof(pin));
        pin[47] ^= 1u;
        ASSERT(bf_pq_rejected(f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES, pin));
        ASSERT(bf_pq_rejected(NULL, ZCL_BUILD_OBS_PQ_WIRE_BYTES, f->pk));
        ASSERT(!zcl_build_obs_pq_verify(f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES,
                                       f->pk, NULL));
    } TEST_END
    return failures;
}

static int bf_pq_signed_noncanonical(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: valid PQ signatures cannot admit noncanonical payloads") {
        uint8_t wire[ZCL_BUILD_OBS_PQ_WIRE_BYTES];
        for (unsigned i = 0; i < 7; ++i) {
            memcpy(wire, f->wire, sizeof(wire));
            const char *domain = "z23.commons.build_observation.pq.v1";
            if (i == 0) wire[171] = 1; /* nonzero target padding */
            if (i == 1) memset(wire + 12, 0, 32);
            if (i == 2) memset(wire + 44, 0, 32);
            if (i == 3) memset(wire + 76, 0, 32); /* success needs artifact */
            if (i == 4) domain = "z23.other.observation.v1";
            if (i == 5) wire[108] = 'X';
            if (i == 6) memset(wire + 108, 'x', 64);
            size_t signature_len = 0;
            ASSERT(zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
                domain, wire, ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
                f->sk, sizeof(f->sk), wire + ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
                ZCL_BUILD_OBS_PQ_SIG_BYTES, &signature_len));
            ASSERT_EQ(signature_len, ZCL_BUILD_OBS_PQ_SIG_BYTES);
            ASSERT(zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
                domain, wire, ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
                f->pk, sizeof(f->pk), wire + ZCL_BUILD_OBS_PQ_PAYLOAD_BYTES,
                signature_len));
            ASSERT(bf_pq_rejected(wire, sizeof(wire), f->pk));
        }
    } TEST_END
    return failures;
}

static int bf_pq_invalid_sign(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: PQ signer validates fields and preserves failed outputs") {
        uint8_t out[ZCL_BUILD_OBS_PQ_WIRE_BYTES], before[sizeof(out)];
        memset(before, 0xa5, sizeof(before));
        for (unsigned i = 0; i < 10; ++i) {
            struct zcl_build_obs_pq observation = f->observation;
            const struct zcl_build_obs_pq *input = &observation;
            const uint8_t *pk = f->pk, *sk = f->sk;
            switch (i) {
            case 0: input = NULL; break;
            case 1: pk = NULL; break;
            case 2: sk = NULL; break;
            case 3: memset(observation.source_root, 0, 32); break;
            case 4: memset(observation.recipe_lock_root, 0, 32); break;
            case 5: memset(observation.artifact_sha3, 0, 32); break;
            case 6: observation.target_triple[0] = '\0'; break;
            case 7: memset(observation.target_triple, 'x', 64); break;
            case 8: observation.target_triple[63] = 'x'; break;
            default: observation.builder_pk[0] ^= 1u; break;
            }
            memcpy(out, before, sizeof(out));
            ASSERT(!zcl_build_obs_pq_sign(input, pk, sk, out));
            ASSERT(memcmp(out, before, sizeof(out)) == 0);
        }
        ASSERT(!zcl_build_obs_pq_sign(&f->observation, f->pk, f->sk, NULL));
        uint8_t wrong_pk[48];
        memcpy(wrong_pk, f->pk, sizeof(wrong_pk));
        wrong_pk[0] ^= 1u;
        memcpy(out, before, sizeof(out));
        ASSERT(!zcl_build_obs_pq_sign(&f->observation, wrong_pk, f->sk, out));
        ASSERT(memcmp(out, before, sizeof(out)) == 0);
    } TEST_END
    return failures;
}

static int bf_pq_invalid_targets(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: PQ observation target grammar rejects malformed triples") {
        static const char *const targets[] = {
            "", "hello", "+", "-linux", "linux-", "x--linux", "X-linux",
            "x/linux", "x linux", "x:\\linux", "x-\x80"
        };
        uint8_t out[ZCL_BUILD_OBS_PQ_WIRE_BYTES], before[sizeof(out)];
        memset(before, 0x5a, sizeof(before));
        for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
            struct zcl_build_obs_pq observation = f->observation;
            memset(observation.target_triple, 0, sizeof(observation.target_triple));
            strcpy(observation.target_triple, targets[i]);
            memcpy(out, before, sizeof(out));
            ASSERT(!zcl_build_obs_pq_sign(&observation, f->pk, f->sk, out));
            ASSERT(memcmp(out, before, sizeof(out)) == 0);
            ASSERT(!zcl_build_obs_pq_matches(&f->observation,
                f->observation.source_root, f->observation.recipe_lock_root,
                targets[i]));
        }
        struct zcl_build_obs_pq zero_builder = f->observation;
        memset(zero_builder.builder_pk, 0, sizeof(zero_builder.builder_pk));
        memcpy(out, before, sizeof(out));
        ASSERT(!zcl_build_obs_pq_sign(&zero_builder, f->pk, f->sk, out));
        ASSERT(memcmp(out, before, sizeof(out)) == 0);
    } TEST_END
    return failures;
}

static int bf_pq_secret_rejection(const struct bf_pq_fixture *f)
{
    int failures = 0;
    uint8_t sk[96] = {0};
    TEST_CASE("build_fabric: PQ signer checks secret seed and public key tail") {
        uint8_t out[ZCL_BUILD_OBS_PQ_WIRE_BYTES], before[sizeof(out)];
        memset(before, 0xa5, sizeof(before));
        static const size_t offsets[] = {0, 48};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            memcpy(sk, f->sk, sizeof(sk));
            sk[offsets[i]] ^= 1u;
            memcpy(out, before, sizeof(out));
            ASSERT(!zcl_build_obs_pq_sign(&f->observation, f->pk, sk, out));
            ASSERT(memcmp(out, before, sizeof(out)) == 0);
        }
    } TEST_END
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static int bf_pq_sign_aliases(const struct bf_pq_fixture *f)
{
    int failures = 0;
    union { max_align_t alignment; uint8_t bytes[20000]; } arena, before;
    TEST_CASE("build_fabric: PQ signer rejects every exact and partial buffer alias") {
        for (unsigned first = 0; first < 4; ++first) {
            for (unsigned second = first + 1u; second < 4; ++second) {
                for (size_t delta = 0; delta <= 8; delta += 8) {
                    memset(&arena, 0xa5, sizeof(arena));
                    uint8_t *p[] = {arena.bytes, arena.bytes + 512,
                                    arena.bytes + 1024, arena.bytes + 2048};
                    memcpy(p[0], &f->observation, sizeof(f->observation));
                    memcpy(p[1], f->pk, 48);
                    memcpy(p[2], f->sk, 96);
                    p[second] = p[first] + delta;
                    memcpy(&before, &arena, sizeof(arena));
                    ASSERT(!zcl_build_obs_pq_sign(
                        (const struct zcl_build_obs_pq *)p[0], p[1], p[2], p[3]));
                    ASSERT(memcmp(&arena, &before, sizeof(arena)) == 0);
                }
            }
        }
        /* The natural temptation to reuse observation.builder_pk is refused. */
        ASSERT(!zcl_build_obs_pq_sign(&f->observation, f->observation.builder_pk,
                                     f->sk, arena.bytes));
    } TEST_END
    memory_cleanse(&arena, sizeof(arena));
    memory_cleanse(&before, sizeof(before));
    return failures;
}

static int bf_pq_verify_aliases(const struct bf_pq_fixture *f)
{
    int failures = 0;
    union { max_align_t alignment; uint8_t bytes[20000]; } arena, before;
    TEST_CASE("build_fabric: PQ verifier rejects every exact and partial buffer alias") {
        for (unsigned first = 0; first < 3; ++first) {
            for (unsigned second = first + 1u; second < 3; ++second) {
                for (size_t delta = 0; delta <= 8; delta += 8) {
                    memset(&arena, 0xa5, sizeof(arena));
                    uint8_t *p[] = {arena.bytes, arena.bytes + 17000,
                                    arena.bytes + 18000};
                    memcpy(p[0], f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES);
                    memcpy(p[1], f->pk, 48);
                    p[second] = p[first] + delta;
                    memcpy(&before, &arena, sizeof(arena));
                    ASSERT(!zcl_build_obs_pq_verify(p[0], ZCL_BUILD_OBS_PQ_WIRE_BYTES,
                        p[1], (struct zcl_build_obs_pq *)p[2]));
                    ASSERT(memcmp(&arena, &before, sizeof(arena)) == 0);
                }
            }
        }
        ASSERT(bf_pq_rejected(f->wire, ZCL_BUILD_OBS_PQ_WIRE_BYTES,
                              f->wire + 192));
    } TEST_END
    return failures;
}

static int bf_pq_failed_build(const struct bf_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("build_fabric: PQ failed builds authenticate but cannot match success") {
        struct zcl_build_obs_pq observation = f->observation, parsed;
        uint8_t wire[ZCL_BUILD_OBS_PQ_WIRE_BYTES];
        observation.exit_code = INT32_MIN;
        memset(observation.artifact_sha3, 0, 32);
        ASSERT(zcl_build_obs_pq_sign(&observation, f->pk, f->sk, wire));
        ASSERT(zcl_build_obs_pq_verify(wire, sizeof(wire), f->pk, &parsed));
        ASSERT_EQ(parsed.exit_code, INT32_MIN);
        observation.exit_code = 17;
        ASSERT(zcl_build_obs_pq_sign(&observation, f->pk, f->sk, wire));
        ASSERT(zcl_build_obs_pq_verify(wire, sizeof(wire), f->pk, &parsed));
        ASSERT_EQ(parsed.exit_code, 17);
        ASSERT(!zcl_build_obs_pq_matches(&parsed, observation.source_root,
                                         observation.recipe_lock_root,
                                         observation.target_triple));
        observation = f->observation;
        ASSERT(!zcl_build_obs_pq_matches(NULL, observation.source_root,
                                         observation.recipe_lock_root,
                                         observation.target_triple));
        ASSERT(!zcl_build_obs_pq_matches(&observation, NULL,
                                         observation.recipe_lock_root,
                                         observation.target_triple));
        ASSERT(!zcl_build_obs_pq_matches(&observation, observation.source_root,
                                         NULL, observation.target_triple));
        ASSERT(!zcl_build_obs_pq_matches(&observation, observation.source_root,
                                         observation.recipe_lock_root, NULL));
    } TEST_END
    return failures;
}

static int test_bf_pq_observation_codec(void)
{
    int failures = 0;
    struct bf_pq_fixture fixture = {0};
    TEST_CASE("build_fabric: real SHAKE192s PQ observation fixture") {
        ASSERT(bf_pq_fixture_init(&fixture));
        failures += bf_pq_roundtrip(&fixture);
        failures += bf_pq_tampering(&fixture);
        failures += bf_pq_signed_noncanonical(&fixture);
        failures += bf_pq_invalid_sign(&fixture);
        failures += bf_pq_invalid_targets(&fixture);
        failures += bf_pq_secret_rejection(&fixture);
        failures += bf_pq_sign_aliases(&fixture);
        failures += bf_pq_verify_aliases(&fixture);
        failures += bf_pq_failed_build(&fixture);
    } TEST_END
    memory_cleanse(&fixture, sizeof(fixture));
    return failures;
}

static int test_bf_execution_observation_codec(void)
{
    int failures = 0;
    TEST("build_fabric: physical observation codec fails closed on undeclared reads") {
        struct vcs_build_execution_observation_v1 observation = {
            .schema_version = VCS_BUILD_EXECUTION_OBSERVATION_VERSION,
            .flags = VCS_BUILD_OBS_REQUIRED_FLAGS,
            .exit_status = 0,
            .cpu_seconds_limit = 120,
            .memory_bytes_limit = UINT64_C(2048) * 1024u * 1024u,
            .process_limit = 16,
            .file_limit = 64,
            .file_bytes_limit = UINT64_C(256) * 1024u * 1024u,
            .output_bytes_limit = UINT64_C(256) * 1024u * 1024u,
            .wall_millis_limit = 120000,
        };
        memset(observation.action_root, 1, 32);
        memset(observation.action_input_root, 2, 32);
        memset(observation.observed_input_bytes_root, 8, 32);
        memset(observation.artifact_root, 3, 32);
        memset(observation.output_bytes_root, 4, 32);
        memset(observation.toolchain_root, 5, 32);
        memset(observation.flags_root, 6, 32);
        memset(observation.environment_root, 7, 32);
        vcs_build_execution_read_set_root(
            observation.action_input_root,
            observation.observed_input_bytes_root,
            observation.toolchain_root,
            observation.declared_reads_root);
        memcpy(observation.observed_reads_root,
               observation.declared_reads_root, 32);
        vcs_build_execution_declared_write_set_root(
            VCS_BUILD_OUTPUT_V1, observation.declared_writes_root);
        vcs_build_execution_observed_write_set_root(
            VCS_BUILD_OUTPUT_V1, observation.output_bytes_root,
            observation.observed_writes_root);
        uint8_t wire[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES], root[32];
        struct vcs_build_execution_observation_v1 parsed;
        ASSERT(vcs_build_execution_observation_v1_serialize(
            &observation, wire));
        ASSERT(vcs_build_execution_observation_v1_root(&observation, root));
        ASSERT(vcs_build_execution_observation_v1_parse(
            wire, sizeof(wire), &parsed));
        ASSERT(parsed.schema_version == observation.schema_version &&
               parsed.flags == observation.flags &&
               memcmp(parsed.action_root, observation.action_root, 32) == 0 &&
               parsed.wall_millis_limit == observation.wall_millis_limit);
        observation.observed_reads_root[0] ^= 1u;
        ASSERT(!vcs_build_execution_observation_v1_valid(&observation));
        ASSERT(!vcs_build_execution_observation_v1_serialize(
            &observation, wire));
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_worker_identity_capability_honesty(void)
{
    int failures = 0;
    TEST("build_fabric: worker identity advertises the real host platform "
         "and declines compile capability it cannot execute") {
        /* On a host that CAN capture a toolchain capsule,
         * build_fabric_worker_identity_load() succeeds and the advertised
         * platform token names the actual compiled-for host, never a blind
         * literal. */
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "build_fabric", "identity-honest");
        struct db_build_worker worker;
        uint8_t signer_secret[32], signer_pubkey[32];
        ASSERT(build_fabric_worker_identity_load(
            dir, &worker, signer_secret, signer_pubkey).ok);
#if defined(__linux__)
        static const char expected_platform[] = "linux,";
#elif defined(__APPLE__)
        static const char expected_platform[] = "macos,";
#else
        static const char expected_platform[] = "unknown,";
#endif
        ASSERT(strncmp(worker.capabilities, expected_platform,
                       sizeof(expected_platform) - 1) == 0);
        ASSERT(strstr(worker.capabilities, VCS_BUILD_ACTION_KIND_V1) != NULL);
        ASSERT(strstr(worker.capabilities,
                      VCS_BUILD_ACTION_KIND_TEST_V1) != NULL);
        ASSERT(strstr(worker.capabilities,
                      VCS_BUILD_ACTION_KIND_FUZZ_V1) != NULL);
        ASSERT(strstr(worker.capabilities,
                      VCS_BUILD_ACTION_KIND_PACKAGE_V1) != NULL);

        /* The same decision driven directly (test seam) with the outcome of a
         * host that CANNOT capture a toolchain capsule: it must refuse by
         * name, not advertise a capability string it cannot execute. */
        char declined[BUILD_FABRIC_CAPS_MAX + 1];
        declined[0] = '\1'; /* poison: must stay untouched on refusal */
        struct zcl_result refusal = build_fabric_worker_capabilities_for_test(
            false, declined, sizeof(declined));
        ASSERT(!refusal.ok);
        ASSERT(strstr(refusal.message, "declines") != NULL);
        ASSERT(declined[0] == '\1');

        /* And the honored path through the same seam matches the real
         * identity_load() output byte-for-byte. */
        char honored[BUILD_FABRIC_CAPS_MAX + 1];
        ASSERT(build_fabric_worker_capabilities_for_test(
            true, honored, sizeof(honored)).ok);
        ASSERT_STR_EQ(honored, worker.capabilities);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_assert_mach_o_or_elf_object_header(const uint8_t *object,
                                                      size_t object_len)
{
    int failures = 0;
#if defined(__APPLE__)
    ASSERT(object_len >= 16 && object[0] == 0xcf && object[1] == 0xfa &&
           object[2] == 0xed && object[3] == 0xfe &&
           object[4] == 0x0c && object[7] == 0x01 &&
           object[12] == 0x01 && object[13] == 0x00);
#else
    ASSERT(object_len >= 20 && object[0] == 0x7f && object[1] == 'E' &&
           object[16] == 1 && object[18] == 62);
#endif
    _test_next:;
    return failures;
}

static int test_bf_assert_qualification_report_gates(
    struct build_fabric_release_qualification_report qualified)
{
    int failures = 0;
    ASSERT(qualified.candidate_admitted &&
           qualified.clean_shadow_match &&
           qualified.independent_reproduction_match &&
           qualified.distinct_executor_signers &&
           qualified.physical_evidence_present &&
           qualified.regression_proof_satisfied &&
           qualified.human_confirmed && qualified.confirmer_approved &&
           !qualified.publication_performed);
    _test_next:;
    return failures;
}

static int test_bf_confined_worker(void)
{
    int failures = 0;
    TEST("build_fabric: fixed worker confines, CAS-stores, signs, and accepts one TU") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "worker"));
        ASSERT(vcs_object_store_init(dir));
        struct db_build_worker persistent_a, persistent_b;
        uint8_t persistent_sk_a[32], persistent_pk_a[32];
        uint8_t persistent_sk_b[32], persistent_pk_b[32];
        ASSERT(build_fabric_worker_identity_load(
            dir, &persistent_a, persistent_sk_a, persistent_pk_a).ok);
        ASSERT(build_fabric_worker_identity_load(
            dir, &persistent_b, persistent_sk_b, persistent_pk_b).ok);
        ASSERT_STR_EQ(persistent_a.worker_id, persistent_b.worker_id);
        ASSERT(memcmp(persistent_pk_a, persistent_pk_b, 32) == 0);
        char key_path[320];
        (void)snprintf(key_path, sizeof(key_path),
                       "%s/zcode/build-worker.ed25519", dir);
        ASSERT(chmod(key_path, 0644) == 0);
        ASSERT(!build_fabric_worker_identity_load(
            dir, &persistent_b, persistent_sk_b, persistent_pk_b).ok);
        ASSERT(chmod(key_path, 0600) == 0);
        static const uint8_t input[] =
            "int zbuild_fixture(void) { return 23; }\n";
        uint8_t input_root[32];
        sha3_256(input, sizeof(input) - 1u, input_root);
        ASSERT(vcs_object_put_addressed(dir, input_root, input,
                                        sizeof(input) - 1u));
        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t capsule_root[32];
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_root));

        struct db_build_job job;
        struct db_build_action action;
        bf_job(&job);
        bf_action(&action);
        zcl_hex_encode(capsule_root, sizeof(capsule_root), job.toolchain_sha3);
        zcl_hex_encode(input_root, sizeof(input_root), action.input_root_sha3);
        uint8_t fixed_flags[32], fixed_environment[32];
        vcs_build_action_v1_fixed_flags_root(fixed_flags);
        vcs_build_action_v1_fixed_environment_root(fixed_environment);
        zcl_hex_encode(fixed_flags, 32, action.flags_sha3);
        zcl_hex_encode(fixed_environment, 32, action.environment_sha3);
        ASSERT(bf_canonicalize(&job, &action));
        char action_id[65];
        (void)snprintf(action_id, sizeof(action_id), "%s", action.action_id);
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        int64_t now = (int64_t)platform_time_wall_unix();
        ASSERT(build_fabric_submit(&ndb, job.job_id, now).ok);

        uint8_t seed[32], pubkey[32], secret[32];
        memset(seed, 29, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(pubkey, sizeof(pubkey), worker.signer_pubkey);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, now).ok);
        bool claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, now, 300,
                                  &action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt receipt;
        struct zcl_result executed = build_fabric_worker_execute(
            &ndb, dir, dir, action_id, id_d, secret, pubkey, &receipt, NULL,
            NULL);
        if (!executed.ok)
            printf("worker detail: %s\n", executed.message);
        ASSERT(executed.ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "VERIFYING");
        ASSERT_STR_EQ(receipt.trust_state, "REMOTE_OBSERVED");
        ASSERT(strlen(receipt.observation_sha3) == 64);
        ASSERT(!build_fabric_receipt_admit(
            &ndb, "/definitely/not/the/workspace", receipt.receipt_id,
            now + 1).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "VERIFYING");

        uint8_t good_observation_root[32], *poison_wire = NULL;
        size_t poison_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(receipt.observation_sha3,
                                    good_observation_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            dir, good_observation_root, &poison_wire, &poison_wire_len), 0);
        struct vcs_build_execution_observation_v1 poisoned_observation;
        ASSERT(vcs_build_execution_observation_v1_parse(
            poison_wire, poison_wire_len, &poisoned_observation));
        free(poison_wire);
        poisoned_observation.action_root[0] ^= 1u;
        uint8_t poisoned_root[32];
        ASSERT(build_fabric_worker_store_observation(
            dir, &poisoned_observation, poisoned_root).ok);
        struct db_build_receipt poisoned_receipt = receipt;
        zcl_hex_encode(poisoned_root, 32,
                       poisoned_receipt.observation_sha3);
        poisoned_receipt.created_at = now + 1;
        ASSERT(build_fabric_receipt_id(
            &poisoned_receipt, poisoned_receipt.receipt_id).ok);
        uint8_t poisoned_id[32], poisoned_signature[64];
        ASSERT(zcl_hex_decode_lower(
            poisoned_receipt.receipt_id, poisoned_id, 32));
        ed25519_sign(poisoned_signature, poisoned_id, 32, secret, pubkey);
        zcl_hex_encode(poisoned_signature, 64,
                       poisoned_receipt.signature);
        ASSERT(build_fabric_receipt_quarantine(
            &ndb, &poisoned_receipt, now + 1).ok);
        ASSERT(!build_fabric_receipt_admit(
            &ndb, dir, poisoned_receipt.receipt_id, now + 1).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "VERIFYING");
        ASSERT(build_fabric_receipt_admit(
            &ndb, dir, receipt.receipt_id, now + 1).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "ACCEPTED");
        ASSERT_STR_EQ(action.output_root_sha3, receipt.output_sha3);
        uint8_t manifest_root[32];
        ASSERT(zcl_hex_decode_lower(receipt.output_sha3, manifest_root, 32));
        uint8_t *wire = NULL;
        size_t wire_len = 0;
        ASSERT_EQ(vcs_object_load_raw(dir, manifest_root, &wire, &wire_len), 0);
        struct vcs_build_artifact_manifest_v1 manifest;
        ASSERT(vcs_build_artifact_manifest_v1_parse(wire, wire_len, &manifest));
        free(wire);
        ASSERT_EQ(manifest.chunk_count, 1);
        uint8_t *object = NULL;
        size_t object_len = 0;
        ASSERT_EQ(vcs_object_load_raw(dir, manifest.chunk_sha3[0], &object,
                                      &object_len), 0);
        ASSERT(vcs_build_artifact_manifest_v1_verify_chunk(
            &manifest, 0, object, object_len));
        failures += test_bf_assert_mach_o_or_elf_object_header(object,
                                                               object_len);
        if (failures != 0) {
            goto _test_next;
        }
        free(object);

        /* A clean shadow is a second signed receipt for this SAME action,
         * never a profile-mutated action. Exact observations match; an
         * observed write-set divergence remains named RED. */
        struct db_build_receipt primary;
        ASSERT(db_build_receipt_find(&ndb, receipt.receipt_id, &primary));
        uint8_t shadow_seed[32], shadow_pubkey[32], shadow_secret[32];
        memset(shadow_seed, 41, sizeof(shadow_seed));
        ed25519_keypair(shadow_pubkey, shadow_secret, shadow_seed);
        struct db_build_worker shadow_worker;
        bf_worker(&shadow_worker);
        (void)snprintf(shadow_worker.worker_id,
                       sizeof(shadow_worker.worker_id), "%s", id_a);
        zcl_hex_encode(shadow_pubkey, 32, shadow_worker.signer_pubkey);
        ASSERT(build_fabric_worker_approve(
            &ndb, &shadow_worker, now + 2).ok);
        struct db_build_receipt shadow = primary;
        (void)snprintf(shadow.worker_id, sizeof(shadow.worker_id), "%s",
                       shadow_worker.worker_id);
        (void)snprintf(shadow.lease_id, sizeof(shadow.lease_id), "%s", id_b);
        (void)snprintf(shadow.trust_state, sizeof(shadow.trust_state),
                       "REMOTE_OBSERVED");
        shadow.created_at = now + 2;
        ASSERT(build_fabric_receipt_id(&shadow, shadow.receipt_id).ok);
        uint8_t shadow_id[32], shadow_signature[64];
        ASSERT(zcl_hex_decode_lower(shadow.receipt_id, shadow_id, 32));
        ed25519_sign(shadow_signature, shadow_id, 32,
                     shadow_secret, shadow_pubkey);
        zcl_hex_encode(shadow_signature, 64, shadow.signature);
        ASSERT(db_build_receipt_save(&ndb, &shadow));
        struct build_fabric_shadow_match match;
        ASSERT(build_fabric_clean_shadow_compare(
            &ndb, dir, primary.receipt_id, shadow.receipt_id, &match).ok);
        ASSERT(match.same_action && match.distinct_signers &&
               match.artifact_match && match.observed_reads_match &&
               match.observed_writes_match);

        struct db_build_worker alias_worker;
        bf_worker(&alias_worker);
        (void)snprintf(alias_worker.worker_id,
                       sizeof(alias_worker.worker_id), "%s", id_d);
        zcl_hex_encode(pubkey, 32, alias_worker.signer_pubkey);
        ASSERT(!build_fabric_worker_approve(
            &ndb, &alias_worker, now + 2).ok);

        /* Release qualification is a third exact execution plus an explicit
         * signed human decision. It emits an inert CAS artifact and cannot
         * publish or deploy. */
        uint8_t reproduction_seed[32], reproduction_pubkey[32];
        uint8_t reproduction_secret[32];
        memset(reproduction_seed, 42, sizeof(reproduction_seed));
        ed25519_keypair(reproduction_pubkey, reproduction_secret,
                        reproduction_seed);
        struct db_build_worker reproduction_worker;
        bf_worker(&reproduction_worker);
        (void)snprintf(reproduction_worker.worker_id,
                       sizeof(reproduction_worker.worker_id), "%s", id_b);
        zcl_hex_encode(reproduction_pubkey, 32,
                       reproduction_worker.signer_pubkey);
        ASSERT(build_fabric_worker_approve(
            &ndb, &reproduction_worker, now + 3).ok);
        struct db_build_receipt reproduction = primary;
        (void)snprintf(reproduction.worker_id,
                       sizeof(reproduction.worker_id), "%s",
                       reproduction_worker.worker_id);
        (void)snprintf(reproduction.lease_id,
                       sizeof(reproduction.lease_id), "%s", id_c);
        (void)snprintf(reproduction.trust_state,
                       sizeof(reproduction.trust_state), "REMOTE_OBSERVED");
        reproduction.created_at = now + 3;
        ASSERT(build_fabric_receipt_id(
            &reproduction, reproduction.receipt_id).ok);
        uint8_t reproduction_id[32], reproduction_signature[64];
        ASSERT(zcl_hex_decode_lower(
            reproduction.receipt_id, reproduction_id, 32));
        ed25519_sign(reproduction_signature, reproduction_id, 32,
                     reproduction_secret, reproduction_pubkey);
        zcl_hex_encode(reproduction_signature, 64,
                       reproduction.signature);
        ASSERT(db_build_receipt_save(&ndb, &reproduction));

        static const uint8_t machine_evidence[3][32] = {
            "machine-a-physical-run-1",
            "machine-b-clean-shadow-2",
            "machine-c-reproduction-3",
        };
        uint8_t machine_roots[3][32];
        for (size_t i = 0; i < 3; i++) {
            sha3_256(machine_evidence[i], sizeof(machine_evidence[i]),
                     machine_roots[i]);
            ASSERT(vcs_object_put_addressed(
                dir, machine_roots[i], machine_evidence[i],
                sizeof(machine_evidence[i])));
        }
        uint8_t regression_action_root[32], regression_proof_root[32];
        char regression_receipt_id[65];
        ASSERT(test_build_release_regression_fixture(
            &ndb, dir, &job, input_root, now + 4,
            regression_action_root, regression_proof_root,
            regression_receipt_id));
        uint8_t confirmer_seed[32], confirmer_pubkey[32];
        uint8_t confirmer_secret[32];
        memset(confirmer_seed, 43, sizeof(confirmer_seed));
        ed25519_keypair(confirmer_pubkey, confirmer_secret, confirmer_seed);
        struct db_build_worker confirmer;
        bf_worker(&confirmer);
        bf_worker_id_from_pubkey(confirmer_pubkey, confirmer.worker_id);
        zcl_hex_encode(confirmer_pubkey, 32, confirmer.signer_pubkey);
        (void)snprintf(confirmer.capabilities,
                       sizeof(confirmer.capabilities),
                       "release-confirmation.v2");
        ASSERT(build_fabric_worker_approve(&ndb, &confirmer, now + 4).ok);
        struct vcs_build_release_confirmation_v2 confirmation;
        vcs_build_release_confirmation_v2_init(&confirmation);
        confirmation.decision = VCS_BUILD_RELEASE_DECISION_CONFIRM;
        ASSERT(zcl_hex_decode_lower(action_id, confirmation.action_root, 32));
        ASSERT(zcl_hex_decode_lower(primary.output_sha3,
                                    confirmation.artifact_root, 32));
        ASSERT(zcl_hex_decode_lower(primary.receipt_id,
                                    confirmation.candidate_receipt_root, 32));
        ASSERT(zcl_hex_decode_lower(shadow.receipt_id,
                                    confirmation.shadow_receipt_root, 32));
        ASSERT(zcl_hex_decode_lower(
            reproduction.receipt_id,
            confirmation.reproduction_receipt_root, 32));
        memcpy(confirmation.candidate_machine_evidence_root,
               machine_roots[0], 32);
        memcpy(confirmation.shadow_machine_evidence_root,
               machine_roots[1], 32);
        memcpy(confirmation.reproduction_machine_evidence_root,
               machine_roots[2], 32);
        memcpy(confirmation.regression_action_root,
               regression_action_root, 32);
        memcpy(confirmation.regression_proof_set_root,
               regression_proof_root, 32);
        confirmation.confirmed_unix = now + 4;
        ASSERT_EQ(vcs_build_release_confirmation_v2_seal(
            &confirmation, confirmer_secret, confirmer_pubkey),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        uint8_t confirmation_wire[
            VCS_BUILD_RELEASE_CONFIRMATION_WIRE_BYTES];
        uint8_t confirmation_root[32];
        ASSERT_EQ(vcs_build_release_confirmation_v2_serialize(
            &confirmation, confirmation_wire),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_root(
            &confirmation, confirmation_root),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT(vcs_object_put_addressed(
            dir, confirmation_root, confirmation_wire,
            sizeof(confirmation_wire)));
        char confirmation_hex[65];
        zcl_hex_encode(confirmation_root, 32, confirmation_hex);
        struct build_fabric_release_qualification_report qualified;
        ASSERT(build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        failures += test_bf_assert_qualification_report_gates(qualified);
        if (failures != 0) {
            goto _test_next;
        }
        ASSERT(strlen(qualified.qualification_root_sha3) == 64);
        struct db_build_receipt regression_receipt_after;
        ASSERT(db_build_receipt_find(
            &ndb, regression_receipt_id, &regression_receipt_after));
        ASSERT_STR_EQ(regression_receipt_after.trust_state,
                      "REMOTE_OBSERVED");
        uint8_t qualification_root[32], *qualification_wire = NULL;
        size_t qualification_len = 0;
        ASSERT(zcl_hex_decode_lower(qualified.qualification_root_sha3,
                                    qualification_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            dir, qualification_root, &qualification_wire,
            &qualification_len), 0);
        struct vcs_build_release_qualification_v2 parsed_qualification;
        ASSERT_EQ(vcs_build_release_qualification_v2_parse(
            qualification_wire, qualification_len, &parsed_qualification),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT(memcmp(parsed_qualification.artifact_root,
                      confirmation.artifact_root, 32) == 0);
        ASSERT(memcmp(parsed_qualification.regression_action_root,
                      regression_action_root, 32) == 0);
        ASSERT(memcmp(parsed_qualification.regression_proof_set_root,
                      regression_proof_root, 32) == 0);
        qualification_wire[20] ^= 1u;
        bool repaired_poison = false;
        ASSERT(vcs_object_put_addressed_repair(
            dir, qualification_root, qualification_wire,
            qualification_len, &repaired_poison));
        ASSERT(repaired_poison);
        free(qualification_wire);
        ASSERT(!build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        ASSERT_STR_EQ(qualified.first_bad_invariant,
                      "qualified-release-cas-poisoned");

        struct vcs_build_release_confirmation_v2 missing_regression =
            confirmation;
        missing_regression.regression_proof_set_root[0] ^= 1u;
        ASSERT_EQ(vcs_build_release_confirmation_v2_seal(
            &missing_regression, confirmer_secret, confirmer_pubkey),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_serialize(
            &missing_regression, confirmation_wire),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_root(
            &missing_regression, confirmation_root),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT(vcs_object_put_addressed(
            dir, confirmation_root, confirmation_wire,
            sizeof(confirmation_wire)));
        zcl_hex_encode(confirmation_root, 32, confirmation_hex);
        ASSERT(!build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        ASSERT_STR_EQ(qualified.first_bad_invariant,
                      "historical-regression-proof-invalid");

        const uint8_t *regression_manifest = NULL;
        size_t regression_manifest_len = 0;
        uint8_t regression_manifest_root[32];
        vcs_build_release_regression_manifest_v1_bytes(
            &regression_manifest, &regression_manifest_len);
        vcs_build_release_regression_manifest_v1_root(
            regression_manifest_root);
        ASSERT(regression_manifest && regression_manifest_len < 1024);
        uint8_t corrupted_manifest[1024];
        memcpy(corrupted_manifest, regression_manifest,
               regression_manifest_len);
        corrupted_manifest[0] ^= 1u;
        bool repaired_manifest = false;
        ASSERT(vcs_object_put_addressed_repair(
            dir, regression_manifest_root, corrupted_manifest,
            regression_manifest_len, &repaired_manifest));
        ASSERT(repaired_manifest);
        ASSERT(!vcs_build_release_regression_manifest_v1_verify_cas(
            dir, regression_manifest_root));
        ASSERT(!build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        ASSERT_STR_EQ(qualified.first_bad_invariant,
                      "regression-intent-manifest-invalid");
        repaired_manifest = false;
        ASSERT(vcs_object_put_addressed_repair(
            dir, regression_manifest_root, regression_manifest,
            regression_manifest_len, &repaired_manifest));
        ASSERT(repaired_manifest);
        ASSERT(vcs_build_release_regression_manifest_v1_verify_cas(
            dir, regression_manifest_root));

        struct vcs_build_release_confirmation_v2 missing_physical =
            confirmation;
        missing_physical.reproduction_machine_evidence_root[0] ^= 1u;
        ASSERT_EQ(vcs_build_release_confirmation_v2_seal(
            &missing_physical, confirmer_secret, confirmer_pubkey),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_serialize(
            &missing_physical, confirmation_wire),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_root(
            &missing_physical, confirmation_root),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT(vcs_object_put_addressed(
            dir, confirmation_root, confirmation_wire,
            sizeof(confirmation_wire)));
        zcl_hex_encode(confirmation_root, 32, confirmation_hex);
        ASSERT(!build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        ASSERT_STR_EQ(qualified.first_bad_invariant,
                      "physical-machine-evidence-invalid");

        struct vcs_build_release_confirmation_v2 cancelled = confirmation;
        cancelled.decision = VCS_BUILD_RELEASE_DECISION_CANCEL;
        ASSERT_EQ(vcs_build_release_confirmation_v2_seal(
            &cancelled, confirmer_secret, confirmer_pubkey),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_serialize(
            &cancelled, confirmation_wire),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT_EQ(vcs_build_release_confirmation_v2_root(
            &cancelled, confirmation_root),
            VCS_BUILD_RELEASE_EVIDENCE_OK);
        ASSERT(vcs_object_put_addressed(
            dir, confirmation_root, confirmation_wire,
            sizeof(confirmation_wire)));
        zcl_hex_encode(confirmation_root, 32, confirmation_hex);
        ASSERT(!build_fabric_release_qualify(
            &ndb, dir, confirmation_hex, now + 5, &qualified).ok);
        ASSERT_STR_EQ(qualified.first_bad_invariant,
                      "human-cancelled-release");

        uint8_t observation_root[32], *observation_wire = NULL;
        size_t observation_len = 0;
        ASSERT(zcl_hex_decode_lower(primary.observation_sha3,
                                    observation_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            dir, observation_root, &observation_wire, &observation_len), 0);
        struct vcs_build_execution_observation_v1 divergent;
        ASSERT(vcs_build_execution_observation_v1_parse(
            observation_wire, observation_len, &divergent));
        free(observation_wire);
        divergent.observed_writes_root[0] ^= 1u;
        uint8_t divergent_root[32];
        ASSERT(build_fabric_worker_store_observation(
            dir, &divergent, divergent_root).ok);
        struct db_build_receipt red_shadow = shadow;
        zcl_hex_encode(divergent_root, 32, red_shadow.observation_sha3);
        red_shadow.created_at = now + 3;
        ASSERT(build_fabric_receipt_id(
            &red_shadow, red_shadow.receipt_id).ok);
        ASSERT(zcl_hex_decode_lower(red_shadow.receipt_id, shadow_id, 32));
        ed25519_sign(shadow_signature, shadow_id, 32,
                     shadow_secret, shadow_pubkey);
        zcl_hex_encode(shadow_signature, 64, red_shadow.signature);
        ASSERT(db_build_receipt_save(&ndb, &red_shadow));
        ASSERT(!build_fabric_clean_shadow_compare(
            &ndb, dir, primary.receipt_id, red_shadow.receipt_id,
            &match).ok);
        ASSERT_STR_EQ(match.first_bad_invariant,
                      "physical-observation-root-mismatch");
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_toolchain_capture_cache(void)
{
    int failures = 0;
    TEST("build_fabric: unchanged GCC capsule is captured once per process") {
        struct vcs_toolchain_capsule_v1 first, second, changed_environment;
        uint8_t first_root[32], second_root[32], changed_root[32];
        uint64_t fresh = 0, hits = 0;
        const char *old_lc_all = getenv("LC_ALL");
        char *saved_lc_all = old_lc_all ? strdup(old_lc_all) : NULL;
        ASSERT(!old_lc_all || saved_lc_all != NULL);
        vcs_toolchain_capsule_v1_cache_reset_for_test();
        ASSERT(vcs_toolchain_capsule_v1_capture(&first));
        ASSERT(vcs_toolchain_capsule_v1_capture(&second));
        ASSERT(vcs_toolchain_capsule_v1_root(&first, first_root));
        ASSERT(vcs_toolchain_capsule_v1_root(&second, second_root));
        ASSERT(memcmp(first_root, second_root, sizeof(first_root)) == 0);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh, &hits);
        ASSERT_EQ(fresh, 1u);
        ASSERT_EQ(hits, 1u);
        bool changed_ok = setenv(
            "LC_ALL", old_lc_all && strcmp(old_lc_all, "C") == 0
                ? "POSIX" : "C", 1) == 0;
        changed_ok = changed_ok &&
            vcs_toolchain_capsule_v1_capture(&changed_environment) &&
            vcs_toolchain_capsule_v1_root(&changed_environment,
                                           changed_root) &&
            memcmp(first_root, changed_root, sizeof(first_root)) == 0;
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh, &hits);
        bool restored = false;
        if (saved_lc_all) {
            restored = setenv("LC_ALL", saved_lc_all, 1) == 0;
            free(saved_lc_all);
        } else {
            restored = unsetenv("LC_ALL") == 0;
        }
        vcs_toolchain_capsule_v1_cache_reset_for_test();
        ASSERT(changed_ok && restored);
        ASSERT_EQ(fresh, 2u);
        ASSERT_EQ(hits, 1u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_assembler_identity_is_version(void)
{
    int failures = 0;
    TEST("build_fabric: assembler identity is GNU as --version, not file bytes") {
        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t file_sha3[32];
        FILE *f;
        vcs_toolchain_capsule_v1_cache_reset_for_test();
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        f = fopen("/usr/bin/as", "rb");
        ASSERT(f != NULL);
        {
            struct sha3_256_ctx sha;
            uint8_t buf[65536];
            size_t got;
            sha3_256_init(&sha);
            while ((got = fread(buf, 1, sizeof(buf), f)) > 0)
                sha3_256_write(&sha, buf, got);
            ASSERT(ferror(f) == 0);
            sha3_256_finalize(&sha, file_sha3);
        }
        ASSERT(fclose(f) == 0);
        ASSERT(memcmp(capsule.assembler_sha3, file_sha3, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_linker_identity_bound(void)
{
    int failures = 0;
    TEST("build_fabric: linker tool bytes are captured into the capsule") {
        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t zero[32] = {0};
        vcs_toolchain_capsule_v1_cache_reset_for_test();
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(memcmp(capsule.link_files_sha3, zero, 32) != 0);
        uint8_t root[32];
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, root));
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_confined_test_worker(void)
{
    int failures = 0;
    TEST("build_fabric: fixed test action executes one exact binary and signs evidence") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "test-worker"));
        ASSERT(vcs_object_store_init(dir));
        size_t input_len = 0;
        uint8_t *input = bf_read_fixture("/usr/bin/true", &input_len);
        ASSERT(input && input_len > 20);
        uint8_t input_root[32];
        sha3_256(input, input_len, input_root);
        ASSERT(vcs_object_put_addressed(dir, input_root, input, input_len));
        free(input);

        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t capsule_root[32];
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_root));
        struct db_build_job job;
        struct db_build_action action;
        bf_job(&job);
        bf_action(&action);
        (void)snprintf(action.kind, sizeof(action.kind), "%s",
                       VCS_BUILD_ACTION_KIND_TEST_V1);
        zcl_hex_encode(capsule_root, 32, job.toolchain_sha3);
        zcl_hex_encode(input_root, 32, action.input_root_sha3);
        uint8_t fixed_flags[32], fixed_environment[32];
        ASSERT(vcs_build_action_v1_fixed_flags_root_for_kind(
            action.kind, fixed_flags));
        ASSERT(vcs_build_action_v1_fixed_environment_root_for_kind(
            action.kind, fixed_environment));
        zcl_hex_encode(fixed_flags, 32, action.flags_sha3);
        zcl_hex_encode(fixed_environment, 32, action.environment_sha3);
        (void)snprintf(action.virtual_workdir,
                       sizeof(action.virtual_workdir), "%s",
                       VCS_BUILD_PACKAGE_VIRTUAL_ROOT_V1);
        (void)snprintf(action.declared_outputs,
                       sizeof(action.declared_outputs), "%s",
                       VCS_BUILD_TEST_OUTPUT_V1);
        (void)snprintf(action.resource_policy,
                       sizeof(action.resource_policy), "%s",
                       VCS_BUILD_TEST_RESOURCE_POLICY_V1);
        ASSERT(bf_canonicalize(&job, &action));
        char action_id[65];
        (void)snprintf(action_id, sizeof(action_id), "%s", action.action_id);
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        int64_t now = (int64_t)platform_time_wall_unix();
        ASSERT(build_fabric_submit(&ndb, job.job_id, now).ok);

        uint8_t seed[32], pubkey[32], secret[32];
        memset(seed, 31, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        struct db_build_worker worker;
        bf_worker(&worker);
        zcl_hex_encode(pubkey, 32, worker.signer_pubkey);
        ASSERT(build_fabric_worker_approve(&ndb, &worker, now).ok);
        bool claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, now, 300,
                                  &action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt receipt;
        struct zcl_result executed = build_fabric_worker_execute(
            &ndb, dir, dir, action_id, id_d, secret, pubkey, &receipt, NULL,
            NULL);
        if (!executed.ok) printf("test worker detail: %s\n", executed.message);
        ASSERT(executed.ok);
        ASSERT_EQ(receipt.exit_status, 0);
        ASSERT(receipt.work_receipt_sha3[0] == '\0');
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "VERIFYING");
        ASSERT(build_fabric_receipt_admit(
            &ndb, dir, receipt.receipt_id, now + 1).ok);
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "ACCEPTED");

        uint8_t manifest_root[32];
        ASSERT(zcl_hex_decode_lower(receipt.output_sha3, manifest_root, 32));
        uint8_t *wire = NULL;
        size_t wire_len = 0;
        ASSERT_EQ(vcs_object_load_raw(dir, manifest_root, &wire, &wire_len), 0);
        struct vcs_build_artifact_manifest_v1 manifest;
        ASSERT(vcs_build_artifact_manifest_v1_parse(wire, wire_len, &manifest));
        free(wire);
        ASSERT_EQ(manifest.chunk_count, 1);
        uint8_t *evidence = NULL;
        size_t evidence_len = 0;
        ASSERT_EQ(vcs_object_load_raw(dir, manifest.chunk_sha3[0], &evidence,
                                      &evidence_len), 0);
        ASSERT_EQ(evidence_len, 84);
        ASSERT(memcmp(evidence, "ZCTEST\r\n", 8) == 0 &&
               evidence[8] == 1 && evidence[10] == 1);
        free(evidence);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_native(void)
{
    int failures = 0;
    TEST("build_fabric: native plan and read-only status share the service") {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "build_fabric", "native");
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "source_sha256", id_a);
        (void)json_push_kv_str(&input, "source_cas_sha3", id_b);
        (void)json_push_kv_str(&input, "toolchain_sha3", id_c);
        (void)json_push_kv_str(&input, "input_root_sha3", id_d);
        uint8_t native_flags[32], native_environment[32];
        char native_flags_hex[65], native_environment_hex[65];
        vcs_build_action_v1_fixed_flags_root(native_flags);
        vcs_build_action_v1_fixed_environment_root(native_environment);
        zcl_hex_encode(native_flags, 32, native_flags_hex);
        zcl_hex_encode(native_environment, 32, native_environment_hex);
        (void)json_push_kv_str(&input, "flags_sha3", native_flags_hex);
        (void)json_push_kv_str(&input, "environment_sha3",
                               native_environment_hex);
        (void)json_push_kv_str(&input, "profile", "dev");
        (void)json_push_kv_str(&input, "datadir", dir);
        struct zcl_command_request request = { .input = &input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.build_plan.v1");
        zcl_native_handle_metaverse_build_plan(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *job = json_get(&reply.data, "job");
        const char *returned_id = json_get_str(json_get(job, "job_id"));
        ASSERT(returned_id && strlen(returned_id) == 64);
        char job_id[65];
        (void)snprintf(job_id, sizeof(job_id), "%s", returned_id);
        zcl_command_reply_free(&reply);
        json_free(&input);

        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "job_id", job_id);
        (void)json_push_kv_str(&input, "datadir", dir);
        request.input = &input;
        zcl_command_reply_init(&reply, "zcl.build_status.v1");
        zcl_native_handle_metaverse_build_status(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "state")), "PLANNED");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "action_count")), 1);
        const struct json_value *actions = json_get(&reply.data, "actions");
        ASSERT(actions && actions->type == JSON_ARR &&
               actions->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(actions, 0), "kind")),
                     "c23.compile.preprocessed.v1");
        zcl_command_reply_free(&reply);
        json_free(&input);

        char db_path[320];
        (void)snprintf(db_path, sizeof(db_path), "%s/node.db", dir);
        struct node_db api_db;
        memset(&api_db, 0, sizeof(api_db));
        ASSERT(node_db_open(&api_db, db_path));
        api_set_state(NULL, NULL, NULL, &api_db, dir);
        ASSERT(api_route_is_operator_private("/api/v1/builds"));
        ASSERT(api_route_is_operator_private("/api/v1/builds/abc/actions"));
        ASSERT(api_route_is_operator_private("/api/v1/build_workers"));
        ASSERT(api_route_is_operator_private("/api/v1/build_receipts/abc"));
        uint8_t response[16384];
        size_t response_len = api_handle_request(
            "GET", "/api/v1/builds", NULL, 0, response, sizeof(response));
        ASSERT(response_len > 0 && response_len < sizeof(response));
        response[response_len] = '\0';
        ASSERT(strstr((char *)response, "HTTP/1.1 200 OK") != NULL);
        ASSERT(strstr((char *)response, "zcl.builds.index.v1") != NULL);
        char member_path[128];
        (void)snprintf(member_path, sizeof(member_path),
                       "/api/v1/builds/%s/actions", job_id);
        response_len = api_handle_request("GET", member_path, NULL, 0,
                                          response, sizeof(response));
        ASSERT(response_len > 0 && response_len < sizeof(response));
        response[response_len] = '\0';
        ASSERT(strstr((char *)response, "zcl.build_actions.index.v1") != NULL);
        api_set_state(NULL, NULL, NULL, NULL, NULL);
        node_db_close(&api_db);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_runtime_dump(void)
{
    int failures = 0;
    TEST("build_fabric: runtime diagnostics publish ceilings and supervision") {
        struct json_value state;
        json_init(&state);
        ASSERT(build_fabric_dump_state_json(&state, NULL));
        ASSERT_STR_EQ(json_get_str(json_get(&state, "schema")),
                      "zcl.build_fabric_state.v1");
        ASSERT_EQ(json_get_int(json_get(&state, "max_actions_per_job")), 256);
        ASSERT_EQ(json_get_int(json_get(&state, "worker_cpu_limit")), 1);
        ASSERT(!json_get_bool(json_get(&state, "worker_network_allowed")));
        /* A worker that declines every action must say why here: the only
         * standing surface for a silently handled refusal. */
        const char *admission = json_get_str(json_get(&state,
                                                      "worker_admission"));
        ASSERT(admission && admission[0]);
        ASSERT(strcmp(admission, "invalid_facts") != 0);
        ASSERT_STR_EQ(admission,
                      subordinate_work_refusal_token(
                          SUBORDINATE_WORK_NOT_OBSERVED));
        const struct json_value *health = json_get(&state, "_health");
        ASSERT(health && health->type == JSON_OBJ);
        json_free(&state);
        PASS();
    } _test_next:;
    return failures;
}

struct bam_pq_rng {
    uint8_t fill;
};

static bool bam_pq_rng_fill(void *ctx, uint8_t *out, size_t len)
{
    struct bam_pq_rng *rng = ctx;
    size_t i = 0;
    for (; i < len; i++) out[i] = (uint8_t)(rng->fill + (uint8_t)(i * 17u));
    rng->fill = (uint8_t)(rng->fill + 1u);
    return true;
}

static void bam_pq_text(char *dst, const char *text)
{
    size_t i = 0;
    memset(dst, 0, VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN);
    for (; text[i] != '\0' && i + 1 < VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN; i++)
        dst[i] = text[i];
}

static void bam_pq_base(struct vcs_build_artifact_manifest_pq *manifest,
                        const uint8_t pk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN])
{
    memset(manifest, 0, sizeof(*manifest));
    memset(manifest->manifest_root, 0x11, 32);
    memset(manifest->binary_sha3, 0x22, 32);
    memset(manifest->source_root, 0x33, 32);
    memcpy(manifest->builder_pk, pk, VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN);
    manifest->built_at_unix = 1700000000ull;
    manifest->binary_bytes = 4;
    manifest->entry_count = 3;
    manifest->manifest_flags = 0x01020304u;
    bam_pq_text(manifest->target_triple, "x86_64-unknown-linux-gnu");
    bam_pq_text(manifest->artifact_name, "bin/z23");
}

static bool bam_pq_untouched(const uint8_t *buf, size_t n)
{
    size_t i = 0;
    for (; i < n; i++)
        if (buf[i] != 0xa5) return false;
    return true;
}

static bool bam_pq_sign_closed(const struct vcs_build_artifact_manifest_pq *manifest,
                               const uint8_t *sk, size_t sk_len, size_t cap)
{
    uint8_t out[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN];
    size_t n = 91;
    if (cap > sizeof(out)) return false;
    memset(out, 0xa5, sizeof(out));
    if (vcs_build_artifact_manifest_pq_sign(manifest, sk, sk_len, out, cap, &n))
        return false;
    if (n != 0) return false;
    return bam_pq_untouched(out, sizeof(out));
}

static int test_bf_bam_pq_reject(void)
{
    int failures = 0;
    uint8_t sk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN] = {0};
    TEST("build_artifact_manifest: PQ envelope rejects malformed claims") {
        struct bam_pq_rng rng = {.fill = 19};
        uint8_t pk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN];
        uint8_t control[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN];
        uint8_t out[32];
        struct vcs_build_artifact_manifest_pq manifest;
        size_t n = 91;
        const char *bad_triple[] = {
            "linux", "-a-b", "a-b-", "a--b", "A-b", "a/b", "a b", "a_b", ""
        };
        const char *bad_name[] = {"", "A", "a b", "a\\b", "Z23"};
        size_t i;
        memset(pk, 4, sizeof(pk));
        memset(sk, 9, sizeof(sk));
        bam_pq_base(&manifest, pk);
        ASSERT_EQ(strcmp(VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN,
                         "z23.commons.build_artifact_manifest.pq.v1"), 0);
        ASSERT_EQ(VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN, 16224u);
        ASSERT_EQ(VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN, 16528u);
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        /* Otherwise every malformed-field case can pass on key mismatch. */
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, bam_pq_rng_fill,
                                   &rng, pk, sizeof(pk), sk, sizeof(sk)),
                  ZCL_SLHDSA_OK);
        bam_pq_base(&manifest, pk);
        ASSERT(vcs_build_artifact_manifest_pq_sign(
            &manifest, sk, sizeof(sk), control, sizeof(control), &n));
        ASSERT_EQ(n, (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN);
        manifest.binary_bytes = 0;
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        manifest.binary_bytes = 4;
        manifest.entry_count = 0;
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        manifest.entry_count = 3;
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk) - 1,
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN - 1));
        for (i = 0; i < sizeof(bad_triple) / sizeof(bad_triple[0]); i++) {
            bam_pq_base(&manifest, pk);
            bam_pq_text(manifest.target_triple, bad_triple[i]);
            ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                      VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        }
        for (i = 0; i < sizeof(bad_name) / sizeof(bad_name[0]); i++) {
            bam_pq_base(&manifest, pk);
            bam_pq_text(manifest.artifact_name, bad_name[i]);
            ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                      VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        }
        bam_pq_base(&manifest, pk);
        manifest.target_triple[sizeof("x86_64-unknown-linux-gnu")] = 1;
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        bam_pq_base(&manifest, pk);
        memset(manifest.target_triple, 'a', sizeof(manifest.target_triple));
        manifest.target_triple[1] = '-';
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        bam_pq_base(&manifest, pk);
        manifest.artifact_name[sizeof("bin/z23")] = 1;
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        bam_pq_base(&manifest, pk);
        memset(manifest.artifact_name, 'a', sizeof(manifest.artifact_name));
        ASSERT(bam_pq_sign_closed(&manifest, sk, sizeof(sk),
                                  VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN));
        bam_pq_base(&manifest, pk);
        n = 91;
        memset(out, 0xa5, sizeof(out));
        ASSERT(!vcs_build_artifact_manifest_pq_sign(NULL, sk, sizeof(sk), out,
                                                    sizeof(out), &n));
        ASSERT_EQ(n, 91u);
        ASSERT(!vcs_build_artifact_manifest_pq_sign(&manifest, NULL, sizeof(sk),
                                                    out, sizeof(out), &n));
        ASSERT_EQ(n, 91u);
        ASSERT(!vcs_build_artifact_manifest_pq_sign(&manifest, sk, sizeof(sk),
                                                    NULL, sizeof(out), &n));
        ASSERT_EQ(n, 91u);
        ASSERT(!vcs_build_artifact_manifest_pq_sign(&manifest, sk, sizeof(sk),
                                                    out, sizeof(out), NULL));
        ASSERT(bam_pq_untouched(out, sizeof(out)));
        {
            uint8_t *hi = (uint8_t *)(uintptr_t)32;
            n = 91;
            ASSERT(!vcs_build_artifact_manifest_pq_sign(
                &manifest, hi, SIZE_MAX - 8, out, sizeof(out), &n));
            ASSERT_EQ(n, 91u);
        }
        PASS();
    } _test_next:;
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static int test_bf_bam_pq_alias(void)
{
    int failures = 0;
    TEST("build_artifact_manifest: PQ envelope rejects aliased spans") {
        uint8_t pk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN];
        uint8_t sk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN];
        struct vcs_build_artifact_manifest_pq manifest;
        union {
            struct vcs_build_artifact_manifest_pq manifest;
            uint8_t raw[sizeof(struct vcs_build_artifact_manifest_pq) +
                        VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN];
        } claim, claim_saved;
        union {
            uint8_t raw[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN + sizeof(size_t)];
            size_t out_len;
        } length, length_saved;
        union {
            uint8_t raw[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN +
                        VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN];
            uint8_t sk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN];
        } secret, secret_saved;
        size_t n = 91;
        memset(pk, 4, sizeof(pk));
        memset(sk, 9, sizeof(sk));
        bam_pq_base(&manifest, pk);
        memset(&claim, 0xa5, sizeof(claim));
        claim.manifest = manifest;
        memcpy(&claim_saved, &claim, sizeof(claim));
        ASSERT(!vcs_build_artifact_manifest_pq_sign(
            &claim.manifest, sk, sizeof(sk), claim.raw, sizeof(claim.raw), &n));
        ASSERT_EQ(n, 91u);
        ASSERT(memcmp(&claim, &claim_saved, sizeof(claim)) == 0);
        memset(&length, 0xa5, sizeof(length));
        memcpy(&length_saved, &length, sizeof(length));
        ASSERT(!vcs_build_artifact_manifest_pq_sign(
            &manifest, sk, sizeof(sk), length.raw, sizeof(length.raw),
            &length.out_len));
        ASSERT(memcmp(&length, &length_saved, sizeof(length)) == 0);
        memset(&secret, 0xa5, sizeof(secret));
        memcpy(secret.raw, sk, sizeof(sk));
        memcpy(&secret_saved, &secret, sizeof(secret));
        n = 91;
        ASSERT(!vcs_build_artifact_manifest_pq_sign(
            &manifest, secret.raw, sizeof(sk), secret.raw + 16,
            sizeof(secret.raw) - 16, &n));
        ASSERT_EQ(n, 91u);
        ASSERT(memcmp(&secret, &secret_saved, sizeof(secret)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool bam_pq_match_closed(const struct vcs_build_artifact_manifest_pq *manifest,
                                const uint8_t artifact[4])
{
    char name[VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN];
    uint8_t root[32];
    uint8_t wrong[4];
    memcpy(root, manifest->manifest_root, 32);
    bam_pq_text(name, "bin/z23");
    if (!vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, artifact, 4, name))
        return false;
    wrong[0] = artifact[0];
    wrong[1] = artifact[1];
    wrong[2] = artifact[2];
    wrong[3] = (uint8_t)(artifact[3] ^ 1u);
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, wrong, 4, name))
        return false;
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, artifact, 3, name))
        return false;
    root[0] ^= 1u;
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, artifact, 4, name))
        return false;
    root[0] ^= 1u;
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, artifact, 4, "libz23.a"))
        return false;
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, root, artifact, 4, manifest->artifact_name))
        return false;
    if (vcs_build_artifact_manifest_pq_matches_artifact(
            manifest, manifest->manifest_root, artifact, 4, name))
        return false;
    return !vcs_build_artifact_manifest_pq_matches_artifact(
        NULL, root, artifact, 4, name);
}

static int test_bf_bam_pq_roundtrip(void)
{
    int failures = 0;
    uint8_t sk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN];
    TEST("build_artifact_manifest: SLH-DSA-SHAKE-192s envelope roundtrip") {
        struct bam_pq_rng rng = {.fill = 7};
        uint8_t pk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN];
        uint8_t wrong_pin[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN];
        uint8_t artifact[4] = {'z', '2', '3', '!'};
        uint8_t wire[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN + 32];
        uint8_t again[VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN];
        uint8_t saved_tail[32];
        struct vcs_build_artifact_manifest_pq manifest;
        struct vcs_build_artifact_manifest_pq parsed;
        struct vcs_build_artifact_manifest_pq painted;
        union {
            struct vcs_build_artifact_manifest_pq parsed;
            uint8_t raw[sizeof(struct vcs_build_artifact_manifest_pq) + 64];
        } alias, alias_saved;
        size_t n = 0;
        size_t n2 = 0;
        enum zcl_slhdsa_status st;
        memset(sk, 0, sizeof(sk));
        memset(wire, 0xa5, sizeof(wire));
        st = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, bam_pq_rng_fill, &rng,
                               pk, sizeof(pk), sk, sizeof(sk));
        ASSERT_EQ(st, ZCL_SLHDSA_OK);
        bam_pq_base(&manifest, pk);
        sha3_256(artifact, sizeof(artifact), manifest.binary_sha3);
        manifest.signature[0] = 0xa5;
        ASSERT(vcs_build_artifact_manifest_pq_sign(
            &manifest, sk, sizeof(sk), wire, sizeof(wire), &n));
        ASSERT_EQ(n, (size_t)VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN);
        ASSERT(memcmp(wire, "ZBAMPQ", 6) == 0);
        ASSERT_EQ(wire[6], (uint8_t)1);
        ASSERT_EQ(wire[7], (uint8_t)0);
        ASSERT(memcmp(wire + 152, "\x00\xf1\x53\x65\x00\x00\x00\x00", 8) == 0);
        ASSERT_EQ(wire[160], (uint8_t)4);
        ASSERT_EQ(wire[168], (uint8_t)3);
        ASSERT(memcmp(wire + 172, "\x04\x03\x02\x01", 4) == 0);
        ASSERT(memcmp(wire + 176, "x86_64-unknown-linux-gnu", 24) == 0);
        ASSERT_EQ(wire[200], (uint8_t)0);
        ASSERT(memcmp(wire + 240, "bin/z23", 7) == 0);
        ASSERT(bam_pq_untouched(wire + n, sizeof(wire) - n));
        manifest.signature[0] ^= 0xff;
        ASSERT(vcs_build_artifact_manifest_pq_sign(
            &manifest, sk, sizeof(sk), again, sizeof(again), &n2));
        ASSERT_EQ(n2, n);
        ASSERT(memcmp(wire, again, VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN) == 0);
        memset(&parsed, 0xa5, sizeof(parsed));
        ASSERT(vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &parsed));
        ASSERT(memcmp(parsed.manifest_root, manifest.manifest_root, 32) == 0);
        ASSERT(memcmp(parsed.binary_sha3, manifest.binary_sha3, 32) == 0);
        ASSERT(memcmp(parsed.source_root, manifest.source_root, 32) == 0);
        ASSERT(memcmp(parsed.builder_pk, pk, sizeof(pk)) == 0);
        ASSERT_EQ(parsed.built_at_unix, manifest.built_at_unix);
        ASSERT_EQ(parsed.binary_bytes, manifest.binary_bytes);
        ASSERT_EQ(parsed.entry_count, manifest.entry_count);
        ASSERT_EQ(parsed.manifest_flags, manifest.manifest_flags);
        ASSERT_STR_EQ(parsed.target_triple, "x86_64-unknown-linux-gnu");
        ASSERT_STR_EQ(parsed.artifact_name, "bin/z23");
        ASSERT(memcmp(parsed.signature, wire + 8 + 296, 16224) == 0);
        ASSERT(bam_pq_match_closed(&parsed, artifact));
        memset(wrong_pin, 0xee, sizeof(wrong_pin));
        memset(&painted, 0xa5, sizeof(painted));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(
            wire, n, wrong_pin, sizeof(wrong_pin), &painted));
        ASSERT(bam_pq_untouched((const uint8_t *)&painted, sizeof(painted)));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(
            wire, n, pk, sizeof(pk) - 1, &painted));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 1, &painted));
        ASSERT(vcs_build_artifact_manifest_pq_verify(
            wire, n, pk, sizeof(pk), &parsed));
        memcpy(saved_tail, wire + 8 + 96, 32);
        wire[8 + 96] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(
            wire, n, pk, sizeof(pk), &painted));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &painted));
        memcpy(wire + 8 + 96, saved_tail, 32);
        wire[8 + 64] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &painted));
        wire[8 + 64] ^= 1u;
        wire[8 + 164] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &painted));
        wire[8 + 164] ^= 1u;
        wire[n - 1] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, pk, sizeof(pk),
                                                      &painted));
        wire[n - 1] ^= 1u;
        wire[0] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &painted));
        wire[0] ^= 1u;
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n - 1, NULL, 0, &painted));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(wire, n + 1, NULL, 0, &painted));
        ASSERT(vcs_build_artifact_manifest_pq_verify(wire, n, NULL, 0, &parsed));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(
            wire, n, wire + 8 + 96, VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN, &painted));
        memset(&alias, 0xa5, sizeof(alias));
        memcpy(alias.raw, wire, VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN);
        memcpy(&alias_saved, &alias, sizeof(alias));
        ASSERT(!vcs_build_artifact_manifest_pq_verify(
            alias.raw, n, NULL, 0, &alias.parsed));
        ASSERT(memcmp(&alias, &alias_saved, sizeof(alias)) == 0);
        bam_pq_text(manifest.artifact_name, "libz23.a");
        bam_pq_text(manifest.target_triple, "a-b");
        ASSERT(vcs_build_artifact_manifest_pq_sign(
            &manifest, sk, sizeof(sk), again, sizeof(again), &n2));
        ASSERT(vcs_build_artifact_manifest_pq_verify(again, n2, pk, sizeof(pk),
                                                     &parsed));
        ASSERT_STR_EQ(parsed.artifact_name, "libz23.a");
        ASSERT_STR_EQ(parsed.target_triple, "a-b");
        ASSERT(bam_pq_untouched((const uint8_t *)&painted, sizeof(painted)));
        PASS();
    } _test_next:;
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static int test_bf_build_artifact_manifest_pq(void)
{
    int failures = 0;
    failures += test_bf_bam_pq_reject();
    failures += test_bf_bam_pq_alias();
    failures += test_bf_bam_pq_roundtrip();
    return failures;
}

static int test_bf_content_contracts(void)
{
    int failures = 0;
    TEST("build_fabric: capsules, actions, and artifact chunks are content-bound") {
        struct vcs_toolchain_capsule_v1 capsule = {0};
        memset(capsule.compiler_driver_sha3, 1, 32);
        memset(capsule.compiler_backend_sha3, 2, 32);
        memset(capsule.assembler_sha3, 3, 32);
        memset(capsule.sysroot_sha3, 4, 32);
        memset(capsule.target_probes_sha3, 5, 32);
        memset(capsule.abi_files_sha3, 6, 32);
        memset(capsule.link_files_sha3, 7, 32);
        (void)snprintf(capsule.target, sizeof(capsule.target), "%s",
                       VCS_BUILD_TARGET_V1);
        uint8_t capsule_a[32], capsule_b[32];
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_a));
        capsule.compiler_backend_sha3[0] ^= 1;
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_b));
        ASSERT(memcmp(capsule_a, capsule_b, 32) != 0);
        capsule.compiler_backend_sha3[0] ^= 1;
        capsule.link_files_sha3[0] ^= 1;
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_b));
        ASSERT(memcmp(capsule_a, capsule_b, 32) != 0);
        capsule.link_files_sha3[0] ^= 1;
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_b));
        ASSERT(memcmp(capsule_a, capsule_b, 32) == 0);
        capsule.compiler_backend_sha3[0] ^= 1;
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_b));

        struct vcs_build_action_v1 action = {0};
        memset(action.source_sha256, 1, 32);
        memset(action.source_cas_sha3, 2, 32);
        memset(action.input_root_sha3, 3, 32);
        memcpy(action.toolchain_capsule_sha3, capsule_b, 32);
        memset(action.flags_sha3, 4, 32);
        memset(action.environment_sha3, 5, 32);
        (void)snprintf(action.target, sizeof(action.target), "%s",
                       VCS_BUILD_TARGET_V1);
        (void)snprintf(action.profile, sizeof(action.profile), "dev");
        (void)snprintf(action.virtual_workdir,
                       sizeof(action.virtual_workdir), "%s",
                       VCS_BUILD_VIRTUAL_ROOT_V1);
        (void)snprintf(action.declared_outputs,
                       sizeof(action.declared_outputs), "%s",
                       VCS_BUILD_OUTPUT_V1);
        (void)snprintf(action.resource_policy,
                       sizeof(action.resource_policy), "%s",
                       VCS_BUILD_RESOURCE_POLICY_V1);
        uint8_t action_a[32], action_b[32];
        ASSERT(vcs_build_action_v1_root(&action, action_a));
        action.environment_sha3[0] ^= 1;
        ASSERT(vcs_build_action_v1_root(&action, action_b));
        ASSERT(memcmp(action_a, action_b, 32) != 0);
        uint8_t *required_roots[] = {
            action.source_sha256, action.source_cas_sha3,
            action.input_root_sha3, action.toolchain_capsule_sha3,
            action.flags_sha3, action.environment_sha3,
        };
        for (size_t i = 0; i < sizeof(required_roots) /
                                   sizeof(required_roots[0]); i++) {
            uint8_t saved[32];
            memcpy(saved, required_roots[i], sizeof(saved));
            memset(required_roots[i], 0, sizeof(saved));
            ASSERT(!vcs_build_action_v1_root(&action, action_b));
            memcpy(required_roots[i], saved, sizeof(saved));
        }
        ASSERT_EQ(vcs_build_action_v1_work_kind(VCS_BUILD_ACTION_KIND_V1),
                  VCS_ZCODE_WORK_BUILD);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_PACKAGE_V1),
                  VCS_ZCODE_WORK_BUILD);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_TEST_V1),
                  VCS_ZCODE_WORK_TEST);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_FUZZ_V1),
                  VCS_ZCODE_WORK_FUZZ);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_REVIEW_V1),
                  VCS_ZCODE_WORK_REVIEW);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1),
                  0);
        ASSERT_EQ(vcs_build_action_v1_work_kind("c23.shell.v1"), 0);
        uint8_t test_flags[32], test_env[32], test_action[32];
        ASSERT(vcs_build_action_v1_fixed_flags_root_for_kind(
            VCS_BUILD_ACTION_KIND_TEST_V1, test_flags));
        ASSERT(vcs_build_action_v1_fixed_environment_root_for_kind(
            VCS_BUILD_ACTION_KIND_TEST_V1, test_env));
        memcpy(action.flags_sha3, test_flags, 32);
        memcpy(action.environment_sha3, test_env, 32);
        (void)snprintf(action.virtual_workdir,
                       sizeof(action.virtual_workdir), "%s",
                       VCS_BUILD_PACKAGE_VIRTUAL_ROOT_V1);
        (void)snprintf(action.declared_outputs,
                       sizeof(action.declared_outputs), "%s",
                       VCS_BUILD_TEST_OUTPUT_V1);
        (void)snprintf(action.resource_policy,
                       sizeof(action.resource_policy), "%s",
                       VCS_BUILD_TEST_RESOURCE_POLICY_V1);
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_TEST_V1, &action, test_action));
        ASSERT(memcmp(action_b, test_action, 32) != 0);
        ASSERT(!vcs_build_action_v1_root_for_kind(
            "c23.shell.v1", &action, test_action));

        uint8_t proof_action_a[32], proof_action_b[32];
        ASSERT(!vcs_build_action_v1_fixed_flags_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1, proof_action_a));
        ASSERT(!vcs_build_action_v1_fixed_environment_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1,
            proof_action_a));
        (void)snprintf(action.profile, sizeof(action.profile),
                       "resident-proof-child-v1");
        (void)snprintf(action.virtual_workdir,
                       sizeof(action.virtual_workdir), "%s",
                       VCS_BUILD_RESIDENT_PROOF_VIRTUAL_ROOT_V1);
        (void)snprintf(action.declared_outputs,
                       sizeof(action.declared_outputs), "%s",
                       VCS_BUILD_RESIDENT_PROOF_OUTPUT_V1);
        (void)snprintf(action.resource_policy,
                       sizeof(action.resource_policy), "%s",
                       VCS_BUILD_RESIDENT_PROOF_RESOURCE_POLICY_V1);
        action.sequence = 3;
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1,
            &action, proof_action_a));
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1,
            &action, proof_action_b));
        ASSERT(memcmp(proof_action_a, proof_action_b, 32) == 0);
        action.input_root_sha3[0] ^= 1;
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1,
            &action, proof_action_b));
        ASSERT(memcmp(proof_action_a, proof_action_b, 32) != 0);
        action.input_root_sha3[0] ^= 1;
        action.sequence = 2;
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1,
            &action, proof_action_b));
        ASSERT(memcmp(proof_action_a, proof_action_b, 32) != 0);

        const uint8_t chunks[2][3] = {{'a','b','c'}, {'d','e','f'}};
        struct vcs_build_artifact_manifest_v1 manifest = {0}, parsed = {0};
        memcpy(manifest.action_sha3, action_b, 32);
        manifest.total_bytes = 6;
        manifest.chunk_bytes = 3;
        manifest.chunk_count = 2;
        sha3_256(chunks[0], sizeof(chunks[0]), manifest.chunk_sha3[0]);
        sha3_256(chunks[1], sizeof(chunks[1]), manifest.chunk_sha3[1]);
        uint8_t root[32], wire[VCS_BUILD_ARTIFACT_WIRE_MAX];
        size_t wire_len = 0;
        ASSERT(vcs_build_artifact_manifest_v1_root(&manifest, root));
        ASSERT(vcs_build_artifact_manifest_v1_serialize(
            &manifest, wire, sizeof(wire), &wire_len));
        ASSERT(vcs_build_artifact_manifest_v1_parse(wire, wire_len, &parsed));
        ASSERT(vcs_build_artifact_manifest_v1_verify_chunk(
            &parsed, 1, chunks[1], sizeof(chunks[1])));
        uint8_t corrupt[3] = {'d','e','x'};
        ASSERT(!vcs_build_artifact_manifest_v1_verify_chunk(
            &parsed, 1, corrupt, sizeof(corrupt)));
        manifest.total_bytes = VCS_BUILD_ARTIFACT_MAX_BYTES + 1;
        ASSERT(!vcs_build_artifact_manifest_v1_valid(&manifest));
        ASSERT_EQ(VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES,
                  UINT64_C(64) * 1024u * 1024u);
        ASSERT(VCS_BUILD_ARTIFACT_MAX_BYTES >
               VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES);
        PASS();
    } _test_next:;
    failures += test_bf_build_artifact_manifest_pq();
    return failures;
}

enum bf_conflict_case {
    BF_CONFLICT_FAIL,
    BF_CONFLICT_OUTPUT,
    BF_CONFLICT_UNAPPROVED,
    BF_CONFLICT_REVOKED,
    BF_CONFLICT_EXPIRED,
    BF_CONFLICT_FORGED,
    BF_CONFLICT_OTHER_ACTION,
    BF_CONFLICT_LOCAL_OUTPUT,
    BF_CONFLICT_SAME_SIGNER,
    BF_CONFLICT_MATCHING_PASS,
    BF_CONFLICT_FAIL_ONLY,
    BF_CONFLICT_EXIT_PROJECTION,
    BF_CONFLICT_CASE_COUNT,
};

static int test_bf_conflict_observation_missing(
    struct node_db *ndb, const char *dir, int64_t now, const char *action_id,
    const struct db_build_receipt *conflicting)
{
    int failures = 0;
    TEST("build_fabric: missing conflicting observation cannot erase a failure") {
        char path[1024], hidden[1040];
        int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s", dir,
                         conflicting->observation_sha3,
                         conflicting->observation_sha3 + 2);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        n = snprintf(hidden, sizeof(hidden), "%s.hidden", path);
        ASSERT(n > 0 && (size_t)n < sizeof(hidden));
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < 3; mode++) {
            ASSERT_EQ(rename(path, hidden), 0);
            struct build_fabric_proof_evaluation evaluation = {0};
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(ndb, dir, action_id, now, &evaluation);
            int restored = platform_path_replace(hidden, path);
            ASSERT_EQ(restored, 0);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "physical observation is absent from CAS");
            ASSERT(!evaluation.policy_satisfied);
            ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_proof_conflict_expect(
    struct node_db *ndb, const char *dir, int64_t now, const char *action_id,
    const uint8_t original_root[32], const uint8_t other_root[32],
    const struct db_build_receipt *other_row, enum bf_conflict_case scenario)
{
    int failures = 0;
    TEST("build_fabric: conflict admission preserves evidence and projections") {
        if (scenario == BF_CONFLICT_FAIL)
            failures += test_bf_conflict_observation_missing(
                ndb, dir, now, action_id, other_row);
        bool conflict = scenario == BF_CONFLICT_FAIL ||
            scenario == BF_CONFLICT_SAME_SIGNER ||
            scenario == BF_CONFLICT_OUTPUT || scenario == BF_CONFLICT_LOCAL_OUTPUT;
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < (conflict ? 3u : 2u); mode++) {
            struct build_fabric_proof_evaluation evaluation = {0};
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(
                    ndb, dir, action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(
                        ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(
                        ndb, dir, action_id, now, &evaluation);
            if (conflict) {
                ASSERT(!result.ok);
                ASSERT_STR_EQ(result.message, "proof_observation_conflict");
                ASSERT(!evaluation.policy_satisfied);
                ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            } else {
                ASSERT(result.ok);
                if (scenario == BF_CONFLICT_FAIL_ONLY) {
                    ASSERT(!evaluation.compile_satisfied);
                    ASSERT(!evaluation.policy_satisfied);
                    ASSERT_EQ(evaluation.compile_receipts, 0);
                    ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
                } else {
                    ASSERT(evaluation.compile_satisfied);
                    ASSERT_EQ(evaluation.compile_receipts,
                        scenario == BF_CONFLICT_MATCHING_PASS ? 2 : 1);
                    ASSERT(evaluation.proof_set_root_sha3[0] != '\0');
                }
            }
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            ASSERT(vcs_object_has(dir, original_root));
            ASSERT(vcs_object_has(dir, other_root));
            struct db_build_receipt retained;
            ASSERT(db_build_receipt_find(ndb, other_row->receipt_id, &retained));
            ASSERT_STR_EQ(retained.trust_state, "REMOTE_OBSERVED");
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_conflict_success(enum bf_conflict_case scenario)
{
    return scenario == BF_CONFLICT_OUTPUT ||
           scenario == BF_CONFLICT_LOCAL_OUTPUT ||
           scenario == BF_CONFLICT_MATCHING_PASS;
}

static int test_bf_proof_conflict_case(
    struct node_db *ndb, const char *dir, int64_t now,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_job *job, const struct db_build_action *action,
    const struct vcs_zcode_work_receipt_v1 *work,
    const struct vcs_build_execution_observation_v1 *observation,
    const struct db_build_receipt *row, enum bf_conflict_case scenario)
{
    static const char *const names[] = {
        "signed PASS and FAIL", "signed distinct successful outputs",
        "unapproved failure", "revoked failure", "expired failure",
        "forged failure", "failure for another action",
        "local success and conflicting approved output",
        "same signer contradicts its success", "matching repeated success",
        "failure alone cannot satisfy compile policy",
        "projection exit differs from signed failure",
    };
    int failures = 0;
    bool transaction_open = false;
    TEST("build_fabric: exact observations refuse eligible conflicts") {
        printf("  conflict scenario: %s\n", names[scenario]);
        ASSERT(node_db_begin(ndb));
        transaction_open = true;
        struct db_build_job other_job = *job;
        struct db_build_action other_action = *action;
        if (scenario == BF_CONFLICT_OTHER_ACTION) {
            uint8_t other_input[32];
            memset(other_input, 0x91, sizeof(other_input));
            zcl_hex_encode(other_input, 32, other_action.input_root_sha3);
            other_action.sequence++;
            ASSERT(bf_canonicalize(&other_job, &other_action));
            ASSERT(db_build_job_save(ndb, &other_job));
            ASSERT(db_build_action_save(ndb, &other_action));
        }
        uint8_t seed[32], secret[32], pubkey[32];
        memset(seed, 0x63, sizeof(seed));
        ed25519_keypair(pubkey, secret, seed);
        if (scenario == BF_CONFLICT_SAME_SIGNER) {
            memcpy(secret, fixture->signer_secret, sizeof(secret));
            memcpy(pubkey, fixture->signer_pubkey, sizeof(pubkey));
        }
        struct db_build_worker other_worker;
        bf_worker(&other_worker);
        bf_worker_id_from_pubkey(pubkey, other_worker.worker_id);
        zcl_hex_encode(pubkey, 32, other_worker.signer_pubkey);
        other_worker.approved = scenario != BF_CONFLICT_UNAPPROVED;
        other_worker.revoked = scenario == BF_CONFLICT_REVOKED;
        other_worker.expires_at = scenario == BF_CONFLICT_EXPIRED ? now : 0;
        ASSERT(db_build_worker_save(ndb, &other_worker));

        struct vcs_zcode_work_receipt_v1 other_work = *work;
        other_work.started_unix -= (int64_t)scenario;
        other_work.finished_unix -= (int64_t)scenario;
        bool success = bf_conflict_success(scenario);
        other_work.status = success ? VCS_ZCODE_WORK_PASS : VCS_ZCODE_WORK_FAIL;
        other_work.exit_status = success ? 0 : 1;
        ASSERT(zcl_hex_decode_lower(
            other_action.action_id, other_work.action_root, 32));
        ASSERT(zcl_hex_decode_lower(
            other_action.input_root_sha3, other_work.input_root, 32));
        if (scenario != BF_CONFLICT_MATCHING_PASS)
            memset(other_work.output_root, 0x92, 32);
        struct vcs_build_execution_observation_v1 other_observation =
            *observation;
        other_observation.exit_status = other_work.exit_status;
        if (scenario == BF_CONFLICT_EXIT_PROJECTION)
            other_observation.exit_status = 0;
        memcpy(other_observation.action_root, other_work.action_root, 32);
        memcpy(other_observation.action_input_root, other_work.input_root, 32);
        memcpy(other_observation.artifact_root, other_work.output_root, 32);
        vcs_build_execution_read_set_root(
            other_observation.action_input_root,
            other_observation.observed_input_bytes_root,
            other_observation.toolchain_root,
            other_observation.declared_reads_root);
        memcpy(other_observation.observed_reads_root,
               other_observation.declared_reads_root, 32);
        ASSERT(vcs_build_execution_observation_v1_root(
            &other_observation, other_work.evidence_root));
        uint8_t observation_wire[VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES];
        ASSERT(vcs_build_execution_observation_v1_serialize(
            &other_observation, observation_wire));
        ASSERT(vcs_object_put_addressed(
            dir, other_work.evidence_root, observation_wire,
            sizeof(observation_wire)));
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &other_work, secret, pubkey), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
            &fixture->accepted.task, &fixture->accepted.candidate,
            &other_work, now), VCS_ZCODE_DEV_OK);
        if (scenario == BF_CONFLICT_FORGED)
            other_work.signature[0] ^= 1;
        uint8_t other_root[32], original_root[32];
        uint8_t other_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_work_receipt_id(&other_work, other_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_id(work, original_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(original_root, other_root, 32) != 0);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&other_work, other_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(
            dir, other_root, other_wire, sizeof(other_wire)));
        struct db_build_receipt other_row = *row;
        zcl_hex_encode(other_root, 32, other_row.receipt_id);
        zcl_hex_encode(other_root, 32, other_row.work_receipt_sha3);
        zcl_hex_encode(other_work.action_root, 32, other_row.action_id);
        zcl_hex_encode(other_work.action_root, 32, other_row.action_sha3);
        (void)snprintf(other_row.job_id, sizeof(other_row.job_id), "%s",
                       other_job.job_id);
        (void)snprintf(other_row.worker_id, sizeof(other_row.worker_id), "%s",
                       other_worker.worker_id);
        zcl_hex_encode(other_work.output_root, 32, other_row.output_sha3);
        zcl_hex_encode(other_work.evidence_root, 32, other_row.observation_sha3);
        zcl_hex_encode(other_work.signature, 64, other_row.signature);
        other_row.exit_status = other_work.exit_status;
        if (scenario == BF_CONFLICT_EXIT_PROJECTION)
            other_row.exit_status = 0;
        ASSERT(db_build_receipt_save(ndb, &other_row));
        if (scenario == BF_CONFLICT_LOCAL_OUTPUT) {
            struct db_build_receipt local = *row;
            (void)snprintf(local.trust_state, sizeof(local.trust_state),
                           "LOCAL_ACCEPTED");
            ASSERT(db_build_receipt_save(ndb, &local));
        }
        if (scenario == BF_CONFLICT_FAIL_ONLY) {
            struct db_build_receipt absent = *row;
            absent.work_receipt_sha3[0] = '\0';
            ASSERT(db_build_receipt_save(ndb, &absent));
        }
        failures += test_bf_proof_conflict_expect(
            ndb, dir, now, action->action_id, original_root, other_root,
            &other_row, scenario);
        PASS();
    } _test_next:;
    /* Restore only fixture projections. Immutable contradictory observations
     * stay in CAS; the pre-existing capacity witness keeps its original rows. */
    if (transaction_open && !node_db_rollback(ndb)) failures++;
    return failures;
}

static struct zcl_result bf_package_conflict_receipt(
    struct node_db *ndb, const char *dir,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_action *action,
    struct vcs_zcode_work_receipt_v1 *work,
    const struct db_build_receipt *template_row, bool evidence_failed)
{
    struct vcs_package_build_receipt package;
    vcs_package_build_receipt_init(&package);
    memcpy(package.package_root,
           fixture->accepted.candidate.candidate_source_root, 32);
    memcpy(package.recipe_root, fixture->accepted.task.acceptance_tests_root, 32);
    memcpy(package.lock_root, fixture->accepted.task.dependency_lock_root, 32);
    (void)snprintf(package.compiler_id, sizeof(package.compiler_id), "gcc");
    (void)snprintf(package.compiler_version, sizeof(package.compiler_version),
                   "fixture");
    (void)snprintf(package.flags, sizeof(package.flags), "%s",
                   ZCL_C23_COMMONS_BUILD_FLAGS_QUICK_V2);
    package.result_class = evidence_failed ? VCS_PACKAGE_BUILD_RESULT_TEST_FAIL
                                          : VCS_PACKAGE_BUILD_RESULT_TEST_PASS;
    package.isolation = VCS_PACKAGE_BUILD_ISOLATION_FULL;
    package.test_ran = true;
    package.test_exit_code = evidence_failed ? 7 : 0;
    if (vcs_package_build_add_output(
            &package, "bin/fixture", work->output_root, 1) !=
            VCS_PACKAGE_BUILD_OK)
        return ZCL_ERR(-1, "package conflict fixture output invalid");
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_build_serialize(&package, &wire, &wire_len) !=
            VCS_PACKAGE_BUILD_OK)
        return ZCL_ERR(-1, "package conflict fixture serialization failed");
    struct vcs_build_artifact_manifest_v1 manifest = {
        .total_bytes = wire_len,
        .chunk_bytes = VCS_BUILD_ARTIFACT_CHUNK_BYTES,
        .chunk_count = 1,
    };
    memcpy(manifest.action_sha3, work->action_root, 32);
    sha3_256(wire, wire_len, manifest.chunk_sha3[0]);
    bool stored = vcs_object_put_addressed(
        dir, manifest.chunk_sha3[0], wire, wire_len);
    free(wire);
    uint8_t manifest_wire[VCS_BUILD_ARTIFACT_WIRE_MAX];
    size_t manifest_len = 0;
    if (!stored || !vcs_build_artifact_manifest_v1_root(
            &manifest, work->output_root) ||
        !vcs_build_artifact_manifest_v1_serialize(
            &manifest, manifest_wire, sizeof(manifest_wire), &manifest_len) ||
        !vcs_object_put_addressed(
            dir, work->output_root, manifest_wire, manifest_len))
        return ZCL_ERR(-1, "package conflict fixture manifest failed");
    memcpy(work->evidence_root, work->output_root, 32);
    uint8_t receipt_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES], root[32];
    if (vcs_zcode_work_receipt_seal(
            work, fixture->signer_secret, fixture->signer_pubkey) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_serialize(work, receipt_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(work, root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, root, receipt_wire, sizeof(receipt_wire)))
        return ZCL_ERR(-1, "package conflict fixture receipt failed");
    struct db_build_receipt row = *template_row;
    zcl_hex_encode(root, 32, row.receipt_id);
    zcl_hex_encode(root, 32, row.work_receipt_sha3);
    zcl_hex_encode(work->action_root, 32, row.action_id);
    zcl_hex_encode(work->action_root, 32, row.action_sha3);
    (void)snprintf(row.job_id, sizeof(row.job_id), "%s", action->job_id);
    zcl_hex_encode(work->output_root, 32, row.output_sha3);
    zcl_hex_encode(work->signature, 64, row.signature);
    row.observation_sha3[0] = '\0';
    row.exit_status = work->exit_status;
    row.created_at = work->finished_unix;
    if (!db_build_receipt_save(ndb, &row))
        return ZCL_ERR(-1, "package conflict fixture projection failed");
    return ZCL_OK;
}

struct bf_receipt_prefix_probe {
    sqlite3 *db;
    char pass_root[65];
    unsigned matched;
    unsigned rows;
};

static int bf_interrupt_receipt_prefix(unsigned event, void *context,
                                       void *statement, void *unused)
{
    (void)unused;
    struct bf_receipt_prefix_probe *probe = context;
    sqlite3_stmt *st = statement;
    const char *sql = sqlite3_sql(st);
    if (event != SQLITE_TRACE_ROW || !sql ||
        !strstr(sql, "FROM build_receipts") ||
        !strstr(sql, "WHERE action_id IN")) return 0;
    probe->rows++;
    const unsigned char *root = sqlite3_column_text(st, 0);
    if (root && strcmp((const char *)root, probe->pass_root) == 0) {
        probe->matched++;
        sqlite3_interrupt(probe->db);
    }
    return 0;
}

static int bf_deny_proof_dependency_read(void *context, int operation,
    const char *table, const char *column, const char *db, const char *trigger)
{
    (void)column; (void)db; (void)trigger;
    return operation == SQLITE_READ && table &&
        strcmp(table, context) == 0 ? SQLITE_DENY : SQLITE_OK;
}

struct bf_action_read_probe {
    bool armed;
    unsigned denied;
};

static int bf_arm_action_read_failure(unsigned event, void *context,
                                      void *statement, void *unused)
{
    (void)unused;
    struct bf_action_read_probe *probe = context;
    const char *sql = sqlite3_sql(statement);
    if (event == SQLITE_TRACE_ROW && sql &&
        strstr(sql, "FROM build_receipts") && strstr(sql, "WHERE action_id IN"))
        probe->armed = true;
    return 0;
}

static int bf_deny_receipt_action_read(void *context, int operation,
    const char *table, const char *column, const char *db, const char *trigger)
{
    (void)column; (void)db; (void)trigger;
    struct bf_action_read_probe *probe = context;
    if (probe->armed && operation == SQLITE_READ && table &&
        strcmp(table, "build_actions") == 0) {
        probe->denied++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int bf_proof_dependency_read_failures(struct node_db *ndb,
    const char *dir, const char *action_id, int64_t now)
{
    static const char *const tables[] = { "build_jobs", "build_workers" };
    static const char *const errors[] = {
        "proof receipt job is unavailable", "proof receipt worker is unavailable",
        "proof receipt action is unavailable",
    };
    int failures = 0;
    TEST("build_fabric: unreadable receipt dependencies are not absent evidence") {
        int changes = sqlite3_total_changes(ndb->db);
        for (size_t i = 0; i < 9; i++) {
            struct build_fabric_proof_evaluation evaluation = {0};
            struct bf_action_read_probe probe = {0};
            if (i < 6) {
                ASSERT_EQ(sqlite3_set_authorizer(ndb->db,
                    bf_deny_proof_dependency_read, (void *)tables[i / 3]), SQLITE_OK);
            } else {
                ASSERT_EQ(sqlite3_set_authorizer(ndb->db,
                    bf_deny_receipt_action_read, &probe), SQLITE_OK);
                int traced = sqlite3_trace_v2(ndb->db, SQLITE_TRACE_ROW,
                    bf_arm_action_read_failure, &probe);
                if (traced != SQLITE_OK)
                    (void)sqlite3_set_authorizer(ndb->db, NULL, NULL);
                ASSERT_EQ(traced, SQLITE_OK);
            }
            struct zcl_result result = i % 3 == 0
                ? build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation)
                : i % 3 == 1
                    ? build_fabric_proof_materialize(ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(ndb, dir, action_id, now, &evaluation);
            (void)sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
            (void)sqlite3_set_authorizer(ndb->db, NULL, NULL);
            if (i >= 6) ASSERT(probe.armed && probe.denied > 0);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, errors[i / 3]);
            ASSERT(!evaluation.policy_satisfied);
            ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            result = build_fabric_proof_evaluate_readonly(
                ndb, dir, action_id, now, &evaluation);
            ASSERT(result.ok);
            ASSERT(evaluation.policy_satisfied);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int bf_receipt_query_refusals(struct node_db *ndb, const char *action_id,
                                    struct bf_receipt_prefix_probe *probe)
{
    int failures = 0;
    TEST("build_fabric: failed receipt queries clear partial rows and refuse denied reads") {
        struct db_build_action action;
        ASSERT(db_build_action_find(ndb, action_id, &action));
        struct db_build_receipt rows[8], zero = {0};
        memset(rows, 0xa5, sizeof(rows));
        probe->matched = 0;
        probe->rows = 0;
        ASSERT_EQ(sqlite3_trace_v2(ndb->db, SQLITE_TRACE_ROW,
                                  bf_interrupt_receipt_prefix, probe), SQLITE_OK);
        int count = db_build_candidate_receipts(ndb, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3, rows, 8);
        (void)sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
        ASSERT_EQ(probe->matched, 1);
        ASSERT(probe->rows > 0 && probe->rows <= 8);
        ASSERT_EQ(count, -1);
        for (unsigned i = 0; i < probe->rows; i++)
            ASSERT(memcmp(&rows[i], &zero, sizeof(zero)) == 0);
        ASSERT_EQ(sqlite3_set_authorizer(ndb->db, bf_deny_proof_dependency_read,
                                        (void *)"build_receipts"), SQLITE_OK);
        count = db_build_candidate_receipts(ndb, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3, rows, 8);
        (void)sqlite3_set_authorizer(ndb->db, NULL, NULL);
        ASSERT_EQ(count, -1);
        count = db_build_candidate_receipts(ndb, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3, rows, 8);
        ASSERT(count > 0);
        PASS();
    } _test_next:;
    return failures;
}

static int bf_proof_incomplete_receipts(struct node_db *ndb, const char *dir,
    const char *action_id, int64_t now,
    const struct vcs_zcode_work_receipt_v1 *passed)
{
    int failures = 0;
    TEST("build_fabric: interrupted PASS prefix cannot hide a conflicting receipt") {
        struct bf_receipt_prefix_probe probe = { .db = ndb->db };
        uint8_t root[32];
        ASSERT_EQ(vcs_zcode_work_receipt_id(passed, root), VCS_ZCODE_DEV_OK);
        zcl_hex_encode(root, 32, probe.pass_root);
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < 3; mode++) {
            probe.matched = 0;
            struct build_fabric_proof_evaluation evaluation = {0};
            ASSERT_EQ(sqlite3_trace_v2(ndb->db, SQLITE_TRACE_ROW,
                                      bf_interrupt_receipt_prefix, &probe), SQLITE_OK);
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(ndb, dir, action_id, now, &evaluation);
            (void)sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
            ASSERT_EQ(probe.matched, 1);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "proof receipt query could not be read completely");
            ASSERT(!evaluation.policy_satisfied);
            ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            result = build_fabric_proof_evaluate_readonly(
                ndb, dir, action_id, now, &evaluation);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "proof_observation_conflict");
        }
        failures += bf_receipt_query_refusals(ndb, action_id, &probe);
        PASS();
    } _test_next:;
    return failures;
}

static int bf_proof_missing_object(struct node_db *ndb,
    const char *dir, const char *action_id, int64_t now,
    const uint8_t root[32], const char *error)
{
    int failures = 0;
    TEST("build_fabric: unavailable conflicting receipt cannot qualify a proof") {
        char hex[65], path[1024], backup[1040];
        zcl_hex_encode(root, 32, hex);
        int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s", dir, hex, hex + 2);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        n = snprintf(backup, sizeof(backup), "%s.hidden", path);
        ASSERT(n > 0 && (size_t)n < sizeof(backup));
        ASSERT(vcs_object_has(dir, root));
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < 3; mode++) {
            ASSERT_EQ(rename(path, backup), 0);
            bool absent = !vcs_object_has(dir, root);
            struct build_fabric_proof_evaluation evaluation = {0};
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(ndb, dir, action_id, now, &evaluation);
            int restored = platform_path_replace(backup, path);
            ASSERT_EQ(restored, 0);
            ASSERT(absent && vcs_object_has(dir, root));
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, error);
            ASSERT(!evaluation.policy_satisfied);
            ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            result = build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "proof_observation_conflict");
        }
        PASS();
    } _test_next:;
    return failures;
}

static int bf_proof_corrupt_receipt(struct node_db *ndb,
    const char *dir, const char *action_id, int64_t now,
    const struct vcs_zcode_work_receipt_v1 *failed, bool wrong_root)
{
    int failures = 0;
    TEST("build_fabric: corrupt conflicting receipt cannot qualify a proof") {
        struct vcs_zcode_work_receipt_v1 altered = *failed, parsed;
        uint8_t root[32], checked[32], wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        char hex[65], path[1024], backup[1040];
        ASSERT_EQ(vcs_zcode_work_receipt_id(failed, root), VCS_ZCODE_DEV_OK);
        if (wrong_root) altered.output_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&altered, wire), VCS_ZCODE_DEV_OK);
        if (!wrong_root) wire[0] ^= 1;
        int parsed_result = vcs_zcode_work_receipt_parse(wire, sizeof(wire), &parsed);
        ASSERT_EQ(parsed_result == VCS_ZCODE_DEV_OK, wrong_root);
        if (wrong_root) {
            ASSERT_EQ(vcs_zcode_work_receipt_id(&parsed, checked), VCS_ZCODE_DEV_OK);
            ASSERT(memcmp(root, checked, 32) != 0);
        }
        zcl_hex_encode(root, 32, hex);
        int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s", dir, hex, hex + 2);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        n = snprintf(backup, sizeof(backup), "%s.hidden", path);
        ASSERT(n > 0 && (size_t)n < sizeof(backup));
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < 3; mode++) {
            ASSERT_EQ(rename(path, backup), 0);
            FILE *file = fopen(path, "wb");
            bool written = false;
            if (file) {
                size_t bytes = fwrite(wire, 1, sizeof(wire), file);
                int closed = fclose(file);
                written = bytes == sizeof(wire) && closed == 0;
            }
            struct build_fabric_proof_evaluation evaluation = {0};
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(ndb, dir, action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(ndb, dir, action_id, now, &evaluation);
            int restored = platform_path_replace(backup, path);
            ASSERT_EQ(restored, 0);
            ASSERT(written);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "proof receipt CAS object is corrupt");
            ASSERT(!evaluation.policy_satisfied);
            ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            result = build_fabric_proof_evaluate_readonly(ndb, dir, action_id, now, &evaluation);
            ASSERT(!result.ok);
            ASSERT_STR_EQ(result.message, "proof_observation_conflict");
        }
        PASS();
    } _test_next:;
    return failures;
}

static int bf_proof_missing_conflict_object(struct node_db *ndb,
    const char *dir, const char *action_id, int64_t now,
    const struct vcs_zcode_work_receipt_v1 *failed)
{
    int failures = 0;
    TEST("build_fabric: conflicting receipt dependencies retain complete coverage") {
        uint8_t root[32], checked[32], *wire = NULL;
        size_t wire_len = 0;
        struct vcs_build_artifact_manifest_v1 manifest;
        ASSERT_EQ(vcs_zcode_work_receipt_id(failed, root), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_object_load_raw_bounded(dir, failed->output_root,
            VCS_BUILD_ARTIFACT_WIRE_MAX, &wire, &wire_len), 0);
        bool parsed = vcs_build_artifact_manifest_v1_parse(wire, wire_len, &manifest);
        free(wire);
        ASSERT(parsed);
        ASSERT(vcs_build_artifact_manifest_v1_root(&manifest, checked));
        ASSERT(memcmp(checked, failed->output_root, 32) == 0);
        ASSERT_EQ(manifest.chunk_count, 1);
        failures += bf_proof_missing_object(ndb, dir, action_id, now, root,
            "proof receipt CAS object is unavailable");
        failures += bf_proof_missing_object(ndb, dir, action_id, now,
            failed->output_root, "proof package evidence is unavailable");
        failures += bf_proof_missing_object(ndb, dir, action_id, now,
            manifest.chunk_sha3[0], "proof package evidence is unavailable");
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_package_action(struct node_db *ndb, struct db_build_job *job,
    struct db_build_action *action)
{
    (void)snprintf(action->kind, sizeof(action->kind), "%s", VCS_BUILD_ACTION_KIND_PACKAGE_V1);
    (void)snprintf(job->profile, sizeof(job->profile), "%s", VCS_BUILD_PACKAGE_PROFILE_QUICK_V1);
    (void)snprintf(action->virtual_workdir, sizeof(action->virtual_workdir), "%s", VCS_BUILD_PACKAGE_VIRTUAL_ROOT_V1);
    (void)snprintf(action->declared_outputs, sizeof(action->declared_outputs), "%s", VCS_BUILD_PACKAGE_OUTPUT_V1);
    (void)snprintf(action->resource_policy, sizeof(action->resource_policy), "%s", VCS_BUILD_PACKAGE_RESOURCE_POLICY_V1);
    uint8_t flags[32], environment[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(action->kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(action->kind, environment))
        return false;
    zcl_hex_encode(flags, 32, action->flags_sha3);
    zcl_hex_encode(environment, 32, action->environment_sha3);
    action->sequence++;
    return bf_canonicalize(job, action) && db_build_job_save(ndb, job) &&
        db_build_action_save(ndb, action);
}

static bool bf_strict_package_fixture(struct node_db *ndb, const char *dir,
    const struct test_accepted_work_fixture *source,
    struct test_accepted_work_fixture *strict, struct db_build_job *job,
    struct db_build_action *action)
{
    *strict = *source;
    strict->accepted.policy.required_proofs |= VCS_ZCODE_PROOF_LOCAL_REPRODUCTION;
    uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    if (vcs_zcode_proof_policy_root(&strict->accepted.policy,
            strict->accepted.proof_policy_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_policy_serialize(&strict->accepted.policy, policy_wire) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, strict->accepted.proof_policy_root,
                                  policy_wire, sizeof(policy_wire))) return false;
    memcpy(strict->accepted.task.proof_policy_root, strict->accepted.proof_policy_root, 32);
    if (vcs_zcode_task_root(&strict->accepted.task, strict->accepted.task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_serialize(&strict->accepted.task, task_wire) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, strict->accepted.task_root, task_wire, sizeof(task_wire)))
        return false;
    memcpy(strict->accepted.candidate.task_root, strict->accepted.task_root, 32);
    if (vcs_zcode_candidate_root(&strict->accepted.candidate,
            strict->accepted.candidate_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_serialize(&strict->accepted.candidate, candidate_wire) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, strict->accepted.candidate_root,
                                  candidate_wire, sizeof(candidate_wire))) return false;
    zcl_hex_encode(strict->accepted.task_root, 32, action->task_root_sha3);
    zcl_hex_encode(strict->accepted.candidate_root, 32, action->candidate_root_sha3);
    zcl_hex_encode(strict->accepted.proof_policy_root, 32, action->proof_policy_root_sha3);
    return bf_package_action(ndb, job, action);
}

static int test_bf_package_approved_quorum(
    struct node_db *ndb, const char *dir, int64_t now,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_job *job, const struct db_build_action *action,
    const struct vcs_zcode_work_receipt_v1 *work,
    const struct db_build_receipt *row)
{
    int failures = 0;
    bool transaction_open = false;
    TEST("build_fabric: approved package quorum does not claim clean shadow") {
        ASSERT(node_db_begin(ndb));
        transaction_open = true;
        struct db_build_job package_job = *job;
        struct db_build_action package_action = *action;
        ASSERT(bf_package_action(ndb, &package_job, &package_action));
        struct vcs_zcode_work_receipt_v1 local = *work;
        ASSERT(zcl_hex_decode_lower(package_action.action_id, local.action_root, 32));
        struct db_build_receipt local_row = *row;
        (void)snprintf(local_row.trust_state, sizeof(local_row.trust_state), "LOCAL_ACCEPTED");
        ASSERT(bf_package_conflict_receipt(ndb, dir, fixture, &package_action,
                                           &local, &local_row, false).ok);
        struct build_fabric_proof_evaluation one = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(ndb, dir,
            package_action.action_id, now, &one).ok);
        ASSERT_EQ(one.compile_receipts, 1u);
        struct test_accepted_work_fixture other = *fixture;
        uint8_t seed[32]; memset(seed, 0x6e, sizeof(seed));
        ed25519_keypair(other.signer_pubkey, other.signer_secret, seed);
        struct db_build_worker worker;
        bf_worker(&worker);
        bf_worker_id_from_pubkey(other.signer_pubkey, worker.worker_id);
        zcl_hex_encode(other.signer_pubkey, 32, worker.signer_pubkey);
        worker.approved_at = now - 30; worker.last_seen_at = now - 30;
        ASSERT(db_build_worker_save(ndb, &worker));
        struct vcs_zcode_work_receipt_v1 remote = *work;
        memcpy(remote.action_root, local.action_root, 32);
        struct db_build_receipt remote_row = *row;
        (void)snprintf(remote_row.worker_id, sizeof(remote_row.worker_id), "%s", worker.worker_id);
        (void)snprintf(remote_row.trust_state, sizeof(remote_row.trust_state), "REMOTE_OBSERVED");
        ASSERT(bf_package_conflict_receipt(ndb, dir, &other, &package_action,
                                           &remote, &remote_row, false).ok);
        struct build_fabric_proof_evaluation two = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(ndb, dir,
            package_action.action_id, now, &two).ok);
        ASSERT_EQ(two.valid_receipts, 3u);
        ASSERT_EQ(two.compile_receipts, 2u);
        ASSERT_EQ(two.matching_receipts, 2u);
        ASSERT_EQ(two.test_receipts, 2u);
        ASSERT_EQ(two.proof_receipt_count, 2u);
        ASSERT(!two.local_reproduced);
        worker.approved = 0;
        ASSERT(db_build_worker_save(ndb, &worker));
        struct build_fabric_proof_evaluation unapproved = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(ndb, dir,
            package_action.action_id, now, &unapproved).ok);
        ASSERT_EQ(unapproved.compile_receipts, 1u);
        ASSERT_EQ(unapproved.proof_receipt_count, 1u);
        ASSERT(!unapproved.local_reproduced);
        worker.approved = 1;
        ASSERT(db_build_worker_save(ndb, &worker));
        struct test_accepted_work_fixture strict;
        struct db_build_job strict_job = *job;
        struct db_build_action strict_action = *action;
        strict_action.sequence += 7;
        ASSERT(bf_strict_package_fixture(ndb, dir, fixture, &strict,
                                         &strict_job, &strict_action));
        struct vcs_zcode_work_receipt_v1 strict_local = *work;
        memcpy(strict_local.task_root, strict.accepted.task_root, 32);
        memcpy(strict_local.candidate_root, strict.accepted.candidate_root, 32);
        memcpy(strict_local.proof_policy_root, strict.accepted.proof_policy_root, 32);
        ASSERT(zcl_hex_decode_lower(strict_action.action_id, strict_local.action_root, 32));
        struct vcs_zcode_work_receipt_v1 strict_remote = strict_local;
        ASSERT(bf_package_conflict_receipt(ndb, dir, &strict, &strict_action,
                                           &strict_local, &local_row, false).ok);
        struct test_accepted_work_fixture strict_other = strict;
        memcpy(strict_other.signer_secret, other.signer_secret, 32);
        memcpy(strict_other.signer_pubkey, other.signer_pubkey, 32);
        ASSERT(bf_package_conflict_receipt(ndb, dir, &strict_other, &strict_action,
                                           &strict_remote, &remote_row, false).ok);
        struct build_fabric_proof_evaluation required_shadow = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(ndb, dir,
            strict_action.action_id, now, &required_shadow).ok);
        ASSERT_EQ(required_shadow.compile_receipts, 2u);
        ASSERT(!required_shadow.local_reproduced);
        ASSERT(!required_shadow.policy_satisfied);
        struct vcs_zcode_work_receipt_v1 different = *work;
        memcpy(different.action_root, local.action_root, 32);
        memset(different.output_root, 0xe1, 32);
        ASSERT(bf_package_conflict_receipt(ndb, dir, &other, &package_action,
                                           &different, &remote_row, false).ok);
        struct build_fabric_proof_evaluation conflict = {0};
        struct zcl_result refused = build_fabric_proof_evaluate_readonly(
            ndb, dir, package_action.action_id, now, &conflict);
        ASSERT(!refused.ok);
        ASSERT_STR_EQ(refused.message, "proof_observation_conflict");
        ASSERT(!conflict.policy_satisfied);
        PASS();
    } _test_next:;
    if (transaction_open && !node_db_rollback(ndb)) failures++;
    return failures;
}

static int test_bf_package_proof_conflicts(
    struct node_db *ndb, const char *dir, int64_t now,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_job *job, const struct db_build_action *action,
    const struct vcs_zcode_work_receipt_v1 *work,
    const struct db_build_receipt *row, unsigned scenario)
{
    static const char *const names[] = {
        "signed PASS and verified TEST_FAIL",
        "signed PASS with failing package evidence",
        "signed FAIL with passing package evidence",
        "signed failure exit differs from package test exit",
    };
    int failures = 0;
    bool transaction_open = false;
    TEST("build_fabric: package failure conflicts require matching signed evidence") {
        printf("  package conflict scenario: %s\n", names[scenario]);
        ASSERT(node_db_begin(ndb));
        transaction_open = true;
        struct db_build_job package_job = *job;
        struct db_build_action package_action = *action;
        ASSERT(bf_package_action(ndb, &package_job, &package_action));
        struct vcs_zcode_work_receipt_v1 passed = *work;
        ASSERT(zcl_hex_decode_lower(
            package_action.action_id, passed.action_root, 32));
        ASSERT(bf_package_conflict_receipt(
            ndb, dir, fixture, &package_action, &passed, row, false).ok);
        struct build_fabric_proof_evaluation initial = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(
            ndb, dir, package_action.action_id, now, &initial).ok);
        ASSERT(initial.policy_satisfied);
        if (scenario == 0)
            failures += bf_proof_dependency_read_failures(
                ndb, dir, package_action.action_id, now);
        struct vcs_zcode_work_receipt_v1 failed = *work;
        memcpy(failed.action_root, passed.action_root, 32);
        failed.status = scenario == 1 ? VCS_ZCODE_WORK_PASS : VCS_ZCODE_WORK_FAIL;
        failed.exit_status = scenario == 1 ? 0 : scenario == 3 ? 8 : 7;
        failed.finished_unix += scenario == 0 ? 1 : -1;
        ASSERT(bf_package_conflict_receipt(
            ndb, dir, fixture, &package_action, &failed, row, scenario != 2).ok);
        int changes = sqlite3_total_changes(ndb->db);
        for (unsigned mode = 0; mode < (scenario == 0 ? 3u : 2u); mode++) {
            struct build_fabric_proof_evaluation evaluation = {0};
            struct zcl_result result = mode == 0
                ? build_fabric_proof_evaluate_readonly(
                    ndb, dir, package_action.action_id, now, &evaluation)
                : mode == 1
                    ? build_fabric_proof_materialize(
                        ndb, dir, package_action.action_id, now, &evaluation)
                    : build_fabric_proof_evaluate(
                        ndb, dir, package_action.action_id, now, &evaluation);
            if (scenario == 0) {
                ASSERT(!result.ok);
                ASSERT_STR_EQ(result.message, "proof_observation_conflict");
                ASSERT(!evaluation.policy_satisfied);
                ASSERT(evaluation.proof_set_root_sha3[0] == '\0');
            } else {
                ASSERT(result.ok);
                ASSERT(evaluation.policy_satisfied);
                ASSERT_STR_EQ(evaluation.proof_set_root_sha3,
                              initial.proof_set_root_sha3);
            }
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            uint8_t root[32];
            ASSERT_EQ(vcs_zcode_work_receipt_id(&passed, root), VCS_ZCODE_DEV_OK);
            ASSERT(vcs_object_has(dir, root));
            ASSERT_EQ(vcs_zcode_work_receipt_id(&failed, root), VCS_ZCODE_DEV_OK);
            ASSERT(vcs_object_has(dir, root));
        }
        if (scenario == 0) {
            failures += bf_proof_missing_conflict_object(
                ndb, dir, package_action.action_id, now, &failed);
            failures += bf_proof_corrupt_receipt(
                ndb, dir, package_action.action_id, now, &failed, false);
            failures += bf_proof_corrupt_receipt(
                ndb, dir, package_action.action_id, now, &failed, true);
            failures += bf_proof_incomplete_receipts(
                ndb, dir, package_action.action_id, now, &passed);
        }
        PASS();
    } _test_next:;
    if (transaction_open && !node_db_rollback(ndb)) failures++;
    return failures;
}

static bool bf_map_populate_task(struct node_db *ndb, const char *dir,
    struct zcl_work_map_node *node, const struct vcs_zcode_task_v1 *original,
    const struct db_build_action *action, uint8_t seed)
{
    struct vcs_zcode_task_v1 task = *original;
    memset(task.goal_root, seed, 32);
    uint8_t wire[VCS_ZCODE_TASK_WIRE_BYTES];
    if (vcs_zcode_task_root(&task, node->task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_serialize(&task, wire) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, node->task_root, wire, sizeof(wire)))
        return false;
    for (unsigned i = 0; i < 2; i++) {
        struct db_build_action extra = *action;
        zcl_hex_encode(node->task_root, 32, extra.task_root_sha3);
        uint8_t root[32];
        memset(root, (int)(seed + i), sizeof(root));
        zcl_hex_encode(root, 32, extra.action_id);
        zcl_hex_encode(root, 32, extra.candidate_root_sha3);
        extra.sequence = 200 + seed + i;
        if (!db_build_action_save(ndb, &extra)) return false;
    }
    return true;
}

static int test_bf_map_selected_action(struct node_db *ndb,
    struct json_value *input, const struct db_build_action *action, bool qualified)
{
    int failures = 0;
    TEST("work map: selected action exposes exact proof observations without credit") {
        ASSERT(json_push_kv_str(input, "action_id", action->action_id));
        ASSERT(json_push_kv_int(input, "node_index", 2));
        struct zcl_command_request request = { .input = input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        int changes = sqlite3_total_changes(ndb->db);
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *observed = json_get(&reply.data, "selected_evidence");
        ASSERT(observed != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(observed, "evidence_resolution")), "evaluated");
        ASSERT_STR_EQ(json_get_str(json_get(observed, "action_root")), action->action_id);
        ASSERT_STR_EQ(json_get_str(json_get(observed, "candidate_root")), action->candidate_root_sha3);
        ASSERT_STR_EQ(json_get_str(json_get(observed, "proof_policy_root")), action->proof_policy_root_sha3);
        ASSERT_STR_EQ(json_get_str(json_get(observed, "observation_scope")), "selected_action");
        ASSERT_EQ(json_get_bool(json_get(observed, "policy_satisfied")), qualified);
        const struct json_value *lifecycle = json_get(observed, "lifecycle");
        ASSERT_STR_EQ(json_get_str(json_get(lifecycle, "source")), "local_action_record");
        ASSERT_STR_EQ(json_get_str(json_get(lifecycle, "snapshot_scope")),
                      "local_record_not_transactional");
        ASSERT_STR_EQ(json_get_str(json_get(lifecycle, "timestamp_semantics")),
                      "recorded_unix_zero_unreported");
        ASSERT_STR_EQ(json_get_str(json_get(lifecycle, "state")), action->state);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "attempt_count")), action->attempt_count);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "claimed_at")), action->claimed_at);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "started_at")), action->started_at);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "finished_at")), action->finished_at);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "updated_at")), action->updated_at);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "lease_heartbeat_at")), action->lease_heartbeat_at);
        ASSERT_EQ(json_get_int(json_get(lifecycle, "lease_expires_at")), action->lease_expires_at);
        if (qualified) {
            ASSERT_EQ(strlen(json_get_str(json_get(observed, "derived_proof_set_root"))), 64);
            ASSERT(json_get_int(json_get(observed, "valid_receipts")) > 0);
        } else {
            ASSERT_STR_EQ(json_get_str(json_get(observed, "derived_proof_set_root")), "");
            ASSERT_STR_EQ(json_get_str(json_get(observed, "proof_set_retention")), "unobserved");
        }
        ASSERT(!json_get_bool(json_get(observed, "acceptance_qualified")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "next_action")),
                      "verify_acceptance");
        const struct json_value *row = json_at(json_get(&reply.data, "nodes"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
        ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_map_coverage_is(const struct json_value *data, int64_t tasks,
    int64_t verified, int64_t expired)
{
    const struct json_value *coverage = json_get(data, "task_coverage");
    const struct json_value *forecast = json_get(data, "forecast");
    const struct json_value *missing = json_get(forecast, "missing_evidence");
    return coverage && forecast &&
        strcmp(json_get_str(json_get(coverage, "scope")), "returned_page") == 0 &&
        json_get_int(json_get(coverage, "tasks")) == tasks &&
        json_get_int(json_get(coverage, "verified")) == verified &&
        json_get_int(json_get(coverage, "unobserved")) == tasks - verified &&
        json_get_int(json_get(coverage, "expired_verified")) == expired &&
        strcmp(json_get_str(json_get(forecast, "status")), "unknown") == 0 &&
        json_size(missing) == 3 &&
        strcmp(json_get_str(json_at(missing, 0)), "workflow_history") == 0 &&
        strcmp(json_get_str(json_at(missing, 1)), "cost_attribution") == 0 &&
        strcmp(json_get_str(json_at(missing, 2)), "whole_map_acceptance") == 0;
}

static int test_bf_map_recorded_times(struct node_db *ndb, struct json_value *input,
    const struct db_build_action *action, bool qualified)
{
    int failures = 0;
    bool changed = false;
    TEST("work map: recorded lifecycle times add no acceptance credit") {
        struct db_build_action recorded = *action;
        recorded.attempt_count = 3;
        recorded.claimed_at = 120;
        recorded.started_at = 130;
        recorded.finished_at = 140;
        recorded.updated_at = 150;
        recorded.lease_heartbeat_at = 135;
        recorded.lease_expires_at = 190;
        changed = db_build_action_save(ndb, &recorded);
        ASSERT(changed);
        failures += test_bf_map_selected_action(ndb, input, &recorded, qualified);
        PASS();
    } _test_next:;
    if (changed && !db_build_action_save(ndb, action)) failures++;
    return failures;
}

static int test_bf_map_expired_page(struct node_db *ndb, const char *workspace,
    const char *ledger, const char *root)
{
    int failures = 0;
    TEST("work map: expired and empty returned pages retain unknown completion") {
        int changes = sqlite3_total_changes(ndb->db);
        for (int offset = 2; offset <= 3; offset++) {
            struct json_value input;
            json_init(&input); json_set_object(&input);
            ASSERT(json_push_kv_str(&input, "workspace", workspace));
            ASSERT(json_push_kv_str(&input, "proof_datadir", ledger));
            ASSERT(json_push_kv_str(&input, "map_root", root));
            ASSERT(json_push_kv_int(&input, "offset", offset));
            ASSERT(json_push_kv_int(&input, "limit", 1));
            struct zcl_command_request request = { .input = &input };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
            zcl_native_handle_zcode_work_map(&request, &reply);
            json_free(&input);
            ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT(bf_map_coverage_is(&reply.data, offset == 2, offset == 2, offset == 2));
            ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")), -1);
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "acceptance_coverage")), "unobserved");
            const struct json_value *rows = json_get(&reply.data, "nodes");
            ASSERT_EQ(json_size(rows), offset == 2);
            if (offset == 2) {
                const struct json_value *row = json_at(rows, 0);
                ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
                ASSERT(json_get_bool(json_get(row, "task_expired")));
            }
            ASSERT(json_get(&reply.data, "selected_evidence") == NULL);
            ASSERT(json_write(&reply.data, NULL, 0) < 4096);
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    return failures;
}

static size_t bf_map_verified_page(size_t total, size_t visited, size_t returned)
{
    if (total != ZCL_WORK_MAP_MAX_NODES) return returned;
    if (visited >= 6) return 0;
    return returned < 6 - visited ? returned : 6 - visited;
}

static size_t bf_map_text_lines(const char *text)
{
    size_t lines = 0;
    for (const char *p = text; *p; p++) lines += *p == '\n';
    return lines;
}

static int test_bf_map_traversal(const char *dir, const char *ledger, const char *root,
    const struct db_build_action *action, size_t total)
{
    int failures = 0;
    TEST("work map: byte-limited continuation visits every node exactly once") {
        size_t visited = 0;
        bool shortened = false;
        while (visited < total) {
            struct json_value input;
            json_init(&input); json_set_object(&input);
            ASSERT(json_push_kv_str(&input, "workspace", dir));
            ASSERT(json_push_kv_str(&input, "proof_datadir", ledger));
            ASSERT(json_push_kv_str(&input, "map_root", root));
            if (action) {
                ASSERT(json_push_kv_str(&input, "action_id", action->action_id));
                ASSERT(json_push_kv_int(&input, "node_index", 2));
            }
            ASSERT(json_push_kv_int(&input, "offset", (int64_t)visited));
            struct zcl_command_request request = { .input = &input };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
            zcl_native_handle_zcode_work_map(&request, &reply);
            json_free(&input);
            ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT(json_write(&reply.data, NULL, 0) < 4096);
            const struct json_value *rows = json_get(&reply.data, "nodes");
            size_t returned = json_size(rows);
            ASSERT(returned > 0 && returned <= 4 && returned <= total - visited);
            ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), (int64_t)returned);
            shortened |= total - visited >= 4 && returned < 4;
            size_t verified = bf_map_verified_page(total, visited, returned);
            ASSERT(bf_map_coverage_is(&reply.data, (int64_t)returned, (int64_t)verified, 0));
            const struct json_value *definition = json_get(&reply.data, "definition_counts");
            ASSERT_STR_EQ(json_get_str(json_get(definition, "scope")), "admitted_map");
            ASSERT_EQ(json_get_int(json_get(definition, "milestones")), 1);
            ASSERT_EQ(json_get_int(json_get(definition, "features")), 1);
            ASSERT_EQ(json_get_int(json_get(definition, "loops")), (int64_t)total - 2);
            ASSERT_EQ(json_get_int(json_get(definition, "parent_edges")), (int64_t)total - 1);
            ASSERT_EQ(json_get_int(json_get(definition, "dependency_edges")),
                      total == ZCL_WORK_MAP_MAX_NODES ? 64 : 0);
            const char *text = json_get_str(json_get(&reply.data, "text"));
            ASSERT(text && strncmp(text, "Returned page:", 14) == 0);
            ASSERT_EQ(bf_map_text_lines(text), returned + 1);
            for (size_t i = 0; i < returned; i++) {
                const struct json_value *row = json_at(rows, i);
                ASSERT_EQ(json_get_int(json_get(row, "index")), (int64_t)(visited + i));
                ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
            }
            visited += returned;
            ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")),
                      visited == total ? -1 : (int64_t)visited);
            const struct json_value *selected = json_get(&reply.data, "selected_evidence");
            if (action) {
                ASSERT_STR_EQ(json_get_str(json_get(selected, "action_root")), action->action_id);
                ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
                ASSERT_STR_EQ(json_get_str(json_get(selected, "evidence_resolution")), "evaluated");
                if (total == ZCL_WORK_MAP_MAX_NODES) {
                    ASSERT(json_get_bool(json_get(selected, "policy_satisfied")));
                    ASSERT_EQ(strlen(json_get_str(json_get(selected, "derived_proof_set_root"))), 64);
                }
            } else ASSERT(selected == NULL);
            zcl_command_reply_free(&reply);
        }
        if (action && total == ZCL_WORK_MAP_MAX_NODES) ASSERT(shortened);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_map_candidate_page(struct node_db *ndb, const char *dir,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_action *action)
{
    int failures = 0;
    TEST("work map: existing ledger discovers a candidate without granting acceptance") {
        struct zcl_work_map_node nodes[4] = {
            { .kind = ZCL_WORK_MAP_MILESTONE, .parent = ZCL_WORK_MAP_NO_PARENT },
            { .kind = ZCL_WORK_MAP_FEATURE, .parent = 0 },
            { .kind = ZCL_WORK_MAP_LOOP, .parent = 1 },
            { .kind = ZCL_WORK_MAP_LOOP, .parent = 1 },
        };
        ASSERT(bf_map_populate_task(ndb, dir, &nodes[0], &fixture->accepted.task, action, 0x91));
        ASSERT(bf_map_populate_task(ndb, dir, &nodes[1], &fixture->accepted.task, action, 0x93));
        ASSERT(bf_map_populate_task(ndb, dir, &nodes[3], &fixture->accepted.task, action, 0x95));
        memcpy(nodes[2].task_root, fixture->accepted.task_root, 32);
        uint8_t wire[256], root[32];
        size_t length = 0;
        ASSERT_EQ(zcl_work_map_serialize(nodes, 4, wire, sizeof(wire), &length),
                  ZCL_WORK_MAP_OK);
        sha3_256(wire, length, root);
        ASSERT(vcs_object_put_addressed(dir, root, wire, length));
        char hex[65];
        zcl_hex_encode(root, 32, hex);
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "workspace", dir));
        ASSERT(json_push_kv_str(&input, "proof_datadir", dir));
        ASSERT(json_push_kv_str(&input, "map_root", hex));
        ASSERT(json_push_kv_int(&input, "offset", 2));
        ASSERT(json_push_kv_int(&input, "limit", 1));
        struct zcl_command_request request = { .input = &input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        int changes = sqlite3_total_changes(ndb->db);
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *row = json_at(json_get(&reply.data, "nodes"), 0);
        ASSERT(row != NULL);
        ASSERT_EQ(json_get_int(json_get(row, "candidate_ledger_status")), ZCL_NODE_DB_RO_OK);
        ASSERT_STR_EQ(json_get_str(json_get(row, "candidate_resolution")), "local_index");
        const struct json_value *roots = json_get(row, "candidate_roots");
        zcl_hex_encode(fixture->accepted.candidate_root, 32, hex);
        ASSERT_STR_EQ(json_get_str(json_at(roots, 0)), hex);
        ASSERT(json_at(roots, 1) == NULL);
        ASSERT(!json_get_bool(json_get(row, "candidate_more")));
        ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
        ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
        zcl_command_reply_free(&reply);
        failures += test_bf_map_selected_action(ndb, &input, action, false);
        failures += test_bf_map_recorded_times(ndb, &input, action, false);
        /* Candidate discovery must expose truncation without pretending the
         * displayed index roots are verified CAS candidates. */
        for (unsigned i = 0; i < 2; i++) {
            struct db_build_action extra = *action;
            uint8_t candidate[32] = {0};
            candidate[31] = (uint8_t)(i + 1);
            zcl_hex_encode(candidate, 32, extra.candidate_root_sha3);
            memset(candidate, (int)(0x81 + i), sizeof(candidate));
            zcl_hex_encode(candidate, 32, extra.action_id);
            extra.sequence = 100 + i;
            ASSERT(db_build_action_save(ndb, &extra));
        }
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        row = json_at(json_get(&reply.data, "nodes"), 0);
        ASSERT(row != NULL);
        roots = json_get(row, "candidate_roots");
        ASSERT_EQ(json_size(roots), 2);
        ASSERT(json_get_bool(json_get(row, "candidate_more")));
        ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
        ASSERT(json_write(&reply.data, NULL, 0) < 4096);
        zcl_command_reply_free(&reply);
        json_free(&input);
        json_init(&input); json_set_object(&input);
        zcl_hex_encode(root, 32, hex);
        ASSERT(json_push_kv_str(&input, "workspace", dir));
        ASSERT(json_push_kv_str(&input, "proof_datadir", dir));
        ASSERT(json_push_kv_str(&input, "map_root", hex));
        ASSERT(json_push_kv_str(&input, "action_id", action->action_id));
        ASSERT(json_push_kv_int(&input, "node_index", 2));
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        int64_t returned = json_get_int(json_get(&reply.data, "returned"));
        ASSERT(returned > 0 && returned <= 4);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")),
                  returned == 4 ? -1 : returned);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&reply.data,
            "selected_evidence"), "evidence_resolution")), "evaluated");
        ASSERT(json_write(&reply.data, NULL, 0) < 4096);
        zcl_command_reply_free(&reply);
        /* Selection is independent of the displayed page. */
        ASSERT(json_push_kv_int(&input, "offset", 0));
        ASSERT(json_push_kv_int(&input, "limit", 1));
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), 1);
        const struct json_value *selected = json_get(&reply.data, "selected_evidence");
        ASSERT_EQ(json_get_int(json_get(selected, "node_index")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(selected, "action_root")), action->action_id);
        ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
        row = json_at(json_get(&reply.data, "nodes"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
        zcl_command_reply_free(&reply);
        json_free(&input);
        failures += test_bf_map_traversal(dir, dir, hex, action, 4);
        /* Deliberately corrupt one isolated fixture row after a valid first
         * successor. The page must not publish that successful prefix. */
        ASSERT(node_db_exec(ndb,
            "UPDATE build_actions SET candidate_root_sha3="
            "'000000000000000000000000000000000000000000000000000000000000000g' "
            "WHERE action_id="
            "'8282828282828282828282828282828282828282828282828282828282828282'"));
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "workspace", dir));
        ASSERT(json_push_kv_str(&input, "proof_datadir", dir));
        ASSERT(json_push_kv_str(&input, "map_root", hex));
        ASSERT(json_push_kv_int(&input, "offset", 2));
        ASSERT(json_push_kv_int(&input, "limit", 1));
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        row = json_at(json_get(&reply.data, "nodes"), 0);
        ASSERT(row != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(row, "candidate_resolution")), "query_failed");
        ASSERT(json_get(row, "candidate_roots") == NULL);
        ASSERT(json_get(row, "candidate_more") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(row, "status")), "UNKNOWN");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_map_selection_input(struct json_value *input, const char *workspace,
    const char *ledger, const char *root, const char *expired_root,
    const struct db_build_action *action, unsigned scenario)
{
    bool ok = json_push_kv_str(input, "workspace", workspace) &&
        json_push_kv_str(input, "map_root", scenario == 6 ? expired_root : root) &&
        json_push_kv_str(input, "proof_datadir", scenario == 2 ? "" : ledger) &&
        json_push_kv_str(input, "action_id", scenario == 3
            ? "0000000000000000000000000000000000000000000000000000000000000000"
            : action->action_id);
    if (scenario == 4)
        return ok && json_push_kv_real(input, "node_index", 2.5);
    if (scenario == 0) return ok;
    return ok && json_push_kv_int(input, "node_index",
        scenario == 1 ? 0 : scenario == 5 ? 3 : 2);
}

static int test_bf_map_selection_refusals(const char *workspace, const char *ledger,
    const char *root, const char *expired_root, const struct db_build_action *action)
{
    int failures = 0;
    TEST("work map: malformed selections and unavailable identities never expose positive facts") {
        for (unsigned scenario = 0; scenario < 7; scenario++) {
            struct json_value input;
            json_init(&input); json_set_object(&input);
            ASSERT(bf_map_selection_input(&input, workspace, ledger, root,
                expired_root, action, scenario));
            struct zcl_command_request request = { .input = &input };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
            zcl_native_handle_zcode_work_map(&request, &reply);
            json_free(&input);
            const struct json_value *selected = json_get(&reply.data, "selected_evidence");
            if (scenario == 0 || scenario == 4 || scenario == 5) {
                ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
                ASSERT(selected == NULL);
            } else {
                ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
                ASSERT_STR_EQ(json_get_str(json_get(selected, "evidence_resolution")), "unavailable");
                ASSERT_STR_EQ(json_get_str(json_get(selected, "reason")), scenario == 1
                    ? "map evidence action does not bind the requested identity"
                    : scenario == 2 ? "selected evidence ledger is unavailable"
                    : scenario == 3 ? "selected action is unavailable"
                    : "selected task is expired");
                ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
                ASSERT(json_get(selected, "policy_satisfied") == NULL);
                ASSERT(json_get(selected, "derived_proof_set_root") == NULL);
                ASSERT(json_get(selected, "lifecycle") == NULL);
            }
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_map_maximum(struct node_db *ndb, const char *workspace,
    const char *ledger, const struct zcl_work_map_node initial[3],
    const struct vcs_zcode_task_v1 *task, const struct db_build_action *action)
{
    int failures = 0;
    TEST("work map: maximum admitted graph preserves complete byte-bounded pages") {
        struct zcl_work_map_node nodes[ZCL_WORK_MAP_MAX_NODES] = {0};
        memcpy(nodes, initial, 3 * sizeof(*nodes));
        for (size_t i = 3; i < ZCL_WORK_MAP_MAX_NODES; i++) {
            nodes[i].kind = ZCL_WORK_MAP_LOOP;
            nodes[i].parent = 1;
            sha3_256((const uint8_t *)&i, sizeof(i), nodes[i].task_root);
        }
        for (size_t i = 3; i < 6; i++)
            ASSERT(bf_map_populate_task(ndb, workspace, &nodes[i], task, action,
                                       (uint8_t)(0xb0 + 2 * i)));
        for (size_t i = 2; i < 6; i++) {
            nodes[i].dependency_count = ZCL_WORK_MAP_MAX_DEPENDENCIES;
            for (size_t d = 0; d < ZCL_WORK_MAP_MAX_DEPENDENCIES; d++)
                nodes[i].dependencies[d] = (uint16_t)(180 + d);
        }
        uint8_t wire[ZCL_WORK_MAP_WIRE_MAX], root[32];
        size_t length = 0;
        ASSERT_EQ(zcl_work_map_serialize(nodes, ZCL_WORK_MAP_MAX_NODES,
            wire, sizeof(wire), &length), ZCL_WORK_MAP_OK);
        sha3_256(wire, length, root);
        ASSERT(vcs_object_put_addressed(workspace, root, wire, length));
        char hex[65];
        zcl_hex_encode(root, 32, hex);
        failures += test_bf_map_traversal(workspace, ledger, hex, action, ZCL_WORK_MAP_MAX_NODES);
        failures += test_bf_map_traversal(workspace, ledger, hex, NULL, ZCL_WORK_MAP_MAX_NODES);
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "workspace", workspace));
        ASSERT(json_push_kv_str(&input, "proof_datadir", ledger));
        ASSERT(json_push_kv_str(&input, "map_root", hex));
        ASSERT(json_push_kv_int(&input, "offset", ZCL_WORK_MAP_MAX_NODES));
        ASSERT(json_push_kv_str(&input, "action_id", action->action_id));
        ASSERT(json_push_kv_int(&input, "node_index", 2));
        struct zcl_command_request request = { .input = &input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        json_free(&input);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(bf_map_coverage_is(&reply.data, 0, 0, 0));
        ASSERT_EQ(json_size(json_get(&reply.data, "nodes")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "next_offset")), -1);
        const struct json_value *selected = json_get(&reply.data, "selected_evidence");
        ASSERT_STR_EQ(json_get_str(json_get(selected, "action_root")), action->action_id);
        ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
        ASSERT(json_write(&reply.data, NULL, 0) < 4096);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_map_retention_damage(const char *workspace,
    const uint8_t root[32], unsigned scenario)
{
    if (scenario == 0) return true; /* Object is already hidden. */
    uint8_t wire[VCS_ZCODE_PROOF_SET_WIRE_MAX + 1] = {0};
    size_t length = scenario == 1 ? 1 : sizeof(wire);
    if (scenario == 3) {
        uint8_t member[1][32], other[32];
        memset(member, 0xe5, sizeof(member));
        if (vcs_zcode_proof_set_serialize((const uint8_t (*)[32])member,
                1, wire, sizeof(wire), &length) != VCS_ZCODE_DEV_OK ||
            vcs_zcode_proof_set_root((const uint8_t (*)[32])member,
                1, other) != VCS_ZCODE_DEV_OK || memcmp(root, other, 32) == 0)
            return false;
    }
    return vcs_object_put_addressed(workspace, root, wire, length);
}

static int test_bf_map_retention_refusals(struct node_db *ndb, const char *workspace,
    struct json_value *input, const char *root_hex)
{
    int failures = 0;
    TEST("work map: missing malformed oversized and misaddressed proof sets lose retention only") {
        uint8_t root[32];
        ASSERT(zcl_hex_decode_lower(root_hex, root, 32));
        char path[1024], backup[1040];
        int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s",
                         workspace, root_hex, root_hex + 2);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        n = snprintf(backup, sizeof(backup), "%s.hidden", path);
        ASSERT(n > 0 && (size_t)n < sizeof(backup));
        int changes = sqlite3_total_changes(ndb->db);
        struct zcl_command_request request = { .input = input };
        for (unsigned scenario = 0; scenario < 4; scenario++) {
            ASSERT_EQ(rename(path, backup), 0);
            bool damaged = bf_map_retention_damage(workspace, root, scenario);
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
            zcl_native_handle_zcode_work_map(&request, &reply);
            int restored = platform_path_replace(backup, path);
            ASSERT_EQ(restored, 0);
            ASSERT(damaged);
            ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *selected = json_get(&reply.data, "selected_evidence");
            ASSERT_STR_EQ(json_get_str(json_get(selected, "proof_set_retention")), "unavailable");
            ASSERT_STR_EQ(json_get_str(json_get(selected, "derived_proof_set_root")), root_hex);
            ASSERT(json_get_bool(json_get(selected, "policy_satisfied")));
            ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
            zcl_command_reply_free(&reply);
            zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
            zcl_native_handle_zcode_work_map(&request, &reply);
            ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
            selected = json_get(&reply.data, "selected_evidence");
            ASSERT_STR_EQ(json_get_str(json_get(selected, "proof_set_retention")), "verified");
            ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
            ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_map_retention(struct node_db *ndb, const char *workspace,
    struct json_value *input, const struct db_build_action *action)
{
    int failures = 0;
    TEST("work map: materialized proof-set retention is verified separately from qualification") {
        struct build_fabric_proof_evaluation evaluation = {0};
        ASSERT(build_fabric_proof_materialize(ndb, workspace, action->action_id,
            platform_time_wall_unix(), &evaluation).ok);
        ASSERT(evaluation.policy_satisfied);
        ASSERT_EQ(strlen(evaluation.proof_set_root_sha3), 64);
        int changes = sqlite3_total_changes(ndb->db);
        struct zcl_command_request request = { .input = input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.zcode_work_map.v1");
        zcl_native_handle_zcode_work_map(&request, &reply);
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *selected = json_get(&reply.data, "selected_evidence");
        ASSERT_STR_EQ(json_get_str(json_get(selected, "derived_proof_set_root")),
                      evaluation.proof_set_root_sha3);
        ASSERT_STR_EQ(json_get_str(json_get(selected, "proof_set_retention")), "verified");
        ASSERT(!json_get_bool(json_get(selected, "acceptance_qualified")));
        ASSERT_EQ(sqlite3_total_changes(ndb->db), changes);
        zcl_command_reply_free(&reply);
        failures += test_bf_map_retention_refusals(ndb, workspace, input,
            evaluation.proof_set_root_sha3);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_map_qualified(const char *workspace,
    const struct test_accepted_work_fixture *fixture,
    const struct db_build_job *job, const struct db_build_action *action,
    const struct db_build_worker *worker,
    const struct vcs_zcode_work_receipt_v1 *work, const struct db_build_receipt *row)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = "", path[320];
    TEST("work map: qualified signed package observation remains separate from completion") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "map_qualified"));
        ASSERT(db_build_worker_save(&ndb, worker));
        struct db_build_job package_job = *job;
        struct db_build_action package_action = *action;
        ASSERT(bf_package_action(&ndb, &package_job, &package_action));
        struct vcs_zcode_work_receipt_v1 passed = *work;
        ASSERT(zcl_hex_decode_lower(package_action.action_id, passed.action_root, 32));
        ASSERT(bf_package_conflict_receipt(&ndb, workspace, fixture,
            &package_action, &passed, row, false).ok);
        struct zcl_work_map_node nodes[3] = {
            { .kind = ZCL_WORK_MAP_MILESTONE, .parent = ZCL_WORK_MAP_NO_PARENT },
            { .kind = ZCL_WORK_MAP_FEATURE, .parent = 0 },
            { .kind = ZCL_WORK_MAP_LOOP, .parent = 1 },
        };
        ASSERT(bf_map_populate_task(&ndb, workspace, &nodes[0], &fixture->accepted.task, &package_action, 0xa1));
        ASSERT(bf_map_populate_task(&ndb, workspace, &nodes[1], &fixture->accepted.task, &package_action, 0xa3));
        memcpy(nodes[2].task_root, fixture->accepted.task_root, 32);
        uint8_t wire[256], root[32];
        size_t length = 0;
        ASSERT_EQ(zcl_work_map_serialize(nodes, 3, wire, sizeof(wire), &length), ZCL_WORK_MAP_OK);
        sha3_256(wire, length, root);
        ASSERT(vcs_object_put_addressed(workspace, root, wire, length));
        char hex[65];
        zcl_hex_encode(root, 32, hex);
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "workspace", workspace));
        ASSERT(json_push_kv_str(&input, "proof_datadir", dir));
        ASSERT(json_push_kv_str(&input, "map_root", hex));
        failures += test_bf_map_selected_action(&ndb, &input, &package_action, true);
        failures += test_bf_map_recorded_times(&ndb, &input, &package_action, true);
        failures += test_bf_map_retention(&ndb, workspace, &input, &package_action);
        json_free(&input);
        failures += test_bf_map_maximum(&ndb, workspace, dir, nodes,
            &fixture->accepted.task, &package_action);
        struct vcs_zcode_task_v1 expired = fixture->accepted.task;
        expired.expires_unix = 1;
        ASSERT(bf_map_populate_task(&ndb, workspace, &nodes[2], &expired, &package_action, 0xe1));
        ASSERT_EQ(zcl_work_map_serialize(nodes, 3, wire, sizeof(wire), &length), ZCL_WORK_MAP_OK);
        sha3_256(wire, length, root);
        ASSERT(vcs_object_put_addressed(workspace, root, wire, length));
        char expired_hex[65];
        zcl_hex_encode(root, 32, expired_hex);
        failures += test_bf_map_selection_refusals(workspace, dir, hex, expired_hex, &package_action);
        failures += test_bf_map_expired_page(&ndb, workspace, dir, expired_hex);
        PASS();
    } _test_next:;
    if (ndb.db) node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_bf_proof_materialization(void)
{
    int failures = 0;
    TEST("build_fabric: proof materialization stores evidence without trust promotion") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "proof_materialize"));
        ASSERT(vcs_object_store_init(dir));
        int64_t now = platform_time_wall_unix();
        static const uint8_t source[] = "proof-materialization-source";
        uint8_t source_root[32];
        sha3_256(source, sizeof(source) - 1u, source_root);
        struct test_accepted_work_fixture fixture;
        ASSERT(test_accepted_work_fixture_create(
            dir, source_root, now, 0x35, &fixture));

        struct db_build_job job;
        struct db_build_action action;
        bf_job(&job);
        bf_action(&action);
        zcl_hex_encode(source_root, 32, job.source_cas_sha3);
        zcl_hex_encode(fixture.accepted.task.toolchain_capsule_root, 32,
                       job.toolchain_sha3);
        zcl_hex_encode(source_root, 32, action.input_root_sha3);
        zcl_hex_encode(fixture.accepted.task_root, 32,
                       action.task_root_sha3);
        zcl_hex_encode(fixture.accepted.candidate_root, 32,
                       action.candidate_root_sha3);
        zcl_hex_encode(fixture.accepted.proof_policy_root, 32,
                       action.proof_policy_root_sha3);
        ASSERT(bf_canonicalize(&job, &action));
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);

        failures += test_bf_map_candidate_page(&ndb, dir, &fixture, &action);

        uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
        uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_task_serialize(
            &fixture.accepted.task, task_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_candidate_serialize(
            &fixture.accepted.candidate, candidate_wire),
            VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(
            &fixture.accepted.policy, policy_wire), VCS_ZCODE_DEV_OK);
        uint8_t misaddressed_authority[3][32];
        memset(misaddressed_authority[0], 0xf1, 32);
        memset(misaddressed_authority[1], 0xf2, 32);
        memset(misaddressed_authority[2], 0xf3, 32);
        ASSERT(vcs_object_put_addressed(
            dir, misaddressed_authority[0], task_wire, sizeof(task_wire)));
        ASSERT(vcs_object_put_addressed(
            dir, misaddressed_authority[1], candidate_wire,
            sizeof(candidate_wire)));
        ASSERT(vcs_object_put_addressed(
            dir, misaddressed_authority[2], policy_wire,
            sizeof(policy_wire)));
        for (size_t i = 0; i < 3; i++) {
            struct db_build_job bad_job = job;
            struct db_build_action bad_action = action;
            bad_action.sequence = (int64_t)i + 1;
            if (i == 0)
                zcl_hex_encode(misaddressed_authority[i], 32,
                               bad_action.task_root_sha3);
            else if (i == 1)
                zcl_hex_encode(misaddressed_authority[i], 32,
                               bad_action.candidate_root_sha3);
            else
                zcl_hex_encode(misaddressed_authority[i], 32,
                               bad_action.proof_policy_root_sha3);
            ASSERT(bf_canonicalize(&bad_job, &bad_action));
            ASSERT(build_fabric_plan(&ndb, &bad_job, &bad_action).ok);
            struct build_fabric_proof_evaluation rejected = {0};
            ASSERT(!build_fabric_proof_evaluate_readonly(
                &ndb, dir, bad_action.action_id, now, &rejected).ok);
        }

        struct db_build_worker worker;
        bf_worker(&worker);
        bf_worker_id_from_pubkey(fixture.signer_pubkey, worker.worker_id);
        zcl_hex_encode(fixture.signer_pubkey, 32, worker.signer_pubkey);
        worker.approved_at = now - 30;
        worker.last_seen_at = now - 30;
        ASSERT(db_build_worker_save(&ndb, &worker));

        struct vcs_zcode_work_receipt_v1 work = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .work_kind = VCS_ZCODE_WORK_BUILD,
            .status = VCS_ZCODE_WORK_PASS,
            .exit_status = 0,
            .started_unix = now - 20,
            .finished_unix = now - 10,
        };
        memcpy(work.task_root, fixture.accepted.task_root, 32);
        memcpy(work.candidate_root, fixture.accepted.candidate_root, 32);
        ASSERT(zcl_hex_decode_lower(action.action_id, work.action_root, 32));
        memcpy(work.input_root, source_root, 32);
        memcpy(work.proof_policy_root,
               fixture.accepted.proof_policy_root, 32);
        memcpy(work.toolchain_capsule_root,
               fixture.accepted.task.toolchain_capsule_root, 32);
        memset(work.output_root, 0xd1, 32);
        memset(work.lease_id, 0xd2, 32);
        memset(work.confinement_root, 0xd4, 32);
        struct vcs_build_execution_observation_v1 observation = {
            .schema_version = VCS_BUILD_EXECUTION_OBSERVATION_VERSION,
            .flags = VCS_BUILD_OBS_REQUIRED_FLAGS,
            .exit_status = 0,
            .cpu_seconds_limit = 120,
            .memory_bytes_limit = UINT64_C(2048) * 1024u * 1024u,
            .process_limit = 16,
            .file_limit = 64,
            .file_bytes_limit = UINT64_C(256) * 1024u * 1024u,
            .output_bytes_limit = UINT64_C(256) * 1024u * 1024u,
            .wall_millis_limit = 120000,
        };
        memcpy(observation.action_root, work.action_root, 32);
        memcpy(observation.action_input_root, work.input_root, 32);
        memset(observation.observed_input_bytes_root, 0xc1, 32);
        memcpy(observation.artifact_root, work.output_root, 32);
        memset(observation.output_bytes_root, 0xc2, 32);
        memcpy(observation.toolchain_root,
               work.toolchain_capsule_root, 32);
        ASSERT(zcl_hex_decode_lower(
            action.flags_sha3, observation.flags_root, 32));
        ASSERT(zcl_hex_decode_lower(
            action.environment_sha3, observation.environment_root, 32));
        vcs_build_execution_read_set_root(
            observation.action_input_root,
            observation.observed_input_bytes_root,
            observation.toolchain_root,
            observation.declared_reads_root);
        memcpy(observation.observed_reads_root,
               observation.declared_reads_root, 32);
        vcs_build_execution_declared_write_set_root(
            action.declared_outputs, observation.declared_writes_root);
        vcs_build_execution_observed_write_set_root(
            action.declared_outputs, observation.output_bytes_root,
            observation.observed_writes_root);
        ASSERT(vcs_build_execution_observation_v1_root(
            &observation, work.evidence_root));
        uint8_t work_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        uint8_t work_root[32];
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &work, fixture.signer_secret, fixture.signer_pubkey),
            VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
            &fixture.accepted.task, &fixture.accepted.candidate,
            &work, now), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&work, work_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_id(&work, work_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(
            dir, work_root, work_wire, sizeof(work_wire)));

        struct db_build_receipt row = {0};
        zcl_hex_encode(work_root, 32, row.receipt_id);
        (void)snprintf(row.action_id, sizeof(row.action_id), "%s",
                       action.action_id);
        (void)snprintf(row.job_id, sizeof(row.job_id), "%s", job.job_id);
        (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s",
                       worker.worker_id);
        zcl_hex_encode(work.lease_id, 32, row.lease_id);
        (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s",
                       action.action_id);
        zcl_hex_encode(work.output_root, 32, row.output_sha3);
        (void)snprintf(row.work_receipt_sha3,
                       sizeof(row.work_receipt_sha3), "%s", row.receipt_id);
        zcl_hex_encode(work.signature, 64, row.signature);
        zcl_hex_encode(work.evidence_root, 32, row.observation_sha3);
        (void)snprintf(row.confinement, sizeof(row.confinement),
                       "test=canonical-proof-materialization");
        (void)snprintf(row.trust_state, sizeof(row.trust_state),
                       "REMOTE_OBSERVED");
        row.created_at = work.finished_unix;
        ASSERT(db_build_receipt_save(&ndb, &row));

        int db_changes = sqlite3_total_changes(ndb.db);
        struct build_fabric_proof_evaluation readonly = {0};
        struct zcl_result missing_observation = build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &readonly);
        ASSERT(!missing_observation.ok);
        ASSERT_STR_EQ(missing_observation.message, "physical observation is absent from CAS");
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_EQ(readonly.valid_receipts, 0);
        ASSERT(readonly.proof_set_root_sha3[0] == '\0');

        uint8_t observation_wire[
            VCS_BUILD_EXECUTION_OBSERVATION_WIRE_BYTES];
        ASSERT(vcs_build_execution_observation_v1_serialize(
            &observation, observation_wire));
        observation_wire[16] ^= 1u;
        ASSERT(vcs_object_put_addressed(
            dir, work.evidence_root, observation_wire,
            sizeof(observation_wire)));
        memset(&readonly, 0, sizeof(readonly));
        struct zcl_result corrupt_observation = build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &readonly);
        ASSERT(!corrupt_observation.ok);
        ASSERT_STR_EQ(corrupt_observation.message, "physical observation is malformed or poisoned");
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_EQ(readonly.valid_receipts, 0);
        ASSERT(readonly.proof_set_root_sha3[0] == '\0');

        ASSERT(vcs_build_execution_observation_v1_serialize(
            &observation, observation_wire));
        bool repaired = false;
        ASSERT(vcs_object_put_addressed_repair(
            dir, work.evidence_root, observation_wire,
            sizeof(observation_wire), &repaired));
        ASSERT(repaired);
        struct build_fabric_receipt_facts facts = {0};
        ASSERT(build_fabric_receipt_facts(dir, &action, &job, &row,
            work_wire, sizeof(work_wire), now, &facts).ok);
        ASSERT(facts.eligible);
        ASSERT(memcmp(facts.receipt_root, work_root, 32) == 0);
        struct db_build_action wrong = action;
        wrong.input_root_sha3[0] = wrong.input_root_sha3[0] == '0' ? '1' : '0';
        ASSERT(!build_fabric_receipt_facts(dir, &wrong, &job, &row,
            work_wire, sizeof(work_wire), now, &facts).ok);
        ASSERT(!facts.eligible);
        struct db_build_receipt wrong_row = row;
        wrong_row.lease_id[0] = wrong_row.lease_id[0] == '0' ? '1' : '0';
        ASSERT(!build_fabric_receipt_facts(dir, &action, &job, &wrong_row,
            work_wire, sizeof(work_wire), now, &facts).ok);
        ASSERT(!facts.eligible);
        uint8_t misaddressed_receipt_root[32];
        memset(misaddressed_receipt_root, 0xf4, 32);
        ASSERT(vcs_object_put_addressed(
            dir, misaddressed_receipt_root, work_wire,
            sizeof(work_wire)));
        zcl_hex_encode(misaddressed_receipt_root, 32,
                       row.work_receipt_sha3);
        ASSERT(db_build_receipt_save(&ndb, &row));
        db_changes = sqlite3_total_changes(ndb.db);
        memset(&readonly, 0, sizeof(readonly));
        struct zcl_result corrupt_read = build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &readonly);
        ASSERT(!corrupt_read.ok);
        ASSERT_STR_EQ(corrupt_read.message, "proof receipt CAS object is corrupt");
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_EQ(readonly.valid_receipts, 0);
        ASSERT(readonly.proof_set_root_sha3[0] == '\0');
        struct build_fabric_proof_evaluation refused_materialization = {0};
        struct zcl_result corrupt_materialization = build_fabric_proof_materialize(
            &ndb, dir, action.action_id, now,
            &refused_materialization);
        ASSERT(!corrupt_materialization.ok);
        ASSERT_STR_EQ(corrupt_materialization.message, "proof receipt CAS object is corrupt");
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_EQ(refused_materialization.valid_receipts, 0);
        ASSERT(refused_materialization.proof_set_root_sha3[0] == '\0');
        (void)snprintf(row.work_receipt_sha3,
                       sizeof(row.work_receipt_sha3), "%s",
                       row.receipt_id);
        ASSERT(db_build_receipt_save(&ndb, &row));
        db_changes = sqlite3_total_changes(ndb.db);
        memset(&readonly, 0, sizeof(readonly));
        ASSERT(build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &readonly).ok);
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_EQ(readonly.valid_receipts, 1);
        ASSERT_EQ(readonly.compile_receipts, 1);
        ASSERT(strlen(readonly.proof_set_root_sha3) == 64);
        ASSERT_EQ(readonly.proof_receipt_count, 1);
        ASSERT(memcmp(readonly.proof_receipt_roots[0], work_root, 32) == 0);
        struct build_fabric_proof_evaluation mapped = {0};
        ASSERT(zcl_native_work_map_evaluate(&ndb, dir, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3,
            action.action_id, now, &mapped).ok);
        ASSERT_EQ(mapped.valid_receipts, readonly.valid_receipts);
        ASSERT_STR_EQ(mapped.proof_set_root_sha3, readonly.proof_set_root_sha3);
        memset(&mapped, 0xa5, sizeof(mapped));
        ASSERT(!zcl_native_work_map_evaluate(&ndb, dir, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3,
            action.action_id, -1, &mapped).ok);
        struct build_fabric_proof_evaluation empty_map_facts = {0};
        ASSERT(memcmp(&mapped, &empty_map_facts, sizeof(mapped)) == 0);
        const char *wrong_map_root =
            "abababababababababababababababababababababababababababababababab";
        ASSERT(!zcl_native_work_map_evaluate(&ndb, dir, wrong_map_root,
            action.candidate_root_sha3, action.proof_policy_root_sha3,
            action.action_id, now, &mapped).ok);
        ASSERT_EQ(mapped.valid_receipts, 0);
        ASSERT(mapped.proof_set_root_sha3[0] == '\0');
        ASSERT(!zcl_native_work_map_evaluate(&ndb, dir, action.task_root_sha3,
            wrong_map_root, action.proof_policy_root_sha3,
            action.action_id, now, &mapped).ok);
        ASSERT(!zcl_native_work_map_evaluate(&ndb, dir, action.task_root_sha3,
            action.candidate_root_sha3, wrong_map_root,
            action.action_id, now, &mapped).ok);
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        uint8_t proof_root[32];
        ASSERT(zcl_hex_decode_lower(
            readonly.proof_set_root_sha3, proof_root, 32));
        ASSERT(!vcs_object_has(dir, proof_root));
        struct db_build_receipt observed;
        ASSERT(db_build_receipt_find(&ndb, row.receipt_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "REMOTE_OBSERVED");

        struct db_build_worker alias_worker = worker;
        uint8_t alias_pubkey[32];
        memset(alias_pubkey, 0xa7, sizeof(alias_pubkey));
        bf_worker_id_from_pubkey(alias_pubkey, alias_worker.worker_id);
        zcl_hex_encode(alias_pubkey, sizeof(alias_pubkey),
                       alias_worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &alias_worker));
        (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s",
                       alias_worker.worker_id);
        ASSERT(db_build_receipt_save(&ndb, &row));
        struct build_fabric_proof_evaluation corrupted_projection = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &corrupted_projection).ok);
        ASSERT_EQ(corrupted_projection.valid_receipts, 0);
        (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s",
                       worker.worker_id);
        ASSERT(db_build_receipt_save(&ndb, &row));
        db_changes = sqlite3_total_changes(ndb.db);

        struct build_fabric_proof_evaluation materialized = {0};
        ASSERT(build_fabric_proof_materialize(
            &ndb, dir, action.action_id, now, &materialized).ok);
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_STR_EQ(materialized.proof_set_root_sha3,
                      readonly.proof_set_root_sha3);
        ASSERT(vcs_object_has(dir, proof_root));
        uint8_t *stored = NULL;
        size_t stored_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
            dir, proof_root, &stored, &stored_len), 0);
        uint8_t stored_roots[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
        size_t stored_count = 0;
        ASSERT_EQ(vcs_zcode_proof_set_parse(
            stored, stored_len, stored_roots,
            VCS_ZCODE_PROOF_SET_MAX_RECEIPTS, &stored_count),
            VCS_ZCODE_DEV_OK);
        ASSERT_EQ(stored_count, 1);
        ASSERT(memcmp(stored_roots[0], work_root, 32) == 0);
        ASSERT_EQ(materialized.proof_receipt_count, stored_count);
        ASSERT(memcmp(materialized.proof_receipt_roots[0], stored_roots[0], 32) == 0);
        ASSERT(db_build_receipt_find(&ndb, row.receipt_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "REMOTE_OBSERVED");

        struct build_fabric_proof_evaluation repeated = {0};
        ASSERT(build_fabric_proof_materialize(
            &ndb, dir, action.action_id, now, &repeated).ok);
        ASSERT_EQ(sqlite3_total_changes(ndb.db), db_changes);
        ASSERT_STR_EQ(repeated.proof_set_root_sha3,
                      materialized.proof_set_root_sha3);
        uint8_t *stored_again = NULL;
        size_t stored_again_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
            dir, proof_root, &stored_again, &stored_again_len), 0);
        ASSERT_EQ(stored_again_len, stored_len);
        ASSERT(memcmp(stored_again, stored, stored_len) == 0);
        free(stored_again);
        free(stored);
        ASSERT(db_build_receipt_find(&ndb, row.receipt_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "REMOTE_OBSERVED");

        for (unsigned scenario = 0; scenario < BF_CONFLICT_CASE_COUNT;
             scenario++)
            failures += test_bf_proof_conflict_case(
                &ndb, dir, now, &fixture, &job, &action, &work,
                &observation, &row, (enum bf_conflict_case)scenario);
        for (unsigned scenario = 0; scenario < 4; scenario++)
            failures += test_bf_package_proof_conflicts(
                &ndb, dir, now, &fixture, &job, &action, &work, &row, scenario);
        failures += test_bf_package_approved_quorum(
            &ndb, dir, now, &fixture, &job, &action, &work, &row);
        db_changes = sqlite3_total_changes(ndb.db);

        struct build_fabric_proof_evaluation authoritative = {0};
        ASSERT(build_fabric_proof_evaluate(
            &ndb, dir, action.action_id, now, &authoritative).ok);
        ASSERT(sqlite3_total_changes(ndb.db) > db_changes);
        ASSERT_STR_EQ(authoritative.proof_set_root_sha3,
                      materialized.proof_set_root_sha3);
        ASSERT(db_build_receipt_find(&ndb, row.receipt_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "QUORUM_MATCHED");

        failures += test_bf_map_qualified(dir, &fixture, &job, &action,
            &worker, &work, &row);
        struct db_build_receipt filler = row;
        filler.work_receipt_sha3[0] = '\0';
        filler.created_at = now + 1;
        for (size_t i = 0; i < VCS_ZCODE_PROOF_SET_MAX_RECEIPTS; i++) {
            uint8_t filler_root[32];
            sha3_256((const uint8_t *)&i, sizeof(i), filler_root);
            zcl_hex_encode(filler_root, sizeof(filler_root), filler.receipt_id);
            if (strcmp(filler.receipt_id, row.receipt_id) == 0)
                continue;
            ASSERT(db_build_receipt_save(&ndb, &filler));
            if (i + 2u == VCS_ZCODE_PROOF_SET_MAX_RECEIPTS) {
                struct build_fabric_proof_evaluation bounded = {0};
                ASSERT(build_fabric_proof_evaluate_readonly(
                    &ndb, dir, action.action_id, now, &bounded).ok);
                ASSERT_EQ(bounded.valid_receipts, 1);
            }
        }
        struct build_fabric_proof_evaluation truncated = {0};
        ASSERT(!build_fabric_proof_evaluate_readonly(
            &ndb, dir, action.action_id, now, &truncated).ok);
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_subordinate_work_admission(void)
{
    int failures = 0;
    TEST("build worker defers before lease claim on every blockchain pressure fact") {
        struct subordinate_work_facts facts = {
            .running = true,
            .sync_at_tip = true,
            .disk_clear = true,
            .memory_clear = true,
            .db_long_operation_clear = true,
            .persistence_ready = true,
            .db_open = true,
            .db_transaction_clear = true,
            .db_turbo_clear = true,
            .db_pending_blocks_clear = true,
        };
        ASSERT(subordinate_work_admission_decide(&facts) ==
               SUBORDINATE_WORK_ADMIT);
#define BF_REFUSES(member_, reason_) do {                                  \
        facts.member_ = false;                                             \
        ASSERT(subordinate_work_admission_decide(&facts) == (reason_));     \
        ASSERT(strcmp(subordinate_work_refusal_token(reason_), "admit") != \
               0);                                                         \
        facts.member_ = true;                                              \
    } while (0)
        BF_REFUSES(running, SUBORDINATE_WORK_STOPPING);
        BF_REFUSES(sync_at_tip, SUBORDINATE_WORK_SYNC_NOT_AT_TIP);
        BF_REFUSES(disk_clear, SUBORDINATE_WORK_DISK_PRESSURE);
        BF_REFUSES(memory_clear, SUBORDINATE_WORK_MEMORY_PRESSURE);
        BF_REFUSES(db_long_operation_clear,
                   SUBORDINATE_WORK_DB_LONG_OPERATION);
        BF_REFUSES(persistence_ready,
                   SUBORDINATE_WORK_PERSISTENCE_UNAVAILABLE);
        BF_REFUSES(db_open, SUBORDINATE_WORK_DB_CLOSED);
        BF_REFUSES(db_transaction_clear, SUBORDINATE_WORK_DB_TRANSACTION);
        BF_REFUSES(db_turbo_clear, SUBORDINATE_WORK_DB_TURBO);
        BF_REFUSES(db_pending_blocks_clear,
                   SUBORDINATE_WORK_DB_PENDING_BLOCKS);
#undef BF_REFUSES
        ASSERT(subordinate_work_admission_decide(NULL) ==
               SUBORDINATE_WORK_NOT_OBSERVED);
        PASS();
    } _test_next:;
    return failures;
}

struct bf_reported_admission {
    char admission[64];
    int64_t deferrals;
    int64_t dispatches;
};

/* Read the standing worker status the way an operator does: through the
 * diagnostics dump, not by reaching into the runtime's statics. */
static bool bf_report(struct bf_reported_admission *out)
{
    struct json_value state;
    json_init(&state);
    memset(out, 0, sizeof(*out));
    bool ok = build_fabric_dump_state_json(&state, NULL);
    if (ok) {
        const char *token = json_get_str(json_get(&state, "worker_admission"));
        ok = token && token[0] &&
             (size_t)snprintf(out->admission, sizeof(out->admission), "%s",
                              token) < sizeof(out->admission);
        out->deferrals =
            json_get_int(json_get(&state, "worker_resource_deferrals"));
        out->dispatches =
            json_get_int(json_get(&state, "worker_dispatches"));
    }
    json_free(&state);
    return ok;
}

/* The worker's refusal and recovery path, driven through the same admission
 * function the loop runs: asserts what a running worker PUBLISHES, not what
 * the decide() predicate returns. Advance of queued work without duplicate
 * execution needs the real claim/lease/execute machinery and a running loop,
 * and is not covered here. */
static int test_bf_worker_admission_step(void)
{
    int failures = 0;
    TEST("build_fabric: a declining worker reports why, tracks the condition, and refuses again") {
        char dir[512], path[640];
        struct node_db ndb;
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "admit"));
        struct bf_reported_admission before, after;
        enum subordinate_work_refusal got;

        /* (A) A worker denied by sync reports sync_not_at_tip and executes
         * nothing (the default SYNC_IDLE is not AT_TIP and decide() tests
         * sync second, so it is the sync refusal). */
        ASSERT(sync_get_state() != SYNC_AT_TIP);
        ASSERT(bf_report(&before));
        got = build_fabric_worker_admission_step_for_test(true, true, &ndb);
        ASSERT(bf_report(&after));
        ASSERT_STR_EQ(after.admission, subordinate_work_refusal_token(
                          SUBORDINATE_WORK_SYNC_NOT_AT_TIP));
        ASSERT(got == SUBORDINATE_WORK_SYNC_NOT_AT_TIP);
        ASSERT_EQ(after.deferrals, before.deferrals + 1);
        ASSERT_EQ(after.dispatches, before.dispatches);

        /* (C) A refusal repeated many times keeps counting and never blanks
         * the standing field (log cadence is proven in test_log_throttle.c). */
        for (int i = 0; i < 8; i++)
            ASSERT(build_fabric_worker_admission_step_for_test(
                       true, true, &ndb) == SUBORDINATE_WORK_SYNC_NOT_AT_TIP);
        ASSERT(bf_report(&after));
        ASSERT_STR_EQ(after.admission, subordinate_work_refusal_token(
                          SUBORDINATE_WORK_SYNC_NOT_AT_TIP));
        ASSERT_EQ(after.deferrals, before.deferrals + 9);
        ASSERT_EQ(after.dispatches, before.dispatches);

        /* (B) The reported reason follows the real condition. Walk the sync
         * FSM along its legal edges to AT_TIP; with a real open database and
         * its durable writer ready, the same call now admits. */
        ASSERT(sync_set_state(SYNC_HEADERS_DOWNLOAD, "bf admission test"));
        ASSERT(sync_set_state(SYNC_AT_TIP, "bf admission test"));
        got = build_fabric_worker_admission_step_for_test(true, true, &ndb);
        ASSERT(bf_report(&after));
        ASSERT_STR_EQ(after.admission,
                      subordinate_work_refusal_token(SUBORDINATE_WORK_ADMIT));
        ASSERT(got == SUBORDINATE_WORK_ADMIT);

        /* (B, a different condition) A refusal names the fact that actually
         * failed instead of reusing the previous reason. */
        got = build_fabric_worker_admission_step_for_test(true, false, &ndb);
        ASSERT(bf_report(&after));
        ASSERT_STR_EQ(after.admission, subordinate_work_refusal_token(
                          SUBORDINATE_WORK_PERSISTENCE_UNAVAILABLE));
        ASSERT(got == SUBORDINATE_WORK_PERSISTENCE_UNAVAILABLE);

        /* (E) After an admitting period, a later refusal is visible again —
         * the status is live, not a one-shot latch. */
        ASSERT(build_fabric_worker_admission_step_for_test(true, true, &ndb) ==
               SUBORDINATE_WORK_ADMIT);
        ASSERT(sync_set_state(SYNC_HEADERS_DOWNLOAD, "bf admission test"));
        got = build_fabric_worker_admission_step_for_test(true, true, &ndb);
        ASSERT(bf_report(&after));
        ASSERT_STR_EQ(after.admission, subordinate_work_refusal_token(
                          SUBORDINATE_WORK_SYNC_NOT_AT_TIP));
        ASSERT(got == SUBORDINATE_WORK_SYNC_NOT_AT_TIP);

        /* A stopping worker refuses ahead of every other fact. */
        ASSERT(build_fabric_worker_admission_step_for_test(false, true, &ndb) ==
               SUBORDINATE_WORK_STOPPING);

        (void)sync_set_state(SYNC_IDLE, "bf admission test cleanup");
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int bf_candidate_query_deny(void *context, int operation,
                                    const char *first, const char *second,
                                    const char *database, const char *trigger)
{
    (void)context; (void)second; (void)database; (void)trigger;
    return operation == SQLITE_READ && first &&
           strcmp(first, "build_actions") == 0 ? SQLITE_DENY : SQLITE_OK;
}

static int bf_deny_commit(void *context, int operation, const char *first,
                          const char *second, const char *database, const char *trigger)
{
    (void)context; (void)second; (void)database; (void)trigger;
    return operation == SQLITE_TRANSACTION && first &&
           strcmp(first, "COMMIT") == 0 ? SQLITE_DENY : SQLITE_OK;
}

static int test_bf_lease_db_failures(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256] = {0}, path[320], action_id[65];
    TEST("build_fabric: claim and recovery surface scan, write and job save errors") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "lease-errors"));
        ASSERT(bf_prepare_renewal_race(&ndb, action_id, true));
        struct db_build_worker worker;
        bf_worker(&worker);
        struct db_build_action action;
        size_t recovered;
        bool claimed;
        const char *faults[] = {
            "CREATE TEMP TRIGGER fail BEFORE UPDATE ON build_actions "
            "BEGIN SELECT RAISE(ABORT,'action fault'); END",
            "CREATE TEMP TRIGGER fail BEFORE UPDATE ON build_jobs "
            "BEGIN SELECT RAISE(ABORT,'job fault'); END"
        };
        for (int phase = 0; phase < 2; phase++) {
            for (int i = 0; i < 4; i++) {
                if (i == 0 || i == 3) {
                    ASSERT_EQ(sqlite3_set_authorizer(ndb.db,
                        i == 0 ? bf_candidate_query_deny : bf_deny_commit, NULL), SQLITE_OK);
                } else {
                    ASSERT(node_db_exec(&ndb, faults[i - 1]));
                }
                if (phase == 0) {
                    ASSERT(!build_fabric_recover_expired(&ndb, 131, &recovered).ok);
                    ASSERT_EQ(recovered, 0);
                } else {
                    ASSERT(!build_fabric_claim(&ndb, worker.worker_id, id_d, 132,
                                               10, &action, &claimed).ok);
                    ASSERT(!claimed);
                }
                ASSERT_EQ(sqlite3_set_authorizer(ndb.db, NULL, NULL), SQLITE_OK);
                ASSERT(node_db_exec(&ndb, "DROP TRIGGER IF EXISTS temp.fail"));
                ASSERT(sqlite3_get_autocommit(ndb.db));
                ASSERT(db_build_action_find(&ndb, action_id, &action));
                ASSERT_STR_EQ(action.state, phase == 0 ? "RUNNING" : "QUEUED");
                ASSERT_EQ(action.attempt_count, 1);
            }
            if (phase == 0) {
                ASSERT(build_fabric_recover_expired(&ndb, 131, &recovered).ok);
                ASSERT_EQ(recovered, 1);
            }
        }
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, id_d, 132,
                                  10, &action, &claimed).ok && claimed);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int bf_candidate_query_interrupt(void *context)
{
    (void)context;
    return 1;
}

/* The register call's worker half is paths only: the identity load and its
 * toolchain capture run on the worker thread. The thread itself cannot run
 * in a test binary, so this drives the register's synchronous half and the
 * thread's enroll step through the same functions the production path calls. */
static bool bf_dump_worker_ready(void)
{
    struct json_value state;
    json_init(&state);
    bool ready = build_fabric_dump_state_json(&state, NULL) &&
                 json_get_bool(json_get(&state, "worker_ready"));
    json_free(&state);
    return ready;
}

static int test_bf_worker_enroll_off_boot_thread(void)
{
    int failures = 0;
    TEST("build_fabric: register defers the toolchain capture to the worker's enroll step") {
        char dir[512], path[640], blocked[700];
        struct node_db ndb;
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "enroll"));
        uint64_t fresh = 0, hits = 0;
        vcs_toolchain_capsule_v1_cache_reset_for_test();

        /* (A) The synchronous half runs no capture and publishes no identity;
         * every reader sees a worker that is not enrolled yet. */
        ASSERT(build_fabric_runtime_prepare_worker_for_test(dir).ok);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh, &hits);
        ASSERT_EQ(fresh, 0u);
        ASSERT_EQ(hits, 0u);
        ASSERT(!build_fabric_runtime_worker_ready());
        ASSERT(!bf_dump_worker_ready());
        ASSERT(build_fabric_runtime_local_worker_id_for_test() == NULL);

        /* (B) The worker thread's step captures, enrolls and only then marks
         * ready; the identity is the one the synchronous load produces. */
        ASSERT(build_fabric_runtime_enroll_step_for_test(&ndb).ok);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh, &hits);
        ASSERT(fresh + hits >= 1u);
        ASSERT(build_fabric_runtime_worker_ready());
        ASSERT(bf_dump_worker_ready());
        struct db_build_worker expected;
        uint8_t secret[32], pubkey[32];
        ASSERT(build_fabric_worker_identity_load(dir, &expected, secret,
                                                 pubkey).ok);
        ASSERT_STR_EQ(build_fabric_runtime_local_worker_id_for_test(),
                      expected.worker_id);

        /* (C) A failed enroll leaves the worker disabled and not ready. */
        (void)snprintf(blocked, sizeof(blocked), "%s/not_a_dir", dir);
        FILE *f = fopen(blocked, "w");
        ASSERT(f != NULL);
        ASSERT(fclose(f) == 0);
        (void)snprintf(blocked, sizeof(blocked), "%s/not_a_dir/data", dir);
        ASSERT(build_fabric_runtime_prepare_worker_for_test(blocked).ok);
        ASSERT(build_fabric_runtime_worker_enabled_for_test());
        ASSERT(!build_fabric_runtime_enroll_step_for_test(&ndb).ok);
        ASSERT(!build_fabric_runtime_worker_ready());
        ASSERT(!build_fabric_runtime_worker_enabled_for_test());
        ASSERT(!bf_dump_worker_ready());
        node_db_close(&ndb);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_candidate_query_errors(void)
{
    int failures = 0;
    TEST("build_fabric: unavailable candidate actions are not an empty list") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "candidate_query_errors"));
        struct db_build_action actions[2];
        ASSERT_EQ(db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 2), 0);
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, bf_candidate_query_deny,
                                         NULL), SQLITE_OK);
        int denied = db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 2);
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, NULL, NULL), SQLITE_OK);
        sqlite3_progress_handler(ndb.db, 1, bf_candidate_query_interrupt, NULL);
        int interrupted = db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 2);
        sqlite3_progress_handler(ndb.db, 0, NULL, NULL);
        int restored = db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 2);
        node_db_close(&ndb);
        test_rm_rf(dir);
        ASSERT(denied < 0);
        ASSERT(interrupted < 0);
        ASSERT_EQ(restored, 0);
        PASS();
    } _test_next:;
    return failures;
}

struct bf_query_interrupt {
    sqlite3 *db;
    unsigned rows;
};

static int bf_candidate_row_interrupt(unsigned event, void *context,
                                      void *statement, void *unused)
{
    (void)statement; (void)unused;
    struct bf_query_interrupt *probe = context;
    if (event == SQLITE_TRACE_ROW) {
        probe->rows++;
        sqlite3_interrupt(probe->db);
    }
    return 0;
}

static int test_bf_candidate_query_partial(void)
{
    int failures = 0;
    TEST("build_fabric: interrupted candidate query cannot return partial success") {
        struct node_db ndb;
        char dir[256], path[320];
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "candidate_query_partial"));
        struct db_build_job job;
        bf_job(&job);
        ASSERT(db_build_job_save(&ndb, &job));
        struct db_build_action action;
        bf_action(&action);
        (void)snprintf(action.task_root_sha3, sizeof(action.task_root_sha3),
                       "%s", id_a);
        (void)snprintf(action.candidate_root_sha3,
                       sizeof(action.candidate_root_sha3), "%s", id_b);
        (void)snprintf(action.proof_policy_root_sha3,
                       sizeof(action.proof_policy_root_sha3), "%s", id_c);
        ASSERT(db_build_action_save(&ndb, &action));
        (void)snprintf(action.action_id, sizeof(action.action_id), "%s", id_d);
        action.sequence++;
        ASSERT(db_build_action_save(&ndb, &action));
        struct db_build_action actions[3];
        ASSERT_EQ(db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 3), 2);
        char candidate[BUILD_FABRIC_ID_HEX + 1];
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, "", candidate), 1);
        ASSERT_STR_EQ(candidate, id_b);
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, candidate, candidate), 0);
        ASSERT(candidate[0] == '\0');
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, id_b, candidate), 0);
        ASSERT(candidate[0] == '\0');
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_d, "", candidate), 0);
        ASSERT_EQ(db_build_task_candidate_next(NULL, id_a, "", candidate), -1);
        ASSERT(candidate[0] == '\0');
        struct bf_query_interrupt probe = {.db = ndb.db};
        ASSERT_EQ(sqlite3_trace_v2(ndb.db, SQLITE_TRACE_ROW,
                                   bf_candidate_row_interrupt, &probe), SQLITE_OK);
        int interrupted = db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 3);
        ASSERT_EQ(sqlite3_trace_v2(ndb.db, 0, NULL, NULL), SQLITE_OK);
        int restored = db_build_candidate_actions(
            &ndb, id_a, id_b, id_c, actions, 3);
        struct bf_query_interrupt cursor_probe = {.db = ndb.db};
        ASSERT_EQ(sqlite3_trace_v2(ndb.db, SQLITE_TRACE_ROW,
            bf_candidate_row_interrupt, &cursor_probe), SQLITE_OK);
        int cursor_interrupted = db_build_task_candidate_next(&ndb, id_a, "", candidate);
        ASSERT_EQ(sqlite3_trace_v2(ndb.db, 0, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(cursor_interrupted, -1);
        ASSERT_EQ(cursor_probe.rows, 1);
        ASSERT(candidate[0] == '\0');
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, bf_candidate_query_deny, NULL), SQLITE_OK);
        int cursor_denied = db_build_task_candidate_next(&ndb, id_a, "", candidate);
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT_EQ(cursor_denied, -1);
        ASSERT(candidate[0] == '\0');
        (void)snprintf(action.candidate_root_sha3,
            sizeof(action.candidate_root_sha3), "%s", id_c);
        memset(action.action_id, 'e', BUILD_FABRIC_ID_HEX);
        action.action_id[BUILD_FABRIC_ID_HEX] = '\0';
        action.sequence++;
        ASSERT(db_build_action_save(&ndb, &action));
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, "", candidate), 1);
        ASSERT_STR_EQ(candidate, id_b);
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, candidate, candidate), 1);
        ASSERT_STR_EQ(candidate, id_c);
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, candidate, candidate), 0);
        /* Deliberately corrupt an isolated projection with a TEXT value whose
         * SQLite character length hides bytes after an embedded NUL. */
        char malformed_candidate[66];
        memcpy(malformed_candidate, id_b, 64);
        malformed_candidate[64] = '\0';
        malformed_candidate[65] = 'x';
        sqlite3_stmt *corrupt = NULL;
        ASSERT_EQ(sqlite3_prepare_v2(ndb.db,
            "UPDATE build_actions SET candidate_root_sha3=?", -1, &corrupt, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_text(corrupt, 1, malformed_candidate,
            sizeof(malformed_candidate), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(corrupt), SQLITE_DONE);
        ASSERT_EQ(sqlite3_finalize(corrupt), SQLITE_OK);
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, "", candidate), -1);
        ASSERT(candidate[0] == '\0');
        ASSERT_EQ(sqlite3_prepare_v2(ndb.db,
            "UPDATE build_actions SET candidate_root_sha3=?", -1, &corrupt, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(corrupt, 1, id_b, 64, SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(corrupt), SQLITE_DONE);
        ASSERT_EQ(sqlite3_finalize(corrupt), SQLITE_OK);
        ASSERT_EQ(db_build_task_candidate_next(&ndb, id_a, "", candidate), -1);
        ASSERT(candidate[0] == '\0');
        node_db_close(&ndb);
        test_rm_rf(dir);
        ASSERT_EQ(probe.rows, 1);
        ASSERT(interrupted < 0);
        ASSERT_EQ(restored, 2);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bf_input_closure_root(void)
{
    int failures = 0;
    TEST("action input closure binds every required input class") {
        struct vcs_build_input_closure_v1 closure = {0};
        uint8_t *roots[] = {
            closure.positive_sha3, closure.negative_sha3,
            closure.generated_sha3, closure.build_graph_sha3,
            closure.harness_sha3, closure.policy_sha3,
        };
        uint8_t baseline[32], changed[32];
        ASSERT(!vcs_build_input_closure_v1_root(&closure, baseline));
        for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
            roots[i][0] = (uint8_t)(i + 1);
        ASSERT(vcs_build_input_closure_v1_root(&closure, baseline));
        ASSERT(vcs_build_input_closure_v1_root(&closure, changed));
        ASSERT(memcmp(baseline, changed, sizeof(baseline)) == 0);
        for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
            roots[i][1] = 1;
            ASSERT(vcs_build_input_closure_v1_root(&closure, changed));
            ASSERT(memcmp(baseline, changed, sizeof(baseline)) != 0);
            roots[i][1] = 0;
            roots[i][0] = 0;
            ASSERT(!vcs_build_input_closure_v1_root(&closure, changed));
            roots[i][0] = (uint8_t)(i + 1);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool bf_review_fixture_tree(const char *dir, uint8_t root[32])
{
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/engine", dir) <= 0 || mkdir(path, 0700) != 0) return false;
    if (snprintf(path, sizeof(path), "%s/engine/entry", dir) <= 0 || mkdir(path, 0700) != 0) return false;
    if (snprintf(path, sizeof(path), "%s/engine/entry/main.c", dir) <= 0) return false;
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    static const char source[] = "int main(void) { return 0; }\n";
    bool ok = fwrite(source, 1, sizeof(source) - 1, file) == sizeof(source) - 1;
    ok = fclose(file) == 0 && ok;
    return ok && vcs_tree_capture_path(dir, root) == VCS_OK;
}

static const uint8_t bf_review_goal[] =
    "Verify the package source and its signed build evidence.";

static bool bf_review_fixture_goal(const char *dir,
    struct test_accepted_work_fixture *fixture)
{
    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    sha3_256(bf_review_goal, sizeof(bf_review_goal) - 1,
             fixture->accepted.task.goal_root);
    if (!vcs_object_put_addressed(dir, fixture->accepted.task.goal_root,
                                  bf_review_goal, sizeof(bf_review_goal) - 1) ||
        vcs_zcode_task_serialize(&fixture->accepted.task, task_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(&fixture->accepted.task, fixture->accepted.task_root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, fixture->accepted.task_root, task_wire, sizeof(task_wire)))
        return false;
    memcpy(fixture->accepted.candidate.task_root, fixture->accepted.task_root, 32);
    return vcs_zcode_candidate_serialize(&fixture->accepted.candidate, candidate_wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(&fixture->accepted.candidate, fixture->accepted.candidate_root) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(dir, fixture->accepted.candidate_root, candidate_wire, sizeof(candidate_wire));
}

static int test_bf_review_closure_roundtrip(void)
{
    int failures = 0;
    char issuer[512] = "", receiver[512] = "", dbdir[256] = "", dbpath[320];
    struct node_db ndb = {0};
    uint8_t *closure = NULL, *package_wire = NULL;
    size_t closure_len = 0, package_len = 0;
    TEST("build_fabric: package review closure verifies in independent recipient") {
        test_make_tmpdir(issuer, sizeof(issuer), "bf-review", "issuer");
        test_make_tmpdir(receiver, sizeof(receiver), "bf-review", "recipient");
        ASSERT(issuer[0] && receiver[0]);
        uint8_t source[32], receiver_source[32];
        ASSERT(bf_review_fixture_tree(issuer, source));
        ASSERT(bf_review_fixture_tree(receiver, receiver_source));
        ASSERT(memcmp(source, receiver_source, 32) == 0);
        int64_t now = platform_time_wall_unix();
        struct test_accepted_work_fixture fixture, recipient;
        ASSERT(test_accepted_work_fixture_create(issuer, source, now, 0x35, &fixture));
        ASSERT(test_accepted_work_fixture_create(receiver, receiver_source, now, 0x35, &recipient));
        ASSERT(bf_review_fixture_goal(issuer, &fixture));
        ASSERT(bf_review_fixture_goal(receiver, &recipient));
        ASSERT(memcmp(fixture.accepted.task_root, recipient.accepted.task_root, 32) == 0);
        ASSERT(memcmp(fixture.accepted.candidate_root, recipient.accepted.candidate_root, 32) == 0);
        struct vcs_zcode_package_action_input_v1 input;
        ASSERT_EQ(vcs_zcode_package_action_input_derive(issuer, fixture.accepted.task_root,
            fixture.accepted.candidate_root, &fixture.accepted.task,
            &fixture.accepted.candidate, &input), VCS_ZCODE_ACTION_INPUT_OK);
        uint8_t input_wire[VCS_ZCODE_PACKAGE_ACTION_INPUT_WIRE_BYTES], input_root[32];
        ASSERT_EQ(vcs_zcode_package_action_input_serialize(&input, input_wire), VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT_EQ(vcs_zcode_package_action_input_root(&input, input_root), VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(vcs_object_put_addressed(issuer, input_root, input_wire, sizeof(input_wire)));
        ASSERT(bf_open(&ndb, dbdir, sizeof(dbdir), dbpath, sizeof(dbpath), "review_closure"));
        ASSERT(vcs_package_store_global() == NULL);
        const char *args[] = {"z23-test", "-packagehost=1"};
        ParseParameters(2, args);
        ASSERT(SetDataDir(dbdir));
        ASSERT(vcs_package_store_open_global());
        struct db_build_job job; struct db_build_action action;
        bf_job(&job); bf_action(&action);
        zcl_hex_encode(source, 32, job.source_cas_sha3);
        zcl_hex_encode(fixture.accepted.task.toolchain_capsule_root, 32, job.toolchain_sha3);
        zcl_hex_encode(input_root, 32, action.input_root_sha3);
        zcl_hex_encode(fixture.accepted.task_root, 32, action.task_root_sha3);
        zcl_hex_encode(fixture.accepted.candidate_root, 32, action.candidate_root_sha3);
        zcl_hex_encode(fixture.accepted.proof_policy_root, 32, action.proof_policy_root_sha3);
        ASSERT(bf_package_action(&ndb, &job, &action));
        struct db_build_worker worker; bf_worker(&worker);
        zcl_hex_encode(fixture.signer_pubkey, 32, worker.signer_pubkey);
        ASSERT(db_build_worker_save(&ndb, &worker));
        struct vcs_package_build_receipt package;
        vcs_package_build_receipt_init(&package);
        memcpy(package.package_root, fixture.accepted.candidate.candidate_source_root, 32);
        memcpy(package.recipe_root, fixture.accepted.task.acceptance_tests_root, 32);
        memcpy(package.lock_root, fixture.accepted.task.dependency_lock_root, 32);
        (void)snprintf(package.compiler_id, sizeof(package.compiler_id), "gcc");
        (void)snprintf(package.compiler_version, sizeof(package.compiler_version), "fixture");
        (void)snprintf(package.flags, sizeof(package.flags), "%s", ZCL_C23_COMMONS_BUILD_FLAGS_QUICK_V2);
        package.result_class = VCS_PACKAGE_BUILD_RESULT_TEST_PASS;
        package.isolation = VCS_PACKAGE_BUILD_ISOLATION_FULL;
        package.test_ran = true;
        uint8_t result_root[32]; memset(result_root, 0x87, 32);
        ASSERT_EQ(vcs_package_build_add_output(&package, "bin/fixture", result_root, 1), VCS_PACKAGE_BUILD_OK);
        ASSERT_EQ(vcs_package_build_serialize(&package, &package_wire, &package_len), VCS_PACKAGE_BUILD_OK);
        struct vcs_zcode_work_receipt_v1 work = {0};
        work.schema_version = VCS_ZCODE_DEV_VERSION; work.work_kind = VCS_ZCODE_WORK_BUILD;
        work.status = VCS_ZCODE_WORK_PASS; work.started_unix = now - 20; work.finished_unix = now - 10;
        memcpy(work.task_root, fixture.accepted.task_root, 32);
        memcpy(work.candidate_root, fixture.accepted.candidate_root, 32);
        memcpy(work.input_root, input_root, 32);
        memcpy(work.proof_policy_root, fixture.accepted.proof_policy_root, 32);
        memcpy(work.toolchain_capsule_root, fixture.accepted.task.toolchain_capsule_root, 32);
        ASSERT(zcl_hex_decode_lower(action.action_id, work.action_root, 32));
        memset(work.lease_id, 0x89, 32); memset(work.evidence_root, 0x8a, 32);
        memset(work.confinement_root, 0x8b, 32);
        ASSERT_EQ(vcs_zcode_work_output_put(vcs_package_store_global(), work.action_root,
            package_wire, package_len, work.output_root), VCS_ZCODE_WORK_OUTPUT_OK);
        uint8_t receipt_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES], receipt_root[32];
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&work, fixture.signer_secret, fixture.signer_pubkey), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&work, receipt_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_id(&work, receipt_root), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(issuer, receipt_root, receipt_wire, sizeof(receipt_wire)));
        struct db_build_receipt row = {0};
        zcl_hex_encode(receipt_root, 32, row.receipt_id);
        zcl_hex_encode(receipt_root, 32, row.work_receipt_sha3);
        (void)snprintf(row.action_id, sizeof(row.action_id), "%s", action.action_id);
        (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s", action.action_id);
        (void)snprintf(row.job_id, sizeof(row.job_id), "%s", job.job_id);
        (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s", worker.worker_id);
        zcl_hex_encode(work.lease_id, 32, row.lease_id);
        zcl_hex_encode(work.output_root, 32, row.output_sha3);
        zcl_hex_encode(work.signature, 64, row.signature);
        (void)snprintf(row.confinement, sizeof(row.confinement), "review-closure-fixture");
        (void)snprintf(row.trust_state, sizeof(row.trust_state), "REMOTE_OBSERVED");
        row.created_at = work.finished_unix;
        ASSERT(db_build_receipt_save(&ndb, &row));
        struct build_fabric_proof_evaluation evaluation;
        ASSERT(build_fabric_proof_materialize(&ndb, issuer, action.action_id, now, &evaluation).ok);
        ASSERT(evaluation.proof_set_root_sha3[0]);
        char goal_hex[65], goal_path[1024], goal_backup[1040];
        zcl_hex_encode(fixture.accepted.task.goal_root, 32, goal_hex);
        ASSERT(snprintf(goal_path, sizeof(goal_path), "%s/.zvcs/objects/%.2s/%s",
            issuer, goal_hex, goal_hex + 2) > 0);
        ASSERT(snprintf(goal_backup, sizeof(goal_backup), "%s.hidden", goal_path) > 0);
        ASSERT_EQ(rename(goal_path, goal_backup), 0);
        struct zcl_result missing_goal = build_fabric_review_closure_export(
            &ndb, issuer, &action, evaluation.proof_set_root_sha3,
            (uint64_t)action.sequence + 1, now, 65536, &closure, &closure_len);
        int goal_restored = platform_path_replace(goal_backup, goal_path);
        ASSERT_EQ(goal_restored, 0);
        ASSERT(!missing_goal.ok);
        ASSERT_EQ(missing_goal.code, BUILD_FABRIC_REVIEW_CLOSURE_MISSING);
        ASSERT(closure == NULL && closure_len == 0);
        ASSERT(build_fabric_review_closure_export(&ndb, issuer, &action, evaluation.proof_set_root_sha3,
            (uint64_t)action.sequence + 1, now, 65536, &closure, &closure_len).ok);
        struct vcs_zcode_work_context_v1 context = {0};
        context.task = recipient.accepted.task; context.candidate = recipient.accepted.candidate;
        context.proof_policy = recipient.accepted.policy;
        ASSERT(zcl_hex_decode_lower(job.source_sha256, context.source_sha256, 32));
        context.review_context = closure; context.review_context_len = closure_len;
        uint8_t base[32], proof[32];
        ASSERT(zcl_hex_decode_lower(action.action_id, base, 32));
        ASSERT(zcl_hex_decode_lower(evaluation.proof_set_root_sha3, proof, 32));
        ASSERT(build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        struct build_fabric_review_summary summary;
        ASSERT(build_fabric_review_closure_inspect(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now, &summary).ok);
        ASSERT_EQ(summary.goal_len, sizeof(bf_review_goal) - 1);
        ASSERT(memcmp(summary.goal, bf_review_goal, summary.goal_len) == 0);
        ASSERT_EQ(summary.count, 1);
        ASSERT(memcmp(summary.facts[0].receipt_root, receipt_root, 32) == 0);
        ASSERT(memcmp(summary.facts[0].signer_pubkey, fixture.signer_pubkey, 32) == 0);
        ASSERT_EQ(summary.facts[0].status, VCS_ZCODE_WORK_PASS);
        ASSERT(summary.facts[0].package_test_passed);
        size_t goal_offset = VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 2u;
        ASSERT(closure_len > goal_offset + sizeof(bf_review_goal));
        closure[goal_offset] ^= 1;
        ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        closure[goal_offset] ^= 1;
        uint8_t goal_length_low = closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES];
        uint8_t goal_length_high = closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 1];
        closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES] = 0;
        closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 1] = 0;
        ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES] = goal_length_low;
        closure[VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 1] = goal_length_high;
        base[0] ^= 1; ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok); base[0] ^= 1;
        proof[0] ^= 1; ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok); proof[0] ^= 1;
        context.candidate.candidate_source_root[0] ^= 1;
        ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        context.candidate = recipient.accepted.candidate;
        ASSERT(closure_len > VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 8);
        size_t record_offset = goal_offset + sizeof(bf_review_goal) - 1u + 4u;
        uint8_t saved_kind = closure[record_offset];
        closure[record_offset] = 0xff;
        struct zcl_result unsupported_wire = build_fabric_review_closure_verify(
            receiver, &context, base, proof, (uint64_t)action.sequence + 1, now);
        ASSERT(!unsupported_wire.ok);
        ASSERT_EQ(unsupported_wire.code, BUILD_FABRIC_REVIEW_CLOSURE_UNSUPPORTED);
        closure[record_offset] = saved_kind;
        uint8_t saved_length[4];
        memcpy(saved_length, closure + record_offset + 1, sizeof(saved_length));
        memset(closure + record_offset + 1, 0xff, sizeof(saved_length));
        ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        memcpy(closure + record_offset + 1, saved_length, sizeof(saved_length));
        size_t receipt_offset = SIZE_MAX;
        for (size_t i = 0; i + sizeof(receipt_wire) <= closure_len; i++)
            if (memcmp(closure + i, receipt_wire, sizeof(receipt_wire)) == 0) { receipt_offset = i; break; }
        ASSERT(receipt_offset != SIZE_MAX);
        closure[receipt_offset + sizeof(receipt_wire) - 1] ^= 1;
        ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        closure[receipt_offset + sizeof(receipt_wire) - 1] ^= 1;
        closure[closure_len - 1] ^= 1; ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok); closure[closure_len - 1] ^= 1;
        context.review_context_len--; ASSERT(!build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok); context.review_context_len++;
        uint8_t *absent = NULL; size_t absent_len = 0;
        ASSERT(!build_fabric_review_closure_export(&ndb, issuer, &action, evaluation.proof_set_root_sha3,
            (uint64_t)action.sequence + 1, now, 84, &absent, &absent_len).ok);
        ASSERT(absent == NULL && absent_len == 0);
        struct db_build_action test_action = action;
        struct db_build_job test_job = job;
        (void)snprintf(test_action.kind, sizeof(test_action.kind), "%s", VCS_BUILD_ACTION_KIND_TEST_V1);
        const char *test_workdir, *test_output, *test_resource;
        ASSERT(vcs_build_action_v1_descriptors(test_action.kind, &test_workdir, &test_output, &test_resource));
        (void)snprintf(test_action.virtual_workdir, sizeof(test_action.virtual_workdir), "%s", test_workdir);
        (void)snprintf(test_action.declared_outputs, sizeof(test_action.declared_outputs), "%s", test_output);
        (void)snprintf(test_action.resource_policy, sizeof(test_action.resource_policy), "%s", test_resource);
        test_action.sequence++;
        ASSERT(bf_canonicalize(&test_job, &test_action));
        ASSERT(db_build_job_save(&ndb, &test_job));
        ASSERT(db_build_action_save(&ndb, &test_action));
        struct vcs_zcode_work_receipt_v1 test_work = work;
        test_work.work_kind = VCS_ZCODE_WORK_TEST;
        ASSERT(zcl_hex_decode_lower(test_action.action_id, test_work.action_root, 32));
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&test_work, fixture.signer_secret, fixture.signer_pubkey), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&test_work, receipt_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_id(&test_work, receipt_root), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(issuer, receipt_root, receipt_wire, sizeof(receipt_wire)));
        struct db_build_receipt test_row = row;
        zcl_hex_encode(receipt_root, 32, test_row.receipt_id);
        zcl_hex_encode(receipt_root, 32, test_row.work_receipt_sha3);
        (void)snprintf(test_row.action_id, sizeof(test_row.action_id), "%s", test_action.action_id);
        (void)snprintf(test_row.action_sha3, sizeof(test_row.action_sha3), "%s", test_action.action_id);
        (void)snprintf(test_row.job_id, sizeof(test_row.job_id), "%s", test_job.job_id);
        zcl_hex_encode(test_work.signature, 64, test_row.signature);
        ASSERT(db_build_receipt_save(&ndb, &test_row));
        struct build_fabric_proof_evaluation mixed;
        ASSERT(build_fabric_proof_materialize(&ndb, issuer, action.action_id, now, &mixed).ok);
        struct zcl_result unsupported = build_fabric_review_closure_export(
            &ndb, issuer, &action, mixed.proof_set_root_sha3,
            (uint64_t)action.sequence + 1, now, 65536, &absent, &absent_len);
        ASSERT(!unsupported.ok);
        ASSERT_EQ(unsupported.code, BUILD_FABRIC_REVIEW_CLOSURE_UNSUPPORTED);
        ASSERT(absent == NULL && absent_len == 0);
        vcs_package_store_close_global();
        ASSERT(build_fabric_review_closure_verify(receiver, &context, base, proof,
            (uint64_t)action.sequence + 1, now).ok);
        ASSERT(!build_fabric_review_closure_export(&ndb, issuer, &action, evaluation.proof_set_root_sha3,
            (uint64_t)action.sequence + 1, now, 65536, &absent, &absent_len).ok);
        ASSERT(absent == NULL && absent_len == 0);
        PASS();
    } _test_next:;
    free(closure); free(package_wire);
    vcs_package_store_close_global();
    const char *reset[] = {"z23-test"}; ParseParameters(1, reset); (void)SetDataDir("");
    if (ndb.open) node_db_close(&ndb);
    if (issuer[0]) test_rm_rf(issuer);
    if (receiver[0]) test_rm_rf(receiver);
    if (dbdir[0]) test_rm_rf(dbdir);
    return failures;
}

static bool bf_reviewer_rpc_invalid_result(const struct json_value *result)
{
    const char *code = json_get_str(json_get(result, "code"));
    const char *phase = json_get_str(json_get(result, "phase"));
    return !json_get_bool(json_get(result, "ok")) && code && phase &&
        strcmp(code, "INVALID_INPUT") == 0 && strcmp(phase, "validate") == 0;
}

static bool bf_reviewer_rpc_offline_result(const struct json_value *result)
{
    const char *code = json_get_str(json_get(result, "code"));
    const struct json_value *mutated = json_get(result, "mutated");
    return !json_get_bool(json_get(result, "ok")) && code &&
        strcmp(code, "INVALID_INPUT") != 0 && mutated &&
        mutated->type == JSON_BOOL && !json_get_bool(mutated);
}

static bool bf_reviewer_rpc_call(const struct rpc_command *command,
    const struct json_value *input, bool invalid, const char *expected_state)
{
    struct json_value params = {0}, result = {0};
    json_set_array(&params);
    bool ok = command && json_push_back(&params, input) &&
        command->actor(&params, false, &result);
    if (ok && invalid) {
        ok = bf_reviewer_rpc_invalid_result(&result);
    } else if (ok && expected_state) {
        const char *state = json_get_str(json_get(json_get(&result, "data"), "state"));
        ok = json_get_bool(json_get(&result, "ok")) && state &&
            strcmp(state, expected_state) == 0;
    } else if (ok) {
        ok = bf_reviewer_rpc_offline_result(&result);
    }
    json_free(&params); json_free(&result);
    return ok;
}

static const char *bf_reviewer_rpc_key(unsigned variant, size_t i, const char *key)
{
    if (i == 4 && variant == 2) return "unknown";
    if (i == 4 && variant == 3) return "verdict";
    return key;
}

static const char *bf_reviewer_rpc_value(unsigned variant, size_t i)
{
    static const char zero_root[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    static const char upper_root[] =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    if (variant == 5 && i == 0) return upper_root;
    if (variant == 6 && i == 0) return "abc";
    if (variant == 7 && i == 3) return "APPROVE";
    if (variant == 8 && i == 0) return zero_root;
    return i < 3 ? id_a : i == 3 ? "approve" : "findings";
}

static bool bf_reviewer_rpc_complete_input(struct json_value *input, unsigned variant)
{
    static const char *const keys[] = {
        "request_root", "candidate_root", "proof_set_root", "verdict", "findings"
    };
    json_set_object(input);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (variant == 1 && i == 4) continue;
        const char *key = bf_reviewer_rpc_key(variant, i, keys[i]);
        const char *value = bf_reviewer_rpc_value(variant, i);
        if (variant == 4 && i == 1) {
            if (!json_push_kv_int(input, key, 17)) return false;
        } else if (!json_push_kv_str(input, key, value)) return false;
    }
    return true;
}

static int test_bf_reviewer_rpc_validation(void)
{
    int failures = 0;
    TEST("reviewer RPC: raw registered actors reject malformed input before execution") {
        struct rpc_table table; rpc_table_init(&table);
        boot_zcode_async_proof_register_rpc(&table);
        const struct rpc_command *open = rpc_table_find(&table, "zcode_reviewer_open");
        const struct rpc_command *show = rpc_table_find(&table, "zcode_reviewer_show");
        const struct rpc_command *complete = rpc_table_find(&table, "zcode_reviewer_complete");
        ASSERT(open && show && complete);
        struct json_value input = {0}; json_set_object(&input);
        ASSERT(bf_reviewer_rpc_call(open, &input, false, NULL));
        ASSERT(bf_reviewer_rpc_call(show, &input, false, "offline"));
        ASSERT(json_push_kv_str(&input, "unknown", "x"));
        ASSERT(bf_reviewer_rpc_call(open, &input, true, NULL));
        ASSERT(bf_reviewer_rpc_call(show, &input, true, NULL));
        json_free(&input);
        for (unsigned variant = 1; variant <= 8; variant++) {
            json_init(&input);
            ASSERT(bf_reviewer_rpc_complete_input(&input, variant));
            ASSERT(bf_reviewer_rpc_call(complete, &input, true, NULL));
            json_free(&input);
        }
        json_init(&input); json_set_object(&input);
        ASSERT(bf_reviewer_rpc_call(show, &input, false, "offline"));
        json_free(&input);
        json_init(&input);
        ASSERT(bf_reviewer_rpc_complete_input(&input, 0));
        ASSERT(bf_reviewer_rpc_call(complete, &input, false, NULL));
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

struct bf_review_atomic_projection {
    struct node_db *ndb;
    bool fail;
    unsigned calls;
    unsigned writes;
};

static bool bf_review_atomic_preflight_refuse(void *opaque, const char *receipt_id)
{
    (void)opaque; (void)receipt_id;
    return false;
}

static bool bf_review_atomic_project(void *opaque, const char *receipt_id)
{
    struct bf_review_atomic_projection *p = opaque;
    char saved[65] = {0}; size_t len = 0; bool present = false;
    p->calls++;
    if (!node_db_state_read(p->ndb, "test_review_atomic_projection",
                            saved, sizeof(saved), &len, &present)) return false;
    if (present) return len == 64 && memcmp(saved, receipt_id, 64) == 0 && !p->fail;
    if (!node_db_state_set(p->ndb, "test_review_atomic_projection", receipt_id, 64))
        return false;
    p->writes++;
    return !p->fail;
}

static int bf_deny_review_workspace(void *context, int operation,
    const char *table, const char *column, const char *db, const char *trigger)
{
    (void)db; (void)trigger;
    if (operation != SQLITE_READ || !table || !column ||
        strcmp(table, "build_proof_events") != 0 || strcmp(column, "workspace") != 0)
        return SQLITE_OK;
    *(bool *)context = true;
    return SQLITE_DENY;
}

static int test_bf_review_observation_atomic(void)
{
    int failures = 0;
    struct node_db ndb = {0}; char dir[256] = "", path[320];
    TEST("build_fabric: review observation rolls projection and receipt back together") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path), "review_atomic"));
        ASSERT(vcs_object_store_init(dir));
        struct db_build_job job; struct db_build_action action;
        bf_job(&job); bf_action(&action);
        (void)snprintf(action.kind, sizeof(action.kind), "%s", VCS_BUILD_ACTION_KIND_REVIEW_V1);
        const char *workdir, *output, *resource;
        ASSERT(vcs_build_action_v1_descriptors(action.kind, &workdir, &output, &resource));
        (void)snprintf(action.virtual_workdir, sizeof(action.virtual_workdir), "%s", workdir);
        (void)snprintf(action.declared_outputs, sizeof(action.declared_outputs), "%s", output);
        (void)snprintf(action.resource_policy, sizeof(action.resource_policy), "%s", resource);
        uint8_t flags[32], env[32];
        ASSERT(vcs_build_action_v1_fixed_flags_root_for_kind(action.kind, flags));
        ASSERT(vcs_build_action_v1_fixed_environment_root_for_kind(action.kind, env));
        zcl_hex_encode(flags, 32, action.flags_sha3); zcl_hex_encode(env, 32, action.environment_sha3);
        (void)snprintf(action.task_root_sha3, sizeof(action.task_root_sha3), "%s", id_a);
        (void)snprintf(action.candidate_root_sha3, sizeof(action.candidate_root_sha3), "%s", id_b);
        (void)snprintf(action.proof_policy_root_sha3, sizeof(action.proof_policy_root_sha3), "%s", id_d);
        ASSERT(bf_canonicalize(&job, &action));
        ASSERT(build_fabric_plan(&ndb, &job, &action).ok);
        /* A denied candidate workspace lookup must fail the claim. */
        ASSERT(build_fabric_submit(&ndb, job.job_id, 109).ok);
        struct db_build_worker reviewer;
        bf_worker(&reviewer);
        (void)snprintf(reviewer.capabilities, sizeof(reviewer.capabilities), "%s", action.kind);
        ASSERT(build_fabric_worker_approve(&ndb, &reviewer, 110).ok);
        bool denied = false, claimed = true;
        struct db_build_action next;
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, bf_deny_review_workspace, &denied), SQLITE_OK);
        struct zcl_result claim = build_fabric_claim(&ndb, reviewer.worker_id,
            id_d, 120, 10, &next, &claimed);
        ASSERT_EQ(sqlite3_set_authorizer(ndb.db, NULL, NULL), SQLITE_OK);
        ASSERT(denied && !claim.ok && !claimed);
        ASSERT_STR_EQ(claim.message, "review claim guard: missing candidate workspace");
        ASSERT(db_build_action_find(&ndb, action.action_id, &next));
        ASSERT_STR_EQ(next.state, "QUEUED");
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        memset(requester_seed, 0x25, 32); memset(worker_seed, 0x36, 32);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 19; request.work_kind = VCS_ZCODE_WORK_REVIEW;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60; request.max_memory_bytes = 1024 * 1024;
        request.max_output_bytes = 1024 * 1024; request.deadline_unix = 2000;
        ASSERT(zcl_hex_decode_lower(action.task_root_sha3, request.task_root, 32));
        ASSERT(zcl_hex_decode_lower(action.candidate_root_sha3, request.candidate_root, 32));
        ASSERT(zcl_hex_decode_lower(action.action_id, request.action_root, 32));
        ASSERT(zcl_hex_decode_lower(action.input_root_sha3, request.input_root, 32));
        ASSERT(zcl_hex_decode_lower(action.proof_policy_root_sha3, request.proof_policy_root, 32));
        ASSERT(zcl_hex_decode_lower(job.toolchain_sha3, request.toolchain_capsule_root, 32));
        memset(request.context_root, 0x47, 32);
        ASSERT(vcs_zcode_work_request_seal(&request, requester_secret, requester_key));
        ASSERT(vcs_zcode_work_request_verify(&request));
        struct vcs_zcode_work_result_v1 result = {0};
        result.request_id = request.request_id;
        memcpy(result.task_root, request.task_root, 32);
        memcpy(result.candidate_root, request.candidate_root, 32);
        memcpy(result.action_root, request.action_root, 32);
        memset(result.output_root, 0x58, 32);
        struct vcs_zcode_work_receipt_v1 *receipt = &result.receipt;
        receipt->schema_version = VCS_ZCODE_DEV_VERSION;
        receipt->work_kind = VCS_ZCODE_WORK_REVIEW; receipt->status = VCS_ZCODE_WORK_PASS;
        receipt->started_unix = 1000; receipt->finished_unix = 1001;
        memcpy(receipt->task_root, request.task_root, 32);
        memcpy(receipt->candidate_root, request.candidate_root, 32);
        memcpy(receipt->action_root, request.action_root, 32);
        memcpy(receipt->input_root, request.input_root, 32);
        memcpy(receipt->output_root, result.output_root, 32);
        memcpy(receipt->proof_policy_root, request.proof_policy_root, 32);
        memcpy(receipt->toolchain_capsule_root, request.toolchain_capsule_root, 32);
        memset(receipt->lease_id, 0x69, 32); memset(receipt->evidence_root, 0x7a, 32);
        memset(receipt->confinement_root, 0x8b, 32);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(receipt, worker_secret, worker_key), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_work_result_verify(&request, &result, worker_key));
        uint8_t expected_root[32], expected_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_work_receipt_id(receipt, expected_root), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(receipt, expected_wire), VCS_ZCODE_DEV_OK);
        char expected_id[65], worker_id[65], receipt_id[65];
        zcl_hex_encode(expected_root, 32, expected_id); bf_worker_id_from_pubkey(worker_key, worker_id);
        struct bf_review_atomic_projection projection = { .ndb = &ndb, .fail = true };
        ASSERT(!build_fabric_review_observe_remote(&ndb, dir, &request, &result, 1002,
            receipt_id, bf_review_atomic_preflight_refuse,
            bf_review_atomic_project, &projection).ok);
        struct db_build_receipt preflight_receipt;
        struct db_build_worker preflight_worker;
        ASSERT(!db_build_receipt_find(&ndb, expected_id, &preflight_receipt));
        ASSERT(!db_build_worker_find(&ndb, worker_id, &preflight_worker));
        ASSERT_EQ(projection.calls, 0);
        ASSERT(!build_fabric_review_observe_remote(&ndb, dir, &request, &result, 1002,
            receipt_id, NULL, bf_review_atomic_project, &projection).ok);
        ASSERT_STR_EQ(receipt_id, expected_id);
        ASSERT_EQ(projection.calls, 1); ASSERT_EQ(projection.writes, 1);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        struct db_build_worker stored_worker; struct db_build_receipt stored_receipt;
        ASSERT(!db_build_worker_find(&ndb, worker_id, &stored_worker));
        ASSERT(!db_build_receipt_find(&ndb, expected_id, &stored_receipt));
        bool present = true;
        ASSERT(node_db_state_contains(&ndb, "test_review_atomic_projection", &present));
        ASSERT(!present);
        uint8_t *cas_wire = NULL; size_t cas_len = 0;
        ASSERT_EQ(vcs_object_load_raw(dir, expected_root, &cas_wire, &cas_len), 0);
        ASSERT_EQ(cas_len, sizeof(expected_wire));
        ASSERT(memcmp(cas_wire, expected_wire, cas_len) == 0); free(cas_wire);
        projection.fail = false;
        ASSERT(build_fabric_review_observe_remote(&ndb, dir, &request, &result, 1002,
            receipt_id, NULL, bf_review_atomic_project, &projection).ok);
        ASSERT_STR_EQ(receipt_id, expected_id);
        ASSERT_EQ(projection.calls, 2); ASSERT_EQ(projection.writes, 2);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        ASSERT(db_build_worker_find(&ndb, worker_id, &stored_worker));
        ASSERT(!stored_worker.approved && !stored_worker.revoked);
        ASSERT(db_build_receipt_find(&ndb, expected_id, &stored_receipt));
        ASSERT_STR_EQ(stored_receipt.trust_state, "REMOTE_OBSERVED");
        char saved[65] = {0}; size_t saved_len = 0;
        ASSERT(node_db_state_read(&ndb, "test_review_atomic_projection", saved,
            sizeof(saved), &saved_len, &present));
        ASSERT(present && saved_len == 64 && memcmp(saved, expected_id, 64) == 0);
        ASSERT(build_fabric_review_observe_remote(&ndb, dir, &request, &result, 1002,
            receipt_id, NULL, bf_review_atomic_project, &projection).ok);
        ASSERT_STR_EQ(receipt_id, expected_id);
        ASSERT_EQ(projection.calls, 3); ASSERT_EQ(projection.writes, 2);
        struct db_build_receipt rows[2];
        ASSERT_EQ(db_build_candidate_receipts(&ndb, action.task_root_sha3,
            action.candidate_root_sha3, action.proof_policy_root_sha3, rows, 2), 1);
        PASS();
    } _test_next:;
    if (ndb.open) node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

int bf_proof_history_cases(void);
int bf_proof_wiring_cases(void);
bool bf_proof_wiring_partition_valid(void);

size_t api_serve_builds(uint8_t *response, size_t response_max);
size_t api_serve_build_workers(uint8_t *response, size_t response_max);
size_t api_serve_build(const char *job_id, uint8_t *response,
                       size_t response_max);
size_t api_serve_build_actions(const char *job_id, uint8_t *response,
                               size_t response_max);
size_t api_serve_build_receipt(const char *receipt_id, uint8_t *response,
                               size_t response_max);

static bool bf_rest_has(uint8_t *response, size_t n, size_t cap,
                        const char *status, const char *message)
{
    if (n == 0u || n >= cap)
        return false;
    response[n] = 0;
    const char *text = (const char *)response;
    if (!strstr(text, status))
        return false;
    return message == NULL || strstr(text, message) != NULL;
}

static int test_bf_rest_closed(void)
{
    int failures = 0;
    struct node_db closed;
    uint8_t response[2048];
    memset(&closed, 0, sizeof(closed));
    TEST("build_fabric: closed ledger member reads return 503") {
        size_t n;
        api_set_state(NULL, NULL, NULL, &closed, NULL);
        n = api_serve_build(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger unavailable"));
        ASSERT(strstr((char *)response, "HTTP/1.1 404 ") == NULL);
        n = api_serve_build_actions(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger unavailable"));
        ASSERT(strstr((char *)response, "HTTP/1.1 404 ") == NULL);
        n = api_serve_build_receipt(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger unavailable"));
        ASSERT(strstr((char *)response, "HTTP/1.1 404 ") == NULL);
        PASS();
    } _test_next:;
    api_set_state(NULL, NULL, NULL, NULL, NULL);
    return failures;
}

static int test_bf_rest_bad_id(void)
{
    int failures = 0;
    struct node_db open_ledger;
    uint8_t response[2048];
    char zeds[65];
    char upper[65];
    const char *bad[2];
    memset(&open_ledger, 0, sizeof(open_ledger));
    open_ledger.open = true;
    memset(zeds, 'z', 64);
    memset(upper, 'A', 64);
    zeds[64] = '\0';
    upper[64] = '\0';
    bad[0] = zeds;
    bad[1] = upper;
    TEST("build_fabric: non-hex 64-character ids are rejected") {
        api_set_state(NULL, NULL, NULL, &open_ledger, NULL);
        for (size_t i = 0; i < 2u; i++) {
            size_t n = api_serve_build(bad[i], response,
                                       sizeof(response) - 1u);
            ASSERT(bf_rest_has(response, n, sizeof(response),
                               "HTTP/1.1 400 ", "Invalid job id"));
            ASSERT(strstr((char *)response, "HTTP/1.1 200 ") == NULL);
            n = api_serve_build_actions(bad[i], response,
                                        sizeof(response) - 1u);
            ASSERT(bf_rest_has(response, n, sizeof(response),
                               "HTTP/1.1 400 ", "Invalid job id"));
            n = api_serve_build_receipt(bad[i], response,
                                        sizeof(response) - 1u);
            ASSERT(bf_rest_has(response, n, sizeof(response),
                               "HTTP/1.1 400 ", "Invalid receipt id"));
        }
        PASS();
    } _test_next:;
    api_set_state(NULL, NULL, NULL, NULL, NULL);
    return failures;
}

static int test_bf_rest_missing(void)
{
    int failures = 0;
    char dir[256] = {0};
    char path[320];
    struct node_db ndb;
    uint8_t response[2048];
    memset(&ndb, 0, sizeof(ndb));
    TEST("build_fabric: missing lowercase build id is not found") {
        size_t n;
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "rest404"));
        api_set_state(NULL, NULL, NULL, &ndb, dir);
        n = api_serve_build(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 404 ", "Build not found"));
        n = api_serve_build_actions(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 404 ", "Build not found"));
        n = api_serve_build_receipt(id_a, response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 404 ", "Build receipt not found"));
        PASS();
    } _test_next:;
    api_set_state(NULL, NULL, NULL, NULL, NULL);
    if (ndb.open)
        node_db_close(&ndb);
    if (dir[0])
        test_rm_rf(dir);
    return failures;
}

static int test_bf_rest_query_failed(void)
{
    int failures = 0;
    char dir[256] = {0}, path[320];
    struct node_db ndb = {0};
    struct db_build_job job;
    uint8_t response[2048];
    TEST("build_fabric: open ledger list query failures return 503") {
        ASSERT(bf_open(&ndb, dir, sizeof(dir), path, sizeof(path),
                       "rest-query-failed"));
        bf_job(&job);
        ASSERT(db_build_job_save(&ndb, &job));
        api_set_state(NULL, NULL, NULL, &ndb, dir);

        ASSERT_EQ(sqlite3_exec(ndb.db,
                              "ALTER TABLE build_actions RENAME TO hidden_actions",
                              NULL, NULL, NULL), SQLITE_OK);
        size_t n = api_serve_build_actions(job.job_id, response,
                                           sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger query failed"));

        ASSERT_EQ(sqlite3_exec(ndb.db,
                              "ALTER TABLE build_workers RENAME TO hidden_workers; "
                              "ALTER TABLE build_jobs RENAME TO hidden_jobs",
                              NULL, NULL, NULL), SQLITE_OK);
        n = api_serve_build_workers(response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger query failed"));
        n = api_serve_builds(response, sizeof(response) - 1u);
        ASSERT(bf_rest_has(response, n, sizeof(response),
                           "HTTP/1.1 503 ", "Build ledger query failed"));
        PASS();
    } _test_next:;
    api_set_state(NULL, NULL, NULL, NULL, NULL);
    if (ndb.open)
        node_db_close(&ndb);
    if (dir[0])
        test_rm_rf(dir);
    return failures;
}

static int test_bf_rest_http_errors(void)
{
    int failures = 0;
    failures += test_bf_rest_closed();
    failures += test_bf_rest_bad_id();
    failures += test_bf_rest_missing();
    failures += test_bf_rest_query_failed();
    return failures;
}

static int bf_feedback_bounds(void)
{
    struct build_fabric_worker_feedback out;
    build_fabric_worker_feedback_capture(&out,
        "build-failure-detail=cc: file.c:4294967295:4294967295: error: broken",
        NULL);
    if (out.line != UINT32_MAX || out.column != UINT32_MAX) return 1;
    build_fabric_worker_feedback_capture(&out,
        "build-failure-detail=cc: file.c:000:007: error: broken", NULL);
    return out.line != 0 || out.column != 7;
}

static int bf_feedback_numbers(void)
{
    static const char *bad[] = {
        "4294967296", "184467440737095516160000", "+42", "-1",
        " 42", "42x", "", "0x42"
    };
    struct build_fabric_worker_feedback out;
    int failures = bf_feedback_bounds();
    errno = ERANGE;
    build_fabric_worker_feedback_capture(&out,
        "build-failure-detail=cc: file.c:42:7: error: broken", NULL);
    if (!out.present || strcmp(out.path, "file.c") != 0 ||
        out.line != 42 || out.column != 7 || strcmp(out.message, "broken") != 0)
        failures++;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char capture[256];
        snprintf(capture, sizeof(capture),
            "build-failure-detail=cc: file.c:%s:7: error: broken", bad[i]);
        build_fabric_worker_feedback_capture(&out, capture, NULL);
        if (out.line != 0 || out.column != 0 || out.path[0] != '\0') failures++;
        snprintf(capture, sizeof(capture),
            "build-failure-detail=cc: file.c:42:%s: error: broken", bad[i]);
        build_fabric_worker_feedback_capture(&out, capture, NULL);
        if (out.line != 42 || out.column != 0) failures++;
    }
    printf("feedback strict decimal coordinates: %d failures\n", failures);
    return failures;
}

/* S446_PQ_TESTS_BEGIN */
#include "slhdsa/slhdsa.h"
#include "base/cleanse.h"

static void bf_pq_invalid_numeric(struct vcs_build_release_qual_pq *bad,
                                  unsigned invalid)
{
    switch (invalid) {
    case 0: memset(bad->release_root, 0, 32); break;
    case 1: memset(bad->manifest_root, 0, 32); break;
    case 2: memset(bad->proof_root, 0, 32); break;
    case 3: memset(bad->qualifier_pk, 0, 48); break;
    case 4: bad->qualified_at_unix = 0; break;
    case 5: bad->repro_quorum = 0; break;
    default: bad->check_count = 0; break;
    }
}

static void bf_pq_invalid_text(struct vcs_build_release_qual_pq *bad,
                               unsigned invalid)
{
    switch (invalid) {
    case 7: memset(bad->release_tag, 0, 32); break;
    case 8: memset(bad->target_triple, 0, 64); break;
    case 9: bad->release_tag[31] = 'x'; break;
    case 10: bad->target_triple[63] = 'x'; break;
    case 11: bad->release_tag[0] = '/'; break;
    case 12: bad->target_triple[0] = 'X'; break;
    case 13: bad->target_triple[0] = '-'; break;
    case 14: memcpy(bad->target_triple, "a--b", 5); break;
    case 15: memset(bad->target_triple, 0, 64);
             memcpy(bad->target_triple, "linux", 6); break;
    default: memset(bad->target_triple, 0, 64);
             memcpy(bad->target_triple, "linux-", 7); break;
    }
}

static int test_bf_release_qual_pq(void)
{
    int failures = 0;
    uint8_t sk[96] = {0};
    /* Each member has its complete declared extent, including intentionally
     * overlapping arguments; this also keeps compiler object-size checks honest. */
    union {
        uint8_t wire[VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES + 512];
        struct vcs_build_release_qual_pq qualification;
        size_t length;
        uint8_t secret[96];
    } alias = {0};
    TEST("S446 PQ qualification authenticates payload and rejects unsafe spans") {
        uint8_t pk[48], pin[48], counter = 19;
        uint8_t wire[VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES + 1];
        uint8_t changed[VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES + 1];
        struct vcs_build_release_qual_pq q = {0}, decoded = {0}, bad;
        size_t written = 0;
        ASSERT_EQ(VCS_BUILD_RELEASE_QUAL_PQ_PAYLOAD_BYTES, 260u);
        ASSERT_EQ(VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, 16484u);
        ASSERT_STR_EQ(VCS_BUILD_RELEASE_QUAL_PQ_DOMAIN,
            "z23.commons.build_release_qual.pq.v1");
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S,
            bf_pq_fixture_random, &counter, pk, sizeof(pk), sk, sizeof(sk)),
            ZCL_SLHDSA_OK);
        memset(q.release_root, 1, 32);
        memset(q.manifest_root, 2, 32);
        memset(q.proof_root, 3, 32);
        memcpy(q.qualifier_pk, pk, sizeof(pk));
        q.qualified_at_unix = UINT64_C(1796342400);
        q.repro_quorum = 3;
        q.check_count = 5;
        q.qual_flags = 1;
        memcpy(q.release_tag, "v1.2.3", 7);
        memcpy(q.target_triple, "x86_64-linux-gnu", 17);
        ASSERT(vcs_build_release_qual_pq_sign(&q, sk, wire, sizeof(wire), &written));
        ASSERT_EQ(written, VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES);
        ASSERT(vcs_build_release_qual_pq_verify(wire, written, pk, &decoded));
        ASSERT(vcs_build_release_qual_pq_verify(wire, written, NULL, &decoded));
        ASSERT(memcmp(decoded.release_root, q.release_root, 32) == 0);
        ASSERT(memcmp(decoded.manifest_root, q.manifest_root, 32) == 0);
        ASSERT(memcmp(decoded.proof_root, q.proof_root, 32) == 0);
        ASSERT(memcmp(decoded.qualifier_pk, pk, 48) == 0);
        ASSERT_EQ(decoded.qualified_at_unix, q.qualified_at_unix);
        ASSERT_EQ(decoded.repro_quorum, q.repro_quorum);
        ASSERT_EQ(decoded.check_count, q.check_count);
        ASSERT_EQ(decoded.qual_flags, q.qual_flags);
        ASSERT_STR_EQ(decoded.release_tag, q.release_tag);
        ASSERT_STR_EQ(decoded.target_triple, q.target_triple);
        ASSERT(vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.manifest_root, q.release_tag, q.target_triple));
        memcpy(pin, pk, 48); pin[47] ^= 1;
        ASSERT(!vcs_build_release_qual_pq_verify(wire, written, pin, &decoded));
        /* One independent mutation in every encoded field and both signature ends. */
        const size_t offsets[] = {0, 32, 64, 96, 144, 152, 156, 160,
                                  164, 196, 260, 16483};
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            memcpy(changed, wire, written);
            changed[offsets[i]] ^= 1;
            ASSERT(!vcs_build_release_qual_pq_verify(changed, written, NULL, &decoded));
        }
        ASSERT(!vcs_build_release_qual_pq_verify(NULL, written, pk, &decoded));
        ASSERT(!vcs_build_release_qual_pq_verify(wire, written, pk, NULL));
        ASSERT(!vcs_build_release_qual_pq_verify(wire, 0, pk, &decoded));
        ASSERT(!vcs_build_release_qual_pq_verify(wire, written - 1, pk, &decoded));
        ASSERT(!vcs_build_release_qual_pq_verify(wire, written + 1, pk, &decoded));
        ASSERT(!vcs_build_release_qual_pq_sign(NULL, sk, changed, sizeof(changed), &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, NULL, changed, sizeof(changed), &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, NULL, sizeof(changed), &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, changed, sizeof(changed), NULL));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, changed,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES - 1, &written));
        bad = q; bad.qualifier_pk[0] ^= 1;
        ASSERT(!vcs_build_release_qual_pq_sign(&bad, sk, changed, sizeof(changed), &written));
        bad = q; memset(bad.release_tag, 'x', sizeof(bad.release_tag));
        ASSERT(!vcs_build_release_qual_pq_sign(&bad, sk, changed, sizeof(changed), &written));
        bad = q; memset(bad.target_triple, 'x', sizeof(bad.target_triple));
        ASSERT(!vcs_build_release_qual_pq_sign(&bad, sk, changed, sizeof(changed), &written));
        for (unsigned invalid = 0; invalid < 17; ++invalid) {
            bad = q;
            if (invalid < 7) bf_pq_invalid_numeric(&bad, invalid);
            else bf_pq_invalid_text(&bad, invalid);
            ASSERT(!vcs_build_release_qual_pq_sign(&bad, sk, changed,
                sizeof(changed), &written));
        }
        ASSERT(!vcs_build_release_qual_pq_matches_release(NULL,
            q.release_root, q.manifest_root, q.release_tag, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            NULL, q.manifest_root, q.release_tag, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, NULL, q.release_tag, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.manifest_root, NULL, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.manifest_root, q.release_tag, NULL));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.proof_root, q.manifest_root, q.release_tag, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.proof_root, q.release_tag, q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.manifest_root, "v9", q.target_triple));
        ASSERT(!vcs_build_release_qual_pq_matches_release(&decoded,
            q.release_root, q.manifest_root, q.release_tag, "aarch64-linux-gnu"));
        alias.qualification = q;
        ASSERT(!vcs_build_release_qual_pq_sign(&alias.qualification, sk,
            alias.wire, sizeof(alias.wire), &written));
        memcpy(alias.secret, sk, sizeof(sk));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, alias.secret,
            alias.wire, sizeof(alias.wire), &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk,
            alias.wire, sizeof(alias.wire), &alias.length));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk,
            alias.wire, sizeof(alias.wire), (size_t *)&alias.qualification));
        ASSERT(!vcs_build_release_qual_pq_sign(&alias.qualification,
            alias.secret, changed, sizeof(changed), &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&alias.qualification, sk,
            changed, sizeof(changed), &alias.length));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, alias.secret,
            changed, sizeof(changed), &alias.length));
        memset(changed, 0xa5, sizeof(changed));
        written = 71;
        bad = q; bad.check_count = 0;
        ASSERT(!vcs_build_release_qual_pq_sign(&bad, sk, changed,
            sizeof(changed), &written));
        ASSERT_EQ(written, 71u);
        for (size_t i = 0; i < sizeof(changed); ++i) ASSERT_EQ(changed[i], 0xa5);
        memcpy(alias.secret, sk, sizeof(sk));
        alias.secret[0] ^= 1;
        ASSERT(!vcs_build_release_qual_pq_sign(&q, alias.secret, changed,
            sizeof(changed), &written));
        ASSERT_EQ(written, 71u);
        for (size_t i = 0; i < sizeof(changed); ++i) ASSERT_EQ(changed[i], 0xa5);
        bad = decoded;
        ASSERT(!vcs_build_release_qual_pq_verify(wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, pin, &decoded));
        ASSERT(memcmp(&decoded, &bad, sizeof(decoded)) == 0);
        memcpy(alias.wire, wire, VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES);
        ASSERT(!vcs_build_release_qual_pq_verify(alias.wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, pk, &alias.qualification));
        ASSERT(!vcs_build_release_qual_pq_verify(wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES,
            alias.wire, &alias.qualification));
        ASSERT(!vcs_build_release_qual_pq_verify(wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, wire + 96, &decoded));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, alias.wire,
            sizeof(alias.wire), (size_t *)(alias.wire +
                VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES + 8)));
        uintptr_t wrapped = UINTPTR_MAX - 7u;
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, (uint8_t *)wrapped,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, changed, SIZE_MAX, &written));
        ASSERT(!vcs_build_release_qual_pq_sign(&q, sk, changed,
            sizeof(changed), (size_t *)(UINTPTR_MAX - sizeof(size_t) + 2u)));
        ASSERT(!vcs_build_release_qual_pq_verify((const uint8_t *)wrapped,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, pk, &decoded));
        ASSERT(!vcs_build_release_qual_pq_verify(wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES,
            (const uint8_t *)wrapped, &decoded));
        ASSERT(!vcs_build_release_qual_pq_verify(wire,
            VCS_BUILD_RELEASE_QUAL_PQ_WIRE_BYTES, pk,
            (struct vcs_build_release_qual_pq *)wrapped));
        PASS();
    } _test_next:;
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(&alias, sizeof(alias));
    return failures;
}
/* S446_PQ_TESTS_END */

static bool bf_pool_plan_plain_tu(struct node_db *ndb, const char *dir,
                                  const char *capsule_hex, unsigned idx,
                                  char out_action_id[65])
{
    char src[96];
    int n = snprintf(src, sizeof(src),
                     "int zcl_bf_pool_tu_%u(void) { return %u; }\n",
                     idx, idx + 41u);
    if (n <= 0 || (size_t)n >= sizeof(src)) return false;
    uint8_t input_root[32];
    sha3_256((const uint8_t *)src, (size_t)n, input_root);
    if (!vcs_object_put_addressed(dir, input_root, (const uint8_t *)src,
                                  (size_t)n))
        return false;
    struct db_build_job job;
    struct db_build_action action;
    memset(&job, 0, sizeof(job));
    memset(&action, 0, sizeof(action));
    uint8_t raw[32];
    memset(raw, 0x33, sizeof(raw));
    raw[0] = (uint8_t)(idx + 1u);
    zcl_hex_encode(raw, sizeof(raw), job.source_sha256);
    raw[1] = 0x77;
    zcl_hex_encode(raw, sizeof(raw), job.source_cas_sha3);
    (void)snprintf(job.toolchain_sha3, sizeof(job.toolchain_sha3), "%s",
                   capsule_hex);
    (void)snprintf(job.profile, sizeof(job.profile), "dev-x86-64-v3");
    (void)snprintf(job.state, sizeof(job.state), "PLANNED");
    int64_t wall = (int64_t)platform_time_wall_unix();
    job.created_at = job.updated_at = wall;
    (void)snprintf(action.kind, sizeof(action.kind), "%s",
                   VCS_BUILD_ACTION_KIND_V1);
    (void)snprintf(action.state, sizeof(action.state), "SNAPSHOTTED");
    zcl_hex_encode(input_root, sizeof(input_root), action.input_root_sha3);
    (void)snprintf(action.target, sizeof(action.target), "%s",
                   VCS_BUILD_TARGET_V1);
    uint8_t flags[32], env[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(action.kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(action.kind, env))
        return false;
    zcl_hex_encode(flags, sizeof(flags), action.flags_sha3);
    zcl_hex_encode(env, sizeof(env), action.environment_sha3);
    (void)snprintf(action.virtual_workdir, sizeof(action.virtual_workdir),
                   "%s", VCS_BUILD_VIRTUAL_ROOT_V1);
    (void)snprintf(action.declared_outputs, sizeof(action.declared_outputs),
                   "%s", VCS_BUILD_OUTPUT_V1);
    (void)snprintf(action.resource_policy, sizeof(action.resource_policy),
                   "%s", VCS_BUILD_RESOURCE_POLICY_V1);
    action.created_at = action.updated_at = wall;
    if (!build_fabric_action_id(&job, &action, action.action_id).ok ||
        !build_fabric_job_id(&job, action.action_id, job.job_id).ok)
        return false;
    memcpy(action.job_id, job.job_id, sizeof(action.job_id));
    if (!build_fabric_plan(ndb, &job, &action).ok ||
        !build_fabric_submit(ndb, job.job_id, wall).ok)
        return false;
    memcpy(out_action_id, action.action_id, 65);
    return true;
}

struct bf_pool_barrier {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    unsigned in_flight;
    unsigned max_in_flight;
    unsigned total_entries;
    bool release;
    char all_actions[8][65];
};

static void bf_pool_record_hook(const char *action_id, const char *lease_id,
                                void *ctx)
{
    (void)lease_id;
    struct bf_pool_barrier *b = ctx;
    pthread_mutex_lock(&b->mu);
    unsigned idx = b->total_entries++;
    if (idx < 8u)
        (void)snprintf(b->all_actions[idx], sizeof(b->all_actions[idx]),
                       "%s", action_id ? action_id : "");
    pthread_mutex_unlock(&b->mu);
}

/* Runs inside build_fabric_worker_execute() -> bfw_attach_spawn() ->
 * bfw_cancel_requested(), after build_fabric_start() has moved the action to
 * RUNNING. Any mutex added after claim or around confined execution blocks the
 * second lane from entering here and fails the overlap check. */
static void bf_pool_confined_overlap_hook(void *ctx)
{
    struct bf_pool_barrier *b = ctx;
    pthread_mutex_lock(&b->mu);
    if (b->release) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    b->in_flight++;
    if (b->in_flight > b->max_in_flight)
        b->max_in_flight = b->in_flight;
    pthread_cond_broadcast(&b->cv);
    while (!b->release)
        pthread_cond_wait(&b->cv, &b->mu);
    b->in_flight--;
    pthread_mutex_unlock(&b->mu);
}

static int test_bf_worker_slot_accounting(void)
{
    int failures = 0;
    struct bf_tick_fixture f;
    memset(&f, 0, sizeof(f));
    const char *pkg_args[] = {"z23-test", "-packagehost=1"};
    const char *reset_args[] = {"z23-test"};
    bool store_open = false, swarm_wired = false, fixture_open = false;
    TEST("build_fabric: slot sizing, partial-spawn honesty, and zero-slot non-advertisement") {
        const uint64_t gib = UINT64_C(1024) * 1024u * 1024u;
        ASSERT_EQ(build_fabric_runtime_compute_slots(0u, 0u), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(1u, 0u), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(1u, 64u * gib), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(2u, 0u), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(8u, 0u), 7u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(8u, 4u * gib), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(8u, 2u * gib), 1u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(8u, 6u * gib), 2u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(8u, 8u * gib), 3u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(32u, 64u * gib), 31u);
        ASSERT_EQ(build_fabric_runtime_compute_slots(128u, 0u),
                  BUILD_FABRIC_RUNTIME_MAX_SLOTS);
        ASSERT_EQ(build_fabric_runtime_compute_slots(128u, 512u * gib),
                  BUILD_FABRIC_RUNTIME_MAX_SLOTS);

        ASSERT(bf_tick_fixture_open(&f, "slot_acct"));
        fixture_open = true;
        ASSERT(vcs_object_store_init(f.dir));
        ParseParameters(2, pkg_args);
        ASSERT(SetDataDir(f.dir));
        ASSERT(vcs_package_store_open_global());
        store_open = true;

        struct app_context app_ctx;
        memset(&app_ctx, 0, sizeof(app_ctx));
        app_ctx.build_worker = true;
        struct msg_processor mp;
        memset(&mp, 0, sizeof(mp));
        struct boot_svc_ctx svc = {
            .datadir = f.dir,
            .app_ctx = &app_ctx,
            .msg_processor = &mp,
        };
        boot_zcode_swarm_wire_network(&svc);
        swarm_wired = true;

        /* (A) Total spawn failure (0 of 4 started): runtime reports 0 and
         * boot_zcode_work_refresh advertises NO local worker capability. */
        build_fabric_runtime_stop_for_test();
        build_fabric_runtime_set_slot_override_for_test(4u);
        build_fabric_runtime_set_spawn_limit_for_test(0);
        build_fabric_runtime_set_workspace_for_test(f.dir);
        ASSERT(!build_fabric_runtime_register(true, f.dir).ok);
        ASSERT_EQ(build_fabric_runtime_worker_slots(), 0u);
        ASSERT_EQ(bf_runtime_state_int("worker_slots"), 0);
        int64_t wall = (int64_t)platform_time_wall_unix();
        ASSERT(boot_zcode_swarm_test_work_step(&svc, wall, true));
        struct vcs_zcode_work_node *work = vcs_zcode_work_node_global();
        ASSERT(work != NULL);
        ASSERT(vcs_zcode_work_node_peer_add(work, 41u));
        ASSERT(boot_zcode_swarm_test_work_step(&svc, wall, true));
        uint64_t peer_out = 0;
        uint8_t wire[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 41u, &peer_out,
                                                  wire, &wire_len));

        /* (B) Partial spawn (requested 4, only 2 start): diagnostics and
         * signed capability advertise actual started 2, never requested 4. */
        build_fabric_runtime_stop_for_test();
        build_fabric_runtime_set_slot_override_for_test(4u);
        build_fabric_runtime_set_spawn_limit_for_test(2);
        build_fabric_runtime_set_workspace_for_test(f.dir);
        ASSERT(build_fabric_runtime_register(true, f.dir).ok);
        ASSERT_EQ(build_fabric_runtime_worker_slots(), 2u);
        ASSERT_EQ(bf_runtime_state_int("worker_slots"), 2);
        int64_t ready_until_us = platform_time_monotonic_us() +
                                 INT64_C(15) * INT64_C(1000000);
        while (!build_fabric_runtime_worker_ready() &&
               platform_time_monotonic_us() < ready_until_us)
            platform_sleep_ms(50); /* real-clock: waiting for real worker pool enroll+recovery */
        ASSERT(build_fabric_runtime_worker_ready());
        ASSERT(boot_zcode_swarm_test_work_step(&svc, wall, true));
        ASSERT(vcs_zcode_work_node_next_outbound(work, 41u, &peer_out,
                                                 wire, &wire_len));
        ASSERT_EQ(peer_out, 41u);
        struct vcs_zcode_work_swarm_message msg;
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &msg));
        ASSERT_EQ(msg.type, VCS_ZCODE_WORK_SWARM_CAPABILITY);
        ASSERT_EQ(msg.body.capability.slots, 2u);
        ASSERT_EQ(msg.body.capability.queue_headroom, 2u);
        ASSERT_EQ(msg.body.capability.target,
                  VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3);
        ASSERT_EQ(msg.body.capability.confinement,
                  VCS_ZCODE_WORK_CONFINEMENT_V1_MASK);
        ASSERT_EQ(msg.body.capability.max_memory_bytes, 2u * gib);
        ASSERT_EQ(msg.body.capability.max_lease_seconds, 600u);

        /* (C) Stopping the pool withdraws the installed capability and drops
         * any unconsumed queued capability frames at once: an existing peer
         * with a queued frame (45u), a brand-new peer added immediately after
         * stop (42u), a peer added after a post-stop refresh (43u), and a peer
         * added after a racing stale publish attempt (44u) all receive ZERO
         * capability advertisement. */
        ASSERT(vcs_zcode_work_node_peer_add(work, 45u));
        build_fabric_runtime_stop_for_test();
        ASSERT_EQ(build_fabric_runtime_worker_slots(), 0u);
        ASSERT(!build_fabric_runtime_worker_ready());
        ASSERT_EQ(bf_runtime_state_int("worker_slots"), 0);
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 45u, &peer_out,
                                                  wire, &wire_len));
        ASSERT(vcs_zcode_work_node_peer_add(work, 42u));
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 42u, &peer_out,
                                                  wire, &wire_len));
        ASSERT(boot_zcode_swarm_test_work_step(&svc, wall + 1, true));
        ASSERT(vcs_zcode_work_node_peer_add(work, 43u));
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 41u, &peer_out,
                                                  wire, &wire_len));
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 43u, &peer_out,
                                                  wire, &wire_len));
        struct db_build_worker stale_worker;
        uint8_t stale_sk[32], stale_pk[32];
        ASSERT(build_fabric_worker_identity_load(f.dir, &stale_worker,
                                                 stale_sk, stale_pk).ok);
        ASSERT(build_fabric_runtime_publish_work_capability(
                   work, stale_sk, stale_pk, &msg.body.capability).ok);
        memory_cleanse(stale_sk, sizeof(stale_sk));
        ASSERT(vcs_zcode_work_node_peer_add(work, 44u));
        ASSERT(!vcs_zcode_work_node_next_outbound(work, 44u, &peer_out,
                                                  wire, &wire_len));
        PASS();
    } _test_next:;
    build_fabric_runtime_stop_for_test();
    if (swarm_wired) (void)boot_zcode_swarm_shutdown();
    if (store_open) vcs_package_store_close_global();
    ParseParameters(1, reset_args);
    if (fixture_open) bf_tick_fixture_close(&f);
    return failures;
}

static void bf_pool_wait_for_two_in_flight(struct bf_pool_barrier *b,
                                           unsigned *in_flight,
                                           unsigned *max_in_flight)
{
    int64_t deadline_us = platform_time_monotonic_us() +
                          INT64_C(20) * INT64_C(1000000);
    for (;;) {
        pthread_mutex_lock(&b->mu);
        *in_flight = b->in_flight;
        *max_in_flight = b->max_in_flight;
        pthread_mutex_unlock(&b->mu);
        if (*in_flight >= 2u || platform_time_monotonic_us() >= deadline_us)
            return;
        platform_sleep_ms(20); /* real-clock: waiting for two live worker lanes to enter confined spawn */
    }
}

static unsigned bf_pool_wait_all_accepted(struct node_db *ndb,
                                          char actions[3][65])
{
    int64_t deadline_us = platform_time_monotonic_us() +
                          INT64_C(60) * INT64_C(1000000);
    unsigned accepted = 0u;
    while (platform_time_monotonic_us() < deadline_us) {
        accepted = 0u;
        for (unsigned i = 0u; i < 3u; i++) {
            struct db_build_action row;
            if (db_build_action_find(ndb, actions[i], &row) &&
                strcmp(row.state, "ACCEPTED") == 0)
                accepted++;
        }
        if (accepted == 3u &&
            bf_runtime_state_int("worker_active_executions") == 0)
            return accepted;
        platform_sleep_ms(100); /* real-clock: waiting for real confined OS compiler subprocesses */
    }
    return accepted;
}

static bool bf_pool_wait_proof_issued(int64_t *issued, int64_t *issue_refused,
                                      int64_t *issuer_leaves,
                                      int64_t *rx_tickets)
{
    *issued = 0; *issue_refused = -1; *issuer_leaves = 0; *rx_tickets = 0;
    int64_t deadline_us = platform_time_monotonic_us() +
                          INT64_C(15) * INT64_C(1000000);
    while (platform_time_monotonic_us() < deadline_us) {
        struct json_value state;
        json_init(&state);
        if (build_fabric_dump_state_json(&state, NULL)) {
            const struct json_value *pr = json_get(&state, "proof");
            *issued = json_get_int(json_get(pr, "issued"));
            *issue_refused = json_get_int(json_get(pr, "issue_refused"));
            *issuer_leaves = json_get_int(json_get(pr, "issuer_leaves"));
            *rx_tickets = json_get_int(json_get(pr, "receiver_tickets"));
        }
        json_free(&state);
        if (*issued == 3) return true;
        platform_sleep_ms(50); /* real-clock: waiting for worker proof issuance flush */
    }
    return false;
}

static bool bf_pool_verify_head_checkpoint(const char *dir,
                                           const char head_hex[65],
                                           const uint8_t pk[32])
{
    struct vcs_package_store *store =
        vcs_package_store_open(dir, vcs_package_store_quota_bytes());
    if (!store) return false;
    uint8_t head_blob[32], cp_wire[VCS_PROOF_CHECKPOINT_WIRE_BYTES], cp_root[32];
    uint8_t zero32[32] = {0};
    struct vcs_proof_checkpoint_v1 head_cp;
    bool ok = zcl_hex_decode_lower(head_hex, head_blob, 32) &&
              vcs_proof_checkpoint_store_load(store, head_blob, pk, cp_wire,
                                              cp_root) &&
              vcs_proof_checkpoint_decode(cp_wire, sizeof(cp_wire), &head_cp) &&
              head_cp.leaf_count == 3u &&
              vcs_proof_checkpoint_signature_valid(&head_cp) &&
              memcmp(head_cp.prev_checkpoint_root, zero32, 32) != 0;
    vcs_package_store_close(store);
    return ok;
}

static bool bf_pool_verify_reopen_receiver(struct node_db *ndb, const char *dir,
                                           const char *worker_id,
                                           const uint8_t seed[32],
                                           const uint8_t pk[32])
{
    struct build_fabric_proof_context *vp = NULL;
    if (!build_fabric_proof_context_open(ndb, dir, worker_id, seed, &vp).ok)
        return false;
    struct build_fabric_proof_stats stats;
    build_fabric_proof_context_stats(vp, &stats);
    const struct vcs_proof_receiver *rx =
        build_fabric_proof_context_receiver(vp);
    bool ok = strcmp(stats.issuer_state, BUILD_FABRIC_PROOF_STATE_READY) == 0 &&
              strcmp(stats.receiver_state, BUILD_FABRIC_PROOF_STATE_READY) == 0 &&
              stats.issuer_leaves == 3u && stats.receiver_checkpoints == 3u &&
              stats.receiver_tickets == 3u && rx != NULL &&
              !vcs_proof_receiver_issuer_equivocating(rx, pk) &&
              !vcs_proof_receiver_issuer_history_incomplete(rx, pk);
    build_fabric_proof_context_close(vp);
    return ok;
}

static bool bf_pool_verify_linear_proof_chain(struct node_db *ndb,
                                              const char *dir)
{
    struct db_build_worker id_info, saved;
    uint8_t sk[32], pk[32], seed[32];
    if (!build_fabric_worker_identity_load_with_seed(
            dir, &id_info, sk, pk, seed).ok)
        return false;
    struct db_build_worker_proof_pending pending;
    bool ok = db_build_worker_proof_pending_find_checked(
                  ndb, id_info.worker_id, &pending) == 0 &&
              db_build_worker_find_checked(
                  ndb, id_info.worker_id, &saved) == 1 &&
              strlen(saved.proof_checkpoint_head_sha3) == 64u &&
              bf_pool_verify_head_checkpoint(
                  dir, saved.proof_checkpoint_head_sha3, pk) &&
              bf_pool_verify_reopen_receiver(
                  ndb, dir, id_info.worker_id, seed, pk);
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

static bool bf_pool_verify_exact_once(struct node_db *ndb,
                                      struct bf_pool_barrier *b,
                                      char actions[3][65])
{
    pthread_mutex_lock(&b->mu);
    unsigned total = b->total_entries;
    pthread_mutex_unlock(&b->mu);
    if (total != 3u) return false;
    for (unsigned i = 0u; i < 3u; i++) {
        struct db_build_action row;
        if (!db_build_action_find(ndb, actions[i], &row) ||
            strcmp(row.state, "ACCEPTED") != 0 || row.attempt_count != 1)
            return false;
        unsigned seen = 0u;
        for (unsigned k = 0u; k < total; k++)
            if (strcmp(b->all_actions[k], actions[i]) == 0) seen++;
        if (seen != 1u) return false;
    }
    return true;
}

static bool bf_pool_count_running(struct node_db *ndb, char actions[3][65],
                                  unsigned *running_out, unsigned *queued_out,
                                  char run_acts[2][65], char run_leases[2][65])
{
    *running_out = 0u; *queued_out = 0u;
    memset(run_acts, 0, 2u * 65u);
    memset(run_leases, 0, 2u * 65u);
    for (unsigned i = 0u; i < 3u; i++) {
        struct db_build_action row;
        if (!db_build_action_find(ndb, actions[i], &row)) return false;
        if (strcmp(row.state, "QUEUED") == 0) (*queued_out)++;
        else if (strcmp(row.state, "RUNNING") == 0) {
            if (*running_out < 2u) {
                memcpy(run_acts[*running_out], row.action_id, 65u);
                memcpy(run_leases[*running_out], row.lease_id, 65u);
            }
            (*running_out)++;
        }
    }
    return true;
}

static int test_bf_worker_pool_overlap(void)
{
    int failures = 0;
    struct bf_tick_fixture f;
    memset(&f, 0, sizeof(f));
    struct bf_pool_barrier barrier;
    memset(&barrier, 0, sizeof(barrier));
    pthread_mutex_init(&barrier.mu, NULL);
    pthread_cond_init(&barrier.cv, NULL);
    bool fixture_open = false, sync_changed = false;
    TEST("build_fabric: N=2 worker pool overlaps two actions, keeps third QUEUED, and issues a linear proof chain") {
        ASSERT(bf_tick_fixture_open(&f, "pool_overlap"));
        fixture_open = true;
        ASSERT(vcs_object_store_init(f.dir));
        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t capsule_root[32];
        char capsule_hex[65];
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_root));
        zcl_hex_encode(capsule_root, sizeof(capsule_root), capsule_hex);

        char actions[3][65];
        for (unsigned i = 0u; i < 3u; i++)
            ASSERT(bf_pool_plan_plain_tu(&f.ndb, f.dir, capsule_hex, i,
                                         actions[i]));

        ASSERT(sync_set_state(SYNC_HEADERS_DOWNLOAD, "bf pool overlap test"));
        ASSERT(sync_set_state(SYNC_AT_TIP, "bf pool overlap test"));
        sync_changed = true;

        build_fabric_runtime_stop_for_test();
        build_fabric_runtime_set_slot_override_for_test(2u);
        build_fabric_runtime_set_workspace_for_test(f.dir);
        build_fabric_runtime_set_execute_hook_for_test(bf_pool_record_hook,
                                                       &barrier);
        build_fabric_worker_test_before_owner_check(
            bf_pool_confined_overlap_hook, &barrier);
        ASSERT(build_fabric_runtime_register(true, f.dir).ok);
        ASSERT_EQ(build_fabric_runtime_worker_slots(), 2u);

        unsigned observed_in_flight = 0u, observed_max = 0u;
        bf_pool_wait_for_two_in_flight(&barrier, &observed_in_flight,
                                       &observed_max);
        ASSERT_EQ(observed_in_flight, 2u);
        ASSERT_EQ(observed_max, 2u);
        ASSERT_EQ(bf_runtime_state_int("worker_slots"), 2);
        ASSERT_EQ(bf_runtime_state_int("worker_active_executions"), 2);

        unsigned queued_count = 0u, running_count = 0u;
        char run_acts[2][65], run_leases[2][65];
        ASSERT(bf_pool_count_running(&f.ndb, actions, &running_count,
                                     &queued_count, run_acts, run_leases));
        ASSERT_EQ(running_count, 2u);
        ASSERT_EQ(queued_count, 1u);
        ASSERT(run_acts[0][0] && run_acts[1][0] &&
               strcmp(run_acts[0], run_acts[1]) != 0);
        ASSERT(run_leases[0][0] && run_leases[1][0] &&
               strcmp(run_leases[0], run_leases[1]) != 0);

        pthread_mutex_lock(&barrier.mu);
        barrier.release = true;
        pthread_cond_broadcast(&barrier.cv);
        pthread_mutex_unlock(&barrier.mu);

        ASSERT_EQ(bf_pool_wait_all_accepted(&f.ndb, actions), 3u);
        int64_t issued = 0, issue_refused = -1, issuer_leaves = 0, rx_tickets = 0;
        ASSERT(bf_pool_wait_proof_issued(&issued, &issue_refused,
                                         &issuer_leaves, &rx_tickets));
        ASSERT_EQ(issued, 3);
        ASSERT_EQ(issue_refused, 0);
        ASSERT_EQ(issuer_leaves, 3);
        ASSERT_EQ(rx_tickets, 3);
        ASSERT(bf_pool_verify_exact_once(&f.ndb, &barrier, actions));

        build_fabric_runtime_stop_for_test();
        build_fabric_worker_test_before_owner_check(NULL, NULL);
        ASSERT(bf_pool_verify_linear_proof_chain(&f.ndb, f.dir));
        PASS();
    } _test_next:;
    pthread_mutex_lock(&barrier.mu);
    barrier.release = true;
    pthread_cond_broadcast(&barrier.cv);
    pthread_mutex_unlock(&barrier.mu);
    build_fabric_runtime_stop_for_test();
    build_fabric_worker_test_before_owner_check(NULL, NULL);
    if (sync_changed) {
        (void)sync_set_state(SYNC_HEADERS_DOWNLOAD, "bf pool overlap cleanup");
        (void)sync_set_state(SYNC_IDLE, "bf pool overlap cleanup");
    }
    if (fixture_open) bf_tick_fixture_close(&f);
    pthread_cond_destroy(&barrier.cv);
    pthread_mutex_destroy(&barrier.mu);
    return failures;
}

static int bf_original_cases(bool wiring)
{
    if (!bf_proof_wiring_partition_valid()) return 1;
    int failures = bf_feedback_numbers();
    failures += test_bf_release_qual_pq();
    failures += test_bf_production_verifier_selection();
    failures += test_bf_input_closure_root();
    failures += test_bf_migration();
    failures += test_bf_candidate_query_errors();
    failures += test_bf_candidate_query_partial();
    failures += test_bf_lifecycle();
    failures += test_bf_proof_head_cas();
    failures += test_bf_proof_head_snapshot();
    failures += test_bf_proof_pending_migration();
    failures += test_bf_proof_pending();
    failures += test_bf_proof_pending_replay_quota();
    failures += test_bf_proof_pending_replay();
    failures += test_bf_proof_pending_publish_ancestor();
    failures += test_bf_proof_pending_publish_race();
    failures += test_bf_proof_pending_publish_missing_chunk();
    failures += bf_proof_history_cases();
    if (wiring) failures += bf_proof_wiring_cases();
    failures += test_bf_async_proof_events();
    failures += test_bf_async_timing_samples();
    failures += test_bf_async_timing_capacity();
    failures += test_bf_async_timing_overflow();
    failures += test_bf_validation();
    failures += test_bf_service();
    failures += test_bf_reproduction_plan();
    failures += test_bf_leases();
    failures += test_bf_superseded_settlement();
    failures += test_bf_interrupted_attempt(false);
    failures += test_bf_interrupted_attempt(true);
    failures += test_bf_recovery_renewal_race();
    failures += test_bf_lease_db_failures();
    failures += test_bf_requester_tick_idle_and_recovery();
    failures += test_bf_runtime_ticks_skip_held_connection();
    failures += test_bf_heartbeat_renewal_race();
    failures += test_bf_transition_renewal_race(true, NULL);
    failures += test_bf_transition_renewal_race(false, NULL);
    failures += test_bf_transition_renewal_race(false, "FAILED");
    failures += test_bf_transition_renewal_race(false, "LOCAL_FALLBACK");
    failures += test_bf_transition_renewal_race(false, "CANCELLED");
    failures += test_bf_running_job_lease(false);
    failures += test_bf_running_job_lease(true);
    failures += test_bf_running_job_receipt(0, "ACCEPTED");
    failures += test_bf_running_job_receipt(23, "FAILED");
    failures += test_bf_receipt_renewal_race(0);
    failures += test_bf_receipt_renewal_race(23);
    failures += test_bf_local_enrollment();
    failures += test_bf_toolchain_capture_cache();
    failures += test_bf_worker_enroll_off_boot_thread();
    failures += test_bf_assembler_identity_is_version();
    failures += test_bf_linker_identity_bound();
    failures += test_bf_execution_observation_codec();
    failures += test_bf_pq_observation_codec();
    failures += test_bf_worker_identity_capability_honesty();
    failures += test_bf_confined_worker();
    failures += test_bf_confined_test_worker();
    failures += test_bf_native();
    failures += test_bf_rest_http_errors();
    failures += test_bf_runtime_dump();
    failures += test_bf_content_contracts();
    failures += test_bf_proof_materialization();
    failures += test_bf_review_closure_roundtrip();
    failures += test_bf_reviewer_rpc_validation();
    failures += test_bf_review_observation_atomic();
    failures += test_bf_subordinate_work_admission();
    failures += test_bf_worker_admission_step();
    failures += test_bf_worker_slot_accounting();
    failures += test_bf_worker_pool_overlap();
    extern int test_build_fabric_review_bridge_cases(void);
    failures += test_build_fabric_review_bridge_cases();
    printf("=== build_fabric: %d failures ===\n", failures);
    return failures;
}

int bf_proof_wiring_shard(unsigned shard);
int test_build_fabric(void) { return bf_original_cases(true); }
int test_build_fabric_shard_01(void) { return bf_original_cases(false); }
int test_build_fabric_shard_02(void) { return bf_proof_wiring_shard(1); }
int test_build_fabric_shard_03(void) { return bf_proof_wiring_shard(2); }
int test_build_fabric_shard_04(void) { return bf_proof_wiring_shard(3); }
