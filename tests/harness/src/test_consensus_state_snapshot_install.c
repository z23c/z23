/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Atomic promotion tests for external zcl.consensus_state_bundle.v1 files. */

/* realpath() needs __USE_MISC; -D_POSIX_C_SOURCE=200809L alone does not
 * declare it. */
#define _DEFAULT_SOURCE

#include "test/test_core.h"
#include "../../../engine/composition/src/boot_cutover_startup_internal.h"
#include "../../../engine/composition/src/consensus_state_install_stage.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"
#include "util/thread_registry.h"
#include "wallet/wallet_lock.h"
#include "services/island_anchor.h"
#include "services/wallet_history_capability.h"
#include "services/wallet_history_manifest.h"
#include "config/flysync_island.h"
#include "test/test_flysync_island_common.h"
#include "primitives/block.h"
#include "test/snapshot_boot_fixture.h"

#include "coins/utxo_commitment.h"
#include "coins/coins_view.h"
#include "config/boot_datadir_lock.h"
#include "config/runtime.h"
#include "services/seed_integrity_gate.h"
#include "jobs/validate_headers_stage.h"
#include "services/chain_state_service.h"
#include "validation/chainstate.h"
#include "chain/checkpoints.h"
#include "chain/utxo_snapshot_loader.h"
#include "config/boot.h"
#include "config/boot_consensus_bundle_marker.h"
#include "config/consensus_state_install_runtime.h"
#include "config/boot_internal.h"
#include "util/boot_phase.h"
#include "wallet/wallet_sqlite.h"
#include "config/boot_snapshot_install.h"
#include "config/boot_snapshot_import.h"
#include "config/consensus_state_bundle_validate.h"
#include "config/consensus_state_install_verify_receipt.h"
#include "config/consensus_state_producer_receipt.h"
#include "config/consensus_state_replay_receipt.h"
#include "config/consensus_state_snapshot_export.h"
#include "config/consensus_state_snapshot_install.h"
#include "controllers/agent_security_posture.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "jobs/reducer_frontier.h"
#include "jobs/refold_progress.h"
#include "jobs/tip_finalize_stage.h"
#include "models/database.h"
#include "sapling/incremental_merkle_tree.h"
#include "services/consensus_state_publication_cas.h"
#include "services/nullifier_backfill_service.h"
#include "services/sync_benchmark_service.h"
#include "services/utxo_mirror_sync_service.h"
#include "json/json.h"
#include "storage/anchor_kv.h"
#include "storage/coins_kv.h"
#include "storage/consensus_db.h"
#include "storage/consensus_state_bundle_codec.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"

#include <sqlite3.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include "../../../engine/composition/src/consensus_state_snapshot_install_internal.h"
#include "../../../engine/composition/src/consensus_state_proof_prefix.h"

#define CSI_CHECK(label, expr) do {                                      \
    printf("consensus_state_install: %s... ", (label));                  \
    if (expr) printf("OK\n");                                           \
    else { printf("FAIL\n"); failures++; }                              \
} while (0)

struct csi_coin {
    uint8_t txid[32]; uint32_t vout; int64_t value; int32_t height;
    bool coinbase; uint8_t script[3]; size_t script_len;
};
struct csi_anchor {
    int pool; uint8_t root[32]; int64_t height;
    struct byte_stream blob;
};
struct csi_nf { int pool; uint8_t nf[32]; int64_t height; };
struct csi_fixture {
    char path[512];
    int32_t height; uint8_t block_hash[32]; bool complete; int64_t boundary;
    struct csi_coin coins[2]; size_t coin_count;
    uint8_t utxo_root[32]; int64_t supply;
    struct csi_anchor anchors[4]; size_t anchor_count;
    uint8_t anchor_digest[32];
    uint8_t frontier_root[2][32]; int64_t frontier_height[2];
    struct csi_nf nfs[2]; uint8_t nf_digest[32];
    int64_t sprout_cursor, sapling_cursor, nf_cursor, fold_cursor;
    struct consensus_state_source_receipt receipt;
    struct consensus_state_bundle_proof_summary
        proofs[CONSENSUS_STATE_BUNDLE_PROOF_COUNT];
    uint8_t proof[32], source[32], artifact[32];
};

static int csi_boot_gate_alias_checks(bool setup, const char *dot_alias,
                                      const char *symlink_alias,
                                      const char *canonical,
                                      const char *copy_dir)
{
    int failures = 0;
    bool is_canonical = false;
    CSI_CHECK("boot gate: $HOME/./ canonical alias refuses without owner gate",
              setup &&
              !boot_install_consensus_bundle_gate_allows_for_test(
                  dot_alias, NULL, &is_canonical) && is_canonical);
    is_canonical = false;
    CSI_CHECK("boot gate: symlink alias refuses without owner gate",
              setup &&
              !boot_install_consensus_bundle_gate_allows_for_test(
                  symlink_alias, NULL, &is_canonical) && is_canonical);
    is_canonical = false;
    CSI_CHECK("boot gate: non-exact canonical authorization refuses",
              setup &&
              !boot_install_consensus_bundle_gate_allows_for_test(
                  canonical, "0", &is_canonical) && is_canonical);
    is_canonical = false;
    CSI_CHECK("boot gate: exact canonical authorization admits canonical lane",
              setup && boot_install_consensus_bundle_gate_allows_for_test(
                  canonical, "1", &is_canonical) && is_canonical);
    is_canonical = true;
    CSI_CHECK("boot gate: distinct directory remains copy-proof",
              setup && boot_install_consensus_bundle_gate_allows_for_test(
                  copy_dir, NULL, &is_canonical) && !is_canonical);
    return failures;
}

static int boot_install_gate_alias_tests(const char *root)
{
    int failures = 0;
    char home[PATH_MAX], canonical[PATH_MAX], dot_alias[PATH_MAX];
    char symlink_alias[PATH_MAX], copy_dir[PATH_MAX];
    snprintf(home, sizeof(home), "%s/gate-home", root);
    snprintf(canonical, sizeof(canonical), "%s/.zclassic-c23", home);
    snprintf(dot_alias, sizeof(dot_alias), "%s/./.zclassic-c23", home);
    snprintf(symlink_alias, sizeof(symlink_alias), "%s/canonical-alias", root);
    snprintf(copy_dir, sizeof(copy_dir), "%s/copy-proof", root);

    const char *old_home = getenv("HOME");
    bool old_home_set = old_home != NULL;
    char old_home_copy[PATH_MAX];
    if (old_home_set)
        snprintf(old_home_copy, sizeof(old_home_copy), "%s", old_home);

    char canonical_real[PATH_MAX];
    bool setup = mkdir(home, 0700) == 0 && mkdir(canonical, 0700) == 0 &&
                 mkdir(copy_dir, 0700) == 0 &&
                 realpath(canonical, canonical_real) != NULL &&
                 symlink(canonical_real, symlink_alias) == 0 &&
                 setenv("HOME", home, 1) == 0;
    CSI_CHECK("boot gate: alias fixtures initialize", setup);

    failures += csi_boot_gate_alias_checks(setup, dot_alias, symlink_alias,
                                           canonical, copy_dir);

    if (old_home_set)
        (void)setenv("HOME", old_home_copy, 1);
    else
        (void)unsetenv("HOME");
    (void)unlink(symlink_alias);
    (void)rmdir(copy_dir);
    (void)rmdir(canonical);
    (void)rmdir(home);
    return failures;
}

/* Post-install node.db `utxos` mirror reset (icb_reset_utxo_mirror): the
 * mirror and its commitment cache are wiped and the sync cursor is forced to
 * a value that never matches a real coins_kv frontier. The mirror is a
 * derived projection, never a consensus input. */
static int boot_install_utxo_mirror_reset_tests(const char *root)
{
    int failures = 0;
    char node_path[512];
    snprintf(node_path, sizeof(node_path), "%s/mirror-reset-node.db", root);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool opened = node_db_open(&ndb, node_path);
    CSI_CHECK("mirror reset: node.db opens", opened);
    if (opened) {
        node_db_begin(&ndb);
        for (int i = 0; i < 10; i++) {
            char sql[256];
            snprintf(sql, sizeof(sql),
                "INSERT INTO utxos(txid, vout, height, value, script) "
                "VALUES(X'%032d', %d, %d, 100000, X'00')", i, i, i);
            node_db_exec(&ndb, sql);
        }
        node_db_commit(&ndb);
        node_db_exec(&ndb,
            "INSERT OR REPLACE INTO node_state(key,value) "
            "VALUES('utxo_commitment', X'AABBCCDD')");
        CSI_CHECK("mirror reset: sync cursor seeds to a positive height",
                  node_db_state_set_int(&ndb, UTXO_MIRROR_SYNC_CURSOR_KEY,
                                        12345));

        int64_t before = node_db_utxo_count(&ndb);
        CSI_CHECK("mirror reset: fixture seeds 10 utxos rows",
                  before == 10);

        CSI_CHECK("mirror reset: NULL ndb refuses",
                  !boot_install_consensus_bundle_reset_utxo_mirror_for_test(
                      NULL));

        bool reset_ok =
            boot_install_consensus_bundle_reset_utxo_mirror_for_test(&ndb);
        CSI_CHECK("mirror reset: reset reports success", reset_ok);

        int64_t after = node_db_utxo_count(&ndb);
        CSI_CHECK("mirror reset: utxos table wiped", after == 0);

        size_t clen = 0;
        uint8_t cbuf[64];
        bool commitment_present = node_db_state_get(
            &ndb, "utxo_commitment", cbuf, sizeof(cbuf), &clen);
        CSI_CHECK("mirror reset: utxo_commitment cache cleared",
                  !commitment_present);

        int64_t cursor = -100;
        bool cursor_found = node_db_state_get_int(
            &ndb, UTXO_MIRROR_SYNC_CURSOR_KEY, &cursor);
        CSI_CHECK("mirror reset: sync cursor forced to -1 (never a real "
                  "coins_kv frontier)",
                  cursor_found && cursor == -1);

        /* Idempotent: resetting an already-empty mirror is still success. */
        CSI_CHECK("mirror reset: idempotent on an already-empty mirror",
                  boot_install_consensus_bundle_reset_utxo_mirror_for_test(
                      &ndb));

        node_db_close(&ndb);
    }
    unlink(node_path);
    return failures;
}

static void fixture_proof_summaries(struct csi_fixture *f, uint8_t seed)
{
    static const char *const names[CONSENSUS_STATE_BUNDLE_PROOF_COUNT] = {
        "header_admit", "validate_headers", "body_fetch", "body_persist",
        "script_validate", "proof_validate", "utxo_apply", "tip_finalize",
    };
    static const bool hash_bound[CONSENSUS_STATE_BUNDLE_PROOF_COUNT] = {
        true, true, true, false, true, true, true, false,
    };
    for (size_t i = 0; i < CONSENSUS_STATE_BUNDLE_PROOF_COUNT; i++) {
        struct consensus_state_bundle_proof_summary *proof = &f->proofs[i];
        snprintf(proof->component, sizeof(proof->component), "%s", names[i]);
        proof->cursor = i == CONSENSUS_STATE_BUNDLE_PROOF_COUNT - 1
                            ? (uint64_t)f->height
                            : (uint64_t)f->height + 1;
        proof->first_height = 0;
        proof->last_height = f->height;
        proof->row_count = (uint64_t)f->height + 1;
        proof->hash_bound_count = hash_bound[i] ? proof->row_count : 0;
        for (size_t j = 0; j < 32; j++)
            proof->component_digest[j] =
                (uint8_t)(seed + 13u * i + j + 1u);
    }
    memcpy(f->proofs[0].component_digest,
           f->receipt.chain_corpus_digest, 32);
    consensus_state_bundle_proof_manifest_digest(
        f->proofs, CONSENSUS_STATE_BUNDLE_PROOF_COUNT, f->proof);
}

enum csi_fault {
    CSI_VALID = 0, CSI_WRONG_UTXO_ROOT, CSI_WRONG_SUPPLY,
    CSI_WRONG_ANCHOR_DIGEST, CSI_WRONG_NF_DIGEST, CSI_BAD_TREE_ROOT,
    CSI_BAD_COMPLETE_CURSOR, CSI_ZERO_PROOF, CSI_TEXT_ANCHOR_POOL,
    CSI_TEXT_NF_POOL, CSI_WRONG_FRONTIER_ROOT, CSI_WRONG_FRONTIER_HEIGHT,
    CSI_BAD_SOURCE_RECEIPT, CSI_BAD_SOURCE_EPOCH, CSI_UNKNOWN_PROFILE,
    CSI_EMBEDDED_BUNDLE_SCHEMA, CSI_EMBEDDED_RECEIPT_SCHEMA,
    CSI_TEXT_BLOCK_HASH, CSI_TEXT_PROOF_CURSOR, CSI_TEXT_COIN_VALUE,
    CSI_REAL_ANCHOR_HEIGHT, CSI_REAL_NF_HEIGHT,
    CSI_EXTRA_SCHEMA_OBJECT, CSI_EXTRA_SCHEMA_COLUMN, CSI_EMPTY_UTXO,
    CSI_DUPLICATE_NONFRONTIER_ANCHOR_HEIGHT,
    /* D1 tip-frontier-only anchor verification: a multi-height sprout pool with
     * a genuine non-tip row, then corruptions that exercise each layer of the
     * floor. */
    CSI_MULTIHEIGHT_VALID,
    CSI_CORRUPT_NONTIP_ANCHOR_TREE,
    CSI_CORRUPT_TIP_ANCHOR_TREE,
};

static bool bundle_codec_kat(void)
{
    static const uint8_t want_anchor[32] = {
        0xd3,0xfc,0xa6,0xc8,0x82,0xbb,0x5c,0x6b,
        0x19,0x41,0xd6,0xce,0x64,0x18,0xb5,0x8d,
        0x02,0x60,0x40,0xbb,0x4e,0x6b,0xb4,0xd0,
        0x2c,0x5b,0x01,0x55,0xd3,0x60,0x35,0x77,
    };
    static const uint8_t want_nf[32] = {
        0xc3,0x71,0x92,0x64,0xe8,0x75,0xde,0x6a,
        0xba,0x37,0x05,0x2a,0xeb,0xc9,0x8f,0x1e,
        0x5f,0x5b,0x71,0x18,0xd7,0xf4,0xd8,0x40,
        0x42,0x3b,0x6d,0x32,0xee,0x3a,0xc6,0x81,
    };
    static const uint8_t want_artifact[32] = {
        0xb8,0x57,0xf6,0x79,0xdb,0xb2,0xe5,0x4b,
        0x00,0xa5,0x05,0xc5,0x43,0xeb,0xb6,0x95,
        0xec,0xdf,0x24,0xa2,0xb4,0x53,0x7d,0xd1,
        0x6f,0x2b,0x67,0x62,0x9f,0x10,0x93,0x47,
    };
    static const uint8_t want_epoch[32] = {
        0x9c,0x27,0xe6,0x7b,0x5b,0x02,0x1d,0x09,
        0x3f,0x6d,0x5b,0x8d,0x66,0x04,0xb3,0x17,
        0x0b,0xe0,0xda,0x01,0xfc,0xce,0x13,0xdb,
        0xee,0xbc,0x1b,0x53,0xc8,0x56,0x96,0xf9,
    };
    static const uint8_t want_receipt[32] = {
        0x60,0x19,0xf1,0x3c,0xd3,0xd2,0xab,0xff,
        0x4c,0x76,0xc4,0x38,0x17,0xa2,0xda,0xcc,
        0x51,0x53,0x5b,0xf5,0x9a,0x4b,0x31,0x58,
        0x0b,0x0a,0x08,0xa2,0x65,0xba,0x4c,0x13,
    };
    static const uint8_t want_epoch_v2[32] = {
        0xdb,0x5e,0xd8,0xf9,0xa4,0x6c,0xc7,0xb6,
        0x9d,0x89,0xc7,0xee,0xc7,0x10,0x41,0xcf,
        0x91,0xc9,0x21,0x0a,0xf5,0x3b,0xbd,0x60,
        0xd3,0x82,0x9d,0x43,0x94,0xe0,0x8a,0xcc,
    };
    static const uint8_t want_receipt_v2[32] = {
        0xbe,0x4f,0x17,0x78,0x28,0x25,0x44,0x18,
        0xfe,0x87,0x8f,0x15,0x56,0x7c,0x87,0xf7,
        0x78,0x03,0x97,0x2c,0xa2,0xb7,0x76,0x0a,
        0x90,0x49,0x88,0xb5,0x2d,0x71,0x01,0xb8,
    };
    static const uint8_t want_proof[32] = {
        0x86,0x5a,0x26,0x90,0xa7,0xe0,0x41,0xa8,
        0x87,0x8f,0xdf,0xeb,0xbf,0xcb,0x1c,0x01,
        0x02,0x1c,0xe8,0x52,0xe9,0x3b,0x14,0xf7,
        0x9b,0xff,0x2e,0x8d,0xa7,0x46,0x01,0xd5,
    };
    uint8_t root[32], nf[32], tree[3] = {0xaa,0xbb,0xcc}, out[32];
    for (size_t i = 0; i < 32; i++) {
        root[i] = (uint8_t)i;
        nf[i] = (uint8_t)(32u + i);
    }
    struct sha3_256_ctx c;
    consensus_state_bundle_anchor_digest_begin(&c);
    consensus_state_bundle_anchor_digest_row(&c, 1, root, 9, tree, 3);
    sha3_256_finalize(&c, out);
    if (memcmp(out, want_anchor, 32) != 0)
        return false;
    consensus_state_bundle_nullifier_digest_begin(&c);
    consensus_state_bundle_nullifier_digest_row(&c, 0, nf, 11);
    sha3_256_finalize(&c, out);
    if (memcmp(out, want_nf, 32) != 0)
        return false;

    struct consensus_state_source_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    receipt.schema_version = CONSENSUS_STATE_SOURCE_RECEIPT_V1;
    for (size_t i = 0; i < 32; i++) {
        receipt.source_tree_root[i] = (uint8_t)i;
        receipt.running_binary_digest[i] = (uint8_t)(32u + i);
        receipt.toolchain_digest[i] = (uint8_t)(64u + i);
        receipt.build_inputs_digest[i] = (uint8_t)(96u + i);
        receipt.chain_corpus_digest[i] = (uint8_t)(128u + i);
    }
    snprintf(receipt.producer_commit, sizeof(receipt.producer_commit),
             "0123456789abcdef0123456789abcdef01234567");
    receipt.source_clean = true;
    receipt.validation_profile = CONSENSUS_STATE_VALIDATION_FULL;
    receipt.fold_cursor = 7;
    consensus_state_source_epoch_digest(&receipt,
                                        receipt.source_epoch_digest);
    if (memcmp(receipt.source_epoch_digest, want_epoch, 32) != 0)
        return false;
    consensus_state_source_receipt_digest(&receipt, out);
    if (memcmp(out, want_receipt, 32) != 0)
        return false;

    /* V2 authority is the 32-byte tree identity. Optional GitHub trace
     * metadata must not change either authoritative digest. */
    struct consensus_state_source_receipt receipt_v2 = receipt;
    receipt_v2.schema_version = CONSENSUS_STATE_SOURCE_RECEIPT_V2;
    receipt_v2.producer_commit[0] = '\0';
    uint8_t epoch_without_commit[32], receipt_without_commit[32];
    uint8_t epoch_with_commit[32], receipt_with_commit[32];
    consensus_state_source_epoch_digest(&receipt_v2, epoch_without_commit);
    memcpy(receipt_v2.source_epoch_digest, epoch_without_commit, 32);
    consensus_state_source_receipt_digest(&receipt_v2,
                                          receipt_without_commit);
    if (memcmp(epoch_without_commit, want_epoch_v2, 32) != 0 ||
        memcmp(receipt_without_commit, want_receipt_v2, 32) != 0)
        return false;
    snprintf(receipt_v2.producer_commit,
             sizeof(receipt_v2.producer_commit),
             "fedcba9876543210fedcba9876543210fedcba98");
    consensus_state_source_epoch_digest(&receipt_v2, epoch_with_commit);
    consensus_state_source_receipt_digest(&receipt_v2,
                                          receipt_with_commit);
    if (memcmp(epoch_without_commit, epoch_with_commit, 32) != 0 ||
        memcmp(receipt_without_commit, receipt_with_commit, 32) != 0)
        return false;
    struct consensus_state_bundle_proof_summary proof;
    memset(&proof, 0, sizeof(proof));
    snprintf(proof.component, sizeof(proof.component), "header_admit");
    proof.cursor = 8;
    proof.last_height = 7;
    proof.row_count = 8;
    proof.hash_bound_count = 8;
    for (size_t i = 0; i < 32; i++)
        proof.component_digest[i] = (uint8_t)i;
    consensus_state_bundle_proof_manifest_digest(&proof, 1, out);
    if (memcmp(out, want_proof, 32) != 0)
        return false;

    struct consensus_state_bundle_manifest m;
    memset(&m, 0, sizeof(m));
    m.format_version = CONSENSUS_STATE_BUNDLE_V1;
    m.height = 7;
    m.history_complete = true;
    m.source_clean = true;
    m.validation_profile = CONSENSUS_STATE_VALIDATION_FULL;
    m.utxo_count = 3;
    m.total_supply = 99;
    m.anchor_count = 4;
    m.sprout_frontier_height = 5;
    m.sapling_frontier_height = 6;
    m.nullifier_count = 5;
    m.source_fold_cursor = 8;
    for (size_t i = 0; i < 32; i++) {
        m.block_hash[i] = (uint8_t)i;
        m.utxo_root[i] = (uint8_t)(32u + i);
        m.anchor_digest[i] = (uint8_t)(64u + i);
        m.sprout_frontier_root[i] = (uint8_t)(96u + i);
        m.sapling_frontier_root[i] = (uint8_t)(128u + i);
        m.nullifier_digest[i] = (uint8_t)(160u + i);
        m.proof_manifest_digest[i] = (uint8_t)(192u + i);
        m.source_digest[i] = (uint8_t)(224u + i);
    }
    consensus_state_bundle_artifact_digest(&m, out);
    return memcmp(out, want_artifact, 32) == 0;
}

static void fixture_component_digests(struct csi_fixture *f)
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    f->supply = 0;
    for (size_t i = 0; i < f->coin_count; i++) {
        struct csi_coin *coin = &f->coins[i];
        utxo_commitment_sha3_write_record(
            &c, coin->txid, coin->vout, coin->value, coin->script,
            coin->script_len, (uint32_t)coin->height,
            coin->coinbase ? 1 : 0);
        f->supply += coin->value;
    }
    sha3_256_finalize(&c, f->utxo_root);

    consensus_state_bundle_anchor_digest_begin(&c);
    size_t order[4] = {0, 1, 2, 3};
    for (size_t i = 0; i < f->anchor_count; i++) {
        for (size_t j = i + 1; j < f->anchor_count; j++) {
            const struct csi_anchor *left = &f->anchors[order[i]];
            const struct csi_anchor *right = &f->anchors[order[j]];
            if (left->pool > right->pool ||
                (left->pool == right->pool &&
                 memcmp(left->root, right->root, 32) > 0)) {
                size_t swap = order[i];
                order[i] = order[j];
                order[j] = swap;
            }
        }
    }
    memset(f->frontier_root, 0, sizeof(f->frontier_root));
    f->frontier_height[0] = -1;
    f->frontier_height[1] = -1;
    for (size_t i = 0; i < f->anchor_count; i++) {
        const struct csi_anchor *anchor = &f->anchors[order[i]];
        consensus_state_bundle_anchor_digest_row(
            &c, (uint8_t)anchor->pool, anchor->root,
            (uint64_t)anchor->height, anchor->blob.data,
            (uint32_t)anchor->blob.size);
        if (anchor->height > f->frontier_height[anchor->pool]) {
            f->frontier_height[anchor->pool] = anchor->height;
            memcpy(f->frontier_root[anchor->pool], anchor->root, 32);
        }
    }
    sha3_256_finalize(&c, f->anchor_digest);

    consensus_state_bundle_nullifier_digest_begin(&c);
    for (size_t i = 0; i < 2; i++) {
        consensus_state_bundle_nullifier_digest_row(
            &c, (uint8_t)f->nfs[i].pool, f->nfs[i].nf,
            (uint64_t)f->nfs[i].height);
    }
    sha3_256_finalize(&c, f->nf_digest);
}

static void fixture_artifact_digest(struct csi_fixture *f)
{
    struct consensus_state_bundle_manifest m;
    memset(&m, 0, sizeof(m));
    m.format_version = CONSENSUS_STATE_BUNDLE_V1;
    m.height = f->height;
    memcpy(m.block_hash, f->block_hash, 32);
    m.history_complete = f->complete;
    m.source_clean = f->receipt.source_clean;
    m.validation_profile = f->receipt.validation_profile;
    m.activation_boundary = f->boundary;
    memcpy(m.utxo_root, f->utxo_root, 32);
    m.utxo_count = f->coin_count;
    m.total_supply = f->supply;
    memcpy(m.anchor_digest, f->anchor_digest, 32);
    m.anchor_count = f->anchor_count;
    memcpy(m.sprout_frontier_root,
           f->frontier_root[ANCHOR_POOL_SPROUT], 32);
    m.sprout_frontier_height = f->frontier_height[ANCHOR_POOL_SPROUT];
    memcpy(m.sapling_frontier_root,
           f->frontier_root[ANCHOR_POOL_SAPLING], 32);
    m.sapling_frontier_height = f->frontier_height[ANCHOR_POOL_SAPLING];
    memcpy(m.nullifier_digest, f->nf_digest, 32);
    m.nullifier_count = 2;
    m.sprout_source_cursor = f->sprout_cursor;
    m.sapling_source_cursor = f->sapling_cursor;
    m.nullifier_source_cursor = f->nf_cursor;
    m.source_fold_cursor = f->fold_cursor;
    memcpy(m.proof_manifest_digest, f->proof, 32);
    memcpy(m.source_digest, f->source, 32);
    consensus_state_bundle_artifact_digest(&m, f->artifact);
}

static bool fixture_init(struct csi_fixture *f, const char *dir,
                         const char *name, uint8_t seed, int height,
                         bool complete)
{
    memset(f, 0, sizeof(*f));
    f->receipt.schema_version = CONSENSUS_STATE_SOURCE_RECEIPT_V2;
    snprintf(f->path, sizeof(f->path), "%s/%s.bundle-v1.db", dir, name);
    f->height = height; f->complete = complete;
    f->coin_count = 2;
    f->anchor_count = 2;
    f->boundary = complete ? 0 : height;
    f->sprout_cursor = f->sapling_cursor = f->nf_cursor = complete ? 0 : height;
    f->fold_cursor = height + 1;
    for (size_t i = 0; i < 32; i++) {
        f->block_hash[i] = (uint8_t)(seed + i + 1u);
        f->receipt.source_tree_root[i] = (uint8_t)(seed + i + 5u);
        f->receipt.running_binary_digest[i] = (uint8_t)(seed + i + 37u);
        f->receipt.toolchain_digest[i] = (uint8_t)(seed + i + 69u);
        f->receipt.build_inputs_digest[i] = (uint8_t)(seed + i + 101u);
        f->receipt.chain_corpus_digest[i] = (uint8_t)(seed + i + 133u);
    }
    f->receipt.source_clean = true;
    f->receipt.validation_profile = CONSENSUS_STATE_VALIDATION_FULL;
    f->receipt.fold_cursor = f->fold_cursor;
    consensus_state_source_epoch_digest(&f->receipt,
                                        f->receipt.source_epoch_digest);
    consensus_state_source_receipt_digest(&f->receipt,
                                          f->receipt.receipt_digest);
    memcpy(f->source, f->receipt.receipt_digest, 32);
    fixture_proof_summaries(f, seed);
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 32; j++)
            f->coins[i].txid[j] = (uint8_t)(seed + i * 64u + j);
        f->coins[i].vout = (uint32_t)i;
        f->coins[i].value = 1000 + seed + (int64_t)i;
        f->coins[i].height = height - (int)i;
        f->coins[i].coinbase = i == 0;
        f->coins[i].script[0] = 0x51;
        f->coins[i].script[1] = seed;
        f->coins[i].script[2] = (uint8_t)i;
        f->coins[i].script_len = sizeof(f->coins[i].script);
    }
    struct incremental_merkle_tree trees[2];
    struct uint256 leaf, root;
    sprout_tree_init(&trees[0]); sapling_tree_init(&trees[1]);
    for (size_t j = 0; j < 32; j++)
        leaf.data[j] = (uint8_t)(seed ^ (uint8_t)(j * 3u + 7u));
    for (int pool = 0; pool <= 1; pool++) {
        stream_init(&f->anchors[pool].blob, 128);
        incremental_tree_append(&trees[pool], &leaf);
        if (!incremental_tree_serialize(&trees[pool],
                                        &f->anchors[pool].blob))
            return false;
        incremental_tree_root(&trees[pool], &root);
        f->anchors[pool].pool = pool;
        memcpy(f->anchors[pool].root, root.data, 32);
        f->anchors[pool].height = height;
        f->nfs[pool].pool = pool;
        f->nfs[pool].height = height - 2 + pool;
        for (size_t j = 0; j < 32; j++)
            f->nfs[pool].nf[j] = (uint8_t)(seed + pool * 48u + j + 9u);
    }
     /* Two extra valid Sprout trees stay dormant; the malformed-height case
      * enables them to build a root-sorted low/high/low sequence that the
      * UNIQUE(pool,height) schema must refuse. */
    for (size_t extra = 2; extra < 4; extra++) {
        for (size_t j = 0; j < 32; j++)
            leaf.data[j] = (uint8_t)(seed ^
                (uint8_t)(j * (extra + 3u) + 11u * extra));
        stream_init(&f->anchors[extra].blob, 256);
        incremental_tree_append(&trees[ANCHOR_POOL_SPROUT], &leaf);
        if (!incremental_tree_serialize(
                &trees[ANCHOR_POOL_SPROUT], &f->anchors[extra].blob))
            return false;
        incremental_tree_root(&trees[ANCHOR_POOL_SPROUT], &root);
        f->anchors[extra].pool = ANCHOR_POOL_SPROUT;
        memcpy(f->anchors[extra].root, root.data, 32);
        f->anchors[extra].height = height;
    }
    fixture_component_digests(f);
    fixture_artifact_digest(f);
    return true;
}

static void fixture_free(struct csi_fixture *f)
{
    for (size_t i = 0; i < 4; i++)
        stream_free(&f->anchors[i].blob);
    unlink(f->path);
}

static void fixture_duplicate_nonfrontier_anchor_height(struct csi_fixture *f)
{
    size_t sprout[3] = {0, 2, 3};
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = i + 1; j < 3; j++) {
            if (memcmp(f->anchors[sprout[i]].root,
                       f->anchors[sprout[j]].root, 32) > 0) {
                size_t swap = sprout[i];
                sprout[i] = sprout[j];
                sprout[j] = swap;
            }
        }
    }
    f->anchor_count = 4;
    f->anchors[sprout[0]].height = f->height - 1;
    f->anchors[sprout[1]].height = f->height;
    f->anchors[sprout[2]].height = f->height - 1;
}

/* Give the sprout pool two DISTINCT heights so pool 0 owns a genuine non-tip
 * row (anchors[0] at h-1) and a tip row (anchors[2] at h); sapling stays a
 * single tip row (anchors[1] at h). anchors[3] stays dormant. Both sprout
 * trees are already valid, serialized, and root-distinct from fixture_init. */
static void fixture_multiheight_sprout(struct csi_fixture *f)
{
    f->anchor_count = 3;
    f->anchors[0].height = f->height - 1;   /* non-tip sprout */
    f->anchors[2].height = f->height;       /* tip sprout      */
}

static bool exec_ok(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    bool ok = sqlite3_exec(db, sql, NULL, NULL, &err) == SQLITE_OK;
    if (err) sqlite3_free(err);
    return ok;
}

static void write_bundle_prepare_fixture(struct csi_fixture *f,
                                         enum csi_fault fault)
{
    chmod(f->path, 0600); unlink(f->path);
    if (fault == CSI_EMPTY_UTXO)
        f->coin_count = 0;
    if (fault == CSI_DUPLICATE_NONFRONTIER_ANCHOR_HEIGHT)
        fixture_duplicate_nonfrontier_anchor_height(f);
    if (fault == CSI_MULTIHEIGHT_VALID ||
        fault == CSI_CORRUPT_NONTIP_ANCHOR_TREE ||
        fault == CSI_CORRUPT_TIP_ANCHOR_TREE)
        fixture_multiheight_sprout(f);
    fixture_component_digests(f);
    if (fault == CSI_WRONG_UTXO_ROOT) f->utxo_root[0] ^= 0xff;
    if (fault == CSI_WRONG_SUPPLY) f->supply++;
    if (fault == CSI_WRONG_ANCHOR_DIGEST) f->anchor_digest[0] ^= 0xff;
    if (fault == CSI_WRONG_NF_DIGEST) f->nf_digest[0] ^= 0xff;
    if (fault == CSI_BAD_TREE_ROOT) {
        f->anchors[0].root[0] ^= 1;
        fixture_component_digests(f); /* digest matches the bad declared root */
    }
}

static void write_bundle_apply_digest_faults(struct csi_fixture *f,
                                             enum csi_fault fault)
{
    if (fault == CSI_CORRUPT_NONTIP_ANCHOR_TREE) {
        /* Trailing garbage on the NON-tip sprout row (anchors[0], height h-1):
         * a well-formed tree followed by a stray byte, so deserialize succeeds
         * but stream_remaining() != 0. The byte-integrity floor must refuse it
         * even though the tip-frontier-only restructure skips the Pedersen
         * recompute for non-tip rows. Recompute digests so anchor_digest
         * matches the corrupted bytes — isolating the byte floor as the SOLE
         * check that fires (not the whole-file/anchor digest). */
        stream_write_u8(&f->anchors[0].blob, 0xAB);
        fixture_component_digests(f);
    }
    if (fault == CSI_CORRUPT_TIP_ANCHOR_TREE) {
        /* Point the TIP sprout row (anchors[2], height h) at a DIFFERENT valid
         * tree (anchors[0]'s serialized bytes) while leaving its stored key
         * (anchors[2].root) intact. The bytes deserialize cleanly and leave no
         * remainder, so the byte floor passes; they Pedersen-hash to
         * anchors[0].root != the stored key, so ONLY the tip Pedersen recompute
         * can catch it. Recompute digests so anchor_digest matches, isolating
         * the tip binding as the sole check that fires. */
        memcpy(f->anchors[2].blob.data, f->anchors[0].blob.data,
               f->anchors[0].blob.size);
        f->anchors[2].blob.size = f->anchors[0].blob.size;
        fixture_component_digests(f);
    }
    if (fault == CSI_BAD_COMPLETE_CURSOR) f->sprout_cursor = 1;
    if (fault == CSI_ZERO_PROOF) memset(f->proof, 0, 32);
    if (fault == CSI_WRONG_FRONTIER_ROOT)
        f->frontier_root[ANCHOR_POOL_SAPLING][0] ^= 1;
    if (fault == CSI_WRONG_FRONTIER_HEIGHT)
        f->frontier_height[ANCHOR_POOL_SPROUT]--;
    if (fault == CSI_BAD_SOURCE_RECEIPT)
        f->receipt.receipt_digest[0] ^= 1;
    if (fault == CSI_BAD_SOURCE_EPOCH) {
        f->receipt.source_epoch_digest[0] ^= 1;
        consensus_state_source_receipt_digest(&f->receipt,
                                              f->receipt.receipt_digest);
        memcpy(f->source, f->receipt.receipt_digest, 32);
    }
    if (fault == CSI_UNKNOWN_PROFILE) {
        f->receipt.validation_profile = 3;
        consensus_state_source_receipt_digest(&f->receipt,
                                              f->receipt.receipt_digest);
        memcpy(f->source, f->receipt.receipt_digest, 32);
    }
    fixture_artifact_digest(f);
}

static bool write_bundle_create_anchor_nullifier_tables(sqlite3 *db,
                                                        enum csi_fault fault,
                                                        bool ok)
{
    if (ok)
        ok = exec_ok(db,
            fault == CSI_DUPLICATE_NONFRONTIER_ANCHOR_HEIGHT
                ? "CREATE TABLE anchors("
                  "pool INTEGER NOT NULL CHECK(pool IN(0,1)),"
                  "anchor BLOB NOT NULL,height INTEGER NOT NULL,"
                  "tree BLOB NOT NULL,PRIMARY KEY(pool,anchor)) WITHOUT ROWID;"
                : "CREATE TABLE anchors("
                  "pool INTEGER NOT NULL CHECK(pool IN(0,1)),"
                  "anchor BLOB NOT NULL,height INTEGER NOT NULL,"
                  "tree BLOB NOT NULL,PRIMARY KEY(pool,anchor),"
                  "UNIQUE(pool,height)) WITHOUT ROWID;");
    if (ok)
        ok = exec_ok(db,
        "CREATE TABLE nullifiers("
        "pool INTEGER NOT NULL CHECK(pool IN(0,1)),nf BLOB NOT NULL,"
        "height INTEGER NOT NULL,PRIMARY KEY(pool,nf)) WITHOUT ROWID;BEGIN");
    if (ok && (fault == CSI_TEXT_ANCHOR_POOL ||
               fault == CSI_TEXT_NF_POOL))
        ok = exec_ok(db, "PRAGMA ignore_check_constraints=ON");
    return ok;
}

static bool write_bundle_insert_coins(sqlite3 *db, struct csi_fixture *f,
                                      enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO coins VALUES(?,?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK;
    for (size_t i = 0; ok && i < f->coin_count; i++) {
        sqlite3_reset(st); sqlite3_clear_bindings(st);
        sqlite3_bind_blob(st,1,f->coins[i].txid,32,SQLITE_STATIC);
        sqlite3_bind_int64(st,2,f->coins[i].vout);
        if (fault == CSI_TEXT_COIN_VALUE && i == 0) {
            char numeric_prefix[48];
            snprintf(numeric_prefix, sizeof(numeric_prefix), "%lldx",
                     (long long)f->coins[i].value);
            sqlite3_bind_text(st,3,numeric_prefix,-1,SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_int64(st,3,f->coins[i].value);
        }
        if (f->coins[i].script_len == 0)
            ok = sqlite3_bind_zeroblob(st,4,0) == SQLITE_OK;
        else
            ok = sqlite3_bind_blob(st,4,f->coins[i].script,
                                   (int)f->coins[i].script_len,
                                   SQLITE_STATIC) == SQLITE_OK;
        sqlite3_bind_int(st,5,f->coins[i].height);
        sqlite3_bind_int(st,6,f->coins[i].coinbase?1:0);
        if (ok)
            ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st)
        sqlite3_finalize(st);
    st = NULL;
    return ok;
}

static bool write_bundle_insert_source_receipt(sqlite3 *db,
                                               struct csi_fixture *f,
                                               enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO source_receipt VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?)",
        -1,&st,NULL)==SQLITE_OK;
    if (ok) {
        int i=1;
        const char *receipt_schema =
            consensus_state_source_receipt_schema(
                f->receipt.schema_version);
        size_t commit_len = strnlen(f->receipt.producer_commit,
                                    sizeof(f->receipt.producer_commit));
        static const char bad_receipt_schema[] =
            CONSENSUS_STATE_SOURCE_RECEIPT_SCHEMA "\0junk";
        if (fault == CSI_EMBEDDED_RECEIPT_SCHEMA)
            sqlite3_bind_text(st,i++,bad_receipt_schema,
                              (int)sizeof(bad_receipt_schema)-1,
                              SQLITE_STATIC);
        else
            sqlite3_bind_text(st,i++,receipt_schema,-1,SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.source_epoch_digest,32,SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.source_tree_root,32,SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.running_binary_digest,32,
                          SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.toolchain_digest,32,SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.build_inputs_digest,32,
                          SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->receipt.chain_corpus_digest,32,
                          SQLITE_STATIC);
        sqlite3_bind_int(st,i++,f->receipt.source_clean?1:0);
        sqlite3_bind_int(st,i++,f->receipt.validation_profile);
        sqlite3_bind_text(st,i++,f->receipt.producer_commit,(int)commit_len,
                          SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,f->receipt.fold_cursor);
        sqlite3_bind_blob(st,i++,f->receipt.receipt_digest,32,SQLITE_STATIC);
        ok=sqlite3_step(st)==SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st) sqlite3_finalize(st);
    st = NULL;
    return ok;
}

static bool write_bundle_insert_proof_rows(sqlite3 *db, struct csi_fixture *f,
                                           enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO bundle_proof VALUES(?,?,?,?,?,?,?,?)",
        -1,&st,NULL)==SQLITE_OK;
    for (size_t row=0;ok&&row<CONSENSUS_STATE_BUNDLE_PROOF_COUNT;row++) {
        struct consensus_state_bundle_proof_summary *p=&f->proofs[row];
        sqlite3_reset(st); sqlite3_clear_bindings(st);
        sqlite3_bind_int(st,1,(int)row);
        sqlite3_bind_text(st,2,p->component,-1,SQLITE_STATIC);
        if (fault == CSI_TEXT_PROOF_CURSOR && row == 0) {
            char numeric_prefix[48];
            snprintf(numeric_prefix, sizeof(numeric_prefix), "%llux",
                     (unsigned long long)p->cursor);
            sqlite3_bind_text(st,3,numeric_prefix,-1,SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_int64(st,3,(sqlite3_int64)p->cursor);
        }
        sqlite3_bind_int64(st,4,p->first_height);
        sqlite3_bind_int64(st,5,p->last_height);
        sqlite3_bind_int64(st,6,(sqlite3_int64)p->row_count);
        sqlite3_bind_int64(st,7,(sqlite3_int64)p->hash_bound_count);
        sqlite3_bind_blob(st,8,p->component_digest,32,SQLITE_STATIC);
        ok=sqlite3_step(st)==SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st) sqlite3_finalize(st);
    st = NULL;
    return ok;
}

static bool write_bundle_insert_anchor_rows(sqlite3 *db, struct csi_fixture *f,
                                            enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO anchors VALUES(?,?,?,?)", -1, &st, NULL) == SQLITE_OK;
    for (size_t i = 0; ok && i < f->anchor_count; i++) {
        sqlite3_reset(st); sqlite3_clear_bindings(st);
        if (fault == CSI_TEXT_ANCHOR_POOL && i == 0)
            sqlite3_bind_text(st,1,"0x",-1,SQLITE_STATIC);
        else
            sqlite3_bind_int(st,1,f->anchors[i].pool);
        sqlite3_bind_blob(st,2,f->anchors[i].root,32,SQLITE_STATIC);
        if (fault == CSI_REAL_ANCHOR_HEIGHT && i == 0)
            sqlite3_bind_double(st,3,(double)f->anchors[i].height + 0.25);
        else
            sqlite3_bind_int64(st,3,f->anchors[i].height);
        sqlite3_bind_blob(st,4,f->anchors[i].blob.data,
                          (int)f->anchors[i].blob.size,SQLITE_STATIC);
        ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st)
        sqlite3_finalize(st);
    st = NULL;
    return ok;
}

static bool write_bundle_insert_nullifier_rows(sqlite3 *db,
                                               struct csi_fixture *f,
                                               enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO nullifiers VALUES(?,?,?)", -1, &st, NULL) == SQLITE_OK;
    for (size_t i = 0; ok && i < 2; i++) {
        sqlite3_reset(st); sqlite3_clear_bindings(st);
        if (fault == CSI_TEXT_NF_POOL && i == 0)
            sqlite3_bind_text(st,1,"0x",-1,SQLITE_STATIC);
        else
            sqlite3_bind_int(st,1,f->nfs[i].pool);
        sqlite3_bind_blob(st,2,f->nfs[i].nf,32,SQLITE_STATIC);
        if (fault == CSI_REAL_NF_HEIGHT && i == 0)
            sqlite3_bind_double(st,3,(double)f->nfs[i].height + 0.25);
        else
            sqlite3_bind_int64(st,3,f->nfs[i].height);
        ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st)
        sqlite3_finalize(st);
    st = NULL;
    return ok;
}

static bool write_bundle_insert_meta_row(sqlite3 *db, struct csi_fixture *f,
                                         enum csi_fault fault, bool ok)
{
    sqlite3_stmt *st = NULL;
    if (ok) ok = sqlite3_prepare_v2(db,
        "INSERT INTO bundle_meta VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        -1,&st,NULL)==SQLITE_OK;
    if (ok) {
        int i=1;
        static const char bad_bundle_schema[] =
            CONSENSUS_STATE_BUNDLE_SCHEMA "\0junk";
        if (fault == CSI_EMBEDDED_BUNDLE_SCHEMA)
            sqlite3_bind_text(st,i++,bad_bundle_schema,
                              (int)sizeof(bad_bundle_schema)-1,
                              SQLITE_STATIC);
        else
            sqlite3_bind_text(st,i++,CONSENSUS_STATE_BUNDLE_SCHEMA,-1,
                              SQLITE_STATIC);
        sqlite3_bind_int(st,i++,f->height);
        if (fault == CSI_TEXT_BLOCK_HASH)
            sqlite3_bind_text(st,i++,(const char *)f->block_hash,32,
                              SQLITE_STATIC);
        else
            sqlite3_bind_blob(st,i++,f->block_hash,32,SQLITE_STATIC);
        sqlite3_bind_int(st,i++,f->complete?1:0);
        sqlite3_bind_int(st,i++,f->receipt.source_clean?1:0);
        sqlite3_bind_int(st,i++,f->receipt.validation_profile);
        sqlite3_bind_int64(st,i++,f->boundary);
        sqlite3_bind_blob(st,i++,f->utxo_root,32,SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,(sqlite3_int64)f->coin_count);
        sqlite3_bind_int64(st,i++,f->supply); sqlite3_bind_blob(st,i++,f->anchor_digest,32,SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,(sqlite3_int64)f->anchor_count);
        sqlite3_bind_blob(st,i++,f->frontier_root[ANCHOR_POOL_SPROUT],32,SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,f->frontier_height[ANCHOR_POOL_SPROUT]);
        sqlite3_bind_blob(st,i++,f->frontier_root[ANCHOR_POOL_SAPLING],32,SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,f->frontier_height[ANCHOR_POOL_SAPLING]);
        sqlite3_bind_blob(st,i++,f->nf_digest,32,SQLITE_STATIC);
        sqlite3_bind_int64(st,i++,2); sqlite3_bind_int64(st,i++,f->sprout_cursor);
        sqlite3_bind_int64(st,i++,f->sapling_cursor); sqlite3_bind_int64(st,i++,f->nf_cursor);
        sqlite3_bind_int64(st,i++,f->fold_cursor); sqlite3_bind_blob(st,i++,f->proof,32,SQLITE_STATIC);
        sqlite3_bind_blob(st,i++,f->source,32,SQLITE_STATIC); sqlite3_bind_blob(st,i++,f->artifact,32,SQLITE_STATIC);
        ok = sqlite3_step(st)==SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    }
    if (st) sqlite3_finalize(st);
    return ok;
}

static bool write_bundle(struct csi_fixture *f, enum csi_fault fault)
{
    write_bundle_prepare_fixture(f, fault);
    write_bundle_apply_digest_faults(f, fault);

    sqlite3 *db = NULL;
    bool ok = sqlite3_open(f->path, &db) == SQLITE_OK && exec_ok(db,
        "CREATE TABLE bundle_meta("
        "singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
        "schema TEXT NOT NULL,height INTEGER NOT NULL,block_hash BLOB NOT NULL,"
        "history_complete INTEGER NOT NULL,source_clean INTEGER NOT NULL,"
        "validation_profile INTEGER NOT NULL,activation_boundary INTEGER NOT NULL,"
        "utxo_root BLOB NOT NULL,utxo_count INTEGER NOT NULL,"
        "total_supply INTEGER NOT NULL,anchor_digest BLOB NOT NULL,"
        "anchor_count INTEGER NOT NULL,sprout_frontier_root BLOB NOT NULL,"
        "sprout_frontier_height INTEGER NOT NULL,"
        "sapling_frontier_root BLOB NOT NULL,"
        "sapling_frontier_height INTEGER NOT NULL,"
        "nullifier_digest BLOB NOT NULL,nullifier_count INTEGER NOT NULL,"
        "sprout_source_cursor INTEGER NOT NULL,"
        "sapling_source_cursor INTEGER NOT NULL,"
        "nullifier_source_cursor INTEGER NOT NULL,"
        "source_fold_cursor INTEGER NOT NULL,"
        "proof_manifest_digest BLOB NOT NULL,source_digest BLOB NOT NULL,"
        "artifact_digest BLOB NOT NULL);"
        "CREATE TABLE source_receipt("
        "singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema TEXT NOT NULL,"
        "source_epoch_digest BLOB NOT NULL,source_tree_root BLOB NOT NULL,"
        "running_binary_digest BLOB NOT NULL,toolchain_digest BLOB NOT NULL,"
        "build_inputs_digest BLOB NOT NULL,chain_corpus_digest BLOB NOT NULL,"
        "source_clean INTEGER NOT NULL,validation_profile INTEGER NOT NULL,"
        "producer_commit TEXT NOT NULL,fold_cursor INTEGER NOT NULL,"
        "receipt_digest BLOB NOT NULL);"
        "CREATE TABLE bundle_proof("
        "ordinal INTEGER PRIMARY KEY,component TEXT NOT NULL UNIQUE,"
        "cursor INTEGER NOT NULL,first_height INTEGER NOT NULL,"
        "last_height INTEGER NOT NULL,row_count INTEGER NOT NULL,"
        "hash_bound_count INTEGER NOT NULL,component_digest BLOB NOT NULL);"
        "CREATE TABLE coins("
        "txid BLOB NOT NULL,vout INTEGER NOT NULL,value INTEGER NOT NULL,"
        "script BLOB NOT NULL,height INTEGER NOT NULL,is_coinbase INTEGER NOT NULL,"
        "PRIMARY KEY(txid,vout)) WITHOUT ROWID;"
        );
    ok = write_bundle_create_anchor_nullifier_tables(db, fault, ok);
    ok = write_bundle_insert_coins(db, f, fault, ok);
    ok = write_bundle_insert_source_receipt(db, f, fault, ok);
    ok = write_bundle_insert_proof_rows(db, f, fault, ok);
    ok = write_bundle_insert_anchor_rows(db, f, fault, ok);
    ok = write_bundle_insert_nullifier_rows(db, f, fault, ok);
    ok = write_bundle_insert_meta_row(db, f, fault, ok);
    if (ok && fault == CSI_EXTRA_SCHEMA_OBJECT)
        ok = exec_ok(db, "CREATE TABLE unexpected(payload BLOB)");
    if (ok && fault == CSI_EXTRA_SCHEMA_COLUMN)
        ok = exec_ok(db, "ALTER TABLE bundle_meta ADD COLUMN unexpected BLOB");
    ok = ok && exec_ok(db, ok ? "COMMIT" : "ROLLBACK");
    if (db) sqlite3_close(db);
    return ok && chmod(f->path, 0400) == 0;
}

static bool csi_active_is_rows_match(sqlite3 *db, const struct csi_fixture *f)
{
    for(int pool=0;pool<=1;pool++) {
        struct uint256 ar; memcpy(ar.data,f->anchors[pool].root,32);
        int64_t h=-1,c=-1; bool found=false,nff=false;
        if(anchor_kv_get(db,pool,&ar,NULL,&h)!=ANCHOR_KV_FOUND || h!=f->height ||
           !anchor_kv_activation_cursor(db,pool,&c,&found)||!found||c!=f->boundary||
           !nullifier_kv_get(db,f->nfs[pool].nf,pool,&nff,&h)||!nff||h!=f->nfs[pool].height)
            return false;
    }
    int64_t nc=-1; bool ncf=false;
    return nullifier_kv_activation_cursor(db,&nc,&ncf)&&ncf&&nc==f->boundary;
}

static bool active_is(sqlite3 *db, const struct csi_fixture *f)
{
    uint8_t root[32]; int64_t txs=0,outs=0,supply=0;
    if (coins_kv_count(db)!=2 || coins_kv_commitment(db,root)!=0 ||
        memcmp(root,f->utxo_root,32)!=0 ||
        !coins_kv_setinfo(db,&txs,&outs,&supply) || supply!=f->supply)
        return false;
    return csi_active_is_rows_match(db, f);
}

static bool seed_active(sqlite3 *db, const struct csi_fixture *f)
{
    if (!coins_kv_ensure_schema(db) || !progress_meta_table_ensure(db) ||
        !anchor_kv_ensure_schema(db) || !nullifier_kv_ensure_schema(db) ||
        !anchor_kv_initialize_history(db, f->boundary) ||
        !nullifier_kv_initialize_history(db, f->boundary))
        return false;
    for (size_t i = 0; i < 2; i++) {
        if (!coins_kv_add(db, f->coins[i].txid, f->coins[i].vout,
                          f->coins[i].value, f->coins[i].height,
                          f->coins[i].coinbase, f->coins[i].script,
                          f->coins[i].script_len))
            return false;
        struct incremental_merkle_tree tree;
        if (f->anchors[i].pool == ANCHOR_POOL_SPROUT)
            sprout_tree_init(&tree);
        else
            sapling_tree_init(&tree);
        struct byte_stream stream;
        stream_init_from_data(&stream, f->anchors[i].blob.data,
                              f->anchors[i].blob.size);
        if (!incremental_tree_deserialize(&tree, &stream) ||
            stream_remaining(&stream) != 0 ||
            !anchor_kv_add_tree(db, f->anchors[i].pool, &tree,
                                f->anchors[i].height) ||
            !nullifier_kv_add(db, f->nfs[i].nf, f->nfs[i].pool,
                              f->nfs[i].height))
            return false;
    }
    return true;
}

static bool install(sqlite3 *db, struct csi_fixture *f,
                    enum consensus_state_install_failpoint fp,
                    enum consensus_state_install_status want)
{
    struct consensus_state_snapshot_install_request req;
    memset(&req, 0, sizeof(req));
    req.bundle_path = f->path;
    req.expected_height = f->height;
    memcpy(req.expected_block_hash, f->block_hash, 32);
    req.failpoint = fp;
    struct consensus_state_install_result result;
    bool ok=consensus_state_snapshot_install(db,&req,&result);
    return !ok && result.status==want;
}

static bool digest_nonzero(const uint8_t digest[32])
{
    uint8_t any=0;
    for(size_t i=0;i<32;i++) any|=digest[i];
    return any!=0;
}

static bool candidate_file_digest(const char *path,uint8_t out[32])
{
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) return false;
    struct sha3_256_ctx context; sha3_256_init(&context);
    uint8_t buffer[4096]; bool ok=true;
    for(;;) {
        ssize_t n=read(fd,buffer,sizeof(buffer));
        if(n>0) { sha3_256_write(&context,buffer,(size_t)n); continue; }
        if(n==0) break;
        if(errno==EINTR) continue;
        ok=false; break;
    }
    if(close(fd)!=0) ok=false;
    if(ok) sha3_256_finalize(&context,out);
    return ok;
}

static int candidate_staging_count(const char *dir)
{
    DIR *stream=opendir(dir);
    if(!stream) return -1;
    int count=0;
    struct dirent *entry;
    while((entry=readdir(stream))!=NULL)
        if(strncmp(entry->d_name,".zcl-consensus-candidate-",25)==0)
            count++;
    closedir(stream);
    return count;
}

static int prior_generation_count(const char *dir)
{
    /* A4: the prior-generation backup is a VACUUM of the consensus.db kernel. */
    static const char prefix[] = "consensus.db.preinstall.";
    DIR *stream = opendir(dir);
    if (!stream)
        return -1;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(stream)) != NULL) {
        if (strncmp(entry->d_name, prefix, sizeof(prefix) - 1) == 0)
            count++;
    }
    closedir(stream);
    return count;
}

static bool candidate_output_absent(int dirfd,const char *name)
{
    struct stat st; errno=0;
    return fstatat(dirfd,name,&st,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT;
}

struct candidate_sidecar_hook {
    int dirfd;
    const char *name;
    bool created;
};

struct candidate_retained_writer_hook {
    int dirfd;
    int writer_fd;
    bool ran;
};

static int candidate_retained_writer_dup_floor(void)
{
    long limit = sysconf(_SC_OPEN_MAX);
    if (limit > 1024)
        return 1024;
    if (limit > 16)
        return (int)(limit / 2);
    return 3;
}

struct activate_retained_writer_hook {
    int writer_fd;
    bool ran;
    bool mutated;
};

struct activate_transient_restore_hook {
    int writer_fd;
    sqlite3 *progress_db;
    bool ran;
    bool source_mutated;
    bool source_restored;
    bool destination_mutated;
};

struct activate_boundary_commit_hook {
    sqlite3 *writer;
    bool ran;
    bool committed;
};

static void candidate_create_sidecar(void *opaque)
{
    struct candidate_sidecar_hook *hook=opaque;
    if(!hook) return;
    int fd=openat(hook->dirfd,hook->name,
                  O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    hook->created=fd>=0;
    if(fd>=0) close(fd);
}

static void candidate_retain_staging_writer(void *opaque, int fd)
{
    struct candidate_retained_writer_hook *hook=opaque;
    hook->ran=true;
    struct stat dir_st,st;
    int flags=fd>=0?fcntl(fd,F_GETFL):-1;
    if(flags<0||(flags&O_ACCMODE)!=O_RDWR||
       fstat(hook->dirfd,&dir_st)!=0||fstat(fd,&st)!=0||
       !S_ISREG(st.st_mode)||st.st_nlink!=0||st.st_dev!=dir_st.st_dev)
        return;
    hook->writer_fd=fcntl(fd,F_DUPFD_CLOEXEC,
                          candidate_retained_writer_dup_floor());
}

static void activate_mutate_retained_writer(void *opaque)
{
    struct activate_retained_writer_hook *hook = opaque;
    if (!hook)
        return;
    hook->ran = true;
    struct stat st;
    const uint8_t byte = 0xa5;
    hook->mutated = hook->writer_fd >= 0 &&
                    fstat(hook->writer_fd, &st) == 0 &&
                    pwrite(hook->writer_fd, &byte, 1, st.st_size) == 1;
}

/* Model the result of a retained writer presenting one transient source row
 * during the stream and restoring the exact artifact bytes before the final
 * source rehash. The destination mutation is intentional: the pre-COMMIT
 * destination commitment check, not source stability, must reject it. */
static void activate_transient_restore_and_corrupt_destination(void *opaque)
{
    struct activate_transient_restore_hook *hook = opaque;
    if (!hook)
        return;
    hook->ran = true;

    uint8_t original = 0;
    if (hook->writer_fd >= 0 &&
        pread(hook->writer_fd, &original, 1, 0) == 1) {
        uint8_t changed = (uint8_t)(original ^ 0xffu);
        hook->source_mutated =
            pwrite(hook->writer_fd, &changed, 1, 0) == 1;
        if (hook->source_mutated)
            hook->source_restored =
                pwrite(hook->writer_fd, &original, 1, 0) == 1;
    }

    static const char sql[] =
        "UPDATE nullifiers SET height=height+1 "
        "WHERE nf=(SELECT nf FROM nullifiers ORDER BY pool,nf LIMIT 1) "
        "AND pool=(SELECT pool FROM nullifiers ORDER BY pool,nf LIMIT 1)";
    hook->destination_mutated = hook->progress_db &&
        sqlite3_exec(hook->progress_db, sql, NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_changes(hook->progress_db) == 1; // raw-sql-ok:test-fixture-seeding
}

static void activate_commit_between_backup_and_begin(void *opaque)
{
    struct activate_boundary_commit_hook *hook = opaque;
    if (!hook)
        return;
    hook->ran = true;
    hook->committed = hook->writer &&
        sqlite3_exec(
            hook->writer,
            "INSERT OR REPLACE INTO progress_meta(key,value) "
            "VALUES('activate_boundary_race',x'01')",
            NULL, NULL, NULL) == SQLITE_OK; // raw-sql-ok:test-fixture-seeding
}

static bool candidate_build(
    const struct consensus_state_artifact_evidence *artifact,int dirfd,
    const char *name,enum consensus_state_candidate_failpoint failpoint,
    struct consensus_state_candidate_result *result)
{
    struct consensus_state_candidate_request request;
    memset(&request,0,sizeof(request));
    request.output_dir_fd=dirfd;
    request.output_name=name;
    request.failpoint=failpoint;
    return consensus_state_snapshot_candidate_build(artifact,&request,result);
}

struct candidate_thread_fixture {
    const struct consensus_state_artifact_evidence *artifact;
    int dirfd;
    const char *name;
    struct consensus_state_candidate_result result;
    bool built;
};

static void *candidate_build_thread(void *opaque)
{
    struct candidate_thread_fixture *thread=opaque;
    thread->built=candidate_build(thread->artifact,thread->dirfd,thread->name,
                                  CONSENSUS_CANDIDATE_FAIL_NONE,
                                  &thread->result);
    return NULL;
}

static bool candidate_query_i64(sqlite3 *db,const char *sql,int64_t *out)
{
    sqlite3_stmt *stmt=NULL;
    if(sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)!=SQLITE_OK) return false;
    bool ok=sqlite3_step(stmt)==SQLITE_ROW; // raw-sql-ok:test-read-only-assertion
    if(ok) *out=sqlite3_column_int64(stmt,0);
    if(ok) ok=sqlite3_step(stmt)==SQLITE_DONE; // raw-sql-ok:test-read-only-assertion
    sqlite3_finalize(stmt);
    return ok;
}

static bool candidate_query_blob32(sqlite3 *db, const char *sql,
                                   uint8_t out[32])
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_step(stmt) == SQLITE_ROW && // raw-sql-ok:test-read-only-assertion
              sqlite3_column_type(stmt, 0) == SQLITE_BLOB &&
              sqlite3_column_bytes(stmt, 0) == 32;
    if (ok)
        memcpy(out, sqlite3_column_blob(stmt, 0), 32);
    if (ok)
        ok = sqlite3_step(stmt) == SQLITE_DONE; // raw-sql-ok:test-read-only-assertion
    sqlite3_finalize(stmt);
    return ok;
}

static bool csi_candidate_meta_matches(
    sqlite3 *db,const struct csi_fixture *f,const uint8_t admission[32],
    bool ok)
{
    sqlite3_stmt *stmt=NULL;
    if(ok) ok=sqlite3_prepare_v2(db,
        "SELECT schema,artifact_digest,admission_receipt_digest "
        "FROM consensus_state_candidate_meta WHERE singleton=1",
        -1,&stmt,NULL)==SQLITE_OK&&
        sqlite3_step(stmt)==SQLITE_ROW; // raw-sql-ok:test-read-only-assertion
    if(ok) {
        const char *schema=(const char *)sqlite3_column_text(stmt,0);
        const void *artifact=sqlite3_column_blob(stmt,1);
        const void *receipt=sqlite3_column_blob(stmt,2);
        ok=schema&&strcmp(schema,CONSENSUS_STATE_CANDIDATE_SCHEMA)==0&&
           artifact&&receipt&&sqlite3_column_bytes(stmt,1)==32&&
           sqlite3_column_bytes(stmt,2)==32&&
           memcmp(artifact,f->artifact,32)==0&&memcmp(receipt,admission,32)==0;
    }
    if(stmt) sqlite3_finalize(stmt);
    return ok;
}

static bool csi_candidate_source_receipt_matches(
    sqlite3 *db,const struct csi_fixture *f,const uint8_t admission[32])
{
    sqlite3_stmt *stmt=NULL;
    bool ok=sqlite3_prepare_v2(db,
        "SELECT schema,receipt_digest FROM consensus_state_source_receipt "
        "WHERE singleton=1",-1,&stmt,NULL)==SQLITE_OK&&
        sqlite3_step(stmt)==SQLITE_ROW; // raw-sql-ok:test-read-only-assertion
    if(ok) {
        const char *schema=(const char *)sqlite3_column_text(stmt,0);
        const void *digest=sqlite3_column_blob(stmt,1);
        const char *expected_schema = consensus_state_source_receipt_schema(
            f->receipt.schema_version);
        ok=schema&&expected_schema&&strcmp(schema,expected_schema)==0&&
           digest&&sqlite3_column_bytes(stmt,1)==32&&
           memcmp(digest,f->receipt.receipt_digest,32)==0;
    }
    if(stmt) sqlite3_finalize(stmt);
    stmt=NULL;
    return csi_candidate_meta_matches(db,f,admission,ok);
}

static bool csi_candidate_stage_logs_match(
    sqlite3 *db,const struct csi_fixture *f,const uint8_t admission[32])
{
    int64_t count=-1;
    char sql[256];
    snprintf(sql,sizeof(sql),
        "SELECT count(*) FROM stage_cursor WHERE "
        "(name='tip_finalize' AND cursor=%d) OR "
        "(name!='tip_finalize' AND cursor=%d)",f->height,f->height+1);
    if(!candidate_query_i64(db,"SELECT count(*) FROM stage_cursor",&count)||
       count!=8||
       !candidate_query_i64(db,sql,&count)||count!=8)
        return false;
    snprintf(sql,sizeof(sql),
        "SELECT count(*) FROM utxo_apply_log WHERE height=%d AND "
        "status='anchor' AND ok=1",f->height);
    if(!candidate_query_i64(db,sql,&count)||count!=1) return false;
    snprintf(sql,sizeof(sql),
        "SELECT count(*) FROM tip_finalize_log WHERE height=%d AND "
        "status='anchor' AND ok=1 AND tip_hash IS NOT NULL",f->height);
    if(!candidate_query_i64(db,sql,&count)||count!=1) return false;
    return csi_candidate_source_receipt_matches(db,f,admission);
}

static bool candidate_progress_parity(
    sqlite3 *db,const struct csi_fixture *f,const uint8_t admission[32])
{
    int32_t applied=-1; bool found=false;
    if(!coins_kv_get_applied_height(db,&applied,&found)||!found||
       applied!=f->height+1||!coins_kv_contains_refold_marker(db))
        return false;
    for(int pool=0;pool<=1;pool++) {
        int64_t cursor=-1; bool cursor_found=false;
        if(!anchor_kv_activation_cursor(db,pool,&cursor,&cursor_found)||
           !cursor_found||cursor!=0) return false;
    }
    int64_t cursor=-1; bool cursor_found=false;
    if(!nullifier_kv_activation_cursor(db,&cursor,&cursor_found)||
       !cursor_found||cursor!=0) return false;
    return csi_candidate_stage_logs_match(db,f,admission);
}

/* Lower the compiled SHA3-checkpoint finality floor so the H*-climb leg below
 * can drive the reducer at a small fixture height (the production floor is the
 * mainnet checkpoint at 3,056,758). Mirror-declared, exactly as the sibling
 * export test does. */
void reducer_frontier_test_set_compiled_anchor(int32_t height);

/* H*-climb fixture helpers: seed the anchor's trust row, then fold stage
 * evidence forward and watch reducer_frontier_compute_hstar climb. They write
 * the stage-log image directly (test scaffolding), hence the raw-sql-ok
 * markers. */

/* A per-height 32-byte hash all stage receipts at that height AGREE on, so the
 * C3 hash-binding split scan never caps the climb. */
static void hs_synth_hash(uint8_t out[32], int32_t h)
{
    memset(out, 0, 32);
    out[0] = (uint8_t)(h & 0xff);
    out[1] = (uint8_t)((h >> 8) & 0xff);
    out[2] = (uint8_t)((h >> 16) & 0xff);
    out[3] = (uint8_t)((h >> 24) & 0xff);
    out[31] = 0x5c;
}

/* Materialize the stage-log tables with the EXACT production DDL. ACTIVATE
 * clears (and never creates) these derived logs, so on the cured store they are
 * absent; IF NOT EXISTS keeps this safe if a table is already present. */
static bool hs_ensure_forward_schema(sqlite3 *db)
{
    return exec_ok(db,
        "CREATE TABLE IF NOT EXISTS header_admit_log("
        "height INTEGER PRIMARY KEY,hash BLOB NOT NULL,parent_hash BLOB,"
        "admitted_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS validate_headers_log("
        "height INTEGER PRIMARY KEY,hash BLOB NOT NULL,ok INTEGER NOT NULL,"
        "fail_reason TEXT,validated_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS script_validate_log("
        "height INTEGER PRIMARY KEY,status TEXT NOT NULL,ok INTEGER NOT NULL,"
        "tx_count INTEGER NOT NULL,input_count INTEGER NOT NULL,"
        "first_failure_txid BLOB,first_failure_vin INTEGER,"
        "first_failure_serror INTEGER,validated_at INTEGER NOT NULL,"
        "block_hash BLOB,source_epoch_digest BLOB);"
        "CREATE TABLE IF NOT EXISTS body_persist_log("
        "height INTEGER PRIMARY KEY,source TEXT NOT NULL,ok INTEGER NOT NULL,"
        "persisted_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS proof_validate_log("
        "height INTEGER PRIMARY KEY,status TEXT NOT NULL,ok INTEGER NOT NULL,"
        "sapling_spends_total INTEGER NOT NULL,"
        "sapling_outputs_total INTEGER NOT NULL,"
        "sprout_joinsplits_total INTEGER NOT NULL,block_hash BLOB,"
        "source_epoch_digest BLOB,first_failure_txid BLOB,"
        "first_failure_proof_type TEXT,validated_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS utxo_apply_log("
        "height INTEGER PRIMARY KEY,status TEXT NOT NULL,ok INTEGER NOT NULL,"
        "spent_count INTEGER NOT NULL,added_count INTEGER NOT NULL,"
        "total_value_delta INTEGER NOT NULL,first_failure_kind TEXT,"
        "first_failure_detail BLOB,applied_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS utxo_apply_delta("
        "height INTEGER PRIMARY KEY,branch_hash BLOB NOT NULL,"
        "spent_blob BLOB NOT NULL,added_blob BLOB NOT NULL);"
        "CREATE TABLE IF NOT EXISTS tip_finalize_log("
        "height INTEGER PRIMARY KEY,status TEXT NOT NULL,ok INTEGER NOT NULL,"
        "work_delta_high INTEGER NOT NULL,work_delta_low INTEGER NOT NULL,"
        "utxo_size_after INTEGER NOT NULL,reorg_depth INTEGER NOT NULL,"
        "finalized_at INTEGER NOT NULL,tip_hash BLOB);");
}

/* Insert one row binding ?1=height and (if hash!=NULL) ?2=the 32-byte hash. */
static bool hs_ins(sqlite3 *db, const char *sql, int32_t h,
                   const uint8_t *hash)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "[hs] prepare failed: %s\n", sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_int(st, 1, h);
    if (hash)
        sqlite3_bind_blob(st, 2, hash, 32, SQLITE_STATIC);
    bool ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    if (!ok)
        fprintf(stderr, "[hs] step h=%d failed: %s\n", h, sqlite3_errmsg(db));
    sqlite3_finalize(st);
    return ok;
}

/* Fold one fully-consistent ok=1 height across every contiguity + C3 log, all
 * bound to the same per-height hash. */
static bool hs_put_forward_stage_evidence(sqlite3 *db, int32_t h)
{
    uint8_t hh[32];
    hs_synth_hash(hh, h);
    return hs_ins(db,
            "INSERT INTO validate_headers_log(height,hash,ok,validated_at) "
            "VALUES(?1,?2,1,0)", h, hh) &&
        hs_ins(db,
            "INSERT INTO script_validate_log(height,status,ok,tx_count,"
            "input_count,validated_at,block_hash) "
            "VALUES(?1,'verified',1,0,0,0,?2)", h, hh) &&
        hs_ins(db,
            "INSERT INTO body_persist_log(height,source,ok,persisted_at) "
            "VALUES(?1,'test',1,0)", h, NULL) &&
        hs_ins(db,
            "INSERT INTO proof_validate_log(height,status,ok,"
            "sapling_spends_total,sapling_outputs_total,"
            "sprout_joinsplits_total,validated_at,block_hash) "
            "VALUES(?1,'verified',1,0,0,0,0,?2)", h, hh) &&
        hs_ins(db,
            "INSERT INTO utxo_apply_log(height,status,ok,spent_count,"
            "added_count,total_value_delta,applied_at) "
            "VALUES(?1,'verified',1,0,0,0,0)", h, NULL) &&
        hs_ins(db,
            "INSERT INTO utxo_apply_delta(height,branch_hash,spent_blob,"
            "added_blob) VALUES(?1,?2,x'',x'')", h, hh) &&
        hs_ins(db,
            "INSERT INTO tip_finalize_log(height,status,ok,work_delta_high,"
            "work_delta_low,utxo_size_after,reorg_depth,finalized_at,tip_hash) "
            "VALUES(?1,'ok',1,0,0,0,0,0,?2)", h, hh);
}

static bool hs_put_forward_height(sqlite3 *db, int32_t h)
{
    uint8_t hh[32];
    hs_synth_hash(hh, h);
    return hs_ins(db,
        "INSERT INTO header_admit_log(height,hash,admitted_at) "
        "VALUES(?1,?2,0)", h, hh) && hs_put_forward_stage_evidence(db, h);
}

/* Set one reducer stage cursor (upsert). */
static bool hs_set_cursor(sqlite3 *db, const char *name, int64_t cursor)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT INTO stage_cursor(name,cursor,updated_at) VALUES(?,?,0) "
            "ON CONFLICT(name) DO UPDATE SET cursor=excluded.cursor",
            -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, cursor);
    bool ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:test-fixture-seeding
    sqlite3_finalize(st);
    return ok;
}

static bool hs_put_anchor_hash(sqlite3 *db, int32_t h,
                               const uint8_t hash[32])
{
    return hs_ins(db,
        "INSERT OR REPLACE INTO tip_finalize_log(height,status,ok,"
        "work_delta_high,work_delta_low,utxo_size_after,reorg_depth,"
        "finalized_at,tip_hash) VALUES(?1,'anchor',1,0,0,0,0,0,?2)",
        h, hash);
}

/* Give the pre-install wedge an honest durable served frontier so the
 * publication decision's CAS staleness check has a real value to bind. */
static bool hs_seed_current_frontier(sqlite3 *db, int32_t h,
                                     const uint8_t hash[32])
{
    static const char *const names[] = {
        "header_admit", "validate_headers", "body_fetch", "body_persist",
        "script_validate", "proof_validate", "utxo_apply", "tip_finalize",
    };
    if (!hs_ensure_forward_schema(db) || !hs_put_anchor_hash(db, h, hash))
        return false;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int64_t cursor = strcmp(names[i], "tip_finalize") == 0 ? h : h + 1;
        if (!hs_set_cursor(db, names[i], cursor))
            return false;
    }
    const uint8_t one = 1;
    progress_store_tx_lock();
    bool ok = exec_ok(db, "BEGIN IMMEDIATE") &&
              coins_kv_set_applied_height_in_tx(db, h + 1) &&
              progress_meta_set_in_tx(db, COINS_KV_MIGRATION_COMPLETE_KEY,
                                      &one, 1);
    if (ok) {
        if (!exec_ok(db, "COMMIT")) {
            ok = false;
            (void)exec_ok(db, "ROLLBACK");
        }
    } else {
        (void)exec_ok(db, "ROLLBACK");
    }
    progress_store_tx_unlock();
    return ok;
}

/* Run after the first committed-install repair, while its real kernel and
 * derived stores are still open. Every refusal is checked after fixture setup
 * so its own UPDATE cannot masquerade as a recovery write. */
static int wallet_binding_classification_tests(sqlite3 *db)
{
    int failures = 0;
    struct node_db wrong_node = {0};
    struct wallet_sqlite wrong_wallet = {0};
    bool ignored_present = false; uint64_t ignored_generation = 0;
    CSI_CHECK("wallet binding public entry refuses wrong node and stage",
              consensus_state_wallet_install_classify(&wrong_wallet, &wrong_node, -1,
                  &ignored_present, &ignored_generation) == WALLET_INSTALL_UNKNOWN);
    struct consensus_state_install_runtime_result rejected = {0};
    CSI_CHECK("guarded install rejects non-boot context",
              !consensus_state_install_from_bundle_guarded(&wrong_node, NULL, "unused", "unused",
                  &wrong_wallet, NULL, &rejected).ok);
    struct consensus_state_proof_prefix prefix;
    struct wallet_cutover_binding b = {0};
    uint64_t gen = 0;
    int32_t height = -1; uint8_t hash[32];
    CSI_CHECK("wallet binding fixture authority", consensus_state_proof_prefix_load(db, &prefix) &&
              prefix.present && coins_kv_get_authority_generation(db, &gen) && gen > 0 &&
              consensus_state_publication_cas_capture_frontier(&height, hash));
    b.old_generation_present = true; b.old_generation = gen;
    b.old_height = height; memcpy(b.old_hash, hash, 32);
    b.target_height = prefix.height; memcpy(b.target_hash, prefix.block_hash, 32);
    memcpy(b.artifact_digest, prefix.artifact_digest, 32);
    CSI_CHECK("wallet binding old frontier", consensus_state_wallet_install_classify_test(db, &b) == WALLET_INSTALL_OLD);
    b.old_generation = gen - 1; b.old_height = -1;
    CSI_CHECK("wallet binding committed exact", consensus_state_wallet_install_classify_test(db, &b) == WALLET_INSTALL_COMMITTED);
    b.artifact_digest[0] ^= 1;
    CSI_CHECK("wallet binding wrong artifact unknown", consensus_state_wallet_install_classify_test(db, &b) == WALLET_INSTALL_UNKNOWN);
    b.artifact_digest[0] ^= 1; b.old_generation = gen + 1;
    CSI_CHECK("wallet binding wrong generation unknown", consensus_state_wallet_install_classify_test(db, &b) == WALLET_INSTALL_UNKNOWN);
    return failures;
}

static int marker_identity_tests(sqlite3 *db, struct node_db *ndb,
    const char *datadir, const struct csi_fixture *bundle)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    uint8_t wrong_artifact[32];
    memcpy(wrong_artifact, bundle->artifact, sizeof(wrong_artifact));
    wrong_artifact[0] ^= 1;
    CSI_CHECK("marker recovery: contradictory marker fixture",
              boot_consensus_bundle_marker_write(
                  datadir, bundle->height, wrong_artifact));
    sqlite3_int64 kernel_before = sqlite3_total_changes64(db);
    sqlite3_int64 derived_before = sqlite3_total_changes64(ndb->db);
    CSI_CHECK("marker recovery: contradictory identity refuses without writes",
              !consensus_state_install_recover_committed(
                  ndb, datadir, &recovery).ok &&
              sqlite3_total_changes64(db) == kernel_before &&
              sqlite3_total_changes64(ndb->db) == derived_before &&
              boot_consensus_bundle_marker_matches(
                  datadir, bundle->height, wrong_artifact) &&
              active_is(db, bundle));
    CSI_CHECK("marker recovery: matching marker fixture restored",
              boot_consensus_bundle_marker_write(
                  datadir, bundle->height, bundle->artifact));
    return failures;
}

static int marker_legacy_tests(sqlite3 *db, struct node_db *ndb,
    const char *datadir)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    char marker[512];
    snprintf(marker, sizeof(marker), "%s/%s", datadir,
             BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    CSI_CHECK("marker recovery: legacy NULL binding fixture",
              exec_ok(db, "BEGIN IMMEDIATE") &&
              exec_ok(db, "UPDATE consensus_state_proof_prefix_base "
                          "SET authority_generation=NULL"));
    sqlite3_int64 kernel_before = sqlite3_total_changes64(db);
    sqlite3_int64 derived_before = sqlite3_total_changes64(ndb->db);
    CSI_CHECK("marker recovery: matching legacy marker remains accepted",
              consensus_state_install_recover_committed(
                  ndb, datadir, &recovery).ok && !recovery.recovered &&
              sqlite3_total_changes64(db) == kernel_before &&
              sqlite3_total_changes64(ndb->db) == derived_before);
    CSI_CHECK("marker recovery: legacy without marker refuses without writes",
              unlink(marker) == 0 &&
              !consensus_state_install_recover_committed(
                  ndb, datadir, &recovery).ok &&
              !boot_consensus_bundle_marker_exists(datadir) &&
              sqlite3_total_changes64(db) == kernel_before &&
              sqlite3_total_changes64(ndb->db) == derived_before);
    CSI_CHECK("marker recovery: legacy fixture rolls back", exec_ok(db, "ROLLBACK"));

    return failures;
}

static int marker_malformed_tests(sqlite3 *db, struct node_db *ndb,
    const char *datadir)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    /* Deliberately corrupt a constrained field to cover loader refusal, not
     * merely SQLite rejecting a bad fixture UPDATE before recovery runs. */
    static const char *const malformed[] = {"X'01'", "'bad'", "zeroblob(8)"};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "UPDATE consensus_state_proof_prefix_base "
                 "SET authority_generation=%s", malformed[i]);
        bool seeded = exec_ok(db, "PRAGMA ignore_check_constraints=ON") &&
                      exec_ok(db, "BEGIN IMMEDIATE") && exec_ok(db, sql);
        CSI_CHECK("marker recovery: malformed binding fixture", seeded);
        sqlite3_int64 kernel_before = sqlite3_total_changes64(db);
        sqlite3_int64 derived_before = sqlite3_total_changes64(ndb->db);
        CSI_CHECK("marker recovery: malformed binding refuses without writes",
                  seeded && !consensus_state_install_recover_committed(
                      ndb, datadir, &recovery).ok &&
                  !boot_consensus_bundle_marker_exists(datadir) &&
                  sqlite3_total_changes64(db) == kernel_before &&
                  sqlite3_total_changes64(ndb->db) == derived_before);
        CSI_CHECK("marker recovery: malformed fixture rolls back",
                  exec_ok(db, "ROLLBACK") &&
                  exec_ok(db, "PRAGMA ignore_check_constraints=OFF"));
    }

    return failures;
}

static int marker_advanced_setup(sqlite3 *db, struct node_db *ndb,
    const struct csi_fixture *bundle, uint8_t tree_before[4096], size_t *out_len)
{
    int failures = 0;
    /* A forward fold already owns newer derived state. Replaying B-height
     * invalidation would regress the Sapling pair and delete this mirror row. */
    size_t tree_len = 0;
    int32_t advanced_height = bundle->height + 1;
    uint8_t advanced_hash[32];
    hs_synth_hash(advanced_hash, advanced_height);
    uint8_t retained_header_hash[32] = {0};
    char retained_header_sql[128];
    snprintf(retained_header_sql, sizeof(retained_header_sql),
             "SELECT hash FROM header_admit_log WHERE height=%d", advanced_height);
    CSI_CHECK("marker recovery: retained header matches forward fixture exactly",
              candidate_query_blob32(db, retained_header_sql, retained_header_hash) &&
              memcmp(retained_header_hash, advanced_hash, 32) == 0);
    CSI_CHECK("marker recovery: newer frontier and derived fixtures",
              memcmp(retained_header_hash, advanced_hash, 32) == 0 &&
              hs_put_forward_stage_evidence(db, advanced_height) &&
              hs_seed_current_frontier(db, advanced_height, advanced_hash) &&
              node_db_state_get(ndb, "sapling_tree", tree_before,
                                4096, &tree_len) && tree_len > 0 &&
              node_db_state_set_int(ndb, "sapling_tree_rebuild_height",
                                    advanced_height) &&
              node_db_exec(ndb,
                  "INSERT INTO utxos(txid,vout,height,value,script) "
                  "VALUES(X'01020304000000000000000000000000"
                  "00000000000000000000000000000000',0,1,7,X'51')") &&
              node_db_utxo_count(ndb) == 1);
    *out_len = tree_len;
    return failures;
}

static bool marker_tree_preserved(struct node_db *ndb, int32_t expected_height,
    const uint8_t *before, size_t before_len)
{
    uint8_t after[4096];
    size_t after_len = 0;
    int64_t height = -1;
    return node_db_state_get_int(ndb, "sapling_tree_rebuild_height", &height) &&
        height == expected_height &&
        node_db_state_get(ndb, "sapling_tree", after, sizeof(after), &after_len) &&
        after_len == before_len && memcmp(before, after, before_len) == 0;
}

static bool marker_tip_preserved(sqlite3 *db, int32_t expected_height)
{
    int height = -1;
    uint8_t hash[32], expected[32];
    hs_synth_hash(expected, expected_height);
    return tip_finalize_stage_resolve_durable_tip(db, &height, hash) &&
        height == expected_height && memcmp(hash, expected, 32) == 0;
}

static int marker_advanced_recovery(sqlite3 *db, struct node_db *ndb,
    const char *datadir, const struct csi_fixture *bundle,
    const uint8_t *tree_before, size_t tree_len)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    sqlite3_int64 kernel_before = sqlite3_total_changes64(db);
    sqlite3_int64 derived_before = sqlite3_total_changes64(ndb->db);
    CSI_CHECK("marker recovery: advanced recovery only writes marker",
              consensus_state_install_recover_committed(
                  ndb, datadir, &recovery).ok &&
              recovery.recovered && recovery.advanced &&
              recovery.height == bundle->height &&
              boot_consensus_bundle_marker_matches(
                  datadir, bundle->height, bundle->artifact) &&
              sqlite3_total_changes64(db) == kernel_before &&
              sqlite3_total_changes64(ndb->db) == derived_before &&
              node_db_utxo_count(ndb) == 1 &&
              marker_tree_preserved(ndb, bundle->height + 1, tree_before, tree_len) &&
              marker_tip_preserved(db, bundle->height + 1) &&
              active_is(db, bundle));
    return failures;
}

static int marker_partial_frontier_tests(sqlite3 *db, struct node_db *ndb,
    const char *datadir, const struct csi_fixture *bundle)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    char marker[512];
    snprintf(marker, sizeof(marker), "%s/%s", datadir,
             BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    int32_t advanced_height = bundle->height + 1;
    int64_t tree_height = -1;
    CSI_CHECK("marker recovery: partially applied frontier fixture",
              unlink(marker) == 0 && exec_ok(db, "BEGIN IMMEDIATE") &&
              coins_kv_set_applied_height_in_tx(db, advanced_height + 2));
    sqlite3_int64 kernel_before = sqlite3_total_changes64(db);
    sqlite3_int64 derived_before = sqlite3_total_changes64(ndb->db);
    CSI_CHECK("marker recovery: applied ahead of served preserves newer state",
              consensus_state_install_recover_committed(
                  ndb, datadir, &recovery).ok &&
              recovery.recovered && recovery.advanced &&
              sqlite3_total_changes64(db) == kernel_before &&
              sqlite3_total_changes64(ndb->db) == derived_before &&
              node_db_utxo_count(ndb) == 1 &&
              node_db_state_get_int(ndb, "sapling_tree_rebuild_height", &tree_height) &&
              tree_height == advanced_height && marker_tip_preserved(db, advanced_height));
    CSI_CHECK("marker recovery: partial frontier rolls back", exec_ok(db, "ROLLBACK"));
    return failures;
}

static int installed_marker_edge_tests(sqlite3 *db, struct node_db *ndb,
    const char *datadir, const struct csi_fixture *bundle)
{
    uint8_t tree_before[4096];
    size_t tree_len = 0;
    int failures = wallet_binding_classification_tests(db);
    failures += marker_identity_tests(db, ndb, datadir, bundle);
    failures += marker_legacy_tests(db, ndb, datadir);
    failures += marker_malformed_tests(db, ndb, datadir);
    failures += marker_advanced_setup(db, ndb, bundle, tree_before, &tree_len);
    failures += marker_advanced_recovery(db, ndb, datadir, bundle, tree_before, tree_len);
    failures += marker_partial_frontier_tests(db, ndb, datadir, bundle);
    return failures;
}

static int marker_generation_refusal_tests(sqlite3 *pdb, struct node_db *ndb,
    const char *active_dir, uint64_t recovered_generation_before,
    struct consensus_state_proof_prefix *recovered_prefix)
{
    int failures = 0;
    CSI_CHECK("marker recovery: prefix binds the committed generation",
              consensus_state_proof_prefix_load(pdb, recovered_prefix) &&
              recovered_prefix->present &&
              recovered_prefix->authority_generation_present &&
              recovered_prefix->authority_generation ==
                  recovered_generation_before);
    struct consensus_state_install_recovery_result recovery;
    CSI_CHECK("marker recovery: missing generation refuses before repair",
              exec_ok(pdb, "BEGIN IMMEDIATE") &&
              exec_ok(pdb, "UPDATE consensus_state_proof_prefix_base "
                           "SET authority_generation=NULL") &&
              !consensus_state_install_recover_committed(
                  ndb, active_dir, &recovery).ok &&
              !boot_consensus_bundle_marker_exists(active_dir));
    CSI_CHECK("marker recovery: restore fixture generation",
              exec_ok(pdb, "ROLLBACK"));
    CSI_CHECK("marker recovery: stale generation refuses before repair",
              exec_ok(pdb, "BEGIN IMMEDIATE") &&
              coins_kv_bump_authority_generation_in_tx(pdb) &&
              !consensus_state_install_recover_committed(
                  ndb, active_dir, &recovery).ok &&
              !boot_consensus_bundle_marker_exists(active_dir));
    CSI_CHECK("marker recovery: restore fixture after stale generation",
              exec_ok(pdb, "ROLLBACK"));
    return failures;
}

static int marker_repair_tests(struct node_db *ndb,
    const char *active_dir, const struct csi_fixture *b,
    const struct consensus_state_proof_prefix *recovered_prefix)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    CSI_CHECK("marker recovery: early boot reconciles committed state",
              consensus_state_install_recover_committed(
                  ndb, active_dir, &recovery).ok &&
              recovery.recovered && !recovery.advanced &&
              recovery.height == b->height);
    int32_t recovered_marker_height = -1;
    CSI_CHECK("marker recovery: boot restores marker from committed install",
              boot_consensus_bundle_marker_height(
                  active_dir, &recovered_marker_height) &&
              recovered_marker_height == b->height);
    CSI_CHECK("marker recovery: marker binds exact installed artifact",
              boot_consensus_bundle_marker_matches(
                  active_dir, b->height, recovered_prefix->artifact_digest));
    CSI_CHECK("marker recovery: above-anchor reset is refused after reopen",
              boot_refold_anchor_reset_blocked_by_marker(
                  active_dir, b->height - 1));
    return failures;
}

static int marker_preserved_state_tests(sqlite3 *pdb, struct node_db *ndb,
    const char *active_dir, const struct csi_fixture *b,
    const struct consensus_state_proof_prefix *recovered_prefix,
    uint64_t recovered_generation_before, const uint8_t recovered_root_before[32],
    sqlite3_int64 kernel_changes)
{
    int failures = 0;
    struct consensus_state_install_recovery_result recovery;
    uint64_t recovered_generation_after = 0;
    uint8_t recovered_root_after[32] = {0};
    CSI_CHECK("marker recovery: repair preserves generation and exact state",
              pdb &&
              coins_kv_get_authority_generation(
                  pdb, &recovered_generation_after) &&
              recovered_generation_after == recovered_generation_before &&
              coins_kv_commitment(pdb, recovered_root_after) == 0 &&
              memcmp(recovered_root_before, recovered_root_after, 32) == 0 &&
              active_is(pdb, b) &&
              sqlite3_total_changes64(pdb) == kernel_changes);
    int recovered_tip = -1;
    uint8_t recovered_hash[32];
    CSI_CHECK("marker recovery: durable height and hash stay unchanged",
              tip_finalize_stage_resolve_durable_tip(
                  pdb, &recovered_tip, recovered_hash) &&
              recovered_tip == b->height &&
              memcmp(recovered_hash, recovered_prefix->block_hash, 32) == 0);
    CSI_CHECK("marker recovery: repeated recovery is a no-op",
              consensus_state_install_recover_committed(
                  ndb, active_dir, &recovery).ok &&
              !recovery.recovered &&
              sqlite3_total_changes64(pdb) == kernel_changes);
    return failures;
}

static int installed_marker_reopen_tests(const char *active_dir,
                                          const struct csi_fixture *b)
{
    int failures = 0;
    sqlite3 *pdb = progress_store_db();
    /* Crash cut: ACTIVATE committed, but the runtime's later filesystem
     * marker write never ran. There is deliberately no bundles/ input in
     * this datadir: recovery must recognize resident state, not reinstall. */
    uint64_t recovered_generation_before = 0;
    uint8_t recovered_root_before[32] = {0};
    CSI_CHECK("marker recovery: committed generation exists without marker",
              !boot_consensus_bundle_marker_exists(active_dir) &&
              coins_kv_get_authority_generation(
                  pdb, &recovered_generation_before) &&
              coins_kv_commitment(pdb, recovered_root_before) == 0);
    progress_store_close();
    CSI_CHECK("marker recovery: committed store reopens",
              progress_store_open(active_dir));
    pdb = progress_store_db();
    struct node_db recovered_ndb = {0};
    char recovered_node_path[512];
    snprintf(recovered_node_path, sizeof(recovered_node_path),
             "%s/node.db", active_dir);
    bool recovered_node_open =
        node_db_open(&recovered_ndb, recovered_node_path);
    CSI_CHECK("marker recovery: isolated node store opens",
              recovered_node_open);
    struct consensus_state_proof_prefix recovered_prefix;
    failures += marker_generation_refusal_tests(pdb, &recovered_ndb, active_dir,
        recovered_generation_before, &recovered_prefix);
    sqlite3_int64 kernel_changes = sqlite3_total_changes64(pdb);
    failures += marker_repair_tests(&recovered_ndb, active_dir, b, &recovered_prefix);
    failures += marker_preserved_state_tests(pdb, &recovered_ndb, active_dir, b,
        &recovered_prefix, recovered_generation_before, recovered_root_before, kernel_changes);
    if (pdb && recovered_node_open)
        failures += installed_marker_edge_tests(
            pdb, &recovered_ndb, active_dir, b);
    if (recovered_node_open)
        node_db_close(&recovered_ndb);

    return failures;
}

static bool hs_meta_present(sqlite3 *db, const char *key)
{
    uint8_t value[64];
    size_t len = 0;
    bool found = false;
    return progress_meta_get(db, key, value, sizeof(value), &len, &found) &&
           found;
}

static bool hs_meta_absent(sqlite3 *db, const char *key)
{
    uint8_t value[1];
    size_t len = 0;
    bool found = false;
    return progress_meta_get(db, key, value, sizeof(value), &len, &found) &&
           !found;
}

static const char *const k_csi_stale_generation_keys[] = {
    "tipfin_backfill.progress",
    "reducer_frontier.tipfin_backfill_repair.60.aabb",
    "utxo_apply.delta_repair.60.aabb",
    "utxo_apply.coin_backfill.outpoint.aabb:0",
    "coin_backfill.scan.60.aabb",
    "coin_backfill.rounds.60.aabb",
    "coin_backfill.refused.60.aabb",
};

static bool seed_stale_generation_metadata(sqlite3 *db)
{
    static const char schema_and_rows[] =
        "CREATE TABLE IF NOT EXISTS consensus_state_producer_session("
        "singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
        "schema TEXT NOT NULL,running_binary_digest BLOB NOT NULL,"
        "source_tree_root BLOB NOT NULL,toolchain_digest BLOB NOT NULL,"
        "build_inputs_digest BLOB NOT NULL,source_epoch_digest BLOB NOT NULL,"
        "source_clean INTEGER NOT NULL,validation_profile INTEGER NOT NULL,"
        "producer_commit TEXT NOT NULL,datadir TEXT NOT NULL,"
        "start_time_us INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS consensus_state_source_receipt("
        "singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema TEXT NOT NULL,"
        "source_epoch_digest BLOB NOT NULL,source_tree_root BLOB NOT NULL,"
        "running_binary_digest BLOB NOT NULL,toolchain_digest BLOB NOT NULL,"
        "build_inputs_digest BLOB NOT NULL,chain_corpus_digest BLOB NOT NULL,"
        "source_clean INTEGER NOT NULL,validation_profile INTEGER NOT NULL,"
        "producer_commit TEXT NOT NULL,fold_cursor INTEGER NOT NULL,"
        "receipt_digest BLOB NOT NULL);"
        "DELETE FROM consensus_state_producer_session;"
        "DELETE FROM consensus_state_source_receipt;"
        "INSERT INTO consensus_state_producer_session VALUES("
        "1,'zcl.consensus_state_producer_session.v2',"
        "zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),"
        "1,1,'','stale-generation',1);"
        "INSERT INTO consensus_state_source_receipt VALUES("
        "1,'zcl.consensus_state_source_receipt.v2',"
        "zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),"
        "zeroblob(32),1,1,'',61,zeroblob(32));";
    uint8_t stale_epoch[32];
    uint8_t marker[8];
    memset(stale_epoch, 0xa7, sizeof(stale_epoch));
    memset(marker, 0x5c, sizeof(marker));
    if (!exec_ok(db, schema_and_rows) ||
        !progress_meta_set(db, CONSENSUS_STATE_SOURCE_EPOCH_META_KEY,
                           stale_epoch, sizeof(stale_epoch)))
        return false;
    for (size_t i = 0;
         i < sizeof(k_csi_stale_generation_keys) /
                 sizeof(k_csi_stale_generation_keys[0]); i++) {
        if (!progress_meta_set(db, k_csi_stale_generation_keys[i], marker,
                               sizeof(marker)))
            return false;
    }
    return true;
}

static bool stale_generation_metadata_present(sqlite3 *db)
{
    int64_t sessions = -1;
    int64_t receipts = -1;
    if (!candidate_query_i64(
            db, "SELECT count(*) FROM consensus_state_producer_session",
            &sessions) ||
        !candidate_query_i64(
            db, "SELECT count(*) FROM consensus_state_source_receipt",
            &receipts) ||
        sessions != 1 || receipts != 1 ||
        !hs_meta_present(db, CONSENSUS_STATE_SOURCE_EPOCH_META_KEY))
        return false;
    for (size_t i = 0;
         i < sizeof(k_csi_stale_generation_keys) /
                 sizeof(k_csi_stale_generation_keys[0]); i++) {
        if (!hs_meta_present(db, k_csi_stale_generation_keys[i]))
            return false;
    }
    return true;
}

static bool stale_generation_metadata_absent(sqlite3 *db)
{
    int64_t sessions = -1;
    int64_t receipts = -1;
    int64_t family_rows = -1;
    if (!candidate_query_i64(
            db, "SELECT count(*) FROM consensus_state_producer_session",
            &sessions) ||
        !candidate_query_i64(
            db, "SELECT count(*) FROM consensus_state_source_receipt",
            &receipts) ||
        !candidate_query_i64(
            db,
            "SELECT count(*) FROM progress_meta WHERE "
            "key GLOB 'reducer_frontier.*_repair.*' OR "
            "key GLOB 'utxo_apply.*_repair.*' OR "
            "key GLOB 'utxo_apply.coin_backfill.outpoint.*' OR "
            "key GLOB 'coin_backfill.scan.*' OR "
            "key GLOB 'coin_backfill.rounds.*' OR "
            "key GLOB 'coin_backfill.refused.*'",
            &family_rows) ||
        sessions != 0 || receipts != 0 || family_rows != 0 ||
        !hs_meta_absent(db, CONSENSUS_STATE_SOURCE_EPOCH_META_KEY))
        return false;
    for (size_t i = 0;
         i < sizeof(k_csi_stale_generation_keys) /
                 sizeof(k_csi_stale_generation_keys[0]); i++) {
        if (!hs_meta_absent(db, k_csi_stale_generation_keys[i]))
            return false;
    }
    return true;
}

/* Deterministic 64-hex source identities so the receipt's verifier-epoch key
 * does not depend on this build's baked worktree identity. */
#define IVR_EPOCH_A_SOURCE_ID \
    "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
#define IVR_EPOCH_B_SOURCE_ID \
    "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"

static int csi_ivr_initial_and_honored_opens(struct csi_fixture *f, int dfd)
{
    int failures = 0;
    uint64_t calls;

    /* (1) No receipt yet: full deep scan runs, and a receipt is stored. */
    struct consensus_state_artifact_evidence *ev1 = NULL;
    struct zcl_result r1 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev1);
    CSI_CHECK("ivr: first open admits", r1.ok && ev1 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: first open ran the deep scan", calls == 1);
    struct consensus_state_bundle_manifest m1, m2;
    memset(&m1, 0, sizeof(m1));
    CSI_CHECK("ivr: first open manifest matches the fixture",
              ev1 != NULL &&
              consensus_state_artifact_evidence_manifest_copy(ev1, &m1) &&
              m1.height == f->height &&
              memcmp(m1.block_hash, f->block_hash, 32) == 0);
    if (ev1)
        consensus_state_artifact_evidence_free(ev1);

    /* (2) Exact same bundle bytes + exact same verifier epoch: the receipt
     * is honored and the deep scan is NOT re-entered, but the returned
     * manifest is still byte-identical to the fully-verified one. */
    struct consensus_state_artifact_evidence *ev2 = NULL;
    struct zcl_result r2 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev2);
    CSI_CHECK("ivr: second open admits", r2.ok && ev2 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: second open honored the receipt (deep scan NOT "
              "re-entered)", calls == 1);
    memset(&m2, 0, sizeof(m2));
    CSI_CHECK("ivr: receipt-honored open returns the identical manifest",
              ev2 != NULL &&
              consensus_state_artifact_evidence_manifest_copy(ev2, &m2) &&
              memcmp(&m2, &m1, sizeof(m1)) == 0);
    if (ev2)
        consensus_state_artifact_evidence_free(ev2);
    return failures;
}

static int csi_ivr_epoch_and_slot_opens(struct csi_fixture *f,
                                        struct csi_fixture *other, int dfd)
{
    int failures = 0;
    uint64_t calls;

    /* (3) A different verifying-binary build epoch is a different receipt
     * key: NOT honored, deep scan runs again. */
    consensus_state_producer_receipt_test_set_identity(IVR_EPOCH_B_SOURCE_ID,
                                                        true);
    struct consensus_state_artifact_evidence *ev3 = NULL;
    struct zcl_result r3 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev3);
    CSI_CHECK("ivr: different verifier epoch admits", r3.ok && ev3 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: different verifier epoch re-ran the deep scan",
              calls == 2);
    if (ev3)
        consensus_state_artifact_evidence_free(ev3);

    /* (4) Back to epoch A, but a DIFFERENT bundle file: the on-disk receipt
     * (still keyed to `f`'s content from step 1/2) is NOT honored for
     * `other`, and the deep scan runs again; `other`'s own receipt then
     * overwrites the single-slot store. */
    consensus_state_producer_receipt_test_set_identity(IVR_EPOCH_A_SOURCE_ID,
                                                        true);
    struct consensus_state_artifact_evidence *ev4 = NULL;
    struct zcl_result r4 =
        consensus_state_artifact_evidence_open(other->path, dfd, &ev4);
    CSI_CHECK("ivr: different bundle admits", r4.ok && ev4 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: different bundle content re-ran the deep scan",
              calls == 3);
    if (ev4)
        consensus_state_artifact_evidence_free(ev4);

    /* (5) Re-opening the ORIGINAL bundle now finds `other`'s receipt in the
     * single slot instead: a different bundle hash is NOT a match, so the
     * deep scan correctly runs once more (never a false-positive honor). */
    struct consensus_state_artifact_evidence *ev5 = NULL;
    struct zcl_result r5 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev5);
    CSI_CHECK("ivr: reopening original bundle after slot reuse admits",
              r5.ok && ev5 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: reused-slot receipt was not mistakenly honored",
              calls == 4);
    if (ev5)
        consensus_state_artifact_evidence_free(ev5);
    return failures;
}

static int csi_ivr_corrupt_store_and_no_datadir_opens(struct csi_fixture *f,
                                                      int dfd)
{
    int failures = 0;
    uint64_t calls;

    /* (6) The receipt now belongs to `f` again; confirm it re-honors. */
    struct consensus_state_artifact_evidence *ev6 = NULL;
    struct zcl_result r6 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev6);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: receipt re-honored once the slot returns to f",
              r6.ok && ev6 != NULL && calls == 4);
    if (ev6)
        consensus_state_artifact_evidence_free(ev6);

    /* (7) A corrupt receipt store fails soft to a full verify, and a fresh
     * valid receipt is written over it. */
    if (dfd >= 0) {
        int cfd = openat(dfd, CONSENSUS_STATE_INSTALL_VERIFY_RECEIPT_NAME,
                         O_WRONLY | O_TRUNC | O_CLOEXEC);
        CSI_CHECK("ivr: receipt corruption fixture opens", cfd >= 0);
        if (cfd >= 0) {
            uint8_t garbage[16];
            memset(garbage, 0xAB, sizeof(garbage));
            CSI_CHECK("ivr: receipt corruption fixture writes",
                      write(cfd, garbage, sizeof(garbage)) ==
                          (ssize_t)sizeof(garbage));
            (void)close(cfd);
        }
    }
    struct consensus_state_artifact_evidence *ev7 = NULL;
    struct zcl_result r7 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev7);
    CSI_CHECK("ivr: corrupt receipt store admits (fail-soft)",
              r7.ok && ev7 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: corrupt receipt store fell back to a full verify",
              calls == 5);
    if (ev7)
        consensus_state_artifact_evidence_free(ev7);

    /* (8) The just-repaired receipt IS honored on the very next open. */
    struct consensus_state_artifact_evidence *ev8 = NULL;
    struct zcl_result r8 =
        consensus_state_artifact_evidence_open(f->path, dfd, &ev8);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: repaired receipt is honored", r8.ok && ev8 != NULL &&
                                                       calls == 5);
    if (ev8)
        consensus_state_artifact_evidence_free(ev8);

    /* (9) No datadir capability (-1): always the full verify, receipt or
     * not — admission must still succeed. */
    struct consensus_state_artifact_evidence *ev9 = NULL;
    struct zcl_result r9 =
        consensus_state_artifact_evidence_open(f->path, -1, &ev9);
    CSI_CHECK("ivr: no datadir capability admits", r9.ok && ev9 != NULL);
    calls = consensus_state_bundle_validate_deep_scan_calls_for_test();
    CSI_CHECK("ivr: no datadir capability never honors a receipt",
              calls == 6);
    if (ev9)
        consensus_state_artifact_evidence_free(ev9);
    return failures;
}

/* install-verify receipt: after a successful content verify, a
 * byte-identical bundle admitted again under the exact same verifying-binary
 * build epoch must skip the O(bundle-size) deep scan (asserted via the
 * deep-scan-call counter, not timing); a different epoch, a different
 * bundle, a corrupt receipt store, or no datadir capability must all fall
 * back to a full verify (fail-soft), and admission must succeed in every
 * case. */
static int install_verify_receipt_tests(const char *root)
{
    int failures = 0;
    char dir[300], datadir[320];
    snprintf(dir, sizeof(dir), "%s/ivr", root);
    snprintf(datadir, sizeof(datadir), "%s/datadir", dir);
    CSI_CHECK("ivr: bundle dir", mkdir(dir, 0700) == 0);
    CSI_CHECK("ivr: datadir", mkdir(datadir, 0700) == 0);

    struct csi_fixture f, other;
    memset(&f, 0, sizeof(f));
    memset(&other, 0, sizeof(other));
    CSI_CHECK("ivr: fixtures build",
              fixture_init(&f, dir, "ivr", 0x21, 44, true) &&
              fixture_init(&other, dir, "ivr-other", 0x55, 46, true));
    CSI_CHECK("ivr: bundles write",
              write_bundle(&f, CSI_VALID) && write_bundle(&other, CSI_VALID));

    int dfd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CSI_CHECK("ivr: datadir opens", dfd >= 0);

    consensus_state_producer_receipt_test_set_identity(IVR_EPOCH_A_SOURCE_ID,
                                                        true);
    consensus_state_bundle_validate_deep_scan_calls_reset_for_test();

    failures += csi_ivr_initial_and_honored_opens(&f, dfd);
    failures += csi_ivr_epoch_and_slot_opens(&f, &other, dfd);
    failures += csi_ivr_corrupt_store_and_no_datadir_opens(&f, dfd);

    consensus_state_producer_receipt_test_set_identity(NULL, false);
    if (dfd >= 0)
        (void)close(dfd);
    fixture_free(&f);
    fixture_free(&other);
    return failures;
}

/* Build a rom_state_checkpoint that reproduces fixture f's complete state at
 * f->height (transparent coins + Sprout/Sapling anchor history + both frontier
 * roots + nullifier history). rom_state_root is set nonzero so the placeholder
 * guard treats it as a baked keystone (validate_rom_keystone_binding never
 * re-derives rom_state_root — the manifest carries no such field). */
static void rom_keystone_from_fixture(const struct csi_fixture *f,
                                      struct rom_state_checkpoint *rom)
{
    memset(rom, 0, sizeof(*rom));
    rom->format_version = ROM_STATE_CHECKPOINT_V1;
    rom->height = f->height;
    memcpy(rom->block_hash, f->block_hash, 32);
    memcpy(rom->utxo_root, f->utxo_root, 32);
    rom->utxo_count = f->coin_count;
    rom->total_supply = f->supply;
    memcpy(rom->anchor_digest, f->anchor_digest, 32);
    rom->anchor_count = f->anchor_count;
    memcpy(rom->sprout_frontier_root, f->frontier_root[ANCHOR_POOL_SPROUT], 32);
    rom->sprout_frontier_height = f->frontier_height[ANCHOR_POOL_SPROUT];
    memcpy(rom->sapling_frontier_root, f->frontier_root[ANCHOR_POOL_SAPLING], 32);
    rom->sapling_frontier_height = f->frontier_height[ANCHOR_POOL_SAPLING];
    memcpy(rom->nullifier_digest, f->nf_digest, 32);
    rom->nullifier_count = 2;
    memset(rom->rom_state_root, 0x5a, 32); /* nonzero: a baked (non-placeholder) keystone */
}

/* Validate the on-disk bundle file directly (its own SQLite descriptor). Returns
 * the validation verdict; on refusal, out_status carries the named status. */
static bool validate_bundle_file(const char *path,
                                 enum consensus_state_install_status *out_status)
{
    sqlite3 *bdb = NULL;
    if (sqlite3_open_v2(path, &bdb, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (bdb) sqlite3_close(bdb);
        if (out_status) *out_status = CONSENSUS_INSTALL_REFUSED;
        return false;
    }
    struct consensus_state_bundle_manifest m;
    memset(&m, 0, sizeof(m));
    struct consensus_state_install_result res;
    memset(&res, 0, sizeof(res));
    bool ok = consensus_state_bundle_validate(bdb, &m, &res);
    if (out_status) *out_status = res.status;
    sqlite3_close(bdb);
    return ok;
}

/* Shielded-ROM keystone binding (validate_rom_keystone_binding in
 * consensus_state_bundle_validate.c): a bundle AT the compiled checkpoint height
 * must reproduce the compiled keystone's transparent AND shielded digests, else
 * it is refused loudly. This exercises the binding against a scaled-down fixture
 * checkpoint installed via the override seam — a MATCHING keystone admits the
 * bundle through validation; every single-field mismatch refuses; an unbaked
 * (placeholder) keystone refuses; and a keystone at any OTHER height leaves the
 * bundle untouched (no false refusal off the checkpoint height). */
static int rom_keystone_binding_tests(const char *dir)
{
    int failures = 0;
    /* Seed must keep coins[0].txid < coins[1].txid (txid byte0 = seed vs
     * seed+0x40) so the fixture's array-order utxo_root matches validate_coins'
     * ORDER BY txid,vout recompute — i.e. seed <= 0xBF (0x30 is well clear). */
    struct csi_fixture k;
    if (!fixture_init(&k, dir, "keystone", 0x30, 120, true)) {
        CSI_CHECK("keystone: fixture builds", false);
        return failures;
    }
    CSI_CHECK("keystone: valid bundle writes", write_bundle(&k, CSI_VALID));

    enum consensus_state_install_status status;

    /* Baseline: with NO override, get_rom_state_checkpoint() is the compiled
     * production keystone (height 3056758). The fixture bundle is at height 120,
     * so the keystone binding does not apply and validation admits. Proves the
     * new binding is inert off the checkpoint height. */
    CSI_CHECK("keystone: bundle off the checkpoint height validates (binding inert)",
              validate_bundle_file(k.path, &status));

    struct rom_state_checkpoint rom;
    rom_keystone_from_fixture(&k, &rom);

    /* POSITIVE: an override whose complete state matches the bundle admits. */
    checkpoints_set_rom_state_override_for_test(&rom);
    CSI_CHECK("keystone: matching complete-state keystone admits the bundle",
              validate_bundle_file(k.path, &status));

    /* NEGATIVE (shielded): each single-field mismatch refuses loudly. */
    {
        struct rom_state_checkpoint bad = rom;
        bad.anchor_digest[0] ^= 0xff;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong anchor_digest refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.nullifier_digest[0] ^= 0xff;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong nullifier_digest refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.sprout_frontier_root[0] ^= 0xff;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong sprout_frontier_root refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.sapling_frontier_root[0] ^= 0xff;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong sapling_frontier_root refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.sapling_frontier_height ^= 0x1;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong sapling_frontier_height refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.anchor_count += 1;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong anchor_count refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    {
        struct rom_state_checkpoint bad = rom;
        bad.nullifier_count += 1;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong nullifier_count refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }

    /* NEGATIVE (transparent): the keystone also re-binds the transparent block
     * anchor at the checkpoint height. */
    {
        struct rom_state_checkpoint bad = rom;
        bad.utxo_root[0] ^= 0xff;
        bad.rom_state_root[0] = 0x11; /* keep nonzero: still a baked keystone */
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("keystone: wrong utxo_root refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }

    /* NEGATIVE (placeholder): an unbaked keystone (zero shielded fold) at the
     * checkpoint height refuses rather than admit unbound state. */
    {
        struct rom_state_checkpoint ph = rom;
        memset(ph.anchor_digest, 0, 32);
        checkpoints_set_rom_state_override_for_test(&ph);
        CSI_CHECK("keystone: placeholder (unbaked) keystone refuses (REFUSED)",
                  !validate_bundle_file(k.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }

    /* HEIGHT GUARD: a keystone at a DIFFERENT height leaves the bundle untouched
     * — proves the binding never false-refuses a bundle off the checkpoint. */
    {
        struct rom_state_checkpoint other = rom;
        other.height = k.height + 1;
        checkpoints_set_rom_state_override_for_test(&other);
        CSI_CHECK("keystone: keystone at a different height does not bind (admits)",
                  validate_bundle_file(k.path, &status));
    }

    checkpoints_reset_rom_state_override_for_test();
    fixture_free(&k);
    return failures;
}

/* Baked ladder rung binding. A bundle installed at a baked LADDER rung height
 * (above the keystone) must reproduce that rung's complete state exactly, the
 * same way a keystone-height bundle must; the keystone height binds exactly as
 * before (non-regression: an old-keystone-height bundle still admits and its
 * tamper still refuses). A rung at a height other than the bundle's leaves it
 * untouched. Both tables are installed through their override seams at scaled
 * fixture heights. */
static int rom_rung_binding_tests(const char *dir)
{
    int failures = 0;
    struct csi_fixture ka, kb;
    if (!fixture_init(&ka, dir, "rungold", 0x30, 120, true) ||
        !fixture_init(&kb, dir, "rungnew", 0x38, 130, true)) {
        CSI_CHECK("rung: fixtures build", false);
        return failures;
    }
    CSI_CHECK("rung: old-height bundle writes", write_bundle(&ka, CSI_VALID));
    CSI_CHECK("rung: new-height bundle writes", write_bundle(&kb, CSI_VALID));

    struct rom_state_checkpoint keystone;
    rom_keystone_from_fixture(&ka, &keystone);
    struct rom_state_rung rung;
    memset(&rung, 0, sizeof(rung));
    rom_keystone_from_fixture(&kb, &rung.cp);
    rung.chainwork[31] = 7;

    enum consensus_state_install_status status;
    checkpoints_set_rom_state_override_for_test(&keystone);
    checkpoints_set_rom_state_rungs_override_for_test(&rung, 1);

    /* Old keystone height: unchanged behavior (guard, green before and after). */
    CSI_CHECK("rung: old keystone-height bundle still admits",
              validate_bundle_file(ka.path, &status));
    {
        struct rom_state_checkpoint bad = keystone;
        bad.anchor_digest[0] ^= 0xff;
        checkpoints_set_rom_state_override_for_test(&bad);
        CSI_CHECK("rung: old keystone-height tamper still refuses (REFUSED)",
                  !validate_bundle_file(ka.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
        checkpoints_set_rom_state_override_for_test(&keystone);
    }

    /* New rung height: matching admits, each single-field tamper refuses. */
    CSI_CHECK("rung: matching baked rung admits the new-height bundle",
              validate_bundle_file(kb.path, &status));
#define RUNG_TAMPER(label, stmt)                                             \
    do {                                                                     \
        struct rom_state_rung bad = rung;                                    \
        stmt;                                                                \
        checkpoints_set_rom_state_rungs_override_for_test(&bad, 1);          \
        CSI_CHECK("rung: tampered " label " refuses (REFUSED)",              \
                  !validate_bundle_file(kb.path, &status) &&                 \
                  status == CONSENSUS_INSTALL_REFUSED);                      \
    } while (0)
    RUNG_TAMPER("block_hash", bad.cp.block_hash[0] ^= 0xff);
    RUNG_TAMPER("utxo_root", bad.cp.utxo_root[0] ^= 0xff);
    RUNG_TAMPER("utxo_count", bad.cp.utxo_count += 1);
    RUNG_TAMPER("total_supply", bad.cp.total_supply += 1);
    RUNG_TAMPER("anchor_digest", bad.cp.anchor_digest[0] ^= 0xff);
    RUNG_TAMPER("anchor_count", bad.cp.anchor_count += 1);
    RUNG_TAMPER("sprout_frontier_root", bad.cp.sprout_frontier_root[0] ^= 0xff);
    RUNG_TAMPER("sapling_frontier_root", bad.cp.sapling_frontier_root[0] ^= 0xff);
    RUNG_TAMPER("sapling_frontier_height", bad.cp.sapling_frontier_height ^= 1);
    RUNG_TAMPER("nullifier_digest", bad.cp.nullifier_digest[0] ^= 0xff);
    RUNG_TAMPER("nullifier_count", bad.cp.nullifier_count += 1);
#undef RUNG_TAMPER

    /* Unbaked (placeholder) rung at the bundle height refuses, never admits. */
    {
        struct rom_state_rung ph = rung;
        memset(ph.cp.anchor_digest, 0, 32);
        checkpoints_set_rom_state_rungs_override_for_test(&ph, 1);
        CSI_CHECK("rung: placeholder rung refuses (REFUSED)",
                  !validate_bundle_file(kb.path, &status) &&
                  status == CONSENSUS_INSTALL_REFUSED);
    }
    /* A rung at some other height does not bind the bundle. */
    {
        struct rom_state_rung other = rung;
        other.cp.height = kb.height + 1;
        other.cp.anchor_digest[0] ^= 0xff;
        checkpoints_set_rom_state_rungs_override_for_test(&other, 1);
        CSI_CHECK("rung: rung at a different height does not bind (admits)",
                  validate_bundle_file(kb.path, &status));
    }

    checkpoints_reset_rom_state_rungs_override_for_test();
    checkpoints_reset_rom_state_override_for_test();
    fixture_free(&ka);
    fixture_free(&kb);
    return failures;
}

static const struct fsi_island *g_rung_act_window;

struct rung_act_ctx {
    struct csi_fixture kb;
    sqlite3 *pdb;
    char rdir[320];
    int rdir_fd;
    struct consensus_state_activate_request areq;
    struct consensus_state_publication_decision_record rdec;
    struct rom_state_rung rung;
    /* The ROM override borrows this pointer until teardown resets it, so it
     * lives here, not on rung_act_setup's stack. */
    struct rom_state_checkpoint keystone;
    sqlite3_int64 base_changes;
    int base_backups;
};

/* Wedged live store: one borrowed coin, empty anchors, positive cursor. */
static int rung_act_seed_store(struct rung_act_ctx *c)
{
    int failures = 0;
    uint8_t borrowed_txid[32];
    memset(borrowed_txid, 0x5b, sizeof(borrowed_txid));
    const uint8_t borrowed_script[] = {0x51};
    sqlite3 *pdb = c->pdb;
    CSI_CHECK("rung-activate: store schemas",
              pdb && coins_kv_ensure_schema(pdb) &&
              progress_meta_table_ensure(pdb) && anchor_kv_ensure_schema(pdb) &&
              nullifier_kv_ensure_schema(pdb));
    CSI_CHECK("rung-activate: histories initialise",
              anchor_kv_initialize_history(pdb, c->kb.height) &&
              nullifier_kv_initialize_history(pdb, c->kb.height));
    CSI_CHECK("rung-activate: borrowed coin + frontier seed",
              coins_kv_add(pdb, borrowed_txid, 0, 4242, c->kb.height, false,
                           borrowed_script, sizeof(borrowed_script)) &&
              hs_seed_current_frontier(pdb, c->kb.height, c->kb.block_hash));
    return failures;
}

/* The ADMIT decision + exact receipt binding activate requires. */
static int rung_act_build_request(struct rung_act_ctx *c)
{
    int failures = 0;
    struct consensus_state_activate_request *areq = &c->areq;
    memset(areq, 0, sizeof(*areq));
    areq->bundle_path = c->kb.path;
    areq->expected_height = c->kb.height;
    memcpy(areq->expected_block_hash, c->kb.block_hash, 32);
    areq->datadir_fd = c->rdir_fd;
    areq->datadir_display = c->rdir;

    struct consensus_state_artifact_evidence *rev = NULL;
    struct zcl_result revr =
        consensus_state_artifact_evidence_open(c->kb.path, -1, &rev);
    struct consensus_state_publication_cas_inputs rin;
    memset(&rin, 0, sizeof(rin));
    bool rin_ok = revr.ok && rev &&
        consensus_state_artifact_evidence_manifest_copy(rev, &rin.manifest) &&
        consensus_state_artifact_evidence_digest(rev,
                                                 rin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            rev, rin.artifact_receipt_digest);
    rin.chain_evidence_present = true;
    rin.chain_bound_to_artifact = true;
    memset(rin.chain_evidence_digest, 0xa6, 32);
    rin.source_receipt_present = true;
    rin.source_receipt = c->kb.receipt;
    rin.target_lane = CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    rin.frontier_known = true;
    memcpy(rin.frontier_hash, c->kb.block_hash, 32);
    rin.frontier_height = c->kb.height;
    consensus_state_publication_cas_decide(&rin, &c->rdec);
    CSI_CHECK("rung-activate: bundle CAS-decides ADMIT",
              rin_ok && c->rdec.decision == CONSENSUS_PUBLICATION_ADMIT);
    memcpy(areq->expected_artifact_receipt_digest,
           c->rdec.artifact_receipt_digest, 32);
    areq->publication_decision = &c->rdec;
    if (rev)
        consensus_state_artifact_evidence_free(rev);
    return failures;
}

static int rung_act_setup(struct rung_act_ctx *c, const char *dir, bool *built)
{
    int failures = 0;
    memset(c, 0, sizeof(*c));
    *built = false;
    c->rdir_fd = -1;
    if (!fixture_init(&c->kb, dir, "rungact", 0x48, 140, true)) {
        CSI_CHECK("rung-activate: fixture builds", false);
        return failures;
    }
    if (g_rung_act_window) {
        memcpy(c->kb.block_hash, g_rung_act_window->hash[0].data, 32);
        fixture_artifact_digest(&c->kb);
    }
    *built = true; /* fixture exists: teardown must free it */
    c->kb.anchors[0].height = c->kb.height;
    c->kb.anchors[1].height = c->kb.height;
    snprintf(c->rdir, sizeof(c->rdir), "%s/ckpt-rung-act", dir);
    CSI_CHECK("rung-activate: datadir", mkdir(c->rdir, 0700) == 0);
    CSI_CHECK("rung-activate: live progress store opens",
              progress_store_open(c->rdir));
    c->pdb = progress_store_db();
    c->rdir_fd = open(c->rdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    reducer_frontier_test_set_compiled_anchor(0);
    failures += rung_act_seed_store(c);
    CSI_CHECK("rung-activate: bundle writes", write_bundle(&c->kb, CSI_VALID));
    failures += rung_act_build_request(c);
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);

    /* A keystone at a LOWER height (so the keystone cannot authorise this
     * bundle) and the rung at the bundle height. */
    rom_keystone_from_fixture(&c->kb, &c->keystone);
    c->keystone.height = c->kb.height - 50;
    rom_keystone_from_fixture(&c->kb, &c->rung.cp);
    c->rung.chainwork[31] = 5;
    if (g_rung_act_window)
        memcpy(c->rung.chainwork, g_rung_act_window->rung.chainwork, 32);
    checkpoints_set_rom_state_override_for_test(&c->keystone);
    c->base_changes = sqlite3_total_changes64(c->pdb);
    c->base_backups = prior_generation_count(c->rdir);
    *built = true;
    return failures;
}

static void rung_act_teardown(struct rung_act_ctx *c)
{
    checkpoints_reset_rom_state_rungs_override_for_test();
    checkpoints_reset_rom_state_override_for_test();
    reducer_frontier_test_set_compiled_anchor(-1);
    if (c->rdir_fd >= 0)
        (void)close(c->rdir_fd);
    progress_store_close();
    test_cleanup_tmpdir(c->rdir);
    fixture_free(&c->kb);
}

/* Install `rung` as the only baked rung and try to activate. */
static bool rung_act_try(struct rung_act_ctx *c, const struct rom_state_rung *r,
                         struct consensus_state_activate_result *ares)
{
    checkpoints_set_rom_state_rungs_override_for_test(r, 1);
    return consensus_state_snapshot_install_activate(c->pdb, &c->areq, ares);
}

/* Not activated, the expected status, and NOTHING written. */
static bool rung_act_untouched(struct rung_act_ctx *c,
                               const struct consensus_state_activate_result *a,
                               enum consensus_state_install_status want)
{
    return !a->activated && a->status == want &&
           sqlite3_total_changes64(c->pdb) == c->base_changes &&
           prior_generation_count(c->rdir) == c->base_backups &&
           coins_kv_count(c->pdb) == 1;
}

static int rung_act_expect_refused(struct rung_act_ctx *c, const char *label,
                                   const struct rom_state_rung *bad)
{
    int failures = 0;
    struct consensus_state_activate_result ares;
    bool ok = rung_act_try(c, bad, &ares);
    printf("consensus_state_install: rung-activate: tampered %s is REFUSED at "
           "admission... ", label);
    if (!ok && rung_act_untouched(c, &ares, CONSENSUS_INSTALL_REFUSED))
        printf("OK\n");
    else {
        printf("FAIL\n");
        failures++;
    }
    return failures;
}

static int rung_act_tamper_tests(struct rung_act_ctx *c)
{
    int failures = 0;
#define RACT_TAMPER(label, stmt)                                             \
    do {                                                                     \
        struct rom_state_rung bad = c->rung;                                 \
        stmt;                                                                \
        failures += rung_act_expect_refused(c, label, &bad);                 \
    } while (0)
    RACT_TAMPER("block_hash", bad.cp.block_hash[0] ^= 0xff);
    RACT_TAMPER("utxo_root", bad.cp.utxo_root[0] ^= 0xff);
    RACT_TAMPER("utxo_count", bad.cp.utxo_count += 1);
    RACT_TAMPER("total_supply", bad.cp.total_supply += 1);
    RACT_TAMPER("anchor_digest", bad.cp.anchor_digest[0] ^= 0xff);
    RACT_TAMPER("anchor_count", bad.cp.anchor_count += 1);
    RACT_TAMPER("sprout_frontier_root", bad.cp.sprout_frontier_root[0] ^= 0xff);
    RACT_TAMPER("sapling_frontier_root",
                bad.cp.sapling_frontier_root[0] ^= 0xff);
    RACT_TAMPER("sapling_frontier_height", bad.cp.sapling_frontier_height ^= 1);
    RACT_TAMPER("nullifier_digest", bad.cp.nullifier_digest[0] ^= 0xff);
    RACT_TAMPER("nullifier_count", bad.cp.nullifier_count += 1);
#undef RACT_TAMPER
    return failures;
}

/* The real activate leaves exactly the durable facts the status posture keys
 * on: a node installed from this baked rung reports checkpoint_verified at
 * the rung height, while the public-serving gate stays closed. */
/* The activate stamped which authority admitted the install, at its height. */
static bool csi_stamp_is(sqlite3 *pdb, enum consensus_state_install_stamp_kind kind,
                         int32_t height, const uint8_t utxo_root[32])
{
    struct consensus_state_install_stamp st;
    bool found = false;
    return consensus_state_install_read_authority_stamp(pdb, &st, &found) &&
           found && st.kind == kind && st.height == height &&
           (!utxo_root || memcmp(st.utxo_root, utxo_root, 32) == 0);
}

static int rung_act_posture_check(struct rung_act_ctx *c)
{
    int failures = 0;
    CSI_CHECK("rung-activate: install stamped checkpoint_rom at the rung root",
              csi_stamp_is(c->pdb, CONSENSUS_INSTALL_STAMP_CHECKPOINT_ROM,
                           c->rung.cp.height, c->rung.cp.utxo_root));
    struct node_db ndb;
    bool opened = node_db_open(&ndb, ":memory:");
    CSI_CHECK("rung-activate: posture node.db opens", opened);
    if (!opened)
        return failures;
    reducer_frontier_provable_tip_set(c->kb.height);
    struct agent_security_posture p;
    agent_security_posture_collect(&p, &ndb);
    printf("consensus_state_install: rung-activate posture status=%s "
           "anchor=%s nullifier=%s checkpoint_height=%d\n", p.status,
           p.anchor_history_state, p.nullifier_history_state,
           (int)p.checkpoint_height);
    CSI_CHECK("rung-activate: status reports checkpoint_verified at the rung",
              p.checkpoint_verified &&
              p.checkpoint_height == c->rung.cp.height &&
              strcmp(p.status, "checkpoint_verified") == 0);
    CSI_CHECK("rung-activate: public serving still waits for full history",
              p.review_required &&
              !agent_security_posture_allows_public_serving(&p) &&
              agent_security_posture_allows_local_ready(&p));
    reducer_frontier_provable_tip_reset();
    node_db_close(&ndb);
    return failures;
}

static int rung_act_bad_window_tests(struct rung_act_ctx *c)
{
    int failures = 0;
    struct consensus_state_activate_result result;
    struct block_header headers[ISLAND_ANCHOR_WINDOW] = {0};
    c->areq.island_window = NULL;
    c->areq.island_window_count = ISLAND_ANCHOR_WINDOW;
    bool ok = rung_act_try(c, &c->rung, &result);
    CSI_CHECK("window: missing pointer refuses before state writes",
              !ok && rung_act_untouched(c, &result, CONSENSUS_INSTALL_REFUSED));
    c->areq.island_window = headers;
    c->areq.island_window_count = 0;
    ok = rung_act_try(c, &c->rung, &result);
    CSI_CHECK("window: missing count refuses before state writes",
              !ok && rung_act_untouched(c, &result, CONSENSUS_INSTALL_REFUSED));
    c->areq.island_window_count = ISLAND_ANCHOR_WINDOW;
    ok = rung_act_try(c, &c->rung, &result);
    CSI_CHECK("window: unbound headers refuse before state writes",
              !ok && rung_act_untouched(c, &result, CONSENSUS_INSTALL_REFUSED));
    c->areq.island_window = NULL;
    c->areq.island_window_count = 0;
    return failures;
}

static int rung_act_commit_tests(struct rung_act_ctx *c)
{
    int failures = 0;
    struct consensus_state_activate_result ares;
    /* (d) UNBAKED height: no rung baked at the bundle height -> contained. */
    struct rom_state_rung other = c->rung;
    other.cp.height = c->kb.height + 1;
    bool ok = rung_act_try(c, &other, &ares);
    CSI_CHECK("rung-activate: unbaked height stays CONTAINED, nothing written",
              !ok && rung_act_untouched(c, &ares,
                                        CONSENSUS_INSTALL_VERIFIED_CONTAINED));

    /* (a) the exact baked rung: the install commits; tip + state equal it. */
    ok = rung_act_try(c, &c->rung, &ares);
    CSI_CHECK("rung-activate: full rung match activates", ok && ares.activated &&
              ares.status == CONSENSUS_INSTALL_ACTIVATED);
    CSI_CHECK("rung-activate: tip equals the rung (height, hstar, cursor)",
              ares.height == c->rung.cp.height &&
              ares.hstar == c->rung.cp.height &&
              ares.coins_applied_height == c->rung.cp.height + 1);
    CSI_CHECK("rung-activate: state counts equal the rung",
              ares.utxo_count == c->rung.cp.utxo_count &&
              ares.anchor_count == c->rung.cp.anchor_count &&
              ares.nullifier_count == c->rung.cp.nullifier_count);
    CSI_CHECK("rung-activate: authority=checkpoint_rom is named",
              strstr(ares.reason, "authority=checkpoint_rom") != NULL);
    CSI_CHECK("rung-activate: installed state matches the bundle",
              active_is(c->pdb, &c->kb));
    failures += rung_act_posture_check(c);
    if (ares.prior_generation_path[0])
        (void)unlink(ares.prior_generation_path);
    return failures;
}

/* Full atomic ACTIVATE from a baked ladder RUNG. The same wedged-store install as
 * the keystone CHECKPOINT_ROM block in the platform arm, but the bundle sits at a
 * LADDER rung height ABOVE the keystone: with the rung baked and the bundle
 * reproducing it field for field the install commits and names
 * authority=checkpoint_rom with tip/state equal to the rung; with any one rung
 * field tampered (admission refuses) or the rung unbaked at that height
 * (containment holds) NOTHING is written. The keystone is installed at a lower
 * height throughout, so only the rung can authorise. */
static bool rung_snapshot_state_matches(struct rung_act_ctx *c, uint64_t generation)
{
    uint64_t after = 0;
    int height = -1;
    uint8_t hash[32];
    return coins_kv_get_authority_generation(c->pdb, &after) && after == generation &&
        active_is(c->pdb, &c->kb) &&
        tip_finalize_stage_resolve_durable_tip(c->pdb, &height, hash) &&
        height == c->kb.height && memcmp(hash, c->kb.block_hash, 32) == 0;
}

static bool rung_snapshot_cursors_match(struct rung_act_ctx *c)
{
    char sql[256];
    snprintf(sql, sizeof(sql),
        "SELECT count(*) FROM stage_cursor WHERE "
        "(name='tip_finalize' AND cursor=%d) OR "
        "(name!='tip_finalize' AND cursor=%d)", c->kb.height, c->kb.height + 1);
    int64_t correct = -1, total = -1;
    int32_t applied = -1;
    bool found = false;
    return candidate_query_i64(c->pdb, sql, &correct) && correct == 8 &&
        candidate_query_i64(c->pdb, "SELECT count(*) FROM stage_cursor", &total) &&
        total == 8 && coins_kv_get_applied_height(c->pdb, &applied, &found) &&
        found && applied == c->kb.height + 1;
}

static int rung_snapshot_preservation_round(struct rung_act_ctx *c,
    struct node_db *ndb, uint64_t generation, bool repeat)
{
    int failures = 0;
    sqlite3_int64 kernel_changes = sqlite3_total_changes64(c->pdb);
    sqlite3_int64 derived_changes = sqlite3_total_changes64(ndb->db);
    enum boot_snapshot_first_outcome outcome = BOOT_SNAPSHOT_FIRST_DEFERRED;
    struct zcl_result prepared = boot_prepare_snapshot_first(ndb, c->rdir, &outcome);
    CSI_CHECK("snapshot-first: shared boot preserves the exact small installed state",
              prepared.ok && outcome == BOOT_SNAPSHOT_FIRST_INSTALLED_PRESERVED &&
              rung_snapshot_state_matches(c, generation) &&
              rung_snapshot_cursors_match(c) &&
              boot_consensus_bundle_marker_matches(c->rdir, c->kb.height, c->kb.artifact));
    CSI_CHECK("snapshot-first: selecting a snapshot never rewrites installed kernel",
              sqlite3_total_changes64(c->pdb) == kernel_changes);
    if (repeat)
        CSI_CHECK("snapshot-first: repeated preserved selection is a derived no-op",
                  sqlite3_total_changes64(ndb->db) == derived_changes);
    return failures;
}

static int rung_snapshot_contradiction_test(struct rung_act_ctx *c, struct node_db *ndb)
{
    int failures = 0;
    uint8_t wrong[32];
    memcpy(wrong, c->kb.artifact, sizeof(wrong));
    wrong[0] ^= 1;
    CSI_CHECK("snapshot-first: contradictory marker fixture writes",
        boot_consensus_bundle_marker_write(c->rdir, c->kb.height, wrong));
    sqlite3_int64 kernel = sqlite3_total_changes64(c->pdb), derived = sqlite3_total_changes64(ndb->db);
    struct zcl_result result = boot_prepare_snapshot_first(ndb, c->rdir, NULL);
    CSI_CHECK("snapshot-first: recovery refuses contradictory marker before import",
        !result.ok && sqlite3_total_changes64(c->pdb) == kernel &&
        sqlite3_total_changes64(ndb->db) == derived && active_is(c->pdb, &c->kb) &&
        boot_consensus_bundle_marker_matches(c->rdir, c->kb.height, wrong));
    char marker[512];
    snprintf(marker, sizeof(marker), "%s/%s", c->rdir, BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    CSI_CHECK("snapshot-first: contradictory marker fixture removes", unlink(marker) == 0);
    return failures;
}

static bool rung_snapshot_cache_digest(sqlite3 *db, uint8_t out[32])
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT key,value FROM node_state ORDER BY key",
                         -1, &stmt, NULL) != SQLITE_OK)
        return false;
    struct sha3_256_ctx digest;
    sha3_256_init(&digest);
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        for (int column = 0; column < 2; column++) {
            int type = sqlite3_column_type(stmt, column);
            int size = sqlite3_column_bytes(stmt, column);
            const void *bytes = sqlite3_column_blob(stmt, column);
            if (size > 0 && !bytes) {
                sqlite3_finalize(stmt);
                return false;
            }
            sha3_256_write(&digest, (const uint8_t *)&type, sizeof(type));
            sha3_256_write(&digest, (const uint8_t *)&size, sizeof(size));
            if (size > 0)
                sha3_256_write(&digest, bytes, (size_t)size);
        }
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE)
        return false;
    sha3_256_finalize(&digest, out);
    return true;
}

/* Last operation on this installed fixture: a buggy direct importer can replace
 * it before reporting an epilogue failure. Only diagnostic reads and teardown
 * follow, so that mutation cannot contaminate another acceptance case. */
static int rung_snapshot_direct_import_refusal(struct rung_act_ctx *c,
    struct node_db *ndb, const char *snapshot, uint64_t generation)
{
    int failures = 0;
    uint8_t mirror_before[32], mirror_after[32], cache_before[32], cache_after[32];
    uint64_t count_before = 0, count_after = 0;
    /* Committed-install recovery invalidates the derived mirror. Rebuild it
     * synchronously from the retained authority before capturing this case. */
    struct utxo_mirror_sync_service mirror;
    utxo_mirror_sync_init(&mirror, ndb);
    int64_t mirrored = utxo_mirror_sync_run_once(&mirror);
    pthread_mutex_destroy(&mirror.ready_mutex);
    pthread_cond_destroy(&mirror.ready_cond);
    pthread_mutex_destroy(&mirror.job_mutex);
    CSI_CHECK("direct snapshot: installed mirror rebuilt", mirrored == 2);
    if (mirrored != 2)
        return failures;
    utxo_commitment_sha3_compute(ndb->db, mirror_before, &count_before);
    bool captured = rung_snapshot_cache_digest(ndb->db, cache_before);
    CSI_CHECK("direct snapshot: installed two-coin mirror and caches captured",
        captured && count_before == 2 && memcmp(mirror_before, c->kb.utxo_root, 32) == 0 &&
        rung_snapshot_state_matches(c, generation) && rung_snapshot_cursors_match(c));
    sqlite3_int64 kernel_changes = sqlite3_total_changes64(c->pdb);
    sqlite3_int64 derived_changes = sqlite3_total_changes64(ndb->db);
    int64_t imported_count = -1, imported_height = -1;
    uint8_t imported_hash[32] = {0};
    bool imported = boot_import_snapshot_db(ndb, snapshot, &imported_count,
                                            &imported_height, imported_hash);
    CSI_CHECK("direct snapshot: importer refuses an existing small installed authority", !imported);
    utxo_commitment_sha3_compute(ndb->db, mirror_after, &count_after);
    printf("consensus_state_install: direct snapshot diagnostic: returned=%d "
           "mirror_before=%llu mirror_after=%llu kernel_writes=%lld derived_writes=%lld\n",
           imported, (unsigned long long)count_before, (unsigned long long)count_after,
           (long long)(sqlite3_total_changes64(c->pdb) - kernel_changes),
           (long long)(sqlite3_total_changes64(ndb->db) - derived_changes));
    CSI_CHECK("direct snapshot: exact installed kernel, generation and cursors survive",
        sqlite3_total_changes64(c->pdb) == kernel_changes &&
        rung_snapshot_state_matches(c, generation) && rung_snapshot_cursors_match(c));
    CSI_CHECK("direct snapshot: exact mirror and complete node-state cache survive without writes",
        sqlite3_total_changes64(ndb->db) == derived_changes && count_after == count_before &&
        memcmp(mirror_after, mirror_before, 32) == 0 && captured &&
        rung_snapshot_cache_digest(ndb->db, cache_after) && memcmp(cache_after, cache_before, 32) == 0);
    return failures;
}

static int rung_snapshot_first_preservation_tests(struct rung_act_ctx *c)
{
    int failures = 0;
    char snapshot[512], node_path[512];
    snprintf(snapshot, sizeof(snapshot), "%s/consensus_snapshot.db", c->rdir);
    snprintf(node_path, sizeof(node_path), "%s/node.db", c->rdir);
    uint8_t snapshot_hash[32];
    memset(snapshot_hash, 0x5d, sizeof(snapshot_hash));
    uint64_t generation = 0;
    struct stat st;
    CSI_CHECK("snapshot-first: two-coin install and eligible real snapshot fixture",
              !boot_consensus_bundle_marker_exists(c->rdir) &&
              coins_kv_count(c->pdb) == 2 &&
              coins_kv_get_authority_generation(c->pdb, &generation) &&
              test_snapshot_boot_fixture_build(snapshot, snapshot_hash) &&
              stat(snapshot, &st) == 0 && st.st_size > (off_t)(10 * 1024 * 1024));
    struct node_db ndb = {0};
    bool opened = node_db_open(&ndb, node_path);
    CSI_CHECK("snapshot-first: isolated derived store opens", opened);
    if (opened) {
        failures += rung_snapshot_contradiction_test(c, &ndb);
        failures += rung_snapshot_preservation_round(c, &ndb, generation, false);
        failures += rung_snapshot_preservation_round(c, &ndb, generation, true);
        failures += rung_snapshot_direct_import_refusal(c, &ndb, snapshot, generation);
        node_db_close(&ndb);
    }
    return failures;
}

static int rung_act_window_rollback_test(struct rung_act_ctx *c)
{
    int failures = 0;
    consensus_state_snapshot_install_activate_test_fail_after_seed_once();
    struct consensus_state_activate_result result;
    bool ok = consensus_state_snapshot_install_activate(c->pdb, &c->areq, &result);
    struct island_anchor anchor; bool found = false;
    CSI_CHECK("window: injected failure rolls back installed fact and coins",
              !ok && result.status == CONSENSUS_INSTALL_INJECTED_FAILURE &&
              island_anchor_load(c->pdb, &anchor, &found).ok && !found &&
              island_anchor_state_load(c->pdb) == ISLAND_ANCHOR_STATE_NONE &&
              coins_kv_count(c->pdb) == 1);
    if (result.prior_generation_path[0]) (void)unlink(result.prior_generation_path);
    return failures;
}

static int rung_act_window_commit_tests(const char *dir)
{
    int failures = 0;
    struct fsi_island island;
    fsi_build_island(&island);
    g_rung_act_window = &island;
    struct rung_act_ctx c;
    bool built = false;
    failures += rung_act_setup(&c, dir, &built);
    g_rung_act_window = NULL;
    if (!built) return failures + 1;
    flysync_island_test_set_frozen_verifier(fsi_accept_all);
    c.areq.island_window = island.w;
    c.areq.island_window_count = ISLAND_ANCHOR_WINDOW;
    checkpoints_set_rom_state_rungs_override_for_test(&c.rung, 1);
    failures += rung_act_window_rollback_test(&c);
    struct consensus_state_activate_result result;
    bool ok = consensus_state_snapshot_install_activate(c.pdb, &c.areq, &result);
    struct island_anchor anchor; bool found = false;
    CSI_CHECK("window: activation atomically installs exact verified island",
              ok && result.activated && island_anchor_load(c.pdb, &anchor, &found).ok && found &&
              island_anchor_state_load(c.pdb) == ISLAND_ANCHOR_STATE_INSTALLED &&
              anchor.rung_height == c.kb.height &&
              memcmp(anchor.rung_hash.data, c.kb.block_hash, 32) == 0 && active_is(c.pdb, &c.kb));
    if (result.prior_generation_path[0]) (void)unlink(result.prior_generation_path);
    flysync_island_test_set_frozen_verifier(NULL);
    rung_act_teardown(&c);
    return failures;
}

static int rom_rung_activate_tests(const char *dir)
{
    int failures = 0;
    struct rung_act_ctx c;
    bool built = false;
    failures += rung_act_setup(&c, dir, &built);
    if (built) {
        failures += rung_act_tamper_tests(&c);
        failures += rung_act_bad_window_tests(&c);
        failures += rung_act_commit_tests(&c);
        failures += rung_snapshot_first_preservation_tests(&c);
        rung_act_teardown(&c);
    }
    failures += rung_act_window_commit_tests(dir);
    return failures;
}

/* Every generation activation in this file backs the prior consensus.db
 * kernel up via a real VACUUM (see the "A4" comment above) — a full-file
 * copy plus fsync of both the source and the backup. On a journaled disk
 * shared with concurrent lanes those fsyncs can queue behind someone
 * else's journal commit. Nothing under test cares *where* the fixture
 * directory lives, only that the files are real, so route the one shared
 * fixture root through tmpfs (/dev/shm) where it's writable and fall back
 * to the normal ./test-tmp path (test_make_tmpdir) otherwise. */
static void csi_make_tmpdir(char *buf, size_t n)
{
#if !defined(_WIN32) && !defined(__ANDROID__)
    if (access("/dev/shm", W_OK) == 0) {
        int wrote = snprintf(buf, n, "/dev/shm/consensus_state_install-%d",
                              (int)getpid());
        if (wrote > 0 && (size_t)wrote < n) {
            test_rm_rf_recursive(buf);
            if (mkdir(buf, 0700) == 0 || errno == EEXIST)
                return;
        }
    }
#endif
    test_make_tmpdir(buf, n, "consensus_state_install", "main");
}

/* This runs first at the exported group entry, before platform_arm opens any
 * SQLite fixture. child_run's chain/ECC/event initialization starts no workers.
 * Only the child opens the activation stores; the parent opens them after reap. */
struct marker_committed_tuple {
    uint64_t generation;
    int64_t coins; /* coins_kv_count(), -1 if unavailable */
    int height;
    uint8_t root[32], tip_hash[32], artifact[32];
};

static void marker_sigkill_child(const char *root, int read_fd, int write_fd)
{
    /* Parent timeout is 60s; this fuse also bounds an orphaned victim. */
    if (signal(SIGALRM, SIG_DFL) == SIG_ERR)
        _exit(4);
    (void)alarm(90);
    (void)close(read_fd);
    struct marker_committed_tuple expected = {0};
    struct rung_act_ctx c;
    bool built = false;
    int setup_failures = rung_act_setup(&c, root, &built);
    struct consensus_state_activate_result activated;
    bool committed = setup_failures == 0 && built &&
        rung_act_try(&c, &c.rung, &activated) && activated.activated &&
        active_is(c.pdb, &c.kb) &&
        !boot_consensus_bundle_marker_exists(c.rdir) &&
        coins_kv_get_authority_generation(c.pdb, &expected.generation) &&
        coins_kv_commitment(c.pdb, expected.root) == 0 &&
        tip_finalize_stage_resolve_durable_tip(
            c.pdb, &expected.height, expected.tip_hash);
    if (!committed)
        _exit(2);
    expected.coins = coins_kv_count(c.pdb);
    memcpy(expected.artifact, c.kb.artifact, sizeof(expected.artifact));
    /* One atomic commit handshake; keep SQLite open for the genuine crash. */
    if (write(write_fd, &expected, sizeof(expected)) != (ssize_t)sizeof(expected))
        _exit(3);
    for (;;)
        pause();
}

static bool marker_sigkill_await(pid_t child, int read_fd,
                                 struct marker_committed_tuple *expected)
{
    if (child <= 0)
        return false;
    struct pollfd pfd = {.fd = read_fd, .events = POLLIN};
    int polled = poll(&pfd, 1, 60000);
    ssize_t got = -1;
    if (polled > 0 && (pfd.revents & POLLIN)) {
        do { got = read(read_fd, expected, sizeof(*expected)); }
        while (got < 0 && errno == EINTR);
    }
    /* Always terminate and reap, including timeout and short-read paths. */
    (void)kill(child, SIGKILL);
    int status = 0;
    pid_t reaped;
    do { reaped = waitpid(child, &status, 0); }
    while (reaped < 0 && errno == EINTR);
    return got == (ssize_t)sizeof(*expected) && reaped == child &&
        WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
}

static bool marker_sigkill_tuple_matches(sqlite3 *db,
                                         const struct marker_committed_tuple *expected)
{
    struct consensus_state_proof_prefix prefix;
    uint64_t generation = 0;
    uint8_t root[32], hash[32];
    int height = -1;
    return consensus_state_proof_prefix_load(db, &prefix) &&
        prefix.authority_generation_present &&
        prefix.authority_generation == expected->generation &&
        coins_kv_get_authority_generation(db, &generation) &&
        generation == expected->generation &&
        coins_kv_count(db) == expected->coins &&
        coins_kv_commitment(db, root) == 0 &&
        memcmp(root, expected->root, sizeof(root)) == 0 &&
        tip_finalize_stage_resolve_durable_tip(db, &height, hash) &&
        height == expected->height && memcmp(hash, expected->tip_hash, sizeof(hash)) == 0;
}

static int marker_sigkill_reopen(const char *datadir, const char *node_path,
                                 const struct marker_committed_tuple *expected)
{
    int failures = 0;
    bool opened = progress_store_open(datadir);
    struct node_db ndb = {0};
    bool node_opened = opened && node_db_open(&ndb, node_path);
    CSI_CHECK("marker kill9: stores reopen only after killed writer reaped",
              opened && node_opened && !boot_consensus_bundle_marker_exists(datadir));
    reducer_frontier_test_set_compiled_anchor(0);
    if (node_opened) {
        sqlite3 *db = progress_store_db();
        sqlite3_int64 changes = sqlite3_total_changes64(db);
        struct consensus_state_install_recovery_result recovery;
        CSI_CHECK("marker kill9: recovery preserves exact committed tuple",
                  consensus_state_install_recover_committed(
                      &ndb, datadir, &recovery).ok && recovery.recovered &&
                  !recovery.advanced && recovery.height == expected->height &&
                  marker_sigkill_tuple_matches(db, expected) &&
                  boot_consensus_bundle_marker_matches(
                      datadir, expected->height, expected->artifact) &&
                  sqlite3_total_changes64(db) == changes);
        node_db_close(&ndb);
    }
    progress_store_close();
    reducer_frontier_test_set_compiled_anchor(-1);
    return failures;
}

static int committed_install_sigkill_test(void)
{
    int failures = 0;
    CSI_CHECK("marker kill9: clean entry has no open progress store",
              progress_store_db() == NULL);
    if (failures)
        return failures;
    char root[256], datadir[320], node_path[512];
    test_make_tmpdir(root, sizeof(root), "install_marker_kill9", "committed");
    snprintf(datadir, sizeof(datadir), "%s/ckpt-rung-act", root);
    snprintf(node_path, sizeof(node_path), "%s/node.db", datadir);
    struct marker_committed_tuple expected = {0};
    int handshake[2];
    if (pipe(handshake) != 0) {
        CSI_CHECK("marker kill9: handshake pipe opens", false);
        printf("marker kill9: retained fixture=%s\n", root);
        return failures;
    }
    fflush(NULL);
    pid_t child = fork();
    if (child == 0)
        marker_sigkill_child(root, handshake[0], handshake[1]);
    (void)close(handshake[1]);
    bool killed = marker_sigkill_await(child, handshake[0], &expected);
    (void)close(handshake[0]);
    CSI_CHECK("marker kill9: actual activation committed before SIGKILL", killed);
    if (killed)
        failures += marker_sigkill_reopen(datadir, node_path, &expected);
    if (!failures)
        test_rm_rf_recursive(root);
    else
        printf("marker kill9: retained fixture=%s\n", root);
    return failures;
}

/* zcl.sync_benchmark.v1: after a successful install, ARTIFACT_VERIFY and
 * INSTALL stamp real elapsed_ms and t_ready fires exactly once, at
 * CONSENSUS_INSTALL_VERIFIED_CONTAINED. */
static int csi_sync_benchmark_install_case(sqlite3 *db, struct csi_fixture *a,
                                           struct csi_fixture *b)
{
    int failures = 0;
    sync_benchmark_reset_for_test();
    sync_benchmark_init(NULL);
    CSI_CHECK("valid complete claim is verified but contained",
              install(db,b,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_VERIFIED_CONTAINED));
    CSI_CHECK("contained complete claim preserves generation A",active_is(db,a));

    struct json_value dump;
    json_init(&dump);
    bool dumped = sync_benchmark_dump_state_json(&dump, NULL);
    const struct json_value *timings =
        dumped ? json_get(&dump, "timings_ms") : NULL;
    const struct json_value *verify =
        timings ? json_get(timings, "artifact_verify") : NULL;
    const struct json_value *install_ms =
        timings ? json_get(timings, "install") : NULL;
    const struct json_value *t_ready =
        timings ? json_get(timings, "t_ready") : NULL;
    CSI_CHECK("sync_benchmark: ARTIFACT_VERIFY stamped a real elapsed_ms",
              verify && !json_is_null(verify) && json_get_int(verify) >= 0);
    CSI_CHECK("sync_benchmark: INSTALL stamped a real elapsed_ms",
              install_ms && !json_is_null(install_ms) &&
              json_get_int(install_ms) >= 0);
    CSI_CHECK("sync_benchmark: t_ready (usable milestone) fired once",
              t_ready && !json_is_null(t_ready) && json_get_int(t_ready) >= 0);
    json_free(&dump);

    sync_benchmark_reset_for_test();
    return failures;
}

static int artifact_coin_interrupt_progress(void *opaque)
{
    unsigned *calls = opaque;
    (*calls)++;
    return 1;
}

/* Exercise a real SQLITE_INTERRUPT on the admitted connection. The outer
 * existing lease keeps access exclusive while the test installs and removes
 * its progress handler; no production-only test hook is needed. CSI_CHECK
 * records failures without jumping, so handler/iterator/lease cleanup runs
 * even when the expected error or completion assertion fails. */
static int artifact_coin_interruption_tests(
    const struct consensus_state_artifact_evidence *evidence)
{
    int failures = 0;
    struct consensus_state_bundle_manifest manifest;
    uint8_t receipt[32];
    sqlite3 *db = NULL;
    bool leased = consensus_state_artifact_evidence_candidate_lease_begin(
        evidence, &manifest, receipt, &db);
    CSI_CHECK("coin interruption test obtains existing evidence lease",
              leased && db);
    if (!leased) return failures;

    struct consensus_state_artifact_coins *it = NULL;
    bool began = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("coin interruption iterator begins", began && it);
    unsigned calls = 0;
    if (began) {
        sqlite3_progress_handler(db, 1, artifact_coin_interrupt_progress, &calls);
        struct coins_kv_read_snapshot_row row;
        enum coins_kv_read_snapshot_step step =
            consensus_state_artifact_coins_next(it, &row);
        int error = sqlite3_errcode(db);
        CSI_CHECK("coin iterator reports real SQLite interruption as ERROR",
            calls > 0 && error == SQLITE_INTERRUPT &&
            step == COINS_KV_READ_SNAPSHOT_ERROR && row.script == NULL);
        bool finished = consensus_state_artifact_coins_finish(it);
        it = NULL;
        CSI_CHECK("interrupted iterator refuses completion", !finished);
    }
    /* Always remove the borrowed callback before its stack context expires. */
    sqlite3_progress_handler(db, 0, NULL, NULL);

    began = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("new iterator begins after interruption handler removal",
              began && it);
    if (began) {
        uint64_t count = 0;
        struct coins_kv_read_snapshot_row row;
        enum coins_kv_read_snapshot_step step;
        while ((step = consensus_state_artifact_coins_next(it, &row)) ==
                   COINS_KV_READ_SNAPSHOT_ROW)
            count++;
        bool finished = consensus_state_artifact_coins_finish(it);
        it = NULL;
        CSI_CHECK("new iterator completes admitted traversal after interruption",
            step == COINS_KV_READ_SNAPSHOT_DONE &&
            count == manifest.utxo_count && finished);
    }
    consensus_state_artifact_coins_abort(it);
    consensus_state_artifact_evidence_candidate_lease_end(evidence);
    return failures;
}

static int artifact_coin_iterator_tests(
    const struct consensus_state_artifact_evidence *evidence)
{
    int failures = 0;
    struct consensus_state_artifact_coins *it = NULL, *other = NULL;
    struct consensus_state_bundle_manifest manifest;
    bool ready = evidence &&
        consensus_state_artifact_evidence_manifest_copy(evidence, &manifest);
    CSI_CHECK("coin iterator has admitted manifest", ready);
    if (!ready) return failures;
    CSI_CHECK("coin iterator begin rejects null evidence/output",
        !consensus_state_artifact_coins_begin(NULL, &it) && !it &&
        !consensus_state_artifact_coins_begin(evidence, NULL));
    ready = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("coin iterator borrows admitted transaction", ready && it);
    if (!ready) return failures;
    CSI_CHECK("coin iterator refuses reentrant second iterator",
        !consensus_state_artifact_coins_begin(evidence, &other) && !other);
    struct sha3_256_ctx digest;
    sha3_256_init(&digest);
    uint64_t count = 0;
    bool empty_script = false;
    struct coins_kv_read_snapshot_row row;
    enum coins_kv_read_snapshot_step step;
    while ((step = consensus_state_artifact_coins_next(it, &row)) ==
               COINS_KV_READ_SNAPSHOT_ROW) {
        utxo_commitment_sha3_write_record(&digest, row.txid, row.vout,
            row.value, row.script, (uint32_t)row.script_len,
            (uint32_t)row.height, (uint8_t)row.is_coinbase);
        empty_script |= row.script_len == 0;
        count++;
    }
    uint8_t root[32];
    sha3_256_finalize(&digest, root);
    CSI_CHECK("coin iterator reproduces exact admitted count and root",
        step == COINS_KV_READ_SNAPSHOT_DONE && count == manifest.utxo_count &&
        memcmp(root, manifest.utxo_root, 32) == 0 && empty_script);
    CSI_CHECK("coin iterator exhaustion finishes successfully",
        consensus_state_artifact_coins_finish(it));
    it = NULL;
    ready = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("coin iterator can reopen after successful completion", ready);
    if (ready) {
        CSI_CHECK("coin iterator premature finish refuses",
            !consensus_state_artifact_coins_finish(it));
        it = NULL;
    }
    ready = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("premature finish released the evidence lease", ready);
    if (ready) {
        CSI_CHECK("coin iterator invalid next poisons completion",
            consensus_state_artifact_coins_next(it, NULL) ==
                COINS_KV_READ_SNAPSHOT_ERROR &&
            !consensus_state_artifact_coins_finish(it));
        it = NULL;
    }
    ready = consensus_state_artifact_coins_begin(evidence, &it);
    CSI_CHECK("coin iterator can abort without a completion claim", ready);
    consensus_state_artifact_coins_abort(it);
    return failures;
}

static int artifact_coin_changed_object_test(
    bool changed_iterator_open,
    struct consensus_state_artifact_coins *changed_iterator)
{
    int failures = 0;
    if (changed_iterator_open) {
        struct coins_kv_read_snapshot_row changed_row;
        CSI_CHECK("coin iterator refuses changed admitted object",
            consensus_state_artifact_coins_next(changed_iterator, &changed_row) ==
                COINS_KV_READ_SNAPSHOT_ERROR && changed_row.script == NULL);
        CSI_CHECK("changed-object iterator cannot finish successfully",
            !consensus_state_artifact_coins_finish(changed_iterator));
    }
    return failures;
}

struct artifact_swap_context {
    const char *current;
    const char *retained;
    const char *replacement;
    bool swapped;
};
static struct artifact_swap_context *artifact_swap;
static int (*artifact_original_open)(sqlite3_vfs *, const char *,
                                     sqlite3_file *, int, int *);
/* This runs after installer descriptor admission/hash, before SQLite's first
 * read. Renaming ancestors does not change the pinned regular-file inode. */
static int artifact_substitution_open(sqlite3_vfs *vfs, const char *name,
    sqlite3_file *file, int flags, int *out)
{
    if (artifact_swap && !artifact_swap->swapped) {
        if (rename(artifact_swap->current, artifact_swap->retained) != 0)
            return SQLITE_CANTOPEN;
        if (rename(artifact_swap->replacement, artifact_swap->current) != 0)
            return SQLITE_CANTOPEN;
        artifact_swap->swapped = true;
    }
    return artifact_original_open(vfs, name, file, flags, out);
}
/* Checked evidence cleanup uses only admitted offline fixtures and real
 * SQLite BUSY; no borrowed descriptor is artificially closed. CSI_CHECK
 * never jumps over statement/iterator/paired-lease cleanup. */
static int artifact_checked_close_normal(const char *path)
{
    int failures = 0;
    struct consensus_state_artifact_evidence *none = NULL, *ev = NULL;
    CSI_CHECK("checked close rejects absent owner argument",
        !consensus_state_artifact_evidence_close(NULL));
    CSI_CHECK("checked close of already empty owner is a no-op",
        consensus_state_artifact_evidence_close(&none) && none == NULL);
    struct zcl_result opened = consensus_state_artifact_evidence_open(path, -1, &ev);
    CSI_CHECK("checked close normal fixture admitted", opened.ok && ev);
    if (ev) CSI_CHECK("checked close releases and nulls admitted evidence",
        consensus_state_artifact_evidence_close(&ev) && ev == NULL);
    if (ev) CSI_CHECK("checked close normal retry releases owner",
        consensus_state_artifact_evidence_close(&ev) && ev == NULL);
    return failures;
}
static int artifact_checked_close_iterator(const char *path)
{
    int failures = 0;
    struct consensus_state_artifact_evidence *ev = NULL;
    struct zcl_result opened = consensus_state_artifact_evidence_open(path, -1, &ev);
    CSI_CHECK("checked close iterator fixture admitted", opened.ok && ev);
    if (!opened.ok || !ev) return failures;
    struct consensus_state_artifact_coins *it = NULL;
    bool began = consensus_state_artifact_coins_begin(ev, &it);
    CSI_CHECK("checked close obtains active coin iterator", began && it);
    if (began) {
        struct consensus_state_artifact_evidence *identity = ev;
        bool closed = consensus_state_artifact_evidence_close(&ev);
        CSI_CHECK("checked close retains exact owner while iterator active",
            !closed && ev == identity);
        /* If a faulty close consumed the owner, do not dereference stale it. */
        if (!ev) return failures;
        consensus_state_artifact_evidence_free(ev);
        struct consensus_state_bundle_manifest manifest;
        bool observed = consensus_state_artifact_evidence_manifest_copy(ev, &manifest);
        CSI_CHECK("legacy void free preserves active iterator evidence", observed);
        uint64_t count = 0;
        struct coins_kv_read_snapshot_row row;
        enum coins_kv_read_snapshot_step step;
        do {
            step = consensus_state_artifact_coins_next(it, &row);
            if (step == COINS_KV_READ_SNAPSHOT_ROW) count++;
        } while (step == COINS_KV_READ_SNAPSHOT_ROW);
        bool finished = consensus_state_artifact_coins_finish(it);
        it = NULL;
        CSI_CHECK("iterator continues through DONE and checked finish after refused close",
            observed && step == COINS_KV_READ_SNAPSHOT_DONE && finished && count == manifest.utxo_count);
    }
    if (it) consensus_state_artifact_coins_abort(it);
    CSI_CHECK("checked close succeeds after iterator cleanup",
        consensus_state_artifact_evidence_close(&ev) && ev == NULL);
    return failures;
}
static int artifact_checked_close_leased_iterator(
    struct consensus_state_artifact_evidence *ev, bool second)
{
    int failures = 0;
    struct consensus_state_artifact_coins *it = NULL, *reentrant = NULL;
    bool began = second && consensus_state_artifact_coins_begin(ev, &it);
    CSI_CHECK("checked close coin iterator may compose under private lease", began && it);
    if (began) {
        bool repeated = consensus_state_artifact_coins_begin(ev, &reentrant);
        CSI_CHECK("checked close rejected reentrant begin preserves original lease",
            !repeated && reentrant == NULL);
    }
    if (reentrant) consensus_state_artifact_coins_abort(reentrant);
    if (it) consensus_state_artifact_coins_abort(it);
    return failures;
}
static bool artifact_verified_lease_matches(
    const struct consensus_state_artifact_evidence *ev,
    const struct consensus_state_bundle_manifest *manifest,
    const uint8_t receipt[32], sqlite3 *db)
{
    struct consensus_state_bundle_manifest vm;
    uint8_t vr[32];
    sqlite3 *vdb = NULL;
    if (!consensus_state_artifact_evidence_candidate_lease_begin_verified(
            ev, &vm, vr, &vdb))
        return false;
    return vdb == db && vm.height == manifest->height &&
           memcmp(vr, receipt, 32) == 0;
}

static int artifact_checked_close_leases(const char *path)
{
    int failures = 0;
    struct consensus_state_artifact_evidence *ev = NULL;
    struct zcl_result opened = consensus_state_artifact_evidence_open(path, -1, &ev);
    CSI_CHECK("checked close nested lease fixture admitted", opened.ok && ev);
    if (!opened.ok || !ev) return failures;
    struct consensus_state_bundle_manifest manifest;
    uint8_t receipt[32]; sqlite3 *db = NULL;
    bool first = consensus_state_artifact_evidence_candidate_lease_begin(ev, &manifest, receipt, &db);
    bool second = first && artifact_verified_lease_matches(ev, &manifest, receipt, db);
    CSI_CHECK("checked close nested private leases acquired (including verified lease)",
              first && second && db);
    failures += artifact_checked_close_leased_iterator(ev, second);
    if (second) consensus_state_artifact_evidence_candidate_lease_end(ev);
    if (first) {
        struct consensus_state_artifact_evidence *identity = ev;
        bool closed = consensus_state_artifact_evidence_close(&ev);
        CSI_CHECK("checked close refuses one remaining statement-free private lease",
            !closed && ev == identity);
        if (!ev) return failures; /* faulty close: no stale lease-end access */
        CSI_CHECK("refused private-lease close keeps read transaction usable",
            sqlite3_get_autocommit(db) == 0 &&
            consensus_state_artifact_evidence_revalidate(ev));
        consensus_state_artifact_evidence_candidate_lease_end(ev);
    }
    CSI_CHECK("checked close releases after final paired private lease end",
        consensus_state_artifact_evidence_close(&ev) && ev == NULL);
    return failures;
}
static bool artifact_checked_close_busy_usable(
    sqlite3 *db, sqlite3_stmt *stmt, uint64_t count)
{
    return sqlite3_get_autocommit(db) == 0 && sqlite3_step(stmt) == SQLITE_ROW &&
        sqlite3_column_int64(stmt, 0) == (sqlite3_int64)count &&
        sqlite3_step(stmt) == SQLITE_DONE;
}
static int artifact_checked_close_busy(const char *path)
{
    int failures = 0;
    struct consensus_state_artifact_evidence *ev = NULL;
    struct zcl_result opened = consensus_state_artifact_evidence_open(path, -1, &ev);
    CSI_CHECK("checked close BUSY fixture admitted", opened.ok && ev);
    if (!opened.ok || !ev) return failures;
    struct consensus_state_bundle_manifest manifest;
    uint8_t receipt[32]; sqlite3 *db = NULL;
    bool leased = consensus_state_artifact_evidence_candidate_lease_begin(ev, &manifest, receipt, &db);
    sqlite3_stmt *stmt = NULL;
    int prepared = leased ? sqlite3_prepare_v2(db, "SELECT count(*) FROM coins", -1, &stmt, NULL) : SQLITE_ERROR;
    if (leased) consensus_state_artifact_evidence_candidate_lease_end(ev);
    CSI_CHECK("checked close BUSY fixture prepares statement and releases private lease",
        leased && prepared == SQLITE_OK && stmt);
    if (prepared == SQLITE_OK && stmt) {
        struct consensus_state_artifact_evidence *identity = ev;
        bool closed = consensus_state_artifact_evidence_close(&ev);
        CSI_CHECK("real SQLite BUSY preserves exact evidence owner",
            !closed && ev == identity);
        if (!ev) return failures; /* fault: do not step against consumed DB */
        bool usable = artifact_checked_close_busy_usable(db, stmt, manifest.utxo_count);
        CSI_CHECK("BUSY close preserves statement and pinned transaction", usable);
    }
    int finalized = sqlite3_finalize(stmt);
    CSI_CHECK("checked close BUSY fixture statement cleanup succeeds", finalized == SQLITE_OK);
    CSI_CHECK("checked close retries successfully after real BUSY clears",
        consensus_state_artifact_evidence_close(&ev) && ev == NULL);
    return failures;
}
static int artifact_checked_close_tests(const char *path)
{
    int failures = artifact_checked_close_normal(path);
    failures += artifact_checked_close_iterator(path);
    failures += artifact_checked_close_leases(path);
    failures += artifact_checked_close_busy(path);
    return failures;
}

static int artifact_busy_free_test(struct consensus_state_artifact_evidence *evidence)
{
    int failures = 0;
    struct consensus_state_bundle_manifest manifest;
    uint8_t receipt[32];
    sqlite3 *db = NULL;
    bool leased = consensus_state_artifact_evidence_candidate_lease_begin(
        evidence, &manifest, receipt, &db);
    CSI_CHECK("busy evidence fixture gets borrowed connection", leased);
    if (!leased) return failures;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT count(*) FROM coins", -1, &stmt, NULL);
    consensus_state_artifact_evidence_candidate_lease_end(evidence);
    CSI_CHECK("busy evidence fixture prepares live statement", rc == SQLITE_OK);
    if (rc == SQLITE_OK) {
        consensus_state_artifact_evidence_free(evidence);
        CSI_CHECK("busy free retains live statement and read transaction",
            sqlite3_get_autocommit(db) == 0 && sqlite3_step(stmt) == SQLITE_ROW &&
            sqlite3_column_int64(stmt, 0) == (sqlite3_int64)manifest.utxo_count);
    }
    int finalized = sqlite3_finalize(stmt);
    CSI_CHECK("busy evidence statement cleanup succeeds", finalized == SQLITE_OK);
    return failures;
}
static bool artifact_substitution_setup(struct csi_fixture *a,
    struct csi_fixture *b, const char *current, const char *replacement)
{
    return mkdir(current, 0700) == 0 && mkdir(replacement, 0700) == 0 &&
        fixture_init(a, current, "input", 0x20, 90, true) &&
        fixture_init(b, replacement, "input", 0x50, 100, true) &&
        write_bundle(a, CSI_VALID) && write_bundle(b, CSI_VALID);
}
static bool artifact_substitution_sql(
    const struct consensus_state_artifact_evidence *evidence,
    const struct csi_fixture *a)
{
    struct consensus_state_bundle_manifest manifest;
    return consensus_state_artifact_evidence_manifest_copy(evidence, &manifest) &&
        manifest.height == a->height &&
        memcmp(manifest.utxo_root, a->utxo_root, 32) == 0;
}
static bool artifact_substitution_digest(
    const struct consensus_state_artifact_evidence *evidence,
    const char *replacement_path, const uint8_t expected[32])
{
    uint8_t actual[32], replacement[32];
    return consensus_state_artifact_evidence_file_digest(evidence, actual) &&
        memcmp(actual, expected, 32) == 0 &&
        candidate_file_digest(replacement_path, replacement) &&
        memcmp(actual, replacement, 32) != 0;
}
static int artifact_pinned_substitution_tests(const char *root)
{
    int failures = 0;
    char current[PATH_MAX], replacement[PATH_MAX], retained[PATH_MAX];
    char retained_file[PATH_MAX];
    snprintf(current, sizeof(current), "%s/pinned-current", root);
    snprintf(replacement, sizeof(replacement), "%s/pinned-replacement", root);
    snprintf(retained, sizeof(retained), "%s/pinned-retained", root);
    snprintf(retained_file, sizeof(retained_file),
             "%s/pinned-retained/input.bundle-v1.db", root);
    struct csi_fixture a = {0}, b = {0};
    bool setup = artifact_substitution_setup(&a, &b, current, replacement);
    CSI_CHECK("pinned installer creates distinct valid bundles", setup);
    struct consensus_state_artifact_evidence *evidence = NULL;
    uint8_t expected[32] = {0};
    bool hashed = setup && candidate_file_digest(a.path, expected);
    sqlite3_vfs *vfs = sqlite3_vfs_find("zcl-pinned-reader-v1");
    CSI_CHECK("pinned installer has registered adapter and expected digest", hashed && vfs);
    if (hashed && vfs) {
        struct artifact_swap_context swap = {current, retained, replacement, false};
        artifact_swap = &swap;
        artifact_original_open = vfs->xOpen;
        vfs->xOpen = artifact_substitution_open;
        struct zcl_result opened = consensus_state_artifact_evidence_open(
            a.path, -1, &evidence);
        vfs->xOpen = artifact_original_open;
        artifact_swap = NULL;
        CSI_CHECK("installer SQL admits pinned A after ancestor substitution",
            opened.ok && evidence && swap.swapped &&
            artifact_substitution_sql(evidence, &a));
        CSI_CHECK("installer digest uses same retained A rather than replacement B",
            artifact_substitution_digest(evidence, a.path, expected));
        if (evidence) failures += artifact_busy_free_test(evidence);
    }
    consensus_state_artifact_evidence_free(evidence);
    fixture_free(&a); fixture_free(&b);
    TEST_DISCARD(unlink(a.path)); TEST_DISCARD(unlink(b.path));
    TEST_DISCARD(unlink(retained_file));
    TEST_DISCARD(rmdir(current)); TEST_DISCARD(rmdir(replacement));
    TEST_DISCARD(rmdir(retained));
    return failures;
}

#include "utxo_copy_compare_selftests.h"
#include "utxo_compare_command_selftests.h"

struct csi_install_scene {
    sqlite3 *db;
    char dir[256];
    struct csi_fixture a, b, inc;
    struct consensus_state_artifact_evidence *artifact;
    struct zcl_result artifact_opened;
    struct consensus_state_bundle_manifest admitted_manifest;
    int candidate_dirfd;
    uint8_t candidate_admission[32];
    struct candidate_sidecar_hook sidecar_hook;
    struct candidate_retained_writer_hook retained_writer;
    char candidate_path[512];
    struct stat candidate_stat;
};

static int csi_install_refusal_and_fault_cases(struct csi_install_scene *s)
{
    int failures=0;
    CSI_CHECK("generation B bundle writes",write_bundle(&s->b,CSI_VALID));
    char sidecar[sizeof(s->b.path) + 16];
    snprintf(sidecar,sizeof(sidecar),"%s-wal",s->b.path);
    FILE *sidecar_file=fopen(sidecar,"wb");
    CSI_CHECK("unfinished bundle sidecar fixture writes",sidecar_file!=NULL);
    if(sidecar_file) fclose(sidecar_file);
    CSI_CHECK("unfinished bundle sidecar is refused",
              install(s->db,&s->b,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_REFUSED));
    CSI_CHECK("sidecar refusal preserves generation A",active_is(s->db,&s->a));
    unlink(sidecar);
    for(int fp=CONSENSUS_INSTALL_FAIL_AFTER_BUNDLE_OPEN;
        fp<=CONSENSUS_INSTALL_FAIL_AFTER_BUNDLE_VALIDATE;fp++) {
        char label[112]; snprintf(label,sizeof(label),"failpoint %d refuses",fp);
        CSI_CHECK(label,install(s->db,&s->b,(enum consensus_state_install_failpoint)fp,
                                CONSENSUS_INSTALL_INJECTED_FAILURE));
        snprintf(label,sizeof(label),"failpoint %d preserves A",fp);
        CSI_CHECK(label,active_is(s->db,&s->a));
    }
    s->b.height++;
    CSI_CHECK("wrong caller height assertion is refused",
              install(s->db,&s->b,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_REFUSED));
    s->b.height--;
    s->b.block_hash[0]^=1;
    CSI_CHECK("wrong caller hash assertion is refused",
              install(s->db,&s->b,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_REFUSED));
    s->b.block_hash[0]^=1;
    CSI_CHECK("caller assertion refusals preserve generation A",active_is(s->db,&s->a));

    enum csi_fault faults[]={CSI_WRONG_UTXO_ROOT,CSI_WRONG_SUPPLY,
        CSI_WRONG_ANCHOR_DIGEST,CSI_WRONG_NF_DIGEST,CSI_BAD_TREE_ROOT,
        CSI_BAD_COMPLETE_CURSOR,CSI_ZERO_PROOF,CSI_TEXT_ANCHOR_POOL,
        CSI_TEXT_NF_POOL,CSI_WRONG_FRONTIER_ROOT,CSI_WRONG_FRONTIER_HEIGHT,
        CSI_BAD_SOURCE_RECEIPT,CSI_BAD_SOURCE_EPOCH,CSI_UNKNOWN_PROFILE,
        CSI_EMBEDDED_BUNDLE_SCHEMA,CSI_EMBEDDED_RECEIPT_SCHEMA,
        CSI_TEXT_BLOCK_HASH,CSI_TEXT_PROOF_CURSOR,CSI_TEXT_COIN_VALUE,
        CSI_REAL_ANCHOR_HEIGHT,CSI_REAL_NF_HEIGHT,
        CSI_EXTRA_SCHEMA_OBJECT,
        CSI_EXTRA_SCHEMA_COLUMN,CSI_EMPTY_UTXO,
        CSI_DUPLICATE_NONFRONTIER_ANCHOR_HEIGHT,
        CSI_CORRUPT_NONTIP_ANCHOR_TREE,CSI_CORRUPT_TIP_ANCHOR_TREE};
    for(size_t i=0;i<sizeof(faults)/sizeof(faults[0]);i++) {
        CSI_CHECK("malformed bundle writes",write_bundle(&s->b,faults[i]));
        CSI_CHECK("malformed bundle refused",install(s->db,&s->b,CONSENSUS_INSTALL_FAIL_NONE,
                                                      CONSENSUS_INSTALL_REFUSED));
        CSI_CHECK("malformed bundle publishes nothing",active_is(s->db,&s->a));
        /* Reinitialize mutated in-memory metadata/tree roots for next case. */
        fixture_free(&s->b);
        CSI_CHECK("candidate fixture reinitialized",fixture_init(&s->b,s->dir,"b",0x80,60,true));
    }

     /* D1 tip-frontier-only anchor verification:
      *   - byte-integrity floor (every row): truncation, garbage or trailing
      *     bytes are refused (CSI_CORRUPT_NONTIP_ANCHOR_TREE).
      *   - tip Pedersen bind (per-pool MAX(height) row only): stored key must
      *     equal the recomputed root (CSI_CORRUPT_TIP_ANCHOR_TREE). Non-tip
      *     rows are covered by the whole-file digest and the anchor_digest.
      * A valid multi-height bundle with a non-tip row is still admitted. */
    CSI_CHECK("D1: valid multiheight-anchor bundle writes",
              write_bundle(&s->b, CSI_MULTIHEIGHT_VALID));
    struct consensus_state_artifact_evidence *d1_ev = NULL;
    struct zcl_result d1_open =
        consensus_state_artifact_evidence_open(s->b.path, -1, &d1_ev);
    CSI_CHECK("D1: valid multiheight bundle admitted (non-tip rows accepted, "
              "tip Pedersen verified)", d1_open.ok && d1_ev != NULL);
    if (d1_ev)
        consensus_state_artifact_evidence_free(d1_ev);
    fixture_free(&s->b);
    CSI_CHECK("D1: fixture reinit after positive control",
              fixture_init(&s->b,s->dir,"b",0x80,60,true));
    return failures;
}

static int csi_final_bundle_evidence_cases(struct csi_install_scene *s)
{
    int failures=0;
    /* Empty scripts are consensus-valid.  Keep one as a true zero-length
     * SQLite BLOB through admission, candidate copy, and activation. */
    s->b.coins[1].script_len = 0;
    CSI_CHECK("generation B final bundle writes",write_bundle(&s->b,CSI_VALID));
    failures += artifact_checked_close_tests(s->b.path);
    failures += csi_compare_cases(s->dir, &s->b);
    failures += csi_compare_command_cases(s->dir, &s->b);
    s->artifact = NULL;
    s->artifact_opened =
        consensus_state_artifact_evidence_open(s->b.path, -1, &s->artifact);
    CSI_CHECK("valid artifact creates opaque evidence",
              s->artifact_opened.ok && s->artifact != NULL);
    uint8_t admitted_digest[32];
    CSI_CHECK("opaque evidence exposes only validated manifest copy",
              consensus_state_artifact_evidence_manifest_copy(
                  s->artifact, &s->admitted_manifest) &&
              s->admitted_manifest.height == s->b.height &&
              memcmp(s->admitted_manifest.block_hash, s->b.block_hash, 32) == 0);
    CSI_CHECK("opaque evidence digest is the admitted artifact digest",
              consensus_state_artifact_evidence_digest(
                  s->artifact, admitted_digest) &&
              memcmp(admitted_digest, s->b.artifact, 32) == 0);
    return failures;
}

static int csi_artifact_rename_cases(struct csi_install_scene *s)
{
    int failures=0;
    failures += artifact_pinned_substitution_tests(s->dir);
    failures += artifact_coin_iterator_tests(s->artifact);
    failures += artifact_coin_interruption_tests(s->artifact);
    struct consensus_state_artifact_coins *changed_iterator = NULL;
    bool changed_iterator_open = consensus_state_artifact_coins_begin(
        s->artifact, &changed_iterator);
    CSI_CHECK("changed-object iterator begins before replacement",
              changed_iterator_open);

    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot retained, opened;
    platform_positioned_file_init(&file);
    CSI_CHECK("snapshot comes from admitted descriptor",
              consensus_state_artifact_evidence_snapshot(s->artifact, &retained) &&
              platform_positioned_file_open(&file, s->b.path) &&
              platform_positioned_file_snapshot(&file, &opened) &&
              platform_positioned_file_snapshot_equal(&retained, &opened));
    platform_positioned_file_close(&file);
    char moved_path[sizeof(s->b.path) + 16];
    snprintf(moved_path, sizeof(moved_path), "%s-moved", s->b.path);
    unlink(moved_path);
    /* Some supported filesystems expose second-granularity ctime. Cross one
     * complete tick so the metadata-receipt assertion is deterministic even
     * when admission and rename otherwise land in the same timestamp. */
    sleep(1);
    CSI_CHECK("admitted artifact can be renamed after descriptor pin",
              rename(s->b.path, moved_path) == 0);
    FILE *replacement = fopen(s->b.path, "wb");
    CSI_CHECK("path replacement fixture writes", replacement != NULL);
    if (replacement) {
        fputs("not the admitted artifact", replacement);
        fclose(replacement);
    }
    CSI_CHECK("renamed retained descriptor invalidates snapshot",
              !consensus_state_artifact_evidence_snapshot(s->artifact, &retained));
    CSI_CHECK("inode rename invalidates admitted metadata receipt",
              !consensus_state_artifact_evidence_manifest_copy(
                  s->artifact, &s->admitted_manifest));
    failures += artifact_coin_changed_object_test(
        changed_iterator_open, changed_iterator);
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact = NULL;
    unlink(s->b.path);
    CSI_CHECK("fixture restores admitted artifact path",
              rename(moved_path, s->b.path) == 0);
    return failures;
}

static int csi_artifact_symlink_writable_cases(struct csi_install_scene *s)
{
    int failures=0;
    char symlink_path[sizeof(s->b.path) + 16];
    snprintf(symlink_path, sizeof(symlink_path), "%s-link", s->b.path);
    unlink(symlink_path);
    CSI_CHECK("bundle symlink fixture writes",
              symlink(s->b.path, symlink_path) == 0);
    s->artifact_opened = consensus_state_artifact_evidence_open(symlink_path, -1, &s->artifact);
    CSI_CHECK("symlink artifact admission refuses",
              !s->artifact_opened.ok && s->artifact == NULL);
    unlink(symlink_path);
    CSI_CHECK("writable artifact fixture enables owner write",
              chmod(s->b.path, 0600) == 0);
    s->artifact_opened = consensus_state_artifact_evidence_open(s->b.path, -1, &s->artifact);
    CSI_CHECK("writable artifact admission refuses",
              !s->artifact_opened.ok && s->artifact == NULL);
    CSI_CHECK("artifact fixture returns immutable",
              chmod(s->b.path, 0400) == 0);
    return failures;
}

static int csi_retained_writer_restore_cases(struct csi_install_scene *s,
                                             int retained_fd)
{
    int failures=0;
    struct stat retained_before;
    uint8_t original_byte = 0;
    bool restored = s->artifact && retained_fd >= 0 &&
        fstat(retained_fd, &retained_before) == 0 &&
        pread(retained_fd, &original_byte, 1, 100) == 1;
    uint8_t temporary_byte = (uint8_t)(original_byte ^ 1u);
    if (restored)
        restored = pwrite(retained_fd, &temporary_byte, 1, 100) == 1 &&
                   fsync(retained_fd) == 0 &&
                   pwrite(retained_fd, &original_byte, 1, 100) == 1 &&
                   fsync(retained_fd) == 0;
    struct timespec restore_times[2] = {
        retained_before.st_atim, retained_before.st_mtim
    };
    if (restored)
        restored = futimens(retained_fd, restore_times) == 0;
    CSI_CHECK("retained writer restores exact bytes and mtime", restored);
    return failures;
}

static int csi_retained_writer_receipt_cases(struct csi_install_scene *s)
{
    int failures=0;
    /* A retained writer can restore bytes and mtime after a temporary rewrite,
     * but Linux advances ctime. Admission must bind ctime so that semantic
     * reads cannot be detached from the final byte image this way. */
    int retained_fd = -1;
    bool retained_ready = chmod(s->b.path, 0600) == 0;
    if (retained_ready)
        retained_fd = open(s->b.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (retained_fd < 0 || chmod(s->b.path, 0400) != 0)
        retained_ready = false;
    s->artifact_opened = retained_ready
        ? consensus_state_artifact_evidence_open(s->b.path, -1, &s->artifact)
        : ZCL_ERR(-1, "retained writer fixture setup failed");
    CSI_CHECK("retained-writer fixture admits stable original",
              s->artifact_opened.ok && s->artifact != NULL);
    failures += csi_retained_writer_restore_cases(s, retained_fd);
    CSI_CHECK("ctime still invalidates restored retained-writer receipt",
              s->artifact &&
              !consensus_state_artifact_evidence_revalidate(s->artifact));
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact = NULL;
    if (retained_fd >= 0)
        close(retained_fd);
    CSI_CHECK("valid artifact restores after retained-writer test",
              write_bundle(&s->b, CSI_VALID));
    return failures;
}

static int csi_artifact_mutation_receipt_cases(struct csi_install_scene *s)
{
    int failures=0;
    s->artifact_opened = consensus_state_artifact_evidence_open(s->b.path, -1, &s->artifact);
    CSI_CHECK("mutation fixture admits original artifact",
              s->artifact_opened.ok && s->artifact != NULL);
    uint8_t receipt_digest[32];
    CSI_CHECK("validation receipt binds full file and local identity",
              consensus_state_artifact_evidence_receipt_digest(
                  s->artifact, receipt_digest));
    int mutate_fd = -1;
    uint8_t changed_byte = 0;
    bool mutated = chmod(s->b.path, 0600) == 0;
    if (mutated)
        mutate_fd = open(s->b.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (mutate_fd < 0 || pread(mutate_fd, &changed_byte, 1, 100) != 1)
        mutated = false;
    changed_byte ^= 1u;
    if (mutated && (pwrite(mutate_fd, &changed_byte, 1, 100) != 1 ||
                    fsync(mutate_fd) != 0))
        mutated = false;
    if (mutate_fd >= 0)
        close(mutate_fd);
    if (chmod(s->b.path, 0400) != 0)
        mutated = false;
    CSI_CHECK("post-validation mutation fixture writes", mutated);
    CSI_CHECK("complete-file mutation makes receipt stale",
              !consensus_state_artifact_evidence_revalidate(s->artifact) &&
              !consensus_state_artifact_evidence_receipt_digest(
                  s->artifact, receipt_digest));
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact = NULL;
    CSI_CHECK("valid artifact restores after mutation test",
              write_bundle(&s->b, CSI_VALID));
    return failures;
}

#if !defined(__APPLE__)
static int csi_candidate_name_and_failpoint_cases(struct csi_install_scene *s)
{
    int failures=0;
    struct consensus_state_candidate_result reserved;
    CSI_CHECK("candidate API cannot name the active progress store",
              !candidate_build(s->artifact,s->candidate_dirfd,"progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,&reserved)&&
              reserved.status==CONSENSUS_CANDIDATE_REFUSED&&
              candidate_output_absent(s->candidate_dirfd,"progress.kv"));
    CSI_CHECK("candidate active-store family refusal is case-independent",
              !candidate_build(s->artifact,s->candidate_dirfd,"Progress.KV.next",
                               CONSENSUS_CANDIDATE_FAIL_NONE,&reserved)&&
              reserved.status==CONSENSUS_CANDIDATE_REFUSED&&
              candidate_output_absent(s->candidate_dirfd,"Progress.KV.next"));
    struct consensus_state_candidate_result short_name;
    CSI_CHECK("candidate short normalized name is handled safely",
              candidate_build(s->artifact,s->candidate_dirfd,"x",
                              CONSENSUS_CANDIDATE_FAIL_NONE,&short_name)&&
              short_name.status==CONSENSUS_CANDIDATE_VERIFIED_CONTAINED);
    CSI_CHECK("candidate short-name fixture removes",
              unlinkat(s->candidate_dirfd,"x",0)==0);
    for(int fp=CONSENSUS_CANDIDATE_FAIL_AFTER_STAGING_OPEN;
        fp<=CONSENSUS_CANDIDATE_FAIL_AFTER_REOPEN;fp++) {
        char name[64],label[128];
        snprintf(name,sizeof(name),"failed-%d.progress.kv",fp);
        struct consensus_state_candidate_result failed;
        bool built=candidate_build(
            s->artifact,s->candidate_dirfd,name,
            (enum consensus_state_candidate_failpoint)fp,&failed);
        snprintf(label,sizeof(label),"candidate failpoint %d is injected",fp);
        CSI_CHECK(label,!built&&
            failed.status==CONSENSUS_CANDIDATE_INJECTED_FAILURE);
        snprintf(label,sizeof(label),"candidate failpoint %d has no final",fp);
        CSI_CHECK(label,candidate_output_absent(s->candidate_dirfd,name));
        snprintf(label,sizeof(label),"candidate failpoint %d cleans staging",fp);
        CSI_CHECK(label,candidate_staging_count(s->dir)==0);
        snprintf(label,sizeof(label),"candidate failpoint %d preserves active",fp);
        CSI_CHECK(label,active_is(s->db,&s->a));
    }
    s->sidecar_hook=(struct candidate_sidecar_hook){
        .dirfd=s->candidate_dirfd,
        .name="raced.progress.kv-wal",
    };
    consensus_state_snapshot_candidate_test_set_before_link_hook(
        candidate_create_sidecar,&s->sidecar_hook);
    struct consensus_state_candidate_result sidecar_race;
    CSI_CHECK("candidate late sidecar race refuses publication",
              !candidate_build(s->artifact,s->candidate_dirfd,"raced.progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,&sidecar_race)&&
              sidecar_race.status==CONSENSUS_CANDIDATE_OUTPUT_ERROR&&
              s->sidecar_hook.created&&
              candidate_output_absent(s->candidate_dirfd,"raced.progress.kv"));
    CSI_CHECK("candidate sidecar race preserves active generation",
              active_is(s->db,&s->a));
    CSI_CHECK("candidate sidecar race fixture removes",
              unlinkat(s->candidate_dirfd,s->sidecar_hook.name,0)==0);
    return failures;
}

static int csi_candidate_retained_writer_cases(struct csi_install_scene *s)
{
    int failures=0;
    s->retained_writer=(struct candidate_retained_writer_hook){
        .dirfd=s->candidate_dirfd,
        .writer_fd=-1,
    };
    consensus_state_snapshot_export_test_set_after_staging_create_hook(
        candidate_retain_staging_writer,&s->retained_writer);
    struct consensus_state_candidate_result retained_writer_result;
    CSI_CHECK("candidate retained writable descriptor refuses publication",
              !candidate_build(s->artifact,s->candidate_dirfd,
                               "retained-writer.progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,
                               &retained_writer_result)&&
              retained_writer_result.status==
                  CONSENSUS_CANDIDATE_OUTPUT_ERROR&&
              s->retained_writer.ran&&s->retained_writer.writer_fd>=0&&
              candidate_output_absent(s->candidate_dirfd,
                                      "retained-writer.progress.kv")&&
              candidate_staging_count(s->dir)==0);
    if(s->retained_writer.writer_fd>=0) close(s->retained_writer.writer_fd);
    return failures;
}

static int csi_candidate_concurrent_build_cases(struct csi_install_scene *s)
{
    int failures=0;
    struct candidate_thread_fixture concurrent[2]={
        {.artifact=s->artifact,.dirfd=s->candidate_dirfd,
         .name="concurrent-a.progress.kv"},
        {.artifact=s->artifact,.dirfd=s->candidate_dirfd,
         .name="concurrent-b.progress.kv"},
    };
    pthread_t candidate_threads[2];
    bool thread_a_started=pthread_create(
        &candidate_threads[0],NULL,candidate_build_thread,&concurrent[0])==0;
    bool thread_b_started=pthread_create(
        &candidate_threads[1],NULL,candidate_build_thread,&concurrent[1])==0;
    if(thread_a_started)
        pthread_join(candidate_threads[0],NULL);
    if(thread_b_started)
        pthread_join(candidate_threads[1],NULL);
    CSI_CHECK("shared evidence serializes concurrent candidate builds",
              thread_a_started&&thread_b_started&&
              concurrent[0].built&&concurrent[1].built&&
              concurrent[0].result.status==
                  CONSENSUS_CANDIDATE_VERIFIED_CONTAINED&&
              concurrent[1].result.status==
                  CONSENSUS_CANDIDATE_VERIFIED_CONTAINED);
    CSI_CHECK("concurrent candidates publish complete immutable files",
              !candidate_output_absent(s->candidate_dirfd,concurrent[0].name)&&
              !candidate_output_absent(s->candidate_dirfd,concurrent[1].name)&&
              candidate_staging_count(s->dir)==0);
    (void)unlinkat(s->candidate_dirfd,concurrent[0].name,0);
    (void)unlinkat(s->candidate_dirfd,concurrent[1].name,0);
    return failures;
}

static int csi_candidate_publication_cases(struct csi_install_scene *s)
{
    int failures=0;
    struct consensus_state_candidate_result candidate_result;
    CSI_CHECK("complete evidence builds contained candidate generation",
              candidate_build(s->artifact,s->candidate_dirfd,"candidate.progress.kv",
                              CONSENSUS_CANDIDATE_FAIL_NONE,
                              &candidate_result)&&
              candidate_result.status==
                  CONSENSUS_CANDIDATE_VERIFIED_CONTAINED&&
              candidate_result.source_clean&&
              candidate_result.validation_profile==
                  CONSENSUS_STATE_VALIDATION_FULL&&
              candidate_result.height==s->b.height&&
              candidate_result.utxo_count==2&&
              candidate_result.anchor_count==2&&
              candidate_result.nullifier_count==2&&
              memcmp(candidate_result.artifact_digest,s->b.artifact,32)==0&&
              digest_nonzero(candidate_result.candidate_file_digest));
    CSI_CHECK("successful candidate leaves no private staging",
              candidate_staging_count(s->dir)==0);
    snprintf(s->candidate_path,sizeof(s->candidate_path),"%s/%s",s->dir,
             "candidate.progress.kv");
    CSI_CHECK("candidate output is immutable regular file",
              lstat(s->candidate_path,&s->candidate_stat)==0&&
              S_ISREG(s->candidate_stat.st_mode)&&
              (s->candidate_stat.st_mode&(S_IWUSR|S_IWGRP|S_IWOTH))==0);
    uint8_t candidate_disk_digest[32];
    CSI_CHECK("candidate result binds exact final file bytes",
              candidate_file_digest(s->candidate_path,candidate_disk_digest)&&
              memcmp(candidate_disk_digest,
                     candidate_result.candidate_file_digest,32)==0);
    return failures;
}

static int csi_candidate_readback_and_collision_cases(
    struct csi_install_scene *s)
{
    int failures=0;
    sqlite3 *candidate_db=NULL;
    CSI_CHECK("candidate independently opens read-only",
              sqlite3_open_v2(s->candidate_path,&candidate_db,
                              SQLITE_OPEN_READONLY|SQLITE_OPEN_NOMUTEX,
                              NULL)==SQLITE_OK);
    CSI_CHECK("candidate complete components equal admitted bundle",
              candidate_db&&active_is(candidate_db,&s->b));
    CSI_CHECK("candidate cursors, logs, base, and provenance are exact",
              candidate_db&&candidate_progress_parity(
                  candidate_db,&s->b,s->candidate_admission));
    int64_t candidate_empty_scripts = -1;
    CSI_CHECK("candidate preserves empty script as zero-length BLOB",
              candidate_db&&candidate_query_i64(
                  candidate_db,
                  "SELECT count(*) FROM coins WHERE "
                  "typeof(script)='blob' AND length(script)=0",
                  &candidate_empty_scripts)&&candidate_empty_scripts==1);
    if(candidate_db) sqlite3_close(candidate_db);
    struct consensus_state_candidate_result collision;
    CSI_CHECK("candidate final name collision refuses no-replace",
              !candidate_build(s->artifact,s->candidate_dirfd,"candidate.progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,&collision)&&
              collision.status==CONSENSUS_CANDIDATE_REFUSED);
    struct stat candidate_after_collision;
    CSI_CHECK("candidate collision preserves exact published inode",
              lstat(s->candidate_path,&candidate_after_collision)==0&&
              candidate_after_collision.st_dev==s->candidate_stat.st_dev&&
              candidate_after_collision.st_ino==s->candidate_stat.st_ino&&
              candidate_after_collision.st_size==s->candidate_stat.st_size);
    char active_candidate_path[512];
    snprintf(active_candidate_path,sizeof(active_candidate_path),"%s/%s",s->dir,
             "progress.kv");
    CSI_CHECK("contained candidate can be moved only for boot refusal test",
              rename(s->candidate_path,active_candidate_path)==0&&
              chmod(active_candidate_path,0600)==0);
    CSI_CHECK("progress store refuses admission-only candidate authority",
              !progress_store_open(s->dir)&&progress_store_db()==NULL);
    CSI_CHECK("contained candidate restores after boot refusal test",
              chmod(active_candidate_path,0400)==0&&
              rename(active_candidate_path,s->candidate_path)==0);
    CSI_CHECK("candidate construction never mutates active generation",
              active_is(s->db,&s->a));
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact=NULL;
    unlink(s->candidate_path);
    if(s->candidate_dirfd>=0) close(s->candidate_dirfd);
    return failures;
}
#endif

static int csi_candidate_cases(struct csi_install_scene *s)
{
    int failures=0;
    s->candidate_dirfd=open(s->dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    CSI_CHECK("candidate output directory capability opens",s->candidate_dirfd>=0);
    s->artifact_opened=consensus_state_artifact_evidence_open(s->b.path, -1, &s->artifact);
    CSI_CHECK("candidate source admits immutable complete artifact",
              s->artifact_opened.ok&&s->artifact!=NULL);
    CSI_CHECK("candidate source admission receipt is available",
              consensus_state_artifact_evidence_receipt_digest(
                  s->artifact,s->candidate_admission));
#if defined(__APPLE__)
    (void)digest_nonzero;
    (void)candidate_file_digest;
    (void)candidate_create_sidecar;
    (void)candidate_retain_staging_writer;
    (void)candidate_build_thread;
    (void)candidate_progress_parity;
    struct consensus_state_candidate_result unavailable_candidate;
    CSI_CHECK("Darwin candidate staging refuses without O_TMPFILE authority",
              !candidate_build(s->artifact,s->candidate_dirfd,
                               "candidate.progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,
                               &unavailable_candidate)&&
              unavailable_candidate.status==
                  CONSENSUS_CANDIDATE_OUTPUT_ERROR&&
              strstr(unavailable_candidate.reason,
                     "staging open failed")!=NULL&&
              candidate_output_absent(s->candidate_dirfd,
                                      "candidate.progress.kv")&&
              candidate_staging_count(s->dir)==0);
    CSI_CHECK("Darwin candidate refusal preserves active generation",
              active_is(s->db,&s->a));
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact=NULL;
    if(s->candidate_dirfd>=0) close(s->candidate_dirfd);
#else
    failures += csi_candidate_name_and_failpoint_cases(s);
    failures += csi_candidate_retained_writer_cases(s);
    failures += csi_candidate_concurrent_build_cases(s);
    failures += csi_candidate_publication_cases(s);
    failures += csi_candidate_readback_and_collision_cases(s);
#endif
    return failures;
}

static int csi_unchanged_frontier_incomplete_cases(struct csi_install_scene *s)
{
    int failures=0;
    s->b.anchors[0].height = s->b.height - 1;
    s->b.anchors[1].height = s->b.height - 1;
    CSI_CHECK("unchanged-frontier bundle writes with latest roots below H",
              write_bundle(&s->b,CSI_VALID));
    CSI_CHECK("latest roots below H validate without fabricating anchor rows",
              install(s->db,&s->b,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_VERIFIED_CONTAINED));
    CSI_CHECK("contained older-frontier claim preserves generation A",
              active_is(s->db,&s->a));
    CSI_CHECK("incomplete bundle writes",write_bundle(&s->inc,CSI_VALID));
    CSI_CHECK("valid incomplete bundle is verified but contained",
              install(s->db,&s->inc,CONSENSUS_INSTALL_FAIL_NONE,
                      CONSENSUS_INSTALL_VERIFIED_CONTAINED));
    CSI_CHECK("contained incomplete bundle preserves generation A",active_is(s->db,&s->a));
    int incomplete_dirfd=open(s->dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    s->artifact_opened=consensus_state_artifact_evidence_open(s->inc.path, -1, &s->artifact);
    CSI_CHECK("incomplete artifact can be admitted for contained inspection",
              s->artifact_opened.ok&&s->artifact!=NULL&&incomplete_dirfd>=0);
    struct consensus_state_candidate_result incomplete_candidate;
    CSI_CHECK("incomplete shielded history cannot become a candidate",
              !candidate_build(s->artifact,incomplete_dirfd,
                               "incomplete.progress.kv",
                               CONSENSUS_CANDIDATE_FAIL_NONE,
                               &incomplete_candidate)&&
              incomplete_candidate.status==CONSENSUS_CANDIDATE_REFUSED&&
              candidate_output_absent(incomplete_dirfd,
                                      "incomplete.progress.kv")&&
              candidate_staging_count(s->dir)==0);
    CSI_CHECK("incomplete candidate refusal preserves generation A",
              active_is(s->db,&s->a));
    consensus_state_artifact_evidence_free(s->artifact);
    s->artifact=NULL;
    if(incomplete_dirfd>=0) close(incomplete_dirfd);
    return failures;
}

struct csi_activate_scene {
    struct csi_fixture *b;
    const char *dir;
    char active_dir[320];
    sqlite3 *pdb;
    int active_dir_fd;
    struct incremental_merkle_tree gate_tree;
    struct uint256 gate_root;
    int64_t gate_h;
    struct consensus_state_activate_request areq;
    struct consensus_state_activate_result ares;
    struct consensus_state_artifact_evidence *ev;
    struct zcl_result evr;
    struct consensus_state_publication_cas_inputs cin;
    struct consensus_state_publication_decision_record dec;
    struct consensus_state_publication_decision_record active_decision;
};

static int csi_activate_open_store(struct csi_activate_scene *s)
{
    int failures=0;
    /* Restore b's anchor heights so anchor height == block height holds
     * for active_is below. */
    s->b->anchors[0].height = s->b->height;
    s->b->anchors[1].height = s->b->height;
    snprintf(s->active_dir, sizeof(s->active_dir), "%s/activate", s->dir);
    CSI_CHECK("activate: datadir", mkdir(s->active_dir, 0700) == 0);
    CSI_CHECK("activate: live progress store opens",
              progress_store_open(s->active_dir));
    s->pdb = progress_store_db();
    s->active_dir_fd = open(s->active_dir,
                             O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    reducer_frontier_test_set_compiled_anchor(0);
    return failures;
}

static int csi_activate_seed_wedged_store(struct csi_activate_scene *s)
{
    int failures=0;
    uint8_t borrowed_txid[32];
    memset(borrowed_txid, 0x5a, sizeof(borrowed_txid));
    const uint8_t borrowed_script[] = {0x51};
    CSI_CHECK("activate: wedged store seeds (borrowed coin, empty anchors, "
              "positive activation cursor)",
              s->pdb && coins_kv_ensure_schema(s->pdb) &&
              progress_meta_table_ensure(s->pdb) &&
              anchor_kv_ensure_schema(s->pdb) &&
              nullifier_kv_ensure_schema(s->pdb) &&
              anchor_kv_initialize_history(s->pdb, s->b->height) &&
              nullifier_kv_initialize_history(s->pdb, s->b->height) &&
              coins_kv_add(s->pdb, borrowed_txid, 0, 4242, s->b->height, false,
                           borrowed_script, sizeof(borrowed_script)));
    return failures;
}

static int csi_activate_seed_stale_metadata(struct csi_activate_scene *s)
{
    int failures=0;
    const char replay_value[] = "60";
    uint8_t backfill_binding[32];
    memset(backfill_binding, 0x7b, sizeof(backfill_binding));
    const uint8_t refold_target[4] = {
        (uint8_t)(s->b->height & 0xff),
        (uint8_t)((s->b->height >> 8) & 0xff),
        (uint8_t)((s->b->height >> 16) & 0xff),
        (uint8_t)((s->b->height >> 24) & 0xff),
    };
    const uint8_t one = 1;
    CSI_CHECK("activate: wedge carries stale recovery and generation metadata",
              progress_meta_set(s->pdb, SHIELDED_REPLAY_TARGET_KEY,
                                replay_value, sizeof(replay_value) - 1) &&
              progress_meta_set(s->pdb, SHIELDED_REPLAY_NEXT_KEY,
                                replay_value, sizeof(replay_value) - 1) &&
              progress_meta_set(s->pdb, SHIELDED_REPLAY_SPROUT_STARTED_KEY,
                                "1", 1) &&
              progress_meta_set(s->pdb, SHIELDED_REPLAY_SAPLING_STARTED_KEY,
                                "1", 1) &&
              progress_meta_set(s->pdb, NULLIFIER_BACKFILL_RESUME_KEY,
                                replay_value, sizeof(replay_value) - 1) &&
              progress_meta_set(s->pdb, NULLIFIER_BACKFILL_CHAIN_KEY,
                                backfill_binding,
                                sizeof(backfill_binding)) &&
              progress_meta_set(s->pdb, REFOLD_IN_PROGRESS_KEY, &one, 1) &&
              progress_meta_set(s->pdb, REFOLD_FROM_ANCHOR_KEY, &one, 1) &&
              progress_meta_set(s->pdb, REFOLD_FROM_ANCHOR_TARGET_KEY,
                                refold_target, sizeof(refold_target)) &&
              refold_progress_refresh(s->pdb) && refold_in_progress() &&
              refold_from_anchor_active() &&
              hs_seed_current_frontier(s->pdb, s->b->height, s->b->block_hash) &&
              seed_stale_generation_metadata(s->pdb) &&
              stale_generation_metadata_present(s->pdb));
    return failures;
}

static int csi_activate_init_request(struct csi_activate_scene *s)
{
    int failures=0;
    s->gate_h = -1;
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: pre-install sapling gate is HISTORY_INCOMPLETE "
              "(the wedge)",
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) ==
                  ANCHOR_KV_HISTORY_INCOMPLETE);

    memset(&s->areq, 0, sizeof(s->areq));
    s->areq.expected_height = s->b->height;
    memcpy(s->areq.expected_block_hash, s->b->block_hash, 32);
    s->areq.datadir_fd = s->active_dir_fd;
    s->areq.datadir_display = s->active_dir;

    /* Production is fail-closed even in this test binary: containment is
     * proven at (ii-b) below against a fully ADMIT-worthy bundle. Enable
     * the seam only for the hermetic transaction exercises. */
    s->areq.bundle_path = s->b->path;
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        true);
    return failures;
}

static int csi_activate_tampered_bundle_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* (i) Negative — a tampered (bad UTXO root) bundle must refuse. */
    CSI_CHECK("activate: tampered bundle writes",
              write_bundle(s->b, CSI_WRONG_UTXO_ROOT));
    s->areq.bundle_path = s->b->path;
    CSI_CHECK("activate: tampered bundle refuses with a typed reason",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
              !s->ares.activated &&
              s->ares.status != CONSENSUS_INSTALL_ACTIVATED &&
              s->ares.reason[0] != '\0');
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: tampered refusal leaves the store wedged/intact",
              coins_kv_count(s->pdb) == 1 &&
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) ==
                  ANCHOR_KV_HISTORY_INCOMPLETE);
    return failures;
}

static int csi_activate_cas_gate_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* (ii) Negative — a non-ADMIT publication-CAS decision gates out the
     * install. Build cas_decide inputs from the validated artifact; a
     * durable frontier BEHIND the bundle height yields REFUSED. */
    CSI_CHECK("activate: valid complete bundle restored",
              write_bundle(s->b, CSI_VALID));
    CSI_CHECK("activate: valid bundle without an ADMIT receipt refuses",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
              strstr(s->ares.reason, "exact CAS-admitted") != NULL &&
              coins_kv_count(s->pdb) == 1);
    s->ev = NULL;
    s->evr =
        consensus_state_artifact_evidence_open(s->b->path, -1, &s->ev);
    memset(&s->cin, 0, sizeof(s->cin));
    bool cin_ok = s->evr.ok && s->ev &&
        consensus_state_artifact_evidence_manifest_copy(s->ev, &s->cin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ev, s->cin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ev, s->cin.artifact_receipt_digest);
    s->cin.chain_evidence_present = true;
    s->cin.chain_bound_to_artifact = true;
    memset(s->cin.chain_evidence_digest, 0xa5, 32);
    s->cin.source_receipt_present = true;
    s->cin.source_receipt = s->b->receipt;
    s->cin.target_lane = CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    s->cin.frontier_known = true;
    memcpy(s->cin.frontier_hash, s->b->block_hash, 32);
    memset(&s->active_decision, 0, sizeof(s->active_decision));
    s->cin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    CSI_CHECK("activate: complete bundle + bound evidence CAS-decides ADMIT",
              cin_ok && s->dec.decision == CONSENSUS_PUBLICATION_ADMIT);
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) {
        s->active_decision = s->dec;
        memcpy(s->areq.expected_artifact_receipt_digest,
               s->dec.artifact_receipt_digest, 32);
        s->areq.publication_decision = &s->active_decision;
    }
    s->cin.frontier_height = s->b->height - 1;
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    bool refused = s->dec.decision != CONSENSUS_PUBLICATION_ADMIT &&
                   s->dec.refusal ==
                       CONSENSUS_PUBLICATION_REFUSAL_FRONTIER_BEHIND;
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) /* gate: never reached */
        (void)consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares);
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: non-ADMIT CAS gates out the install (store "
              "untouched, still wedged)",
              refused && coins_kv_count(s->pdb) == 1 &&
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) ==
                  ANCHOR_KV_HISTORY_INCOMPLETE);
    return failures;
}

static int csi_activate_path_replacement_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* Replace the admitted pathname with a fresh, independently valid
     * inode carrying the same logical bundle and height/hash. The old CAS
     * receipt must not authorize it. */
    struct stat admitted_path_stat, replacement_path_stat;
    bool admitted_stat_ok = lstat(s->b->path, &admitted_path_stat) == 0;
    CSI_CHECK("activate: same-height/hash pathname replacement writes",
              admitted_stat_ok && write_bundle(s->b, CSI_VALID) &&
              lstat(s->b->path, &replacement_path_stat) == 0 &&
              (replacement_path_stat.st_dev != admitted_path_stat.st_dev ||
               replacement_path_stat.st_ino != admitted_path_stat.st_ino));
    CSI_CHECK("activate: stale ADMIT receipt refuses pathname replacement",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
              strstr(s->ares.reason, "exact CAS-admitted") != NULL &&
              coins_kv_count(s->pdb) == 1);
    if (s->ev)
        consensus_state_artifact_evidence_free(s->ev);
    return failures;
}

static int csi_activate_source_mutation_cases(struct csi_activate_scene *s,
                                              int retained_writer_fd)
{
    int failures=0;
    struct activate_retained_writer_hook mutate_hook = {
        .writer_fd = retained_writer_fd,
    };
    consensus_state_snapshot_install_activate_test_set_after_stream_hook(
        activate_mutate_retained_writer, &mutate_hook);
    bool mutation_refused =
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares);
    consensus_state_snapshot_install_activate_test_set_after_stream_hook(
        NULL, NULL);
    CSI_CHECK("activate: post-stream source mutation rolls back before COMMIT",
              mutation_refused && mutate_hook.ran && mutate_hook.mutated &&
              strstr(s->ares.reason,
                     "artifact evidence changed during activation stream") !=
                  NULL &&
              coins_kv_count(s->pdb) == 1);
    if (retained_writer_fd >= 0)
        (void)close(retained_writer_fd);
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_retained_writer_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* A retained writable descriptor can still alter a mode-0400 inode.
     * Mutate after the stream but before COMMIT and prove the final source
     * revalidation rolls the live transaction back. */
    int retained_writer_fd = -1;
    bool writer_ready = chmod(s->b->path, 0600) == 0 &&
                        (retained_writer_fd =
                             open(s->b->path, O_RDWR | O_CLOEXEC)) >= 0 &&
                        chmod(s->b->path, 0400) == 0;
    CSI_CHECK("activate: retained writer fixture opens before admission",
              writer_ready);
    s->ev = NULL;
    s->evr = consensus_state_artifact_evidence_open(s->b->path, -1, &s->ev);
    bool replacement_cin_ok = s->evr.ok && s->ev &&
        consensus_state_artifact_evidence_manifest_copy(s->ev, &s->cin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ev, s->cin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ev, s->cin.artifact_receipt_digest);
    s->cin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    CSI_CHECK("activate: replacement receives a fresh exact ADMIT receipt",
              replacement_cin_ok &&
              s->dec.decision == CONSENSUS_PUBLICATION_ADMIT);
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) {
        s->active_decision = s->dec;
        memcpy(s->areq.expected_artifact_receipt_digest,
               s->dec.artifact_receipt_digest, 32);
        s->areq.publication_decision = &s->active_decision;
    }
    if (s->ev)
        consensus_state_artifact_evidence_free(s->ev);
    failures += csi_activate_source_mutation_cases(s, retained_writer_fd);
    return failures;
}

static int csi_activate_transient_restore_cases(struct csi_activate_scene *s,
                                                int transient_writer_fd)
{
    int failures=0;
    struct activate_transient_restore_hook transient_hook = {
        .writer_fd = transient_writer_fd,
        .progress_db = s->pdb,
    };
    consensus_state_snapshot_install_activate_test_set_after_stream_hook(
        activate_transient_restore_and_corrupt_destination,
        &transient_hook);
    bool transient_refused =
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares);
    consensus_state_snapshot_install_activate_test_set_after_stream_hook(
        NULL, NULL);
    CSI_CHECK("activate: transient source restore cannot hide bad "
              "destination state",
              transient_refused && transient_hook.ran &&
              transient_hook.source_mutated &&
              transient_hook.source_restored &&
              transient_hook.destination_mutated &&
              strstr(s->ares.reason,
                     "installed destination failed nullifier digest") !=
                  NULL &&
              coins_kv_count(s->pdb) == 1);
    if (transient_writer_fd >= 0)
        (void)close(transient_writer_fd);
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_transient_writer_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* The mutated inode needs a new valid artifact; retain a writer before
     * the next admission. */
    CSI_CHECK("activate: valid artifact restored after source mutation",
              write_bundle(s->b, CSI_VALID));
    int transient_writer_fd = -1;
    bool transient_writer_ready = chmod(s->b->path, 0600) == 0 &&
        (transient_writer_fd = open(s->b->path, O_RDWR | O_CLOEXEC)) >= 0 &&
        chmod(s->b->path, 0400) == 0;
    CSI_CHECK("activate: transient writer fixture opens before admission",
              transient_writer_ready);
    s->ev = NULL;
    s->evr = consensus_state_artifact_evidence_open(s->b->path, -1, &s->ev);
    bool transient_cin_ok = s->evr.ok && s->ev &&
        consensus_state_artifact_evidence_manifest_copy(s->ev, &s->cin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ev, s->cin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ev, s->cin.artifact_receipt_digest);
    s->cin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    CSI_CHECK("activate: transient fixture receives exact ADMIT receipt",
              transient_cin_ok &&
              s->dec.decision == CONSENSUS_PUBLICATION_ADMIT);
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) {
        s->active_decision = s->dec;
        memcpy(s->areq.expected_artifact_receipt_digest,
               s->dec.artifact_receipt_digest, 32);
        s->areq.publication_decision = &s->active_decision;
    }
    if (s->ev)
        consensus_state_artifact_evidence_free(s->ev);
    failures += csi_activate_transient_restore_cases(s, transient_writer_fd);
    return failures;
}

static int csi_activate_final_admit_wrong_dir_cases(
    struct csi_activate_scene *s)
{
    int failures=0;
    /* Restored bytes remain semantically valid, but the exact CAS receipt
     * is metadata-bound, so positive activation requires re-admission. */
    s->ev = NULL;
    s->evr = consensus_state_artifact_evidence_open(s->b->path, -1, &s->ev);
    bool final_cin_ok = s->evr.ok && s->ev &&
        consensus_state_artifact_evidence_manifest_copy(s->ev, &s->cin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ev, s->cin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ev, s->cin.artifact_receipt_digest);
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    CSI_CHECK("activate: transient-restored artifact receives final ADMIT "
              "receipt",
              final_cin_ok &&
              s->dec.decision == CONSENSUS_PUBLICATION_ADMIT);
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) {
        s->active_decision = s->dec;
        memcpy(s->areq.expected_artifact_receipt_digest,
               s->dec.artifact_receipt_digest, 32);
        s->areq.publication_decision = &s->active_decision;
    }
    if (s->ev)
        consensus_state_artifact_evidence_free(s->ev);

    /* The classified directory capability is part of activation
     * authority; a same-process handle for another directory must refuse
     * before backup or mutation. */
    int wrong_dir_fd = open(s->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int admitted_dir_fd = s->areq.datadir_fd;
    s->areq.datadir_fd = wrong_dir_fd;
    CSI_CHECK("activate: mismatched datadir capability refuses",
              wrong_dir_fd >= 0 &&
              !consensus_state_snapshot_install_activate(
                  s->pdb, &s->areq, &s->ares) &&
              strstr(s->ares.reason, "classified datadir capability") !=
                  NULL &&
              coins_kv_count(s->pdb) == 1);
    s->areq.datadir_fd = admitted_dir_fd;
    if (wrong_dir_fd >= 0)
        (void)close(wrong_dir_fd);
    return failures;
}

static int csi_activate_boundary_race_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* A writer outside the process discipline can commit in the narrow
     * VACUUM-to-BEGIN boundary. The same singleton connection's
     * data_version fence must catch it before any cutover write, while the
     * prior-generation image remains the state from before that commit. */
    char progress_path[384];
    /* A4: the live kernel singleton is consensus.db; the boundary writer
     * must commit to the SAME file so its data_version bump is fenced. */
    snprintf(progress_path, sizeof(progress_path), "%s/consensus.db",
             s->active_dir);
    sqlite3 *boundary_writer = NULL;
    struct activate_boundary_commit_hook boundary_hook = {
        .writer = NULL,
    };
    bool boundary_open = sqlite3_open_v2(
        progress_path, &boundary_writer,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, NULL) == SQLITE_OK;
    boundary_hook.writer = boundary_writer;
    consensus_state_snapshot_install_activate_test_set_after_backup_hook(
        activate_commit_between_backup_and_begin, &boundary_hook);
    bool boundary_refused =
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares);
    consensus_state_snapshot_install_activate_test_set_after_backup_hook(
        NULL, NULL);
    if (boundary_writer)
        sqlite3_close(boundary_writer);
    sqlite3 *boundary_prior = NULL;
    bool boundary_prior_ok = s->ares.prior_generation_path[0] != '\0' &&
        sqlite3_open_v2(s->ares.prior_generation_path, &boundary_prior,
                        SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        boundary_prior;
    CSI_CHECK("activate: commit between backup and BEGIN is fenced before "
              "cutover",
              boundary_open && boundary_refused && boundary_hook.ran &&
              boundary_hook.committed &&
              strstr(s->ares.reason,
                     "changed between prior-generation backup") != NULL &&
              hs_meta_present(s->pdb, "activate_boundary_race") &&
              boundary_prior_ok &&
              hs_meta_absent(boundary_prior, "activate_boundary_race"));
    if (boundary_prior)
        sqlite3_close(boundary_prior);
    CSI_CHECK("activate: boundary-race fixture cleans live marker",
              progress_meta_delete(s->pdb, "activate_boundary_race"));
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_generation_presence_cases(struct csi_activate_scene *s,
    bool loaded, bool present, const uint8_t old[8])
{
    int failures = 0;
    uint8_t zero[8] = {0};

    CSI_CHECK("activate: explicit zero fixture", loaded &&
        progress_meta_set(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY, zero, sizeof(zero)));
    s->areq.check_old_generation = true;
    s->areq.old_generation_present = false; s->areq.old_generation = 0;
    CSI_CHECK("activate: explicit zero differs from expected absence",
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
        strstr(s->ares.reason, "old generation changed") && coins_kv_count(s->pdb) == 1);
    if (s->ares.prior_generation_path[0]) (void)unlink(s->ares.prior_generation_path);
    CSI_CHECK("activate: absent generation fixture",
        progress_meta_delete(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY));
    s->areq.old_generation_present = true;
    CSI_CHECK("activate: absence differs from expected explicit zero",
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
        strstr(s->ares.reason, "old generation changed") && coins_kv_count(s->pdb) == 1);
    if (s->ares.prior_generation_path[0]) (void)unlink(s->ares.prior_generation_path);
    CSI_CHECK("activate: restore original generation before race", present ?
        progress_meta_set(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY, old, 8) :
        progress_meta_delete(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY));
    return failures;
}

static int csi_activate_generation_change_cases(struct csi_activate_scene *s)
{
    uint8_t old[8] = {0}; size_t len = 0; bool present = false;
    uint64_t generation = 0;
    bool loaded = progress_meta_get_blob_exact(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY,
        old, sizeof(old), &len, &present) && (!present || len == sizeof(old)) &&
        coins_kv_get_authority_generation(s->pdb, &generation) && generation < UINT64_MAX;
    int failures = csi_activate_generation_presence_cases(s, loaded, present, old);
    s->areq.check_old_generation = true;
    s->areq.old_generation_present = present; s->areq.old_generation = generation;
    progress_store_tx_lock();
    bool changed = loaded && exec_ok(s->pdb, "BEGIN IMMEDIATE") &&
        coins_kv_bump_authority_generation_in_tx(s->pdb) && exec_ok(s->pdb, "COMMIT");
    if (!changed) (void)exec_ok(s->pdb, "ROLLBACK");
    progress_store_tx_unlock();
    CSI_CHECK("activate: same frontier with changed generation refuses", changed &&
        !consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
        strstr(s->ares.reason, "old generation changed") && coins_kv_count(s->pdb) == 1);
    if (s->ares.prior_generation_path[0]) (void)unlink(s->ares.prior_generation_path);
    s->areq.check_old_generation = false;
    CSI_CHECK("activate: restore generation fixture", present ?
        progress_meta_set(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY, old, sizeof(old)) :
        progress_meta_delete(s->pdb, COINS_KV_AUTHORITY_GENERATION_KEY));
    return failures;
}

static int csi_activate_frontier_change_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* A valid ADMIT is still a compare-and-swap: changing only the live
     * durable tip hash after the decision must refuse inside the locked
     * cutover transaction. */
    uint8_t changed_frontier_hash[32];
    memcpy(changed_frontier_hash, s->b->block_hash, 32);
    changed_frontier_hash[0] ^= 0x5a;
    bool changed_frontier = hs_put_anchor_hash(
        s->pdb, s->b->height, changed_frontier_hash);
    CSI_CHECK("activate: frontier change after ADMIT refuses atomically",
              changed_frontier &&
              !consensus_state_snapshot_install_activate(
                  s->pdb, &s->areq, &s->ares) &&
              strstr(s->ares.reason,
                     "ADMIT frontier changed before activation") != NULL &&
              coins_kv_count(s->pdb) == 1);
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    CSI_CHECK("activate: fixture frontier restores after stale-ADMIT test",
              hs_put_anchor_hash(s->pdb, s->b->height, s->b->block_hash));
    return failures;
}

static int csi_activate_failed_cutover_rollback_cases(
    struct csi_activate_scene *s, bool seed_failed,
    uint64_t generation_before_failed_cutover)
{
    int failures=0;
    CSI_CHECK("activate: failed cutover restores generation-bound metadata",
              seed_failed && stale_generation_metadata_present(s->pdb));
    uint64_t generation_after_failed_cutover = UINT64_MAX;
    CSI_CHECK("activate: failed cutover rolls authority generation back",
              coins_kv_get_authority_generation(
                  s->pdb, &generation_after_failed_cutover) &&
              generation_after_failed_cutover ==
                  generation_before_failed_cutover);
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_failed_seed_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* A seed-boundary failure after streaming rolls everything back to
     * the pre-install generation. */
    uint64_t generation_before_failed_cutover = 0;
    CSI_CHECK("activate: failed-cutover generation baseline reads",
              coins_kv_get_authority_generation(
                  s->pdb, &generation_before_failed_cutover));
    consensus_state_snapshot_install_activate_test_fail_seed_once();
    bool seed_failed = !consensus_state_snapshot_install_activate(
        s->pdb, &s->areq, &s->ares);
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: forced in-tx seed failure restores whole wedge",
              seed_failed &&
              s->ares.status == CONSENSUS_INSTALL_INJECTED_FAILURE &&
              coins_kv_count(s->pdb) == 1 &&
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) ==
                  ANCHOR_KV_HISTORY_INCOMPLETE &&
              hs_meta_present(s->pdb, SHIELDED_REPLAY_TARGET_KEY) &&
              hs_meta_present(s->pdb, SHIELDED_REPLAY_NEXT_KEY) &&
              hs_meta_present(s->pdb, NULLIFIER_BACKFILL_RESUME_KEY) &&
              hs_meta_present(s->pdb, NULLIFIER_BACKFILL_CHAIN_KEY) &&
              hs_meta_present(s->pdb, REFOLD_IN_PROGRESS_KEY) &&
              hs_meta_present(s->pdb, REFOLD_FROM_ANCHOR_KEY) &&
              hs_meta_present(s->pdb, REFOLD_FROM_ANCHOR_TARGET_KEY) &&
              refold_in_progress() && refold_from_anchor_active());
    failures += csi_activate_failed_cutover_rollback_cases(
        s, seed_failed, generation_before_failed_cutover);
    return failures;
}

/* The three secondary height indexes the activate stream drops inside the
 * cutover transaction before the bulk anchor/nullifier copy and recreates
 * (exact canonical DDL) after it. Both checks below pin the rollback half
 * of that contract: the dropped indexes must never survive a rolled-back
 * cutover as absent, nor a committed one. */
static const char *const k_csi_height_indexes[] = {
    "idx_sprout_anchors_height", "idx_sapling_anchors_height",
    "idx_nullifiers_height",
};

static bool csi_height_indexes_present(sqlite3 *db)
{
    for (size_t i = 0;
         i < sizeof(k_csi_height_indexes) /
             sizeof(k_csi_height_indexes[0]); i++) {
        char sql[160];
        int n = snprintf(sql, sizeof(sql),
                         "SELECT count(*) FROM sqlite_master "
                         "WHERE type='index' AND name='%s'",
                         k_csi_height_indexes[i]);
        int64_t found = 0;
        if (n <= 0 || (size_t)n >= sizeof(sql) ||
            !candidate_query_i64(db, sql, &found) || found != 1)
            return false;
    }
    return true;
}

static int csi_activate_post_seed_failure_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* The seed itself writes tip/UTXO anchor rows and trusted-base metadata.
     * Fail immediately afterward and prove those writes were enrolled in
     * the same rollback, not committed as a partial new generation. */
    consensus_state_snapshot_install_activate_test_fail_after_seed_once();
    bool post_seed_failed = !consensus_state_snapshot_install_activate(
        s->pdb, &s->areq, &s->ares);
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: post-seed failure rolls back seed and whole cutover",
              post_seed_failed &&
              s->ares.status == CONSENSUS_INSTALL_INJECTED_FAILURE &&
              strstr(s->ares.reason, "post-seed cutover") != NULL &&
              coins_kv_count(s->pdb) == 1 &&
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) ==
                  ANCHOR_KV_HISTORY_INCOMPLETE &&
              hs_meta_present(s->pdb, SHIELDED_REPLAY_TARGET_KEY) &&
              hs_meta_present(s->pdb, NULLIFIER_BACKFILL_RESUME_KEY) &&
              hs_meta_present(s->pdb, REFOLD_IN_PROGRESS_KEY) &&
              stale_generation_metadata_present(s->pdb));
    /* The bulk stream dropped and recreated the three height indexes inside
     * the same BEGIN IMMEDIATE: the ROLLBACK must restore the prior indexes
     * with the prior state, proving the drop was transactional. */
    CSI_CHECK("activate: rolled-back cutover restores dropped height indexes",
              csi_height_indexes_present(s->pdb));
    if (s->ares.prior_generation_path[0])
        (void)unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_atomic_install_cases(
    struct csi_activate_scene *s, uint64_t generation_before_activation,
    struct uss_header *stale_snapshot_header,
    uint8_t stale_snapshot_artifact[32])
{
    int failures=0;
    CSI_CHECK("activate: complete bundle installs atomically",
              consensus_state_snapshot_install_activate(s->pdb, &s->areq, &s->ares) &&
              s->ares.activated &&
              s->ares.status == CONSENSUS_INSTALL_ACTIVATED &&
              s->ares.height == s->b->height && s->ares.utxo_count == 2 &&
              s->ares.anchor_count == 2 && s->ares.nullifier_count == 2 &&
              s->ares.hstar == s->b->height &&
              s->ares.coins_applied_height == s->b->height + 1);
    uint64_t generation_after_activation = 0;
    CSI_CHECK("activate: successful cutover advances authority generation once",
              coins_kv_get_authority_generation(
                  s->pdb, &generation_after_activation) &&
              generation_before_activation != UINT64_MAX &&
              generation_after_activation ==
                  generation_before_activation + 1u);
    int32_t stale_snapshot_applied = -1;
    bool stale_snapshot_pending = true;
    bool stale_snapshot_matches = false;
    bool stale_snapshot_frontier = true;
    CSI_CHECK("activate: replacing coins authority invalidates prior snapshot receipt",
              !boot_snapshot_install_resume_allowed(
                  s->pdb, stale_snapshot_header, stale_snapshot_artifact,
                  &stale_snapshot_applied, &stale_snapshot_pending,
                  &stale_snapshot_matches, &stale_snapshot_frontier) &&
              !stale_snapshot_pending && stale_snapshot_matches &&
              !stale_snapshot_frontier);
    CSI_CHECK("activate: installed coins/anchors/nullifiers match the bundle "
              "with COMPLETE (cursor 0) history",
              active_is(s->pdb, s->b));
    /* The stream dropped the three height indexes before the bulk copy and
     * rebuilt them inside the same transaction: after COMMIT the installed
     * store must carry every canonical secondary index. */
    CSI_CHECK("activate: committed store carries all three height indexes",
              csi_height_indexes_present(s->pdb));
    return failures;
}

static int csi_activate_contained_and_prior_receipt_cases(
    struct csi_activate_scene *s)
{
    int failures=0;
    /* (ii-b) Negative — WITHOUT independent-replay authority the ADMIT-worthy
     * bundle stays CONTAINED and writes NOTHING (the production posture: the
     * bundle's self-asserted digests do not authenticate its contents). */
    s->areq.bundle_path = s->b->path;
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);
    sqlite3_int64 contained_changes = sqlite3_total_changes64(s->pdb);
    int contained_backups = prior_generation_count(s->active_dir);
    struct consensus_state_activate_result ares_contained;
    CSI_CHECK("activate: no replay receipt keeps the install VERIFIED_"
              "CONTAINED (nothing written, still wedged)",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &ares_contained) &&
              !ares_contained.activated &&
              ares_contained.status ==
                  CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              ares_contained.prior_generation_path[0] == '\0' &&
              strstr(ares_contained.reason,
                     "independent replay-derived receipt") != NULL &&
              sqlite3_total_changes64(s->pdb) == contained_changes &&
              prior_generation_count(s->active_dir) == contained_backups &&
              coins_kv_count(s->pdb) == 1);

    /* (iii) Positive — ADMIT path with authority granted (the ZCL_TESTING
     * hook stands in for a valid replay receipt): install atomically. */
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        true);
    uint64_t generation_before_activation = 0;
    uint8_t stale_snapshot_artifact[32] = {0x6d};
    struct uss_header stale_snapshot_header = {
        .version = 2,
        .height = (uint32_t)s->b->height,
        .count = s->b->coin_count,
    };
    CSI_CHECK("activate: prior snapshot receipt binds current coins generation",
              coins_kv_get_authority_generation(
                  s->pdb, &generation_before_activation) &&
              boot_snapshot_install_marker_begin(
                  s->pdb, &stale_snapshot_header, stale_snapshot_artifact) &&
              boot_snapshot_install_marker_complete(
                  s->pdb, stale_snapshot_artifact, true));
    failures += csi_activate_atomic_install_cases(
        s, generation_before_activation, &stale_snapshot_header,
        stale_snapshot_artifact);
    return failures;
}

static int csi_activate_prefix_proof_cases(struct csi_activate_scene *s)
{
    int failures=0;
    int64_t retained_prefix_base = -1;
    int64_t retained_prefix_components = -1;
    uint8_t retained_prefix_hash[32] = {0};
    uint8_t retained_prefix_proof[32] = {0};
    uint8_t retained_prefix_source[32] = {0};
    uint8_t retained_prefix_artifact[32] = {0};
    CSI_CHECK("activate: admitted genesis prefix proof survives as evidence "
              "distinct from foreign producer authority",
              candidate_query_i64(
                  s->pdb,
                  "SELECT height FROM "
                  "consensus_state_proof_prefix_base WHERE singleton=1",
                  &retained_prefix_base) &&
              retained_prefix_base == s->b->height &&
              candidate_query_i64(
                  s->pdb,
                  "SELECT count(*) FROM "
                  "consensus_state_proof_prefix_component",
                  &retained_prefix_components) &&
              retained_prefix_components == 8 &&
              candidate_query_blob32(
                  s->pdb,
                  "SELECT block_hash FROM "
                  "consensus_state_proof_prefix_base WHERE singleton=1",
                  retained_prefix_hash) &&
              candidate_query_blob32(
                  s->pdb,
                  "SELECT proof_manifest_digest FROM "
                  "consensus_state_proof_prefix_base WHERE singleton=1",
                  retained_prefix_proof) &&
              candidate_query_blob32(
                  s->pdb,
                  "SELECT source_digest FROM "
                  "consensus_state_proof_prefix_base WHERE singleton=1",
                  retained_prefix_source) &&
              candidate_query_blob32(
                  s->pdb,
                  "SELECT artifact_digest FROM "
                  "consensus_state_proof_prefix_base WHERE singleton=1",
                  retained_prefix_artifact) &&
              memcmp(retained_prefix_hash, s->b->block_hash, 32) == 0 &&
              memcmp(retained_prefix_proof, s->b->proof, 32) == 0 &&
              memcmp(retained_prefix_source, s->b->source, 32) == 0 &&
              memcmp(retained_prefix_artifact, s->b->artifact, 32) == 0);
    int64_t activated_empty_scripts = -1;
    CSI_CHECK("activate: preserves empty script as zero-length BLOB",
              candidate_query_i64(
                  s->pdb,
                  "SELECT count(*) FROM coins WHERE "
                  "typeof(script)='blob' AND length(script)=0",
                  &activated_empty_scripts) &&
              activated_empty_scripts == 1);
    return failures;
}

#include "consensus_state_replay_v2_test.h"
static int csi_v2_pool_cases(void);

static int csi_activate_replay_receipt_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* (iii-b) Independent replay receipt: the offline verifier re-derives
     * every component digest from this datadir's own tables (not the
     * bundle) and, on a full match, persists the receipt that authorizes
     * ACTIVATE with the ZCL_TESTING hook off. */
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);
    {
        struct consensus_state_replay_result vres;
        /* A tampered bundle cannot even be admitted, so no receipt is made. */
        CSI_CHECK("replay: verifier persists no receipt for a tampered bundle",
                  write_bundle(s->b, CSI_WRONG_UTXO_ROOT) &&
                  !consensus_state_replay_verify_and_write_receipt(
                      s->pdb, s->b->path, s->active_dir, &vres) &&
                  !vres.verified);
        CSI_CHECK("replay: valid bundle restored", write_bundle(s->b, CSI_VALID));
        CSI_CHECK("replay: verifier re-derives from the datadir's own tables "
                  "and writes a receipt",
                  consensus_state_replay_verify_and_write_receipt(
                      s->pdb, s->b->path, s->active_dir, &vres) &&
                  vres.verified && vres.height == s->b->height &&
                  vres.utxo_count == 2 && vres.anchor_count == 2 &&
                  vres.nullifier_count == 2);

        struct consensus_state_artifact_evidence *rev = NULL;
        struct consensus_state_bundle_manifest rman = {0};
        uint8_t rfile[32] = {0};
        struct zcl_result ro =
            consensus_state_artifact_evidence_open(s->b->path, -1, &rev);
        bool rgot = ro.ok && rev &&
            consensus_state_artifact_evidence_manifest_copy(rev, &rman) &&
            consensus_state_artifact_evidence_file_digest(rev, rfile);
        CSI_CHECK("replay: receipt authorizes THIS exact bundle + anchor",
                  rgot &&
                  consensus_state_replay_receipt_authority_available(
                      &rman, rfile, s->active_dir_fd));
        uint8_t wrong_file[32];
        memcpy(wrong_file, rfile, 32);
        wrong_file[0] ^= 0xff;
        CSI_CHECK("replay: receipt refuses a foreign bundle-file digest",
                  rgot &&
                  !consensus_state_replay_receipt_authority_available(
                      &rman, wrong_file, s->active_dir_fd));
        struct consensus_state_bundle_manifest wrong_man = rman;
        wrong_man.utxo_root[0] ^= 0xff;
        CSI_CHECK("replay: receipt refuses a foreign component digest",
                  rgot &&
                  !consensus_state_replay_receipt_authority_available(
                      &wrong_man, rfile, s->active_dir_fd));
        if (rev)
            consensus_state_artifact_evidence_free(rev);
    }
    failures += csi_replay_v2_test(s);
    return failures;
}

static int csi_activate_wedge_cured_cases(struct csi_activate_scene *s)
{
    int failures=0;
    sapling_tree_init(&s->gate_tree);
    CSI_CHECK("activate: post-install sapling gate is FOUND (wedge cured)",
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &s->gate_tree,
                                    &s->gate_root, &s->gate_h) == ANCHOR_KV_FOUND);
    /* Reducer cursors forced to the anchor so the fold resumes there. */
    int64_t applied_cursor = -1, tip_cursor = -1;
    CSI_CHECK("activate: reducer stage cursors forced to the anchor frontier "
              "(upstream=anchor+1, tip_finalize=anchor)",
              candidate_query_i64(s->pdb,
                  "SELECT cursor FROM stage_cursor WHERE name='utxo_apply'",
                  &applied_cursor) && applied_cursor == s->b->height + 1 &&
              candidate_query_i64(s->pdb,
                  "SELECT cursor FROM stage_cursor WHERE name='tip_finalize'",
                  &tip_cursor) && tip_cursor == s->b->height);
    int32_t applied = -1;
    bool afound = false;
    CSI_CHECK("activate: coins_applied_height == anchor+1 (fold resume point)",
              coins_kv_get_applied_height(s->pdb, &applied, &afound) && afound &&
              applied == s->b->height + 1 &&
              s->ares.coins_applied_height == s->b->height + 1);
    CSI_CHECK("activate: self-folded (checkpoint-bound) provenance marker set",
              coins_kv_contains_refold_marker(s->pdb));
    return failures;
}

static int csi_activate_stale_state_purged_cases(struct csi_activate_scene *s)
{
    int failures=0;
    CSI_CHECK("activate: stale shielded recovery sessions removed",
              hs_meta_absent(s->pdb, SHIELDED_REPLAY_TARGET_KEY) &&
              hs_meta_absent(s->pdb, SHIELDED_REPLAY_NEXT_KEY) &&
              hs_meta_absent(s->pdb,
                             SHIELDED_REPLAY_SPROUT_STARTED_KEY) &&
              hs_meta_absent(s->pdb,
                             SHIELDED_REPLAY_SAPLING_STARTED_KEY) &&
              hs_meta_absent(s->pdb, NULLIFIER_BACKFILL_RESUME_KEY) &&
              hs_meta_absent(s->pdb, NULLIFIER_BACKFILL_CHAIN_KEY) &&
              hs_meta_absent(s->pdb, REFOLD_IN_PROGRESS_KEY) &&
              hs_meta_absent(s->pdb, REFOLD_FROM_ANCHOR_KEY) &&
              hs_meta_absent(s->pdb, REFOLD_FROM_ANCHOR_TARGET_KEY) &&
              !refold_in_progress() && !refold_from_anchor_active());
    CSI_CHECK("activate: stale producer/epoch/repair authority is purged",
              stale_generation_metadata_absent(s->pdb));
    /* The installed coins projection is locally authoritative. Re-export
     * still requires a new full local proof walk + producer receipt; the
     * consumer must never inherit producer provenance from the bundle. */
    int32_t proven_applied = -1;
    CSI_CHECK("activate: installed coins projection is proven authority",
              coins_kv_is_proven_authority(s->pdb, &proven_applied) &&
              proven_applied == s->b->height + 1);
    return failures;
}

static int csi_activate_frontier_schema_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* (vi) H*-climb: after install H* sits at the anchor; folding three
     * consistent heights over stage evidence makes
     * reducer_frontier_compute_hstar climb past it. The compiled finality
     * floor is lowered for the fixture and restored after. */
    /* Production ACTIVATE runs before the reducer stages initialize on a
     * genuinely fresh boot. Prove it, rather than test scaffolding,
     * materialized every H*-authoritative log schema. */
    bool frontier_schema_present = true;
    static const char *const frontier_tables[] = {
        "validate_headers_log", "script_validate_log",
        "body_persist_log", "proof_validate_log", "utxo_apply_log",
        "tip_finalize_log",
    };
    for (size_t i = 0;
         i < sizeof(frontier_tables) / sizeof(frontier_tables[0]); i++) {
        char sql[160];
        int64_t table_count = 0;
        snprintf(sql, sizeof(sql),
                 "SELECT count(*) FROM sqlite_master WHERE type='table' "
                 "AND name='%s'", frontier_tables[i]);
        frontier_schema_present = frontier_schema_present &&
                                  candidate_query_i64(s->pdb, sql,
                                                      &table_count) &&
                                  table_count == 1;
    }
    CSI_CHECK("activate: production materializes every H* log schema",
              frontier_schema_present);
    return failures;
}

static int csi_activate_hstar_climb_cases(struct csi_activate_scene *s)
{
    int failures=0;
    int32_t hstar_base = -1, served_base = -1;
    progress_store_tx_lock();
    bool base_ok = reducer_frontier_compute_hstar(s->pdb, &hstar_base,
                                                  &served_base);
    progress_store_tx_unlock();
    CSI_CHECK("activate: H* rests AT the anchor before any forward fold "
              "(the wedge floor)",
              base_ok && hstar_base == s->b->height);

    bool folded = true;
    for (int32_t h = s->b->height + 1; h <= s->b->height + 3; h++)
        folded = folded && hs_put_forward_height(s->pdb, h);
    CSI_CHECK("activate: three consistent heights fold forward", folded);
    /* Advance the reducer cursors past the folded tip (upstream count the
     * NEXT height; tip_finalize uses the served-tip frame). */
    bool cursors = hs_set_cursor(s->pdb, "validate_headers", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "body_fetch", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "body_persist", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "script_validate", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "proof_validate", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "utxo_apply", s->b->height + 4) &&
                   hs_set_cursor(s->pdb, "tip_finalize", s->b->height + 3);
    CSI_CHECK("activate: reducer cursors advance past the folded tip",
              cursors);
    int32_t hstar_climb = -1, served_climb = -1;
    progress_store_tx_lock();
    bool climb_ok = reducer_frontier_compute_hstar(s->pdb, &hstar_climb,
                                                   &served_climb);
    progress_store_tx_unlock();
    CSI_CHECK("activate: H* CLIMBS past the wedge over folded bodies "
              "(cure enables forward progress, not just forced cursors)",
              climb_ok && hstar_climb == s->b->height + 3 &&
              hstar_climb > hstar_base && served_climb == s->b->height + 3);
    return failures;
}

static int csi_activate_prior_generation_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* Physically restorable prior generation. */
    sqlite3 *prior = NULL;
    CSI_CHECK("activate: restorable prior generation is a valid standalone "
              "store",
              s->ares.prior_generation_path[0] != '\0' &&
              sqlite3_open_v2(s->ares.prior_generation_path, &prior,
                              SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
              prior);
    CSI_CHECK("activate: success reason retains the exact prior-generation "
              "path",
              s->ares.prior_generation_path[0] != '\0' &&
              strstr(s->ares.reason, s->ares.prior_generation_path) != NULL);
    CSI_CHECK("activate: prior generation is the protected pre-install "
              "wedge, not post-cutover state",
              prior && coins_kv_count(prior) == 1 &&
              hs_meta_present(prior, SHIELDED_REPLAY_TARGET_KEY) &&
              hs_meta_present(prior, NULLIFIER_BACKFILL_RESUME_KEY) &&
              hs_meta_present(prior, REFOLD_IN_PROGRESS_KEY) &&
              stale_generation_metadata_present(prior));
    if (prior)
        sqlite3_close(prior);
    if (s->ares.prior_generation_path[0])
        unlink(s->ares.prior_generation_path);
    return failures;
}

static int csi_activate_replay_authority_cases(struct csi_activate_scene *s)
{
    int failures=0;
    /* (vii) The real replay receipt written above lifts the production
     * containment with the ZCL_TESTING hook OFF: activate consults the
     * on-disk receipt, finds it binds THIS bundle, and installs. The
     * (iii-b) rewrite replaced the bundle inode, so the CAS descriptor
     * binding correctly demands a fresh exact ADMIT first. */
    s->ev = NULL;
    s->evr = consensus_state_artifact_evidence_open(s->b->path, -1, &s->ev);
    bool auth_cin_ok = s->evr.ok && s->ev &&
        consensus_state_artifact_evidence_manifest_copy(s->ev, &s->cin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ev, s->cin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ev, s->cin.artifact_receipt_digest);
    /* The store folded 3 heights past the anchor above; the CAS fence
     * demands the decision record the LIVE frontier, resolved exactly the
     * way activate captures it (durable-tip convention included). */
    int32_t live_frontier_h = -1;
    uint8_t live_frontier_hash[32] = {0};
    CSI_CHECK("activate: live frontier resolves for the fresh ADMIT",
              tip_finalize_stage_resolve_durable_tip(s->pdb, &live_frontier_h,
                                                     live_frontier_hash) &&
              live_frontier_h == s->b->height + 3);
    s->cin.frontier_height = live_frontier_h;
    memcpy(s->cin.frontier_hash, live_frontier_hash, 32);
    consensus_state_publication_cas_decide(&s->cin, &s->dec);
    CSI_CHECK("activate: replay-authority bundle receives a fresh exact "
              "ADMIT receipt",
              auth_cin_ok && s->dec.decision == CONSENSUS_PUBLICATION_ADMIT);
    if (s->dec.decision == CONSENSUS_PUBLICATION_ADMIT) {
        s->active_decision = s->dec;
        memcpy(s->areq.expected_artifact_receipt_digest,
               s->dec.artifact_receipt_digest, 32);
        s->areq.publication_decision = &s->active_decision;
    }
    if (s->ev)
        consensus_state_artifact_evidence_free(s->ev);
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);
    struct consensus_state_activate_result ares_auth;
    CSI_CHECK("activate: a valid on-disk replay receipt lifts the production "
              "containment (real authority, no test hook)",
              consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                        &ares_auth) &&
              ares_auth.activated &&
              ares_auth.status == CONSENSUS_INSTALL_ACTIVATED &&
              active_is(s->pdb, s->b));
    if (ares_auth.prior_generation_path[0])
        unlink(ares_auth.prior_generation_path);

    failures += installed_marker_reopen_tests(s->active_dir, s->b);

    reducer_frontier_test_set_compiled_anchor(-1);
    if (s->active_dir_fd >= 0)
        (void)close(s->active_dir_fd);
    progress_store_close();
    test_cleanup_tmpdir(s->active_dir);
    return failures;
}

     /* A3/A2/D3: ACTIVATE-mode install into a live progress store seeded into
      * the anchor_backfill_gap wedge: (i) a tampered bundle refuses and leaves
      * the wedge intact; (ii) a non-ADMIT publication-CAS decision gates the
      * install out; (iii) an ADMIT bundle installs atomically, cures the wedge
      * and forces the reducer cursors to the anchor; (iv) a restorable prior
      * generation is captured. */
static int csi_activate_cases(struct csi_fixture *b, const char *dir)
{
    int failures=0;
    struct csi_activate_scene scene;
    struct csi_activate_scene *s = &scene;
    s->b = b;
    s->dir = dir;
    failures += csi_activate_open_store(s);
    failures += csi_activate_seed_wedged_store(s);
    failures += csi_activate_seed_stale_metadata(s);
    failures += csi_activate_init_request(s);
    failures += csi_activate_tampered_bundle_cases(s);
    failures += csi_activate_cas_gate_cases(s);
    failures += csi_activate_path_replacement_cases(s);
    failures += csi_activate_retained_writer_cases(s);
    failures += csi_activate_transient_writer_cases(s);
    failures += csi_activate_final_admit_wrong_dir_cases(s);
    failures += csi_activate_boundary_race_cases(s);
    failures += csi_activate_frontier_change_cases(s);
    failures += csi_activate_generation_change_cases(s);
    failures += csi_activate_failed_seed_cases(s);
    failures += csi_activate_post_seed_failure_cases(s);
    failures += csi_activate_contained_and_prior_receipt_cases(s);
    failures += csi_activate_prefix_proof_cases(s);
    failures += csi_activate_replay_receipt_cases(s);
    failures += csi_activate_wedge_cured_cases(s);
    failures += csi_activate_stale_state_purged_cases(s);
    failures += csi_activate_frontier_schema_cases(s);
    failures += csi_activate_hstar_climb_cases(s);
    failures += csi_activate_prior_generation_cases(s);
    failures += csi_activate_replay_authority_cases(s);
    failures += csi_v2_pool_cases();
    return failures;
}

struct csi_checkpoint_content_scene {
    struct csi_fixture *b;
    const char *dir;
    char cc_dir[320];
    sqlite3 *pdb;
    int cc_dir_fd;
    struct consensus_state_activate_request areq;
    struct consensus_state_artifact_evidence *ccev;
    struct zcl_result ccevr;
    struct consensus_state_publication_cas_inputs ccin;
    struct consensus_state_publication_decision_record ccdec;
    struct consensus_state_publication_decision_record cc_decision;
    struct sha3_utxo_checkpoint cc_cp;
    struct consensus_state_activate_result cc_ares;
};

static int csi_checkpoint_content_open_and_seed(
    struct csi_checkpoint_content_scene *s)
{
    int failures=0;
    s->b->anchors[0].height = s->b->height;
    s->b->anchors[1].height = s->b->height;
    snprintf(s->cc_dir, sizeof(s->cc_dir), "%s/ckpt-content", s->dir);
    CSI_CHECK("checkpoint-content: datadir", mkdir(s->cc_dir, 0700) == 0);
    CSI_CHECK("checkpoint-content: live progress store opens",
              progress_store_open(s->cc_dir));
    s->pdb = progress_store_db();
    s->cc_dir_fd = open(s->cc_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    reducer_frontier_test_set_compiled_anchor(0);

    uint8_t borrowed_txid[32];
    memset(borrowed_txid, 0x5a, sizeof(borrowed_txid));
    const uint8_t borrowed_script[] = {0x51};
    CSI_CHECK("checkpoint-content: wedged store seeds (borrowed coin, empty "
              "anchors, positive activation cursor)",
              s->pdb && coins_kv_ensure_schema(s->pdb) &&
              progress_meta_table_ensure(s->pdb) &&
              anchor_kv_ensure_schema(s->pdb) &&
              nullifier_kv_ensure_schema(s->pdb) &&
              anchor_kv_initialize_history(s->pdb, s->b->height) &&
              nullifier_kv_initialize_history(s->pdb, s->b->height) &&
              coins_kv_add(s->pdb, borrowed_txid, 0, 4242, s->b->height, false,
                           borrowed_script, sizeof(borrowed_script)) &&
              hs_seed_current_frontier(s->pdb, s->b->height, s->b->block_hash));

    CSI_CHECK("checkpoint-content: valid complete bundle writes",
              write_bundle(s->b, CSI_VALID));
    return failures;
}

static int csi_checkpoint_content_admit_decision(
    struct csi_checkpoint_content_scene *s)
{
    int failures=0;
    /* Build the ADMIT decision + exact receipt binding activate requires,
     * exactly as the boot adapter would. */
    memset(&s->areq, 0, sizeof(s->areq));
    s->areq.bundle_path = s->b->path;
    s->areq.expected_height = s->b->height;
    memcpy(s->areq.expected_block_hash, s->b->block_hash, 32);
    s->areq.datadir_fd = s->cc_dir_fd;
    s->areq.datadir_display = s->cc_dir;

    s->ccev = NULL;
    s->ccevr =
        consensus_state_artifact_evidence_open(s->b->path, -1, &s->ccev);
    memset(&s->ccin, 0, sizeof(s->ccin));
    bool ccin_ok = s->ccevr.ok && s->ccev &&
        consensus_state_artifact_evidence_manifest_copy(s->ccev,
                                                        &s->ccin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->ccev, s->ccin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->ccev, s->ccin.artifact_receipt_digest);
    s->ccin.chain_evidence_present = true;
    s->ccin.chain_bound_to_artifact = true;
    memset(s->ccin.chain_evidence_digest, 0xa5, 32);
    s->ccin.source_receipt_present = true;
    s->ccin.source_receipt = s->b->receipt;
    s->ccin.target_lane = CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    s->ccin.frontier_known = true;
    memcpy(s->ccin.frontier_hash, s->b->block_hash, 32);
    s->ccin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->ccin, &s->ccdec);
    memset(&s->cc_decision, 0, sizeof(s->cc_decision));
    CSI_CHECK("checkpoint-content: complete bundle CAS-decides ADMIT",
              ccin_ok && s->ccdec.decision == CONSENSUS_PUBLICATION_ADMIT);
    s->cc_decision = s->ccdec;
    memcpy(s->areq.expected_artifact_receipt_digest,
           s->ccdec.artifact_receipt_digest, 32);
    s->areq.publication_decision = &s->cc_decision;
    if (s->ccev)
        consensus_state_artifact_evidence_free(s->ccev);
    return failures;
}

static int csi_checkpoint_content_refusal_cases(
    struct csi_checkpoint_content_scene *s)
{
    int failures=0;
    /* The compiled SHA3 UTXO checkpoint the bundle's own coins reproduce by
     * construction (the fixture folds these two coins into b.utxo_root). */
    memset(&s->cc_cp, 0, sizeof(s->cc_cp));
    s->cc_cp.height = s->b->height;
    memcpy(s->cc_cp.block_hash, s->b->block_hash, 32);
    s->cc_cp.utxo_count = s->b->coin_count;
    s->cc_cp.total_supply = s->b->supply;
    memcpy(s->cc_cp.sha3_hash, s->b->utxo_root, 32);
    checkpoints_set_sha3_override_for_test(&s->cc_cp);

    /* No independent replay receipt exists on this datadir: checkpoint-
     * content is the ONLY authority that can lift containment here. */
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);

    /* (i) NEGATIVE — no validated-header Sapling root: the coins match the
     * checkpoint but the shielded tip is not PoW-bound, so CONTAINED. */
    s->areq.checkpoint_sapling_root_from_validated_header = false;
    memset(s->areq.checkpoint_sapling_root, 0, 32);
    CSI_CHECK("checkpoint-content: no validated-header root stays CONTAINED "
              "(nothing written)",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->cc_ares) &&
              !s->cc_ares.activated &&
              s->cc_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              strstr(s->cc_ares.reason, "validated-header") != NULL &&
              s->cc_ares.prior_generation_path[0] == '\0' &&
              coins_kv_count(s->pdb) == 1);

    /* (ii) NEGATIVE — a Sapling root that does not match the bundle's
     * frontier: never activate on a header-inconsistent root. CONTAINED. */
    s->areq.checkpoint_sapling_root_from_validated_header = true;
    memcpy(s->areq.checkpoint_sapling_root,
           s->b->frontier_root[ANCHOR_POOL_SAPLING], 32);
    s->areq.checkpoint_sapling_root[7] ^= 0xff;
    CSI_CHECK("checkpoint-content: wrong Sapling root stays CONTAINED",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->cc_ares) &&
              !s->cc_ares.activated &&
              s->cc_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              strstr(s->cc_ares.reason, "validated-header") != NULL &&
              coins_kv_count(s->pdb) == 1);
    return failures;
}

static int csi_checkpoint_content_mutation_cases(
    struct csi_checkpoint_content_scene *s)
{
    int failures=0;
    /* (iii) NEGATIVE — a single-coin mutation flips the compiled checkpoint
     * SHA3, so the bundle's coins no longer reproduce it: no authority. */
    struct sha3_256_ctx cc_mut_ctx;
    sha3_256_init(&cc_mut_ctx);
    for (size_t i = 0; i < s->b->coin_count; i++) {
        const struct csi_coin *coin = &s->b->coins[i];
        utxo_commitment_sha3_write_record(
            &cc_mut_ctx, coin->txid, coin->vout,
            coin->value + (i == 0 ? 1 : 0), coin->script,
            coin->script_len, (uint32_t)coin->height,
            coin->coinbase ? 1 : 0);
    }
    struct sha3_utxo_checkpoint cc_mut = s->cc_cp;
    sha3_256_finalize(&cc_mut_ctx, cc_mut.sha3_hash);
    checkpoints_set_sha3_override_for_test(&cc_mut);
    s->areq.checkpoint_sapling_root_from_validated_header = true;
    memcpy(s->areq.checkpoint_sapling_root,
           s->b->frontier_root[ANCHOR_POOL_SAPLING], 32);
    CSI_CHECK("checkpoint-content: single-coin mutation refuses (coins miss "
              "the compiled SHA3)",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->cc_ares) &&
              !s->cc_ares.activated &&
              s->cc_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              strstr(s->cc_ares.reason, "checkpoint-content") != NULL &&
              coins_kv_count(s->pdb) == 1);
    checkpoints_set_sha3_override_for_test(&s->cc_cp);
    return failures;
}

static int csi_checkpoint_content_activation_cases(
    struct csi_checkpoint_content_scene *s)
{
    int failures=0;
    /* (iv) POSITIVE — coins reproduce the compiled checkpoint AND the
     * Sapling frontier Pedersen-roots to the validated-header root:
     * ACTIVATE via checkpoint-content with NO receipt, naming the authority. */
    s->areq.checkpoint_sapling_root_from_validated_header = true;
    memcpy(s->areq.checkpoint_sapling_root,
           s->b->frontier_root[ANCHOR_POOL_SAPLING], 32);
    CSI_CHECK("checkpoint-content: content match + header root activates "
              "with NO receipt",
              consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                        &s->cc_ares) &&
              s->cc_ares.activated &&
              s->cc_ares.status == CONSENSUS_INSTALL_ACTIVATED &&
              s->cc_ares.height == s->b->height && s->cc_ares.utxo_count == 2 &&
              s->cc_ares.anchor_count == 2 && s->cc_ares.nullifier_count == 2 &&
              s->cc_ares.hstar == s->b->height &&
              s->cc_ares.coins_applied_height == s->b->height + 1 &&
              strstr(s->cc_ares.reason,
                     "authority=checkpoint_content") != NULL);
    CSI_CHECK("checkpoint-content: installed coins/anchors/nullifiers match "
              "the bundle with COMPLETE (cursor 0) history",
              active_is(s->pdb, s->b));
    CSI_CHECK("checkpoint-content: install stamped checkpoint_content",
              csi_stamp_is(s->pdb, CONSENSUS_INSTALL_STAMP_CHECKPOINT_CONTENT,
                           s->b->height, NULL));
    if (s->cc_ares.prior_generation_path[0])
        (void)unlink(s->cc_ares.prior_generation_path);

    checkpoints_reset_sha3_override_for_test();
    reducer_frontier_test_set_compiled_anchor(-1);
    if (s->cc_dir_fd >= 0)
        (void)close(s->cc_dir_fd);
    progress_store_close();
    test_cleanup_tmpdir(s->cc_dir);
    return failures;
}

    /* ── CHECKPOINT_CONTENT ACTIVATE authority ─────────────────────────────
     * The second, additive activation authority. A bundle whose coins reproduce
     * the compiled SHA3 UTXO checkpoint (sha3 + count at the checkpoint height)
     * AND whose Sapling tip frontier Pedersen-roots to THIS datadir's validated-
     * header hashFinalSaplingRoot activates WITHOUT any independent replay
     * receipt: it is bound to the compiled binary + PoW, stronger than a
     * fold-process attestation. Prove: no validated-header root CONTAINS; a
     * wrong Sapling root CONTAINS; a single-coin mutation refuses; the
     * header-bound content match activates and NAMES the authority. */
static int csi_checkpoint_content_cases(struct csi_fixture *b, const char *dir)
{
    int failures=0;
    struct csi_checkpoint_content_scene scene;
    struct csi_checkpoint_content_scene *s = &scene;
    s->b = b;
    s->dir = dir;
    failures += csi_checkpoint_content_open_and_seed(s);
    failures += csi_checkpoint_content_admit_decision(s);
    failures += csi_checkpoint_content_refusal_cases(s);
    failures += csi_checkpoint_content_mutation_cases(s);
    failures += csi_checkpoint_content_activation_cases(s);
    return failures;
}

struct csi_assisted_scene {
    struct csi_fixture *b;
    const char *dir;
    char as_dir[320];
    sqlite3 *pdb;
    int as_dir_fd;
    struct consensus_state_activate_request areq;
    struct consensus_state_artifact_evidence *asev;
    struct zcl_result asevr;
    struct consensus_state_publication_cas_inputs asin;
    struct consensus_state_publication_decision_record asdec;
    struct consensus_state_publication_decision_record as_decision;
    struct sha3_utxo_checkpoint as_cp;
    struct consensus_state_activate_result as_ares;
};

static int csi_assisted_open_and_seed(struct csi_assisted_scene *s)
{
    int failures=0;
    s->b->anchors[0].height = s->b->height;
    s->b->anchors[1].height = s->b->height;
    snprintf(s->as_dir, sizeof(s->as_dir), "%s/assisted", s->dir);
    CSI_CHECK("assisted: datadir", mkdir(s->as_dir, 0700) == 0);
    CSI_CHECK("assisted: live progress store opens",
              progress_store_open(s->as_dir));
    s->pdb = progress_store_db();
    s->as_dir_fd = open(s->as_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    reducer_frontier_test_set_compiled_anchor(0);

    uint8_t borrowed_txid[32];
    memset(borrowed_txid, 0x5b, sizeof(borrowed_txid));
    const uint8_t borrowed_script[] = {0x51};
    CSI_CHECK("assisted: wedged store seeds (borrowed coin, empty anchors)",
              s->pdb && coins_kv_ensure_schema(s->pdb) &&
              progress_meta_table_ensure(s->pdb) &&
              anchor_kv_ensure_schema(s->pdb) &&
              nullifier_kv_ensure_schema(s->pdb) &&
              anchor_kv_initialize_history(s->pdb, s->b->height) &&
              nullifier_kv_initialize_history(s->pdb, s->b->height) &&
              coins_kv_add(s->pdb, borrowed_txid, 0, 4242, s->b->height, false,
                           borrowed_script, sizeof(borrowed_script)) &&
              hs_seed_current_frontier(s->pdb, s->b->height, s->b->block_hash));

    CSI_CHECK("assisted: valid complete bundle writes",
              write_bundle(s->b, CSI_VALID));
    return failures;
}

static int csi_assisted_admit_decision(struct csi_assisted_scene *s)
{
    int failures=0;
    memset(&s->areq, 0, sizeof(s->areq));
    s->areq.bundle_path = s->b->path;
    s->areq.expected_height = s->b->height;
    memcpy(s->areq.expected_block_hash, s->b->block_hash, 32);
    s->areq.datadir_fd = s->as_dir_fd;
    s->areq.datadir_display = s->as_dir;

    s->asev = NULL;
    s->asevr =
        consensus_state_artifact_evidence_open(s->b->path, -1, &s->asev);
    memset(&s->asin, 0, sizeof(s->asin));
    bool asin_ok = s->asevr.ok && s->asev &&
        consensus_state_artifact_evidence_manifest_copy(s->asev,
                                                        &s->asin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->asev, s->asin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->asev, s->asin.artifact_receipt_digest);
    s->asin.chain_evidence_present = true;
    s->asin.chain_bound_to_artifact = true;
    memset(s->asin.chain_evidence_digest, 0xa5, 32);
    s->asin.source_receipt_present = true;
    s->asin.source_receipt = s->b->receipt;
    s->asin.target_lane = CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    s->asin.frontier_known = true;
    memcpy(s->asin.frontier_hash, s->b->block_hash, 32);
    s->asin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->asin, &s->asdec);
    memset(&s->as_decision, 0, sizeof(s->as_decision));
    CSI_CHECK("assisted: complete bundle CAS-decides ADMIT",
              asin_ok && s->asdec.decision == CONSENSUS_PUBLICATION_ADMIT);
    s->as_decision = s->asdec;
    memcpy(s->areq.expected_artifact_receipt_digest,
           s->asdec.artifact_receipt_digest, 32);
    s->areq.publication_decision = &s->as_decision;
    if (s->asev)
        consensus_state_artifact_evidence_free(s->asev);
    return failures;
}

static int csi_assisted_refusal_cases(struct csi_assisted_scene *s)
{
    int failures=0;
    /* A compiled SHA3 checkpoint strictly BELOW the bundle height: the bundle
     * is ABOVE it (assisted's promotion anchor). The bundle's own coins do
     * NOT reproduce it (fresher, unbound content), so checkpoint-content /
     * checkpoint-rom never fire — only the assisted authority can lift
     * containment here. */
    memset(&s->as_cp, 0, sizeof(s->as_cp));
    s->as_cp.height = s->b->height - 1;
    memset(s->as_cp.block_hash, 0xc7, 32);
    s->as_cp.utxo_count = 999;
    memset(s->as_cp.sha3_hash, 0xc8, 32);
    checkpoints_set_sha3_override_for_test(&s->as_cp);
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);

    /* (i) NEGATIVE — assisted_tier NOT requested (no opt-in): an above-
     * checkpoint bundle with no sovereign authority stays CONTAINED. */
    s->areq.assisted_tier = false;
    CSI_CHECK("assisted: opt-in OFF stays CONTAINED (nothing written)",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->as_ares) &&
              !s->as_ares.activated &&
              s->as_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              coins_kv_count(s->pdb) == 1);

    /* (ii) NEGATIVE — assisted_tier requested but the shielded tip is not
     * bound to a validated-header root: never activate on an unverifiable
     * root. CONTAINED. */
    s->areq.assisted_tier = true;
    s->areq.assisted_sapling_root_from_validated_header = false;
    memset(s->areq.assisted_sapling_root, 0, 32);
    CSI_CHECK("assisted: no validated-header sapling root stays CONTAINED",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->as_ares) &&
              !s->as_ares.activated &&
              s->as_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              coins_kv_count(s->pdb) == 1);
    return failures;
}

static int csi_assisted_activation_cases(struct csi_assisted_scene *s)
{
    int failures=0;
    /* (iii) POSITIVE — assisted_tier + the bundle-height header Sapling root:
     * ACTIVATE via the assisted authority, naming it. */
    s->areq.assisted_sapling_root_from_validated_header = true;
    memcpy(s->areq.assisted_sapling_root,
           s->b->frontier_root[ANCHOR_POOL_SAPLING], 32);
    CSI_CHECK("assisted: above-checkpoint bundle + header root activates",
              consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                        &s->as_ares) &&
              s->as_ares.activated &&
              s->as_ares.status == CONSENSUS_INSTALL_ACTIVATED &&
              s->as_ares.height == s->b->height && s->as_ares.utxo_count == 2 &&
              s->as_ares.anchor_count == 2 && s->as_ares.nullifier_count == 2 &&
              s->as_ares.hstar == s->b->height &&
              s->as_ares.coins_applied_height == s->b->height + 1 &&
              strstr(s->as_ares.reason, "authority=assisted") != NULL);
    CSI_CHECK("assisted: installed state matches the bundle (COMPLETE "
              "cursor-0 history — the wedge-immune atomic path)",
              active_is(s->pdb, s->b));
    CSI_CHECK("assisted: install stamped assisted",
              csi_stamp_is(s->pdb, CONSENSUS_INSTALL_STAMP_ASSISTED,
                           s->b->height, NULL));
    return failures;
}

static int csi_assisted_tier_and_seam_cases(struct csi_assisted_scene *s)
{
    int failures=0;
    /* Tier boundary: migration-complete SET, self_folded ABSENT. */
    CSI_CHECK("assisted: migration-complete marker SET (operational tier)",
              hs_meta_present(s->pdb, COINS_KV_MIGRATION_COMPLETE_KEY));
    CSI_CHECK("assisted: self_folded marker WITHHELD (not sovereign)",
              hs_meta_absent(s->pdb, COINS_KV_SELF_FOLDED_KEY) &&
              !coins_kv_contains_refold_marker(s->pdb));
    char sd_reason[128];
    CSI_CHECK("assisted: coins_kv_tip_is_self_derived is FALSE (borrowed)",
              !coins_kv_tip_is_self_derived(s->pdb, s->b->height, sd_reason,
                                            sizeof(sd_reason)));

    /* Promotion seam: bundle height + the three manifest commitments. */
    int32_t seam_h = -1;
    uint8_t seam_utxo[32], seam_anchor[32], seam_nf[32];
    bool seam_found = false;
    CSI_CHECK("assisted: promotion seam recorded (height + 3 commitments)",
              consensus_state_install_read_assisted_seam(
                  s->pdb, &seam_h, seam_utxo, seam_anchor, seam_nf,
                  &seam_found) &&
              seam_found && seam_h == s->b->height &&
              memcmp(seam_utxo, s->b->utxo_root, 32) == 0 &&
              memcmp(seam_anchor, s->b->anchor_digest, 32) == 0 &&
              memcmp(seam_nf, s->b->nf_digest, 32) == 0);

    /* Wedge-immunity: the borrowed install cured the sapling gate and forced
     * the cursors, exactly like a sovereign install. */
    struct incremental_merkle_tree as_gate_tree;
    struct uint256 as_gate_root;
    int64_t as_gate_h = -1;
    sapling_tree_init(&as_gate_tree);
    CSI_CHECK("assisted: post-install sapling gate is FOUND (no wedge)",
              anchor_kv_latest_tree(s->pdb, ANCHOR_POOL_SAPLING, &as_gate_tree,
                                    &as_gate_root, &as_gate_h) ==
                  ANCHOR_KV_FOUND);
    int64_t as_applied_cursor = -1, as_tip_cursor = -1;
    CSI_CHECK("assisted: reducer cursors forced to the anchor frontier",
              candidate_query_i64(s->pdb,
                  "SELECT cursor FROM stage_cursor WHERE name='utxo_apply'",
                  &as_applied_cursor) &&
              as_applied_cursor == s->b->height + 1 &&
              candidate_query_i64(s->pdb,
                  "SELECT cursor FROM stage_cursor WHERE name='tip_finalize'",
                  &as_tip_cursor) && as_tip_cursor == s->b->height);

    if (s->as_ares.prior_generation_path[0])
        (void)unlink(s->as_ares.prior_generation_path);
    checkpoints_reset_sha3_override_for_test();
    reducer_frontier_test_set_compiled_anchor(-1);
    if (s->as_dir_fd >= 0)
        (void)close(s->as_dir_fd);
    progress_store_close();
    test_cleanup_tmpdir(s->as_dir);
    return failures;
}

    /* ── ASSISTED ABOVE-checkpoint ACTIVATE authority (the RELEASE_ASSISTED
     *    tier, full-install integration) ───────────────────────────────────
     * A FRESHEST bundle strictly ABOVE the compiled checkpoint installs through
     * the SAME atomic, wedge-immune cutover — but stamps ONLY the operational
     * migration-complete marker and records the promotion seam; self_folded
     * (sovereign) is WITHHELD, so sync_trust_derive → RELEASE_ASSISTED_READY.
     * Proves: authority=assisted activates; migration set + self_folded ABSENT;
     * coins_kv_tip_is_self_derived false; the seam records the bundle height +
     * the three manifest commitments; wedge-immunity (post-install sapling gate
     * FOUND, cursors forced); and the assisted opt-in gates it. */
static int csi_assisted_cases(struct csi_fixture *b, const char *dir)
{
    int failures=0;
    struct csi_assisted_scene scene;
    struct csi_assisted_scene *s = &scene;
    s->b = b;
    s->dir = dir;
    failures += csi_assisted_open_and_seed(s);
    failures += csi_assisted_admit_decision(s);
    failures += csi_assisted_refusal_cases(s);
    failures += csi_assisted_activation_cases(s);
    failures += csi_assisted_tier_and_seam_cases(s);
    return failures;
}

struct csi_checkpoint_rom_scene {
    struct csi_fixture *b;
    const char *dir;
    char rom_dir[320];
    sqlite3 *pdb;
    int rom_dir_fd;
    struct consensus_state_activate_request areq;
    struct consensus_state_artifact_evidence *rev;
    struct zcl_result revr;
    struct consensus_state_publication_cas_inputs rin;
    struct consensus_state_publication_decision_record rdec;
    struct consensus_state_publication_decision_record rom_decision;
    struct consensus_state_activate_result rom_ares;
    struct rom_state_checkpoint rom;
};

static int csi_checkpoint_rom_open_and_seed(struct csi_checkpoint_rom_scene *s)
{
    int failures=0;
    s->b->anchors[0].height = s->b->height;
    s->b->anchors[1].height = s->b->height;
    snprintf(s->rom_dir, sizeof(s->rom_dir), "%s/ckpt-rom", s->dir);
    CSI_CHECK("checkpoint-rom: datadir", mkdir(s->rom_dir, 0700) == 0);
    CSI_CHECK("checkpoint-rom: live progress store opens",
              progress_store_open(s->rom_dir));
    s->pdb = progress_store_db();
    s->rom_dir_fd = open(s->rom_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    reducer_frontier_test_set_compiled_anchor(0);

    uint8_t borrowed_txid[32];
    memset(borrowed_txid, 0x5a, sizeof(borrowed_txid));
    const uint8_t borrowed_script[] = {0x51};
    CSI_CHECK("checkpoint-rom: wedged store seeds (borrowed coin, empty "
              "anchors, positive activation cursor)",
              s->pdb && coins_kv_ensure_schema(s->pdb) &&
              progress_meta_table_ensure(s->pdb) &&
              anchor_kv_ensure_schema(s->pdb) &&
              nullifier_kv_ensure_schema(s->pdb) &&
              anchor_kv_initialize_history(s->pdb, s->b->height) &&
              nullifier_kv_initialize_history(s->pdb, s->b->height) &&
              coins_kv_add(s->pdb, borrowed_txid, 0, 4242, s->b->height, false,
                           borrowed_script, sizeof(borrowed_script)) &&
              hs_seed_current_frontier(s->pdb, s->b->height, s->b->block_hash));

    CSI_CHECK("checkpoint-rom: valid complete bundle writes",
              write_bundle(s->b, CSI_VALID));
    return failures;
}

static int csi_checkpoint_rom_admit_decision(struct csi_checkpoint_rom_scene *s)
{
    int failures=0;
    /* Build the ADMIT decision + exact receipt binding activate requires,
     * exactly as the boot adapter would. */
    memset(&s->areq, 0, sizeof(s->areq));
    s->areq.bundle_path = s->b->path;
    s->areq.expected_height = s->b->height;
    memcpy(s->areq.expected_block_hash, s->b->block_hash, 32);
    s->areq.datadir_fd = s->rom_dir_fd;
    s->areq.datadir_display = s->rom_dir;

    s->rev = NULL;
    s->revr =
        consensus_state_artifact_evidence_open(s->b->path, -1, &s->rev);
    memset(&s->rin, 0, sizeof(s->rin));
    bool rin_ok = s->revr.ok && s->rev &&
        consensus_state_artifact_evidence_manifest_copy(s->rev, &s->rin.manifest) &&
        consensus_state_artifact_evidence_digest(
            s->rev, s->rin.artifact_logical_digest) &&
        consensus_state_artifact_evidence_receipt_digest(
            s->rev, s->rin.artifact_receipt_digest);
    s->rin.chain_evidence_present = true;
    s->rin.chain_bound_to_artifact = true;
    memset(s->rin.chain_evidence_digest, 0xa5, 32);
    s->rin.source_receipt_present = true;
    s->rin.source_receipt = s->b->receipt;
    s->rin.target_lane = CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    s->rin.frontier_known = true;
    memcpy(s->rin.frontier_hash, s->b->block_hash, 32);
    s->rin.frontier_height = s->b->height;
    consensus_state_publication_cas_decide(&s->rin, &s->rdec);
    memset(&s->rom_decision, 0, sizeof(s->rom_decision));
    CSI_CHECK("checkpoint-rom: complete bundle CAS-decides ADMIT",
              rin_ok && s->rdec.decision == CONSENSUS_PUBLICATION_ADMIT);
    s->rom_decision = s->rdec;
    memcpy(s->areq.expected_artifact_receipt_digest,
           s->rdec.artifact_receipt_digest, 32);
    s->areq.publication_decision = &s->rom_decision;
    if (s->rev)
        consensus_state_artifact_evidence_free(s->rev);
    return failures;
}

static int csi_checkpoint_rom_unmatched_keystone_cases(
    struct csi_checkpoint_rom_scene *s)
{
    int failures=0;
    /* CHECKPOINT_ROM is header-independent: no validated-header Sapling root,
     * no SHA3 override, and the ZCL_TESTING replay hook is OFF — the compiled
     * keystone is the ONLY authority that can lift containment here. */
    consensus_state_snapshot_install_activate_test_set_independent_authority(
        false);

    /* (i) NEGATIVE — with NO matching keystone at the bundle height (the
     * compiled production keystone is inert at this small fixture height),
     * the ADMIT-worthy bundle resolves NO ignition authority and stays
     * VERIFIED_CONTAINED, writing nothing. This is precisely the fail-closed
     * posture the ignition whitelist enforces for an unmatched bundle. */
    checkpoints_reset_rom_state_override_for_test();
    sqlite3_int64 rom_contained_changes = sqlite3_total_changes64(s->pdb);
    int rom_contained_backups = prior_generation_count(s->rom_dir);
    CSI_CHECK("checkpoint-rom: no matching keystone stays CONTAINED (nothing "
              "written)",
              !consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                         &s->rom_ares) &&
              !s->rom_ares.activated &&
              s->rom_ares.status == CONSENSUS_INSTALL_VERIFIED_CONTAINED &&
              s->rom_ares.prior_generation_path[0] == '\0' &&
              sqlite3_total_changes64(s->pdb) == rom_contained_changes &&
              prior_generation_count(s->rom_dir) == rom_contained_backups &&
              coins_kv_count(s->pdb) == 1);
    return failures;
}

static int csi_checkpoint_rom_activation_cases(
    struct csi_checkpoint_rom_scene *s)
{
    int failures=0;
    /* (ii) POSITIVE — a keystone reproducing the bundle byte-for-byte at the
     * checkpoint height lifts containment via CHECKPOINT_ROM with NO header
     * and NO receipt: the atomic install proceeds, commits, cures the wedge,
     * and names the authority. */
    rom_keystone_from_fixture(s->b, &s->rom);
    checkpoints_set_rom_state_override_for_test(&s->rom);
    CSI_CHECK("checkpoint-rom: full component match activates with NO "
              "receipt/header (authority=checkpoint_rom)",
              consensus_state_snapshot_install_activate(s->pdb, &s->areq,
                                                        &s->rom_ares) &&
              s->rom_ares.activated &&
              s->rom_ares.status == CONSENSUS_INSTALL_ACTIVATED &&
              s->rom_ares.height == s->b->height && s->rom_ares.utxo_count == 2 &&
              s->rom_ares.anchor_count == 2 && s->rom_ares.nullifier_count == 2 &&
              s->rom_ares.hstar == s->b->height &&
              s->rom_ares.coins_applied_height == s->b->height + 1 &&
              strstr(s->rom_ares.reason,
                     "authority=checkpoint_rom") != NULL);
    CSI_CHECK("checkpoint-rom: installed coins/anchors/nullifiers match the "
              "bundle with COMPLETE (cursor 0) history",
              active_is(s->pdb, s->b));
    if (s->rom_ares.prior_generation_path[0])
        (void)unlink(s->rom_ares.prior_generation_path);

    checkpoints_reset_rom_state_override_for_test();
    reducer_frontier_test_set_compiled_anchor(-1);
    if (s->rom_dir_fd >= 0)
        (void)close(s->rom_dir_fd);
    progress_store_close();
    test_cleanup_tmpdir(s->rom_dir);
    return failures;
}

    /* ── CHECKPOINT_ROM ACTIVATE authority (full-install integration) ───────
     * The SOVEREIGN, header-independent ignition path: a bundle whose manifest
     * reproduces EVERY component of the compiled shielded ROM state checkpoint
     * (g_rom_state_checkpoint) byte-for-byte lifts ACTIVATE containment with NO
     * peer, NO validated header, and NO independent replay receipt — bound to a
     * fingerprint baked into the binary. The resolver and admission bindings are
     * unit-tested (test_checkpoint_rom_authority, rom_keystone_binding_tests);
     * this proves the FULL atomic install end-to-end:
     *   (i)  no matching keystone at the bundle height -> the ADMIT-worthy bundle
     *        resolves NO ignition authority and stays VERIFIED_CONTAINED, writing
     *        NOTHING (the fail-closed posture for an unmatched bundle / peer tip);
     *   (ii) a keystone reproducing the bundle byte-for-byte at the checkpoint
     *        height -> the atomic install PROCEEDS, commits, and NAMES
     *        authority=checkpoint_rom. */
static int csi_checkpoint_rom_cases(struct csi_fixture *b, const char *dir)
{
    int failures=0;
    struct csi_checkpoint_rom_scene scene;
    struct csi_checkpoint_rom_scene *s = &scene;
    s->b = b;
    s->dir = dir;
    failures += csi_checkpoint_rom_open_and_seed(s);
    failures += csi_checkpoint_rom_admit_decision(s);
    failures += csi_checkpoint_rom_unmatched_keystone_cases(s);
    failures += csi_checkpoint_rom_activation_cases(s);
    return failures;
}

static bool csi_sha3_write_all(int fd, const uint8_t *buf, ssize_t n)
{
    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, (size_t)(n - off));
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        off += w;
    }
    return true;
}

static bool csi_sha3_file_dup(const char *src, const char *dst)
{
    int in = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (in < 0)
        return false;
    int out = open(dst, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) {
        close(in);
        return false;
    }
    uint8_t buf[8192];
    bool ok = true;
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0) { ok = false; break; }
        if (n == 0) break;
        if (!csi_sha3_write_all(out, buf, n)) { ok = false; break; }
    }
    if (close(in)) ok = false;
    if (close(out)) ok = false;
    return ok;
}

static int csi_sha3_capture_case(struct consensus_state_artifact_evidence *ev)
{
    int failures = 0;
    consensus_state_artifact_evidence_digest_passes_reset();
    struct consensus_state_bundle_manifest captured;
    uint8_t logical[32], file[32], receipt[32];
    bool once = consensus_state_artifact_evidence_capture_verified(
        ev, &captured, logical, file, receipt);
    uint64_t passes = consensus_state_artifact_evidence_digest_passes();
    CSI_CHECK("sha3 dedup: capture_verified uses one full-file pass",
              once && passes == 1);
    struct consensus_state_bundle_manifest copied;
    uint8_t logical2[32], file2[32], receipt2[32];
    bool fields =
        consensus_state_artifact_evidence_manifest_copy(ev, &copied) &&
        consensus_state_artifact_evidence_digest(ev, logical2) &&
        consensus_state_artifact_evidence_file_digest(ev, file2) &&
        consensus_state_artifact_evidence_receipt_digest(ev, receipt2);
    CSI_CHECK("sha3 dedup: capture matches manifest and digests",
              fields && memcmp(&captured, &copied, sizeof captured) == 0 &&
              memcmp(logical, logical2, 32) == 0 &&
              memcmp(file, file2, 32) == 0 &&
              memcmp(receipt, receipt2, 32) == 0 &&
              memcmp(logical, captured.artifact_digest, 32) == 0);
    consensus_state_artifact_evidence_digest_passes_reset();
    bool bare = consensus_state_artifact_evidence_capture_verified(
        ev, NULL, NULL, NULL, NULL);
    CSI_CHECK("sha3 dedup: null outputs still take one pass",
              bare && consensus_state_artifact_evidence_digest_passes() == 1);
    return failures;
}

static int csi_sha3_copy_case(struct consensus_state_artifact_evidence *ev,
                              const uint8_t file_digest[32], const char *dir)
{
    int failures = 0;
    char dest_path[512];
    snprintf(dest_path, sizeof dest_path, "%s/sha3-copy-dest.sqlite", dir);
    unlink(dest_path);
    int dest = open(dest_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    consensus_state_artifact_evidence_digest_passes_reset();
    bool copied = dest >= 0 &&
        consensus_state_artifact_evidence_copy_to_fd(ev, dest);
    uint64_t passes = consensus_state_artifact_evidence_digest_passes();
    if (dest >= 0) close(dest);
    CSI_CHECK("sha3 dedup: artifact copy uses one full-file pass",
              copied && passes == 1);
    struct consensus_state_artifact_evidence *dest_ev = NULL;
    uint8_t got[32];
    bool same = copied && chmod(dest_path, 0400) == 0 &&
        consensus_state_artifact_evidence_open(dest_path, -1, &dest_ev).ok &&
        consensus_state_artifact_evidence_file_digest(dest_ev, got) &&
        memcmp(got, file_digest, 32) == 0;
    consensus_state_artifact_evidence_close(&dest_ev);
    CSI_CHECK("sha3 dedup: copied bytes match source file digest", same);
    char seeded[512];
    snprintf(seeded, sizeof seeded, "%s/sha3-copy-seeded.sqlite", dir);
    unlink(seeded);
    int seeded_fd = open(seeded, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    char junk = 'x';
    bool seeded_refused = seeded_fd >= 0 && write(seeded_fd, &junk, 1) == 1 &&
        !consensus_state_artifact_evidence_copy_to_fd(ev, seeded_fd);
    if (seeded_fd >= 0) close(seeded_fd);
    CSI_CHECK("sha3 dedup: non-empty destination copy refuses", seeded_refused);
    char loose[512];
    snprintf(loose, sizeof loose, "%s/sha3-copy-loose.sqlite", dir);
    unlink(loose);
    int loose_fd = open(loose, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool loose_refused = loose_fd >= 0 && fchmod(loose_fd, 0644) == 0 &&
        !consensus_state_artifact_evidence_copy_to_fd(ev, loose_fd);
    if (loose_fd >= 0) close(loose_fd);
    CSI_CHECK("sha3 dedup: group-accessible destination copy refuses",
              loose_refused);
    unlink(dest_path);
    unlink(seeded);
    unlink(loose);
    return failures;
}

static int csi_sha3_source_tamper_case(const char *src, const char *dir)
{
    int failures = 0;
    char path[512], dest_path[512];
    snprintf(path, sizeof path, "%s/sha3-tamper-src.sqlite", dir);
    snprintf(dest_path, sizeof dest_path, "%s/sha3-tamper-dest.sqlite", dir);
    unlink(path);
    unlink(dest_path);
    bool ready = csi_sha3_file_dup(src, path) && chmod(path, 0400) == 0;
    struct consensus_state_artifact_evidence *ev = NULL;
    if (ready)
        ready = consensus_state_artifact_evidence_open(path, -1, &ev).ok && ev;
    int writer = -1;
    if (ready)
        ready = chmod(path, 0600) == 0 &&
            (writer = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)) >= 0 &&
            chmod(path, 0400) == 0;
    uint8_t original = 0;
    bool poked = ready && pread(writer, &original, 1, 0) == 1;
    uint8_t flipped = (uint8_t)(original ^ 1u);
    if (poked)
        poked = pwrite(writer, &flipped, 1, 0) == 1;
    int dest = open(dest_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool refused = poked && dest >= 0 &&
        !consensus_state_artifact_evidence_copy_to_fd(ev, dest);
    CSI_CHECK("sha3 dedup: tampered source copy refuses", refused);
    if (writer >= 0 && pwrite(writer, &original, 1, 0) == 1)
        (void)fsync(writer);
    if (writer >= 0) close(writer);
    if (dest >= 0) close(dest);
    consensus_state_artifact_evidence_close(&ev);
    unlink(path);
    unlink(dest_path);
    return failures;
}

static int csi_sha3_open_verified_case(const char *path, const char *dir)
{
    int failures = 0;
    struct consensus_state_artifact_evidence *ev = NULL;
    struct consensus_state_bundle_manifest opened_m, captured_m;
    uint8_t opened_l[32], opened_f[32], opened_r[32];
    uint8_t captured_l[32], captured_f[32], captured_r[32];
    consensus_state_artifact_evidence_digest_passes_reset();
    struct zcl_result r = consensus_state_artifact_evidence_open_verified(
        path, -1, &ev, &opened_m, opened_l, opened_f, opened_r);
    uint64_t passes = consensus_state_artifact_evidence_digest_passes();
    CSI_CHECK("sha3 dedup: open_verified uses only open's two passes",
              r.ok && ev != NULL && passes == 2);
    if (r.ok && ev) {
        bool cap = consensus_state_artifact_evidence_capture_verified(
            ev, &captured_m, captured_l, captured_f, captured_r);
        CSI_CHECK("sha3 dedup: open_verified outputs match capture_verified",
                  cap && memcmp(&opened_m, &captured_m, sizeof opened_m) == 0 &&
                  memcmp(opened_l, captured_l, 32) == 0 &&
                  memcmp(opened_f, captured_f, 32) == 0 &&
                  memcmp(opened_r, captured_r, 32) == 0);
        consensus_state_artifact_evidence_close(&ev);
    }
    char missing[512];
    snprintf(missing, sizeof missing, "%s/does-not-exist.sqlite", dir);
    memset(&opened_m, 0x5a, sizeof opened_m);
    memset(opened_l, 0x5a, 32);
    memset(opened_f, 0x5a, 32);
    memset(opened_r, 0x5a, 32);
    struct zcl_result miss = consensus_state_artifact_evidence_open_verified(
        missing, -1, &ev, &opened_m, opened_l, opened_f, opened_r);
    uint8_t zero32[32] = {0};
    CSI_CHECK("sha3 dedup: failed open_verified zeroes outputs",
              !miss.ok && ev == NULL && opened_m.height == 0 &&
              memcmp(opened_l, zero32, 32) == 0 &&
              memcmp(opened_f, zero32, 32) == 0 &&
              memcmp(opened_r, zero32, 32) == 0);
    return failures;
}

static int csi_sha3_dedup_cases(struct csi_fixture *f, const char *dir)
{
    int failures = 0;
    CSI_CHECK("sha3 dedup: bundle writes", write_bundle(f, CSI_VALID));
    failures += csi_sha3_open_verified_case(f->path, dir);
    struct consensus_state_artifact_evidence *ev = NULL;
    struct zcl_result opened =
        consensus_state_artifact_evidence_open(f->path, -1, &ev);
    CSI_CHECK("sha3 dedup: fixture admits", opened.ok && ev);
    if (!opened.ok || !ev) return failures;
    failures += csi_sha3_capture_case(ev);
    uint8_t file[32];
    bool have = consensus_state_artifact_evidence_file_digest(ev, file);
    if (have) failures += csi_sha3_copy_case(ev, file, dir);
    else CSI_CHECK("sha3 dedup: source file digest", false);
    consensus_state_artifact_evidence_close(&ev);
    failures += csi_sha3_source_tamper_case(f->path, dir);
    return failures;
}

static int test_consensus_state_snapshot_install_platform_arm(void)
{
    printf("\n=== consensus_state_snapshot_install ===\n");
    int failures=0;
    struct csi_install_scene scene;
    struct csi_install_scene *s = &scene;
    csi_make_tmpdir(s->dir, sizeof(s->dir));
    failures += boot_install_gate_alias_tests(s->dir);
    failures += boot_install_utxo_mirror_reset_tests(s->dir);
    s->db=NULL;
    CSI_CHECK("active DB opens",sqlite3_open(":memory:",&s->db)==SQLITE_OK);
    CSI_CHECK("shared bundle codec pinned SHA3 vectors",bundle_codec_kat());
    bool fixtures=fixture_init(&s->a,s->dir,"a",0x10,40,true)&&
                  fixture_init(&s->b,s->dir,"b",0x80,60,true)&&
                  fixture_init(&s->inc,s->dir,"inc",0x40,80,false);
    CSI_CHECK("fixtures build",fixtures);
    if (fixtures)
        failures += csi_sha3_dedup_cases(&s->b, s->dir);
    CSI_CHECK("generation A active canary seeds",seed_active(s->db,&s->a));
    CSI_CHECK("generation A coherent",active_is(s->db,&s->a));
    failures += csi_install_refusal_and_fault_cases(s);
    failures += csi_final_bundle_evidence_cases(s);
    failures += csi_artifact_rename_cases(s);
    failures += csi_artifact_symlink_writable_cases(s);
    failures += csi_retained_writer_receipt_cases(s);
    failures += csi_artifact_mutation_receipt_cases(s);
    failures += csi_sync_benchmark_install_case(s->db, &s->a, &s->b);
    failures += csi_candidate_cases(s);
    failures += csi_unchanged_frontier_incomplete_cases(s);
    failures += csi_activate_cases(&s->b, s->dir);
    failures += csi_checkpoint_content_cases(&s->b, s->dir);
    failures += csi_assisted_cases(&s->b, s->dir);
    failures += csi_checkpoint_rom_cases(&s->b, s->dir);

    failures += install_verify_receipt_tests(s->dir);
    failures += rom_keystone_binding_tests(s->dir);
    failures += rom_rung_binding_tests(s->dir);
    failures += rom_rung_activate_tests(s->dir);

    fixture_free(&s->a); fixture_free(&s->b); fixture_free(&s->inc);
    if (s->db)
        sqlite3_close(s->db);
    test_cleanup_tmpdir(s->dir);
    printf("=== consensus_state_snapshot_install: %d failure(s) ===\n",failures);
    return failures;
}
#else  /* _WIN32 */
/* Install-proof fixture is written on the POSIX fstatat/openat/renameat surface; no Windows analogue for the fixture. Skipped loudly rather than faked. */
static int test_consensus_state_snapshot_install_platform_arm(void)
{
    printf("consensus_state_snapshot_install: SKIP (Windows): install-proof fixture is written on the posix fstatat/openat/renameat surface; no windows analogue for the fixture.\n");
    return 0;
}
#endif

#if !defined(_WIN32)
void validate_headers_ensure_set_validator_for_test(vh_validator_fn fn, void *user);

/* This fixture builds synthetic chain evidence using the existing header
 * validator test hook; it exercises the real startup slots and guarded API. */
static bool csi_guarded_header_pass(const struct block_index *bi,
    const char *datadir, char *reason, size_t cap, void *user)
{
    (void)bi; (void)datadir; (void)reason; (void)cap; (void)user; return true;
}

static bool csi_guarded_chain(struct main_state *main, const struct csi_fixture *f)
{
    struct block_index *prev = NULL;
    for (int i = 0; i <= f->height; ++i) {
        struct uint256 hash = {0};
        hash.data[0] = (uint8_t)i; hash.data[1] = (uint8_t)(i >> 8); hash.data[31] = 0xd1;
        if (i == f->height) memcpy(hash.data, f->block_hash, 32);
        struct block_index *bi = chainstate_insert_block_index((struct chainstate *)main, &hash);
        if (!bi) return false;
        bi->nHeight = i; bi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        bi->nChainWork.pn[0] = (uint32_t)i + 1; bi->pprev = prev;
        if (i == f->height) memcpy(bi->hashFinalSaplingRoot.data, f->frontier_root[ANCHOR_POOL_SAPLING], 32);
        block_index_build_skip(bi);
        if (!active_chain_install_tip_slot(&main->chain_active, bi)) return false;
        prev = bi;
    }
    main->pindex_best_header = prev;
    return prev != NULL;
}

static bool csi_guarded_seed_rows(struct node_db *node, const struct csi_fixture *f)
{
    static const uint8_t zeros[32] = {0};
    static const uint8_t solution[1] = {0};
    const char *sql = "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,time,bits,nonce,solution,chain_work,status,num_tx) VALUES(?,?,?,4,?,1,0,?,?,?,3,0)";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(node->db, sql, -1, &st, NULL) != SQLITE_OK) return false;
    uint8_t prev[32] = {0}; bool ok = true;
    for (int i = 0; i <= f->height && ok; ++i) {
        uint8_t hash[32] = {0};
        hash[0] = (uint8_t)i; hash[1] = (uint8_t)(i >> 8); hash[31] = 0xd1;
        if (i == f->height) memcpy(hash, f->block_hash, 32);
        ok = sqlite3_bind_blob(st, 1, hash, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_int(st, 2, i) == SQLITE_OK &&
             sqlite3_bind_blob(st, 3, prev, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_blob(st, 4, zeros, 32, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 5, zeros, 32, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 6, solution, 1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 7, zeros, 32, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE && sqlite3_reset(st) == SQLITE_OK;
        memcpy(prev, hash, 32);
    }
    if (sqlite3_finalize(st) != SQLITE_OK) ok = false;
    uint8_t digest[32]; uint64_t count = 0;
    utxo_commitment_sha3_compute(node->db, digest, &count);
    return ok && seed_integrity_stamp_utxo_sha3(node, f->height, digest, count);
}

static bool csi_guarded_seed_service(struct node_db *node, const struct csi_fixture *f)
{
    static struct db_service service;
    static struct app_runtime_context runtime;
    db_service_init(&service);
    if (!db_service_attach(&service, node) || !db_service_start_test_worker(&service)) return false;
    runtime.db_service = &service;
    app_runtime_set_current(&runtime);
    if (app_runtime_node_db() != node || !csi_guarded_seed_rows(node, f)) return false;
    if (seed_integrity_gate_check(f->height + 1, f->block_hash, true)) return false;
    seed_integrity_gate_reset_for_testing();
    bool ok = seed_integrity_gate_check(f->height, f->block_hash, true);
    seed_integrity_gate_reset_for_testing();
    return ok;
}

static bool csi_guarded_child_setup(struct rung_act_ctx *c, const char *root,
    struct node_db **node, struct wallet_sqlite **ws, struct wallet **wallet,
    struct main_state **main, struct coins_view_cache *cache)
{
    static struct coins_view backing;
    coins_view_cache_init(cache, &backing);
    bool built = false;
    if (rung_act_setup(c, root, &built) || !built) return false;
    checkpoints_set_rom_state_rungs_override_for_test(&c->rung, 1);
    if (!boot_datadir_lock_acquire(c->rdir)) return false;
    char flip_error[256] = {0};
    if (!consensus_db_finalize_flip(c->rdir, c->pdb, flip_error, sizeof(flip_error))) return false;
    boot_wallet_cutover_test_slots(node, ws, wallet, main);
    char path[512]; snprintf(path, sizeof(path), "%s/node.db", c->rdir);
    if (!node_db_open(*node, path) || !wallet_sqlite_open_r(*ws, (*node)->db).ok ||
        !csi_guarded_seed_service(*node, &c->kb)) return false;
    wallet_init(*wallet); main_state_init(*main);
    if (!csi_guarded_chain(*main, &c->kb)) return false;
    csr_init(csr_instance(), &(*main)->map_block_index, &(*main)->chain_active,
             &(*main)->pindex_best_header, cache, *node, NULL);
    validate_headers_ensure_set_validator_for_test(csi_guarded_header_pass, NULL);
    if (!validate_headers_stage_ensure_pass_record(*main, c->kb.height)) return false;
    boot_stage_reset_for_testing();
    for (int stage = BOOT_STAGE_DATADIR_LOCKED; stage <= BOOT_STAGE_BLOCK_INDEX_LOADED; ++stage)
        boot_stage_advance_to((enum boot_stage)stage);
    return true;
}

struct csi_cutover_witness {
    struct wallet_cutover_binding binding;
    bool generation_present;
    uint64_t generation;
};

struct csi_commit_hook_context {
    const char *datadir;
    struct node_db *node;
    struct wallet_sqlite *ws;
    int signal_fd;
};

static void csi_guarded_commit_hook(void *opaque)
{
    struct csi_commit_hook_context *c = opaque;
    struct csi_cutover_witness witness = {0};
    int fd = open(c->datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool ok = fd >= 0 && !boot_consensus_bundle_marker_exists(c->datadir) &&
        wallet_sqlite_cutover_read(c->ws, &witness.binding) == WALLET_CUTOVER_PENDING &&
        consensus_state_wallet_install_classify(c->ws, c->node, fd, &witness.generation_present, &witness.generation) == WALLET_INSTALL_COMMITTED;
    if (fd >= 0) close(fd);
    if (!ok || write(c->signal_fd, &witness, sizeof(witness)) != (ssize_t)sizeof(witness)) _exit(24);
    for (;;) pause();
}

/* Runs in an isolated child so the real boot singletons and stage cannot
 * affect the harness process. No production identity check is bypassed. */
static void csi_guarded_public_child(const char *root, int signal_fd, bool before_marker)
{
    alarm(90);
    struct rung_act_ctx c; struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL;
    struct coins_view_cache cache;
    if (!csi_guarded_child_setup(&c, root, &node, &ws, &wallet, &main, &cache)) _exit(20);
    wallet->best_block_height = 10;
    zcl_mutex_lock(&wallet->cs);
    bool scan_saved = wallet_sqlite_write_scan_state(ws, wallet);
    zcl_mutex_unlock(&wallet->cs);
    bool sentinel = sqlite3_exec(node->db,
        "INSERT INTO wallet_watch_only(address_hash,address,created_at) VALUES(zeroblob(20),'fixture',1)",
        NULL, NULL, NULL) == SQLITE_OK;
    struct consensus_state_install_runtime_result out = {0};
    struct csi_commit_hook_context hook = { c.rdir, node, ws, signal_fd };
    if (before_marker) consensus_state_install_test_after_commit(csi_guarded_commit_hook, &hook);
    struct zcl_result r = boot_install_startup_bundle(
        node, main, c.kb.path, c.rdir, &out);
    if (!r.ok || !out.state_installed) {
        fprintf(stderr, "guarded public fixture: install refused: %s\n", r.message);
        _exit(21);
    }
    int dirfd = open(c.rdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct wallet_cutover_binding b; bool present = false; uint64_t generation = 0;
    struct wallet_scan_marker marker;
    bool committed = scan_saved && sentinel && dirfd >= 0 &&
        wallet_sqlite_cutover_read(ws, &b) == WALLET_CUTOVER_PENDING &&
        wallet_sqlite_read_scan_marker(ws, &marker) && marker.from == 11 &&
        consensus_state_wallet_install_classify(ws, node, dirfd, &present, &generation) == WALLET_INSTALL_COMMITTED;
    if (!committed) _exit(22);
    struct csi_cutover_witness witness = { .binding = b, .generation_present = present, .generation = generation };
    if (write(signal_fd, &witness, sizeof(witness)) != (ssize_t)sizeof(witness)) _exit(23);
    for (;;) pause();
}

static bool csi_guarded_sentinel_exists(sqlite3 *db)
{
    sqlite3_stmt *s = NULL;
    bool found = sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM wallet_watch_only WHERE hex(address)='66697874757265'", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == 1;
    if (s) sqlite3_finalize(s);
    return found;
}

static bool csi_guarded_binding_matches(const struct wallet_cutover_binding *a,
                                        const struct wallet_cutover_binding *b)
{
    return a->old_generation_present == b->old_generation_present &&
        a->old_generation == b->old_generation && a->old_height == b->old_height &&
        a->target_height == b->target_height && memcmp(a->old_hash, b->old_hash, 32) == 0 &&
        memcmp(a->target_hash, b->target_hash, 32) == 0 &&
        memcmp(a->artifact_digest, b->artifact_digest, 32) == 0;
}

static bool csi_guarded_reopen_state(const char *dir, int dirfd,
    struct node_db *node, struct wallet_sqlite *ws, const struct csi_cutover_witness *expected)
{
    bool present = false; uint64_t generation = 0; int floor = -1;
    enum wallet_install_reconcile result = consensus_state_wallet_install_classify(
        ws, node, dirfd, &present, &generation);
    struct wallet_cutover_binding actual;
    return result == WALLET_INSTALL_COMMITTED && present == expected->generation_present &&
        generation == expected->generation &&
        wallet_sqlite_cutover_read(ws, &actual) == WALLET_CUTOVER_PENDING &&
        csi_guarded_binding_matches(&actual, &expected->binding) && csi_guarded_sentinel_exists(node->db) &&
        boot_consensus_bundle_marker_exists(dir) &&
        wallet_sqlite_cutover_scan_floor(ws, &floor) == WALLET_CUTOVER_FLOOR_FOUND && floor == 11;
}

static bool csi_guarded_reopen_check(const char *root, const struct csi_cutover_witness *expected)
{
    char dir[320], path[512];
    snprintf(dir, sizeof(dir), "%s/ckpt-rung-act", root);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    if (!boot_datadir_lock_acquire(dir)) return false;
    struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL;
    boot_wallet_cutover_test_slots(&node, &ws, &wallet, &main);
    if (!node_db_open(node, path) || !wallet_sqlite_open_r(ws, node->db).ok) return false;
    wallet_init(wallet);
    boot_stage_reset_for_testing();
    for (int stage = BOOT_STAGE_DATADIR_LOCKED; stage <= BOOT_STAGE_WALLET_LOADED; ++stage)
        boot_stage_advance_to((enum boot_stage)stage);
    bool pending = false;
    if (!boot_wallet_cutover_preflight_test(dir, &pending) || !pending ||
        boot_wallet_allows_coin_repair() ||
        wallet_readiness_get(wallet).state != WALLET_READINESS_PENDING) return false;
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool ok = csi_guarded_reopen_state(dir, dirfd, node, ws, expected);
    if (dirfd >= 0) close(dirfd);
    progress_store_close(); wallet_sqlite_close(ws); node_db_close(node);
    boot_datadir_lock_release();
    return ok;
}

static bool csi_guarded_restart_in_child(const char *root, bool signalled, const struct csi_cutover_witness *expected)
{
    pid_t reopened = signalled ? fork() : -1;
    if (reopened == 0) _exit(csi_guarded_reopen_check(root, expected) ? 0 : 1);
    int status = 0;
    return reopened > 0 && waitpid(reopened, &status, 0) == reopened &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int csi_guarded_public_kill_restart(bool before_marker)
{
    int failures = 0; char root[256];
    test_make_tmpdir(root, sizeof(root), "wallet_cutover_guarded", before_marker ? "before-marker" : "after-return");
    int pipefd[2];
    if (pipe(pipefd) != 0) return 1;
    pid_t child = fork();
    if (child == 0) { close(pipefd[0]); csi_guarded_public_child(root, pipefd[1], before_marker); }
    close(pipefd[1]);
    struct pollfd p = {.fd = pipefd[0], .events = POLLIN};
    struct csi_cutover_witness witness = {0};
    bool signalled = child > 0 && poll(&p, 1, 90000) == 1 &&
        read(pipefd[0], &witness, sizeof(witness)) == (ssize_t)sizeof(witness);
    close(pipefd[0]);
    if (signalled) (void)kill(child, SIGKILL);
    int status = 0;
    if (child > 0) (void)waitpid(child, &status, 0);
    CSI_CHECK(before_marker ? "guarded commit pauses before marker" : "guarded install returns before kill", signalled && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    bool recovered = csi_guarded_restart_in_child(root, signalled, &witness);
    CSI_CHECK(before_marker ? "missing marker recovered with wallet preserved" :
              "completed install and wallet survive fresh restart",
              recovered);
    test_rm_rf_recursive(root);
    return failures;
}

static void csi_cutover_missing_authority(const char *root, struct node_db *node,
                                          struct wallet_sqlite *ws, struct wallet *wallet)
{
    bool pending = false;
    if (sqlite3_exec(node->db, "DELETE FROM node_state WHERE key='wallet_cutover_binding'",
                     NULL, NULL, NULL) != SQLITE_OK) _exit(14);
    struct wallet_cutover_binding binding = {.old_height = -1, .target_height = 1};
    wallet->scan_retry.pending = true;
    snprintf(wallet->scan_retry.blocker, sizeof(wallet->scan_retry.blocker), "pending");
    if (!wallet_sqlite_cutover_prepare(ws, wallet, &binding)) _exit(15);
    if (boot_wallet_cutover_preflight_test(root, &pending) || progress_store_db() ||
        wallet_readiness_get(wallet).state != WALLET_READINESS_UNKNOWN) _exit(16);
    char consensus[512]; snprintf(consensus, sizeof(consensus), "%s/consensus.db", root);
    if (access(consensus, F_OK) == 0 || errno != ENOENT) _exit(17);
}

static bool csi_cutover_absence_preserves_readiness(const char *root,
    struct wallet *wallet, bool *pending)
{
    return boot_wallet_cutover_preflight_test(root, pending) && !*pending &&
        !progress_store_db() && boot_wallet_allows_coin_repair() &&
        wallet_readiness_get(wallet).state == WALLET_READINESS_UNKNOWN;
}

static void csi_cutover_absent_child(const char *root)
{
    struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL;
    boot_wallet_cutover_test_slots(&node, &ws, &wallet, &main);
    if (boot_wallet_allows_coin_repair()) _exit(18);
    char path[512]; snprintf(path, sizeof(path), "%s/node.db", root);
    if (!boot_datadir_lock_acquire(root) || !node_db_open(node, path) ||
        !wallet_sqlite_open_r(ws, node->db).ok) _exit(10);
    wallet_init(wallet);
    boot_stage_reset_for_testing();
    for (int stage = BOOT_STAGE_DATADIR_LOCKED; stage <= BOOT_STAGE_WALLET_LOADED; ++stage)
        boot_stage_advance_to((enum boot_stage)stage);
    bool pending = true;
    if (!csi_cutover_absence_preserves_readiness(root, wallet, &pending)) _exit(11);
    if (sqlite3_exec(node->db, "INSERT INTO node_state(key,value) VALUES('wallet_cutover_binding',x'00')",
                     NULL, NULL, NULL) != SQLITE_OK) _exit(12);
    if (boot_wallet_cutover_preflight_test(root, &pending) || progress_store_db() ||
        boot_wallet_allows_coin_repair() ||
        wallet_readiness_get(wallet).state != WALLET_READINESS_UNKNOWN) _exit(13);
    csi_cutover_missing_authority(root, node, ws, wallet);
    _exit(0);
}

static int csi_cutover_absent_and_malformed(void)
{
    int failures = 0; char root[256];
    test_make_tmpdir(root, sizeof(root), "wallet_cutover_preflight", "absent");
    pid_t child = fork();
    if (child == 0) csi_cutover_absent_child(root);
    int status = 0;
    CSI_CHECK("ordinary absent and malformed preflight preserve readiness and authority",
        child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
    test_rm_rf_recursive(root);
    return failures;
}

static bool csi_early_recovery_context(struct node_db *node, struct wallet_sqlite *ws,
                                       struct wallet *wallet, struct main_state *main)
{
    return boot_wallet_cutover_recovery_context_matches(node, ws) &&
        !boot_wallet_cutover_recovery_context_matches(NULL, ws) &&
        !boot_wallet_cutover_recovery_context_matches(node, NULL) &&
        !boot_wallet_cutover_startup_context_matches(node, ws, wallet, main);
}

static void guarded_startup_context_child(void)
{
        struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
        struct wallet *wallet = NULL; struct main_state *main = NULL;
        boot_wallet_cutover_test_slots(&node, &ws, &wallet, &main);
        boot_stage_reset_for_testing();
        if (boot_wallet_cutover_startup_context_matches(node, ws, wallet, main)) _exit(10);
        for (int stage = BOOT_STAGE_DATADIR_LOCKED; stage <= BOOT_STAGE_WALLET_LOADED; ++stage)
            boot_stage_advance_to((enum boot_stage)stage);
        if (!csi_early_recovery_context(node, ws, wallet, main)) _exit(15);
        boot_stage_advance_to(BOOT_STAGE_BLOCK_INDEX_LOADED);
        if (!boot_wallet_cutover_startup_context_matches(node, ws, wallet, main) ||
            boot_wallet_cutover_startup_context_matches(NULL, ws, wallet, main) ||
            boot_wallet_cutover_startup_context_matches(node, NULL, wallet, main) ||
            boot_wallet_cutover_startup_context_matches(node, ws, NULL, main) ||
            boot_wallet_cutover_startup_context_matches(node, ws, wallet, NULL)) _exit(11);
        struct consensus_state_install_runtime_result out;
        struct zcl_result wrong = consensus_state_install_from_bundle_guarded(
            node, NULL, "unused", "unused", ws, wallet, &out);
        if (wrong.ok || !strstr(out.reason, "startup context")) _exit(12);
        struct zcl_result genuine = consensus_state_install_from_bundle_guarded(
            node, main, "", "", ws, wallet, &out);
        if (genuine.ok || !strstr(out.reason, "empty bundle path")) _exit(13);
        boot_stage_advance_to(BOOT_STAGE_CHAIN_TIP_RESOLVED);
        if (boot_wallet_cutover_startup_context_matches(node, ws, wallet, main)) _exit(14);
        _exit(0);
}

static int guarded_startup_context_test(void)
{
    int failures = 0;
    pid_t child = fork();
    if (child == 0) guarded_startup_context_child();
    int status = 0;
    CSI_CHECK("wallet guarded entry requires exact boot context and stage",
              child > 0 && waitpid(child, &status, 0) == child &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return failures;
}

/* Crash after the durable wallet fence, before the consensus transaction. */
struct csi_old_witness { struct wallet_cutover_binding binding; uint8_t fingerprint[32]; };
struct csi_old_hook { struct wallet_sqlite *ws; int fd; uint8_t fingerprint[32]; };
static bool csi_old_wallet_fingerprint(sqlite3 *db, uint8_t out[32])
{
    const char *queries[] = {"SELECT * FROM wallet_seed ORDER BY rowid", "SELECT * FROM wallet_sapling_keys ORDER BY rowid", "SELECT * FROM wallet_sapling_notes ORDER BY rowid", "SELECT * FROM wallet_transactions ORDER BY rowid"};
    struct sha3_256_ctx h; sha3_256_init(&h);
    for (size_t i = 0; i < sizeof(queries)/sizeof(queries[0]); ++i) {
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(db, queries[i], -1, &s, NULL) != SQLITE_OK) return false;
        sha3_256_write(&h, (const uint8_t *)queries[i], strlen(queries[i]) + 1);
        int rc;
        while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
            for (int c = 0; c < sqlite3_column_count(s); ++c) {
                int type = sqlite3_column_type(s,c), len = sqlite3_column_bytes(s,c);
                const void *p = sqlite3_column_blob(s,c);
                sha3_256_write(&h, (const uint8_t *)&type, sizeof(type));
                sha3_256_write(&h, (const uint8_t *)&len, sizeof(len));
                if (len && p) sha3_256_write(&h, p, (size_t)len);
                if (len && !p) { sqlite3_finalize(s); return false; }
            }
        }
        bool ok = rc == SQLITE_DONE && sqlite3_finalize(s) == SQLITE_OK;
        if (!ok) return false;
    }
    sha3_256_finalize(&h, out); return true;
}
static void csi_old_fence_hook(void *opaque)
{
    struct csi_old_hook *ctx = opaque;
    struct csi_old_witness w = {0};
    if (wallet_sqlite_cutover_read(ctx->ws, &w.binding) != WALLET_CUTOVER_PENDING ||
        !csi_old_wallet_fingerprint(ctx->ws->db, w.fingerprint) ||
        memcmp(w.fingerprint, ctx->fingerprint, 32) ||
        write(ctx->fd, &w, sizeof(w)) != (ssize_t)sizeof(w)) _exit(40);
    for (;;) pause();
}
static void csi_old_first_child(const char *root, int fd)
{
    alarm(90);
    struct rung_act_ctx c; struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL; struct coins_view_cache cache;
    if (!csi_guarded_child_setup(&c, root, &node, &ws, &wallet, &main, &cache)) _exit(41);
    wallet_lock_reset_for_test();
    if (!wallet_lock_unlock(NULL, NULL, "fixture-only-pass").ok) _exit(42);
    uint8_t seed[32]; memset(seed, 0x31, sizeof(seed));
    struct sapling_key_entry key = {0};
    memset(key.ivk, 0x91, sizeof(key.ivk)); memset(&key.xsk, 0x92, sizeof(key.xsk));
    memset(&key.xfvk, 0x93, sizeof(key.xfvk)); key.used = true;
    if (!wallet_sqlite_write_sapling_seed(ws, seed) || !wallet_sqlite_write_sapling_key(ws, 0, &key)) _exit(43);
    wallet_lock_reset_for_test();
    const char *rows = "INSERT INTO wallet_transactions(txid,raw_tx,time_received) VALUES(zeroblob(32),x'22',1);"
        "INSERT INTO wallet_sapling_notes(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,nullifier) VALUES(zeroblob(32),0,1,x'01',x'02',x'03',x'04',x'05',x'06')";
    if (sqlite3_exec(node->db, rows, NULL, NULL, NULL) != SQLITE_OK) _exit(46);
    struct csi_old_hook hook = {.ws = ws, .fd = fd};
    if (!csi_old_wallet_fingerprint(node->db, hook.fingerprint)) _exit(44);
    consensus_state_install_test_after_wallet_fence(csi_old_fence_hook, &hook);
    struct consensus_state_install_runtime_result out = {0};
    struct zcl_result abandoned = boot_install_startup_bundle(node, main, c.kb.path, c.rdir, &out);
    (void)abandoned;
    _exit(45);
}
static bool csi_old_still_fenced(struct wallet_sqlite *ws, const struct csi_old_witness *w)
{
    uint8_t fingerprint[32]; struct wallet_cutover_binding actual;
    return wallet_sqlite_cutover_read(ws, &actual) == WALLET_CUTOVER_PENDING &&
        wallet_cutover_binding_equal(&actual, &w->binding) &&
        csi_old_wallet_fingerprint(ws->db, fingerprint) && !memcmp(fingerprint, w->fingerprint, 32);
}
static int csi_old_deny_read(void *ctx, int action, const char *table,
                             const char *column, const char *database, const char *trigger)
{
    (void)ctx; (void)column; (void)database; (void)trigger;
    return action == SQLITE_READ && table && !strcmp(table, "node_state") ? SQLITE_DENY : SQLITE_OK;
}
static bool csi_old_binding_refusals(struct node_db *node, struct main_state *main,
    struct wallet_sqlite *ws, struct wallet *wallet, const struct csi_old_witness *w,
    const char *dir, const char *path)
{
    struct consensus_state_install_runtime_result out = {0};
    struct wallet_cutover_binding bad = w->binding;
    const size_t offsets[] = {0, 1, 2, 3};
    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        bad = w->binding;
        if (i == 0) bad.artifact_digest[0] ^= 1;
        if (i == 1) bad.target_hash[0] ^= 1;
        if (i == 2) bad.old_hash[0] ^= 1;
        if (i == 3) ++bad.old_generation;
        struct zcl_result r = consensus_state_install_from_bundle_old_retry(node, main, path, dir, ws, wallet, &bad, &out);
        if (r.ok || !csi_old_still_fenced(ws, w)) return false;
    }
    return true;
}
static bool csi_old_negative_cases(struct node_db *node, struct main_state *main,
    struct wallet_sqlite *ws, struct wallet *wallet, const struct csi_old_witness *w,
    const char *root, const char *dir, const char *path)
{
    struct consensus_state_install_runtime_result out = {0};
    if (!csi_old_binding_refusals(node, main, ws, wallet, w, dir, path)) return false;
    char missing[512];
    int n = snprintf(missing, sizeof(missing), "%s/absent.bundle", root);
    if (n < 0 || (size_t)n >= sizeof(missing)) return false;
    struct zcl_result r = consensus_state_install_from_bundle_old_retry(node, main, missing, dir, ws, wallet, &w->binding, &out);
    if (r.ok || !csi_old_still_fenced(ws, w)) return false;
    struct csi_fixture other;
    if (!fixture_init(&other, root, "old-other", 0x52, 140, true) || !write_bundle(&other, CSI_VALID)) return false;
    r = consensus_state_install_from_bundle_old_retry(node, main, other.path, dir, ws, wallet, &w->binding, &out);
    bool ok = !r.ok && csi_old_still_fenced(ws, w);
    fixture_free(&other);
    if (!ok || sqlite3_set_authorizer(ws->db, csi_old_deny_read, NULL) != SQLITE_OK) return false;
    r = consensus_state_install_from_bundle_old_retry(node, main, path, dir, ws, wallet, &w->binding, &out);
    if (sqlite3_set_authorizer(ws->db, NULL, NULL) != SQLITE_OK) return false;
    return !r.ok && csi_old_still_fenced(ws, w);
}

/* This uses the real preflight against the durable OLD crash fixture. */
static bool csi_old_preflight(struct node_db *node, struct wallet_sqlite *ws,
    struct wallet *wallet, struct main_state *main, const char *dir,
    const struct csi_old_witness *w)
{
    progress_store_close();
    struct boot_cutover_env env = {.node = node, .wallet_db = ws,
                                    .wallet = wallet, .state = main};
    enum boot_cutover_preflight_kind kind = BOOT_CUTOVER_NONE;
    struct wallet_cutover_binding actual;
    bool ok = boot_cutover_preflight_classify(&env, dir, &kind, &actual) &&
        kind == BOOT_CUTOVER_OLD_RETRY && wallet_cutover_binding_equal(&actual, &w->binding) &&
        csi_old_still_fenced(ws, w);
    return ok && progress_store_db();
}

static bool csi_old_resume_check(struct node_db *node, struct main_state *main,
    struct wallet_sqlite *ws, struct wallet *wallet, const struct csi_old_witness *w,
    const char *root, const char *dir, const char *path, int dirfd, bool ok)
{
    struct consensus_state_install_runtime_result out = {0};
    struct wallet_cutover_binding actual;
    ok = ok && csi_old_negative_cases(node, main, ws, wallet, w, root, dir, path);
    struct zcl_result r = consensus_state_install_from_bundle_old_retry(node, main, path, dir, ws, wallet, &w->binding, &out);
    bool present = false; uint64_t generation = 0; uint8_t fingerprint[32];
    ok = ok && r.ok && out.state_installed && wallet_sqlite_cutover_read(ws, &actual) == WALLET_CUTOVER_PENDING &&
        wallet_cutover_binding_equal(&actual, &w->binding) &&
        consensus_state_wallet_install_classify(ws, node, dirfd, &present, &generation) == WALLET_INSTALL_COMMITTED &&
        csi_old_wallet_fingerprint(node->db, fingerprint) && !memcmp(fingerprint, w->fingerprint, 32);
    return ok;
}
static bool csi_old_resume_precheck(struct node_db *node, struct wallet_sqlite *ws,
    struct wallet *wallet, const struct csi_old_witness *w, int dirfd)
{
    bool present = false; uint64_t generation = 0; uint8_t fingerprint[32];
    return dirfd >= 0 && consensus_state_wallet_install_classify(ws, node, dirfd,
        &present, &generation) == WALLET_INSTALL_OLD &&
        wallet_readiness_initialize(wallet, WALLET_READINESS_PENDING, present, generation) &&
        csi_old_wallet_fingerprint(node->db, fingerprint) && !memcmp(fingerprint, w->fingerprint, 32);
}
/* Post-install restart handoff: a fence that is not yet committed (OLD) never
 * hands off and stays for the fail-closed readiness check; a committed fence
 * hands off only when this boot installed, arming exactly its binding. */
static bool csi_old_install_handoff(struct node_db *node, struct wallet_sqlite *ws,
    const char *dir, const struct csi_old_witness *w, bool committed)
{
    struct boot_cutover_env env = {.node = node, .wallet_db = ws};
    struct wallet_cutover_binding armed;
    if (boot_old_cutover_restart_pending()) return false;
    if (!committed)
        return !boot_cutover_installed_restart(&env, dir, true, &armed) &&
            !boot_old_cutover_restart_pending() && csi_old_still_fenced(ws, w);
    bool skipped = !boot_cutover_installed_restart(&env, dir, false, &armed) &&
        !boot_old_cutover_restart_pending();
    bool handed = skipped && boot_cutover_installed_restart(&env, dir, true, &armed) &&
        boot_old_cutover_restart_pending();
    return handed && wallet_cutover_binding_equal(&armed, &w->binding) &&
        csi_old_still_fenced(ws, w);
}
static bool csi_old_resume_with_handoff(struct node_db *node, struct main_state *main,
    struct wallet_sqlite *ws, struct wallet *wallet, const struct csi_old_witness *w,
    const char *root, const char *dir, const char *path, int dirfd)
{
    bool ok = csi_old_resume_precheck(node, ws, wallet, w, dirfd) &&
        csi_old_install_handoff(node, ws, dir, w, false);
    ok = csi_old_resume_check(node, main, ws, wallet, w, root, dir, path, dirfd, ok);
    return ok && csi_old_install_handoff(node, ws, dir, w, true);
}
static void csi_old_advance_stages(int first, int last)
{
    for (int stage = first; stage <= last; ++stage)
        boot_stage_advance_to((enum boot_stage)stage);
}

static bool csi_old_reopen(const char *root, const struct csi_old_witness *w)
{
    struct csi_fixture f;
    if (!fixture_init(&f, root, "rungact", 0x48, 140, true)) return false;
    f.anchors[0].height = f.height; f.anchors[1].height = f.height;
    struct rom_state_checkpoint keystone; struct rom_state_rung rung;
    memset(&rung, 0, sizeof(rung)); rom_keystone_from_fixture(&f, &keystone);
    keystone.height = f.height - 50; rom_keystone_from_fixture(&f, &rung.cp); rung.chainwork[31] = 5;
    checkpoints_set_rom_state_override_for_test(&keystone);
    checkpoints_set_rom_state_rungs_override_for_test(&rung, 1);
    char dir[320], nodepath[512];
    snprintf(dir, sizeof(dir), "%s/ckpt-rung-act", root);
    snprintf(nodepath, sizeof(nodepath), "%s/node.db", dir);
    struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL;
    boot_wallet_cutover_test_slots(&node, &ws, &wallet, &main);
    if (!boot_datadir_lock_acquire(dir) || !progress_store_open_existing(dir) ||
        !node_db_open(node, nodepath) || !wallet_sqlite_open_r(ws, node->db).ok) return false;
    wallet_init(wallet); main_state_init(main);
    boot_stage_reset_for_testing();
    csi_old_advance_stages(BOOT_STAGE_DATADIR_LOCKED, BOOT_STAGE_WALLET_LOADED);
    if (!csi_old_preflight(node, ws, wallet, main, dir, w)) return false;
    static struct db_service svc; static struct app_runtime_context runtime;
    db_service_init(&svc);
    if (!db_service_attach(&svc, node) || !db_service_start_test_worker(&svc) ||
        !csi_guarded_chain(main, &f)) return false;
    runtime.db_service = &svc; app_runtime_set_current(&runtime);
    static struct coins_view backing; static struct coins_view_cache cache;
    coins_view_cache_init(&cache, &backing);
    csr_init(csr_instance(), &main->map_block_index, &main->chain_active,
             &main->pindex_best_header, &cache, node, NULL);
    validate_headers_ensure_set_validator_for_test(csi_guarded_header_pass, NULL);
    csi_old_advance_stages(BOOT_STAGE_WALLET_LOADED + 1, BOOT_STAGE_BLOCK_INDEX_LOADED);
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool ok = csi_old_resume_with_handoff(node, main, ws, wallet, w, root, dir, f.path, dirfd);
    if (dirfd >= 0) close(dirfd);
    db_service_stop(&svc);
    app_runtime_set_current(NULL);
    struct wallet_cutover_binding wrong = w->binding;
    wrong.target_hash[0] ^= 1;
    boot_old_cutover_test_arm(&wrong, dir);
    ok = ok && !boot_old_cutover_restart_cleanup() && csi_old_still_fenced(ws, w);
    boot_old_cutover_test_arm(&w->binding, dir);
    return ok && boot_old_cutover_restart_cleanup();
}

static bool csi_old_stop_stage_checks(const char *dir, struct node_db *node,
    struct wallet_sqlite *ws, const struct csi_old_witness *w)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    bool present = false; uint64_t generation = 0;
    boot_pending_stop_test_arm(&w->binding, dir);
    bool ok = consensus_state_wallet_install_classify_stop(ws, node, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        !boot_pending_stop_cleanup() && csi_old_still_fenced(ws, w);
    boot_old_cutover_test_arm(&w->binding, dir);
    csi_old_advance_stages(BOOT_STAGE_WALLET_LOADED + 1, BOOT_STAGE_CHAIN_TIP_RESOLVED);
    ok = ok && consensus_state_wallet_install_classify_stop(ws, node, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN;
    boot_pending_stop_test_arm(&w->binding, dir);
    struct node_db node_copy = *node; struct wallet_sqlite ws_copy = *ws;
    int wrong_fd = openat(fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ok = ok && wrong_fd >= 0 &&
        consensus_state_wallet_install_classify_stop(ws, node, wrong_fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(&ws_copy, node, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(ws, &node_copy, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(ws, node, -1, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify(ws, node, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(NULL, node, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(ws, NULL, fd, &present, &generation) == WALLET_INSTALL_UNKNOWN &&
        consensus_state_wallet_install_classify_stop(ws, node, fd, &present, &generation) == WALLET_INSTALL_COMMITTED;
    if (wrong_fd >= 0) close(wrong_fd);
    close(fd);
    return ok;
}

/* A fresh startup context must observe the committed binding and wallet rows. */
static bool csi_old_after_cleanup(const char *root, const struct csi_old_witness *w, bool stop)
{
    char dir[320], path[512];
    snprintf(dir, sizeof(dir), "%s/ckpt-rung-act", root);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db *node = NULL;
    struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL;
    struct main_state *main = NULL;
    boot_wallet_cutover_test_slots(&node, &ws, &wallet, &main);
    if (!boot_datadir_lock_acquire(dir) || !node_db_open(node, path) ||
        !wallet_sqlite_open_r(ws, node->db).ok || !progress_store_open_existing(dir)) return false;
    wallet_init(wallet);
    main_state_init(main);
    boot_stage_reset_for_testing();
    for (int stage = BOOT_STAGE_DATADIR_LOCKED; stage <= BOOT_STAGE_WALLET_LOADED; ++stage)
        boot_stage_advance_to((enum boot_stage)stage);
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool present = false;
    uint64_t generation = 0;
    bool ok = fd >= 0 && csi_old_still_fenced(ws, w) &&
        consensus_state_wallet_install_classify(ws, node, fd, &present, &generation) == WALLET_INSTALL_COMMITTED;
    if (fd >= 0) close(fd);
    if (stop) {
        if (!ok || !csi_old_stop_stage_checks(dir, node, ws, w)) return false;
        struct wallet_cutover_binding wrong = w->binding;
        wrong.target_hash[0] ^= 1;
        boot_pending_stop_test_arm(&wrong, dir);
        if (boot_pending_stop_cleanup() || !csi_old_still_fenced(ws, w)) return false;
        boot_pending_stop_test_arm(&w->binding, dir);
        return ok && boot_pending_stop_cleanup();
    }
    main_state_free(main);
    progress_store_close();
    wallet_sqlite_close(ws);
    node_db_close(node);
    wallet_free(wallet);
    boot_datadir_lock_release();
    return ok;
}
static int csi_old_crash_first(const char *root, uint64_t parent, struct csi_old_witness *witness)
{
    int pipefd[2]; if (pipe(pipefd)) return -1;
    pid_t child = fork();
    if (!child) { if (!os_proc_bind_parent_death(SIGKILL, parent)) _exit(47); close(pipefd[0]); csi_old_first_child(root, pipefd[1]); }
    close(pipefd[1]);
    struct pollfd p = {.fd = pipefd[0], .events = POLLIN};
    bool ready = child > 0 && poll(&p, 1, 90000) == 1 &&
        read(pipefd[0], witness, sizeof(*witness)) == (ssize_t)sizeof(*witness);
    close(pipefd[0]); if (child > 0) (void)kill(child, SIGKILL);
    int status = 0;
    bool reaped = child > 0 && waitpid(child, &status, 0) == child;
    return ready && reaped && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
}
static bool csi_old_retry_child(const char *root, const struct csi_old_witness *w,
                                uint64_t parent, bool enabled, int after_cleanup)
{
    pid_t child = enabled ? fork() : -1;
    if (!child) {
        if (!os_proc_bind_parent_death(SIGKILL, parent)) _exit(47);
        alarm(90);
        _exit((after_cleanup ? csi_old_after_cleanup(root, w, after_cleanup == 2) : csi_old_reopen(root, w)) ? 0 : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
static int csi_old_retry_crash_case(void)

{
    int failures = 0; char root[256];
    test_make_tmpdir(root, sizeof(root), "wallet_cutover_old", "retry");
    uint64_t parent = (uint64_t)getpid();
    struct csi_old_witness witness = {0};
    int first = csi_old_crash_first(root, parent, &witness);
    if (first < 0) return 1;
    bool ready = first == 1;
    CSI_CHECK("OLD retry: killed after durable wallet fence", ready);
    bool resumed = csi_old_retry_child(root, &witness, parent, ready, false);
    CSI_CHECK("OLD retry: committed cleanup rejects mismatch and preserves wallet", resumed);
    bool persisted = csi_old_retry_child(root, &witness, parent, resumed, true);
    CSI_CHECK("OLD cleanup preserves committed binding and wallet rows across reopen", persisted);
    bool stopped = csi_old_retry_child(root, &witness, parent, persisted, 2);
    CSI_CHECK("Stop cleanup rejects mismatch and preserves pending wallet", stopped);
    bool retained = csi_old_retry_child(root, &witness, parent, stopped, 1);
    CSI_CHECK("Stop cleanup preserves committed binding and wallet rows across reopen", retained);
    test_rm_rf_recursive(root); return failures;

}

#include "consensus_state_real_postcommit_test.h"
#include "consensus_state_checkpoint_real_test.h"
#include "consensus_state_bundle_v2_validation_test.h"
#include "consensus_state_pool_fixture.h"
#endif

#if !defined(_WIN32)
/* Exercise staging only in an isolated child; no install or wallet mutation. */
static bool csi_stage_no_temps(const char *dir)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/bundles", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    DIR *d = opendir(path);
    if (!d) return false;
    bool clean = true; struct dirent *ent;
    while ((ent = readdir(d)) != NULL)
        if (!strncmp(ent->d_name, ".retained-", 10)) { clean = false; break; }
    if (closedir(d)) clean = false;
    return clean;
}
static bool csi_stage_mutation_refused(const char *root, const char *dir)
{
    struct csi_fixture f;
    if (!fixture_init(&f, root, "stage-mutation", 0x32, 140, true) || !write_bundle(&f, CSI_VALID)) return false;
    struct consensus_state_artifact_evidence *e = NULL, *staged = NULL;
    if (!consensus_state_artifact_evidence_open(f.path, -1, &e).ok || chmod(f.path, 0600)) return false;
    int fd = open(f.path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    uint8_t byte = 0;
    bool changed = fd >= 0 && pwrite(fd, &byte, 1, 0) == 1;
    if (fd >= 0 && close(fd)) changed = false;
    char out[1024];
    bool refused = changed && !consensus_state_install_stage(dir, e, out, sizeof(out), &staged) && !out[0] && !staged;
    bool closed = consensus_state_artifact_evidence_close(&e);
    return refused && closed && csi_stage_no_temps(dir);
}
static bool csi_stage_private(const char *path)
{
    struct stat st;
    return !lstat(path, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        st.st_nlink == 1 && !(st.st_mode & 0277);
}
static bool csi_stage_all_checks(bool copied, bool private_file, bool released, bool reused,
                                 bool pinned, bool staged_closed, bool symlink_refused, bool link_preserved)
{
    return copied && private_file && released && reused && pinned && staged_closed && symlink_refused && link_preserved;
}
static bool csi_stage_check_copy(const char *dir, const char *source_path,
                                 struct consensus_state_artifact_evidence *e,
                                 char *out, size_t cap, bool *checks)
{
    char prior[1024];
    struct consensus_state_artifact_evidence *staged = NULL;
    bool copied = consensus_state_install_stage(dir, e, out, cap, &staged);
    if (!copied) return false;
    snprintf(prior, sizeof(prior), "%s", out);
    bool private_file = csi_stage_private(out);
    bool released = consensus_state_artifact_evidence_close(&staged);
    bool reused = consensus_state_install_stage(dir, e, out, cap, &staged) && !strcmp(prior, out);
    uint8_t before[32];
    bool pinned = reused && consensus_state_artifact_evidence_file_digest(staged, before);
    if (unlink(prior) || symlink(source_path, prior)) return false;
    bool staged_closed = consensus_state_artifact_evidence_close(&staged);
    bool symlink_refused = !consensus_state_install_stage(dir, e, out, cap, &staged) && !out[0] && !staged;
    struct stat link_st;
    bool link_preserved = !lstat(prior, &link_st) && S_ISLNK(link_st.st_mode);
    *checks = csi_stage_all_checks(copied, private_file, released, reused, pinned, staged_closed, symlink_refused, link_preserved);
    return true;
}
static bool csi_stage_test_child(const char *root)
{
    char dir[512], out[1024];
    int n = snprintf(dir, sizeof(dir), "%s/stage", root);
    if (n < 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700)) return false;
    struct csi_fixture f;
    if (!fixture_init(&f, root, "stage-source", 0x29, 140, true) || !write_bundle(&f, CSI_VALID)) return false;
    if (!boot_datadir_lock_acquire(dir)) return false;
    struct consensus_state_artifact_evidence *e = NULL;
    if (!consensus_state_artifact_evidence_open(f.path, -1, &e).ok) return false;
    struct consensus_state_artifact_evidence *staged = NULL;
    thread_registry_request_shutdown();
    bool stopped = !consensus_state_install_stage(dir, e, out, sizeof(out), &staged) && !out[0] && !staged;
    thread_registry_reset_for_test();
    stopped = stopped && csi_stage_no_temps(dir);
    bool mutated_refused = csi_stage_mutation_refused(root, dir);
    bool copied;
    if (!csi_stage_check_copy(dir, f.path, e, out, sizeof(out), &copied)) return false;
    bool closed = consensus_state_artifact_evidence_close(&e);
    boot_datadir_lock_release();
    return stopped && mutated_refused && copied && closed;
}
static int csi_stage_test(void)
{
    int failures = 0; char root[256];
    test_make_tmpdir(root, sizeof(root), "bundle_stage", "private");
    uint64_t parent = (uint64_t)getpid();
    pid_t child = fork();
    if (!child) {
        if (!os_proc_bind_parent_death(SIGKILL, parent)) _exit(1);
        alarm(90); _exit(csi_stage_test_child(root) ? 0 : 1);
    }
    int status = 0;
    bool ok = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    CSI_CHECK("staging: cancellation, exact reuse, and symlink refusal", ok);
    test_rm_rf_recursive(root); return failures;
}
#endif

#if !defined(_WIN32)
/* Replace the staged path with another valid bundle at the exact seam before
 * the installer reopens it; this exercises content binding, not symlink refusal. */
void consensus_state_install_test_after_stage(void (*hook)(void *), void *ctx);
struct csi_stage_swap { const char *dir; const char *replacement; bool swapped; };
static void csi_stage_swap_hook(void *opaque)
{
    struct csi_stage_swap *s = opaque;
    char bundles[512], target[1024];
    int n = snprintf(bundles, sizeof(bundles), "%s/bundles", s->dir);
    if (n < 0 || (size_t)n >= sizeof(bundles)) return;
    DIR *dir = opendir(bundles);
    if (!dir) return;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        size_t len = strlen(entry->d_name);
        if (strncmp(entry->d_name, "retained-", 9) || len < 8 ||
            strcmp(entry->d_name + len - 7, ".sqlite")) continue;
        n = snprintf(target, sizeof(target), "%s/%s", bundles, entry->d_name);
        if (n > 0 && (size_t)n < sizeof(target))
            s->swapped = rename(s->replacement, target) == 0;
        break;
    }
    closedir(dir);
}
/* Change only SQLite metadata; prove the replacement still admits under the
 * same compiled ROM but has different complete-file bytes. */
static bool csi_stage_swap_evidence_match(struct consensus_state_artifact_evidence *a,
                                          struct consensus_state_artifact_evidence *b)
{
    uint8_t a_file[32], b_file[32], a_logical[32], b_logical[32];
    return consensus_state_artifact_evidence_file_digest(a, a_file) &&
        consensus_state_artifact_evidence_file_digest(b, b_file) &&
        consensus_state_artifact_evidence_digest(a, a_logical) &&
        consensus_state_artifact_evidence_digest(b, b_logical) &&
        memcmp(a_file, b_file, 32) != 0 && !memcmp(a_logical, b_logical, 32);
}
static bool csi_stage_swap_replacement(const char *original, const char *replacement)
{
    if (!csi_real_copy(original, replacement)) return false;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(replacement, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    bool ok = sqlite3_exec(db, "PRAGMA user_version=1", NULL, NULL, NULL) == SQLITE_OK;
    if (sqlite3_close(db) != SQLITE_OK) ok = false;
    if (!ok || chmod(replacement, 0400)) return false;
    struct consensus_state_artifact_evidence *a = NULL, *b = NULL;
    ok = consensus_state_artifact_evidence_open(original, -1, &a).ok &&
        consensus_state_artifact_evidence_open(replacement, -1, &b).ok &&
        csi_stage_swap_evidence_match(a, b);
    if (!consensus_state_artifact_evidence_close(&a)) ok = false;
    if (!consensus_state_artifact_evidence_close(&b)) ok = false;
    return ok;
}
static bool csi_stage_mode_refusal(struct rung_act_ctx *c, struct node_db *node,
                                   struct wallet_sqlite *ws, struct main_state *main)
{
    char bundles[512];
    int size = snprintf(bundles, sizeof(bundles), "%s/bundles", c->rdir);
    if (size < 0 || (size_t)size >= sizeof(bundles) || mkdir(bundles, 0700) || chmod(bundles, 0775)) return false;
    struct consensus_state_install_runtime_result refused = {0};
    struct zcl_result mode_result = boot_install_terminal_bundle(node, main, c->kb.path, c->rdir, &refused);
    struct wallet_cutover_binding before;
    bool private_refusal = !mode_result.ok && strstr(refused.reason, "bundles directory must be owned") &&
        strstr(mode_result.message, "no group or other permissions") && !refused.state_installed &&
        wallet_sqlite_cutover_read(ws, &before) == WALLET_CUTOVER_ABSENT && !boot_consensus_bundle_marker_exists(c->rdir);
    return chmod(bundles, 0700) == 0 && private_refusal;
}
static bool csi_stage_swap_child(const char *root)
{
    struct rung_act_ctx c; struct node_db *node = NULL; struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL; struct main_state *main = NULL; struct coins_view_cache cache;
    if (!csi_guarded_child_setup(&c, root, &node, &ws, &wallet, &main, &cache) ||
        !csi_stage_mode_refusal(&c, node, ws, main)) return false;
    char replacement[512];
    int n = snprintf(replacement, sizeof(replacement), "%s/stage-other.sqlite", root);
    if (n < 0 || (size_t)n >= sizeof(replacement) ||
        !csi_stage_swap_replacement(c.kb.path, replacement)) return false;
    struct csi_stage_swap swap = {.dir = c.rdir, .replacement = replacement};
    consensus_state_install_test_after_stage(csi_stage_swap_hook, &swap);
    struct consensus_state_install_runtime_result out = {0};
    struct zcl_result r = boot_install_terminal_bundle(node, main, c.kb.path, c.rdir, &out);
    consensus_state_install_test_after_stage(NULL, NULL);
    struct wallet_cutover_binding binding;
    return swap.swapped && !r.ok && strstr(r.message, "retained bundle differs from the admitted source") &&
        !out.state_installed && wallet_sqlite_cutover_read(ws, &binding) == WALLET_CUTOVER_ABSENT &&
        !boot_consensus_bundle_marker_exists(c.rdir);
}
#include "consensus_state_bound_terminal_test.h"
static int csi_stage_swap_case(void)
{
    int failures = 0; char root[256];
    test_make_tmpdir(root, sizeof(root), "bundle_stage_swap", "private");
    uint64_t parent = (uint64_t)getpid();
    pid_t child = fork();
    if (!child) {
        if (!os_proc_bind_parent_death(SIGKILL, parent)) _exit(1);
        alarm(90); _exit(csi_stage_swap_child(root) ? 0 : 1);
    }
    int status = 0;
    bool ok = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    CSI_CHECK("staging: swapped valid artifact refused before wallet fence", ok);
    test_rm_rf_recursive(root); return failures;
}
#endif

#include "consensus_state_projection_stop_test.h"

int test_snapshot_install_recovery(void)
{
#if !defined(_WIN32)
    const char *checkpoint_mode = getenv("ZCL_TEST_CHECKPOINT_REAL");
    if (checkpoint_mode && !strcmp(checkpoint_mode, "1")) {
        fputs("snapshot install ordinary suite: NOTRUN (real fixture selected)\n", stderr);
        return csi_checkpoint_real();
    }
    if (checkpoint_mode && strcmp(checkpoint_mode, "0")) {
        fputs("checkpoint real fixture: invalid selector; expected 0 or 1\n", stderr);
        return 1;
    }
    fputs("checkpoint real fixture: NOTRUN (opt-in required)\n", stderr);
    int failures = 0;
    failures += csi_projection_populated_stop_case(false);
    failures += csi_projection_populated_stop_case(true);
    failures += csi_real_postcommit_test();
    failures += csi_stage_test();
    failures += csi_stage_swap_case();
#if defined(__linux__)
    failures += csi_bound_attempt_case();
    failures += csi_bound_success_case();
    failures += csi_bound_swap_case();
    failures += csi_bound_real_case(false);
    failures += csi_bound_real_case(true);
#endif
    failures += csi_old_retry_crash_case();
    failures += csi_pool_crash_case(true);
    failures += csi_pool_guarded_crash_case();
    failures += csi_guarded_public_kill_restart(false);
    failures += csi_guarded_public_kill_restart(true);
    return failures;
#else
    return 1;
#endif
}

int test_consensus_state_snapshot_install(void)
{
#if !defined(_WIN32)
    int crash_failures = csi_v2_validation_tests();
    crash_failures += guarded_startup_context_test();
    crash_failures += csi_cutover_absent_and_malformed();
    crash_failures += committed_install_sigkill_test();
    int failures =
        crash_failures + test_consensus_state_snapshot_install_platform_arm();
    /* Every case has ended (pass or fail); drop this run's RAM root. */
    test_shm_reap_own("consensus_state_install-");
    return failures;
#else
    return test_consensus_state_snapshot_install_platform_arm();
#endif
}
