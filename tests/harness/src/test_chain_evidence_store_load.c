/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: refusal-and-mapping matrix for chain_evidence_store_load(),
 * the typed loader chain-evidence consumers use at boot. Its contract is
 * precise and load-bearing: *out is zeroed on every failure path (missing
 * key is the COMMON boot case and must not leave caller-visible garbage),
 * a null out is rejected before any clearing, and malformed records are
 * named by code. The v1 wire mapping (16-byte legacy record: magic,
 * version, eight flag bytes) drives legacy source-class inference.
 * Authority-level cases additionally prove that malformed stored rows,
 * invalid heights and inexact commitments are refused before publication. */

#include "test/test_core.h"

#include "services/chain_evidence_persistence_service.h"
#include "services/chain_evidence_authority_service.h"
#include "models/database.h"

#include <string.h>

/* Mirror of the file-static wire constants in
 * engine/services/src/chain_evidence_persistence_service.c (CEC magic
 * "CECE", v1 record: magic u32, version u32, eight flag bytes = 16 B). */
#define CEC_TEST_MAGIC 0x43454345u
#define CEC_TEST_V1_BYTES 16u

static void cec_poison(struct chain_evidence_record *out)
{
    memset(out, 0xA5, sizeof(*out));
}

static bool cec_all_zero(const struct chain_evidence_record *out)
{
    static const struct chain_evidence_record zero;
    return memcmp(out, &zero, sizeof(*out)) == 0;
}

static bool cec_put_v1(struct node_db *ndb, const char *key,
                       const uint8_t flags[8])
{
    uint8_t wire[CEC_TEST_V1_BYTES];
    uint32_t magic = CEC_TEST_MAGIC;
    uint32_t version = 1;
    memcpy(wire, &magic, sizeof(magic));
    memcpy(wire + sizeof(magic), &version, sizeof(version));
    memcpy(wire + 8, flags, 8);
    return node_db_state_set(ndb, key, wire, sizeof(wire));
}

static int test_cec_null_out_refuses(void)
{
    int failures = 0;
    TEST("chain evidence load: null out refuses before clearing") {
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        struct zcl_result r =
            chain_evidence_store_load(&ndb, "cec.block_evidence.aa", NULL);
        ASSERT(!r.ok && r.code == -1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_null_ndb_zeroes_out(void)
{
    int failures = 0;
    TEST("chain evidence load: null ndb refuses with out zeroed") {
        struct chain_evidence_record out;
        cec_poison(&out);
        struct zcl_result r = chain_evidence_store_load(NULL, "k", &out);
        ASSERT(!r.ok && r.code == -2);
        ASSERT(cec_all_zero(&out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_missing_key_zeroes_out(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    TEST("chain evidence load: missing key is typed and zeroed") {
        ASSERT(node_db_open(&ndb, ":memory:"));
        struct chain_evidence_record out;
        cec_poison(&out);
        struct zcl_result r =
            chain_evidence_store_load(&ndb, "cec.block_evidence.absent",
                                      &out);
        ASSERT(!r.ok && r.code == -3);
        ASSERT(cec_all_zero(&out));
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    return failures;
}

static int test_cec_malformed_records_refuse_zeroed(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    TEST("chain evidence load: short, bad-magic and bad-version refuse") {
        ASSERT(node_db_open(&ndb, ":memory:"));
        uint8_t short_wire[8] = {0};
        ASSERT(node_db_state_set(&ndb, "cec.bad.short", short_wire,
                                 sizeof(short_wire)));
        uint8_t bad_magic[CEC_TEST_V1_BYTES] = {0};
        uint32_t legacy_version = 1;
        memcpy(bad_magic + sizeof(uint32_t), &legacy_version,
               sizeof(legacy_version));
        ASSERT(node_db_state_set(&ndb, "cec.bad.magic", bad_magic,
                                 sizeof(bad_magic)));
        uint8_t bad_version[CEC_TEST_V1_BYTES] = {0};
        uint32_t magic = CEC_TEST_MAGIC;
        memcpy(bad_version, &magic, sizeof(magic));
        uint32_t version = 9;
        memcpy(bad_version + sizeof(magic), &version, sizeof(version));
        ASSERT(node_db_state_set(&ndb, "cec.bad.version", bad_version,
                                 sizeof(bad_version)));

        struct chain_evidence_record out;
        struct zcl_result r;
        cec_poison(&out);
        r = chain_evidence_store_load(&ndb, "cec.bad.short", &out);
        ASSERT(!r.ok && r.code == -4 && cec_all_zero(&out));
        cec_poison(&out);
        r = chain_evidence_store_load(&ndb, "cec.bad.magic", &out);
        ASSERT(!r.ok && r.code == -4 && cec_all_zero(&out));
        cec_poison(&out);
        r = chain_evidence_store_load(&ndb, "cec.bad.version", &out);
        ASSERT(!r.ok && r.code == -4 && cec_all_zero(&out));
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    return failures;
}

static int test_cec_v1_full_flags_map_snapshot(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    TEST("chain evidence load: v1 full flags map to SNAPSHOT class") {
        ASSERT(node_db_open(&ndb, ":memory:"));
        uint8_t flags[8] = {1, 1, 1, 0, 1, 1, 1, 0};
        ASSERT(cec_put_v1(&ndb, "cec.v1.snapshot", flags));
        struct chain_evidence_record out;
        cec_poison(&out);
        struct zcl_result r =
            chain_evidence_store_load(&ndb, "cec.v1.snapshot", &out);
        ASSERT(r.ok);
        ASSERT(out.publish_state == CEC_PUBLISH_LOCAL_EVIDENCE);
        ASSERT(out.header_ancestry_linked);
        ASSERT(out.chainwork_recomputed);
        ASSERT(out.nakamoto_selected_best_work);
        ASSERT(!out.block_bytes_hash_checked);
        ASSERT(out.utxo_sha3_verified);
        ASSERT(out.mmb_flyclient_proof_verified);
        ASSERT(out.chunk_hash_coverage_verified);
        ASSERT(!out.full_validation_complete);
        ASSERT(out.source_class == CEC_SOURCE_CLASS_SNAPSHOT);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    return failures;
}

static int test_cec_v1_source_class_cascade(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    TEST("chain evidence load: v1 source class cascade and empty flags") {
        ASSERT(node_db_open(&ndb, ":memory:"));
        uint8_t p2p[8] = {0};
        p2p[3] = 1; /* block_bytes_hash_checked only */
        ASSERT(cec_put_v1(&ndb, "cec.v1.p2p", p2p));
        uint8_t none[8] = {0};
        ASSERT(cec_put_v1(&ndb, "cec.v1.none", none));

        struct chain_evidence_record out;
        struct zcl_result r =
            chain_evidence_store_load(&ndb, "cec.v1.p2p", &out);
        ASSERT(r.ok && out.source_class == CEC_SOURCE_CLASS_NATIVE_P2P &&
               out.block_bytes_hash_checked);
        r = chain_evidence_store_load(&ndb, "cec.v1.none", &out);
        ASSERT(r.ok && out.source_class == CEC_SOURCE_CLASS_UNKNOWN &&
               out.publish_state == CEC_PUBLISH_LOCAL_EVIDENCE);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    return failures;
}

#define CEC_TEST_V2_BYTES 24u

static void cec_test_snapshot_meta(
    struct chain_evidence_controller_snapshot_meta *m)
{
    memset(m, 0, sizeof(*m));
    m->anchor_height = 2;
    memset(m->anchor_hash.data, 0x11, sizeof(m->anchor_hash.data));
    memset(m->utxo_sha3.data, 0xa5, sizeof(m->utxo_sha3.data));
    memset(m->chainwork, 0x0b, sizeof(m->chainwork));
    memset(m->mmb_root, 0x0c, sizeof(m->mmb_root));
    m->utxo_count = 10;
    m->finality_depth = 100;
    m->schema_version = 1;
    m->verified.source_class = CEC_SOURCE_CLASS_SNAPSHOT;
    m->verified.publish_state = CEC_PUBLISH_LOCAL_EVIDENCE;
    m->verified.header_ancestry_linked = true;
    m->verified.chainwork_recomputed = true;
    m->verified.nakamoto_selected_best_work = true;
    m->verified.utxo_sha3_verified = true;
    m->verified.mmb_flyclient_proof_verified = true;
    m->verified.chunk_hash_coverage_verified = true;
}

static void cec_test_authority(struct chain_evidence_controller *authority,
                               struct node_db *ndb)
{
    memset(authority, 0, sizeof(*authority));
    authority->ndb = ndb;
    authority->state = CEC_EMPTY;
}

static bool cec_imported_snapshot(struct node_db *ndb,
                                  struct chain_evidence_controller *authority,
                                  struct chain_evidence_controller_snapshot_meta *m)
{
    cec_test_snapshot_meta(m);
    cec_test_authority(authority, ndb);
    return node_db_open(ndb, ":memory:") &&
           chain_evidence_controller_import_snapshot_evidence(authority, m) ==
               CEC_OK;
}

static bool cec_corrupt_snapshot_row_refused(size_t wire_len,
                                             size_t offset, uint32_t value)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    struct chain_evidence_controller_snapshot_meta m;
    uint8_t wire[CEC_TEST_V2_BYTES + 1];
    size_t len = 0;
    bool ok = cec_imported_snapshot(&ndb, &authority, &m) &&
              node_db_state_get(&ndb, "cec.snapshot_evidence", wire,
                                sizeof(wire), &len) &&
              len == CEC_TEST_V2_BYTES;
    if (ok) {
        memcpy(wire + offset, &value, sizeof(value));
        wire[CEC_TEST_V2_BYTES] = 0x5a;
        ok = node_db_state_set(&ndb, "cec.snapshot_evidence", wire, wire_len);
    }
    if (ok) {
        enum chain_evidence_controller_result r =
            chain_evidence_controller_mark_fully_validated(&authority,
                                                           &m.utxo_sha3);
        int64_t validated = -1;
        ok = r == CEC_REJECTED_PERSIST &&
             authority.state == CEC_CONTRADICTION_FROZEN &&
             node_db_state_get_int(&ndb, "cec.snapshot_validated", &validated) &&
             validated == 0;
    }
    node_db_close(&ndb);
    return ok;
}

static bool cec_v1_snapshot_row(bool accept)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    struct chain_evidence_controller_snapshot_meta m;
    uint8_t flags[8] = {1, 1, 1, 0, 1, 1, 1, 0};
    if (!accept)
        flags[0] = 2;
    bool ok = cec_imported_snapshot(&ndb, &authority, &m) &&
              cec_put_v1(&ndb, "cec.snapshot_evidence", flags);
    if (ok) {
        enum chain_evidence_controller_result r =
            chain_evidence_controller_mark_fully_validated(&authority,
                                                           &m.utxo_sha3);
        int64_t validated = -1;
        ok = r == (accept ? CEC_OK : CEC_REJECTED_PERSIST) &&
             authority.state == (accept ? CEC_FULLY_VALIDATED
                                        : CEC_CONTRADICTION_FROZEN) &&
             node_db_state_get_int(&ndb, "cec.snapshot_validated", &validated) &&
             validated == (accept ? 1 : 0);
    }
    node_db_close(&ndb);
    return ok;
}

static bool cec_snapshot_digest_refused(size_t stored_len, bool mismatch)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    struct chain_evidence_controller_snapshot_meta m;
    bool ok = cec_imported_snapshot(&ndb, &authority, &m);
    if (ok) {
        uint8_t stored[sizeof(m.utxo_sha3.data) + 1];
        memcpy(stored, m.utxo_sha3.data, sizeof(m.utxo_sha3.data));
        stored[sizeof(m.utxo_sha3.data)] = 0x5a;
        if (mismatch)
            stored[0] ^= 1u;
        ok = node_db_state_set(&ndb, "cec.snapshot_utxo_sha3", stored,
                               stored_len);
    }
    if (ok) {
        enum chain_evidence_controller_result r =
            chain_evidence_controller_mark_fully_validated(&authority,
                                                           &m.utxo_sha3);
        ok = r == CEC_REJECTED_BAD_PROOF &&
             authority.state == CEC_CONTRADICTION_FROZEN;
    }
    node_db_close(&ndb);
    return ok;
}

static bool cec_snapshot_meta_refused(
    const struct chain_evidence_controller_snapshot_meta *m)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    cec_test_authority(&authority, &ndb);
    bool ok = node_db_open(&ndb, ":memory:");
    if (ok) {
        enum chain_evidence_controller_result r =
            chain_evidence_controller_import_snapshot_evidence(&authority, m);
        ok = r == CEC_REJECTED_BAD_PROOF &&
             authority.state == CEC_CONTRADICTION_FROZEN;
    }
    node_db_close(&ndb);
    return ok;
}

static bool cec_snapshot_height_row_refused(size_t stored_len)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    struct chain_evidence_controller_snapshot_meta m;
    uint8_t stored[sizeof(int64_t) + 1] = {0};
    cec_test_snapshot_meta(&m);
    cec_test_authority(&authority, &ndb);
    bool ok = node_db_open(&ndb, ":memory:") &&
              node_db_state_set(&ndb, "cec.snapshot_anchor_height",
                                stored, stored_len);
    if (ok)
        ok = chain_evidence_controller_import_snapshot_evidence(&authority, &m) ==
                 CEC_REJECTED_BAD_PROOF &&
             authority.state == CEC_CONTRADICTION_FROZEN;
    node_db_close(&ndb);
    return ok;
}

static bool cec_tip_heights_refused(int tip_height, int utxo_height)
{
    struct node_db ndb = {0};
    struct chain_evidence_controller authority;
    struct chain_state_repository csr;
    struct block_index tip;
    struct uint256 hash;
    memset(&csr, 0, sizeof(csr));
    memset(&tip, 0, sizeof(tip));
    memset(&hash, 0x42, sizeof(hash));
    cec_test_authority(&authority, &ndb);
    authority.csr = &csr;
    tip.nHeight = tip_height;
    tip.phashBlock = &hash;
    struct chain_evidence_controller_tip_request request = {
        .new_tip = &tip,
        .utxo_max_height = utxo_height,
        .verified = {
            .source_class = CEC_SOURCE_CLASS_NATIVE_P2P,
            .publish_state = CEC_PUBLISH_LOCAL_EVIDENCE,
            .header_ancestry_linked = true,
            .chainwork_recomputed = true,
            .nakamoto_selected_best_work = true,
            .block_bytes_hash_checked = true,
        },
    };
    bool ok = node_db_open(&ndb, ":memory:");
    if (ok) {
        enum chain_evidence_controller_result r =
            chain_evidence_controller_promote_tip(&authority, &request);
        bool present = true;
        ok = r == CEC_REJECTED_BAD_PROOF &&
             authority.state == CEC_CONTRADICTION_FROZEN &&
             node_db_state_contains(&ndb, "cec.active_tip_hash", &present) &&
             !present;
    }
    node_db_close(&ndb);
    return ok;
}

static int test_cec_corrupt_snapshot_rows_refuse(void)
{
    int failures = 0;
    TEST("chain evidence authority: corrupt rows and invalid v2 enums refuse") {
        ASSERT(cec_corrupt_snapshot_row_refused(CEC_TEST_V2_BYTES - 1, 16, 1));
        ASSERT(cec_corrupt_snapshot_row_refused(CEC_TEST_V2_BYTES, 16, 2));
        ASSERT(cec_corrupt_snapshot_row_refused(CEC_TEST_V2_BYTES + 1, 16, 1));
        ASSERT(cec_corrupt_snapshot_row_refused(
            CEC_TEST_V2_BYTES, 8, CEC_SOURCE_CLASS_LEGACY_ADVISORY + 1));
        ASSERT(cec_corrupt_snapshot_row_refused(
            CEC_TEST_V2_BYTES, 12, CEC_PUBLISH_FROZEN_CONTRADICTION + 1));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_authority_v1_wire(void)
{
    int failures = 0;
    TEST("chain evidence authority: valid v1 accepted and invalid v1 refused") {
        ASSERT(cec_v1_snapshot_row(true));
        ASSERT(cec_v1_snapshot_row(false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_snapshot_digest_exact_and_matching(void)
{
    int failures = 0;
    TEST("chain evidence authority: short, mismatched and trailing digests refuse") {
        ASSERT(cec_snapshot_digest_refused(31, false));
        ASSERT(cec_snapshot_digest_refused(32, true));
        ASSERT(cec_snapshot_digest_refused(33, false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_snapshot_height_bounds(void)
{
    int failures = 0;
    TEST("chain evidence authority: negative height and count overflow refuse") {
        struct chain_evidence_controller_snapshot_meta m;
        cec_test_snapshot_meta(&m);
        m.anchor_height = -1;
        ASSERT(cec_snapshot_meta_refused(&m));
        cec_test_snapshot_meta(&m);
        m.utxo_count = UINT64_MAX;
        ASSERT(cec_snapshot_meta_refused(&m));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_snapshot_height_rows_strict(void)
{
    int failures = 0;
    TEST("chain evidence authority: short and overlong anchor heights refuse") {
        ASSERT(cec_snapshot_height_row_refused(sizeof(int64_t) - 1));
        ASSERT(cec_snapshot_height_row_refused(sizeof(int64_t) + 1));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cec_snapshot_height_monotonic(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    TEST("chain evidence authority: snapshot anchor cannot regress") {
        struct chain_evidence_controller authority;
        struct chain_evidence_controller_snapshot_meta m;
        ASSERT(cec_imported_snapshot(&ndb, &authority, &m));
        m.anchor_height = 1;
        ASSERT(chain_evidence_controller_import_snapshot_evidence(&authority,
                                                                  &m) ==
               CEC_REJECTED_BAD_PROOF);
        int64_t persisted = -1;
        ASSERT(node_db_state_get_int(&ndb, "cec.snapshot_anchor_height",
                                     &persisted));
        ASSERT(persisted == 2);
        PASS();
    } _test_next:;
    node_db_close(&ndb);
    return failures;
}

static int test_cec_tip_height_bounds(void)
{
    int failures = 0;
    TEST("chain evidence authority: negative tip and UTXO heights refuse") {
        ASSERT(cec_tip_heights_refused(-1, 0));
        ASSERT(cec_tip_heights_refused(0, -1));
        PASS();
    } _test_next:;
    return failures;
}

int test_chain_evidence_store_load(void)
{
    int failures = 0;
    failures += test_cec_null_out_refuses();
    failures += test_cec_null_ndb_zeroes_out();
    failures += test_cec_missing_key_zeroes_out();
    failures += test_cec_malformed_records_refuse_zeroed();
    failures += test_cec_v1_full_flags_map_snapshot();
    failures += test_cec_v1_source_class_cascade();
    failures += test_cec_corrupt_snapshot_rows_refuse();
    failures += test_cec_authority_v1_wire();
    failures += test_cec_snapshot_digest_exact_and_matching();
    failures += test_cec_snapshot_height_bounds();
    failures += test_cec_snapshot_height_rows_strict();
    failures += test_cec_snapshot_height_monotonic();
    failures += test_cec_tip_height_bounds();
    printf("=== chain_evidence_store_load: %d failures ===\n", failures);
    return failures;
}
