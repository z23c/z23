/* purpose: Test private chain-evidence coverage across reopen and reorg. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "chain_evidence_test_fixture.h"
#include "jobs/tip_finalize_stage.h"
#include "../../../engine/jobs/src/tip_finalize_anchor_internal.h"
#include "chain/chainparams.h"
#include "services/bg_validation_service.h"
#include "adapters/outbound/persistence/bg_validation_store_sqlite.h"
#include <stdio.h>
#include <string.h>
#define PRIVATE_FAIL() do { fprintf(stderr, "CEC private failure: %s:%d\n", __func__, __LINE__); failures++; } while (0)

/* Private version-3 witness is authority only on the selected tip.  All
 * failure cases use a new file-backed DB; no prior case can lend evidence. */
enum private_witness_case {
    PRIVATE_VALID, PRIVATE_ABSENT, PRIVATE_OLD_VERSION, PRIVATE_OLD_WITNESS,
    PRIVATE_WRONG_HASH, PRIVATE_WRONG_CURSOR, PRIVATE_SKIPPED,
    PRIVATE_MISSING_VERSION, PRIVATE_MISSING_SKIPS, PRIVATE_WRONG_REQUEST
};

static bool private_promote_fixture(struct auth_fixture *f)
{
    struct chain_evidence_controller_tip_request req = {
        .new_tip = &f->blocks[1], .utxo_max_height = 1,
        .update_header_tip = true, .reason = "unit.private_history"
    };
    req.verified.source_class = CEC_SOURCE_CLASS_NATIVE_P2P;
    req.verified.publish_state = CEC_PUBLISH_LOCAL_EVIDENCE;
    req.verified.header_ancestry_linked = true;
    req.verified.chainwork_recomputed = true;
    req.verified.nakamoto_selected_best_work = true;
    req.verified.block_bytes_hash_checked = true;
    if (chain_evidence_controller_promote_tip(&f->authority, &req) != CEC_OK) return false;
    tip_finalize_publish_last_advance(1, f->blocks[1].phashBlock->data);
    return true;
}

static bool private_set_witness(struct auth_fixture *f, enum private_witness_case which)
{
    struct bg_validation_store_port store = {0};
    uint8_t hash[32];
    memcpy(hash, f->blocks[1].phashBlock->data, sizeof hash);
    if (which == PRIVATE_WRONG_HASH) hash[0] ^= 0x80;
    int64_t version = which == PRIVATE_OLD_VERSION ? 2 : 3;
    int64_t witness_version = which == PRIVATE_OLD_WITNESS ? 2 : version;
    if (!bg_validation_store_sqlite_bind(&f->ndb, &store) ||
        !store.save_progress(store.self, which == PRIVATE_WRONG_CURSOR ? 0 : 1) ||
        (which != PRIVATE_MISSING_VERSION && !store.save_coverage_version(store.self, version)) ||
        (which != PRIVATE_MISSING_SKIPS && !store.save_skips(store.self, which == PRIVATE_SKIPPED ? 1 : 0))) return false;
    return which == PRIVATE_ABSENT ||
        store.save_witness(store.self, 1, hash, witness_version);
}

static bool private_full_view(const struct chain_evidence_controller_view *v)
{
    return v->state == CEC_FULLY_VALIDATED &&
        v->full_validation_origin == CEC_FULL_VALIDATION_GENESIS_HISTORY &&
        v->active_tip_evidence.full_validation_complete;
}

struct private_fixture { struct auth_fixture auth; char dir[512], path[600]; };
static bool private_fixture_open(struct private_fixture *p, const char *tag)
{
    memset(p, 0, sizeof *p);
    if (!test_mkdtemp(p->dir, sizeof p->dir, tag)) return false;
    int n = snprintf(p->path, sizeof p->path, "%s/node.db", p->dir);
    if (n <= 0 || (size_t)n >= sizeof p->path || !auth_fixture_init_at(&p->auth, p->path)) {
        (void)test_rm_rf_recursive(p->dir); return false;
    }
    return true;
}
static void private_fixture_close(struct private_fixture *p)
{
    tip_finalize_stage_test_reset();
    auth_fixture_free(&p->auth);
    (void)test_rm_rf_recursive(p->dir);
}
static bool private_fixture_reopen(struct private_fixture *p)
{
    node_db_close(&p->auth.ndb);
    return node_db_open(&p->auth.ndb, p->path);
}
static void private_snapshot(struct private_fixture *p, bool readonly,
                             struct chain_evidence_controller_view *view)
{
    struct chain_evidence_controller controller;
    if (readonly) chain_evidence_controller_init_readonly(&controller, &p->auth.ndb, &p->auth.csr);
    else {
        chain_evidence_controller_test_reset_startup_reconcile();
        chain_evidence_controller_init(&controller, &p->auth.ndb, &p->auth.csr);
    }
    chain_evidence_controller_snapshot(&controller, view);
}
static bool private_held_view(const struct chain_evidence_controller_view *v)
{
    return v->state == CEC_BACKGROUND_VALIDATING &&
        v->full_validation_origin == CEC_FULL_VALIDATION_UNKNOWN &&
        !v->active_tip_evidence.full_validation_complete &&
        !v->snapshot_evidence.full_validation_complete;
}
static bool private_stored_state(struct private_fixture *p, const char *expected)
{
    char raw[32] = {0}; size_t len = 0;
    return node_db_state_get(&p->auth.ndb, "cec.sync_state", raw, sizeof raw, &len) &&
        len > 0 && len <= sizeof raw && raw[len - 1] == 0 && !strcmp(raw, expected);
}
static bool private_publish_h1(struct private_fixture *p)
{
    struct uint256 root; memset(root.data, 0x6d, sizeof root.data);
    return private_promote_fixture(&p->auth) && private_set_witness(&p->auth, PRIVATE_VALID) &&
        chain_evidence_controller_mark_fully_validated_at_tip(&p->auth.authority, &root,
            p->auth.blocks[1].phashBlock) == CEC_OK;
}
static int test_private_witness_mark_case(enum private_witness_case which)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_mark")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    int failures = 0;
    if (!private_promote_fixture(&p.auth) || !private_set_witness(&p.auth, which) ||
        !private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    chain_evidence_controller_test_reset_startup_reconcile();
    chain_evidence_controller_init(&p.auth.authority, &p.auth.ndb, &p.auth.csr);
    struct uint256 root; memset(root.data, 0x6d, sizeof root.data);
    const struct uint256 *tip = which == PRIVATE_WRONG_REQUEST ?
        p.auth.blocks[2].phashBlock : p.auth.blocks[1].phashBlock;
    enum chain_evidence_controller_result r =
        chain_evidence_controller_mark_fully_validated_at_tip(&p.auth.authority, &root, tip);
    struct chain_evidence_controller_view view;
    chain_evidence_controller_snapshot(&p.auth.authority, &view);
    if (which == PRIVATE_VALID) {
        if (r != CEC_OK || !private_full_view(&view)) PRIVATE_FAIL();
    } else if (r == CEC_OK || view.state == CEC_CONTRADICTION_FROZEN ||
               view.state == CEC_FULLY_VALIDATED ||
               view.active_tip_evidence.full_validation_complete ||
               view.full_validation_origin != CEC_FULL_VALIDATION_UNKNOWN) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    if (failures) fprintf(stderr, "CEC private mark case=%d\n", (int)which);
    return failures;
}
/* Read-only projection changes no row; writable initialization makes the
 * downgrade durable, and another open verifies that it survived. */
static int test_private_stale_full_reopen(void)
{
    chain_params_select(CHAIN_MAIN);
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_stale")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    struct uint256 root; memset(root.data, 0x6d, sizeof root.data);
    int failures = 0;
    if (!private_promote_fixture(&p.auth) ||
        chain_evidence_controller_mark_fully_validated_at_tip(&p.auth.authority, &root,
            p.auth.blocks[1].phashBlock) != CEC_OK ||
        !private_set_witness(&p.auth, PRIVATE_OLD_VERSION) ||
        !private_fixture_reopen(&p) || !chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) {
        PRIVATE_FAIL(); goto done;
    }
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!private_held_view(&view) || !private_stored_state(&p, "fully_validated")) PRIVATE_FAIL();
    if (!private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    private_snapshot(&p, false, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
    if (!private_fixture_reopen(&p) || !private_stored_state(&p, "background_validating")) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    chain_params_select(CHAIN_MAIN);
    return failures;
}
static bool private_advance_h2(struct private_fixture *p)
{
    struct chain_evidence_controller_tip_request req = {
        .new_tip = &p->auth.blocks[2], .utxo_max_height = 2,
        .update_header_tip = true, .reason = "unit.private_tip_advanced"
    };
    req.verified.source_class = CEC_SOURCE_CLASS_NATIVE_P2P;
    req.verified.publish_state = CEC_PUBLISH_LOCAL_EVIDENCE;
    req.verified.header_ancestry_linked = true;
    req.verified.chainwork_recomputed = true;
    req.verified.nakamoto_selected_best_work = true;
    req.verified.block_bytes_hash_checked = true;
    struct bg_validation_store_port store = {0};
    bool ok = chain_evidence_controller_promote_tip(&p->auth.authority, &req) == CEC_OK &&
        bg_validation_store_sqlite_bind(&p->auth.ndb, &store) &&
        store.save_progress(store.self, 2) &&
        store.save_witness(store.self, 2, p->auth.blocks[2].phashBlock->data, 3);
    if (ok) tip_finalize_publish_last_advance(2, p->auth.blocks[2].phashBlock->data);
    return ok;
}
/* An H2 witness does not silently upgrade an H1 CEC publication. */
static int test_private_publication_bound_to_tip(void)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_tip")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    int failures = 0;
    if (!private_publish_h1(&p) || !private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!private_full_view(&view)) PRIVATE_FAIL();
    chain_evidence_controller_test_reset_startup_reconcile();
    chain_evidence_controller_init(&p.auth.authority, &p.auth.ndb, &p.auth.csr);
    if (!private_advance_h2(&p) || !private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    private_snapshot(&p, true, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
    private_snapshot(&p, false, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    return failures;
}
/* Assisted provenance is preserved only when its original snapshot evidence
 * still authenticates the full-validation claim; an enum alone is not proof. */
enum assisted_case { ASSISTED_VALID, ASSISTED_MISSING_EVIDENCE, ASSISTED_BAD_ORIGIN };
static bool assisted_expected(const struct chain_evidence_controller_view *view,
                              enum assisted_case which)
{
    if (which == ASSISTED_VALID)
        return view->state == CEC_FULLY_VALIDATED &&
            view->full_validation_origin == CEC_FULL_VALIDATION_ASSISTED_SNAPSHOT &&
            view->snapshot_evidence_loaded && view->snapshot_evidence.full_validation_complete;
    return view->state == CEC_BACKGROUND_VALIDATING &&
        view->full_validation_origin == CEC_FULL_VALIDATION_UNKNOWN &&
        !view->active_tip_evidence.full_validation_complete &&
        !view->snapshot_evidence.full_validation_complete;
}

static bool assisted_seed(struct auth_fixture *f, enum assisted_case which)
{
    struct chain_evidence_controller_snapshot_meta m = auth_manifest(f);
    if (chain_evidence_controller_import_snapshot_evidence(&f->authority, &m) != CEC_OK ||
        chain_evidence_controller_mark_fully_validated(&f->authority, &m.utxo_sha3) != CEC_OK)
        return false;
    if (which == ASSISTED_MISSING_EVIDENCE)
        return node_db_exec(&f->ndb, "DELETE FROM node_state WHERE key='cec.snapshot_evidence'");
    if (which == ASSISTED_BAD_ORIGIN)
        return node_db_state_set_int(&f->ndb, "cec.full_validation_origin", 99);
    return true;
}

static int test_private_assisted_reopen(enum assisted_case which)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_assisted")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    int failures = 0;
    if (!assisted_seed(&p.auth, which) || !private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!assisted_expected(&view, which)) { fprintf(stderr, "CEC assisted readonly case=%d state=%d origin=%d loaded=%d active_full=%d snapshot_full=%d\n", (int)which, view.state, view.full_validation_origin, view.snapshot_evidence_loaded, view.active_tip_evidence.full_validation_complete, view.snapshot_evidence.full_validation_complete); PRIVATE_FAIL(); }
    if (!private_stored_state(&p, "fully_validated")) PRIVATE_FAIL();
    if (!private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    private_snapshot(&p, false, &view);
    if (!assisted_expected(&view, which)) { fprintf(stderr, "CEC assisted writable case=%d state=%d origin=%d loaded=%d active_full=%d snapshot_full=%d\n", (int)which, view.state, view.full_validation_origin, view.snapshot_evidence_loaded, view.active_tip_evidence.full_validation_complete, view.snapshot_evidence.full_validation_complete); PRIVATE_FAIL(); }
    const char *expected = which == ASSISTED_VALID ? "fully_validated" : "background_validating";
    if (!private_fixture_reopen(&p) || !private_stored_state(&p, expected)) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    if (failures) fprintf(stderr, "CEC private assisted case=%d\n", (int)which);
    return failures;
}
/* CSR may advance first: matching persisted H1 and its witness must not hide
 * that the selected live tip is already H2. */
static bool private_live_split_view(const struct private_fixture *p,
                                    const struct chain_evidence_controller_view *v)
{
    return v->has_active_tip_hash && v->has_persisted_active_tip_hash &&
        !memcmp(v->active_tip_hash.data, p->auth.blocks[2].phashBlock->data, 32) &&
        !memcmp(v->persisted_active_tip_hash.data, p->auth.blocks[1].phashBlock->data, 32) &&
        private_held_view(v);
}
static int test_private_live_tip_ahead_of_persisted(void)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_live")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    int failures = 0;
    if (!private_publish_h1(&p) || !active_chain_move_window_tip(&p.auth.chain, &p.auth.blocks[2]))
        PRIVATE_FAIL();
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!private_live_split_view(&p, &view)) PRIVATE_FAIL();
    private_fixture_close(&p);
    return failures;
}
static bool private_runtime_mark_refused(struct private_fixture *p, const struct uint256 *root)
{
    enum chain_evidence_controller_result r = chain_evidence_controller_mark_fully_validated_at_tip(
        &p->auth.authority, root, p->auth.blocks[1].phashBlock);
    struct chain_evidence_controller_view view;
    chain_evidence_controller_snapshot(&p->auth.authority, &view);
    return r != CEC_OK && view.state != CEC_CONTRADICTION_FROZEN &&
        view.state != CEC_FULLY_VALIDATED && !view.active_tip_evidence.full_validation_complete;
}
/* Stored cursor, witness and CSR agree at H1 throughout.  Neither missing
 * nor wrong runtime served-tip authority may publish or expose FULL. */
static int test_private_runtime_pair_required(void)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_runtime")) { fprintf(stderr, "CEC private fixture open failed: %s:%d\n", __func__, __LINE__); return 1; }
    int failures = 0;
    struct uint256 root; memset(root.data, 0x6d, sizeof root.data);
    if (!private_promote_fixture(&p.auth) || !private_set_witness(&p.auth, PRIVATE_VALID))
        { PRIVATE_FAIL(); goto done; }
    tip_finalize_stage_test_reset();
    if (!private_runtime_mark_refused(&p, &root)) PRIVATE_FAIL();
    tip_finalize_publish_last_advance(1, p.auth.blocks[2].phashBlock->data);
    if (!private_runtime_mark_refused(&p, &root)) PRIVATE_FAIL();
    tip_finalize_publish_last_advance(1, p.auth.blocks[1].phashBlock->data);
    if (chain_evidence_controller_mark_fully_validated_at_tip(&p.auth.authority, &root,
            p.auth.blocks[1].phashBlock) != CEC_OK) PRIVATE_FAIL();
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!private_full_view(&view)) PRIVATE_FAIL();
    tip_finalize_publish_last_advance(1, p.auth.blocks[2].phashBlock->data);
    private_snapshot(&p, true, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
    tip_finalize_stage_test_reset();
    private_snapshot(&p, true, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    return failures;
}


static bool private_seed_valid_publication(struct private_fixture *p)
{
    struct uint256 root;
    memset(root.data, 0x6d, sizeof root.data);
    return private_promote_fixture(&p->auth) &&
           private_set_witness(&p->auth, PRIVATE_VALID) &&
           chain_evidence_controller_mark_fully_validated_at_tip(&p->auth.authority, &root,
               p->auth.blocks[1].phashBlock) == CEC_OK;
}

static int test_private_malformed_stamp_rollback(bool empty)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_rollback")) return 1;
    int failures = 0;
    uint8_t malformed = 0xff;
    struct chain_evidence_controller_view view;
    if (!private_seed_valid_publication(&p) ||
        !private_set_witness(&p.auth, PRIVATE_OLD_VERSION)) { PRIVATE_FAIL(); goto done; }
    bool written = empty ? node_db_exec(&p.auth.ndb,
        "INSERT OR REPLACE INTO node_state(key,value) VALUES('cec.snapshot_evidence',X'')") :
        node_db_state_set(&p.auth.ndb, "cec.snapshot_evidence", &malformed, 1);
    if (!written) {
        PRIVATE_FAIL(); goto done;
    }
    private_snapshot(&p, false, &view);
    if (!private_held_view(&view) || !private_stored_state(&p, "fully_validated"))
        PRIVATE_FAIL();
    if (!node_db_state_delete(&p.auth.ndb, "cec.snapshot_evidence") ||
        !private_fixture_reopen(&p)) { PRIVATE_FAIL(); goto done; }
    private_snapshot(&p, false, &view);
    if (!private_held_view(&view) || !private_stored_state(&p, "background_validating"))
        PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    return failures;
}

static int test_private_state_presence(void)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_presence")) return 1;
    int failures = 0;
    struct node_db *ndb = &p.auth.ndb;
    char key[120];
    memset(key, 'k', sizeof key - 1);
    key[sizeof key - 1] = 0;
    bool present = true;
    if (!node_db_state_contains(ndb, key, &present) || present) PRIVATE_FAIL();
    if (!node_db_state_set(ndb, key, "v", 1) ||
        !node_db_state_contains(ndb, key, &present) || !present) PRIVATE_FAIL();
    int previous = sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, 64);
    if (node_db_state_contains(ndb, key, &present) || present) PRIVATE_FAIL();
    sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, previous);
    private_fixture_close(&p);
    return failures;
}

static int test_private_oversize_published_hash(void)
{
    struct private_fixture p;
    if (!private_fixture_open(&p, "cec_private_long_hash")) return 1;
    int failures = 0;
    uint8_t longer[33] = {0};
    memcpy(longer, p.auth.blocks[1].phashBlock->data, 32);
    if (!private_seed_valid_publication(&p) ||
        !node_db_state_set(&p.auth.ndb, "cec.genesis_coverage_tip", longer, sizeof longer)) {
        PRIVATE_FAIL(); goto done;
    }
    struct chain_evidence_controller_view view;
    private_snapshot(&p, true, &view);
    if (!private_held_view(&view)) PRIVATE_FAIL();
done:
    private_fixture_close(&p);
    return failures;
}

int test_cec_private_witness_authority(void)
{
    int failures = 0;
    if (!chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD)) { fprintf(stderr, "CEC private profile select failed\n"); return 1; }
    for (int i = PRIVATE_VALID; i <= PRIVATE_WRONG_REQUEST; i++)
        failures += test_private_witness_mark_case((enum private_witness_case)i);
    failures += test_private_runtime_pair_required();
    failures += test_private_malformed_stamp_rollback(false);
    failures += test_private_malformed_stamp_rollback(true);
    failures += test_private_state_presence();
    failures += test_private_oversize_published_hash();
    failures += test_private_live_tip_ahead_of_persisted();
    for (int i = ASSISTED_VALID; i <= ASSISTED_BAD_ORIGIN; i++)
        failures += test_private_assisted_reopen((enum assisted_case)i);
    failures += test_private_publication_bound_to_tip();
    failures += test_private_stale_full_reopen();
    chain_params_select(CHAIN_MAIN);
    return failures;
}
