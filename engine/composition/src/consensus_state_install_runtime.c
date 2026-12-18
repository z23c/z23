/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Non-terminal consensus-state installation and recovery. Bundle activation
 * uses the shared admission, publication and snapshot installation authority.
 * Boot request wiring lives in boot_auto_install_bundle.c. */
#include "config/consensus_state_install_runtime.h"
#include "config/boot_wallet_pending_restore.h"
#if defined(_WIN32)
#include <stdio.h>
#include <string.h>
enum wallet_install_reconcile consensus_state_wallet_install_classify(
    struct wallet_sqlite *wallet, struct node_db *node, int datadir_fd,
    bool *generation_present, uint64_t *generation)
{
    (void)wallet; (void)node; (void)datadir_fd;
    (void)generation_present; (void)generation; return WALLET_INSTALL_UNKNOWN;
}
enum wallet_install_reconcile consensus_state_wallet_install_classify_stop(
    struct wallet_sqlite *wallet, struct node_db *node, int fd, bool *present, uint64_t *generation)
{ return consensus_state_wallet_install_classify(wallet, node, fd, present, generation); }
struct zcl_result consensus_state_install_recover_committed(
    struct node_db *ndb, const char *datadir,
    struct consensus_state_install_recovery_result *out)
{
    (void)ndb;
    (void)datadir;
    (void)out;
    return ZCL_ERR(-1, "consensus-state install recovery is not qualified on Windows");
}

struct zcl_result consensus_state_install_from_bundle(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct consensus_state_install_runtime_result *out)
{
    (void)ndb;
    (void)ms;
    (void)bundle_path;
    (void)datadir;
    (void)out;
    return ZCL_ERR(
        -1,
        "consensus-state installation is disabled on Windows until SID/ACL "
        "owner policy and directory-handle-relative activation qualify");
}
struct zcl_result consensus_state_install_from_bundle_guarded(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    struct consensus_state_install_runtime_result *out)
{
    (void)ndb; (void)ms; (void)bundle_path; (void)datadir;
    (void)ws; (void)wallet; (void)out;
    return ZCL_ERR(-1, "wallet cutover is not qualified on Windows");
}
struct zcl_result consensus_state_install_from_bundle_terminal_guarded(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    struct consensus_state_install_runtime_result *out)
{
    return consensus_state_install_from_bundle_guarded(ndb, ms, bundle_path,
                                                       datadir, ws, wallet, out);
}
struct zcl_result consensus_state_install_from_bound_bundle_terminal_old_retry(
    struct node_db *ndb, struct main_state *ms, const char *datadir,
    struct wallet_sqlite *ws, struct wallet *wallet,
    const struct boot_bound_bundle_observation *observation,
    const struct wallet_history_capability *history,
    const struct wallet_cutover_binding *expected,
    struct consensus_state_install_runtime_result *out)
{
    (void)ndb; (void)ms; (void)datadir; (void)ws; (void)wallet;
    (void)observation; (void)history; (void)expected;
    if (out) {
        memset(out, 0, sizeof(*out));
        snprintf(out->reason, sizeof(out->reason), "bound wallet cutover is not qualified on Windows");
    }
    return ZCL_ERR(-1, "bound wallet cutover is not qualified on Windows");
}
struct zcl_result consensus_state_install_from_bundle_terminal_old_retry(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    const struct wallet_cutover_binding *expected,
    struct consensus_state_install_runtime_result *out)
{
    return consensus_state_install_from_bundle_old_retry(ndb, ms, bundle_path, datadir,
                                                         ws, wallet, expected, out);
}
struct zcl_result consensus_state_install_from_bundle_old_retry(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    const struct wallet_cutover_binding *expected,
    struct consensus_state_install_runtime_result *out)
{
    (void)expected;
    return consensus_state_install_from_bundle_guarded(ndb, ms, bundle_path, datadir, ws, wallet, out);
}
#else
#include "boot_cutover_startup_internal.h"
#include "config/boot_datadir_lock.h"
#include "consensus_state_install_terminal_internal.h"
#include "consensus_state_install_authority_internal.h"
#include "consensus_state_install_stage.h"
#include "consensus_state_install_source_receipt.h"
#include "config/boot_internal.h"
#include "wallet/wallet_sqlite.h"
#include "models/wallet_send_once.h"
#include "base/serialize_le.h"
#include "config/boot.h"                              /* node_db, main_state, test-surface decls */
#include "config/boot_consensus_bundle_marker.h"       /* installed-bundle marker */
#include "config/consensus_state_snapshot_install.h"
#include "consensus_state_snapshot_install_internal.h" /* candidate_lease_begin/end */
#include "consensus_state_install_derived_state_internal.h" /* post-install reconciliation */
#include "consensus_state_proof_prefix.h"
#include "chain/chain.h"                              /* block_index, active_chain_at */
#include "chain/checkpoints.h"                        /* get_sha3_utxo_checkpoint */
#include "conditions/checkpoint_rung_install_strand.h" /* the retriable strand refusal */
#include "controllers/sync_controller.h"              /* sapling_tree_persist_pair */
#include "core/serialize.h"                           /* byte_stream */
#include "framework/condition.h"                     /* condition_engine_*_main_state */
#include "jobs/reducer_frontier.h"                    /* reducer_frontier_provable_tip_reset */
#include "jobs/tip_finalize_stage.h"                 /* tip_finalize_stage_warm_authority_caches */
#include "jobs/validate_headers_stage.h"             /* validate_headers_stage_ensure_pass_record */
#include "models/database.h"                          /* node_db state helpers */
#include "sapling/incremental_merkle_tree.h"
#include "services/consensus_state_chain_binding_service.h"
#include "services/consensus_state_publication_cas.h"
#include "services/utxo_mirror_sync_service.h"        /* UTXO_MIRROR_SYNC_CURSOR_KEY */
#include "storage/anchor_kv.h"
#include "storage/coins_kv.h"
#include "storage/consensus_state_bundle_codec.h"
#include "storage/progress_store.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "validation/chainstate.h"                    /* active_chain_at */
#include "validation/main_state.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define ICB_SUBSYS "install_consensus_bundle"
#define ICB_DECISION_RECORD_NAME "consensus_state_publication_decision.v1"
/* ── Containment classification (verbatim from the terminal verb) ──────────── */
static bool icb_same_directory(int target_fd, const char *candidate, bool *same)
{
    *same = false;
    int candidate_fd = open(candidate, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (candidate_fd < 0)
        return errno == ENOENT;
    struct stat target_st;
    struct stat candidate_st;
    bool ok = fstat(target_fd, &target_st) == 0 &&
              fstat(candidate_fd, &candidate_st) == 0;
    if (ok)
        *same = target_st.st_dev == candidate_st.st_dev &&
                target_st.st_ino == candidate_st.st_ino;
    (void)close(candidate_fd);
    return ok;
}
static bool icb_canonical_candidate(int target_fd, const char *home,
                                    bool *canonical)
{
    if (!home || !home[0])
        return true;
    char candidate[PATH_MAX];
    int n = snprintf(candidate, sizeof(candidate), "%s/.zclassic-c23", home);
    if (n <= 0 || (size_t)n >= sizeof(candidate))
        return false;
    bool same = false;
    if (!icb_same_directory(target_fd, candidate, &same))
        return false;
    *canonical = *canonical || same;
    return true;
}
static bool icb_classify_args_ready(const char *datadir, int *out_fd,
                                    bool *out_canonical)
{
    if (out_fd)
        *out_fd = -1;
    if (out_canonical)
        *out_canonical = false;
    return datadir && datadir[0] && out_fd && out_canonical;
}

static int icb_note_home_candidate(int target_fd, const char *home,
                                   bool *have_home, bool *canonical)
{
    if (!home || !home[0])
        return 0;
    *have_home = true;
    return icb_canonical_candidate(target_fd, home, canonical) ? 0 : -1;
}

/* Open the target once and compare directory identities, not spelling. Both the
 * account home and HOME are considered: an altered/unset HOME must not turn the
 * real daily-driver into a copy-proof lane, while test/service homes still
 * receive the same conservative gate. The returned descriptor is also the
 * capability used for the CAS decision record. */
static struct zcl_result icb_datadir_open_classify(const char *datadir,
                                                   int *out_fd,
                                                   bool *out_canonical)
{
    if (!icb_classify_args_ready(datadir, out_fd, out_canonical))
        return ZCL_ERR(-1, "datadir classification arguments are missing");
    int target_fd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (target_fd < 0)
        return ZCL_ERR(-2, "could not open datadir: %s", strerror(errno));
    bool canonical = false;
    bool have_home = false;
    char pwbuf[16384];
    struct passwd pwd;
    struct passwd *pw = NULL;
    const char *account_home = NULL;
    if (getpwuid_r(geteuid(), &pwd, pwbuf, sizeof(pwbuf), &pw) == 0 &&
        pw && pw->pw_dir)
        account_home = pw->pw_dir;
    if (icb_note_home_candidate(target_fd, account_home,
                                &have_home, &canonical) != 0) {
        (void)close(target_fd);
        return ZCL_ERR(-3, "could not resolve account canonical datadir");
    }
    const char *env_home = getenv("HOME");
    if (icb_note_home_candidate(target_fd, env_home,
                                &have_home, &canonical) != 0) {
        (void)close(target_fd);
        return ZCL_ERR(-4, "could not resolve HOME canonical datadir");
    }
    if (!have_home) {
        (void)close(target_fd);
        return ZCL_ERR(-5, "no account or HOME directory for lane authority");
    }
    *out_fd = target_fd;
    *out_canonical = canonical;
    return ZCL_OK;
}
static bool icb_canonical_authorized(const char *authorization)
{
    return authorization && strcmp(authorization, "1") == 0;
}
/* Cutover safety. consensus_state_snapshot_install_activate replaces the coins,
 * anchor and nullifier tables, the reducer logs and deltas, the producer
 * session/receipt tables and the stage cursors of the consensus store, and the
 * node.db utxo mirror and Sapling tree. It does not read or write wallet files. */

/* Tables every consensus store carries from its first open; they hold no chain
 * state of their own (the applied-height frontier is checked separately). */
static const char *const k_icb_bookkeeping_tables[] = {
    "progress_meta", "stage_cursor", "repair_marker"};

static bool icb_is_bookkeeping_table(const char *name)
{
    for (size_t i = 0; i < sizeof(k_icb_bookkeeping_tables) /
                               sizeof(k_icb_bookkeeping_tables[0]); i++)
        if (strcmp(name, k_icb_bookkeeping_tables[i]) == 0)
            return true;
    return false;
}
/* True iff `table` holds chain rows. The two logs a pristine store seeds at
 * genesis count only above height 0. Any SQLite error reads as "has rows" so
 * the caller fails closed. `table` comes from sqlite_master. */
static bool icb_table_has_chain_rows(sqlite3 *db, const char *table)
{
    if (strchr(table, '"'))
        return true;
    bool genesis_log = strcmp(table, "tip_finalize_log") == 0 ||
                       strcmp(table, "utxo_apply_log") == 0;
    char sql[200];
    int n = snprintf(sql, sizeof(sql), "SELECT 1 FROM \"%s\"%s LIMIT 1", table,
                     genesis_log ? " WHERE height > 0" : "");
    sqlite3_stmt *st = NULL;
    if (n <= 0 || (size_t)n >= sizeof(sql) ||
        sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return true;
    int rc = sqlite3_step(st); // raw-sql-ok:read-only-introspection
    sqlite3_finalize(st);
    return rc != SQLITE_DONE;
}
/* The consensus store is empty of chain state iff the applied-height frontier
 * is at most the genesis seed and no table other than the bookkeeping tables
 * holds rows. Deny by default: a table this code does not know, in any schema
 * generation, with rows refuses. A missing table is not evidence of emptiness
 * on its own; only the absence of rows in every table present is. */
static bool icb_store_chain_state_empty(sqlite3 *db)
{
    int32_t applied = 0;
    bool found = false;
    if (!coins_kv_get_applied_height(db, &applied, &found) ||
        (found && applied > 1))
        return false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT name FROM sqlite_master WHERE type='table' AND "
            "name NOT LIKE 'sqlite_%'", -1, &st, NULL) != SQLITE_OK)
        return false;
    bool empty = true;
    int rc;
    while (empty && (rc = sqlite3_step(st)) == SQLITE_ROW) { // raw-sql-ok:read-only-introspection
        const char *name = (const char *)sqlite3_column_text(st, 0);
        empty = name && (icb_is_bookkeeping_table(name) ||
                         !icb_table_has_chain_rows(db, name));
    }
    if (empty && rc != SQLITE_DONE)
        empty = false;
    sqlite3_finalize(st);
    return empty;
}
/* The legacy node.db utxo mirror is empty only when it was read and counted 0.
 * node_db_utxo_count conflates an error with 0, so use the checked count. */
static bool icb_mirror_empty(struct node_db *ndb)
{
    int64_t count = 0;
    return node_db_utxo_count_checked(ndb, &count) && count == 0;
}
/* The canonical-lane owner gate protects a daily-driver's existing chain state.
 * Returns NULL when the cutover is admitted: the owner authorized it, the lane
 * is a copy, or the canonical datadir provably has no prior chain state in its
 * own consensus store and legacy mirror. Otherwise a static refusal reason. */
static const char *icb_cutover_refusal(bool canonical, const char *authorization,
                                       struct node_db *ndb, sqlite3 *progress_db,
                                       int dir_fd)
{
    if (!canonical || icb_canonical_authorized(authorization))
        return NULL;
    if (!progress_db)
        return "the consensus store is not open";
    if (!progress_store_directory_matches_fd(progress_db, dir_fd))
        return "the open consensus store does not belong to this datadir";
    if (!icb_store_chain_state_empty(progress_db))
        return "the datadir holds chain state";
    if (!icb_mirror_empty(ndb))
        return "the legacy utxo mirror is not provably empty";
    return NULL;
}

static struct zcl_result icb_recovery_refuse(const char *reason)
{
    LOG_WARN(ICB_SUBSYS, "committed install recovery refused: %s", reason);
    return ZCL_ERR(-1, "committed install recovery refused: %s; preserve this "
                   "datadir and diagnose a copy before retrying; do not "
                   "reinstall or reset the installed state", reason);
}

/* The prefix belongs to this coins generation, not merely to this directory.
 * Frontiers may have advanced since an unsuccessful marker write; in that
 * case only restore the marker and let the current-frontier owners reconcile
 * their derived stores. Never republish a base-height cache over newer state. */
static bool icb_recovery_provenance(sqlite3 *db,
                                    const struct consensus_state_proof_prefix *p)
{
    uint64_t generation = 0;
    if (!p->authority_generation_present ||
        !coins_kv_get_authority_generation(db, &generation) ||
        generation != p->authority_generation)
        return false;
    if (coins_kv_contains_refold_marker(db))
        return true;
    int32_t seam_height = -1;
    uint8_t root[32], anchors[32], nullifiers[32];
    bool found = false;
    return consensus_state_install_read_assisted_seam(
        db, &seam_height, root, anchors, nullifiers, &found) &&
        found && seam_height == p->height;
}

static bool icb_recovery_at_base(const struct consensus_state_proof_prefix *p,
                                 int durable, int32_t hstar, int32_t served,
                                 const uint8_t tip_hash[32])
{
    return durable == p->height && hstar == p->height && served == p->height &&
           memcmp(tip_hash, p->block_hash, 32) == 0;
}

bool icb_recovery_frontier(sqlite3 *db,
                                 const struct consensus_state_proof_prefix *p,
                                 bool *advanced)
{
    int32_t applied = -1, hstar = -1, served = -1;
    int durable = -1;
    uint8_t tip_hash[32], base_hash[32];
    if (!icb_recovery_provenance(db, p) ||
        !coins_kv_is_proven_authority(db, &applied) ||
        applied <= p->height ||
        !reducer_frontier_compute_hstar(db, &hstar, &served) ||
        hstar < p->height || served < p->height ||
        !tip_finalize_stage_resolve_durable_tip(db, &durable, tip_hash) ||
        durable < p->height || durable >= applied ||
        !tip_finalize_stage_block_hash_at(db, p->height, base_hash) ||
        memcmp(base_hash, p->block_hash, sizeof(base_hash)) != 0)
        return false;
    *advanced = applied > p->height + 1;
    return *advanced || icb_recovery_at_base(p, durable, hstar, served, tip_hash);
}

bool consensus_state_wallet_node_file_matches(sqlite3 *db, int dir_fd)
{
    struct stat named, opened; int moved = 1;
    const char *path = sqlite3_db_filename(db, "main");
    return path && fstatat(dir_fd, "node.db", &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(named.st_mode) && stat(path, &opened) == 0 && S_ISREG(opened.st_mode) &&
        named.st_dev == opened.st_dev && named.st_ino == opened.st_ino &&
        sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK && moved == 0;
}

/* Bind the open wallet and canonical progress singleton to the held datadir. */
static bool icb_wallet_startup_identity(struct wallet_sqlite *wallet,
                                        struct node_db *node, int dir_fd)
{
    return consensus_state_wallet_preflight_identity(wallet, node, dir_fd) &&
        progress_store_directory_matches_fd(progress_store_db(), dir_fd);
}
static enum wallet_install_reconcile icb_wallet_classify(
    struct wallet_sqlite *wallet, struct node_db *node, int dir_fd,
    bool *generation_present, uint64_t *generation, bool stop)
{
    if (!generation_present || !generation) return WALLET_INSTALL_UNKNOWN;
    *generation_present = false; *generation = 0;
    if (!(stop ? boot_wallet_cutover_stop_identity(wallet, node, dir_fd) :
                 icb_wallet_startup_identity(wallet, node, dir_fd))) return WALLET_INSTALL_UNKNOWN;
    struct wallet_cutover_binding b;
    enum wallet_cutover_status s = wallet_sqlite_cutover_read(wallet, &b);
    if (s != WALLET_CUTOVER_ABSENT && s != WALLET_CUTOVER_PENDING)
        return WALLET_INSTALL_UNKNOWN;
    sqlite3 *db = progress_store_db();
    progress_store_tx_lock();
    enum wallet_install_reconcile out = WALLET_INSTALL_UNKNOWN;
    bool present = false; uint64_t gen = 0;
    if (sqlite3_get_autocommit(db) && sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK) {
        if (boot_wallet_authority_generation(db, &present, &gen))
            out = s == WALLET_CUTOVER_ABSENT ? WALLET_INSTALL_ABSENT :
                  icb_wallet_classify_locked(db, &b);
        if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
            if (sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK)
                LOG_ERROR(ICB_SUBSYS, "wallet authority read rollback failed: %s", sqlite3_errmsg(db));
            out = WALLET_INSTALL_UNKNOWN;
        }
    }
    progress_store_tx_unlock();
    if (out != WALLET_INSTALL_UNKNOWN) { *generation_present = present; *generation = gen; }
    return out;
}

enum wallet_install_reconcile consensus_state_wallet_install_classify(
    struct wallet_sqlite *wallet, struct node_db *node, int dir_fd, bool *present, uint64_t *generation)
{ return icb_wallet_classify(wallet, node, dir_fd, present, generation, false); }
enum wallet_install_reconcile consensus_state_wallet_install_classify_stop(
    struct wallet_sqlite *wallet, struct node_db *node, int dir_fd, bool *present, uint64_t *generation)
{ return icb_wallet_classify(wallet, node, dir_fd, present, generation, true); }

static bool icb_finish_derived_install(struct node_db *ndb, sqlite3 *db,
                                     int32_t height, const char *datadir,
                                     const uint8_t artifact_digest[32])
{
    return icb_invalidate_derived_state(ndb, db, height) &&
           icb_reset_utxo_mirror(ndb) &&
           boot_consensus_bundle_marker_write(datadir, height, artifact_digest);
}

struct zcl_result consensus_state_install_recover_committed(
    struct node_db *ndb, const char *datadir,
    struct consensus_state_install_recovery_result *out)
{
    struct consensus_state_install_recovery_result result = {.height = -1};
    if (out)
        *out = result;
    sqlite3 *db = progress_store_db();
    int dir_fd = -1;
    bool canonical = false;
    struct zcl_result opened =
        icb_datadir_open_classify(datadir, &dir_fd, &canonical);
    if (!opened.ok)
        return opened;
    bool bound = db && progress_store_directory_matches_fd(db, dir_fd);
    (void)close(dir_fd);
    if (!bound)
        return icb_recovery_refuse("consensus store/datadir identity mismatch");
    struct consensus_state_proof_prefix prefix;
    progress_store_tx_lock();
    bool loaded = consensus_state_proof_prefix_load(db, &prefix);
    progress_store_tx_unlock();
    if (!loaded)
        return icb_recovery_refuse("installed prefix is unreadable or malformed");
    if (!prefix.present)
        return ZCL_OK;
    result.height = prefix.height;
    if (boot_consensus_bundle_marker_exists(datadir)) {
        if (!boot_consensus_bundle_marker_matches(
                datadir, prefix.height, prefix.artifact_digest))
            return icb_recovery_refuse("installed marker contradicts committed prefix");
        if (out)
            *out = result;
        return ZCL_OK; /* Compatible with matching pre-generation markers. */
    }
    if (!prefix.authority_generation_present)
        return icb_recovery_refuse("legacy prefix lacks an install generation binding");
    progress_store_tx_lock();
    bool coherent = icb_recovery_frontier(db, &prefix, &result.advanced);
    progress_store_tx_unlock();
    if (!coherent)
        return icb_recovery_refuse("install generation, provenance or frontier mismatch");
    bool repaired = result.advanced
        ? boot_consensus_bundle_marker_write(datadir, prefix.height,
                                             prefix.artifact_digest)
        : icb_finish_derived_install(ndb, db, prefix.height, datadir,
                                     prefix.artifact_digest);
    if (!repaired)
        return icb_recovery_refuse("post-install derived reconciliation or marker write failed");
    result.recovered = true;
    if (out)
        *out = result;
    LOG_INFO(ICB_SUBSYS, "recovered committed install h=%d advanced=%d; "
             "consensus generation and state preserved", prefix.height,
             result.advanced);
    return ZCL_OK;
}
/* True iff this node's validated header chain has reached `height` and the block
 * at that height on the selected header chain carries `block_hash`. The assisted
 * above-checkpoint chain-binding needs the bundle-height header (and its Sapling
 * frontier) present; a fresh FRESHEST bundle deferred here retries, never .fails.
 * Read-only header-chain walk — no chain mutation. */
static bool install_bundle_header_ready(struct main_state *ms, int32_t height,
                                        const uint8_t block_hash[32])
{
    if (!ms || height < 0)
        return false;
    struct block_index *header = ms->pindex_best_header;
    if (!header || header->nHeight < height)
        return false;
    struct block_index *at = block_index_get_ancestor(header, (int)height);
    return at && at->phashBlock &&
           memcmp(at->phashBlock->data, block_hash, 32) == 0;
}
/* Baked-rung checkpoint authority. For a bundle sitting at EXACTLY a baked
 * ladder rung height strictly above the keystone, substitute that rung's
 * compiled commitment (height, block_hash, Sapling frontier height + root) as
 * the chain-binding trust root, in place of the keystone authority. The keystone
 * branch in the caller is untouched: this is a no-op for a keystone-height or
 * any other bundle, and for an unbaked placeholder rung. The chain-binding
 * predicate still demands the manifest's own block_hash and Sapling frontier
 * reproduce these byte-for-byte, so a tampered bundle gets no substitution. */
static void install_fill_rung_checkpoint_authority(
    struct consensus_state_checkpoint_authority *auth,
    const struct rom_state_checkpoint *keystone, int32_t bundle_height)
{
    if (!keystone || bundle_height <= keystone->height)
        return;
    const struct rom_state_checkpoint *rung =
        consensus_state_baked_trust_root_for_height(bundle_height);
    if (!rung)
        return;
    auth->available = true;
    auth->height = rung->height;
    memcpy(auth->block_hash, rung->block_hash, 32);
    auth->sapling_frontier_height = (int32_t)rung->sapling_frontier_height;
    memcpy(auth->sapling_frontier_root, rung->sapling_frontier_root, 32);
}
/* Assisted (above-checkpoint FRESHEST-bundle) admission is owner-approved and
 * default ON. The env kill switch ZCL_INSTALL_ASSISTED=0 forces it OFF, in which
 * case an above-checkpoint bundle gets no assisted opt-in and refuses at the
 * chain-binding -4 gate exactly as before this feature. The canonical-lane
 * ZCL_DEPLOY_ALLOW_CANONICAL guard is enforced UPSTREAM (see the classification
 * block), so the sovereign lane is untouched. */
static bool install_assisted_opt_in(void)
{
    const char *kill = getenv("ZCL_INSTALL_ASSISTED");
    return !(kill && strcmp(kill, "0") == 0);
}
/* (2b) Deferral gate — distinguish a RETRIABLE WAIT from a genuine refusal.
 * The bundle has already passed strict admission (byte integrity + manifest
 * self-bind) above, so a flipped-byte / corrupt bundle never reaches here.
 * When this is the compiled-checkpoint bundle (manifest sits at exactly the
 * compiled checkpoint height) BUT this node's validated header chain has not
 * yet reached the checkpoint block, the below-checkpoint chain-binding
 * predicates cannot bind yet — NOT because the bundle is bad, but because the
 * node has not caught up. Refuse WITHOUT the state_installed flag and mark it
 * retriable so the boot seam does not permanently .fail a good bundle; the
 * install retries (this session's condition OR a future boot) once the
 * checkpoint header is genuinely on-chain. A non-checkpoint bundle, or one
 * whose header IS present, falls through to the unchanged full gate. */
/* Record a retriable header wait: refuse WITHOUT the state_installed flag and
 * mark it retriable, naming the height the validated header chain must reach. */
static void install_note_header_wait(
    struct main_state *ms, const char *what, int32_t want_height,
    struct consensus_state_install_runtime_result *out, struct zcl_result *rc)
{
    out->retriable_headers_not_ready = true;
    int hdr_h = (ms->pindex_best_header)
                    ? ms->pindex_best_header->nHeight : -1;
    *rc = ZCL_ERR(-2,
                  "%s bundle deferred: validated header chain has not yet "
                  "reached height %d (header frontier h=%d) — retriable wait, "
                  "not a bundle rejection", what, (int)want_height, hdr_h);
}

/* Compiled-keystone bundle: wait for the keystone checkpoint header. */
static bool install_defer_keystone(
    struct main_state *ms, const struct consensus_state_bundle_manifest *mf,
    struct consensus_state_install_runtime_result *out, struct zcl_result *rc)
{
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    const struct rom_state_checkpoint *rom = get_rom_state_checkpoint();
    bool checkpoint_bundle = cp && rom && cp->height == rom->height &&
                             mf->height == (int32_t)cp->height;
    if (!checkpoint_bundle || !ms)
        return false;
    (void)consensus_state_install_restore_checkpoint_header_frontier(ms);
    if (consensus_state_checkpoint_header_ready(ms))
        return false;
    install_note_header_wait(ms, "checkpoint", cp->height, out, rc);
    return true;
}

/* Baked ladder rung above the keystone: same retriable deferral at the RUNG
 * height/hash, independent of the assisted opt-in (a rung is sovereign, not
 * assisted). Until this node's validated header chain owns the rung block the
 * checkpoint-authority bind cannot run; that is a wait, never a permanent .fail. */
static bool install_defer_rung(
    struct main_state *ms, const struct consensus_state_bundle_manifest *mf,
    struct consensus_state_install_runtime_result *out, struct zcl_result *rc)
{
    const struct rom_state_checkpoint *rom = get_rom_state_checkpoint();
    if (!rom || !ms || mf->height <= rom->height)
        return false;
    const struct rom_state_checkpoint *rung =
        consensus_state_baked_trust_root_for_height(mf->height);
    if (!rung || install_bundle_header_ready(ms, rung->height,
                                             rung->block_hash))
        return false;
    install_note_header_wait(ms, "baked-rung", rung->height, out, rc);
    return true;
}

/* Assisted above-checkpoint FRESHEST bundle: same retriable deferral, generalized
 * from the checkpoint height to the BUNDLE height, only when the assisted opt-in
 * is on (the sovereign lane is untouched). */
static bool install_defer_assisted(
    struct main_state *ms, const struct consensus_state_bundle_manifest *mf,
    struct consensus_state_install_runtime_result *out, struct zcl_result *rc)
{
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    bool above_checkpoint_bundle = cp && mf->height > (int32_t)cp->height;
    if (!above_checkpoint_bundle || !install_assisted_opt_in() || !ms ||
        install_bundle_header_ready(ms, mf->height, mf->block_hash))
        return false;
    install_note_header_wait(ms, "assisted", mf->height, out, rc);
    return true;
}

static bool install_defer_until_headers_ready(
    struct main_state *ms, const struct consensus_state_bundle_manifest *mf,
    struct consensus_state_install_runtime_result *out, struct zcl_result *rc)
{
    return install_defer_keystone(ms, mf, out, rc) ||
           install_defer_rung(ms, mf, out, rc) ||
           install_defer_assisted(ms, mf, out, rc);
}
static struct consensus_state_install_runtime_result *icb_install_result_begin(
    struct consensus_state_install_runtime_result *out,
    struct consensus_state_install_runtime_result *local)
{
    if (!out)
        out = local;
    memset(out, 0, sizeof(*out));
    out->status = CONSENSUS_INSTALL_REFUSED;
    out->height = -1;
    out->hstar = -1;
    return out;
}

static bool icb_bundle_paths_present(const char *bundle_path,
                                     const char *datadir)
{
    return bundle_path && bundle_path[0] && datadir && datadir[0];
}

static enum consensus_state_target_lane icb_install_target_lane(bool canonical)
{
    return canonical ? CONSENSUS_STATE_TARGET_LANE_CANONICAL
                     : CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
}

static struct zcl_result icb_install_note_cutover_refusal(
    struct consensus_state_install_runtime_result *out, const char *datadir,
    const char *refusal)
{
    if (!refusal)
        return ZCL_OK;
    out->owner_gate_refused = true;
    return ZCL_ERR(-1,
                   "datadir %s is the canonical lane and %s; set "
                   "ZCL_DEPLOY_ALLOW_CANONICAL=1 to cut over the daily-driver, "
                   "or run the install on a dev/copy datadir first", datadir,
                   refusal);
}

static struct zcl_result icb_install_admit_receipt(
    struct consensus_state_artifact_evidence **artifact, int dir_fd,
    const char *bundle_path, const char *datadir, struct main_state *ms,
    struct icb_terminal_context *terminal,
    const uint8_t *whole, const uint8_t *logical,
    struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_source_receipt *receipt,
    struct consensus_state_install_runtime_result *out)
{
    /* (2) Admit + strictly validate the immutable bundle and retain the
     *     manifest/digests just verified at open (no redundant rehash). */
    uint8_t got_logical[32], got_whole[32];
    struct zcl_result admitted = consensus_state_artifact_evidence_open_verified(
        bundle_path, dir_fd, artifact, manifest, got_logical, got_whole, NULL);
    if (!admitted.ok)
        return ZCL_ERR(admitted.code, "bundle admission/validation failed: %s",
                       admitted.message);
    if (whole && (!logical || memcmp(whole, got_whole, 32) != 0 ||
                  memcmp(logical, got_logical, 32) != 0))
        return ZCL_ERR(-1, "retained bundle differs from the admitted source");
    struct zcl_result rc = terminal ? icb_terminal_prepare(terminal, datadir, ms, manifest) : ZCL_OK;
    if (!rc.ok) return rc;
    /* Every deferral path sets rc to a non-ok -2 (install_note_header_wait), so
     * returning it makes the caller take the same early exit as before. */
    if (install_defer_until_headers_ready(ms, manifest, out, &rc))
        return rc;
    /* (3) Read the producer source receipt from the pinned bundle handle. */
    struct consensus_state_bundle_manifest leased;
    uint8_t receipt_digest[32];
    sqlite3 *bundle_db = NULL;
    bool leased_ok = consensus_state_artifact_evidence_candidate_lease_begin(
        *artifact, &leased, receipt_digest, &bundle_db);
    bool read_ok = leased_ok && icb_read_source_receipt(bundle_db, receipt);
    if (leased_ok)
        consensus_state_artifact_evidence_candidate_lease_end(*artifact);
    if (!read_ok)
        return ZCL_ERR(-1,
                       "could not read the producer source receipt from the "
                       "bundle");
    return ZCL_OK;
}

static struct zcl_result icb_install_admit_through_receipt(
    const char *bundle_path, const char *datadir,
    struct node_db *ndb, struct main_state *ms, int *dir_fd,
    struct consensus_state_artifact_evidence **artifact,
    struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_source_receipt *receipt,
    struct icb_terminal_context *terminal,
    const uint8_t *whole, const uint8_t *logical,
    enum consensus_state_target_lane *lane,
    struct consensus_state_install_runtime_result *out)
{
    bool canonical = false;
    /* (1) Containment: descriptor-classify the target once, then retain that
     * exact directory capability through the CAS decision write. */
    struct zcl_result classified =
        icb_datadir_open_classify(datadir, dir_fd, &canonical);
    if (!classified.ok)
        return ZCL_ERR(classified.code, "datadir lane classification failed: %s",
                       classified.message);
    struct zcl_result rc = icb_install_note_cutover_refusal(
        out, datadir,
        icb_cutover_refusal(canonical, getenv("ZCL_DEPLOY_ALLOW_CANONICAL"), ndb,
                            progress_store_db(), *dir_fd));
    if (!rc.ok)
        return rc;
    *lane = icb_install_target_lane(canonical);
    return icb_install_admit_receipt(artifact, *dir_fd, bundle_path, datadir, ms,
                                     terminal, whole, logical, manifest, receipt, out);
}

static void icb_install_prepare_chain_binding(
    struct consensus_state_chain_binding_request *chain_req,
    struct main_state *ms, struct consensus_state_artifact_evidence *artifact,
    enum consensus_state_target_lane lane, int32_t manifest_height)
{
    /* (3b) Boot-order warm: this runs BEFORE tip_finalize_stage_init, so the
     * runtime authority pair + provable-tip cache the chain-binding evidence
     * consults are still unpublished and every target — copy or live — would
     * refuse "selected frontier changed or is not durable" regardless of durable
     * truth. Warm from the durable store with the same primitives the stage init
     * uses; a genuinely torn target still refuses on real durable disagreement. */
    tip_finalize_stage_warm_authority_caches(
        progress_store_db(),
        ms ? active_chain_tip(&ms->chain_active) : NULL, "install_runtime_warm");
    *chain_req = (struct consensus_state_chain_binding_request){
        .main = ms, .artifact = artifact, .target_lane = lane,
    };
    const struct sha3_utxo_checkpoint *sha3_cp = get_sha3_utxo_checkpoint();
    const struct rom_state_checkpoint *rom_cp = get_rom_state_checkpoint();
    /* (3c) Compiled-checkpoint content authority. A snapshot-seeded target floors
     * its block index / header-pass / script-validate logs ABOVE the checkpoint
     * height, so the checkpoint block and its Sapling source are never
     * materialized there — every below-checkpoint chain-binding predicate would
     * refuse on absent index evidence even for the byte-correct compiled
     * checkpoint bundle. Feed the compiled SHA3 checkpoint (height + block_hash)
     * and the compiled ROM keystone (Sapling frontier root + height) as the
     * substitute trust root. The binding decision uses it ONLY when the bundle
     * sits at exactly this height and reproduces this content byte-for-byte; a
     * bundle at any other height, or one that disagrees, is unaffected. */
    if (sha3_cp && rom_cp && sha3_cp->height == rom_cp->height) {
        chain_req->checkpoint_authority.available = true;
        chain_req->checkpoint_authority.height = sha3_cp->height;
        memcpy(chain_req->checkpoint_authority.block_hash, sha3_cp->block_hash, 32);
        chain_req->checkpoint_authority.sapling_frontier_height =
            (int32_t)rom_cp->sapling_frontier_height;
        memcpy(chain_req->checkpoint_authority.sapling_frontier_root,
               rom_cp->sapling_frontier_root, 32);
    }
    install_fill_rung_checkpoint_authority(&chain_req->checkpoint_authority,
                                           rom_cp, manifest_height);
    /* (3c-assisted) Opt in to the FRESHEST above-checkpoint borrowed-state tier.
     * The chain-binding assisted relaxation only fires when this is on AND the
     * bundle sits strictly above the compiled checkpoint; it needs the compiled
     * checkpoint present as the eventual promotion anchor. Default ON (owner-
     * approved BOOM posture); ZCL_INSTALL_ASSISTED=0 forces it off → an above-
     * checkpoint bundle then refuses at -4 exactly as before. */
    chain_req->allow_assisted_above_checkpoint =
        install_assisted_opt_in() && sha3_cp &&
        manifest_height > (int32_t)sha3_cp->height;
}

static bool icb_header_pass_record_missing(bool want, struct main_state *ms,
                                           int32_t height)
{
    return want && ms &&
           !validate_headers_stage_ensure_pass_record(ms, height);
}

static bool icb_chain_binding_refusal_retriable(
    const struct consensus_state_chain_binding_request *chain_req, int cb)
{
    /* Retriable classification — from the chain-binding refusal CODE
     * (consensus_state_chain_binding_decide returns -3..-11), not the pass
     * record alone. -3 (selected frontier not durable — e.g. the coins tip is
     * not yet trust-rooted) is SOLUTION-INDEPENDENT (proof-5's actual
     * refusal), so it MUST stay retriable even AFTER the fetch mints the
     * checkpoint pass record — the prior "no pass record" test flipped an
     * identical -3 to non-retriable the instant the solution landed, so
     * boot_auto_install_bundle wrote .failed on the byte-good bundle and
     * autodetect skipped it FOREVER (cure permanently dead). -4/-11 are
     * header-bootstrap-dependent (retriable while the pass record is absent);
     * below-checkpoint CONTENT/keystone mismatches (-5..-10) are genuine
     * rejections and fall through to .fail. */
    bool no_pass_record = false;
    if (chain_req->checkpoint_authority.available) {
        struct uint256 cp_hash;
        memcpy(cp_hash.data, chain_req->checkpoint_authority.block_hash, 32);
        no_pass_record = !validate_headers_stage_has_pass_record(
            chain_req->checkpoint_authority.height, &cp_hash);
    }
    bool content_refusal = (cb <= -5 && cb >= -10);
    return cb == -3 || (!content_refusal && no_pass_record);
}

static int icb_install_run_publication(
    const struct consensus_state_chain_binding_request *chain_req,
    struct main_state *ms, struct consensus_state_artifact_evidence *artifact,
    const struct consensus_state_source_receipt *receipt,
    enum consensus_state_target_lane lane, int dir_fd,
    struct main_state *prev_singleton,
    struct consensus_state_install_runtime_result *out,
    struct zcl_result *chain_built_out, struct zcl_result *cas_out,
    struct consensus_state_publication_decision_record *decision,
    bool *used_checkpoint_authority, bool *used_assisted_authority)
{
    struct consensus_state_chain_evidence *chain_evidence = NULL;
    struct zcl_result chain_built =
        consensus_state_chain_evidence_build(chain_req, &chain_evidence);
    *used_checkpoint_authority =
        chain_built.ok &&
        consensus_state_chain_evidence_used_checkpoint_authority(chain_evidence);
    *used_assisted_authority =
        chain_built.ok &&
        consensus_state_chain_evidence_used_assisted_authority(chain_evidence);
    *cas_out = ZCL_ERR(-1, "chain evidence unavailable");
    if (chain_built.ok) {
        struct consensus_state_publication_cas_request cas_req = {
            .main = ms, .artifact = artifact,
            .chain_evidence = chain_evidence,
            .source_receipt = receipt, .target_lane = lane,
            .output_dir_fd = dir_fd,
            .output_name = ICB_DECISION_RECORD_NAME,
        };
        *cas_out = consensus_state_publication_cas_run(&cas_req, decision);
    }
    condition_engine_set_main_state(prev_singleton);
    if (chain_evidence)
        consensus_state_chain_evidence_free(chain_evidence);
    *chain_built_out = chain_built;
    if (!chain_built.ok) {
        if (icb_chain_binding_refusal_retriable(chain_req, chain_built.code))
            out->retriable_headers_not_ready = true;
        return -1;
    }
    return 0;
}

static struct zcl_result icb_install_require_durable_admit(
    const struct zcl_result *cas,
    const struct consensus_state_publication_decision_record *decision,
    int dir_fd, struct consensus_state_publication_decision_record *durable)
{
    if (!cas->ok)
        return ZCL_ERR(cas->code, "publication CAS run failed: %s", cas->message);
    if (decision->decision != CONSENSUS_PUBLICATION_ADMIT)
        return ZCL_ERR(-1, "publication CAS did not ADMIT (refusal=%s): %s",
                       consensus_state_publication_refusal_name(decision->refusal),
                       decision->reason);
    struct zcl_result loaded = consensus_state_publication_cas_load(
        dir_fd, ICB_DECISION_RECORD_NAME, durable);
    if (!loaded.ok)
        return ZCL_ERR(loaded.code,
                       "durable publication ADMIT could not be reloaded exactly: %s",
                       loaded.message);
    if (memcmp(durable->decision_digest, decision->decision_digest, 32) != 0)
        return ZCL_ERR(-1, "durable publication ADMIT changed between write and load");
    return ZCL_OK;
}

static bool icb_copy_validated_header_sapling_root(const struct block_index *at,
                                                   const uint8_t block_hash[32],
                                                   uint8_t root_out[32])
{
    struct uint256 zero_root;
    memset(&zero_root, 0, sizeof(zero_root));
    if (at && at->phashBlock &&
        memcmp(at->phashBlock->data, block_hash, 32) == 0 &&
        memcmp(at->hashFinalSaplingRoot.data, zero_root.data, 32) != 0) {
        memcpy(root_out, at->hashFinalSaplingRoot.data, 32);
        return true;
    }
    return false;
}

/* (4b) CHECKPOINT_CONTENT authority input. If this node's validated header
 * chain owns the compiled SHA3 UTXO checkpoint block, read that header's
 * PoW-committed hashFinalSaplingRoot so activate can bind a checkpoint-content
 * bundle's Sapling tip frontier to PoW. An absent / mismatched / zero-root
 * header leaves the authority unavailable: a content-matching bundle then only
 * VERIFY-CONTAINS, never activates on an unverifiable root. This never gates
 * the receipt authority, which needs no header. */
static bool icb_install_checkpoint_sapling_root(struct main_state *ms,
                                                uint8_t root_out[32])
{
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    if (!cp || !ms)
        return false;
    return icb_copy_validated_header_sapling_root(
        active_chain_at(&ms->chain_active, cp->height), cp->block_hash,
        root_out);
}

/* (4b-assisted) ASSISTED authority input. When the chain-binding admitted via
 * the assisted above-checkpoint tier, read the BUNDLE-height header's PoW-
 * committed hashFinalSaplingRoot from this node's own validated header chain
 * so activate can bind the borrowed bundle's shielded TIP frontier to PoW at
 * the bundle height (not the compiled checkpoint height). A headers-first node
 * may have its connected chain floored at genesis, so resolve via the header
 * chain (pindex_best_header ancestor), not active_chain_at. An absent /
 * mismatched / zero-root header leaves the ASSISTED authority unavailable → a
 * VERIFIED_CONTAINED refusal, never an install on an unverifiable root. */
static bool icb_install_assisted_sapling_root(
    struct main_state *ms, bool used_assisted_authority,
    bool used_checkpoint_authority, int32_t height,
    const uint8_t block_hash[32], uint8_t root_out[32])
{
    if (!used_assisted_authority || used_checkpoint_authority || !ms)
        return false;
    struct block_index *hdr = ms->pindex_best_header;
    struct block_index *at = (hdr && hdr->nHeight >= height)
        ? block_index_get_ancestor(hdr, (int)height)
        : NULL;
    return icb_copy_validated_header_sapling_root(at, block_hash, root_out);
}

struct icb_wallet_guard { struct wallet_sqlite *ws; struct wallet *wallet;
    const struct wallet_cutover_binding *expected;
    const uint8_t *expected_whole; const uint8_t *expected_logical;
    const struct boot_bound_bundle_observation *observation; };

bool icb_wallet_old_authority_locked(sqlite3 *db,
    const struct consensus_state_publication_decision_record *decision,
    struct wallet_cutover_binding *binding)
{
    bool present = false, ok = false;
    uint64_t generation = 0; int32_t height = -1; uint8_t hash[32];
    if (sqlite3_get_autocommit(db) &&
        sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK) {
        ok = boot_wallet_authority_generation(db, &present, &generation) &&
             consensus_state_publication_cas_capture_frontier_locked(db, &height, hash) &&
             consensus_state_publication_cas_decision_is_current(decision, height, hash);
        if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
            if (sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK)
                LOG_ERROR(ICB_SUBSYS, "wallet authority snapshot rollback failed: %s", sqlite3_errmsg(db));
            ok = false;
        }
    }
    if (!ok || generation == UINT64_MAX) return false;
    binding->old_generation_present = present; binding->old_generation = generation;
    binding->old_height = height; memcpy(binding->old_hash, hash, 32);
    return true;
}
static bool icb_wallet_old_authority(sqlite3 *db,
    const struct consensus_state_publication_decision_record *decision,
    struct wallet_cutover_binding *binding)
{
    progress_store_tx_lock();
    bool ok = icb_wallet_old_authority_locked(db, decision, binding);
    progress_store_tx_unlock();
    return ok;
}

static bool icb_wallet_prepare_locked(const struct icb_wallet_guard *guard,
                                      struct wallet_cutover_binding *binding)
{
    struct wallet *w = guard->wallet;
    zcl_mutex_lock(&w->cs);
    struct wallet_readiness ready = wallet_readiness_get_locked(w);
    bool ok = ready.state == WALLET_READINESS_UNKNOWN &&
        wallet_sqlite_cutover_prepare_preserving_cursor(guard->ws, w, binding);
    zcl_mutex_unlock(&w->cs);
    return ok;
}

static bool icb_wallet_commit_fence(struct node_db *node,
    const struct icb_wallet_guard *guard, struct wallet_cutover_binding *binding)
{
    if (!node || !node->db || !guard || !guard->ws || !guard->wallet ||
        guard->ws->db != node->db || !sqlite3_get_autocommit(node->db) ||
        !boot_cutover_journal_durable(node->db)) return false;
    int previous_sync = db_wallet_send_once_sync_level(node);
    if (!boot_cutover_raise_sync(node, previous_sync)) return false;
    bool ok = icb_wallet_prepare_locked(guard, binding);
    bool restored = boot_cutover_set_sync(node, previous_sync);
    if (!restored) LOG_ERROR(ICB_SUBSYS, "wallet sync-mode restoration failed");
    if (!ok || !restored || !sqlite3_get_autocommit(guard->ws->db)) return false;
    struct wallet_cutover_binding reread;
    return wallet_sqlite_cutover_read(guard->ws, &reread) == WALLET_CUTOVER_PENDING &&
        wallet_cutover_binding_equal(&reread, binding);
}

static bool icb_wallet_old_fence_matches(const struct icb_wallet_guard *guard,
    struct node_db *node, int dir_fd, enum wallet_cutover_status status,
    const struct wallet_cutover_binding *existing)
{
    zcl_mutex_lock(&guard->wallet->cs);
    bool pending = wallet_readiness_get_locked(guard->wallet).state == WALLET_READINESS_PENDING;
    zcl_mutex_unlock(&guard->wallet->cs);
    if (!pending || status != WALLET_CUTOVER_PENDING ||
        !wallet_cutover_binding_equal(existing, guard->expected)) return false;
    bool present = false; uint64_t generation = 0;
    return consensus_state_wallet_install_classify(guard->ws, node, dir_fd,
        &present, &generation) == WALLET_INSTALL_OLD;
}

static bool icb_wallet_fence_ready(struct node_db *node, struct main_state *main, int dir_fd,
    const struct icb_wallet_guard *guard,
    const struct consensus_state_bundle_manifest *manifest,
    const struct consensus_state_publication_decision_record *decision)
{
    return guard && guard->ws && guard->wallet && manifest && decision &&
        boot_wallet_cutover_startup_context_matches(node, guard->ws, guard->wallet, main) &&
        icb_wallet_startup_identity(guard->ws, node, dir_fd) &&
        sqlite3_get_autocommit(guard->ws->db);
}

static bool icb_wallet_fence(struct node_db *node, struct main_state *main, int dir_fd,
    const struct icb_wallet_guard *guard,
    const struct consensus_state_bundle_manifest *manifest,
    const struct consensus_state_publication_decision_record *decision,
    struct wallet_cutover_binding *binding)
{
    if (!icb_wallet_fence_ready(node, main, dir_fd, guard, manifest, decision)) return false;
    struct wallet_cutover_binding existing;
    enum wallet_cutover_status status = wallet_sqlite_cutover_read(guard->ws, &existing);
    if (guard->expected) {
        if (!icb_wallet_old_fence_matches(guard, node, dir_fd, status, &existing)) return false;
    } else if (status != WALLET_CUTOVER_ABSENT) return false;
    if (guard->observation && !guard->expected) {
        return boot_bound_wallet_fence(node, main, guard->ws, guard->wallet, decision, manifest,
            guard->observation->snapshot_sha3, guard->observation->history_manifest_root, binding);
    }
    memset(binding, 0, sizeof(*binding));
    if (!icb_wallet_old_authority(progress_store_db(), decision, binding)) return false;
    binding->target_height = manifest->height;
    memcpy(binding->target_hash, manifest->block_hash, 32);
    memcpy(binding->artifact_digest, manifest->artifact_digest, 32);
    if (guard->observation) {
        binding->history_identity_present = true;
        memcpy(binding->snapshot_whole_sha3, guard->observation->snapshot_sha3, 32);
        memcpy(binding->history_manifest_root, guard->observation->history_manifest_root, 32);
    }
    if (guard->expected)
        return wallet_cutover_binding_equal(binding, guard->expected);
    return icb_wallet_commit_fence(node, guard, binding);
}
#ifdef ZCL_TESTING
static void (*icb_after_wallet_fence_hook)(void *);
static void *icb_after_wallet_fence_context;
void consensus_state_install_test_after_wallet_fence(void (*hook)(void *), void *context)
{
    icb_after_wallet_fence_hook = hook;
    icb_after_wallet_fence_context = context;
}
static void (*icb_after_commit_hook)(void *);
static void *icb_after_commit_context;
void consensus_state_install_test_after_commit(void (*hook)(void *), void *context)
{
    icb_after_commit_hook = hook;
    icb_after_commit_context = context;
}
#endif

static struct zcl_result icb_install_activate_and_finish(
    struct node_db *ndb, const char *bundle_path, const char *datadir,
    const struct consensus_state_bundle_manifest *manifest,
    const struct consensus_state_publication_decision_record *durable,
    int dir_fd, bool checkpoint_root_from_header,
    const uint8_t checkpoint_sapling_root[32], bool used_assisted_authority,
    bool used_checkpoint_authority, bool assisted_root_from_header,
    const uint8_t assisted_sapling_root[32],
    const struct wallet_cutover_binding *binding,
    const struct icb_terminal_context *terminal,
    struct consensus_state_install_runtime_result *out)
{
    /* (5) ADMIT — atomically install the complete state. */
    struct consensus_state_activate_request areq;
    memset(&areq, 0, sizeof(areq));
    areq.bundle_path = bundle_path;
    memcpy(areq.expected_artifact_receipt_digest,
           durable->artifact_receipt_digest, 32);
    areq.expected_height = manifest->height;
    memcpy(areq.expected_block_hash, manifest->block_hash, 32);
    areq.publication_decision = durable;
    if (binding) {
        areq.check_old_generation = true;
        areq.old_generation_present = binding->old_generation_present;
        areq.old_generation = binding->old_generation;
    }
    if (terminal && terminal->prepared) {
        areq.island_window = terminal->window;
        areq.island_window_count = ISLAND_ANCHOR_WINDOW;
    }
    areq.datadir_fd = dir_fd;
    areq.datadir_display = datadir;
    areq.checkpoint_sapling_root_from_validated_header =
        checkpoint_root_from_header;
    memcpy(areq.checkpoint_sapling_root, checkpoint_sapling_root, 32);
    /* Assisted tier — the exact regression-guarded expression: set ONLY when the
     * chain-binding used the assisted relaxation AND did NOT use compiled-
     * checkpoint authority. A sovereign install (cp_auth / self-validated) always
     * has used_assisted_authority=false here, so assisted_tier stays false and the
     * activate stamps self_folded → SOVEREIGN. The activate re-resolves the
     * ASSISTED authority from this flag + the Sapling bind below (defense in
     * depth) before withholding self_folded. */
    areq.assisted_tier = used_assisted_authority && !used_checkpoint_authority;
    areq.assisted_sapling_root_from_validated_header = assisted_root_from_header;
    memcpy(areq.assisted_sapling_root, assisted_sapling_root, 32);
    struct consensus_state_activate_result ares;
    if (!consensus_state_snapshot_install_activate(progress_store_db(), &areq,
                                                   &ares)) {
        out->status = ares.status; /* VERIFIED_CONTAINED / COMMIT_OUTCOME_UNKNOWN */
        return ZCL_ERR(-1, "activation install failed after ADMIT: %s",
                       ares.reason);
    }
    /* The atomic swap committed. From here every failure is post-install: the
     * state IS on disk, so mark it so callers never fall through to a wipe. */
    out->state_installed = true;
    out->status = ares.status; /* CONSENSUS_INSTALL_ACTIVATED */
    out->height = manifest->height;
    out->hstar = ares.hstar;
#ifdef ZCL_TESTING
    if (icb_after_commit_hook) icb_after_commit_hook(icb_after_commit_context);
#endif
    /* (6) Post-install: invalidate the derived stores that live OUTSIDE the
     * activated kernel store (consensus.db) — the persisted Sapling tree pair +
     * the in-process provable-tip cache — and verify the installed coin tip
     * matches the bundle height. A mismatch means the install did not land where
     * the ADMIT record says — refuse loudly rather than continue onto an
     * inconsistent kernel. */
    if (!icb_finish_derived_install(ndb, progress_store_db(), manifest->height,
                                   datadir, manifest->artifact_digest))
        return ZCL_ERR(-1,
                       "post-install reconciliation or marker write failed; "
                       "installed state is preserved and boot will retry "
                       "reconciliation without reactivation — see ERROR log above");
    out->marker_written = true;
    snprintf(out->reason, sizeof(out->reason), "%s", ares.reason);
    return ZCL_OK;
}

static struct zcl_result icb_install_commit_admitted(
    struct node_db *ndb, struct main_state *ms,
    struct consensus_state_artifact_evidence **artifact,
    const char *bundle_path, const char *datadir, int dir_fd,
    const struct consensus_state_bundle_manifest *manifest,
    const struct zcl_result *cas,
    const struct consensus_state_publication_decision_record *decision,
    bool used_assisted_authority, bool used_checkpoint_authority,
    const struct icb_wallet_guard *guard,
    const struct icb_terminal_context *terminal,
    struct consensus_state_install_runtime_result *out)
{
    struct consensus_state_publication_decision_record durable_decision;
    struct zcl_result rc = icb_install_require_durable_admit(
        cas, decision, dir_fd, &durable_decision);
    struct wallet_cutover_binding binding;
    if (rc.ok && guard && !icb_wallet_fence(ndb, ms, dir_fd, guard, manifest,
                                             &durable_decision, &binding))
        return ZCL_ERR(-1, "wallet cutover fence could not be durably established");
#ifdef ZCL_TESTING
    if (rc.ok && guard && icb_after_wallet_fence_hook)
        icb_after_wallet_fence_hook(icb_after_wallet_fence_context);
#endif
    if (rc.ok) {
        /* The activate step re-opens and must reproduce the exact artifact receipt
         * bound into the ADMIT record; height/hash alone carry no state authority. */
        consensus_state_artifact_evidence_free(*artifact);
        *artifact = NULL;
        uint8_t checkpoint_sapling_root[32];
        memset(checkpoint_sapling_root, 0, sizeof(checkpoint_sapling_root));
        bool checkpoint_root_from_header =
            icb_install_checkpoint_sapling_root(ms, checkpoint_sapling_root);
        uint8_t assisted_sapling_root[32];
        memset(assisted_sapling_root, 0, sizeof(assisted_sapling_root));
        bool assisted_root_from_header = icb_install_assisted_sapling_root(
            ms, used_assisted_authority, used_checkpoint_authority,
            manifest->height, manifest->block_hash, assisted_sapling_root);
        rc = icb_install_activate_and_finish(
            ndb, bundle_path, datadir, manifest, &durable_decision, dir_fd,
            checkpoint_root_from_header, checkpoint_sapling_root,
            used_assisted_authority, used_checkpoint_authority,
            assisted_root_from_header, assisted_sapling_root, guard ? &binding : NULL, terminal, out);
    }
    return rc;
}

static void icb_install_release(struct consensus_state_artifact_evidence *artifact,
                                int dir_fd)
{
    if (artifact)
        consensus_state_artifact_evidence_free(artifact);
    if (dir_fd >= 0)
        (void)close(dir_fd);
}

/* A fresh legacy binding refused BEFORE anything durable: the applied-node
 * strand, or (card W) the 28-header rung window its own pending boot rehydrates
 * not durably stored and verified yet — each with its distinct retriable code
 * (checkpoint_rung_install_strand.h has both contracts). Returns the refusal
 * code, 0 for main's path. */
static int icb_retriable_refusal_code(const struct icb_wallet_guard *guard,
                                      const char *bundle_path,
                                      struct consensus_state_install_runtime_result *out)
{
    bool fresh = guard && !guard->expected && !guard->observation;
    bool strand = fresh && checkpoint_rung_install_strand_refuses(bundle_path, out->reason,
                                                                  sizeof(out->reason));
    bool window = fresh && !strand &&
        checkpoint_rung_window_ready_refuses(bundle_path, out->reason, sizeof(out->reason));
    if (!strand && !window)
        return 0;
    out->retriable_headers_not_ready = true;
    return strand ? CHECKPOINT_RUNG_INSTALL_STRAND_CODE : CHECKPOINT_RUNG_WINDOW_NOT_READY_CODE;
}
/* Shared install core; terminal preparation requires a caller that exits. */
static struct zcl_result icb_install_from_bundle(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, const struct icb_wallet_guard *guard,
    struct icb_terminal_context *terminal,
    struct consensus_state_install_runtime_result *out)
{
    struct consensus_state_install_runtime_result local;
    out = icb_install_result_begin(out, &local);
    if (!icb_bundle_paths_present(bundle_path, datadir)) {
        LOG_WARN(ICB_SUBSYS, "empty bundle path or datadir");
        snprintf(out->reason, sizeof(out->reason), "empty bundle path or datadir");
        return ZCL_ERR(-1, "empty bundle path or datadir");
    }
    int refusal_code = icb_retriable_refusal_code(guard, bundle_path, out);
    if (refusal_code)
        return ZCL_ERR(refusal_code, "%s", out->reason);
    struct zcl_result rc = ZCL_OK;
    int dir_fd = -1;
    struct consensus_state_artifact_evidence *artifact = NULL;
    struct consensus_state_bundle_manifest manifest;
    memset(&manifest, 0, sizeof(manifest));
    enum consensus_state_target_lane lane =
        CONSENSUS_STATE_TARGET_LANE_COPY_PROOF;
    struct consensus_state_source_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    rc = icb_install_admit_through_receipt(
        bundle_path, datadir, ndb, ms, &dir_fd, &artifact,
        &manifest, &receipt, terminal, guard ? guard->expected_whole : NULL,
        guard ? guard->expected_logical : NULL, &lane, out);
    if (!rc.ok)
        goto done;
    /* (4) Gate through the publication CAS. Both the chain-evidence build and the
     * CAS run assert the process singleton (condition_engine_main_state() ==
     * request->main); at this boot stage the singleton is not yet wired to the
     * reducer, so set it for the duration of the decision and restore it.
     * Single-threaded boot — no reducer thread observes the transient value. */
    struct main_state *prev_singleton = condition_engine_main_state();
    condition_engine_set_main_state(ms);
    struct consensus_state_chain_binding_request chain_req;
    icb_install_prepare_chain_binding(&chain_req, ms, artifact, lane,
                                      manifest.height);
    /* (3d) Gap C — instant-on checkpoint-header pass record. A headers-first
     * (--importblockindex / fast-sync) substrate bulk-loads the block index but
     * never runs the forward reducer, so validate_headers_log carries no pass
     * records. The -4 header-bootstrap crypto anchor requires a full-Equihash-PoW
     * pass record at EXACTLY the checkpoint height, so — under compiled-checkpoint
     * authority only — genuinely PoW-validate the ONE imported checkpoint header
     * now and durably record the pass, exactly as a P2P node's stage would have.
     * Idempotent + fail-open: a node that already validated it (real P2P), or one
     * whose checkpoint header is absent / wrong-block / PoW-invalid, is unchanged
     * here and the chain-binding gate below still refuses. A non-checkpoint
     * bundle (authority unavailable) never triggers this. */
    if (icb_header_pass_record_missing(
            chain_req.checkpoint_authority.available, ms,
            chain_req.checkpoint_authority.height))
        LOG_INFO(ICB_SUBSYS,
                 "instant-on checkpoint-header pass record not established at "
                 "h=%d (header absent / already-present miss / validate failed) "
                 "— chain-binding gate decides", chain_req.checkpoint_authority.height);
    /* (3d-assisted) Same instant-on seam at the BUNDLE height: the assisted -4
     * bind requires a full-Equihash pass record at exactly manifest.height, so
     * genuinely PoW-validate the imported bundle-height header now. Idempotent +
     * fail-open (a wrong/absent/invalid header leaves no record and the assisted
     * gate still refuses). */
    if (icb_header_pass_record_missing(
            chain_req.allow_assisted_above_checkpoint, ms, manifest.height))
        LOG_INFO(ICB_SUBSYS,
                 "assisted bundle-height header pass record not established at "
                 "h=%d (header absent / already-present miss / validate failed) "
                 "— chain-binding gate decides", manifest.height);
    struct zcl_result chain_built = ZCL_OK;
    struct zcl_result cas;
    struct consensus_state_publication_decision_record decision;
    bool used_checkpoint_authority = false;
    bool used_assisted_authority = false;
    if (icb_install_run_publication(
            &chain_req, ms, artifact, &receipt, lane, dir_fd, prev_singleton,
            out, &chain_built, &cas, &decision, &used_checkpoint_authority,
            &used_assisted_authority) != 0) {
        /* The wrapped refusal rides a 256-byte zcl_result message, so keep this
         * prefix short and log the full diagnosis (and the hint) unbounded. */
        LOG_WARN(ICB_SUBSYS,
                 "selected-chain binding failed (code=%d): %s - the bundle's "
                 "height/hash is not on this node's validated header chain, the "
                 "durable frontier moved or is not durable, or the node is not "
                 "the open singleton", chain_built.code, chain_built.message);
        rc = ZCL_ERR(chain_built.code, "chain binding refused: %s",
                     chain_built.message);
        goto done;
    }
    /* Auditable, not silent: state whether the below-checkpoint predicates were
     * bound from the compiled checkpoint (the sovereignty anchor) or from the
     * target's own materialized index. The same flag is folded into the chain
     * evidence digest, so this decision is also durable in the ADMIT record. */
    if (used_checkpoint_authority)
        LOG_INFO(ICB_SUBSYS,
                 "selected-chain binding used compiled-checkpoint content "
                 "authority (bundle height==checkpoint height=%d; block_hash + "
                 "Sapling frontier match the compiled keystone byte-for-byte)",
                 manifest.height);
    else if (used_assisted_authority)
        LOG_INFO(ICB_SUBSYS,
                 "selected-chain binding used the ASSISTED above-checkpoint tier "
                 "(bundle height=%d > compiled checkpoint; LOCATION + shielded "
                 "TIP root are PoW-bound, CONTENT below the seam is borrowed — "
                 "install will be RELEASE_ASSISTED until promotion ratifies it)",
                 manifest.height);
    else
        LOG_INFO(ICB_SUBSYS,
                 "selected-chain binding used the target's materialized index "
                 "(no checkpoint-content substitution)");
    rc = icb_install_commit_admitted(
        ndb, ms, &artifact, bundle_path, datadir, dir_fd, &manifest, &cas,
        &decision, used_assisted_authority, used_checkpoint_authority, guard, terminal, out);
done:
    icb_install_release(artifact, dir_fd);
    if (!rc.ok) {
        snprintf(out->reason, sizeof(out->reason), "%s", rc.message);
        LOG_WARN(ICB_SUBSYS, "%s", rc.message);
    }
    return rc;
}
struct zcl_result consensus_state_install_from_bundle(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct consensus_state_install_runtime_result *out)
{
    return icb_install_from_bundle(ndb, ms, bundle_path, datadir, NULL, NULL, out);
}

struct zcl_result icb_install_wallet_guarded(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    const uint8_t *whole, const uint8_t *logical, struct icb_terminal_context *terminal,
    struct consensus_state_install_runtime_result *out)
{
    struct icb_wallet_guard guard = {.ws = ws, .wallet = wallet,
        .expected_whole = whole, .expected_logical = logical,
        .observation = terminal ? terminal->observation : NULL};
    return icb_install_from_bundle(ndb, ms, bundle_path, datadir, &guard, terminal, out);
}

struct zcl_result icb_install_wallet_old_retry(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    const struct wallet_cutover_binding *expected, struct icb_terminal_context *terminal,
    const uint8_t *whole, const uint8_t *logical,
    struct consensus_state_install_runtime_result *out)
{
    if (!expected || !boot_wallet_cutover_startup_context_matches(ndb, ws, wallet, ms)) {
        if (out) {
            memset(out, 0, sizeof(*out));
            out->owner_gate_refused = true;
            snprintf(out->reason, sizeof(out->reason), "old cutover retry requires the startup context");
        }
        return ZCL_ERR(-1, "old cutover retry requires the startup context");
    }
    if (!consensus_state_old_artifact_matches(bundle_path, expected)) {
        if (out) {
            memset(out, 0, sizeof(*out));
            snprintf(out->reason, sizeof(out->reason), "old cutover artifact does not match");
        }
        return ZCL_ERR(-1, "old cutover artifact does not match");
    }
    struct icb_wallet_guard guard = {.ws = ws, .wallet = wallet, .expected = expected,
        .observation = terminal ? terminal->observation : NULL,
        .expected_whole = whole, .expected_logical = logical};
    return icb_install_from_bundle(ndb, ms, bundle_path, datadir, &guard, terminal, out);
}
struct zcl_result consensus_state_install_from_bundle_old_retry(
    struct node_db *ndb, struct main_state *ms, const char *bundle_path,
    const char *datadir, struct wallet_sqlite *ws, struct wallet *wallet,
    const struct wallet_cutover_binding *expected,
    struct consensus_state_install_runtime_result *out)
{
    return icb_install_wallet_old_retry(ndb, ms, bundle_path, datadir, ws, wallet,
                                        expected, NULL, NULL, NULL, out);
}

#ifdef ZCL_TESTING
bool consensus_state_wallet_commit_fence_test(struct node_db *node,
    struct wallet_sqlite *ws, struct wallet *wallet,
    struct wallet_cutover_binding *binding)
{
    struct icb_wallet_guard guard = {.ws = ws, .wallet = wallet};
    return icb_wallet_commit_fence(node, &guard, binding);
}
enum wallet_install_reconcile consensus_state_wallet_install_classify_test(
    sqlite3 *db, const struct wallet_cutover_binding *binding)
{
    if (!db || !binding) return WALLET_INSTALL_UNKNOWN;
    progress_store_tx_lock();
    enum wallet_install_reconcile r = icb_wallet_classify_locked(db, binding);
    progress_store_tx_unlock();
    return r;
}
bool boot_install_consensus_bundle_gate_for_test(
    const char *datadir, const char *authorization, struct node_db *ndb,
    bool *out_canonical, const char **out_refusal)
{
    if (out_refusal)
        *out_refusal = NULL;
    int dir_fd = -1;
    bool canonical = false;
    struct zcl_result classified =
        icb_datadir_open_classify(datadir, &dir_fd, &canonical);
    if (!classified.ok)
        return false;
    if (out_canonical)
        *out_canonical = canonical;
    const char *refusal = icb_cutover_refusal(canonical, authorization, ndb,
                                              progress_store_db(), dir_fd);
    (void)close(dir_fd);
    if (out_refusal)
        *out_refusal = refusal;
    return refusal == NULL;
}
bool boot_install_consensus_bundle_gate_allows_for_test(
    const char *datadir, const char *authorization, bool *out_canonical)
{
    return boot_install_consensus_bundle_gate_for_test(
        datadir, authorization, NULL, out_canonical, NULL);
}
bool boot_install_consensus_bundle_invalidate_derived_for_test(
    struct node_db *ndb, sqlite3 *progress_db, int32_t bundle_height)
{
    return icb_invalidate_derived_state(ndb, progress_db, bundle_height);
}
bool boot_install_consensus_bundle_reset_utxo_mirror_for_test(struct node_db *ndb)
{
    return icb_reset_utxo_mirror(ndb);
}
#endif
#endif
