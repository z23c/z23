/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Operator-facing text for the boot refusals raised from engine/composition/src/boot.c.
 * Contract + why these live apart from the decision sites:
 * engine/composition/include/config/boot_refusal_reports.h. */

#include "config/boot_refusal_reports.h"

#include "config/boot_error.h"
#include "base/hex.h"
#include "platform/current_identity.h"
#include "util/result.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define WALLET_PHASE "wallet_load"
#define WALLET_RECOVERY_DOC "docs/node/WALLET_PERSISTENCE_RECOVERY.md"

/* Paths are evidence, never shell commands. Escape control bytes and delimiters. */
static void snapshot_path_evidence(const char *path, char *out, size_t cap)
{
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)(path ? path : "(unset)");
    while (*p && n + 7 < cap) {
        if (*p >= 33 && *p <= 126 && *p != '%' && *p != '=')
            out[n++] = (char)*p;
        else {
            out[n++] = '%';
            zcl_hex_encode(p, 1, out + n);
            n += 2;
        }
        ++p;
    }
    if (*p && n + 4 < cap) {
        memcpy(out + n, "...", 3);
        n += 3;
    }
    out[n] = '\0';
}

void boot_report_legacy_snapshot_failure(bool creation_failed, const char *source,
                                         const char *datadir)
{
    char src[192], dst[192];
    snapshot_path_evidence(source, src, sizeof(src));
    snapshot_path_evidence(datadir, dst, sizeof(dst));
    const struct boot_error_next next[] = {
        { "df -h", "check available storage; inspect the -snapshot source and -datadir destination permissions before retrying" },
    };
    boot_error_report(BOOT_ERROR_FATAL,
                      creation_failed ? "BOOT_LEGACY_SNAPSHOT_CREATE_FAILED" : "BOOT_LEGACY_SNAPSHOT_DB_UNAVAILABLE",
                      creation_failed ? "legacy_snapshot.create" : "legacy_snapshot.database",
                      creation_failed ? "Legacy snapshot creation failed; startup stopped. Preserve existing data while investigating."
                                      : "SQLite database is required to import a legacy snapshot; startup stopped.",
                      next, 1, "snapshot_source=%s datadir=%s", src, dst);
}

/* Write the parent directory of `path` into `out`. "/a/b" -> "/a";
 * "/a" -> "/"; "a" -> ".". */
static void parent_dir_of(const char *path, char *out, size_t cap)
{
    (void)snprintf(out, cap, "%s", path ? path : "");
    char *slash = strrchr(out, '/');
    if (slash && slash != out)
        *slash = '\0';
    else if (slash)
        (void)snprintf(out, cap, "/");
    else
        (void)snprintf(out, cap, ".");
}

/* The first move for every wallet refusal: preserve the datadir. `cp -a` is
 * read-only with respect to the original, so this is always safe to suggest
 * and always available. */
static void rescue_copy_command(const char *datadir, char *out, size_t cap)
{
    (void)snprintf(out, cap, "cp -a %s %s.rescue-copy", datadir, datadir);
}

void boot_report_datadir_create_failed(const char *datadir, int error_errno)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char parent[1024];
    parent_dir_of(dd, parent, sizeof(parent));

    /* ENOENT can indicate a missing parent; verify it before retrying. */
#if defined(_WIN32)
    const char *identity_command = "whoami";
#else
    const char *identity_command = "id -un";
#endif
    const struct boot_error_next next[] = {
        { identity_command, error_errno == ENOENT
            ? "check the user; if a parent is missing, create the directory and its parents"
            : "check the user and inspect the requested path, its type, owner and mode" },
    };
    char identity[192];
    if (!platform_current_identity(identity, sizeof(identity)))
        (void)snprintf(identity, sizeof(identity), "unavailable");
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_DATADIR_CREATE_FAILED",
                      "datadir_select",
                      "the data directory could not be created or validated as private",
                      next, 1,
                      "datadir=%s parent=%s identity=%s directory_errno=%s",
                      dd, parent, identity,
                      error_errno > 0 ? strerror(error_errno) : "unavailable");
}

void boot_report_signal_handler_install_failed(void)
{
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_SIGNAL_HANDLER_INSTALL_FAILED",
                      "prologue.observability",
                      "Startup stopped because crash reporting could not be enabled. "
                      "Try starting Z23 again; if this continues, report this error.",
                      NULL, 0, "call=signal_handler_install rc!=0");
}

void boot_report_mempool_limits_register_failed(void)
{
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_MEMPOOL_LIMITS_REGISTER_FAILED",
                      "services.mempool_limits",
                      "Startup stopped because the pending-transaction memory limits "
                      "could not be set up. Try starting Z23 again; if this continues, report this error.",
                      NULL, 0,
                      "call=zcl_service_kernel_register service=mempool_limits");
}

void boot_report_mempool_limits_start_failed(void)
{
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_MEMPOOL_LIMITS_START_FAILED",
                      "services.mempool_limits",
                      "Startup stopped because a required background service could not start. "
                      "Check the earlier errors for details before trying again.",
                      NULL, 0,
                      "call=zcl_service_kernel_start_all service=mempool_limits");
}

void boot_report_wallet_persistence_open_failed(
    const char *datadir, const struct zcl_result *open_result,
    long long wallet_key_rows)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char cp[1200], ls[1500];
    rescue_copy_command(dd, cp, sizeof(cp));
    (void)snprintf(ls, sizeof(ls),
                   "ls -l %s/node.db %s/node.db-wal %s/node.db-shm",
                   dd, dd, dd);
    const struct boot_error_next next[] = {
        { cp, "copy the whole data directory BEFORE any repair — the private "
              "keys are still intact inside node.db and this refusal exists "
              "to keep them that way" },
        { ls, "a persistence-open failure is almost always ownership, mode, "
              "or truncation on these three files; their presence and sizes "
              "say which" },
    };
    boot_error_report(BOOT_ERROR_FATAL,
                      "BOOT_WALLET_PERSISTENCE_OPEN_FAILED", WALLET_PHASE,
                      "wallet persistence initialisation failed while "
                      "existing wallet keys are on disk — refusing to boot "
                      "rather than generate a fresh keypool over them",
                      next, 2,
                      "wsql_code=%d wsql_message=%s source=%s:%d "
                      "wallet_keys_rows=%lld recovery_doc=%s",
                      open_result ? open_result->code : 0,
                      open_result && open_result->message[0]
                          ? open_result->message
                          : "wallet_sqlite_open_r returned !ok",
                      open_result && open_result->source_file
                          ? open_result->source_file
                          : "engine/composition/src/boot.c",
                      open_result ? open_result->source_line : 0,
                      wallet_key_rows, WALLET_RECOVERY_DOC);
}

void boot_report_wallet_canary_failed(const char *datadir, int canary_code,
                                      const char *canary_message,
                                      long long wallet_key_rows)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char cp[1200], df[1200];
    rescue_copy_command(dd, cp, sizeof(cp));
    (void)snprintf(df, sizeof(df), "df -h %s", dd);
    const struct boot_error_next next[] = {
        { cp, "copy the whole data directory BEFORE any repair — the existing "
              "keys are intact and this refusal exists to keep them that way" },
        { df, "the canary writes then reads a probe row through the wallet's "
              "own handle, so a full or read-only filesystem is the most "
              "common cause" },
    };
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_WALLET_CANARY_FAILED",
                      WALLET_PHASE,
                      "the wallet write/read self-test failed while existing "
                      "wallet keys are on disk — refusing to proceed rather "
                      "than risk overwriting them",
                      next, 2,
                      "canary_code=%d canary_message=%s "
                      "source=contexts/wallet/modules/wallet/src/wallet_canary.c "
                      "wallet_keys_rows=%lld recovery_doc=%s",
                      canary_code,
                      canary_message && canary_message[0] ? canary_message
                                                          : "(no message)",
                      wallet_key_rows, WALLET_RECOVERY_DOC);
}

void boot_report_wallet_keystore_count_mismatch(const char *datadir,
                                                long long wallet_key_rows,
                                                size_t loaded_keys)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char cp[1200];
    rescue_copy_command(dd, cp, sizeof(cp));
    const struct boot_error_next next[] = {
        { cp, "copy the whole data directory BEFORE anything else — it is the "
              "only evidence of the divergence and it still holds every key "
              "row" },
    };
    boot_error_report(BOOT_ERROR_FATAL,
                      "BOOT_WALLET_KEYSTORE_COUNT_MISMATCH", WALLET_PHASE,
                      "the number of keys loaded into memory does not equal "
                      "the number of rows on disk — refusing to proceed, "
                      "because the next wallet flush would write the smaller "
                      "set back and destroy the difference",
                      next, 1,
                      "wallet_keys_rows=%lld loaded_keystore=%zu "
                      "source=engine/composition/src/boot.c recovery_doc=%s",
                      wallet_key_rows, loaded_keys, WALLET_RECOVERY_DOC);
}

void boot_report_wallet_scrub_failed(const char *datadir,
                                     const struct zcl_result *scrub_result)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char cp[1200];
    rescue_copy_command(dd, cp, sizeof(cp));
    const struct boot_error_next next[] = {
        { cp, "copy the whole data directory BEFORE anything else — the "
              "scrub failed mid-upgrade and the on-disk rows are the only "
              "copy of those keys" },
    };
    boot_error_report(BOOT_ERROR_FATAL,
                      "BOOT_WALLET_PLAINTEXT_SCRUB_FAILED", WALLET_PHASE,
                      "wrapping legacy plaintext secret rows into WKS1 "
                      "envelopes failed — refusing to proceed, because "
                      "continuing would leave plaintext key material at "
                      "rest on an encrypted wallet",
                      next, 1,
                      "scrub_code=%d scrub_message=%s source=%s:%d "
                      "recovery_doc=%s",
                      scrub_result ? scrub_result->code : 0,
                      scrub_result && scrub_result->message[0]
                          ? scrub_result->message : "(no message)",
                      scrub_result && scrub_result->source_file
                          ? scrub_result->source_file : "?",
                      scrub_result ? scrub_result->source_line : 0,
                      WALLET_RECOVERY_DOC);
}

/* ── Crash-only rebuild ladder ────────────────────────────────────────
 * These three name the app_init stops that the post-restore integrity gate
 * owns. Before them, every one of these stops reached the operator as the
 * generic "no boot step recorded a typed reason" FATAL — a restart loop with
 * no greppable code, no measurement of how far the bounded budget had got,
 * and no next move. The decisions still live in boot_crashonly.c; only the
 * prose is here. */

#define REINDEX_PHASE "post_restore_integrity"

void boot_report_reindex_restart_requested(const char *datadir, int tip_h,
                                           int attempt, int max_attempts,
                                           int mismatches, int first_mismatch_h,
                                           const char *reason_name)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char show[1200], sentinel[1200];
    (void)snprintf(show, sizeof(show),
                   "cat %s/auto_reindex_request", dd);
    (void)snprintf(sentinel, sizeof(sentinel),
                   "z23 core node bootstatus -datadir=%s", dd);
    const struct boot_error_next next[] = {
        { show, "the request file holds \"<anchor> <attempt> <reason>\". The "
                "attempt field must CLIMB across restarts — if it stays at 1 "
                "the request is being discarded before the reindex runs, which "
                "is a bug in the clearing rule, not a corrupt datadir" },
        { sentinel, "read the boot beacon to confirm the next boot consumed "
                    "the request and reached a later stage than this one" },
    };
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_REINDEX_RESTART_REQUESTED",
                      REINDEX_PHASE,
                      "post-restore block-index integrity failed in the "
                      "reindex-recoverable shape; a bounded "
                      "-reindex-chainstate request was recorded and this boot "
                      "is stopping so the next one rebuilds the derived state "
                      "from blocks/ — no data is deleted",
                      next, 2,
                      "datadir=%s tip_h=%d attempt=%d/%d reason=%s "
                      "mismatches=%d first_mismatch_h=%d",
                      dd, tip_h, attempt, max_attempts,
                      reason_name ? reason_name : "unspecified",
                      mismatches, first_mismatch_h);
}

void boot_report_index_link_repair_requested(const char *datadir, int tip_h,
                                             int attempt, int max_attempts,
                                             int mismatches,
                                             int first_mismatch_h)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char status[1200], episode[1200];
    (void)snprintf(status, sizeof(status),
                   "z23 core node bootstatus -datadir=%s", dd);
    (void)snprintf(episode, sizeof(episode),
                   "cat %s/boot_repair_episode", dd);
    const struct boot_error_next next[] = {
        { status, "the node is UP and serving degraded. Read the beacon to "
                  "watch the header band close; the first_mismatch_h below is "
                  "the bottom of the range being refetched" },
        { episode, "the ledger holds \"<finding> <attempts>\". It counts boots "
                   "that met this SAME finding, and it is not the reindex "
                   "request file, so no clearing rule can reset it. At the cap "
                   "the node stops restarting and pages" },
    };
    boot_error_report(BOOT_ERROR_WARN, "BOOT_INDEX_LINK_REPAIR_REQUESTED",
                      REINDEX_PHASE,
                      "post-restore integrity measured block-index LINK "
                      "damage with no structural nBits corruption. A "
                      "-reindex-chainstate is NOT being requested: that verb "
                      "re-derives the transparent UTXO set and cannot repair a "
                      "height/pprev link, so it would restart the node for a "
                      "rebuild that provably cannot change this measurement. "
                      "The affected range is being refetched and refolded in "
                      "place while the node serves degraded",
                      next, 2,
                      "datadir=%s tip_h=%d attempt=%d/%d zero_nbits=0 "
                      "mismatches=%d first_mismatch_h=%d",
                      dd, tip_h, attempt, max_attempts, mismatches,
                      first_mismatch_h);
}

void boot_report_reindex_budget_exhausted(const char *datadir, int tip_h,
                                          int attempts, int mismatches,
                                          int first_mismatch_h,
                                          const char *reason_name)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char rescue[1200], reindex[1200], clear[1200];
    rescue_copy_command(dd, rescue, sizeof(rescue));
    (void)snprintf(reindex, sizeof(reindex),
                   "z23 -datadir=%s -reindex", dd);
    (void)snprintf(clear, sizeof(clear),
                   "rm %s/auto_reindex_request", dd);
    const struct boot_error_next next[] = {
        { rescue, "copy the datadir before any repair — blocks/ and the wallet "
                  "are intact and every remaining option is judged against "
                  "this copy" },
        { reindex, "a FULL -reindex rebuilds the block index itself from "
                   "blocks/, which -reindex-chainstate does not: chainstate "
                   "reindex only re-derives the UTXO set, so it can never "
                   "repair the block-index link damage measured below" },
        { clear, "removing the terminal marker re-arms the bounded chainstate "
                 "budget. Only do this after changing something — on an "
                 "unchanged datadir it buys the same three failed attempts" },
    };
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_REINDEX_BUDGET_EXHAUSTED",
                      REINDEX_PHASE,
                      "the bounded crash-only rebuild budget is spent: "
                      "-reindex-chainstate ran its full allowance and the "
                      "post-restore integrity check still fails. A terminal "
                      "marker is persisted so no further reindex is requested; "
                      "the node stays UP and serving degraded rather than "
                      "re-entering the restart loop, and needs an operator to "
                      "get further",
                      next, 3,
                      "datadir=%s tip_h=%d attempts_spent=%d reason=%s "
                      "mismatches=%d first_mismatch_h=%d "
                      "sentinel=%s/auto_reindex_request "
                      "episode=%s/boot_repair_episode",
                      dd, tip_h, attempts,
                      reason_name ? reason_name : "unspecified",
                      mismatches, first_mismatch_h, dd, dd);
}

void boot_report_post_restore_corrupt(const char *datadir, int tip_h,
                                      int zero_nbits, int mismatches,
                                      int first_mismatch_h)
{
    const char *dd = datadir && datadir[0] ? datadir : "(unset)";
    char rescue[1200], reindex[1200], degraded[1200];
    rescue_copy_command(dd, rescue, sizeof(rescue));
    (void)snprintf(reindex, sizeof(reindex), "z23 -datadir=%s -reindex", dd);
    (void)snprintf(degraded, sizeof(degraded),
                   "z23 -datadir=%s -allow-degraded", dd);
    const struct boot_error_next next[] = {
        { rescue, "copy the datadir before any repair — blocks/ and the wallet "
                  "are intact and are what a rebuild reads from" },
        { reindex, "zero nBits in the tip window is block-index damage, not "
                   "derived-state drift, so the full index rebuild is the "
                   "remedy; the chainstate-only reindex cannot reach it" },
        { degraded, "serve from the contiguous applied tip while the rebuild "
                    "is scheduled; the node will not advance past the damage" },
    };
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_POST_RESTORE_INDEX_CORRUPT",
                      REINDEX_PHASE,
                      "post-restore integrity found STRUCTURAL block-index "
                      "corruption (zero nBits in the tip window), which the "
                      "crash-only chainstate rebuild cannot repair — refusing "
                      "to boot rather than serve a tip built over it",
                      next, 3,
                      "datadir=%s tip_h=%d zero_nbits=%d mismatches=%d "
                      "first_mismatch_h=%d",
                      dd, tip_h, zero_nbits, mismatches, first_mismatch_h);
}

void boot_report_seed_oneshot_snapshot_open_failed(const char *path,
                                                   const char *err)
{
    const char *p = path && path[0] ? path : "(unset)";
    const char *e = err && err[0] ? err : "(none)";
    boot_error_report(BOOT_ERROR_FATAL,
                      "BOOT_SEED_ONESHOT_SNAPSHOT_OPEN_FAILED",
                      "seed.oneshot",
                      "coldstart seed one-shot cannot open the snapshot; "
                      "refusing to boot",
                      NULL, 0, "path=%s err=%s", p, e);
}

void boot_report_seed_oneshot_headers_unmet(int64_t seed_h, int64_t header_tip)
{
    boot_error_report(BOOT_ERROR_FATAL,
                      "BOOT_SEED_ONESHOT_HEADERS_UNMET",
                      "seed.oneshot",
                      "coldstart seed one-shot block index has no header "
                      "at the snapshot height; refusing to boot",
                      NULL, 0, "seed_h=%lld header_tip=%lld",
                      (long long)seed_h, (long long)header_tip);
}
