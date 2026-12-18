/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#ifndef ZCL_CONFIG_BOOT_SHUTDOWN_MARKER_H
#define ZCL_CONFIG_BOOT_SHUTDOWN_MARKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Clean-shutdown marker lifecycle.
 *
 * detect_unclean() runs during boot: it observes the previous run's marker and
 * node.db WAL, emits EV_CRASH_RECOVERY_START when the WAL exists without the
 * clean marker, then unlinks the marker so only a full future shutdown can
 * recreate it. Before unlinking it caches the marker's content-binding (see
 * below) in memory so node_db_open can consult it.
 *
 * write_clean() runs last during shutdown. A true return means the marker was
 * written; callers may ignore false to preserve the existing best-effort
 * shutdown posture.
 *
 * ── Tier-2 fast restart: verified-clean quick_check skip ──────────────
 *
 * A blocking `PRAGMA quick_check` costs seconds (hours on a multi-GB
 * node.db) even when the DB was checkpointed and closed cleanly.
 * write_clean() records a content binding for node.db into the marker
 * (marker format v2 below). On the next boot, node_db_open() skips the
 * blocking check when:
 *   1. verified-clean: the previous shutdown wrote a v2 binding
 *      (wal_checkpointed=1), node.db is byte-consistent with that binding
 *      (size + SQLite header change-counter), AND no node.db-wal is present
 *      (or it is zero bytes). This sets the skip flag; fast-restart may run.
 *   2. deferred: node.db already exists as a SQLite file but (1) does not
 *      hold. SQLite already ran WAL recovery on open. The same PRAGMA is
 *      armed on the existing background recheck and fail-closes via
 *      EV_OPERATOR_NEEDED. This does NOT set the verified-clean skip flag,
 *      so fast-restart stays refused.
 * Fresh/absent files still run the cheap blocking check (and the
 * quarantine-rebuild path). The binding is single-use: detect_unclean
 * unlinks the on-disk marker and the in-memory cache is cleared the first
 * time the skip decision is consumed, so a subsequent crash-boot can never
 * reuse a stale binding.
 *
 * Marker format v2 (text, one key=value per line):
 *   <unix_seconds>              (line 1 — legacy presence timestamp, kept)
 *   magic=ZCLSHUT
 *   version=2
 *   node_db_size=<bytes>
 *   node_db_change_counter=<u32>        (header bytes 24..27, big-endian)
 *   node_db_version_valid_for=<u32>     (header bytes 92..95, big-endian)
 *   schema_version=<int>
 *   wal_checkpointed=1
 *
 * Optional keys (an older binary ignores them; a marker without them keeps
 * every skip below disabled):
 *   block_files=<count>
 *   block_files_sha3=<64 hex>     (fingerprint of the blocks/ files)
 */
bool boot_shutdown_marker_detect_unclean(const char *datadir);
bool boot_shutdown_marker_write_clean(const char *datadir);

/* Remove a previously written clean marker and fsync the datadir. Used when a
 * later shutdown receipt barrier fails so the next boot cannot mistake the
 * interrupted teardown for a verified clean stop. */
bool boot_shutdown_marker_remove_clean(const char *datadir);

/* Pristine on-disk identity of a node.db file, captured BEFORE any sqlite
 * handle is opened (so it reflects exactly what the previous shutdown left). */
struct node_db_file_identity {
    bool     present;             /* file exists and header is a SQLite db */
    int64_t  size;                /* st_size of node.db                    */
    uint32_t change_counter;      /* header bytes 24..27, big-endian       */
    uint32_t version_valid_for;   /* header bytes 92..95, big-endian       */
    bool     wal_present;         /* node.db-wal exists with size > 0      */
};

/* Parsed content binding from a v2 marker. */
struct shutdown_clean_binding {
    bool     valid;               /* a complete v2 binding was parsed      */
    int64_t  node_db_size;
    uint32_t change_counter;
    uint32_t version_valid_for;
    int      schema_version;

    /* ── Tier-2 P2 fast-restart bindings (marker v3 OPTIONAL fields) ──────
     * Present iff the marker carried `fast_restart=1` and every fr_* field
     * below parsed. Independent of the v2 node.db-identity binding above:
     * the quick_check skip (P1) only needs the v2 fields; the forward-pass /
     * reconcile / chain_restore_finalize skip (P2) additionally needs these.
     * A marker without these fields has valid=true, fr_valid=false —
     * quick_check may still be skipped, the fast-restart path is not taken. */
    bool     fr_valid;
    int64_t  fr_tip_height;
    uint8_t  fr_tip_hash[32];
    int64_t  fr_coins_best_height;
    uint8_t  fr_coins_best_hash[32];
    int64_t  fr_block_index_count;
    int64_t  fr_mmb_leaves;
    int64_t  fr_sapling_ckpt_height;

    /* consensus.db identity (marker OPTIONAL keys consensus_db_*). Present iff
     * all three keys parsed; absent in a marker from an older binary, which
     * means "no binding": consensus.db runs its full quick_check. */
    bool     cdb_valid;
    int64_t  cdb_size;
    uint32_t cdb_change_counter;
    uint32_t cdb_version_valid_for;

    /* Block-file fingerprint (marker OPTIONAL keys block_files,
     * block_files_sha3), see config/boot_block_files_fingerprint.h. Present
     * iff both parsed; a marker from an older binary has none, which means
     * the boot-time block-file scan always runs. */
    bool     bf_valid;
    uint32_t bf_count;
    uint8_t  bf_sha3[32];
};

/* Facts captured at CLEAN SHUTDOWN, baked into the v3 marker so the next boot
 * can verify-then-trust the persisted state. All heights/counts are the
 * durable, on-disk-consistent values as of the final flush. */
struct fast_restart_shutdown_facts {
    bool     valid;               /* set false to write a v2-only marker    */
    int64_t  tip_height;
    uint8_t  tip_hash[32];
    int64_t  coins_best_height;
    uint8_t  coins_best_hash[32];
    int64_t  block_index_count;
    int64_t  mmb_leaves;
    int64_t  sapling_ckpt_height;
};

/* Record the fast-restart facts to bake into the NEXT clean-shutdown marker.
 * Called from the shutdown path just before boot_shutdown_marker_write_clean.
 * Pass valid=false (or never call it) to keep the marker v2-only. */
void boot_shutdown_marker_set_fast_restart_facts(
    const struct fast_restart_shutdown_facts *facts);

/* Copy the captured facts aside and clear them so the next
 * boot_shutdown_marker_write_clean stays a durability marker without a
 * fast-restart binding. The flat rewrite runs after that marker; publishing
 * map_block_index.size before the rewrite claims a count the next boot will
 * not load when the rewrite does not replace the previous file. */
void boot_shutdown_marker_withhold_fast_restart(void);

/* Copy the withheld fast-restart facts (if active and valid) so shutdown
 * persistence stages can bind auxiliary caches to the exact tip/count that
 * commit_fast_restart_count will publish into .shutdown_clean. */
bool boot_shutdown_marker_peek_held_fast_restart(
    struct fast_restart_shutdown_facts *out);

/* Publish the withheld binding only when `saved_ok` and `saved_rows` is the
 * captured block_index_count (the file the next boot loads). A failed or
 * different save leaves the marker without a fast-restart binding. Returns
 * false only when a captured binding was dropped. Nothing-to-publish is true. */
bool boot_shutdown_marker_commit_fast_restart_count(
    const char *datadir, bool saved_ok, int64_t saved_rows);

/* Copy the fast-restart binding parsed from THIS boot's marker (cached by
 * detect_unclean before it unlinked the on-disk file). Returns true iff a
 * complete v3 fast-restart binding was present. Non-consuming (peek): the
 * on-disk marker is already single-use via detect_unclean's unlink, so within
 * one process the cache may be read more than once. */
bool boot_shutdown_marker_peek_fast_restart_binding(
    struct shutdown_clean_binding *out);

/* Read node.db's pristine identity from `node_db_path`. Safe before any sqlite
 * open. Returns false (out->present=false) if the file is missing or not a
 * SQLite database. */
bool node_db_file_identity_read(const char *node_db_path,
                                struct node_db_file_identity *out);

/* Pure functions (unit-tested; no I/O). */
int  boot_shutdown_marker_format(char *buf, size_t n, int64_t unix_seconds,
                                 const struct shutdown_clean_binding *b);
bool boot_shutdown_marker_parse(const char *text, size_t len,
                                struct shutdown_clean_binding *out);
bool boot_shutdown_marker_can_skip(const struct shutdown_clean_binding *b,
                                   const struct node_db_file_identity *cur);
/* Same decision for consensus.db against its own optional binding. */
bool boot_shutdown_marker_can_skip_consensus(
    const struct shutdown_clean_binding *b,
    const struct node_db_file_identity *cur);

/* Record the schema version to bake into the NEXT clean-shutdown marker.
 * Called once after node.db migration completes. */
void boot_shutdown_marker_set_schema_version(int schema_version);

/* node_db_open's quick_check-skip probe (matches the
 * node_db_quick_check_skip_probe_fn signature in models/database.h). Reads the
 * identity of `node_db_path`, compares it against the cached clean-shutdown
 * binding, and returns true to skip the blocking PRAGMA. True means either
 * verified-clean skip or unclean/unverified deferral (see the getters).
 * Single-use: the first call consumes the cache and the probe-consumed latch
 * so a second call cannot reuse a stale decision. */
bool boot_shutdown_marker_quick_check_probe(const char *node_db_path);

/* The verified-clean half of that decision, for an offline writer: true only
 * when `datadir`'s marker carries a v2 binding that matches the identity of
 * `node_db_path` at the moment of the call. Nothing here stops a node from
 * starting afterwards; against one that has, the caller relies on node.db's
 * owner lease, which refuses the caller's own write open while that node
 * runs. Reads the marker without a lock and without retiring it, and leaves
 * this process's boot cache untouched, so a booting node and the next boot
 * decide exactly as they would have. Call it before any sqlite handle opens
 * `node_db_path`. */
bool boot_shutdown_marker_peek_verified_clean(const char *datadir,
                                              const char *node_db_path);

/* progress_store_open's quick_check-skip probe (matches
 * progress_store_quick_check_skip_probe_fn). Same contract as the node.db probe:
 * true only when the previous clean shutdown bound THIS consensus.db file
 * (size + header identity, no -wal). Single-use for the process; every other
 * case (no binding, old marker, mismatch, crash, copied datadir) returns false
 * and the caller runs the full PRAGMA quick_check. */
bool boot_shutdown_marker_consensus_quick_check_probe(const char *consensus_db_path);

/* True if the probe took the verified-clean skip this boot (fast-restart
 * may run; a background re-check should still run once). */
bool boot_shutdown_marker_quick_check_was_skipped(void);

/* True if the probe deferred an unverified/unclean existing node.db to the
 * background recheck. Does not imply node_db_clean for fast-restart. */
bool boot_shutdown_marker_quick_check_was_deferred(void);

/* Test-only: reset all module-level cache/state. */
void boot_shutdown_marker_reset_for_test(void);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_CONFIG_BOOT_SHUTDOWN_MARKER_H */
