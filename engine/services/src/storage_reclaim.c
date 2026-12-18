/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * storage_reclaim — see header for rationale. This is the public reclaim
 * entry point the disk_full_pause condition calls so a near-full disk can
 * actually free derived bytes (and the condition clears) instead of latching.
 */

// one-result-type-ok:reclaim-counts-out-struct — E2 (one way out): the public
// surface is best-effort and reports a COUNT SUMMARY, not a fallible op whose
// reason must travel. storage_reclaim_derived() always runs every source it can
// (a failed/absent source is recorded in sources_ok/sources_total, never an
// error return) and returns a struct storage_reclaim_result; the underlying
// fallible checkpoints (progress_store_checkpoint / db_maintenance_checkpoint_now)
// already carry their own reasons. storage_reclaim_run_count() returns a counter.

#include "services/storage_reclaim.h"

#include "config/boot_consensus_bundle_marker.h"
#include "platform/directory_compat.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "services/db_maintenance.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static _Atomic int64_t g_reclaim_runs;

int64_t storage_reclaim_run_count(void)
{
    return atomic_load(&g_reclaim_runs);
}

/* Build "<datadir>/<name>" into path, but only for a name that ends in
 * ".tmp". Returns false when the name has no .tmp suffix or the joined path
 * would not fit path_size (snprintf truncation rules apply). */
static bool format_tmp_entry_path(const char *datadir, const char *name,
                                  char *path, size_t path_size)
{
    size_t n = strlen(name);
    if (n < 4 || strcmp(name + n - 4, ".tmp") != 0)
        return false;
    int pn = snprintf(path, path_size, "%s/%s", datadir, name);
    return pn > 0 && pn < (int)path_size;
}

/* Open name beneath datadir (no symlink escape) and snapshot the file it
 * resolved to. Returns false when either step fails; the handle is closed on
 * both paths and *out is filled only on success. */
static bool snapshot_file_beneath(const char *datadir, const char *name,
                                  struct platform_positioned_file_snapshot *out)
{
    struct platform_positioned_file inspected;
    platform_positioned_file_init(&inspected);
    if (!platform_positioned_file_open_beneath(&inspected, datadir, name) ||
        !platform_positioned_file_snapshot(&inspected, out)) {
        platform_positioned_file_close(&inspected);
        return false;
    }
    platform_positioned_file_close(&inspected);
    return true;
}

/* True when the snapshot's mtime is in the future or younger than the
 * min-age guard. */
static bool tmp_snapshot_is_young(
    const struct platform_positioned_file_snapshot *snapshot, time_t now)
{
    int64_t now_seconds = (int64_t)now;
    uint64_t age = (uint64_t)now_seconds -
                   (uint64_t)snapshot->modified_seconds;
    return snapshot->modified_seconds > now_seconds ||
           age < STORAGE_RECLAIM_TMP_MIN_AGE_SECS;
}

/* True when the snapshot's size cannot be narrowed to int64_t or its file
 * identity cannot be carried in the 32-bit file_low field alone. */
static bool tmp_snapshot_size_or_id_overflows(
    const struct platform_positioned_file_snapshot *snapshot)
{
    return snapshot->size > INT64_MAX || snapshot->file_high != 0;
}

/* Retire (unlink) path only if it still is the exact file the snapshot saw:
 * open it locked, compare volume/file identity, then close. */
static bool retire_tmp_if_identity_matches(
    const char *path, const struct platform_positioned_file_snapshot *snapshot)
{
    struct platform_private_file candidate;
    struct platform_private_file_identity expected = {
        .volume = snapshot->volume,
        .file = snapshot->file_low,
    };
    platform_private_file_init(&candidate);
    bool deleted = platform_private_file_open_locked(path, &candidate) &&
        platform_private_file_retire_if_identity(&candidate, path, &expected);
    platform_private_file_close(&candidate);
    return deleted;
}

/* Unlink "<x>.tmp" crash orphans older than the min-age guard. An atomic
 * write-then-rename creates "<path>.tmp" and renames it within well under a
 * second, so a .tmp older than the guard cannot be an in-flight write — it is
 * a leftover from a process that died mid-write. Top level only (the datadir
 * root), regular files only, never a symlink or directory. Returns the count
 * removed and accumulates freed bytes into *bytes_out. */
static int sweep_stale_tmp(const char *datadir, int64_t *bytes_out)
{
    if (!datadir || !*datadir)
        return 0;
    struct platform_directory_list entries;
    if (!platform_directory_list_regular_sorted(datadir, &entries)) {
        LOG_WARN("storage_reclaim",
                 "[reclaim] directory enumeration failed: %s", datadir);
        return 0;
    }
    int removed = 0;
    time_t now = platform_time_wall_time_t();
    for (size_t i = 0; i < entries.count; i++) {
        const char *name = entries.entries[i].name;
        char path[2048];
        if (!format_tmp_entry_path(datadir, name, path, sizeof(path)))
            continue;
        struct platform_positioned_file_snapshot snapshot;
        if (!snapshot_file_beneath(datadir, name, &snapshot))
            continue;
        if (tmp_snapshot_is_young(&snapshot, now))
            continue; /* young: may be an in-flight atomic write — leave it */
        if (tmp_snapshot_size_or_id_overflows(&snapshot))
            continue;
        if (retire_tmp_if_identity_matches(path, &snapshot)) {
            removed++;
            if (bytes_out) *bytes_out += (int64_t)snapshot.size;
        } else {
            LOG_WARN("storage_reclaim",
                     "[reclaim] exact-file retirement refused: %s", path);
        }
    }
    platform_directory_list_free(&entries);
    return removed;
}

/* ---- Superseded install leftovers ------------------------------------
 * After a verified bundle flip two kinds of multi-GB files stay behind:
 *   consensus.db.preinstall.<stamp>.<pid>.<seq>[-wal|-shm|-journal]
 *       the prior-generation rollback backup, and
 *   consensus-state-bundle-<height>.sqlite
 *       downloaded bundles older than the installed one.
 * Both are removed ONLY when the install marker (written after the post-flip
 * reconciliation verified the installed state) exists and reads back. A
 * backup newer than the marker belongs to a later, unfinished install and is
 * kept. Fail-closed: any doubt keeps the file. Regular files only, resolved
 * beneath the datadir, retired by exact file identity (no symlink follow). */

#define SR_PREINSTALL_PFX "consensus.db.preinstall."
#define SR_BUNDLE_PFX "consensus-state-bundle-"
#define SR_BUNDLE_SFX ".sqlite"

/* True for a non-empty run of ASCII digits of length 1..max_len. */
static bool sr_all_digits(const char *s, size_t len, size_t max_len)
{
    bool ok = len > 0 && len <= max_len;

    for (size_t i = 0; ok && i < len; i++)
        ok = s[i] >= '0' && s[i] <= '9';
    return ok;
}

/* Strip one known sqlite sidecar suffix from [s, s+*len). */
static void sr_strip_sidecar(const char *s, size_t *len)
{
    static const char *const sfx[] = { "-wal", "-shm", "-journal" };
    for (size_t i = 0; i < sizeof(sfx) / sizeof(sfx[0]); i++) {
        size_t sl = strlen(sfx[i]);
        if (*len > sl && memcmp(s + *len - sl, sfx[i], sl) == 0) {
            *len -= sl;
            return;
        }
    }
}

/* "consensus.db.preinstall.<digits>.<digits>.<digits>" + optional sidecar. */
static bool sr_is_preinstall_name(const char *name)
{
    size_t pl = strlen(SR_PREINSTALL_PFX);
    if (strncmp(name, SR_PREINSTALL_PFX, pl) != 0)
        return false;
    const char *s = name + pl;
    size_t len = strlen(s);
    sr_strip_sidecar(s, &len);
    size_t start = 0;
    int fields = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && s[i] != '.')
            continue;
        if (!sr_all_digits(s + start, i - start, 20))
            return false; // raw-return-ok:pure-name-predicate
        fields++;
        start = i + 1;
    }
    return fields == 3;
}

/* Height of "consensus-state-bundle-<digits>.sqlite", or -1. */
static int64_t sr_bundle_height(const char *name)
{
    size_t pl = strlen(SR_BUNDLE_PFX), sl = strlen(SR_BUNDLE_SFX);
    size_t n = strlen(name);
    if (n <= pl + sl || strncmp(name, SR_BUNDLE_PFX, pl) != 0 ||
        strcmp(name + n - sl, SR_BUNDLE_SFX) != 0 ||
        !sr_all_digits(name + pl, n - pl - sl, 9))
        return -1; // raw-return-ok:not-a-bundle-name
    int64_t h = 0;
    for (size_t i = pl; i < n - sl; i++)
        h = h * 10 + (name[i] - '0');
    return h;
}

/* Marker proof: readable height and a snapshot of the marker file itself. */
static bool sr_flip_proof(const char *datadir, int32_t *height,
                          int64_t *marker_mtime)
{
    struct platform_positioned_file_snapshot snap;
    if (!boot_consensus_bundle_marker_height(datadir, height) || *height < 0)
        return false; // raw-return-ok:flip-unproven-keeps-files
    if (!snapshot_file_beneath(datadir, BOOT_CONSENSUS_BUNDLE_MARKER_NAME,
                               &snap))
        return false; // raw-return-ok:flip-unproven-keeps-files
    *marker_mtime = snap.modified_seconds;
    return true;
}

/* True when entry is a superseded leftover given the flip proof. */
static bool sr_entry_superseded(const struct platform_directory_entry *e,
                                int32_t flip_height, int64_t marker_mtime)
{
    int64_t h = sr_bundle_height(e->name);
    if (h >= 0)
        return h < (int64_t)flip_height && e->modified_seconds < marker_mtime;
    return sr_is_preinstall_name(e->name) && e->modified_seconds < marker_mtime;
}

/* Retire one superseded entry; accumulate counts on success. */
static void sr_retire_entry(const char *datadir,
                            const struct platform_directory_entry *e,
                            struct storage_reclaim_result *r)
{
    char path[2048];
    struct platform_positioned_file_snapshot snap;
    int pn = snprintf(path, sizeof(path), "%s/%s", datadir, e->name);
    if (pn <= 0 || pn >= (int)sizeof(path) ||
        !snapshot_file_beneath(datadir, e->name, &snap) ||
        tmp_snapshot_size_or_id_overflows(&snap))
        return;
    if (retire_tmp_if_identity_matches(path, &snap)) {
        r->superseded_files_removed++;
        r->superseded_bytes_removed += (int64_t)snap.size;
    } else {
        LOG_WARN("storage_reclaim",
                 "[reclaim] exact-file retirement refused: %s", path);
    }
}

static void sweep_superseded_installs(const char *datadir,
                                      struct storage_reclaim_result *r)
{
    int32_t flip_height = -1;
    int64_t marker_mtime = 0;
    struct platform_directory_list entries;
    if (!datadir || !*datadir ||
        !sr_flip_proof(datadir, &flip_height, &marker_mtime))
        return; /* flip not proven: keep every backup and bundle */
    if (!platform_directory_list_regular_sorted(datadir, &entries)) {
        LOG_WARN("storage_reclaim",
                 "[reclaim] directory enumeration failed: %s", datadir);
        return;
    }
    for (size_t i = 0; i < entries.count; i++) {
        const struct platform_directory_entry *e = &entries.entries[i];
        if (e->snapshot_valid &&
            sr_entry_superseded(e, flip_height, marker_mtime))
            sr_retire_entry(datadir, e, r);
    }
    platform_directory_list_free(&entries);
}

struct storage_reclaim_result storage_reclaim_derived(const char *datadir)
{
    struct storage_reclaim_result r = {0};

    /* 1. progress.kv WAL → checkpoint+truncate (the cursor log). */
    r.sources_total++;
    if (progress_store_checkpoint())
        r.sources_ok++;

    /* 2. node.db WAL → checkpoint+truncate (UTXO set + explorer tables). */
    r.sources_total++;
    if (db_maintenance_checkpoint_now().ok)
        r.sources_ok++;

    /* 3. Sweep stale *.tmp crash orphans under the datadir. */
    r.tmp_files_removed = sweep_stale_tmp(datadir, &r.tmp_bytes_removed);

    /* 4. Superseded install backups and bundles, after a proven flip. */
    sweep_superseded_installs(datadir, &r);

    atomic_fetch_add(&g_reclaim_runs, 1);

    LOG_INFO("storage_reclaim",
             "[reclaim] cleanup finished: sources_ok=%d/%d tmp_removed=%d "
             "tmp_bytes=%lld superseded_removed=%d superseded_bytes=%lld "
             "datadir=%s; if disk space is still low, free space "
             "outside the node data directory before retrying",
             r.sources_ok, r.sources_total, r.tmp_files_removed,
             (long long)r.tmp_bytes_removed, r.superseded_files_removed,
             (long long)r.superseded_bytes_removed, datadir ? datadir : "");
    return r;
}
