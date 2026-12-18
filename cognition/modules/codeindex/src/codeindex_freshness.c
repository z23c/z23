/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Validate exact source and compiler-input freshness profiles for code-index readers. */

#include "codeindex_merkle_internal.h"
#include "codeindex/codeindex_build.h"
#include "codeindex/codeindex_merkle.h"

#include "util/log_macros.h"

#include <string.h>
#if !defined(_WIN32)
#include <pthread.h>
#include "platform/positioned_file.h"

struct dep_range {
    const char *root;
    char *const *paths;
    struct platform_positioned_file_snapshot *out;
    size_t begin, end;
    bool ok;
};

static void *observe_range(void *arg)
{
    struct dep_range *job = arg;
    for (size_t i = job->begin; i < job->end; ++i)
        if (!ci_dep_snapshot(job->root, job->paths[i], &job->out[i]))
            return NULL;
    job->ok = true;
    return NULL;
}

/* Keep the original sorted positions. The caller folds them into one SHA3
 * stream only after every open and snapshot has succeeded. */
bool ci_dep_snapshots(const char *root, char *const *paths, size_t count,
                      struct platform_positioned_file_snapshot *out)
{
    struct dep_range jobs[CI_STAT_THREADS];
    void *ranges[CI_STAT_THREADS];
    for (size_t i = 0; i < CI_STAT_THREADS; ++i) {
        jobs[i] = (struct dep_range){root, paths, out, count * i / CI_STAT_THREADS,
                                     count * (i + 1) / CI_STAT_THREADS, false};
        ranges[i] = &jobs[i];
    }
    ci_stat_ranges(observe_range, ranges, CI_STAT_THREADS);
    for (size_t i = 0; i < CI_STAT_THREADS; ++i)
        if (!jobs[i].ok) return false;
    return true;
}
#endif

static bool freshness_profile_metadata_matches(
    const struct ci_merkle_node *source, const uint8_t cur_dep_stats[32],
    bool check_depfiles, const uint8_t stored_merkle[32],
    const uint8_t stored_dep_stats[32], const char stored_format[64],
    const char stored_schema[64], size_t merkle_len, size_t dep_len,
    size_t format_len, size_t schema_len, bool merkle_found, bool dep_found,
    bool format_found, bool schema_found)
{
    bool metadata_current =
        merkle_found && merkle_len == 32 &&
        memcmp(source->digest.bytes, stored_merkle, 32) == 0 &&
        (!check_depfiles ||
         (dep_found && dep_len == 32 &&
          memcmp(cur_dep_stats, stored_dep_stats, 32) == 0)) &&
        format_found && format_len == sizeof(CI_STORE_FORMAT) - 1 &&
        memcmp(stored_format, CI_STORE_FORMAT,
               sizeof(CI_STORE_FORMAT) - 1) == 0 &&
        schema_found && schema_len == sizeof(CI_SCHEMA_VERSION) - 1 &&
        memcmp(stored_schema, CI_SCHEMA_VERSION,
               sizeof(CI_SCHEMA_VERSION) - 1) == 0;
    return metadata_current;
}

static bool store_is_stale_profile(struct codeindex *ci,
                                   bool check_depfiles, bool *stale)
{
    if (stale) *stale = true;
    if (!ci || !ci->store) LOG_FAIL("codeindex", "null arg to is_stale");
    ci_merkle_free(ci->pending_merkle);
    ci->pending_merkle_snapshot_used = false;
    ci->pending_merkle_full_rescan = false;
    ci->pending_merkle_inventory_changed = false;
    struct ci_merkle_cost merkle_cost = {0};
    ci->pending_merkle = ci_merkle_refresh_reconciled(
        ci->root, &merkle_cost);
    ci->pending_merkle_snapshot_used = merkle_cost.snapshot_used;
    ci->pending_merkle_full_rescan = merkle_cost.full_rescan;
    ci->pending_merkle_inventory_changed = merkle_cost.inventory_changed;
    struct ci_merkle_node source;
    if (!ci->pending_merkle || !ci_merkle_root(ci->pending_merkle, &source))
        LOG_FAIL("codeindex", "compute source Merkle root");
    uint8_t cur_dep_stats[32] = {0};
    if (check_depfiles && !ci_deps_stat_root_sha3(ci->root, cur_dep_stats))
        LOG_FAIL("codeindex", "compute dep_stat_root_sha3");
    memcpy(ci->fresh_merkle, source.digest.bytes, 32);
    memcpy(ci->fresh_dep, cur_dep_stats, 32);
    uint8_t stored_merkle[32], stored_dep_stats[32];
    char stored_format[64], stored_schema[64];
    size_t merkle_len = 0, dep_len = 0, format_len = 0, schema_len = 0;
    bool merkle_found = false, dep_found = false, format_found = false;
    bool schema_found = false;
    if (!ci_store_meta_get(ci->store, "source_merkle_root_sha3", stored_merkle,
                           sizeof(stored_merkle), &merkle_len, &merkle_found) ||
        !ci_store_meta_get(ci->store, "dep_stat_root_sha3", stored_dep_stats,
                           sizeof(stored_dep_stats), &dep_len, &dep_found) ||
        !ci_store_meta_get(ci->store, "store_format", stored_format,
                           sizeof(stored_format), &format_len, &format_found) ||
        !ci_store_meta_get(ci->store, "ci_schema_version", stored_schema,
                           sizeof(stored_schema), &schema_len, &schema_found))
        LOG_FAIL("codeindex", "read freshness metadata");
    bool metadata_current = freshness_profile_metadata_matches(
        &source, cur_dep_stats, check_depfiles, stored_merkle, stored_dep_stats,
        stored_format, stored_schema, merkle_len, dep_len, format_len,
        schema_len, merkle_found, dep_found, format_found, schema_found);
    if (stale) *stale = !metadata_current;
    if (metadata_current) {
        ci_merkle_free(ci->pending_merkle);
        ci->pending_merkle = NULL;
    }
    return true;
}

static bool source_view_metadata_matches(struct ci_store *s,
                                         const uint8_t snap_root[32])
{
    uint8_t stored_merkle[32];
    char stored_format[64], stored_schema[64];
    size_t merkle_len = 0, format_len = 0, schema_len = 0;
    bool merkle_found = false, format_found = false, schema_found = false;
    if (!ci_store_meta_get(s, "source_merkle_root_sha3", stored_merkle,
                           sizeof(stored_merkle), &merkle_len, &merkle_found) ||
        !ci_store_meta_get(s, "store_format", stored_format,
                           sizeof(stored_format), &format_len, &format_found) ||
        !ci_store_meta_get(s, "ci_schema_version", stored_schema,
                           sizeof(stored_schema), &schema_len, &schema_found))
        LOG_FAIL("codeindex", "read source-view freshness metadata");
    return merkle_found && merkle_len == 32 &&
           memcmp(snap_root, stored_merkle, 32) == 0 &&
           format_found && format_len == sizeof(CI_STORE_FORMAT) - 1 &&
           memcmp(stored_format, CI_STORE_FORMAT,
                  sizeof(CI_STORE_FORMAT) - 1) == 0 &&
           schema_found && schema_len == sizeof(CI_SCHEMA_VERSION) - 1 &&
           memcmp(stored_schema, CI_SCHEMA_VERSION,
                  sizeof(CI_SCHEMA_VERSION) - 1) == 0;
}

struct dep_observation {
    const char *root;
    uint8_t digest[32];
    bool ok;
};

static void *observe_deps(void *arg)
{
    struct dep_observation *deps = arg;
    deps->ok = ci_deps_stat_root_sha3(deps->root, deps->digest);
    return NULL;
}

static bool dep_metadata_matches(const uint8_t live[32], const uint8_t stored[32],
                                 bool found, size_t len)
{
    return found && len == 32 && memcmp(live, stored, 32) == 0;
}

static bool ci_is_stale_uncached(struct codeindex *ci, bool *stale,
                                 struct merkle_snapshot *capture)
{
    if (stale) *stale = true;
    if (!ci || !ci->store) LOG_FAIL("codeindex", "null arg to is_stale");
    bool have_snapshot = false, unchanged = false;
    uint8_t source_root[32];
    struct dep_observation deps = {.root = ci->root};
    bool started = false;
#if !defined(_WIN32)
    pthread_t worker;
    /* raw-pthread-ok: one independent metadata scan, joined before any return */
    started = ci->one_shot && pthread_create(&worker, NULL, observe_deps, &deps) == 0;
#endif
    bool scanned = ci_merkle_inventory_capture(ci->root, &have_snapshot,
                                                &unchanged, source_root, capture);
#if !defined(_WIN32)
    if (started) pthread_join(worker, NULL);
#endif
    if (!scanned) return false;
    if (!have_snapshot || !unchanged)
        return store_is_stale_profile(ci, true, stale);

    /* Settled source keys reuse the sealed root; include edges still require
     * their complete active depfile metadata observation. */
    uint8_t stored_deps[32];
    size_t len = 0;
    bool found = false;
    if (!started) observe_deps(&deps);
    if (!deps.ok ||
        !ci_store_meta_get(ci->store, "dep_stat_root_sha3", stored_deps,
                           sizeof(stored_deps), &len, &found))
        LOG_FAIL("codeindex", "read full-view depfile freshness");
    bool current = source_view_metadata_matches(ci->store, source_root) &&
        dep_metadata_matches(deps.digest, stored_deps, found, len);
    memcpy(ci->fresh_merkle, source_root, 32);
    memcpy(ci->fresh_dep, deps.digest, 32);
    ci_merkle_free(ci->pending_merkle);
    ci->pending_merkle = NULL;
    ci->pending_merkle_snapshot_used = false;
    ci->pending_merkle_full_rescan = false;
    ci->pending_merkle_inventory_changed = false;
    if (stale) *stale = !current;
    return true;
}

static bool ci_digest_known(const uint8_t d[32])
{
    uint8_t any = 0;
    for (int i = 0; i < 32; i++) any |= d[i];
    return any != 0;
}

bool codeindex_is_stale(struct codeindex *ci, bool *stale)
{
    if (stale) *stale = true;
    if (!ci || !ci->store) LOG_FAIL("codeindex", "null arg to is_stale");
    if (!ci->one_shot && ci_fresh_memo_hit(ci)) {
        /* Same bookkeeping the uncached fresh path does. */
        ci_merkle_free(ci->pending_merkle);
        ci->pending_merkle = NULL;
        ci->pending_merkle_snapshot_used = false;
        ci->pending_merkle_full_rescan = false;
        ci->pending_merkle_inventory_changed = false;
        if (stale) *stale = false;
        return true;
    }
    /* Arm the change watch BEFORE the walk so an edit that lands during or
     * after it is still reported to the memo. */
    struct ci_fresh_watch *watch = ci->one_shot ? NULL : ci_fresh_arm(ci->root);
    ci_test_note_freshness_walk();
    memset(ci->fresh_merkle, 0, sizeof(ci->fresh_merkle));
    memset(ci->fresh_dep, 0, sizeof(ci->fresh_dep));
    bool verdict = true;
    struct merkle_snapshot capture = {0};
    bool ok = ci_is_stale_uncached(ci, &verdict, watch ? &capture : NULL);
    /* Never record a memo entry from digests the walk did not produce. */
    ci_fresh_finish(watch, ci, ok && !verdict &&
                    ci_digest_known(ci->fresh_merkle) &&
                    ci_digest_known(ci->fresh_dep), &capture);
    merkle_snapshot_free(&capture);
    if (stale) *stale = verdict;
    return ok;
}

bool ci_codeindex_source_view_is_stale(struct codeindex *ci, bool *stale)
{
    if (stale) *stale = true;
    if (!ci || !ci->store)
        LOG_FAIL("codeindex", "null arg to source_view_is_stale");
    /* Metrics and other source-view readers only need current vs stale.
     * Rebuilding the Merkle tree (and, on inventory drift, a second cold
     * byte pass) made warm code.index.metrics miss its 750 ms FOREGROUND
     * budget: 411 ms of the 808 ms sample was this check. Stat the live
     * inventory against the sealed snapshot instead; that still detects
     * a changed file and never hashes file bytes. */
    bool have_snapshot = false, unchanged = false;
    uint8_t snap_root[32];
    if (!ci_merkle_snapshot_inventory_current(ci->root, &have_snapshot,
                                              &unchanged, snap_root))
        return false;
    /* A just-written tree stores poisoned mtime_nsec so the next pass
     * re-reads bytes (racy-clean). Those keys will not match a live stat,
     * which is not the same as inventory drift — fall back to the full
     * Merkle refresh, which re-reads and keeps the leaf clean on digest
     * match. The 6k-file warm case that blows the 750 ms budget has
     * settled keys and takes the fast path. */
    if (!have_snapshot || !unchanged)
        return store_is_stale_profile(ci, false, stale);
    bool metadata_current =
        source_view_metadata_matches(ci->store, snap_root);
    if (stale) *stale = !metadata_current;
    return true;
}

bool codeindex_source_view_is_current(struct codeindex *ci, bool *current)
{
    if (current) *current = false;
    if (!ci || !current)
        LOG_FAIL("codeindex", "Cannot check whether the source index is current: "
                 "the index or result destination is missing. Pass both and retry.");
    bool stale = true;
    if (!ci_codeindex_source_view_is_stale(ci, &stale)) return false;
    *current = !stale;
    return true;
}
