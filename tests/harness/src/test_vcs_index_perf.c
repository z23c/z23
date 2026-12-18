/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable checks for warm zero-write vcs_manifest_build(),
 * cached vcs_index prepared statements, PRAGMA user_version DDL skip,
 * delta invalidation/pruning, racy-clean re-hash, and corrupt-cache recovery.
 * Wired from test_vcs_core() so these checks run under ONLY=vcs_core. */

#include "vcs/vcs_index.h"
#include "vcs/vcs_manifest.h"
#include "platform/private_directory.h"
#include "platform/time_compat.h"
#include "test/test_core.h"

#include <sqlite3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#else
#include <unistd.h>
#endif

static bool vip_check(int *failures, const char *name, bool ok)
{
    printf("vcs_index_perf: %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
    return ok;
}

static bool vip_mkdir_parents(const char *path)
{
    char buf[4096];
    int n = snprintf(buf, sizeof(buf), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return false;
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
#if defined(_WIN32)
            (void)_mkdir(buf);
#else
            (void)mkdir(buf, 0755);
#endif
            *p = '/';
        }
    }
    return true;
}

static bool vip_write_file(const char *root, const char *rel, const char *text)
{
    char full[4096];
    int n = snprintf(full, sizeof(full), "%s/%s", root, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return false;
    if (!vip_mkdir_parents(full)) return false;
    FILE *fp = fopen(full, "wb");
    if (!fp) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, fp) == len;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool vip_unlink_file(const char *root, const char *rel)
{
    char full[4096];
    int n = snprintf(full, sizeof(full), "%s/%s", root, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return false;
#if defined(_WIN32)
    return _unlink(full) == 0;
#else
    return unlink(full) == 0;
#endif
}

static bool vip_ensure_zvcs_dir(const char *root)
{
    char dir[4096];
    int n = snprintf(dir, sizeof(dir), "%s/.zvcs", root);
    return n > 0 && (size_t)n < sizeof(dir) &&
        platform_private_directory_ensure(dir);
}

static bool vip_pragma_int(sqlite3 *db, const char *sql, int *out)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    int rc = sqlite3_step(stmt);
    bool ok = (rc == SQLITE_ROW);
    if (ok)
        *out = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return ok;
}

static bool vip_open_sqlite(const char *root, sqlite3 **out_db)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/.zvcs/index.kv", root);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    return sqlite3_open(path, out_db) == SQLITE_OK;
}

static bool vip_manifests_equal(const struct vcs_manifest *a,
                                const struct vcs_manifest *b)
{
    uint8_t ra[32], rb[32];
    uint8_t *ba = NULL, *bb = NULL;
    size_t la = 0, lb = 0;
    bool ok = vcs_manifest_tree_hash(a, ra) &&
              vcs_manifest_tree_hash(b, rb) &&
              memcmp(ra, rb, 32) == 0 &&
              vcs_manifest_serialize(a, &ba, &la) &&
              vcs_manifest_serialize(b, &bb, &lb) &&
              la == lb &&
              (la == 0 || memcmp(ba, bb, la) == 0);
    free(ba);
    free(bb);
    return ok;
}

static bool vip_build_matches_uncached(const char *dir, struct vcs_index *idx,
                                       uint8_t out_root[32])
{
    struct vcs_manifest cached = {0}, uncached = {0};
    bool ok = vcs_manifest_build(dir, idx, &cached) &&
              vcs_manifest_build(dir, NULL, &uncached) &&
              vip_manifests_equal(&cached, &uncached) &&
              vcs_manifest_tree_hash(&cached, out_root);
    vcs_manifest_free(&cached);
    vcs_manifest_free(&uncached);
    return ok;
}

static bool vip_seed_cached_stmts_tx(struct vcs_index *idx,
                                     const uint8_t cid1[32],
                                     const uint8_t cid2[32],
                                     const uint8_t gen[32],
                                     const uint8_t map[32])
{
    if (!vcs_index_begin(idx)) return false;
    bool ok = vcs_index_ref_set_in_tx(idx, "HEAD", cid1) &&
              vcs_index_ref_set_in_tx(idx, "HEAD", cid2) &&
              vcs_index_seal_pin_set_in_tx(idx, gen) &&
              vcs_index_anchor_put_in_tx(idx, cid2, gen, 7) &&
              vcs_index_meta_set_in_tx(idx, "k", "val1", 4) &&
              vcs_index_meta_set_in_tx(idx, "k", "val2", 4) &&
              vcs_index_package_map_put_in_tx(idx, cid1, map);
    return ok ? vcs_index_commit(idx) : (vcs_index_rollback(idx), false);
}

static int vip_check_cached_stmt_reads(struct vcs_index *idx,
                                       const uint8_t cid1[32],
                                       const uint8_t cid2[32],
                                       const uint8_t gen[32],
                                       const uint8_t map[32])
{
    int failures = 0;
    uint8_t got[32] = {0};
    bool found = false;
    char mbuf[16] = {0};
    size_t mlen = 0;

    bool ref_ok = vcs_index_ref_get(idx, "HEAD", got, &found) && found &&
                  memcmp(got, cid2, 32) == 0;
    vip_check(&failures, "cached ref_get returns latest value", ref_ok);

    bool pin_ok = vcs_index_seal_pin_get(idx, got, &found) && found &&
                  memcmp(got, gen, 32) == 0;
    vip_check(&failures, "cached seal_pin_get returns stored hash", pin_ok);

    bool meta_ok = vcs_index_meta_get(idx, "k", mbuf, sizeof(mbuf), &mlen, &found) &&
                   found && mlen == 4 && memcmp(mbuf, "val2", 4) == 0;
    vip_check(&failures, "cached meta_get returns updated value", meta_ok);

    bool pkg_ok = vcs_index_package_map_get(idx, cid1, got, &found) && found &&
                  memcmp(got, map, 32) == 0;
    vip_check(&failures, "cached package_map_get returns stored root", pkg_ok);
    return failures;
}

static int vip_check_cached_stmt_roundtrips(struct vcs_index *idx)
{
    int failures = 0;
    uint8_t cid1[32], cid2[32], gen[32], map[32];
    memset(cid1, 0x11, sizeof(cid1));
    memset(cid2, 0x22, sizeof(cid2));
    memset(gen, 0x33, sizeof(gen));
    memset(map, 0x44, sizeof(map));

    vip_check(&failures, "cached statements write transaction succeeds",
              vip_seed_cached_stmts_tx(idx, cid1, cid2, gen, map));
    failures += vip_check_cached_stmt_reads(idx, cid1, cid2, gen, map);

    bool found = true;
    char mbuf[16] = {0};
    size_t mlen = 0;
    bool del_ok = vcs_index_begin(idx) &&
                  vcs_index_meta_delete_in_tx(idx, "k") &&
                  vcs_index_commit(idx);
    bool gone = del_ok &&
                vcs_index_meta_get(idx, "k", mbuf, sizeof(mbuf), &mlen, &found) &&
                !found;
    vip_check(&failures, "cached meta_delete removes key", gone);
    return failures;
}

static int vip_check_warm_and_future_version(const char *dir, sqlite3 *obs)
{
    int failures = 0;
    int dv_before = -1, dv_after = -1;
    bool dv_ok = vip_pragma_int(obs, "PRAGMA data_version", &dv_before);

    struct vcs_index *idx = vcs_index_open(dir);
    struct vcs_index_stats st = {0};
    bool warm_ok = idx != NULL && vcs_index_stats_get(idx, &st) &&
                   st.ddl_runs == 0 && st.write_txns == 0 &&
                   st.total_changes == 0;
    dv_ok = dv_ok && vip_pragma_int(obs, "PRAGMA data_version", &dv_after);
    vip_check(&failures, "warm open skips DDL with 0 writes and unchanged data_version",
              warm_ok && dv_ok && dv_after == dv_before);
    vcs_index_close(idx);

    bool bumped = sqlite3_exec(obs, "PRAGMA user_version=99", NULL, NULL, NULL) ==
                  SQLITE_OK;
    idx = bumped ? vcs_index_open(dir) : NULL;
    vip_check(&failures, "unsupported future user_version fails closed",
              bumped && idx == NULL);
    vcs_index_close(idx);
    return failures;
}

static int vip_check_upgrade_version_zero(const char *dir, sqlite3 *obs)
{
    int failures = 0;
    bool reset = sqlite3_exec(obs, "PRAGMA user_version=0", NULL, NULL, NULL) ==
                 SQLITE_OK;
    struct vcs_index *idx = reset ? vcs_index_open(dir) : NULL;
    struct vcs_index_stats st = {0};
    int uv = -1;
    bool upgraded = idx != NULL && vcs_index_stats_get(idx, &st) &&
                    st.ddl_runs == 1 &&
                    vip_pragma_int(obs, "PRAGMA user_version", &uv) && uv == 1;
    vip_check(&failures, "older user_version=0 runs DDL and upgrades to 1",
              reset && upgraded);
    vcs_index_close(idx);
    return failures;
}

static int vip_check_open_user_version(const char *dir)
{
    int failures = 0;
    if (!vip_check(&failures, "ensure .zvcs dir for user_version test",
                   vip_ensure_zvcs_dir(dir)))
        return failures;

    struct vcs_index *idx = vcs_index_open(dir);
    struct vcs_index_stats st = {0};
    bool fresh_ok = idx != NULL && vcs_index_stats_get(idx, &st) &&
                    st.ddl_runs == 1;
    vip_check(&failures, "fresh open runs DDL once", fresh_ok);
    if (!idx) return failures;
    failures += vip_check_cached_stmt_roundtrips(idx);
    vcs_index_close(idx);

    sqlite3 *obs = NULL;
    int uv = -1;
    bool obs_ok = vip_open_sqlite(dir, &obs) &&
                  vip_pragma_int(obs, "PRAGMA user_version", &uv);
    vip_check(&failures, "fresh open sets PRAGMA user_version=1",
              obs_ok && uv == 1);
    if (obs_ok) {
        failures += vip_check_warm_and_future_version(dir, obs);
        failures += vip_check_upgrade_version_zero(dir, obs);
    }
    if (obs) sqlite3_close(obs);
    return failures;
}

static bool vip_seed_fixture(const char *dir)
{
    return vip_ensure_zvcs_dir(dir) &&
           vip_write_file(dir, "a/c.txt", "nested under dir a\n") &&
           vip_write_file(dir, "a-b.txt", "hyphen sorts before slash\n") &&
           vip_write_file(dir, "a.txt", "dot sorts before slash\n") &&
           vip_write_file(dir, "src/alpha.c", "alpha-initial\n") &&
           vip_write_file(dir, "src/beta.c", "beta-initial\n") &&
           vip_write_file(dir, "z/last.txt", "last file\n");
}

static bool vip_warm_zero_write_build(const char *dir, struct vcs_index *idx,
                                      sqlite3 *obs, struct vcs_manifest *out)
{
    struct vcs_index_stats before = {0}, after = {0};
    int dv_before = -1, dv_after = -1;
    bool ok = vcs_index_stats_get(idx, &before) &&
              vip_pragma_int(obs, "PRAGMA data_version", &dv_before) &&
              vcs_manifest_build(dir, idx, out) &&
              vcs_index_stats_get(idx, &after) &&
              vip_pragma_int(obs, "PRAGMA data_version", &dv_after);
    return ok && after.write_txns == before.write_txns &&
           after.total_changes == before.total_changes &&
           dv_after == dv_before;
}

static int vip_check_warm_clean(const char *dir, struct vcs_index *idx,
                                sqlite3 *obs, const struct vcs_manifest *cold,
                                const struct vcs_manifest *uncached)
{
    int failures = 0;
    struct vcs_manifest warm1 = {0}, warm2 = {0};
    bool w1 = vip_warm_zero_write_build(dir, idx, obs, &warm1);
    bool w2 = vip_warm_zero_write_build(dir, idx, obs, &warm2);
    vip_check(&failures, "warm clean build performs 0 SQLite write txns and 0 row changes",
              w1 && w2);
    vip_check(&failures, "warm clean builds are byte-identical to cold and uncached",
              w1 && w2 && vip_manifests_equal(cold, &warm1) &&
              vip_manifests_equal(uncached, &warm1) &&
              vip_manifests_equal(&warm1, &warm2));
    vcs_manifest_free(&warm1);
    vcs_manifest_free(&warm2);
    return failures;
}

static int vip_check_delete_delta(const char *dir, struct vcs_index *idx,
                                  sqlite3 *obs, const uint8_t prev_root[32])
{
    int failures = 0;
    struct vcs_index_stats before = {0}, after = {0};
    struct vcs_manifest warm_m = {0};
    uint8_t del_root[32] = {0}, warm_root[32] = {0};

    bool ok = vip_unlink_file(dir, "src/beta.c") &&
              vcs_index_stats_get(idx, &before) &&
              vip_build_matches_uncached(dir, idx, del_root) &&
              vcs_index_stats_get(idx, &after);
    bool delta_ok = ok && memcmp(del_root, prev_root, 32) != 0 &&
                    after.write_txns == before.write_txns + 1 &&
                    after.total_changes == before.total_changes + 1;
    vip_check(&failures, "deleted file updates root and prunes exactly 1 row in 1 tx",
              delta_ok);

    bool warm_ok = ok && vip_warm_zero_write_build(dir, idx, obs, &warm_m) &&
                   vcs_manifest_tree_hash(&warm_m, warm_root) &&
                   memcmp(warm_root, del_root, 32) == 0;
    vip_check(&failures, "post-delete warm build returns to 0 SQLite writes",
              warm_ok);
    vcs_manifest_free(&warm_m);
    return failures;
}

static int vip_check_corrupt_and_ghost(const char *dir, struct vcs_index *idx,
                                       sqlite3 *obs)
{
    int failures = 0;
    uint8_t root[32] = {0};
    bool poisoned = sqlite3_exec(obs,
        "UPDATE stat_cache SET blob_hash=X'DEADBEEF' WHERE path='a.txt';"
        "INSERT OR REPLACE INTO stat_cache(path,mtime_ns,size,ctime_ns,blob_hash)"
        " VALUES('ghost/stale.c', 1, 1, 1, zeroblob(32));",
        NULL, NULL, NULL) == SQLITE_OK;
    bool rec_ok = poisoned && vip_build_matches_uncached(dir, idx, root);
    struct vcs_stat_cache sc = {0};
    bool sc_ok = rec_ok && vcs_stat_cache_load(idx, &sc);
    vip_check(&failures, "corrupt blob_hash re-hashes and stale ghost row is pruned",
              sc_ok && vcs_stat_cache_find(&sc, "ghost/stale.c") == NULL);
    vcs_stat_cache_free(&sc);
    return failures;
}

static int vip_check_mod_racy_add_corrupt(const char *dir, struct vcs_index *idx,
                                          sqlite3 *obs)
{
    int failures = 0;
    uint8_t r1[32] = {0}, r2[32] = {0}, r3[32] = {0};

    bool mod_ok = vip_write_file(dir, "src/alpha.c", "alpha-modified-longer-content\n") &&
                  vip_build_matches_uncached(dir, idx, r1);
    vip_check(&failures, "modified file invalidates cache and matches uncached",
              mod_ok);

    bool racy_ok = mod_ok &&
                   vip_write_file(dir, "src/alpha.c", "ALPHA-MODIFIED-LONGER-CONTENT\n") &&
                   vip_build_matches_uncached(dir, idx, r2);
    vip_check(&failures, "same-second same-size racy-clean edit updates root",
              racy_ok && memcmp(r1, r2, 32) != 0);

    bool add_ok = racy_ok &&
                  vip_write_file(dir, "src/gamma.c", "brand new file\n") &&
                  vip_build_matches_uncached(dir, idx, r3);
    vip_check(&failures, "added file appears in manifest and updates root",
              add_ok && memcmp(r2, r3, 32) != 0);

    failures += vip_check_corrupt_and_ghost(dir, idx, obs);
    return failures;
}

static int vip_check_warm_zero_write_and_mutations(const char *dir)
{
    int failures = 0;
    if (!vip_check(&failures, "seed fixture worktree with punctuation/subdir paths",
                   vip_seed_fixture(dir)))
        return failures;

    /* Single settle wait so real OS mtime/ctime cross VCS_STAT_SETTLE_NS (1s). */
    platform_sleep_ms(1150);

    struct vcs_index *idx = vcs_index_open(dir);
    sqlite3 *obs = NULL;
    if (!vip_check(&failures, "open index and observer",
                   idx != NULL && vip_open_sqlite(dir, &obs))) {
        if (obs) sqlite3_close(obs);
        vcs_index_close(idx);
        return failures;
    }

    struct vcs_manifest cold = {0}, uncached = {0};
    struct vcs_index_stats st = {0};
    uint8_t cold_root[32];
    bool cold_ok = vcs_manifest_build(dir, NULL, &uncached) &&
                   vcs_manifest_build(dir, idx, &cold) &&
                   vcs_index_stats_get(idx, &st) &&
                   vcs_manifest_tree_hash(&cold, cold_root);
    vip_check(&failures, "cold build populates 6 settled stat_cache rows in 1 tx",
              cold_ok && cold.count == 6 &&
              vip_manifests_equal(&cold, &uncached) &&
              st.write_txns == 1 && st.total_changes == 6);

    if (cold_ok) {
        failures += vip_check_warm_clean(dir, idx, obs, &cold, &uncached);
        failures += vip_check_delete_delta(dir, idx, obs, cold_root);
        failures += vip_check_mod_racy_add_corrupt(dir, idx, obs);
    }

    vcs_manifest_free(&cold);
    vcs_manifest_free(&uncached);
    sqlite3_close(obs);
    vcs_index_close(idx);
    return failures;
}

static bool vip_empty_prune_stale(const char *dir, struct vcs_index *idx,
                                  struct vcs_index_stats *after_prune)
{
    uint8_t dummy[32] = {0x5A};
    struct vcs_manifest m = {0};
    struct vcs_stat_cache sc = {0};
    bool ok = vcs_index_begin(idx) &&
              vcs_index_stat_put_in_tx(idx, "stale.c", 1, 1, 1, dummy) &&
              vcs_index_commit(idx) &&
              vcs_manifest_build(dir, idx, &m) &&
              vcs_index_stats_get(idx, after_prune) &&
              vcs_stat_cache_load(idx, &sc) &&
              m.count == 0 && sc.count == 0;
    vcs_stat_cache_free(&sc);
    vcs_manifest_free(&m);
    return ok;
}

static int vip_check_empty_repo(const char *dir)
{
    int failures = 0;
    if (!vip_check(&failures, "ensure .zvcs dir for empty repo",
                   vip_ensure_zvcs_dir(dir)))
        return failures;
    struct vcs_index *idx = vcs_index_open(dir);
    if (!vip_check(&failures, "open empty repo index", idx != NULL))
        return failures;

    struct vcs_manifest m1 = {0}, m3 = {0};
    struct vcs_index_stats st1 = {0}, st2 = {0}, st3 = {0};
    bool ok1 = vcs_manifest_build(dir, idx, &m1) &&
               vcs_index_stats_get(idx, &st1);
    vip_check(&failures, "empty repo clean build does 0 SQLite writes",
              ok1 && m1.count == 0 && st1.write_txns == 0 &&
              st1.total_changes == 0);

    bool ok2 = vip_empty_prune_stale(dir, idx, &st2);
    vip_check(&failures, "empty repo prunes stale cached row", ok2);

    bool ok3 = ok2 && vcs_manifest_build(dir, idx, &m3) &&
               vcs_index_stats_get(idx, &st3);
    vip_check(&failures, "empty repo after prune returns to 0 SQLite writes",
              ok3 && m3.count == 0 && st3.write_txns == st2.write_txns &&
              st3.total_changes == st2.total_changes);

    vcs_manifest_free(&m1);
    vcs_manifest_free(&m3);
    vcs_index_close(idx);
    return failures;
}

int run_vcs_index_perf(void);
int run_vcs_index_perf(void)
{
    int failures = 0;
    char dir1[512], dir2[512], dir3[512];

    test_make_tmpdir(dir1, sizeof(dir1), "vcs_idx_perf", "uversion");
    failures += vip_check_open_user_version(dir1);
    test_rm_rf_recursive(dir1);

    test_make_tmpdir(dir2, sizeof(dir2), "vcs_idx_perf", "warm");
    failures += vip_check_warm_zero_write_and_mutations(dir2);
    test_rm_rf_recursive(dir2);

    test_make_tmpdir(dir3, sizeof(dir3), "vcs_idx_perf", "empty");
    failures += vip_check_empty_repo(dir3);
    test_rm_rf_recursive(dir3);

    return failures;
}
