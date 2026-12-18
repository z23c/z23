/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_network_monitor — the network-monitoring station:
 *   1. observation ingest + bounded retention pruning (peer_chain_observation),
 *   2. consensus-view fold (modal tip, max height, our delta, fork clusters)
 *      from synthetic observations,
 *   3. each of the three redundant detectors fires on its synthetic trigger and
 *      does NOT false-fire on healthy data. */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "services/network_monitor.h"
#include "util/supervisor.h"
#include "models/peer_chain_observation.h"
#include "models/database.h"
#include "models/fleet_board_post.h"
#include "session/fleet_board_proto.h"
#include "test/fleet_board_two_node_fixture.h"
#include "json/json.h"
#include "platform/clock.h"
#include "sha3/sha3.h"
#include "util/fleet_role_check.h"

#include "conditions/net_tip_regression.h"
#include "conditions/net_fork_detected.h"
#include "conditions/net_partition_suspected.h"

#include <dirent.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

/* Fixture cleanup without a shell: the path is absolute and may contain
 * spaces. A directory that is already gone counts as success, but only when
 * the directory itself is verified absent: the remover can also report
 * ENOENT for a nested entry while the root remains. */
static bool fixture_rm_ok(const char *dir)
{
    if (test_rm_rf_recursive(dir) == 0)
        return true;
    if (errno != ENOENT)
        return false;
    struct stat st;
    errno = 0;
    return lstat(dir, &st) != 0 && errno == ENOENT;
}

#define NM_CHECK(cond) do { \
    if (cond) { /* pass */ } \
    else { printf("  FAIL: %s (line %d)\n", #cond, __LINE__); failures++; } \
} while (0)

static void fill_hash(char *dst, char c)
{
    memset(dst, c, PEER_OBS_TIP_HEX);
    dst[PEER_OBS_TIP_HEX] = '\0';
}

static struct db_peer_chain_observation mk_obs(int64_t peer_id, int64_t height,
                                               char hashc)
{
    struct db_peer_chain_observation o;
    memset(&o, 0, sizeof(o));
    o.peer_id = peer_id;
    snprintf(o.addr, sizeof(o.addr), "10.0.0.%d:8033", (int)peer_id);
    snprintf(o.user_agent, sizeof(o.user_agent), "/zclassic23:1.0/");
    o.version = 170100;
    o.best_height = height;
    if (hashc)
        fill_hash(o.tip_hash, hashc);
    o.latency_us = 12000 + peer_id;
    o.inbound = 0;
    o.first_seen = 1000;
    o.last_seen = 2000;
    o.observed_at = 3000;
    return o;
}

/* ── 1. model ingest + retention ─────────────────────────────────────── */
static int nm_query_i64(sqlite3 *db, const char *sql, int64_t *out)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(s);
    if (rc == SQLITE_ROW && out)
        *out = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return rc == SQLITE_ROW ? 0 : -1;
}

static int test_observation_model(void)
{
    int failures = 0;
    printf("peer_chain_observation ingest + retention pruning (telemetry.db)...\n");

    char dbdir[256];
    char dbpath[320];
    struct node_db ndb = {0};
    struct node_db tdb = {0};
    test_make_tmpdir(dbdir, sizeof(dbdir), "netmon", "observation");
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);

    if (node_db_open(&ndb, dbpath) && telemetry_db_open(&tdb, dbdir)) {
        /* node.db must NEVER carry peer_chain_observations */
        int64_t in_node_db = -1;
        NM_CHECK(nm_query_i64(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE name='peer_chain_observations'",
            &in_node_db) == 0 && in_node_db == 0);
        NM_CHECK(!tdb.telemetry_recovered);

        /* ingest 25 rows into telemetry.db */
        for (int i = 0; i < 25; i++) {
            struct db_peer_chain_observation o = mk_obs(i, 3000000 + i, 'a');
            o.observed_at = 0; /* let save stamp it */
            NM_CHECK(db_peer_chain_observation_save(&tdb, &o));
        }
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 25);

        /* retention: keep newest 10 */
        NM_CHECK(db_peer_chain_observation_prune(&tdb, 10));
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 10);

        /* newest-first read: the most recent row (peer_id 24) is first */
        struct db_peer_chain_observation out[10];
        int n = db_peer_chain_observation_recent(&tdb, out, 10);
        NM_CHECK(n == 10);
        NM_CHECK(out[0].peer_id == 24);
        NM_CHECK(out[0].best_height == 3000024);
        NM_CHECK(out[0].tip_hash[0] == 'a');

        /* pruning to a larger N than present is a no-op success */
        NM_CHECK(db_peer_chain_observation_prune(&tdb, 1000));
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 10);

        /* node.db still has no observation table */
        in_node_db = -1;
        NM_CHECK(nm_query_i64(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE name='peer_chain_observations'",
            &in_node_db) == 0 && in_node_db == 0);

        telemetry_db_close(&tdb);
        node_db_close(&ndb);
    } else {
        printf("  FAIL: node_db_open / telemetry_db_open\n");
        failures++;
        if (tdb.open) telemetry_db_close(&tdb);
        if (ndb.open) node_db_close(&ndb);
    }

    failures += !fixture_rm_ok(dbdir);
    return failures;
}

static int test_failed_retention_bounds_history(void)
{
    int failures = 0;
    struct node_db db = {0};
    NM_CHECK(telemetry_db_open(&db, ":memory:"));
    if (!db.open) return failures + 1;
    struct db_peer_chain_observation obs = mk_obs(1, 100, 'a');
    bool pending = true;
    network_monitor_persist_sample(&db, &obs, 1, 1, &pending);
    NM_CHECK(!pending && db_peer_chain_observation_count(&db) == 1);
    NM_CHECK(sqlite3_exec(db.db, "CREATE TEMP TRIGGER deny_prune BEFORE DELETE ON "
        "peer_chain_observations BEGIN SELECT RAISE(ABORT,'fixture'); END",
        NULL, NULL, NULL) == SQLITE_OK);
    obs.peer_id = 2;
    network_monitor_persist_sample(&db, &obs, 1, 1, &pending);
    NM_CHECK(pending && db_peer_chain_observation_count(&db) == 2);
    for (int i = 0; i < 3; i++)
        network_monitor_persist_sample(&db, &obs, 1, 1, &pending);
    NM_CHECK(pending && db_peer_chain_observation_count(&db) == 2);
    NM_CHECK(sqlite3_exec(db.db, "DROP TRIGGER deny_prune", NULL, NULL, NULL) == SQLITE_OK);
    obs.peer_id = 3;
    network_monitor_persist_sample(&db, &obs, 1, 1, &pending);
    struct db_peer_chain_observation latest[2];
    NM_CHECK(!pending && db_peer_chain_observation_recent(&db, latest, 2) == 1 &&
             latest[0].peer_id == 3);
    telemetry_db_close(&db);
    return failures;
}

static int test_prune_sparse_boundaries(void)
{
    int failures = 0;
    struct node_db db = {0};
    NM_CHECK(telemetry_db_open(&db, ":memory:"));
    if (!db.open) return failures + 1;
    const char *insert = "INSERT INTO peer_chain_observations "
        "(id,peer_id,addr,user_agent,observed_at) VALUES "
        "(-20,1,'a','x',1),(0,2,'a','x',1),"
        "(13,3,'a','x',1),(9223372036854775807,4,'a','x',1)";
    NM_CHECK(sqlite3_exec(db.db, insert, NULL, NULL, NULL) == SQLITE_OK);
    NM_CHECK(db_peer_chain_observation_prune(&db, 10));
    NM_CHECK(db_peer_chain_observation_count(&db) == 4);
    NM_CHECK(db_peer_chain_observation_prune(&db, 2));
    struct db_peer_chain_observation out[4];
    int count = db_peer_chain_observation_recent(&db, out, 4);
    NM_CHECK(count == 2 && out[0].peer_id == 4 && out[1].peer_id == 3);
    NM_CHECK(db_peer_chain_observation_prune(&db, 0));
    NM_CHECK(db_peer_chain_observation_count(&db) == 0);
    NM_CHECK(sqlite3_exec(db.db, insert, NULL, NULL, NULL) == SQLITE_OK);
    NM_CHECK(db_peer_chain_observation_prune(&db, -1));
    NM_CHECK(db_peer_chain_observation_count(&db) == 0);
    telemetry_db_close(&db);
    return failures;
}

static bool fixture_is_wal(sqlite3 *db)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &s, NULL) != SQLITE_OK)
        return false;
    bool wal = sqlite3_step(s) == SQLITE_ROW &&
               strcmp((const char *)sqlite3_column_text(s, 0), "wal") == 0;
    sqlite3_finalize(s);
    return wal;
}

static int fixture_progress(void *ctx)
{
    (*(int *)ctx)++;
    return 0;
}

static int test_prune_diagnostic(void)
{
    int failures = 0;
    char dir[256], text[1024] = {0};
    struct node_db db = {0};
    test_make_tmpdir(dir, sizeof(dir), "netmon", "prune-diagnostic");
    if (!telemetry_db_open(&db, dir)) {
        (void)fixture_rm_ok(dir);
        return 1;
    }
    NM_CHECK(fixture_is_wal(db.db));
    int rc = sqlite3_exec(db.db, "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL "
        "SELECT x+1 FROM n WHERE x<10005) INSERT INTO peer_chain_observations"
        "(peer_id,addr,user_agent,observed_at) SELECT x,'peer','/test/',1 FROM n", NULL, NULL, NULL);
    NM_CHECK(rc == SQLITE_OK);
    NM_CHECK(db_peer_chain_observation_count(&db) == 10005);
    int progress = 0;
    sqlite3_progress_handler(db.db, 1000, fixture_progress, &progress);
    bool pruned = db_peer_chain_observation_prune(&db, 10000);
    sqlite3_progress_handler(db.db, 0, NULL, NULL);
    printf("prune VM progress callbacks=%d (1000 steps each)\n", progress);
    NM_CHECK(pruned);
    NM_CHECK(progress < 60);
    NM_CHECK(db_peer_chain_observation_count(&db) == 10000);
    NM_CHECK(sqlite3_exec(db.db, "PRAGMA query_only=ON", NULL, NULL, NULL) == SQLITE_OK);
    FILE *log = tmpfile();
    int saved = dup(STDERR_FILENO);
    if (!log || saved < 0 || dup2(fileno(log), STDERR_FILENO) < 0) {
        failures++;
    } else {
        bool ok = db_peer_chain_observation_prune(&db, 10000);
        fflush(stderr);
        if (dup2(saved, STDERR_FILENO) < 0) failures++;
        rewind(log);
        size_t bytes = fread(text, 1, sizeof(text) - 1, log);
        NM_CHECK(bytes > 0);
        NM_CHECK(!ok);
        NM_CHECK(strstr(text, "prune step failed rc=8:") != NULL);
        NM_CHECK(strstr(text, sqlite3_errstr(SQLITE_READONLY)) != NULL);
        NM_CHECK(db_peer_chain_observation_count(&db) == 10000);
    }
    if (saved >= 0) close(saved);
    if (log) fclose(log);
    telemetry_db_close(&db);
    failures += !fixture_rm_ok(dir);
    return failures;
}

static bool nm_hash_file(const char *path, uint8_t out[32])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    uint8_t buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) { sha3_256_write(&sha, buf, (size_t)n); continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return false; }
        break;
    }
    close(fd);
    sha3_256_finalize(&sha, out);
    return true;
}

static bool nm_corrupt_page(const char *path, int64_t page, int64_t page_size,
                            unsigned char fill)
{
    if (page < 2 || page_size < 512) return false;
    unsigned char *buf = malloc((size_t)page_size);
    if (!buf) return false;
    memset(buf, fill, (size_t)page_size);
    FILE *f = fopen(path, "r+b");
    bool ok = f != NULL &&
              fseek(f, (long)((page - 1) * page_size), SEEK_SET) == 0 &&
              fwrite(buf, 1, (size_t)page_size, f) == (size_t)page_size;
    if (f && fclose(f) != 0) ok = false;
    free(buf);
    return ok;
}

static int nm_count_prefix(const char *dir, const char *prefix)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int count = 0;
    size_t plen = strlen(prefix);
    const struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (strncmp(e->d_name, prefix, plen) == 0)
            count++;
    closedir(d);
    return count;
}

static int64_t nm_fixed_wall_ms(void *self)
{
    (void)self;
    return INT64_C(1700000000000);
}

static int nm_qc_denied;
static int nm_deny_qc_cb(void *ctx, int action, const char *name,
                         const char *arg, const char *db, const char *trig)
{
    (void)ctx; (void)arg; (void)db; (void)trig;
    if (action == SQLITE_PRAGMA && name && strcmp(name, "quick_check") == 0) {
        nm_qc_denied++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}
static int nm_deny_qc_ext(sqlite3 *db, char **err, const sqlite3_api_routines *api)
{
    (void)err; (void)api;
    return sqlite3_set_authorizer(db, nm_deny_qc_cb, NULL);
}

static int test_telemetry_corruption_recovers_isolated(void)
{
    int failures = 0;
    printf("telemetry.db corruption recovery preserves node.db + mesh.db bit-for-bit...\n");

    char dir[256], node_path[320], mesh_path[320], tel_path[320];
    test_make_tmpdir(dir, sizeof(dir), "netmon", "tel-recover");
    snprintf(node_path, sizeof(node_path), "%s/node.db", dir);
    snprintf(mesh_path, sizeof(mesh_path), "%s/mesh.db", dir);
    snprintf(tel_path, sizeof(tel_path), "%s/telemetry.db", dir);

    struct node_db ndb = {0}, mdb = {0}, tdb = {0};
    zcl_fleet_role_checker_install_permissive_for_testing();
    if (node_db_open(&ndb, node_path) && mesh_db_open(&mdb, dir) &&
        telemetry_db_open(&tdb, dir)) {
        NM_CHECK(node_db_exec(&ndb,
            "INSERT INTO wallet_keys(pubkey_hash,pubkey,privkey,compressed,created_at) "
            "VALUES(x'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',x'1122',x'3344',1,1700000001);"
            "INSERT INTO mesh_pairings(pairing_id,network_genesis,peer_master_pubkey,"
            "peer_noise_pubkey,capability_mask,delegation_sequence,paired_at,expires_at) "
            "VALUES('fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',"
            "zeroblob(32),randomblob(32),randomblob(32),1,1,1700000001,1800000001)"));
        NM_CHECK(node_db_wal_checkpoint(&ndb));

        struct fleet_board_post post = {0};
        uint8_t seed[32], pub[32];
        fb_test_identity(57, seed, pub);
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "neon",
                        "slice57 board sentinel", 1700000010, 3600);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
        NM_CHECK(fleet_board_post_sign(&post, seed, pub) == FLEET_BOARD_OK);
        NM_CHECK(db_fleet_board_post_ingest(&mdb, &post, 1700000010, NULL) == FLEET_BOARD_OK);

        for (int i = 0; i < 8; i++) {
            struct db_peer_chain_observation o = mk_obs(i + 1, 3197000 + i, 'b');
            NM_CHECK(db_peer_chain_observation_save(&tdb, &o));
        }
        int64_t obs_root = 0, page_size = 0;
        NM_CHECK(nm_query_i64(tdb.db, "PRAGMA page_size", &page_size) == 0);
        NM_CHECK(nm_query_i64(tdb.db,
            "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='peer_chain_observations'",
            &obs_root) == 0);

        telemetry_db_close(&tdb);
        mesh_db_close(&mdb);
        node_db_close(&ndb);

        uint8_t node_hash_before[32], mesh_hash_before[32];
        uint8_t node_hash_after[32], mesh_hash_after[32];
        NM_CHECK(nm_hash_file(node_path, node_hash_before));
        NM_CHECK(nm_hash_file(mesh_path, mesh_hash_before));

        /* Zero out telemetry observation root page */
        NM_CHECK(nm_corrupt_page(tel_path, obs_root, page_size, 0x00));
        NM_CHECK(nm_count_prefix(dir, "telemetry.db.corrupt-") == 0);

        /* Reopen telemetry.db: auto-quarantines once and recreates clean empty store */
        NM_CHECK(telemetry_db_open(&tdb, dir));
        NM_CHECK(tdb.open && tdb.telemetry_recovered);
        NM_CHECK(nm_count_prefix(dir, "telemetry.db.corrupt-") == 1);
        NM_CHECK(nm_count_prefix(dir, "node.db.corrupt-") == 0);
        NM_CHECK(nm_count_prefix(dir, "mesh.db.corrupt-") == 0);
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 0);

        int64_t app_id = 0, user_ver = 0;
        NM_CHECK(nm_query_i64(tdb.db, "PRAGMA main.application_id", &app_id) == 0 &&
                 (uint32_t)app_id == (uint32_t)TELEMETRY_DB_APPLICATION_ID);
        NM_CHECK(nm_query_i64(tdb.db, "PRAGMA main.user_version", &user_ver) == 0 &&
                 user_ver == TELEMETRY_DB_USER_VERSION);

        struct db_peer_chain_observation fresh = mk_obs(99, 3198000, 'c');
        NM_CHECK(db_peer_chain_observation_save(&tdb, &fresh));
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 1);
        telemetry_db_close(&tdb);

        /* node.db and mesh.db are bit-identical on disk */
        NM_CHECK(nm_hash_file(node_path, node_hash_after));
        NM_CHECK(nm_hash_file(mesh_path, mesh_hash_after));
        NM_CHECK(memcmp(node_hash_before, node_hash_after, 32) == 0);
        NM_CHECK(memcmp(mesh_hash_before, mesh_hash_after, 32) == 0);

        /* Reopen node.db and mesh.db to verify synthetic rows survived */
        NM_CHECK(node_db_open(&ndb, node_path));
        NM_CHECK(mesh_db_open(&mdb, dir));
        int64_t wk = 0, mp = 0, fb = 0;
        NM_CHECK(nm_query_i64(ndb.db, "SELECT count(*) FROM wallet_keys WHERE created_at=1700000001", &wk) == 0 && wk == 1);
        NM_CHECK(nm_query_i64(ndb.db, "SELECT count(*) FROM mesh_pairings WHERE paired_at=1700000001", &mp) == 0 && mp == 1);
        NM_CHECK(nm_query_i64(mdb.db, "SELECT count(*) FROM fleet_board_posts WHERE agent='neon'", &fb) == 0 && fb == 1);
        mesh_db_close(&mdb);
        node_db_close(&ndb);
    } else {
        printf("  FAIL: could not open fixture databases\n");
        failures++;
        if (tdb.open) telemetry_db_close(&tdb);
        if (mdb.open) mesh_db_close(&mdb);
        if (ndb.open) node_db_close(&ndb);
    }
    zcl_fleet_role_checker_install(NULL);
    failures += !fixture_rm_ok(dir);
    return failures;
}

static int test_telemetry_fail_closed_cases(void)
{
    int failures = 0;
    printf("telemetry.db fail-closed: collision, wrong application_id, incomplete quick_check...\n");
    const clock_iface_t *prev_clock = clock_default();
    clock_iface_t fixed_clock = *prev_clock;
    fixed_clock.now_wall_ms = nm_fixed_wall_ms;

    /* 1. Archive collision preserves original bytes and archive sentinel */
    {
        char dir[256], tel_path[320], archive[400];
        test_make_tmpdir(dir, sizeof(dir), "netmon", "tel-collision");
        snprintf(tel_path, sizeof(tel_path), "%s/telemetry.db", dir);
        snprintf(archive, sizeof(archive), "%s.corrupt-20231114T221320Z", tel_path);
        struct node_db tdb = {0};
        NM_CHECK(telemetry_db_open(&tdb, dir));
        struct db_peer_chain_observation o = mk_obs(1, 100, 'a');
        NM_CHECK(db_peer_chain_observation_save(&tdb, &o));
        int64_t obs_root = 0, page_size = 0;
        NM_CHECK(nm_query_i64(tdb.db, "PRAGMA page_size", &page_size) == 0);
        NM_CHECK(nm_query_i64(tdb.db,
            "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='peer_chain_observations'",
            &obs_root) == 0);
        telemetry_db_close(&tdb);
        NM_CHECK(nm_corrupt_page(tel_path, obs_root, page_size, 0x00));
        FILE *f = fopen(archive, "wb");
        NM_CHECK(f && fwrite("ARCHIVE57", 1, 9, f) == 9 && fclose(f) == 0);
        uint8_t h_before[32], h_after[32], a_before[32], a_after[32];
        NM_CHECK(nm_hash_file(tel_path, h_before) && nm_hash_file(archive, a_before));

        clock_set_default(&fixed_clock);
        bool opened = telemetry_db_open(&tdb, dir);
        clock_set_default(prev_clock);
        NM_CHECK(!opened && !tdb.open && tdb.db == NULL);
        NM_CHECK(nm_hash_file(tel_path, h_after) && memcmp(h_before, h_after, 32) == 0);
        NM_CHECK(nm_hash_file(archive, a_after) && memcmp(a_before, a_after, 32) == 0);

        struct network_monitor_config cfg;
        network_monitor_config_defaults(&cfg);
        NM_CHECK(network_monitor_start(&cfg, NULL).ok);
        struct json_value st;
        json_init(&st);
        NM_CHECK(network_monitor_dump_state_json(&st, NULL));
        NM_CHECK(strcmp(json_get_str(json_get(&st, "telemetry")), "disabled") == 0);
        json_free(&st);
        network_monitor_stop();
        failures += !fixture_rm_ok(dir);
    }

    /* 2. Wrong application_id preserves original bytes and disables telemetry */
    {
        char dir[256], tel_path[320];
        test_make_tmpdir(dir, sizeof(dir), "netmon", "tel-wrong-appid");
        snprintf(tel_path, sizeof(tel_path), "%s/telemetry.db", dir);
        sqlite3 *raw = NULL;
        NM_CHECK(sqlite3_open(tel_path, &raw) == SQLITE_OK);
        NM_CHECK(sqlite3_exec(raw,
            "PRAGMA application_id=287454020; CREATE TABLE foreign_tbl(x INTEGER); "
            "INSERT INTO foreign_tbl VALUES(77)", NULL, NULL, NULL) == SQLITE_OK);
        sqlite3_close(raw);
        uint8_t h_before[32], h_after[32];
        NM_CHECK(nm_hash_file(tel_path, h_before));

        struct node_db tdb = {0};
        NM_CHECK(!telemetry_db_open(&tdb, dir));
        NM_CHECK(!tdb.open && tdb.db == NULL);
        NM_CHECK(nm_count_prefix(dir, "telemetry.db.corrupt-") == 0);
        NM_CHECK(nm_hash_file(tel_path, h_after) && memcmp(h_before, h_after, 32) == 0);

        struct network_monitor_config cfg;
        network_monitor_config_defaults(&cfg);
        NM_CHECK(network_monitor_start(&cfg, NULL).ok);
        struct json_value st;
        json_init(&st);
        NM_CHECK(network_monitor_dump_state_json(&st, NULL));
        NM_CHECK(strcmp(json_get_str(json_get(&st, "telemetry")), "disabled") == 0);
        json_free(&st);
        network_monitor_stop();
        failures += !fixture_rm_ok(dir);
    }

    /* 3. Incomplete quick_check (SQLITE_AUTH) preserves original bytes */
    {
        char dir[256], tel_path[320];
        test_make_tmpdir(dir, sizeof(dir), "netmon", "tel-qc-auth");
        snprintf(tel_path, sizeof(tel_path), "%s/telemetry.db", dir);
        struct node_db tdb = {0};
        NM_CHECK(telemetry_db_open(&tdb, dir));
        struct db_peer_chain_observation o = mk_obs(7, 200, 'd');
        NM_CHECK(db_peer_chain_observation_save(&tdb, &o));
        telemetry_db_close(&tdb);
        uint8_t h_before[32], h_after[32];
        NM_CHECK(nm_hash_file(tel_path, h_before));

        nm_qc_denied = 0;
        NM_CHECK(sqlite3_auto_extension((void (*)(void))nm_deny_qc_ext) == SQLITE_OK);
        bool opened = telemetry_db_open(&tdb, dir);
        NM_CHECK(sqlite3_cancel_auto_extension((void (*)(void))nm_deny_qc_ext) != 0);
        NM_CHECK(nm_qc_denied > 0);
        NM_CHECK(!opened && !tdb.open && tdb.db == NULL);
        NM_CHECK(nm_count_prefix(dir, "telemetry.db.corrupt-") == 0);
        NM_CHECK(nm_hash_file(tel_path, h_after) && memcmp(h_before, h_after, 32) == 0);

        /* Clean reopen recovers the exact saved row */
        NM_CHECK(telemetry_db_open(&tdb, dir) && !tdb.telemetry_recovered);
        NM_CHECK(db_peer_chain_observation_count(&tdb) == 1);
        telemetry_db_close(&tdb);
        failures += !fixture_rm_ok(dir);
    }
    return failures;
}

static int test_runtime_corrupt_latches_persistence_off(void)
{
    int failures = 0;
    printf("network_monitor: runtime SQLITE_CORRUPT latches telemetry=disabled until restart...\n");
    char dir[256], tel_path[320];
    test_make_tmpdir(dir, sizeof(dir), "netmon", "runtime-corrupt");
    snprintf(tel_path, sizeof(tel_path), "%s/telemetry.db", dir);
    struct node_db tdb = {0};
    if (!telemetry_db_open(&tdb, dir)) {
        (void)fixture_rm_ok(dir);
        return 1;
    }
    struct db_peer_chain_observation o = mk_obs(1, 500, 'e');
    NM_CHECK(db_peer_chain_observation_save(&tdb, &o));
    int64_t obs_root = 0, page_size = 0;
    NM_CHECK(nm_query_i64(tdb.db, "PRAGMA page_size", &page_size) == 0);
    NM_CHECK(nm_query_i64(tdb.db,
        "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='peer_chain_observations'",
        &obs_root) == 0);
    NM_CHECK(sqlite3_wal_checkpoint_v2(tdb.db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);

    struct network_monitor_config cfg;
    network_monitor_config_defaults(&cfg);
    cfg.sample_interval_secs = 3600;
    NM_CHECK(network_monitor_start(&cfg, &tdb).ok);
    struct json_value d;
    json_init(&d);
    NM_CHECK(network_monitor_dump_state_json(&d, NULL));
    NM_CHECK(strcmp(json_get_str(json_get(&d, "telemetry")), "ready") == 0);
    json_free(&d);

    /* Corrupt observation root on disk and drop SQLite page cache so next op sees SQLITE_CORRUPT */
    NM_CHECK(nm_corrupt_page(tel_path, obs_root, page_size, 0x00));
    NM_CHECK(sqlite3_db_release_memory(tdb.db) == SQLITE_OK);
    bool prune_pending = true;
    network_monitor_persist_sample(&tdb, &o, 1, 10, &prune_pending);

    json_init(&d);
    NM_CHECK(network_monitor_dump_state_json(&d, NULL));
    NM_CHECK(strcmp(json_get_str(json_get(&d, "telemetry")), "disabled") == 0);
    NM_CHECK(json_get_int(json_get(&d, "retained_rows")) == -1);
    const struct json_value *h = json_get(&d, "_health");
    NM_CHECK(h && !json_get_bool(json_get(h, "ok")));
    json_free(&d);

    network_monitor_stop();
    telemetry_db_close(&tdb);
    failures += !fixture_rm_ok(dir);
    return failures;
}

/* ── 2. consensus-view fold ──────────────────────────────────────────── */
static int test_consensus_view(void)
{
    int failures = 0;
    printf("consensus-view fold: modal tip, max, delta, fork clusters...\n");

    /* modal + max + delta, no fork (all one hash) */
    {
        struct db_peer_chain_observation obs[4];
        obs[0] = mk_obs(1, 100, 'a');
        obs[1] = mk_obs(2, 100, 'a');
        obs[2] = mk_obs(3, 100, 'a');
        obs[3] = mk_obs(4, 99, 'a');
        struct network_consensus_view v;
        network_monitor_compute_view(obs, 4, 95, 12345, &v);
        NM_CHECK(v.ready);
        NM_CHECK(v.num_peers == 4);
        NM_CHECK(v.modal_height == 100);
        NM_CHECK(v.modal_height_count == 3);
        NM_CHECK(v.max_height == 100);
        NM_CHECK(v.our_height == 95);
        NM_CHECK(v.delta == 5);
        NM_CHECK(!v.fork_detected);
    }

    /* fork: two clusters at height 200 (hash a x2, hash b x2) */
    {
        struct db_peer_chain_observation obs[5];
        obs[0] = mk_obs(1, 200, 'a');
        obs[1] = mk_obs(2, 200, 'a');
        obs[2] = mk_obs(3, 200, 'b');
        obs[3] = mk_obs(4, 200, 'b');
        obs[4] = mk_obs(5, 200, 'c'); /* lone dissenter, below min cluster */
        struct network_consensus_view v;
        network_monitor_compute_view(obs, 5, 200, 12345, &v);
        NM_CHECK(v.fork_detected);
        NM_CHECK(v.fork_height == 200);
        NM_CHECK(v.fork_count_a == 2);
        NM_CHECK(v.fork_count_b == 2);
        NM_CHECK(v.fork_hash_a[0] != v.fork_hash_b[0]);
    }

    /* NOT a fork: a single peer disagreeing (below min cluster) */
    {
        struct db_peer_chain_observation obs[4];
        obs[0] = mk_obs(1, 300, 'a');
        obs[1] = mk_obs(2, 300, 'a');
        obs[2] = mk_obs(3, 300, 'a');
        obs[3] = mk_obs(4, 300, 'z'); /* one lying/lagging peer */
        struct network_consensus_view v;
        network_monitor_compute_view(obs, 4, 300, 12345, &v);
        NM_CHECK(!v.fork_detected);
    }

    /* empty sample is safe */
    {
        struct network_consensus_view v;
        network_monitor_compute_view(NULL, 0, 100, 12345, &v);
        NM_CHECK(v.ready);
        NM_CHECK(v.num_peers == 0);
        NM_CHECK(v.max_height == -1);
        NM_CHECK(!v.fork_detected);
    }
    return failures;
}

/* helper: build + inject a view */
static void inject_view(int num_peers, int64_t our_h, int64_t modal,
                        int64_t maxh, bool fork, int64_t fork_h)
{
    struct network_consensus_view v;
    memset(&v, 0, sizeof(v));
    v.ready = true;
    v.num_peers = num_peers;
    v.peers_with_height = num_peers;
    v.our_height = our_h;
    v.modal_height = modal;
    v.max_height = maxh;
    v.delta = maxh >= 0 && our_h >= 0 ? maxh - our_h : 0;
    v.fork_detected = fork;
    v.fork_height = fork ? fork_h : -1;
    if (fork) {
        fill_hash(v.fork_hash_a, 'a');
        fill_hash(v.fork_hash_b, 'b');
        v.fork_count_a = 2;
        v.fork_count_b = 2;
    }
    network_monitor_test_set_view(&v);
}

/* ── 3a. net_tip_regression ──────────────────────────────────────────── */
static int tip_regression_bounds(void)
{
    int failures = 0;
    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(1000);
    inject_view(3, 100, INT64_MAX - 1, INT64_MAX, false, -1);
    NM_CHECK(!net_tip_regression_test_detect());
    net_tip_regression_test_set_now(1901);
    inject_view(3, 100, INT64_MAX, INT64_MAX, false, -1);
    NM_CHECK(!net_tip_regression_test_detect()); /* only one block advanced */

    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(1000);
    inject_view(3, 100, INT64_MAX - 2, INT64_MAX, false, -1);
    NM_CHECK(!net_tip_regression_test_detect());
    net_tip_regression_test_set_now(999);
    inject_view(3, 100, INT64_MAX, INT64_MAX, false, -1);
    NM_CHECK(!net_tip_regression_test_detect()); /* backward clock */
    net_tip_regression_test_set_now(1901);
    NM_CHECK(net_tip_regression_test_detect()); /* exact margin */
    net_tip_regression_test_reset();
    return failures;
}

static int test_tip_regression_condition(void)
{
    int failures = 0;
    printf("net_tip_regression: fires on frozen-behind, not on progress...\n");

    /* trigger: our height frozen while network modal advances, we are behind */
    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(1000);
    inject_view(3, 100, 100, 100, false, -1);
    NM_CHECK(!net_tip_regression_test_detect()); /* baseline */
    net_tip_regression_test_set_now(1000 + 901);
    inject_view(3, 100, 103, 110, false, -1); /* modal +3, we froze, behind */
    NM_CHECK(net_tip_regression_test_detect());

    /* healthy: our height advances -> no fire */
    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(2000);
    inject_view(3, 100, 100, 100, false, -1);
    NM_CHECK(!net_tip_regression_test_detect());
    net_tip_regression_test_set_now(2000 + 901);
    inject_view(3, 105, 110, 110, false, -1); /* we advanced to 105 */
    NM_CHECK(!net_tip_regression_test_detect());

    /* healthy: at tip, nobody ahead -> no fire even if time passes */
    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(3000);
    inject_view(3, 500, 500, 500, false, -1);
    NM_CHECK(!net_tip_regression_test_detect());
    net_tip_regression_test_set_now(3000 + 901);
    inject_view(3, 500, 500, 500, false, -1);
    NM_CHECK(!net_tip_regression_test_detect());

    net_tip_regression_test_reset();
    return failures;
}

/* A malformed interval must not silently turn the nine-hundred-second
 * tip-regression window into a ten-second one merely because it has a
 * numeric prefix. Preserve any caller override exactly. */
static int test_tip_regression_rejects_malformed_window(void)
{
    int failures = 0;
    const char *var = "ZCL_NET_TIP_REGRESSION_SECS";
    const char *old = getenv(var);
    char *saved = old ? strdup(old) : NULL;
    if (old && !saved)
        return 1;

    bool set = setenv(var, "10junk", 1) == 0;
    net_tip_regression_test_reset();
    net_tip_regression_test_set_now(10000);
    inject_view(3, 100, 100, 100, false, -1);
    NM_CHECK(set && !net_tip_regression_test_detect()); /* baseline */
    net_tip_regression_test_set_now(10011);
    inject_view(3, 100, 103, 110, false, -1);
    bool held_default = !net_tip_regression_test_detect();
    NM_CHECK(held_default);
    net_tip_regression_test_reset();

    bool valid_set = setenv(var, "10", 1) == 0;
    net_tip_regression_test_set_now(11000);
    inject_view(3, 100, 100, 100, false, -1);
    bool valid_first = !net_tip_regression_test_detect();
    net_tip_regression_test_set_now(11010);
    inject_view(3, 100, 103, 110, false, -1);
    bool valid_detected = net_tip_regression_test_detect();
    NM_CHECK(valid_set && valid_first && valid_detected);
    net_tip_regression_test_reset();

    if (saved)
        (void)setenv(var, saved, 1);
    else
        (void)unsetenv(var);
    free(saved);
    return failures;
}

/* ── 3b. net_fork_detected ───────────────────────────────────────────── */
static int test_fork_condition(void)
{
    int failures = 0;
    printf("net_fork_detected: fires on a fork, not on agreement...\n");

    net_fork_detected_test_reset();
    inject_view(4, 200, 200, 200, true, 200);
    NM_CHECK(net_fork_detected_test_detect());

    inject_view(4, 200, 200, 200, false, -1);
    NM_CHECK(!net_fork_detected_test_detect());

    net_fork_detected_test_reset();
    return failures;
}

/* ── 3c. net_partition_suspected ─────────────────────────────────────── */
static int test_partition_condition(void)
{
    int failures = 0;
    printf("net_partition_suspected: fires on eclipse + frozen-behind...\n");

    /* Signal A: sustained peer collapse */
    net_partition_suspected_test_reset();
    net_partition_suspected_test_set_now(1000);
    inject_view(1, 100, 100, 100, false, -1); /* 1 peer < floor 2 */
    NM_CHECK(!net_partition_suspected_test_detect()); /* not yet sustained */
    net_partition_suspected_test_set_now(1000 + 601);
    inject_view(1, 100, 100, 100, false, -1);
    NM_CHECK(net_partition_suspected_test_detect()); /* eclipse */

    /* Signal B: peers present, behind, nothing moving */
    net_partition_suspected_test_reset();
    net_partition_suspected_test_set_now(5000);
    inject_view(3, 100, 110, 110, false, -1);
    NM_CHECK(!net_partition_suspected_test_detect());
    net_partition_suspected_test_set_now(5000 + 601);
    inject_view(3, 100, 110, 110, false, -1); /* still behind, frozen */
    NM_CHECK(net_partition_suspected_test_detect());

    /* healthy: plenty of peers, at tip -> no fire */
    net_partition_suspected_test_reset();
    net_partition_suspected_test_set_now(8000);
    inject_view(5, 100, 100, 100, false, -1);
    NM_CHECK(!net_partition_suspected_test_detect());
    net_partition_suspected_test_set_now(8000 + 601);
    inject_view(5, 100, 100, 100, false, -1);
    NM_CHECK(!net_partition_suspected_test_detect());

    /* healthy: peers present and catching up (our height moves) -> no fire */
    net_partition_suspected_test_reset();
    net_partition_suspected_test_set_now(9000);
    inject_view(3, 100, 110, 110, false, -1);
    NM_CHECK(!net_partition_suspected_test_detect());
    net_partition_suspected_test_set_now(9000 + 601);
    inject_view(3, 108, 110, 110, false, -1); /* our height advanced to 108 */
    NM_CHECK(!net_partition_suspected_test_detect());

    net_partition_suspected_test_reset();
    return failures;
}

/* A malformed interval must not silently turn the six-hundred-second
 * partition signal into a ten-second one merely because it has a numeric
 * prefix. Preserve any caller override exactly. */
static int test_partition_rejects_malformed_window(void)
{
    int failures = 0;
    const char *var = "ZCL_NET_PARTITION_SECS";
    const char *old = getenv(var);
    char *saved = old ? strdup(old) : NULL;
    if (old && !saved)
        return 1;

    bool set = setenv(var, "10junk", 1) == 0;
    net_partition_suspected_test_reset();
    net_partition_suspected_test_set_now(10000);
    inject_view(1, 100, 100, 100, false, -1);
    bool first = !net_partition_suspected_test_detect();
    net_partition_suspected_test_set_now(10011);
    inject_view(1, 100, 100, 100, false, -1);
    bool held_default = !net_partition_suspected_test_detect();
    net_partition_suspected_test_set_now(10600);
    inject_view(1, 100, 100, 100, false, -1);
    bool default_detected = net_partition_suspected_test_detect();
    NM_CHECK(set && first && held_default && default_detected);
    net_partition_suspected_test_reset();

    bool valid_set = setenv(var, "10", 1) == 0;
    net_partition_suspected_test_set_now(11000);
    inject_view(1, 100, 100, 100, false, -1);
    bool valid_first = !net_partition_suspected_test_detect();
    net_partition_suspected_test_set_now(11010);
    inject_view(1, 100, 100, 100, false, -1);
    bool valid_detected = net_partition_suspected_test_detect();
    NM_CHECK(valid_set && valid_first && valid_detected);
    net_partition_suspected_test_reset();

    if (saved)
        (void)setenv(var, saved, 1);
    else
        (void)unsetenv(var);
    free(saved);
    return failures;
}

int network_monitor_fold_tests(void);

/* ── 4. supervisor registration pairs with start/stop ────────────────── */
static int run_restart_registration_case(void)
{
    int failures = 0;
    printf("network_monitor: stop unregisters, restart registers once...\n");
    int base = supervisor_child_count_total();

    struct network_monitor_config cfg;
    network_monitor_config_defaults(&cfg);
    for (int round = 0; round < 2; round++) {
        struct zcl_result r = network_monitor_start(&cfg, NULL);
        NM_CHECK(r.ok);
        if (!r.ok)
            return failures;
        NM_CHECK(supervisor_child_count_total() == base + 1);
        network_monitor_stop();
        NM_CHECK(supervisor_child_count_total() == base);
    }
    network_monitor_stop(); /* a second stop stays a no-op */
    NM_CHECK(supervisor_child_count_total() == base);
    return failures;
}

int test_network_monitor(void)
{
    printf("\n=== network_monitor tests ===\n");
    int failures = 0;
    failures += test_observation_model();
    failures += test_failed_retention_bounds_history();
    failures += test_prune_sparse_boundaries();
    failures += test_prune_diagnostic();
    failures += test_telemetry_corruption_recovers_isolated();
    failures += test_telemetry_fail_closed_cases();
    failures += test_runtime_corrupt_latches_persistence_off();
    failures += test_consensus_view();
    failures += test_tip_regression_condition();
    failures += tip_regression_bounds();
    failures += test_tip_regression_rejects_malformed_window();
    failures += test_fork_condition();
    failures += test_partition_condition();
    failures += test_partition_rejects_malformed_window();
    failures += network_monitor_fold_tests();
    failures += run_restart_registration_case();
    if (failures == 0)
        printf("=== network_monitor: all passed ===\n");
    else
        printf("=== network_monitor: %d FAILED ===\n", failures);
    return failures;
}
