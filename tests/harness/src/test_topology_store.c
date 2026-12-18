/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for topology_store (engine/modules/storage/src/topology_store.c) — the
 * P2P topology graph: "node X advertised address Y".
 *
 * Coverage:
 *   - open creates <datadir>/topology.db with the edges + sweeps tables
 *   - record_edge creates a new edge, and re-recording the SAME edge
 *     upserts (times_seen increments, last_advertised bumps,
 *     first_advertised stays fixed)
 *   - non-routable garbage (0.0.0.0, loopback, RFC1918 private) is
 *     rejected — never stored
 *   - distinct onion (torv3) addresses render distinct identities and
 *     never collapse into one topology node
 *   - out_new_advertised_node fires exactly once per newly-seen advertised
 *     node, regardless of which observer reports it first
 *   - bounded-upsert cap eviction removes the globally oldest
 *     last_advertised rows and never exceeds the cap
 *   - record_self_edge (crawler results) and record_sweep (sweep summary
 *     ledger) both work end to end
 *   - dump_state_json reports open/edge_count/top_advertised/last_sweep */

#include "test/test_core.h"

#include "json/json.h"
#include "net/netaddr.h"
#include "storage/topology_store.h"

#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TS_CHECK(name, expr) do { \
    printf("topology_store: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)


static struct net_addr ts_ipv4(unsigned char a, unsigned char b,
                               unsigned char c, unsigned char d)
{
    struct net_addr addr;
    net_addr_init(&addr);
    unsigned char ip4[4] = { a, b, c, d };
    net_addr_set_ipv4(&addr, ip4);
    return addr;
}

static struct net_addr ts_onion(unsigned char fill)
{
    struct net_addr addr;
    net_addr_init(&addr);
    addr.has_torv3 = true;
    memset(addr.torv3, fill, sizeof(addr.torv3));
    return addr;
}

/* The retention checks stay out of test_topology_store. That function is
 * pinned at M=18, and the dropped-count conjunction would make it 19. */
static int topology_sweep_retention_checks(void)
{
    int failures = 0;

    topology_store_test_set_sweeps_cap(2);
    TS_CHECK("record_sweep past the cap",
             topology_store_record_sweep(5200, 5210, 8, 4, 4, 1));
    TS_CHECK("record_sweep one past the cap again",
             topology_store_record_sweep(5300, 5310, 8, 4, 4, 1));
    TS_CHECK("sweep ledger keeps the cap",
             topology_store_test_sweep_count() == 2);
    TS_CHECK("sweep retention names the deleted rows",
             topology_store_test_sweeps_dropped() == 2);
    {
        struct json_value j;
        json_init(&j);
        TS_CHECK("dump after sweep retention",
                 topology_store_dump_state_json(&j, NULL));
        const struct json_value *dropped = json_get(&j, "sweeps_dropped");
        TS_CHECK("dump reports sweeps_dropped == 2",
                 dropped != NULL && json_get_int(dropped) == 2);
        json_free(&j);
    }
    topology_store_test_set_sweeps_cap(0);
    return failures;
}

/* The dump_state_json checks are split out of test_topology_store the same
 * way. Each helper counts and returns its own failures; the caller folds
 * them into the running total. */
static int topology_dump_summary_field_checks(struct json_value *dump)
{
    int failures = 0;

    const struct json_value *open_v = json_get(dump, "open");
    TS_CHECK("dump reports open=true",
             open_v != NULL && json_get_bool(open_v) == true);
    const struct json_value *ec = json_get(dump, "edge_count");
    TS_CHECK("dump reports edge_count == 3",
             ec != NULL && json_get_int(ec) == 3);
    const struct json_value *dobs = json_get(dump, "distinct_observers");
    TS_CHECK("dump reports distinct_observers == 2",
             dobs != NULL && json_get_int(dobs) == 2);
    const struct json_value *dadv =
        json_get(dump, "distinct_advertised_nodes");
    TS_CHECK("dump reports distinct_advertised_nodes == 2",
             dadv != NULL && json_get_int(dadv) == 2);
    return failures;
}

static int topology_dump_top_advertised_checks(struct json_value *dump)
{
    int failures = 0;

    const struct json_value *top = json_get(dump, "top_advertised");
    TS_CHECK("dump includes top_advertised array",
             top != NULL && top->type == JSON_ARR &&
             json_size(top) >= 1);
    if (top && json_size(top) >= 1) {
        const struct json_value *first = json_at(top, 0);
        const struct json_value *indeg =
            first ? json_get(first, "in_degree") : NULL;
        TS_CHECK("top_advertised[0] is the higher-in-degree node",
                 indeg != NULL && json_get_int(indeg) == 2);
    }
    return failures;
}

static int topology_dump_last_sweep_checks(struct json_value *dump)
{
    int failures = 0;

    const struct json_value *last_sweep = json_get(dump, "last_sweep");
    TS_CHECK("dump includes last_sweep", last_sweep != NULL);
    if (last_sweep) {
        const struct json_value *es = json_get(last_sweep, "edges_seen");
        TS_CHECK("last_sweep edges_seen == 3",
                 es != NULL && json_get_int(es) == 3);
    }
    return failures;
}

static int topology_dump_state_checks(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topology_store", "dump");
    TS_CHECK("open for dump", topology_store_open(dir));
    topology_store_test_reset();

    struct net_addr observer = ts_ipv4(81, 214, 132, 50);
    struct net_addr popular = ts_ipv4(66, 70, 182, 50);
    struct net_addr rare = ts_ipv4(66, 70, 182, 51);
    struct net_addr observer2 = ts_ipv4(81, 214, 132, 51);
    (void)topology_store_record_edge(&observer, 8033, &popular, 8033,
                                     100, NULL);
    (void)topology_store_record_edge(&observer2, 8033, &popular, 8033,
                                     100, NULL);
    (void)topology_store_record_edge(&observer, 8033, &rare, 8033, 100,
                                     NULL);
    (void)topology_store_record_sweep(100, 110, 3, 3, 3, 2);

    struct json_value j;
    json_init(&j);
    TS_CHECK("dump_state_json returns true",
             topology_store_dump_state_json(&j, NULL));

    failures += topology_dump_summary_field_checks(&j);
    failures += topology_dump_top_advertised_checks(&j);
    failures += topology_dump_last_sweep_checks(&j);

    json_free(&j);
    topology_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}

/* The WAL-bound checks, split out of test_topology_store in the same way;
 * returns its own failure count. */
static int topology_wal_bound_checks(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topology_store", "wal");

    TS_CHECK("wal size is unknown while closed",
             topology_store_wal_bytes() < 0);
    TS_CHECK("a closed store checkpoints nothing",
             !topology_store_wal_checkpoint_if_over(1, NULL));

    TS_CHECK("open for the WAL bound", topology_store_open(dir));

    /* Write enough edges that the WAL has real frames in it. */
    bool wrote = true;
    for (int i = 0; i < 400 && wrote; i++) {
        struct net_addr observer = ts_ipv4(51, 15, (unsigned char)(i / 200),
                                           (unsigned char)(i % 200 + 1));
        struct net_addr advertised = ts_ipv4(93, 184, 216,
                                             (unsigned char)(i % 200 + 1));
        wrote = topology_store_record_edge(&observer, 8033, &advertised,
                                           8033, 1700000000 + i, NULL);
    }
    TS_CHECK("edges recorded for the WAL bound", wrote);

    int64_t wal = topology_store_wal_bytes();
    TS_CHECK("an open store can measure its own WAL", wal >= 0);

    /* A bound above the current size must NOT fire: a checkpoint is a
     * write, and a bound that fires when nothing is over it would put
     * the node back to writing on every tick. */
    int64_t observed = -1;
    TS_CHECK("a WAL under the bound is not checkpointed",
             !topology_store_wal_checkpoint_if_over(1024LL * 1024 * 1024,
                                                    &observed));
    TS_CHECK("the under-bound call still reports the size",
             observed >= 0);

    /* A bound of one byte is unconditionally exceeded by any non-empty
     * WAL, so this exercises the truncation itself. */
    int64_t before = -1;
    bool truncated = topology_store_wal_checkpoint_if_over(1, &before);
    if (before > 1) {
        TS_CHECK("an over-bound WAL is truncated", truncated);
        TS_CHECK("the WAL is smaller after truncation",
                 topology_store_wal_bytes() <= before);
    } else {
        /* No frames were pending (SQLite already checkpointed on its
         * own). Nothing to truncate is a correct answer, not a failure. */
        TS_CHECK("an empty WAL needs no truncation", !truncated);
    }

    /* The rows must survive the checkpoint — a bound that loses data is
     * not a bound. */
    TS_CHECK("edges survive the checkpoint",
             topology_store_test_edge_count() > 0);

    TS_CHECK("a non-positive bound disables the checkpoint",
             !topology_store_wal_checkpoint_if_over(0, NULL) &&
             !topology_store_wal_checkpoint_if_over(-1, NULL));

    topology_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}

struct ts_stmt_obs {
    int prepares;
    int stmts;
};

static int ts_auth_count_prepares(void *ctx, int action, const char *a,
                                  const char *b, const char *c, const char *d)
{
    (void)a; (void)b; (void)c; (void)d;
    struct ts_stmt_obs *obs = ctx;
    if (action == SQLITE_SELECT || action == SQLITE_INSERT ||
        action == SQLITE_UPDATE || action == SQLITE_DELETE)
        obs->prepares++;
    return SQLITE_OK;
}

static int ts_trace_count_stmts(unsigned type, void *ctx, void *p, void *x)
{
    (void)p; (void)x;
    struct ts_stmt_obs *obs = ctx;
    if (type == SQLITE_TRACE_STMT)
        obs->stmts++;
    return 0;
}

static int topology_stmt_cache_edge_checks(struct ts_stmt_obs *obs)
{
    int failures = 0;
    struct net_addr obs1 = ts_ipv4(45, 76, 10, 1);
    struct net_addr obs2 = ts_ipv4(45, 76, 10, 2);
    struct net_addr adv1 = ts_ipv4(66, 70, 182, 10);
    struct net_addr adv2 = ts_ipv4(66, 70, 182, 11);
    bool is_new = false;

    obs->prepares = 0; obs->stmts = 0;
    bool ok_new = topology_store_record_edge(&obs2, 8033, &adv1, 8033, 1002, NULL);
    TS_CHECK("stmt cache: hot new edge uses 0 prepares and 1 stmt",
             ok_new && obs->prepares == 0 && obs->stmts == 1);
    obs->prepares = 0; obs->stmts = 0;
    bool ok_dup = topology_store_record_edge(&obs2, 8033, &adv1, 8033, 1003, NULL);
    TS_CHECK("stmt cache: hot conflict update uses 0 prepares and 1 stmt",
             ok_dup && obs->prepares == 0 && obs->stmts == 1);

    obs->prepares = 0; obs->stmts = 0;
    bool ok_adv2 = topology_store_record_edge(&obs1, 8033, &adv2, 8033, 1004, &is_new);
    TS_CHECK("stmt cache: new advertised node reports true in 2 stmts",
             ok_adv2 && is_new && obs->prepares == 0 && obs->stmts == 2);
    obs->prepares = 0; obs->stmts = 0;
    is_new = true;
    bool ok_adv2_dup = topology_store_record_edge(&obs1, 8033, &adv2, 8033, 1005, &is_new);
    TS_CHECK("stmt cache: re-sighting same edge reports false in 1 stmt",
             ok_adv2_dup && !is_new && obs->prepares == 0 && obs->stmts == 1);
    return failures;
}

static int topology_stmt_cache_cap1_checks(struct ts_stmt_obs *obs)
{
    int failures = 0;
    struct net_addr obs1 = ts_ipv4(45, 76, 10, 1);
    struct net_addr obs2 = ts_ipv4(45, 76, 10, 2);
    struct net_addr obs3 = ts_ipv4(45, 76, 10, 3);
    struct net_addr adv1 = ts_ipv4(66, 70, 182, 10);

    /* Cap=1 parity: adv_seen_count must run BEFORE eviction deletes old row,
     * and consecutive evictions must execute with 0 prepares. */
    topology_store_test_reset();
    topology_store_test_set_cap(1);
    (void)topology_store_record_edge(&obs1, 8033, &adv1, 8033, 2000, NULL);
    obs->prepares = 0; obs->stmts = 0;
    bool is_new = true;
    bool ok1 = topology_store_record_edge(&obs2, 8033, &adv1, 8033, 2001, &is_new);
    TS_CHECK("stmt cache: cap=1 second observer reports new=false before evict",
             ok1 && !is_new && obs->prepares == 0 && obs->stmts == 3 &&
             topology_store_test_edge_count() == 1);
    obs->prepares = 0; obs->stmts = 0;
    bool is_new3 = true;
    bool ok2 = topology_store_record_edge(&obs3, 8033, &adv1, 8033, 2002, &is_new3);
    TS_CHECK("stmt cache: consecutive cap=1 eviction uses 0 prepares and 3 stmts",
             ok2 && !is_new3 && obs->prepares == 0 && obs->stmts == 3 &&
             topology_store_test_edge_count() == 1);
    return failures;
}

static int topology_stmt_cache_hotpath_checks(sqlite3 *db)
{
    int failures = 0;
    struct net_addr obs1 = ts_ipv4(45, 76, 10, 1);
    struct net_addr obs2 = ts_ipv4(45, 76, 10, 2);
    struct net_addr adv1 = ts_ipv4(66, 70, 182, 10);
    struct net_addr adv2 = ts_ipv4(66, 70, 182, 11);
    bool is_new = false;

    /* Attach authorizer BEFORE warmup: sqlite3_set_authorizer() expires
     * existing prepared statements once so SQLite can re-authorize them. */
    struct ts_stmt_obs obs = {0};
    sqlite3_set_authorizer(db, ts_auth_count_prepares, &obs);
    sqlite3_trace_v2(db, SQLITE_TRACE_STMT, ts_trace_count_stmts, &obs);

    topology_store_test_set_cap(2);
    TS_CHECK("stmt cache: warmup writes succeed",
             topology_store_record_edge(&obs1, 8033, &adv1, 8033, 1000, &is_new) &&
             topology_store_record_edge(&obs1, 8033, &adv2, 8033, 1000, &is_new) &&
             topology_store_record_edge(&obs2, 8033, &adv2, 8033, 1001, NULL) &&
             topology_store_record_sweep(1000, 1005, 10, 8, 5, 1));
    topology_store_test_reset();
    (void)topology_store_record_edge(&obs1, 8033, &adv1, 8033, 1000, NULL);

    failures += topology_stmt_cache_edge_checks(&obs);
    failures += topology_stmt_cache_cap1_checks(&obs);

    /* Sweep insert + prune: 0 prepares, 2 stmts per sweep. */
    topology_store_test_set_sweeps_cap(2);
    obs.prepares = 0; obs.stmts = 0;
    bool sw_ok = topology_store_record_sweep(2000, 2001, 5, 4, 2, 1) &&
                 topology_store_record_sweep(2002, 2003, 5, 4, 2, 1) &&
                 topology_store_record_sweep(2004, 2005, 5, 4, 2, 1);
    TS_CHECK("stmt cache: 3 sweeps with prune use 0 prepares and 6 stmts",
             sw_ok && obs.prepares == 0 && obs.stmts == 6 &&
             topology_store_test_sweeps_dropped() == 1);

    sqlite3_trace_v2(db, 0, NULL, NULL);
    sqlite3_set_authorizer(db, NULL, NULL);
    topology_store_test_set_cap(0);
    topology_store_test_set_sweeps_cap(0);
    return failures;
}

static int topology_stmt_cache_checks(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "topology_store", "stmt_cache");
    TS_CHECK("stmt cache: open succeeds", topology_store_open(dir));
    sqlite3 *db = topology_store_test_db();
    TS_CHECK("stmt cache: test db handle exposed", db != NULL);
    if (db)
        failures += topology_stmt_cache_hotpath_checks(db);
    topology_store_close();
    TS_CHECK("stmt cache: close finalizes all stmts cleanly",
             topology_store_test_last_close_clean());

    TS_CHECK("stmt cache: reopen after close succeeds",
             topology_store_open(dir));
    sqlite3 *db2 = topology_store_test_db();
    struct net_addr obs = ts_ipv4(45, 76, 10, 9);
    struct net_addr adv = ts_ipv4(66, 70, 182, 99);
    TS_CHECK("stmt cache: reopened store preserves row count",
             db2 != NULL && topology_store_test_edge_count() == 1);
    if (db2) {
        struct ts_stmt_obs c = {0};
        sqlite3_set_authorizer(db2, ts_auth_count_prepares, &c);
        bool ok1 = topology_store_record_edge(&obs, 8033, &adv, 8033, 3000, NULL);
        c.prepares = 0;
        bool ok2 = topology_store_record_edge(&obs, 8033, &adv, 8033, 3001, NULL);
        sqlite3_set_authorizer(db2, NULL, NULL);
        TS_CHECK("stmt cache: post-reopen writes use 0 prepares",
                 ok1 && ok2 && c.prepares == 0);
    }
    topology_store_close();
    TS_CHECK("stmt cache: second close finalizes all stmts cleanly",
             topology_store_test_last_close_clean());
    test_cleanup_tmpdir(dir);
    return failures;
}

int test_topology_store(void)
{
    printf("\n=== topology_store tests ===\n");
    int failures = 0;

    /* ── open creates the file + both tables ─────────────────────────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "open");

        TS_CHECK("first open succeeds", topology_store_open(dir));
        TS_CHECK("second open is idempotent (same handle, no error)",
                 topology_store_open(dir));

        struct stat st;
        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/topology.db", dir);
        TS_CHECK("topology.db file exists", stat(fpath, &st) == 0);

        topology_store_close();
        TS_CHECK("record_edge no-ops (false) once closed",
                 !topology_store_record_edge(NULL, 0, NULL, 0, 0, NULL));
        test_cleanup_tmpdir(dir);
    }

    /* ── record_edge: new edge, then upsert on re-observation ───────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "upsert");
        TS_CHECK("open for upsert", topology_store_open(dir));
        topology_store_test_reset();

        struct net_addr observer = ts_ipv4(81, 214, 132, 5);
        struct net_addr advertised = ts_ipv4(66, 70, 182, 7);

        bool is_new = false;
        TS_CHECK("first observation recorded",
                 topology_store_record_edge(&observer, 8033, &advertised,
                                            8033, 1000, &is_new));
        TS_CHECK("first observation is a new node", is_new);
        TS_CHECK("edge_count == 1 after first observation",
                 topology_store_test_edge_count() == 1);

        is_new = true; /* poison to prove it gets cleared to false */
        TS_CHECK("re-observation (same edge) upserts, not duplicates",
                 topology_store_record_edge(&observer, 8033, &advertised,
                                            8033, 2000, &is_new));
        TS_CHECK("re-observation is NOT a new node", !is_new);
        TS_CHECK("edge_count stays 1 (upsert, not insert)",
                 topology_store_test_edge_count() == 1);

        /* A different observer reporting the SAME advertised node is a new
         * EDGE (distinct observer,advertised pair) but not a new NODE. */
        struct net_addr observer2 = ts_ipv4(81, 214, 132, 9);
        is_new = true;
        TS_CHECK("second observer, same node: recorded",
                 topology_store_record_edge(&observer2, 8033, &advertised,
                                            8033, 3000, &is_new));
        TS_CHECK("second observer, same node: NOT a new node", !is_new);
        TS_CHECK("edge_count == 2 (two distinct observer edges)",
                 topology_store_test_edge_count() == 2);

        topology_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* ── PEDANTIC: non-routable garbage rejected, never stored ───────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "reject");
        TS_CHECK("open for reject", topology_store_open(dir));
        topology_store_test_reset();

        struct net_addr good_observer = ts_ipv4(81, 214, 132, 1);
        struct net_addr unspecified = ts_ipv4(0, 0, 0, 0);
        struct net_addr loopback = ts_ipv4(127, 0, 0, 1);
        struct net_addr rfc1918 = ts_ipv4(192, 168, 1, 1);
        struct net_addr rfc5737_doc = ts_ipv4(192, 0, 2, 55); /* TEST-NET-1 */

        TS_CHECK("unspecified 0.0.0.0 advertised rejected",
                 !topology_store_record_edge(&good_observer, 8033,
                                             &unspecified, 8033, 100, NULL));
        TS_CHECK("loopback 127.0.0.1 advertised rejected",
                 !topology_store_record_edge(&good_observer, 8033, &loopback,
                                             8033, 100, NULL));
        TS_CHECK("RFC1918 private 192.168.1.1 advertised rejected",
                 !topology_store_record_edge(&good_observer, 8033, &rfc1918,
                                             8033, 100, NULL));
        TS_CHECK("RFC5737 documentation range rejected",
                 !topology_store_record_edge(&good_observer, 8033,
                                             &rfc5737_doc, 8033, 100, NULL));
        TS_CHECK("a non-routable observer is rejected too",
                 !topology_store_record_edge(&loopback, 8033, &good_observer,
                                             8033, 100, NULL));
        TS_CHECK("nothing got stored — edge_count stays 0",
                 topology_store_test_edge_count() == 0);

        topology_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* ── distinct onion identities never collapse ─────────────────────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "onion");
        TS_CHECK("open for onion", topology_store_open(dir));
        topology_store_test_reset();

        struct net_addr observer = ts_ipv4(81, 214, 132, 20);
        struct net_addr onion_a = ts_onion(0xaa);
        struct net_addr onion_b = ts_onion(0xbb);

        TS_CHECK("onion node A recorded",
                 topology_store_record_edge(&observer, 8033, &onion_a, 8033,
                                            100, NULL));
        TS_CHECK("onion node B recorded",
                 topology_store_record_edge(&observer, 8033, &onion_b, 8033,
                                            100, NULL));
        TS_CHECK("two DISTINCT onion identities -> two edges (no collapse)",
                 topology_store_test_edge_count() == 2);

        topology_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* ── bounded-upsert cap eviction ──────────────────────────────────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "evict");
        TS_CHECK("open for evict", topology_store_open(dir));
        topology_store_test_reset();
        topology_store_test_set_cap(5);

        struct net_addr observer = ts_ipv4(81, 214, 132, 30);
        for (int i = 0; i < 10; i++) {
            struct net_addr advertised = ts_ipv4(66, 70, 182, (unsigned char)i);
            /* Strictly increasing last_advertised so eviction order (oldest
             * last_advertised first) is deterministic and provable. */
            (void)topology_store_record_edge(&observer, 8033, &advertised,
                                             8033, 1000 + i, NULL);
        }
        TS_CHECK("row count never exceeds the lowered cap",
                 topology_store_test_edge_count() == 5);

        /* The 5 SURVIVORS must be the 5 most-recently-advertised (i=5..9);
         * the earliest (i=0) must be gone. */
        struct net_addr oldest = ts_ipv4(66, 70, 182, 0);
        struct net_addr newest = ts_ipv4(66, 70, 182, 9);
        bool oldest_is_new = false, newest_is_new = false;
        (void)topology_store_record_edge(&observer, 8033, &oldest, 8033,
                                         1000, &oldest_is_new);
        (void)topology_store_record_edge(&observer, 8033, &newest, 8033,
                                         1009, &newest_is_new);
        TS_CHECK("oldest edge (i=0) was evicted (re-insert reports \"new\")",
                 oldest_is_new);
        TS_CHECK("newest edge (i=9) survived (re-insert is NOT \"new\")",
                 !newest_is_new);

        topology_store_test_set_cap(0); /* restore default */
        topology_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* ── record_self_edge (crawler results) + record_sweep ────────────── */
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "topology_store", "sweep");
        TS_CHECK("open for sweep", topology_store_open(dir));
        topology_store_test_reset();

        struct net_addr reached = ts_ipv4(66, 70, 182, 40);
        bool is_new = false;
        TS_CHECK("record_self_edge accepted",
                 topology_store_record_self_edge(&reached, 8033, 5000,
                                                 &is_new));
        TS_CHECK("record_self_edge: first sighting is new", is_new);
        TS_CHECK("edge_count == 1 after one self edge",
                 topology_store_test_edge_count() == 1);

        TS_CHECK("sweep_count starts at 0",
                 topology_store_test_sweep_count() == 0);
        TS_CHECK("record_sweep appended",
                 topology_store_record_sweep(5000, 5010, 64, 40, 40, 12));
        TS_CHECK("sweep_count == 1 after one sweep",
                 topology_store_test_sweep_count() == 1);
        TS_CHECK("record_sweep appended a second row",
                 topology_store_record_sweep(5100, 5111, 64, 30, 30, 5));
        TS_CHECK("sweep_count == 2 after a second sweep",
                 topology_store_test_sweep_count() == 2);

        /* Four sweeps into a cap of 2 delete the two oldest rows. */
        failures += topology_sweep_retention_checks();

        topology_store_close();
        test_cleanup_tmpdir(dir);
    }

    /* ── dump_state_json surfaces the graph summary ───────────────────── */
    failures += topology_dump_state_checks();

    /* ── the WAL bound ───────────────────────────────────────────────
     *
     * A field box carried a 383 MB topology.db-wal against a 49 MB
     * topology.db, because nothing here ever measured the WAL and the
     * passive per-commit checkpoint is a no-op whenever a reader holds an
     * older snapshot. These cases pin the measurement, the bound, and the
     * truncation — the three things whose absence produced that file. */
    failures += topology_wal_bound_checks();
    failures += topology_stmt_cache_checks();

    printf("topology_store: %d failures\n", failures);

    return failures;
}
