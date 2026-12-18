/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Exercise board replication across selected live Noise sessions.
 *
 * Fleet-board replication between two nodes under faults: the pull, the
 * cursor and the ingest, with the stage of every refusal named. Then
 * push-first delivery across three: the public relay, and the fleet push's
 * fan-out with the pull as repair.
 *
 * Node A answers, node B pulls and commits, through the real "board" stream
 * service over the loopback wire (test/fleet_board_two_node_fixture.h). No
 * sleeps: the clock is the explicit `now` the authority is bound to, and a
 * pull is driven one call at a time, so nothing here depends on load. B's
 * store and its cursor file live on disk, so a restart is a real close and
 * reopen of both. The socket and the DHT delegation lookup are the only
 * stand-ins. */

#include "test/test_core.h"

#include "chain/chainparams.h"
#include "config/boot_fleet_board.h"
#include "config/mesh_stream.h"
#include "config/boot_mesh_route.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "config/boot.h"
#include "../../../engine/composition/src/boot_fleet_board_carriage_peers_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_push_internal.h"
#include "json/json.h"
#include "models/fleet_board_post.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "net/fast_sync.h"
#include "net/net.h"
#include "net/peer_scoring.h"
#include "net/protocol.h"
#include "platform/time_compat.h"
#include "platform/rng.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "rpc/server.h"
#include "validation/main_constants.h"
#include "vcs/zcode_dht_delegation.h"
#include "session/fleet_board_proto.h"
#include "test/fleet_board_two_node_fixture.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "util/fleet_role_check.h"
#include "dev/fleet_roles.h"
#include "../../../engine/composition/src/boot_fleet_board_rpc_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_frame_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_push_round_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_cursor_internal.h"

#include <stdio.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif

#define REP_POSTS 40
#define REP_SOON INT64_C(3000) /* a pairing window that closes before REP_LATE */
#define REP_LATE INT64_C(3500)
#define REP_PAST_DELEGATION INT64_C(5000) /* after the fixture delegation ends */

struct rep {
    struct fbw w;
    char b_path[300];
    char cursor_path[300];
};

static struct rep g_rep;
static struct zcl_fleet_role_checker g_rep_checker = {
    .allow = fbw_role_check, .name = "fleet-board-replication-test" };

/* Open both nodes, B's store on disk beside its cursor file, the terminal
 * peer paired until `pairing_expires`, the clock at `now`. */
static bool rep_open(struct rep *r, int64_t pairing_expires, int64_t now)
{
    g_fbw_deny_read = false;
    g_fbw_deny_post = false;
    zcl_fleet_role_checker_install(&g_rep_checker);
    if (!fbw_open(&r->w))
        return false;
    (void)snprintf(r->b_path, sizeof r->b_path, "%s/b.db", r->w.dir);
    (void)snprintf(r->cursor_path, sizeof r->cursor_path,
                   "%s/fleet-board-cursors", r->w.dir);
    boot_fleet_board_fleet_test_cursor_dir(r->w.dir);
    node_db_close(&r->w.b);
    if (!node_db_open(&r->w.b, r->b_path) ||
        !mesh_term_pair_row(&r->w.f, &r->w.f.term_peer,
                            MESH_PAIRING_CAP_STATUS_READ, FBW_PAIRED_AT,
                            pairing_expires))
        return false;
    boot_fleet_board_fleet_test_bind_authority(&r->w.f.term_peer.delegation,
                                               r->w.f.genesis, now);
    boot_fleet_board_fleet_test_bind(&r->w.a);
    return true;
}

static void rep_close(struct rep *r)
{
    boot_fleet_board_fleet_test_cursor_dir(NULL);
    fbw_close(&r->w);
    g_fbw_deny_read = false;
    g_fbw_deny_post = false;
    zcl_fleet_role_checker_install_permissive_for_testing();
}

static void rep_clock(struct rep *r, int64_t now)
{
    boot_fleet_board_fleet_test_bind_authority(&r->w.f.term_peer.delegation,
                                               r->w.f.genesis, now);
}

static size_t rep_pull(struct rep *r)
{
    size_t frames = 0;
    return fbw_pull(&r->w, r->w.box_a, &r->w.b, &frames);
}

/* Up to `max` pulls; the posts stored in total. `first_after` (may be NULL)
 * receives the arrival the first of them asked from. */
static size_t rep_pull_until_quiet(struct rep *r, int max, int64_t *first_after)
{
    size_t total = 0;
    for (int i = 0; i < max; i++) {
        size_t got = rep_pull(r);
        if (got == SIZE_MAX)
            return SIZE_MAX;
        total += got;
        if (i == 0 && first_after)
            *first_after = boot_fleet_board_fleet_test_last_after();
    }
    return total;
}

static size_t rep_count(struct node_db *db)
{
    struct fleet_board_status st;
    return db_fleet_board_status(db, FBW_NOW, &st) ? (size_t)st.posts
                                                    : SIZE_MAX;
}

/* B as a new process: the store closed and reopened from its file, the
 * in-memory cursors dropped so the next pull reads the cursor file. */
static bool rep_restart_b(struct rep *r)
{
    node_db_close(&r->w.b);
    boot_fleet_board_fleet_test_restart_cursors();
    return node_db_open(&r->w.b, r->b_path);
}

static bool rep_post_n(struct rep *r, uint8_t who, int from, int n,
                       struct fleet_board_post *out)
{
    for (int i = 0; i < n; i++) {
        char text[48];
        (void)snprintf(text, sizeof text, "replicated note %d", from + i);
        if (!fbw_post(&r->w.a, who, FLEET_BOARD_SCOPE_FLEET, text,
                      2000 + from + i, 3600, 2100 + from + i, &out[i]))
            return false;
    }
    return true;
}

static bool rep_seq(struct node_db *db, const struct fleet_board_post *p,
                    int64_t *seq)
{
    struct db_fleet_board_post row;
    if (!db_fleet_board_post_find(db, p->id, &row))
        return false;
    *seq = row.seq;
    return true;
}

static void rep_observe(const uint8_t peer[32], const uint8_t post[32],
                        struct boot_fleet_board_observation *attempt,
                        struct boot_fleet_board_observation *ingest)
{
    boot_fleet_board_observe_query(peer, post, attempt, ingest);
}

/* Query the native status RPC against B, restoring the fixture's authority. */
static bool rep_status_rpc(struct rep *r, const uint8_t post[32], struct json_value *out)
{
    struct rpc_table table; struct json_value in, params;
    struct node_db *saved = r->w.dbsvc.node_db;
    char peer_hex[65], post_hex[65], warmup[256];
    bool was_warming = rpc_is_in_warmup(warmup, sizeof warmup);
    fleet_board_id_to_hex(r->w.box_a, peer_hex); fleet_board_id_to_hex(post, post_hex);
    json_init(&in); json_init(&params); json_set_object(&in); json_set_array(&params);
    rpc_table_init(&table); boot_fleet_board_register_rpc(&table);
    r->w.dbsvc.node_db = &r->w.b; set_rpc_warmup_finished();
    bool ok = json_push_kv_str(&in, "op", "status") &&
        json_push_kv_str(&in, "peer", peer_hex) && json_push_kv_str(&in, "post", post_hex) &&
        json_push_back(&params, &in) && rpc_table_execute(&table, "fleet_board", &params, out) &&
        json_get_bool(json_get(out, "ok"));
    r->w.dbsvc.node_db = saved;
    if (was_warming) set_rpc_warmup_started(warmup);
    json_free(&params); json_free(&in); return ok;
}

static bool rep_stage_is(const struct boot_fleet_board_observation *v,
                         const char *want)
{
    enum boot_fleet_board_stage s;
    return boot_fleet_board_observation_stage(v, &s) &&
           strcmp(boot_fleet_board_stage_name(s), want) == 0;
}

/* ── (a) the happy path ─────────────────────────────────────────────── */
static int test_rep_happy_path(void)
{
    int failures = 0;
    struct fleet_board_post p;
    size_t frames = 0;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: A signs, B stores once, the cursor "
         "advances and a second pull transfers nothing") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 1, &p));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        ASSERT(db_fleet_board_have(&g_rep.w.b, p.id));
        ASSERT_EQ(boot_fleet_board_fleet_test_last_after(), (int64_t)0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)1);
        /* Nothing new: the answer is its head alone, then the close. */
        ASSERT_EQ(fbw_pull(&g_rep.w, g_rep.w.box_a, &g_rep.w.b, &frames),
                  (size_t)0);
        ASSERT_EQ(frames, (size_t)2);
        ASSERT(boot_fleet_board_fleet_test_last_after() > 0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)1);
        ASSERT(access(g_rep.cursor_path, F_OK) == 0);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

static int test_rep_idle_pull_skips_cursor_write(void)
{
    int failures = 0;
    struct fleet_board_post post;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: only changed pulls flush the cursor") {
        ASSERT(opened);
        ASSERT(access(g_rep.cursor_path, F_OK) != 0);
        unsigned long flushes_before = platform_private_flush_events();
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT(access(g_rep.cursor_path, F_OK) == 0);
        unsigned long flushes_after_first = platform_private_flush_events();
        ASSERT(flushes_after_first > flushes_before);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(platform_private_flush_events(), flushes_after_first);
        ASSERT(rep_post_n(&g_rep, 7, 0, 1, &post));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        unsigned long flushes_after_post = platform_private_flush_events();
        ASSERT(flushes_after_post > flushes_after_first);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(platform_private_flush_events(), flushes_after_post);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── (b) restart in the middle of a transfer ────────────────────────── */
static int test_rep_restart_midway(void)
{
    int failures = 0;
    static struct fleet_board_post posts[REP_POSTS];
    int64_t first_after = -1;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a B restart mid-transfer resumes from "
         "the cursor with no loss and no duplicate") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, REP_POSTS, posts));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)FLEET_BOARD_FLEET_ANSWER_POSTS_MAX);
        ASSERT(rep_restart_b(&g_rep));
        ASSERT_EQ(rep_count(&g_rep.w.b),
                  (size_t)FLEET_BOARD_FLEET_ANSWER_POSTS_MAX);
        /* The restart also re-offers what B holds once; all of it is held,
         * so only the rest is stored. */
        ASSERT_EQ(rep_pull_until_quiet(&g_rep, 4, &first_after),
                  (size_t)(REP_POSTS - FLEET_BOARD_FLEET_ANSWER_POSTS_MAX));
        ASSERT(first_after > 0); /* resumed, did not start over */
        ASSERT(fbw_holds_all(&g_rep.w.b, posts, REP_POSTS));
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)REP_POSTS);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── (c) a partition, then healing ──────────────────────────────────── */
static int test_rep_partition(void)
{
    int failures = 0;
    struct fleet_board_post p[3];
    struct boot_fleet_board_observation attempt, ingest;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: pulls fail across a partition and "
         "everything posted meanwhile arrives once, in order, on healing") {
        ASSERT(opened);
        g_rep.w.partitioned = true;
        for (int i = 0; i < 3; i++) {
            ASSERT(rep_post_n(&g_rep, 7, i, 1, &p[i]));
            ASSERT_EQ(rep_pull(&g_rep), SIZE_MAX); /* peer not connected */
        }
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_last_after(), (int64_t)0);
        rep_observe(g_rep.w.box_a, p[0].id, &attempt, &ingest);
        ASSERT(attempt.found);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_OPEN_FAILURE);
        ASSERT_EQ(attempt.result, (int)MESH_STREAM_REFUSED_PEER_NOT_CONNECTED);
        ASSERT(rep_stage_is(&attempt, "stream"));
        g_rep.w.partitioned = false; /* healed */
        ASSERT_EQ(rep_pull(&g_rep), (size_t)3);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)3);
        int64_t s0 = 0, s1 = 0, s2 = 0;
        ASSERT(rep_seq(&g_rep.w.b, &p[0], &s0));
        ASSERT(rep_seq(&g_rep.w.b, &p[1], &s1));
        ASSERT(rep_seq(&g_rep.w.b, &p[2], &s2));
        ASSERT(s0 < s1 && s1 < s2);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── (d) a cursor that is missing, behind, or ahead ─────────────────── */

/* The cursor file's bytes, to put back later. */
static size_t rep_cursor_save(const struct rep *r, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(r->cursor_path, "rb");
    size_t n = f ? fread(buf, 1, cap, f) : 0;
    if (f)
        (void)fclose(f);
    return n;
}

static bool rep_cursor_restore(const struct rep *r, const uint8_t *buf,
                               size_t n)
{
    FILE *f = fopen(r->cursor_path, "wb");
    bool ok = f && fwrite(buf, 1, n, f) == n;
    if (f)
        ok = fclose(f) == 0 && ok;
    return ok;
}

static int test_rep_cursor_atomic_roundtrip(void)
{
    int failures = 0;
    struct board_cursor row = { .used = true, .epoch_known = true,
        .sweep_active = true, .sweep_turn = true, .next = 100,
        .carry_min = 12, .sweep_pos = 23, .sweep_end = 99 }, readback = {0};
    struct platform_positioned_file prior;
    uint8_t old[256], held[256];
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    platform_positioned_file_init(&prior);
    TEST("fleet board cursor: atomic replacement roundtrips every durable field") {
        ASSERT(opened);
        memset(row.peer_box_id, 0x27, sizeof row.peer_box_id);
        memset(row.epoch, 0x39, sizeof row.epoch);
        board_cursor_write(g_rep.cursor_path, &row, 1);
        size_t n = rep_cursor_save(&g_rep, old, sizeof old);
        ASSERT(n > 0);
        ASSERT(platform_positioned_file_open(&prior, g_rep.cursor_path));
        row.next++;
        board_cursor_write(g_rep.cursor_path, &row, 1);
        ASSERT_EQ(board_cursor_read(g_rep.cursor_path, &readback, 1), (size_t)1);
        ASSERT(readback.used && readback.epoch_known &&
               readback.sweep_active && readback.sweep_turn);
        ASSERT_EQ(memcmp(row.peer_box_id, readback.peer_box_id, 32), 0);
        ASSERT_EQ(memcmp(row.epoch, readback.epoch, sizeof row.epoch), 0);
        ASSERT_EQ(readback.next, row.next);
        ASSERT_EQ(readback.carry_min, row.carry_min);
        ASSERT_EQ(readback.sweep_pos, row.sweep_pos);
        ASSERT_EQ(readback.sweep_end, row.sweep_end);
        /* An already-open reader retains the complete prior generation. */
        ASSERT_EQ(platform_positioned_file_read(&prior, held, sizeof held, 0),
                  (int64_t)n);
        ASSERT_EQ(memcmp(old, held, n), 0);
        PASS();
    } _test_next:;
    platform_positioned_file_close(&prior);
    rep_close(&g_rep);
    return failures;
}

static bool rep_cursor_zero_rng(void *self, uint8_t *out, size_t n)
{
    (void)self;
    memset(out, 0, n);
    return true;
}

static int test_rep_cursor_failed_save_preserves_prior(void)
{
    int failures = 0;
    struct board_cursor row = { .used = true, .next = 41 }, loaded = {0};
    static const rng_iface_t zero_rng = { .fill = rep_cursor_zero_rng };
    const rng_iface_t *saved_rng = rng_default();
    char obstacle[400];
    FILE *block = NULL;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    (void)snprintf(obstacle, sizeof obstacle,
        "%s/.board-cursor-00000000000000000000000000000000", g_rep.w.dir);
    TEST("fleet board cursor: refused staging leaves prior cursor intact") {
        ASSERT(opened);
        board_cursor_write(g_rep.cursor_path, &row, 1);
        block = fopen(obstacle, "wb");
        ASSERT(block);
        ASSERT_EQ(fclose(block), 0);
        block = NULL;
        rng_set_default(&zero_rng);
        row.next = 42;
        board_cursor_write(g_rep.cursor_path, &row, 1);
        rng_set_default(saved_rng);
        ASSERT_EQ(board_cursor_read(g_rep.cursor_path, &loaded, 1), (size_t)1);
        ASSERT_EQ(loaded.next, (int64_t)41);
        ASSERT(access(obstacle, F_OK) == 0); /* foreign sibling is preserved */
        PASS();
    } _test_next:;
    rng_set_default(saved_rng);
    if (block) (void)fclose(block);
    (void)unlink(obstacle);
    rep_close(&g_rep);
    return failures;
}

#ifndef _WIN32
static bool rep_cursor_limited_write(const char *path)
{
    static const rng_iface_t zero_rng = { .fill = rep_cursor_zero_rng };
    (void)fflush(NULL);
    pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        struct rlimit limit = { 1, 1 };
        struct board_cursor row = { .used = true, .next = 42 };
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR ||
            setrlimit(RLIMIT_FSIZE, &limit) != 0)
            _exit(2);
        rng_set_default(&zero_rng);
        unsigned long before = platform_private_flush_events();
        board_cursor_write(path, &row, 1);
        /* Retirement's directory barrier proves staging was created, so
         * this is an actual short write, not a pre-write refusal. */
        _exit(platform_private_flush_events() > before ? 0 : 3);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}
#endif

static int test_rep_cursor_short_write_preserves_prior(void)
{
    int failures = 0;
#ifndef _WIN32
    struct board_cursor row = { .used = true, .next = 41 };
    uint8_t before[256], after[256];
    char staging[400];
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    (void)snprintf(staging, sizeof staging,
        "%s/.board-cursor-00000000000000000000000000000000", g_rep.w.dir);
    TEST("fleet board cursor: actual short write preserves prior bytes and retires staging") {
        ASSERT(opened);
        board_cursor_write(g_rep.cursor_path, &row, 1);
        size_t n = rep_cursor_save(&g_rep, before, sizeof before);
        ASSERT(n > 1);
        ASSERT(access(staging, F_OK) != 0);
        ASSERT(rep_cursor_limited_write(g_rep.cursor_path));
        ASSERT_EQ(rep_cursor_save(&g_rep, after, sizeof after), n);
        ASSERT_EQ(memcmp(before, after, n), 0);
        ASSERT(access(staging, F_OK) != 0);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
#endif
    return failures;
}

static int test_rep_cursor_missing_or_behind(void)
{
    int failures = 0;
    struct fleet_board_post p[3];
    uint8_t saved[4096];
    int64_t first_after = -1;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a cursor that is missing or behind makes "
         "B pull again and keep one copy of each post") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 2, p));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)2);
        size_t n = rep_cursor_save(&g_rep, saved, sizeof saved);
        ASSERT(n > 0);
        ASSERT(rep_post_n(&g_rep, 7, 2, 1, &p[2]));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)3);
        /* Behind: the file says where B stood before the third post. */
        ASSERT(rep_cursor_restore(&g_rep, saved, n));
        ASSERT(rep_restart_b(&g_rep));
        ASSERT_EQ(rep_pull_until_quiet(&g_rep, 4, &first_after), (size_t)0);
        ASSERT(first_after > 0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)3);
        /* Missing: no file at all, B starts from the beginning. */
        ASSERT(unlink(g_rep.cursor_path) == 0);
        ASSERT(rep_restart_b(&g_rep));
        ASSERT_EQ(rep_pull_until_quiet(&g_rep, 4, &first_after), (size_t)0);
        ASSERT_EQ(first_after, (int64_t)0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)3);
        ASSERT(fbw_holds_all(&g_rep.w.b, p, 3));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

static int test_rep_cursor_ahead(void)
{
    int failures = 0;
    struct fleet_board_post old[3], fresh;
    struct boot_fleet_board_observation attempt, ingest;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a cursor ahead of a reset peer is "
         "dropped, never wedged, and the new log is pulled") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 3, old));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)3);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT(boot_fleet_board_fleet_test_last_after() >= 3);
        /* A comes back empty in a new process: fewer rows, a new epoch. */
        node_db_close(&g_rep.w.a);
        ASSERT(node_db_open(&g_rep.w.a, ":memory:"));
        boot_fleet_board_fleet_test_new_epoch();
        ASSERT(rep_post_n(&g_rep, 8, 100, 1, &fresh));
        ASSERT(rep_pull(&g_rep) != SIZE_MAX); /* answered, not wedged */
        rep_observe(g_rep.w.box_a, fresh.id, &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_CURSOR_RESET);
        ASSERT_EQ(attempt.result, (int)FLEET_BOARD_CURSOR_EPOCH_CHANGED);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_last_after(), (int64_t)0);
        ASSERT(db_fleet_board_have(&g_rep.w.b, fresh.id));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)4); /* kept the old three */
        ASSERT(fbw_holds_all(&g_rep.w.b, old, 3));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── (e) a post that expired ────────────────────────────────────────── */
static int test_rep_expired(void)
{
    int failures = 0;
    struct fleet_board_post gone, late;
    struct boot_fleet_board_observation attempt, ingest;
    struct boot_fleet_board_fleet_counts before, after;
    struct json_value out;
    size_t frames = 0;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    json_init(&out);
    json_set_object(&out);
    TEST("fleet board replication: an expired post is never delivered and "
         "is counted as expired, not as an error") {
        ASSERT(opened);
        /* Expired before anyone asks: never sent, never an observation. */
        ASSERT(fbw_post(&g_rep.w.a, 7, FLEET_BOARD_SCOPE_FLEET, "gone", 1000,
                        60, 1000, &gone));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, gone.id));
        rep_observe(g_rep.w.box_a, gone.id, &attempt, &ingest);
        ASSERT(!ingest.found);
        /* Live when A answers (now 2500, expires 2600), expired when B
         * commits it (now 2700): stale, not wrong. */
        ASSERT(fbw_post(&g_rep.w.a, 7, FLEET_BOARD_SCOPE_FLEET, "late", 2400,
                        200, 2450, &late));
        ASSERT(fbw_pull_answer(&g_rep.w, g_rep.w.box_a, &frames));
        rep_clock(&g_rep, 2700);
        boot_fleet_board_fleet_counts(&before);
        ASSERT_EQ(boot_fleet_board_fleet_test_drain_into(&g_rep.w.b), (size_t)0);
        boot_fleet_board_fleet_counts(&after);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, late.id));
        rep_observe(g_rep.w.box_a, late.id, &attempt, &ingest);
        ASSERT(ingest.found);
        ASSERT_EQ(ingest.result, (int)FLEET_BOARD_ERR_EXPIRED);
        ASSERT(!ingest.stored && !ingest.retryable);
        ASSERT(!rep_stage_is(&ingest, "ingest-limit"));
        ASSERT(!rep_stage_is(&ingest, "decode"));
        ASSERT(!rep_stage_is(&ingest, "ingest-role"));
        ASSERT_EQ(after.deferred, before.deferred);
        ASSERT_EQ(after.answer_refused, before.answer_refused);
        ASSERT_EQ(after.role_refused, before.role_refused);
        ASSERT_EQ(after.delegation_refused, before.delegation_refused);
        ASSERT(fb_status_observation(&out, "post_ingest", &ingest));
        const struct json_value *o = json_get(&out, "post_ingest");
        ASSERT_STR_EQ(json_get_str(json_get(o, "disposition")), "expired");
        ASSERT(!json_get(o, "stage"));
        PASS();
    } _test_next:;
    json_free(&out);
    rep_close(&g_rep);
    return failures;
}

/* ── (f) the same post offered twice ────────────────────────────────── */
static int test_rep_duplicate_delivery(void)
{
    int failures = 0;
    struct fleet_board_post p;
    size_t frames = 0;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a replayed answer stores the post once") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 1, &p));
        /* Two answers to the same question reach B before it commits. */
        ASSERT(fbw_pull_answer(&g_rep.w, g_rep.w.box_a, &frames));
        ASSERT(fbw_pull_answer(&g_rep.w, g_rep.w.box_a, &frames));
        ASSERT_EQ(boot_fleet_board_fleet_test_drain_into(&g_rep.w.b), (size_t)1);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)1);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)1);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── (g) every refusal names its stage and a command ────────────────── */

static int test_rep_stage_text(void)
{
    int failures = 0;
    static const struct {
        enum boot_fleet_board_stage s;
        const char *name, *command;
    } want[] = {
        { BOARD_STAGE_PAIRING, "pairing", "z23 ops mesh pair list" },
        { BOARD_STAGE_DELEGATION, "delegation", "z23 fleet doctor" },
        { BOARD_STAGE_STREAM, "stream", "z23 ops mesh pair list" },
        { BOARD_STAGE_ANSWER_ROLE, "answer-role", "z23 fleet roles list" },
        { BOARD_STAGE_INGEST_ROLE, "ingest-role", "z23 fleet roles list" },
        { BOARD_STAGE_INGEST_LIMIT, "ingest-limit", "z23 fleet board status" },
        { BOARD_STAGE_INGEST_STORAGE, "ingest-storage", "storage logs" },
        { BOARD_STAGE_DECODE, "decode", "z23 version" },
        { BOARD_STAGE_ROSTER, "roster", "z23 fleet doctor" },
    };
    TEST("fleet board replication: every stage line names the stage and "
         "one command") {
        for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
            char line[512];
            (void)boot_fleet_board_stage_line(want[i].s, "why", line,
                                              sizeof line);
            ASSERT_STR_EQ(boot_fleet_board_stage_name(want[i].s), want[i].name);
            ASSERT(strstr(line, "stage=") && strstr(line, want[i].name));
            ASSERT(strstr(line, "why") && strstr(line, "next: "));
            ASSERT(strstr(line, want[i].command));
        }
        for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
            const char *action = boot_fleet_board_stage_action(want[i].s);
            ASSERT(!strstr(action, "grant") && !strstr(action, "renew") &&
                   !strstr(action, "commit") && !strstr(action, "fleet join"));
        }
        /* Ingest results map to the stage that can clear them. */
        ASSERT_EQ(boot_fleet_board_ingest_stage(FLEET_BOARD_ERR_ROLE),
                  BOARD_STAGE_INGEST_ROLE);
        ASSERT_EQ(boot_fleet_board_ingest_stage(FLEET_BOARD_ERR_QUOTA),
                  BOARD_STAGE_INGEST_LIMIT);
        ASSERT_EQ(boot_fleet_board_ingest_stage(FLEET_BOARD_ERR_STORAGE),
                  BOARD_STAGE_INGEST_STORAGE);
        ASSERT_EQ(boot_fleet_board_ingest_stage(FLEET_BOARD_ERR_SIGNATURE),
                  BOARD_STAGE_DECODE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_rep_clock_and_roster_guidance(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct fleet_board_post post;
    struct json_value result;
    char line[512];
    json_init(&result); json_set_object(&result);
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: future timestamp and roster-only defer name their real stage") {
        ASSERT(opened);
        int64_t future = FBW_NOW + FLEET_BOARD_FUTURE_SKEW_MAX + 1;
        ASSERT(fbw_post(&g_rep.w.a, 7, FLEET_BOARD_SCOPE_FLEET, "future", future,
                        3600, future, &post));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, post.id));
        rep_observe(g_rep.w.box_a, post.id, &attempt, &ingest);
        ASSERT(ingest.found && ingest.retryable && !ingest.stored);
        ASSERT_EQ(ingest.result, (int)FLEET_BOARD_ERR_FUTURE);
        ASSERT(fb_status_observation(&result, "post_ingest", &ingest));
        const struct json_value *row = json_get(&result, "post_ingest");
        ASSERT_STR_EQ(json_get_str(json_get(row, "stage")), "clock");
        ASSERT_STR_EQ(json_get_str(json_get(row, "next_action")), "inspect_clock");
        ASSERT(strstr(json_get_str(json_get(row, "operator_action")), "clock"));
        ASSERT(strstr(boot_fleet_board_deferred_line(FLEET_BOARD_ERR_FUTURE, false, false,
                                                     line, sizeof line), "stage=clock"));
        ASSERT(strstr(line, "clock"));
        ASSERT(strstr(boot_fleet_board_deferred_line(FLEET_BOARD_ERR_ROLE, true, true,
                                                     line, sizeof line), "stage=roster"));
        ASSERT(strstr(line, "z23 fleet doctor"));
        ASSERT(strstr(boot_fleet_board_deferred_line(FLEET_BOARD_ERR_ROLE, false, true,
                                                     line, sizeof line), "stage=roster"));
        ASSERT(strstr(line, "z23 fleet doctor"));
        PASS();
    } _test_next:;
    json_free(&result);
    rep_close(&g_rep);
    return failures;
}

static int test_rep_answer_role_refused(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct boot_fleet_board_fleet_counts before, after;
    struct fleet_board_post p;
    size_t frames = 0;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: an asker without the read role is "
         "refused at the answering node and sees a named stream stage") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 1, &p));
        g_fbw_deny_read = true;
        boot_fleet_board_fleet_counts(&before);
        ASSERT_EQ(fbw_pull(&g_rep.w, g_rep.w.box_a, &g_rep.w.b, &frames),
                  (size_t)0);
        ASSERT_EQ(frames, (size_t)1);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.role_refused, before.role_refused + 1);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, p.id));
        rep_observe(g_rep.w.box_a, p.id, &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_CLOSE);
        ASSERT_EQ(attempt.result, (int)MESH_STREAM_REFUSED_PEER_UNPAIRED);
        ASSERT(rep_stage_is(&attempt, "stream"));
        /* Granting the role clears it: the next pull delivers. */
        g_fbw_deny_read = false;
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

static int test_rep_ingest_role_refused(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct boot_fleet_board_fleet_counts before, after;
    struct fleet_board_post p;
    uint8_t seed[32];
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a post whose signer has no role is "
         "deferred at ingest-role, then arrives once the role is granted") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 9, 0, 1, &p));
        fb_test_identity(9, seed, g_fbw_deny_post_key);
        g_fbw_deny_post = true;
        boot_fleet_board_fleet_counts(&before);
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.deferred, before.deferred + 1);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, p.id));
        rep_observe(g_rep.w.box_a, p.id, &attempt, &ingest);
        ASSERT(ingest.found && ingest.retryable && !ingest.stored);
        ASSERT_EQ(ingest.result, (int)FLEET_BOARD_ERR_ROLE);
        ASSERT(rep_stage_is(&ingest, "ingest-role"));
        g_fbw_deny_post = false; /* role granted */
        ASSERT_EQ(rep_pull_until_quiet(&g_rep, 4, NULL), (size_t)1);
        ASSERT_EQ(rep_count(&g_rep.w.b), (size_t)1);
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

static int test_rep_ingest_limit(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct fleet_board_post p, filler;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a signer past B's per-key ceiling is "
         "deferred at ingest-limit and nothing is stored over it") {
        ASSERT(opened);
        for (int i = 0; i < FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX; i++) {
            char text[48];
            (void)snprintf(text, sizeof text, "already held %d", i);
            ASSERT(fbw_post(&g_rep.w.b, 31, FLEET_BOARD_SCOPE_FLEET, text,
                            2000 + i, 3600, 2100, &filler));
        }
        ASSERT(fbw_post(&g_rep.w.a, 31, FLEET_BOARD_SCOPE_FLEET, "one more",
                        2300, 3600, 2300, &p));
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, p.id));
        ASSERT_EQ(rep_count(&g_rep.w.b),
                  (size_t)FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX);
        rep_observe(g_rep.w.box_a, p.id, &attempt, &ingest);
        ASSERT(ingest.found && ingest.retryable);
        ASSERT_EQ(ingest.result, (int)FLEET_BOARD_ERR_QUOTA);
        ASSERT(rep_stage_is(&ingest, "ingest-limit"));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* Deny only B's board insertion, leaving reads and the stream intact. */
static int rep_deny_board_insert(void *ctx, int op, const char *table,
                                 const char *arg, const char *db, const char *trigger)
{
    (void)arg; (void)db; (void)trigger;
    if (op == SQLITE_INSERT && table && !strcmp(table, "fleet_board_posts")) {
        *(bool *)ctx = true;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int test_rep_ingest_storage(void)
{
    int failures = 0;
    bool denied = false, authorized = false;
    struct boot_fleet_board_observation attempt, ingest;
    struct fleet_board_post post;
    struct json_value out; json_init(&out); json_set_object(&out);
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: storage refusal names the receiving store") {
        ASSERT(opened && rep_post_n(&g_rep, 7, 0, 1, &post));
        ASSERT_EQ(sqlite3_set_authorizer(g_rep.w.b.db, rep_deny_board_insert, &denied), SQLITE_OK);
        authorized = true;
        ASSERT_EQ(rep_pull(&g_rep), (size_t)0);
        ASSERT_EQ(sqlite3_set_authorizer(g_rep.w.b.db, NULL, NULL), SQLITE_OK);
        authorized = false;
        ASSERT(denied && !db_fleet_board_have(&g_rep.w.b, post.id));
        rep_observe(g_rep.w.box_a, post.id, &attempt, &ingest);
        ASSERT(ingest.found && ingest.retryable && !ingest.stored);
        ASSERT_EQ(ingest.result, (int)FLEET_BOARD_ERR_STORAGE);
        ASSERT(rep_status_rpc(&g_rep, post.id, &out));
        const struct json_value *row = json_get(&out, "post_ingest");
        ASSERT_STR_EQ(json_get_str(json_get(row, "stage")), "ingest-storage");
        ASSERT_STR_EQ(json_get_str(json_get(row, "next_action")), "inspect_board_store");
        ASSERT(strstr(json_get_str(json_get(row, "operator_action")), "storage logs"));
        ASSERT(rep_restart_b(&g_rep));
        ASSERT(!db_fleet_board_have(&g_rep.w.b, post.id));
        PASS();
    } _test_next:;
    if (authorized) (void)sqlite3_set_authorizer(g_rep.w.b.db, NULL, NULL);
    db_fleet_board_test_clear_quarantine();
    json_free(&out); rep_close(&g_rep);
    return failures;
}

/* An answer cut one byte short, delivered on the real stream. */
static bool rep_truncated_pull(struct fbw *w)
{
    uint8_t frame[MESH_LOOP_WIRE_MAX], cut[MESH_LOOP_WIRE_MAX], kind = 0;
    uint64_t sid = 0;
    bool more = false;
    const size_t data_off = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    mesh_loop_discard(w->asker, w->ask_q, w->f.res_term);
    mesh_loop_discard(w->answerer, w->answer_q, w->f.term_peer.ini);
    mesh_stream_test_reset();
    if (!boot_fleet_board_fleet_test_pull(w->f.resp_noise_pub, w->box_a))
        return false;
    size_t len = mesh_loop_take(w->asker, w->ask_q, w->f.res_term, frame,
                                sizeof frame, &more);
    if (!more || !mesh_stream_test_read_header(frame, len, &kind, &sid) ||
        kind != MESH_STREAM_KIND_OPEN ||
        !mesh_stream_frame(&w->mp, w->answerer, frame, len, NULL))
        return false;
    boot_fleet_board_fleet_test_serve();
    boot_fleet_board_fleet_test_serve();
    len = mesh_loop_take(w->answerer, w->answer_q, w->f.term_peer.ini, frame,
                         sizeof frame, &more);
    if (!more || !mesh_stream_test_read_header(frame, len, &kind, NULL) ||
        kind != MESH_STREAM_KIND_DATA || len <= data_off + 1u)
        return false;
    size_t cut_len = mesh_stream_test_data_frame(
        sid, frame + data_off, len - data_off - 1u, cut, sizeof cut);
    return cut_len && mesh_stream_frame(&w->mp, w->asker, cut, cut_len, NULL) &&
           mesh_loop_pump(w->answerer, w->answer_q, w->f.term_peer.ini, &w->mp,
                          w->asker) == 1;
}

static int test_rep_decode_refused(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct boot_fleet_board_fleet_counts before, after;
    struct fleet_board_post p;
    struct json_value out;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    json_init(&out);
    json_set_object(&out);
    TEST("fleet board replication: a malformed answer is refused at decode "
         "with a stage and a command, and the cursor does not move") {
        ASSERT(opened);
        ASSERT(rep_post_n(&g_rep, 7, 0, 1, &p));
        boot_fleet_board_fleet_counts(&before);
        ASSERT(rep_truncated_pull(&g_rep.w));
        ASSERT_EQ(boot_fleet_board_fleet_test_drain_into(&g_rep.w.b), (size_t)0);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.answer_refused, before.answer_refused + 1);
        ASSERT(!db_fleet_board_have(&g_rep.w.b, p.id));
        rep_observe(g_rep.w.box_a, p.id, &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_ANSWER_REFUSED);
        ASSERT(rep_stage_is(&attempt, "decode"));
        ASSERT(fb_status_observation(&out, "peer_attempt", &attempt));
        const struct json_value *o = json_get(&out, "peer_attempt");
        ASSERT_STR_EQ(json_get_str(json_get(o, "stage")), "decode");
        ASSERT(strstr(json_get_str(json_get(o, "operator_action")),
                      "z23 version"));
        /* An intact answer then delivers from where the cursor still is. */
        ASSERT_EQ(rep_pull(&g_rep), (size_t)1);
        PASS();
    } _test_next:;
    json_free(&out);
    rep_close(&g_rep);
    return failures;
}

/* The pairing and delegation gates, read off the recorded observation. */
static const uint8_t g_rep_none[32];

static int test_rep_gate_pairing(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    bool opened = rep_open(&g_rep, REP_SOON, FBW_NOW);
    TEST("fleet board replication: a closed pairing window is refused at "
         "pairing before any stream opens") {
        ASSERT(opened);
        rep_clock(&g_rep, REP_LATE);
        boot_fleet_board_fleet_test_pull_paired(REP_LATE);
        rep_observe(g_rep.w.f.term_peer.delegation.doc.master_pubkey, g_rep_none,
                    &attempt, &ingest);
        ASSERT(attempt.found);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_GATE);
        ASSERT_EQ(attempt.result, (int)FLEET_BOARD_GATE_PAIRING);
        ASSERT(rep_stage_is(&attempt, "pairing"));
        ASSERT(fb_status_observation(&out, "peer_attempt", &attempt));
        ASSERT(strstr(json_get_str(json_get(json_get(&out, "peer_attempt"),
                                            "operator_action")),
                      "ops mesh pair list"));
        PASS();
    } _test_next:;
    json_free(&out);
    rep_close(&g_rep);
    return failures;
}

static int test_rep_gate_delegation_expired(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    struct boot_fleet_board_fleet_counts before, after;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: an expired delegation is refused at "
         "delegation and counted") {
        ASSERT(opened);
        rep_clock(&g_rep, REP_PAST_DELEGATION);
        boot_fleet_board_fleet_counts(&before);
        boot_fleet_board_fleet_test_pull_paired(REP_PAST_DELEGATION);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.delegation_refused, before.delegation_refused + 1);
        rep_observe(g_rep.w.f.term_peer.delegation.doc.master_pubkey, g_rep_none,
                    &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_GATE);
        ASSERT_EQ(attempt.result, (int)FLEET_BOARD_GATE_DELEGATION_REFUSED);
        ASSERT(rep_stage_is(&attempt, "delegation"));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

static int test_rep_gate_unresolved(void)
{
    int failures = 0;
    struct boot_fleet_board_observation attempt, ingest;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW) &&
             mesh_term_pair_row(&g_rep.w.f, &g_rep.w.f.status_peer,
                                MESH_PAIRING_CAP_STATUS_READ, FBW_PAIRED_AT,
                                FBW_PAIRING_EXPIRES);
    TEST("fleet board replication: a paired peer whose delegation cannot be "
         "resolved is refused at delegation; a due, connected peer is not "
         "refused at any stage") {
        ASSERT(opened);
        boot_fleet_board_fleet_test_pull_paired(FBW_NOW);
        rep_observe(g_rep.w.f.status_peer.delegation.doc.master_pubkey, g_rep_none,
                    &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_GATE);
        ASSERT_EQ(attempt.result, (int)FLEET_BOARD_GATE_DELEGATION_UNRESOLVED);
        ASSERT(rep_stage_is(&attempt, "delegation"));
        rep_observe(g_rep.w.f.term_peer.delegation.doc.master_pubkey, g_rep_none,
                    &attempt, &ingest);
        ASSERT_EQ(attempt.phase, FLEET_BOARD_OBS_OPEN_ATTEMPT);
        ASSERT(!rep_stage_is(&attempt, "stream"));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── every fleet kind a CLI posts travels to a box that granted worker ── */

/* B's real catalog answer for a key it granted `worker`: the asker's read
 * and the author's posts are judged by roles.def, not by a stand-in. */
static bool rep_worker_role_check(const uint8_t key[32], const char *leaf,
                                  const char *kind, char *why, size_t why_cap,
                                  void *ctx)
{
    (void)key;
    (void)ctx;
    uint8_t worker = 0;
    bool ok = zcl_role_from_name("worker", &worker) &&
              zcl_role_leaf_allowed(worker, leaf, kind);
    if (!ok && why && why_cap)
        (void)snprintf(why, why_cap, "role_refused: worker lacks %s kind=%s",
                       leaf, kind ? kind : "-");
    return ok;
}

static bool rep_post_kind(struct rep *r, uint8_t kind, const char *text,
                          int64_t created_at, struct fleet_board_post *out)
{
    uint8_t seed[32], pk[32];
    fb_test_identity(7, seed, pk);
    fb_test_compose(out, kind, "carrier", text, (uint64_t)created_at, 3600);
    fb_test_scope(out, FLEET_BOARD_SCOPE_FLEET, "");
    return fleet_board_post_sign(out, seed, pk) == FLEET_BOARD_OK &&
           db_fleet_board_post_ingest(&r->w.a, out, created_at + 100, NULL) ==
               FLEET_BOARD_OK;
}

static int test_rep_worker_carries_shared_kinds(void)
{
    int failures = 0;
    static const struct zcl_fleet_role_checker worker_checker = {
        .allow = rep_worker_role_check, .name = "fleet-board-worker-test" };
    struct fleet_board_post agents, offer;
    bool opened = rep_open(&g_rep, FBW_PAIRING_EXPIRES, FBW_NOW);
    TEST("fleet board replication: a fleet `agents` snapshot and a fleet "
         "offer reach a box that granted the author worker") {
        ASSERT(opened);
        /* A stores its own posts (its own key is operator there). */
        ASSERT(rep_post_kind(&g_rep, FLEET_BOARD_KIND_AGENTS,
                             "host r1: 3 running", 2000, &agents));
        ASSERT(rep_post_kind(&g_rep, FLEET_BOARD_KIND_OFFER,
                             "spare build capacity", 2001, &offer));
        /* B judges the author by the catalog's worker role. */
        zcl_fleet_role_checker_install(&worker_checker);
        ASSERT_EQ(rep_pull_until_quiet(&g_rep, 4, NULL), (size_t)2);
        ASSERT(db_fleet_board_have(&g_rep.w.b, agents.id));
        ASSERT(db_fleet_board_have(&g_rep.w.b, offer.id));
        PASS();
    } _test_next:;
    rep_close(&g_rep);
    return failures;
}

/* ── push-first, public scope: the relay across three nodes ─────────────
 * Three board stores, each with its own net manager and one plaintext P2P
 * node per neighbour, on the real public frame path (boot_fleet_board_frame)
 * with the real codec. The board is a process singleton, so each frame is
 * handled with the receiving node's store wired, as that node would; every
 * frame a node sends is read off its outbound queue and delivered in order.
 * No tick ever runs, so nothing waits for FLEET_BOARD_ANNOUNCE_PERIOD_SECONDS:
 * an id reaches a node only by the origin's announce or a relay. */

#define RPB_NODES 3
#define RPB_QUEUE 96
#define RPB_WIRE_MAX                                                           \
    (FLEET_BOARD_FRAME_MAGIC_BYTES + 1 + FLEET_BOARD_BODY_MAX +                \
     FLEET_BOARD_SIG_BYTES)

struct rpb_msg {
    unsigned to, from;
    size_t len;
    uint8_t bytes[RPB_WIRE_MAX];
};

struct rpb {
    struct node_db db[RPB_NODES];
    struct net_manager nm[RPB_NODES];
    struct msg_processor mp[RPB_NODES];
    struct boot_svc_ctx svc[RPB_NODES];
    struct p2p_node *link[RPB_NODES][RPB_NODES]; /* i's node for peer j */
    struct send_segment *q[RPB_NODES][RPB_NODES];
    struct p2p_node *table[RPB_NODES][RPB_NODES];
    unsigned inv[RPB_NODES][RPB_NODES]; /* INV frames i sent to j */
    unsigned delivered;                 /* frames handled */
    size_t bytes;                       /* payload bytes handled */
};

static struct rpb g_rpb;
static struct rpb_msg g_rpb_q[RPB_QUEUE];
static size_t g_rpb_head, g_rpb_len;
static uint8_t g_rpb_wire[RPB_WIRE_MAX];

static bool rpb_push(unsigned to, unsigned from, const uint8_t *bytes,
                     size_t len)
{
    if (g_rpb_len == RPB_QUEUE || len > RPB_WIRE_MAX)
        return false;
    struct rpb_msg *m = &g_rpb_q[(g_rpb_head + g_rpb_len++) % RPB_QUEUE];
    m->to = to;
    m->from = from;
    m->len = len;
    memcpy(m->bytes, bytes, len);
    return true;
}

/* One plaintext board payload off `n`'s outbound queue; `more` false when
 * the queue was empty. */
static size_t rpb_take(struct p2p_node *n, struct send_segment *sentinel,
                       uint8_t *out, size_t cap, bool *more)
{
    struct send_segment *seg = sentinel->next;
    *more = seg != NULL;
    if (!seg)
        return 0;
    sentinel->next = seg->next;
    if (n->send_tail == seg)
        n->send_tail = sentinel;
    n->send_size = n->send_size >= seg->size ? n->send_size - seg->size : 0;
    n->send_offset = 0;
    size_t moved = 0;
    if (seg->size > MSG_HEADER_SIZE && seg->size - MSG_HEADER_SIZE <= cap &&
        memcmp(seg->data + MESSAGE_START_SIZE, "zpkgswm", 7) == 0) {
        moved = seg->size - MSG_HEADER_SIZE;
        memcpy(out, seg->data + MSG_HEADER_SIZE, moved);
    }
    send_segment_free(seg);
    return moved;
}

/* Everything node `i` sent, queued for its neighbours; INVs counted. */
static bool rpb_collect(struct rpb *r, unsigned i)
{
    for (unsigned j = 0; j < RPB_NODES; j++) {
        bool more = r->link[i][j] != NULL;
        while (more) {
            size_t n = rpb_take(r->link[i][j], r->q[i][j], g_rpb_wire,
                                sizeof g_rpb_wire, &more);
            if (!n)
                continue;
            if (fleet_board_frame_type(g_rpb_wire, n) == FLEET_BOARD_FRAME_INV)
                r->inv[i][j]++;
            if (!rpb_push(j, i, g_rpb_wire, n))
                return false;
        }
    }
    return true;
}

static bool rpb_deliver(struct rpb *r, unsigned to, unsigned from,
                        const uint8_t *bytes, size_t len)
{
    boot_fleet_board_shutdown();
    boot_fleet_board_wire(&r->svc[to]);
    r->delivered++;
    r->bytes += len;
    return boot_fleet_board_frame(&r->mp[to], r->link[to][from], bytes, len,
                                  NULL) &&
           rpb_collect(r, to);
}

/* Deliver in order until nothing is in flight; false past `max` frames. */
static bool rpb_run(struct rpb *r, unsigned max)
{
    for (unsigned n = 0; g_rpb_len > 0; n++) {
        if (n == max)
            return false;
        struct rpb_msg *m = &g_rpb_q[g_rpb_head];
        g_rpb_head = (g_rpb_head + 1) % RPB_QUEUE;
        g_rpb_len--;
        if (!rpb_deliver(r, m->to, m->from, m->bytes, m->len))
            return false;
    }
    return true;
}

static bool rpb_node_link(struct rpb *r, unsigned i, unsigned j)
{
    struct net_address addr;
    memset(&addr, 0, sizeof addr);
    addr.svc.port = (uint16_t)(18100 + i * RPB_NODES + j);
    struct p2p_node *n = p2p_node_create(&r->nm[i], ZCL_INVALID_SOCKET, &addr,
                                         "board-relay", false);
    if (!n)
        return false;
    n->state = PEER_HANDSHAKE_COMPLETE;
    n->services = NODE_NETWORK | NODE_ZCL23;
    r->link[i][j] = n;
    r->q[i][j] = mesh_loop_sentinel(n);
    r->table[i][r->nm[i].num_nodes++] = n;
    return r->q[i][j] != NULL;
}

/* `ring`: every node neighbours both others; else node 0 sits between nodes
 * 1 and 2, which do not neighbour each other. */
static bool rpb_open(struct rpb *r, bool ring)
{
    memset(r, 0, sizeof *r);
    g_rpb_head = g_rpb_len = 0;
    peer_scoring_init();
    const struct chain_params *params = chain_params_get();
    bool ok = params != NULL;
    for (unsigned i = 0; ok && i < RPB_NODES; i++) {
        zcl_mutex_init(&r->nm[i].cs_nodes);
        zcl_mutex_init(&r->nm[i].cs_last_node_id);
        r->nm[i].nodes = r->table[i];
        r->mp[i].params = params;
        r->mp[i].net_mgr = &r->nm[i];
        r->svc[i].node_db = &r->db[i];
        r->svc[i].msg_processor = &r->mp[i];
        r->svc[i].params = params;
        ok = node_db_open(&r->db[i], ":memory:");
        for (unsigned j = 0; ok && j < RPB_NODES; j++)
            if (j != i && (ring || i == 0 || j == 0))
                ok = rpb_node_link(r, i, j);
    }
    return ok;
}

static void rpb_close(struct rpb *r)
{
    boot_fleet_board_shutdown();
    for (unsigned i = 0; i < RPB_NODES; i++) {
        for (unsigned j = 0; j < RPB_NODES; j++) {
            if (!r->link[i][j])
                continue;
            mesh_loop_free_queue(r->link[i][j], r->q[i][j]);
            p2p_node_free(r->link[i][j]);
            free(r->q[i][j]);
        }
        zcl_mutex_destroy(&r->nm[i].cs_nodes);
        zcl_mutex_destroy(&r->nm[i].cs_last_node_id);
        if (r->db[i].open)
            node_db_close(&r->db[i]);
    }
}

/* A post by `who` in `scope`, created now, stored at node `at` (NULL: not
 * stored anywhere). */
static bool rpb_post(struct node_db *at, uint8_t who, uint8_t scope, int n,
                     struct fleet_board_post *out)
{
    uint8_t seed[32], pk[32];
    char text[64];
    int64_t now = (int64_t)platform_time_wall_time_t();
    fb_test_identity(who, seed, pk);
    (void)snprintf(text, sizeof text, "relayed public note %d", n);
    fb_test_compose(out, FLEET_BOARD_KIND_NOTE, "relay", text, (uint64_t)now,
                    3600);
    fb_test_scope(out, scope,
                  scope == FLEET_BOARD_SCOPE_PUBLIC ? "general" : "");
    return fleet_board_post_sign(out, seed, pk) == FLEET_BOARD_OK &&
           (!at || db_fleet_board_post_ingest(at, out, now, NULL) ==
                       FLEET_BOARD_OK);
}

/* The origin's own announce of one id to each of its neighbours, as
 * boot_fleet_board_announce floods it after a local post. */
static bool rpb_announce(struct rpb *r, unsigned from, const uint8_t id[32])
{
    uint8_t ids[1][32], frame[FLEET_BOARD_FRAME_MAX];
    size_t len = 0;
    memcpy(ids[0], id, 32);
    if (fleet_board_frame_encode_ids(FLEET_BOARD_FRAME_INV, ids, 1, frame,
                                     sizeof frame, &len) != FLEET_BOARD_OK)
        return false;
    for (unsigned j = 0; j < RPB_NODES; j++) {
        if (!r->link[from][j])
            continue;
        if (!rpb_push(j, from, frame, len))
            return false;
        r->inv[from][j]++;
    }
    return true;
}

static int test_rep_public_relay_two_hops(void)
{
    int failures = 0;
    struct fleet_board_post p, fleet;
    bool opened = rpb_open(&g_rpb, false);
    TEST("fleet board relay: a public post B -> A -> C reaches C at once, "
         "never back to B, with no announce period waited") {
        ASSERT(opened);
        uint64_t relayed = boot_fleet_board_relayed_count();
        ASSERT(rpb_post(&g_rpb.db[1], 31, FLEET_BOARD_SCOPE_PUBLIC, 0, &p));
        ASSERT(rpb_announce(&g_rpb, 1, p.id));
        ASSERT(rpb_run(&g_rpb, 16));
        ASSERT(db_fleet_board_have(&g_rpb.db[0], p.id));
        ASSERT(db_fleet_board_have(&g_rpb.db[2], p.id));
        /* INV B->A, GET, POST, the relay INV A->C, GET, POST: six frames. */
        ASSERT_EQ(g_rpb.delivered, 6u);
        ASSERT_EQ(g_rpb.inv[0][2], 1u);
        ASSERT_EQ(g_rpb.inv[0][1], 0u);
        ASSERT_EQ(g_rpb.inv[2][0], 0u);
        ASSERT_EQ(boot_fleet_board_relayed_count(), relayed + 1);
        /* A fleet post is never put on the public inventory path. */
        zcl_fleet_role_checker_install(&g_rep_checker);
        ASSERT(rpb_post(NULL, 31, FLEET_BOARD_SCOPE_FLEET, 1, &fleet));
        size_t len = 0;
        ASSERT_EQ(fleet_board_frame_encode_post(&fleet, g_rpb_wire,
                                                sizeof g_rpb_wire, &len),
                  FLEET_BOARD_OK);
        ASSERT(rpb_deliver(&g_rpb, 0, 1, g_rpb_wire, len));
        ASSERT_EQ(g_rpb_len, (size_t)0);
        ASSERT_EQ(g_rpb.inv[0][2], 1u);
        ASSERT_EQ(boot_fleet_board_relayed_count(), relayed + 1);
        PASS();
    } _test_next:;
    zcl_fleet_role_checker_install_permissive_for_testing();
    rpb_close(&g_rpb);
    return failures;
}

static int test_rep_public_relay_cycle(void)
{
    int failures = 0;
    struct fleet_board_post p;
    bool opened = rpb_open(&g_rpb, true);
    TEST("fleet board relay: in a cycle of three each node names a post to "
         "each neighbour at most once, and a replay names it to nobody") {
        ASSERT(opened);
        uint64_t relayed = boot_fleet_board_relayed_count();
        ASSERT(rpb_post(&g_rpb.db[0], 32, FLEET_BOARD_SCOPE_PUBLIC, 0, &p));
        ASSERT(rpb_announce(&g_rpb, 0, p.id));
        ASSERT(rpb_run(&g_rpb, 32));
        for (unsigned i = 0; i < RPB_NODES; i++) {
            ASSERT(db_fleet_board_have(&g_rpb.db[i], p.id));
            for (unsigned j = 0; j < RPB_NODES; j++)
                ASSERT(g_rpb.inv[i][j] <= 1u);
        }
        /* Nobody names it back to the origin it came from. */
        ASSERT_EQ(g_rpb.inv[1][0] + g_rpb.inv[2][0], 0u);
        ASSERT_EQ(boot_fleet_board_relayed_count(), relayed + 2);
        /* The same post and the same id again: held, so silence. */
        size_t len = 0;
        ASSERT_EQ(fleet_board_frame_encode_post(&p, g_rpb_wire,
                                                sizeof g_rpb_wire, &len),
                  FLEET_BOARD_OK);
        unsigned seen = g_rpb.delivered;
        ASSERT(rpb_deliver(&g_rpb, 1, 2, g_rpb_wire, len));
        ASSERT(rpb_announce(&g_rpb, 2, p.id));
        ASSERT(rpb_run(&g_rpb, 8));
        ASSERT_EQ(g_rpb.delivered, seen + 3);
        ASSERT_EQ(boot_fleet_board_relayed_count(), relayed + 2);
        PASS();
    } _test_next:;
    rpb_close(&g_rpb);
    return failures;
}

static int test_rep_public_relay_flood_bound(void)
{
    int failures = 0;
    bool opened = rpb_open(&g_rpb, false);
    TEST("fleet board relay: a peer posting many valid posts causes at most "
         "its frame budget of relays per window") {
        ASSERT(opened);
        boot_fleet_board_shutdown();
        boot_fleet_board_wire(&g_rpb.svc[0]);
        /* Four authors, so the public per-author quota is not what stops it. */
        const int sent = FLEET_BOARD_PEER_FRAMES_PER_WINDOW + 16;
        for (int i = 0; i < sent; i++) {
            struct fleet_board_post p;
            size_t len = 0;
            ASSERT(rpb_post(NULL, (uint8_t)(40 + i % 4),
                            FLEET_BOARD_SCOPE_PUBLIC, i, &p));
            ASSERT_EQ(fleet_board_frame_encode_post(&p, g_rpb_wire,
                                                    sizeof g_rpb_wire, &len),
                      FLEET_BOARD_OK);
            ASSERT(boot_fleet_board_frame(&g_rpb.mp[0], g_rpb.link[0][1],
                                          g_rpb_wire, len, NULL));
        }
        unsigned to_c = 0, to_b = 0;
        bool more = true;
        while (more)
            to_c += rpb_take(g_rpb.link[0][2], g_rpb.q[0][2], g_rpb_wire,
                             sizeof g_rpb_wire, &more) > 0;
        more = true;
        while (more)
            to_b += rpb_take(g_rpb.link[0][1], g_rpb.q[0][1], g_rpb_wire,
                             sizeof g_rpb_wire, &more) > 0;
        ASSERT_EQ(to_c, (unsigned)FLEET_BOARD_PEER_FRAMES_PER_WINDOW);
        ASSERT_EQ(to_b, 0u);
        PASS();
    } _test_next:;
    rpb_close(&g_rpb);
    return failures;
}

/* ── push-first, fleet scope: the fan-out ───────────────────────────────
 * The two-node loopback plus a third session: the box that opens streams
 * (the terminal peer's Noise key, store `b`) signs as RFO_PUSHER; the box
 * answering on the responder's key (store `a`) is RFO_ADDRESSEE; the status
 * peer's session, reached through a third node, is RFO_THIRD. A post with
 * no ref and no hint is offered to every connected peer the pull would
 * serve, and the third is made ineligible one check at a time. */

#define RFO_PUSHER 7
#define RFO_THIRD 8
#define RFO_ADDRESSEE 9

enum rfo_third { RFO_ELIGIBLE, RFO_UNPAIRED, RFO_STALE, RFO_NO_ROLE };

struct rfo {
    struct fbw w;
    struct vcs_zcode_dht_delegation pusher, addressee, third;
    struct mesh_term_peer addr_peer;
    struct p2p_node *third_node;
    struct send_segment *third_q;
    struct p2p_node *nodes[3];
    struct boot_fleet_board_fleet_counts before;
};

static struct rfo g_rfo;
static uint8_t g_rfo_deny_key[32];
static bool g_rfo_deny;

static bool rfo_role_check(const uint8_t key[32], const char *leaf,
                           const char *kind, char *why, size_t why_cap,
                           void *ctx)
{
    if (g_rfo_deny && strcmp(leaf, FLEET_BOARD_FLEET_READ_LEAF) == 0 &&
        memcmp(key, g_rfo_deny_key, 32) == 0) {
        if (why && why_cap)
            (void)snprintf(why, why_cap, "role_refused: test denies %s", leaf);
        return false;
    }
    return fbw_role_check(key, leaf, kind, why, why_cap, ctx);
}

static struct zcl_fleet_role_checker g_rfo_checker = {
    .allow = rfo_role_check, .name = "fleet-board-fanout-test" };

/* `who`'s board key on `noise`, under the master the fixture anchors with
 * `master_fill`, valid over [1000, until]. */
static bool rfo_delegation(const struct mesh_term_fixture *f, uint8_t who,
                           const uint8_t noise[32], uint8_t master_fill,
                           uint64_t until,
                           struct vcs_zcode_dht_delegation *out)
{
    uint8_t seed[32], pk[32], beacon[32], master_seed[32];
    fb_test_identity(who, seed, pk);
    memset(beacon, 0x22, sizeof beacon);
    memset(master_seed, master_fill, sizeof master_seed);
    return vcs_zcode_dht_delegation_sign(out, f->genesis, pk, noise,
                                         ZCL_FINALITY_DEPTH, beacon, 1000,
                                         until, 7, master_seed) ==
           VCS_ZCODE_DHT_DELEGATION_OK;
}

static bool rfo_identity_active(struct node_db *ndb, const uint8_t master[32])
{
    struct zid_identity identity = {0};
    memcpy(identity.master_pubkey, master, 32);
    memset(identity.anchor_txid, 0x77, 32);
    (void)snprintf(identity.status, sizeof identity.status, "%s",
                   ZID_IDENTITY_STATUS_ACTIVE);
    (void)snprintf(identity.source, sizeof identity.source, "%s",
                   ZID_IDENTITY_SOURCE_ZID_OVERLAY);
    return db_zid_identity_save(ndb, &identity);
}

/* The status peer's session, connected through a third node. */
static bool rfo_third_node(struct rfo *o)
{
    struct net_address addr;
    memset(&addr, 0, sizeof addr);
    addr.svc.port = 18036;
    addr.svc.addr.has_torv3 = true;
    memset(addr.svc.addr.torv3, 0x41, sizeof addr.svc.addr.torv3);
    o->third_node = p2p_node_create(&o->w.nm, ZCL_INVALID_SOCKET, &addr,
                                    "board-third", false);
    if (!o->third_node)
        return false;
    o->third_node->transport = o->w.f.res_status;
    o->third_node->state = PEER_HANDSHAKE_COMPLETE;
    o->third_q = mesh_loop_sentinel(o->third_node);
    o->nodes[0] = o->w.asker;
    o->nodes[1] = o->w.answerer;
    o->nodes[2] = o->third_node;
    o->w.nm.nodes = o->nodes;
    o->w.nm.num_nodes = 3;
    return o->third_q != NULL;
}

static bool rfo_pair(struct rfo *o, struct mesh_term_peer *peer)
{
    return mesh_term_pair_row(&o->w.f, peer, MESH_PAIRING_CAP_STATUS_READ,
                              FBW_PAIRED_AT, FBW_PAIRING_EXPIRES);
}

static bool rfo_pairings(struct rfo *o, enum rfo_third mode)
{
    struct mesh_term_fixture *f = &o->w.f;
    uint64_t until = mode == RFO_STALE ? 2000u : 4000u; /* FBW_NOW is 2500 */
    if (!rfo_delegation(f, RFO_PUSHER, f->term_peer.noise_pub, 0x61, 4000u,
                        &o->pusher) ||
        !rfo_delegation(f, RFO_ADDRESSEE, f->resp_noise_pub, 0x88, 4000u,
                        &o->addressee) ||
        !rfo_delegation(f, RFO_THIRD, f->status_peer.noise_pub, 0x60, until,
                        &o->third) ||
        !rfo_identity_active(&f->ndb, o->addressee.doc.master_pubkey))
        return false;
    f->term_peer.delegation = o->pusher;
    o->addr_peer.delegation = o->addressee;
    f->status_peer.delegation = o->third;
    return rfo_pair(o, &f->term_peer) && rfo_pair(o, &o->addr_peer) &&
           (mode == RFO_UNPAIRED || rfo_pair(o, &f->status_peer));
}

static bool rfo_open(struct rfo *o, enum rfo_third mode)
{
    memset(o, 0, sizeof *o);
    g_rfo_deny = false;
    zcl_fleet_role_checker_install(&g_rfo_checker);
    if (!fbw_open(&o->w) || !rfo_pairings(o, mode) || !rfo_third_node(o))
        return false;
    uint8_t seed[32];
    fb_test_identity(RFO_THIRD, seed, g_rfo_deny_key);
    g_rfo_deny = mode == RFO_NO_ROLE;
    boot_fleet_board_fleet_test_bind(&o->w.a);
    boot_fleet_board_fleet_test_bind_authority(&o->pusher, o->w.f.genesis,
                                               FBW_NOW);
    boot_fleet_board_fleet_test_bind_second_peer(&o->addressee);
    boot_fleet_board_fleet_test_bind_third_peer(&o->third);
    boot_fleet_board_fleet_test_pre_push_dispatch(false);
    boot_fleet_board_fleet_counts(&o->before);
    return true;
}

static void rfo_close(struct rfo *o)
{
    mesh_stream_test_reset();
    if (o->third_node) {
        o->w.nm.nodes = o->w.nodes;
        o->w.nm.num_nodes = 2;
        mesh_loop_free_queue(o->third_node, o->third_q);
        p2p_node_free(o->third_node);
        free(o->third_q);
        o->third_node = NULL;
    }
    boot_fleet_board_fleet_test_pre_push_dispatch(false);
    g_rfo_deny = false;
    fbw_close(&o->w);
    zcl_fleet_role_checker_install_permissive_for_testing();
}

/* A FLEET note by the pushing box, no ref, offered as the local post path
 * offers it. */
static bool rfo_post_offered(struct rfo *o, const char *text,
                             struct fleet_board_post *out)
{
    uint8_t seed[32], pk[32];
    fb_test_identity(RFO_PUSHER, seed, pk);
    return fbw_post(&o->w.b, RFO_PUSHER, FLEET_BOARD_SCOPE_FLEET, text, 2001,
                    3600, 2100, out) &&
           boot_fleet_board_fleet_push_enqueue_all(out, pk, NULL) ==
               FLEET_BOARD_PUSH_HINT_NONE;
}

static bool rfo_has(const uint8_t *frame, size_t len, const uint8_t id[32])
{
    for (size_t i = 0; i + 32 <= len; i++)
        if (memcmp(frame + i, id, 32) == 0)
            return true;
    return false;
}

/* Frames the third node carried to the status peer, and how many held `id`
 * (each read, so the queue is empty after). */
static size_t rfo_third_frames(struct rfo *o, const uint8_t id[32],
                               size_t *carrying)
{
    size_t frames = 0;
    *carrying = 0;
    for (bool more = true; more;) {
        size_t n = mesh_loop_take(o->third_node, o->third_q,
                                  o->w.f.status_peer.ini, g_rpb_wire,
                                  sizeof g_rpb_wire, &more);
        if (!n)
            continue;
        frames++;
        *carrying += rfo_has(g_rpb_wire, n, id);
    }
    return frames;
}

static struct boot_fleet_board_fleet_counts rfo_counts(void)
{
    struct boot_fleet_board_fleet_counts c;
    boot_fleet_board_fleet_counts(&c);
    return c;
}

/* The addressee's half: the OPEN carried, committed into `a`, the receipt
 * carried back. The posts stored. */
static size_t rfo_addressee_commit(struct rfo *o)
{
    struct fbw *w = &o->w;
    if (mesh_loop_pump(w->asker, w->ask_q, w->f.res_term, &w->mp,
                       w->answerer) != 1)
        return SIZE_MAX;
    size_t stored = boot_fleet_board_fleet_test_push_commit(&w->a);
    (void)mesh_loop_pump(w->answerer, w->answer_q, w->f.term_peer.ini, &w->mp,
                         w->asker);
    return stored;
}

/* The addressee pulls what the pushing box holds: the repair path. */
static size_t rfo_pull_into_addressee(struct rfo *o)
{
    size_t frames = 0;
    boot_fleet_board_fleet_test_bind(&o->w.b);
    return fbw_pull(&o->w, o->w.box_a, &o->w.a, &frames);
}

static int test_rep_fanout_eligible(void)
{
    int failures = 0;
    struct fleet_board_post p;
    size_t carrying = 0;
    bool opened = rfo_open(&g_rfo, RFO_ELIGIBLE);
    TEST("fleet board fan-out: a new fleet post with no addressee is pushed "
         "once to each connected peer a pull would serve, not to its author") {
        ASSERT(opened);
        ASSERT(rfo_post_offered(&g_rfo, "fanned out", &p));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&g_rfo.w.svc,
                                                        &g_rfo.w.b),
                  (size_t)2);
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_opened, g_rfo.before.push_opened + 2);
        ASSERT_EQ(c.push_fanout, g_rfo.before.push_fanout + 2);
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_REFUSALS; i++)
            ASSERT_EQ(c.push_fanout_refused[i],
                      g_rfo.before.push_fanout_refused[i]);
        ASSERT_EQ(rfo_third_frames(&g_rfo, p.id, &carrying), (size_t)1);
        ASSERT_EQ(carrying, (size_t)1);
        /* The answering box stores it from the push, with no pull. */
        ASSERT_EQ(rfo_addressee_commit(&g_rfo), (size_t)1);
        ASSERT(db_fleet_board_have(&g_rfo.w.a, p.id));
        /* Offered once: the next round has nothing to send. */
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(
                      &g_rfo.w.svc, &g_rfo.w.b, FBW_NOW + 1),
                  (size_t)0);
        PASS();
    } _test_next:;
    rfo_close(&g_rfo);
    return failures;
}

/* The third peer is connected but fails `mode`'s check: one push, to the
 * answering box only; nothing on the third's wire; the refusal counted. */
static int rfo_ineligible_case(enum rfo_third mode, const char *name,
                               int refusal)
{
    int failures = 0;
    struct fleet_board_post p;
    size_t carrying = 0;
    bool opened = rfo_open(&g_rfo, mode);
    TEST(name) {
        ASSERT(opened);
        ASSERT(rfo_post_offered(&g_rfo, "not for the third box", &p));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&g_rfo.w.svc,
                                                        &g_rfo.w.b),
                  (size_t)1);
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_opened, g_rfo.before.push_opened + 1);
        ASSERT_EQ(c.push_fanout, g_rfo.before.push_fanout + 1);
        for (int i = 0; i < (int)FLEET_BOARD_PUSH_REFUSALS; i++)
            ASSERT_EQ(c.push_fanout_refused[i],
                      g_rfo.before.push_fanout_refused[i] + (i == refusal));
        ASSERT_EQ(rfo_third_frames(&g_rfo, p.id, &carrying), (size_t)0);
        ASSERT_EQ(rfo_addressee_commit(&g_rfo), (size_t)1);
        ASSERT(db_fleet_board_have(&g_rfo.w.a, p.id));
        PASS();
    } _test_next:;
    rfo_close(&g_rfo);
    return failures;
}

static int test_rep_fanout_ineligible(void)
{
    /* No pairing row: never a candidate, so nothing is judged or counted. */
    return rfo_ineligible_case(RFO_UNPAIRED,
                               "fleet board fan-out: a connected peer with "
                               "no pairing is not pushed to", -1) +
           rfo_ineligible_case(RFO_STALE,
                               "fleet board fan-out: a connected peer whose "
                               "delegation is not current is not pushed to",
                               (int)FLEET_BOARD_PUSH_REFUSAL_DELEGATION) +
           rfo_ineligible_case(RFO_NO_ROLE,
                               "fleet board fan-out: a connected peer "
                               "without the read role is not pushed to",
                               (int)FLEET_BOARD_PUSH_REFUSAL_ROLE);
}

static int test_rep_fanout_pull_repairs(void)
{
    int failures = 0;
    struct fleet_board_post lost, refused;
    size_t carrying = 0;
    bool opened = rfo_open(&g_rfo, RFO_ELIGIBLE);
    TEST("fleet board fan-out: a push dropped on the wire, or refused by a "
         "node from before the push, is recorded and the pull delivers") {
        ASSERT(opened);
        /* Dropped: both OPENs lost in flight. */
        ASSERT(rfo_post_offered(&g_rfo, "lost in flight", &lost));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&g_rfo.w.svc,
                                                        &g_rfo.w.b),
                  (size_t)2);
        mesh_loop_discard(g_rfo.w.asker, g_rfo.w.ask_q, g_rfo.w.f.res_term);
        ASSERT_EQ(rfo_third_frames(&g_rfo, lost.id, &carrying), (size_t)1);
        ASSERT(!db_fleet_board_have(&g_rfo.w.a, lost.id));
        /* Refused: the answering box treats the push as a malformed pull. */
        mesh_stream_test_reset();
        boot_fleet_board_fleet_test_pre_push_dispatch(true);
        ASSERT(rfo_post_offered(&g_rfo, "refused by an older node", &refused));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(
                      &g_rfo.w.svc, &g_rfo.w.b, FBW_NOW + 1),
                  (size_t)2);
        ASSERT_EQ(rfo_addressee_commit(&g_rfo), (size_t)0);
        boot_fleet_board_fleet_test_pre_push_dispatch(false);
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_skipped[FLEET_BOARD_PUSH_SKIP_UNSUPPORTED],
                  g_rfo.before.push_skipped[FLEET_BOARD_PUSH_SKIP_UNSUPPORTED] +
                      1);
        ASSERT(!db_fleet_board_have(&g_rfo.w.a, refused.id));
        /* The 15 s pull is the repair: both arrive. */
        ASSERT_EQ(rfo_pull_into_addressee(&g_rfo), (size_t)2);
        ASSERT(db_fleet_board_have(&g_rfo.w.a, lost.id));
        ASSERT(db_fleet_board_have(&g_rfo.w.a, refused.id));
        PASS();
    } _test_next:;
    rfo_close(&g_rfo);
    return failures;
}

static int test_rep_fanout_held_counted(void)
{
    int failures = 0;
    struct fleet_board_post first, second;
    size_t carrying = 0;
    bool opened = rfo_open(&g_rfo, RFO_ELIGIBLE);
    TEST("fleet board fan-out: a post held behind an open push is counted "
         "fanned out when it rides after the wait") {
        ASSERT(opened);
        ASSERT(rfo_post_offered(&g_rfo, "first", &first));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&g_rfo.w.svc,
                                                        &g_rfo.w.b),
                  (size_t)2);
        /* Both pushes are open: the second post waits for each peer. */
        ASSERT(rfo_post_offered(&g_rfo, "second", &second));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(
                      &g_rfo.w.svc, &g_rfo.w.b, FBW_NOW + 1),
                  (size_t)0);
        ASSERT_EQ(rfo_counts().push_fanout, g_rfo.before.push_fanout + 2);
        /* The answering box's receipt ends its push; the held post rides. */
        ASSERT_EQ(rfo_addressee_commit(&g_rfo), (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(
                      &g_rfo.w.svc, &g_rfo.w.b, FBW_NOW + 2),
                  (size_t)1);
        ASSERT_EQ(rfo_counts().push_fanout, g_rfo.before.push_fanout + 3);
        ASSERT_EQ(rfo_addressee_commit(&g_rfo), (size_t)1);
        ASSERT(db_fleet_board_have(&g_rfo.w.a, second.id));
        /* The third box's push is still open: nothing more reached it. */
        ASSERT_EQ(rfo_third_frames(&g_rfo, second.id, &carrying), (size_t)1);
        ASSERT_EQ(carrying, (size_t)0);
        PASS();
    } _test_next:;
    rfo_close(&g_rfo);
    return failures;
}

/* ── push-first, fleet scope: what it costs and saves ───────────────────
 * Twenty fleet notes by the pushing box (A), each carried on its own into
 * the answering box (B): by the policy before the fan-out (no addressee, so
 * B's pull carries it) and by the fan-out push. Then B's pull of A (the
 * repair path, which still runs after a push; its cursor knows nothing of
 * the push, so it carries the post again) and a third box C's pull of
 * B (B -> A -> C in the relay's terms: the pushing box's post reaching a box
 * it is not paired with). Bytes are the sealed bytes both ways on the wire
 * (mesh_loop_wire_bytes), Noise and message framing included. Time is this
 * process's work from the store to the post being visible at B; the wait for
 * the lane's next tick (FLEET_BOARD_FLEET_TICK_US) or next pull
 * (FLEET_BOARD_FLEET_PULL_INTERVAL_S) is the schedule's, not measured here.
 * One line per policy is printed. */

#define RFM_POSTS 20

struct rfm {
    int64_t us[RFM_POSTS];
    uint64_t first;  /* A -> B: the push and its receipt, or B's pull */
    uint64_t repair; /* B's pull of A after a push */
    uint64_t relay;  /* C's pull of B */
    struct node_db c;
};

/* What a finished pull still has queued (the asker's credit back for the
 * answer), carried, so it counts to that pull. */
static void rfm_drain(struct rfo *o)
{
    struct fbw *w = &o->w;
    mesh_loop_discard(w->asker, w->ask_q, w->f.res_term);
    mesh_loop_discard(w->answerer, w->answer_q, w->f.term_peer.ini);
}

/* B's pull of A: the posts it stored. */
static size_t rfm_pull_b(struct rfo *o)
{
    size_t stored = rfo_pull_into_addressee(o);
    rfm_drain(o);
    return stored;
}

/* Note `i` by A, carried into B by the push or by the pull. */
static bool rfm_carry(struct rfo *o, bool push, int i,
                      const struct fleet_board_post *p, const uint8_t pk[32])
{
    if (!push)
        return boot_fleet_board_fleet_push_enqueue_to(p, pk, NULL) ==
                   FLEET_BOARD_PUSH_HINT_NONE &&
               rfm_pull_b(o) == 1;
    return boot_fleet_board_fleet_push_enqueue_all(p, pk, NULL) ==
               FLEET_BOARD_PUSH_HINT_NONE &&
           boot_fleet_board_fleet_test_push_send_at(&o->w.svc, &o->w.b,
                                                    FBW_NOW + 2 * i) == 1 &&
           rfo_addressee_commit(o) == 1;
}

static bool rfm_one(struct rfo *o, struct rfm *m, bool push, int i)
{
    struct fleet_board_post p;
    uint8_t seed[32], pk[32];
    char text[32];
    size_t frames = 0;
    (void)snprintf(text, sizeof text, "measured %d", i);
    fb_test_identity(RFO_PUSHER, seed, pk);
    if (!fbw_post(&o->w.b, RFO_PUSHER, FLEET_BOARD_SCOPE_FLEET, text, 2001 + i,
                  3600, 2100 + i, &p))
        return false;
    uint64_t b0 = mesh_loop_wire_bytes();
    int64_t t0 = platform_time_monotonic_us();
    bool ok = rfm_carry(o, push, i, &p, pk) && db_fleet_board_have(&o->w.a, p.id);
    m->us[i] = platform_time_monotonic_us() - t0;
    uint64_t b1 = mesh_loop_wire_bytes();
    m->first += b1 - b0;
    if (push) /* the pull still runs; the post is already held */
        ok = ok && rfm_pull_b(o) == 0;
    uint64_t b2 = mesh_loop_wire_bytes();
    m->repair += b2 - b1;
    boot_fleet_board_fleet_test_bind(&o->w.a);
    ok = ok && fbw_pull(&o->w, o->w.box_b, &m->c, &frames) == 1;
    rfm_drain(o);
    m->relay += mesh_loop_wire_bytes() - b2;
    return ok;
}

static int rfm_cmp(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static bool rfm_run(struct rfm *m, bool push)
{
    memset(m, 0, sizeof *m);
    bool ok = rfo_open(&g_rfo, RFO_UNPAIRED) && node_db_open(&m->c, ":memory:");
    for (int i = 0; ok && i < RFM_POSTS; i++)
        ok = rfm_one(&g_rfo, m, push, i);
    rfo_close(&g_rfo);
    if (m->c.open)
        node_db_close(&m->c);
    qsort(m->us, RFM_POSTS, sizeof m->us[0], rfm_cmp);
    printf("    fleet %s: A->B in-process p50 %lld us p95 %lld us max %lld us; "
           "bytes/post A->B %llu, repair pull %llu, B->C pull %llu\n",
           push ? "fan-out push" : "pull only (before)",
           (long long)m->us[RFM_POSTS / 2], (long long)m->us[RFM_POSTS - 2],
           (long long)m->us[RFM_POSTS - 1],
           (unsigned long long)(m->first / RFM_POSTS),
           (unsigned long long)(m->repair / RFM_POSTS),
           (unsigned long long)(m->relay / RFM_POSTS));
    return ok;
}

static int test_rep_fanout_measure(void)
{
    int failures = 0;
    static struct rfm before, after;
    TEST("fleet board fan-out: twenty fleet notes each reach the paired box "
         "by the push alone in fewer wire bytes than the pull that carried "
         "it, the pull after it stores nothing new, and the relay pull is "
         "the same bytes either way") {
        ASSERT(rfm_run(&before, false));
        ASSERT(rfm_run(&after, true));
        ASSERT(after.first < before.first);
        ASSERT_EQ(after.relay, before.relay);
        PASS();
    } _test_next:;
    return failures;
}

/* Exercise the duplicate result directly and through the production fan-out
 * walk. A cached eligible judgment isolates batching from session discovery.
 * Caller-owned storage avoids allocation and needs no failure cleanup. */
static int test_rep_push_duplicate_batch(void)
{
    int failures = 0;
    static struct push_round round;
    static struct push_peer peer;
    static struct db_fleet_board_post row;
    static uint8_t frame[FLEET_BOARD_PUSH_MAX];
    static uint8_t saved[FLEET_BOARD_PUSH_MAX];
    struct push_queued queued = {0};
    struct boot_fleet_board_fleet_counts before, after;
    uint8_t seed[32], pk[32];
    unsigned records = 0;

    memset(&round, 0, sizeof round);
    memset(&peer, 0, sizeof peer);
    memset(&row, 0, sizeof row);
    round.row = &row;
    round.peers = &peer;
    round.n_peers = 1;
    peer.lead = &peer;
    peer.fan_ready = PUSH_OK;
    peer.fan_to[0] = 1; /* differs from queued.host */
    peer.frame = frame;
    peer.len = FLEET_BOARD_PUSH_HEAD;
    board_push_begin(frame);

    TEST("fleet board push: duplicate batching keeps one copy without skips") {
        fb_test_identity(7, seed, pk);
        fb_test_compose(&row.post, FLEET_BOARD_KIND_NOTE, "s91",
                        "duplicate batch", 2001, 3600);
        fb_test_scope(&row.post, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&row.post, seed, pk), FLEET_BOARD_OK);
        memcpy(queued.id, row.post.id, sizeof queued.id);
        boot_fleet_board_fleet_counts(&before);

        ASSERT_EQ(board_push_batch_add(&round, &peer, &queued), PUSH_OK);
        size_t len = peer.len;
        memcpy(saved, frame, len);
        ASSERT_EQ(board_push_batch_add(&round, &peer, &queued), PUSH_UNASKED);

        board_push_fanout(&round, &queued, NULL, NULL);
        boot_fleet_board_fleet_counts(&after);

        ASSERT_EQ(peer.n, 1);
        ASSERT_EQ(peer.len, len);
        ASSERT_EQ(memcmp(frame, saved, len), 0);
        ASSERT(board_push_valid(frame, peer.len, &records));
        ASSERT_EQ(records, 1u);
        ASSERT_EQ(round.n_held, (size_t)0);
        ASSERT_EQ(after.push_fanout, before.push_fanout);
        ASSERT_EQ(memcmp(after.push_skipped, before.push_skipped,
                         sizeof before.push_skipped), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_rep_push_skip_bounds(void)
{
    int failures = 0;
    static const int invalid[] = {
        -1, PUSH_OK, PUSH_HOLD, PUSH_UNASKED, INT_MAX
    };
    struct boot_fleet_board_fleet_counts before, after;

    TEST("fleet board push: invalid skip reasons leave counters unchanged") {
        boot_fleet_board_fleet_counts(&before);
        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
            board_push_skip((enum fleet_board_push_skip)invalid[i], 1);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(memcmp(after.push_skipped, before.push_skipped,
                         sizeof before.push_skipped), 0);

        /* Positive controls retain both valid boundaries. */
        board_push_skip(FLEET_BOARD_PUSH_SKIP_NOT_OWN, 1);
        board_push_skip(FLEET_BOARD_PUSH_SKIP_EXPIRED, 1);
        before.push_skipped[FLEET_BOARD_PUSH_SKIP_NOT_OWN]++;
        before.push_skipped[FLEET_BOARD_PUSH_SKIP_EXPIRED]++;
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(memcmp(after.push_skipped, before.push_skipped,
                         sizeof before.push_skipped), 0);
        PASS();
    } _test_next:;
    return failures;
}

enum rep_path { REP_DIRECT, REP_INBOUND, REP_INBOUND_PENDING, REP_TOR, REP_EXHAUSTED,
    REP_WRONG, REP_PLAIN, REP_AMBIGUOUS, REP_DISABLED };

static bool rep_direct(enum rep_path mode)
{
    return mode == REP_DIRECT || mode == REP_INBOUND || mode == REP_INBOUND_PENDING;
}

static bool rep_can_open(enum rep_path mode)
{
    return rep_direct(mode) || mode == REP_TOR || mode == REP_EXHAUSTED;
}

struct rep_paths {
    struct fbc_wake_alt alt;
    struct p2p_node *nodes[5];
    struct net_address endpoint;
};

static bool rep_route_setup(struct rfo *o, struct rep_paths *p, enum rep_path mode)
{
    bool missing = mode == REP_TOR || mode == REP_DISABLED || mode == REP_INBOUND;
    boot_mesh_route_test_lookup(o->addressee.doc.master_pubkey,
                                missing ? NULL : &p->endpoint, mode == REP_AMBIGUOUS);
    if (mode != REP_EXHAUSTED) return true;
    uint8_t attempts = 0;
    uint64_t ms = (uint64_t)platform_time_monotonic_ms();
    struct db_mesh_pairing rows[FLEET_BOARD_FLEET_PEERS_MAX];
    int n = db_mesh_pairing_list(&o->w.f.ndb, rows, FLEET_BOARD_FLEET_PEERS_MAX);
    const struct db_mesh_pairing *row = NULL;
    for (int i = 0; i < n; i++)
        if (!memcmp(rows[i].peer_master_pubkey, o->addressee.doc.master_pubkey, 32))
            row = &rows[i];
    if (!row) return false;
    (void)boot_mesh_route_test_step(row->pairing_id, &p->endpoint,
        BOOT_MESH_ROUTE_OBS_NONE, false, ms, o->w.svc.connman, &attempts);
    return boot_mesh_route_test_step(row->pairing_id, &p->endpoint,
        BOOT_MESH_ROUTE_OBS_NONE, false, ms + BOOT_MESH_ROUTE_LIFETIME_MS,
        o->w.svc.connman, &attempts) == BOOT_MESH_ROUTE_EXHAUSTED;
}

static bool rep_paths_open(struct rfo *o, struct rep_paths *p, enum rep_path mode)
{
    struct fbw *w = &o->w;
    if (!fbc_wake_alt_open(w, &p->alt)) return false;
    const uint8_t ip[4] = {127, 0, 0, 13};
    net_address_init(&p->endpoint);
    net_addr_set_ipv4(&p->endpoint.svc.addr, ip);
    p->endpoint.svc.port = 18039;
    p->alt.asker->inbound = false;
    p->alt.answerer->inbound = true;
    p->alt.asker->addr = p->endpoint;
    if (mode == REP_INBOUND || mode == REP_INBOUND_PENDING) {
        p->alt.asker->inbound = true;
        p->alt.answerer->inbound = false;
    }
    if (mode == REP_TOR || mode == REP_EXHAUSTED || mode == REP_DISABLED)
        p->alt.asker->disconnect = true;
    p->nodes[0] = w->asker;
    p->nodes[1] = p->alt.asker;
    p->nodes[2] = w->answerer;
    p->nodes[3] = p->alt.answerer;
    p->nodes[4] = o->third_node;
    w->nm.nodes = p->nodes;
    w->nm.num_nodes = 5;
    if (mode == REP_WRONG) {
        p->alt.asker->addr.svc.port++;
        o->third_node->addr = p->endpoint;
    }
    if (mode == REP_PLAIN) p->alt.asker->transport = NULL;
    static const struct app_context disabled = {.no_tor = true};
    if (mode == REP_DISABLED) w->svc.app_ctx = &disabled;
    return rep_route_setup(o, p, mode);
}

static bool rep_paths_quiet(const struct rfo *o, const struct rep_paths *p)
{
    return !o->w.ask_q->next && !o->w.answer_q->next && !p->alt.ask_q->next &&
           !p->alt.answer_q->next && !o->third_q->next;
}

static bool rep_json_stats(const struct json_value *row, enum rep_path mode, int64_t ms)
{
    const struct json_value *rtt = json_get(row, "last_rtt_ms");
    const char *transport = json_get_str(json_get(row, "transport"));
    if (!rtt || !transport) return false;
    if (ms < 0 ? !json_is_null(rtt) : rtt->type != JSON_INT || json_get_int(rtt) != ms)
        return false;
    bool direct = rep_direct(mode);
    return strcmp(transport, direct ? "direct_tcp" : "tor") == 0 &&
           json_get_int(json_get(row, "direct_pushes")) == direct &&
           json_get_int(json_get(row, "tor_pushes")) == !direct;
}

static bool rep_status_matches(enum rep_path mode, int64_t ms)
{
    struct json_value result;
    json_init(&result);
    json_set_object(&result);
    bool ok = fb_render_carriage(&result);
    const struct json_value *rows = json_get(json_get(&result, "carriage"), "peers");
    ok = ok && rows && rows->num_children == 1 && rep_json_stats(&rows->children[0], mode, ms);
    json_free(&result);
    return ok;
}

static bool rep_delivery_matches(struct node_db *db, const uint8_t id[32], enum rep_path mode)
{
    char hex[65];
    zcl_hex_encode(id, 32, hex);
    struct json_value in, out;
    json_init(&in);
    json_init(&out);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "id", hex);
    if (ok) fb_op_delivery(db, &in, &out);
    const struct json_value *rows = json_get(&out, "peers");
    ok = ok && rows && rows->num_children == 1 && rep_json_stats(&rows->children[0], mode, 7);
    json_free(&out);
    json_free(&in);
    return ok;
}

static bool rep_receipt_replay(struct fbw *w, const struct fbc_wake_alt *link)
{
    uint8_t frame[MESH_LOOP_WIRE_MAX];
    bool more = false;
    size_t n = mesh_loop_take(link->answerer, link->answer_q, link->ini,
                              frame, sizeof frame, &more);
    uint8_t kind = 0;
    if (!more || !mesh_stream_test_read_header(frame, n, &kind, NULL) ||
        kind != MESH_STREAM_KIND_CLOSE) return false;
    if (!mesh_stream_frame(&w->mp, link->asker, frame, n, NULL)) return false;
    board_push_test_clock_us(1033000);
    return mesh_stream_frame(&w->mp, link->asker, frame, n, NULL);
}

static bool rep_push_receipt(struct rfo *o, const struct fbc_wake_alt *link,
                             enum rep_path mode, const uint8_t id[32])
{
    struct fbw *w = &o->w;
    if (!rep_status_matches(mode, -1)) return false;
    if (mesh_loop_pump(link->asker, link->ask_q, link->res, &w->mp, link->answerer) != 1)
        return false;
    if (boot_fleet_board_fleet_test_push_commit(&w->a) != 2) return false;
    board_push_test_clock_us(1007000);
    if (!rep_receipt_replay(w, link)) return false;
    return board_delivery_flush(&w->b) == 2 && rep_delivery_matches(&w->b, id, mode) &&
           rep_status_matches(mode, 7);
}

static bool rep_pull_page(struct rfo *o, const struct fbc_wake_alt *link)
{
    struct fbw *w = &o->w;
    struct fleet_board_post post;
    if (!fbw_post(&w->a, RFO_ADDRESSEE, FLEET_BOARD_SCOPE_FLEET,
                  "pull this post", 2002, 3600, 2101, &post)) return false;
    boot_fleet_board_fleet_test_pull_paired(FBW_NOW);
    uint8_t frame[MESH_LOOP_WIRE_MAX];
    bool more = false;
    size_t n = mesh_loop_take(link->asker, link->ask_q, link->res, frame, sizeof frame, &more);
    uint8_t kind = 0;
    if (!more || !mesh_stream_test_read_header(frame, n, &kind, NULL) ||
        kind != MESH_STREAM_KIND_OPEN) return false;
    if (!mesh_stream_frame(&w->mp, link->answerer, frame, n, NULL)) return false;
    boot_fleet_board_fleet_test_serve();
    boot_fleet_board_fleet_test_serve();
    if (mesh_loop_pump(link->answerer, link->answer_q, link->ini, &w->mp, link->asker) < 2)
        return false;
    return boot_fleet_board_fleet_test_drain_into(&w->b) == 1 &&
           db_fleet_board_have(&w->b, post.id);
}

static bool rep_unopened(const struct rfo *o)
{
    struct board_carriage_peer peers[FLEET_BOARD_FLEET_PEERS_MAX];
    size_t n = board_carriage_snapshot(peers, FLEET_BOARD_FLEET_PEERS_MAX);
    for (size_t i = 0; i < n; ++i) {
        if (memcmp(peers[i].peer, o->addressee.doc.master_pubkey, 32)) continue;
        return peers[i].stats.transport == BOARD_TRANSPORT_UNKNOWN &&
               peers[i].stats.direct_pushes == 0 && peers[i].stats.tor_pushes == 0 &&
               peers[i].stats.rtt_plus_one == 0;
    }
    return false;
}

static inline bool rep_batch(struct rfo *o, struct fleet_board_post *post)
{
    return rfo_post_offered(o, "first in batch", post) &&
           rfo_post_offered(o, "second in batch", post);
}

static bool rep_check_paths(struct rfo *o, struct rep_paths *p, enum rep_path mode)
{
    struct fbw *w = &o->w;
    struct fleet_board_post post;
    if (!rep_batch(o, &post)) return false;
    size_t pushed = boot_fleet_board_fleet_test_push_send_at(&w->svc, &w->b, FBW_NOW);
    if (!rep_can_open(mode)) {
        boot_fleet_board_fleet_test_pull_paired(FBW_NOW);
        return pushed == 0 && rep_paths_quiet(o, p) && rep_unopened(o);
    }
    struct fbc_wake_alt tor = {.ini = w->f.term_peer.ini, .res = w->f.res_term,
        .asker = w->asker, .answerer = w->answerer, .ask_q = w->ask_q, .answer_q = w->answer_q};
    const struct fbc_wake_alt *link = rep_direct(mode) ? &p->alt : &tor;
    struct send_segment *unused = rep_direct(mode) ? tor.ask_q : p->alt.ask_q;
    if (pushed != 1 || unused->next || !rep_push_receipt(o, link, mode, post.id))
        return false;
    return rep_pull_page(o, link) && !unused->next;
}

static int test_rep_bound_path(enum rep_path mode)
{
    int failures = 0;
    struct rep_paths paths = {0};
    struct rfo *o = &g_rfo;
    bool opened = rfo_open(o, RFO_UNPAIRED);
    board_carriage_test_reset();
    boot_mesh_route_reset();
    board_push_test_clock_us(1000000);
    TEST("fleet board paired push and pull bind the selected route") {
        ASSERT(opened);
        ASSERT(rep_paths_open(o, &paths, mode));
        ASSERT(rep_check_paths(o, &paths, mode));
        PASS();
    } _test_next:;
    boot_mesh_route_test_lookup(NULL, NULL, false);
    boot_mesh_route_reset();
    board_push_test_clock_us(0);
    mesh_stream_test_reset();
    o->w.nm.nodes = o->nodes;
    o->w.nm.num_nodes = 3;
    fbc_wake_alt_close(&paths.alt);
    rfo_close(o);
    return failures;
}

static int test_rep_enqueue_wakes(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board enqueue marks its supervised child due immediately") {
        ASSERT(opened);
        boot_fleet_board_fleet_shutdown();
        boot_fleet_board_fleet_wire(&o->w.svc);
        ASSERT(!boot_fleet_board_test_tick_requested());
        struct fleet_board_post p;
        ASSERT(rfo_post_offered(o, "wake the board child", &p));
        ASSERT(boot_fleet_board_test_tick_requested());
        PASS();
    } _test_next:;
    boot_fleet_board_fleet_shutdown();
    rfo_close(o);
    return failures;
}

/* ── one sending round, at lane time `now` ──────────────────────────── */

static size_t rfo_send_at(struct rfo *o, int64_t now)
{
    return boot_fleet_board_fleet_test_push_send_at(&o->w.svc, &o->w.b, now);
}

/* The carriage table's transport statistics for the peer whose master is
 * `master` (false when the lane never decided about it). */
static bool rep_peer_stats(const uint8_t master[32],
                           struct board_transport_stats *out)
{
    struct board_carriage_peer peers[FLEET_BOARD_FLEET_PEERS_MAX];
    size_t n = board_carriage_snapshot(peers, FLEET_BOARD_FLEET_PEERS_MAX);
    for (size_t i = 0; i < n; i++)
        if (memcmp(peers[i].peer, master, 32) == 0) {
            *out = peers[i].stats;
            return true;
        }
    return false;
}

/* ── the sending round under local faults ──────────────────────────────
 * The fan-out to the answering box and the third box when this box cannot
 * build its sending round: the pairing table cannot be read, or memory runs
 * out under the walk. The queue entry is not answered as if no peer were
 * paired (unresolved, no session): it waits for a later round within
 * FLEET_BOARD_PUSH_WAIT_S of its queueing, as a post held behind an open
 * push does, and then fans out. Past the wait it is counted open_failed
 * once and left to the pull. */

/* A store that cannot be read: every read of the pairing table is denied. */
static int rep_deny_pairing_read(void *ctx, int action, const char *table,
                                 const char *column, const char *db,
                                 const char *trigger)
{
    (void)ctx; (void)column; (void)db; (void)trigger;
    return action == SQLITE_READ && table &&
                   strcmp(table, "mesh_pairings") == 0
               ? SQLITE_DENY
               : SQLITE_OK;
}

enum rep_round_fault {
    REP_FAULT_READ = 0, /* the pairing table cannot be read */
    REP_FAULT_ROWS,     /* the walk's row buffer */
    REP_FAULT_PEERS,    /* the round's peer table */
    REP_FAULT_ROW,      /* the round's post buffer */
    REP_ROUND_FAULTS
};

static const char *const k_rep_fault_label[REP_ROUND_FAULTS] = {
    NULL, "fleet_board_push_pairings", "fleet_board_push_peers",
    "fleet_board_push_row"
};

/* Arm one fault of a sending round: the unreadable table, until it is
 * disarmed, or the next failed allocation carrying its label. */
static bool rep_round_fault_arm(struct rfo *o, enum rep_round_fault fault)
{
    if (fault == REP_FAULT_READ)
        return sqlite3_set_authorizer(o->w.f.ndb.db, rep_deny_pairing_read,
                                      NULL) == SQLITE_OK;
    zcl_alloc_fault_fail_next(k_rep_fault_label[fault]);
    return true;
}

static void rep_round_fault_disarm(struct rfo *o, enum rep_round_fault fault)
{
    if (fault == REP_FAULT_READ)
        (void)sqlite3_set_authorizer(o->w.f.ndb.db, NULL, NULL);
    zcl_alloc_fault_clear();
}

/* Store and offer one post, with the fault lifted for the store's own
 * work and back on for the sending round. */
static bool rfo_post_offered_under(struct rfo *o, enum rep_round_fault fault,
                                   const char *text,
                                   struct fleet_board_post *out)
{
    rep_round_fault_disarm(o, fault);
    return rfo_post_offered(o, text, out) && rep_round_fault_arm(o, fault);
}

/* One fault of the sending round: the post waits, then fans out. */
static int rep_round_fault_case(enum rep_round_fault fault, const char *name)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post p;
    size_t carrying = 0;
    int armed = -1;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST(name) {
        ASSERT(opened);
        ASSERT(rfo_post_offered_under(o, fault, "while the round cannot be "
                                "built", &p));
        armed = (int)fault;
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&o->w.svc, &o->w.b),
                  (size_t)0);
        /* Not answered as if no peer were paired: nothing is counted, and
         * the post is still queued for a later round. */
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        ASSERT(memcmp(c.push_skipped, o->before.push_skipped,
                      sizeof c.push_skipped) == 0);
        ASSERT_EQ(c.push_fanout, o->before.push_fanout);
        ASSERT_EQ(c.push_fanout_no_session, o->before.push_fanout_no_session);
        ASSERT_EQ(rfo_third_frames(o, p.id, &carrying), (size_t)0);
        /* The fault clears: the next round fans the post out to both. */
        rep_round_fault_disarm(o, fault);
        armed = -1;
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + 1), (size_t)2);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, p.id));
        ASSERT_EQ(rfo_third_frames(o, p.id, &carrying), (size_t)1);
        ASSERT_EQ(carrying, (size_t)1);
        PASS();
    } _test_next:;
    if (armed >= 0)
        rep_round_fault_disarm(o, (enum rep_round_fault)armed);
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_push_round_fault_waits(void)
{
    return rep_round_fault_case(REP_FAULT_READ,
                                "fleet board push: a pairing table that "
                                "cannot be read is a round that could not be "
                                "built, not an empty one: the post waits "
                                "and then fans out") +
           rep_round_fault_case(REP_FAULT_ROWS,
                                "fleet board push: a sending round whose "
                                "pairing walk runs out of memory waits for "
                                "a later one instead of pushing to nobody") +
           rep_round_fault_case(REP_FAULT_PEERS,
                                "fleet board push: a sending round that "
                                "cannot build its peer table waits for a "
                                "later one and then fans out") +
           rep_round_fault_case(REP_FAULT_ROW,
                                "fleet board push: a sending round that "
                                "cannot build its post buffer waits for a "
                                "later one and then fans out");
}

static int test_rep_push_round_skips_malformed_pairing(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post post;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: a malformed pairing does not starve healthy peers") {
        ASSERT(opened);
        /* The length constraint admits TEXT here, but the model requires BLOB. */
        ASSERT(node_db_exec(&o->w.f.ndb,
            "INSERT INTO mesh_pairings "
            "(pairing_id,network_genesis,peer_master_pubkey,peer_noise_pubkey,"
            "capability_mask,delegation_sequence,paired_at,expires_at) VALUES "
            "(lower(hex(zeroblob(32))),zeroblob(32),zeroblob(32),"
            "'01234567890123456789012345678901',1,1,1,4000)"));
        ASSERT(rfo_post_offered(o, "past a malformed pairing", &post));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW), (size_t)2);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, post.id));
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_push_round_recovers_at_deadline(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post post;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: a round recovering at the wait deadline drops the deferred offer") {
        ASSERT(opened);
        ASSERT(rfo_post_offered_under(o, REP_FAULT_READ, "expires while waiting", &post));
        size_t sent = rfo_send_at(o, FBW_NOW);
        rep_round_fault_disarm(o, REP_FAULT_READ);
        ASSERT_EQ(sent, (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_OPEN_FAILED]++;
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_push_round_wait_bound(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post p, q, r;
    bool armed = false;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: a post waiting for a round that cannot be built "
         "is given up at FLEET_BOARD_PUSH_WAIT_S and counted open_failed "
         "once, and a lane clock behind its queueing gives it up at once") {
        ASSERT(opened);
        ASSERT(rfo_post_offered_under(o, REP_FAULT_READ, "waits for its "
                                "round", &p));
        armed = true;
        /* One second short of the wait: still waiting, nothing counted. */
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S - 1),
                  (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* The wait itself: given up, once, under its own reason. */
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S),
                  (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_OPEN_FAILED] += 1;
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* The lane clock a step behind the queue time: no negative wait. */
        ASSERT(rfo_post_offered_under(o, REP_FAULT_READ, "queued before the "
                                "clock stepped back", &q));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW - 1), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_OPEN_FAILED] += 1;
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* Readable again: the next post fans out to both. */
        rep_round_fault_disarm(o, REP_FAULT_READ);
        armed = false;
        ASSERT(rfo_post_offered(o, "after the fault cleared", &r));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S + 1),
                  (size_t)2);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        PASS();
    } _test_next:;
    if (armed)
        rep_round_fault_disarm(o, REP_FAULT_READ);
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_push_hold_boundary(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post first, second, third;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: a post held behind an open push waits until "
         "FLEET_BOARD_PUSH_WAIT_S after it was queued, no longer, and a "
         "lane clock behind its queueing does not extend the wait") {
        ASSERT(opened);
        ASSERT(rfo_post_offered(o, "first", &first));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&o->w.svc, &o->w.b),
                  (size_t)2);
        /* Both pushes are open: the second post waits for each peer. */
        ASSERT(rfo_post_offered(o, "second", &second));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + 1), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)2);
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* Nine seconds on: still waiting for both. */
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S - 1),
                  (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)2);
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* One stream closes at the deadline. Both held offers still expire. */
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + FLEET_BOARD_PUSH_WAIT_S),
                  (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_BUSY] += 2;
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        /* The third peer is still busy. Clock rollback cannot extend its wait. */
        ASSERT(rfo_post_offered(o, "third", &third));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW - 1), (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_BUSY] += 1;
        ASSERT(memcmp(rfo_counts().push_skipped, o->before.push_skipped,
                      sizeof o->before.push_skipped) == 0);
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

/* ── one peer failing in the fan-out ───────────────────────────────────
 * A fan-out to the answering box and the third box in which one of the two
 * cannot take its push: the other still receives it whole, the failed one
 * is counted with nothing left waiting or leaked, and the next post reaches
 * whichever peers can take it. */

static int test_rep_fanout_peer_unreachable(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post lost, next;
    size_t carrying = 0;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board fan-out: a peer with no usable session is passed over "
         "and the healthy peer still receives the post") {
        ASSERT(opened);
        /* The third box's node is flagged the way a peer being reaped is:
         * no stream can open to it. */
        o->third_node->disconnect = true;
        ASSERT(rfo_post_offered(o, "not to the unreachable box", &lost));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send(&o->w.svc, &o->w.b),
                  (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        ASSERT_EQ(rfo_third_frames(o, lost.id, &carrying), (size_t)0);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, lost.id));
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_opened, o->before.push_opened + 1);
        ASSERT_EQ(c.push_fanout, o->before.push_fanout + 1);
        ASSERT_EQ(c.push_fanout_no_session, o->before.push_fanout_no_session);
        /* Reachable again: the next post reaches both. */
        o->third_node->disconnect = false;
        ASSERT(rfo_post_offered(o, "to both again", &next));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + 1), (size_t)2);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, next.id));
        ASSERT_EQ(rfo_third_frames(o, next.id, &carrying), (size_t)1);
        ASSERT_EQ(carrying, (size_t)1);
        PASS();
    } _test_next:;
    if (o->third_node)
        o->third_node->disconnect = false;
    rfo_close(o);
    board_push_forget();
    return failures;
}

/* The `nth` push of the round cannot open (its stream state could not be
 * allocated): the other peer's push still goes out whole. Run for both
 * orders of the round's open loop, so each peer is the failing one once. */
static int rep_open_fault_case(unsigned nth, const char *name)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post p;
    size_t carrying = 0;
    bool armed = false;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST(name) {
        ASSERT(opened);
        ASSERT(rfo_post_offered(o, "one open fails", &p));
        zcl_alloc_fault_fail_nth("fleet_board_push_out", nth);
        armed = true;
        size_t sent = boot_fleet_board_fleet_test_push_send(&o->w.svc,
                                                            &o->w.b);
        zcl_alloc_fault_clear();
        armed = false;
        ASSERT_EQ(sent, (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_opened, o->before.push_opened + 1);
        ASSERT_EQ(c.push_skipped[FLEET_BOARD_PUSH_SKIP_OPEN_FAILED],
                  o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_OPEN_FAILED] +
                      1);
        ASSERT_EQ(c.push_fanout, o->before.push_fanout + 2);
        /* Exactly one wire carries the post, and where it arrived it is
         * whole: stored by the answering box, if that is where. */
        size_t to_addressee = mesh_loop_pump(o->w.asker, o->w.ask_q,
                                             o->w.f.res_term, &o->w.mp,
                                             o->w.answerer);
        size_t to_third = rfo_third_frames(o, p.id, &carrying);
        ASSERT_EQ(to_addressee + to_third, (size_t)1);
        ASSERT_EQ(carrying, to_third);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(),
                  to_addressee);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_commit(&o->w.a),
                  to_addressee);
        ASSERT(db_fleet_board_have(&o->w.a, p.id) == (to_addressee == 1));
        (void)mesh_loop_pump(o->w.answerer, o->w.answer_q,
                             o->w.f.term_peer.ini, &o->w.mp, o->w.asker);
        /* One push is live or since answered; the failed one left none. */
        ASSERT_EQ(boot_fleet_board_fleet_test_live_tagged(
                      true, BOARD_STATE_PUSH_OUT),
                  (size_t)1 - to_addressee);
        PASS();
    } _test_next:;
    if (armed)
        zcl_alloc_fault_clear();
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_fanout_peer_open_fails(void)
{
    return rep_open_fault_case(
               1, "fleet board fan-out: when the first push of the round "
                  "cannot open, the second still goes out whole and the "
                  "failed one is counted with nothing left behind") +
           rep_open_fault_case(
               2, "fleet board fan-out: when the last push of the round "
                  "cannot open, the one before it still goes out whole and "
                  "the failed one is counted with nothing left behind");
}

/* A wiki page as long as a page may be cannot ride one OPEN. */
static int test_rep_fanout_record_too_large(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    static struct fleet_board_post page;
    static char text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    struct fleet_board_post next;
    uint8_t seed[32], pk[32];
    size_t carrying = 0;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board fan-out: a record too large to ride one OPEN is "
         "refused before dispatch to every peer, by name, and the next post "
         "still fans out") {
        ASSERT(opened);
        memset(text, 'w', FLEET_BOARD_WIKI_TEXT_MAX);
        text[FLEET_BOARD_WIKI_TEXT_MAX] = '\0';
        fb_test_identity(RFO_PUSHER, seed, pk);
        fb_test_compose(&page, FLEET_BOARD_KIND_WIKI, "carrier", text, 2001,
                        3600);
        fb_test_scope(&page, FLEET_BOARD_SCOPE_FLEET, "");
        (void)snprintf(page.slug, sizeof page.slug, "%s", "too-long-a-page");
        (void)snprintf(page.title, sizeof page.title, "%s", "Too long a page");
        ASSERT_EQ(fleet_board_post_sign(&page, seed, pk), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&o->w.b, &page, 2100, NULL),
                  FLEET_BOARD_OK);
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&page, pk, NULL),
                  FLEET_BOARD_PUSH_HINT_NONE);
        ASSERT_EQ(rfo_send_at(o, FBW_NOW), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        /* Nothing on either wire. */
        ASSERT_EQ(mesh_loop_pump(o->w.asker, o->w.ask_q, o->w.f.res_term,
                                 &o->w.mp, o->w.answerer),
                  (size_t)0);
        ASSERT_EQ(rfo_third_frames(o, page.id, &carrying), (size_t)0);
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_opened, o->before.push_opened);
        ASSERT_EQ(c.push_fanout, o->before.push_fanout);
        ASSERT_EQ(c.push_fanout_no_session, o->before.push_fanout_no_session);
        /* Refused once per peer it was offered to, and by nothing else. */
        o->before.push_skipped[FLEET_BOARD_PUSH_SKIP_TOO_LARGE] += 2;
        ASSERT(memcmp(c.push_skipped, o->before.push_skipped,
                      sizeof c.push_skipped) == 0);
        /* The next post still fans out to both. */
        ASSERT(rfo_post_offered(o, "short enough", &next));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + 1), (size_t)2);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, next.id));
        ASSERT_EQ(rfo_third_frames(o, next.id, &carrying), (size_t)1);
        ASSERT_EQ(carrying, (size_t)1);
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

/* ── the dispatch of one peer's batch ──────────────────────────────────
 * What a sending round opens for one peer is judged at the dispatch. A
 * batch that does not add up (another record count than the ids the stream
 * state matches the receipt against, another post's id, a length that is
 * not the payload's, a record longer than the payload) and a peer that is
 * not the bound session's own key open nothing and are counted, so nothing
 * a receiver would void whole is put on the wire. */

static uint8_t g_rep_batch[FLEET_BOARD_PUSH_MAX + 1];

enum rep_batch_case {
    REP_BATCH_COUNT = 0,      /* two ids, one record */
    REP_BATCH_ID,             /* the id of another post */
    REP_BATCH_SHORT,          /* the payload cut by a byte */
    REP_BATCH_LONG,           /* a byte after the last record */
    REP_BATCH_RECORD_LEN,     /* a record longer than the payload */
    REP_BATCH_NO_TRANSPORT,   /* the route has no transport */
    REP_BATCH_OTHER_SESSION,  /* the session is another key's */
    REP_BATCH_ZERO_PEER,      /* the endpoint is the zero key */
    REP_BATCH_CASES
};

static const char *const k_rep_batch_name[REP_BATCH_CASES] = {
    "record count", "another id", "cut short", "a trailing byte",
    "record length", "no transport", "another session", "zero peer",
};

static const enum fleet_board_push_skip
    k_rep_batch_skip[REP_BATCH_CASES] = {
        FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, FLEET_BOARD_PUSH_SKIP_OPEN_FAILED,
        FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, FLEET_BOARD_PUSH_SKIP_OPEN_FAILED,
        FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, FLEET_BOARD_PUSH_SKIP_NOT_CONNECTED,
        FLEET_BOARD_PUSH_SKIP_OPEN_FAILED, FLEET_BOARD_PUSH_SKIP_OPEN_FAILED,
};

/* The addressee as a sending round holds it: the serving pairing row, and
 * the route and the live session selected for it. */
static bool rep_peer_bound(struct rfo *o, struct push_peer *peer)
{
    uint8_t served[32];
    memset(peer, 0, sizeof *peer);
    if (board_push_authorized_row(o->w.f.resp_noise_pub, served,
                                  &peer->authorized) !=
        FLEET_BOARD_PUSH_REFUSALS)
        return false;
    peer->row = peer->authorized;
    peer->lead = peer;
    return board_select_route(&o->w.svc, &peer->authorized, FBW_NOW,
                              &peer->route);
}

/* One sound batch for `post`: its record, and the id that names it. */
static bool rep_batch_build(struct push_peer *peer,
                            const struct fleet_board_post *post)
{
    peer->frame = g_rep_batch;
    peer->len = FLEET_BOARD_PUSH_HEAD;
    peer->n = 1;
    memcpy(peer->ids[0], post->id, 32);
    board_push_begin(g_rep_batch);
    return board_push_append_post(g_rep_batch, &peer->len, post);
}

static void rep_batch_corrupt(enum rep_batch_case k, struct push_peer *peer)
{
    switch (k) {
    case REP_BATCH_COUNT: peer->n = 2; peer->ids[1][0] ^= 1; break;
    case REP_BATCH_ID: peer->ids[0][0] ^= 1; break;
    case REP_BATCH_SHORT: peer->len -= 1; break;
    case REP_BATCH_LONG: peer->len += 1; break;
    case REP_BATCH_RECORD_LEN:
        zcl_write_u32_be(g_rep_batch + FLEET_BOARD_PUSH_HEAD + 32,
                         (uint32_t)FLEET_BOARD_PUSH_MAX);
        break;
    case REP_BATCH_NO_TRANSPORT:
        peer->route.transport = BOARD_TRANSPORT_UNKNOWN;
        break;
    case REP_BATCH_OTHER_SESSION: peer->route.session.remote_static[0] ^= 1; break;
    case REP_BATCH_ZERO_PEER:
        memset(peer->row.peer_noise_pubkey, 0, 32);
        memset(peer->route.session.remote_static, 0, 32);
        break;
    default: break;
    }
}

/* One batch through the dispatch: true when it opened nothing, moved only
 * the skip its case is counted under (once per post the batch claims), and
 * put nothing on either wire. */
static bool rep_dispatch_refused(struct rfo *o, enum rep_batch_case k,
                                 const struct fleet_board_post *post)
{
    static struct push_peer peer;
    if (!rep_peer_bound(o, &peer) || !rep_batch_build(&peer, post))
        return false;
    rep_batch_corrupt(k, &peer);
    struct boot_fleet_board_fleet_counts before = rfo_counts();
    size_t opened = boot_fleet_board_fleet_test_push_open(&peer);
    struct boot_fleet_board_fleet_counts after = rfo_counts();
    size_t wire = mesh_loop_pump(o->w.asker, o->w.ask_q, o->w.f.res_term,
                                 &o->w.mp, o->w.answerer);
    mesh_loop_discard(o->w.answerer, o->w.answer_q, o->w.f.term_peer.ini);
    mesh_stream_test_reset();
    if (opened != 0 || wire != 0 || after.push_opened != before.push_opened)
        return false;
    for (unsigned i = 0; i < FLEET_BOARD_PUSH_SKIPS; i++)
        if (after.push_skipped[i] !=
            before.push_skipped[i] +
                (uint64_t)(i == (unsigned)k_rep_batch_skip[k]) * peer.n)
            return false;
    return true;
}

static int test_rep_push_dispatch(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    static struct push_peer peer;
    struct fleet_board_post post;
    unsigned dispatched = 0;
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: a batch that does not add up, or a peer that is "
         "not the bound session's own key, opens nothing and is counted; a "
         "sound batch opens and is stored") {
        ASSERT(opened);
        ASSERT(fbw_post(&o->w.b, RFO_PUSHER, FLEET_BOARD_SCOPE_FLEET,
                        "dispatched whole", 2001, 3600, 2100, &post));
        /* Sound: the whole push on the wire, stored by the answering box. */
        ASSERT(rep_peer_bound(o, &peer));
        ASSERT(rep_batch_build(&peer, &post));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_open(&peer), (size_t)1);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(db_fleet_board_have(&o->w.a, post.id));
        ASSERT_EQ(boot_fleet_board_fleet_test_live_tagged(
                      true, BOARD_STATE_PUSH_OUT),
                  (size_t)0);
        for (unsigned k = 0; k < REP_BATCH_CASES; k++) {
            if (rep_dispatch_refused(o, (enum rep_batch_case)k, &post))
                continue;
            dispatched++;
            printf("    %s: dispatched\n", k_rep_batch_name[k]);
        }
        ASSERT_EQ(dispatched, 0u);
        /* Sound again, after the refusals: it reaches the answering box,
         * which already holds the post and says so. */
        struct boot_fleet_board_fleet_counts held = rfo_counts();
        ASSERT(rep_peer_bound(o, &peer));
        ASSERT(rep_batch_build(&peer, &post));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_open(&peer), (size_t)1);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)0);
        ASSERT(db_fleet_board_have(&o->w.a, post.id));
        struct boot_fleet_board_fleet_counts c = rfo_counts();
        ASSERT_EQ(c.push_in[FLEET_BOARD_PUSH_CODE_COMMITTED],
                  held.push_in[FLEET_BOARD_PUSH_CODE_COMMITTED] + 1);
        ASSERT_EQ(c.push_in_records[FLEET_BOARD_PUSH_RECORD_HELD],
                  held.push_in_records[FLEET_BOARD_PUSH_RECORD_HELD] + 1);
        ASSERT_EQ(c.push_in_records[FLEET_BOARD_PUSH_RECORD_STORED],
                  held.push_in_records[FLEET_BOARD_PUSH_RECORD_STORED]);
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

/* ── a push refused at its OPEN ────────────────────────────────────────
 * Every malformed or oversized OPEN is refused by name before anything is
 * copied, whatever room the caller gives the receipt: the push inbox stays
 * as it was, no receipt is cut short, and the next well-formed push from
 * the same peer is accepted. */

static uint8_t g_rep_open[FLEET_BOARD_PUSH_MAX + 64];

enum rep_open_case {
    REP_OPEN_NULL = 0, REP_OPEN_EMPTY, REP_OPEN_HUGE, REP_OPEN_CUT,
    REP_OPEN_TRAILING, REP_OPEN_VERSION, REP_OPEN_TYPE, REP_OPEN_NO_RECORDS,
    REP_OPEN_MANY_RECORDS, REP_OPEN_RECORD_LONG, REP_OPEN_RECORD_EMPTY,
    REP_OPEN_ZERO_ID, REP_OPEN_OVERSIZE, REP_OPEN_CASES
};

/* A well-formed push of `post`, in g_rep_open; its length, 0 when it does
 * not fit. */
static size_t rep_open_payload(const struct fleet_board_post *post)
{
    size_t len = FLEET_BOARD_PUSH_HEAD;
    board_push_begin(g_rep_open);
    return board_push_append_post(g_rep_open, &len, post) ? len : 0;
}

/* Case `k`: the well-formed payload of length `len` spoiled in place.
 * Returns its bytes (NULL for the case that has none) and its length. */
static const uint8_t *rep_open_case(enum rep_open_case k, size_t len,
                                    size_t *bad_len)
{
    uint8_t *b = g_rep_open;
    switch (k) {
    case REP_OPEN_NULL: *bad_len = 1; return NULL;
    case REP_OPEN_EMPTY: *bad_len = 0; break;
    case REP_OPEN_HUGE: *bad_len = SIZE_MAX; break;
    case REP_OPEN_CUT: *bad_len = len - 1; break;
    case REP_OPEN_TRAILING: b[len] = 0; *bad_len = len + 1; break;
    case REP_OPEN_VERSION: b[1] ^= 0x01; *bad_len = len; break;
    case REP_OPEN_TYPE: b[0] ^= 0x01; *bad_len = len; break;
    case REP_OPEN_NO_RECORDS: b[2] = 0; *bad_len = len; break;
    case REP_OPEN_MANY_RECORDS:
        b[2] = FLEET_BOARD_PUSH_POSTS_MAX + 1;
        *bad_len = len;
        break;
    case REP_OPEN_RECORD_LONG:
        zcl_write_u32_be(b + FLEET_BOARD_PUSH_HEAD + 32,
                         (uint32_t)FLEET_BOARD_PUSH_MAX);
        *bad_len = len;
        break;
    case REP_OPEN_RECORD_EMPTY:
        zcl_write_u32_be(b + FLEET_BOARD_PUSH_HEAD + 32, 0);
        *bad_len = len;
        break;
    case REP_OPEN_ZERO_ID:
        memset(b + FLEET_BOARD_PUSH_HEAD, 0, 32);
        *bad_len = len;
        break;
    default:
        memset(b, 0xA5, FLEET_BOARD_PUSH_MAX + 1);
        *bad_len = FLEET_BOARD_PUSH_MAX + 1;
        break;
    }
    return b;
}

static int test_rep_push_open_refused(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post post;
    uint8_t reply[FLEET_BOARD_PUSH_RECEIPT_MAX];
    struct mesh_stream st;
    struct board_push_receipt rc;
    unsigned taken = 0, written = 0;
    size_t reply_len = 0;
    struct boot_fleet_board_fleet_counts before, after;
    board_push_forget();
    bool opened = rfo_open(o, RFO_UNPAIRED);
    memset(&st, 0, sizeof st);
    TEST("fleet board push: a malformed or oversized OPEN is refused by name "
         "before anything is copied, no receipt is cut short, and the next "
         "well-formed push is accepted") {
        ASSERT(opened);
        ASSERT(fbw_post(&o->w.b, RFO_PUSHER, FLEET_BOARD_SCOPE_FLEET,
                        "one push", 2001, 3600, 2100, &post));
        memcpy(st.peer_static, o->w.f.term_peer.noise_pub, 32);
        before = rfo_counts();
        for (unsigned k = 0; k < REP_OPEN_CASES; k++) {
            size_t len = rep_open_payload(&post), bad_len = 0;
            const uint8_t *payload =
                rep_open_case((enum rep_open_case)k, len, &bad_len);
            memset(reply, 0xEE, sizeof reply);
            reply_len = SIZE_MAX;
            enum mesh_stream_refusal why = board_push_accept(
                &st, payload, bad_len, reply, sizeof reply, &reply_len);
            if (why != MESH_STREAM_REFUSED_MALFORMED ||
                reply_len != FLEET_BOARD_PUSH_RECEIPT_HEAD ||
                !board_push_receipt_decode(reply, reply_len, &rc) ||
                rc.code != FLEET_BOARD_PUSH_CODE_MALFORMED)
                taken++;
        }
        ASSERT_EQ(taken, 0u);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(), (size_t)0);
        after = rfo_counts();
        ASSERT_EQ(after.push_in[FLEET_BOARD_PUSH_CODE_MALFORMED],
                  before.push_in[FLEET_BOARD_PUSH_CODE_MALFORMED] +
                      REP_OPEN_CASES);
        /* No room for a receipt: refused all the same, and nothing is
         * written into the room there is. */
        size_t len = rep_open_payload(&post);
        g_rep_open[1] ^= 0x01;
        memset(reply, 0xEE, sizeof reply);
        reply_len = SIZE_MAX;
        ASSERT_EQ(board_push_accept(&st, g_rep_open, len, reply,
                                    FLEET_BOARD_PUSH_RECEIPT_MAX - 1,
                                    &reply_len),
                  MESH_STREAM_REFUSED_MALFORMED);
        ASSERT_EQ(reply_len, (size_t)0);
        for (size_t i = 0; i < sizeof reply; i++)
            written += reply[i] != 0xEE;
        ASSERT_EQ(written, 0u);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(), (size_t)0);
        /* Well-formed: accepted into one slot, released with its stream. */
        len = rep_open_payload(&post);
        ASSERT(len > 0);
        ASSERT_EQ(board_push_accept(&st, g_rep_open, len, reply,
                                    sizeof reply, &reply_len),
                  MESH_STREAM_OK);
        ASSERT_EQ(reply_len, (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(), (size_t)1);
        board_push_state_free(st.service_state);
        st.service_state = NULL;
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(), (size_t)0);
        PASS();
    } _test_next:;
    if (st.service_state)
        board_push_state_free(st.service_state);
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_push_inbox_boundary(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post post;
    uint8_t reply[FLEET_BOARD_PUSH_RECEIPT_MAX];
    static struct mesh_stream waiting[FLEET_BOARD_PUSH_INBOX_MAX];
    struct mesh_stream late;
    struct board_push_receipt rc;
    size_t reply_len = 0;
    unsigned slots = 0;
    board_push_forget();
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board push: the inbox takes one push per pushing peer up to "
         "FLEET_BOARD_PUSH_INBOX_MAX; the next peer is refused inbox_full by "
         "name, a peer already waiting busy, and neither displaces a "
         "waiting push") {
        ASSERT(opened);
        ASSERT(fbw_post(&o->w.b, RFO_PUSHER, FLEET_BOARD_SCOPE_FLEET,
                        "one slot each", 2001, 3600, 2100, &post));
        size_t len = rep_open_payload(&post);
        ASSERT(len > 0);
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_INBOX_MAX; i++) {
            memset(&waiting[i], 0, sizeof waiting[i]);
            memset(waiting[i].peer_static, (uint8_t)(0xC0 + i), 32);
            slots += board_push_accept(&waiting[i], g_rep_open, len, reply,
                                       sizeof reply, &reply_len) !=
                      MESH_STREAM_OK;
        }
        ASSERT_EQ(slots, 0u);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(),
                  FLEET_BOARD_PUSH_INBOX_MAX);
        /* A ninth pushing peer: refused by name, displacing nothing. */
        memset(&late, 0, sizeof late);
        memset(late.peer_static, 0xE9, 32);
        ASSERT_EQ(board_push_accept(&late, g_rep_open, len, reply,
                                    sizeof reply, &reply_len),
                  MESH_STREAM_CLOSED_BY_SERVICE);
        ASSERT(board_push_receipt_decode(reply, reply_len, &rc));
        ASSERT_EQ(rc.code, FLEET_BOARD_PUSH_CODE_INBOX_FULL);
        /* A peer already waiting: busy. */
        ASSERT_EQ(board_push_accept(&waiting[0], g_rep_open, len, reply,
                                    sizeof reply, &reply_len),
                  MESH_STREAM_CLOSED_BY_SERVICE);
        ASSERT(board_push_receipt_decode(reply, reply_len, &rc));
        ASSERT_EQ(rc.code, FLEET_BOARD_PUSH_CODE_BUSY);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(),
                  FLEET_BOARD_PUSH_INBOX_MAX);
        /* Every waiting push is released with its stream state. */
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_INBOX_MAX; i++) {
            board_push_state_free(waiting[i].service_state);
            waiting[i].service_state = NULL;
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_inbox_used(), (size_t)0);
        PASS();
    } _test_next:;
    for (unsigned i = 0; i < FLEET_BOARD_PUSH_INBOX_MAX; i++) {
        board_push_state_free(waiting[i].service_state);
        waiting[i].service_state = NULL;
    }
    boot_fleet_board_fleet_test_push_forget_inbox();
    rfo_close(o);
    board_push_forget();
    return failures;
}

/* ── the clocks the push reads ─────────────────────────────────────────
 * A receipt's monotonic sample behind the push's own open (the clock
 * stepped back) records no round trip; the next receipt, with a sound
 * sample, is measured as usual. */

#define REP_CLOCK_US INT64_C(1000000)

static int test_rep_push_rtt_backward(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post first, second;
    struct board_transport_stats stats;
    board_push_forget();
    board_carriage_test_reset();
    board_push_test_clock_us(REP_CLOCK_US);
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board push: a receipt sampled before its push opened "
         "records no round trip, and the next sound sample is measured") {
        ASSERT(opened);
        ASSERT(rfo_post_offered(o, "first", &first));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW), (size_t)1);
        board_push_test_clock_us(REP_CLOCK_US - 1000); /* a step back */
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(rep_peer_stats(o->addressee.doc.master_pubkey, &stats));
        ASSERT_EQ(stats.rtt_plus_one, (int64_t)0);
        ASSERT_EQ(stats.direct_pushes + stats.tor_pushes, (int64_t)1);
        /* Sound: seven milliseconds. */
        board_push_test_clock_us(REP_CLOCK_US + 2000000);
        ASSERT(rfo_post_offered(o, "second", &second));
        ASSERT_EQ(rfo_send_at(o, FBW_NOW + 1), (size_t)1);
        board_push_test_clock_us(REP_CLOCK_US + 2007000);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        ASSERT(rep_peer_stats(o->addressee.doc.master_pubkey, &stats));
        ASSERT_EQ(stats.rtt_plus_one, (int64_t)8);
        ASSERT_EQ(stats.direct_pushes + stats.tor_pushes, (int64_t)2);
        PASS();
    } _test_next:;
    board_push_test_clock_us(0);
    rfo_close(o);
    board_push_forget();
    board_carriage_test_reset();
    return failures;
}

/* ── an explicit result retry's time ───────────────────────────────────
 * The wait of a queued retry is measured from the `now` its caller gives.
 * One that is not a time (zero, negative, INT64_MIN) would overflow that
 * subtraction: it is refused before anything is queued. */

static int test_rep_retry_time_refused(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post result;
    uint8_t seed[32], own[32], target[32], addressee_seed[32];
    static const int64_t k_not_a_time[] = {
        INT64_MIN, INT64_C(-1), INT64_C(0)
    };
    unsigned queued = 0;
    board_push_forget();
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board push: a result retry stamped with a time that is not "
         "one (INT64_MIN, negative, zero) is refused before it is queued, "
         "and a real time is queued once") {
        ASSERT(opened);
        fb_test_identity(RFO_PUSHER, seed, own);
        fb_test_compose(&result, FLEET_BOARD_KIND_RESULT, "carrier",
                        "the answer, again", 2001, 3600);
        fb_test_scope(&result, FLEET_BOARD_SCOPE_FLEET, "");
        fb_test_identity(RFO_ADDRESSEE, addressee_seed, target);
        memset(result.ref, 0x5A, 32);
        ASSERT_EQ(fleet_board_post_sign(&result, seed, own), FLEET_BOARD_OK);
        struct boot_fleet_board_fleet_counts before = rfo_counts();
        for (size_t i = 0; i < sizeof k_not_a_time / sizeof k_not_a_time[0];
             i++) {
            queued += boot_fleet_board_fleet_retry_result(
                          &result, own, target, k_not_a_time[i]) != 0;
            queued += boot_fleet_board_fleet_test_push_queued() != 0;
            board_push_forget(); /* judge every stamp on an empty queue */
        }
        ASSERT_EQ(queued, 0u);
        ASSERT_EQ(rfo_counts().push_queued, before.push_queued);
        /* A real time: queued once, and named already queued the second. */
        ASSERT_EQ(boot_fleet_board_fleet_retry_result(&result, own, target,
                                                      FBW_NOW),
                  1);
        ASSERT_EQ(boot_fleet_board_fleet_retry_result(&result, own, target,
                                                      FBW_NOW),
                  2);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        ASSERT_EQ(rfo_counts().push_queued, before.push_queued + 1);
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

static bool rep_store_presence(struct node_db *db, uint8_t who,
                               const char *role, int64_t created_at,
                               int64_t received_at,
                               struct fleet_board_post *out)
{
    uint8_t seed[32], pk[32];
    char text[256];
    fb_test_identity(who, seed, pk);
    (void)snprintf(text, sizeof text,
                   "{\"seq\":1,\"ts\":\"2026-12-13T00:00:00Z\",\"from\":\"%s\","
                   "\"to\":\"*\",\"kind\":\"note\","
                   "\"body\":\"presence.v1; role=%s; phase=active\","
                   "\"ref\":\"presence-%s\"}",
                   role, role, role);
    fb_test_compose(out, FLEET_BOARD_KIND_NOTE, role, text,
                    (uint64_t)created_at, FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
    fb_test_scope(out, FLEET_BOARD_SCOPE_FLEET, "");
    return fleet_board_post_sign(out, seed, pk) == FLEET_BOARD_OK &&
           db_fleet_board_post_ingest(db, out, received_at, NULL) ==
               FLEET_BOARD_OK;
}

static bool rep_store_engineering(struct node_db *db, uint8_t who,
                                  uint8_t kind, const char *text,
                                  int64_t created_at, int64_t received_at,
                                  struct fleet_board_post *out)
{
    uint8_t seed[32], pk[32];
    fb_test_identity(who, seed, pk);
    fb_test_compose(out, kind, "eng-worker", text, (uint64_t)created_at, 86400);
    fb_test_scope(out, FLEET_BOARD_SCOPE_FLEET, "");
    return fleet_board_post_sign(out, seed, pk) == FLEET_BOARD_OK &&
           db_fleet_board_post_ingest(db, out, received_at, NULL) ==
               FLEET_BOARD_OK;
}

/* Complete one paired push round from w.b -> w.a and pump its receipt back so
 * the next round finds no live stream open to the peer. */
static size_t rep_push_round_commit(struct rfo *o, int64_t at)
{
    if (boot_fleet_board_fleet_test_push_send_at(&o->w.svc, &o->w.b, at) != 1)
        return 0;
    size_t stored = rfo_addressee_commit(o);
    (void)mesh_loop_pump(o->w.answerer, o->w.answer_q, o->w.f.term_peer.ini,
                         &o->w.mp, o->w.asker);
    return stored;
}

static int test_rep_presence_burst_engineering_first(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post eng[FLEET_BOARD_PUSH_POSTS_MAX];
    struct fleet_board_post rep_pres[3];
    struct fleet_board_post distinct_pres[50];
    uint8_t seed[32], pk[32];
    board_push_forget();
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board push: 100+ presence burst coalesces per sender and "
         "delivers engineering results FIRST with zero loss") {
        ASSERT(opened);
        fb_test_identity(RFO_PUSHER, seed, pk);
        uint64_t coal_before =
            boot_fleet_board_fleet_test_push_presence_coalesced();

        /* 1) Repeated heartbeats for the SAME authenticated sender/role:
         * oldest -> newest -> out-of-order stale. Only newest survives. */
        ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, "ag-repeat",
                                  FBW_NOW - 855, FBW_NOW - 855, &rep_pres[0]));
        ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, "ag-repeat",
                                  FBW_NOW - 853, FBW_NOW - 853, &rep_pres[1]));
        ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, "ag-repeat",
                                  FBW_NOW - 856, FBW_NOW - 856, &rep_pres[2]));
        for (unsigned j = 0; j < 30; j++)
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&rep_pres[0], pk,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&rep_pres[1], pk,
                                                          NULL),
                  FLEET_BOARD_PUSH_HINT_NONE);
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&rep_pres[2], pk,
                                                          NULL),
                  FLEET_BOARD_PUSH_HINT_NONE);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_queued(), (size_t)1);
        ASSERT(boot_fleet_board_fleet_test_push_presence_coalesced() >=
               coal_before + 31);

        /* 2) 50 distinct agent roles x 2 heartbeats each = 100 more presence
         * enqueues (132 total presence rows enqueued!). Coalesces to 51
         * distinct newest rows, strictly under FLEET_BOARD_PUSH_PRESENCE_QUEUE_MAX. */
        for (unsigned i = 0; i < 50; i++) {
            char role[32];
            (void)snprintf(role, sizeof role, "ag-%03u", i);
            int64_t ts = i < 25 ? (FBW_NOW - 840 + (int64_t)i)
                                : (FBW_NOW - 200 + (int64_t)(i - 25));
            ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, role, ts, ts,
                                      &distinct_pres[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&distinct_pres[i],
                                                              pk, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&distinct_pres[i],
                                                              pk, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_queued(), (size_t)51);

        /* 3) Enqueue 8 engineering rows AFTER the 132-row presence burst:
         * 6 RESULT + 2 durable NOTE directives. */
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_POSTS_MAX; i++) {
            char text[64];
            uint8_t kind = i < 6 ? FLEET_BOARD_KIND_RESULT
                                 : FLEET_BOARD_KIND_NOTE;
            (void)snprintf(text, sizeof text, "engineering-payload-%u", i);
            ASSERT(rep_store_engineering(&o->w.b, RFO_PUSHER, kind, text,
                                         FBW_NOW - 10 + (int64_t)i,
                                         FBW_NOW - 10 + (int64_t)i, &eng[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&eng[i], pk,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(),
                  (size_t)(51 + FLEET_BOARD_PUSH_POSTS_MAX));

        /* Round 1 MUST deliver ALL 8 engineering messages FIRST! */
        ASSERT_EQ(rep_push_round_commit(o, FBW_NOW),
                  (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_POSTS_MAX; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng[i].id));
        /* Zero presence rows cut ahead of the 8 engineering messages. */
        ASSERT(!db_fleet_board_have(&o->w.a, rep_pres[1].id));
        ASSERT(!db_fleet_board_have(&o->w.a, distinct_pres[0].id));

        /* Subsequent rounds drain all 51 coalesced presence rows cleanly. */
        size_t pres_delivered = 0;
        for (int round = 1;
             round <= 10 && boot_fleet_board_fleet_test_push_queued() > 0;
             round++) {
            pres_delivered += rep_push_round_commit(o, FBW_NOW + round);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        ASSERT_EQ(pres_delivered, (size_t)51);
        /* Newest presence row for ag-repeat and all 50 distinct roles arrived;
         * superseded older/stale heartbeats were NOT sent on the wire. */
        ASSERT(db_fleet_board_have(&o->w.a, rep_pres[1].id));
        ASSERT(!db_fleet_board_have(&o->w.a, rep_pres[0].id));
        ASSERT(!db_fleet_board_have(&o->w.a, rep_pres[2].id));
        for (unsigned i = 0; i < 50; i++)
            ASSERT(db_fleet_board_have(&o->w.a, distinct_pres[i].id));
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_presence_fair_starvation_free(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post eng[32];
    struct fleet_board_post pres[8];
    uint8_t seed[32], pk[32];
    board_push_forget();
    bool opened = rfo_open(o, RFO_UNPAIRED);
    TEST("fleet board push: sustained engineering load stays engineering-first "
         "and reserves a starvation-free presence slot on round 4") {
        ASSERT(opened);
        fb_test_identity(RFO_PUSHER, seed, pk);
        for (unsigned i = 0; i < 8; i++) {
            char role[32];
            (void)snprintf(role, sizeof role, "fair-ag-%u", i);
            ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, role,
                                      FBW_NOW - 680 + (int64_t)i,
                                      FBW_NOW - 680 + (int64_t)i, &pres[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&pres[i], pk,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        for (unsigned i = 0; i < 32; i++) {
            char text[64];
            (void)snprintf(text, sizeof text, "sustained-result-%u", i);
            ASSERT(rep_store_engineering(&o->w.b, RFO_PUSHER,
                                         FLEET_BOARD_KIND_RESULT, text,
                                         FBW_NOW - 40 + (int64_t)i,
                                         FBW_NOW - 40 + (int64_t)i, &eng[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&eng[i], pk,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }

        /* Rounds 1..3 (FLEET_BOARD_PUSH_FAIR_INTERVAL): 24/24 engineering. */
        for (int round = 0; round < (int)FLEET_BOARD_PUSH_FAIR_INTERVAL;
             round++) {
            ASSERT_EQ(rep_push_round_commit(o, FBW_NOW + round),
                      (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
        }
        for (unsigned i = 0; i < 24; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng[i].id));
        ASSERT(!db_fleet_board_have(&o->w.a, pres[0].id));

        /* Round 4: starvation-free reservation delivers oldest presence row
         * alongside 7 engineering rows in the same bounded push batch! */
        ASSERT_EQ(rep_push_round_commit(o, FBW_NOW + 3),
                  (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
        ASSERT(db_fleet_board_have(&o->w.a, pres[0].id));
        for (unsigned i = 24; i < 31; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng[i].id));

        /* Round 5: final engineering row + remaining 7 presence rows drain. */
        ASSERT_EQ(rep_push_round_commit(o, FBW_NOW + 4),
                  (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        for (unsigned i = 0; i < 32; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng[i].id));
        for (unsigned i = 0; i < 8; i++)
            ASSERT(db_fleet_board_have(&o->w.a, pres[i].id));
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

static int test_rep_presence_cross_peer_fairness(void)
{
    int failures = 0;
    struct rfo *o = &g_rfo;
    struct fleet_board_post eng_b[32];
    struct fleet_board_post eng_a[FLEET_BOARD_PUSH_POSTS_MAX];
    struct fleet_board_post pres_a[3];
    struct fleet_board_post pres_expired;
    struct fleet_board_post pres_fanout;
    uint8_t seed[32], pk[32];
    char peer_a_hex[65], peer_b_hex[65];
    board_push_forget();
    bool opened = rfo_open(o, RFO_ELIGIBLE);
    TEST("fleet board push: peer A draining presence never starves peer B "
         "and fanout fair promotion never cuts ahead of non-due peer engineering") {
        ASSERT(opened);
        fb_test_identity(RFO_PUSHER, seed, pk);
        zcl_hex_encode(o->third.online_pubkey, 32, peer_a_hex);
        zcl_hex_encode(o->addressee.online_pubkey, 32, peer_b_hex);

        /* Peer B has 32 addressed engineering RESULT posts + 1 presence row
         * (`pres_expired`, live in Rounds 1..3 so Peer B holds it and hits
         * eng_rounds==3, then expired at FBW_NOW + 3 for Round 4!). */
        ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, "exp-ag",
                                  FBW_NOW - FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX + 3,
                                  FBW_NOW - FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX + 3,
                                  &pres_expired));
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_to(&pres_expired, pk,
                                                         peer_b_hex),
                  FLEET_BOARD_PUSH_HINT_QUEUED);
        for (unsigned i = 0; i < 32; i++) {
            char text[64];
            (void)snprintf(text, sizeof text, "peerb-eng-%u", i);
            ASSERT(rep_store_engineering(&o->w.b, RFO_PUSHER,
                                         FLEET_BOARD_KIND_RESULT, text,
                                         FBW_NOW - 40 + (int64_t)i,
                                         FBW_NOW - 40 + (int64_t)i, &eng_b[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_to(&eng_b[i], pk,
                                                             peer_b_hex),
                      FLEET_BOARD_PUSH_HINT_QUEUED);
        }

        /* Rounds 1..3: Peer A drains a fresh presence row EVERY round while
         * Peer B saturates 8/8 with engineering rows. Peer A's progress MUST
         * NOT reset Peer B's starvation counter! */
        for (unsigned round = 0; round < FLEET_BOARD_PUSH_FAIR_INTERVAL;
             round++) {
            char role[32];
            size_t carrying = 0;
            (void)snprintf(role, sizeof role, "peera-ag-%u", round);
            ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, role,
                                      FBW_NOW - 100 + (int64_t)round,
                                      FBW_NOW - 100 + (int64_t)round,
                                      &pres_a[round]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_to(&pres_a[round], pk,
                                                             peer_a_hex),
                      FLEET_BOARD_PUSH_HINT_QUEUED);
            ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(
                          &o->w.svc, &o->w.b, FBW_NOW + (int64_t)round),
                      (size_t)2);
            ASSERT_EQ(rfo_third_frames(o, pres_a[round].id, &carrying),
                      (size_t)1);
            ASSERT_EQ(carrying, (size_t)1);
            ASSERT_EQ(rfo_addressee_commit(o),
                      (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
            (void)mesh_loop_pump(o->w.answerer, o->w.answer_q,
                                 o->w.f.term_peer.ini, &o->w.mp, o->w.asker);
            /* Reset peer A's one-way test stream so Peer A can drain again. */
            mesh_stream_test_reset();
        }
        for (unsigned i = 0; i < 24; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng_b[i].id));
        ASSERT(!db_fleet_board_have(&o->w.a, pres_expired.id));

        /* Round 4 (at FBW_NOW + 3, where pres_expired is now expired!):
         * Peer B is DUE (eng_rounds==3) while Peer A is NOT due (eng_rounds==0).
         * Enqueue 8 engineering rows for Peer A AND a fanout presence row
         * (`pres_fanout`).
         * - Peer B MUST skip pres_expired and promote `pres_fanout` ONLY for
         *   Peer B (+ 7 eng_b rows)!
         * - Non-due Peer A MUST receive ONLY its 8 engineering rows (0
         *   pres_fanout cutting ahead of Peer A's engineering batch!). */
        ASSERT(rep_store_presence(&o->w.b, RFO_PUSHER, "fanout-ag",
                                  FBW_NOW - 80, FBW_NOW - 80, &pres_fanout));
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&pres_fanout, pk,
                                                          NULL),
                  FLEET_BOARD_PUSH_HINT_NONE);
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_POSTS_MAX; i++) {
            char text[64];
            (void)snprintf(text, sizeof text, "peera-eng-%u", i);
            ASSERT(rep_store_engineering(&o->w.b, RFO_PUSHER,
                                         FLEET_BOARD_KIND_RESULT, text,
                                         FBW_NOW - 10 + (int64_t)i,
                                         FBW_NOW - 10 + (int64_t)i, &eng_a[i]));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_to(&eng_a[i], pk,
                                                             peer_a_hex),
                      FLEET_BOARD_PUSH_HINT_QUEUED);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(&o->w.svc, &o->w.b,
                                                           FBW_NOW + 3),
                  (size_t)2);
        size_t carrying_pres = 0;
        ASSERT_EQ(rfo_third_frames(o, pres_fanout.id, &carrying_pres),
                  (size_t)1);
        ASSERT_EQ(carrying_pres, (size_t)0); /* NOT ahead of Peer A's eng! */
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)FLEET_BOARD_PUSH_POSTS_MAX);
        (void)mesh_loop_pump(o->w.answerer, o->w.answer_q, o->w.f.term_peer.ini,
                             &o->w.mp, o->w.asker);
        ASSERT(!db_fleet_board_have(&o->w.a, pres_expired.id));
        ASSERT(db_fleet_board_have(&o->w.a, pres_fanout.id));
        for (unsigned i = 24; i < 31; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng_b[i].id));

        /* Round 5 drains final eng_b[31] to Peer B (NO duplicate pres_fanout!)
         * AND delivers held pres_fanout to Peer A! */
        mesh_stream_test_reset();
        ASSERT_EQ(boot_fleet_board_fleet_test_push_send_at(&o->w.svc, &o->w.b,
                                                           FBW_NOW + 4),
                  (size_t)2);
        ASSERT_EQ(rfo_third_frames(o, pres_fanout.id, &carrying_pres),
                  (size_t)1);
        ASSERT_EQ(carrying_pres, (size_t)1);
        ASSERT_EQ(rfo_addressee_commit(o), (size_t)1);
        (void)mesh_loop_pump(o->w.answerer, o->w.answer_q, o->w.f.term_peer.ini,
                             &o->w.mp, o->w.asker);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        for (unsigned i = 0; i < 32; i++)
            ASSERT(db_fleet_board_have(&o->w.a, eng_b[i].id));
        PASS();
    } _test_next:;
    rfo_close(o);
    board_push_forget();
    return failures;
}

int test_fleet_board_replication(void)
{
    return test_rep_cursor_atomic_roundtrip() +
           test_rep_cursor_failed_save_preserves_prior() +
           test_rep_cursor_short_write_preserves_prior() +
           test_rep_happy_path() + test_rep_idle_pull_skips_cursor_write() +
           test_rep_restart_midway() +
           test_rep_partition() + test_rep_cursor_missing_or_behind() +
           test_rep_cursor_ahead() + test_rep_expired() +
           test_rep_duplicate_delivery() + test_rep_stage_text() +
           test_rep_clock_and_roster_guidance() +
           test_rep_answer_role_refused() + test_rep_ingest_role_refused() +
           test_rep_ingest_limit() + test_rep_ingest_storage() + test_rep_decode_refused() +
           test_rep_gate_pairing() + test_rep_gate_delegation_expired() +
           test_rep_gate_unresolved() +
           test_rep_worker_carries_shared_kinds() +
           test_rep_public_relay_two_hops() + test_rep_public_relay_cycle() +
           test_rep_public_relay_flood_bound() + test_rep_fanout_eligible() +
           test_rep_fanout_ineligible() + test_rep_fanout_pull_repairs() +
           test_rep_fanout_held_counted() + test_rep_fanout_measure() +
           test_rep_push_duplicate_batch() + test_rep_push_skip_bounds() +
           test_rep_bound_path(REP_DIRECT) + test_rep_bound_path(REP_TOR) +
           test_rep_bound_path(REP_INBOUND) + test_rep_bound_path(REP_INBOUND_PENDING) +
           test_rep_bound_path(REP_EXHAUSTED) +
           test_rep_bound_path(REP_WRONG) + test_rep_bound_path(REP_PLAIN) +
           test_rep_bound_path(REP_AMBIGUOUS) + test_rep_bound_path(REP_DISABLED) +
           test_rep_enqueue_wakes() +
           test_rep_push_round_fault_waits() +
           test_rep_push_round_skips_malformed_pairing() +
           test_rep_push_round_recovers_at_deadline() +
           test_rep_push_round_wait_bound() + test_rep_push_hold_boundary() +
           test_rep_fanout_peer_unreachable() +
           test_rep_fanout_peer_open_fails() +
           test_rep_fanout_record_too_large() + test_rep_push_dispatch() +
           test_rep_push_open_refused() + test_rep_push_inbox_boundary() +
           test_rep_push_rtt_backward() + test_rep_retry_time_refused() +
           test_rep_presence_burst_engineering_first() +
           test_rep_presence_fair_starvation_free() +
           test_rep_presence_cross_peer_fairness();
}
