/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for P2P game engine. */

#include "test/test_core.h"
#include "net/p2p_game.h"
#include "controllers/game_controller.h"
#include "test/app_seed_fixture.h"
#include <math.h>
#include <stdint.h>
#include <stdlib.h>

static int test_ttt_init_and_valid_move(void)
{
    int failures = 0;

    printf("ttt: init state... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        bool ok = (s.turn == 1 && s.winner == 0 && s.move_count == 0);
        for (int i = 0; i < 9; i++) ok = ok && (s.board[i] == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ttt: valid move... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        bool ok = ttt_move(&s, 4, 1); /* X plays center */
        ok = ok && (s.board[4] == 1) && (s.turn == 2) && (s.move_count == 1);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_ttt_rejections_and_outcomes(void)
{
    int failures = 0;

    printf("ttt: reject invalid position... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        bool ok = !ttt_move(&s, 9, 1); /* out of bounds */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ttt: reject wrong turn... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        bool ok = !ttt_move(&s, 0, 2); /* O can't go first */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ttt: reject occupied cell... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 4, 1);
        bool ok = !ttt_move(&s, 4, 2); /* cell taken */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ttt: X wins row... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 0, 1); /* X */
        ttt_move(&s, 3, 2); /* O */
        ttt_move(&s, 1, 1); /* X */
        ttt_move(&s, 4, 2); /* O */
        ttt_move(&s, 2, 1); /* X wins top row */
        bool ok = (s.winner == 1);
        if (ok) printf("OK\n");
        else { printf("FAIL (winner=%d)\n", s.winner); failures++; }
    }

    printf("ttt: O wins diagonal... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 0, 1); /* X */
        ttt_move(&s, 2, 2); /* O */
        ttt_move(&s, 1, 1); /* X */
        ttt_move(&s, 4, 2); /* O */
        ttt_move(&s, 5, 1); /* X */
        ttt_move(&s, 6, 2); /* O wins 2-4-6 diagonal */
        bool ok = (s.winner == 2);
        if (ok) printf("OK\n");
        else { printf("FAIL (winner=%d)\n", s.winner); failures++; }
    }

    printf("ttt: draw... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 0, 1); ttt_move(&s, 1, 2);
        ttt_move(&s, 2, 1); ttt_move(&s, 4, 2);
        ttt_move(&s, 3, 1); ttt_move(&s, 5, 2);
        ttt_move(&s, 7, 1); ttt_move(&s, 6, 2);
        ttt_move(&s, 8, 1);
        bool ok = (s.winner == 3 && s.move_count == 9);
        if (ok) printf("OK\n");
        else { printf("FAIL (winner=%d moves=%d)\n", s.winner, s.move_count); failures++; }
    }

    printf("ttt: reject move after win... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 0, 1); ttt_move(&s, 3, 2);
        ttt_move(&s, 1, 1); ttt_move(&s, 4, 2);
        ttt_move(&s, 2, 1); /* X wins */
        bool ok = !ttt_move(&s, 5, 2); /* can't move after win */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ttt: render board... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 4, 1); ttt_move(&s, 0, 2);
        char buf[256];
        ttt_render(&s, buf, sizeof(buf));
        bool ok = (strstr(buf, "X") != NULL && strstr(buf, "O") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_game_serialize_invite_and_move(void)
{
    int failures = 0;

    printf("game: serialize invite... ");
    {
        uint8_t buf[32];
        size_t n = game_serialize_invite(buf, sizeof(buf), GAME_TICTACTOE);
        bool ok = (n == 2 && buf[0] == GAME_TICTACTOE && buf[1] == GAME_INVITE);
        if (ok) printf("OK (%zu bytes)\n", n);
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: serialize move... ");
    {
        uint8_t buf[32];
        size_t n = game_serialize_move(buf, sizeof(buf), 4);
        bool ok = (n == 11 && buf[1] == GAME_MOVE && buf[2] == 4);
        if (ok) printf("OK (%zu bytes)\n", n);
        else { printf("FAIL (n=%zu)\n", n); failures++; }
    }

    return failures;
}

static int test_game_state_roundtrip_and_latency(void)
{
    int failures = 0;

    printf("game: serialize/deserialize state roundtrip... ");
    {
        struct ttt_state s;
        ttt_init(&s);
        ttt_move(&s, 4, 1); ttt_move(&s, 0, 2); ttt_move(&s, 8, 1);

        uint8_t buf[32];
        size_t n = game_serialize_state(buf, sizeof(buf), &s);

        struct ttt_state s2;
        memset(&s2, 0, sizeof(s2));
        uint8_t gt;
        game_deserialize(buf, n, &gt, NULL, &s2);

        bool ok = (gt == GAME_TICTACTOE &&
                   memcmp(s.board, s2.board, 9) == 0 &&
                   s2.turn == s.turn &&
                   s2.winner == s.winner &&
                   s2.move_count == s.move_count);
        if (ok) printf("OK (%zu bytes)\n", n);
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: deserialize move extracts position... ");
    {
        uint8_t buf[32];
        game_serialize_move(buf, sizeof(buf), 7);
        uint8_t pos = 255;
        uint8_t gt;
        enum game_action a = game_deserialize(buf, 11, &gt, &pos, NULL);
        bool ok = (a == GAME_MOVE && pos == 7 && gt == GAME_TICTACTOE);
        if (ok) printf("OK (pos=%d)\n", pos);
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: latency timestamp in move... ");
    {
        uint8_t buf[32];
        size_t n = game_serialize_move(buf, sizeof(buf), 0);
        /* Timestamp is at bytes 3-10 (8 bytes, int64_t) */
        int64_t ts = 0;
        if (n >= 11) memcpy(&ts, buf + 3, 8);
        bool ok = (ts > 1700000000LL * 1000000); /* after 2023 in microseconds */
        if (ok) printf("OK (ts=%lld us)\n", (long long)ts);
        else { printf("FAIL (ts=%lld)\n", (long long)ts); failures++; }
    }

    return failures;
}

static int test_ping_stats_tracking(void)
{
    int failures = 0;

    /* ── Ping game tests ──────────────────────────────────── */

    printf("game: ping_init defaults to 10 rounds... ");
    {
        struct ping_state p;
        ping_init(&p);
        bool ok = (p.rounds_total == 10 && p.rounds_done == 0 &&
                   p.sum_us == 0 && p.min_us == INT64_MAX);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: ping_init_rounds custom count... ");
    {
        struct ping_state p;
        ping_init_rounds(&p, 5);
        bool ok = (p.rounds_total == 5);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: ping_record_rtt tracks min/avg/max... ");
    {
        struct ping_state p;
        ping_init_rounds(&p, 3);
        ping_record_rtt(&p, 1000);  /* 1ms */
        ping_record_rtt(&p, 3000);  /* 3ms */
        bool done = ping_record_rtt(&p, 2000);  /* 2ms */
        bool ok = done && p.min_us == 1000 && p.max_us == 3000 &&
                  ping_avg_latency(&p) == 2000;
        if (ok) printf("OK (avg=%lld us)\n", (long long)ping_avg_latency(&p));
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_ping_validation_and_render(void)
{
    int failures = 0;

    printf("game: ping_record_rtt rejects bad values... ");
    {
        struct ping_state p;
        ping_init_rounds(&p, 10);
        ping_record_rtt(&p, -1);       /* negative */
        ping_record_rtt(&p, 0);        /* zero */
        ping_record_rtt(&p, 70000000); /* >60s */
        bool ok = (p.rounds_done == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: ping_render output... ");
    {
        struct ping_state p;
        ping_init_rounds(&p, 2);
        ping_record_rtt(&p, 1500);
        ping_record_rtt(&p, 2500);
        char buf[256];
        ping_render(&p, buf, sizeof(buf));
        bool ok = (strstr(buf, "2/2") != NULL &&
                   strstr(buf, "min=1.5ms") != NULL);
        if (ok) printf("OK (%s)\n", buf);
        else { printf("FAIL (%s)\n", buf); failures++; }
    }

    return failures;
}

static int test_game_type_registry(void)
{
    int failures = 0;

    /* ── Game type registry tests ────────────────────────── */

    printf("game: registry has 2 game types... ");
    {
        bool ok = (game_type_count() == 2);
        if (ok) printf("OK\n");
        else { printf("FAIL (count=%d)\n", game_type_count()); failures++; }
    }

    printf("game: registry lookup tictactoe... ");
    {
        const struct game_type_def *g = game_type_lookup(GAME_TICTACTOE);
        bool ok = (g != NULL && strcmp(g->name, "tictactoe") == 0 &&
                   g->state_size == sizeof(struct ttt_state));
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: registry lookup ping... ");
    {
        const struct game_type_def *g = game_type_lookup(GAME_PING);
        bool ok = (g != NULL && strcmp(g->name, "ping") == 0 &&
                   g->state_size == sizeof(struct ping_state));
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: registry lookup unknown returns NULL... ");
    {
        const struct game_type_def *g = game_type_lookup(0xFE);
        bool ok = (g == NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("game: ttt via registry init/is_finished... ");
    {
        const struct game_type_def *g = game_type_lookup(GAME_TICTACTOE);
        struct ttt_state t;
        g->init(&t);
        bool ok = !g->is_finished(&t); /* new game not finished */
        t.winner = 1;
        ok = ok && g->is_finished(&t); /* game with winner is finished */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_peer_latency_samples(void)
{
    int failures = 0;
    struct connman *cm = calloc(1, sizeof(*cm));
    struct p2p_node *unknown = calloc(1, sizeof(*unknown));
    struct p2p_node *sampled = calloc(1, sizeof(*sampled));
    struct json_value out = {0};
    if (!cm || !unknown || !sampled) { failures = 1; goto done; }
    struct p2p_node *nodes[] = {unknown, sampled};
    zcl_mutex_init(&cm->manager.cs_nodes);
    cm->manager.nodes = nodes; cm->manager.num_nodes = 2;
    unknown->id = 1; unknown->version = 1; unknown->min_ping_usec_time = INT64_MAX; unknown->avg_latency_us = -1;
    sampled->id = 2; sampled->version = 1; sampled->ping_usec_time = 171311;
    sampled->min_ping_usec_time = 1; sampled->avg_latency_us = 125500;
    rpc_game_set_connman(cm);
    bool ok = api_getpeerlatency(&out) && json_size(&out) == 2;
    const struct json_value *a = json_at(&out, 0), *b = json_at(&out, 1);
    const char *keys[] = {"ping_ms", "min_ping_ms", "avg_latency_ms"};
    const double expected[] = {171.311, 0.001, 125.5};
    for (size_t i = 0; ok && i < 3; ++i) {
        const struct json_value *u = json_get(a, keys[i]), *v = json_get(b, keys[i]);
        ok = u && u->type == JSON_NULL && v && v->type == JSON_REAL &&
             fabs(json_get_real(v) - expected[i]) < 0.000001;
    }
    printf("peer latency: missing samples are null; measured samples stay numeric... %s\n", ok ? "OK" : "FAIL");
    if (!ok) ++failures;
    rpc_game_set_connman(NULL);
    zcl_mutex_destroy(&cm->manager.cs_nodes);
done:
    json_free(&out); free(sampled); free(unknown); free(cm);
    return failures;
}

/* Account RPC input validation: every refusal below fires before the node
 * database is consulted, so no fixture database is needed. */
static bool acct_refused(const char *path, const char *k1, const char *v1,
                         const char *k2, const char *v2, const char *k3,
                         const char *v3, int64_t kind, const char *code)
{
    struct asf_leaf l;
    asf_open(&l);
    json_push_kv_str(&l.in, k1, v1);
    json_push_kv_str(&l.in, k2, v2);
    json_push_kv_str(&l.in, k3, v3);
    if (kind >= 0)
        json_push_kv_int(&l.in, "key_kind", kind);
    /* Run the handler directly: the point is its own validation, not the
     * registry input contract in front of it. */
    const struct zcl_command_spec *spec = asf_spec(path);
    bool ok = spec && spec->handler;
    if (ok) {
        l.req.spec = spec;
        l.req.input = &l.in;
        l.req.invoked_name = spec->path;
        spec->handler(&l.req, &l.out);
        ok = asf_refusal(&l, code);
    }
    asf_close(&l);
    return ok;
}

static int test_account_input_validation(void)
{
    char long_addr[200], long_key[200], big_sig[300];
    memset(long_addr, 'a', sizeof(long_addr) - 1);
    long_addr[sizeof(long_addr) - 1] = '\0';
    memset(long_key, 'b', sizeof(long_key) - 1);
    long_key[sizeof(long_key) - 1] = '\0';
    memset(big_sig, 'a', sizeof(big_sig) - 1);
    big_sig[sizeof(big_sig) - 1] = '\0';

    bool ok = acct_refused("app.auth.verify", "address", "t1x", "nonce", "n",
                           "signature", "aabbzz", -1, "BAD_SIGNATURE_HEX");
    ok = ok && acct_refused("app.auth.verify", "address", "t1x", "nonce", "n",
                            "signature", "aabbc", -1, "BAD_SIGNATURE_HEX");
    ok = ok && acct_refused("app.auth.verify", "address", "t1x", "nonce", "n",
                            "signature", big_sig, -1, "BAD_SIGNATURE_HEX");
    ok = ok && acct_refused("app.account.add", "address", long_addr, "pubkey",
                            "02ab", "role", "member", -1, "ARG_TOO_LONG");
    ok = ok && acct_refused("app.account.add", "address", "t1x", "pubkey",
                            long_key, "role", "member", -1, "ARG_TOO_LONG");
    ok = ok && acct_refused("app.account.add", "address", "t1x", "pubkey", "02ab",
                            "role", "member", 4294967296LL, "BAD_KEY_KIND");
    printf("account: bad sig hex, long args, wrapped key_kind refused... %s\n",
           ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

int test_game(void)
{
    int failures = 0;

    failures += test_account_input_validation();

    failures += test_peer_latency_samples();
    failures += test_ttt_init_and_valid_move();
    failures += test_ttt_rejections_and_outcomes();
    failures += test_game_serialize_invite_and_move();
    failures += test_game_state_roundtrip_and_latency();
    failures += test_ping_stats_tracking();
    failures += test_ping_validation_and_render();
    failures += test_game_type_registry();

    return failures;
}
