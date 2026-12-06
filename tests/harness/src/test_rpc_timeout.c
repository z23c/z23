/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the HTTP RPC request timeout watchdog.
 *
 * These exercise the module synchronously via `rpc_timeout_sweep()`
 * with a controlled `now_us` argument so we never sleep in the test
 * process — the background watchdog thread is only stressed by one
 * targeted test at the end. */

#include "test/test_core.h"
#include "platform/time_compat.h"
#include "rpc/rpc_timeout.h"
#include "event/event.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#endif
#include <time.h>
#include <unistd.h>

#if defined(_WIN32)
#include "platform/socket_compat.h"

#include <stdint.h>

/* Fixture peer sockets held as int fds; socketpair becomes the verified
 * loopback-TCP pair and close() a SOCKET close. Every close() in this TU
 * targets one of those sockets. */
static int rt_socketpair(int sv[2])
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return -1;
    sv[0] = (int)(intptr_t)pair[0];
    sv[1] = (int)(intptr_t)pair[1];
    return 0;
}

#define socketpair(domain, type, protocol, sv) rt_socketpair(sv)
#define close(fd) \
    (platform_socket_close((platform_socket_t)(intptr_t)(fd)) == 0 ? 0 : -1)
#endif

static struct rpc_timeout_mgr mgr;

static void fresh_mgr(void)
{
    if (mgr.initialized) rpc_timeout_destroy(&mgr);
    rpc_timeout_init(&mgr);
}

static int64_t now_us_local(void)
{
    return platform_time_monotonic_us();
}

/* ── Basic lifecycle ────────────────────────────────────────── */

static int test_init_defaults(void)
{
    int failures = 0;
    TEST("rpc_timeout: init populates sane defaults") {
        fresh_mgr();
        ASSERT(mgr.initialized);
        ASSERT(mgr.timeout_ms == 10000);
        ASSERT(mgr.proof_timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(mgr.watchdog_period_ms == 250);
        ASSERT(mgr.stat_registered == 0);
        ASSERT(mgr.stat_completed == 0);
        ASSERT(mgr.stat_killed == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Registration + completion path ────────────────────────── */

static int test_register_unregister_roundtrip(void)
{
    int failures = 0;
    TEST("rpc_timeout: register+unregister bumps completed counter") {
        fresh_mgr();
        int s = rpc_timeout_register(&mgr, 42, 0x0100007F);
        ASSERT(s >= 0);
        ASSERT(mgr.slots[s].in_use);
        ASSERT(mgr.slots[s].client_fd == 42);
        ASSERT(mgr.stat_registered == 1);
        ASSERT(mgr.stat_completed == 0);

        rpc_timeout_unregister(&mgr, s);
        ASSERT(!mgr.slots[s].in_use);
        ASSERT(mgr.stat_completed == 1);
        ASSERT(mgr.stat_killed == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_set_method_truncates(void)
{
    int failures = 0;
    TEST("rpc_timeout: set_method truncates oversize method name") {
        fresh_mgr();
        int s = rpc_timeout_register(&mgr, 10, 0);
        ASSERT(s >= 0);

        char huge[200];
        memset(huge, 'a', sizeof(huge) - 1);
        huge[sizeof(huge) - 1] = '\0';
        rpc_timeout_set_method(&mgr, s, huge);

        /* Stored buffer must be NUL-terminated within the declared
         * length and must not overflow into neighbouring fields. */
        ASSERT(mgr.slots[s].method[RPC_TIMEOUT_METHOD_LEN - 1] == '\0');
        ASSERT(strlen(mgr.slots[s].method) == RPC_TIMEOUT_METHOD_LEN - 1);

        rpc_timeout_unregister(&mgr, s);
        PASS();
    } _test_next:;
    return failures;
}

static int test_proof_methods_receive_bounded_extension(void)
{
    int failures = 0;
    TEST("rpc_timeout: bounded slow wallet operations receive scoped deadlines") {
        fresh_mgr();
        int ordinary_pair[2] = { -1, -1 };
        int proof_pair[2] = { -1, -1 };
        int commit_pair[2] = { -1, -1 };
        int shielded_pair[2] = { -1, -1 };
        int key_pair[2] = { -1, -1 };
        int witness_pair[2] = { -1, -1 };
        int retrieve_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, ordinary_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, proof_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, commit_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, shielded_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, key_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, witness_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, retrieve_pair) == 0);

        int ordinary = rpc_timeout_register(&mgr, ordinary_pair[0], 0);
        int proof = rpc_timeout_register(&mgr, proof_pair[0], 0);
        int commit = rpc_timeout_register(&mgr, commit_pair[0], 0);
        int shielded = rpc_timeout_register(&mgr, shielded_pair[0], 0);
        int key = rpc_timeout_register(&mgr, key_pair[0], 0);
        int witness = rpc_timeout_register(&mgr, witness_pair[0], 0);
        int retrieve = rpc_timeout_register(&mgr, retrieve_pair[0], 0);
        ASSERT(ordinary >= 0 && proof >= 0 && commit >= 0 && shielded >= 0 &&
               key >= 0 && witness >= 0 && retrieve >= 0);
        rpc_timeout_set_method(&mgr, ordinary, "getwalletinfo");
        rpc_timeout_set_method(&mgr, proof, "vault_intent_plan");
        rpc_timeout_set_method(&mgr, commit, "vault_intent_commit");
        rpc_timeout_set_method(&mgr, shielded, "z_sendmany");
        rpc_timeout_set_method(&mgr, key, "z_getnewaddress");
        rpc_timeout_set_method(&mgr, witness, "rescanwitnesses");
        rpc_timeout_set_method(&mgr, retrieve, "zmarket_purchase_retrieve");
        ASSERT(mgr.slots[ordinary].timeout_ms == 10000);
        ASSERT(mgr.slots[proof].timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(mgr.slots[commit].timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(mgr.slots[shielded].timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(mgr.slots[key].timeout_ms == RPC_WALLET_MUTATION_TIMEOUT_MS);
        ASSERT(mgr.slots[witness].timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(mgr.slots[retrieve].timeout_ms == RPC_MARKET_DELIVERY_TIMEOUT_MS);
        rpc_timeout_unregister(&mgr, commit);
        rpc_timeout_unregister(&mgr, shielded);
        rpc_timeout_unregister(&mgr, key);
        rpc_timeout_unregister(&mgr, witness);
        rpc_timeout_unregister(&mgr, retrieve);

        ASSERT(rpc_timeout_sweep(
                   &mgr, mgr.slots[ordinary].start_us + 11000 * 1000LL) == 1);
        ASSERT(rpc_timeout_was_killed(&mgr, ordinary));
        ASSERT(!rpc_timeout_was_killed(&mgr, proof));
        ASSERT(rpc_timeout_sweep(
                   &mgr, mgr.slots[proof].start_us +
                         (RPC_PROOF_BUILD_TIMEOUT_MS + 1) * 1000LL) == 1);
        ASSERT(rpc_timeout_was_killed(&mgr, proof));

        rpc_timeout_unregister(&mgr, ordinary);
        rpc_timeout_unregister(&mgr, proof);
        close(ordinary_pair[0]);
        close(ordinary_pair[1]);
        close(proof_pair[0]);
        close(proof_pair[1]);
        close(commit_pair[0]);
        close(commit_pair[1]);
        close(shielded_pair[0]);
        close(shielded_pair[1]);
        close(key_pair[0]);
        close(key_pair[1]);
        close(witness_pair[0]);
        close(witness_pair[1]);
        close(retrieve_pair[0]);
        close(retrieve_pair[1]);
        PASS();
    }
    TEST("rpc_timeout: mesh_machines fleet collection receives its bounded extension") {
        fresh_mgr();
        int mesh_pair[2] = { -1, -1 };
        int generic_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, mesh_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, generic_pair) == 0);
        int mesh = rpc_timeout_register(&mgr, mesh_pair[0], 0);
        int generic = rpc_timeout_register(&mgr, generic_pair[0], 0);
        ASSERT(mesh >= 0 && generic >= 0);
        rpc_timeout_set_method(&mgr, mesh, "mesh_machines");
        rpc_timeout_set_method(&mgr, generic, "mesh_status_poll");
        ASSERT(mgr.slots[mesh].timeout_ms == RPC_MESH_COLLECT_TIMEOUT_MS);
        ASSERT(mgr.slots[generic].timeout_ms == 10000);
        rpc_timeout_unregister(&mgr, mesh);
        rpc_timeout_unregister(&mgr, generic);
        close(mesh_pair[0]);
        close(mesh_pair[1]);
        close(generic_pair[0]);
        close(generic_pair[1]);
        PASS();
    }
    TEST("rpc_timeout: generatetoaddress mining receives its bounded extension") {
        fresh_mgr();
        int mine_pair[2] = { -1, -1 };
        int generic_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, mine_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, generic_pair) == 0);
        int mine = rpc_timeout_register(&mgr, mine_pair[0], 0);
        int generic = rpc_timeout_register(&mgr, generic_pair[0], 0);
        ASSERT(mine >= 0 && generic >= 0);
        rpc_timeout_set_method(&mgr, mine, "generatetoaddress");
        rpc_timeout_set_method(&mgr, generic, "getwalletinfo");
        ASSERT(mgr.slots[mine].timeout_ms == RPC_MINING_TIMEOUT_MS);
        ASSERT(mgr.slots[generic].timeout_ms == 10000);
        rpc_timeout_unregister(&mgr, mine);
        rpc_timeout_unregister(&mgr, generic);
        close(mine_pair[0]);
        close(mine_pair[1]);
        close(generic_pair[0]);
        close(generic_pair[1]);
        PASS();
    }
    TEST("rpc_timeout: onionremotestatus outlasts the generic ceiling") {
        fresh_mgr();
        int onion_pair[2] = { -1, -1 };
        int generic_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, onion_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, generic_pair) == 0);
        int onion = rpc_timeout_register(&mgr, onion_pair[0], 0);
        int generic = rpc_timeout_register(&mgr, generic_pair[0], 0);
        ASSERT(onion >= 0 && generic >= 0);
        rpc_timeout_set_method(&mgr, onion, "onionremotestatus");
        rpc_timeout_set_method(&mgr, generic, "getwalletinfo");
        /* The caller may ask for timeout_secs up to 60 and the handler
         * allows 10 s on top of that, so the slot must cover at least 70 s. */
        ASSERT(RPC_ONION_REMOTE_STATUS_TIMEOUT_MS >= 70000);
        ASSERT(mgr.slots[onion].timeout_ms >= 60000);
        ASSERT(mgr.slots[onion].timeout_ms ==
               RPC_ONION_REMOTE_STATUS_TIMEOUT_MS);
        ASSERT(mgr.slots[generic].timeout_ms == 10000);
        rpc_timeout_unregister(&mgr, onion);
        rpc_timeout_unregister(&mgr, generic);
        close(onion_pair[0]);
        close(onion_pair[1]);
        close(generic_pair[0]);
        close(generic_pair[1]);
        PASS();
    }
    TEST("rpc_timeout: zcode DHT publish outlasts the generic ceiling") {
        fresh_mgr();
        int publish_pair[2] = { -1, -1 };
        int ack_pair[2] = { -1, -1 };
        int generic_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, publish_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, ack_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, generic_pair) == 0);
        int publish = rpc_timeout_register(&mgr, publish_pair[0], 0);
        int ack = rpc_timeout_register(&mgr, ack_pair[0], 0);
        int generic = rpc_timeout_register(&mgr, generic_pair[0], 0);
        ASSERT(publish >= 0 && ack >= 0 && generic >= 0);
        rpc_timeout_set_method(&mgr, publish, "zcode_dht_status");
        rpc_timeout_set_method(&mgr, ack,
                               "zcode_dht_source_reproduction_ack");
        rpc_timeout_set_method(&mgr, generic, "zcode_dht_peers");
        ASSERT(RPC_ZCODE_DHT_PUBLISH_TIMEOUT_MS > 10000);
        ASSERT(mgr.slots[publish].timeout_ms ==
               RPC_ZCODE_DHT_PUBLISH_TIMEOUT_MS);
        ASSERT(mgr.slots[ack].timeout_ms ==
               RPC_ZCODE_DHT_PUBLISH_TIMEOUT_MS);
        ASSERT(mgr.slots[generic].timeout_ms == 10000);
        rpc_timeout_unregister(&mgr, publish);
        rpc_timeout_unregister(&mgr, ack);
        rpc_timeout_unregister(&mgr, generic);
        close(publish_pair[0]);
        close(publish_pair[1]);
        close(ack_pair[0]);
        close(ack_pair[1]);
        close(generic_pair[0]);
        close(generic_pair[1]);
        PASS();
    }
    TEST("rpc_timeout: storebuy onion delivery receives the market budget") {
        fresh_mgr();
        int order_pair[2] = { -1, -1 };
        int status_pair[2] = { -1, -1 };
        int collect_pair[2] = { -1, -1 };
        int generic_pair[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, order_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, status_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, collect_pair) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, generic_pair) == 0);
        int order = rpc_timeout_register(&mgr, order_pair[0], 0);
        int status = rpc_timeout_register(&mgr, status_pair[0], 0);
        int collect = rpc_timeout_register(&mgr, collect_pair[0], 0);
        int generic = rpc_timeout_register(&mgr, generic_pair[0], 0);
        ASSERT(order >= 0 && status >= 0 && collect >= 0 && generic >= 0);
        rpc_timeout_set_method(&mgr, order, "storebuy_remote_order");
        rpc_timeout_set_method(&mgr, status, "storebuy_status");
        rpc_timeout_set_method(&mgr, collect, "storebuy_collect");
        rpc_timeout_set_method(&mgr, generic, "storebuy_catalog");
        ASSERT(mgr.slots[order].timeout_ms == RPC_MARKET_DELIVERY_TIMEOUT_MS);
        ASSERT(mgr.slots[status].timeout_ms == RPC_MARKET_DELIVERY_TIMEOUT_MS);
        ASSERT(mgr.slots[collect].timeout_ms == RPC_MARKET_DELIVERY_TIMEOUT_MS);
        ASSERT(mgr.slots[generic].timeout_ms == 10000);
        rpc_timeout_unregister(&mgr, order);
        rpc_timeout_unregister(&mgr, status);
        rpc_timeout_unregister(&mgr, collect);
        rpc_timeout_unregister(&mgr, generic);
        close(order_pair[0]);
        close(order_pair[1]);
        close(status_pair[0]);
        close(status_pair[1]);
        close(collect_pair[0]);
        close(collect_pair[1]);
        close(generic_pair[0]);
        close(generic_pair[1]);
        PASS();
    } _test_next:;
    return failures;
}

static int test_table_full_returns_minus_one(void)
{
    int failures = 0;
    TEST("rpc_timeout: table full returns -1") {
        fresh_mgr();
        int slots[RPC_TIMEOUT_MAX_SLOTS];
        for (int i = 0; i < RPC_TIMEOUT_MAX_SLOTS; i++) {
            slots[i] = rpc_timeout_register(&mgr, i, 0);
            ASSERT(slots[i] >= 0);
        }
        /* One past capacity */
        int overflow = rpc_timeout_register(&mgr, 9999, 0);
        ASSERT(overflow == -1);

        /* Freeing one makes room. */
        rpc_timeout_unregister(&mgr, slots[0]);
        int reused = rpc_timeout_register(&mgr, 9999, 0);
        ASSERT(reused >= 0);

        for (int i = 1; i < RPC_TIMEOUT_MAX_SLOTS; i++) {
            rpc_timeout_unregister(&mgr, slots[i]);
        }
        rpc_timeout_unregister(&mgr, reused);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Disabled module path ──────────────────────────────────── */

static int test_disabled_module_skips_registration(void)
{
    int failures = 0;
    TEST("rpc_timeout: timeout_ms=0 disables registration entirely") {
        fresh_mgr();
        pthread_mutex_lock(&mgr.lock);
        mgr.timeout_ms = 0;
        pthread_mutex_unlock(&mgr.lock);
        int s = rpc_timeout_register(&mgr, 77, 0);
        ASSERT(s == -1);
        ASSERT(mgr.stat_registered == 0);

        /* Sweep must be a no-op. */
        int killed = rpc_timeout_sweep(&mgr, now_us_local() + 1000000000LL);
        ASSERT(killed == 0);
        ASSERT(mgr.stat_killed == 0);
        ASSERT(mgr.stat_sweeps == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Sweep: no expiries ────────────────────────────────────── */

static int test_sweep_no_expiries(void)
{
    int failures = 0;
    TEST("rpc_timeout: sweep returns 0 when no request is past deadline") {
        fresh_mgr();
        mgr.timeout_ms = 1000;   /* 1s */
        int s = rpc_timeout_register(&mgr, 42, 0x0100007F);
        ASSERT(s >= 0);

        int64_t t0 = mgr.slots[s].start_us;
        /* Sweep at start + 500ms → still within deadline. */
        int killed = rpc_timeout_sweep(&mgr, t0 + 500 * 1000);
        ASSERT(killed == 0);
        ASSERT(!rpc_timeout_was_killed(&mgr, s));
        ASSERT(mgr.stat_killed == 0);
        ASSERT(mgr.stat_sweeps == 1);

        rpc_timeout_unregister(&mgr, s);
        ASSERT(mgr.stat_completed == 1);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Sweep: single expiry kills + emits event ──────────────── */

static _Atomic int g_tmo_observed = 0;
static char g_tmo_payload[256];

static void timeout_observer(enum event_type type, uint32_t peer_id,
                              const void *payload, uint32_t payload_len,
                              void *ctx)
{
    (void)type; (void)peer_id; (void)ctx;
    if (payload && payload_len > 0 && payload_len < sizeof(g_tmo_payload)) {
        memcpy(g_tmo_payload, payload, payload_len);
        g_tmo_payload[payload_len] = '\0';
    }
    /* Publish the payload bytes to the watchdog test's polling thread. */
    (void)atomic_fetch_add_explicit(&g_tmo_observed, 1,
                                    memory_order_release);
}

static int test_sweep_expiry_kills_and_emits(void)
{
    int failures = 0;
    TEST("rpc_timeout: expired slot killed + EV_RPC_TIMEOUT payload") {
        fresh_mgr();
        mgr.timeout_ms = 100;    /* 100ms deadline */

        event_clear_observers(EV_RPC_TIMEOUT);
        g_tmo_observed = 0;
        g_tmo_payload[0] = '\0';
        event_observe(EV_RPC_TIMEOUT, timeout_observer, NULL);

        /* Use a real fd so shutdown() succeeds — socketpair gives us
         * a connected pair we can tear down without needing a real
         * TCP listener. */
        int sv[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        int s = rpc_timeout_register(&mgr, sv[0], 0x0100007F);
        ASSERT(s >= 0);
        rpc_timeout_set_method(&mgr, s, "getblockcount");

        /* Jump forward 500ms. */
        int64_t t0 = mgr.slots[s].start_us;
        int killed = rpc_timeout_sweep(&mgr, t0 + 500 * 1000);
        ASSERT(killed == 1);
        ASSERT(rpc_timeout_was_killed(&mgr, s));
        ASSERT(mgr.stat_killed == 1);

        ASSERT(g_tmo_observed == 1);
        ASSERT(strstr(g_tmo_payload, "method=getblockcount") != NULL);
        ASSERT(strstr(g_tmo_payload, "elapsed_ms=500") != NULL);
        ASSERT(strstr(g_tmo_payload, "ip=127.0.0.1") != NULL);

        /* unregister should NOT bump completed because it was killed. */
        rpc_timeout_unregister(&mgr, s);
        ASSERT(mgr.stat_completed == 0);

        event_clear_observers(EV_RPC_TIMEOUT);
        close(sv[0]);
        close(sv[1]);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Sweep: empty-method path ──────────────────────────────── */

static int test_sweep_kills_before_method_set(void)
{
    int failures = 0;
    TEST("rpc_timeout: kill before set_method uses '(none)' label") {
        fresh_mgr();
        mgr.timeout_ms = 50;

        event_clear_observers(EV_RPC_TIMEOUT);
        g_tmo_observed = 0;
        g_tmo_payload[0] = '\0';
        event_observe(EV_RPC_TIMEOUT, timeout_observer, NULL);

        int sv[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        int s = rpc_timeout_register(&mgr, sv[0], 0);
        ASSERT(s >= 0);
        int64_t t0 = mgr.slots[s].start_us;
        (void)rpc_timeout_sweep(&mgr, t0 + 100 * 1000);

        ASSERT(g_tmo_observed == 1);
        ASSERT(strstr(g_tmo_payload, "method=(none)") != NULL);

        rpc_timeout_unregister(&mgr, s);
        event_clear_observers(EV_RPC_TIMEOUT);
        close(sv[0]);
        close(sv[1]);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Sweep: second sweep doesn't re-emit ──────────────────── */

static int test_sweep_second_pass_no_reemit(void)
{
    int failures = 0;
    TEST("rpc_timeout: sweep skips slots already marked killed") {
        fresh_mgr();
        mgr.timeout_ms = 100;

        event_clear_observers(EV_RPC_TIMEOUT);
        g_tmo_observed = 0;
        event_observe(EV_RPC_TIMEOUT, timeout_observer, NULL);

        int sv[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        int s = rpc_timeout_register(&mgr, sv[0], 0x0100007F);
        ASSERT(s >= 0);
        int64_t t0 = mgr.slots[s].start_us;

        ASSERT(rpc_timeout_sweep(&mgr, t0 + 500 * 1000) == 1);
        ASSERT(g_tmo_observed == 1);
        ASSERT(rpc_timeout_sweep(&mgr, t0 + 700 * 1000) == 0);
        ASSERT(g_tmo_observed == 1);
        ASSERT(mgr.stat_killed == 1);
        ASSERT(mgr.stat_sweeps == 2);

        rpc_timeout_unregister(&mgr, s);
        event_clear_observers(EV_RPC_TIMEOUT);
        close(sv[0]);
        close(sv[1]);
        PASS();
    } _test_next:;
    return failures;
}

/* -- Sweep: shutdown never reaches a reused descriptor -------- */

#if !defined(_WIN32)
/* Plays the second worker at the first kill's event: its slot completes,
 * it closes its socket, and another thread's new connection is handed the
 * same descriptor number (dup2 makes the POSIX lowest-free reuse exact).
 * A sweep that shut down after unlocking would then shut down that new,
 * unrelated connection. */
#if defined(MSG_NOSIGNAL)
#define RT_NOSIGNAL MSG_NOSIGNAL
#else
#define RT_NOSIGNAL 0
#endif

struct rt_reuse_ctx {
    int slot;
    int fd;
    int fresh[2];
    bool reused;
};

static void rt_reuse_observer(enum event_type type, uint32_t peer_id,
                              const void *payload, uint32_t payload_len,
                              void *ctx)
{
    (void)type; (void)peer_id; (void)payload; (void)payload_len;
    struct rt_reuse_ctx *c = ctx;
    if (c->reused || c->fresh[0] >= 0) return;
    rpc_timeout_unregister(&mgr, c->slot);
    close(c->fd);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, c->fresh) != 0) return;
    if (c->fresh[0] != c->fd) {
        if (dup2(c->fresh[0], c->fd) != c->fd) return;
        close(c->fresh[0]);
        c->fresh[0] = c->fd;
    }
    c->reused = true;
}

static int test_sweep_shutdown_ignores_reused_fd(void)
{
    int failures = 0;
    TEST("rpc_timeout: sweep never shuts down a closed-and-reused fd") {
        fresh_mgr();
        mgr.timeout_ms = 100;
        int a[2] = { -1, -1 }, b[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0);
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
        int sa = rpc_timeout_register(&mgr, a[0], 0x0100007F);
        int sb = rpc_timeout_register(&mgr, b[0], 0x0100007F);
        ASSERT(sa >= 0 && sb > sa);

        struct rt_reuse_ctx c = { .slot = sb, .fd = b[0],
                                  .fresh = { -1, -1 }, .reused = false };
        event_clear_observers(EV_RPC_TIMEOUT);
        event_observe(EV_RPC_TIMEOUT, rt_reuse_observer, &c);
        int killed = rpc_timeout_sweep(&mgr, mgr.slots[sa].start_us +
                                             500 * 1000);
        event_clear_observers(EV_RPC_TIMEOUT);
        ASSERT(killed == 2);
        ASSERT(c.reused);

        /* The innocent connection on the reused number still carries data:
         * a shutdown(SHUT_RDWR) on it would make this recv return 0. */
        ASSERT(send(c.fresh[1], "x", 1, RT_NOSIGNAL) == 1);
        char ch = 0;
        ASSERT(recv(c.fd, &ch, 1, MSG_DONTWAIT) == 1 && ch == 'x');

        rpc_timeout_unregister(&mgr, sa);
        close(a[0]); close(a[1]); close(b[1]);
        close(c.fresh[0]); close(c.fresh[1]);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* ── Env overrides ─────────────────────────────────────────── */

static int test_env_overrides(void)
{
    int failures = 0;
    TEST("rpc_timeout: ZCL_RPC_TIMEOUT_MS + sweep_ms env overrides") {
        fresh_mgr();
        setenv("ZCL_RPC_TIMEOUT_MS",       "3500", 1);
        setenv("ZCL_RPC_PROOF_TIMEOUT_MS", "45000", 1);
        setenv("ZCL_RPC_TIMEOUT_SWEEP_MS", "125",  1);
        rpc_timeout_load_from_env(&mgr);
        ASSERT(mgr.timeout_ms == 3500);
        ASSERT(mgr.proof_timeout_ms == 45000);
        ASSERT(mgr.watchdog_period_ms == 125);

        /* Clamping at the lower bound */
        setenv("ZCL_RPC_TIMEOUT_SWEEP_MS", "1", 1);
        rpc_timeout_load_from_env(&mgr);
        ASSERT(mgr.watchdog_period_ms == 10);

        unsetenv("ZCL_RPC_TIMEOUT_MS");
        unsetenv("ZCL_RPC_PROOF_TIMEOUT_MS");
        unsetenv("ZCL_RPC_TIMEOUT_SWEEP_MS");
        PASS();
    } _test_next:;
    return failures;
}

/* ── Snapshot ──────────────────────────────────────────────── */

static int test_env_rejects_malformed(void)
{
    int failures = 0;
    TEST("rpc_timeout: malformed env integers preserve all defaults") {
        static const char *const values[] = {
            " 0", "+0", "100ms", "-99999999999999999999999999",
            "99999999999999999999999999"
        };
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            fresh_mgr();
            int rc = setenv("ZCL_RPC_TIMEOUT_MS", values[i], 1);
            rc |= setenv("ZCL_RPC_PROOF_TIMEOUT_MS", values[i], 1);
            rc |= setenv("ZCL_RPC_TIMEOUT_SWEEP_MS", values[i], 1);
            rpc_timeout_load_from_env(&mgr);
            unsetenv("ZCL_RPC_TIMEOUT_MS");
            unsetenv("ZCL_RPC_PROOF_TIMEOUT_MS");
            unsetenv("ZCL_RPC_TIMEOUT_SWEEP_MS");
            ASSERT(rc == 0);
            ASSERT(mgr.timeout_ms == 10000);
            ASSERT(mgr.proof_timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
            ASSERT(mgr.watchdog_period_ms == 250);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_sweep_timestamp_boundaries(void)
{
    int failures = 0;
    TEST("rpc_timeout: backward and extreme timestamps are safe") {
        fresh_mgr();
        int s = rpc_timeout_register(&mgr, PLATFORM_SOCKET_INVALID, 0);
        ASSERT(s >= 0);
        mgr.slots[s].start_us = INT64_MAX;
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MIN) == 0);
        ASSERT(rpc_timeout_sweep(&mgr, 0) == 0);
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MAX) == 0);
        ASSERT(!rpc_timeout_was_killed(&mgr, s));
        mgr.slots[s].start_us = 0;
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MIN) == 0);
        ASSERT(rpc_timeout_sweep(&mgr, 0) == 0);
        ASSERT(!rpc_timeout_was_killed(&mgr, s));
        mgr.slots[s].start_us = INT64_MIN;
        mgr.slots[s].timeout_ms = 0;
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MAX) == 0);
        mgr.slots[s].timeout_ms = -1;
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MAX) == 0);
        mgr.slots[s].timeout_ms = INT32_MAX;
        ASSERT(rpc_timeout_sweep(&mgr, INT64_MIN + 1) == 0);
        ASSERT(rpc_timeout_sweep(&mgr, 0) == 1);
        ASSERT(rpc_timeout_was_killed(&mgr, s));
        ASSERT(mgr.stat_killed == 1);
        rpc_timeout_unregister(&mgr, s);
        PASS();
    } _test_next:;
    return failures;
}

static int test_snapshot_mirrors_live(void)
{
    int failures = 0;
    TEST("rpc_timeout: snapshot reflects counters + active slots") {
        fresh_mgr();
        mgr.timeout_ms = 50;

        int sv[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        int s1 = rpc_timeout_register(&mgr, sv[0], 0);
        int s2 = rpc_timeout_register(&mgr, sv[1], 0);
        ASSERT(s1 >= 0 && s2 >= 0);

        int64_t t0 = mgr.slots[s1].start_us;
        rpc_timeout_sweep(&mgr, t0 + 200 * 1000);

        struct rpc_timeout_snapshot snap;
        rpc_timeout_snapshot_take(&mgr, &snap);
        ASSERT(snap.timeout_ms == 50);
        ASSERT(snap.proof_timeout_ms == RPC_PROOF_BUILD_TIMEOUT_MS);
        ASSERT(snap.active_slots == 2);
        ASSERT(snap.registered == 2);
        ASSERT(snap.killed == 2);
        ASSERT(snap.completed == 0);
        ASSERT(snap.sweeps == 1);

        rpc_timeout_unregister(&mgr, s1);
        rpc_timeout_unregister(&mgr, s2);
        close(sv[0]);
        close(sv[1]);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Global handle ─────────────────────────────────────────── */

static int test_global_handle_set_get(void)
{
    int failures = 0;
    TEST("rpc_timeout: set/get global handle") {
        fresh_mgr();
        rpc_timeout_set_global(&mgr);
        ASSERT(rpc_timeout_get_global() == &mgr);
        rpc_timeout_set_global(NULL);
        ASSERT(rpc_timeout_get_global() == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Watchdog thread — single end-to-end ──────────────────── */

static int test_watchdog_thread_kills(void)
{
    int failures = 0;
    TEST("rpc_timeout: watchdog thread sweeps + kills autonomously") {
        fresh_mgr();
        mgr.timeout_ms = 50;
        mgr.watchdog_period_ms = 20;

        event_clear_observers(EV_RPC_TIMEOUT);
        g_tmo_observed = 0;
        event_observe(EV_RPC_TIMEOUT, timeout_observer, NULL);

        int sv[2] = { -1, -1 };
        ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        ASSERT(rpc_timeout_start_watchdog(&mgr));
        int s = rpc_timeout_register(&mgr, sv[0], 0x0100007F);
        ASSERT(s >= 0);
        rpc_timeout_set_method(&mgr, s, "slowmethod");

        /* Wait up to 500ms for both sides of the watchdog action: the slot
         * transition and the event publication. The killed bit is set just
         * before event_emit(), so observing only that bit is not sufficient
         * synchronization with the observer payload. */
        for (int i = 0; i < 50; i++) {
            if (rpc_timeout_was_killed(&mgr, s) &&
                atomic_load_explicit(&g_tmo_observed,
                                     memory_order_acquire) >= 1)
                break;
            struct timespec req = { .tv_sec = 0, .tv_nsec = 10 * 1000000L };
            nanosleep(&req, NULL); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
        }
        ASSERT(rpc_timeout_was_killed(&mgr, s));
        ASSERT(atomic_load_explicit(&g_tmo_observed,
                                   memory_order_acquire) >= 1);
        ASSERT(strstr(g_tmo_payload, "method=slowmethod") != NULL);

        rpc_timeout_stop_watchdog(&mgr);
        rpc_timeout_unregister(&mgr, s);
        event_clear_observers(EV_RPC_TIMEOUT);
        close(sv[0]);
        close(sv[1]);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Reset state clears slots + stats ──────────────────────── */

static int test_reset_state_clears(void)
{
    int failures = 0;
    TEST("rpc_timeout: reset_state wipes slots + counters") {
        fresh_mgr();
        int s1 = rpc_timeout_register(&mgr, 1, 0);
        int s2 = rpc_timeout_register(&mgr, 2, 0);
        (void)s1; (void)s2;

        rpc_timeout_reset_state(&mgr);
        struct rpc_timeout_snapshot snap;
        rpc_timeout_snapshot_take(&mgr, &snap);
        ASSERT(snap.active_slots == 0);
        ASSERT(snap.registered == 0);
        ASSERT(snap.completed == 0);
        ASSERT(snap.killed == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Entry point ────────────────────────────────────────────── */

int test_rpc_timeout(void)
{
    int failures = 0;
    event_log_init();

    failures += test_init_defaults();
    failures += test_register_unregister_roundtrip();
    failures += test_set_method_truncates();
    failures += test_proof_methods_receive_bounded_extension();
    failures += test_table_full_returns_minus_one();
    failures += test_disabled_module_skips_registration();
    failures += test_sweep_no_expiries();
    failures += test_sweep_expiry_kills_and_emits();
    failures += test_sweep_kills_before_method_set();
    failures += test_sweep_second_pass_no_reemit();
#if !defined(_WIN32)
    failures += test_sweep_shutdown_ignores_reused_fd();
#endif
    failures += test_env_overrides();
    failures += test_env_rejects_malformed();
    failures += test_sweep_timestamp_boundaries();
    failures += test_snapshot_mirrors_live();
    failures += test_global_handle_set_get();
    failures += test_watchdog_thread_kills();
    failures += test_reset_state_clears();

    if (mgr.initialized) rpc_timeout_destroy(&mgr);
    return failures;
}
