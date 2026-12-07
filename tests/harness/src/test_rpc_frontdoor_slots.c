/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The RPC front door must never be permanently brickable.
 *
 * The admission queue in engine/modules/rpc/src/httpserver.c must not be a
 * one-way ratchet: if its only decrementer were a worker returning from
 * handle_client(), a stalled worker pool would pin the count at
 * RPC_HTTP_QUEUE_CAP and leak every queued fd (CLOSE-WAIT sockets holding
 * unread requests), answering every RPC with an instant 503.
 *
 * These tests drive the real admission path (enqueue_client() and its
 * reclaim rule, through the rpc_http_test_queue_* surface) over
 * socketpairs, and assert the invariant the server now enforces:
 *
 *   the queue is a waiting room, not a resource pool — it surrenders
 *   every entry it is no longer entitled to own before it reports
 *   itself full, so no sequence of client hang-ups or timeouts can
 *   leave the front door permanently refusing, and no queued fd
 *   outlives the queue.
 *
 * Every case below except the honest-backpressure one needs the hang-up
 * probe, the residency deadline and slot give-back.
 *
 * Ownership discipline in this file mirrors the server's: the moment a
 * server-side fd is handed to the queue the test drops its own handle
 * (server = -1) and keeps the raw number only in held[] for the
 * "was it really closed" assertions. That is why no case can
 * double-close a recycled fd number.
 */

#include "test/test_core.h"
#include "rpc/httpserver.h"
#include "rpc/server.h"
#include "platform/socket_compat.h"
#include "../../../engine/modules/rpc/src/httpserver_transport.h"

#include <errno.h>
#include <fcntl.h>
#include <time.h>
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#endif
#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#endif
#include <unistd.h>

#if defined(_WIN32)
#include "platform/socket_compat.h"

#include <stdint.h>

/* Simulated clients hold peer sockets as int fds; socketpair becomes the
 * verified loopback-TCP pair, write()/close() SOCKET verbs, and the
 * poll(NULL, 0, 25) pause becomes Sleep. Every write()/close() in this TU
 * targets one of those sockets. */
static int rfs_socketpair(int sv[2])
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return -1;
    sv[0] = (int)(intptr_t)pair[0];
    sv[1] = (int)(intptr_t)pair[1];
    return 0;
}

#define socketpair(domain, type, protocol, sv) rfs_socketpair(sv)
#define write(fd, buf, len) \
    ((ssize_t)platform_socket_send((platform_socket_t)(intptr_t)(fd), \
                                   buf, len))
#define close(fd) \
    (platform_socket_close((platform_socket_t)(intptr_t)(fd)) == 0 ? 0 : -1)
#define poll(fds, count, ms) (Sleep(ms), 0)
#endif

/* One simulated client: [0] is the client end, [1] is the end the
 * server accepted and hands to the admission queue. */
struct sim_client {
    int client;
    int server;
};

/* Bounded by the queue capacity discovered at runtime, plus slack for
 * the extra admissions each case attempts. */
#define SIM_MAX 256

static bool sim_open(struct sim_client *c)
{
    int sv[2];
    c->client = -1;
    c->server = -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return false;
    c->client = sv[0];
    c->server = sv[1];
    return true;
}

/* Send a request the server has not read yet, so the server end is
 * readable with real bytes. This is what the live CLOSE-WAIT sockets
 * looked like: ~250 bytes of an unread POST. */
static void sim_send_request(const struct sim_client *c)
{
    static const char req[] =
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Authorization: Basic X\r\nContent-Length: 2\r\n\r\n{}";
    if (c->client >= 0)
        (void)!write(c->client, req, sizeof(req) - 1);
}

static void sim_hangup(struct sim_client *c)
{
    if (c->client >= 0) {
        close(c->client);
        c->client = -1;
    }
}

static void sim_close(struct sim_client *c)
{
    sim_hangup(c);
    if (c->server >= 0) {
        close(c->server);
        c->server = -1;
    }
}

#if !defined(_WIN32)
static int rfs_tcp_connect(const struct sockaddr_in *addr)
{
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0)
        return -1;
    if (connect(client, (const struct sockaddr *)addr, sizeof(*addr)) != 0) {
        close(client);
        return -1;
    }
    return client;
}

/* One real TCP loopback pair: [client] sends and closes, [server] is the end
 * the listener accepted. Unlike socketpair(2), a TCP close with unread bytes
 * pending reports POLLIN alone — no POLLHUP until the data is drained — so
 * only this helper reproduces the CLOSE-WAIT-with-unread-bytes sockets from
 * a live node. (On Windows these cases SKIP: WSAPoll's RDHUP
 * signaling is unverified there.) */
static bool tcp_pair_open(int *client_fd, int *server_fd)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0)
        return false;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bool ok = bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
              listen(ls, 1) == 0;
    socklen_t addr_len = sizeof(addr);
    if (ok && getsockname(ls, (struct sockaddr *)&addr, &addr_len) != 0)
        ok = false;
    int client = -1;
    if (ok) {
        client = rfs_tcp_connect(&addr);
        if (client < 0)
            ok = false;
    }
    int server = -1;
    if (ok) {
        server = accept(ls, NULL, NULL);
        if (server < 0)
            ok = false;
    }
    close(ls);
    if (!ok) {
        if (client >= 0)
            close(client);
        if (server >= 0)
            close(server);
        return false;
    }
    *client_fd = client;
    *server_fd = server;
    return true;
}
#endif

/* An fd the queue has closed is gone from this process. Only meaningful
 * while nothing else is opening fds, which each case guarantees by
 * doing all of its opens before the reclaim it is testing. */
static bool fd_is_closed(int fd)
{
#if defined(_WIN32)
    int type = 0;
    int len = sizeof(type);
    return getsockopt((platform_socket_t)(intptr_t)fd, SOL_SOCKET, SO_TYPE,
                      (char *)&type, &len) == SOCKET_ERROR &&
           WSAGetLastError() == WSAENOTSOCK;
#else
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
#endif
}

/* Half-close: FIN without closing our own end. The server end sits in
 * CLOSE-WAIT until the server closes it.
 * Full close() would also reclaim the fd number and hide a
 * leak; shutdown(SHUT_WR) keeps our end open so a leaked server fd stays
 * visible as a non-zero queue depth. */
static void rfs_half_close(platform_socket_t fd)
{
    if (fd == PLATFORM_SOCKET_INVALID)
        return;
#if defined(_WIN32)
    (void)shutdown(fd, SD_SEND);
#else
    (void)shutdown(fd, SHUT_WR);
#endif
}

static void rfs_sleep_ms(int ms)
{
#if defined(_WIN32)
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    (void)nanosleep(&ts, NULL);
#endif
}

/* Ask the kernel for a free loopback port, then release it. Same
 * find-then-bind race every loopback test in this tree takes (see
 * test_rpc.c); a collision just fails this case, never another run. */
static uint16_t rfs_free_port(void)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    uint16_t port = 0;
    if (platform_socket_bind(fd, (struct sockaddr *)&addr,
                             sizeof(addr)) == 0) {
        size_t len = sizeof(addr);
        if (platform_socket_local_address(fd, (struct sockaddr *)&addr,
                                          &len) == 0)
            port = ntohs(addr.sin_port);
    }
    platform_socket_close(fd);
    return port;
}

/* Reset every slot in sim[0..cap] (and held[0..cap] when given) to "no fd
 * yet". Shared init step for every case below, so each case's own
 * complexity is just its distinctive admit/reclaim sequence. */
static void rfs_reset_slots(size_t cap, struct sim_client *sim, int *held)
{
    for (size_t i = 0; i <= cap; i++) {
        sim[i].client = sim[i].server = -1;
        if (held)
            held[i] = -1;
    }
}

/* Open and admit `count` live clients into sim[0..count), recording each
 * server fd in held[] when given and sending a request first when
 * send_request is set. Stops and returns false on the first failure. */
static bool rfs_fill_admit(size_t count, struct sim_client *sim, int *held,
                           bool send_request)
{
    bool ok = true;
    for (size_t i = 0; i < count && ok; i++) {
        if (!sim_open(&sim[i])) { ok = false; break; }
        if (send_request)
            sim_send_request(&sim[i]);
        if (held)
            held[i] = sim[i].server;
        ok = rpc_http_test_queue_admit(sim[i].server);
        sim[i].server = -1;   /* the queue owns it now */
    }
    return ok;
}

/* Close every simulated client in sim[0..cap]. */
static void rfs_close_slots(size_t cap, struct sim_client *sim)
{
    for (size_t i = 0; i <= cap; i++)
        sim_close(&sim[i]);
}

/* ── A full queue of LIVE clients is honest backpressure ──── */
static bool rfs_case_full_queue_refuses(size_t cap, struct rpc_http_queue_stats *st)
{
    struct sim_client sim[SIM_MAX];
    bool ok = true;

    printf("frontdoor full queue of live clients refuses... ");

    rpc_http_test_queue_reset(-1);
    rfs_reset_slots(cap, sim, NULL);
    ok = rfs_fill_admit(cap, sim, NULL, true);
    rpc_http_test_queue_stats(st);
    ok = ok && st->depth == cap && st->peak_depth == cap;

    /* Nothing is reclaimable: every peer is connected and inside
     * the residency deadline. Refusing here is correct, and the
     * refused fd stays the caller's to close. */
    ok = ok && sim_open(&sim[cap]);
    ok = ok && rpc_http_test_queue_admit(sim[cap].server) == false;
    rpc_http_test_queue_stats(st);
    ok = ok && st->rejected_busy == 1;
    ok = ok && st->reclaimed_hangup == 0 && st->reclaimed_stale == 0;
    ok = ok && st->depth == cap;          /* never overfills */

    rpc_http_test_queue_reset(-1);
    rfs_close_slots(cap, sim);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* ── A hung-up client must not hold a slot ─────────────────── */
/* Assert the reclaim shape shared by rfs_case_reclaims_hangup: the first
 * `gone` held fds are CLOSED (not merely unlinked), and the queue's next
 * arrival-order entry is the oldest client still connected. */
static bool rfs_check_hangup_reclaim(const int *held, size_t gone)
{
    bool ok = true;
    for (size_t i = 0; i < gone; i++)
        ok = ok && fd_is_closed(held[i]);

    int taken = rpc_http_test_queue_take();
    ok = ok && taken == held[gone];
    if (taken >= 0)
        close(taken);
    return ok;
}

static bool rfs_case_reclaims_hangup(size_t cap, struct rpc_http_queue_stats *st)
{
    struct sim_client sim[SIM_MAX];
    int held[SIM_MAX];
    size_t gone = cap / 2;
    bool ok;

    printf("frontdoor reclaims slots from clients that hung up... ");

    rpc_http_test_queue_reset(-1);
    rfs_reset_slots(cap, sim, held);
    ok = rfs_fill_admit(cap, sim, held, false);

    /* The first `gone` clients give up and close, sending nothing.
     * Their server ends are now readable-at-EOF: unservable. Before
     * the fix they kept their slots forever. */
    for (size_t i = 0; i < gone; i++)
        sim_hangup(&sim[i]);

    ok = ok && sim_open(&sim[cap]);
    sim_send_request(&sim[cap]);
    held[cap] = sim[cap].server;
    ok = ok && rpc_http_test_queue_admit(sim[cap].server);
    sim[cap].server = -1;

    rpc_http_test_queue_stats(st);
    ok = ok && st->reclaimed_hangup == gone;
    ok = ok && st->reclaimed_stale == 0;
    ok = ok && st->depth == cap - gone + 1;
    ok = ok && rfs_check_hangup_reclaim(held, gone);

    rpc_http_test_queue_reset(-1);
    rfs_close_slots(cap, sim);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* ── A connected client that waited past the deadline ──────── */
/* Every held fd closed: the age-based reclaim actually closed them, not
 * merely unlinked them from the queue. */
static bool rfs_all_closed(const int *held, size_t count)
{
    bool ok = true;
    for (size_t i = 0; i < count; i++)
        ok = ok && fd_is_closed(held[i]);
    return ok;
}

static bool rfs_case_reclaims_stale(size_t cap, struct rpc_http_queue_stats *st)
{
    struct sim_client sim[SIM_MAX];
    int held[SIM_MAX];
    bool ok;

    printf("frontdoor reclaims slots past the residency deadline... ");

    /* Deadline 2 ms, then wait past it. Each client stays
     * CONNECTED with an unread request pending, so the hang-up
     * probe deliberately cannot fire — this proves the age rule
     * alone is what reopens the door. (0 is not "instantly stale":
     * it is the documented way to DISABLE age-based reclaim, same
     * as ZCL_RPC_TIMEOUT_MS=0 disables the request watchdog.) */
    rpc_http_test_queue_reset(2);
    rfs_reset_slots(cap, sim, held);
    ok = rfs_fill_admit(cap, sim, held, true);
    rpc_http_test_queue_stats(st);
    /* An expired deadline must not evict on the way IN — the queue
     * reclaims only when it would otherwise report itself full. */
    ok = ok && st->depth == cap && st->reclaimed_stale == 0;

    /* Put every queued entry safely past the 2 ms deadline. */
    (void)poll(NULL, 0, 25);

    ok = ok && sim_open(&sim[cap]);
    sim_send_request(&sim[cap]);
    ok = ok && rpc_http_test_queue_admit(sim[cap].server);
    sim[cap].server = -1;

    rpc_http_test_queue_stats(st);
    ok = ok && st->reclaimed_stale == cap;
    ok = ok && st->reclaimed_hangup == 0;
    ok = ok && st->depth == 1;
    ok = ok && rfs_all_closed(held, cap);

    rpc_http_test_queue_reset(-1);
    rfs_close_slots(cap, sim);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* ── THE INVARIANT: no run of hang-ups bricks the door ─────── */
static bool rfs_case_survives_hangup_run(size_t cap, struct rpc_http_queue_stats *st)
{
    size_t rounds = cap * 4;
    bool ok = true;

    printf("frontdoor survives a long run of clients that hang up... ");

    rpc_http_test_queue_reset(-1);
    for (size_t i = 0; i < rounds; i++) {
        struct sim_client c;
        if (!sim_open(&c)) { ok = false; break; }

        if (!rpc_http_test_queue_admit(c.server)) {
            /* Refused. Every queued peer is a client that already
             * hung up, so the queue owns nothing servable and MUST
             * be able to take this one. */
            if (!rpc_http_test_queue_admit(c.server)) {
                ok = false;
                sim_close(&c);
                break;
            }
        }
        c.server = -1;        /* the queue owns it now */
        sim_hangup(&c);       /* the client gives up immediately */
    }

    rpc_http_test_queue_stats(st);
    ok = ok && st->admitted == (uint64_t)rounds;
    ok = ok && st->depth <= cap;
    /* The run could only get this far by reclaiming. */
    ok = ok && st->reclaimed_hangup > 0;

    rpc_http_test_queue_reset(-1);
    rpc_http_test_queue_stats(st);
    ok = ok && st->depth == 0;
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* ── The queue owns nothing after it is emptied ────────────── */
static bool rfs_case_no_fd_leak_on_empty(size_t cap, struct rpc_http_queue_stats *st)
{
    struct sim_client sim[SIM_MAX];
    int held[SIM_MAX];
    bool ok = true;

    printf("frontdoor queue leaves no fd behind when emptied... ");

    rpc_http_test_queue_reset(-1);
    for (size_t i = 0; i < cap; i++) {
        sim[i].client = sim[i].server = -1;
        held[i] = -1;
    }

    for (size_t i = 0; i < cap && ok; i++) {
        if (!sim_open(&sim[i])) { ok = false; break; }
        sim_send_request(&sim[i]);
        held[i] = sim[i].server;
        ok = rpc_http_test_queue_admit(sim[i].server);
        sim[i].server = -1;
    }

    rpc_http_test_queue_reset(-1);
    rpc_http_test_queue_stats(st);
    ok = ok && st->depth == 0 && st->admitted == 0;
    for (size_t i = 0; i < cap; i++)
        ok = ok && fd_is_closed(held[i]);

    for (size_t i = 0; i < cap; i++)
        sim_close(&sim[i]);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

#if !defined(_WIN32)
/* ── A partial request followed by close must not hold a slot ──
 * A partial request followed by close leaves a TCP socket in CLOSE-WAIT with
 * unread bytes. A close() with unread data pending reports POLLIN alone (no
 * POLLHUP until the bytes are drained), so a hang-up probe must not treat
 * "peek returns data" as "peer is alive". socketpair(2) cannot reproduce
 * this (it reports POLLHUP); only real TCP can. */
/* One TCP client sends a partial request and half-closes: the server end
 * holds unread bytes plus FIN, the CLOSE-WAIT shape.
 * Waits out loopback delivery so the reclaim below sees the steady state. */
static bool rfs_open_dead_partial(struct sim_client *dead, int *held_dead)
{
    bool ok = tcp_pair_open(&dead->client, &dead->server);
    sim_send_request(dead);
    *held_dead = dead->server;
    ok = ok && rpc_http_test_queue_admit(dead->server);
    dead->server = -1;   /* the queue owns it now */
    sim_hangup(dead);    /* FIN joins the unread bytes */
    (void)poll(NULL, 0, 100);
    return ok;
}

/* Take the next queue entry and assert it matches `expect` (arrival order
 * survives compaction/reclaim); closes whatever fd was actually taken. */
static bool rfs_take_matches(int expect)
{
    int taken = rpc_http_test_queue_take();
    bool ok = taken == expect;
    if (taken >= 0)
        close(taken);
    return ok;
}

static bool rfs_case_reclaims_partial_close(size_t cap, struct rpc_http_queue_stats *st)
{
    struct sim_client dead = { .client = -1, .server = -1 };
    struct sim_client sim[SIM_MAX];
    int held[SIM_MAX];
    int held_dead = -1;
    bool ok;

    printf("frontdoor reclaims a partial request followed by close... ");

    rpc_http_test_queue_reset(-1);
    rfs_reset_slots(cap - 1, sim, held);
    ok = rfs_open_dead_partial(&dead, &held_dead);

    /* Fill the rest of the queue with live clients, then one more: the
     * dead partial is reclaimable, so the door is not full. Before the
     * fix this refused with rejected_busy (the count never
     * self-corrected). */
    ok = ok && rfs_fill_admit(cap - 1, sim, held, true);
    ok = ok && sim_open(&sim[cap - 1]);
    sim_send_request(&sim[cap - 1]);
    held[cap - 1] = sim[cap - 1].server;
    bool admitted = rpc_http_test_queue_admit(sim[cap - 1].server);
    if (admitted)
        sim[cap - 1].server = -1;
    ok = ok && admitted;

    rpc_http_test_queue_stats(st);
    ok = ok && st->reclaimed_hangup == 1;
    ok = ok && st->depth == cap;
    ok = ok && st->rejected_busy == 0;
    ok = ok && fd_is_closed(held_dead); /* reclaimed means CLOSED */
    ok = ok && rfs_take_matches(held[0]);

    rpc_http_test_queue_reset(-1);
    sim_close(&dead);
    rfs_close_slots(cap - 1, sim);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* ── N partial-then-close clients never trip busy ──────────── */
static bool rfs_case_survives_partial_close_run(size_t cap, struct rpc_http_queue_stats *st)
{
    size_t rounds = cap * 2;
    bool ok = true;

    printf("frontdoor survives a run of partial-then-close TCP clients... ");

    rpc_http_test_queue_reset(-1);
    for (size_t i = 0; i < rounds; i++) {
        struct sim_client c = { .client = -1, .server = -1 };
        if (!tcp_pair_open(&c.client, &c.server)) { ok = false; break; }
        sim_send_request(&c);
        sim_hangup(&c);   /* unread bytes plus FIN on the server end */
        if (i + 1 == cap)
            (void)poll(NULL, 0, 100); /* FINs arrive before first reclaim */
        if (!rpc_http_test_queue_admit(c.server)) {
            /* Every queued peer already hung up: refusing here is the
             * one-way ratchet. */
            ok = false;
            sim_close(&c);
            break;
        }
        c.server = -1;  /* the queue owns it now */
    }

    rpc_http_test_queue_stats(st);
    ok = ok && st->admitted == (uint64_t)rounds;
    ok = ok && st->rejected_busy == 0;
    ok = ok && st->depth <= cap;
    ok = ok && st->reclaimed_hangup > 0;

    rpc_http_test_queue_reset(-1);
    rpc_http_test_queue_stats(st);
    ok = ok && st->depth == 0;
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}
#endif /* !_WIN32 */

/* ── THE WIRE TRUTH: half-closed loopback clients drain ────
 *
 * The cases above drive the admission queue over socketpairs with
 * full close(). This one runs the REAL server on 127.0.0.1, opens N
 * TCP connections, and half-closes every one of them — FIN sent,
 * our end still open — which is the CLOSE-WAIT shape. Half the clients die
 * mid-request (partial bytes, then FIN); half go silent after connect (then
 * FIN). The server's
 * connection count must return to zero inside the idle budget with
 * no further admission to trigger it, and the door must still
 * answer a fresh client afterwards. Scratch datadir only (repo
 * test-tmp convention, like test_rpc.c); no live node, no live
 * datadir, no /tmp. */
#define RFS_HALFCLOSE_N 16

static bool rfs_halfclose_probe_ok(const struct sockaddr_in *srv)
{
    platform_socket_t probe = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                    true, false);
    bool ok = probe != PLATFORM_SOCKET_INVALID;
    if (ok && platform_socket_connect(probe, (const struct sockaddr *)srv,
                                      sizeof(*srv)) == 0) {
        static const char req[] =
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "Content-Length: 2\r\n\r\n{}";
        ok = ok && platform_socket_send(probe, req, sizeof(req) - 1) > 0;
        char rbuf[4096];
        int n = platform_socket_receive(probe, rbuf, sizeof(rbuf) - 1);
        ok = ok && n > 0;
        if (ok) {
            rbuf[n] = '\0';
            ok = ok && strstr(rbuf, "401") != NULL;
        }
    } else {
        ok = false;
    }
    if (probe != PLATFORM_SOCKET_INVALID)
        platform_socket_close(probe);
    return ok;
}

static bool rfs_halfclose_open_clients(platform_socket_t *cli,
                                       const struct sockaddr_in *srv)
{
    static const char partial[] =
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    bool ok = true;

    for (size_t i = 0; i < RFS_HALFCLOSE_N; i++)
        cli[i] = PLATFORM_SOCKET_INVALID;

    for (size_t i = 0; i < RFS_HALFCLOSE_N && ok; i++) {
        cli[i] = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
        ok = ok && cli[i] != PLATFORM_SOCKET_INVALID;
        if (!ok)
            break;
        ok = ok && platform_socket_connect(
            cli[i], (const struct sockaddr *)srv, sizeof(*srv)) == 0;
        if (!ok)
            break;
        if (i < RFS_HALFCLOSE_N / 2) {
            /* Mid-request half-close: partial bytes, then FIN. */
            ok = ok && platform_socket_send(cli[i], partial,
                sizeof(partial) - 1) > 0;
        }
        /* else: silent after connect, then FIN. */
        rfs_half_close(cli[i]);
    }
    return ok;
}

/* The listener must actually ADMIT all N first: without this wait a slow
 * accept loop could leave every connection in the listen backlog, depth
 * would read 0 without proving anything, and the case would be vacuous. */
static bool rfs_wait_admitted_all(struct rpc_http_queue_stats *hst, size_t n)
{
    int waited_ms = 0;
    while (waited_ms < 5000) {
        rpc_http_test_queue_stats(hst);
        if (hst->admitted >= n)
            return true;
        rfs_sleep_ms(25);
        waited_ms += 25;
    }
    rpc_http_test_queue_stats(hst);
    return hst->admitted >= n;
}

/* Workers must pick up and close every one: the 5 s socket deadlines plus
 * the peer-gone pre-check bound each connection, and the 10 s queue
 * residency budget bounds the stragglers. Poll a little past that budget. */
static bool rfs_wait_depth_zero(struct rpc_http_queue_stats *hst)
{
    int waited_ms = 0;
    while (waited_ms < 12000) {
        rpc_http_test_queue_stats(hst);
        if (hst->depth == 0)
            return true;
        rfs_sleep_ms(25);
        waited_ms += 25;
    }
    rpc_http_test_queue_stats(hst);
    return hst->depth == 0;
}

static bool rfs_halfclose_run(const struct sockaddr_in *srv)
{
    platform_socket_t cli[RFS_HALFCLOSE_N];
    struct rpc_http_queue_stats hst;
    memset(&hst, 0, sizeof(hst));

    bool ok = rfs_halfclose_open_clients(cli, srv);
    ok = ok && rfs_wait_admitted_all(&hst, RFS_HALFCLOSE_N);
    ok = ok && rfs_wait_depth_zero(&hst);
    /* The door is still alive: a fresh client gets an answer (401 without
     * credentials), not a hang-up or a 503. */
    ok = ok && rfs_halfclose_probe_ok(srv);

    for (size_t i = 0; i < RFS_HALFCLOSE_N; i++) {
        if (cli[i] != PLATFORM_SOCKET_INVALID)
            platform_socket_close(cli[i]);
    }
    return ok;
}

static bool rfs_case_drains_halfclosed_loopback(void)
{
    bool ok;
    char rpcdir[512];

    printf("frontdoor drains half-closed loopback connections... ");

    test_make_tmpdir(rpcdir, sizeof(rpcdir), "rpc_frontdoor", "halfclose");
    uint16_t port = rfs_free_port();
    struct rpc_table tbl;
    rpc_table_init(&tbl);
    bool started = port != 0 &&
        rpc_http_start(&tbl, port, NULL, NULL, rpcdir);
    ok = started;
    if (started) {
        struct sockaddr_in srv;
        memset(&srv, 0, sizeof(srv));
        srv.sin_family = AF_INET;
        srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        srv.sin_port = htons(port);
        ok = rfs_halfclose_run(&srv);
        rpc_http_stop();
    }
    test_rm_rf(rpcdir);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}
#undef RFS_HALFCLOSE_N

/* ── Reserved fast lane ───────────────────────────────────────────
 *
 * Every general worker parked inside a blocking method must not stop the
 * lock-free status call from answering. One "block" request per general
 * worker (RPC_HTTP_WORKERS of them) occupies the pool (a condvar
 * handshake proves each entered its handler and none can return), then
 * dumpstate ["status_frontdoor"] must get a full reply while the gate is
 * still closed. dumpstate with any other key is not allowlisted and must
 * wait behind the workers. */
#if !defined(_WIN32)
#include <pthread.h>
#include "../../../engine/modules/rpc/src/httpserver_fastlane.h"
#include "../../../engine/modules/rpc/src/httpserver_request.h"
#include "base/safe_alloc.h"

#define RFS_LANE_BLOCKERS RPC_HTTP_WORKERS
#define RFS_LANE_REPLY_MS 5000  /* real-clock: upper bound on a loopback reply */
#define RFS_LANE_QUIET_MS 300   /* real-clock: window proving no reply arrives */

static pthread_mutex_t rfs_gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t rfs_gate_cv = PTHREAD_COND_INITIALIZER;
static int rfs_gate_entered;
static bool rfs_gate_open;

static bool rfs_lane_block(const struct json_value *params, bool help,
                           struct json_value *result)
{
    (void)params; (void)help;
    pthread_mutex_lock(&rfs_gate_mu);
    rfs_gate_entered++;
    pthread_cond_broadcast(&rfs_gate_cv);
    while (!rfs_gate_open)
        pthread_cond_wait(&rfs_gate_cv, &rfs_gate_mu);
    pthread_mutex_unlock(&rfs_gate_mu);
    json_set_object(result);
    return true;
}

static bool rfs_lane_dumpstate(const struct json_value *params, bool help,
                               struct json_value *result)
{
    (void)params; (void)help;
    json_set_object(result);
    return json_push_kv_bool(result, "lane_ok", true);
}

#define RFS_LANE_TIP_HEIGHT 4242

/* Stands in for the real in-memory getblockcount (a lock-free atomic). */
static bool rfs_lane_getblockcount(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    (void)params; (void)help;
    json_set_int(result, RFS_LANE_TIP_HEIGHT);
    return true;
}

/* Stands in for the real bounded getblockchaininfo: the provable-tip
 * atomic plus in-memory chain resolution, no node.db access. */
static bool rfs_lane_getblockchaininfo(const struct json_value *params,
                                       bool help, struct json_value *result)
{
    (void)params; (void)help;
    json_set_object(result);
    return json_push_kv_str(result, "chain", "rest") &&
           json_push_kv_int(result, "blocks", RFS_LANE_TIP_HEIGHT) &&
           json_push_kv_bool(result, "initialblockdownload", false);
}

/* Stands in for the REST status/health reads: answers 200 for exactly
 * the two fast-lane paths and nothing else (the ownership of resp->body
 * transfers to the dispatch layer, which frees it after sending). */
static bool rfs_lane_rest_serve(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp,
                                void *user_ctx)
{
    (void)user_ctx;
    if (req == NULL || resp == NULL ||
        (strcmp(req->path, "/api/v1/status") != 0 &&
         strcmp(req->path, "/api/v1/health") != 0))
        return false;
    char body[64];
    int n = snprintf(body, sizeof(body), "{\"ok\":true,\"path\":\"%s\"}",
                     req->path);
    if (n <= 0 || (size_t)n >= sizeof(body))
        return false;
    resp->body = zcl_malloc((size_t)n + 1, "rfs rest body");
    if (!resp->body)
        return false;
    memcpy(resp->body, body, (size_t)n + 1);
    resp->body_len = (size_t)n;
    resp->status_code = 200;
    resp->status_text = "OK";
    return true;
}

static int rfs_lane_connect(uint16_t port, const char *method,
                            const char *params)
{
    int fd = (int)platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    char body[160];
    int blen = snprintf(body, sizeof(body),
        "{\"method\":\"%s\",\"params\":%s,\"id\":1}", method, params);
    char req[512];
    int rlen = snprintf(req, sizeof(req),
        "POST / HTTP/1.1\r\nAuthorization: Basic dTpw\r\n"
        "Content-Length: %d\r\n\r\n%s", blen, body);
    if (write(fd, req, (size_t)rlen) != rlen) {
        close(fd);
        return -1;
    }
    return fd;
}

/* True when a reply containing want arrives within ms. */
static bool rfs_lane_reply_has(int fd, const char *want, int ms)
{
    char buf[2048];
    size_t n = 0;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (n < sizeof(buf) - 1 && poll(&p, 1, ms) > 0) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
        buf[n] = '\0';
        if (strstr(buf, want) != NULL) return true;
    }
    return false;
}

/* True when a reply containing both markers arrives within ms. The
 * buffer is local per call, so a probe checks status line and body in
 * one pass. */
static bool rfs_lane_reply_all(int fd, const char *first, const char *second,
                               int ms)
{
    char buf[2048];
    size_t n = 0;
    buf[0] = '\0';
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (n < sizeof(buf) - 1 && poll(&p, 1, ms) > 0) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
        buf[n] = '\0';
        if (strstr(buf, first) != NULL && strstr(buf, second) != NULL)
            return true;
    }
    return false;
}

static bool rfs_lane_wait_entered(int want)
{
    struct timespec dl;  /* real-clock: bound the handshake wait */
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 10;
    pthread_mutex_lock(&rfs_gate_mu);
    while (rfs_gate_entered < want &&
           pthread_cond_timedwait(&rfs_gate_cv, &rfs_gate_mu, &dl) == 0)
        ;
    bool ok = rfs_gate_entered >= want;
    pthread_mutex_unlock(&rfs_gate_mu);
    return ok;
}

static void rfs_lane_open_gate(void)
{
    pthread_mutex_lock(&rfs_gate_mu);
    rfs_gate_open = true;
    pthread_cond_broadcast(&rfs_gate_cv);
    pthread_mutex_unlock(&rfs_gate_mu);
}

#define RFS_LANE_STEP(cond, what) do { \
    if (ok && !(cond)) { printf("[%s failed] ", what); ok = false; } \
} while (0)

static bool rfs_lane_exercise(uint16_t port)
{
    int blk[RFS_LANE_BLOCKERS];
    bool ok = true;
    for (int i = 0; i < RFS_LANE_BLOCKERS; i++) {
        blk[i] = rfs_lane_connect(port, "block", "[]");
        RFS_LANE_STEP(blk[i] >= 0, "connect blocker");
    }
    RFS_LANE_STEP(rfs_lane_wait_entered(RFS_LANE_BLOCKERS), "blockers entered");
    int other = ok ? rfs_lane_connect(port, "dumpstate", "[\"peers\"]") : -1;
    int status = ok ? rfs_lane_connect(port, "dumpstate",
                                       "[\"status_frontdoor\"]") : -1;
    RFS_LANE_STEP(status >= 0 && other >= 0, "connect status");
    RFS_LANE_STEP(rfs_lane_reply_has(status, "\"lane_ok\":true",
                                     RFS_LANE_REPLY_MS), "status reply");
    RFS_LANE_STEP(!rfs_lane_reply_has(other, "lane_ok", RFS_LANE_QUIET_MS),
                  "non-allowlisted stays queued");
    /* The 2026-11-02 wedge: every general worker parked behind a stalled
     * node.db, and a plain chain-height read starved in the accept queue.
     * It must be answered promptly while all blockers are still held. */
    int height = ok ? rfs_lane_connect(port, "getblockcount", "[]") : -1;
    RFS_LANE_STEP(height >= 0, "connect getblockcount");
    RFS_LANE_STEP(rfs_lane_reply_has(height, "\"result\":4242",
                                     RFS_LANE_REPLY_MS),
                  "getblockcount answered while workers blocked");
    if (height >= 0) close(height);
    rfs_lane_open_gate();
    RFS_LANE_STEP(rfs_lane_reply_has(other, "lane_ok", RFS_LANE_REPLY_MS),
                  "queued call served after release");
    for (int i = 0; i < RFS_LANE_BLOCKERS; i++) {
        if (blk[i] >= 0) close(blk[i]);
    }
    if (status >= 0) close(status);
    if (other >= 0) close(other);
    return ok;
}

static bool rfs_case_fast_lane_serves_status(void)
{
    char rpcdir[512];
    printf("frontdoor fast lane answers status while workers are blocked... ");

    test_make_tmpdir(rpcdir, sizeof(rpcdir), "rpc_frontdoor", "fastlane");
    uint16_t port = rfs_free_port();
    struct rpc_table tbl;
    rpc_table_init(&tbl);
    struct rpc_command blk = { "test", "block", rfs_lane_block, true };
    struct rpc_command dmp = { "test", "dumpstate", rfs_lane_dumpstate, true };
    struct rpc_command cnt = { "test", "getblockcount",
                               rfs_lane_getblockcount, true };
    bool ok = port != 0 && rpc_table_append(&tbl, &blk) &&
              rpc_table_append(&tbl, &dmp) && rpc_table_append(&tbl, &cnt) &&
              rpc_http_start(&tbl, port, "u", "p", rpcdir);
    if (ok) {
        set_rpc_warmup_finished();
        ok = rfs_lane_exercise(port);
        rfs_lane_open_gate();
        rpc_http_stop();
        set_rpc_warmup_started("test");
    }
    test_rm_rf(rpcdir);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

static bool rfs_case_fast_lane_allowlist(void)
{
    printf("frontdoor fast lane allowlist is exactly status_frontdoor... ");
    static const struct {
        const char *method;
        const char *params;
        bool allowed;
    } cases[] = {
        { "dumpstate", "[\"status_frontdoor\"]", true },
        { "dumpstate", "[\"peers\"]", false },
        { "dumpstate", "[]", false },
        { "dumpstate", "[\"status_frontdoor\",1]", false },
        { "dumpstate", "{\"k\":\"status_frontdoor\"}", false },
        { "getinfo", "[\"status_frontdoor\"]", false },
        { "getblockcount", "[]", true },
        { "getbestblockhash", "[]", true },
        { "getconnectioncount", "[]", true },
        { "getblockchaininfo", "[]", true },
        { "getblockcount", "[1]", false },
        { "getblockchaininfo", "[1]", false },
        { "getnetworkinfo", "[]", false },
        { "getblock", "[]", false },
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (rpc_http_test_fastlane_allows(cases[i].method, cases[i].params)
            != cases[i].allowed)
            ok = false;
    }
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* The general dispatch path keeps the last Content-Length, so a repeated
 * header must never be fast-lane classified: the first value could fit the
 * peeked bytes while the worker would wait for the second, larger body. */
static bool rfs_format_fits(int n, size_t capacity)
{
    return n > 0 && (size_t)n < capacity;
}

static bool rfs_case_fast_lane_repeated_content_length(void)
{
    static const char body[] =
        "{\"method\":\"dumpstate\",\"params\":[\"status_frontdoor\"]}";
    char one[512], dup_big[512], dup_equal[512], dup_empty[512];
    printf("frontdoor fast lane refuses a repeated Content-Length... ");
    int n1 = snprintf(one, sizeof(one),
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n\r\n%s",
        strlen(body), body);
    int n2 = snprintf(dup_big, sizeof(dup_big),
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
        "Content-Length: 1000000\r\n\r\n%s", strlen(body), body);
    int n3 = snprintf(dup_equal, sizeof(dup_equal),
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
        "Content-Length: %zu\r\n\r\n%s", strlen(body), strlen(body), body);
    /* A bare `Content-Length:` line (value empty, LF only) is still a
     * Content-Length header to the dispatch path. */
    int n4 = snprintf(dup_empty, sizeof(dup_empty),
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
        "Content-Length:\nX-Pad: 1\r\n\r\n%s", strlen(body), body);
    bool ok = rfs_format_fits(n1, sizeof(one)) &&
        rfs_format_fits(n2, sizeof(dup_big)) &&
        rfs_format_fits(n3, sizeof(dup_equal)) &&
        rfs_format_fits(n4, sizeof(dup_empty)) &&
        rpc_http_test_fastlane_peek_matches(one) &&
        !rpc_http_test_fastlane_peek_matches(dup_big) &&
        !rpc_http_test_fastlane_peek_matches(dup_equal) &&
        !rpc_http_test_fastlane_peek_matches(dup_empty);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}

/* Use the real body length in malformed prefixes too: a rejection must
 * exercise framing, rather than merely an incomplete peeked body. */
static bool rfs_case_fast_lane_framing(void)
{
    static const char body[] =
        "{\"method\":\"getblockcount\",\"params\":[]}";
    static const struct {
        const char *headers;
        bool matches;
    } cases[] = {
        { "Content-Length: %zu\r\n", true },
        { "cOnTeNt-LeNgTh:\t %zu \t\r\n", true },
        { "Content-Length: %zu\r\nTransfer-Encoding: chunked\r\n", false },
        { "tRaNsFeR-EnCoDiNg: chunked\r\nContent-Length: %zu\r\n", false },
        { "Transfer-Encoding: chunked\r\n", false },
        { "Content-Length: +%zu\r\n", false },
        { "Content-Length: %zuxyz\r\n", false },
        { "Content-Length: %zu, 42\r\n", false },
        { "Content-Length: +42\r\n", false },
        { "Content-Length: 42xyz\r\n", false },
        { "Content-Length: 42, 42\r\n", false },
        { "Content-Length:\r\n", false },
        { "Content-Length: \t\r\n", false },
        { "Content-Length: abc\r\n", false },
        { "Content-Length: -1\r\n", false },
        { "Content-Length: 999999999999999999999999999\r\n", false },
        { "Content-Length: 4097\r\n", false },
        { "Content-Length: %zu\n", false },
        { "X-Pad: x\nContent-Length: %zu\r\n", false },
        { "Content-Length: %zu\r\nX-Pad: x\n", false },
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char headers[256], raw[512];
        int h = snprintf(headers, sizeof(headers), cases[i].headers,
                         strlen(body));
        int n = snprintf(raw, sizeof(raw), "POST / HTTP/1.1\r\n%s\r\n%s",
                         headers, body);
        bool pass = h > 0 && (size_t)h < sizeof(headers) &&
            n > 0 && (size_t)n < sizeof(raw) &&
            rpc_http_test_fastlane_peek_matches(raw) == cases[i].matches;
        printf("frontdoor fast lane framing case %zu... %s\n", i,
               pass ? "OK" : "FAIL");
        if (!pass)
            ok = false;
    }
    return ok;
}

/* Unlike the string hook, the production MSG_PEEK path sees bytes after
 * an embedded NUL. Each fixture gets a fresh socket and a complete write. */
static bool rfs_fast_lane_wire_matches(const char *raw, size_t len, bool expected)
{
    struct sim_client c;
    if (!sim_open(&c))
        return false;
    struct rpc_conn conn = { .fd = c.server };
    bool ok = write(c.client, raw, len) == (ssize_t)len;
    if (ok)
        ok = rpc_http_fastlane_conn_matches(&conn) == expected;
    sim_close(&c);
    return ok;
}

static bool rfs_case_fast_lane_header_nul(void)
{
    static const char body[] =
        "{\"method\":\"getblockcount\",\"params\":[]}";
    char raw[512];
    int n = snprintf(raw, sizeof(raw),
        "POST / HTTP/1.1\r\nX-Pad: x\r\nContent-Length: %zu\r\n\r\n%s",
        strlen(body), body);
    if (!rfs_format_fits(n, sizeof(raw)))
        return false;
    bool ok = rfs_fast_lane_wire_matches(raw, (size_t)n, true);
    size_t offsets[] = { 0, 16, (size_t)n - strlen(body) - 4 };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        char saved = raw[offsets[i]];
        raw[offsets[i]] = '\0';
        bool rejected = rfs_fast_lane_wire_matches(raw, (size_t)n, false);
        raw[offsets[i]] = saved;
        if (!rejected)
            ok = false;
    }
    printf("frontdoor fast lane refuses header NUL bytes on the wire... %s\n",
           ok ? "OK" : "FAIL");
    return ok;
}

/* The classifier's REST surface: exactly the two bodyless GET status
 * reads. Everything else -- events, wallet, peers, POST, longer paths,
 * and any GET that claims a body -- must stay on the general workers. */
static bool rfs_case_fast_lane_rest_allowlist(void)
{
    static const struct {
        const char *raw;
        bool matches;
    } cases[] = {
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:8023\r\n\r\n", true },
        { "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n", true },
        { "GET /api/v1/status?foo=bar HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", true },
        { "GET /api/v1/health?foo=bar HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", true },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n", true },
        { "GET /api/v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET /api/v1/wallet/snapshot HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET /api/v1/peers HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "POST /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET /api/v1/status/extra HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET /api/v1/health/extra HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Transfer-Encoding: chunked\r\n\r\n", false },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Content-Length: 1\r\n\r\n", false },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Content-Length: 0\r\nContent-Length: 0\r\n\r\n", false },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Content-Length: abc\r\n\r\n", false },
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "X-Pad: x\nContent-Length: 0\r\n\r\n", false },
        { "GET /api/v1/status", false },
        { "HEAD /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
        { "GET  /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", false },
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (rpc_http_test_fastlane_peek_matches(cases[i].raw) !=
            cases[i].matches)
            ok = false;
    }
    printf("frontdoor fast lane REST reads are exactly GET status and "
           "health... %s\n", ok ? "OK" : "FAIL");
    return ok;
}

/* Drive the production request handler directly (no listener, no
 * workers) with a reserved-lane context and report the reply's first
 * line: the fast lane must refuse metrics, events and every REST path
 * outside the status reads without ever running them. */
static bool rfs_lane_boundary_reply(const char *request, const char *expect)
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return false;
    bool ok = platform_socket_send_all(pair[0], request, strlen(request));
    if (ok) {
        struct rpc_table table;
        rpc_table_init(&table);
        const struct rpc_http_request_context context = {
            .table = &table, .fast_lane = true, .metrics_http_enable = true,
        };
        rpc_http_request_handle((struct rpc_conn){.fd = pair[1]}, &context);
        pair[1] = PLATFORM_SOCKET_INVALID; /* handler closed its end */
        char response[1024];
        (void)platform_socket_set_receive_timeout(pair[0], 2000);
        int received = platform_socket_receive(pair[0], response,
                                                sizeof(response) - 1);
        ok = received > 0;
        if (ok) {
            response[received] = '\0';
            ok = strstr(response, expect) == response;
        }
    }
    platform_socket_close(pair[0]);
    if (pair[1] != PLATFORM_SOCKET_INVALID) platform_socket_close(pair[1]);
    return ok;
}

static bool rfs_case_fast_lane_boundary(void)
{
    static const struct {
        const char *request;
        const char *expect;
    } cases[] = {
        { "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 503 Service Unavailable" },
        { "GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 503 Service Unavailable" },
        { "GET /events?domain=chain HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 503 Service Unavailable" },
        { "GET /api/v1/peers HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 503 Service Unavailable" },
        { "POST /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          "Content-Length: 0\r\n\r\n",
          "HTTP/1.1 503 Service Unavailable" },
        /* The allowlisted read passes the boundary and reaches the REST
         * layer's own loopback guard (a socketpair is not loopback TCP),
         * proving the boundary lets exactly the status reads through. */
        { "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 403 Forbidden" },
        { "GET /api/v1/health?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
          "HTTP/1.1 403 Forbidden" },
    };
    bool ok = true;
    set_rpc_warmup_finished();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!rfs_lane_boundary_reply(cases[i].request, cases[i].expect))
            ok = false;
    }
    set_rpc_warmup_started("test");
    printf("frontdoor fast lane refuses metrics, events and non-status "
           "REST... %s\n", ok ? "OK" : "FAIL");
    return ok;
}

/* One bodyless REST probe: connect, send the whole request, return the
 * fd with the reply pending. */
static int rfs_lane_rest_connect(uint16_t port, const char *target)
{
    int fd = (int)platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    char req[512];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", target);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) ||
        write(fd, req, (size_t)rlen) != rlen) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The gate statics survive between cases; a fresh saturation run must
 * start from zero entered blockers and a closed gate. */
static void rfs_lane_reset_gate(void)
{
    pthread_mutex_lock(&rfs_gate_mu);
    rfs_gate_entered = 0;
    rfs_gate_open = false;
    pthread_mutex_unlock(&rfs_gate_mu);
}

/* The 2026-12-07 Windows P0: park every general worker on a blocking
 * RPC, then GET /api/v1/status, GET /api/v1/health AND POST
 * getblockchaininfo must each answer 200 OK through the reserved fast
 * lane while the gate is still closed; a non-allowlisted REST read
 * stays queued and is served only after release. */
static bool rfs_lane_rest_exercise(uint16_t port)
{
    int blockers[RFS_LANE_BLOCKERS];
    bool ok = true;
    for (int i = 0; i < RFS_LANE_BLOCKERS; i++) {
        blockers[i] = rfs_lane_connect(port, "block", "[]");
        RFS_LANE_STEP(blockers[i] >= 0, "connect blocker");
    }
    RFS_LANE_STEP(rfs_lane_wait_entered(RFS_LANE_BLOCKERS),
                  "blockers entered");
    int status = ok ? rfs_lane_rest_connect(port, "/api/v1/status") : -1;
    int health = ok ? rfs_lane_rest_connect(port, "/api/v1/health") : -1;
    RFS_LANE_STEP(status >= 0 && health >= 0, "connect REST reads");
    RFS_LANE_STEP(rfs_lane_reply_all(status, "HTTP/1.1 200",
                                     "\"path\":\"/api/v1/status\"",
                                     RFS_LANE_REPLY_MS), "status reply");
    RFS_LANE_STEP(rfs_lane_reply_all(health, "HTTP/1.1 200",
                                     "\"path\":\"/api/v1/health\"",
                                     RFS_LANE_REPLY_MS), "health reply");
    int info = ok ? rfs_lane_connect(port, "getblockchaininfo", "[]") : -1;
    RFS_LANE_STEP(info >= 0, "connect getblockchaininfo");
    RFS_LANE_STEP(rfs_lane_reply_all(info, "HTTP/1.1 200",
                                     "\"chain\":\"rest\"",
                                     RFS_LANE_REPLY_MS),
                  "getblockchaininfo answered while workers blocked");
    int other = ok ? rfs_lane_rest_connect(port, "/api/v1/peers") : -1;
    RFS_LANE_STEP(other >= 0, "connect non-allowlisted REST");
    RFS_LANE_STEP(!rfs_lane_reply_has(other, "HTTP/1.1",
                                      RFS_LANE_QUIET_MS),
                  "non-allowlisted REST stays queued");
    rfs_lane_open_gate();
    RFS_LANE_STEP(rfs_lane_reply_has(other, "HTTP/1.1 404",
                                     RFS_LANE_REPLY_MS),
                  "queued REST served after release");
    for (int i = 0; i < RFS_LANE_BLOCKERS; i++) {
        if (blockers[i] >= 0) close(blockers[i]);
    }
    if (status >= 0) close(status);
    if (health >= 0) close(health);
    if (info >= 0) close(info);
    if (other >= 0) close(other);
    return ok;
}

static bool rfs_case_fast_lane_rest(void)
{
    char rpcdir[512];
    printf("frontdoor fast lane answers REST status and health while "
           "workers are blocked... ");

    test_make_tmpdir(rpcdir, sizeof(rpcdir), "rpc_frontdoor", "fastlane_rest");
    uint16_t port = rfs_free_port();
    struct rpc_table tbl;
    rpc_table_init(&tbl);
    struct rpc_command blk = { "test", "block", rfs_lane_block, true };
    struct rpc_command gbci = { "test", "getblockchaininfo",
                                rfs_lane_getblockchaininfo, true };
    rpc_http_set_rest_handler(rfs_lane_rest_serve, NULL);
    bool ok = port != 0 && rpc_table_append(&tbl, &blk) &&
              rpc_table_append(&tbl, &gbci) &&
              rpc_http_start(&tbl, port, "u", "p", rpcdir);
    if (ok) {
        set_rpc_warmup_finished();
        rfs_lane_reset_gate();
        ok = rfs_lane_rest_exercise(port);
        rfs_lane_open_gate();
        rpc_http_stop();
        set_rpc_warmup_started("test");
    }
    rpc_http_set_rest_handler(NULL, NULL);
    test_rm_rf(rpcdir);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok;
}
#endif

/* S674 transport regressions: also runnable without the admission queue. */
static bool rfs_transport_line_bounds(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return false;
    struct rpc_conn conn = { .fd = sv[0], .ssl = NULL };
    char line[8] = "guard";
    bool ok = !read_line(&conn, line, 0);
    ok &= strcmp(line, "guard") == 0;
    ok &= !read_line(&conn, NULL, sizeof(line));
    ok &= !read_line(NULL, line, sizeof(line));
    ok &= read_line(&conn, line, 1);
    ok &= line[0] == '\0';
    ok &= platform_socket_send(sv[1], "ok\r\n", 4) == 4;
    ok &= read_line(&conn, line, sizeof(line));
    ok &= strcmp(line, "ok") == 0;
    platform_socket_close(sv[0]);
    platform_socket_close(sv[1]);
    printf("rpc transport line bounds: %s\n", ok ? "OK" : "FAIL");
    return ok;
}

static bool rfs_transport_header_bounds(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return false;
    struct rpc_conn conn = { .fd = sv[0], .ssl = NULL };
    char large[600];
    memset(large, 'x', sizeof(large) - 1);
    large[sizeof(large) - 1] = '\0';
    rpc_conn_send_response_with_type(&conn, 200, large, "text/plain", "x", 1);
    rpc_conn_send_response_with_type(&conn, 200, "OK", large, "x", 1);
    rpc_conn_send_response_with_type(&conn, 200, NULL, "text/plain", "x", 1);
    rpc_conn_send_response_with_type(&conn, 200, "OK", NULL, "x", 1);
    rpc_conn_send_response(&conn, 200, "OK", NULL, 1);
    rpc_conn_send_response(&conn, 200, "OK", "x", 1);
    rpc_conn_close(&conn);
    char got[256];
    size_t used = 0;
    int n;
    while ((n = platform_socket_receive(sv[1], got + used,
                                        sizeof(got) - 1 - used)) > 0)
        used += (size_t)n;
    got[used] = '\0';
    platform_socket_close(sv[1]);
    bool ok = n == 0 && strcmp(got,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 1\r\nConnection: close\r\n\r\nx") == 0;
    printf("rpc transport header bounds: %s\n", ok ? "OK" : "FAIL");
    return ok;
}

int test_rpc_frontdoor_slots(void)
{
    int failures = 0;
    struct rpc_http_queue_stats st;
    size_t cap;

    /* Discover the capacity through the same surface the tests use, so
     * this file never carries a hand-typed copy of RPC_HTTP_QUEUE_CAP
     * that can drift away from the server's. */
    rpc_http_test_queue_reset(-1);
    rpc_http_test_queue_stats(&st);
    cap = st.capacity;
    if (cap == 0 || cap + 8 > SIM_MAX) {
        printf("rpc frontdoor: implausible queue capacity %zu\n", cap);
        return 1;
    }

    if (!rfs_case_full_queue_refuses(cap, &st)) failures++;
    if (!rfs_case_reclaims_hangup(cap, &st)) failures++;
    if (!rfs_case_reclaims_stale(cap, &st)) failures++;
    if (!rfs_case_survives_hangup_run(cap, &st)) failures++;
    if (!rfs_case_no_fd_leak_on_empty(cap, &st)) failures++;
#if defined(_WIN32)
    printf("frontdoor reclaims a partial request followed by close... "
           "SKIP (Windows: WSAPoll RDHUP signaling unverified)\n");
    printf("frontdoor survives a run of partial-then-close TCP clients... "
           "SKIP (Windows: WSAPoll RDHUP signaling unverified)\n");
#else
    if (!rfs_case_reclaims_partial_close(cap, &st)) failures++;
    if (!rfs_case_survives_partial_close_run(cap, &st)) failures++;
#endif
    static bool (*const local_cases[])(void) = {
        rfs_transport_line_bounds,
        rfs_transport_header_bounds,
        rfs_case_drains_halfclosed_loopback,
#if !defined(_WIN32)
        rfs_case_fast_lane_allowlist,
        rfs_case_fast_lane_repeated_content_length,
        rfs_case_fast_lane_framing,
        rfs_case_fast_lane_header_nul,
        rfs_case_fast_lane_serves_status,
        rfs_case_fast_lane_rest_allowlist,
        rfs_case_fast_lane_boundary,
        rfs_case_fast_lane_rest,
#endif
    };
    for (size_t i = 0; i < sizeof(local_cases) / sizeof(local_cases[0]); i++) {
        if (!local_cases[i]()) failures++;
    }

    rpc_http_test_queue_reset(-1);

    printf("\n%d rpc front-door slot tests, %d failed\n", 18, failures);
    return failures;
}
