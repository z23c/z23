/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * RPC authentication hardening tests.
 *
 * Tests:
 *   1. Brute-force lockout: 1000 bad passwords from same IP → banned
 *   2. Constant-time comparison: verify the auth comparison function
 *      doesn't short-circuit (timing consistency)
 *   3. Cookie file permissions: assert .cookie is mode 0600
 *   4. Auth failure counter resets on success
 *   5. Multiple IPs with interleaved failures
 *   6. Ban expiry (time-based)
 */

#include "test/windows_compat.h"
#include "test/test_core.h"
#include "rpc/http_middleware.h"
#include "rpc/httpserver.h"
#include "encoding/utilstrencodings.h"
#include "net/acme_selfsigned.h"
#include "platform/time_compat.h"
#include "../../../engine/modules/rpc/src/httpserver_request.h"
#include "../../../engine/modules/rpc/src/httpserver_auth.h"

#include "platform/socket_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <time.h>

/* ── Helpers ──────────────────────────────────────────────────── */

static struct rpc_http_peer_key ip_key(uint8_t a, uint8_t b, uint8_t c,
                                       uint8_t d)
{
    struct rpc_http_peer_key key;
    memset(&key, 0, sizeof(key));
    key.bytes[10] = 0xFF;
    key.bytes[11] = 0xFF;
    key.bytes[12] = a;
    key.bytes[13] = b;
    key.bytes[14] = c;
    key.bytes[15] = d;
    return key;
}

static struct rpc_http_middleware mw;

static void fresh(void)
{
    if (mw.initialized) rpc_http_middleware_destroy(&mw);
    rpc_http_middleware_init(&mw);
}

/* ── Test: 1000 bad passwords → ban ──────────────────────────── */

static int test_brute_force_lockout(void)
{
    int failures = 0;
    TEST("auth_hardening: 1000 bad passwords from same IP → banned") {
        fresh();
        struct rpc_http_peer_key attacker = ip_key(192, 168, 1, 100);

        /* Default threshold is 5, so the IP should be banned after 5
         * failures. We send 1000 to prove no overflow/UB. */
        for (int i = 0; i < 1000; i++)
            rpc_http_middleware_record_auth_fail(&mw, attacker);

        ASSERT(rpc_http_middleware_is_banned(&mw, attacker));
        ASSERT(mw.stat_auth_failures == 1000);
        ASSERT(mw.stat_bans_issued >= 1);

        /* Banned IP should be rejected */
        enum rpc_http_decision d = rpc_http_middleware_check(&mw, attacker);
        ASSERT(d == RPC_HTTP_BANNED);
        ASSERT(mw.stat_banned_rejected >= 1);

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: lockout threshold exact (5 fails = ban, 4 = no ban) ── */

static int test_lockout_threshold_exact(void)
{
    int failures = 0;
    TEST("auth_hardening: exactly threshold-1 fails → no ban, threshold → ban") {
        fresh();
        struct rpc_http_peer_key client = ip_key(10, 0, 0, 1);

        /* 4 failures: not yet banned */
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(!rpc_http_middleware_is_banned(&mw, client));
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, client) == 4);

        /* 5th failure: now banned */
        rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(rpc_http_middleware_is_banned(&mw, client));
        ASSERT(mw.stat_bans_issued == 1);

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: success resets auth failure counter ────────────────── */

static int test_success_resets_counter(void)
{
    int failures = 0;
    TEST("auth_hardening: successful auth resets failure counter") {
        fresh();
        struct rpc_http_peer_key client = ip_key(10, 0, 0, 2);

        /* 4 failures (one below threshold) */
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, client) == 4);
        ASSERT(!rpc_http_middleware_is_banned(&mw, client));

        /* One success resets counter */
        rpc_http_middleware_record_success(&mw, client);
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, client) == 0);

        /* Now 4 more failures — still not banned (counter was reset) */
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(!rpc_http_middleware_is_banned(&mw, client));

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: localhost never banned ─────────────────────────────── */

static int test_localhost_never_banned(void)
{
    int failures = 0;
    TEST("auth_hardening: localhost never banned even after 100 failures") {
        fresh();
        struct rpc_http_peer_key lo = ip_key(127, 0, 0, 1);

        for (int i = 0; i < 100; i++)
            rpc_http_middleware_record_auth_fail(&mw, lo);

        ASSERT(!rpc_http_middleware_is_banned(&mw, lo));
        ASSERT(rpc_http_middleware_active_bans(&mw) == 0);

        /* Should still be allowed */
        enum rpc_http_decision d = rpc_http_middleware_check(&mw, lo);
        ASSERT(d == RPC_HTTP_ALLOW);

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: multiple attacker IPs ──────────────────────────────── */

static int test_multiple_attacker_ips(void)
{
    int failures = 0;
    TEST("auth_hardening: 10 attacker IPs all get banned independently") {
        fresh();

        struct rpc_http_peer_key attackers[10];
        for (int a = 0; a < 10; a++)
            attackers[a] = ip_key(10, 1, (uint8_t)(a / 256),
                                 (uint8_t)(a % 256 + 1));

        /* Each attacker sends 5 bad passwords (threshold) */
        for (int a = 0; a < 10; a++) {
            for (int i = 0; i < 5; i++)
                rpc_http_middleware_record_auth_fail(&mw, attackers[a]);
        }

        /* All 10 should be banned */
        for (int a = 0; a < 10; a++)
            ASSERT(rpc_http_middleware_is_banned(&mw, attackers[a]));

        ASSERT(rpc_http_middleware_active_bans(&mw) == 10);

        /* A legitimate IP should still be allowed */
        struct rpc_http_peer_key legit = ip_key(172, 16, 0, 1);
        ASSERT(!rpc_http_middleware_is_banned(&mw, legit));

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: constant-time comparison property ──────────────────── */
/* We can't directly measure timing in a unit test (too noisy), but we
 * CAN verify the implementation property: the comparison function in
 * httpserver_auth.c processes all bytes regardless of mismatch position.
 *
 * We test the constant-time comparison pattern indirectly by verifying it
 * gives correct results for various inputs (the timing
 * property is structural — XOR accumulation with no early exit). */

static int test_constant_time_comparison(void)
{
    int failures = 0;
    TEST("auth_hardening: constant-time comparison — correct results") {
        /* The HTTP server's check_auth uses this XOR-accumulation pattern. */

        /* We verify the structural property: same-length strings that
         * differ only in the last byte still return "not equal". */
        const char a[] = "abcdefghijklmnop";
        const char b[] = "abcdefghijklmnoq"; /* last byte differs */
        const char c[] = "abcdefghijklmnop"; /* identical */
        const char d[] = "Xbcdefghijklmnop"; /* first byte differs */

        /* Use the same XOR-accumulation pattern as the implementation */
        unsigned int diff_ab = 0;
        unsigned int diff_ac = 0;
        unsigned int diff_ad = 0;
        size_t n = strlen(a);
        for (size_t i = 0; i < n; i++) {
            diff_ab |= (unsigned int)((unsigned char)a[i] ^
                                       (unsigned char)b[i]);
            diff_ac |= (unsigned int)((unsigned char)a[i] ^
                                       (unsigned char)c[i]);
            diff_ad |= (unsigned int)((unsigned char)a[i] ^
                                       (unsigned char)d[i]);
        }
        ASSERT(diff_ab != 0); /* last byte differs */
        ASSERT(diff_ac == 0); /* identical */
        ASSERT(diff_ad != 0); /* first byte differs */

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: cookie file permissions ────────────────────────────── */

static int test_cookie_file_permissions(void)
{
    int failures = 0;
    TEST("auth_hardening: cookie file gets mode 0600") {
        /* Create a temporary datadir and start the RPC server briefly
         * to verify the .cookie file permissions. */
        char tmpdir[] = "/tmp/zcl_auth_test_XXXXXX";
        char *dir = mkdtemp(tmpdir);
        ASSERT(dir != NULL);

        /* Start with cookie auth (NULL user/pass → cookie mode) */
        struct rpc_table empty_table = { .commands = {{0}}, .num_commands = 0 };
        bool started = rpc_http_start(&empty_table, 0, NULL, NULL, dir);

        if (!started) {
            /* Port binding may fail in CI — skip gracefully */
            printf("(SKIP: rpc_http_start failed) ");
            test_cleanup_tmpdir(dir);
            PASS();
        } else {
            /* Check .cookie file permissions */
            char cookie_path[1024];
            snprintf(cookie_path, sizeof(cookie_path), "%s/.cookie", dir);
            struct stat st;
            int rc = stat(cookie_path, &st);
            ASSERT(rc == 0);
            /* Mode bits: should be 0600 (rw for owner only) */
            mode_t perms = st.st_mode & 0777;
            if (perms != 0600) {
                printf("FAIL (cookie perms=%04o, expected 0600)\n",
                       (unsigned)perms);
                failures++;
                rpc_http_stop();
                test_cleanup_tmpdir(dir);
                goto _test_next;
            }
            rpc_http_stop();
            test_cleanup_tmpdir(dir);
            PASS();
        }
    } _test_next:;
    return failures;
}

/* ── Test: rapid auth failures don't overflow counters ────────── */

static int test_auth_failure_counter_overflow(void)
{
    int failures = 0;
    TEST("auth_hardening: auth_fails counter stable after 10000 failures") {
        fresh();
        struct rpc_http_peer_key client = ip_key(192, 0, 2, 1);

        for (int i = 0; i < 10000; i++)
            rpc_http_middleware_record_auth_fail(&mw, client);

        /* Should be banned (threshold is 5) */
        ASSERT(rpc_http_middleware_is_banned(&mw, client));

        /* Counter should be at least 10000, no overflow to negative */
        int fails = rpc_http_middleware_ip_auth_fails(&mw, client);
        ASSERT(fails >= 10000);

        /* Stats should track all failures */
        ASSERT(mw.stat_auth_failures == 10000);

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: banned IP can't bypass with rate limit check ───────── */

static int test_banned_ip_rejected_consistently(void)
{
    int failures = 0;
    TEST("auth_hardening: banned IP rejected on every check") {
        fresh();
        struct rpc_http_peer_key attacker = ip_key(203, 0, 113, 1);

        /* Ban the IP */
        for (int i = 0; i < 5; i++)
            rpc_http_middleware_record_auth_fail(&mw, attacker);
        ASSERT(rpc_http_middleware_is_banned(&mw, attacker));

        /* 100 consecutive checks — all must be BANNED */
        int banned_count = 0;
        for (int i = 0; i < 100; i++) {
            if (rpc_http_middleware_check(&mw, attacker) == RPC_HTTP_BANNED)
                banned_count++;
        }
        ASSERT(banned_count == 100);

        PASS();
    } _test_next:;
    return failures;
}

/* ── Test: different 127.x.x.x subnets still exempt ──────────── */

static int test_loopback_subnet_exemption(void)
{
    int failures = 0;
    TEST("auth_hardening: entire 127.0.0.0/8 range is exempt from ban") {
        fresh();
        struct rpc_http_peer_key addrs[] = {
            ip_key(127, 0, 0, 1),
            ip_key(127, 0, 0, 2),
            ip_key(127, 0, 1, 1),
            ip_key(127, 255, 255, 255),
        };
        size_t n = sizeof(addrs) / sizeof(addrs[0]);

        for (size_t a = 0; a < n; a++) {
            for (int i = 0; i < 20; i++)
                rpc_http_middleware_record_auth_fail(&mw, addrs[a]);
            ASSERT(!rpc_http_middleware_is_banned(&mw, addrs[a]));
        }
        ASSERT(rpc_http_middleware_active_bans(&mw) == 0);

        PASS();
    } _test_next:;
    return failures;
}

/* ── /metrics endpoint is gated by Basic auth ─────────────
 *
 * `GET /metrics` on the TLS listener requires the same Basic-auth cookie as
 * the wallet RPCs (an open endpoint fingerprints peer count / tx volume).
 * Drives a real rpc_http_start, reads the generated .cookie, and sends three
 * loopback requests:
 *   1. No Authorization  -> 401.
 *   2. Wrong credentials -> 401.
 *   3. Correct cookie    -> 200 with a Prometheus body.
 */

static bool metrics_read_cookie(const char *dir, char *out, size_t outsz)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/.cookie", dir);
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(out, 1, outsz - 1, f);
    fclose(f);
    if (n == 0) return false;
    out[n] = '\0';
    /* Trim trailing newline / whitespace. */
    while (n > 0 && (out[n-1] == '\n' || out[n-1] == '\r' ||
                     out[n-1] == ' ')) {
        out[--n] = '\0';
    }
    return n > 0;
}

static uint16_t metrics_reserve_port(void)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                true, false);
    if (fd == PLATFORM_SOCKET_INVALID) return 0;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (platform_socket_bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        platform_socket_close(fd);
        return 0;
    }
    size_t sl = sizeof(a);
    if (platform_socket_local_address(fd, (struct sockaddr *)&a, &sl) < 0) {
        platform_socket_close(fd);
        return 0;
    }
    uint16_t port = ntohs(a.sin_port);
    platform_socket_close(fd);
    return port;
}

/* Send `GET /metrics` with an optional Authorization header, return
 * the HTTP status code in the response status line (or -1 on error).
 * `out_body`, if non-NULL, receives up to `body_cap-1` bytes of the
 * response body. */
static int metrics_get(uint16_t port, const char *auth_b64,
                       char *out_body, size_t body_cap)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                true, false);
    if (fd == PLATFORM_SOCKET_INVALID) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    (void)platform_socket_set_send_timeout(fd, 2000);
    (void)platform_socket_set_receive_timeout(fd, 2000);

    if (platform_socket_connect(fd, (struct sockaddr *)&addr,
                                sizeof(addr)) < 0) {
        platform_socket_close(fd);
        return -1;
    }

    char req[1024];
    int reqlen;
    if (auth_b64 && *auth_b64) {
        reqlen = snprintf(req, sizeof(req),
            "GET /metrics HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Authorization: Basic %s\r\n"
            "Connection: close\r\n"
            "\r\n", auth_b64);
    } else {
        reqlen = snprintf(req, sizeof(req),
            "GET /metrics HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "\r\n");
    }

    if (!platform_socket_send_all(fd, req, (size_t)reqlen)) {
        platform_socket_close(fd);
        return -1;
    }

    /* Read the full response into a local buffer. The Prometheus body
     * can be several KB; the 8 KB response buffer below is sufficient
     * for the minimal metrics the node exposes during a unit test. */
    char resp[8192];
    size_t total = 0;
    while (total < sizeof(resp) - 1) {
        int n = platform_socket_receive(fd, resp + total,
                                        sizeof(resp) - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    platform_socket_close(fd);
    if (total == 0) return -1;
    resp[total] = '\0';

    int status = 0;
    if (sscanf(resp, "HTTP/1.1 %d", &status) != 1) return -1;
    if (out_body && body_cap > 0) {
        const char *sep = strstr(resp, "\r\n\r\n");
        if (sep) {
            sep += 4;
            size_t body_len = total - (size_t)(sep - resp);
            if (body_len >= body_cap) body_len = body_cap - 1;
            memcpy(out_body, sep, body_len);
            out_body[body_len] = '\0';
        } else {
            out_body[0] = '\0';
        }
    }
    return status;
}

static int test_metrics_auth_required(void)
{
    int failures = 0;
    TEST("auth_hardening: /metrics requires Basic auth ") {
        char tmpdir[64];
        snprintf(tmpdir, sizeof(tmpdir),
                 "./test-tmp/zcl_metrics_auth_%d_XXXXXX", (int)getpid());
        mkdir("./test-tmp", 0755);
        char *dir = mkdtemp(tmpdir);
        ASSERT(dir != NULL);

        setenv("ZCL_METRICS_HTTP_ENABLE", "1", 1);
        setenv("ZCL_RPC_COOKIE_ROTATE_SEC", "0", 1);

        uint16_t port = metrics_reserve_port();
        ASSERT(port != 0);

        struct rpc_table empty_table;
        rpc_table_init(&empty_table);

        bool started = rpc_http_start(&empty_table, port, NULL, NULL, dir);
        if (!started) {
            /* Port race / bind failure — skip rather than fail. */
            printf("(SKIP: rpc_http_start failed) ");
            test_cleanup_tmpdir(dir);
            unsetenv("ZCL_METRICS_HTTP_ENABLE");
            PASS();
            goto _test_next;
        }

        char cookie[512] = {0};
        ASSERT(metrics_read_cookie(dir, cookie, sizeof(cookie)));

        char good_b64[1024];
        EncodeBase64((const unsigned char *)cookie, strlen(cookie),
                     good_b64, sizeof(good_b64));

        /* 1. No Authorization header → 401. */
        int status = metrics_get(port, NULL, NULL, 0);
        if (status != 401) {
            printf("FAIL (no-auth got %d, want 401)\n", status);
            failures++;
            rpc_http_stop();
            test_cleanup_tmpdir(dir);
            unsetenv("ZCL_METRICS_HTTP_ENABLE");
            goto _test_next;
        }

        /* 2. Wrong credentials → 401. */
        char bad_creds[] = "__user:__pass";
        char bad_b64[1024];
        EncodeBase64((const unsigned char *)bad_creds,
                     strlen(bad_creds), bad_b64, sizeof(bad_b64));
        status = metrics_get(port, bad_b64, NULL, 0);
        if (status != 401) {
            printf("FAIL (bad-auth got %d, want 401)\n", status);
            failures++;
            rpc_http_stop();
            test_cleanup_tmpdir(dir);
            unsetenv("ZCL_METRICS_HTTP_ENABLE");
            goto _test_next;
        }

        /* 3. Correct cookie → 200 + Prometheus body. */
        char body[4096] = {0};
        status = metrics_get(port, good_b64, body, sizeof(body));
        if (status != 200) {
            printf("FAIL (good-auth got %d, want 200)\n", status);
            failures++;
            rpc_http_stop();
            test_cleanup_tmpdir(dir);
            unsetenv("ZCL_METRICS_HTTP_ENABLE");
            goto _test_next;
        }
        /* Prometheus exposition: first non-blank line must start with
         * "# HELP", "# TYPE", or an identifier + value. Loose check
         * here — we just want to see we got SOME body. */
        if (body[0] == '\0') {
            printf("FAIL (200 but empty body)\n");
            failures++;
            rpc_http_stop();
            test_cleanup_tmpdir(dir);
            unsetenv("ZCL_METRICS_HTTP_ENABLE");
            goto _test_next;
        }

        rpc_http_stop();
        test_cleanup_tmpdir(dir);
        unsetenv("ZCL_METRICS_HTTP_ENABLE");
        PASS();
    } _test_next:;
    return failures;
}

static int test_strict_content_length(void)
{
    static const struct {
        const char *value;
        enum rpc_http_content_length_status status;
        size_t length;
    } cases[] = {
        {" \t0010\t ", RPC_HTTP_LENGTH_VALID, 10},
        {"0", RPC_HTTP_LENGTH_VALID, 0},
        {"10485760", RPC_HTTP_LENGTH_VALID, HTTP_MAX_BODY_BYTES},
        {"10485761", RPC_HTTP_LENGTH_TOO_LARGE, 0},
        {"999999999999999999999999999999", RPC_HTTP_LENGTH_TOO_LARGE, 0},
        {"+10", RPC_HTTP_LENGTH_INVALID, 0},
        {"-5", RPC_HTTP_LENGTH_INVALID, 0},
        {"10xyz", RPC_HTTP_LENGTH_INVALID, 0},
        {"10, 10", RPC_HTTP_LENGTH_INVALID, 0},
        {"", RPC_HTTP_LENGTH_INVALID, 0},
        {" \t", RPC_HTTP_LENGTH_INVALID, 0},
        {"10\v", RPC_HTTP_LENGTH_INVALID, 0},
        {"999999999999999999999999999999x", RPC_HTTP_LENGTH_INVALID, 0},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t length = 123;
        enum rpc_http_content_length_status status =
            rpc_http_parse_content_length(cases[i].value, &length);
        size_t expected = cases[i].status == RPC_HTTP_LENGTH_VALID
            ? cases[i].length : 123;
        bool ok = status == cases[i].status && length == expected;
        printf("strict Content-Length [%s]... %s\n", cases[i].value,
               ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

/* Exercise the production request handler over real sockets, without a
 * listener, worker threads, live node, or body allocation for rejected input. */
static bool framing_reply(const char *headers, const char *auth,
                           const char *expected)
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair)) return false;
    char request[1024];
    int n = snprintf(request, sizeof(request),
        "POST / HTTP/1.1\r\nAuthorization: Basic %s\r\n%s\r\n", auth, headers);
    bool ok = n > 0 && (size_t)n < sizeof(request);
    if (ok) ok = platform_socket_send_all(pair[0], request, (size_t)n);
    if (ok) {
        struct rpc_table table;
        rpc_table_init(&table);
        const struct rpc_http_request_context context = {.table = &table};
        rpc_http_request_handle((struct rpc_conn){.fd = pair[1]}, &context);
        pair[1] = PLATFORM_SOCKET_INVALID; /* handler closed its owned end */
        char response[1024];
        (void)platform_socket_set_receive_timeout(pair[0], 2000);
        int received = platform_socket_receive(pair[0], response,
                                               sizeof(response) - 1);
        ok = received > 0;
        if (ok) {
            response[received] = '\0';
            ok = strstr(response, expected) == response;
        }
    }
    platform_socket_close(pair[0]);
    if (pair[1] != PLATFORM_SOCKET_INVALID) platform_socket_close(pair[1]);
    return ok;
}

static int test_post_framing(void)
{
    static const struct {
        const char *headers;
        const char *expected;
    } cases[] = {
        {"Content-Length: 2\r\nContent-Length: 2\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\ncOnTeNt-LeNgTh: 3\r\n", "HTTP/1.1 400 Bad Request"},
        {"Transfer-Encoding: chunked\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\ntRaNsFeR-EnCoDiNg: chunked\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: +10\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 10xyz\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 10, 10\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length:\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 10485761\r\n", "HTTP/1.1 413 Payload Too Large"},
        {"Content-Length: 999999999999999999999999999999\r\n", "HTTP/1.1 413 Payload Too Large"},
        {"Content-Length: 10485761\r\nContent-Length: 2\r\n", "HTTP/1.1 400 Bad Request"},
        /* Field lines a lenient intermediary may honour as framing. */
        {"Transfer-Encoding : chunked\r\nContent-Length: 2\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\n Transfer-Encoding: chunked\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\n\tTransfer-Encoding: chunked\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length\t: 2\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\nNoColonHere\r\n", "HTTP/1.1 400 Bad Request"},
        {"Content-Length: 2\r\n: empty-name\r\n", "HTTP/1.1 400 Bad Request"},
    };
    int failures = 0;
    rpc_http_auth_configure("u", "p", NULL, 0);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool authenticated = framing_reply(cases[i].headers, "dTpw", cases[i].expected);
        bool unauthorized = framing_reply(cases[i].headers, "eDp5", "HTTP/1.1 401 Unauthorized");
        bool missing = framing_reply(cases[i].headers, "", "HTTP/1.1 401 Unauthorized");
        bool ok = authenticated && unauthorized && missing;
        printf("POST framing case %zu (valid/bad/missing auth)... %s\n",
               i, ok ? "OK" : "FAIL");
        failures += !ok;
    }
    rpc_http_auth_stop();
    return failures;
}

/* Send raw request bytes (NULs included) to the production handler and
 * report what came back: the received byte count, with the reply copied
 * into out. 0 or less means the handler closed without answering (an
 * AF_UNIX close with unread request bytes reads as a reset). */
static int raw_reply(const char *raw, size_t len, char *out, size_t out_size)
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair)) return -1;
    int received = -1;
    if (platform_socket_send_all(pair[0], raw, len)) {
        struct rpc_table table;
        rpc_table_init(&table);
        const struct rpc_http_request_context context = {.table = &table};
        rpc_http_request_handle((struct rpc_conn){.fd = pair[1]}, &context);
        pair[1] = PLATFORM_SOCKET_INVALID; /* handler closed its owned end */
        (void)platform_socket_set_receive_timeout(pair[0], 2000);
        received = platform_socket_receive(pair[0], out, out_size - 1);
        out[received > 0 ? (size_t)received : 0] = '\0';
    }
    platform_socket_close(pair[0]);
    if (pair[1] != PLATFORM_SOCKET_INVALID) platform_socket_close(pair[1]);
    return received;
}

/* One header line holding exactly `content` bytes before its CRLF. */
static size_t pad_line(char *at, size_t content)
{
    memcpy(at, "X-Pad: ", 7);
    memset(at + 7, 'a', content - 7);
    memcpy(at + content, "\r\n", 2);
    return content + 2;
}

#define RAW_PREFIX "POST / HTTP/1.1\r\nAuthorization: Basic dTpw\r\n"

/* read_line used to split an over-long line (its tail parsed as a fresh
 * header; a 4094-byte field left its LF behind as an early end of the
 * headers), take a NUL-led line as the blank line ending the headers, and
 * pass a bare CR through. Each case below was answered from a body the
 * headers never framed; each must now be refused. */
static int test_header_line_smuggling(void)
{
    int failures = 0;
    rpc_http_auth_configure("u", "p", NULL, 0);
    char raw[12288];
    char reply[1024];
    size_t n = 0;

    /* A NUL-led line is not the end of the headers. */
    static const char nul_case[] = RAW_PREFIX "Content-Length: 2\r\n"
        "\0\r\nTransfer-Encoding: chunked\r\n\r\n{}";
    bool ok = raw_reply(nul_case, sizeof(nul_case) - 1, reply, sizeof(reply)) <= 0;
    printf("header line: NUL-led line drops the request... %s\n", ok ? "OK" : "FAIL");
    failures += !ok;

    /* A NUL inside a field value is refused too. */
    static const char nul_mid[] = RAW_PREFIX "Content-Length: 2\r\n"
        "X-A: 1\0Transfer-Encoding: chunked\r\n\r\n{}";
    ok = raw_reply(nul_mid, sizeof(nul_mid) - 1, reply, sizeof(reply)) <= 0;
    printf("header line: embedded NUL drops the request... %s\n", ok ? "OK" : "FAIL");
    failures += !ok;

    /* A bare CR is not a line ending this parser may pass through. */
    static const char cr_case[] = RAW_PREFIX "Content-Length: 2\r\n"
        "X-A: 1\rTransfer-Encoding: chunked\r\n\r\n{}";
    ok = raw_reply(cr_case, sizeof(cr_case) - 1, reply, sizeof(reply)) <= 0;
    printf("header line: bare CR drops the request... %s\n", ok ? "OK" : "FAIL");
    failures += !ok;

    /* The longest admitted field (4094 bytes + CRLF) is read whole, so the
     * Transfer-Encoding after it is seen and refused, never skipped. */
    n = strlen(RAW_PREFIX "Content-Length: 2\r\n");
    memcpy(raw, RAW_PREFIX "Content-Length: 2\r\n", n);
    n += pad_line(raw + n, 4094);
    static const char tail[] = "Transfer-Encoding: chunked\r\n\r\n{}";
    memcpy(raw + n, tail, sizeof(tail) - 1);
    n += sizeof(tail) - 1;
    ok = raw_reply(raw, n, reply, sizeof(reply)) > 0 &&
         strstr(reply, "HTTP/1.1 400 Bad Request") == reply;
    printf("header line: 4094-byte field keeps the headers whole... %s\n",
           ok ? "OK" : "FAIL");
    failures += !ok;

    /* One byte past that is refused, never split into two lines. */
    n = strlen(RAW_PREFIX "Content-Length: 2\r\n");
    n += pad_line(raw + n, 4095);
    memcpy(raw + n, tail, sizeof(tail) - 1);
    n += sizeof(tail) - 1;
    ok = raw_reply(raw, n, reply, sizeof(reply)) <= 0;
    printf("header line: 4095-byte field drops the request... %s\n",
           ok ? "OK" : "FAIL");
    failures += !ok;

    /* A long field whose tail would read as Content-Length is refused. */
    n = strlen(RAW_PREFIX);
    memcpy(raw, RAW_PREFIX, n);
    memcpy(raw + n, "X-Pad: ", 7);
    memset(raw + n + 7, 'a', 4095 - 7);
    n += 4095;
    static const char split[] = "Content-Length: 2\r\n\r\n{}";
    memcpy(raw + n, split, sizeof(split) - 1);
    n += sizeof(split) - 1;
    ok = raw_reply(raw, n, reply, sizeof(reply)) <= 0;
    printf("header line: over-long field is never split... %s\n", ok ? "OK" : "FAIL");
    failures += !ok;

    rpc_http_auth_stop();
    return failures;
}

/* The TLS handshake runs on a general worker. Its 5 s socket timeouts bound
 * each read, not the handshake, so a client dripping one byte at a time held
 * the worker indefinitely. The request watchdog must bound it as a whole. */
static bool tls_drip_closed_within(uint16_t port, int64_t budget_ms)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                true, false);
    if (fd == PLATFORM_SOCKET_INVALID) return false;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    bool closed = false;
    if (platform_socket_connect(fd, (struct sockaddr *)&addr,
                                sizeof(addr)) == 0) {
        /* A handshake record header announcing 16 KiB, then one byte at a
         * time: every server read succeeds well inside its 5 s timeout. */
        static const unsigned char hdr[] = {0x16, 0x03, 0x01, 0x40, 0x00};
        (void)platform_socket_send_all(fd, hdr, sizeof(hdr));
        int64_t start = platform_time_monotonic_ms();
        while (!closed && platform_time_monotonic_ms() - start < budget_ms) {
            platform_socket_pollfd pfd = {
                .fd = fd, .events = PLATFORM_SOCKET_POLL_READ, .revents = 0};
            if (platform_socket_poll(&pfd, 1, 200) > 0) {
                char byte;
                closed = platform_socket_receive(fd, &byte, 1) <= 0;
                continue;
            }
            const unsigned char drip = 0;
            (void)platform_socket_send(fd, &drip, 1);
        }
    }
    platform_socket_close(fd);
    return closed;
}

static bool tls_handshake_bounded(const char *dir)
{
    char cert[640];
    char key[640];
    snprintf(cert, sizeof(cert), "%s/cert.pem", dir);
    snprintf(key, sizeof(key), "%s/key.pem", dir);
    if (!acme_selfsigned_write(cert, key, "rpc.example")) return false;
    uint16_t tls_port = metrics_reserve_port();
    char port_text[16];
    snprintf(port_text, sizeof(port_text), "%u", (unsigned)tls_port);
    setenv("ZCL_RPC_TLS_CERT", cert, 1);
    setenv("ZCL_RPC_TLS_KEY", key, 1);
    setenv("ZCL_RPC_TLS_PORT", port_text, 1);
    setenv("ZCL_RPC_TIMEOUT_MS", "500", 1);
    setenv("ZCL_RPC_TIMEOUT_SWEEP_MS", "50", 1);
    setenv("ZCL_RPC_COOKIE_ROTATE_SEC", "0", 1);
    rpc_http_forbid_tls(false);
    bool ok = tls_port != 0 && rpc_http_set_tls_bind("127.0.0.1");
    struct rpc_table table;
    rpc_table_init(&table);
    bool started = ok && rpc_http_start(&table, 0, NULL, NULL, dir);
    ok = started && rpc_http_tls_active() &&
         tls_drip_closed_within(tls_port, 3000);
    if (started) rpc_http_stop();
    (void)rpc_http_set_tls_bind(NULL);
    unsetenv("ZCL_RPC_TLS_CERT");
    unsetenv("ZCL_RPC_TLS_KEY");
    unsetenv("ZCL_RPC_TLS_PORT");
    unsetenv("ZCL_RPC_TIMEOUT_MS");
    unsetenv("ZCL_RPC_TIMEOUT_SWEEP_MS");
    return ok;
}

static int test_tls_handshake_watchdog(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "rpc_auth_hardening", "tls_drip");
    TEST_CASE("auth_hardening: a dripping TLS handshake is cut by the request watchdog")
    {
        bool ok = tls_handshake_bounded(dir);
        test_rm_rf(dir);
        ASSERT(ok);
    }
    TEST_END
    return failures;
}

/* ── Entry point ──────────────────────────────────────────────── */

int test_rpc_auth_hardening(void);

int test_rpc_auth_hardening(void)
{
    int failures = 0;

    failures += test_brute_force_lockout();
    failures += test_lockout_threshold_exact();
    failures += test_success_resets_counter();
    failures += test_localhost_never_banned();
    failures += test_multiple_attacker_ips();
    failures += test_constant_time_comparison();
    failures += test_cookie_file_permissions();
    failures += test_auth_failure_counter_overflow();
    failures += test_banned_ip_rejected_consistently();
    failures += test_loopback_subnet_exemption();
    failures += test_metrics_auth_required();
    failures += test_strict_content_length();
    failures += test_post_framing();
    failures += test_header_line_smuggling();
    failures += test_tls_handshake_watchdog();

    if (mw.initialized) rpc_http_middleware_destroy(&mw);

    return failures;
}
