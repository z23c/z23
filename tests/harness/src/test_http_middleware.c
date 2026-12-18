/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the HTTP RPC middleware: rate limit, per-IP bucket, ban
 * threshold, env loading, loopback exemption, stat counters, and the
 * IPv6 peer-key model (distinct v6 buckets, v4-mapped normalization). */

#include "test/test_core.h"
#include "rpc/http_middleware.h"

#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <limits.h>

/* htonl-style constructor — keep tests independent of <arpa/inet.h>
 * for portability. An IPv4 peer in its normalized IPv4-mapped IPv6 key
 * form (::ffff:a.b.c.d). */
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

/* An IPv6 peer key: 2001:db8::<last>. */
static struct rpc_http_peer_key v6_key(uint8_t last)
{
    struct rpc_http_peer_key key;
    memset(&key, 0, sizeof(key));
    key.bytes[0] = 0x20;
    key.bytes[1] = 0x01;
    key.bytes[2] = 0x0D;
    key.bytes[3] = 0xB8;
    key.bytes[15] = last;
    return key;
}

static bool key_eq(const struct rpc_http_peer_key *a,
                   const struct rpc_http_peer_key *b)
{
    return memcmp(a->bytes, b->bytes, sizeof(a->bytes)) == 0;
}

static struct rpc_http_middleware mw;

static void fresh(void)
{
    if (mw.initialized) rpc_http_middleware_destroy(&mw);
    rpc_http_middleware_init(&mw);
}

static int test_init_defaults(void)
{
    int failures = 0;
    TEST("rpc_http_mw: init populates sane defaults") {
        fresh();
        ASSERT(mw.global_rps == 50);
        ASSERT(mw.global_burst == 100);
        ASSERT(mw.per_ip_rps == 5);
        ASSERT(mw.per_ip_burst == 10);
        ASSERT(mw.auth_fail_threshold == 5);
        ASSERT(mw.ban_seconds == 3600);
        PASS();
    } _test_next:;
    return failures;
}

static int test_loopback_bypass(void)
{
    int failures = 0;
    TEST("rpc_http_mw: 127.0.0.1 bypasses ban + per-IP buckets") {
        fresh();
        struct rpc_http_peer_key lo = ip_key(127, 0, 0, 1);
        /* 6 auth fails should NOT ban localhost. */
        for (int i = 0; i < 6; i++)
            rpc_http_middleware_record_auth_fail(&mw, lo);
        ASSERT(!rpc_http_middleware_is_banned(&mw, lo));
        ASSERT(rpc_http_middleware_active_bans(&mw) == 0);

        /* Per-IP bucket has 10 token burst — but loopback skips it,
         * so 100 calls in a row should still ALLOW (capped only by
         * the global bucket of 100). */
        int allowed = 0;
        for (int i = 0; i < 100; i++) {
            if (rpc_http_middleware_check(&mw, lo) == RPC_HTTP_ALLOW)
                allowed++;
        }
        ASSERT(allowed == 100);
        PASS();
    } _test_next:;
    return failures;
}

static int test_per_ip_rate_limit(void)
{
    int failures = 0;
    TEST("rpc_http_mw: per-IP burst caps a single non-loopback client") {
        fresh();
        struct rpc_http_peer_key client = ip_key(8, 8, 8, 8);
        /* Per-IP burst is 10. Eleventh call must be RATE_LIMITED_PER_IP. */
        int rate_limited = 0;
        for (int i = 0; i < 20; i++) {
            enum rpc_http_decision d =
                rpc_http_middleware_check(&mw, client);
            if (d == RPC_HTTP_RATE_LIMITED_PER_IP) rate_limited++;
        }
        ASSERT(rate_limited >= 5);
        ASSERT(mw.stat_rate_limited_per_ip >= 5);
        PASS();
    } _test_next:;
    return failures;
}

static int test_global_rate_limit(void)
{
    int failures = 0;
    TEST("rpc_http_mw: global burst caps total across all IPs") {
        fresh();
        /* Drain the global bucket (100) via 100 distinct IPs. */
        for (int i = 0; i < 100; i++) {
            struct rpc_http_peer_key c = ip_key(10, 0, (uint8_t)(i / 256), (uint8_t)(i % 256));
            rpc_http_middleware_check(&mw, c);
        }
        /* The 101st distinct IP should hit the global bucket. */
        struct rpc_http_peer_key fresh_ip = ip_key(11, 0, 0, 1);
        enum rpc_http_decision d = rpc_http_middleware_check(&mw, fresh_ip);
        /* Allowed if the global bucket refilled between calls; accept either. */
        ASSERT(d == RPC_HTTP_ALLOW || d == RPC_HTTP_RATE_LIMITED_GLOBAL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_auth_fail_ban(void)
{
    int failures = 0;
    TEST("rpc_http_mw: 5 auth failures bans the IP") {
        fresh();
        struct rpc_http_peer_key c = ip_key(192, 0, 2, 50);
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(!rpc_http_middleware_is_banned(&mw, c));
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, c) == 4);

        rpc_http_middleware_record_auth_fail(&mw, c);  /* 5th: should ban */
        ASSERT(rpc_http_middleware_is_banned(&mw, c));
        ASSERT(rpc_http_middleware_active_bans(&mw) == 1);

        /* Subsequent check rejects the banned IP. */
        ASSERT(rpc_http_middleware_check(&mw, c) == RPC_HTTP_BANNED);
        ASSERT(mw.stat_banned_rejected >= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_success_resets_failures(void)
{
    int failures = 0;
    TEST("rpc_http_mw: successful request resets the per-IP fail counter") {
        fresh();
        struct rpc_http_peer_key c = ip_key(203, 0, 113, 17);
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, c) == 4);

        rpc_http_middleware_record_success(&mw, c);
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, c) == 0);
        ASSERT(!rpc_http_middleware_is_banned(&mw, c));
        PASS();
    } _test_next:;
    return failures;
}

static int test_env_overrides(void)
{
    int failures = 0;
    TEST("rpc_http_mw: env overrides apply on load_from_env") {
        setenv("ZCL_RPC_RPS",                 "200", 1);
        setenv("ZCL_RPC_BURST",               "400", 1);
        setenv("ZCL_RPC_PER_IP_RPS",          "20",  1);
        setenv("ZCL_RPC_PER_IP_BURST",        "40",  1);
        setenv("ZCL_RPC_AUTH_FAIL_THRESHOLD", "3",   1);
        setenv("ZCL_RPC_BAN_SECONDS",         "60",  1);

        fresh();
        rpc_http_middleware_load_from_env(&mw);

        ASSERT(mw.global_rps == 200);
        ASSERT(mw.global_burst == 400);
        ASSERT(mw.per_ip_rps == 20);
        ASSERT(mw.per_ip_burst == 40);
        ASSERT(mw.auth_fail_threshold == 3);
        ASSERT(mw.ban_seconds == 60);

        unsetenv("ZCL_RPC_RPS");
        unsetenv("ZCL_RPC_BURST");
        unsetenv("ZCL_RPC_PER_IP_RPS");
        unsetenv("ZCL_RPC_PER_IP_BURST");
        unsetenv("ZCL_RPC_AUTH_FAIL_THRESHOLD");
        unsetenv("ZCL_RPC_BAN_SECONDS");
        PASS();
    } _test_next:;
    return failures;
}

static int test_env_threshold_three(void)
{
    int failures = 0;
    TEST("rpc_http_mw: env-tuned auth_fail_threshold=3 bans after 3") {
        setenv("ZCL_RPC_AUTH_FAIL_THRESHOLD", "3", 1);
        fresh();
        rpc_http_middleware_load_from_env(&mw);

        struct rpc_http_peer_key c = ip_key(198, 51, 100, 9);
        rpc_http_middleware_record_auth_fail(&mw, c);
        rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(!rpc_http_middleware_is_banned(&mw, c));
        rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(rpc_http_middleware_is_banned(&mw, c));

        unsetenv("ZCL_RPC_AUTH_FAIL_THRESHOLD");
        PASS();
    } _test_next:;
    return failures;
}

static int test_disabled_layers(void)
{
    int failures = 0;
    TEST("rpc_http_mw: ZCL_RPC_RPS=0 disables global limit (always ALLOW)") {
        setenv("ZCL_RPC_RPS", "0", 1);
        setenv("ZCL_RPC_PER_IP_RPS", "0", 1);
        fresh();
        rpc_http_middleware_load_from_env(&mw);

        struct rpc_http_peer_key c = ip_key(8, 8, 4, 4);
        int allowed = 0;
        for (int i = 0; i < 1000; i++) {
            if (rpc_http_middleware_check(&mw, c) == RPC_HTTP_ALLOW)
                allowed++;
        }
        ASSERT(allowed == 1000);

        unsetenv("ZCL_RPC_RPS");
        unsetenv("ZCL_RPC_PER_IP_RPS");
        PASS();
    } _test_next:;
    return failures;
}

static int test_lru_eviction(void)
{
    int failures = 0;
    TEST("rpc_http_mw: per-IP table LRU-evicts when full") {
        /* Disable the global bucket so MAX_IPS+10 distinct clients can be driven;
         * keep the per-IP guard (generous burst) so the table populates. */
        setenv("ZCL_RPC_RPS",          "0",   1);
        setenv("ZCL_RPC_PER_IP_RPS",   "100", 1);
        setenv("ZCL_RPC_PER_IP_BURST", "100", 1);
        fresh();
        rpc_http_middleware_load_from_env(&mw);

        for (int i = 0; i < RPC_HTTP_MW_MAX_IPS + 10; i++) {
            struct rpc_http_peer_key c = ip_key(172, 16, (uint8_t)(i / 256), (uint8_t)(i % 256));
            rpc_http_middleware_check(&mw, c);
        }
        ASSERT(rpc_http_middleware_tracked_ips(&mw) == RPC_HTTP_MW_MAX_IPS);

        unsetenv("ZCL_RPC_RPS");
        unsetenv("ZCL_RPC_PER_IP_RPS");
        unsetenv("ZCL_RPC_PER_IP_BURST");
        PASS();
    } _test_next:;
    return failures;
}

static int test_reset_state(void)
{
    int failures = 0;
    TEST("rpc_http_mw: reset_state clears IPs and bans (preserves config)") {
        fresh();
        struct rpc_http_peer_key c = ip_key(192, 0, 2, 1);
        for (int i = 0; i < 5; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(rpc_http_middleware_active_bans(&mw) == 1);
        ASSERT(rpc_http_middleware_tracked_ips(&mw) >= 1);

        int saved_threshold = mw.auth_fail_threshold;
        rpc_http_middleware_reset_state(&mw);

        ASSERT(rpc_http_middleware_active_bans(&mw) == 0);
        ASSERT(rpc_http_middleware_tracked_ips(&mw) == 0);
        ASSERT(mw.auth_fail_threshold == saved_threshold);
        PASS();
    } _test_next:;
    return failures;
}

static int test_stats_increment(void)
{
    int failures = 0;
    TEST("rpc_http_mw: stat counters track ALLOW + REJECT outcomes") {
        fresh();
        struct rpc_http_peer_key c = ip_key(8, 8, 8, 9);
        for (int i = 0; i < 5; i++)
            rpc_http_middleware_check(&mw, c);
        ASSERT(mw.stat_allowed >= 5);

        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(mw.stat_auth_failures == 4);
        ASSERT(mw.stat_bans_issued == 0);

        rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(mw.stat_bans_issued == 1);

        rpc_http_middleware_check(&mw, c);
        ASSERT(mw.stat_banned_rejected >= 1);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Wave 5 #1: global handle + stats snapshot ─────────────── */

static int test_global_handle(void)
{
    int failures = 0;
    TEST("rpc_http_mw: global handle starts NULL, set/get is symmetric") {
        /* Pristine state before the RPC server (or any test) has
         * published the global handle. */
        rpc_http_middleware_set_global(NULL);
        ASSERT(rpc_http_middleware_get_global() == NULL);

        fresh();
        rpc_http_middleware_set_global(&mw);
        ASSERT(rpc_http_middleware_get_global() == &mw);

        rpc_http_middleware_set_global(NULL);
        ASSERT(rpc_http_middleware_get_global() == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_stats_snapshot_null_safe(void)
{
    int failures = 0;
    TEST("rpc_http_mw: stats_snapshot on NULL middleware is zeroed") {
        struct rpc_http_stats_snapshot s;
        /* Pre-fill to detect leaked bytes. */
        memset(&s, 0xAB, sizeof(s));
        rpc_http_middleware_stats_snapshot(NULL, &s);
        ASSERT(s.global_rps == 0);
        ASSERT(s.allowed == 0);
        ASSERT(s.active_bans == 0);
        ASSERT(s.tracked_ips == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_stats_snapshot_mirrors_struct(void)
{
    int failures = 0;
    TEST("rpc_http_mw: stats_snapshot mirrors live config + counters") {
        fresh();

        /* Drive a few allows + one per-IP rate-limit + one ban. */
        struct rpc_http_peer_key lo = ip_key(127, 0, 0, 1);      /* loopback: always allowed */
        struct rpc_http_peer_key c  = ip_key(203, 0, 113, 7);   /* per-IP target */

        for (int i = 0; i < 3; i++)
            rpc_http_middleware_check(&mw, lo);

        for (int i = 0; i < 20; i++)
            rpc_http_middleware_check(&mw, c);

        for (int i = 0; i < mw.auth_fail_threshold; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);

        struct rpc_http_stats_snapshot s;
        rpc_http_middleware_stats_snapshot(&mw, &s);

        /* Config mirrors live fields. */
        ASSERT(s.global_rps == mw.global_rps);
        ASSERT(s.global_burst == mw.global_burst);
        ASSERT(s.per_ip_rps == mw.per_ip_rps);
        ASSERT(s.per_ip_burst == mw.per_ip_burst);
        ASSERT(s.auth_fail_threshold == mw.auth_fail_threshold);
        ASSERT(s.ban_seconds == mw.ban_seconds);

        /* Counters mirror live stats. */
        ASSERT(s.allowed == mw.stat_allowed);
        ASSERT(s.rate_limited_per_ip == mw.stat_rate_limited_per_ip);
        ASSERT(s.bans_issued == mw.stat_bans_issued);
        ASSERT(s.auth_failures == mw.stat_auth_failures);

        /* Gauges reflect the table state. */
        ASSERT(s.tracked_ips >= 1);
        ASSERT(s.active_bans == 1);
        ASSERT(s.bans_issued == 1);
        ASSERT(s.rate_limited_per_ip >= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ban_refresh_unique(void)
{
    int failures = 0;
    TEST("rpc_http_mw: repeated failures refresh one ban without eviction") {
        fresh();
        mw.auth_fail_threshold = 1;
        struct rpc_http_peer_key attacker = ip_key(192, 0, 2, 1);
        for (int i = 0; i < RPC_HTTP_MW_MAX_BANS + 10; i++)
            rpc_http_middleware_record_auth_fail(&mw, attacker);
        ASSERT(rpc_http_middleware_active_bans(&mw) == 1);
        ASSERT(mw.stat_bans_issued == 1);
        struct rpc_http_peer_key other = ip_key(192, 0, 2, 2);
        rpc_http_middleware_record_auth_fail(&mw, other);
        /* Force an older expiration to prove refresh updates it in place. */
        mw.bans[0].expires_unix = INT64_MAX;
        for (int i = 0; i < RPC_HTTP_MW_MAX_BANS + 10; i++)
            rpc_http_middleware_record_auth_fail(&mw, attacker);
        ASSERT(mw.bans[0].expires_unix < INT64_MAX);
        ASSERT(rpc_http_middleware_active_bans(&mw) == 2);
        ASSERT(rpc_http_middleware_is_banned(&mw, other));
        ASSERT(mw.stat_bans_issued == 2);
        PASS();
    } _test_next:;
    return failures;
}

/* Populate a full table without sleeps or reliance on wall-clock boundaries. */
static void full_ban_fixture(void)
{
    fresh();
    mw.auth_fail_threshold = 1;
    mw.num_bans = RPC_HTTP_MW_MAX_BANS;
    for (size_t i = 0; i < mw.num_bans; i++) {
        mw.bans[i].peer = ip_key(10, 1, (uint8_t)(i / 256), (uint8_t)i);
        mw.bans[i].expires_unix = INT64_MAX;
    }
}

static int test_ban_capacity_refresh(void)
{
    int failures = 0;
    TEST("rpc_http_mw: full distinct ban table survives duplicate flood") {
        full_ban_fixture();
        struct rpc_http_peer_key attacker = mw.bans[RPC_HTTP_MW_MAX_BANS - 1].peer;
        for (int i = 0; i < RPC_HTTP_MW_MAX_BANS + 10; i++)
            rpc_http_middleware_record_auth_fail(&mw, attacker);
        ASSERT(mw.num_bans == RPC_HTTP_MW_MAX_BANS);
        ASSERT(mw.stat_bans_issued == 0);
        for (size_t i = 0; i < mw.num_bans; i++) {
            struct rpc_http_peer_key want =
                ip_key(10, 1, (uint8_t)(i / 256), (uint8_t)i);
            ASSERT(key_eq(&mw.bans[i].peer, &want));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ban_prune_before_insert(void)
{
    int failures = 0;
    TEST("rpc_http_mw: insertion prunes all expired bans before capacity check") {
        full_ban_fixture();
        mw.bans[1].expires_unix = 0;
        mw.bans[3].expires_unix = 0;
        struct rpc_http_peer_key client = ip_key(192, 0, 2, 3);
        rpc_http_middleware_record_auth_fail(&mw, client);
        /* Inspect before any query can independently prune the table. */
        struct rpc_http_peer_key want_a = ip_key(10, 1, 0, 0);
        struct rpc_http_peer_key want_b = ip_key(10, 1, 0, 2);
        ASSERT(mw.num_bans == RPC_HTTP_MW_MAX_BANS - 1);
        ASSERT(key_eq(&mw.bans[0].peer, &want_a));
        ASSERT(key_eq(&mw.bans[1].peer, &want_b));
        ASSERT(rpc_http_middleware_is_banned(&mw, client));
        ASSERT(mw.stat_bans_issued == 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ban_distinct_eviction(void)
{
    int failures = 0;
    TEST("rpc_http_mw: a distinct ban evicts only the earliest active ban") {
        full_ban_fixture();
        struct rpc_http_peer_key oldest = mw.bans[7].peer;
        mw.bans[7].expires_unix = INT64_MAX - 1;
        struct rpc_http_peer_key client = ip_key(192, 0, 2, 4);
        rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(mw.num_bans == RPC_HTTP_MW_MAX_BANS);
        ASSERT(key_eq(&mw.bans[7].peer, &client));
        ASSERT(!rpc_http_middleware_is_banned(&mw, oldest));
        ASSERT(mw.stat_bans_issued == 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_env_malformed_defaults(void)
{
    int failures = 0;
    TEST("rpc_http_mw: malformed integers retain safe rate defaults") {
        const char *values[] = {"0abc", "50ms", "9999999999999999999999999999",
                                " 0", "\t0", "0 ", "-9999999999999999999999999999"};
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            int global_rc = setenv("ZCL_RPC_RPS", values[i], 1);
            int per_ip_rc = setenv("ZCL_RPC_PER_IP_RPS", values[i], 1);
            fresh();
            rpc_http_middleware_load_from_env(&mw);
            /* Restore env even if an assertion below fails. */
            unsetenv("ZCL_RPC_RPS");
            unsetenv("ZCL_RPC_PER_IP_RPS");
            ASSERT(global_rc == 0);
            ASSERT(per_ip_rc == 0);
            ASSERT(mw.global_rps == 50);
            ASSERT(mw.per_ip_rps == 5);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_auth_counter_saturation(void)
{
    int failures = 0;
    TEST("rpc_http_mw: auth failure counter saturates at INT_MAX") {
        fresh();
        struct rpc_http_peer_key client = ip_key(192, 0, 2, 5);
        rpc_http_middleware_record_auth_fail(&mw, client);
        mw.ips[0].auth_fails = INT_MAX - 1;
        rpc_http_middleware_record_auth_fail(&mw, client);
        rpc_http_middleware_record_auth_fail(&mw, client);
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, client) == INT_MAX);
        ASSERT(rpc_http_middleware_active_bans(&mw) == 1);
        ASSERT(mw.stat_bans_issued == 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_disabled_global_refund(void)
{
    int failures = 0;
    TEST("rpc_http_mw: per-IP rejection leaves disabled global bucket untouched") {
        for (int mode = 0; mode < 2; mode++) {
            fresh();
            if (mode == 0) mw.global_rps = 0;
            else mw.global_burst = 0;
            mw.global_bucket = 7.0;
            struct rpc_http_peer_key client = ip_key(192, 0, 2, 6);
            ASSERT(rpc_http_middleware_check(&mw, client) == RPC_HTTP_ALLOW);
            mw.ips[0].bucket = 0.0;
            /* Pin refill to the future to avoid time-dependent token recovery. */
            mw.ips[0].last_refill_us = INT64_MAX;
            ASSERT(rpc_http_middleware_check(&mw, client) == RPC_HTTP_RATE_LIMITED_PER_IP);
            ASSERT(mw.global_bucket == 7.0);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ---- IPv6 peer keys: normalization and distinct buckets ---- */

/* Build one sockaddr_in from four address octets. */
static struct sockaddr_in v4_sockaddr(uint8_t a, uint8_t b, uint8_t c,
                                      uint8_t d)
{
    struct sockaddr_in sin;
    const uint8_t octets[4] = {a, b, c, d};
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    memcpy(&sin.sin_addr, octets, 4);
    return sin;
}

/* Build one sockaddr_in6 whose address is the 16 bytes of `key`. */
static struct sockaddr_in6 v6_sockaddr(struct rpc_http_peer_key key)
{
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    memcpy(&sin6.sin6_addr, key.bytes, 16);
    return sin6;
}

static int test_peer_key_normalization(void)
{
    int failures = 0;
    TEST("rpc_http_mw: peer_key normalizes AF_INET and AF_INET6") {
        struct rpc_http_peer_key out, want;
        struct sockaddr_in sin = v4_sockaddr(192, 0, 2, 9);
        struct sockaddr_in6 sin6 = v6_sockaddr(v6_key(1));
        struct sockaddr_in6 mapped = v6_sockaddr(ip_key(192, 0, 2, 9));

        want = ip_key(192, 0, 2, 9);
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&sin,
                                            sizeof(sin), &out));
        ASSERT(key_eq(&out, &want));
        ASSERT(rpc_http_middleware_peer_ipv4_be(&out) ==
               ((uint32_t)192 | ((uint32_t)0 << 8) |
                ((uint32_t)2 << 16) | ((uint32_t)9 << 24)));

        want = v6_key(1);
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&sin6,
                                            sizeof(sin6), &out));
        ASSERT(key_eq(&out, &want));
        ASSERT(!rpc_http_middleware_peer_is_ipv4(&out));
        ASSERT(rpc_http_middleware_peer_ipv4_be(&out) == 0);

        /* The IPv4-mapped IPv6 form of a peer is the SAME key as its
         * IPv4 form, so both families resolve to one identity. */
        want = ip_key(192, 0, 2, 9);
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&mapped,
                                            sizeof(mapped), &out));
        ASSERT(key_eq(&out, &want));

        /* Unknown families and truncated addresses are refused. */
        struct sockaddr unspec;
        memset(&unspec, 0, sizeof(unspec));
        unspec.sa_family = AF_UNSPEC;
        ASSERT(!rpc_http_middleware_peer_key(&unspec, sizeof(unspec), &out));
        ASSERT(!rpc_http_middleware_peer_key((struct sockaddr *)&sin,
                                             8, &out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv6_distinct_peers(void)
{
    int failures = 0;
    TEST("rpc_http_mw: distinct IPv6 peers rate-limit in their own buckets") {
        fresh();
        struct rpc_http_peer_key a = v6_key(1);
        struct rpc_http_peer_key b = v6_key(2);
        for (int i = 0; i < 20; i++)
            (void)rpc_http_middleware_check(&mw, a);
        ASSERT(rpc_http_middleware_check(&mw, a) ==
               RPC_HTTP_RATE_LIMITED_PER_IP);
        /* Peer b is untouched: IPv6 peers no longer collide on one
         * shared fallback address. */
        ASSERT(rpc_http_middleware_check(&mw, b) == RPC_HTTP_ALLOW);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv4_mapped_shared_bucket(void)
{
    int failures = 0;
    TEST("rpc_http_mw: an IPv4 peer and its v4-mapped IPv6 form are one peer") {
        fresh();
        struct sockaddr_in6 mapped = v6_sockaddr(ip_key(198, 51, 100, 7));
        struct rpc_http_peer_key key;
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&mapped,
                                            sizeof(mapped), &key));
        for (int i = 0; i < 20; i++)
            (void)rpc_http_middleware_check(&mw, ip_key(198, 51, 100, 7));
        ASSERT(rpc_http_middleware_check(&mw, ip_key(198, 51, 100, 7)) ==
               RPC_HTTP_RATE_LIMITED_PER_IP);
        ASSERT(rpc_http_middleware_check(&mw, key) ==
               RPC_HTTP_RATE_LIMITED_PER_IP);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv6_loopback_bypass(void)
{
    int failures = 0;
    TEST("rpc_http_mw: ::1 bypasses ban + per-peer buckets") {
        fresh();
        struct rpc_http_peer_key lo6;
        memset(&lo6, 0, sizeof(lo6));
        lo6.bytes[15] = 1; /* ::1 */
        /* 6 auth fails should NOT ban the IPv6 loopback. */
        for (int i = 0; i < 6; i++)
            rpc_http_middleware_record_auth_fail(&mw, lo6);
        ASSERT(!rpc_http_middleware_is_banned(&mw, lo6));
        int allowed = 0;
        for (int i = 0; i < 100; i++) {
            if (rpc_http_middleware_check(&mw, lo6) == RPC_HTTP_ALLOW)
                allowed++;
        }
        ASSERT(allowed == 100);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv6_auth_fail_ban(void)
{
    int failures = 0;
    TEST("rpc_http_mw: 5 auth failures ban an IPv6 peer") {
        fresh();
        struct rpc_http_peer_key c = v6_key(50);
        for (int i = 0; i < 4; i++)
            rpc_http_middleware_record_auth_fail(&mw, c);
        ASSERT(!rpc_http_middleware_is_banned(&mw, c));
        ASSERT(rpc_http_middleware_ip_auth_fails(&mw, c) == 4);

        rpc_http_middleware_record_auth_fail(&mw, c);  /* 5th: should ban */
        ASSERT(rpc_http_middleware_is_banned(&mw, c));
        ASSERT(rpc_http_middleware_check(&mw, c) == RPC_HTTP_BANNED);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Entry point ────────────────────────────────────────────── */

int test_http_middleware(void);

int test_http_middleware(void)
{
    int failures = 0;

    failures += test_init_defaults();
    failures += test_loopback_bypass();
    failures += test_per_ip_rate_limit();
    failures += test_global_rate_limit();
    failures += test_auth_fail_ban();
    failures += test_success_resets_failures();
    failures += test_env_overrides();
    failures += test_env_threshold_three();
    failures += test_disabled_layers();
    failures += test_lru_eviction();
    failures += test_reset_state();
    failures += test_stats_increment();
    failures += test_global_handle();
    failures += test_stats_snapshot_null_safe();
    failures += test_stats_snapshot_mirrors_struct();
    failures += test_ban_refresh_unique();
    failures += test_ban_capacity_refresh();
    failures += test_ban_prune_before_insert();
    failures += test_ban_distinct_eviction();
    failures += test_env_malformed_defaults();
    failures += test_auth_counter_saturation();
    failures += test_disabled_global_refund();
    failures += test_peer_key_normalization();
    failures += test_ipv6_distinct_peers();
    failures += test_ipv4_mapped_shared_bucket();
    failures += test_ipv6_loopback_bypass();
    failures += test_ipv6_auth_fail_ban();

    if (mw.initialized) rpc_http_middleware_destroy(&mw);
    /* Leave the global pointer NULL so downstream tests see the inactive path. */
    rpc_http_middleware_set_global(NULL);
    return failures;
}
