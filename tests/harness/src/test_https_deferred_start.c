/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_https_deferred_start: the engine-owned deferred HTTPS start keeps the
 * configured ports, and the Explorer URL it publishes is the one URL
 * `z23 status` may claim — only while the HTTPS listener actually runs. The
 * start call and the running probe are injected, so no socket is bound.
 * Precondition: no HTTPS server is running in this test process. */

#include "test/test_core.h"
#include "services/https_deferred_start.h"

#include <stdio.h>
#include <string.h>

static int g_starts;
static char g_cert[1024];
static char g_key[1024];
static char g_host[256];
static int g_https_port;
static int g_http_port;
static char g_bind[64];

static bool record_start(const char *cert, const char *key, const char *host,
                         int https_port, int http_port, const char *bind_address)
{
    g_starts++;
    snprintf(g_cert, sizeof(g_cert), "%s", cert);
    snprintf(g_key, sizeof(g_key), "%s", key);
    snprintf(g_host, sizeof(g_host), "%s", host ? host : "");
    g_https_port = https_port;
    g_http_port = http_port;
    snprintf(g_bind, sizeof(g_bind), "%s", bind_address ? bind_address : "");
    return true;
}

/* The query always reports through its result; a failed query reads as not
 * pending, the safe default. */
static bool pending_now(void)
{
    bool pending = false;
    struct zcl_result q = https_deferred_start_pending(&pending);
    return q.ok && pending;
}

/* Test seam state for the running probe: current_url must prove BOTH the
 * running and the not-running answer without binding a socket. */
static bool g_probe_running;
static bool running_probe(void)
{
    return g_probe_running;
}

/* Each case is its own function: TEST_CASE labels are function-scoped. */
static int case_set_keeps_ports_pending(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: set keeps custom ports pending")
    {
        ASSERT(https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                        "node.example", 18443, 18080, NULL).ok);
        ASSERT(pending_now());
        ASSERT_EQ(g_starts, 0);
    }
    TEST_END
    return failures;
}

static int case_bad_ports_refused(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: bad ports are refused and not queued")
    {
        /* Drain the start case 1 queued, so refusals begin from "not pending". */
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 1);
        struct zcl_result refused_zero =
            https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                     "node.example", 0, 18080, NULL);
        ASSERT(!refused_zero.ok);
        ASSERT(refused_zero.message[0] != '\0');
        ASSERT(!pending_now());
        ASSERT(!https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                         "node.example", 18443, 70000, NULL).ok);
        ASSERT(!pending_now());
        /* A missing path, or one too long to keep whole, is refused too:
         * a truncated certificate path would start on the wrong file. */
        ASSERT(!https_deferred_start_set(NULL, "/d/privkey.pem",
                                         "node.example", 18443, 18080, NULL).ok);
        ASSERT(!pending_now());
        static char long_path[1100];
        memset(long_path, 'p', sizeof(long_path) - 1u);
        long_path[0] = '/';
        ASSERT(!https_deferred_start_set(long_path, "/d/privkey.pem",
                                         "node.example", 18443, 18080, NULL).ok);
        ASSERT(!pending_now());
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 1);
    }
    TEST_END
    return failures;
}

static int case_check_uses_stored_ports(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: check starts with the stored ports")
    {
        ASSERT(https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                        "node.example", 18443, 18080, "127.0.0.1").ok);
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 2);
        ASSERT(strcmp(g_bind, "127.0.0.1") == 0);
        ASSERT(strcmp(g_cert, "/d/fullchain.pem") == 0);
        ASSERT(strcmp(g_key, "/d/privkey.pem") == 0);
        ASSERT(strcmp(g_host, "node.example") == 0);
        ASSERT_EQ(g_https_port, 18443);
        ASSERT_EQ(g_http_port, 18080);
        ASSERT(!pending_now());
    }
    TEST_END
    return failures;
}

static int case_check_when_not_pending(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: check when not pending does nothing")
    {
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 2);
    }
    TEST_END
    return failures;
}

static int case_second_check_no_double_start(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: a second check does not start twice")
    {
        ASSERT(https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                        "node.example", 19443, 19080, NULL).ok);
        https_deferred_start_check();
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 3);
        ASSERT_EQ(g_https_port, 19443);
    }
    TEST_END
    return failures;
}

/* The formatter is pure: each happy path is a host pick plus a port shape. */
static int case_format_url_picks_clickable_host(void)
{
    int failures = 0;
    char url[128];

    TEST_CASE("https_explorer_format_url: picks the host a user can click")
    {
        struct zcl_result r;
        r = https_explorer_format_url(NULL, NULL, 8443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://127.0.0.1:8443/explorer");
        /* A wildcard bind is not clickable; local loopback is. */
        r = https_explorer_format_url(NULL, "0.0.0.0", 8443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://127.0.0.1:8443/explorer");
        r = https_explorer_format_url(NULL, "::", 8443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://127.0.0.1:8443/explorer");
        /* A bare IPv6 literal gains brackets so the URL stays parseable. */
        r = https_explorer_format_url(NULL, "::1", 8443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://[::1]:8443/explorer");
        /* Port 443 is the scheme default: no explicit port in the URL. */
        r = https_explorer_format_url("z23.sh", NULL, 443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://z23.sh/explorer");
        r = https_explorer_format_url("z23.sh", NULL, 8443, url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://z23.sh:8443/explorer");
        /* The explicit hostname wins over the bind address. */
        r = https_explorer_format_url("node.example", "127.0.0.1", 8443,
                                      url, sizeof url);
        ASSERT_RESULT_OK(r);
        ASSERT_STR_EQ(url, "https://node.example:8443/explorer");
    }
    TEST_END
    return failures;
}

static int case_format_url_refuses_bad_inputs(void)
{
    int failures = 0;
    char url[128];
    char short_url[8];

    TEST_CASE("https_explorer_format_url: refuses bad inputs fail-closed")
    {
        struct zcl_result r;
        r = https_explorer_format_url(NULL, NULL, 0, url, sizeof url);
        ASSERT(!r.ok);
        ASSERT(r.message[0] != '\0');
        ASSERT_EQ(url[0], '\0');
        r = https_explorer_format_url(NULL, NULL, 70000, url, sizeof url);
        ASSERT(!r.ok);
        ASSERT_EQ(url[0], '\0');
        /* No usable buffer: still refused, nothing written. */
        ASSERT(!https_explorer_format_url(NULL, NULL, 8443, NULL,
                                          sizeof url).ok);
        ASSERT(!https_explorer_format_url(NULL, NULL, 8443, url, 0).ok);
        /* A truncated URL is emptied, never served half-written. */
        r = https_explorer_format_url("z23.sh", NULL, 8443, short_url,
                                      sizeof short_url);
        ASSERT(!r.ok);
        ASSERT_EQ(short_url[0], '\0');
    }
    TEST_END
    return failures;
}

/* The deferred check announces the Explorer URL with the same helper the
 * boot path uses; the banner runs on a successful start without
 * disturbing the start bookkeeping. */
static int case_check_announces_explorer_url(void)
{
    int failures = 0;

    TEST_CASE("https_deferred_start: check announces the Explorer URL")
    {
        ASSERT(https_deferred_start_set("/d/fullchain.pem", "/d/privkey.pem",
                                        "node.example", 20443, 20080,
                                        "0.0.0.0").ok);
        https_deferred_start_check();
        ASSERT_EQ(g_starts, 4);
        ASSERT_EQ(g_https_port, 20443);
        ASSERT(!pending_now());
    }
    TEST_END
    return failures;
}

/* A stopped listener never answers a URL, even after announce_ready
 * recorded one: the live running check, not the recording, decides. */
static int case_current_url_inactive_when_not_running(void)
{
    int failures = 0;
    char url[512];
    bool active = true;

    TEST_CASE("https_explorer_current_url: not running means no URL")
    {
        https_explorer_clear_ready();
        https_explorer_announce_ready("node.example", NULL, 21443);
        g_probe_running = false;
        struct zcl_result r = https_explorer_current_url(url, sizeof url,
                                                          &active);
        ASSERT_RESULT_OK(r);
        ASSERT(!active);
        ASSERT_EQ(url[0], '\0');
        https_explorer_clear_ready();
    }
    TEST_END
    return failures;
}

/* Running plus an announced URL answers that exact URL. */
static int case_current_url_active_with_announced_url(void)
{
    int failures = 0;
    char url[512];
    bool active = false;

    TEST_CASE("https_explorer_current_url: running serves the announced URL")
    {
        https_explorer_clear_ready();
        https_explorer_announce_ready("node.example", NULL, 21443);
        g_probe_running = true;
        struct zcl_result r = https_explorer_current_url(url, sizeof url,
                                                          &active);
        ASSERT_RESULT_OK(r);
        ASSERT(active);
        ASSERT_STR_EQ(url, "https://node.example:21443/explorer");
        https_explorer_clear_ready();
    }
    TEST_END
    return failures;
}

/* clear_ready forgets the recording: still running, but the announced URL
 * is gone — the answer becomes the fallback (or nothing), never the
 * cleared URL. */
static int case_current_url_clear_ready(void)
{
    int failures = 0;
    char url[512];
    bool active = false;

    TEST_CASE("https_explorer_clear_ready: clears the announced URL")
    {
        https_explorer_clear_ready();
        https_explorer_announce_ready("node.example", NULL, 22443);
        g_probe_running = true;
        struct zcl_result r = https_explorer_current_url(url, sizeof url,
                                                          &active);
        ASSERT_RESULT_OK(r);
        ASSERT(active);
        ASSERT_STR_EQ(url, "https://node.example:22443/explorer");

        https_explorer_clear_ready();
        active = true;
        url[0] = 'x';
        r = https_explorer_current_url(url, sizeof url, &active);
        ASSERT_RESULT_OK(r);
        ASSERT(strcmp(url, "https://node.example:22443/explorer") != 0);
        if (active)
            /* Nothing announced and (by this file's precondition) no
             * listener bound: the live-port fallback, default 8443. */
            ASSERT_STR_EQ(url, "https://127.0.0.1:8443/explorer");
        else
            ASSERT_EQ(url[0], '\0');
        https_explorer_clear_ready();
    }
    TEST_END
    return failures;
}

/* NULL arguments and a too-short buffer are refused fail-closed. */
static int case_current_url_refuses_bad_inputs(void)
{
    int failures = 0;
    char url[512];
    char tiny[8];
    bool active = true;

    TEST_CASE("https_explorer_current_url: refuses bad inputs fail-closed")
    {
        https_explorer_clear_ready();
        https_explorer_announce_ready("node.example", NULL, 21443);
        g_probe_running = true;

        struct zcl_result r = https_explorer_current_url(NULL, sizeof url,
                                                          &active);
        ASSERT(!r.ok);
        ASSERT(!active);
        r = https_explorer_current_url(url, 0, &active);
        ASSERT(!r.ok);
        ASSERT(!active);
        r = https_explorer_current_url(url, sizeof url, NULL);
        ASSERT(!r.ok);

        r = https_explorer_current_url(tiny, sizeof tiny, &active);
        ASSERT(!r.ok);
        ASSERT(!active);
        ASSERT_EQ(tiny[0], '\0');
        https_explorer_clear_ready();
    }
    TEST_END
    return failures;
}

int test_https_deferred_start(void)
{
    int failures = 0;

    https_deferred_start_set_starter_for_testing(record_start);
    https_explorer_set_running_probe_for_testing(running_probe);
    g_starts = 0;
    g_probe_running = false;

    /* Drain any queued state so the cases start from "not pending". */
    https_deferred_start_check();
    https_explorer_clear_ready();

    failures += case_format_url_picks_clickable_host();
    failures += case_format_url_refuses_bad_inputs();
    failures += case_set_keeps_ports_pending();
    failures += case_bad_ports_refused();
    failures += case_check_uses_stored_ports();
    failures += case_check_when_not_pending();
    failures += case_second_check_no_double_start();
    failures += case_check_announces_explorer_url();
    failures += case_current_url_inactive_when_not_running();
    failures += case_current_url_active_with_announced_url();
    failures += case_current_url_clear_ready();
    failures += case_current_url_refuses_bad_inputs();

    https_deferred_start_set_starter_for_testing(NULL);
    https_explorer_set_running_probe_for_testing(NULL);
    https_explorer_clear_ready();
    return failures;
}
