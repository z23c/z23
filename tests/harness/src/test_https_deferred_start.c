/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_https_deferred_start: the engine-owned deferred HTTPS start keeps the
 * configured ports. The start call is injected, so no socket is bound.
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

int test_https_deferred_start(void)
{
    int failures = 0;

    https_deferred_start_set_starter_for_testing(record_start);
    g_starts = 0;

    /* Drain any queued state so the cases start from "not pending". */
    https_deferred_start_check();

    failures += case_format_url_picks_clickable_host();
    failures += case_format_url_refuses_bad_inputs();
    failures += case_set_keeps_ports_pending();
    failures += case_bad_ports_refused();
    failures += case_check_uses_stored_ports();
    failures += case_check_when_not_pending();
    failures += case_second_check_no_double_start();
    failures += case_check_announces_explorer_url();

    https_deferred_start_set_starter_for_testing(NULL);
    return failures;
}
