/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Contrib dashboard checks for the explorer group.
 * The file stem is not the entry point: test_explorer() calls
 * test_explorer_contrib(), so this stays inside ONLY=explorer. */

#include "controllers/explorer_controller.h"
#include "views/explorer_pages_view.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int contrib_fail(const char *msg)
{
    printf("explorer: contrib %s... FAIL\n", msg);
    return 1;
}

static int contrib_has(const char *html, const char *const *needles, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        if (!strstr(html, needles[i]))
            return 0;
    }
    return 1;
}

static int contrib_clean(const char *html)
{
    if (strstr(html, "innerHTML") || strstr(html, "outerHTML") ||
        strstr(html, "insertAdjacentHTML") || strstr(html, "document.write"))
        return 0;
    return 1;
}

static int contrib_shortcuts(void)
{
    const char *a = explorer_canonical_shortcut("/contrib");
    const char *b = explorer_canonical_shortcut("/contrib/");

    if (!a || !b || strcmp(a, "/explorer/contrib") != 0 ||
        strcmp(b, "/explorer/contrib") != 0)
        return contrib_fail("shortcut");
    printf("explorer: contrib shortcuts... OK\n");
    return 0;
}

static int contrib_redirect(void)
{
    static const char *const paths[] = {"/contrib", "/contrib/"};
    int i;

    for (i = 0; i < 2; i++) {
        uint8_t buf[512];
        size_t n = explorer_handle_request("GET", paths[i], NULL, 0,
                                           buf, sizeof buf);
        if (n == 0 || n >= sizeof buf)
            return contrib_fail("redirect");
        buf[n] = '\0';
        if (!strstr((char *)buf, "302 Found") ||
            !strstr((char *)buf, "Location: /explorer/contrib"))
            return contrib_fail("redirect");
    }
    printf("explorer: contrib redirect... OK\n");
    return 0;
}

static int contrib_bounds(void)
{
    uint8_t tiny[8];

    memset(tiny, 0x5a, sizeof tiny);
    if (explorer_view_contrib_page(NULL, 4096) != 0)
        return contrib_fail("null");
    if (explorer_view_contrib_page(tiny, 0) != 0)
        return contrib_fail("zero");
    if (explorer_view_contrib_page(tiny, sizeof tiny) != 0)
        return contrib_fail("tiny");
    if (explorer_handle_request("GET", "/explorer/contrib", NULL, 0,
                                NULL, 32) != 0)
        return contrib_fail("null-http");
    if (explorer_handle_request("GET", "/explorer/contrib", NULL, 0,
                                tiny, sizeof tiny) != 0)
        return contrib_fail("tiny-http");
    printf("explorer: contrib bounds... OK\n");
    return 0;
}

/* Production callers pass 1 MiB (HTTPS_RESPONSE_BUFFER_SIZE in
 * core/modules/net/src/https_server.c and g_response in
 * contexts/wallet/views/src/wallet_gui.c). The harness uses the
 * smaller 256 KiB cap. A short render returns 0 and drops the
 * closing tag. */
static int contrib_fits(const uint8_t *buf, size_t n)
{
    if (!buf || n == 0 || n >= 256 * 1024 || n < 14)
        return 0;
    if (memcmp(buf + n - 14, "</body></html>", 14) != 0)
        return 0;
    return contrib_clean((const char *)buf);
}

static int contrib_page(void)
{
    static const char *const need[] = {
        "HTTP/1.1 200 OK",
        "Content-Type: text/html",
        "/api/v1/contrib/leaderboard",
        "/api/v1/contrib/me",
        "/api/v1/contrib/jobs",
        "/api/v1/events",
        "contrib_verdict",
        "setInterval",
        "es.close",
        "Auto-refresh",
        "sseOpen",
        "visibilityState",
        "15000",
        "z23 contrib probe",
        "z23 contrib init",
        "z23 contrib init --preset=cpu-only",
        "z23 contrib init --mission=windows-exe",
        "z23 contrib init --mission=fresh-sync-2x",
        "z23 contrib policy --action=simulate",
        "zero AI keys needed",
        "data-copy='z23 contrib init --preset=cpu-only'",
        "data-copy='z23 contrib init --mission=windows-exe'",
        "data-copy='z23 contrib init --mission=fresh-sync-2x'",
        "data-copy='z23 contrib policy --action=simulate'",
        "z23 contrib autopilot",
        "z23 contrib me",
        "data-copy='z23 contrib me'",
        "--systemd_unit_out",
        "--systemd_timer_out",
        "--launchd_plist_out",
        "--windows_task_xml_out",
        "Z23ContribAutopilot",
        "schtasks /Create /TN Z23ContribAutopilot /XML",
        "--from_node=true",
        "z23 contrib card",
        "--format=markdown",
        "z23-contrib-autopilot.service",
        "id='cv-copy-link'",
        "id='cv-missions'",
        "Active Z23 Engineering Missions",
        "id='cv-copy-badge'",
        "id='cv-me-badge'",
        "Copy Badge Markdown",
        "Copy join cmd",
        "Copy badge MD",
        "/api/v1/contrib/missions",
        "/api/v1/contrib/badge.svg",
        "Z23 Verified",
        "Z23 Mission:",
        "id='cv-areas'",
        "id='cv-global-areas'",
        "?key=",
        "location.search",
        "URLSearchParams",
        "by_area",
        "areas_summary",
        "No area rows yet",
        "z23 fleet board list --scope=public --room=contrib",
        "~/.local/state/z23/contrib",
        "boardTotals",
        "jobsOpenCount",
        "tier0OpenCount",
        "renderTotals",
        "total_open",
        "tier0_open",
        "open_jobs",
        "cpu_only_jobs",
        "loadBoard();loadJobs();loadMe();",
        "loadBoard();loadJobs();}",
        "patch-only-offload",
        "local-verify",
        ">Contrib<",
        "landed_slices",
        "owned_paths",
        "card_id"
    };
    uint8_t *buf;
    size_t n;
    int ok;

    buf = malloc(256 * 1024);
    if (!buf)
        return contrib_fail("malloc");
    n = explorer_handle_request("GET", "/explorer/contrib", NULL, 0,
                                buf, 256 * 1024);
    if (n == 0 || n >= 256 * 1024) {
        free(buf);
        return contrib_fail("status");
    }
    buf[n] = '\0';
    ok = contrib_fits(buf, n) &&
         contrib_has((char *)buf, need,
                     (int)(sizeof need / sizeof need[0]));
    if (ok) {
        size_t body = explorer_view_contrib_page(buf, 256 * 1024);
        buf[body < 256 * 1024 ? body : 0] = '\0';
        ok = body == n && contrib_fits(buf, body);
        if (ok)
            printf("explorer: contrib html %zu bytes\n", body);
    }
    free(buf);
    if (!ok)
        return contrib_fail("body");
    printf("explorer: contrib page... OK\n");
    return 0;
}

int test_explorer_contrib(void)
{
    int failures = 0;

    failures += contrib_shortcuts();
    failures += contrib_redirect();
    failures += contrib_bounds();
    failures += contrib_page();
    return failures;
}
