/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic multi-driver cooldown failover, with no CLI on PATH. */
#include "command/native_contrib_autopilot_priv.h"
#include "test/test_core.h"

#include <string.h>

enum { AP_NOW = 100000, AP_ID = 16, AP_BIN = 64 };

static void drv_set(struct zcl_contrib_driver_probe *d, const char *id,
                    int ready)
{
    memset(d, 0, sizeof *d);
    snprintf(d->id, sizeof d->id, "%s", id);
    if (!ready) return;
    d->installed = true;
    d->auth_ready = true;
    snprintf(d->resolved_path, sizeof d->resolved_path, "/usr/bin/%s", id);
}

static void ev_set(struct zcl_contrib_telemetry_event *ev, int64_t ts,
                   const char *driver, const char *outcome)
{
    memset(ev, 0, sizeof *ev);
    ev->ts_unix = ts;
    snprintf(ev->driver, sizeof ev->driver, "%s", driver);
    snprintf(ev->outcome, sizeof ev->outcome, "%s", outcome);
}

static void probe_set(struct zcl_contrib_probe_result *pr, const char *pref)
{
    memset(pr, 0, sizeof *pr);
    snprintf(pr->preferred_driver, sizeof pr->preferred_driver, "%s", pref);
    pr->driver_count = 3;
    drv_set(&pr->drivers[0], "codex", 1);
    drv_set(&pr->drivers[1], "grok", 1);
    drv_set(&pr->drivers[2], "opencode", 1);
}

static int pick_at(const struct zcl_contrib_probe_result *pr, const char *over,
                   const struct zcl_contrib_telemetry_event *ev, size_t n,
                   char *id, char *bin)
{
    return ap_pick_driver_from_probe(pr, over, ev, n, AP_NOW, id, AP_ID, bin,
                                     AP_BIN);
}

static void stain(char *id, char *bin)
{
    snprintf(id, AP_ID, "stale");
    snprintf(bin, AP_BIN, "stale-bin");
}

static int t_window(void)
{
    int failures = 0;
    TEST_CASE("driver failover cooldown is thirty minutes") {
        ASSERT_EQ(AP_DRIVER_FAILOVER_COOLDOWN_S, 1800);
    } TEST_END
    return failures;
}

static int t_preferred_healthy(void)
{
    struct zcl_contrib_probe_result pr;
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("healthy preferred driver wins over an earlier ready driver") {
        probe_set(&pr, "grok");
        stain(id, bin);
        ASSERT_EQ(pick_at(&pr, "", NULL, 0, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        ASSERT_STR_EQ(bin, "/usr/bin/grok");
        stain(id, bin);
        ASSERT_EQ(pick_at(&pr, NULL, NULL, 4, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

static int t_recent_fail(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[2];
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("a recent preferred local_fail fails over to the next healthy driver") {
        probe_set(&pr, "grok");
        ev_set(&ev[0], AP_NOW - 1799, "grok", "local_fail");
        stain(id, bin);
        ASSERT_EQ(pick_at(&pr, "", ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "codex");
        ASSERT_STR_EQ(bin, "/usr/bin/codex");
    } TEST_END
    return failures;
}

static int t_recovered(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[3];
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("a newer submitted event returns the preferred driver") {
        probe_set(&pr, "grok");
        ev_set(&ev[0], AP_NOW - 100, "grok", "submitted");
        ev_set(&ev[1], AP_NOW - 400, "grok", "local_fail");
        ev_set(&ev[2], AP_NOW - 50, "codex", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        ev_set(&ev[0], AP_NOW - 10, "grok", "local_fail");
        ev_set(&ev[1], AP_NOW - 10, "grok", "submitted");
        ASSERT_EQ(pick_at(&pr, "", ev, 2, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

static int t_expired(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[2];
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("a local_fail at least 1800s old is healthy again") {
        probe_set(&pr, "grok");
        ev_set(&ev[0], AP_NOW - 1800, "grok", "local_fail");
        ev_set(&ev[1], AP_NOW - 10, "codex", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 2, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        ev_set(&ev[0], AP_NOW - 1800, "grok", "yielded");
        ASSERT_EQ(pick_at(&pr, "", ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

static int t_all_cooling(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[4];
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("when every ready driver is cooling, the oldest fail wins") {
        probe_set(&pr, "grok");
        ev_set(&ev[0], AP_NOW - 100, "grok", "local_fail");
        ev_set(&ev[1], AP_NOW - 900, "codex", "local_fail");
        ev_set(&ev[2], AP_NOW - 400, "opencode", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "codex");
        drv_set(&pr.drivers[0], "codex", 0);
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "opencode");
        drv_set(&pr.drivers[0], "codex", 1);
        ev_set(&ev[0], AP_NOW - 50, "codex", "local_fail");
        ev_set(&ev[1], AP_NOW - 50, "grok", "local_fail");
        ev_set(&ev[2], AP_NOW - 50, "opencode", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        probe_set(&pr, "ollama");
        drv_set(&pr.drivers[0], "codex", 1);
        drv_set(&pr.drivers[1], "opencode", 1);
        drv_set(&pr.drivers[2], "grok", 1);
        ev_set(&ev[0], AP_NOW - 20, "codex", "local_fail");
        ev_set(&ev[1], AP_NOW - 20, "opencode", "local_fail");
        ev_set(&ev[2], AP_NOW - 5, "grok", "local_fail");
        ASSERT_EQ(pick_at(&pr, NULL, ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "codex");
    } TEST_END
    return failures;
}

static int t_override(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev;
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("an explicit driver override never fails over") {
        probe_set(&pr, "codex");
        ev_set(&ev, AP_NOW - 5, "grok", "local_fail");
        ASSERT_EQ(pick_at(&pr, "grok", &ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        ASSERT_STR_EQ(bin, "/usr/bin/grok");
        stain(id, bin);
        ASSERT_EQ(pick_at(&pr, "no-such", &ev, 1, id, bin), -1);
        ASSERT_STR_EQ(id, "stale");
        ASSERT_STR_EQ(bin, "stale-bin");
        stain(id, bin);
        drv_set(&pr.drivers[1], "grok", 0);
        ASSERT_EQ(pick_at(&pr, "grok", &ev, 1, id, bin), 0);
        ASSERT_STR_EQ(id, "stale");
        drv_set(&pr.drivers[1], "grok", 1);
        pr.drivers[1].auth_ready = false;
        ASSERT_EQ(pick_at(&pr, "grok", NULL, 0, id, bin), 0);
        pr.drivers[1].auth_ready = true;
        pr.drivers[1].resolved_path[0] = '\0';
        ASSERT_EQ(pick_at(&pr, "grok", NULL, 0, id, bin), 0);
    } TEST_END
    return failures;
}

static int t_none_ready(void)
{
    struct zcl_contrib_probe_result pr;
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("no ready driver returns no_driver") {
        probe_set(&pr, "grok");
        drv_set(&pr.drivers[0], "codex", 0);
        drv_set(&pr.drivers[1], "grok", 0);
        drv_set(&pr.drivers[2], "opencode", 0);
        stain(id, bin);
        ASSERT_EQ(pick_at(&pr, "", NULL, 0, id, bin), 0);
        ASSERT_STR_EQ(id, "stale");
        pr.driver_count = 0;
        ASSERT_EQ(pick_at(&pr, NULL, NULL, 0, id, bin), 0);
        ASSERT_EQ(pick_at(NULL, "", NULL, 0, id, bin), 0);
        ASSERT_EQ(pick_at(NULL, "grok", NULL, 0, id, bin), 0);
        ASSERT_EQ(pick_at(NULL, "nope", NULL, 0, id, bin), -1);
    } TEST_END
    return failures;
}

static int t_skip_unready(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[3];
    char id[AP_ID];
    char bin[AP_BIN];
    int failures = 0;
    TEST_CASE("a cooling preferred driver skips an unready row") {
        probe_set(&pr, "grok");
        drv_set(&pr.drivers[0], "codex", 0);
        ev_set(&ev[0], AP_NOW - 30, "grok", "local_fail");
        ev_set(&ev[1], 1, "codex", "local_fail");
        ev_set(&ev[2], AP_NOW + 5, "opencode", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "opencode");
        ev_set(&ev[2], AP_NOW - 10, "opencode", "local_fail");
        ASSERT_EQ(pick_at(&pr, "", ev, 3, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

int contrib_autopilot_failover_cases(void)
{
    return t_window() + t_preferred_healthy() + t_recent_fail() + t_recovered() +
           t_expired() + t_all_cooling() + t_override() + t_none_ready() +
           t_skip_unready();
}
