/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: quota backoff, per-card escalation, and S/M/L driver fit. */
#include "command/native_contrib_autopilot_priv.h"
#include "test/test_core.h"

#include <stdio.h>
#include <string.h>

enum { T_NOW = 1000000, T_ID = 16, T_BIN = 64 };

static void drv_set(struct zcl_contrib_driver_probe *d, const char *id, int ready)
{
    memset(d, 0, sizeof *d);
    snprintf(d->id, sizeof d->id, "%s", id);
    if (!ready) return;
    d->installed = true;
    d->auth_ready = true;
    snprintf(d->resolved_path, sizeof d->resolved_path, "/usr/bin/%s", id);
}

static void ev_put(struct zcl_contrib_telemetry_event *ev, int64_t ts,
                   const char *driver, const char *card, const char *outcome,
                   const char *reason, int64_t tokens)
{
    memset(ev, 0, sizeof *ev);
    ev->ts_unix = ts;
    ev->tokens_used = tokens;
    if (driver) snprintf(ev->driver, sizeof ev->driver, "%s", driver);
    if (card) snprintf(ev->card_id, sizeof ev->card_id, "%s", card);
    if (outcome) snprintf(ev->outcome, sizeof ev->outcome, "%s", outcome);
    if (reason) snprintf(ev->reason, sizeof ev->reason, "%s", reason);
}

static void trio(struct zcl_contrib_probe_result *pr, const char *a,
                 const char *b, const char *c, const char *pref)
{
    memset(pr, 0, sizeof *pr);
    snprintf(pr->preferred_driver, sizeof pr->preferred_driver, "%s", pref);
    pr->driver_count = 3;
    drv_set(&pr->drivers[0], a, 1);
    drv_set(&pr->drivers[1], b, 1);
    drv_set(&pr->drivers[2], c, 1);
}

static int pick_card(const struct zcl_contrib_probe_result *pr, const char *over,
                     const char *card, const char *diff,
                     const struct zcl_contrib_telemetry_event *ev, size_t n,
                     char *id, char *bin)
{
    return zcl_contrib_autopilot_pick_driver_for_card(
        pr, over, card, diff, ev, n, T_NOW, id, T_ID, bin, T_BIN);
}

static int cooled(const struct zcl_contrib_telemetry_event *ev, size_t n,
                  const char *id)
{
    return ap_driver_cooling_adaptive(ev, n, id, T_NOW);
}

static int t_quota_one(void)
{
    struct zcl_contrib_telemetry_event ev[3];
    int failures = 0;
    TEST_CASE("one quota failure cools for 30 minutes") {
        ev_put(&ev[0], T_NOW - 10, "codex", "", "submitted", "", 0);
        ev_put(&ev[1], T_NOW - 1740, "grok", "card-A", "local_fail",
               "Over Quota", 0);
        ev_put(&ev[2], T_NOW - 9000, "grok", "card-A", "submitted", "", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 3, "grok"), 1800);
        ASSERT(cooled(ev, 3, "grok"));
        ev_put(&ev[1], T_NOW - 1860, "grok", "card-A", "driver_fail",
               "HTTP 429", 0);
        ASSERT(!cooled(ev, 3, "grok"));
        ev_put(&ev[0], T_NOW - 100, "grok", "", "local_fail", "RATE_LIMIT", 0);
        ev_put(&ev[1], T_NOW - 100, "grok", "", "submitted", "", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 2, "grok"), 0);
    } TEST_END
    return failures;
}

static int t_quota_two(void)
{
    struct zcl_contrib_telemetry_event ev[4];
    int failures = 0;
    TEST_CASE("two consecutive quota failures cool for 2 hours") {
        ev_put(&ev[0], T_NOW - 8000, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[1], T_NOW - 50, "codex", "", "local_fail", "quota", 0);
        ev_put(&ev[2], T_NOW - 5400, "grok", "", "driver_fail", "rate_limit", 0);
        ev_put(&ev[3], T_NOW - 90000, "grok", "", "submitted", "", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 4, "grok"), 7200);
        ASSERT(cooled(ev, 4, "grok"));
        ev_put(&ev[2], T_NOW - 7260, "grok", "", "local_fail", "429", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 4, "grok"), 7200);
        ASSERT(!cooled(ev, 4, "grok"));
        ev_put(&ev[2], T_NOW - 100, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[0], T_NOW - 50, "grok", "", "submitted", "", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 3, "grok"), 0);
        ev_put(&ev[0], T_NOW - 300, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[2], T_NOW - 200, "grok", "", "submitted", "", 0);
        ev_put(&ev[3], T_NOW - 100, "grok", "", "local_fail", "quota", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 4, "grok"), 1800);
    } TEST_END
    return failures;
}

static int t_quota_three(void)
{
    struct zcl_contrib_telemetry_event ev[4];
    int failures = 0;
    TEST_CASE("three consecutive quota failures cool for 6 hours") {
        ev_put(&ev[0], T_NOW - 14400, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[1], T_NOW - 30000, "grok", "", "driver_fail", "Rate_Limit", 0);
        ev_put(&ev[2], T_NOW - 10, "ollama", "", "local_fail", "quota", 0);
        ev_put(&ev[3], T_NOW - 50000, "grok", "", "local_fail", "status 429", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 4, "grok"), 21600);
        ASSERT(cooled(ev, 4, "grok"));
        ev_put(&ev[0], T_NOW - 21660, "grok", "", "local_fail", "QUOTA", 0);
        ASSERT(!cooled(ev, 4, "grok"));
        ev_put(&ev[0], T_NOW - 14400, "grok", "", "submitted", "quota", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 4, "grok"), 0);
    } TEST_END
    return failures;
}

static int t_plain_fail(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[2];
    char id[T_ID];
    char bin[T_BIN];
    int failures = 0;
    TEST_CASE("a non-quota local_fail still cools for 30 minutes") {
        trio(&pr, "codex", "grok", "opencode", "grok");
        ev_put(&ev[0], T_NOW - 1740, "grok", "card-A", "local_fail",
               "compile_error", 0);
        ev_put(&ev[1], T_NOW - 10, "codex", "", "submitted", "", 0);
        ASSERT_EQ(ap_driver_cooldown_s(ev, 2, "grok"), 1800);
        ASSERT_EQ(ap_pick_driver_from_probe(&pr, "", ev, 2, T_NOW, id, T_ID,
                                           bin, T_BIN), 1);
        ASSERT_STR_EQ(id, "codex");
        ev_put(&ev[0], T_NOW - 1800, "grok", "card-A", "driver_fail",
               "timeout", 0);
        ASSERT_EQ(ap_pick_driver_from_probe(&pr, "", ev, 1, T_NOW, id, T_ID,
                                           bin, T_BIN), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

static int t_quota_pick(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[3];
    char id[T_ID];
    char bin[T_BIN];
    int failures = 0;
    TEST_CASE("repeated quota failures extend failover past 30 minutes") {
        trio(&pr, "codex", "grok", "opencode", "grok");
        ev_put(&ev[0], T_NOW - 14400, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[1], T_NOW - 20000, "grok", "", "local_fail", "429", 0);
        ev_put(&ev[2], T_NOW - 30000, "grok", "", "driver_fail", "rate_limit", 0);
        ASSERT_EQ(ap_pick_driver_from_probe(&pr, "", ev, 3, T_NOW, id, T_ID,
                                           bin, T_BIN), 1);
        ASSERT_STR_EQ(id, "codex");
        ev_put(&ev[0], T_NOW - 21660, "grok", "", "local_fail", "quota", 0);
        ev_put(&ev[1], T_NOW - 40000, "grok", "", "local_fail", "429", 0);
        ASSERT_EQ(ap_pick_driver_from_probe(&pr, "", ev, 3, T_NOW, id, T_ID,
                                           bin, T_BIN), 1);
        ASSERT_STR_EQ(id, "grok");
    } TEST_END
    return failures;
}

static int t_card(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev[2];
    char id[T_ID];
    char bin[T_BIN];
    int failures = 0;
    TEST_CASE("a card failure escalates that card only") {
        trio(&pr, "grok", "codex", "claude", "grok");
        ev_put(&ev[0], T_NOW - 60, "grok", "card-A", "local_fail",
               "compile_error", 0);
        ev_put(&ev[1], T_NOW - 60, "codex", "card-A", "submitted", "", 0);
        ASSERT(ap_driver_card_blocked(ev, 2, "card-A", "grok", T_NOW));
        ASSERT(!ap_driver_card_blocked(ev, 2, "card-B", "grok", T_NOW));
        ASSERT(!ap_driver_card_blocked(ev, 2, "", "grok", T_NOW));
        ASSERT(!ap_driver_card_blocked(ev, 2, "card-A", "codex", T_NOW));
        ev_put(&ev[0], T_NOW - 7200, "grok", "card-A", "driver_fail",
               "compile_error", 0);
        ASSERT(ap_driver_card_blocked(ev, 1, "card-A", "grok", T_NOW));
        ASSERT(!ap_driver_card_blocked(ev, 1, "card-B", "grok", T_NOW));
        ASSERT_EQ(pick_card(&pr, "", "card-A", "S", ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "codex");
        ASSERT_EQ(pick_card(&pr, "", "card-B", "S", ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "grok");
        ev_put(&ev[0], T_NOW - 86400, "grok", "card-A", "local_fail", "x", 0);
        ASSERT(!ap_driver_card_blocked(ev, 1, "card-A", "grok", T_NOW));
    } TEST_END
    return failures;
}

static int t_tier(void)
{
    struct zcl_contrib_probe_result pr;
    struct zcl_contrib_telemetry_event ev;
    char id[T_ID];
    char bin[T_BIN];
    int failures = 0;
    TEST_CASE("S M and L pick the matching driver tier") {
        trio(&pr, "ollama", "codex", "claude", "claude");
        ASSERT_EQ(pick_card(&pr, "", "card", "S", NULL, 0, id, bin), 1);
        ASSERT_STR_EQ(id, "ollama");
        ASSERT_EQ(pick_card(&pr, "", "card", "M", NULL, 0, id, bin), 1);
        ASSERT_STR_EQ(id, "codex");
        ASSERT_EQ(pick_card(&pr, "", "card", "L", NULL, 0, id, bin), 1);
        ASSERT_STR_EQ(id, "claude");
        ASSERT_EQ(pick_card(&pr, "claude", "card", "S", NULL, 0, id, bin), 1);
        ASSERT_STR_EQ(id, "claude");
        ASSERT_STR_EQ(bin, "/usr/bin/claude");
        ev_put(&ev, T_NOW - 5, "claude", "card", "local_fail", "quota", 0);
        ASSERT_EQ(pick_card(&pr, "claude", "card", "S", &ev, 1, id, bin), 1);
        ASSERT_STR_EQ(id, "claude");
        snprintf(id, T_ID, "stale");
        ASSERT_EQ(pick_card(&pr, "no-such", "card", "S", NULL, 0, id, bin), -1);
        ASSERT_STR_EQ(id, "stale");
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "opencode", "S"), 4000);
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "agy", "S"), 2500);
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "custom", "L"), 4000);
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "ollama", "L"), 1000);
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "codex", "M"), 3500);
        ASSERT_EQ(ap_driver_score_for_card(NULL, 0, "grok", "M"), 2000);
    } TEST_END
    return failures;
}

static int t_eff(void)
{
    struct zcl_contrib_telemetry_event ev[3];
    struct zcl_contrib_probe_result pr;
    char id[T_ID];
    char bin[T_BIN];
    int failures = 0;
    TEST_CASE("efficiency uses integer tokens and a sized card skips cooled drivers") {
        ev_put(&ev[0], T_NOW - 10, "grok", "", "landed", "", 5000);
        ev_put(&ev[1], T_NOW - 20, "grok", "", "local_fail", "compile_error", 0);
        ASSERT_EQ(ap_driver_score_for_card(ev, 1, "grok", "S"), 7000);
        ASSERT_EQ(ap_driver_score_for_card(ev, 2, "grok", "S"), 4333);
        trio(&pr, "ollama", "codex", "claude", "ollama");
        ev_put(&ev[0], T_NOW - 10, "ollama", "", "local_fail", "quota", 0);
        ev_put(&ev[1], T_NOW - 10, "codex", "", "local_fail", "429", 0);
        ev_put(&ev[2], T_NOW - 10, "claude", "", "driver_fail", "rate_limit", 0);
        snprintf(id, T_ID, "stale");
        snprintf(bin, T_BIN, "stale-bin");
        ASSERT_EQ(pick_card(&pr, "", "card", "L", ev, 3, id, bin), 0);
        ASSERT_STR_EQ(id, "stale");
        ASSERT_STR_EQ(bin, "stale-bin");
    } TEST_END
    return failures;
}

int contrib_driver_tier_cases(void)
{
    return t_quota_one() + t_quota_two() + t_quota_three() + t_plain_fail() +
           t_quota_pick() + t_card() + t_tier() + t_eff();
}
