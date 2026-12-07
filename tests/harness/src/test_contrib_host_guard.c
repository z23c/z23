/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: quiet-hours parsing, guard verdicts and one live host snapshot
 *          smoke run for the pre-claim volunteer host guard. */
#include "command/native_contrib_host_guard.h"
#include "test/test_core.h"

#include <string.h>

static int quiet_parse_cases(void)
{
    int s = -1;
    int e = -1;
    int failures = 0;
    TEST_CASE("contrib host guard quiet hours parse") {
        ASSERT(zcl_contrib_host_quiet_hours_parse("09:00-17:30", &s, &e));
        ASSERT_EQ(s, 540);
        ASSERT_EQ(e, 1050);
        ASSERT(zcl_contrib_host_quiet_hours_parse("23:00-06:30", &s, &e));
        ASSERT_EQ(s, 1380);
        ASSERT_EQ(e, 390);
        ASSERT(zcl_contrib_host_quiet_hours_parse("00:00-23:59", &s, &e));
        ASSERT_EQ(s, 0);
        ASSERT_EQ(e, 1439);
        ASSERT(zcl_contrib_host_quiet_hours_parse("00:00-00:01", &s, &e));
        ASSERT_EQ(s, 0);
        ASSERT_EQ(e, 1);
        ASSERT(zcl_contrib_host_quiet_hours_parse("23:59-00:00", &s, &e));
        ASSERT_EQ(s, 1439);
        ASSERT_EQ(e, 0);
        s = -1;
        e = -1;
        ASSERT(zcl_contrib_host_quiet_hours_parse("10:00-11:00", &s, NULL));
        ASSERT_EQ(s, 600);
        ASSERT(zcl_contrib_host_quiet_hours_parse("10:00-11:00", NULL, &e));
        ASSERT_EQ(e, 660);
        ASSERT(zcl_contrib_host_quiet_hours_parse("10:00-11:00", NULL, NULL));
        /* Malformed: out-of-range fields, equal bounds, short hours,
         * garbage, wrong separators, control characters, trailing junk. */
        ASSERT(!zcl_contrib_host_quiet_hours_parse("24:00-01:00", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:60-10:00", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:00-09:00", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("9:00-17:00", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:00-17:0", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse(NULL, &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("banana", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09;00-17:30", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:00 17:30", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("\t9:00-17:00", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:00-17:3\n", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("09:00-17:30x", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse(" 09:00-17:30", &s, &e));
        ASSERT(!zcl_contrib_host_quiet_hours_parse("0a:00-17:30", &s, &e));
    } TEST_END
    return failures;
}

static int yield_name_cases(void)
{
    int failures = 0;
    TEST_CASE("contrib host guard yield names") {
        ASSERT_STR_EQ(zcl_contrib_host_yield_name(ZCL_CHG_ALLOW), "ok");
        ASSERT_STR_EQ(zcl_contrib_host_yield_name(ZCL_CHG_QUIET_HOURS),
                      "quiet_hours");
        ASSERT_STR_EQ(zcl_contrib_host_yield_name(ZCL_CHG_ON_BATTERY),
                      "on_battery");
        ASSERT_STR_EQ(zcl_contrib_host_yield_name(ZCL_CHG_HIGH_LOAD),
                      "host_load_high");
        ASSERT_STR_EQ(zcl_contrib_host_yield_name(ZCL_CHG_LOW_MEMORY),
                      "low_memory");
        ASSERT_STR_EQ(zcl_contrib_host_yield_name((enum zcl_contrib_host_yield_kind)99),
                      "ok");
    } TEST_END
    return failures;
}

static void eval_fill(const struct zcl_contrib_host_guard_cfg *cfg,
                      const struct zcl_contrib_host_snapshot *snap,
                      struct zcl_contrib_host_guard_verdict *out)
{
    memset(out, 0xCC, sizeof *out);
    zcl_contrib_host_guard_eval(cfg, snap, out);
}

static int eval_daytime_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    strcpy(cfg.quiet_hours_local, "09:00-17:30");
    snap.on_battery = 0;
    snap.host_load_pct = 100;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard daytime quiet window") {
        snap.local_minute_of_day = 9 * 60; /* 09:00 start is inside */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_QUIET_HOURS);
        ASSERT_STR_EQ(v.reason, "quiet_hours");
        ASSERT(!v.downgrade_to_offload);
        snap.local_minute_of_day = 17 * 60 + 29;
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_QUIET_HOURS);
        snap.local_minute_of_day = 17 * 60 + 30; /* 17:30 end is outside */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ALLOW);
        ASSERT_STR_EQ(v.reason, "ok");
        snap.local_minute_of_day = 8 * 60 + 59;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.local_minute_of_day = -1; /* unknown time never blocks */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
    } TEST_END
    return failures;
}

static int eval_overnight_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    strcpy(cfg.quiet_hours_local, "23:00-06:30");
    snap.on_battery = 0;
    snap.host_load_pct = 100;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard overnight wrap window") {
        snap.local_minute_of_day = 23 * 60 + 30; /* 23:30 yields */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_QUIET_HOURS);
        ASSERT_STR_EQ(v.reason, "quiet_hours");
        snap.local_minute_of_day = 2 * 60; /* 02:00 yields */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        snap.local_minute_of_day = 23 * 60; /* start is inside */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        snap.local_minute_of_day = 6 * 60 + 29; /* one minute before end */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        snap.local_minute_of_day = 6 * 60 + 30; /* 06:30 allows */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ALLOW);
        snap.local_minute_of_day = 12 * 60; /* 12:00 allows */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.local_minute_of_day = 0; /* midnight is inside the wrap */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        strcpy(cfg.quiet_hours_local, "23:59-00:00"); /* last minute only */
        snap.local_minute_of_day = 1439;
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        snap.local_minute_of_day = 0; /* midnight is outside this wrap */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
    } TEST_END
    return failures;
}

static int eval_battery_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    snap.local_minute_of_day = 12 * 60;
    snap.host_load_pct = 100;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard battery yields") {
        snap.on_battery = 1; /* discharging: default policy yields */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ON_BATTERY);
        ASSERT_STR_EQ(v.reason, "on_battery");
        ASSERT(!v.downgrade_to_offload);
        cfg.allow_on_battery = true;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ALLOW);
        cfg.allow_on_battery = false;
        snap.on_battery = -1; /* unknown battery fails open */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.on_battery = 0; /* on AC: allowed */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
    } TEST_END
    return failures;
}

static int eval_load_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    snap.local_minute_of_day = 12 * 60;
    snap.on_battery = 0;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    cfg.max_host_load_pct = 80;
    TEST_CASE("contrib host guard load yields") {
        snap.host_load_pct = 850; /* 85.0% over the 80% cap */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_HIGH_LOAD);
        ASSERT_STR_EQ(v.reason, "host_load_high");
        ASSERT(!v.downgrade_to_offload);
        snap.host_load_pct = 800; /* exactly the cap: allowed */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.host_load_pct = 799;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.host_load_pct = 1000; /* the extreme sample still yields */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        snap.host_load_pct = -1; /* unknown load never blocks */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        snap.host_load_pct = 1000;
        cfg.max_host_load_pct = 0; /* 0 disables the screen */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
    } TEST_END
    return failures;
}

static int eval_priority_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    strcpy(cfg.quiet_hours_local, "09:00-17:30");
    cfg.max_host_load_pct = 50;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard yield priority order") {
        snap.local_minute_of_day = 12 * 60; /* inside quiet hours */
        snap.on_battery = 1;
        snap.host_load_pct = 900;
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_QUIET_HOURS); /* beats battery+load */
        snap.local_minute_of_day = 8 * 60; /* outside quiet hours */
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ON_BATTERY); /* beats load */
        snap.on_battery = 0;
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_HIGH_LOAD);
    } TEST_END
    return failures;
}

static int eval_downgrade_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    snap.local_minute_of_day = 12 * 60;
    snap.on_battery = 0;
    snap.host_load_pct = 100;
    cfg.want_local_verify = true;
    snap.ram_avail_mb = 1500; /* below the 2048 default */
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard dynamic offload downgrade") {
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow); /* the claim itself stays allowed */
        ASSERT(v.downgrade_to_offload);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_LOW_MEMORY);
        ASSERT_STR_EQ(v.reason, "downgrade_patch_only_offload");
        snap.ram_avail_mb = 2048; /* exactly at the floor: no downgrade */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(!v.downgrade_to_offload);
        ASSERT_STR_EQ(v.reason, "ok");
        snap.ram_avail_mb = -1; /* unknown RAM: no downgrade */
        snap.disk_free_gb = 3; /* below the 4 default */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(v.downgrade_to_offload);
        snap.disk_free_gb = 4; /* exactly at the floor: no downgrade */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(!v.downgrade_to_offload);
        cfg.want_local_verify = false; /* policy wants offload anyway */
        snap.ram_avail_mb = 1500;
        snap.disk_free_gb = 3;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(!v.downgrade_to_offload);
        cfg.want_local_verify = true;
        cfg.min_local_verify_ram_mb = 1024; /* an explicit lower floor */
        snap.disk_free_gb = 100;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(!v.downgrade_to_offload);
        cfg.min_local_verify_ram_mb = 0; /* 0 restores the 2048 default */
        snap.ram_avail_mb = 2047;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(v.downgrade_to_offload);
        cfg.min_local_verify_disk_gb = 8; /* an explicit higher floor */
        snap.ram_avail_mb = 8192;
        snap.disk_free_gb = 5;
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT(v.downgrade_to_offload);
    } TEST_END
    return failures;
}

static int eval_not_allowed_never_downgrades_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    strcpy(cfg.quiet_hours_local, "09:00-17:30");
    cfg.want_local_verify = true;
    snap.local_minute_of_day = 12 * 60; /* inside quiet hours */
    snap.on_battery = 0;
    snap.host_load_pct = 100;
    snap.ram_avail_mb = 1500;
    snap.disk_free_gb = 3;
    TEST_CASE("contrib host guard no downgrade while yielded") {
        eval_fill(&cfg, &snap, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_QUIET_HOURS);
        ASSERT(!v.downgrade_to_offload); /* nothing to downgrade: no claim */
    } TEST_END
    return failures;
}

static int null_guard_cases(void)
{
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    TEST_CASE("contrib host guard null args fail closed") {
        memset(&v, 0, sizeof v);
        zcl_contrib_host_guard_eval(NULL, NULL, &v);
        ASSERT(!v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ALLOW);
        ASSERT_STR_EQ(v.reason, "bad_args");
        ASSERT(!v.downgrade_to_offload);
        zcl_contrib_host_guard_eval(NULL, NULL, NULL); /* must not crash */
        zcl_contrib_host_guard_sample(".", NULL); /* must not crash */
    } TEST_END
    return failures;
}

static int garbage_config_cases(void)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_host_guard_verdict v;
    int failures = 0;
    memset(&cfg, 0, sizeof cfg);
    memset(&snap, 0, sizeof snap);
    strcpy(cfg.quiet_hours_local, "not a window");
    snap.local_minute_of_day = 12 * 60;
    snap.on_battery = 0;
    snap.host_load_pct = 100;
    snap.ram_avail_mb = 8192;
    snap.disk_free_gb = 100;
    TEST_CASE("contrib host guard garbage config fails open") {
        /* A typo'd policy string disables the screen; it never blocks. */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT_EQ(v.yield_kind, ZCL_CHG_ALLOW);
        ASSERT_STR_EQ(v.reason, "ok");
        strcpy(cfg.quiet_hours_local, "09:00-09:00"); /* equal bounds */
        eval_fill(&cfg, &snap, &v);
        ASSERT(v.allow);
        ASSERT_STR_EQ(v.reason, "ok");
    } TEST_END
    return failures;
}

static int live_sample_cases(void)
{
    struct zcl_contrib_host_snapshot snap;
    int i;
    int failures = 0;
    TEST_CASE("contrib host guard live snapshot smoke") {
        memset(&snap, 0, sizeof snap);
        for (i = 0; i < 5; i++) {
            zcl_contrib_host_guard_sample(".", &snap);
            ASSERT(snap.local_minute_of_day >= 0);
            ASSERT(snap.local_minute_of_day <= 1439);
            ASSERT(snap.on_battery >= -1);
            ASSERT(snap.on_battery <= 1);
            ASSERT(snap.host_load_pct >= -1);
            ASSERT(snap.host_load_pct <= 1000);
            ASSERT(snap.ram_avail_mb >= -1);
            ASSERT(snap.disk_free_gb >= -1);
        }
        zcl_contrib_host_guard_sample(NULL, &snap); /* NULL path means "." */
        ASSERT(snap.local_minute_of_day >= 0);
        ASSERT(snap.local_minute_of_day <= 1439);
        zcl_contrib_host_guard_sample("/nonexistent-z23-guard-probe", &snap);
        ASSERT_EQ(snap.disk_free_gb, -1); /* a bad probe path fails open */
        ASSERT(snap.local_minute_of_day >= 0); /* the rest still answers */
    } TEST_END
    return failures;
}

int test_contrib_host_guard(void)
{
    return quiet_parse_cases() + yield_name_cases() +
           eval_daytime_cases() + eval_overnight_cases() +
           eval_battery_cases() + eval_load_cases() +
           eval_priority_cases() + eval_downgrade_cases() +
           eval_not_allowed_never_downgrades_cases() + null_guard_cases() +
           garbage_config_cases() + live_sample_cases();
}
