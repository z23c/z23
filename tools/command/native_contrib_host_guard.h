/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pre-claim volunteer host guard. One verdict, decided from one
 *          bounded local snapshot, so a set-and-forget volunteer never
 *          burns battery, competes with interactive daytime work, or
 *          starts a local verify the machine cannot finish. The module is
 *          a library: the autopilot wiring lands in a later slice. */
#ifndef ZCL_NATIVE_CONTRIB_HOST_GUARD_H
#define ZCL_NATIVE_CONTRIB_HOST_GUARD_H

#include <stdbool.h>

/* Why the guard said no, or asked for a weaker claim. */
enum zcl_contrib_host_yield_kind {
    ZCL_CHG_ALLOW = 0,
    ZCL_CHG_QUIET_HOURS = 1,
    ZCL_CHG_ON_BATTERY = 2,
    ZCL_CHG_HIGH_LOAD = 3,
    ZCL_CHG_LOW_MEMORY = 4
};

/* Volunteer-side guard configuration, copied from worker policy.
 * quiet_hours_local is empty (disabled) or one strict "HH:MM-HH:MM"
 * local-time window, 00:00..23:59, either same-day ("09:00-17:30") or
 * overnight midnight-wrap ("23:00-06:30"); start == end is invalid.
 * allow_on_battery defaults to false. max_host_load_pct is 0 (disabled)
 * or a 1..100 percent cap. min_local_verify_ram_mb and
 * min_local_verify_disk_gb fall back to 2048 and 4 when <= 0.
 * want_local_verify says the policy would otherwise claim LOCAL_VERIFY. */
struct zcl_contrib_host_guard_cfg {
    char quiet_hours_local[16];
    bool allow_on_battery;
    int max_host_load_pct;
    int min_local_verify_ram_mb;
    int min_local_verify_disk_gb;
    bool want_local_verify;
};

/* One bounded host sample. Every field is -1 when this host cannot
 * answer; the guard fails open on unknown, so a desktop without battery
 * sysfs is never blocked by the battery rule. host_load_pct is the
 * whole-machine load in thousandths (0..1000; 1000 = fully loaded). */
struct zcl_contrib_host_snapshot {
    int local_minute_of_day; /* 0..1439, minutes past local midnight */
    int on_battery;          /* 1 discharging, 0 on AC, -1 unknown */
    int host_load_pct;       /* 0..1000, -1 unknown */
    int ram_avail_mb;        /* >= 0, -1 unknown */
    int disk_free_gb;        /* >= 0, -1 unknown */
};

/* The verdict for the next claim attempt. */
struct zcl_contrib_host_guard_verdict {
    bool allow;
    enum zcl_contrib_host_yield_kind yield_kind;
    bool downgrade_to_offload;
    char reason[96];
};

/* Strict "HH:MM-HH:MM" parse, 00:00..23:59, start != end. Writes the
 * window bounds in minutes past local midnight; NULL start_min or
 * end_min is allowed and simply not written. Returns false on any other
 * shape: NULL, wrong length, a bad separator, a non-digit (including
 * control characters), an out-of-range field, or start == end. */
bool zcl_contrib_host_quiet_hours_parse(const char *spec,
                                        int *start_min, int *end_min);

/* Stable 7-bit ASCII name for one yield kind. */
const char *zcl_contrib_host_yield_name(enum zcl_contrib_host_yield_kind kind);

/* Pure evaluation, no syscalls. Priority is quiet hours, then battery,
 * then host load. allow stays true with downgrade_to_offload true (and
 * yield_kind ZCL_CHG_LOW_MEMORY) when the host is below the configured
 * local-verify RAM or disk floor: the volunteer may still claim,
 * patch-only offload only. Unknown snapshot fields never block, and a
 * malformed quiet-hours string disables the window rather than blocking
 * (validate policy once at load with the parse function). NULL cfg or
 * snap gives a zeroed fail-closed verdict with reason "bad_args". */
void zcl_contrib_host_guard_eval(const struct zcl_contrib_host_guard_cfg *cfg,
                                 const struct zcl_contrib_host_snapshot *snap,
                                 struct zcl_contrib_host_guard_verdict *out);

/* One bounded live snapshot: local minute of day, battery, host load,
 * available RAM, free disk. Never spawns a process; each field costs at
 * most one small read or one syscall, so the whole sample stays far
 * under 2 ms. probe_path names the filesystem to measure for free disk
 * ("." when NULL or empty). */
void zcl_contrib_host_guard_sample(const char *probe_path,
                                   struct zcl_contrib_host_snapshot *out);

#endif
