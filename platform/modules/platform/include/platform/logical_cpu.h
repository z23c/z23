/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded online logical-processor count across host platforms. */
#ifndef ZCL_PLATFORM_LOGICAL_CPU_H
#define ZCL_PLATFORM_LOGICAL_CPU_H

#include <stdbool.h>
#include <stdint.h>

/* Count online logical processors.
 *
 * On Windows this spans every processor group. If the all-groups query
 * fails, GetSystemInfo reports the calling thread's group only. Callers
 * size worker pools from this count, so a fallback can shrink the pool.
 *
 * The result is always in [1, UINT32_MAX]; unavailable or invalid host data
 * deterministically falls back to one. */
uint32_t platform_logical_cpu_count(void);

/* Opt the calling thread or process into HighQoS on Windows. Returns false
 * with GetLastError() set if Windows cannot apply the policy. Both are
 * successful no-ops on other platforms. Prefer thread scope for workers. */
bool platform_thread_set_high_qos(void);
bool platform_process_set_high_qos(void);

/* Request execution-speed throttling for the calling thread on Windows.
 * Returns false if Windows declines the request or on other platforms. */
bool platform_logical_cpu_prefer_background_qos(void);

#if defined(_WIN32) && defined(ZCL_TESTING)
typedef void (*platform_thread_power_request_observer)(unsigned int info_class,
    uint32_t version, uint32_t control_mask, uint32_t state_mask, bool accepted);

/* Observe SetThreadInformation requests on the calling thread. NULL clears it. */
void platform_logical_cpu_test_observe_thread_power_request(
    platform_thread_power_request_observer observer);
#endif

/* Restrict the calling thread to one Windows group-relative CPU. Returns
 * false with GetLastError() set on refusal, or false with errno == ENOTSUP
 * on other platforms, where group-relative CPU numbering is unavailable. */
bool platform_thread_pin_group_cpu(uint16_t group, uint8_t cpu_in_group);

/* Parse a cgroup v2 cpu.max line "<quota> <period>" into whole CPUs
 * (ceil(quota / period), at least 1). True and *cpus_out set only for a
 * well-formed finite quota; false (cpus_out untouched) for "max ...", empty,
 * malformed, zero period or quota, a negative number, or overflow. Pure. */
bool platform_cpu_max_parse(const char *text, uint32_t *cpus_out);

/* The tightest cgroup v2 CPU quota over this process's cgroup and its
 * ancestors, in whole CPUs; UINT32_MAX when none applies or off Linux. */
uint32_t platform_cpu_quota_limit(void);

/* The same walk over an explicit cgroup directory: the tightest cpu.max from
 * leaf_dir up to and including root_dir. Lets a test point it at a fake tree.
 * UINT32_MAX when none applies, on bad arguments, or off Linux. */
uint32_t platform_cpu_quota_walk(const char *leaf_dir, const char *root_dir);

/* Workers that fit a memory budget: min(cpus, budget / per_worker_bytes), at
 * least 1. A non-positive budget or estimate names no limit. Pure. */
uint32_t platform_memory_worker_cap(uint32_t cpus, int64_t memory_budget_bytes,
                                    int64_t per_worker_bytes);

/* Bytes still free under the tightest cgroup v2 memory.max from leaf_dir up
 * to and including root_dir: min over levels of (memory.max - used), where
 * used is memory.current less the inactive file cache (memory.stat
 * inactive_file) when readable, since the kernel reclaims that before it
 * kills anything. A level with "max", no file, or unparseable text names no
 * limit. -1 when no level names one, on bad arguments, or off Linux. May be
 * 0 (never negative once a limit exists). Lets a test use a fake tree. */
int64_t platform_cgroup_memory_headroom_walk(const char *leaf_dir,
                                             const char *root_dir);

/* The same walk over this process's own cgroup. -1 when unlimited, unknown
 * or off Linux. */
int64_t platform_cgroup_memory_headroom(void);

/* Whether a worker estimated at estimate_bytes may start: headroom_bytes
 * (from the functions above) must cover the estimate plus reserve_bytes. A
 * negative headroom (no limit known) always admits. Pure. */
bool platform_memory_admit(int64_t headroom_bytes, int64_t estimate_bytes,
                           int64_t reserve_bytes);

/* Count the logical processors this PROCESS is actually allowed to run on.
 *
 * platform_logical_cpu_count() answers "how big is the host", which is the
 * wrong question for sizing a build: a process launched under taskset, a
 * systemd scope with AllowedCPUs, or a container CPU set sees every online
 * processor through sysconf() while the kernel will only ever schedule it on
 * the subset in its affinity mask. Sizing a job pool from the host count
 * oversubscribes exactly the cores that were deliberately withheld.
 *
 * On Linux the answer is CPU_COUNT() of sched_getaffinity(0, ...), lowered to
 * the tightest cgroup v2 cpu.max (own cgroup and every ancestor, rounded up to
 * whole CPUs, at least 1; an unreadable or "max" level is no limit). Everywhere
 * else -- including Windows -- this delegates to platform_logical_cpu_count():
 * Win32 has no process-wide equivalent (SetProcessAffinityMask's companion
 * getter reports a mask this codebase never sets, and real placement control
 * there is the per-thread group-affinity API), and no Z23 caller runs under a
 * taskset-equivalent wrapper on Windows. A separate Windows implementation
 * would be untested surface, so it waits for a caller that needs it.
 *
 * The result is always in [1, UINT32_MAX]; an unavailable or empty mask
 * deterministically falls back to platform_logical_cpu_count(). */
uint32_t platform_available_cpu_count(void);


/* ── The one build-parallelism answer this repository uses ────────────────
 *
 * WHY THIS IS SHARED. Before it existed, twenty-eight hard-coded `-jN`
 * literals across eight different values decided how wide this tree built,
 * and almost none of them said why. They did not merely disagree; one of
 * them took the whole judged-unit pipeline down. A gate whose build budget
 * was 90 s ran `make test_parallel` with no `-j` at all -- 137 s measured,
 * 18 s at -j28 -- so no file unit could be judged at all, while the proof
 * clamped itself to a compiled-in 16 and the landing leaf spawned a bare
 * -j8, on a host that grants 28 processors. Every caller that spawns make
 * asks here and gets ONE answer. A constant that survives elsewhere must
 * carry the measurement that chose it; an unexplained number is the defect,
 * whether or not the number happens to be right. */

/* The smaller of two limits, as a job count in [1, available_cpus].
 *
 * `available_cpus` is what platform_available_cpu_count() reports -- the
 * affinity mask, not the box. `memory_budget_bytes` is what the grant will
 * actually let this process tree hold, or <= 0 when the host will not say,
 * in which case the CPU limit stands alone. Inventing a ceiling out of
 * silence is precisely how the compiled-in 16 this replaces came to exist.
 *
 * Pure: no syscalls, no environment, same inputs give the same answer on
 * every host. Exposed rather than folded into platform_build_jobs_arg()
 * because a number this load-bearing deserves a test that does not need a
 * host with a particular CPU count or memory ceiling. */
uint32_t platform_build_job_count(uint32_t available_cpus,
                                  int64_t memory_budget_bytes);

/* Apply an optional positive decimal uint32 cap to a derived job count.
 * NULL means no cap; empty, zero, malformed and overflowing values return
 * zero (invalid). Never increases jobs. Pure, with no environment reads. */
uint32_t platform_build_job_cap(uint32_t jobs, const char *limit);

/* The memory this process tree may actually hold, in bytes, or -1 when the
 * host publishes no limit worth dividing by. Prefers the cgroup v2 ceiling
 * the build actually runs under over the size of the machine, because on a
 * scheduled build host those are different numbers and only the first one
 * will be enforced. */
int64_t platform_build_memory_budget_bytes(void);

/* Write the `-jN` argument a spawned make should carry into `out` (at most
 * 15 characters plus the terminator). ZCL_BUILD_MAX_JOBS optionally lowers
 * the derived count; it cannot widen a CPU or memory grant. Returns false
 * for an invalid cap or when the formatted number would not fit. This module
 * holds no output reach, so it prints nothing: the caller reports the refusal
 * and should name ZCL_BUILD_MAX_JOBS.
 *
 * This is platform_build_job_count() over platform_available_cpu_count() and
 * platform_build_memory_budget_bytes(). Callers take the formatted argument
 * rather than the number so that three spawn sites cannot drift over how
 * they spell it. */
bool platform_build_jobs_arg(char out[16]);
#endif
