/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise the native Windows mesh observation and RPC projection. */

#include "base/hex.h"
#include "command/native_dev_fleet_fanout_internal.h"
#include "config/boot_mesh_status_compute.h"
#include "config/mesh_distcc.h"
#include "json/json.h"
#include "platform/os_proc.h"
#include "util/hw_profile.h"
#include "util/spawn.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

#define CAPACITY_MIN_SPARE_PCT 20

static bool workspace_path(char *out, int cap)
{
    wchar_t path[32768], volume[MAX_PATH], fs[16];
    DWORD n = GetCurrentDirectoryW(sizeof(path) / sizeof(*path), path);
    if (!n || n >= sizeof(path) / sizeof(*path) ||
        !GetVolumePathNameW(path, volume, sizeof(volume) / sizeof(*volume)) ||
        !GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL,
                               fs, sizeof(fs) / sizeof(*fs)) ||
        wcscmp(fs, L"NTFS") != 0)
        return false;
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, out,
                               cap, NULL, NULL) > 0;
}

static bool capsule_doc(const struct mesh_status_compute *compute,
                        struct json_value *doc)
{
    static const char base[] = "{\"identity\":\"local\"}";
    uint8_t capsule[MESH_STATUS_CAPSULE_MAX];
    size_t len;
    return mesh_status_capsule_with_compute(base, sizeof(base) - 1, compute,
                                            capsule, &len) &&
           json_read(doc, (const char *)capsule, len);
}

static bool check_unknown(const char *path)
{
    struct mesh_status_compute compute;
    mesh_status_compute_set_workspace_path(path);
    mesh_status_compute_snapshot(&compute);
    struct json_value capsule = {0};
    if (!capsule_doc(&compute, &capsule))
        return false;
    const struct json_value *row = json_get(&capsule, "compute");
    bool ok = row && compute.disk_free_mib == -1 && !compute.toolchain_fp_valid &&
              !json_get(row, "disk_free_mib") && !json_get(row, "toolchain_fp") &&
              !json_get_bool(json_get(row, "c23_ready")) &&
              zcl_spawn_launch_count() == 0;
    json_free(&capsule);
    return ok;
}

static bool check_host_cpu(const struct mesh_status_compute *first,
                            const struct mesh_status_compute *second, int online)
{
    bool whole_host = GetActiveProcessorGroupCount() == 1;
    bool spare_ok = whole_host ?
        second->spare_cores_centi >= 0 && second->spare_cores_centi <= online * 100 :
        second->spare_cores_centi == -1;
    if (first->cpu_cores != online || first->load1_centi != -1 ||
        second->load1_centi != -1 || first->spare_cores_centi != -1 || !spare_ok)
        return false;
    struct mesh_status_compute placement;
    mesh_status_compute_cache_reset();
    mesh_status_compute_placement_snapshot(&placement);
    return placement.cpu_busy_measured == whole_host;
}

static bool check_host(const char *workspace)
{
    if (!check_unknown(NULL) || !check_unknown("\xff"))
        return false;
    mesh_status_compute_set_workspace_path(workspace);
    mesh_status_compute_cache_reset();
    struct mesh_status_compute first, second;
    mesh_status_compute_snapshot(&first);
    Sleep(175);
    mesh_status_compute_snapshot(&second);
    int physical = hw_profile_physical_cores();
    int online = hw_profile_online_cores();
    if (physical <= 0 || online < physical ||
        first.ram_total_mib <= 0 || first.disk_free_mib <= 0 ||
        !check_host_cpu(&first, &second, online) ||
        zcl_spawn_launch_count() != 0)
        return false;
    printf("PASS: physical=%d online=%d RAM=%" PRId32 " MiB\n",
           physical, online, first.ram_total_mib);
    printf("PASS: workspace NTFS disk_free_mib=%" PRId64
           "; unset and invalid omitted\n", first.disk_free_mib);
    printf("PASS: Windows spare_cores_centi=%" PRId32 " -> %" PRId32
           "; load1_centi=%" PRId32 "\n", first.spare_cores_centi,
           second.spare_cores_centi, second.load1_centi);
    puts("PASS: before refresh fingerprint unknown and omitted; snapshot spawns=0");
    return true;
}

static bool check_projection(const struct json_value *capsule, int64_t disk,
                             const char *fp)
{
    struct json_value machine = {0};
    json_set_object(&machine);
    mesh_status_compute_test_project(&machine, capsule);
    const struct json_value *row = json_get(&machine, "compute");
    const struct json_value *space = json_get(row, "disk_free_mib");
    const struct json_value *fingerprint = json_get(row, "toolchain_fp");
    bool disk_ok = disk < 0 ? !space :
        space && space->type == JSON_INT && json_get_int(space) == disk;
    bool fp_ok = fp ? strcmp(json_get_str(fingerprint), fp) == 0 : !fingerprint;
    json_free(&machine);
    return disk_ok && fp_ok;
}

static bool check_malformed_projection(void)
{
    static const char *const cases[] = {
        "{\"compute\":{\"disk_free_mib\":-1,\"toolchain_fp\":\"deadbeef\"}}",
        "{\"compute\":{\"disk_free_mib\":\"10\",\"toolchain_fp\":10}}",
        "{\"compute\":{\"disk_free_mib\":17592186044416,\"toolchain_fp\":"
        "\"A123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}",
        "{\"compute\":{\"disk_free_mib\":1.5,\"toolchain_fp\":"
        "\"g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        struct json_value capsule;
        if (!json_read(&capsule, cases[i], strlen(cases[i])))
            return false;
        bool ok = check_projection(&capsule, -1, NULL);
        json_free(&capsule);
        if (!ok)
            return false;
    }
    return true;
}

static bool check_verified_capsule(const struct mesh_status_compute *compute,
                                    const char *fp)
{
    struct json_value capsule = {0};
    if (!capsule_doc(compute, &capsule))
        return false;
    const struct json_value *row = json_get(&capsule, "compute");
    bool ok = json_get_bool(json_get(row, "c23_ready")) &&
              json_get_int(json_get(row, "disk_free_mib")) == compute->disk_free_mib &&
              strcmp(json_get_str(json_get(row, "toolchain_fp")), fp) == 0 &&
              check_projection(&capsule, compute->disk_free_mib, fp);
    json_free(&capsule);
    return ok;
}

static DWORD WINAPI capacity_worker(LPVOID arg)
{
    atomic_bool *stop = arg;
    while (!atomic_load_explicit(stop, memory_order_relaxed))
        YieldProcessor();
    return 0;
}

static void sample_capacity(struct mesh_status_compute *compute, bool placement)
{
    mesh_status_compute_snapshot(compute);
    Sleep(500);
    if (placement)
        mesh_status_compute_placement_snapshot(compute);
    else
        mesh_status_compute_snapshot(compute);
}

static void sample_idle_capacity(struct mesh_status_compute *compute)
{
    /* Background activity may briefly consume the spare budget. */
    for (int attempt = 0; attempt < 60; attempt++) {
        sample_capacity(compute, false);
        if (compute->cpu_busy_measured &&
            compute->spare_cores_centi >= compute->cpu_cores * CAPACITY_MIN_SPARE_PCT)
            return;
    }
}

static bool sample_busy_capacity(int cores, struct mesh_status_compute *compute)
{
    HANDLE threads[64];
    atomic_bool stop = false;
    int started = 0;
    for (; started < cores; started++) {
        threads[started] = CreateThread(NULL, 0, capacity_worker, &stop, 0, NULL);
        if (!threads[started])
            break;
    }
    if (started == cores)
        sample_capacity(compute, true);
    atomic_store_explicit(&stop, true, memory_order_relaxed);
    bool ok = started == cores;
    for (int i = 0; i < started; i++) {
        if (WaitForSingleObject(threads[i], INFINITE) != WAIT_OBJECT_0)
            ok = false;
        if (!CloseHandle(threads[i]))
            ok = false;
    }
    return ok;
}

static bool capacity_machine(const struct mesh_status_compute *compute,
                             struct fleet_fanout_machine *machine)
{
    struct json_value capsule = {0};
    struct json_value row = {0};
    if (!capsule_doc(compute, &capsule))
        return false;
    json_set_object(&row);
    mesh_status_compute_test_project(&row, &capsule);
    bool ok = json_push_kv_str(&row, "pairing_id", "windows-peer") &&
              json_push_kv_str(&row, "pairing_state", "active") &&
              json_push_kv_str(&row, "observation_state", "fresh") &&
              json_push_kv_str(&row, "live_reachability", "online") &&
              zcl_fleet_fanout_test_live_machine(&row, machine);
    json_free(&row);
    json_free(&capsule);
    return ok;
}

static bool check_capacity_placement(const struct mesh_status_compute *compute,
                                     const char *fp, bool eligible)
{
    struct fleet_fanout_machine machine;
    struct fleet_fanout_task task = {
        .name = "compile", .required_os = "windows", .requires_c23 = true,
        .min_ram_mb = 1,
    };
    memcpy(task.required_toolchain_fp, fp, sizeof(task.required_toolchain_fp));
    struct fleet_fanout_plan plan;
    if (!capacity_machine(compute, &machine) ||
        !fleet_fanout_plan_build(&machine, 1, &task, 1, CAPACITY_MIN_SPARE_PCT, &plan))
        return false;
    if (!eligible)
        return plan.unassigned_count == 1 && plan.skipped_machines == 1 &&
               strcmp(plan.skipped[0].reason, "no_spare_capacity") == 0;
    return plan.assignment_count == 1 && plan.unassigned_count == 0 &&
           machine.ram_free_mb <= (uint64_t)compute->ram_avail_mib &&
           machine.ram_free_mb <= (uint64_t)compute->ram_commit_avail_mib;
}

static bool check_capacity_refusals(struct mesh_status_compute compute, const char *fp)
{
    int32_t spare = compute.spare_cores_centi;
    compute.spare_cores_centi = 0;
    if (!check_capacity_placement(&compute, fp, false))
        return false;
    compute.spare_cores_centi = spare;
    compute.cpu_busy_measured = false;
    if (!check_capacity_placement(&compute, fp, false))
        return false;
    compute.cpu_busy_measured = true;
    compute.ram_commit_avail_mib = 0;
    if (!check_capacity_placement(&compute, fp, false))
        return false;
    compute.ram_commit_measured = false;
    return check_capacity_placement(&compute, fp, false);
}

static bool check_aggregate_ram(struct mesh_status_compute compute, const char *fp)
{
    /* Keep CPU and slot capacity ahead of the two jobs so only RAM limits them. */
    compute.cpu_cores = 8;
    compute.cpu_busy_pct = 0;
    compute.cpu_busy_measured = true;
    compute.spare_cores_centi = 800;
    compute.ram_avail_mib = 4096;
    compute.ram_commit_avail_mib = 1024;
    compute.ram_commit_measured = true;
    struct fleet_fanout_machine machine;
    struct fleet_fanout_task tasks[] = {
        {.name = "compile", .required_os = "windows", .requires_c23 = true, .min_ram_mb = 1024},
        {.name = "lint", .required_os = "windows", .requires_c23 = true, .min_ram_mb = 1024},
    };
    for (size_t i = 0; i < sizeof(tasks) / sizeof(*tasks); i++)
        memcpy(tasks[i].required_toolchain_fp, fp, sizeof(tasks[i].required_toolchain_fp));
    struct fleet_fanout_plan plan;
    return capacity_machine(&compute, &machine) && machine.max_concurrent_jobs >= 2 &&
           machine.ram_free_mb == 1024 &&
           fleet_fanout_plan_build(&machine, 1, tasks, 2, CAPACITY_MIN_SPARE_PCT, &plan) &&
           plan.assignment_count == 1 && plan.unassigned_count == 1;
}

static bool check_capacity_transition(int cores, const char *fp)
{
    struct mesh_status_compute idle, busy, recovered;
    sample_idle_capacity(&idle);
    if (!sample_busy_capacity(cores, &busy))
        return false;
    sample_idle_capacity(&recovered);
    printf("CPU busy %% idle/busy/recovered=%" PRId32 "/%" PRId32 "/%" PRId32
           "; spare centicores=%" PRId32 "/%" PRId32 "/%" PRId32 "\n",
           idle.cpu_busy_pct, busy.cpu_busy_pct, recovered.cpu_busy_pct,
           idle.spare_cores_centi, busy.spare_cores_centi, recovered.spare_cores_centi);
    bool tracks_load = idle.cpu_busy_measured && busy.cpu_busy_measured &&
        recovered.cpu_busy_measured && idle.cpu_busy_pct < busy.cpu_busy_pct &&
        recovered.cpu_busy_pct < busy.cpu_busy_pct &&
        idle.spare_cores_centi > busy.spare_cores_centi &&
        recovered.spare_cores_centi > busy.spare_cores_centi;
    return tracks_load && check_capacity_placement(&idle, fp, true) &&
           check_capacity_placement(&busy, fp, false) &&
           check_capacity_placement(&recovered, fp, true) &&
           check_capacity_refusals(idle, fp);
}

static bool check_live_capacity(const char *fp)
{
    struct os_proc_mem mem;
    if (!os_proc_mem_read(&mem) || mem.sys_avail_bytes <= 0 ||
        mem.sys_total_bytes < mem.sys_avail_bytes || mem.sys_commit_avail_bytes <= 0)
        return false;
    printf("PASS: physical available/total=%" PRId64 "/%" PRId64
           " MiB; commit headroom=%" PRId64 " MiB\n",
           mem.sys_avail_bytes >> 20, mem.sys_total_bytes >> 20,
           mem.sys_commit_avail_bytes >> 20);
    int cores = hw_profile_online_cores();
    if (GetActiveProcessorGroupCount() != 1)
        return true; /* check_host verifies that group-local CPU time is omitted. */
    if (cores <= 0 || cores > 64 || !check_capacity_transition(cores, fp))
        return false;
    puts("PASS: matching live Windows placement and CPU/commit refusals");
    return true;
}

static bool check_budget(struct mesh_status_compute compute, const char *fp)
{
    compute.ai_count = 2;
    memcpy(compute.ai_drivers[0], "opencode", sizeof("opencode"));
    memcpy(compute.ai_drivers[1], "codex", sizeof("codex"));
    bool saw_shed = false;
    for (int pad = 3400; pad < (int)MESH_STATUS_CAPSULE_MAX - 32; pad++) {
        char base[MESH_STATUS_CAPSULE_MAX + 1];
        int n = snprintf(base, sizeof(base), "{\"identity\":\"%*s\"}", pad, "");
        uint8_t capsule[MESH_STATUS_CAPSULE_MAX];
        size_t len;
        if (n <= 0 || (size_t)n >= sizeof(base) ||
            !mesh_status_capsule_with_compute(base, (size_t)n, &compute,
                                             capsule, &len))
            return false;
        if (len == (size_t)n)
            return saw_shed && memcmp(capsule, base, len) == 0;
        struct json_value doc;
        if (!json_read(&doc, (const char *)capsule, len))
            return false;
        const struct json_value *row = json_get(&doc, "compute");
        if (json_get_bool(json_get(row, "ai_truncated")))
            saw_shed = json_size(json_get(row, "ai_drivers")) < 2 &&
                       strcmp(json_get_str(json_get(row, "toolchain_fp")), fp) == 0;
        json_free(&doc);
    }
    return false;
}

static bool check_verified_observation(struct mesh_status_compute *compute,
                                        uint64_t launches_after)
{
    mesh_status_compute_snapshot(compute);
    mesh_status_compute_cache_reset();
    mesh_status_compute_snapshot(compute);
    return mesh_status_compute_refresh_toolchain() &&
           zcl_spawn_launch_count() == launches_after &&
           compute->toolchain_fp_valid && compute->toolchain_verified_c23 &&
           compute->c23_ready && compute->disk_free_mib > 0;
}

static bool check_verified(void)
{
    /* Warm up one native probe before measuring persistent handle growth,
     * then clear its fingerprint so the supervised refresh launches GCC. */
    uint8_t warmup[MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES];
    if (!mesh_distcc_local_toolchain_fp(warmup)) {
        fputs("FAIL: native compiler warm-up failed\n", stderr);
        return false;
    }
    mesh_distcc_test_reset_toolchain_cache();
    uint64_t launches_before = zcl_spawn_launch_count();
    DWORD before, after = 0;
    HANDLE self = GetCurrentProcess();
    if (!GetProcessHandleCount(self, &before))
        return false;
    if (!mesh_status_compute_refresh_toolchain()) {
        fputs("FAIL: supervised native compiler verification failed\n", stderr);
        return false;
    }
    uint64_t launches_after = zcl_spawn_launch_count();
    struct mesh_status_compute compute;
    if (launches_after <= launches_before ||
        !check_verified_observation(&compute, launches_after) ||
        memcmp(warmup, compute.toolchain_fp, sizeof(warmup)) != 0)
        return false;
    char fp[2 * MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES + 1];
    zcl_hex_encode(compute.toolchain_fp, sizeof(compute.toolchain_fp), fp);
    if (!check_verified_capsule(&compute, fp) || !check_malformed_projection() ||
        !check_budget(compute, fp) || !check_live_capacity(fp) ||
        !check_aggregate_ram(compute, fp))
        return false;
    puts("PASS: 1 GiB of Windows commit headroom permits one of two 1 GiB tasks");
    if (!GetProcessHandleCount(self, &after) || after != before) {
        fprintf(stderr, "FAIL: handles %lu -> %lu\n", (unsigned long)before,
                (unsigned long)after);
        return false;
    }
    printf("PASS: verified GCC toolchain_fp=%s c23_ready=true\n", fp);
    printf("PASS: supervised compiler spawns=%" PRIu64
           "; snapshot/cache-miss spawns=0; handle delta=0 after warm-up\n",
           launches_after - launches_before);
    puts("PASS: machines RPC preserved valid fields and dropped malformed fields");
    puts("PASS: capsule shed AI rows before compute and preserved identity bytes");
    return true;
}

static bool run_in_clean_temp(void)
{
    wchar_t base[MAX_PATH], temp[MAX_PATH];
    DWORD n = GetTempPathW(sizeof(base) / sizeof(*base), base);
    if (!n || n >= sizeof(base) / sizeof(*base) ||
        !GetTempFileNameW(base, L"zmc", 0, temp) ||
        !DeleteFileW(temp) || !CreateDirectoryW(temp, NULL))
        return false;
    bool ok = SetEnvironmentVariableW(L"TEMP", temp) &&
              SetEnvironmentVariableW(L"TMP", temp) && check_verified();
    if (!RemoveDirectoryW(temp) || GetFileAttributesW(temp) != INVALID_FILE_ATTRIBUTES)
        return false;
    puts("PASS: temp leftovers=0");
    return ok;
}

int main(void)
{
    char workspace[4096];
    if (!workspace_path(workspace, sizeof(workspace)) || !check_host(workspace) ||
        !run_in_clean_temp()) {
        fputs("FAIL: native Windows mesh compute observations\n", stderr);
        return 1;
    }
    return 0;
}
