/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise the native Windows mesh observation and RPC projection. */

#include "base/hex.h"
#include "config/boot_mesh_status_compute.h"
#include "config/mesh_distcc.h"
#include "json/json.h"
#include "util/hw_profile.h"
#include "util/spawn.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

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
    bool spare_ok = online > 64 ? second.spare_cores_centi == -1 :
        second.spare_cores_centi >= 0 && second.spare_cores_centi <= online * 100;
    if (physical <= 0 || online < physical || first.cpu_cores != online ||
        first.ram_total_mib <= 0 || first.disk_free_mib <= 0 ||
        first.load1_centi != -1 || second.load1_centi != -1 ||
        first.spare_cores_centi != -1 || !spare_ok ||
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
    if (!GetProcessHandleCount(self, &after) || after != before) {
        fprintf(stderr, "FAIL: handles %lu -> %lu\n", (unsigned long)before,
                (unsigned long)after);
        return false;
    }
    char fp[2 * MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES + 1];
    zcl_hex_encode(compute.toolchain_fp, sizeof(compute.toolchain_fp), fp);
    if (!check_verified_capsule(&compute, fp) || !check_malformed_projection() ||
        !check_budget(compute, fp))
        return false;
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
