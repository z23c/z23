/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: contract coverage for fleet.vitals.read
 * (tools/command/native_fleet_vitals_read.c) through the registered
 * dispatch: sane numbers, and nothing written to the measured home. */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "command/native_fleet.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define VR_TEXT_MAX 16384u

static char g_vr_text[VR_TEXT_MAX];

static const char *vr_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static int64_t vr_int(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : INT64_MIN;
}

/* First eight aggregate /proc/stat CPU fields, in fixture order. */
enum vr_cpu_tick {
    VR_CPU_USER, VR_CPU_NICE, VR_CPU_SYSTEM, VR_CPU_IDLE,
    VR_CPU_IOWAIT, VR_CPU_IRQ, VR_CPU_SOFTIRQ, VR_CPU_STEAL,
    VR_CPU_TICK_COUNT,
};

extern int64_t zcl_fleet_vitals_cpu_delta(const uint64_t *before, const uint64_t *after);
extern bool zcl_fleet_vitals_cpu_json(struct json_value *data, int64_t busy_pct, int64_t age_ms);
extern void zcl_fleet_vitals_arch(char *arch, size_t cap);
extern bool zcl_fleet_vitals_arch_clean(const char *text);

static int vr_cpu_delta(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_read: CPU busy percent from tick deltas") {
        const uint64_t before[VR_CPU_TICK_COUNT] = {
            [VR_CPU_USER] = 100,
            [VR_CPU_IDLE] = 300,
            [VR_CPU_IOWAIT] = 50,
        };
        uint64_t after[VR_CPU_TICK_COUNT];
        memcpy(after, before, sizeof after);
        ASSERT(zcl_fleet_vitals_cpu_delta(before, after) == -1);
        after[VR_CPU_IDLE] += 10;
        after[VR_CPU_IOWAIT] += 5;
        after[VR_CPU_STEAL] += 5;
        ASSERT(zcl_fleet_vitals_cpu_delta(before, after) == 0);
        after[VR_CPU_USER] += 12;
        after[VR_CPU_SYSTEM] += 8;
        ASSERT(zcl_fleet_vitals_cpu_delta(before, after) == 50);
        after[VR_CPU_IDLE] = before[VR_CPU_IDLE];
        after[VR_CPU_IOWAIT] = before[VR_CPU_IOWAIT];
        after[VR_CPU_STEAL] = before[VR_CPU_STEAL];
        ASSERT(zcl_fleet_vitals_cpu_delta(before, after) == 100);
        after[VR_CPU_IDLE] += 10;
        ASSERT(zcl_fleet_vitals_cpu_delta(before, after) == 67);

        const uint64_t near_wrap[VR_CPU_TICK_COUNT] = {
            [VR_CPU_USER] = UINT64_MAX,
        };
        const uint64_t wrapped[VR_CPU_TICK_COUNT] = {
            [VR_CPU_USER] = 1, [VR_CPU_IDLE] = 20,
        };
        ASSERT(zcl_fleet_vitals_cpu_delta(near_wrap, wrapped) == -1);

        const uint64_t zero[VR_CPU_TICK_COUNT] = {0};
        const uint64_t overflow[VR_CPU_TICK_COUNT] = {
            [VR_CPU_USER] = UINT64_MAX, [VR_CPU_IDLE] = 1,
        };
        ASSERT(zcl_fleet_vitals_cpu_delta(zero, overflow) == -1);
    } TEST_END
    return failures;
}

static double vr_number(const struct json_value *data, const char *key)
{
    const struct json_value *v = json_get(data, key);
    return v && (v->type == JSON_INT || v->type == JSON_REAL) ? json_get_real(v) : -1.0;
}

static bool vr_null(const struct json_value *data, const char *key)
{
    const struct json_value *v = json_get(data, key);
    return v && v->type == JSON_NULL;
}

static bool vr_cpu_unavailable(const struct json_value *data)
{
    return vr_null(data, "cpu_busy_pct") && vr_null(data, "cpu_idle_pct") &&
           vr_null(data, "sample_age_ms");
}

static bool vr_cpu_live_json(const struct json_value *data)
{
#ifdef __linux__
    double busy = vr_number(data, "cpu_busy_pct");
    double idle = vr_number(data, "cpu_idle_pct");
    double sum = busy + idle;
    return busy >= 0.0 && busy <= 100.0 && idle >= 0.0 && idle <= 100.0 &&
           sum >= 99.9 && sum <= 100.1 && vr_int(data, "sample_age_ms") >= 0;
#else
    return vr_cpu_unavailable(data);
#endif
}

static int vr_cpu_json_fixture(void)
{
    int failures = 0;
    struct json_value emitted = {0}, parsed = {0};
    char text[256];
    TEST_CASE("fleet_vitals_read: zero and unavailable CPU samples serialize distinctly") {
        json_set_object(&emitted);
        ASSERT(zcl_fleet_vitals_cpu_json(&emitted, 0, 0));
        size_t n = json_write(&emitted, text, sizeof text);
        ASSERT(n < sizeof text && json_read(&parsed, text, n));
        ASSERT(vr_number(&parsed, "cpu_busy_pct") == 0.0);
        ASSERT(vr_number(&parsed, "cpu_idle_pct") == 100.0);
        ASSERT(vr_int(&parsed, "sample_age_ms") == 0);

        json_free(&parsed);
        json_set_object(&emitted);
        ASSERT(zcl_fleet_vitals_cpu_json(&emitted, -1, -1));
        n = json_write(&emitted, text, sizeof text);
        ASSERT(n < sizeof text && json_read(&parsed, text, n));
        ASSERT(vr_cpu_unavailable(&parsed));
    } TEST_END
    json_free(&parsed);
    json_free(&emitted);
    return failures;
}

/* One entry per line: name and size. Equal listings mean nothing was written. */
static bool vr_listing(const char *dir, char *out, size_t cap)
{
    DIR *d = opendir(dir);
    size_t len = 0;
    out[0] = '\0';
    if (!d)
        return false;
    for (struct dirent *e = readdir(d); e; e = readdir(d)) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        struct stat st;
        char path[1100];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        if (stat(path, &st) != 0)
            continue;
        int n = snprintf(out + len, cap - len, "%s:%lld;", e->d_name, (long long)st.st_size);
        if (n < 0 || (size_t)n >= cap - len)
            break;
        len += (size_t)n;
    }
    closedir(d);
    return true;
}

static bool vr_touch(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    return fd >= 0 && close(fd) == 0;
}

/* A sibling is outside the measured home; real entries remain observable. */
static int vr_listing_fixture(void)
{
    int failures = 0;
    char parent[512] = {0}, home[640], sibling[640], entry[800];
    char before[2048], after[2048];
    TEST_CASE("fleet_vitals_read: listing excludes navigation entries") {
        ASSERT(test_mkdtemp(parent, sizeof parent, "vitals_listing"));
        snprintf(home, sizeof home, "%s/home", parent);
        snprintf(sibling, sizeof sibling, "%s/sibling", parent);
        ASSERT(mkdir(home, 0700) == 0);
        ASSERT(vr_listing(home, before, sizeof before));
        ASSERT_STR_EQ(before, "");
        ASSERT(vr_touch(sibling));
        ASSERT(vr_listing(home, after, sizeof after));
        ASSERT_STR_EQ(after, before);
        snprintf(entry, sizeof entry, "%s/.visible", home);
        ASSERT(vr_touch(entry));
        ASSERT(vr_listing(home, after, sizeof after));
        ASSERT(strcmp(after, before) != 0);
        ASSERT_STR_EQ(after, ".visible:0;");
    } TEST_END
    if (parent[0]) test_rm_rf(parent);
    return failures;
}

static int vr_read_leaf(void)
{
    int failures = 0;
    char home[512] = {0}, before[2048], after[2048];
    char *prior = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    TEST_CASE("fleet_vitals_read: sane numbers and nothing written") {
        ASSERT(test_mkdtemp(home, sizeof(home), "fleet_vitals_read"));
        char marker[640];
        snprintf(marker, sizeof marker, "%s/keep", home);
        ASSERT(vr_touch(marker));
        ASSERT(setenv("HOME", home, 1) == 0);
        ASSERT(vr_listing(home, before, sizeof before));
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(reg, "fleet.vitals.read", NULL);
        ASSERT(spec != NULL);
        struct zcl_command_context ctx = { .registry = reg,
                                           .granted_capabilities = ~(uint64_t)0,
                                           .authority_ceiling = ZCL_COMMAND_AUTH_OWNER };
        enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
        struct json_value input = {0}, root = {0};
        json_set_object(&input);
        size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input, false,
                                                     "fleet.vitals.read", "full", 0, 0, NULL,
                                                     g_vr_text, sizeof(g_vr_text), &exit_code);
        json_free(&input);
        ASSERT(n > 0 && n < sizeof(g_vr_text) && json_read(&root, g_vr_text, n));
        const struct json_value *ok = json_get(&root, "ok");
        ASSERT(ok && ok->type == JSON_BOOL && json_get_bool(ok));
        const struct json_value *d = json_get(&root, "data");
        ASSERT_STR_EQ(vr_str(d, "schema"), "zcl.fleet_vitals_read.v1");
        ASSERT(strlen(vr_str(d, "host")) <= 64);
        /* arch: the canonical placement string dev.fleet.job's required_arch
         * compares exactly — a clean token under fj_place_arch's 64-byte
         * cap, never fabricated. */
        char want_arch[64];
        const struct json_value *arch = json_get(d, "arch");
        zcl_fleet_vitals_arch(want_arch, sizeof want_arch);
#if !defined(_WIN32)
        ASSERT(want_arch[0]); /* a POSIX box always names its architecture */
#endif
        ASSERT(arch != NULL);
        if (want_arch[0]) {
            ASSERT(arch->type == JSON_STR);
            ASSERT_STR_EQ(json_get_str(arch), want_arch);
            ASSERT(zcl_fleet_vitals_arch_clean(json_get_str(arch)));
            ASSERT(strlen(json_get_str(arch)) < 64);
        } else {
            ASSERT(arch->type == JSON_NULL);
        }
        ASSERT(vr_int(d, "cpus") > 0);
        ASSERT(vr_int(d, "mem_total_mib") > 0);
        ASSERT(vr_int(d, "mem_used_mib") <= vr_int(d, "mem_total_mib"));
        ASSERT(vr_int(d, "disk_total_mib") > 0);
        ASSERT(vr_int(d, "disk_used_mib") <= vr_int(d, "disk_total_mib"));
        ASSERT(vr_int(d, "disk_free_mib") <= vr_int(d, "disk_total_mib"));
        ASSERT(vr_int(d, "load1_centi") >= 0);
        ASSERT(vr_int(d, "load5_centi") >= 0);
        ASSERT(vr_int(d, "load15_centi") >= 0);
        ASSERT(vr_cpu_live_json(d));
        struct zcl_fleet_vitals_now gpu;
        zcl_fleet_vitals_gpu_probe(&gpu, NULL);
        ASSERT_EQ(vr_int(d, "gpu_count"), (int64_t)gpu.gpu_count);
        ASSERT(json_get(d, "gpu_available") &&
               json_get(d, "gpu_available")->type == JSON_BOOL &&
               json_get_bool(json_get(d, "gpu_available")) == gpu.gpu_available);
        ASSERT_STR_EQ(vr_str(d, "gpu_vendor"), gpu.gpu_vendor);
        if (gpu.gpu_vram_mb < 0)
            ASSERT(vr_null(d, "gpu_vram_mb"));
        else
            ASSERT_EQ(vr_int(d, "gpu_vram_mb"), gpu.gpu_vram_mb);
        json_free(&root);
        ASSERT(vr_listing(home, after, sizeof after));
        ASSERT_STR_EQ(after, before);
    } TEST_END
    if (prior) {
        (void)setenv("HOME", prior, 1);
        free(prior);
    }
    if (home[0])
        test_rm_rf(home);
    return failures;
}

#if defined(__linux__)
static bool vr_write_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    size_t n;
    bool ok;
    if (fd < 0)
        return false;
    n = strlen(text);
    ok = write(fd, text, n) == (ssize_t)n;
    return close(fd) == 0 && ok;
}

static bool vr_card_dir(const char *root, const char *name, const char *vendor, const char *vram)
{
    char dev[768], file[800];
    snprintf(dev, sizeof dev, "%s/%s", root, name);
    if (mkdir(dev, 0700) != 0)
        return false;
    snprintf(file, sizeof file, "%s/device", dev);
    if (mkdir(file, 0700) != 0)
        return false;
    snprintf(file, sizeof file, "%s/device/vendor", dev);
    if (!vr_write_text(file, vendor))
        return false;
    if (!vram)
        return true;
    snprintf(file, sizeof file, "%s/device/mem_info_vram_total", dev);
    return vr_write_text(file, vram);
}
#endif

static bool vr_gpu_is(const struct zcl_fleet_vitals_now *now, int count, const char *vendor,
                      int64_t vram)
{
    return now->gpu_count == count && now->gpu_available == (count > 0) &&
           strcmp(now->gpu_vendor, vendor) == 0 && now->gpu_vram_mb == vram;
}

#if defined(__linux__)
static bool vr_amd_pci(const char *root)
{
    char path[768];
    snprintf(path, sizeof path, "%s/pci", root);
    if (mkdir(path, 0700) != 0)
        return false;
    snprintf(path, sizeof path, "%s/pci/dev0", root);
    if (mkdir(path, 0700) != 0)
        return false;
    snprintf(path, sizeof path, "%s/pci/dev0/vendor", root);
    if (!vr_write_text(path, "0x1002\n"))
        return false;
    snprintf(path, sizeof path, "%s/pci/dev0/mem_info_vram_total", root);
    return vr_write_text(path, "17179869184\n");
}

static bool vr_amd_links(const char *root)
{
    char path[768], link[768];
    snprintf(path, sizeof path, "%s/pci/card0", root);
    if (mkdir(path, 0700) != 0)
        return false;
    snprintf(link, sizeof link, "%s/pci/card0/device", root);
    if (symlink("../dev0", link) != 0)
        return false;
    snprintf(link, sizeof link, "%s/card0", root);
    if (symlink("pci/card0", link) != 0)
        return false;
    snprintf(link, sizeof link, "%s/card0-DP-1", root);
    if (symlink("pci/card0", link) != 0)
        return false;
    if (!vr_card_dir(root, "renderD128", "0x10de\n", "17179869184\n"))
        return false;
    if (!vr_card_dir(root, "card9", "0x10de\n", NULL))
        return false;
    snprintf(path, sizeof path, "%s/card9/device/vendor", root);
    if (unlink(path) != 0)
        return false;
    return symlink("../../pci/dev0/vendor", path) == 0;
}
#endif

static int vr_gpu_probe(void)
{
    int failures = 0;
    char base[512] = {0}, path[640];
    struct zcl_fleet_vitals_now now;
    TEST_CASE("fleet_vitals_read: synthetic DRM sysfs GPU probe") {
        ASSERT(test_mkdtemp(base, sizeof base, "vitals_gpu"));
        snprintf(path, sizeof path, "%s/empty", base);
        ASSERT(mkdir(path, 0700) == 0);
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 0, "none", -1));
        snprintf(path, sizeof path, "%s/missing", base);
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 0, "none", -1));
        zcl_fleet_vitals_gpu_probe(&now, "relative");
        ASSERT(vr_gpu_is(&now, 0, "none", -1));

#if defined(__linux__)
        snprintf(path, sizeof path, "%s/amd", base);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(vr_amd_pci(path));
        ASSERT(vr_amd_links(path));
        {
            char vendor[700], buf[8];
            int fd;
            snprintf(vendor, sizeof vendor, "%s/card9/device/vendor", path);
            fd = open(vendor, O_RDONLY | O_CLOEXEC);
            ASSERT(fd >= 0);
            ASSERT(read(fd, buf, 6) == 6);
            ASSERT(memcmp(buf, "0x1002", 6) == 0);
            ASSERT(close(fd) == 0);
        }
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 1, "amd", 16384));

        snprintf(path, sizeof path, "%s/nvidia", base);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(vr_card_dir(path, "card0", "0x10de\n", NULL));
        {
            char link[700];
            snprintf(link, sizeof link, "%s/card0-DP-1", path);
            ASSERT(symlink("card0", link) == 0);
            snprintf(link, sizeof link, "%s/card1", path);
            ASSERT(mkdir(link, 0700) == 0);
        }
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 1, "nvidia", -1));

        snprintf(path, sizeof path, "%s/multi", base);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(vr_card_dir(path, "card0", "0x10de\n", "8589934592\n"));
        ASSERT(vr_card_dir(path, "card1", "0x10de\n", "8589934592\n"));
        ASSERT(vr_card_dir(path, "card2-HDMI-A-1", "0x1002\n", "17179869184\n"));
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 2, "nvidia", 16384));

        snprintf(path, sizeof path, "%s/mixed", base);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(vr_card_dir(path, "card1", "0x8086\n", "1048576\n"));
        ASSERT(vr_card_dir(path, "card0", "0x10de\n", "1048576\n"));
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 2, "mixed", 2));

        snprintf(path, sizeof path, "%s/other", base);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(vr_card_dir(path, "card0", "0x1a03\n", NULL));
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(vr_gpu_is(&now, 1, "other", -1));
#else
        zcl_fleet_vitals_gpu_probe(&now, path);
        ASSERT(now.gpu_count == 0);
        ASSERT(!now.gpu_available);
        ASSERT_STR_EQ(now.gpu_vendor, "none");
        ASSERT(now.gpu_vram_mb == -1);
#endif
    } TEST_END
    if (base[0])
        test_rm_rf(base);
    return failures;
}

int test_fleet_vitals_read(void);
int test_fleet_vitals_read(void)
{
    int failures = vr_cpu_delta();
    failures += vr_cpu_json_fixture();
    failures += vr_listing_fixture();
    failures += vr_read_leaf();
    failures += vr_gpu_probe();
    if (failures == 0)
        printf("test_fleet_vitals_read: all passed\n");
    else
        printf("test_fleet_vitals_read: %d FAILED\n", failures);
    return failures;
}
