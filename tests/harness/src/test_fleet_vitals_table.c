/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: contract coverage for fleet.vitals.table
 * (tools/command/native_fleet_vitals_table.c) through the registered
 * dispatch: a table of one local row and
 * fake-ssh remotes (one answers, one hangs past its deadline and is cut with
 * the DEADLINE outcome), and every malformed input refused before any ssh
 * is spawned. The fake ssh is a script in a private PATH directory, so no
 * network is touched. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_fleet.h"
#include "command/native_pair_common.h"
#include "base/hex.h"
#include "config/command_catalog.h"
#include "crypto/sha3.h"
#include "fleet_enrol.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "services/device_identity.h"
#include "util/util.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int read_entire_file(const char *path, char **out_buf);

/* The canonical arch helpers the vitals leaves share, implemented in
 * tools/command/native_fleet_vitals_read.c. */
extern void zcl_fleet_vitals_arch(char *out, size_t cap);
extern bool zcl_fleet_vitals_arch_clean(const char *text);

/* Pure-data seams for the cluster GPU summary, defined in
 * tools/command/native_fleet_vitals_table.c only under ZCL_TESTING. */
extern void zcl_test_fleet_vitals_gpu_summary(const bool *reachable, const bool *gpu_available,
                                              const int *gpu_count, const int64_t *gpu_vram_mb,
                                              size_t count, int64_t *machines_out,
                                              int64_t *gpus_out, int64_t *max_vram_out);
extern int64_t zcl_test_fleet_vitals_gpu_sat_add(int64_t acc, int64_t add);

#define VT_TEXT_MAX 131072u

struct vt_reply {
    struct json_value root;
    bool parsed;
};

static char g_vt_text[VT_TEXT_MAX];

static bool vt_call(const char *path, struct json_value *input, struct vt_reply *r)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    struct zcl_command_context ctx = { .registry = reg,
                                       .granted_capabilities = ~(uint64_t)0,
                                       .authority_ceiling = ZCL_COMMAND_AUTH_OWNER };
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
    json_init(&r->root);
    r->parsed = false;
    if (!spec)
        return false;
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, input, false, path,
                                                 "full", 0, 0, NULL, g_vt_text,
                                                 sizeof(g_vt_text), &exit_code);
    r->parsed = n > 0 && n < sizeof(g_vt_text) && json_read(&r->root, g_vt_text, n);
    return r->parsed;
}

static const struct json_value *vt_data(const struct vt_reply *r)
{
    return json_get(&r->root, "data");
}

static bool vt_ok(const struct vt_reply *r)
{
    const struct json_value *ok = json_get(&r->root, "ok");
    return ok && ok->type == JSON_BOOL && json_get_bool(ok);
}

static const char *vt_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static int64_t vt_int(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : INT64_MIN;
}

static const char *vt_error(const struct vt_reply *r)
{
    return vt_str(json_get(&r->root, "error"), "code");
}

static bool vt_write(const char *path, const char *text, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t length = strlen(text);
    bool ok = write(fd, text, length) == (ssize_t)length;
#if defined(_WIN32)
    return close(fd) == 0 && ok && chmod(path, mode) == 0;
#else
    ok = ok && fchmod(fd, mode) == 0;
    return close(fd) == 0 && ok;
#endif
}

static struct json_value vt_local(const char *label)
{
    struct json_value m = {0};
    json_set_object(&m);
    (void)json_push_kv_str(&m, "label", label);
    (void)json_push_kv_bool(&m, "local", true);
    return m;
}

static struct json_value vt_remote(const char *label, const char *route, const char *slot,
                                   const char *alias)
{
    struct json_value m = {0};
    json_set_object(&m);
    (void)json_push_kv_str(&m, "label", label);
    (void)json_push_kv_str(&m, "route_file", route);
    (void)json_push_kv_str(&m, "slot", slot);
    (void)json_push_kv_str(&m, "host_alias", alias);
    return m;
}

static void vt_add(struct json_value *list, struct json_value *m)
{
    (void)json_push_back(list, m);
    json_free(m);
}

/* machines list, deadline 1000; consumes nothing, the caller frees both. */
static void vt_input(struct json_value *input, struct json_value *list)
{
    json_set_object(input);
    json_set_array(list);
}

static const char k_fake_ssh[] =
    "#!/bin/sh\n"
    "printf '%s\\n' \"$@\" > \"$FAKE_DIR/spawned\"\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "printf '%s\\n' \"$@\" > \"$FAKE_DIR/argv-$1\"\n"
    "case \"$1\" in\n"
    "  quick) printf 'banner\\n{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"quick\",\"cpus\":4,"
    "\"load1_centi\":125,\"load5_centi\":100,\"load15_centi\":90,"
    "\"mem_total_mib\":8192,\"mem_avail_mib\":4096,\"mem_used_mib\":4096,"
    "\"disk_total_mib\":102400,\"disk_used_mib\":51200,\"disk_free_mib\":51200,"
    "\"uptime_s\":3600}}\\n'; exit 0;;\n"
    "  hang) exec sleep 30;;\n"
    "  oldslot) printf '{\"schema\":\"zcl.result.v1\",\"ok\":false,\"error\":{\"code\":\"UNKNOWN_COMMAND\"}}\\n'; exit 2;;\n"
    "  oldread) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"oldpeer\",\"cpus\":2,"
    "\"load1_centi\":10}}\\n'; exit 0;;\n"
    "  gpu) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"gpu\",\"cpus\":8,"
    "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
    "\"gpu_vram_mb\":8192}}\\n'; exit 0;;\n"
    "  gpuok0) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"gpuok0\","
    "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\"}}\\n'; exit 0;;\n"
    "  gpupart) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"gpupart\",\"cpus\":4,"
    "\"gpu_count\":2,\"gpu_available\":true,\"gpu_vendor\":\"amd\"}}\\n'; exit 0;;\n"
    "  badavail) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badavail\","
    "\"gpu_available\":true}}\\n'; exit 0;;\n"
    "  badvendor) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badvendor\","
    "\"gpu_vendor\":\"nvidia\"}}\\n'; exit 0;;\n"
    "  badvram) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badvram\","
    "\"gpu_vram_mb\":0}}\\n'; exit 0;;\n"
    "  badcount) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badcount\","
    "\"gpu_count\":4,\"gpu_available\":false,\"gpu_vendor\":\"intel\"}}\\n'; exit 0;;\n"
    "  badnone) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badnone\","
    "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"none\","
    "\"gpu_vram_mb\":512}}\\n'; exit 0;;\n"
    "  badlone) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badlone\","
    "\"gpu_count\":1}}\\n'; exit 0;;\n"
    "esac\n"
    "exit 3\n";

struct vt_fixture {
    char dir[512], bin[600], route[640], marker[640];
    char *prior_path;
};

static bool vt_fixture_open(struct vt_fixture *f, const char *prefix)
{
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->dir, sizeof f->dir, prefix))
        return false;
    char ssh[700];
    snprintf(f->bin, sizeof f->bin, "%s/bin", f->dir);
    snprintf(f->route, sizeof f->route, "%s/client.json", f->dir);
    snprintf(f->marker, sizeof f->marker, "%s/spawned", f->dir);
    snprintf(ssh, sizeof ssh, "%s/ssh", f->bin);
    char path[1400];
    snprintf(path, sizeof path, "%s:/usr/bin:/bin", f->bin);
    f->prior_path = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
    return mkdir(f->bin, 0700) == 0 && vt_write(ssh, k_fake_ssh, 0700) &&
           vt_write(f->route, "{}", 0600) && setenv("FAKE_DIR", f->dir, 1) == 0 &&
           setenv("PATH", path, 1) == 0;
}

static void vt_fixture_close(struct vt_fixture *f)
{
    if (f->prior_path) {
        (void)setenv("PATH", f->prior_path, 1);
        free(f->prior_path);
    }
    (void)unsetenv("FAKE_DIR");
    if (f->dir[0])
        test_rm_rf(f->dir);
}

static bool vt_is_null(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_NULL;
}

static bool vt_is_bool(const struct json_value *obj, const char *key, bool want)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v) == want;
}

static int vt_gpu_rows(void)
{
    int failures = 0;
    struct vt_fixture f;
    struct zcl_fleet_vitals_now live;
    bool open = vt_fixture_open(&f, "fleet_vitals_gpu");
    zcl_fleet_vitals_gpu_probe(&live, NULL);
    TEST_CASE("fleet_vitals_table: local GPU fields and an older remote reading") {
        struct json_value input = {0}, list = {0}, m;
        struct vt_reply r;
        const struct json_value *rows, *local, *old, *gpu;
        ASSERT(open);
        vt_input(&input, &list);
        m = vt_local("here");
        vt_add(&list, &m);
        m = vt_remote("old-box", f.route, "/opt/z23/bin/z23", "oldread");
        vt_add(&list, &m);
        m = vt_remote("gpu-box", f.route, "/opt/z23/bin/z23", "gpu");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && rows->type == JSON_ARR && json_size(rows) == 3);
        local = json_at(rows, 0);
        old = json_at(rows, 1);
        gpu = json_at(rows, 2);
        ASSERT(json_get_bool(json_get(local, "reachable")));
        ASSERT_EQ(vt_int(local, "gpu_count"), (int64_t)live.gpu_count);
        ASSERT(vt_is_bool(local, "gpu_available", live.gpu_available));
        ASSERT_STR_EQ(vt_str(local, "gpu_vendor"), live.gpu_vendor);
        if (live.gpu_vram_mb < 0)
            ASSERT(vt_is_null(local, "gpu_vram_mb"));
        else
            ASSERT_EQ(vt_int(local, "gpu_vram_mb"), live.gpu_vram_mb);
        ASSERT(json_get_bool(json_get(old, "reachable")));
        ASSERT_EQ(vt_int(old, "cpus"), 2);
        ASSERT_EQ(vt_int(old, "gpu_count"), 0);
        ASSERT(vt_is_bool(old, "gpu_available", false));
        ASSERT_STR_EQ(vt_str(old, "gpu_vendor"), "none");
        ASSERT(vt_is_null(old, "gpu_vram_mb"));
        ASSERT(json_get_bool(json_get(gpu, "reachable")));
        ASSERT_EQ(vt_int(gpu, "gpu_count"), 1);
        ASSERT(vt_is_bool(gpu, "gpu_available", true));
        ASSERT_STR_EQ(vt_str(gpu, "gpu_vendor"), "nvidia");
        ASSERT_EQ(vt_int(gpu, "gpu_vram_mb"), 8192);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* Older peers omit every GPU key. A present key must agree with the rest:
 * count 0 is unavailable, vendor none and unknown VRAM; a positive count is
 * available and names a vendor other than none. */
static int vt_gpu_contradict(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_badgpu");
    TEST_CASE("fleet_vitals_table: contradictory remote GPU fields are refused") {
        struct json_value input = {0}, list = {0}, m;
        struct vt_reply r;
        const struct json_value *rows, *row;
        static const char *const bad[] = {
            "bad-avail", "bad-vendor", "bad-vram", "bad-count", "bad-none", "bad-lone",
        };
        static const char *const bad_alias[] = {
            "badavail", "badvendor", "badvram", "badcount", "badnone", "badlone",
        };
        size_t i;
        ASSERT(open);
        vt_input(&input, &list);
        m = vt_remote("old-peer", f.route, "/opt/z23/bin/z23", "oldread");
        vt_add(&list, &m);
        m = vt_remote("ok-zero", f.route, "/opt/z23/bin/z23", "gpuok0");
        vt_add(&list, &m);
        m = vt_remote("ok-part", f.route, "/opt/z23/bin/z23", "gpupart");
        vt_add(&list, &m);
        for (i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
            m = vt_remote(bad[i], f.route, "/opt/z23/bin/z23", bad_alias[i]);
            vt_add(&list, &m);
        }
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && rows->type == JSON_ARR && json_size(rows) == 9);

        row = json_at(rows, 0);
        ASSERT_STR_EQ(vt_str(row, "label"), "old-peer");
        ASSERT(json_get_bool(json_get(row, "reachable")));
        ASSERT_EQ(vt_int(row, "cpus"), 2);
        ASSERT_EQ(vt_int(row, "gpu_count"), 0);
        ASSERT(vt_is_bool(row, "gpu_available", false));
        ASSERT_STR_EQ(vt_str(row, "gpu_vendor"), "none");
        ASSERT(vt_is_null(row, "gpu_vram_mb"));

        row = json_at(rows, 1);
        ASSERT_STR_EQ(vt_str(row, "label"), "ok-zero");
        ASSERT(json_get_bool(json_get(row, "reachable")));
        ASSERT_EQ(vt_int(row, "gpu_count"), 0);
        ASSERT(vt_is_bool(row, "gpu_available", false));
        ASSERT_STR_EQ(vt_str(row, "gpu_vendor"), "none");
        ASSERT(vt_is_null(row, "gpu_vram_mb"));

        row = json_at(rows, 2);
        ASSERT_STR_EQ(vt_str(row, "label"), "ok-part");
        ASSERT(json_get_bool(json_get(row, "reachable")));
        ASSERT_EQ(vt_int(row, "gpu_count"), 2);
        ASSERT(vt_is_bool(row, "gpu_available", true));
        ASSERT_STR_EQ(vt_str(row, "gpu_vendor"), "amd");
        ASSERT(vt_is_null(row, "gpu_vram_mb"));

        for (i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
            row = json_at(rows, i + 3);
            ASSERT_STR_EQ(vt_str(row, "label"), bad[i]);
            ASSERT(!json_get_bool(json_get(row, "reachable")));
            ASSERT_STR_EQ(vt_str(row, "error"), "BAD_REPLY");
            ASSERT_EQ(vt_int(row, "gpu_count"), 0);
            ASSERT(vt_is_bool(row, "gpu_available", false));
            ASSERT_STR_EQ(vt_str(row, "gpu_vendor"), "none");
            ASSERT(vt_is_null(row, "gpu_vram_mb"));
        }
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* fake-ssh replies for the arch column: a peer that reports one, an older
 * peer that omits it, one that reports JSON null, and malformed values
 * the strict token gate fleet.vitals rejects: wrong type, dirty charset
 * (dev.fleet.job's fj_place_arch takes that verbatim — its check never
 * refuses a space or non-token byte), and the 64-byte length the
 * placement itself refuses wholesale. longarch is exactly 63 bytes, the
 * longest string the placement accepts. */
static const char k_fake_ssh_arch[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  armpeer) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"armpeer\",\"cpus\":8,"
    "\"arch\":\"aarch64\"}}\\n'; exit 0;;\n"
    "  oldpeer) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"oldpeer\",\"cpus\":4}}\\n'; exit 0;;\n"
    "  nulled) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"nulled\",\"cpus\":4,"
    "\"arch\":null}}\\n'; exit 0;;\n"
    "  badtype) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badtype\","
    "\"arch\":8}}\\n'; exit 0;;\n"
    "  badchar) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badchar\","
    "\"arch\":\"x86 64\"}}\\n'; exit 0;;\n"
    "  badlen) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"badlen\","
    "\"arch\":\"aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa"
    "aaaaaaaaa" "aaaaaaaaa" "a" "\"}}\\n'; exit 0;;\n"
    "  longarch) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"longarch\","
    "\"arch\":\"aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa" "aaaaaaaaa"
    "aaaaaaaaa" "aaaaaaaaa" "\"}}\\n'; exit 0;;\n"
    "  hang) exec sleep 30;;\n"
    "esac\n"
    "exit 3\n";

static int vt_arch_rows(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_arch");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: a peer's arch propagates and a missing one stays null") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_arch, 0700));
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        m = vt_local("here");
        vt_add(&list, &m);
        m = vt_remote("arm-box", f.route, "/opt/z23/bin/z23", "armpeer");
        vt_add(&list, &m);
        m = vt_remote("old-box", f.route, "/opt/z23/bin/z23", "oldpeer");
        vt_add(&list, &m);
        m = vt_remote("nulled-box", f.route, "/opt/z23/bin/z23", "nulled");
        vt_add(&list, &m);
        m = vt_remote("hang-box", f.route, "/opt/z23/bin/z23", "hang");
        vt_add(&list, &m);
        json_set_object(&m);
        (void)json_push_kv_str(&m, "label", "r3");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && rows->type == JSON_ARR && json_size(rows) == 6);
        const struct json_value *here = json_at(rows, 0), *arm = json_at(rows, 1),
                                 *old = json_at(rows, 2), *nulled = json_at(rows, 3),
                                 *hang = json_at(rows, 4), *noroute = json_at(rows, 5);
        /* local row: the same canonical string the read leaf reports */
        char want[64];
        zcl_fleet_vitals_arch(want, sizeof want);
#if !defined(_WIN32)
        ASSERT(want[0]); /* a POSIX box always names its architecture */
#endif
        if (want[0]) {
            ASSERT_STR_EQ(vt_str(here, "arch"), want);
            ASSERT(zcl_fleet_vitals_arch_clean(vt_str(here, "arch")));
            ASSERT(strlen(vt_str(here, "arch")) < 64);
        } else {
            ASSERT(vt_is_null(here, "arch"));
        }
        /* a live remote reading carries its own spelling, unfolded */
        ASSERT(json_get_bool(json_get(arm, "reachable")));
        ASSERT_STR_EQ(vt_str(arm, "arch"), "aarch64");
        /* an older slot omits the field; an explicit null is the same fact */
        ASSERT(json_get_bool(json_get(old, "reachable")));
        ASSERT(vt_is_null(old, "arch"));
        ASSERT(json_get_bool(json_get(nulled, "reachable")));
        ASSERT(vt_is_null(nulled, "arch"));
        /* no remote reading arrived for the unreachable and no-route rows:
         * null, never a fabricated arch */
        ASSERT(!json_get_bool(json_get(hang, "reachable")));
        ASSERT_STR_EQ(vt_str(hang, "error"), "DEADLINE");
        ASSERT(vt_is_null(hang, "arch"));
        ASSERT_STR_EQ(vt_str(noroute, "source"), "no_route");
        ASSERT(!json_get_bool(json_get(noroute, "reachable")));
        ASSERT(vt_is_null(noroute, "arch"));
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* A present arch outside the strict token gate fleet.vitals keeps is a
 * bad reply — the gate also rejects values dev.fleet.job's fj_place_arch
 * would take verbatim, since the placement's own check never refuses a
 * space or non-token byte — so no row ever carries a placement fact
 * dev.fleet.job would reject wholesale. */
static int vt_arch_bad(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_badarch");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: a malformed remote arch is a bad reply, not a wrong fact") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_arch, 0700));
        static const char *const bad[] = {
            "bad-type", "bad-char", "bad-len",
        };
        static const char *const bad_alias[] = {
            "badtype", "badchar", "badlen",
        };
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
            m = vt_remote(bad[i], f.route, "/opt/z23/bin/z23", bad_alias[i]);
            vt_add(&list, &m);
        }
        m = vt_remote("long-box", f.route, "/opt/z23/bin/z23", "longarch");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && json_size(rows) == 4);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
            const struct json_value *row = json_at(rows, i);
            ASSERT_STR_EQ(vt_str(row, "label"), bad[i]);
            ASSERT(!json_get_bool(json_get(row, "reachable")));
            ASSERT_STR_EQ(vt_str(row, "error"), "BAD_REPLY");
            ASSERT(vt_is_null(row, "arch"));
        }
        /* 63 bytes is the longest clean arch the placement accepts */
        const struct json_value *longarch = json_at(rows, 3);
        ASSERT(json_get_bool(json_get(longarch, "reachable")));
        ASSERT(strlen(vt_str(longarch, "arch")) == 63);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* One direct dev.fleet.job place call, the same seam test_dev_job.c uses:
 * the real local row is ranked against its own reported arch. */
struct vt_place_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void vt_place_call_begin(struct vt_place_call *c, struct json_value *candidates,
                                const char *required_arch)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof c->request);
    c->request.input = &c->input;
    (void)json_push_kv_str(&c->input, "operation", "place");
    (void)json_push_kv(&c->input, "candidates", candidates);
    if (required_arch)
        (void)json_push_kv_str(&c->input, "required_arch", required_arch);
    zcl_command_reply_init(&c->reply, "zcl.dev_job.v1");
}

static void vt_place_call_end(struct vt_place_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static int vt_arch_place_parity(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: the local row's arch is accepted and compared by dev.fleet.job") {
        struct json_value input = {0};
        struct vt_reply r;
        json_set_object(&input);
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        ASSERT(vt_ok(&r));
        const struct json_value *rows = json_get(vt_data(&r), "rows");
        const struct json_value *row = rows && json_size(rows) == 1 ? json_at(rows, 0) : NULL;
        ASSERT(row && json_get_bool(json_get(row, "reachable")));
        const struct json_value *arch_field = json_get(row, "arch");
        ASSERT(arch_field && (arch_field->type == JSON_STR || arch_field->type == JSON_NULL));
#if !defined(_WIN32)
        /* the row dev.fleet.job receives carries a real arch, and place
         * filters it exactly: matching keeps the row off the arch exclusion,
         * a different required_arch excludes it as arch_mismatch. */
        const char *arch = vt_str(row, "arch");
        char want[64];
        zcl_fleet_vitals_arch(want, sizeof want);
        ASSERT(want[0]);
        ASSERT_STR_EQ(arch, want);
        ASSERT(zcl_fleet_vitals_arch_clean(arch));
        ASSERT(strlen(arch) < 64);
        struct json_value candidates = {0};
        json_set_array(&candidates);
        ASSERT(json_push_back(&candidates, row));
        struct vt_place_call a;
        vt_place_call_begin(&a, &candidates, arch);
        zcl_native_handle_dev_fleet_job(&a.request, &a.reply);
        ASSERT(a.reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *rank = json_at(json_get(&a.reply.data, "ranking"), 0);
        ASSERT(rank);
        ASSERT_STR_EQ(vt_str(rank, "peer"), vt_str(row, "label"));
        ASSERT(strcmp(vt_str(rank, "exclude_reason"), "arch_mismatch") != 0);
        vt_place_call_end(&a);
        struct vt_place_call b;
        vt_place_call_begin(&b, &candidates, "some-other-arch");
        zcl_native_handle_dev_fleet_job(&b.request, &b.reply);
        ASSERT(b.reply.status == ZCL_COMMAND_STATUS_PASSED);
        rank = json_at(json_get(&b.reply.data, "ranking"), 0);
        ASSERT(rank);
        ASSERT_STR_EQ(vt_str(rank, "exclude_reason"), "arch_mismatch");
        vt_place_call_end(&b);
        json_free(&candidates);
#endif
        json_free(&r.root);
    } TEST_END
    return failures;
}

static int vt_table_mixed(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_table");
    TEST_CASE("fleet_vitals_table: local + answering + hanging remote gives 2 reachable and a DEADLINE row") {
        ASSERT(open);
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        m = vt_local("here");
        vt_add(&list, &m);
        m = vt_remote("quick-box", f.route, "/opt/z23/bin/z23", "quick");
        vt_add(&list, &m);
        m = vt_remote("hang-box", f.route, "/opt/z23/bin/z23", "hang");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r);
        const struct json_value *rows = json_get(d, "rows");
        ASSERT(rows && rows->type == JSON_ARR && json_size(rows) == 3);
        const struct json_value *a = json_at(rows, 0), *b = json_at(rows, 1), *c = json_at(rows, 2);
        ASSERT_STR_EQ(vt_str(a, "label"), "here");
        ASSERT(json_get_bool(json_get(a, "reachable")));
        ASSERT(vt_int(a, "mem_total_mib") > 0);
        ASSERT(json_get_bool(json_get(b, "reachable")));
        ASSERT_EQ(vt_int(b, "cpus"), 4);
        ASSERT_EQ(vt_int(b, "mem_used_mib"), 4096);
        ASSERT(!json_get_bool(json_get(c, "reachable")));
        ASSERT_STR_EQ(vt_str(c, "error"), "DEADLINE");
        const char *screen = vt_str(d, "screen");
        ASSERT(strstr(screen, "quick-box") != NULL);
        ASSERT(strstr(screen, "unreachable: DEADLINE") != NULL);
        ASSERT(strstr(screen, "\xE2\x96\x88") != NULL);
        ASSERT(strstr(screen, "\xE2\x96\x91") != NULL);
        ASSERT(strstr(screen, "\xE2\x94\x8C") != NULL);
        json_free(&r.root);
        /* the fixed argv reached ssh, ending in the fixed remote command */
        char argv_path[700], *text = NULL;
        snprintf(argv_path, sizeof argv_path, "%s/argv-quick", f.dir);
        ASSERT(read_entire_file(argv_path, &text) == 0);
        ASSERT(strcmp(text, "quick\n/opt/z23/bin/z23\nfleet\nvitals\nread\n--json\n") == 0);
        free(text);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_refusals(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_refuse");
    TEST_CASE("fleet_vitals_table: bad label, alias, route, slot, count and deadline refuse before any spawn") {
        ASSERT(open);
        struct {
            const char *label, *route, *slot, *alias;
            const char *want;
        } cases[] = {
            {"Bad", NULL, "/opt/z23/z23", "quick", "TABLE_LABEL_REFUSED"},
            {"has space", NULL, "/opt/z23/z23", "quick", "TABLE_LABEL_REFUSED"},
            {"seventeen-chars-xx", NULL, "/opt/z23/z23", "quick", "TABLE_LABEL_REFUSED"},
            {"ok", NULL, "/opt/z23/z23", "a b", "TABLE_ALIAS_REFUSED"},
            {"ok", NULL, "/opt/z23/z23", "-oProxyCommand=x", "TABLE_ALIAS_REFUSED"},
            {"ok", NULL, "/opt/z23/z23", "a;b", "TABLE_ALIAS_REFUSED"},
            {"ok", "relative.json", "/opt/z23/z23", "quick", "TABLE_ROUTE_REFUSED"},
            {"ok", "/nonexistent/route.json", "/opt/z23/z23", "quick", "TABLE_ROUTE_REFUSED"},
            {"ok", NULL, "z23", "quick", "TABLE_SLOT_REFUSED"},
            {"ok", NULL, "/opt/z 23/z23", "quick", "TABLE_SLOT_REFUSED"},
            {"ok", NULL, "/opt/../z23", "quick", "TABLE_SLOT_REFUSED"},
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
            struct json_value input = {0}, list = {0}, m;
            vt_input(&input, &list);
            m = vt_remote(cases[i].label, cases[i].route ? cases[i].route : f.route,
                          cases[i].slot, cases[i].alias);
            vt_add(&list, &m);
            (void)json_push_kv(&input, "machines", &list);
            struct vt_reply r;
            ASSERT(vt_call("fleet.vitals.table", &input, &r));
            json_free(&input);
            json_free(&list);
            ASSERT(!vt_ok(&r));
            ASSERT_STR_EQ(vt_error(&r), cases[i].want);
            json_free(&r.root);
        }
        /* 17 machines, a duplicate label and a short deadline */
        for (int variant = 0; variant < 3; ++variant) {
            struct json_value input = {0}, list = {0}, m;
            vt_input(&input, &list);
            int n = variant == 0 ? 17 : 2;
            for (int i = 0; i < n; ++i) {
                char label[16];
                snprintf(label, sizeof label, variant == 1 ? "dup" : "m%d", i);
                m = vt_remote(label, f.route, "/opt/z23/z23", "quick");
                vt_add(&list, &m);
            }
            (void)json_push_kv(&input, "machines", &list);
            if (variant == 2)
                (void)json_push_kv_int(&input, "deadline_ms", 999);
            struct vt_reply r;
            ASSERT(vt_call("fleet.vitals.table", &input, &r));
            json_free(&input);
            json_free(&list);
            ASSERT(!vt_ok(&r));
            ASSERT_STR_EQ(vt_error(&r), variant == 0   ? "TABLE_TOO_MANY_MACHINES"
                                        : variant == 1 ? "TABLE_LABEL_REFUSED"
                                                       : "TABLE_DEADLINE_REFUSED");
            json_free(&r.root);
        }
        struct stat st;
        ASSERT(lstat(f.marker, &st) != 0); /* no ssh was ever spawned */
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_no_route(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_noroute");
    TEST_CASE("fleet_vitals_table: a machine without a route is shown as no_route, not an error, and never probed") {
        ASSERT(open);
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        m = vt_local("here");
        vt_add(&list, &m);
        json_set_object(&m);
        (void)json_push_kv_str(&m, "label", "r3");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && json_size(rows) == 2);
        ASSERT_STR_EQ(vt_str(json_at(rows, 0), "source"), "local");
        ASSERT_STR_EQ(vt_str(json_at(rows, 1), "source"), "no_route");
        ASSERT(!json_get_bool(json_get(json_at(rows, 1), "reachable")));
        const char *screen = vt_str(vt_data(&r), "screen");
        ASSERT(strstr(screen, "no tunnel route") != NULL);
        ASSERT(strstr(screen, "1/2 machines reachable") != NULL);
        json_free(&r.root);
        struct stat st;
        ASSERT(lstat(f.marker, &st) != 0);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_leaf_missing(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_oldslot");
    TEST_CASE("fleet_vitals_table: a slot that predates fleet vitals read is REMOTE_LEAF_MISSING") {
        ASSERT(open);
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        m = vt_remote("old", f.route, "/opt/z23/bin/z23", "oldslot");
        vt_add(&list, &m);
        (void)json_push_kv(&input, "machines", &list);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *row = json_at(json_get(vt_data(&r), "rows"), 0);
        ASSERT_STR_EQ(vt_str(row, "source"), "live");
        ASSERT(!json_get_bool(json_get(row, "reachable")));
        ASSERT_STR_EQ(vt_str(row, "error"), "REMOTE_LEAF_MISSING");
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* fake-ssh replies that differ only in load, queue and a missing queue field */
static const char k_fake_ssh_rank[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  idle) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"idle\",\"cpus\":32,"
    "\"load1_centi\":300,\"mem_total_mib\":8192,\"mem_used_mib\":4096,"
    "\"disk_total_mib\":102400,\"disk_used_mib\":51200,\"jobs_running\":1,"
    "\"jobs_queued\":0}}\n'; exit 0;;\n"
    "  busy) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"busy\",\"cpus\":32,"
    "\"load1_centi\":7500,\"mem_total_mib\":8192,\"mem_used_mib\":4096,"
    "\"disk_total_mib\":102400,\"disk_used_mib\":51200,\"jobs_running\":4,"
    "\"jobs_queued\":6}}\n'; exit 0;;\n"
    "  oldq) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"oldq\",\"cpus\":24,"
    "\"load1_centi\":1200}}\n'; exit 0;;\n"
    "esac\n"
    "exit 3\n";

static int vt_spare_rank(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_rank");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: machines rank by spare cores, unreachable last, every row age 0") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_rank, 0700));
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        const char *names[] = {"busy", "idle", "oldq", "gone"};
        for (size_t i = 0; i < 4; ++i) {
            m = vt_remote(names[i], f.route, "/opt/z23/bin/z23", i == 3 ? "nosuch" : names[i]);
            vt_add(&list, &m);
        }
        (void)json_push_kv(&input, "machines", &list);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        ASSERT(rows && json_size(rows) == 4);
        /* rows keep input order; spare_rank carries the ordering */
        const struct json_value *busy = json_at(rows, 0), *idle = json_at(rows, 1),
                                *oldq = json_at(rows, 2), *gone = json_at(rows, 3);
        ASSERT_EQ(vt_int(idle, "spare_cores_centi"), 2900);
        ASSERT_EQ(vt_int(oldq, "spare_cores_centi"), 2400 - 1200);
        ASSERT_EQ(vt_int(busy, "spare_cores_centi"), 3200 - 7500); /* over-committed: negative */
        ASSERT_EQ(vt_int(idle, "spare_rank"), 1);
        ASSERT_EQ(vt_int(oldq, "spare_rank"), 2);
        ASSERT_EQ(vt_int(busy, "spare_rank"), 3);
        ASSERT_EQ(vt_int(idle, "load1_per_core_centi"), 9);
        ASSERT_EQ(vt_int(idle, "age_s"), 0);
        ASSERT_EQ(vt_int(busy, "jobs_queued"), 6);
        ASSERT(json_get(oldq, "jobs_queued") && json_get(oldq, "jobs_queued")->type == JSON_NULL);
        ASSERT(!json_get_bool(json_get(gone, "reachable")));
        ASSERT(json_get(gone, "spare_rank") == NULL);
        ASSERT_STR_EQ(vt_str(d, "best"), "idle");
        ASSERT(strstr(vt_str(d, "advice"), "idle") != NULL);
        ASSERT(strstr(vt_str(d, "age_note"), "measured during this call") != NULL);
        /* the screen lists machines in rank order, the unreachable one last */
        const char *screen = vt_str(d, "screen");
        const char *p_idle = strstr(screen, "idle"), *p_old = strstr(screen, "oldq"),
                   *p_busy = strstr(screen, "busy"), *p_gone = strstr(screen, "gone");
        ASSERT(p_idle && p_old && p_busy && p_gone);
        ASSERT(p_idle < p_old && p_old < p_busy && p_busy < p_gone);
        ASSERT(strstr(screen, "4 run 6 wait") != NULL);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* fake-ssh replies for the no-recommendation cases: two over-committed hosts and
 * one reachable host that reports no cpu count */
static const char k_fake_ssh_hot[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  hot1) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"hot1\",\"cpus\":32,"
    "\"load1_centi\":6800}}\n'; exit 0;;\n"
    "  hot2) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"hot2\",\"cpus\":32,"
    "\"load1_centi\":7500}}\n'; exit 0;;\n"
    "  nocpu) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"nocpu\"}}\n'; exit 0;;\n"
    "  idle) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"idle\",\"cpus\":32,"
    "\"load1_centi\":300}}\n'; exit 0;;\n"
    "esac\n"
    "exit 3\n";

static bool vt_call_remotes(const struct vt_fixture *f, const char *const *names, size_t n,
                            struct vt_reply *r)
{
    struct json_value input = {0}, list = {0}, m;
    vt_input(&input, &list);
    for (size_t i = 0; i < n; ++i) {
        m = vt_remote(names[i], f->route, "/opt/z23/bin/z23", names[i]);
        vt_add(&list, &m);
    }
    (void)json_push_kv(&input, "machines", &list);
    bool ok = vt_call("fleet.vitals.table", &input, r);
    json_free(&input);
    json_free(&list);
    return ok;
}

static bool vt_best_is_null(const struct json_value *d)
{
    const struct json_value *best = json_get(d, "best");
    return best && best->type == JSON_NULL;
}

static const char k_fake_ssh_utilization[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  alder) metrics='\"cpus\":8,\"load1_centi\":800,\"cpu_busy_pct\":125.5,\"jobs_queued\":0';;\n"
    "  amber|birch) metrics='\"cpus\":8,\"load1_centi\":800,\"cpu_busy_pct\":50,\"jobs_queued\":0';;\n"
    "  cedar) metrics='\"cpus\":4,\"load1_centi\":100';;\n"
    "  dust) metrics='\"cpus\":64,\"load1_centi\":0,\"cpu_busy_pct\":0,\"age_s\":120';;\n"
    "  ember) metrics='\"cpus\":4,\"load1_centi\":900';;\n"
    "  fern) metrics='\"cpus\":2,\"cpu_busy_pct\":0';;\n"
    "  *) exit 3;;\n"
    "esac\n"
    "printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",%s}}\\n' \"$metrics\"\n";

static const char *vt_screen_row(const char *screen, const char *label)
{
    char prefix[160];
    snprintf(prefix, sizeof prefix, "\n\xE2\x94\x82 %s ", label);
    return strstr(screen, prefix);
}

static bool vt_screen_row_has(const char *screen, const char *label, const char *expected)
{
    const char *row = vt_screen_row(screen, label);
    if (!row)
        return false;
    const char *end = strchr(row + 1, '\n');
    const char *match = strstr(row + 1, expected);
    return end && match && match + strlen(expected) <= end;
}

static bool vt_screen_ordered(const char *screen, const char *const *labels, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        screen = vt_screen_row(screen, labels[i]);
        if (!screen)
            return false;
        ++screen;
    }
    return true;
}

static int vt_utilization(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_utilization");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: CPU and load bars show headroom, with stale and offline badges") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_utilization, 0700));
        const char *names[] = {"dust", "birch", "cedar", "gone", "amber", "ember", "fern"};
        struct vt_reply r;
        ASSERT(vt_call_remotes(&f, names, sizeof names / sizeof names[0], &r) && vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        const char *screen = vt_str(d, "screen");
        ASSERT(vt_screen_row_has(screen, "amber", "[#####-----] 50% CPU"));
        ASSERT(vt_screen_row_has(screen, "birch", "[#####-----] 50% CPU"));
        ASSERT(vt_screen_row_has(screen, "cedar", "[###-------] 25% load1/cpus"));
        ASSERT(vt_screen_row_has(screen, "ember", "[##########] 225% load1/cpus"));
        ASSERT(vt_screen_row_has(screen, "fern", "[----------] 0% CPU"));
        ASSERT(vt_screen_row_has(screen, "dust", "[----------] stale"));
        ASSERT(vt_screen_row_has(screen, "gone", "[----------] offline"));
        ASSERT_STR_EQ(vt_str(d, "best"), "amber");
        /* Input order differs from headroom order, including the exact tie. */
        const int ranks[] = {0, 2, 3, 0, 1, 5, 4};
        for (size_t i = 0; i < sizeof ranks / sizeof ranks[0]; ++i) {
            const struct json_value *row = json_at(rows, i);
            ASSERT_STR_EQ(vt_str(row, "label"), names[i]);
            if (ranks[i])
                ASSERT_EQ(vt_int(row, "spare_rank"), ranks[i]);
        }
        const struct json_value *stale = json_at(rows, 0);
        ASSERT(json_get_bool(json_get(stale, "reachable")));
        ASSERT_EQ(vt_int(stale, "age_s"), 120);
        const struct json_value *stale_rank = json_get(stale, "spare_rank");
        ASSERT(stale_rank && stale_rank->type == JSON_NULL);
        ASSERT(json_get(json_at(rows, 3), "spare_rank") == NULL);
        ASSERT_EQ(vt_int(json_at(rows, 4), "spare_cores_centi"), 400);
        ASSERT_EQ(vt_int(json_at(rows, 4), "load1_per_core_centi"), 100);
        const struct json_value *missing_load = json_get(json_at(rows, 6), "load1_per_core_centi");
        ASSERT(missing_load && missing_load->type == JSON_NULL);
        const char *ordered[] = {"amber", "birch", "cedar", "fern", "ember", "dust", "gone"};
        ASSERT(vt_screen_ordered(screen, ordered, sizeof ordered / sizeof ordered[0]));
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_equal_core_utilization_order(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_equal_core_utilization");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: equal-core machines rank by CPU utilization and direct CPU clamps at 100%") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_utilization, 0700));
        /* Both machines report eight cores, the same load1 and an empty queue. */
        const char *names[] = {"alder", "amber"};
        const char *ordered[] = {"amber", "alder"};
        struct vt_reply r;
        ASSERT(vt_call_remotes(&f, names, sizeof names / sizeof names[0], &r) && vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        const char *screen = vt_str(d, "screen");
        ASSERT(vt_screen_row_has(screen, "alder", "[##########] 100% CPU"));
        ASSERT(vt_screen_row_has(screen, "amber", "[#####-----] 50% CPU"));
        ASSERT(vt_screen_ordered(screen, ordered, sizeof ordered / sizeof ordered[0]));
        ASSERT_EQ(vt_int(json_at(rows, 0), "spare_cores_centi"), 0);
        ASSERT_EQ(vt_int(json_at(rows, 0), "spare_rank"), 2);
        ASSERT_EQ(vt_int(json_at(rows, 1), "spare_rank"), 1);
        ASSERT_STR_EQ(vt_str(d, "best"), "amber");
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

/* Equal spare cores must not turn an unreported queue into an empty queue. */
static const char k_fake_ssh_ties[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  unknown|unknown2) printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"unknown\",\"cpus\":24,\"load1_centi\":400}}\\n';;\n"
    "  zero) printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"zero\",\"cpus\":24,\"load1_centi\":400,\"jobs_queued\":0}}\\n';;\n"
    "  busyq) printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"busyq\",\"cpus\":24,\"load1_centi\":400,\"jobs_queued\":4}}\\n';;\n"
    "  shortq) printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"shortq\",\"cpus\":24,\"load1_centi\":400,\"jobs_queued\":2}}\\n';;\n"
    "  higher) printf '{\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"higher\",\"cpus\":24,\"load1_centi\":300}}\\n';;\n"
    "  *) exit 3;;\n"
    "esac\n";

static int vt_queue_ties(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_ties");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: equal spare treats missing queue as unknown") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_ties, 0700));
        const char *cases[][2] = {{"unknown", "zero"}, {"unknown", "busyq"},
                                  {"busyq", "shortq"}, {"higher", "unknown"},
                                  {"unknown", "unknown2"}};
        const char *best[] = {"zero", NULL, "shortq", "higher", NULL};
        for (size_t i = 0; i < 5; ++i) {
            struct vt_reply r;
            ASSERT(vt_call_remotes(&f, cases[i], 2, &r) && vt_ok(&r));
            const struct json_value *d = vt_data(&r);
            if (best[i]) ASSERT_STR_EQ(vt_str(d, "best"), best[i]);
            else {
                ASSERT(vt_best_is_null(d));
                ASSERT(strstr(vt_str(d, "advice"), "unknown queue") != NULL);
            }
            json_free(&r.root);
        }
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}


static bool vt_hot_fixture(struct vt_fixture *f, const char *prefix)
{
    char ssh[700];
    if (!vt_fixture_open(f, prefix))
        return false;
    snprintf(ssh, sizeof ssh, "%s/ssh", f->bin);
    return vt_write(ssh, k_fake_ssh_hot, 0700);
}

static int vt_one_machine(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_hot_fixture(&f, "fleet_vitals_one");
    TEST_CASE("fleet_vitals_table: one measured machine is never named best") {
        ASSERT(open);
        const char *names[] = {"idle", "nosuchhost"};
        struct vt_reply r;
        ASSERT(vt_call_remotes(&f, names, 2, &r));
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r);
        ASSERT(vt_best_is_null(d));
        ASSERT(strstr(vt_str(d, "advice"), "only idle was measured") != NULL);
        ASSERT(strstr(vt_str(d, "advice"),
                      "z23 fleet vitals table --machines=roster") != NULL);
        ASSERT(strstr(vt_str(d, "advice"), "custom JSON machines[] entries") != NULL);
        ASSERT(strstr(vt_str(d, "advice"), "most spare capacity") == NULL);
        ASSERT(strstr(vt_str(d, "screen"), "most spare capacity") == NULL);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_all_overloaded(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_hot_fixture(&f, "fleet_vitals_hot");
    TEST_CASE("fleet_vitals_table: when every measured machine is over-committed none is recommended") {
        ASSERT(open);
        const char *names[] = {"hot1", "hot2", "nocpu"};
        struct vt_reply r;
        ASSERT(vt_call_remotes(&f, names, 3, &r));
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        ASSERT(vt_int(json_at(rows, 0), "spare_cores_centi") < 0);
        ASSERT(vt_int(json_at(rows, 1), "spare_cores_centi") < 0);
        ASSERT(vt_best_is_null(d));
        ASSERT(strstr(vt_str(d, "advice"), "no measured machine has spare capacity") != NULL);
        ASSERT(strstr(vt_str(d, "advice"), "most spare capacity") == NULL);
        /* reachable but unmeasurable load is unranked: null, not 0 */
        const struct json_value *rank = json_get(json_at(rows, 2), "spare_rank");
        ASSERT(rank && rank->type == JSON_NULL);
        ASSERT_EQ(vt_int(json_at(rows, 0), "spare_rank"), 1);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_normal_comparison(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_hot_fixture(&f, "fleet_vitals_cmp");
    TEST_CASE("fleet_vitals_table: a comparison with headroom names the machine with the most spare cores") {
        ASSERT(open);
        const char *names[] = {"hot1", "idle"};
        struct vt_reply r;
        ASSERT(vt_call_remotes(&f, names, 2, &r));
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r);
        ASSERT_STR_EQ(vt_str(d, "best"), "idle");
        ASSERT(strstr(vt_str(d, "advice"), "most spare capacity: idle") != NULL);
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_no_input(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: no machines key shows this box alone with queue, age and a remote note") {
        struct json_value input = {0};
        json_set_object(&input);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        ASSERT(rows && json_size(rows) == 1);
        const struct json_value *row = json_at(rows, 0);
        ASSERT_STR_EQ(vt_str(row, "source"), "local");
        ASSERT(json_get_bool(json_get(row, "reachable")));
        ASSERT_EQ(vt_int(row, "age_s"), 0);
        ASSERT(vt_int(row, "cpus") > 0);
        ASSERT(json_get(row, "jobs_running") != NULL && json_get(row, "jobs_queued") != NULL);
        ASSERT(strstr(vt_str(d, "note"), "never reads recorded fleet vitals ledger rows") != NULL);
        ASSERT(strstr(vt_str(d, "note"),
                      "z23 fleet vitals table --machines=roster") != NULL);
        ASSERT(strstr(vt_str(d, "note"), "Custom JSON machines[] entries") != NULL);
        ASSERT(strstr(vt_str(d, "note"), "replicate") == NULL);
        /* one machine, nothing compared: no recommendation */
        ASSERT(vt_best_is_null(d));
        ASSERT(strstr(vt_str(d, "advice"), "most spare capacity") == NULL);
        ASSERT(strstr(vt_str(d, "advice"), "nothing was compared") != NULL);
        ASSERT(strstr(vt_str(d, "advice"),
                      "z23 fleet vitals table --machines=roster") != NULL);
        ASSERT(strstr(vt_str(d, "screen"), "build queue") != NULL);
        json_free(&r.root);
    } TEST_END
    return failures;
}

/* fake-ssh replies for the cluster GPU summary: a reachable machine with two
 * devices and 24576 MiB total VRAM, a reachable machine with one device and
 * unknown VRAM, a reachable CPU-only machine, and one that answers with eight
 * 81920 MiB devices but exits non-zero, so it is unreachable and its tempting
 * numbers must never reach the summary. */
static const char k_fake_ssh_gpu_sum[] =
    "#!/bin/sh\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  annex) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"annex\",\"cpus\":4,"
    "\"load1_centi\":125,\"gpu_count\":1,\"gpu_available\":true,"
    "\"gpu_vendor\":\"amd\",\"gpu_vram_mb\":8192}}\\n'; exit 0;;\n"
    "  twin|quick) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"twin\",\"cpus\":8,"
    "\"gpu_count\":2,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
    "\"gpu_vram_mb\":24576}}\\n'; exit 0;;\n"
    "  blind) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"blind\",\"cpus\":8,"
    "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"amd\"}}\\n'; exit 0;;\n"
    "  cpuonly) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"cpuonly\",\"cpus\":4,"
    "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\"}}\\n'; exit 0;;\n"
    "  gonegpu) printf '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"gonegpu\",\"cpus\":8,"
    "\"gpu_count\":8,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
    "\"gpu_vram_mb\":81920}}\\n'; exit 2;;\n"
    "esac\n"
    "exit 3\n";

/* A cluster GPU summary field must be a present JSON integer >= 0. */
static bool vt_summary_int(const struct json_value *obj, const char *key, int64_t *out)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    if (!v || v->type != JSON_INT)
        return false;
    *out = json_get_int(v);
    return *out >= 0;
}

/* A reachable row, folded while the reply tree is alive so a summary test
 * can free the tree before asserting (json_at and json_get are NULL-safe,
 * so a failed call's missing rows stay NULL without ternaries). */
static bool vt_row_reachable(const struct json_value *row)
{
    return row && json_get_bool(json_get(row, "reachable"));
}

/* One reachable GPU row's expected shape. vram_null expects a JSON null
 * (an omitted field would also read as INT64_MIN, so the type check stays
 * for that case). */
static bool vt_gpu_row_shape(const struct json_value *row, int64_t count,
                             int64_t vram, bool vram_null)
{
    if (!vt_row_reachable(row))
        return false;
    if (vt_int(row, "gpu_count") != count)
        return false;
    if (vram_null)
        return vt_is_null(row, "gpu_vram_mb");
    return vt_int(row, "gpu_vram_mb") == vram;
}

static int vt_gpu_summary_mixed(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_gpusum");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: the GPU summary counts reachable GPU machines only") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_gpu_sum, 0700));
        const char *names[] = {"twin", "blind", "cpuonly", "gonegpu"};
        struct vt_reply r;
        /* every result is taken while the reply tree is alive, the tree is
         * freed, and only then asserted: an assertion can jump past no
         * cleanup, and no string outlives the tree it points into */
        bool called = vt_call_remotes(&f, names, sizeof names / sizeof names[0], &r);
        bool ok = called && vt_ok(&r);
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        bool rows_ok = rows && json_size(rows) == 4;
        const struct json_value *twin = json_at(rows, 0), *blind = json_at(rows, 1),
                                 *cpu = json_at(rows, 2), *gone = json_at(rows, 3);
        bool twin_row = vt_gpu_row_shape(twin, 2, 24576, false);
        bool blind_row = vt_gpu_row_shape(blind, 1, 0, true);
        bool cpu_row = vt_row_reachable(cpu) && vt_is_bool(cpu, "gpu_available", false);
        bool gone_row = gone && !json_get_bool(json_get(gone, "reachable")) &&
                        strcmp(vt_str(gone, "error"), "REMOTE_EXIT") == 0;
        int64_t machines = -1, total = -1, vram = -1;
        bool have_machines = vt_summary_int(d, "gpu_machines_available", &machines);
        bool have_total = vt_summary_int(d, "gpu_total_count", &total);
        bool have_vram = vt_summary_int(d, "gpu_max_vram_mb", &vram);
        json_free(&r.root);
        ASSERT(called);
        ASSERT(ok);
        ASSERT(rows_ok);
        ASSERT(twin_row);
        ASSERT(blind_row);
        ASSERT(cpu_row);
        ASSERT(gone_row);
        ASSERT(have_machines);
        ASSERT(have_total);
        ASSERT(have_vram);
        ASSERT_EQ(machines, 2);
        ASSERT_EQ(total, 3);
        ASSERT_EQ(vram, 24576);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_gpu_summary_zero(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_gpuzero");
    TEST_CASE("fleet_vitals_table: no reachable GPU machine gives three zero summary fields") {
        ASSERT(open);
        /* oldread and quick omit the GPU keys, gpuok0 reports zero devices,
         * hang never answers: no reachable machine has a GPU. */
        const char *names[] = {"oldread", "gpuok0", "quick", "hang"};
        struct vt_reply r;
        /* results first, free the reply tree, then assert (see the mixed
         * GPU summary test) so no path leaks the tree */
        bool called = vt_call_remotes(&f, names, sizeof names / sizeof names[0], &r);
        bool ok = called && vt_ok(&r);
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        bool rows_ok = rows && json_size(rows) == 4;
        bool reach[4] = {false, false, false, false};
        for (size_t i = 0; rows_ok && i < 4; ++i)
            reach[i] = json_get_bool(json_get(json_at(rows, i), "reachable"));
        int64_t machines = -1, total = -1, vram = -1;
        bool have_machines = vt_summary_int(d, "gpu_machines_available", &machines);
        bool have_total = vt_summary_int(d, "gpu_total_count", &total);
        bool have_vram = vt_summary_int(d, "gpu_max_vram_mb", &vram);
        json_free(&r.root);
        ASSERT(called);
        ASSERT(ok);
        ASSERT(rows_ok);
        ASSERT(reach[0] && reach[1] && reach[2]);
        ASSERT(!reach[3]);
        ASSERT(have_machines);
        ASSERT(have_total);
        ASSERT(have_vram);
        ASSERT_EQ(machines, 0);
        ASSERT_EQ(total, 0);
        ASSERT_EQ(vram, 0);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

static int vt_gpu_summary_local(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: the live local row drives the summary fields") {
        struct json_value input = {0};
        json_set_object(&input);
        struct vt_reply r;
        bool called = vt_call("fleet.vitals.table", &input, &r);
        json_free(&input);
        /* results first, free the reply tree, then assert (see the mixed
         * GPU summary test) so no path leaks input or the tree */
        bool ok = called && vt_ok(&r);
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        bool rows_ok = rows && json_size(rows) == 1;
        const struct json_value *row = json_at(rows, 0);
        bool row_reachable = vt_row_reachable(row);
        int64_t want_machines = 0, want_total = 0, want_vram = 0;
        if (row && json_get_bool(json_get(row, "gpu_available")) && vt_int(row, "gpu_count") > 0) {
            want_machines = 1;
            want_total = vt_int(row, "gpu_count");
            if (vt_int(row, "gpu_vram_mb") > 0)
                want_vram = vt_int(row, "gpu_vram_mb");
        }
        int64_t machines = -1, total = -1, vram = -1;
        bool have_machines = vt_summary_int(d, "gpu_machines_available", &machines);
        bool have_total = vt_summary_int(d, "gpu_total_count", &total);
        bool have_vram = vt_summary_int(d, "gpu_max_vram_mb", &vram);
        json_free(&r.root);
        ASSERT(called);
        ASSERT(ok);
        ASSERT(rows_ok);
        ASSERT(row_reachable);
        ASSERT(have_machines);
        ASSERT(have_total);
        ASSERT(have_vram);
        ASSERT_EQ(machines, want_machines);
        ASSERT_EQ(total, want_total);
        ASSERT_EQ(vram, want_vram);
    } TEST_END
    return failures;
}

/* Direct pure-data proof of the rule the ssh tests can only reach end to
 * end: an unreachable machine whose GPU fields are fully populated
 * contributes nothing to the summary. Deleting the reachable guard in
 * vt_gpu_summary turns these counts to 3, 11 and 81920 and fails here. */
static int vt_gpu_summary_guard(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: an unreachable row with populated GPU fields never counts") {
        /* gonegpu from the mixed test: eight 81920 MiB devices, exit 2 */
        const bool reachable[] = {false, true, true};
        const bool available[] = {true, true, true};
        const int count[] = {8, 2, 1};
        const int64_t vram[] = {81920, 24576, 0};
        int64_t machines = -1, total = -1, max_vram = -1;
        zcl_test_fleet_vitals_gpu_summary(reachable, available, count, vram, 3,
                                          &machines, &total, &max_vram);
        ASSERT_EQ(machines, 2);
        ASSERT_EQ(total, 3);
        ASSERT_EQ(max_vram, 24576);
    } TEST_END
    return failures;
}

/* The device total saturates at INT64_MAX: a row that would overflow the
 * running total caps it there instead of wrapping or being dropped, so the
 * total never falls back below an earlier machine's contribution. The int
 * gpu_count field cannot reach this on its own, so the seam takes int64. */
static int vt_gpu_summary_saturation(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: the device total saturates at INT64_MAX") {
        ASSERT_EQ(zcl_test_fleet_vitals_gpu_sat_add(5, 8), 13);
        ASSERT_EQ(zcl_test_fleet_vitals_gpu_sat_add(0, INT64_MAX), INT64_MAX);
        /* the case a skip-the-addition implementation gets wrong */
        ASSERT_EQ(zcl_test_fleet_vitals_gpu_sat_add(INT64_MAX - 4, 8), INT64_MAX);
        ASSERT_EQ(zcl_test_fleet_vitals_gpu_sat_add(INT64_MAX, 1), INT64_MAX);
        ASSERT_EQ(zcl_test_fleet_vitals_gpu_sat_add(INT64_MAX, INT64_MAX), INT64_MAX);
    } TEST_END
    return failures;
}

static const char k_fake_ssh_link[] =
    "#!/bin/sh\n"
    ": > \"$FAKE_DIR/spawned\"\n"
    "while [ \"$1\" != \"--\" ]; do shift; done\n"
    "shift\n"
    "case \"$1\" in\n"
    "  mid) sleep 0.08;;\n"
    "  slow) sleep 0.30;;\n"
    "  hang) exec sleep 30;;\n"
    "  fast) ;;\n"
    "  *) exit 3;;\n"
    "esac\n"
    "printf '%s\\n' '{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
    "{\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"box\",\"cpus\":2,"
    "\"load1_centi\":10}}'\n"
    "exit 0\n";

static bool vt_null_field(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_NULL;
}

static bool vt_link_is(const struct json_value *row, const char *transport,
                       const char *health, const char *reason)
{
    if (strcmp(vt_str(row, "transport"), transport) != 0)
        return false;
    if (strcmp(vt_str(row, "link_health"), health) != 0)
        return false;
    if (!reason)
        return vt_null_field(row, "slow_reason");
    return strcmp(vt_str(row, "slow_reason"), reason) == 0;
}

#if !defined(_WIN32)
static const struct json_value *vt_row_named(const struct json_value *rows, const char *label)
{
    for (size_t i = 0; i < json_size(rows); ++i)
        if (strcmp(vt_str(json_at(rows, i), "label"), label) == 0)
            return json_at(rows, i);
    return NULL;
}
#endif

static int vt_link_classes(void)
{
    int failures = 0;
    struct vt_fixture f;
    bool open = vt_fixture_open(&f, "fleet_vitals_link");
    char ssh[700];
    snprintf(ssh, sizeof ssh, "%s/ssh", f.bin);
    TEST_CASE("fleet_vitals_table: transport, link_health and slow_reason classify every row") {
        ASSERT(open && vt_write(ssh, k_fake_ssh_link, 0700));
        struct json_value input = {0}, list = {0}, m;
        vt_input(&input, &list);
        m = vt_local("here");
        vt_add(&list, &m);
        json_set_object(&m);
        (void)json_push_kv_str(&m, "label", "noroute");
        vt_add(&list, &m);
        const char *routed[] = {"fast", "mid", "slow", "hang"};
        for (size_t i = 0; i < 4; ++i) {
            m = vt_remote(routed[i], f.route, "/opt/z23/bin/z23", routed[i]);
            vt_add(&list, &m);
        }
        (void)json_push_kv(&input, "machines", &list);
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(vt_ok(&r));
        const struct json_value *rows = json_get(vt_data(&r), "rows");
        ASSERT(rows && json_size(rows) == 6);
        const struct json_value *here = json_at(rows, 0);
        const struct json_value *noroute = json_at(rows, 1);
        const struct json_value *fast = json_at(rows, 2);
        const struct json_value *mid = json_at(rows, 3);
        const struct json_value *slow = json_at(rows, 4);
        const struct json_value *hang = json_at(rows, 5);
        ASSERT(vt_link_is(here, "local", "local", NULL));
        ASSERT_STR_EQ(vt_str(here, "source"), "local");
        ASSERT(vt_link_is(noroute, "unrouted", "unrouted", "no tunnel route configured"));
        ASSERT_STR_EQ(vt_str(noroute, "source"), "no_route");
        ASSERT(!json_get_bool(json_get(noroute, "reachable")));
        int64_t fast_rtt = vt_int(fast, "rtt_ms");
        int64_t mid_rtt = vt_int(mid, "rtt_ms");
        int64_t slow_rtt = vt_int(slow, "rtt_ms");
        if (fast_rtt < 0 || fast_rtt >= 50 || mid_rtt < 50 || mid_rtt >= 250 || slow_rtt < 250)
            printf("link rtt fast=%lld mid=%lld slow=%lld\n",
                   (long long)fast_rtt, (long long)mid_rtt, (long long)slow_rtt);
        ASSERT(fast_rtt >= 0 && fast_rtt < 50);
        ASSERT(vt_link_is(fast, "ssh_tunnel", "fast", NULL));
        ASSERT_STR_EQ(vt_str(fast, "source"), "live");
        ASSERT(mid_rtt >= 50 && mid_rtt < 250);
        ASSERT(vt_link_is(mid, "ssh_tunnel", "moderate",
                          "moderate round-trip latency (50-249ms)"));
        ASSERT(slow_rtt >= 250);
        ASSERT(vt_link_is(slow, "ssh_tunnel", "slow",
                          "high round-trip latency (>=250ms)"));
        ASSERT(vt_link_is(hang, "ssh_tunnel", "unreachable", "probe deadline exceeded"));
        ASSERT_STR_EQ(vt_str(hang, "error"), "DEADLINE");
        ASSERT(!json_get_bool(json_get(hang, "reachable")));
        json_free(&r.root);
    } TEST_END
    vt_fixture_close(&f);
    return failures;
}

struct vt_state {
    char dir[512];
    char *prior_xdg;
    char *prior_home;
    bool open;
};

static bool vt_state_open(struct vt_state *s, const char *prefix)
{
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home = getenv("HOME");
    memset(s, 0, sizeof *s);
    if ((xdg && !(s->prior_xdg = strdup(xdg))) || (home && !(s->prior_home = strdup(home))))
        return false;
    if (!test_mkdtemp(s->dir, sizeof s->dir, prefix))
        return false;
    s->open = setenv("XDG_STATE_HOME", s->dir, 1) == 0 && setenv("HOME", s->dir, 1) == 0;
    return s->open;
}

static void vt_state_close(struct vt_state *s)
{
    if (s->open) {
        if (s->prior_xdg)
            (void)setenv("XDG_STATE_HOME", s->prior_xdg, 1);
        else
            (void)unsetenv("XDG_STATE_HOME");
        if (s->prior_home)
            (void)setenv("HOME", s->prior_home, 1);
        else
            (void)unsetenv("HOME");
    }
    free(s->prior_xdg);
    free(s->prior_home);
    if (s->dir[0])
        test_rm_rf(s->dir);
}

#if !defined(_WIN32)
/* A second box key, minted by the enrolment loader, then the original box
 * key is put back. The loader names the algorithm; this file does not. */
static bool vt_extra_box(const char *held, uint8_t seed[32], uint8_t pub[32])
{
    char path[FLEET_ENROL_PATH_MAX];
    bool present = false;
    if (!fleet_enrol_state_path("box.ed25519", path, sizeof path) || rename(path, held) != 0)
        return false;
    bool ok = fleet_enrol_key_load(seed, pub, true, &present, NULL) && present;
    return rename(held, path) == 0 && ok;
}

static bool vt_seal_row(const uint8_t op_seed[32], const uint8_t op_pub[32],
                        const uint8_t box_seed[32], const uint8_t box_pub[32],
                        const char *name, int64_t enrolled_at, uint16_t port)
{
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char text[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt receipt;
    struct fleet_box_facts facts;
    size_t invite_len = 0, receipt_len = 0;
    memset(&facts, 0, sizeof facts);
    (void)snprintf(facts.hostname, sizeof facts.hostname, "%s", name);
    return fleet_invite_mint(name, 24, "", op_seed, op_pub, 1700000000, text, sizeof text,
                             &invite, NULL) &&
           fleet_invite_parse(text, &invite, invite_wire, sizeof invite_wire, &invite_len, NULL) &&
           fleet_receipt_mint(invite_wire, invite_len, "", &facts, "", box_seed, box_pub, NULL,
                              text, sizeof text, NULL) &&
           fleet_receipt_parse(text, &receipt, receipt_wire, sizeof receipt_wire, &receipt_len,
                               NULL) &&
           fleet_machine_mint(receipt_wire, receipt_len, enrolled_at, port, op_seed, op_pub, text,
                              sizeof text, NULL) &&
           fleet_roster_append(text, NULL);
}

static bool vt_pair_grant(const struct device_identity *identity, const uint8_t peer[32],
                          uint64_t now, uint64_t expires, uint8_t root[32])
{
    struct device_pairing_store store;
    if (!device_identity_pair_store(identity, peer, &store).ok)
        return false;
    struct db_device_pairing row = {
        .capabilities = DEVICE_PAIRING_CAP_HOST_FORWARD, .paired_at = now - 60,
        .expires_at = expires,
    };
    memcpy(row.local_key, identity->public_key, 32);
    memcpy(row.peer_key, peer, 32);
    memcpy(row.profile, store.profile, 32);
    row.host_scope.outbound_port = 28022;
    row.host_scope.binding.backend_profile = DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK;
    struct device_pairing_psk_binding *binding = &row.host_scope.binding.psk;
    binding->credential_id[0] = 91;
    binding->key_epoch = 1;
    bool first = memcmp(row.local_key, peer, 32) < 0;
    memcpy(binding->endpoint_a, first ? row.local_key : peer, 32);
    memcpy(binding->endpoint_b, first ? peer : row.local_key, 32);
    uint8_t secret[32] = {17}, proposal[32];
    struct device_pairing_psk_publication report;
    return device_pairing_host_proposal_root(&row, proposal) &&
           db_device_pairing_insert_host_psk(&store, &row, secret, proposal, &report) &&
           db_device_pairing_inspect(&store, peer, &row, root);
}

static bool vt_pair_epoch(const char *state, const char *label, unsigned epoch,
                          const uint8_t peer[32], uint64_t now, uint64_t expires)
{
    char dir[PAIR_PATH_MAX + 16], profile[PAIR_PATH_MAX + 32], route[PAIR_PATH_MAX + 32];
    snprintf(dir, sizeof dir, "%s/%s-e%u", state, label, epoch);
    snprintf(profile, sizeof profile, "%s/profile", dir);
    snprintf(route, sizeof route, "%s/client.json", dir);
    if (mkdir(dir, 0700) != 0)
        return false;
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    uint8_t root[32];
    bool ok = device_identity_open(&identity, profile, true, &report).ok &&
              vt_pair_grant(&identity, peer, now, expires, root);
    device_identity_close(&identity);
    if (!ok)
        return false;
    char peer_hex[65], root_hex[65], text[PAIR_PATH_MAX + 512];
    zcl_hex_encode(peer, 32, peer_hex);
    zcl_hex_encode(root, 32, root_hex);
    int n = snprintf(text, sizeof text,
                     "{\"directory\":\"%s\",\"peer_key\":\"%s\",\"expected_root\":\"%s\","
                     "\"target_port\":28022,\"route_id\":\"client-%s-e%u\","
                     "\"route_address\":\"127.0.0.1\",\"route_port\":29022,\"connect_ms\":500,"
                     "\"handshake_ms\":500,\"session_ms\":1000,\"idle_ms\":1000,\"confirm\":true}",
                     profile, peer_hex, root_hex, label, epoch);
    return n > 0 && (size_t)n < sizeof text && vt_write(route, text, 0600);
}

/* Ignore access times so reads are allowed. Directory change times also
 * detect transient creation and removal of files. */
static bool vt_tree_metadata(const char *path, struct sha3_256_ctx *hash)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return false;
    sha3_256_write(hash, (const uint8_t *)path, strlen(path) + 1);
#if defined(__APPLE__)
    struct timespec mtime = st.st_mtimespec, ctime = st.st_ctimespec;
#else
    struct timespec mtime = st.st_mtim, ctime = st.st_ctim;
#endif
    int64_t metadata[] = { (int64_t)st.st_mode, (int64_t)st.st_ino, (int64_t)st.st_size,
                           mtime.tv_sec, mtime.tv_nsec, ctime.tv_sec, ctime.tv_nsec };
    sha3_256_write(hash, (const uint8_t *)metadata, sizeof metadata);
    if (!S_ISDIR(st.st_mode))
        return true;
    DIR *dir = opendir(path);
    if (!dir)
        return false;
    bool ok = true;
    const struct dirent *entry;
    while (ok && (entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
            continue;
        char child[PAIR_PATH_MAX + 512];
        int n = snprintf(child, sizeof child, "%s/%s", path, entry->d_name);
        ok = n > 0 && (size_t)n < sizeof child && vt_tree_metadata(child, hash);
    }
    return closedir(dir) == 0 && ok;
}
#endif

static int vt_roster_absent(void)
{
    int failures = 0;
    struct vt_state state = {0};
    bool open = vt_state_open(&state, "fleet_vitals_roster_none");
    TEST_CASE("fleet_vitals_table: machines roster with no roster on disk is this box alone") {
        ASSERT(open);
        struct json_value input = {0};
        json_set_object(&input);
        (void)json_push_kv_str(&input, "machines", "roster");
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        const struct json_value *available = json_get(d, "roster_available");
        ASSERT(rows && json_size(rows) == 1);
        ASSERT(available && available->type == JSON_BOOL && !json_get_bool(available));
        ASSERT(json_get(d, "note") == NULL);
        ASSERT(vt_link_is(json_at(rows, 0), "local", "local", NULL));
        ASSERT_STR_EQ(vt_str(json_at(rows, 0), "source"), "local");
        json_free(&r.root);
        char created[600];
        struct stat st;
        snprintf(created, sizeof created, "%s/z23", state.dir);
        ASSERT(lstat(created, &st) != 0);
        snprintf(created, sizeof created, "%s/.local", state.dir);
        ASSERT(lstat(created, &st) != 0);
    } TEST_END
    vt_state_close(&state);
    return failures;
}

#if !defined(_WIN32)
static void vt_gpu_place(struct vt_place_call *c, const char *source, int minimum)
{
    struct json_value candidates = {0};
    json_set_str(&candidates, source);
    vt_place_call_begin(c, &candidates, NULL);
    json_free(&candidates);
    (void)json_push_kv_int(&c->input, "min_vram_mb", minimum);
    zcl_native_handle_dev_fleet_job(&c->request, &c->reply);
}

static int vt_roster_capacity(const struct vt_fixture *f)
{
    int failures = 0;
    struct vt_place_call c = {0};
    TEST_CASE("fleet_vitals_table: one unmeasured GPU peer cannot block roster placement") {
        char ssh[700];
        snprintf(ssh, sizeof ssh, "%s/ssh", f->bin);
        ASSERT(vt_write(ssh, k_fake_ssh_gpu_sum, 0700));
        vt_gpu_place(&c, "roster", 8192);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(vt_int(&c.reply.data, "eligible_count"), 1);
        ASSERT_STR_EQ(vt_str(json_get(&c.reply.data, "selected"), "peer"), "annex");
        const struct json_value *unknown = json_at(json_get(&c.reply.data, "ranking"), 1);
        ASSERT_STR_EQ(vt_str(unknown, "peer"), "quick");
        ASSERT_EQ(vt_int(unknown, "gpu_vram_mb"), 24576);
        ASSERT(vt_is_null(unknown, "spare_cores_centi"));
        ASSERT_STR_EQ(vt_str(unknown, "exclude_reason"), "capacity_unknown");
        vt_place_call_end(&c);

        vt_gpu_place(&c, "roster", 16384);
        ASSERT_STR_EQ(c.reply.error.code, "NO_ELIGIBLE_PEER");
        ASSERT(vt_is_null(&c.reply.data, "selected"));
        vt_place_call_end(&c);

        /* A caller-supplied source label cannot opt into roster parsing. */
        vt_gpu_place(&c, "[{\"peer\":\"quick\",\"source\":\"live\","
                         "\"reachable\":true,\"spare_cores_centi\":null}]", 0);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_CANDIDATES");
    } TEST_END
    vt_place_call_end(&c);
    return failures;
}

static bool vt_expired_roster_route(void)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct vt_reply r;
    bool called = json_push_kv_str(&input, "machines", "roster") &&
                  json_push_kv_int(&input, "deadline_ms", 1000) &&
                  vt_call("fleet.vitals.table", &input, &r);
    json_free(&input);
    if (!called) return false;
    const struct json_value *rows = json_get(vt_data(&r), "rows");
    const struct json_value *annex = vt_row_named(rows, "annex");
    bool ok = vt_ok(&r) && annex && vt_is_bool(annex, "reachable", false) &&
              !strcmp(vt_str(annex, "error"), "NO_ROUTE") &&
              strstr(vt_str(vt_data(&r), "screen"), "latest tunnel pairing expired") &&
              vt_link_is(annex, "unrouted", "unrouted", "latest tunnel pairing expired");
    json_free(&r.root);
    return ok;
}

static int vt_roster_enrolled(void)
{
    int failures = 0;
    struct vt_fixture f = {0};
    struct vt_state state = {0};
    bool open = vt_fixture_open(&f, "fleet_vitals_roster") &&
                vt_state_open(&state, "fleet_vitals_roster_state");
    TEST_CASE("fleet_vitals_table: roster probes the active paired epoch and preserves unpaired rows") {
        uint8_t op_seed[32], op_pub[32];
        uint8_t peer_seed[32], peer_pub[32], skip_seed[32], skip_pub[32];
        uint8_t annex_seed[32], annex_pub[32];
        char held_peer[600], held_skip[600], held_annex[600];
        bool present = false;
        ASSERT(open);
        ASSERT(fleet_enrol_key_load(op_seed, op_pub, true, &present, NULL) && present);
        ASSERT(snprintf(held_peer, sizeof held_peer, "%s/held-peer", state.dir) > 0);
        ASSERT(snprintf(held_skip, sizeof held_skip, "%s/held-skip", state.dir) > 0);
        ASSERT(snprintf(held_annex, sizeof held_annex, "%s/held-annex", state.dir) > 0);
        ASSERT(vt_extra_box(held_peer, peer_seed, peer_pub));
        ASSERT(vt_extra_box(held_skip, skip_seed, skip_pub));
        ASSERT(vt_extra_box(held_annex, annex_seed, annex_pub));
        ASSERT(vt_seal_row(op_seed, op_pub, op_seed, op_pub, "vt-selfbox", 50,
                           FLEET_ENROL_PORT_FIRST));
        ASSERT(vt_seal_row(op_seed, op_pub, peer_seed, peer_pub, "vt-peer-old", 100,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 1)));
        ASSERT(vt_seal_row(op_seed, op_pub, skip_seed, skip_pub, "vt-superseded", 150,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 2)));
        ASSERT(vt_seal_row(op_seed, op_pub, skip_seed, skip_pub, "vt-long-name-skip", 200,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 2)));
        ASSERT(vt_seal_row(op_seed, op_pub, annex_seed, annex_pub, "vt-long-name-first", 250,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 3)));
        ASSERT(vt_seal_row(op_seed, op_pub, annex_seed, annex_pub, "annex", 300,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 3)));
        ASSERT(vt_seal_row(op_seed, op_pub, peer_seed, peer_pub, "quick", 900,
                           (uint16_t)(FLEET_ENROL_PORT_FIRST + 4)));
        char local[600], local_state[600], pair_dir[PAIR_PATH_MAX], datadir[600];
        snprintf(local, sizeof local, "%s/.local", state.dir);
        snprintf(local_state, sizeof local_state, "%s/.local/state", state.dir);
        snprintf(datadir, sizeof datadir, "%s/datadir", state.dir);
        ASSERT(mkdir(local, 0700) == 0 && mkdir(local_state, 0700) == 0);
        ASSERT(SetDataDir(datadir));
        ASSERT(pair_default_state_dir(pair_dir) && mkdir(pair_dir, 0700) == 0);
        uint64_t now = pair_now();
        ASSERT(vt_pair_epoch(pair_dir, "quick", 2, peer_pub, now, now + 3600));
        ASSERT(vt_pair_epoch(pair_dir, "quick", 3, peer_pub, now, now - 1));
        struct sha3_256_ctx before, after;
        uint8_t before_hash[32], after_hash[32];
        sha3_256_init(&before);
        ASSERT(vt_tree_metadata(state.dir, &before));
        sha3_256_finalize(&before, before_hash);
        struct json_value input = {0};
        json_set_object(&input);
        (void)json_push_kv_str(&input, "machines", "roster");
        (void)json_push_kv_int(&input, "deadline_ms", 1000);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        ASSERT(vt_ok(&r));
        const struct json_value *d = vt_data(&r), *rows = json_get(d, "rows");
        const struct json_value *available = json_get(d, "roster_available");
        ASSERT(rows && json_size(rows) == 3);
        ASSERT(available && available->type == JSON_BOOL && json_get_bool(available));
        ASSERT_STR_EQ(vt_str(json_at(rows, 0), "source"), "local");
        ASSERT(vt_link_is(json_at(rows, 0), "local", "local", NULL));
        const struct json_value *peer = vt_row_named(rows, "quick");
        const struct json_value *annex = vt_row_named(rows, "annex");
        ASSERT(peer && annex);
        ASSERT(vt_row_named(rows, "vt-peer-old") == NULL);
        ASSERT(vt_row_named(rows, "vt-superseded") == NULL);
        ASSERT(vt_row_named(rows, "vt-long-name-skip") == NULL);
        ASSERT(vt_row_named(rows, "vt-long-name-first") == NULL);
        ASSERT(vt_row_named(rows, "vt-selfbox") == NULL);
        ASSERT_STR_EQ(vt_str(peer, "transport"), "ssh_tunnel");
        ASSERT_STR_EQ(vt_str(peer, "source"), "live");
        ASSERT(vt_int(peer, "rtt_ms") >= 0);
        ASSERT_EQ(vt_int(peer, "cpus"), 4);
        ASSERT(vt_link_is(annex, "unrouted", "unrouted", "no tunnel route configured"));
        ASSERT_STR_EQ(vt_str(annex, "source"), "no_route");
        ASSERT_STR_EQ(vt_str(annex, "error"), "NO_ROUTE");
        ASSERT(vt_is_bool(annex, "reachable", false));
        FILE *marker = fopen(f.marker, "r");
        ASSERT(marker);
        char argv[4096] = {0}, want[PAIR_PATH_MAX + 32];
        size_t length = fread(argv, 1, sizeof argv - 1, marker);
        ASSERT(fclose(marker) == 0 && length > 0 && length < sizeof argv - 1);
        snprintf(want, sizeof want, "--input-file=%s/quick-e2/client.json\n", pair_dir);
        ASSERT(strstr(argv, want) != NULL);
        ASSERT(strstr(argv, "quick-e3/client.json") == NULL);
        ASSERT(strstr(argv, "\nquick\nz23\nfleet\nvitals\nread\n--json\n") != NULL);
        ASSERT(strstr(g_vt_text, state.dir) == NULL && strstr(g_vt_text, "client.json") == NULL);
        uint8_t secret[32] = {17};
        char secret_hex[65], peer_hex[65];
        zcl_hex_encode(secret, sizeof secret, secret_hex);
        zcl_hex_encode(peer_pub, sizeof peer_pub, peer_hex);
        ASSERT(strstr(g_vt_text, secret_hex) == NULL && strstr(g_vt_text, peer_hex) == NULL);
        sha3_256_init(&after);
        ASSERT(vt_tree_metadata(state.dir, &after));
        sha3_256_finalize(&after, after_hash);
        ASSERT(memcmp(before_hash, after_hash, sizeof before_hash) == 0);
        json_free(&r.root);
        memset(op_seed, 0, sizeof op_seed);
        memset(peer_seed, 0, sizeof peer_seed);
        memset(skip_seed, 0, sizeof skip_seed);
        memset(annex_seed, 0, sizeof annex_seed);
        /* Distinguish an expired pairing from a missing one. The active
         * older route below must still be usable by placement. */
        ASSERT(vt_pair_epoch(pair_dir, "annex", 2, annex_pub, now, now - 1));
        ASSERT(vt_expired_roster_route());
        ASSERT(vt_pair_epoch(pair_dir, "annex", 1, annex_pub, now, now + 3600));
    } TEST_END
    if (!failures)
        failures += vt_roster_capacity(&f);
    ClearDataDirCache();
    vt_state_close(&state);
    vt_fixture_close(&f);
    return failures;
}
#endif

static int vt_empty_list(void)
{
    int failures = 0;
    TEST_CASE("fleet_vitals_table: an explicit empty machines list is still refused") {
        struct json_value input = {0}, list = {0};
        vt_input(&input, &list);
        (void)json_push_kv(&input, "machines", &list);
        struct vt_reply r;
        ASSERT(vt_call("fleet.vitals.table", &input, &r));
        json_free(&input);
        json_free(&list);
        ASSERT(!vt_ok(&r));
        ASSERT_STR_EQ(vt_error(&r), "TABLE_INPUT_REFUSED");
        json_free(&r.root);
    } TEST_END
    return failures;
}

int test_fleet_vitals_table(void);
int test_fleet_vitals_table(void)
{
    int failures = 0;
    failures += vt_gpu_rows();
    failures += vt_gpu_contradict();
    failures += vt_arch_rows();
    failures += vt_arch_bad();
    failures += vt_arch_place_parity();
    failures += vt_table_mixed();
    failures += vt_refusals();
    failures += vt_no_route();
    failures += vt_leaf_missing();
    failures += vt_spare_rank();
    failures += vt_utilization();
    failures += vt_equal_core_utilization_order();
    failures += vt_queue_ties();
    failures += vt_one_machine();
    failures += vt_all_overloaded();
    failures += vt_normal_comparison();
    failures += vt_no_input();
    failures += vt_gpu_summary_mixed();
    failures += vt_gpu_summary_zero();
    failures += vt_gpu_summary_local();
    failures += vt_gpu_summary_guard();
    failures += vt_gpu_summary_saturation();
    failures += vt_empty_list();
    failures += vt_link_classes();
    failures += vt_roster_absent();
#if !defined(_WIN32)
    failures += vt_roster_enrolled();
#endif
    if (failures == 0)
        printf("test_fleet_vitals_table: all passed\n");
    else
        printf("test_fleet_vitals_table: %d FAILED\n", failures);
    return failures;
}
