/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: path checks plus fleet.contrib probe, pause, and resume. */
#include "native_contrib_cli.h"
#include "native_contrib_cli_priv.h"
#include "native_contrib_probe.h"
#include "native_contrib_telemetry.h"

#include "json/json.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { CCL_PATH_MAX = 4096, CCL_FILE_MAX = 256 * 1024, CCL_PROBE_JSON = 16384 };

void ccl_fail(struct zcl_command_reply *reply, const char *code,
              const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute", false,
                           false, message, NULL);
}

int ccl_opt_str(const struct json_value *in, const char *key, const char **out)
{
    const struct json_value *v;
    const char *s;
    *out = NULL;
    if (!in) return 1;
    if (in->type != JSON_OBJ) return 0;
    v = json_get(in, key);
    if (!v) return 1;
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!s || !s[0]) return 0;
    *out = s;
    return 1;
}

int ccl_flag(const struct json_value *in, const char *key, int *out, int def)
{
    const struct json_value *v;
    *out = def;
    if (!in) return 1;
    if (in->type != JSON_OBJ) return 0;
    v = json_get(in, key);
    if (!v) return 1;
    if (v->type != JSON_BOOL) return 0;
    *out = json_get_bool(v) ? 1 : 0;
    return 1;
}

static int ccl_span_ok(const char *path)
{
    size_t i, n;
    if (!path || !path[0]) return 0;
    n = strlen(path);
    if (n >= CCL_PATH_MAX) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int ccl_bad_dot(const char *path)
{
    size_t n = strlen(path);
    if (strcmp(path, "..") == 0) return 1;
    if (strstr(path, "/../") != NULL || strstr(path, "\\..\\") != NULL) return 1;
    if (strncmp(path, "../", 3) == 0 || strncmp(path, "..\\", 3) == 0) return 1;
    if (n >= 3 && strcmp(path + n - 3, "/..") == 0) return 1;
    if (n >= 3 && strcmp(path + n - 3, "\\..") == 0) return 1;
    return 0;
}

int ccl_path_ok(const char *path)
{
    return ccl_span_ok(path) && !ccl_bad_dot(path);
}

int ccl_store_path(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0 || !ccl_path_ok(src)) return 0;
    n = strlen(src);
    if (n + 1 > cap) return 0;
    memcpy(dst, src, n + 1);
    return 1;
}

static int ccl_default_dir(char *dst, size_t cap)
{
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home = getenv("HOME");
    int n = -1;
    dst[0] = '\0';
    if (xdg && xdg[0])
        n = snprintf(dst, cap, "%s/z23/contrib", xdg);
    else if (home && home[0])
        n = snprintf(dst, cap, "%s/.local/state/z23/contrib", home);
    else
        return 0;
    if (n < 0 || (size_t)n >= cap) {
        dst[0] = '\0';
        return 0;
    }
    if (!ccl_path_ok(dst)) {
        dst[0] = '\0';
        return 0;
    }
    return 1;
}

int ccl_state_dir(const char *explicit, char *dst, size_t cap)
{
    if (!dst || cap == 0) return 0;
    if (explicit) return ccl_store_path(dst, cap, explicit);
    return ccl_default_dir(dst, cap);
}

int ccl_join(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n;
    if (!dst || !leaf || !leaf[0] || strchr(leaf, '/') || strchr(leaf, '\\'))
        return 0;
    if (!ccl_path_ok(dir)) return 0;
    n = snprintf(dst, cap, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= cap) return 0;
    return ccl_path_ok(dst);
}

int ccl_kind(const char *path)
{
    struct platform_private_file file;
    enum platform_observation_result obs;
    uintptr_t dir = 0;
    if (!path) return CCL_KIND_BAD;
    if (platform_private_path_absent(path)) return CCL_KIND_ABSENT;
    platform_private_file_init(&file);
    obs = platform_private_file_observe(path, &file);
    if (obs == PLATFORM_OBSERVATION_OK) {
        platform_private_file_close(&file);
        return CCL_KIND_FILE;
    }
    if (obs == PLATFORM_OBSERVATION_BUSY) return CCL_KIND_FILE;
    if (!platform_private_directory_open_validated(path, &dir))
        return CCL_KIND_BAD;
    platform_private_directory_close(dir);
    return CCL_KIND_DIR;
}

int ccl_slurp(struct zcl_command_reply *reply, const char *path, char **out,
              size_t *out_len)
{
    FILE *fp;
    long n = -1;
    char *buf;
    size_t got = 0;
    *out = NULL;
    *out_len = 0;
    if (ccl_kind(path) != CCL_KIND_FILE) return 0;
    fp = fopen(path, "rb");
    if (!fp) return 0;
    if (fseek(fp, 0, SEEK_END) == 0) n = ftell(fp);
    if (n < 0 || n > CCL_FILE_MAX || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }
    buf = zcl_reply_alloc(reply, (size_t)n + 1, "contrib.cli.file");
    if (!buf) {
        fclose(fp);
        return 0;
    }
    if (n > 0) got = fread(buf, 1, (size_t)n, fp);
    fclose(fp);
    if (got != (size_t)n || memchr(buf, '\0', (size_t)n) != NULL) return 0;
    buf[n] = '\0';
    *out = buf;
    *out_len = (size_t)n;
    return 1;
}

int ccl_key64(const char *text)
{
    size_t i;
    if (!text) return 0;
    for (i = 0; i < 64; i++) {
        char c = text[i];
        int hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return 0;
    }
    return text[64] == '\0';
}

int ccl_reason_ok(const char *text)
{
    size_t i, n;
    if (!text) return 0;
    n = strlen(text);
    if (n < 1 || n > 63) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    return 1;
}

static void ccl_probe_versions(struct zcl_contrib_probe_result *host)
{
    int i, n = host->driver_count;
    if (n > 7) n = 7;
    for (i = 0; i < n; i++) {
        struct zcl_contrib_driver_probe *d = &host->drivers[i];
        bool timed = false;
        int ms = 0;
        if (!d->installed || !d->resolved_path[0]) continue;
        if (zcl_contrib_probe_version(d->resolved_path, 1500, d->version,
                                      sizeof d->version, &ms, &timed) == 0)
            d->probe_ms = ms;
    }
}

static void ccl_probe_summary(const struct zcl_contrib_probe_result *host,
                              char *dst, size_t cap)
{
    const char *mode = "PATCH_ONLY_OFFLOAD";
    const char *drv = host->preferred_driver[0] ? host->preferred_driver : "-";
    int inst = 0, i, n = host->driver_count;
    if (host->recommended_mode == ZCL_COMPUTE_LOCAL_VERIFY) mode = "LOCAL_VERIFY";
    if (n > 7) n = 7;
    for (i = 0; i < n; i++)
        if (host->drivers[i].installed) inst++;
    snprintf(dst, cap,
             "os=%s arch=%s cores=%d ram=%d/%d MiB disk=%d GiB c23=%s git=%s "
             "make=%s mode=%s driver=%s installed=%d/%d\n",
             host->os, host->arch, host->cpu_logical_cores, host->ram_avail_mb,
             host->ram_total_mb, host->disk_free_gb,
             host->c23_compiler_ok ? "yes" : "no", host->git_ok ? "yes" : "no",
             host->make_ok ? "yes" : "no", mode, drv, inst, host->driver_count);
}

static int ccl_probe_publish(struct zcl_command_reply *reply,
                             const struct zcl_contrib_probe_result *host)
{
    char *body = zcl_reply_alloc(reply, CCL_PROBE_JSON, "contrib.probe.json");
    char summary[320];
    if (!body || !zcl_contrib_probe_format_json(host, body, CCL_PROBE_JSON))
        return 0;
    json_free(&reply->data);
    if (!json_read(&reply->data, body, strlen(body)) || reply->data.type != JSON_OBJ)
        return 0;
    ccl_probe_summary(host, summary, sizeof summary);
    return json_push_kv_str(&reply->data, "summary", summary);
}

void zcl_native_handle_fleet_contrib_probe(const struct zcl_command_request *request,
                                           struct zcl_command_reply *reply)
{
    struct zcl_contrib_probe_result host;
    int versions = 0;
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_probe.v1";
    if (!ccl_flag(request->input, "versions", &versions, 0)) {
        ccl_fail(reply, "CONTRIB_PROBE_BAD_INPUT",
                 "versions must be a boolean. Omit it for a fast probe.");
        return;
    }
    zcl_contrib_probe_host(&host);
    if (versions) ccl_probe_versions(&host);
    if (!ccl_probe_publish(reply, &host))
        ccl_fail(reply, "CONTRIB_PROBE_RESULT",
                 "Could not build the host probe.");
}

static int ccl_pause_args(const struct json_value *in, char *dir, size_t dcap,
                          int *immediate, char *reason, size_t rcap)
{
    const char *explicit = NULL;
    const char *got = NULL;
    if (!ccl_opt_str(in, "state_dir", &explicit)) return 0;
    if (!ccl_state_dir(explicit, dir, dcap)) return 0;
    if (!ccl_flag(in, "immediate", immediate, 0)) return 0;
    if (!ccl_opt_str(in, "reason", &got)) return 0;
    if (!got) got = "operator_pause";
    if (!ccl_reason_ok(got)) return 0;
    return snprintf(reason, rcap, "%s", got) > 0;
}

static int ccl_pause_dir(const char *dir)
{
    int kind = ccl_kind(dir);
    if (kind == CCL_KIND_ABSENT)
        return platform_private_directory_ensure(dir) ? 1 : 0;
    return kind == CCL_KIND_DIR;
}

static int ccl_pause_publish(struct zcl_command_reply *reply, int immediate,
                             const char *reason, const char *path)
{
    struct json_value *data = &reply->data;
    return json_push_kv_str(data, "schema", "zcl.contrib_pause.v1") &&
           json_push_kv_bool(data, "paused", true) &&
           json_push_kv_bool(data, "immediate", immediate != 0) &&
           json_push_kv_str(data, "reason", reason) &&
           json_push_kv_str(data, "pause_path", path);
}

void zcl_native_handle_fleet_contrib_pause(const struct zcl_command_request *request,
                                           struct zcl_command_reply *reply)
{
    char dir[CCL_PATH_MAX], path[CCL_PATH_MAX], reason[64];
    int immediate = 0, kind;
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_pause.v1";
    if (!ccl_pause_args(request->input, dir, sizeof dir, &immediate, reason,
                        sizeof reason)) {
        ccl_fail(reply, "CONTRIB_PAUSE_BAD_INPUT",
                 "state_dir, immediate, and reason must be safe. Reason is 1 to 63 printable characters.");
        return;
    }
    if (!ccl_pause_dir(dir) || !ccl_join(path, sizeof path, dir, "pause.sentinel")) {
        ccl_fail(reply, "CONTRIB_PAUSE_REFUSED",
                 "Could not prepare the volunteer state directory.");
        return;
    }
    kind = ccl_kind(path);
    if ((kind != CCL_KIND_ABSENT && kind != CCL_KIND_FILE) ||
        !zcl_contrib_pause_set(path, immediate != 0, reason) ||
        !ccl_pause_publish(reply, immediate, reason, path))
        ccl_fail(reply, "CONTRIB_PAUSE_REFUSED",
                 "Could not write the pause sentinel. A symlink is refused.");
}

static int ccl_resume_publish(struct zcl_command_reply *reply, const char *path)
{
    struct json_value *data = &reply->data;
    return json_push_kv_str(data, "schema", "zcl.contrib_resume.v1") &&
           json_push_kv_bool(data, "paused", false) &&
           json_push_kv_str(data, "pause_path", path);
}

void zcl_native_handle_fleet_contrib_resume(const struct zcl_command_request *request,
                                            struct zcl_command_reply *reply)
{
    char dir[CCL_PATH_MAX], path[CCL_PATH_MAX];
    const char *explicit = NULL;
    int kind;
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_resume.v1";
    if (!ccl_opt_str(request->input, "state_dir", &explicit) ||
        !ccl_state_dir(explicit, dir, sizeof dir) ||
        !ccl_join(path, sizeof path, dir, "pause.sentinel")) {
        ccl_fail(reply, "CONTRIB_RESUME_BAD_INPUT",
                 "state_dir must be a safe path with no '..' or control characters.");
        return;
    }
    kind = ccl_kind(path);
    if ((kind != CCL_KIND_ABSENT && kind != CCL_KIND_FILE) ||
        !zcl_contrib_pause_clear(path) || !ccl_resume_publish(reply, path))
        ccl_fail(reply, "CONTRIB_RESUME_REFUSED",
                 "Could not clear the pause sentinel. A symlink is refused.");
}
