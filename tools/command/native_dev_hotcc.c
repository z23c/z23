/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Native z23-dev dev.hotcc.status and dev.hotcc.daemon command handlers. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "command/native_command.h"
#include "command/native_json_input.h"
#include "json/json.h"

#if defined(ZCL_DEV_BUILD) && !defined(_WIN32)
#include "devloop_game_module_build.h"
#if defined(ZCL_SKYCOMBAT_ABSENT) || !__has_include("game_module_abi.h")
#define ZGM_BUILD_ABI_V1 1u
#define ZGM_BUILD_SYMBOL "zgm_module_manifest"
#else
#include "game_module_abi.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static const char k_hotcc_default_plan[] =
    "build/skycombat/openworld-module-plan.txt";
static const char k_hotcc_default_cache[] = "build/hotcc-cache";
static const char k_hotcc_default_publish[] = "build/hotcc-live";

static size_t hotcc_cmd_default_jobs(void)
{
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus < 1)
        return 1u;
    return cpus < 8 ? (size_t)cpus : 8u;
}

static bool hotcc_cmd_find_on_path(const char *name, char out[PATH_MAX])
{
    out[0] = '\0';
    if (!name || !name[0])
        return false;
    const char *dirs = getenv("PATH");
    size_t name_len = strlen(name);
    while (dirs && *dirs) {
        size_t len = strcspn(dirs, ":");
        if (*dirs == '/' && len + name_len + 2u <= PATH_MAX) {
            memcpy(out, dirs, len);
            out[len] = '/';
            memcpy(out + len + 1u, name, name_len + 1u);
            if (access(out, X_OK) == 0)
                return true;
        }
        dirs += len;
        if (*dirs)
            ++dirs;
    }
    out[0] = '\0';
    return false;
}

struct hotcc_cmd_plan_info {
    bool present;
    char cc[256];
    char linker[64];
    char pch_src[256];
    char compiler_id[256];
};

static void hotcc_cmd_copy_field(char *dst, size_t cap, const char *val,
                                 size_t len)
{
    if (!cap)
        return;
    if (len >= cap)
        len = cap - 1u;
    memcpy(dst, val, len);
    dst[len] = '\0';
}

static void hotcc_cmd_parse_plan_line(const char *p, size_t line_len,
                                      struct hotcc_cmd_plan_info *info)
{
    if (line_len > 3u && strncmp(p, "CC=", 3u) == 0)
        hotcc_cmd_copy_field(info->cc, sizeof(info->cc), p + 3u,
                             line_len - 3u);
    else if (line_len > 12u && strncmp(p, "LINKER_FLAG=", 12u) == 0)
        hotcc_cmd_copy_field(info->linker, sizeof(info->linker), p + 12u,
                             line_len - 12u);
    else if (line_len > 8u && strncmp(p, "PCH_SRC=", 8u) == 0)
        hotcc_cmd_copy_field(info->pch_src, sizeof(info->pch_src), p + 8u,
                             line_len - 8u);
    else if (line_len > 12u && strncmp(p, "COMPILER_ID=", 12u) == 0)
        hotcc_cmd_copy_field(info->compiler_id, sizeof(info->compiler_id),
                             p + 12u, line_len - 12u);
}

static bool hotcc_cmd_valid_plan_path(const char *path)
{
    if (!path || !path[0])
        return false;
    for (const char *p = path; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u || c == 0x7fu)
            return false;
    }
    const char *p = path;
    while (*p) {
        const char *sep = p;
        while (*sep && *sep != '/' && *sep != '\\')
            ++sep;
        if ((size_t)(sep - p) == 2u && p[0] == '.' && p[1] == '.')
            return false;
        if (!*sep)
            break;
        p = sep + 1;
    }
    return true;
}

static size_t hotcc_cmd_read_reg_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return 0;
    }
    size_t n = 0;
    while (n + 1u < cap) {
        ssize_t r = read(fd, buf + n, cap - 1u - n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            n = 0;
            break;
        }
        if (r == 0)
            break;
        n += (size_t)r;
    }
    (void)close(fd);
    return n;
}

static void hotcc_cmd_read_plan(const char *path,
                                struct hotcc_cmd_plan_info *info)
{
    memset(info, 0, sizeof(*info));
    if (!hotcc_cmd_valid_plan_path(path))
        return;
    char buf[4096];
    size_t n = hotcc_cmd_read_reg_file(path, buf, sizeof(buf));
    if (n == 0 || memchr(buf, '\0', n) != NULL)
        return;
    buf[n] = '\0';
    for (const char *p = buf; *p;) {
        const char *nl = strchr(p, '\n');
        size_t line_len = nl ? (size_t)(nl - p) : strlen(p);
        if (line_len > 0u && p[line_len - 1u] == '\r')
            --line_len;
        hotcc_cmd_parse_plan_line(p, line_len, info);
        if (!nl)
            break;
        p = nl + 1;
    }
    if (info->cc[0] != '\0' && info->compiler_id[0] != '\0')
        info->present = true;
    else
        memset(info, 0, sizeof(*info));
}

static const char *hotcc_cmd_opt_str(const struct json_value *in,
                                     const char *key, const char *fallback)
{
    const char *val = json_get_str(json_get(in, key));
    return (val && val[0]) ? val : fallback;
}
#endif

void zcl_native_handle_dev_hotcc_status(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!reply)
        return;
#if !defined(ZCL_DEV_BUILD) || defined(_WIN32)
    (void)request;
    zcl_command_reply_fail(
        reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_BLOCKED,
        "DEV_BUILD_REQUIRED", "dispatch", false, false,
        "streaming hot-compiler inspection requires a POSIX dev build",
        "make dev-bin, then z23-dev dev hotcc status");
#else
    const struct json_value *in = request ? request->input : NULL;
    const char *plan_path = hotcc_cmd_opt_str(in, "plan", k_hotcc_default_plan);
    if (!hotcc_cmd_valid_plan_path(plan_path)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "HOTCC_INVALID_PLAN", "normalize", false, false,
            "plan path must not contain traversal segments or control characters",
            "z23-dev dev hotcc status");
        return;
    }
    struct hotcc_cmd_plan_info plan;
    hotcc_cmd_read_plan(plan_path, &plan);

    char clang_path[PATH_MAX], lld_path[PATH_MAX], mingw_path[PATH_MAX];
    bool clang_ready = hotcc_cmd_find_on_path("clang-23", clang_path) ||
                       hotcc_cmd_find_on_path("clang", clang_path);
    bool lld_ready = hotcc_cmd_find_on_path("ld.lld", lld_path) ||
                     hotcc_cmd_find_on_path("lld", lld_path);
    bool mingw_ready =
        hotcc_cmd_find_on_path("x86_64-w64-mingw32-gcc", mingw_path);

    struct json_value targets;
    json_init(&targets);
    json_set_array(&targets);
    struct json_value t_linux;
    json_init(&t_linux);
    json_set_str(&t_linux, "linux");
    (void)json_push_back(&targets, &t_linux);
    json_free(&t_linux);
    if (mingw_ready) {
        struct json_value t_win;
        json_init(&t_win);
        json_set_str(&t_win, "win64");
        (void)json_push_back(&targets, &t_win);
        json_free(&t_win);
    }

    (void)json_push_kv_str(&reply->data, "schema", "zcl.dev_hotcc_status.v1");
    (void)json_push_kv_str(&reply->data, "stream_schema", "zhotcc.stream.v1");
    (void)json_push_kv_str(&reply->data, "daemon_schema",
                           "zcl.hotcc_daemon.v1");
    (void)json_push_kv_int(&reply->data, "abi_version",
                           (int64_t)ZGM_BUILD_ABI_V1);
    (void)json_push_kv_str(&reply->data, "abi_symbol", ZGM_BUILD_SYMBOL);
    (void)json_push_kv_str(&reply->data, "plan_path", plan_path);
    (void)json_push_kv_bool(&reply->data, "plan_present", plan.present);
    (void)json_push_kv_str(&reply->data, "plan_compiler", plan.cc);
    (void)json_push_kv_str(&reply->data, "plan_compiler_id", plan.compiler_id);
    (void)json_push_kv_str(&reply->data, "plan_linker", plan.linker);
    (void)json_push_kv_str(&reply->data, "plan_pch_src", plan.pch_src);
    (void)json_push_kv_bool(&reply->data, "clang_ready", clang_ready);
    (void)json_push_kv_str(&reply->data, "clang_path", clang_path);
    (void)json_push_kv_bool(&reply->data, "lld_ready", lld_ready);
    (void)json_push_kv_str(&reply->data, "lld_path", lld_path);
    (void)json_push_kv_bool(&reply->data, "mingw_ready", mingw_ready);
    (void)json_push_kv_str(&reply->data, "mingw_path", mingw_path);
    (void)json_push_kv(&reply->data, "targets", &targets);
    json_free(&targets);
    (void)json_push_kv_bool(&reply->data, "ready", plan.present && clang_ready);
    (void)json_push_kv_str(
        &reply->data, "next_command",
        plan.present
            ? "z23-dev dev hotcc daemon --cache-dir=build/hotcc-cache "
              "--publish-dir=build/hotcc-live --pch"
            : "make -f apps/skycombat/skycombat.mk openworld-module-plan");
#endif
}

void zcl_native_handle_dev_hotcc_daemon(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!reply)
        return;
#if !defined(ZCL_DEV_BUILD) || defined(_WIN32)
    (void)request;
    zcl_command_reply_fail(
        reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_BLOCKED,
        "DEV_BUILD_REQUIRED", "dispatch", false, false,
        "streaming C23 hot-compiler daemon requires a POSIX dev build",
        "make dev-bin, then z23-dev dev hotcc daemon");
#else
    const struct json_value *in = request ? request->input : NULL;
    const char *plan = hotcc_cmd_opt_str(in, "plan", k_hotcc_default_plan);
    const char *cache_dir =
        hotcc_cmd_opt_str(in, "cache_dir", k_hotcc_default_cache);
    const char *publish_dir =
        hotcc_cmd_opt_str(in, "publish_dir", k_hotcc_default_publish);
    const struct json_value *pch_v = json_get(in, "pch");
    bool pch = pch_v && pch_v->type == JSON_BOOL && json_get_bool(pch_v);
    int64_t jobs_i =
        zcl_native_input_int(in, "jobs", (int64_t)hotcc_cmd_default_jobs());
    if (jobs_i < 1 || jobs_i > 64) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "HOTCC_INVALID_JOBS", "normalize", false, false,
            "jobs must be an integer between 1 and 64",
            "z23-dev dev hotcc daemon --jobs=4");
        return;
    }

    zcl_native_envelope_to_stderr();
    struct zcl_game_module_daemon_options dopt = {
        .plan = plan,
        .cache_dir = cache_dir,
        .publish_dir = publish_dir,
        .jobs = (size_t)jobs_i,
        .pch = pch,
    };
    int rc = zcl_game_module_daemon_run(&dopt);
    if (rc != 0) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED,
            rc == 2 ? ZCL_COMMAND_EXIT_INVALID : ZCL_COMMAND_EXIT_FAILED,
            rc == 2 ? "HOTCC_INVALID_OPTIONS" : "HOTCC_DAEMON_FAILED", "serve",
            false, false,
            rc == 2 ? "invalid hot-compiler daemon plan, cache_dir, or publish_dir"
                    : "streaming C23 hot-compiler daemon exited with an error",
            "z23-dev dev hotcc status");
        return;
    }
    (void)json_push_kv_str(&reply->data, "schema", "zcl.dev_hotcc_daemon.v1");
    (void)json_push_kv_str(&reply->data, "status", "stopped");
    (void)json_push_kv_str(&reply->data, "plan", plan);
    (void)json_push_kv_str(&reply->data, "cache_dir", cache_dir);
    (void)json_push_kv_str(&reply->data, "publish_dir", publish_dir);
    (void)json_push_kv_bool(&reply->data, "pch", pch);
    (void)json_push_kv_int(&reply->data, "jobs", jobs_i);
#endif
}
