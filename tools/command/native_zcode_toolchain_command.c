/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Agent-readable local GCC toolchain capsule identity. */

#include "command/native_command.h"
#include "command/native_app_compose.h"
#include "command/native_zcode_join.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/os_proc.h"
#include "util/spawn.h"
#include "vcs/build_action.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static bool ztc_first_line(const char *const argv[], char *out, size_t cap)
{
    if (!argv || !out || cap == 0) return false;
    if (zcl_spawn_capture(argv, out, cap, 10000) != 0 || !out[0])
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
}

static bool ztc_verifier_name(const char **name_out)
{
    static const char *const names[] = {
        "z23-package-verify-dev",
        "z23-package-verify",
        "zclassic23-package-verify-dev",
        "zclassic23-package-verify",
    };
    char exe[4096], path[4400];
    if (!os_proc_exe_path(exe, sizeof(exe))) return false;
    char *deleted = strstr(exe, " (deleted)");
    if (deleted) *deleted = '\0';
    char *slash = strrchr(exe, '/');
    if (!slash) return false;
    *slash = '\0';
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int n = snprintf(path, sizeof(path), "%s/%s", exe, names[i]);
        if (n > 0 && (size_t)n < sizeof(path) && access(path, X_OK) == 0) {
            if (name_out) *name_out = names[i];
            return true;
        }
    }
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int n = snprintf(path, sizeof(path), "build/bin/%s", names[i]);
        if (n > 0 && (size_t)n < sizeof(path) && access(path, X_OK) == 0) {
            if (name_out) *name_out = names[i];
            return true;
        }
    }
    return false;
}

static bool ztc_show_input_rejected(const struct zcl_command_request *request)
{
    return request->input && (request->input->type != JSON_OBJ ||
                              request->input->num_children != 0);
}

static bool ztc_supplied_capsule(const struct json_value *input,
                                 struct vcs_toolchain_capsule_v1 *capsule,
                                 uint8_t root[32])
{
    static const char *const fields[] = {
        "compiler_driver_sha3", "compiler_backend_sha3", "assembler_sha3",
        "sysroot_sha3", "target_probes_sha3", "abi_files_sha3", "link_files_sha3",
        "target", "expected_target"
    };
    uint8_t *digests[] = {
        capsule->compiler_driver_sha3, capsule->compiler_backend_sha3,
        capsule->assembler_sha3, capsule->sysroot_sha3,
        capsule->target_probes_sha3, capsule->abi_files_sha3, capsule->link_files_sha3
    };
    if (!input || input->type != JSON_OBJ || input->num_children != 9)
        return false;
    for (size_t i = 0; i < input->num_children; ++i) {
        /* Exactly nine children and all nine distinct names present also
         * rules out duplicates, without a second key traversal. */
        const struct json_value *value = json_get(input, fields[i]);
        if (!value || value->type != JSON_STR) return false;
        if (i < 7 && !zcl_hex_decode_lower(json_get_str(value), digests[i], 32))
            return false;
    }
    const char *target = json_get_str(json_get(input, "target"));
    if (strlen(target) >= sizeof(capsule->target)) return false;
    memcpy(capsule->target, target, strlen(target) + 1);
    return vcs_toolchain_capsule_v1_observed_root(
        capsule, json_get_str(json_get(input, "expected_target")), root);
}

static void ztc_observe_supplied(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    struct vcs_toolchain_capsule_v1 capsule = {0};
    uint8_t root[32];
    if (!ztc_supplied_capsule(request->input, &capsule, root)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_TOOLCHAIN_SHOW_INPUT", "observe", false, false,
            "supply exactly seven lowercase 64-hex component digests, target, "
            "and an equal supported canonical expected_target",
            "zcode.work.toolchain");
        return;
    }
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.zcode_toolchain_show.v1") ||
        !json_push_kv_str(&reply->data, "capsule_root", hex) ||
        !json_push_kv_str(&reply->data, "target", capsule.target) ||
        !json_push_kv_str(&reply->data, "source", "supplied") ||
        !json_push_kv_bool(&reply->data, "execution_attested", false)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "TOOLCHAIN_OBSERVATION_FAILED", "observe", false, false,
            "Could not prepare the compiler identity results. Close unused apps, then try again.",
            "zcode.work.toolchain");
    }
}

static int ztc_toolchain_capsule_status(
    struct vcs_toolchain_capsule_v1 *capsule, uint8_t root[32])
{
    if (!vcs_toolchain_capsule_v1_capture(capsule))
        return -1;
    if (!vcs_toolchain_capsule_v1_root(capsule, root))
        return -1;
    return 0;
}

static const char *ztc_target_string(
    const struct vcs_toolchain_capsule_v1 *capsule)
{
    return capsule->target[0] ? capsule->target : VCS_BUILD_TARGET_V1;
}

static const char *ztc_blocker_reason(bool verifier_present, bool joined)
{
    if (!verifier_present) return "VERIFIER_MISSING";
    if (!joined) return "NOT_JOINED";
    return "NONE";
}

static bool ztc_verifier_name_reported(bool verifier_present,
                                       const char *verifier_name)
{
    return verifier_present && verifier_name[0];
}

static const char *ztc_next_safe_command(bool joined)
{
    /* Stable command-leaf selector; next_action carries the pasteable CLI. */
    return !joined ? "join" : "zcode work toolchain";
}

static bool ztc_datadir_has_control(const char *datadir)
{
    for (const unsigned char *p = (const unsigned char *)datadir; *p; p++)
        if (*p < 32u || *p == 127u)
            return true;
    return false;
}

static const char *ztc_join_hint_too_long(void)
{
    return "Safe join command unavailable: selected datadir is too long to "
           "render. Shorten the path, then invoke z23 with -datadir=<path> "
           "before join.";
}

static const char *ztc_join_hint_control(void)
{
    return "Safe join command unavailable: selected datadir contains a "
           "control character. Choose a path without control characters, "
           "then invoke z23 with -datadir=<path> before join.";
}

static const char *ztc_next_action(bool joined, bool verifier_present,
                                   char *buf, size_t cap)
{
    /* A live package-host flag does not prove the durable config also carries
     * buildworker=1. `z23 join` is idempotent and detects the compiler before
     * writing that fact, so it is the truthful action until both live flags
     * prove this process joined compile work. Put the global option before
     * the command so ParseParameters honors it, and escape it as one shell
     * argument. Never fall back to a bare join when a selected path cannot
     * be rendered safely. */
    if (!joined) {
        const char *dd = zcl_native_command_datadir();
        if (!dd || !dd[0]) {
            int n = snprintf(buf, cap, "z23 join");
            return n >= 0 && (size_t)n < cap
                ? buf : ztc_join_hint_too_long();
        }
        char shell_datadir[1024];
        if (ztc_datadir_has_control(dd))
            return ztc_join_hint_control();
        if (!zcl_app_hint_word(shell_datadir, sizeof(shell_datadir), dd))
            return ztc_join_hint_too_long();
        int n = snprintf(buf, cap, "z23 -datadir=%s join", shell_datadir);
        if (n < 0 || (size_t)n >= cap)
            return ztc_join_hint_too_long();
        return buf;
    }
    if (!verifier_present)
        return "Place z23-package-verify next to this binary, then rerun "
               "zcode work toolchain. A worker cannot prove without the "
               "confined verifier.";
    return "Compare capsule_root with zcode work toolchain on the proving "
           "node. Independent compile evidence needs the same capsule.";
}

void zcl_native_handle_zcode_toolchain_show(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    if (ztc_show_input_rejected(request)) {
        ztc_observe_supplied(request, reply);
        return;
    }
    struct vcs_toolchain_capsule_v1 capsule;
    uint8_t root[32];
    if (ztc_toolchain_capsule_status(&capsule, root) != 0) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "TOOLCHAIN_CAPTURE_FAILED", "status", false, false,
            "the fixed GCC toolchain capsule could not be captured",
            "zcode.work.toolchain");
        return;
    }
    char capsule_hex[65], machine[256], full_version[256], as_version[512];
    zcl_hex_encode(root, 32, capsule_hex);
    machine[0] = '\0';
    full_version[0] = '\0';
    as_version[0] = '\0';
    {
        const char *const cc_machine[] = { VCS_BUILD_COMPILER_V1, "-dumpmachine",
                                           NULL };
        const char *const cc_full[] = { VCS_BUILD_COMPILER_V1, "-dumpfullversion",
                                        NULL };
        const char *const as_ver[] = { "/usr/bin/as", "--version", NULL };
        (void)ztc_first_line(cc_machine, machine, sizeof(machine));
        (void)ztc_first_line(cc_full, full_version, sizeof(full_version));
        (void)ztc_first_line(as_ver, as_version, sizeof(as_version));
    }
    (void)json_push_kv_str(&reply->data, "schema", "zcl.zcode_toolchain_show.v1");
    if (!json_push_kv_str(&reply->data, "source", "host_capture")) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "TOOLCHAIN_OBSERVATION_FAILED", "status", false, false,
            "could not label the host capsule observation",
            "zcode.work.toolchain");
        return;
    }
    (void)json_push_kv_str(&reply->data, "capsule_root", capsule_hex);
    (void)json_push_kv_str(&reply->data, "target", ztc_target_string(&capsule));
    (void)json_push_kv_str(&reply->data, "compiler", VCS_BUILD_COMPILER_V1);
    if (machine[0])
        (void)json_push_kv_str(&reply->data, "dumpmachine", machine);
    if (full_version[0])
        (void)json_push_kv_str(&reply->data, "dumpfullversion", full_version);
    if (as_version[0])
        (void)json_push_kv_str(&reply->data, "assembler_version", as_version);
    const char *verifier_name = "";
    bool verifier_present = ztc_verifier_name(&verifier_name);
    struct zcl_zcode_join_posture join;
    if (!zcl_zcode_join_posture_fill(&join)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "JOIN_POSTURE_FAILED", "status", false, false,
            "the Commons join posture could not be read",
            "zcode.work.toolchain");
        return;
    }
    const char *blocker = ztc_blocker_reason(verifier_present, join.joined);
    (void)json_push_kv_bool(&reply->data, "verifier_present", verifier_present);
    (void)json_push_kv_bool(&reply->data, "can_prove", verifier_present);
    if (!zcl_zcode_join_posture_push_json(&reply->data, &join)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "JOIN_POSTURE_FAILED", "status", false, false,
            "the Commons join posture could not be rendered",
            "zcode.work.toolchain");
        return;
    }
    (void)json_push_kv_str(&reply->data, "blocker", blocker);
    if (ztc_verifier_name_reported(verifier_present, verifier_name))
        (void)json_push_kv_str(&reply->data, "verifier_name", verifier_name);
    char next[1024];
    const char *next_action =
        ztc_next_action(join.joined, verifier_present, next, sizeof(next));
    (void)json_push_kv_str(&reply->data, "next_action", next_action);
    (void)json_push_kv_str(&reply->data, "next_safe_command",
                           ztc_next_safe_command(join.joined));
}
