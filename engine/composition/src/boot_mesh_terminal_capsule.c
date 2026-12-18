/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Render bounded mesh terminal grant and close evidence capsules. */

#include "config/boot_mesh_terminal.h"
#include "json/json.h"
#include "util/log_macros.h"

#include <string.h>

/* Replace oversized capsules with a complete deterministic marker. */
static bool terminal_capsule_commit(struct json_value *capsule,
                                    uint8_t out[MESH_TERMINAL_CAPSULE_MAX],
                                    size_t *out_len)
{
    static const char oversize[] =
        "{\"schema\":\"zcl.terminal_capsule.v1\",\"capsule_oversize\":true}";
    size_t needed = json_write(capsule, NULL, 0);
    if (needed == 0 || needed > MESH_TERMINAL_CAPSULE_MAX) {
        json_free(capsule);
        if (sizeof(oversize) - 1 > MESH_TERMINAL_CAPSULE_MAX) {
            LOG_ERROR("net.mesh_terminal", "oversize marker exceeds the cap");
            return false;
        }
        memcpy(out, oversize, sizeof(oversize) - 1);
        *out_len = sizeof(oversize) - 1;
        return true;
    }
    char buffer[MESH_TERMINAL_CAPSULE_MAX + 1];
    size_t written = json_write(capsule, buffer, sizeof(buffer));
    json_free(capsule);
    if (written != needed) {
        LOG_ERROR("net.mesh_terminal", "capsule serialization truncated");
        return false;
    }
    memcpy(out, buffer, needed);
    *out_len = needed;
    return true;
}

bool boot_mesh_terminal_render_grant_capsule_marked(
    const char *marker, uint8_t out[MESH_TERMINAL_CAPSULE_MAX],
    size_t *out_len)
{
    if (!out || !out_len)
        return false;
    *out_len = 0;
    struct json_value capsule;
    json_init(&capsule);
    json_set_object(&capsule);
    bool rendered =
        json_push_kv_str(&capsule, "schema", "zcl.terminal_grant.v1") &&
        json_push_kv_int(&capsule, "max_lifetime_s",
                         (int64_t)MESH_TERMINAL_SERVICE_LIFETIME_SECONDS) &&
        json_push_kv_int(&capsule, "idle_seconds",
                         (int64_t)MESH_TERMINAL_SERVICE_IDLE_SECONDS) &&
        json_push_kv_int(&capsule, "max_bytes_in",
                         (int64_t)MESH_TERMINAL_SERVICE_MAX_BYTES_IN) &&
        json_push_kv_int(&capsule, "max_bytes_out",
                         (int64_t)boot_mesh_terminal_max_bytes_out());
    if (rendered && marker)
        rendered = json_push_kv_str(&capsule, "terminal_confinement", marker);
    if (!rendered) {
        json_free(&capsule);
        LOG_ERROR("net.mesh_terminal", "grant capsule render refused");
        return false;
    }
    return terminal_capsule_commit(&capsule, out, out_len);
}

/* worker-exited carries exactly one status; every other reason carries
 * none. */
static bool terminal_close_status_valid(enum mesh_terminal_close_reason reason,
                                        int exit_code, int signal)
{
    bool has_exit = exit_code >= 0;
    bool has_signal = signal != 0;
    if (exit_code < -1 || exit_code > 255 || signal < 0 || signal > 64)
        return false;
    if (reason == MESH_TERMINAL_CLOSE_WORKER_EXITED)
        return has_exit != has_signal;
    return !has_exit && !has_signal;
}

/* Shared body: writes "exit_code" when >= 0 and "signal" when > 0. */
static bool terminal_render_close(uint64_t bytes_in, uint64_t bytes_out,
                                  uint64_t duration_seconds,
                                  enum mesh_terminal_close_reason reason,
                                  int exit_code, int signal,
                                  uint8_t out[MESH_TERMINAL_CAPSULE_MAX],
                                  size_t *out_len)
{
    if (!out || !out_len || bytes_in > INT64_MAX || bytes_out > INT64_MAX ||
        duration_seconds > INT64_MAX)
        return false;
    struct json_value capsule;
    json_init(&capsule);
    json_set_object(&capsule);
    bool rendered =
        json_push_kv_str(&capsule, "schema", "zcl.terminal_close_evidence.v1") &&
        json_push_kv_int(&capsule, "bytes_in", (int64_t)bytes_in) &&
        json_push_kv_int(&capsule, "bytes_out", (int64_t)bytes_out) &&
        json_push_kv_int(&capsule, "duration_s", (int64_t)duration_seconds) &&
        json_push_kv_str(&capsule, "reason",
                         mesh_terminal_close_reason_string(reason));
    if (rendered && exit_code >= 0)
        rendered = json_push_kv_int(&capsule, "exit_code", exit_code);
    if (rendered && signal > 0)
        rendered = json_push_kv_int(&capsule, "signal", signal);
    if (!rendered) {
        json_free(&capsule);
        LOG_ERROR("net.mesh_terminal", "close capsule render refused");
        return false;
    }
    return terminal_capsule_commit(&capsule, out, out_len);
}

/* The pre-status shape: no status keys whatever the reason, exactly what a
 * node that predates the fields sends. */
bool boot_mesh_terminal_render_close_capsule(
    uint64_t bytes_in, uint64_t bytes_out, uint64_t duration_seconds,
    enum mesh_terminal_close_reason reason,
    uint8_t out[MESH_TERMINAL_CAPSULE_MAX], size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    return terminal_render_close(bytes_in, bytes_out, duration_seconds,
                                 reason, -1, 0, out, out_len);
}

bool boot_mesh_terminal_render_close_capsule_status(
    uint64_t bytes_in, uint64_t bytes_out, uint64_t duration_seconds,
    enum mesh_terminal_close_reason reason, int exit_code, int signal,
    uint8_t out[MESH_TERMINAL_CAPSULE_MAX], size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    if (!terminal_close_status_valid(reason, exit_code, signal))
        return false;
    return terminal_render_close(bytes_in, bytes_out, duration_seconds,
                                 reason, exit_code, signal, out, out_len);
}
