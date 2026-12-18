/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Report local enumeration separately from live compute evidence.
 */
#include "command/native_command.h"
#include "json/json.h"
#include "ports/zgpu_port.h"

#ifdef __linux__
#include <errno.h>
#include <unistd.h>
#endif

/* Leave room for escaped device names in ZCL_COMMAND_LARGE_LIST_BUDGET. */
enum { GPU_ROWS = 64 };

static const char *gpu_vendor(uint32_t id)
{
    switch (id) {
    case 0x10de: return "NVIDIA";
    case 0x1002: return "AMD";
    case 0x8086: return "Intel";
    case 0x106b: return "Apple";
    case 0x5143: return "Qualcomm Adreno";
    case 0x13b5: return "ARM Mali";
    case 0x10005: return "Mesa/Lavapipe";
    case 0x1414: return "Microsoft";
    default: return "Unknown";
    }
}

static const char *gpu_type(enum zgpu_device_type type)
{
    switch (type) {
    case ZGPU_DEVICE_INTEGRATED: return "integrated";
    case ZGPU_DEVICE_DISCRETE: return "discrete";
    case ZGPU_DEVICE_VIRTUAL: return "virtual";
    case ZGPU_DEVICE_CPU: return "cpu";
    default: return "other";
    }
}

static bool gpu_hardware(enum zgpu_device_type type)
{
    return type == ZGPU_DEVICE_INTEGRATED || type == ZGPU_DEVICE_DISCRETE;
}

static const char *gpu_status(int status)
{
    switch (status) {
    case ZGPU_PROBE_OK: return "ok";
    case ZGPU_PROBE_UNAVAILABLE: return "unavailable";
    case ZGPU_PROBE_PARTIAL: return "partial";
    default: return "error";
    }
}

static const char *gpu_qualification(int status)
{
    switch (status) {
    case ZGPU_PROBE_UNSUPPORTED: return "unsupported";
    case ZGPU_PROBE_MISMATCH: return "mismatch";
    case ZGPU_PROBE_INVALID: return "invalid";
    default: return gpu_status(status);
    }
}

static bool gpu_render_node(struct json_value *out)
{
#ifdef __linux__
    if (access("/dev/dri/renderD128", R_OK | W_OK) == 0)
        return json_push_kv_str(out, "render_node_access", "ok");
    if (errno == EACCES)
        return json_push_kv_str(out, "render_node_access", "eacces") &&
               json_push_kv_str(out, "remediation", "sudo usermod -aG render $USER");
    return json_push_kv_str(out, "render_node_access", errno == ENOENT ? "absent" : "error");
#else
    (void)out;
    return true;
#endif
}

static bool gpu_identity(struct json_value *out, const struct zgpu_adapter_info *a)
{
    return json_push_kv_str(out, "device_name", a->device_name) &&
           json_push_kv_str(out, "vendor_name", gpu_vendor(a->vendor_id)) &&
           json_push_kv_str(out, "device_type", gpu_type(a->device_type));
}

static const char *gpu_enumeration(const struct zgpu_adapter_info *a)
{
    return a->evidence == ZGPU_EVIDENCE_ENUMERATED ? "enumerated" : "none";
}

static bool gpu_append(struct json_value *rows, const struct zgpu_adapter_info *a,
                       size_t index)
{
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = json_push_kv_int(&row, "index", (int64_t)index) &&
              json_push_kv_int(&row, "vendor_id", a->vendor_id) &&
              json_push_kv_int(&row, "device_id", a->device_id) &&
              gpu_identity(&row, a) &&
              json_push_kv_int(&row, "api_version", a->api_version) &&
              json_push_kv_int(&row, "vram_bytes", (int64_t)a->vram_bytes) &&
              json_push_kv_int(&row, "max_workgroup_x", a->max_workgroup_x) &&
              json_push_kv_bool(&row, "supports_compute", a->supports_compute) &&
              json_push_kv_str(&row, "evidence", gpu_enumeration(a)) &&
              json_push_kv_bool(&row, "hardware_verified", false) &&
              json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

static void gpu_reply_error(struct zcl_command_reply *reply)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                           "OUT_OF_MEMORY", "encode", true, false,
                           "Could not encode the GPU result.", "ops.gpu");
}

void zcl_native_handle_gpu_status(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    (void)request;
    struct zgpu_adapter_info adapters[GPU_ROWS];
    size_t count = 0;
    int status = zgpu_port_probe(adapters, GPU_ROWS, &count);
    struct json_value rows = {0};
    json_set_array(&rows);
    int64_t hardware = 0;
    bool ok = true;
    for (size_t i = 0; i < count && ok; ++i) {
        hardware += gpu_hardware(adapters[i].device_type);
        ok = gpu_append(&rows, &adapters[i], i);
    }
    struct json_value *out = &reply->data;
    if (!ok || !json_push_kv_str(out, "probe_status", gpu_status(status)) ||
        !json_push_kv_int(out, "adapter_count", (int64_t)count) ||
        !json_push_kv_int(out, "hardware_gpu_count", hardware) ||
        !json_push_kv_bool(out, "cpu_fallback_available", true) ||
        !gpu_render_node(out) || !json_push_kv(out, "adapters", &rows))
        gpu_reply_error(reply);
    json_free(&rows);
}

void zcl_native_handle_gpu_qualify(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(request->input, "adapter");
    int64_t index = value ? json_get_int(value) : 0;
    struct zgpu_adapter_info adapters[GPU_ROWS];
    size_t count = 0;
    int probe = zgpu_port_probe(adapters, GPU_ROWS, &count);
    if (index < 0 || (uint64_t)index >= count) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                               "INVALID_ADAPTER", "validate", false, false,
                               "Select an adapter listed by ops.gpu.status.", gpu_status(probe));
        return;
    }
    const struct zgpu_adapter_info *a = &adapters[index];
    uint64_t elapsed = 0;
    int status = zgpu_port_qualify_compute((size_t)index, &elapsed);
    bool verified = status == ZGPU_PROBE_OK;
    const char *evidence = verified ? "compute_verified" : gpu_enumeration(a);
    struct json_value *out = &reply->data;
    if (!json_push_kv_int(out, "adapter_index", index) || !gpu_identity(out, a) ||
        !json_push_kv_str(out, "qualify_status", gpu_qualification(status)) ||
        !json_push_kv_str(out, "evidence", evidence) ||
        !json_push_kv_int(out, "elapsed_us", (int64_t)elapsed) ||
        !json_push_kv_bool(out, "hardware_verified", verified && gpu_hardware(a->device_type)))
        gpu_reply_error(reply);
}
