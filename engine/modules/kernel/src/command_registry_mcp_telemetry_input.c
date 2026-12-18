/* Copyright 2026 Rhett Creighton - Apache-2.0
 *
 * purpose: Per-key transport type rules for the ops.telemetry.mcp.* leaves.
 *
 * Split out of command_registry_input_types.c so that file stays under its
 * file-size ceiling and cr_leaf_special_descriptor stays at the
 * cyclomatic cap: that chain's last fall-through hands the key to this
 * predicate, which owns every key of the two leaves that no general table
 * already types (the handlers are
 * tools/command/native_telemetry_mcp_command.c).
 *
 * `key` has already been confirmed present in the leaf's declared
 * `input_keys` CSV before this function runs, so a key the leaf does not
 * declare never reaches the arms below. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"

#include <stdint.h>
#include <string.h>

#define CR_MCP_TELEMETRY_PREFIX "ops.telemetry.mcp."
#define CR_MCP_TELEMETRY_PREFIX_LEN 18

bool command_registry_mcp_telemetry_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if (strncmp(spec->path, CR_MCP_TELEMETRY_PREFIX, CR_MCP_TELEMETRY_PREFIX_LEN))
        return false;
    /* Civil days, YYYY-MM-DD. */
    if (!strcmp(key, "day") || !strcmp(key, "from") || !strcmp(key, "to")) {
        out->type = JSON_STR; out->max_bytes = 10; return true;
    }
    if (!strcmp(key, "tool")) {
        out->type = JSON_STR; out->max_bytes = 64; return true;
    }
    if (!strcmp(key, "ok")) { out->type = JSON_BOOL; return true; }
    if (!strcmp(key, "limit")) {
        out->type = JSON_INT; out->minimum = 1; out->maximum = 500; return true;
    }
    if (!strcmp(key, "before_line")) {
        out->type = JSON_INT; out->minimum = 1; out->maximum = INT64_MAX; return true;
    }
    return false;
}
