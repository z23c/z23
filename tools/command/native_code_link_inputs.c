/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Expose bounded positive link-input observations through code navigation. */
#include "command/native_command.h"
#include "command/native_code_priv.h"
#include "dev_link_inputs.h"
#include <string.h>

void zcl_native_handle_code_link_inputs(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    const char *path = code_str(request, "path");
    if (!zcl_link_inputs_relative(path) || strlen(path) > 1024) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_INVALID, "INVALID_PATH", "normalize", false, false,
            "Give code link-inputs a path relative to the repository root, such as tools/command/native_code_command.c. Use / separators, omit . and .. segments, and keep the path within 1024 bytes.", "");
        return;
    }
    if (!zcl_link_inputs_query(zcl_native_source_root(request), path, &reply->data))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_INTERNAL, "LINK_INPUTS_FAILED", "render", false, false,
            "Could not prepare the observed link-input report. Retry the command.", "");
}
