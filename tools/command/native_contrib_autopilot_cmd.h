/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.autopilot, the set-and-forget volunteer CLI leaf. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_CMD_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_CMD_H

#include "kernel/command_registry.h"

void zcl_native_handle_fleet_contrib_autopilot(
    const struct zcl_command_request *req, struct zcl_command_reply *rep);

#endif
