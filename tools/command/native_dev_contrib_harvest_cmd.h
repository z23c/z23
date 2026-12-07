/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.harvest (alias contrib.harvest). */
#ifndef ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_H
#define ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_H

struct zcl_command_request;
struct zcl_command_reply;

void zcl_native_handle_dev_fleet_contrib_harvest(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

#endif
