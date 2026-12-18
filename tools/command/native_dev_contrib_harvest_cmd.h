/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.harvest (alias contrib.harvest). */
#ifndef ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_H
#define ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_H

struct zcl_command_request;
struct zcl_command_reply;

void zcl_native_handle_dev_fleet_contrib_harvest(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

/* Fail-closed repo_root validation: shape (no control bytes, no ..
 * component, bounded length) plus a real directory; symlinks and Windows
 * reparse points are refused by the platform probe. */
int zcl_dev_contrib_harvest_repo_path_ok(const char *repo);

#endif
