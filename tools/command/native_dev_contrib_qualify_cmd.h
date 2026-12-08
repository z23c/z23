/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.qualify (alias contrib.qualify). */
#ifndef ZCL_NATIVE_DEV_CONTRIB_QUALIFY_CMD_H
#define ZCL_NATIVE_DEV_CONTRIB_QUALIFY_CMD_H

#include <stddef.h>

struct zcl_command_request;
struct zcl_command_reply;

enum {
    ZCL_CONTRIB_QUAL_CMD_OWNED_MAX = 32,
    ZCL_CONTRIB_QUAL_CMD_PATH_MAX = 4096
};

struct zcl_dev_contrib_qual_req {
    char diff_file[ZCL_CONTRIB_QUAL_CMD_PATH_MAX];
    char owned_buf[ZCL_CONTRIB_QUAL_CMD_PATH_MAX];
    const char *owned_paths[ZCL_CONTRIB_QUAL_CMD_OWNED_MAX];
    size_t owned_count;
    size_t max_added_lines;
};

void zcl_native_handle_dev_fleet_contrib_qualify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply);

#endif
