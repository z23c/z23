/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.verdict (alias contrib.verdict). */
#ifndef ZCL_NATIVE_DEV_CONTRIB_VERDICT_CMD_H
#define ZCL_NATIVE_DEV_CONTRIB_VERDICT_CMD_H

#include <stdint.h>

struct json_value;
struct zcl_command_request;
struct zcl_command_reply;

enum { ZCL_DEV_CONTRIB_VERDICT_PATH_MAX = 4096 };

struct zcl_dev_contrib_verdict_req {
    char path[ZCL_DEV_CONTRIB_VERDICT_PATH_MAX];
    char card[64];
    char area[24];
    char key[65];
    char handle[33];
    char status[16];
    char commit[41];
    char reviewer[65];
    char driver[65];
    char reason[65];
    int64_t land_seq;
    int attempt;
    int64_t turnaround;
    int64_t assertions;
    int64_t defects;
    int64_t repros;
    int warnings;
    int64_t decided;
    int dry_run;
    int landed;
};

/* Fail closed. 0 rejects unknown, traversal, and out-of-range fields. */
int zcl_dev_contrib_verdict_bind(const struct json_value *obj,
                                 struct zcl_dev_contrib_verdict_req *out);

void zcl_native_handle_dev_fleet_contrib_verdict(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

#endif
