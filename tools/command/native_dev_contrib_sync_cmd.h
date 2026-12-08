/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.sync (alias contrib.sync). */
#ifndef ZCL_NATIVE_DEV_CONTRIB_SYNC_CMD_H
#define ZCL_NATIVE_DEV_CONTRIB_SYNC_CMD_H

#include <stddef.h>
#include <stdint.h>

struct json_value;
struct zcl_command_request;
struct zcl_command_reply;

struct zcl_dev_contrib_sync_req {
    char root[4096];
    char ref[129];
    char path[4096];
    int max_commits;
    int dry;
};

/* Zero the row before zcl_dev_contrib_sync_row_read. ready fills defaults. */
struct zcl_dev_contrib_sync_row {
    char key[65];
    char fp[17];
    char card[65];
    char area[24];
    char handle[33];
    char sub[65];
    char reviewer[65];
    char driver[65];
    char coauthor[128];
    int64_t attempt;
    int64_t turn;
    int64_t asserts;
    int64_t defects;
    int64_t repros;
    int64_t warns;
    int64_t land_seq;
    unsigned set;
    int bad;
};

int zcl_dev_contrib_sync_bind(const struct json_value *in,
                              struct zcl_dev_contrib_sync_req *out);
int zcl_dev_contrib_sync_repo_ok(const char *root);
void zcl_dev_contrib_sync_row_read(struct zcl_dev_contrib_sync_row *row,
                                   const char *body, size_t n);
int zcl_dev_contrib_sync_row_ready(struct zcl_dev_contrib_sync_row *row);
int zcl_dev_contrib_sync_row_emit(const struct zcl_dev_contrib_sync_row *row,
                                  const char *sha, int64_t when,
                                  char *buf, size_t cap);

void zcl_native_handle_dev_fleet_contrib_sync(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

#endif
