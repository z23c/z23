/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared types for the contrib harvest command translation units. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_PRIV_H
#define ZCL_NATIVE_DEV_CONTRIB_HARVEST_CMD_PRIV_H

#include "json/json.h"

#include <stddef.h>

struct zcl_command_reply;

enum {
    HV_PATH_MAX = 4096,
    HV_JSON_MAX = 65536,
    HV_EX_MAX = 128,
    HV_EX_BYTES = 16384,
    HV_LEASE_S = 1800,
    HV_CARDS = 64
};

struct hv_in {
    const char *repo;
    const char *out;
    const char *exclude;
    int max_cards;
    int min_m;
    int max_m;
    int max_loc;
};

struct hv_doc {
    char *text;
    struct json_value backlog;
    size_t count;
};

int hv_cmd_bind(struct hv_in *in, const struct json_value *input,
                const char **why);
int hv_cmd_excludes(struct zcl_command_reply *reply, const char *path,
                    const char **fps, size_t *n, const char **why);

#endif
