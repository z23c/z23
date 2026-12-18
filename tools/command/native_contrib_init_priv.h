/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private types shared by the contrib init translation units. */
#ifndef ZCL_NATIVE_CONTRIB_INIT_PRIV_H
#define ZCL_NATIVE_CONTRIB_INIT_PRIV_H

#include "command/native_contrib_schema.h"
#include "kernel/command_registry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZCL_CONTRIB_INIT_PATH_CAP = 4096 };

struct zcl_contrib_init_spec {
    char handle[33];
    char pin[65];
    const char *areas;
    enum zcl_contrib_exec mode;
    const char *driver;
    int64_t concurrency;
    int64_t daily;
    int64_t tokens;
    char out[ZCL_CONTRIB_INIT_PATH_CAP];
    char unit[ZCL_CONTRIB_INIT_PATH_CAP];
    char timer[ZCL_CONTRIB_INIT_PATH_CAP];
    char plist[ZCL_CONTRIB_INIT_PATH_CAP];
    char wintask[ZCL_CONTRIB_INIT_PATH_CAP];
    bool force;
    bool from_node;
    bool has_unit;
    bool has_timer;
    bool has_plist;
    bool has_wintask;
    /* Set only after a mission or preset compiles. policy_out is the
     * sibling policy.json; the plan fields rebuild that file. */
    bool has_plan;
    char policy_out[ZCL_CONTRIB_INIT_PATH_CAP];
    char plan_preset[33];
    char plan_mission[200];
    char plan_tier[16];
    uint32_t plan_role_mask;
    uint32_t plan_daily_tokens;
    uint8_t plan_difficulty;
    uint16_t plan_weights[ZCL_CONTRIB_AREA_COUNT];
};

/* systemd user unit. from_node replaces board_file: autopilot refuses both. */
bool zcl_contrib_init_unit_text(const char *config, bool from_node, char *dst,
                                size_t cap, size_t *n_out);

/* LaunchAgent XML for config. Caller has already rejected an unsafe path. */
bool zcl_contrib_init_plist_text(const char *config, bool from_node, char *dst,
                                 size_t cap, size_t *n_out);

/* Windows Task Scheduler task XML for config. Caller has already rejected
 * an unsafe path. */
bool zcl_contrib_init_wintask_text(const char *config, bool from_node,
                                   char *dst, size_t cap, size_t *n_out);

bool zcl_contrib_init_copy(char *dst, size_t cap, const char *src);
bool zcl_contrib_init_resolve(const char *path, char *resolved, size_t cap);
/* 1 when the path can be written, 0 when an existing path blocks a
 * non-replacing publish, -1 when force cannot replace the object. */
int zcl_contrib_init_slot(const char *resolved, bool force);

const char *zcl_contrib_init_take(const struct zcl_command_request *request,
                                  struct zcl_contrib_init_spec *spec);
/* Compile mission or preset before any publish. NULL keeps today's init.
 * Both keys, or a spec that does not compile, returns a stable code. */
const char *zcl_contrib_init_bind_mission(const struct zcl_command_request *request,
                                          struct zcl_contrib_init_spec *spec);
const char *zcl_contrib_init_mission_msg(const char *code);
bool zcl_contrib_init_policy_text(const struct zcl_contrib_init_spec *spec,
                                  char *buf, size_t cap, size_t *n_out);
bool zcl_contrib_init_reply_plan(struct json_value *data,
                                 const struct zcl_contrib_init_spec *spec);
const char *zcl_contrib_init_fill(const struct zcl_contrib_init_spec *spec,
                                  struct zcl_contrib_worker_policy *policy);
bool zcl_contrib_init_text(const struct zcl_contrib_worker_policy *policy,
                           char *buf, size_t cap, size_t *out_n);
const char *zcl_contrib_init_area_name(enum zcl_contrib_area area);

#endif
