/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: optional volunteer steering fields on a worker policy. */
#ifndef ZCL_NATIVE_CONTRIB_POLICY_STEER_H
#define ZCL_NATIVE_CONTRIB_POLICY_STEER_H

#include "command/native_contrib_schema.h"

struct json_value;

bool zcl_contrib_policy_parse_steer(const struct json_value *obj,
                                    struct zcl_contrib_worker_policy *policy,
                                    char *err, size_t err_cap);
bool zcl_contrib_policy_emit_steer(struct json_value *obj,
                                   const struct zcl_contrib_worker_policy *policy);
bool zcl_contrib_policy_emit_area_list(struct json_value *obj, const char *key,
                                       const enum zcl_contrib_area *areas,
                                       size_t count);

#endif
