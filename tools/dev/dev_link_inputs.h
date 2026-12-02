/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Declare observed successful link inputs and their bounded reader. */
#ifndef ZCL_DEV_LINK_INPUTS_H
#define ZCL_DEV_LINK_INPUTS_H
#include "json/json.h"
#include "platform/positioned_file.h"
#include <stdbool.h>
#include <stddef.h>

#define ZCL_LINK_INPUTS_DIRECTORY "build/link-inputs"
#define ZCL_LINK_INPUTS_MAX_BYTES (4u * 1024u * 1024u)

struct zcl_link_inputs_capture {
    const char *root, *pending, *session, *object_root, *response_file;
    const char *temporary_output, *target, *role, *source_id, *mutation;
    const char *const *extra_objects;
    size_t extra_count;
};

bool zcl_link_inputs_prepare(const struct zcl_link_inputs_capture *capture,
                            char *why, size_t why_size);
bool zcl_link_inputs_finalize(const char *root, const char *pending,
                             char *why, size_t why_size);
bool zcl_link_inputs_query(const char *root, const char *source,
                          struct json_value *report);

/* Shared, bounded inert-file operations. No process or Make invocation. */
bool zcl_link_inputs_relative(const char *path);
bool zcl_link_inputs_hex64(const char *text);
bool zcl_link_inputs_role(const char *role);
bool zcl_link_inputs_read(const char *root, const char *relative,
                         char **bytes, size_t *size);
bool zcl_link_inputs_read_json(const char *root, const char *relative,
                              struct json_value *doc);
bool zcl_link_inputs_hash_output(const char *root, const char *relative,
    char digest[65], struct platform_positioned_file_snapshot *snapshot);
void zcl_link_inputs_stamp(const struct platform_positioned_file_snapshot *snapshot,
                           char stamp[129]);
#endif
