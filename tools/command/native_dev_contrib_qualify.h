/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: in-memory volunteer diff scope and anti-gaming report. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_QUALIFY_H
#define ZCL_NATIVE_DEV_CONTRIB_QUALIFY_H

#include <stdbool.h>
#include <stddef.h>

#include "json/json.h"

struct zcl_dev_contrib_qual_report {
    bool ok;
    char refusal_code[64];
    char offending_path[256];
    size_t offending_line;
    size_t files_changed;
    size_t lines_added;
    size_t lines_removed;
    size_t assertions_added;
    size_t tautological_rejected;
};

/* Inspect one unified diff. max_added_lines of 0 selects the default cap of
 * 2000. A non-NULL report is fully written. Both sides of each diff --git
 * header are checked, and so are rename from / rename to paths. The first
 * refusal in this order wins: EMPTY_DIFF, DIFF_TOO_LARGE, SYMLINK_FORBIDDEN,
 * SUBMODULE_FORBIDDEN, EXECUTABLE_MODE_FORBIDDEN, BINARY_PATCH_FORBIDDEN,
 * PATH_TRAVERSAL_FORBIDDEN, RESTRICTED_PATH_FORBIDDEN, OUT_OF_SCOPE_PATH,
 * NON_ASCII_ADDED_LINE, PYTHON_FORBIDDEN, TAUTOLOGICAL_ASSERT_FORBIDDEN. */
void zcl_dev_contrib_inspect_diff(
    const char *diff, size_t diff_len,
    const char *const *owned_paths, size_t owned_count,
    size_t max_added_lines,
    struct zcl_dev_contrib_qual_report *report);

/* out must already be json_init'd. Emits schema zcl.contrib_qual_check.v1. */
bool zcl_dev_contrib_qual_report_to_json(
    const struct zcl_dev_contrib_qual_report *report,
    struct json_value *out);

#endif
