/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pre-packed volunteer context brief. One call reads one owned
 * source file and returns a bounded pure-ASCII hunk, its SHA3-256 pin,
 * and the focused verify command. The caller owns every buffer. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_BRIEF_H
#define ZCL_NATIVE_DEV_CONTRIB_BRIEF_H

#include <stdbool.h>
#include <stddef.h>

enum {
    ZCL_CONTRIB_BRIEF_MAX_BYTES = 6144,
    ZCL_CONTRIB_BRIEF_CONTEXT_LINES = 25
};

/* repo_root is a directory. rel_path must pass zcl_contrib_path_ok.
 * focus_end_line 0 means the same line as focus_start_line.
 * context_lines 0 means ZCL_CONTRIB_BRIEF_CONTEXT_LINES; any other
 * value is clamped to 1..40. */
struct zcl_contrib_brief_request {
    const char *repo_root;
    const char *rel_path;
    int focus_start_line;
    int focus_end_line;
    int context_lines;
    const char *card_id;
    const char *area;
    const char *summary;
    const char *test_group;
};

struct zcl_contrib_brief_out {
    char blob_sha3_hex[65];
    int total_lines;
    int slice_start_line;
    int slice_end_line;
    bool truncated_lines;
    size_t bytes_written;
    char text[ZCL_CONTRIB_BRIEF_MAX_BYTES + 1];
};

/* Fail closed. On false, *out is zeroed when out is non-NULL and err
 * receives a short token when err_cap > 0. On true, text is pure
 * 7-bit ASCII, NUL-terminated, and bytes_written <= MAX_BYTES. */
bool zcl_dev_contrib_brief_pack(const struct zcl_contrib_brief_request *req,
                                struct zcl_contrib_brief_out *out,
                                char *err, size_t err_cap);

#endif /* ZCL_NATIVE_DEV_CONTRIB_BRIEF_H */
