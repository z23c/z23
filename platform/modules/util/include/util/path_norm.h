/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded, allocation-free lexical POSIX path normalization. */
#ifndef ZCL_UTIL_PATH_NORM_H
#define ZCL_UTIL_PATH_NORM_H
#include <stdbool.h>
#include <stddef.h>

#define ZCL_PATH_MAX_SEGMENTS 128

/* All inputs are explicit byte spans, not necessarily NUL terminated. Reject
 * controls (including NUL and DEL), backslashes and traversal above the root.
 * At most 128 simultaneously retained components; no heap, syscalls or recursion.
 * Output must not overlap inputs or out_len. out_len may be NULL. On failure
 * output and out_len remain unchanged. Success writes a NUL and optional length.
 * These are lexical checks only: symlinks and filesystem races require separate
 * descriptor-relative filesystem enforcement. No Unicode or percent decoding. */
bool zcl_path_norm_rel(const char *rel, size_t rel_len, char *out,
                       size_t out_cap, size_t *out_len);
bool zcl_path_norm_abs(const char *abs, size_t abs_len, char *out,
                       size_t out_cap, size_t *out_len);
bool zcl_path_join_confined(const char *root, size_t root_len,
                            const char *rel, size_t rel_len, char *out,
                            size_t out_cap, size_t *out_len);
bool zcl_path_is_confined(const char *root, size_t root_len,
                          const char *candidate, size_t cand_len, bool allow_equal);
/* Origin-form path only: reject '?' and '#'. Percent bytes remain literal.
 * Decode before the final normalization/containment check; never decode a checked
 * result and treat its earlier containment verdict as applicable to new bytes. */
bool zcl_path_norm_url_target(const char *target, size_t target_len, char *out,
                              size_t out_cap, size_t *out_len);
#endif
