/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Allocation-free RFC 6901 JSON Pointers (plain strings, not URI fragments).
 */
#ifndef ZCL_UTIL_JSON_POINTER_H
#define ZCL_UTIL_JSON_POINTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "json/json.h"

#define JSON_POINTER_MAX_TOKEN_LEN 256

enum json_pointer_status {
    JSON_PTR_OK,
    JSON_PTR_ERR_INVALID_ARG,
    JSON_PTR_ERR_SYNTAX,
    JSON_PTR_ERR_NOT_FOUND,
    JSON_PTR_ERR_TYPE_MISMATCH,
    JSON_PTR_ERR_TOKEN_TOO_LONG,
    JSON_PTR_ERR_BUF_TOO_SMALL
};

/* root and pointer must be non-NULL; pointer is NUL-terminated. Empty pointer
 * selects root. Every decoded token may contain at most 256 bytes (excluding
 * NUL); empty tokens are valid. Only ~0 and ~1 escapes are accepted, once.
 * Syntax and token bounds are checked over the whole pointer before lookup.
 * Array tokens use 0 or [1-9][0-9]*: malformed indices are TYPE_MISMATCH,
 * while '-' and overflowing/out-of-range indices are NOT_FOUND. Object keys
 * are literal decoded tokens. No mutation, coercion, URI or percent decoding.
 * out must be non-NULL and is written only on success. A successful value
 * is borrowed from root and shares its lifetime. Trees must satisfy json.h's
 * representation invariants; the resolver does not validate tree storage. */
enum json_pointer_status json_pointer_resolve(const struct json_value *root,
    const char *pointer, const struct json_value **out);

/* Exact-type accessors write outputs only on success. Strings are borrowed;
 * JSON_REAL never converts to int64. */
enum json_pointer_status json_pointer_get_string(const struct json_value *root,
    const char *pointer, const char **out);
enum json_pointer_status json_pointer_get_int64(const struct json_value *root,
    const char *pointer, int64_t *out);
enum json_pointer_status json_pointer_get_bool(const struct json_value *root,
    const char *pointer, bool *out);

/* Encode one NUL-terminated token, or decode exactly escaped_len bytes.
 * The decoded token limit is 256 bytes for both helpers. Embedded NUL in an
 * escaped span is SYNTAX. Output includes a terminating NUL; cap must exceed
 * the resulting length. All pointers, including out_len, are required.
 * Input, output, and out_len storage must not overlap (including terminators).
 * On any error, output bytes and *out_len remain unchanged: no partial writes
 * and no sizing-probe mode. On success *out_len excludes the terminator. */
enum json_pointer_status json_pointer_escape_token(const char *token,
    char *out, size_t cap, size_t *out_len);
enum json_pointer_status json_pointer_unescape_token(const char *escaped,
    size_t escaped_len, char *out, size_t cap, size_t *out_len);

/* Checks plain pointer syntax and decoded-token bounds; NULL is false.
 * This does not resolve a tree or impose array-index grammar on object keys. */
bool json_pointer_is_valid(const char *pointer);

#endif
