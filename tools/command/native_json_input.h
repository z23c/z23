/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: declare shared native JSON transport helpers. */
#ifndef ZCL_NATIVE_JSON_INPUT_H
#define ZCL_NATIVE_JSON_INPUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* Read at most the budget plus an over-limit sentinel; caller frees.
 * length is the physical byte count, excluding the convenience trailing NUL. */
char *zcl_native_read_stdin(size_t max_bytes, bool *oversize, size_t *length);
struct json_value;
/* The native CLI error envelope, with an already validated next-action array. */
size_t zcl_native_error_json(const char *command, const char *code,
    const char *phase, const char *message, const char *evidence,
    const char *next_reason, const struct json_value *next, char *out, size_t cap);
/* Extract a human error message from a JSON-RPC reply body (envelope error,
 * extracted {"code":int,"message":str}, or bare string). Copies into msg when
 * non-NULL and returns true iff an error was present. */
bool zcl_native_rpc_body_error(const struct json_value *v, char *msg,
                               size_t msg_size);
/* Read an integer input field accepting either JSON_INT or a decimal JSON_STR;
 * falls back to dflt when absent or not a clean whole number. */
int64_t zcl_native_input_int(const struct json_value *input, const char *key,
                             int64_t dflt);
#endif
