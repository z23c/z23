/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared JSON input and error adapters for the resident RPC
 * verbs in engine/composition/src: first-parameter object selection,
 * typed field reads, and the one refusal reply shape. */
#ifndef ZCL_BOOT_RPC_JSON_HELPERS_H
#define ZCL_BOOT_RPC_JSON_HELPERS_H

#include "json/json.h"

#include <stdbool.h>
#include <stdint.h>

/* The first params element when it is an object (the resident RPC input
 * convention); NULL when params is absent, empty, or not one object. */
const struct json_value *boot_rpc_input_obj(const struct json_value *params);

/* The refusal reply a resident RPC verb returns for a rejected request:
 * one object with ok=false, a machine-readable code, and an
 * operator-facing message. */
void boot_rpc_error(struct json_value *result, const char *code,
                    const char *message);

/* The string at key when the field is present and a JSON string;
 * NULL otherwise. */
const char *boot_rpc_input_str(const struct json_value *in, const char *key);

/* Decodes the 64-character canonical lowercase hex string at key into
 * out. False, with out zeroed, when the field is absent, not a string,
 * not exactly 64 characters, or not canonical lowercase hex. */
bool boot_rpc_input_hex32(const struct json_value *in, const char *key,
                          uint8_t out[32]);

#endif
