/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verify a local signed publisher head against a trusted checkpoint. */
#ifndef ZCL_NATIVE_ZCODE_PUBLISHER_HEAD_H
#define ZCL_NATIVE_ZCODE_PUBLISHER_HEAD_H

#include <stdint.h>

struct zcl_command_request;
struct zcl_command_reply;

/* Verify the selected store's current signed head against an independently
 * known SHA3 release ID and the caller's last accepted publisher sequence.
 * Zero is the initial sequence floor. The store is read-only. */
void zcl_native_verify_zcode_publisher_head(
    const struct zcl_command_request *request, struct zcl_command_reply *reply,
    const char *expected_release_id, uint64_t previous_sequence);

#endif
