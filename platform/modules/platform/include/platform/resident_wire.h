/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: resident child IPC wire values, without launcher authority. */
#ifndef ZCL_PLATFORM_RESIDENT_WIRE_H
#define ZCL_PLATFORM_RESIDENT_WIRE_H

#include <stdint.h>

#define RESIDENT_LAUNCH_NONCE_HEX 64u
#define RESIDENT_LAUNCH_CHILD_FD 3
#define RESIDENT_FRAME_MAGIC_RESULT "z23-res-run-v1"
#define RESIDENT_FRAME_MAGIC_STOP "z23-res-stop-v1"

/* Run/result messages carry the complete native header and payload. STOP is
 * only magic and nonce (81 bytes); it has neither padding nor payload_len.
 * Preserve the v1 native layout and the current launch nonce exactly. */
struct resident_result_header {
    char magic[16];
    char nonce[RESIDENT_LAUNCH_NONCE_HEX + 1u];
    uint32_t payload_len;
};

#endif /* ZCL_PLATFORM_RESIDENT_WIRE_H */
