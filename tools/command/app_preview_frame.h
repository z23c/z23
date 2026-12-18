/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: describe the reply-owned RGB preview and its publication outcomes. */
#ifndef ZCL_APP_PREVIEW_FRAME_H
#define ZCL_APP_PREVIEW_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_command_reply;
struct platform_directory_child;
struct platform_directory_transaction;

enum {
    APP_PREVIEW_MAX = 2048,
    APP_PREVIEW_PATH_MAX = 512
};

struct app_preview_frame {
    const uint8_t *png;
    size_t bytes;
    char hash[65];
    unsigned widgets;
};

enum app_preview_publication {
    APP_PREVIEW_SAVED,
    APP_PREVIEW_REFUSED,
    APP_PREVIEW_CLEANUP_FAILED,
    APP_PREVIEW_OUTCOME_UNKNOWN
};

/* Buffers belong to reply->scratch and remain valid until reply release. */
bool app_preview_render(struct zcl_command_reply *reply,
                        uint32_t width, uint32_t height,
                        struct app_preview_frame *out);

enum app_preview_publication app_preview_publish(
    const char *path, const struct app_preview_frame *frame);

/* The caller owns and closes both retained handles on every outcome. */
enum app_preview_publication app_preview_finish_stage(
    struct platform_directory_transaction *dir,
    struct platform_directory_child *stage, const char *destination_leaf,
    const struct app_preview_frame *frame);

#endif
