/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: paint the demo into RGB8 and publish its PNG in a retained directory. */
#include "command/app_preview_frame.h"

#include "base/hex.h"
#include "kernel/command_registry.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "presentation/canvas.h"
#include "sha3/sha3.h"
#include "util/png_writer.h"

#include <stdio.h>
#include <string.h>

static unsigned preview_paint_demo(struct zcl_present_canvas *canvas)
{
    const uint32_t top = (canvas->height + 1u) / 2u;
    const uint32_t mid = canvas->width / 2u;

    zcl_present_canvas_clear(
        canvas, (struct zcl_present_color){0x18, 0x20, 0x2a});
    zcl_present_canvas_fill_rect(
        canvas, 0, 0, canvas->width, top,
        (struct zcl_present_color){0x24, 0x48, 0x80});
    if (top == canvas->height)
        return 1;

    zcl_present_canvas_fill_rect(
        canvas, (int32_t)mid, (int32_t)top,
        canvas->width - mid, canvas->height - top,
        (struct zcl_present_color){0x38, 0xb0, 0x90});
    return 2;
}

static bool preview_encode(struct zcl_command_reply *reply,
                           const struct zcl_present_canvas *canvas,
                           struct app_preview_frame *frame)
{
    size_t capacity = 0;
    if (!png_encode_rgb(canvas->pixels, canvas->width, canvas->height,
                        NULL, 0, &capacity))
        return false;

    uint8_t *png = zcl_reply_alloc(reply, capacity, "aprev_png");
    if (!png)
        return false;

    size_t written = 0;
    if (!png_encode_rgb(canvas->pixels, canvas->width, canvas->height,
                        png, capacity, &written) || written != capacity)
        return false;

    frame->png = png;
    frame->bytes = written;
    return true;
}

bool app_preview_render(struct zcl_command_reply *reply,
                        uint32_t width, uint32_t height,
                        struct app_preview_frame *out)
{
    if (!out)
        return false;
    *out = (struct app_preview_frame){0};
    if (!width || width > APP_PREVIEW_MAX ||
        !height || height > APP_PREVIEW_MAX)
        return false;

    const size_t bytes = (size_t)width * height * 3u;
    uint8_t *rgb = zcl_reply_alloc(reply, bytes, "aprev_rgb");
    struct zcl_present_canvas canvas;
    if (!rgb || !zcl_present_canvas_init(&canvas, rgb, bytes, width, height))
        return false;

    struct app_preview_frame frame = {0};
    frame.widgets = preview_paint_demo(&canvas);
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    zcl_sha3_256(rgb, bytes, digest);
    zcl_hex_encode(digest, sizeof digest, frame.hash);
    if (!preview_encode(reply, &canvas, &frame))
        return false;
    *out = frame;
    return true;
}

/* The retained parent fixes the namespace. The owner-private directory is
 * the trust boundary for same-account mutation between identity check and
 * unlink. Never retire a substituted staging entry. */
static bool preview_retire_stage(struct platform_directory_transaction *dir,
                                 struct platform_directory_child *stage)
{
#if defined(_WIN32)
    return platform_directory_child_remove_retained(dir, stage);
#else
    struct platform_directory_child named;
    struct platform_directory_child_info held_info, named_info;
    platform_directory_child_init(&named);
    if (!platform_directory_child_open(dir, stage->leaf, &named))
        return false;

    bool same = platform_directory_child_info(stage, &held_info) &&
                platform_directory_child_info(&named, &named_info) &&
                held_info.volume == named_info.volume &&
                held_info.file_low == named_info.file_low &&
                held_info.file_high == named_info.file_high &&
                named_info.link_count == 1;
    platform_directory_child_close(&named);
    return same && platform_directory_child_unlink(dir, stage->leaf, false);
#endif
}

enum app_preview_publication app_preview_finish_stage(
    struct platform_directory_transaction *dir,
    struct platform_directory_child *stage, const char *destination_leaf,
    const struct app_preview_frame *frame)
{
    if (platform_directory_child_write_exact(stage, frame->png, frame->bytes, 0)) {
        enum platform_directory_result moved =
            platform_directory_child_move_between(
                dir, stage, dir, destination_leaf, true);
        if (moved == PLATFORM_DIRECTORY_OK)
            return APP_PREVIEW_SAVED;
        if (moved == PLATFORM_DIRECTORY_OUTCOME_UNKNOWN)
            return APP_PREVIEW_OUTCOME_UNKNOWN;
    }

    if (!preview_retire_stage(dir, stage))
        return APP_PREVIEW_CLEANUP_FAILED;
    return APP_PREVIEW_REFUSED;
}

static enum app_preview_publication preview_create_stage(
    struct platform_directory_transaction *dir, const char *leaf,
    const struct app_preview_frame *frame)
{
    char staging[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    int n = snprintf(staging, sizeof staging, "%s.aprev-stage", leaf);
    if (n <= 0 || (size_t)n >= sizeof staging)
        return APP_PREVIEW_REFUSED;

    struct platform_directory_child stage;
    platform_directory_child_init(&stage);
    enum platform_directory_result opened =
        platform_directory_child_open_result(
            dir, staging, true, false, &stage, NULL);
    if (opened != PLATFORM_DIRECTORY_OK) {
        /* Verification may fail after exclusive OS creation. Without a
         * valid retained handle, ownership of the entry is unproven. */
        if (opened == PLATFORM_DIRECTORY_EXISTS ||
            opened == PLATFORM_DIRECTORY_INVALID)
            return APP_PREVIEW_REFUSED;
        return APP_PREVIEW_OUTCOME_UNKNOWN;
    }

    enum app_preview_publication result =
        app_preview_finish_stage(dir, &stage, leaf, frame);
    platform_directory_child_close(&stage);
    return result;
}

enum app_preview_publication app_preview_publish(
    const char *path, const struct app_preview_frame *frame)
{
    char resolved[4096], parent[4096];
    if (!frame || !frame->png || !frame->bytes)
        return APP_PREVIEW_REFUSED;
    if (!platform_private_destination_resolve(
            path, resolved, sizeof resolved, parent, sizeof parent))
        return APP_PREVIEW_REFUSED;

#if defined(_WIN32)
    const char *separator = strrchr(resolved, '\\');
#else
    if (!platform_private_directory_ancestors_safe(parent))
        return APP_PREVIEW_REFUSED;
    const char *separator = strrchr(resolved, '/');
#endif
    if (!separator)
        return APP_PREVIEW_REFUSED;
    const char *leaf = separator + 1;
    size_t length = strlen(leaf);
    if (!length || strpbrk(leaf, "\\:") ||
        leaf[length - 1] == '.' || leaf[length - 1] == ' ')
        return APP_PREVIEW_REFUSED;

    struct platform_directory_transaction dir;
    platform_directory_transaction_init(&dir);
    if (!platform_directory_transaction_open(&dir, parent))
        return APP_PREVIEW_REFUSED;

    enum app_preview_publication result = preview_create_stage(&dir, leaf, frame);
    platform_directory_transaction_close(&dir);
    return result;
}
