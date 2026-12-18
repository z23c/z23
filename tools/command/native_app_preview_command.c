/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: validate app.run.preview and prepare its complete reply before publication. */
#include "command/native_command.h"
#include "command/app_preview_frame.h"

#include <string.h>

struct preview_input {
    const char *path;
    uint32_t width, height;
};

static bool preview_dimension(const struct json_value *value,
                              uint32_t fallback, uint32_t *out)
{
    if (!value) {
        *out = fallback;
        return true;
    }
    if (value->type != JSON_INT || value->val.i < 1 ||
        value->val.i > APP_PREVIEW_MAX)
        return false;
    *out = (uint32_t)value->val.i;
    return true;
}

static bool preview_parse(const struct json_value *obj, struct preview_input *in)
{
    if (!obj || obj->type != JSON_OBJ)
        return false;
    const struct json_value *width = json_get(obj, "width");
    const struct json_value *height = json_get(obj, "height");
    const char *target = json_get_str(json_get(obj, "target"));
    in->path = json_get_str(json_get(obj, "out"));

    /* Extra and duplicate keys increase the child count without increasing
     * the number of distinct permitted fields. */
    size_t expected = 2u + (width != NULL) + (height != NULL);
    return obj->num_children == expected && !strcmp(target, "demo") &&
           in->path[0] && strlen(in->path) <= APP_PREVIEW_PATH_MAX &&
           preview_dimension(width, 640, &in->width) &&
           preview_dimension(height, 400, &in->height);
}

static bool preview_prepare_data(struct json_value *data,
                                 const struct preview_input *in,
                                 const struct app_preview_frame *frame)
{
    json_set_object(data);
    return json_push_kv_str(data, "frame_sha3_256", frame->hash) &&
           json_push_kv_int(data, "width", in->width) &&
           json_push_kv_int(data, "height", in->height) &&
           json_push_kv_str(data, "png_path", in->path) &&
           json_push_kv_int(data, "widgets_count", frame->widgets);
}

static void preview_complete(struct zcl_command_reply *reply,
                             struct json_value *data,
                             enum app_preview_publication result)
{
    const char *code = "OUTPUT_REFUSED";
    const char *message = "The preview PNG could not be saved. Choose a new filename in a private output directory you can write to.";
    bool mutated = false;

    switch (result) {
    case APP_PREVIEW_SAVED:
        json_free(&reply->data);
        reply->data = *data;
        *data = (struct json_value){0};
        reply->error.mutated = true;
        return;
    case APP_PREVIEW_CLEANUP_FAILED:
        code = "CLEANUP_FAILED";
        message = "The preview staging file may still exist. Inspect the output directory and staging file before retrying.";
        mutated = true;
        break;
    case APP_PREVIEW_OUTCOME_UNKNOWN:
        code = "OUTPUT_UNKNOWN";
        message = "The preview save result is unknown. Inspect the destination and staging file before retrying.";
        mutated = true;
        break;
    case APP_PREVIEW_REFUSED:
        break;
    }
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, "preview", false,
                           mutated, message, "app.run.preview");
}

void zcl_native_handle_app_preview(const struct zcl_command_request *req,
                                   struct zcl_command_reply *reply)
{
    if (!reply)
        return;

    struct preview_input in;
    if (!req || !preview_parse(req->input, &in)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_INPUT", "preview", false, false,
            "Use target=demo and out with a new PNG path. Optional width and height must be integers from 1 to 2048; omit them for 640 by 400.",
            "app.run.preview");
        return;
    }

    struct app_preview_frame frame;
    if (!app_preview_render(reply, in.width, in.height, &frame)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "RENDER_FAILED", "preview", false, false,
            "The preview image could not be created. Try smaller width and height values.", "app.run.preview");
        return;
    }

    struct json_value data = {0};
    if (!preview_prepare_data(&data, &in, &frame) ||
        (req->success_data_budget_provided &&
         json_write(&data, NULL, 0) > req->success_data_budget)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "REPLY_FAILED", "preview", false, false,
            "The preview reply could not be prepared. Try again with a larger reply budget if you set one.",
            "app.run.preview");
    } else {
        preview_complete(reply, &data, app_preview_publish(in.path, &frame));
    }
    json_free(&data);
}
