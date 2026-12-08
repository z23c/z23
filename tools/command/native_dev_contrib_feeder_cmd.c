/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.feed (alias contrib.feed).
 * The backlog catalog comes from backlog_file or, alternatively, from an
 * in-process harvest of harvest_repo; exactly one source is accepted. */
#include "command/native_command.h"
#include "command/native_dev_contrib_feeder.h"
#include "command/native_dev_contrib_feeder_harvest.h"

#include "platform/clock.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>

enum { FEED_FILE_MAX = 262144, FEED_OUT_MAX = 65536 };

struct feed_why {
    const char *path;
    const char *unreadable;
    const char *large;
    const char *nul;
    const char *memory;
};

static const struct feed_why k_why_backlog = {
    "bad_backlog", "backlog_unreadable", "backlog_too_large",
    "embedded_nul", "no_memory"
};
static const struct feed_why k_why_board = {
    "bad_board", "board_unreadable", "board_too_large",
    "embedded_nul", "no_memory"
};

static int64_t feed_now_wall(void)
{
    int64_t ms = clock_now_wall_ms();
    if (ms < 0) return 0;
    return ms / 1000;
}

static const char *feed_str(const struct json_value *v, int required,
                            const char **why, const char *bad)
{
    if (!v) {
        if (required) *why = bad;
        return NULL;
    }
    if (v->type != JSON_STR || !v->val.s) {
        *why = bad;
        return NULL;
    }
    return v->val.s;
}

static int feed_need(const char *s, const char **why, const char *bad)
{
    if (*why) return 0;
    if (!s || !s[0]) {
        *why = bad;
        return 0;
    }
    return 1;
}

static bool feed_opt_i64(const struct json_value *v, int64_t lo, int64_t hi,
                         int64_t def, int64_t *out)
{
    if (!v) {
        *out = def;
        return true;
    }
    if (v->type != JSON_INT) return false;
    if (v->val.i < lo || v->val.i > hi) return false;
    *out = v->val.i;
    return true;
}

static bool feed_bind_strs(struct zcl_dev_contrib_feeder_in *req,
                           const char **harvest_repo, const char **why,
                           const struct json_value *backlog_v,
                           const struct json_value *harvest_v,
                           const struct json_value *commit_v,
                           const struct json_value *board_v,
                           const struct json_value *area_v,
                           const struct json_value *pins_v)
{
    const char *backlog = feed_str(backlog_v, 0, why, "bad_backlog");
    const char *harvest = feed_str(harvest_v, 0, why, "bad_harvest");
    if (*why) return false;
    if (backlog && harvest) {
        *why = "bad_source";
        return false;
    }
    if (!backlog && !harvest) {
        *why = "bad_backlog";
        return false;
    }
    req->backlog = backlog;
    *harvest_repo = harvest;
    req->base_commit = feed_str(commit_v, 1, why, "bad_commit");
    if (!feed_need(req->base_commit, why, "bad_commit")) return false;
    req->board = feed_str(board_v, 0, why, "bad_board");
    if (*why) return false;
    req->area = feed_str(area_v, 0, why, "bad_area");
    if (*why) return false;
    req->pinned = feed_str(pins_v, 0, why, "bad_pins");
    if (*why) return false;
    return true;
}

static bool feed_bind_ints(struct zcl_dev_contrib_feeder_in *req, const char **why,
                           const struct json_value *now_v,
                           const struct json_value *ttl_v,
                           const struct json_value *target_v,
                           const struct json_value *max_v,
                           int64_t *max_harvest)
{
    int64_t now = 0;
    int64_t ttl = 0;
    int64_t target = 0;
    int64_t harvest = 0;
    if (!feed_opt_i64(ttl_v, 300, 604800, 86400, &ttl)) {
        *why = "bad_ttl";
        return false;
    }
    if (!feed_opt_i64(target_v, 1, 32, 6, &target)) {
        *why = "bad_target";
        return false;
    }
    if (!feed_opt_i64(now_v, 0, INT64_MAX, 0, &now)) {
        *why = "bad_now";
        return false;
    }
    if (!feed_opt_i64(max_v, 1, 64, 16, &harvest)) {
        *why = "bad_max_harvest";
        return false;
    }
    if (!now_v) now = feed_now_wall();
    req->now = now;
    req->ttl_s = (int)ttl;
    req->target_open = (int)target;
    *max_harvest = harvest;
    return true;
}

static char *feed_read(struct zcl_command_reply *reply, const char *path,
                       size_t *len, const char **why, const struct feed_why *tok)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    if (!path || !path[0] || strlen(path) > 4096) {
        *why = tok->path;
        return NULL;
    }
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file) ||
        !platform_private_file_size(&file, &size)) {
        platform_private_file_close(&file);
        *why = tok->unreadable;
        return NULL;
    }
    if (size > FEED_FILE_MAX) {
        platform_private_file_close(&file);
        *why = tok->large;
        return NULL;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 2, "contrib_feeder_file");
    if (!buf) {
        platform_private_file_close(&file);
        *why = tok->memory;
        return NULL;
    }
    if (size > 0 && !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        *why = tok->unreadable;
        return NULL;
    }
    platform_private_file_close(&file);
    if (size > 0 && memchr(buf, '\0', (size_t)size) != NULL) {
        *why = tok->nul;
        return NULL;
    }
    buf[size] = '\0';
    *len = (size_t)size;
    return buf;
}

static int feed_is_board(const char *t)
{
    if (!strcmp(t, "bad_board")) return 1;
    if (!strcmp(t, "board_unreadable")) return 1;
    if (!strcmp(t, "board_too_large")) return 1;
    return 0;
}

static int feed_is_backlog(const char *t)
{
    if (!strcmp(t, "bad_backlog")) return 1;
    if (!strcmp(t, "backlog_too_many")) return 1;
    if (!strcmp(t, "backlog_unreadable")) return 1;
    if (!strcmp(t, "backlog_too_large")) return 1;
    return 0;
}

static int feed_is_output(const char *t)
{
    if (!strcmp(t, "no_memory")) return 1;
    if (!strcmp(t, "feeder_too_large")) return 1;
    if (!strcmp(t, "harvest_too_large")) return 1;
    return 0;
}

static const char *feed_code(const char *t)
{
    if (!t) return "FEEDER_INPUT";
    if (feed_is_board(t)) return "FEEDER_BOARD";
    if (feed_is_backlog(t)) return "FEEDER_BACKLOG";
    if (feed_is_output(t)) return "FEEDER_OUTPUT";
    return "FEEDER_INPUT";
}

static enum zcl_command_exit feed_exit(const char *t)
{
    if (feed_is_output(t)) return ZCL_COMMAND_EXIT_FAILED;
    return ZCL_COMMAND_EXIT_INVALID;
}

static const char *feed_message_file(const char *t)
{
    if (!strcmp(t, "backlog_unreadable") || !strcmp(t, "board_unreadable"))
        return "The feeder could not read that file.";
    if (!strcmp(t, "backlog_too_large") || !strcmp(t, "board_too_large"))
        return "The feeder file is larger than 262144 bytes.";
    if (!strcmp(t, "embedded_nul"))
        return "The feeder file contains an embedded NUL.";
    if (!strcmp(t, "no_memory") || !strcmp(t, "feeder_too_large"))
        return "The feeder could not build the result.";
    if (!strcmp(t, "harvest_too_large"))
        return "The feeder could not build the harvested backlog.";
    return "The feeder refused this request.";
}

static const char *feed_message(const char *t)
{
    if (!strcmp(t, "bad_commit"))
        return "base_commit must be 40 lowercase hex characters.";
    if (!strcmp(t, "bad_ttl"))
        return "ttl_s must be from 300 to 604800 seconds.";
    if (!strcmp(t, "bad_target"))
        return "target_open must be from 1 to 32.";
    if (!strcmp(t, "bad_now"))
        return "now must be a non-negative timestamp that cannot overflow.";
    if (!strcmp(t, "bad_area"))
        return "area must be a canonical volunteer area name.";
    if (!strcmp(t, "bad_pins"))
        return "pinned_maintainers must be comma-separated 64-hex pubkeys.";
    if (!strcmp(t, "bad_backlog"))
        return "backlog_file must be zcl.contrib_backlog.v1 JSON.";
    if (!strcmp(t, "backlog_too_many"))
        return "A backlog holds at most 64 cards.";
    if (!strcmp(t, "bad_board"))
        return "board_file must be a well-formed board snapshot.";
    if (!strcmp(t, "bad_source"))
        return "Provide exactly one of backlog_file or harvest_repo.";
    if (!strcmp(t, "bad_harvest"))
        return "harvest_repo must name an existing real directory.";
    if (!strcmp(t, "bad_max_harvest"))
        return "max_harvest must be an integer from 1 to 64.";
    return feed_message_file(t);
}

static void feed_reply_fail(struct zcl_command_reply *reply, const char *token)
{
    const char *t = token ? token : "bad_backlog";
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, feed_exit(t),
                           feed_code(t), "feed", false, false, feed_message(t), t);
}

static int feed_finish(struct zcl_command_reply *reply,
                       struct zcl_dev_contrib_feeder_out *out,
                       int64_t harvested)
{
    if (!out->ok) {
        feed_reply_fail(reply, out->error);
        return 0;
    }
    if (!zcl_dev_contrib_feeder_to_json(out, &reply->data)) {
        feed_reply_fail(reply, "feeder_too_large");
        return 0;
    }
    if (!json_push_kv_int(&reply->data, "harvested_cards", harvested)) {
        json_set_object(&reply->data);
        feed_reply_fail(reply, "feeder_too_large");
        return 0;
    }
    if (json_write(&reply->data, NULL, 0) >= FEED_OUT_MAX) {
        json_set_object(&reply->data);
        feed_reply_fail(reply, "feeder_too_large");
        return 0;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
    return 1;
}

static void feed_dispatch(struct zcl_command_reply *reply,
                          const struct json_value *backlog_v,
                          const struct json_value *harvest_v,
                          const struct json_value *commit_v,
                          const struct json_value *board_v,
                          const struct json_value *now_v,
                          const struct json_value *ttl_v,
                          const struct json_value *target_v,
                          const struct json_value *max_v,
                          const struct json_value *area_v,
                          const struct json_value *pins_v)
{
    const char *why = NULL;
    const char *harvest_repo = NULL;
    int64_t max_harvest = 16;
    int64_t harvested = 0;
    int harvest_count = 0;
    struct zcl_dev_contrib_feeder_in req;
    struct zcl_dev_contrib_feeder_out *out;
    void *scratch;
    char *backlog;
    char *board = NULL;
    size_t blen = 0;
    size_t dlen = 0;
    size_t scratch_n;
    if (!reply) return;
    memset(&req, 0, sizeof req);
    if (!feed_bind_strs(&req, &harvest_repo, &why, backlog_v, harvest_v,
                        commit_v, board_v, area_v, pins_v) ||
        !feed_bind_ints(&req, &why, now_v, ttl_v, target_v, max_v,
                        &max_harvest)) {
        feed_reply_fail(reply, why);
        return;
    }
    if (req.backlog) {
        backlog = feed_read(reply, req.backlog, &blen, &why, &k_why_backlog);
        if (!backlog) {
            feed_reply_fail(reply, why);
            return;
        }
    } else {
        backlog = zcl_dev_contrib_feeder_harvest_text(
            reply, harvest_repo, (int)max_harvest, &blen, &harvest_count,
            &why);
        if (!backlog) {
            feed_reply_fail(reply, why);
            return;
        }
        harvested = (int64_t)harvest_count;
    }
    req.backlog = backlog;
    req.backlog_len = blen;
    if (req.board && req.board[0]) {
        board = feed_read(reply, req.board, &dlen, &why, &k_why_board);
        if (!board) {
            feed_reply_fail(reply, why);
            return;
        }
        req.board = board;
        req.board_len = dlen;
    } else {
        req.board = NULL;
        req.board_len = 0;
    }
    scratch_n = zcl_dev_contrib_feeder_scratch_size();
    scratch = zcl_reply_alloc(reply, scratch_n, "contrib_feeder_scratch");
    out = zcl_reply_alloc(reply, sizeof *out, "contrib_feeder_out");
    if (!scratch || !out) {
        feed_reply_fail(reply, "no_memory");
        return;
    }
    if (!zcl_dev_contrib_feeder_run(&req, out, scratch, scratch_n)) {
        feed_reply_fail(reply, out->error[0] ? out->error : "no_memory");
        return;
    }
    (void)feed_finish(reply, out, harvested);
}

void zcl_native_handle_dev_fleet_contrib_feed(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    feed_dispatch(reply,
                  json_get(input, "backlog_file"),
                  json_get(input, "harvest_repo"),
                  json_get(input, "base_commit"),
                  json_get(input, "board_file"),
                  json_get(input, "now"),
                  json_get(input, "ttl_s"),
                  json_get(input, "target_open"),
                  json_get(input, "max_harvest"),
                  json_get(input, "area"),
                  json_get(input, "pinned_maintainers"));
}
