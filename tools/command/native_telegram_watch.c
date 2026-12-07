/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.telegram.watch. Holds poll.lock across one wait and returns
 * the inbox batch plus timed_out and polls. The long poll blocks inside
 * tg_call; this loop does not sleep. The token never reaches argv, output,
 * logs or errors. */
#include "command/native_command.h"
#include "command/native_telegram.h"
#include "command/native_telegram_ops.h"
#include "base/cleanse.h"
#include "platform/clock.h"
#include "platform/process_lock.h"

#include <stdint.h>
#include <string.h>

#define TG_WATCH_TIMEOUT_DEFAULT 300
#define TG_WATCH_TIMEOUT_MAX 3600
#define TG_WATCH_POLL_DEFAULT 30
#define TG_WATCH_POLL_MAX 50

struct tg_watch_in {
    int64_t timeout_s;
    int64_t poll_s;
    int64_t group;
    int64_t bot_id;
    bool reliable;
    const char *ack;
};

static void tg_watch_fail(struct zcl_command_reply *reply, enum zcl_command_exit exit_code,
                          const char *code, const char *phase, bool retryable, bool mutated,
                          const char *message, const char *hint)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code, phase, retryable,
                           mutated, message, hint);
}

static void tg_watch_internal(struct zcl_command_reply *reply, const char *phase)
{
    tg_watch_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "TELEGRAM_INTERNAL", phase, false, false,
                  "the reply could not be built within its bounds", "retry");
}

static bool tg_watch_range(const struct json_value *value, int64_t fallback, int64_t lo,
                           int64_t hi, int64_t *out)
{
    *out = fallback;
    if (!value)
        return true;
    if (value->type != JSON_INT)
        return false;
    *out = json_get_int(value);
    return *out >= lo && *out <= hi;
}

static bool tg_watch_bounds(const struct zcl_command_request *request,
                            struct zcl_command_reply *reply, struct tg_watch_in *in)
{
    const struct json_value *input = request && request->input ? request->input : NULL;
    bool ok = tg_watch_range(json_get(input, "timeout_s"), TG_WATCH_TIMEOUT_DEFAULT, 1,
                             TG_WATCH_TIMEOUT_MAX, &in->timeout_s) &&
              tg_watch_range(json_get(input, "poll_s"), TG_WATCH_POLL_DEFAULT, 1,
                             TG_WATCH_POLL_MAX, &in->poll_s);
    if (ok)
        return true;
    tg_watch_fail(reply, ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT", "normalize", false, false,
                  "timeout_s must be 1..3600 and poll_s must be 1..50",
                  "z23 telegram watch --timeout_s=300 --poll_s=30");
    return false;
}

static bool tg_watch_bot(struct zcl_command_reply *reply, const struct tg_config *cfg,
                         int64_t *bot_id)
{
    *bot_id = 0;
    if (tg_parse_i64(cfg->token, strcspn(cfg->token, ":"), bot_id) && *bot_id > 0)
        return true;
    tg_watch_fail(reply, ZCL_COMMAND_EXIT_INVALID, "TELEGRAM_BAD_BOT_ID", "credentials", false,
                  false, "the configured bot identity must be positive",
                  "configure a valid bot token");
    return false;
}

static bool tg_watch_has_ack(const char *ack)
{
    return ack && ack[0] != '\0';
}

static bool tg_watch_flags(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, const struct tg_config *cfg,
                           struct tg_watch_in *in)
{
    const struct json_value *input = request && request->input ? request->input : NULL;
    const struct json_value *reliable = json_get(input, "reliable");
    const struct json_value *group = json_get(input, "group_chat_id");
    const struct json_value *ack = json_get(input, "ack");
    in->reliable = !reliable || (reliable->type == JSON_BOOL && json_get_bool(reliable));
    in->group = group && group->type == JSON_INT ? json_get_int(group) : 0;
    in->ack = ack && ack->type == JSON_STR ? json_get_str(ack) : NULL;
    if (tg_inbox_options_valid(cfg, reliable, group, ack, in->reliable, in->group, in->ack))
        return true;
    tg_watch_fail(reply, ZCL_COMMAND_EXIT_INVALID, "TELEGRAM_BAD_INBOX_OPTIONS", "normalize",
                  false, false, "invalid reliable inbox group or acknowledgment",
                  "z23 telegram watch");
    return false;
}

static bool tg_watch_allow(struct zcl_command_reply *reply, const struct tg_config *cfg)
{
    if (cfg->has_chat || cfg->allow_count != 0)
        return true;
    tg_watch_fail(reply, ZCL_COMMAND_EXIT_BLOCKED, "TELEGRAM_NO_ALLOWLIST", "allowlist", false,
                  false, "no TELEGRAM_CHAT_ID or TELEGRAM_ALLOW_FROM user is configured",
                  "z23 telegram configure < telegram.env");
    return false;
}

static bool tg_watch_ready(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, const struct tg_config *cfg,
                           struct tg_watch_in *in, char *dir, size_t dir_cap, char *lock_path,
                           size_t lock_cap, struct platform_process_lock *lock)
{
    if (!tg_watch_bounds(request, reply, in) || !tg_watch_bot(reply, cfg, &in->bot_id) ||
        !tg_watch_flags(request, reply, cfg, in) || !tg_watch_allow(reply, cfg))
        return false;
    if (!tg_state_dir(dir, dir_cap) || !tg_poll_lock_path(lock_path, lock_cap)) {
        tg_watch_internal(reply, "state");
        return false;
    }
    if (!platform_process_lock_try_acquire(lock, lock_path, true)) {
        tg_watch_fail(reply, ZCL_COMMAND_EXIT_TRANSIENT, "POLL_LOCKED", "lock", true, false,
                      "another process on this host is polling this bot",
                      "wait for it to finish");
        return false;
    }
    return true;
}

/* 1 replay now, 0 keep waiting, -1 the reply is already a failure. */
static int tg_watch_pending(struct zcl_command_reply *reply, const struct tg_config *cfg,
                            const char *dir, const struct tg_watch_in *in)
{
    int pending;
    if (!tg_state_sync(dir)) {
        tg_watch_internal(reply, "state");
        return -1;
    }
    pending = tg_batch_existing(reply, cfg, dir, in->reliable, in->group, in->ack);
    if (pending < 0 || (pending == 0 && tg_watch_has_ack(in->ack))) {
        tg_watch_fail(reply, ZCL_COMMAND_EXIT_BLOCKED, "TELEGRAM_PENDING_REFUSED", "state",
                      false, false, "pending batch or acknowledgment cannot be accepted",
                      "z23 telegram watch");
        return -1;
    }
    if (pending == 1 && !tg_watch_has_ack(in->ack))
        return 1;
    return 0;
}

static int64_t tg_watch_deadline(int64_t timeout_s)
{
    int64_t now = clock_now_monotonic_ns();
    int64_t span = timeout_s * 1000000000LL;
    if (span < 0 || now > INT64_MAX - span)
        return INT64_MAX;
    return now + span;
}

static int64_t tg_watch_wait(int64_t deadline, int64_t poll_s)
{
    int64_t now = clock_now_monotonic_ns();
    int64_t remain_s;
    if (now >= deadline)
        return 0;
    remain_s = (deadline - now) / 1000000000LL;
    if (remain_s < 1)
        return 0;
    return poll_s < remain_s ? poll_s : remain_s;
}

static bool tg_watch_stop(const struct zcl_command_reply *reply)
{
    const struct json_value *count = json_get(&reply->data, "count");
    const struct json_value *receipt;
    const char *text;
    if (reply->status != ZCL_COMMAND_STATUS_PASSED)
        return true;
    if (count && count->type == JSON_INT && json_get_int(count) >= 1)
        return true;
    receipt = json_get(&reply->data, "receipt");
    text = json_get_str(receipt);
    return text && text[0] != '\0';
}

static bool tg_watch_blank(struct zcl_command_reply *reply, const struct tg_config *cfg,
                           const char *dir)
{
    struct json_value messages;
    int64_t offset = 0;
    bool ok;
    if (json_get(&reply->data, "schema"))
        return true;
    if (!tg_offset_load(dir, cfg->token, &offset))
        return false;
    json_init(&messages);
    json_set_object(&reply->data);
    json_set_array(&messages);
    ok = json_push_kv_str(&reply->data, "schema", "zcl.telegram.inbox.v1") &&
         json_push_kv_int(&reply->data, "count", 0) &&
         json_push_kv_int(&reply->data, "dropped", 0) &&
         json_push_kv_bool(&reply->data, "more", false) &&
         json_push_kv_int(&reply->data, "next_offset", offset) &&
         json_push_kv(&reply->data, "messages", &messages);
    json_free(&messages);
    return ok;
}

static bool tg_watch_stamp(struct zcl_command_reply *reply, bool timed_out, int64_t polls,
                           bool reliable, int64_t bot_id)
{
    bool ok = json_push_kv_bool(&reply->data, "timed_out", timed_out) &&
              json_push_kv_int(&reply->data, "polls", polls);
    if (ok && reliable)
        ok = json_push_kv_int(&reply->data, "bot_id", bot_id);
    return ok;
}

static void tg_watch_finish(struct zcl_command_reply *reply, const struct tg_config *cfg,
                            const char *dir, bool timed_out, int64_t polls, bool reliable,
                            int64_t bot_id)
{
    if (reply->status != ZCL_COMMAND_STATUS_PASSED)
        return;
    if (!tg_watch_blank(reply, cfg, dir) || !tg_watch_stamp(reply, timed_out, polls, reliable, bot_id))
        tg_watch_internal(reply, "watch");
}

static void tg_watch_loop(struct zcl_command_reply *reply, const struct tg_config *cfg,
                          const char *dir, const struct tg_watch_in *in)
{
    int64_t deadline = tg_watch_deadline(in->timeout_s);
    int64_t polls = 0;
    bool timed_out = false;
    for (;;) {
        int64_t wait = tg_watch_wait(deadline, in->poll_s);
        if (wait < 1) {
            timed_out = true;
            break;
        }
        polls++;
        json_set_object(&reply->data);
        tg_inbox_poll(reply, cfg, dir, wait, in->reliable, in->group);
        if (tg_watch_stop(reply))
            break;
    }
    tg_watch_finish(reply, cfg, dir, timed_out, polls, in->reliable, in->bot_id);
}

static void tg_watch_locked(struct zcl_command_reply *reply, const struct tg_config *cfg,
                            const char *dir, const struct tg_watch_in *in)
{
    int pending = tg_watch_pending(reply, cfg, dir, in);
    if (pending < 0)
        return;
    if (pending > 0) {
        tg_watch_finish(reply, cfg, dir, false, 0, in->reliable, in->bot_id);
        return;
    }
    tg_watch_loop(reply, cfg, dir, in);
}

void zcl_native_handle_ops_telegram_watch(const struct zcl_command_request *request,
                                          struct zcl_command_reply *reply)
{
    struct tg_config cfg;
    struct tg_watch_in in = {0};
    char dir[TG_PATH_MAX] = {0};
    char lock_path[TG_PATH_MAX + 16] = {0};
    struct platform_process_lock lock;
    if (!reply || !tg_load(reply, &cfg))
        return;
    platform_process_lock_init(&lock);
    if (tg_watch_ready(request, reply, &cfg, &in, dir, sizeof dir, lock_path, sizeof lock_path,
                       &lock))
        tg_watch_locked(reply, &cfg, dir, &in);
    platform_process_lock_release(&lock);
    memory_cleanse(&cfg, sizeof cfg);
}
