/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ops.telegram leaves against a scripted transport and a loopback
 * Bot API: chunking, secret refusal, offset persistence, allowlist, 409,
 * credential modes, configure, and a canary token that must never surface. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_telegram.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "mcp/mcp_policy.h"
#include "platform/clock.h"
#include "platform/process_lock.h"
#include "platform/temp_directory.h"
#include "domain/encoding/base58.h"
#include "domain/wallet/mnemonic.h"
#include <stdio.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define TGT_CANARY "7777777777:CANARYtokenCANARYtokenCANARYtoken1234"
#define TGT_CANARY_B "8888888888:CANARYtokenCANARYtokenCANARYtoken5678"
#define TGT_ENV_TEXT \
    "TELEGRAM_BOT_TOKEN=" TGT_CANARY "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99, 100\n"
#define TGT_BODY 20000
#define TGT_CALLS 8

struct tgt_fake {
    int calls;
    char method[TGT_CALLS][24];
    char body[TGT_CALLS][TGT_BODY];
    int script_status;
    const char *script_body;
    bool fail_transport;
    int next_id;
    const char *queue[4];
    int queue_n;
    int queue_i;
    bool advance_s;
};

static struct tgt_fake g_fake;
static int64_t g_watch_ns;
static struct zcl_command_reply r;
static bool clean;
static char g_root[PLATFORM_TEMP_PATH_MAX];
static char g_env[PLATFORM_TEMP_PATH_MAX + 32];

static bool tgt_respond(struct tg_response *out, int status, const char *body)
{
    out->status = status;
    out->body = strdup(body);
    out->len = strlen(body);
    return out->body != NULL;
}

static int tgt_body_timeout(const char *body)
{
    const char *p = body ? strstr(body, "\"timeout\":") : NULL;
    int value = 0;
    if (!p)
        return 0;
    p += 10;
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (*p - '0');
        p++;
    }
    return value;
}

static void tgt_watch_advance(const struct tgt_fake *fake, const char *body)
{
    int waited;
    if (!fake->advance_s)
        return;
    waited = tgt_body_timeout(body);
    if (waited > 0)
        g_watch_ns += (int64_t)waited * 1000000000LL;
}

static bool tgt_watch_queued(struct tgt_fake *fake, struct tg_response *out)
{
    const char *body;
    if (fake->queue_i >= fake->queue_n || fake->queue_i >= 4)
        return false;
    body = fake->queue[fake->queue_i++];
    return body && tgt_respond(out, 200, body);
}

static bool tgt_transport(void *ctx, const char *token, const char *method, const char *body,
                          int timeout_s, struct tg_response *out)
{
    struct tgt_fake *f = ctx;
    char text[160];
    (void)timeout_s;
    if ((strcmp(token, TGT_CANARY) != 0 && strcmp(token, TGT_CANARY_B) != 0) || f->calls >= TGT_CALLS)
        return false;
    snprintf(f->method[f->calls], sizeof(f->method[0]), "%s", method);
    snprintf(f->body[f->calls], TGT_BODY, "%s", body);
    f->calls++;
    if (f->fail_transport)
        return false;
    tgt_watch_advance(f, body);
    if (tgt_watch_queued(f, out))
        return true;
    if (f->script_body) {
        const char *scripted = f->script_body;
        f->script_body = NULL;
        return tgt_respond(out, f->script_status, scripted);
    }
    if (!strcmp(method, "sendMessage")) {
        snprintf(text, sizeof(text), "{\"ok\":true,\"result\":{\"message_id\":%d}}", ++f->next_id);
        return tgt_respond(out, 200, text);
    }
    if (!strcmp(method, "getMe"))
        return tgt_respond(out, 200,
                           "{\"ok\":true,\"result\":{\"id\":7777777777,\"is_bot\":true,"
                           "\"first_name\":\"Vibebot\",\"username\":\"Vibecodercbot\"}}");
    return tgt_respond(out, 200, "{\"ok\":true,\"result\":[]}");
}

static void tgt_script(int status, const char *body)
{
    g_fake.script_status = status;
    g_fake.script_body = body;
}

static bool tgt_write_file(const char *path, const char *text, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    bool ok = fputs(text, f) >= 0;
    ok = fclose(f) == 0 && ok;
    return ok && chmod(path, mode) == 0;
}

static bool tgt_setup(void)
{
    char state[PLATFORM_TEMP_PATH_MAX + 16];
    if (!platform_temp_directory_create("z23-telegram-test", g_root, sizeof(g_root)))
        return false;
    /* The state root refuses a path with a symlink component. On macOS the
     * temp directory sits under /var, a symlink to /private/var, so use the
     * resolved path (a no-op on Linux). */
    char resolved[PATH_MAX];
    if (!realpath(g_root, resolved) || strlen(resolved) >= sizeof(g_root))
        return false;
    snprintf(g_root, sizeof(g_root), "%s", resolved);
    snprintf(g_env, sizeof(g_env), "%s/telegram.env", g_root);
    snprintf(state, sizeof(state), "%s/state", g_root);
    memset(&g_fake, 0, sizeof(g_fake));
    setenv("Z23_TELEGRAM_ENV", g_env, 1);
    setenv("XDG_STATE_HOME", state, 1);
    unsetenv("Z23_TELEGRAM_API");
    tg_transport_override(tgt_transport, &g_fake);
    return tgt_write_file(g_env, TGT_ENV_TEXT, 0600);
}

/* Run one leaf with a JSON input; the serialized reply must never hold the canary. */
static bool tgt_call(const char *path, const char *input_json, struct zcl_command_reply *reply,
                     bool *canary_free)
{
    struct json_value input = {0};
    char out[65536];
    zcl_command_reply_init(reply, NULL);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    if (!spec || !spec->handler || !json_read(&input, input_json, strlen(input_json)))
        return false;
    struct zcl_command_request request = {.spec = spec, .input = &input};
    spec->handler(&request, reply);
    size_t n = json_write(&reply->data, out, sizeof(out));
    snprintf(out + (n < sizeof(out) - 1 ? n : sizeof(out) - 1), sizeof(out) - (n < sizeof(out) - 1 ? n : sizeof(out) - 1),
             "%s%s%s%s", reply->error.code, reply->error.message, reply->error.evidence, reply->error.next_action);
    *canary_free = strstr(out, "CANARYtoken") == NULL;
    json_free(&input);
    return true;
}

static bool tgt_failed(const struct zcl_command_reply *r, const char *code)
{
    return r->status == ZCL_COMMAND_STATUS_FAILED && !strcmp(r->error.code, code);
}

static int64_t tgt_int(const struct zcl_command_reply *r, const char *key)
{
    return json_get_int(json_get(&r->data, key));
}

static int tgt_case_0(void)
{
    int failures = 0;
    char *text = malloc(9001);
    char input[9200];
    memset(text, 'a', 9000);
    text[9000] = '\0';
    snprintf(input, sizeof(input), "{\"text\":\"%s\"}", text);
    TEST_CASE("telegram send splits 9000 characters into 3 messages") {
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.send", input, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "chunks"), 3);
        ASSERT_EQ(g_fake.calls, 3);
        ASSERT(clean);
        struct json_value b = {0};
        ASSERT(json_read(&b, g_fake.body[0], strlen(g_fake.body[0])));
        ASSERT_EQ(strlen(json_get_str(json_get(&b, "text"))), 4096);
        ASSERT_EQ(json_get_int(json_get(&b, "chat_id")), 4242);
        ASSERT(json_get(&b, "reply_parameters") == NULL);
        json_free(&b);
        ASSERT_EQ(json_get_int(json_at(json_get(&r.data, "message_ids"), 2)), 3);
        json_free(&r.data);
    } TEST_END
    free(text);
    return failures;
}

static int tgt_case_1(void)
{
    int failures = 0;
    TEST_CASE("telegram chunks keep UTF-8 whole and count UTF-16 units") {
        char two[8200], four[8200];
        for (int i = 0; i < 4097; i++)
            memcpy(two + 2 * i, "\xC3\xA9", 2);
        ASSERT_EQ(tg_chunk_len(two, 2 * 4097), 2 * 4096);
        for (int i = 0; i < 2049; i++)
            memcpy(four + 4 * i, "\xF0\x9F\x98\x80", 4);
        ASSERT_EQ(tg_chunk_len(four, 4 * 2049), 4 * 2048);
        ASSERT(tg_utf8_valid("caf\xC3\xA9", 5));
        ASSERT(!tg_utf8_valid("\xC3", 1));
        ASSERT(!tg_utf8_valid("\xED\xA0\x80", 3));
    } TEST_END
    return failures;
}

static int tgt_case_2(void)
{
    int failures = 0;
    TEST_CASE("telegram send refuses secrets before any request") {
        static const char *const bad[] = {
            "{\"text\":\"my seed phrase is above\"}",
            "{\"text\":\"token 7777777777:CANARYtokenCANARYtokenCANARYtoken1234\"}",
            "{\"text\":\"key sk-abcdefghijklmnopqrstuvwxyz0123\"}", /* api-key-example-ok */
            "{\"text\":\"Bearer abcdefghijklmnopqrstuvwxyz\"}", /* api-key-example-ok */
            "{\"text\":\"see abcdefghij.onion now\"}",
            "{\"text\":\"1234567890:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
        };
        memset(&g_fake, 0, sizeof(g_fake));
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(tgt_call("ops.telegram.send", bad[i], &r, &clean));
            ASSERT(tgt_failed(&r, "TELEGRAM_SECRET_REFUSED"));
            ASSERT(clean);
        }
        ASSERT_EQ(g_fake.calls, 0);
    } TEST_END
    return failures;
}

static int tgt_case_3(void)
{
    int failures = 0;
    TEST_CASE("telegram send idempotency key returns the first send") {
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"idempotency_key\":\"job-1\"}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"idempotency_key\":\"job-1\"}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&r.data, "duplicate")));
        ASSERT_EQ(g_fake.calls, 1);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"x\",\"idempotency_key\":\"bad key\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_BAD_KEY"));
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"other\",\"idempotency_key\":\"job-1\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "IDEMPOTENCY_KEY_REUSED"));
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"chat_id\":99,\"idempotency_key\":\"job-1\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "IDEMPOTENCY_KEY_REUSED"));
        ASSERT_EQ(g_fake.calls, 1);
    } TEST_END
    return failures;
}

static int tgt_case_4(void)
{
    int failures = 0;
    TEST_CASE("telegram send only reaches allowlisted chats and reports API errors safely") {
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hi\",\"chat_id\":555}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_CHAT_NOT_ALLOWED"));
        ASSERT_EQ(g_fake.calls, 0);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hi\",\"chat_id\":99}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        json_free(&r.data);
        tgt_script(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: " TGT_CANARY " chat not found\"}");
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hi\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_REJECTED"));
        ASSERT(clean);
        g_fake.fail_transport = true;
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hi\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_UNREACHABLE"));
        ASSERT(clean);
        g_fake.fail_transport = false;
    } TEST_END
    return failures;
}

static int tgt_explicit_target_refusal_case(void)
{
    int failures = 0;
    TEST_CASE("telegram invalid explicit destinations never fall back to the owner") {
        static const char *const bad[] = {
            "0", "null", "true", "false", "1.5", "[]", "{}", "\"99\"", "\"@z23_chat\""
        };
        memset(&g_fake, 0, sizeof(g_fake));
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            char input[200];
            snprintf(input, sizeof(input), "{\"text\":\"target probe\",\"chat_id\":%s,"
                     "\"idempotency_key\":\"target-correction\"}", bad[i]);
            ASSERT(tgt_call("ops.telegram.send", input, &r, &clean));
            ASSERT(tgt_failed(&r, "TELEGRAM_BAD_CHAT_ID"));
            ASSERT_STR_EQ(r.error.phase, "normalize");
            ASSERT(!r.error.mutated);
            ASSERT_EQ(g_fake.calls, 0);
            ASSERT(clean);
            json_free(&r.data);
        }
    } TEST_END
    return failures;
}

static int tgt_explicit_group_case(void)
{
    int failures = 0;
    if (!tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
                       "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=-100123\n", 0600)) return 1;
    TEST_CASE("telegram corrected group target keeps its idempotency key and exact destination") {
        const char *input = "{\"text\":\"target probe\",\"chat_id\":-100123,"
                            "\"idempotency_key\":\"target-correction\"}";
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.send", input, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "chat_id"), -100123);
        ASSERT(!json_get_bool(json_get(&r.data, "duplicate")));
        ASSERT_EQ(g_fake.calls, 1);
        struct json_value sent = {0};
        ASSERT(json_read(&sent, g_fake.body[0], strlen(g_fake.body[0])));
        ASSERT_EQ(json_get_int(json_get(&sent, "chat_id")), -100123);
        json_free(&sent);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", input, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&r.data, "duplicate")));
        ASSERT_EQ(g_fake.calls, 1);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"default probe\"}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "chat_id"), 4242);
        ASSERT_EQ(g_fake.calls, 2);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"blocked probe\",\"chat_id\":-100124}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_CHAT_NOT_ALLOWED"));
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT(clean);
        json_free(&r.data);
    } TEST_END
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    return failures;
}

static const char updates[] =
        "{\"ok\":true,\"result\":["
        "{\"update_id\":10,\"message\":{\"message_id\":1,\"date\":1,\"text\":\"hello\","
        "\"from\":{\"id\":4242,\"username\":\"owner\"},\"chat\":{\"id\":4242,\"type\":\"private\"}}},"
        "{\"update_id\":11,\"message\":{\"message_id\":2,\"date\":2,\"text\":\"stranger\","
        "\"from\":{\"id\":555},\"chat\":{\"id\":555,\"type\":\"private\"}}},"
        "{\"update_id\":12,\"message\":{\"message_id\":3,\"date\":3,\"text\":\"in a group\","
        "\"from\":{\"id\":4242},\"chat\":{\"id\":-9,\"type\":\"group\"}}}]}";

static int tgt_case_5(void)
{
    int failures = 0;
    TEST_CASE("telegram inbox keeps allowlisted DMs, drops strangers, persists the offset") {
        memset(&g_fake, 0, sizeof(g_fake));
        tgt_script(200, updates);
        ASSERT(tgt_call("ops.telegram.inbox", "{\"wait_s\":0}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "count"), 1);
        ASSERT_EQ(tgt_int(&r, "dropped"), 2);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 13);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&r.data, "messages"), 0), "text")), "hello");
        ASSERT(strstr(g_fake.body[0], "\"offset\":0") != NULL);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(strstr(g_fake.body[1], "\"offset\":13") != NULL);
        ASSERT_EQ(tgt_int(&r, "count"), 0);
        ASSERT(clean);
        json_free(&r.data);
    } TEST_END
    return failures;
}

static const char tgt_reliable_updates[] =
    "{\"ok\":true,\"result\":["
    "{\"update_id\":20,\"message\":{\"message_id\":7,\"date\":10,\"text\":\"group human\","
      "\"from\":{\"id\":555,\"is_bot\":false},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}},"
    "{\"update_id\":21,\"message\":{\"message_id\":8,\"date\":11,\"text\":\"bot\","
      "\"from\":{\"id\":556,\"is_bot\":true},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}},"
    "{\"update_id\":22,\"message\":{\"message_id\":9,\"date\":12,\"text\":\"anonymous\","
      "\"sender_chat\":{\"id\":-100123},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}},"
    "{\"update_id\":23,\"message\":{\"message_id\":10,\"date\":13,\"text\":\"other group\","
      "\"from\":{\"id\":557,\"is_bot\":false},\"chat\":{\"id\":-100124,\"type\":\"supergroup\"}}},"
    "{\"update_id\":24,\"message\":{\"message_id\":13,\"date\":16,\"text\":\"unknown bot status\","
      "\"from\":{\"id\":560},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}},"
    "{\"update_id\":25,\"message\":{\"message_id\":14,\"date\":17,\"text\":\"channel\","
      "\"from\":{\"id\":561,\"is_bot\":false},\"sender_chat\":{\"id\":-5},"
      "\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}}]}";

static bool tgt_reliable_refused(const char *request, int calls)
{
    bool ok = tgt_call("ops.telegram.inbox", request, &r, &clean) &&
              r.status == ZCL_COMMAND_STATUS_FAILED && g_fake.calls == calls && clean;
    json_free(&r.data);
    return ok;
}

static bool tgt_reliable_locked(const char *request, const char *ack)
{
    char dir[1100], path[1200];
    struct platform_process_lock lock;
    if (!tg_state_dir(dir, sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/poll.lock", dir) >= (int)sizeof(path)) return false;
    platform_process_lock_init(&lock);
    if (!platform_process_lock_try_acquire(&lock, path, true)) return false;
    int calls = g_fake.calls;
    bool replay = tgt_reliable_refused(request, calls);
    bool acknowledge = tgt_reliable_refused(ack, calls);
    bool legacy = tgt_reliable_refused("{}", calls);
    platform_process_lock_release(&lock);
    return replay && acknowledge && legacy;
}

static bool tgt_reliable_corrupt(const char *request, int calls, int64_t expected_offset)
{
    char dir[1100], path[1200]; int64_t offset = -1;
    if (!tg_state_dir(dir, sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/pending-7777777777", dir) >= (int)sizeof(path) ||
        !tgt_write_file(path, "not a valid pending batch\n", 0600)) return false;
    bool ok = tgt_call("ops.telegram.inbox", request, &r, &clean) &&
              tgt_failed(&r, "TELEGRAM_PENDING_REFUSED") && g_fake.calls == calls && clean &&
              tg_offset_load(dir, TGT_CANARY, &offset) && offset == expected_offset;
    json_free(&r.data);
    if (unlink(path) != 0) ok = false;
    return ok;
}

static bool tgt_reliable_item(const struct zcl_command_reply *reply)
{
    const struct json_value *item = json_at(json_get(&reply->data, "messages"), 0);
    return item && json_get_int(json_get(item, "update_id")) == 20 &&
           json_get_int(json_get(item, "message_id")) == 7 &&
           json_get_int(json_get(item, "from_id")) == 555 &&
           json_get_int(json_get(item, "chat_id")) == -100123 &&
           !strcmp(json_get_str(json_get(item, "chat_type")), "supergroup") &&
           !strcmp(json_get_str(json_get(item, "text")), "group human");
}

static bool tgt_reliable_replay_equals(const char *request, const char *expected, size_t length, int calls)
{
    char replay[8192];
    bool ok = tgt_call("ops.telegram.inbox", request, &r, &clean) &&
              r.status == ZCL_COMMAND_STATUS_PASSED && g_fake.calls == calls && clean &&
              json_write(&r.data, replay, sizeof(replay)) == length && !strcmp(replay, expected);
    json_free(&r.data);
    return ok;
}

static bool tgt_reliable_ack_write_failure(const char *request, const char *ack,
                                           const char *expected, size_t length)
{
    char dir[1100], path[1200]; int64_t offset = -1;
    if (!tg_state_dir(dir, sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/offset-7777777777", dir) >= (int)sizeof(path) ||
        mkdir(path, 0700) != 0) return false;
    int calls = g_fake.calls;
    bool refused = tgt_reliable_refused(ack, calls);
    bool removed = rmdir(path) == 0;
    bool unchanged = tg_offset_load(dir, TGT_CANARY, &offset) && offset == 0;
    bool replayed = tgt_reliable_replay_equals(request, expected, length, calls);
    return refused && removed && unchanged && replayed;
}

static bool tgt_reliable_private_pending(const char *request, const char *expected, size_t length)
{
    char dir[1100], path[1200];
    if (!tg_state_dir(dir, sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/pending-7777777777", dir) >= (int)sizeof(path) ||
        chmod(path, 0644) != 0) return false;
    int calls = g_fake.calls;
    bool refused = tgt_reliable_refused(request, calls);
    bool restored = chmod(path, 0600) == 0;
    bool replayed = tgt_reliable_replay_equals(request, expected, length, calls);
    return refused && restored && replayed;
}

static int tgt_reliable_replay_case(void)
{
    int failures = 0;
    const char *old_state = getenv("XDG_STATE_HOME");
    char *saved = old_state ? strdup(old_state) : NULL;
    char state[PLATFORM_TEMP_PATH_MAX + 32], receipt[65] = {0};
    char first[8192], replay[8192], ack[256];
    bool changed = false;
    TEST_CASE("telegram reliable group inbox replays until exact acknowledgment") {
        ASSERT(!old_state || saved);
        ASSERT(snprintf(state, sizeof(state), "%s/reliable-state", g_root) < (int)sizeof(state));
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=00000:CANARYtokenCANARYtokenCANARYtoken1234\n"
               "TELEGRAM_CHAT_ID=4242\n", 0600));
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_BAD_BOT_ID"));
        ASSERT_EQ(g_fake.calls, 0);
        ASSERT(clean); json_free(&r.data);
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
               "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n", 0600));
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_reliable_refused("{\"reliable\":true,\"group_chat_id\":-100124}", 0));
        ASSERT(tgt_reliable_refused("{\"reliable\":true,\"group_chat_id\":\"-100123\"}", 0));
        tgt_script(200, tgt_reliable_updates);
        const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT_EQ(tgt_int(&r, "count"), 1);
        ASSERT_EQ(tgt_int(&r, "dropped"), 5);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 26);
        ASSERT(tgt_reliable_item(&r));
        ASSERT_EQ(tgt_int(&r, "bot_id"), 7777777777LL);
        const char *value = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(strlen(value) == 64 && strspn(value, "0123456789abcdef") == 64);
        memcpy(receipt, value, sizeof(receipt));
        size_t n = json_write(&r.data, first, sizeof(first));
        ASSERT(n > 0 && n < sizeof(first));
        ASSERT(clean); json_free(&r.data);
        /* Treat the first reply as lost; retry must not contact Telegram. */
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(json_write(&r.data, replay, sizeof(replay)) == n && !strcmp(first, replay));
        json_free(&r.data);
        ASSERT(tgt_reliable_refused("{}", 1));
        ASSERT(tgt_reliable_refused("{\"reliable\":true}", 1));
        ASSERT(tgt_reliable_refused("{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":17}", 1));
        ASSERT(tgt_reliable_refused("{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"0000000000000000000000000000000000000000000000000000000000000000\"}", 1));
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(json_write(&r.data, replay, sizeof(replay)) == n && !strcmp(first, replay));
        json_free(&r.data);
        ASSERT(snprintf(ack, sizeof(ack), "{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"%s\"}", receipt) < (int)sizeof(ack));
        ASSERT(tgt_reliable_locked(request, ack));
        ASSERT(tgt_reliable_ack_write_failure(request, ack, first, n));
        ASSERT(tgt_reliable_private_pending(request, first, n));
        ASSERT(tgt_call("ops.telegram.inbox", ack, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT_EQ(tgt_int(&r, "count"), 0);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 26);
        ASSERT(json_get(&r.data, "receipt") == NULL);
        ASSERT_EQ(tgt_int(&r, "bot_id"), 7777777777LL);
        json_free(&r.data);
        /* A repeated Bot API payload below the committed offset is already
         * acknowledged and may be discarded without moving the cursor. */
        tgt_script(200, tgt_reliable_updates);
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT_EQ(tgt_int(&r, "count"), 0);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 26);
        ASSERT(strstr(g_fake.body[1], "\"offset\":26") != NULL);
        ASSERT(clean);
        json_free(&r.data);
        ASSERT(tgt_reliable_corrupt(request, 2, 26));
    } TEST_END
    json_free(&r.data);
    if (changed && (saved ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME")) != 0) failures++;
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}

/* Quote characters double in JSON. Three valid messages fit the transport
 * response but their encoded inbox items do not all fit one 10,000-byte batch. */
static bool tgt_bot_config(bool second)
{
    const char *env_a = "TELEGRAM_BOT_TOKEN=" TGT_CANARY "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n";
    const char *env_b = "TELEGRAM_BOT_TOKEN=" TGT_CANARY_B "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n";
    return tgt_write_file(g_env, second ? env_b : env_a, 0600);
}

/* Common transport contract for both fresh and replayed identity envelopes. */
static bool tgt_identity_ok(int64_t expected)
{
    return r.status == ZCL_COMMAND_STATUS_PASSED && clean &&
           tgt_int(&r, "bot_id") == expected;
}

static int tgt_reliable_cross_bot_case(void)
{
    int failures = 0;
    const char *old_state = getenv("XDG_STATE_HOME");
    char *saved = old_state ? strdup(old_state) : NULL;
    char state[PLATFORM_TEMP_PATH_MAX + 32], first[8192], replay[8192];
    char receipt_a[65] = {0}, receipt_b[65] = {0}, ack[256];
    bool changed = false;
    const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
    TEST_CASE("telegram reliable pending batches bind the bot identity") {
        ASSERT(!old_state || saved);
        ASSERT(snprintf(state, sizeof state, "%s/cross-bot-state", g_root) < (int)sizeof state);
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_bot_config(false)); tgt_script(200, tgt_reliable_updates);
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT(tgt_identity_ok(7777777777LL));
        ASSERT(tgt_reliable_item(&r));
        const char *a = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(strlen(a) == 64 && strspn(a, "0123456789abcdef") == 64);
        memcpy(receipt_a, a, sizeof receipt_a);
        size_t first_n = json_write(&r.data, first, sizeof first);
        ASSERT(first_n > 0 && first_n < sizeof first); json_free(&r.data);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_bot_config(true)); tgt_script(200, tgt_reliable_updates);
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT(tgt_identity_ok(8888888888LL));
        ASSERT(tgt_reliable_item(&r));
        const char *b = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(strlen(b) == 64 && strspn(b, "0123456789abcdef") == 64);
        memcpy(receipt_b, b, sizeof receipt_b);
        ASSERT(strcmp(receipt_a, receipt_b) != 0); json_free(&r.data);
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT(tgt_bot_config(false));
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT(tgt_identity_ok(7777777777LL));
        ASSERT(json_write(&r.data, replay, sizeof replay) == first_n && !strcmp(first, replay));
        ASSERT_EQ(g_fake.calls, 2); json_free(&r.data);
        ASSERT(snprintf(ack, sizeof ack, "{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"%s\"}", receipt_a) < (int)sizeof ack);
        ASSERT(tgt_call("ops.telegram.inbox", ack, &r, &clean));
        ASSERT(tgt_identity_ok(7777777777LL));
        ASSERT_EQ(tgt_int(&r, "next_offset"), 26);
        ASSERT_EQ(g_fake.calls, 2); json_free(&r.data);
        ASSERT(tgt_bot_config(true));
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT(tgt_identity_ok(8888888888LL));
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "receipt")), receipt_b);
        ASSERT_EQ(g_fake.calls, 2); json_free(&r.data);
    } TEST_END
    json_free(&r.data);
    if (changed && (saved ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME")) != 0) failures++;
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}

static bool tgt_reliable_escaped_updates(char *out, size_t cap, int first, int count)
{
    char escaped[4401];
    for (size_t i = 0; i < 2200; ++i) { escaped[i * 2] = '\\'; escaped[i * 2 + 1] = '"'; }
    escaped[4400] = 0;
    int n = snprintf(out, cap, "{\"ok\":true,\"result\":[");
    if (n < 0 || (size_t)n >= cap) return false;
    size_t used = (size_t)n;
    for (int i = 0; i < count; ++i) {
        n = snprintf(out + used, cap - used,
            "%s{\"update_id\":%d,\"message\":{\"message_id\":%d,\"date\":1,\"text\":\"%s\","
            "\"from\":{\"id\":555,\"is_bot\":false},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}}",
            i ? "," : "", first + i, first + i, escaped);
        if (n < 0 || (size_t)n >= cap - used) return false;
        used += (size_t)n;
    }
    n = snprintf(out + used, cap - used, "]}");
    return n > 0 && (size_t)n < cap - used;
}

static int tgt_reliable_encoded_budget_case(void)
{
    int failures = 0;
    const char *old_state = getenv("XDG_STATE_HOME");
    char *saved = old_state ? strdup(old_state) : NULL;
    char state[PLATFORM_TEMP_PATH_MAX + 32], receipt[65] = {0}, ack[256];
    static char updates[TGT_BODY];
    bool changed = false;
    TEST_CASE("telegram reliable inbox preserves an update beyond the encoded budget") {
        ASSERT(!old_state || saved);
        ASSERT(snprintf(state, sizeof(state), "%s/encoded-state", g_root) < (int)sizeof(state));
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
               "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n", 0600));
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_reliable_escaped_updates(updates, sizeof(updates), 100, 3));
        tgt_script(200, updates);
        const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "count"), 2);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 102);
        ASSERT(json_get_bool(json_get(&r.data, "more")));
        ASSERT_EQ(json_get_int(json_get(json_at(json_get(&r.data, "messages"), 1), "update_id")), 101);
        const char *value = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(strlen(value) == 64 && strspn(value, "0123456789abcdef") == 64);
        memcpy(receipt, value, sizeof(receipt)); json_free(&r.data);
        ASSERT(snprintf(ack, sizeof(ack), "{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"%s\"}", receipt) < (int)sizeof(ack));
        ASSERT(tgt_call("ops.telegram.inbox", ack, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1); json_free(&r.data);
        ASSERT(tgt_reliable_escaped_updates(updates, sizeof(updates), 102, 1));
        tgt_script(200, updates);
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT(strstr(g_fake.body[1], "\"offset\":102") != NULL);
        ASSERT_EQ(tgt_int(&r, "count"), 1);
        ASSERT_EQ(json_get_int(json_get(json_at(json_get(&r.data, "messages"), 0), "update_id")), 102);
        ASSERT_EQ(strlen(json_get_str(json_get(json_at(json_get(&r.data, "messages"), 0), "text"))), 2200);
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    if (changed && (saved ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME")) != 0) failures++;
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}

static bool tgt_reliable_controls_update(char *out, size_t cap)
{
    char username[201]; memset(username, 'u', sizeof(username) - 1); username[200] = 0;
    int n = snprintf(out, cap, "{\"ok\":true,\"result\":[{\"update_id\":30,\"message\":{"
        "\"message_id\":30,\"date\":1,\"from\":{\"id\":555,\"is_bot\":false,\"username\":\"%s\"},"
        "\"chat\":{\"id\":-100123,\"type\":\"supergroup\"},\"text\":\"", username);
    if (n < 0 || (size_t)n >= cap || cap - (size_t)n <= 18005) return false;
    size_t used = (size_t)n;
    for (size_t i = 0; i < 3000; ++i) { memcpy(out + used, "\\u0001", 6); used += 6; }
    n = snprintf(out + used, cap - used, "\"}}]}");
    return n > 0 && (size_t)n < cap - used;
}

static bool tgt_reliable_control_item(const struct zcl_command_reply *reply)
{
    const struct json_value *item = json_at(json_get(&reply->data, "messages"), 0);
    if (!item || !json_get_bool(json_get(item, "truncated")) ||
        !json_get_bool(json_get(item, "username_truncated"))) return false;
    const char *text = json_get_str(json_get(item, "text"));
    size_t len = strlen(text);
    if (len == 0 || len >= 3000 || strlen(json_get_str(json_get(item, "username"))) != 128) return false;
    for (size_t i = 0; i < len; ++i) if ((unsigned char)text[i] != 1) return false;
    return true;
}

static int tgt_reliable_single_escaped_case(void)
{
    int failures = 0; const char *old_state = getenv("XDG_STATE_HOME");
    char *saved = old_state ? strdup(old_state) : NULL;
    char state[PLATFORM_TEMP_PATH_MAX + 32], receipt[65], ack[256];
    static char update[TGT_BODY]; bool changed = false;
    TEST_CASE("telegram reliable inbox returns an ackable prefix for heavily escaped text") {
        ASSERT(!old_state || saved);
        ASSERT(snprintf(state, sizeof(state), "%s/control-state", g_root) < (int)sizeof(state));
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
               "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n", 0600));
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_reliable_controls_update(update, sizeof(update)));
        tgt_script(200, update);
        const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "count"), 1);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 31);
        ASSERT(tgt_reliable_control_item(&r));
        const char *value = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(strlen(value) == 64 && strspn(value, "0123456789abcdef") == 64);
        memcpy(receipt, value, sizeof(receipt)); json_free(&r.data);
        ASSERT(snprintf(ack, sizeof(ack), "{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"%s\"}", receipt) < (int)sizeof(ack));
        ASSERT(tgt_call("ops.telegram.inbox", ack, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 31);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    if (changed && (saved ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME")) != 0) failures++;
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}

static bool tgt_reliable_empty_state(void)
{
    char dir[1100], path[1200]; struct stat st; int64_t offset = -1;
    if (!tg_state_dir(dir, sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/pending-7777777777", dir) >= (int)sizeof(path)) return false;
    errno = 0;
    if (lstat(path, &st) == 0 || errno != ENOENT) return false;
    return tg_offset_load(dir, TGT_CANARY, &offset) && offset == 0;
}

static bool tgt_reliable_bad_batch(const char *request, const char *payload, unsigned index)
{
    int calls = g_fake.calls;
    tgt_script(200, payload);
    bool ran = tgt_call("ops.telegram.inbox", request, &r, &clean);
    bool ok = ran && r.status == ZCL_COMMAND_STATUS_FAILED && clean &&
              g_fake.calls == calls + 1 && tgt_reliable_empty_state();
    if (!ok) fprintf(stderr, "reliable invalid batch=%u ran=%d status=%d code=%s calls=%d\n",
                     index, ran, (int)r.status, r.error.code, g_fake.calls);
    json_free(&r.data);
    return ok;
}

#define TGT_RELIABLE_HUMAN "\"message\":{\"message_id\":7,\"date\":1,\"text\":\"eligible\",\"from\":{\"id\":555,\"is_bot\":false},\"chat\":{\"id\":-100123,\"type\":\"supergroup\"}}"
static int tgt_reliable_invalid_batch_case(void)
{
    static const char *const payloads[] = {
        "{\"ok\":true,\"result\":[{\"update_id\":11," TGT_RELIABLE_HUMAN "},{\"update_id\":10," TGT_RELIABLE_HUMAN "}]}",
        "{\"ok\":true,\"result\":[{\"update_id\":\"bad\"," TGT_RELIABLE_HUMAN "},{\"update_id\":12," TGT_RELIABLE_HUMAN "}]}",
        "{\"ok\":true,\"result\":[{" TGT_RELIABLE_HUMAN "},{\"update_id\":12," TGT_RELIABLE_HUMAN "}]}",
        "{\"ok\":true,\"result\":[{\"update_id\":11," TGT_RELIABLE_HUMAN "},{\"update_id\":11," TGT_RELIABLE_HUMAN "}]}",
        "{\"ok\":true,\"result\":[{\"update_id\":9223372036854775807," TGT_RELIABLE_HUMAN "},{\"update_id\":12," TGT_RELIABLE_HUMAN "}]}"
    };
    int failures = 0; const char *old_state = getenv("XDG_STATE_HOME");
    char *saved = old_state ? strdup(old_state) : NULL;
    char state[PLATFORM_TEMP_PATH_MAX + 32]; bool changed = false;
    TEST_CASE("telegram reliable inbox refuses invalid fresh update ordering without advancing") {
        ASSERT(!old_state || saved);
        ASSERT(snprintf(state, sizeof(state), "%s/invalid-order-state", g_root) < (int)sizeof(state));
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
               "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n", 0600));
        memset(&g_fake, 0, sizeof(g_fake));
        const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
        bool ok = true;
        for (unsigned i = 0; i < sizeof(payloads) / sizeof(payloads[0]); ++i)
            ok = tgt_reliable_bad_batch(request, payloads[i], i) && ok;
        ASSERT(ok);
        tgt_script(200, tgt_reliable_updates);
        ASSERT(tgt_call("ops.telegram.inbox", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "count"), 1);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 26);
        ASSERT_EQ(g_fake.calls, 6);
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    if (changed && (saved ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME")) != 0) failures++;
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}
#undef TGT_RELIABLE_HUMAN

static int tgt_case_6(void)
{
    int failures = 0;
    TEST_CASE("telegram inbox maps 409 to POLLER_CONFLICT and keeps the offset") {
        tgt_script(409, "{\"ok\":false,\"error_code\":409,\"description\":\"Conflict: terminated by other getUpdates request\"}");
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "POLLER_CONFLICT"));
        ASSERT(strstr(r.error.message, "another host or process") != NULL);
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(strstr(g_fake.body[g_fake.calls - 1], "\"offset\":13") != NULL);
        json_free(&r.data);
    } TEST_END
    return failures;
}

static int tgt_case_mono(void)
{
    int failures = 0;
    static const char skewed[] =
        "{\"ok\":true,\"result\":[{\"message\":{\"message_id\":1}},"
        "{\"update_id\":3,\"message\":{\"message_id\":2}},"
        "{\"update_id\":9223372036854775807,\"message\":{\"message_id\":3}}]}";
    TEST_CASE("telegram inbox offset never moves backwards or past INT64_MAX") {
        tgt_script(200, skewed);
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(tgt_int(&r, "count"), 0);
        ASSERT_EQ(tgt_int(&r, "dropped"), 3);
        ASSERT_EQ(tgt_int(&r, "next_offset"), 13);
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(strstr(g_fake.body[g_fake.calls - 1], "\"offset\":13") != NULL);
        json_free(&r.data);
    } TEST_END
    return failures;
}

static int tgt_case_7(void)
{
    int failures = 0;
    TEST_CASE("telegram inbox refuses while a local poll lock is held") {
        char dir[1100], lock_path[1200];
        struct platform_process_lock lock;
        int before = g_fake.calls;
        ASSERT(tg_state_dir(dir, sizeof(dir)));
        snprintf(lock_path, sizeof(lock_path), "%s/poll.lock", dir);
        platform_process_lock_init(&lock);
        ASSERT(platform_process_lock_try_acquire(&lock, lock_path, true));
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "POLL_LOCKED"));
        ASSERT_EQ(g_fake.calls, before);
        ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
        ASSERT(json_get_bool(json_get(&r.data, "poll_lock_held")));
        json_free(&r.data);
        platform_process_lock_release(&lock);
    } TEST_END
    return failures;
}

static int tgt_status_case(void)
{
    int failures = 0;
    TEST_CASE("telegram status reports the bot and never the token") {
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&r.data, "bot"), "username")), "Vibecodercbot");
        ASSERT(json_get_bool(json_get(&r.data, "chat_configured")));
        ASSERT_EQ(tgt_int(&r, "allow_count"), 3);
        ASSERT(!json_get_bool(json_get(&r.data, "poll_lock_held")));
        ASSERT(clean);
        json_free(&r.data);
    } TEST_END
    return failures;
}

static int tgt_status_privacy_case(void)
{
    int failures = 0;
    TEST_CASE("telegram status preserves known group privacy facts without inventing unknown values") {
        const char *extra[] = {",\"can_read_all_group_messages\":true",
            ",\"can_read_all_group_messages\":false", "",
            ",\"can_read_all_group_messages\":\"true\""};
        for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i) {
            char body[512];
            memset(&g_fake, 0, sizeof(g_fake));
            snprintf(body, sizeof(body), "{\"ok\":true,\"result\":{\"id\":7777777777,"
                "\"username\":\"Vibecodercbot\",\"first_name\":\"Vibebot\"%s}}", extra[i]);
            tgt_script(200, body);
            ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
            ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *value = json_get(json_get(&r.data, "bot"), "can_read_all_group_messages");
            if (i < 2) {
                ASSERT(value && value->type == JSON_BOOL);
                ASSERT_EQ(json_get_bool(value), i == 0);
            } else ASSERT(!value);
            ASSERT(clean);
            ASSERT_EQ(g_fake.calls, 1);
            ASSERT_STR_EQ(g_fake.method[0], "getMe");
            json_free(&r.data);
        }
    } TEST_END
    return failures;
}

static int tgt_case_9(void)
{
    int failures = 0;
    TEST_CASE("telegram refuses a group- or world-readable credentials file") {
        memset(&g_fake, 0, sizeof(g_fake));
        ASSERT(chmod(g_env, 0644) == 0);
        ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_CREDENTIALS_NOT_PRIVATE"));
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hi\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_CREDENTIALS_NOT_PRIVATE"));
        ASSERT(chmod(g_env, 0640) == 0);
        ASSERT(tgt_call("ops.telegram.inbox", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_CREDENTIALS_NOT_PRIVATE"));
        ASSERT_EQ(g_fake.calls, 0);
        ASSERT(clean);
        ASSERT(chmod(g_env, 0600) == 0);
        ASSERT(unlink(g_env) == 0);
        ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_NOT_CONFIGURED"));
    } TEST_END
    return failures;
}

static int tgt_case_10(void)
{
    int failures = 0;
    TEST_CASE("telegram configure writes mode 0600 and never echoes the token") {
        static const char fresh[] =
            "TELEGRAM_BOT_TOKEN=1234567890:CANARYtokenFRESHFRESHFRESHFRESH12\nTELEGRAM_CHAT_ID=4242\n";
        char nested[PLATFORM_TEMP_PATH_MAX + 64];
        struct stat st;
        char out[4096];
        snprintf(nested, sizeof(nested), "%s/home/.config/z23/telegram.env", g_root);
        char home[PLATFORM_TEMP_PATH_MAX + 16];
        snprintf(home, sizeof(home), "%s/home", g_root);
        ASSERT(mkdir(home, 0700) == 0);
        setenv("Z23_TELEGRAM_ENV", nested, 1);
        zcl_command_reply_init(&r, NULL);
        tg_configure_text(fresh, &r);
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(stat(nested, &st) == 0);
        ASSERT_EQ(st.st_mode & 0777, 0600);
        size_t n = json_write(&r.data, out, sizeof(out));
        ASSERT(n < sizeof(out));
        ASSERT(strstr(out, "CANARYtoken") == NULL);
        json_free(&r.data);
        zcl_command_reply_init(&r, NULL);
        tg_configure_text("TELEGRAM_BOT_TOKEN=CANARYtokenBADBADBAD\nTELEGRAM_CHAT_ID=4242\n", &r);
        ASSERT(tgt_failed(&r, "TELEGRAM_CREDENTIALS_INVALID"));
        ASSERT(strstr(r.error.message, "CANARYtoken") == NULL);
        zcl_command_reply_init(&r, NULL);
        tg_configure_text("TELEGRAM_BOT_TOKEN=1234567890:CANARYtokenFRESHFRESHFRESHFRESH12\n", &r);
        ASSERT(tgt_failed(&r, "TELEGRAM_CREDENTIALS_INVALID"));
        setenv("Z23_TELEGRAM_ENV", g_env, 1);
    } TEST_END
    return failures;
}

static void tgt_b58(const unsigned char *raw, size_t n, char *out)
{
    size_t len = 0;
    out[0] = '\0';
    (void)domain_encoding_base58check_encode(raw, n, out, 160, &len);
}

static int tgt_case_wallet(void)
{
    int failures = 0;
    TEST_CASE("telegram guard refuses wallet secrets and passes ordinary text") {
        unsigned char raw[78] = {0x04, 0x88, 0xAD, 0xE4};
        char text[600], key[160], phrase[300] = "";
        memset(raw + 4, 0x2a, 74);
        tgt_b58(raw, 78, key);
        ASSERT(strncmp(key, "xprv", 4) == 0);
        snprintf(text, sizeof(text), "here %s done", key);
        ASSERT(tg_secret_refusal(text, NULL) != NULL);
        raw[1] = 0x35; raw[2] = 0x83; raw[3] = 0x94;
        tgt_b58(raw, 78, key);
        ASSERT(strncmp(key, "tprv", 4) == 0 && tg_secret_refusal(key, NULL) != NULL);
        unsigned char wif[34];
        memset(wif, 0x11, sizeof(wif));
        wif[0] = 0x80;
        tgt_b58(wif, 33, key);
        ASSERT(strlen(key) == 51 && tg_secret_refusal(key, NULL) != NULL);
        wif[33] = 0x01;
        tgt_b58(wif, 34, key);
        ASSERT(strlen(key) == 52 && tg_secret_refusal(key, NULL) != NULL);
        key[10] = key[10] == 'a' ? 'b' : 'a';
        ASSERT(tg_secret_refusal(key, NULL) == NULL);
        ASSERT(tg_secret_refusal("secret-extended-key-main1qqqqqq", NULL) != NULL);
        ASSERT(tg_secret_refusal("zxviews1qqqqqq and secret-extended-key-test1q", NULL) != NULL);
        ASSERT(tg_secret_refusal("zxviewtestsapling1qqqq", NULL) != NULL);
        for (int i = 0; i < 12; i++) {
            strcat(phrase, domain_wallet_mnemonic_wordlist_get(100 + i * 7));
            strcat(phrase, i < 11 ? " " : "");
        }
        ASSERT(tg_secret_refusal(phrase, NULL) != NULL);
        phrase[strlen(phrase) - 1] = '\0';
        strrchr(phrase, ' ')[0] = ',';
        ASSERT(tg_secret_refusal(phrase, NULL) == NULL);
        ASSERT(tg_secret_refusal("The build passed on r1; 3 tests were slow.", NULL) == NULL);
    } TEST_END
    return failures;
}

/* Testnet WIF (version 0xEF): 51 characters from '9' uncompressed, 52 from 'c'
 * compressed. Both must be refused like the mainnet shapes. */
static int tgt_case_testnet_wif(void)
{
    int failures = 0;
    TEST_CASE("telegram guard refuses testnet WIF keys") {
        unsigned char wif[34];
        char key[160];
        memset(wif, 0x11, sizeof(wif));
        wif[0] = 0xEF;
        tgt_b58(wif, 33, key);
        ASSERT(strlen(key) == 51 && key[0] == '9');
        ASSERT(tg_secret_refusal(key, NULL) != NULL);
        wif[33] = 0x01;
        tgt_b58(wif, 34, key);
        ASSERT(strlen(key) == 52 && key[0] == 'c');
        ASSERT(tg_secret_refusal(key, NULL) != NULL);
    } TEST_END
    return failures;
}

static bool tgt_reply_body(size_t index, int64_t parent)
{
    struct json_value body = {0};
    bool ok = json_read(&body, g_fake.body[index], strlen(g_fake.body[index]));
    const struct json_value *reply = json_get(&body, "reply_parameters");
    const struct json_value *id = json_get(reply, "message_id");
    const struct json_value *fallback = json_get(reply, "allow_sending_without_reply");
    ok = ok && reply && reply->type == JSON_OBJ && id && id->type == JSON_INT &&
        json_get_int(id) == parent && fallback && fallback->type == JSON_BOOL &&
        !json_get_bool(fallback) && !json_get(reply, "chat_id");
    json_free(&body);
    return ok;
}

static int tgt_reply_target_case(void)
{
    int failures = 0;
    const char *request = "{\"text\":\"reply body\",\"reply_to_message_id\":7,\"idempotency_key\":\"reply-target-v1\"}";
    TEST_CASE("telegram replies bind the parent and refuse retargeted retries") {
        memset(&g_fake, 0, sizeof g_fake);
        ASSERT(tgt_call("ops.telegram.send", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_reply_body(0, 7));
        ASSERT(clean); json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", request, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&r.data, "duplicate")));
        ASSERT_EQ(g_fake.calls, 1); json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"reply body\",\"reply_to_message_id\":8,\"idempotency_key\":\"reply-target-v1\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "IDEMPOTENCY_KEY_REUSED"));
        ASSERT_EQ(g_fake.calls, 1); json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"reply body\",\"idempotency_key\":\"reply-target-v1\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "IDEMPOTENCY_KEY_REUSED"));
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    return failures;
}

static bool tgt_registry_call(const char *path, const char *request, char *out, size_t cap,
                              enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    struct zcl_command_context ctx = {.registry = reg, .granted_capabilities = ~(uint64_t)0,
                                      .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input = {0};
    if (!spec || !json_read(&input, request, strlen(request))) return false;
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input, false,
                                                 spec->path, "normal", 0, 0, NULL, out, cap, code);
    json_free(&input);
    return n > 0;
}

static bool tgt_inbox_registry_result(const char *out, const char *receipt, bool acknowledged)
{
    struct json_value doc = {0};
    if (!json_read(&doc, out, strlen(out))) return false;
    const struct json_value *data = json_get(&doc, "data");
    const struct json_value *r = json_get(data, "receipt");
    bool ok = json_get_int(json_get(data, "next_offset")) == 26 &&
        (acknowledged ? !r && json_get_int(json_get(data, "count")) == 0 :
         r && !strcmp(json_get_str(r), receipt));
    json_free(&doc);
    return ok;
}

static int tgt_inbox_registry_case(void)
{
    int failures = 0;
    const char *old = getenv("XDG_STATE_HOME");
    char *saved = old ? strdup(old) : NULL;
    bool changed = false;
    char state[PLATFORM_TEMP_PATH_MAX + 32], out[65536], ack[256], receipt[65] = {0};
    enum zcl_command_exit code;
    struct json_value doc = {0};
    const char *request = "{\"reliable\":true,\"group_chat_id\":-100123,\"wait_s\":0}";
    TEST_CASE("telegram registry reliable inbox polls, replays and acknowledges") {
        ASSERT(!old || saved);
        ASSERT(snprintf(state, sizeof state, "%s/registry-inbox", g_root) < (int)sizeof state);
        ASSERT(setenv("XDG_STATE_HOME", state, 1) == 0); changed = true;
        ASSERT(tgt_write_file(g_env, "TELEGRAM_BOT_TOKEN=" TGT_CANARY
               "\nTELEGRAM_CHAT_ID=4242\nTELEGRAM_ALLOW_FROM=99,100,-100123\n", 0600));
        memset(&g_fake, 0, sizeof g_fake); tgt_script(200, tgt_reliable_updates);
        ASSERT(tgt_registry_call("ops.telegram.inbox", request, out, sizeof out, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(json_read(&doc, out, strlen(out)));
        const struct json_value *data = json_get(&doc, "data");
        const char *value = json_get_str(json_get(data, "receipt"));
        ASSERT(strlen(value) == 64);
        memcpy(receipt, value, sizeof receipt);
        json_free(&doc);
        ASSERT(tgt_registry_call("ops.telegram.inbox", request, out, sizeof out, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_inbox_registry_result(out, receipt, false));
        ASSERT(snprintf(ack, sizeof ack, "{\"reliable\":true,\"group_chat_id\":-100123,\"ack\":\"%s\"}", receipt) < (int)sizeof ack);
        ASSERT(tgt_registry_call("ops.telegram.inbox", ack, out, sizeof out, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_inbox_registry_result(out, receipt, true));
    } TEST_END
    json_free(&doc);
    if (changed) { if (saved) setenv("XDG_STATE_HOME", saved, 1); else unsetenv("XDG_STATE_HOME"); }
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600)) failures++;
    free(saved);
    return failures;
}

static int tgt_inbox_registry_invalid_case(void)
{
    int failures = 0;
    static const char *const bad[] = {
        "{\"reliable\":\"true\"}", "{\"group_chat_id\":\"-100123\"}",
        "{\"reliable\":true,\"group_chat_id\":0}",
        "{\"reliable\":true,\"group_chat_id\":1}",
        "{\"reliable\":true,\"ack\":17}"
    };
    static const char *const refused[] = {
        "{\"reliable\":true,\"group_chat_id\":-100124}",
        "{\"group_chat_id\":-100123}",
        "{\"reliable\":true,\"ack\":\"invalid\"}"
    };
    TEST_CASE("telegram registry refuses malformed inbox types without transport") {
        memset(&g_fake, 0, sizeof g_fake);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            char out[65536]; enum zcl_command_exit code;
            ASSERT(tgt_registry_call("ops.telegram.inbox", bad[i], out, sizeof out, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"INVALID_INPUT\"") != NULL);
        }
        for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
            char out[65536]; enum zcl_command_exit code;
            ASSERT(tgt_registry_call("ops.telegram.inbox", refused[i], out, sizeof out, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"TELEGRAM_BAD_INBOX_OPTIONS\"") != NULL);
        }
        ASSERT_EQ(g_fake.calls, 0);
    } TEST_END
    return failures;
}

static int tgt_inbox_descriptor_case(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "ops.telegram.inbox", NULL);
    struct zcl_command_input_descriptor d;
    TEST_CASE("telegram inbox descriptors expose its input types") {
        ASSERT(spec && zcl_command_registry_input_descriptor(spec, "reliable", &d));
        ASSERT_EQ(d.type, JSON_BOOL);
        ASSERT(zcl_command_registry_input_descriptor(spec, "group_chat_id", &d));
        ASSERT_EQ(d.type, JSON_INT);
        ASSERT_EQ(d.minimum, INT64_MIN);
        ASSERT_EQ(d.maximum, -1);
    } TEST_END
    return failures;
}

static int tgt_reply_registry_case(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "ops.telegram.send", NULL);
    TEST_CASE("telegram reply target passes the registry before fake transport") {
        struct json_value input = {0};
        char why[128], out[65536];
        enum zcl_command_exit code;
        struct zcl_command_input_descriptor desc;
        const char *request = "{\"text\":\"registry reply\",\"reply_to_message_id\":20129,\"idempotency_key\":\"registry-reply-v1\"}";
        memset(&g_fake, 0, sizeof g_fake);
        ASSERT(spec && json_read(&input, request, strlen(request)));
        ASSERT(zcl_command_registry_input_descriptor(spec, "reply_to_message_id", &desc));
        ASSERT_EQ(desc.type, JSON_INT);
        ASSERT_EQ(desc.minimum, 1);
        ASSERT_EQ(desc.maximum, INT64_MAX);
        ASSERT(zcl_command_registry_input_validate(spec, &input, why, sizeof why));
        json_free(&input);
        ASSERT(tgt_registry_call("ops.telegram.send", request, out, sizeof out, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(tgt_reply_body(0, 20129));
        ASSERT(tgt_registry_call("ops.telegram.send", request, out, sizeof out, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"duplicate\":true") != NULL);
        ASSERT_EQ(g_fake.calls, 1);
    } TEST_END
    json_free(&r.data);
    return failures;
}

static int tgt_reply_registry_invalid_case(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "ops.telegram.send", NULL);
    static const char *const bad[] = {"0", "-1", "true", "\"7\""};
    TEST_CASE("telegram registry rejects invalid reply targets before transport") {
        memset(&g_fake, 0, sizeof g_fake);
        ASSERT(spec);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            char request[128], out[65536];
            enum zcl_command_exit code;
            snprintf(request, sizeof request, "{\"text\":\"reply\",\"reply_to_message_id\":%s}", bad[i]);
            ASSERT(tgt_registry_call("ops.telegram.send", request, out, sizeof out, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"INVALID_INPUT\"") != NULL);
        }
        ASSERT_EQ(g_fake.calls, 0);
    } TEST_END
    return failures;
}

static int tgt_reply_invalid_case(void)
{
    int failures = 0;
    static const char *const values[] = {"0", "-1", "true", "null", "\"7\""};
    TEST_CASE("telegram invalid reply targets never reach transport") {
        memset(&g_fake, 0, sizeof g_fake);
        for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i) {
            char request[160];
            snprintf(request, sizeof request, "{\"text\":\"reply body\",\"reply_to_message_id\":%s}", values[i]);
            ASSERT(tgt_call("ops.telegram.send", request, &r, &clean));
            ASSERT(tgt_failed(&r, "TELEGRAM_BAD_REPLY_ID"));
            ASSERT(clean); json_free(&r.data);
        }
        ASSERT_EQ(g_fake.calls, 0);
    } TEST_END
    json_free(&r.data);
    return failures;
}

static int tgt_reply_chunks_case(void)
{
    int failures = 0;
    char *text = malloc(9001), *input = malloc(9200);
    TEST_CASE("all Telegram reply chunks retain the requested parent") {
        ASSERT(text && input);
        memset(text, 'a', 9000); text[9000] = '\0';
        snprintf(input, 9200, "{\"text\":\"%s\",\"reply_to_message_id\":7}", text);
        memset(&g_fake, 0, sizeof g_fake);
        ASSERT(tgt_call("ops.telegram.send", input, &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_fake.calls, 3);
        ASSERT_EQ(tgt_int(&r, "chunks"), 3);
        ASSERT(tgt_reply_body(0, 7));
        ASSERT(tgt_reply_body(1, 7));
        ASSERT(tgt_reply_body(2, 7));
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    free(input); free(text);
    return failures;
}

static int tgt_reply_missing_parent_case(void)
{
    int failures = 0;
    TEST_CASE("missing Telegram parent refuses without an unthreaded fallback") {
        memset(&g_fake, 0, sizeof g_fake);
        tgt_script(400, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: reply message not found\"}");
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"reply_to_message_id\":7}", &r, &clean));
        ASSERT(tgt_failed(&r, "TELEGRAM_REJECTED"));
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_reply_body(0, 7));
        ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    return failures;
}

static int tgt_reply_legacy_case(void)
{
    int failures = 0;
    char dir[1100], path[1200], hash[TG_HASH_HEX];
    TEST_CASE("hashless legacy key cannot authorize a threaded reply") {
        ASSERT(tg_state_dir(dir, sizeof dir));
        ASSERT(snprintf(path, sizeof path, "%s/sent", dir) < (int)sizeof path);
        FILE *f = fopen(path, "a");
        ASSERT(f);
        bool wrote = fputs("legacy-thread-case 77 2\n", f) >= 0;
        wrote = fclose(f) == 0 && wrote;
        ASSERT(wrote);
        tg_request_hash(4242, "hello", 0, hash);
        ASSERT_STR_EQ(hash, "1d17f7bcc6e4d9234a3bd728709c39b2");
        memset(&g_fake, 0, sizeof g_fake);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"reply_to_message_id\":7,\"idempotency_key\":\"legacy-thread-case\"}", &r, &clean));
        ASSERT(tgt_failed(&r, "IDEMPOTENCY_KEY_REUSED"));
        ASSERT_EQ(g_fake.calls, 0); json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.send", "{\"text\":\"hello\",\"idempotency_key\":\"legacy-thread-case\"}", &r, &clean));
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&r.data, "duplicate")));
        ASSERT_EQ(g_fake.calls, 0); ASSERT(clean);
    } TEST_END
    json_free(&r.data);
    return failures;
}

static int tgt_registry_cases(void)
{
    int failures = 0;
    struct mcp_refusal why;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *send = zcl_command_registry_find(reg, "telegram.send", NULL);
    const struct zcl_command_spec *config = zcl_command_registry_find(reg, "ops.telegram.configure", NULL);
    const struct zcl_command_spec *inbox = zcl_command_registry_find(reg, "telegram.inbox", NULL);
    const struct zcl_command_spec *watch = zcl_command_registry_find(reg, "telegram.watch", NULL);
    struct json_value with_key = {0}, without_key = {0}, empty = {0};
    static const char keyed[] = "{\"text\":\"hi\",\"idempotency_key\":\"k1\"}";
    static const char plain[] = "{\"text\":\"hi\"}";
    TEST_CASE("telegram leaves carry the right MCP classification") {
        ASSERT(send && config && inbox && watch);
        ASSERT_STR_EQ(send->path, "ops.telegram.send");
        ASSERT_STR_EQ(watch->path, "ops.telegram.watch");
        ASSERT(json_read(&with_key, keyed, strlen(keyed)));
        ASSERT(json_read(&without_key, plain, strlen(plain)));
        ASSERT(json_read(&empty, "{}", 2));
        ASSERT(mcp_policy_allows(send, reg, &with_key, &why));
        ASSERT(!mcp_policy_allows(send, reg, &without_key, &why));
        ASSERT(!mcp_policy_allows(config, reg, &empty, &why));
        ASSERT(mcp_policy_allows(inbox, reg, &empty, &why));
        ASSERT(mcp_policy_allows(watch, reg, &empty, &why));
        json_free(&with_key);
        json_free(&without_key);
        json_free(&empty);
    } TEST_END
    return failures;
}

/* A sent record written before the request hash existed carries no hash field;
 * a same-key retry must still dedup to the first send, not report key reuse. */
static int tgt_legacy_sent_case(void)
{
    int failures = 0;
    char path[PLATFORM_TEMP_PATH_MAX + 16], hash[TG_HASH_HEX];
    int64_t first = 0, count = 0;
    tg_request_hash(-100123, "hello", 0, hash);
    snprintf(path, sizeof(path), "%s/sent", g_root);
    TEST_CASE("legacy sent record without a hash dedups on the key") {
        ASSERT(tgt_write_file(path, "legacy1 77 2\n", 0600));
        ASSERT_EQ(tg_sent_lookup(g_root, "legacy1", hash, false, &first, &count), TG_SENT_SAME);
        ASSERT_EQ(first, 77);
        ASSERT_EQ(count, 2);
    } TEST_END
    return failures;
}

/* A legacy record has no hash field, so the parse must stop at its newline. */
static int tgt_legacy_sent_next_case(void)
{
    int failures = 0;
    char path[PLATFORM_TEMP_PATH_MAX + 16], hash[TG_HASH_HEX];
    int64_t first = 0, count = 0;
    tg_request_hash(-100123, "hello", 0, hash);
    snprintf(path, sizeof(path), "%s/sent", g_root);
    TEST_CASE("legacy record followed by another record does not read its key as a hash") {
        ASSERT(tgt_write_file(path, "legacy1 77 2\nnext 5 1 0123456789abcdef0123456789abcdef\n",
                              0600));
        ASSERT_EQ(tg_sent_lookup(g_root, "legacy1", hash, false, &first, &count), TG_SENT_SAME);
        ASSERT_EQ(first, 77);
        ASSERT_EQ(count, 2);
        ASSERT_EQ(tg_sent_lookup(g_root, "next", hash, false, &first, &count), TG_SENT_DIFFERENT);
        ASSERT_EQ(first, 5);
    } TEST_END
    return failures;
}

/* One-shot loopback Bot API: proves the real curl transport sends the token
 * only in the request path and returns the parsed answer. */
struct tgt_server {
    int listener;
    uint16_t port;
    char request_line[256];
    char body[64];
};

static void *tgt_serve(void *opaque)
{
    struct tgt_server *s = opaque;
    char buf[4096];
    size_t used = 0;
    struct pollfd ready = {.fd = s->listener, .events = POLLIN};
    int fd = poll(&ready, 1, 8000) > 0 ? accept(s->listener, NULL, NULL) : -1;
    static const char answer[] =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 93\r\n\r\n"
        "{\"ok\":true,\"result\":{\"id\":7777777777,\"is_bot\":true,\"first_name\":\"Loop\",\"username\":\"loopbot\"}}";
    if (fd < 0)
        return NULL;
    while (used < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + used, sizeof(buf) - 1 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
        buf[used] = '\0';
        const char *end = strstr(buf, "\r\n\r\n");
        if (end && used >= (size_t)(end - buf) + 4 + 2)
            break;
    }
    buf[used] = '\0';
    snprintf(s->request_line, sizeof(s->request_line), "%.*s", (int)strcspn(buf, "\r"), buf);
    const char *body = strstr(buf, "\r\n\r\n");
    snprintf(s->body, sizeof(s->body), "%s", body ? body + 4 : "");
    (void)!write(fd, answer, sizeof(answer) - 1);
    close(fd);
    return NULL;
}

static bool tgt_have_curl(void)
{
    const char *path = getenv("PATH");
    char candidate[1100];
    for (const char *at = path; at && *at;) {
        size_t n = strcspn(at, ":");
        snprintf(candidate, sizeof(candidate), "%.*s/curl", (int)n, at);
        if (access(candidate, X_OK) == 0)
            return true;
        at += n + (at[n] ? 1 : 0);
    }
    return false;
}

static bool tgt_listen(struct tgt_server *s)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    s->listener = socket(AF_INET, SOCK_STREAM, 0);
    if (s->listener < 0 || bind(s->listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->listener, 1) != 0 || getsockname(s->listener, (struct sockaddr *)&addr, &len) != 0)
        return false;
    s->port = ntohs(addr.sin_port);
    return true;
}

static int tgt_curl_case(void)
{
    int failures = 0;
    struct tgt_server server = {0};
    pthread_t thread;
    char base[64];
    if (!tgt_have_curl()) {
        printf("telegram curl transport... FAIL (curl was not found on PATH; the Telegram leaves cannot work without it)\n");
        return 1;
    }
    if (!tgt_write_file(g_env, TGT_ENV_TEXT, 0600))
        return 1;
    TEST_CASE("telegram curl transport talks to a loopback Bot API without the token in argv") {
        ASSERT(tgt_listen(&server));
        ASSERT(pthread_create(&thread, NULL, tgt_serve, &server) == 0);
        snprintf(base, sizeof(base), "http://127.0.0.1:%u", (unsigned)server.port);
        setenv("Z23_TELEGRAM_API", base, 1);
        tg_transport_override(NULL, NULL);
        ASSERT(tgt_call("ops.telegram.status", "{}", &r, &clean));
        pthread_join(thread, NULL);
        close(server.listener);
        unsetenv("Z23_TELEGRAM_API");
        tg_transport_override(tgt_transport, &g_fake);
        ASSERT_EQ(r.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&r.data, "bot"), "username")), "loopbot");
        ASSERT_STR_EQ(server.request_line, "POST /bot" TGT_CANARY "/getMe HTTP/1.1");
        ASSERT_STR_EQ(server.body, "{}");
        ASSERT(clean);
        json_free(&r.data);
    } TEST_END
    return failures;
}

static const char tgt_watch_empty[] = "{\"ok\":true,\"result\":[]}";
static const char tgt_watch_hello[] =
    "{\"ok\":true,\"result\":[{\"update_id\":10,\"message\":{\"message_id\":1,\"date\":1,"
    "\"text\":\"hello\",\"from\":{\"id\":4242,\"username\":\"owner\"},"
    "\"chat\":{\"id\":4242,\"type\":\"private\"}}}]}";
static const char tgt_watch_pong[] =
    "{\"ok\":true,\"result\":[{\"update_id\":11,\"message\":{\"message_id\":2,\"date\":2,"
    "\"text\":\"pong\",\"from\":{\"id\":4242,\"username\":\"owner\"},"
    "\"chat\":{\"id\":4242,\"type\":\"private\"}}}]}";

static int64_t tgt_watch_mono(void *self)
{
    (void)self;
    return g_watch_ns;
}

static int64_t tgt_watch_wall(void *self)
{
    (void)self;
    return 0;
}

static const clock_iface_t tgt_watch_clock = {
    .now_monotonic_ns = tgt_watch_mono,
    .now_wall_ms = tgt_watch_wall,
};

struct tgt_watch_env {
    char saved[PLATFORM_TEMP_PATH_MAX + 32];
    const clock_iface_t *clock;
    bool had;
    bool changed;
};

static bool tgt_watch_begin(struct tgt_watch_env *env, const char *name)
{
    const char *old = getenv("XDG_STATE_HOME");
    char path[PLATFORM_TEMP_PATH_MAX + 64];
    env->had = old != NULL;
    env->changed = false;
    env->saved[0] = '\0';
    env->clock = clock_default();
    g_watch_ns = 0;
    clock_set_default(&tgt_watch_clock);
    if (old && snprintf(env->saved, sizeof env->saved, "%s", old) >= (int)sizeof env->saved)
        return false;
    if (snprintf(path, sizeof path, "%s/%s", g_root, name) >= (int)sizeof path)
        return false;
    if (setenv("XDG_STATE_HOME", path, 1) != 0)
        return false;
    env->changed = true;
    memset(&g_fake, 0, sizeof g_fake);
    g_fake.advance_s = true;
    return tgt_write_file(g_env, TGT_ENV_TEXT, 0600);
}

static void tgt_watch_end(struct tgt_watch_env *env)
{
    if (env->clock)
        clock_set_default(env->clock);
    g_fake.advance_s = false;
    g_fake.queue_n = 0;
    g_fake.queue_i = 0;
    if (!env->changed)
        return;
    if (env->had)
        (void)setenv("XDG_STATE_HOME", env->saved, 1);
    else
        unsetenv("XDG_STATE_HOME");
}

static bool tgt_watch_int_is(const struct zcl_command_reply *reply, const char *key, int64_t want)
{
    const struct json_value *value = json_get(&reply->data, key);
    return value && value->type == JSON_INT && json_get_int(value) == want;
}

static bool tgt_watch_bool_is(const struct zcl_command_reply *reply, const char *key, bool want)
{
    const struct json_value *value = json_get(&reply->data, key);
    return value && value->type == JSON_BOOL && json_get_bool(value) == want;
}

static const char *tgt_watch_text(const struct zcl_command_reply *reply)
{
    return json_get_str(json_get(json_at(json_get(&reply->data, "messages"), 0), "text"));
}

static bool tgt_watch_schema(const struct zcl_command_reply *reply, bool canary_free)
{
    const char *schema = json_get_str(json_get(&reply->data, "schema"));
    return canary_free && reply->status == ZCL_COMMAND_STATUS_PASSED && schema &&
           !strcmp(schema, "zcl.telegram.inbox.v1");
}

static bool tgt_watch_copy_receipt(const struct zcl_command_reply *reply, char out[65])
{
    const char *text = json_get_str(json_get(&reply->data, "receipt"));
    if (!text || strlen(text) != 64)
        return false;
    memcpy(out, text, 65);
    return true;
}

static bool tgt_field_is(const char *body, const char *key, int want)
{
    char needle[48];
    const char *at;
    if (snprintf(needle, sizeof needle, "\"%s\":%d", key, want) >= (int)sizeof needle)
        return false;
    at = strstr(body, needle);
    if (!at)
        return false;
    at += strlen(needle);
    return *at < '0' || *at > '9';
}

static bool tgt_watch_no_messages(const struct zcl_command_reply *reply)
{
    const struct json_value *messages = json_get(&reply->data, "messages");
    return messages && messages->type == JSON_ARR && json_size(messages) == 0;
}

static int tgt_watch_pending_case(void)
{
    int failures = 0;
    struct tgt_watch_env env = {0};
    char receipt[65];
    TEST_CASE("telegram watch returns a pending reliable batch with no getUpdates") {
        ASSERT(tgt_watch_begin(&env, "watch-pending"));
        tgt_script(200, tgt_watch_hello);
        ASSERT(tgt_call("ops.telegram.inbox", "{\"reliable\":true,\"wait_s\":0}", &r, &clean));
        ASSERT(tgt_watch_schema(&r, clean));
        ASSERT(tgt_watch_int_is(&r, "count", 1));
        ASSERT(tgt_watch_copy_receipt(&r, receipt));
        ASSERT_STR_EQ(tgt_watch_text(&r), "hello");
        json_free(&r.data);
        ASSERT(tgt_call("ops.telegram.watch", "{}", &r, &clean));
        ASSERT(tgt_watch_schema(&r, clean));
        ASSERT_EQ(g_fake.calls, 1);
        ASSERT(tgt_watch_int_is(&r, "count", 1));
        ASSERT(tgt_watch_int_is(&r, "polls", 0));
        ASSERT(tgt_watch_bool_is(&r, "timed_out", false));
        ASSERT(tgt_watch_int_is(&r, "bot_id", 7777777777LL));
        ASSERT_STR_EQ(tgt_watch_text(&r), "hello");
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "receipt")), receipt);
    } TEST_END
    tgt_watch_end(&env);
    json_free(&r.data);
    return failures;
}

static int tgt_watch_poll_case(void)
{
    int failures = 0;
    struct tgt_watch_env env = {0};
    const char *receipt;
    TEST_CASE("telegram watch returns on the second poll when the first is empty") {
        ASSERT(tgt_watch_begin(&env, "watch-poll"));
        g_fake.queue[0] = tgt_watch_empty;
        g_fake.queue[1] = tgt_watch_hello;
        g_fake.queue_n = 2;
        ASSERT(tgt_call("ops.telegram.watch", "{\"timeout_s\":300,\"poll_s\":30}", &r, &clean));
        ASSERT(tgt_watch_schema(&r, clean));
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT(tgt_field_is(g_fake.body[0], "timeout", 30));
        ASSERT(tgt_field_is(g_fake.body[1], "timeout", 30));
        ASSERT(tgt_watch_int_is(&r, "polls", 2));
        ASSERT(tgt_watch_bool_is(&r, "timed_out", false));
        ASSERT(tgt_watch_int_is(&r, "count", 1));
        ASSERT_STR_EQ(tgt_watch_text(&r), "hello");
        receipt = json_get_str(json_get(&r.data, "receipt"));
        ASSERT(receipt && strlen(receipt) == 64);
        ASSERT(tgt_watch_int_is(&r, "bot_id", 7777777777LL));
    } TEST_END
    tgt_watch_end(&env);
    json_free(&r.data);
    return failures;
}

static int tgt_watch_timeout_case(void)
{
    int failures = 0;
    struct tgt_watch_env env = {0};
    TEST_CASE("telegram watch reports timeout when every poll is empty") {
        ASSERT(tgt_watch_begin(&env, "watch-timeout"));
        ASSERT(tgt_call("ops.telegram.watch", "{\"timeout_s\":5,\"poll_s\":2}", &r, &clean));
        ASSERT(tgt_watch_schema(&r, clean));
        ASSERT_EQ(g_fake.calls, 3);
        ASSERT(tgt_field_is(g_fake.body[0], "timeout", 2));
        ASSERT(tgt_field_is(g_fake.body[1], "timeout", 2));
        ASSERT(tgt_field_is(g_fake.body[2], "timeout", 1));
        ASSERT(tgt_watch_int_is(&r, "polls", 3));
        ASSERT(tgt_watch_bool_is(&r, "timed_out", true));
        ASSERT(tgt_watch_int_is(&r, "count", 0));
        ASSERT(tgt_watch_no_messages(&r));
        ASSERT(json_get(&r.data, "receipt") == NULL);
        ASSERT(tgt_watch_int_is(&r, "bot_id", 7777777777LL));
    } TEST_END
    tgt_watch_end(&env);
    json_free(&r.data);
    return failures;
}

static int tgt_watch_ack_case(void)
{
    int failures = 0;
    struct tgt_watch_env env = {0};
    char receipt[65], ack[96], next[65];
    TEST_CASE("telegram watch ack clears the pending spool before waiting") {
        ASSERT(tgt_watch_begin(&env, "watch-ack"));
        tgt_script(200, tgt_watch_hello);
        ASSERT(tgt_call("ops.telegram.inbox", "{\"reliable\":true,\"wait_s\":0}", &r, &clean));
        ASSERT(tgt_watch_copy_receipt(&r, receipt));
        json_free(&r.data);
        g_fake.queue[0] = tgt_watch_pong;
        g_fake.queue_n = 1;
        ASSERT(snprintf(ack, sizeof ack, "{\"ack\":\"%s\"}", receipt) < (int)sizeof ack);
        ASSERT(tgt_call("ops.telegram.watch", ack, &r, &clean));
        ASSERT(tgt_watch_schema(&r, clean));
        ASSERT_EQ(g_fake.calls, 2);
        ASSERT(tgt_field_is(g_fake.body[1], "offset", 11));
        ASSERT(tgt_watch_int_is(&r, "polls", 1));
        ASSERT(tgt_watch_bool_is(&r, "timed_out", false));
        ASSERT(tgt_watch_int_is(&r, "count", 1));
        ASSERT_STR_EQ(tgt_watch_text(&r), "pong");
        ASSERT(tgt_watch_copy_receipt(&r, next));
        ASSERT(strcmp(next, receipt) != 0);
    } TEST_END
    tgt_watch_end(&env);
    json_free(&r.data);
    return failures;
}

static int tgt_watch_invalid_case(void)
{
    int failures = 0;
    struct tgt_watch_env env = {0};
    static const char *const registry_bad[] = {
        "{\"timeout_s\":0}", "{\"timeout_s\":3601}", "{\"poll_s\":0}", "{\"poll_s\":51}",
        "{\"group_chat_id\":0}", "{\"group_chat_id\":1}"
    };
    static const char *const refused[] = {
        "{\"group_chat_id\":-100124}", "{\"ack\":\"nope\"}"
    };
    static const char *const direct_bad[] = {
        "{\"timeout_s\":0}", "{\"timeout_s\":3601}", "{\"poll_s\":0}", "{\"poll_s\":51}"
    };
    static const char *const direct_group[] = {
        "{\"group_chat_id\":0}", "{\"group_chat_id\":1}"
    };
    TEST_CASE("telegram watch rejects bad bounds and inbox options before transport") {
        ASSERT(tgt_watch_begin(&env, "watch-invalid"));
        for (size_t i = 0; i < sizeof registry_bad / sizeof registry_bad[0]; i++) {
            char out[4096];
            enum zcl_command_exit code;
            ASSERT(tgt_registry_call("ops.telegram.watch", registry_bad[i], out, sizeof out, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"INVALID_INPUT\"") != NULL);
        }
        for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
            char out[4096];
            enum zcl_command_exit code;
            ASSERT(tgt_registry_call("ops.telegram.watch", refused[i], out, sizeof out, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "\"TELEGRAM_BAD_INBOX_OPTIONS\"") != NULL);
        }
        for (size_t i = 0; i < sizeof direct_bad / sizeof direct_bad[0]; i++) {
            ASSERT(tgt_call("ops.telegram.watch", direct_bad[i], &r, &clean));
            ASSERT(tgt_failed(&r, "INVALID_INPUT"));
            ASSERT(clean);
            json_free(&r.data);
        }
        for (size_t i = 0; i < sizeof direct_group / sizeof direct_group[0]; i++) {
            ASSERT(tgt_call("ops.telegram.watch", direct_group[i], &r, &clean));
            ASSERT(tgt_failed(&r, "TELEGRAM_BAD_INBOX_OPTIONS"));
            ASSERT(clean);
            json_free(&r.data);
        }
        ASSERT_EQ(g_fake.calls, 0);
    } TEST_END
    tgt_watch_end(&env);
    json_free(&r.data);
    return failures;
}

static int tgt_watch_descriptor_case(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "ops.telegram.watch", NULL);
    struct zcl_command_input_descriptor d;
    TEST_CASE("telegram watch descriptors expose timeout poll and inbox types") {
        ASSERT(spec && zcl_command_registry_input_descriptor(spec, "timeout_s", &d));
        ASSERT_EQ(d.type, JSON_INT);
        ASSERT_EQ(d.minimum, 1);
        ASSERT_EQ(d.maximum, 3600);
        ASSERT(zcl_command_registry_input_descriptor(spec, "poll_s", &d));
        ASSERT_EQ(d.type, JSON_INT);
        ASSERT_EQ(d.minimum, 1);
        ASSERT_EQ(d.maximum, 50);
        ASSERT(zcl_command_registry_input_descriptor(spec, "reliable", &d));
        ASSERT_EQ(d.type, JSON_BOOL);
        ASSERT(zcl_command_registry_input_descriptor(spec, "group_chat_id", &d));
        ASSERT_EQ(d.type, JSON_INT);
        ASSERT_EQ(d.minimum, INT64_MIN);
        ASSERT_EQ(d.maximum, -1);
    } TEST_END
    return failures;
}

#endif

int test_telegram(void)
{
    int failures = 0;
#if defined(__linux__) || defined(__APPLE__)
    if (!tgt_setup()) {
        printf("telegram fixture... FAIL (setup)\n");
        return 1;
    }
    failures += tgt_case_0() + tgt_case_1() + tgt_case_2() + tgt_case_3() + tgt_case_4();
    failures += tgt_explicit_target_refusal_case();
    failures += tgt_explicit_group_case();
    failures += tgt_case_5() + tgt_case_6() + tgt_case_mono() + tgt_case_7();
    failures += tgt_reliable_replay_case();
    failures += tgt_reliable_cross_bot_case();
    failures += tgt_reliable_encoded_budget_case();
    failures += tgt_reliable_single_escaped_case();
    failures += tgt_reliable_invalid_batch_case();
    failures += tgt_reply_target_case();
    failures += tgt_reply_registry_case();
    failures += tgt_inbox_registry_case();
    failures += tgt_inbox_registry_invalid_case();
    failures += tgt_inbox_descriptor_case();
    failures += tgt_reply_registry_invalid_case();
    failures += tgt_reply_invalid_case();
    failures += tgt_reply_chunks_case();
    failures += tgt_reply_missing_parent_case();
    failures += tgt_reply_legacy_case();
    failures += tgt_status_privacy_case();
    failures += tgt_status_case() + tgt_case_9() + tgt_case_10() + tgt_registry_cases() + tgt_case_wallet() + tgt_case_testnet_wif();
    failures += tgt_legacy_sent_case();
    failures += tgt_legacy_sent_next_case();
    failures += tgt_watch_pending_case();
    failures += tgt_watch_poll_case();
    failures += tgt_watch_timeout_case();
    failures += tgt_watch_ack_case();
    failures += tgt_watch_invalid_case();
    failures += tgt_watch_descriptor_case();
    failures += tgt_curl_case();
    tg_transport_override(NULL, NULL);
#endif
    return failures;
}
