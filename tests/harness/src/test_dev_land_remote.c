/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.land.receive / dev.land.send
 * (tools/command/native_dev_land_remote.c). Local fixtures only: a bare
 * origin, a queue-host checkout, a sender clone, and ssh/scp replaced through
 * ZCL_LAND_REMOTE_XPORT by a stub that logs argv (tab separated) and copies
 * the bundle into a local inbox. No network is touched. */

#include "test/fixture_environment.h"
#include "test/test_core.h"
#include "test/test_dev_land_remote_rig.h"

#include "command/native_command.h"
#include "command/native_dev_land_precheck.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_fleet_contrib.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/logical_cpu.h"
#include "platform/state_root.h"
#include "base/safe_alloc.h"
#include "util/spawn.h"
#include "zsha256/zsha256.h"

#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool dlt_fetch_sha_match(const struct json_value *sha, const char *expected)
{
    if (!expected) return !sha;
    const char *value = sha ? json_get_str(sha) : NULL;
    return value && strcmp(value, expected) == 0;
}

static bool dlt_fetch_facts_match(const struct dlt_call *c, const char *expected)
{
    const struct json_value *facts = json_get(&c->reply.data, "failure_facts");
    const struct json_value *sha = facts ? json_get(facts, "ref_sha") : NULL;
    const struct json_value *status = facts ? json_get(facts, "exit_code") : NULL;
    const char *cmd = facts ? json_get_str(json_get(facts, "command")) : NULL;
    const char *readback = facts ? json_get_str(json_get(facts, "ref_readback")) : NULL;
    return dlt_refused(c, "RECEIVE_FETCH_FAILED") && facts &&
        cmd && strcmp(cmd, "fetch") == 0 &&
        status && status->type == JSON_INT && json_get_int(status) != 0 &&
        readback && strcmp(readback, expected ? "observed" : "unobserved") == 0 &&
        dlt_fetch_sha_match(sha, expected);
}

static bool dlt_fetch_locked(struct dlt_rig *r, const char *bundle,
                             const char *lane, const char *expected)
{
    char lock[1100];
    if (snprintf(lock, sizeof(lock), "%s/.git/refs/heads/remote/%s.lock",
                 r->queue, lane) >= (int)sizeof(lock) || !dlt_write(lock, "", 0644))
        return false;
    struct dlt_call c;
    dlt_receive(&c, r, bundle, lane);
    bool ok = dlt_fetch_facts_match(&c, expected);
    dlt_end(&c);
    return unlink(lock) == 0 && ok;
}

void zcl_dlr_test_forecast_next(const char *root, struct zcl_command_reply *reply);

static bool dlt_forecast_next(const struct dlt_call *c, const char *base)
{
    const struct zcl_command_next *next = NULL;
    for (size_t i = 0; i < c->reply.next_count; i++)
        if (!strcmp(c->reply.next[i].command, "dev.land.speculate")) {
            if (next) return false;
            next = &c->reply.next[i];
        }
    if (!base) return next == NULL;
    if (!next || !strstr(next->reason, "receiver") ||
        !strstr(next->reason, "cached")) return false;
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, next->input_json, strlen(next->input_json));
    const char *actual = json_get_str(json_get(&input, "forecast_base"));
    ok = ok && actual && !strcmp(actual, base) &&
        json_get_int(json_get(&input, "forecast_seq")) ==
            json_get_int(json_get(&c->reply.data, "seq"));
    json_free(&input);
    return ok;
}

static int dlt_forecast_unknown_case(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char bundle[700];
    if (!dlt_rig(&r, "forecast-unknown") ||
        !dlt_commit(r.sender, "a.txt", "a\n") ||
        !dlt_bundle(&r, "one", false, bundle)) return 1;
    TEST("land.receive: missing receiver base leaves forecast unknown") {
        dlt_receive(&c, &r, bundle, "unknown");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(dlt_forecast_next(&c, r.base_sha));
        ASSERT(DLT_GIT(NULL, 0, r.queue, "update-ref", "-d",
                       "refs/remotes/origin/main") == 0);
        c.reply.next_count = 0;
        zcl_dlr_test_forecast_next(r.queue, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_int(json_get(&c.reply.data, "seq")) >= 1);
        ASSERT(dlt_forecast_next(&c, NULL));
        dlt_end(&c);
        PASS();
    }
_test_next:;
    dlt_done(&r);
    return failures;
}

static int dlt_receive_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char bundle[700], two[700], wt[900], head[100], text[256];
    if (!dlt_rig(&r, "recv") || !dlt_commit(r.sender, "a.txt", "a\n") ||
        !dlt_bundle(&r, "one", false, bundle) ||
        !dlt_bundle(&r, "two", true, two)) {
        printf("rig setup FAILED\n");
        return 1;
    }
    dlt_wt(&r, "mac", wt);
    TEST("land.receive: a good bundle queues a row from the lane worktree") {
        dlt_receive(&c, &r, bundle, "mac");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_int(json_get(&c.reply.data, "seq")) >= 1);
        ASSERT(dlt_forecast_next(&c, r.base_sha));
        ASSERT(DLT_GIT(head, sizeof(head), wt, "rev-parse", "HEAD") == 0);
        ASSERT(DLT_GIT(text, sizeof(text), r.queue, "rev-parse",
                       "refs/heads/remote/mac") == 0);
        ASSERT_STR_EQ(head, text);
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: failed fetch reports bounded ref readback") {
        char newer[700], old[100];
        ASSERT(DLT_GIT(old, sizeof(old), r.queue, "rev-parse", "refs/heads/remote/mac") == 0);
        old[strcspn(old, "\n")] = '\0';
        ASSERT(dlt_commit(r.sender, "later.txt", "later\n"));
        ASSERT(dlt_bundle(&r, "later", false, newer));
        ASSERT(dlt_fetch_locked(&r, newer, "mac", old));
        ASSERT(dlt_fetch_locked(&r, newer, "locked", NULL));
        PASS();
    }
    TEST("land.receive: --checkout from an unrelated cwd queues a row") {
        dlt_receive_at(&c, "/", bundle, "away", r.queue);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_int(json_get(&c.reply.data, "seq")) >= 1);
        ASSERT(DLT_GIT(text, sizeof(text), r.queue, "rev-parse",
                       "refs/heads/remote/away") == 0);
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: --checkout naming a non-checkout refuses "
         "RECEIVE_BAD_CHECKOUT") {
        dlt_receive_at(&c, r.queue, bundle, "away2", "/");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_CHECKOUT"));
        dlt_end(&c);
        dlt_receive_at(&c, r.queue, bundle, "away2", "relative/dir");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_CHECKOUT"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: a bundle with two heads refuses RECEIVE_BAD_BUNDLE") {
        dlt_receive(&c, &r, two, "dual");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_BUNDLE"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: a bad lane name refuses RECEIVE_BAD_LANE") {
        dlt_receive(&c, &r, bundle, "Bad_Lane");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_LANE"));
        dlt_end(&c);
        dlt_receive(&c, &r, bundle, "-lead");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_LANE"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: a missing bundle refuses RECEIVE_BAD_BUNDLE") {
        dlt_receive(&c, &r, "/nonexistent/none.bundle", "mac");
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_BUNDLE"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: a dirty lane worktree refuses and is left untouched") {
        char file[1000], again[700], before[100];
        (void)snprintf(file, sizeof(file), "%s/a.txt", wt);
        ASSERT(dlt_write(file, "edited\n", 0644));
        ASSERT(dlt_commit(r.sender, "b.txt", "b\n"));
        ASSERT(dlt_bundle(&r, "three", false, again));
        ASSERT(DLT_GIT(before, sizeof(before), wt, "rev-parse", "HEAD") == 0);
        dlt_receive(&c, &r, again, "mac");
        ASSERT(dlt_refused(&c, "RECEIVE_WORKTREE_DIRTY"));
        ASSERT(strstr(c.reply.error.evidence, "land-remote/mac") != NULL);
        ASSERT(dlt_slurp(file, text, sizeof(text)));
        ASSERT_STR_EQ(text, "edited\n");
        ASSERT(DLT_GIT(head, sizeof(head), wt, "rev-parse", "HEAD") == 0);
        ASSERT_STR_EQ(head, before);
        dlt_end(&c);
        PASS();
    }
    TEST("land.receive: an unsigned tip relays TIP_UNSIGNED") {
        (void)unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        dlt_receive(&c, &r, bundle, "fresh");
        ASSERT(dlt_refused(&c, "TIP_UNSIGNED"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&r);
    return failures;
}

static bool dlt_send_stub(const struct dlt_rig *r, const char *tip)
{
    char body[2400]; int n = snprintf(body, sizeof(body),
        "#!/bin/sh\nprog=$1\nshift\n{ printf '%%s' \"$prog\"; for a in \"$@\"; do printf '\\t%%s' \"$a\"; "
        "done; printf '\\n'; } >> '%s'\ncase $prog in\nscp) cp \"$4\" '%s/' ;;\n"
        "ssh) case \"$*\" in *receive*) printf '%%s\\n' "
        "'{\"schema\":\"zcl.result.v1\",\"command\":\"dev.land.receive\","
        "\"status\":\"passed\",\"ok\":true,\"data\":{\"seq\":7,\"tip\":\"%s\"}}' ;; esac ;;\n"
        "esac\nexit 0\n", r->log, r->inbox, tip);
    return n > 0 && (size_t)n < sizeof(body) && dlt_write(r->stub, body, 0755);
}
/* The sender fixture fails check-core-seal. A longer budget must reach that
 * refusal, never turn it into success or contact the receiver. */
static bool dlt_budget_result(const struct dlt_rig *r, int64_t budget, bool skip,
                              const char *expected)
{
    struct dlt_call c;
    dlt_begin(&c, "dev.land.send");
    (void)json_push_kv_str(&c.input, "host", "queue-host");
    (void)json_push_kv_str(&c.input, "lane", "mac");
    if (skip) (void)json_push_kv_str(&c.input, "precheck", "skip");
    (void)json_push_kv_int(&c.input, "precheck_budget_ms", budget);
    dlt_cd(r->sender);
    zcl_dev_land_precheck_test_budget(180000);
    zcl_dev_land_precheck_test_clock(60000);
    zcl_native_handle_dev_land_remote(&c.request, &c.reply);
    zcl_dev_land_precheck_test_clock(0);
    zcl_dev_land_precheck_test_budget(0);
    bool ok = dlt_refused(&c, expected) && access(r->log, F_OK) != 0;
    dlt_end(&c);
    return ok;
}

static int dlt_send_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char logtext[4096], copied[900], out[2048], tip[100];
    if (!dlt_rig(&r, "send")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    TEST("land.send: a dirty tracked tree refuses SEND_DIRTY_TREE") {
        char p[900];
        (void)snprintf(p, sizeof(p), "%s/base.txt", r.sender);
        ASSERT(dlt_write(p, "dirty\n", 0644));
        dlt_send(&c, &r, NULL);
        ASSERT(dlt_refused(&c, "SEND_DIRTY_TREE"));
        ASSERT(!json_get(json_get(&c.reply.data, "failure_facts"), "commit"));
        ASSERT(access(r.log, F_OK) != 0);
        dlt_end(&c);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "checkout", "--quiet", "--",
                       "base.txt") == 0);
        PASS();
    }
    TEST("land.send: nothing ahead of origin/main refuses SEND_NOTHING_AHEAD") {
        dlt_send(&c, &r, NULL);
        ASSERT(dlt_refused(&c, "SEND_NOTHING_AHEAD"));
        ASSERT(access(r.log, F_OK) != 0);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send: a forbidden character in the note refuses") {
        ASSERT(dlt_commit(r.sender, "a.txt", "a\n"));
        dlt_send(&c, &r, "x; rm -rf ~");
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_send(&c, &r, "it's");
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        ASSERT(access(r.log, F_OK) != 0);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send: bundle holds origin/main..HEAD and the note is one "
         "quoted argument") {
        ASSERT(dlt_commit(r.sender, "b.txt", "b\n"));
        ASSERT(DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") == 0);
        tip[strcspn(tip, "\n")] = '\0';
        ASSERT(dlt_send_stub(&r, tip));
        dlt_send(&c, &r, "fix the thing (v2)");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(json_get(&c.reply.data, "remote"), "ok")));
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "ahead")), (int64_t)2);
        (void)snprintf(copied, sizeof(copied), "%s/mac-%.12s.bundle", r.inbox,
                       tip);
        ASSERT(access(copied, F_OK) == 0);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "bundle", "verify", copied) ==
               0);
        ASSERT(strstr(out, r.base_sha) != NULL);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "bundle", "list-heads",
                       copied) == 0);
        ASSERT(strncmp(out, tip, 40) == 0);
        ASSERT(DLT_GIT(NULL, 0, r.queue, "fetch", "--quiet", copied,
                       "HEAD:refs/heads/chk") == 0);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "rev-list", "--count",
                       "origin/main..chk") == 0);
        ASSERT_STR_EQ(out, "2\n");
        ASSERT(dlt_slurp(r.log, logtext, sizeof(logtext)));
        ASSERT(strstr(logtext, "\t'--lane=mac'\t'--note=fix the thing (v2)'\n") != NULL);
        ASSERT(strstr(logtext, "\tqueue-host\tz23-dev\tdev\tland\treceive\t'--bundle=") != NULL);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send: --remote_checkout is one quoted --checkout argument") {
        char logtext2[8192];
        dlt_send_co(&c, &r, NULL, "/srv/queue-co");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        ASSERT(dlt_slurp(r.log, logtext2, sizeof(logtext2)));
        ASSERT(strstr(logtext2, "\t'--lane=mac'\t'--checkout=/srv/queue-co'\n") !=
               NULL);
        PASS();
    }
    TEST("land.send: a relative or dashed remote_checkout refuses") {
        dlt_send_co(&c, &r, NULL, "relative/co");
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_send_co(&c, &r, NULL, "-oProxyCommand=x");
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_send_co(&c, &r, NULL, "/srv/it's");
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.send: a failing precheck refuses before any bundle or ssh") {
        char lint[900], fail[900];
        (void)snprintf(fail, sizeof(fail), "%s/build", r.sender);
        (void)mkdir(fail, 0755);
        (void)snprintf(lint, sizeof(lint), "%s/build/bin", r.sender);
        (void)mkdir(lint, 0755);
        (void)snprintf(lint, sizeof(lint), "%s/build/bin/z23-lint", r.sender);
        (void)snprintf(fail, sizeof(fail), "%s/build/precheck-fail", r.sender);
        ASSERT(dlt_write(lint, DLT_PC_LINT, 0755));
        ASSERT(dlt_write(fail, "check-core-seal\n", 0644));
        (void)remove(r.log);
        zcl_dev_land_precheck_test_force(true);
        dlt_send_pc(&c, &r, "n", NULL);
        ASSERT(dlt_refused(&c, "PRECHECK_FAILED"));
        ASSERT(access(r.log, F_OK) != 0);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send: a bounded local floor preserves every gate and refusal") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "dev.land.send", NULL);
        struct zcl_command_input_descriptor field;
        ASSERT(spec && zcl_command_registry_input_descriptor(spec, "precheck_budget_ms", &field));
        ASSERT(field.type == JSON_INT && field.minimum == 180000 && field.maximum == 720000);
        ASSERT(dlt_budget_result(&r, 180000, false, "PRECHECK_TIMEOUT"));
        ASSERT(dlt_budget_result(&r, 720000, false, "PRECHECK_FAILED"));
        ASSERT(dlt_budget_result(&r, 0, false, "BAD_INPUT"));
        ASSERT(dlt_budget_result(&r, 720001, false, "BAD_INPUT"));
        ASSERT(dlt_budget_result(&r, 360000, true, "BAD_INPUT"));
        PASS();
    }
    TEST("land.send: precheck=skip sends with the note marker, no gate runs") {
        char logtext3[8192];
        (void)remove(r.log);
        dlt_send_pc(&c, &r, "why", "skip");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        ASSERT(dlt_slurp(r.log, logtext3, sizeof(logtext3)));
        ASSERT(strstr(logtext3, "'--note=why [precheck skipped]'") != NULL);
        PASS();
    }
    TEST("land.send: a bad or caller-supplied `sent` precheck refuses BAD_INPUT") {
        (void)remove(r.log);
        dlt_send_pc(&c, &r, "n", "bogus");
        ASSERT(dlt_refused(&c, "BAD_INPUT"));
        dlt_end(&c);
        dlt_send_pc(&c, &r, "n", "sent");
        ASSERT(dlt_refused(&c, "BAD_INPUT"));
        ASSERT(strstr(c.reply.error.message, "skip") != NULL);
        dlt_end(&c);
        ASSERT(access(r.log, F_OK) != 0);
        PASS();
    }

_test_next:;
    zcl_dev_land_precheck_test_force(false);
    dlt_done(&r);
    return failures;
}

static bool dlt_sha_file(const char *path, char hex[ZSHA256_HEX_LEN])
{
    static uint8_t blob[1 << 20];
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f)
        return false;
    n = fread(blob, 1, sizeof(blob), f);
    if (fclose(f) != 0 || n == 0 || n == sizeof(blob))
        return false;
    zsha256_hex(blob, n, hex);
    return true;
}

/* The existing transport seam runs this inert native program instead of
 * ssh/scp. Only the receive leg emits a reply; no network is contacted. */
static bool dlt_relay_transport(const struct dlt_rig *rig, char binary[900])
{
    char source[900], output[4096];
    int n = snprintf(source, sizeof(source), "%s/relay.c", rig->base);
    int m = snprintf(binary, 900, "%s/relay", rig->base);
    if (n < 0 || (size_t)n >= sizeof(source) || m < 0 || m >= 900) return false;
    const char *body =
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "int main(int argc, char **argv)\n{\n"
        "    int receive = 0;\n"
        "    for (int i = 2; i < argc; i++)\n"
        "        if (strcmp(argv[i], \"receive\") == 0) receive = 1;\n"
        "    const char *mode = getenv(\"ZCL_DLT_RELAY_MODE\");\n"
        "    if (!mode) return 70;\n"
        "    if (argc >= 2 && !strcmp(argv[1], \"scp\") && !strcmp(mode, \"copy\")) return 2;\n"
        "    if (!receive && !strcmp(mode, \"mkdir\")) { for (int i = 0; i < 2048; i++) putchar(' '); return 0; }\n"
        "    if (argc < 2 || strcmp(argv[1], \"ssh\") || !receive) return 0;\n"
        "    if (!strcmp(mode, \"truncated\")) { fputs(\"{\\\"ok\\\":true\", stdout); return 0; }\n"
        "    if (!strcmp(mode, \"overlong\")) {\n"
        "        puts(\"{\\\"ok\\\":true,\\\"seq\\\":7}\");\n"
        "        for (int i = 0; i < 65536; i++) putchar(' ');\n"
        "        return 0;\n"
        "    }\n"
        "    const char *tip = getenv(\"ZCL_DLT_ACK_TIP\");\n"
        "    if ((!strcmp(mode, \"ack\") || !strcmp(mode, \"success\")) && tip) {\n"
        "        printf(\"{\\\"schema\\\":\\\"zcl.result.v1\\\",\\\"command\\\":\\\"dev.land.receive\\\",\"\n"
        "               \"\\\"status\\\":\\\"passed\\\",\\\"ok\\\":true,\\\"data\\\":{\\\"seq\\\":7,\\\"tip\\\":\\\"%s\\\"}}\\n\", tip);\n"
        "        return 0;\n"
        "    }\n"
        "    if (!strcmp(mode, \"disconnect\")) return 255;\n"
        "    if (strcmp(mode, \"json\") == 0)\n"
        "        puts(\"{\\\"ok\\\":false,\\\"error\\\":{\\\"code\\\":\\\"COMMAND_COMPAT_ONLY\\\",\\\"message\\\":\\\"use z23-dev\\\"}}\");\n"
        "    else if (strcmp(mode, \"raw\") == 0)\n"
        "        fputs(\"receiver failed\\nuse z23-dev\\n\", stdout);\n"
        "    else if (!strcmp(mode, \"boundary\") || !strcmp(mode, \"controls\")) {\n"
        "        const char *size = getenv(\"ZCL_DLT_RELAY_SIZE\");\n"
        "        if (!size || !size[0]) return 70;\n"
        "        char *end;\n"
        "        unsigned long count = strtoul(size, &end, 10);\n"
        "        if (*end || count > 16384) return 70;\n"
        "        for (unsigned long i = 0; i < count; i++)\n"
        "            putchar(!strcmp(mode, \"controls\") ? 1 : 'x');\n"
        "    }\n"
        "    else {\n"
        "        int quoted = strcmp(mode, \"large-json\") == 0;\n"
        "        if (quoted) fputs(\"{\\\"padding\\\":\\\"\", stdout);\n"
        "        for (int i = 0; i < 4096; i++) putchar(quoted ? 'x' : 34);\n"
        "        if (quoted) fputs(\"\\\"}\", stdout);\n    }\n"
        "    return ferror(stdout) ? 70 : 2;\n}\n";
    if (!dlt_write(source, body, 0600)) return false;
    const char *argv[] = {"cc", "-std=c23", "-O0", "-Wall", "-Wextra", "-Werror",
                          source, "-o", binary, NULL};
    int rc = dlt_run(argv, output, sizeof(output));
    if (rc != 0) printf("native relay fixture compile failed: rc=%d output=%s\n", rc, output);
    return rc == 0;
}

static const struct zcl_command_reply *dlt_relay_captured;

static void dlt_relay_captured_handler(const struct zcl_command_request *request,
                                      struct zcl_command_reply *reply)
{
    (void)request;
    json_free(&reply->data);
    *reply = *dlt_relay_captured;
    reply->scratch = (struct zcl_frame){0};
    json_init(&reply->data);
    if (!json_copy_checked(&reply->data, &dlt_relay_captured->data))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "FIXTURE_COPY_FAILED", "fixture", false, false,
            "cannot copy the captured relay reply", "native relay serialization fixture");
}

/* Serialize the actual send reply without repeating transport or effects. */
static bool dlt_relay_wire(const struct dlt_call *call, struct json_value *doc,
                           enum zcl_command_exit *exit_code)
{
    struct zcl_command_spec spec = *call->request.spec;
    spec.handler = dlt_relay_captured_handler;
    char wire[8192];
    dlt_relay_captured = &call->reply;
    size_t length = zcl_command_registry_execute_json(zcl_command_catalog(), &spec,
        NULL, &call->input, false, spec.path, NULL, 0, 0, NULL,
        wire, sizeof(wire), exit_code);
    dlt_relay_captured = NULL;
    return length > 0 && length <= ZCL_COMMAND_ERROR_BUDGET && json_read(doc, wire, length);
}

static bool dlt_relay_refusal(const struct json_value *doc, enum zcl_command_exit exit_code)
{
    const struct json_value *error = json_get(doc, "error");
    const struct json_value *ok = json_get(doc, "ok");
    return exit_code == ZCL_COMMAND_EXIT_FAILED && ok && ok->type == JSON_BOOL &&
        !json_get_bool(ok) && !json_get(doc, "data") &&
        strcmp(json_get_str(json_get(error, "code")), "SEND_REMOTE_REFUSED") == 0 &&
        strcmp(json_get_str(json_get(error, "phase")), "receive") == 0;
}

static bool dlt_relay_omitted(const struct json_value *facts, size_t captured)
{
    const struct json_value *omitted = json_get(facts, "remote_diagnostic_omitted");
    return omitted && omitted->type == JSON_BOOL && json_get_bool(omitted) &&
        !json_get(facts, "remote") && !json_get(facts, "remote_output") &&
        json_get_int(json_get(facts, "remote_captured_bytes")) == (int64_t)captured &&
        json_get_int(json_get(facts, "remote_diagnostic_budget_bytes")) == ZCL_COMMAND_ERROR_BUDGET / 2 &&
        json_get_int(json_get(facts, "remote_diagnostic_json_bytes")) > ZCL_COMMAND_ERROR_BUDGET / 2 &&
        strcmp(json_get_str(json_get(facts, "remote_omission_reason")), "failure_diagnostic_budget") == 0;
}

static bool dlt_relay_budget_control(const struct dlt_rig *rig, const char *mode,
                                     size_t bytes, bool omitted)
{
    char count[32];
    int n = snprintf(count, sizeof(count), "%zu", bytes);
    if (n < 0 || (size_t)n >= sizeof(count) || setenv("ZCL_DLT_RELAY_SIZE", count, 1) ||
        setenv("ZCL_DLT_RELAY_MODE", mode, 1)) return false;
    struct dlt_call call;
    dlt_send(&call, rig, NULL);
    struct json_value doc = {0};
    enum zcl_command_exit exit_code;
    bool ok = dlt_refused(&call, "SEND_REMOTE_REFUSED") &&
        dlt_relay_wire(&call, &doc, &exit_code) && dlt_relay_refusal(&doc, exit_code);
    const struct json_value *facts = json_get(json_get(&doc, "error"), "facts");
    size_t captured = bytes + (!strcmp(mode, "large-json") ? strlen("{\"padding\":\"\"}") : 0);
    if (omitted) ok = dlt_relay_omitted(facts, captured) && ok;
    else {
        const char *raw = json_get_str(json_get(facts, "remote_output"));
        ok = ok && !json_get(facts, "remote_diagnostic_omitted") &&
            strlen(raw) == bytes && strspn(raw, "x") == bytes &&
            json_write(facts, NULL, 0) == ZCL_COMMAND_ERROR_BUDGET / 2;
    }
    printf("relay serialized budget mode=%s bytes=%zu omitted=%d: %s\n",
           mode, bytes, omitted, ok ? "PASS" : "FAIL");
    json_free(&doc);
    dlt_end(&call);
    return ok;
}

static bool dlt_relay_describe_fits(void)
{
    char wire[ZCL_COMMAND_SPEC_BUDGET + 1];
    size_t length = zcl_command_registry_describe_json(zcl_command_catalog(),
        "dev.land.send", wire, sizeof(wire));
    struct json_value doc = {0};
    if (!length || !json_read(&doc, wire, length)) return false;
    /* Exercise the actual describe document, then reserve the largest native
     * latency fields rather than depending on current timings/sample count. */
    bool seen = false;
    for (size_t i = 0; i < json_size(&doc); i++) {
        if (strcmp(doc.keys[i], "policy")) continue;
        struct json_value *policy = &doc.children[i];
        for (size_t k = 0; k < json_size(policy); k++) {
            if (!strcmp(policy->keys[k], "observed_p99_us"))
                json_set_int(&policy->children[k], INT64_MAX);
            if (!strcmp(policy->keys[k], "observed_samples")) {
                json_set_int(&policy->children[k], UINT32_MAX);
                seen = true;
            }
        }
    }
    size_t widest = json_write(&doc, NULL, 0);
    printf("land.send actual describe bytes=%zu max-latency-width=%zu cap=%u\n",
           length, widest, ZCL_COMMAND_SPEC_BUDGET);
    bool ok = seen && widest <= ZCL_COMMAND_SPEC_BUDGET;
    json_free(&doc);
    return ok;
}

static int dlt_timeout_wire_case(const struct dlt_rig *rig)
{
    int failures = 0;
    struct dlt_call call;
    char lint[900], tip[100];
    struct json_value doc = {0};
    enum zcl_command_exit exit_code;
    (void)snprintf(lint, sizeof lint, "%s/build/bin/z23-lint", rig->sender);
    TEST("land.send: verbose gate timeout retains refusal and commit on the wire") {
        char state[4096];
        ASSERT(platform_state_root(state, sizeof state));
        ASSERT(DLT_GIT(tip, sizeof tip, rig->sender, "rev-parse", "HEAD") == 0);
        tip[40] = '\0';
        ASSERT(dlt_write(lint, "#!/bin/sh\n"
            "if [ \"$1\" = --list ]; then echo check-core-seal; exit 0; fi\n"
            "printf '%03000d' 0\nsleep 3\n", 0755));
        zcl_dev_land_precheck_test_force(true);
        zcl_dev_land_precheck_test_budget(500);
        dlt_send_pc(&call, rig, NULL, NULL);
        bool timeout = dlt_refused(&call, "PRECHECK_TIMEOUT");
        bool serialized = dlt_relay_wire(&call, &doc, &exit_code);
        char wire[4096];
        const struct zcl_command_budget_fixture budget = {
            .elapsed_us = 180000000, .presented = true,
            .authority_evidence = "development precheck", .remaining_zat = INT64_MAX
        };
        size_t bytes = zcl_command_registry_test_reply_wire_fixture(zcl_command_catalog(),
            call.request.spec, &call.reply, &budget, wire, sizeof wire);
        dlt_end(&call);
        ASSERT(timeout && serialized);
        ASSERT(bytes && bytes <= ZCL_COMMAND_ERROR_BUDGET);
        json_free(&doc);
        ASSERT(json_read(&doc, wire, bytes));
        const struct json_value *error = json_get(&doc, "error");
        const struct json_value *facts = json_get(error, "facts");
        ASSERT_STR_EQ(json_get_str(json_get(error, "code")), "PRECHECK_TIMEOUT");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        ASSERT(json_get_bool(json_get(facts, "partial")));
        ASSERT(json_get_bool(json_get(facts, "output_may_be_truncated")));
        const char *preview = json_get_str(json_get(facts, "output_ascii_escaped"));
        ASSERT(preview && preview[0] == '0' && strlen(preview) < 3000);
        ASSERT(json_get_int(json_get(facts, "observed")) == 3000);
        ASSERT(json_get_bool(json_get(facts, "retained")) && json_get(facts, "ref"));
        PASS();
    }
_test_next:;
    json_free(&doc);
    zcl_dev_land_precheck_test_budget(0);
    zcl_dev_land_precheck_test_force(false);
    return failures + !dlt_write(lint, DLT_PC_LINT, 0755);
}

static int dlt_precheck_failure_cases(const struct dlt_rig *rig)
{
    int failures = 0;
    struct dlt_call call;
    TEST("land.send: a failed precheck keeps the candidate and gate timings") {
        char fail[900], tip[100];
        ASSERT(DLT_GIT(tip, sizeof tip, rig->sender, "rev-parse", "HEAD") == 0);
        tip[40] = '\0';
        (void)snprintf(fail, sizeof fail, "%s/build/precheck-fail", rig->sender);
        ASSERT(dlt_write(fail, "check-core-seal\n", 0644));
        zcl_dev_land_precheck_test_force(true);
        dlt_send_pc(&call, rig, NULL, NULL);
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        const struct json_value *error = json_get(&doc, "error");
        const struct json_value *facts = json_get(error, "facts");
        ASSERT_STR_EQ(json_get_str(json_get(error, "code")), "PRECHECK_FAILED");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        const struct json_value *ran = json_get(facts, "precheck_ran");
        const struct json_value *timings = json_get(facts, "precheck_timings");
        const struct json_value *failed = json_get(facts, "precheck_failed");
        ASSERT(ran && ran->type == JSON_ARR && json_size(ran) > 0);
        ASSERT(timings && timings->type == JSON_ARR && json_size(timings) == json_size(ran));
        ASSERT_STR_EQ(json_get_str(json_get(failed, "gate")), "check-core-seal");
        const struct json_value *elapsed = json_get(failed, "elapsed_ms");
        ASSERT(elapsed && (elapsed->type == JSON_NULL ||
                           (elapsed->type == JSON_INT && json_get_int(elapsed) >= 0)));
        json_free(&doc);
        dlt_end(&call);
        ASSERT(dlt_write(fail, "check-file-size-ceiling\n", 0644));
        dlt_send_pc(&call, rig, NULL, NULL);
        json_init(&doc);
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        error = json_get(&doc, "error");
        facts = json_get(error, "facts");
        ASSERT_STR_EQ(json_get_str(json_get(error, "code")), "PRECHECK_FAILED");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        ran = json_get(facts, "precheck_ran");
        timings = json_get(facts, "precheck_timings");
        failed = json_get(facts, "precheck_failed");
        ASSERT(ran && ran->type == JSON_ARR && json_size(ran) == 0);
        ASSERT(timings && timings->type == JSON_ARR && json_size(timings) == 0);
        ASSERT_STR_EQ(json_get_str(json_get(failed, "gate")), "check-file-size-ceiling");
        ASSERT(json_get(failed, "elapsed_ms"));
        json_free(&doc);
        dlt_end(&call);
        ASSERT_EQ(remove(fail), 0);
        zcl_dev_land_precheck_test_force(false);
        PASS();
    }
_test_next:;
    zcl_dev_land_precheck_test_force(false);
    return failures;
}

/* The proof-compile-changed gate runs through make. When make stops in a
 * prerequisite (the 2026-12-01 tor-ready refusal) the refusal must name that
 * target and carry the line that explains it, never the gate's canned compile
 * hint; when make's last verdict names the gate itself, or there is none,
 * today's message stands byte for byte. The lane's make is a script first on
 * PATH that prints build/precheck-out and exits 2 (a real make stopped in a
 * prerequisite never reaches the gate's recipe). The gate's target line goes into
 * the tracked lane Makefile, so every case sends with --commit (the route a
 * dirty tree has) and _test_next puts the file back. */
#define DLT_PC_MAKE                                                           \
    "#!/bin/sh\n"                                                            \
    "if [ \"$1\" = proof-compile-changed ]; then cat build/precheck-out; "    \
    "exit 2; fi\n"                                                           \
    "echo \"fake make: unexpected target $*\" >&2; exit 127\n"

/* Today's refusal of proof-compile-changed, pinned. The wire message is
 * error.message (192 bytes), so the hint has always ended at "ab". */
#define DLT_PC_OWN_MSG                                                        \
    "precheck gate proof-compile-changed failed (exit 2); fix and resubmit: " \
    "a changed C source fails the land proof bundle's strict compile "       \
    "(-O1 -D_FORTIFY_SOURCE=2 -Werror); fix the diagnostic ab"

/* The explaining line of the incident, verbatim (245 bytes; its paths are
 * the repository's own). With the verdict it exceeds error.evidence (256
 * bytes), so the evidence carries this line whole and the verdict, already
 * in the message and data.make_stopped_at, is left out. */
#define DLT_PC_WARN                                                              \
    "tor-ready: WARN (best-effort probe; judged by check-tor-provenance) "       \
    "vendor/tor has a provenance manifest that does not match its archives "     \
    "here -- run 'make check-tor-provenance' for the exact mismatch, or "        \
    "'make tor-full' to rebuild intentionally"

/* A lane whose only gate that can fail is proof-compile-changed, run by
 * DLT_PC_MAKE; `out` receives the fixture path make prints. PATH is saved
 * into `path` for the _test_next restore. */
static bool dlt_pc_make_rig(const struct dlt_rig *r, struct fixture_env *path,
                            char fakebin[900], char out[900])
{
    char dir[900];
    (void)snprintf(dir, sizeof dir, "%s/build/precheck-fail", r->sender);
    (void)remove(dir);
    (void)snprintf(dir, sizeof dir, "%s/build/bin", r->sender);
    (void)mkdir(dir, 0755);
    (void)snprintf(dir, sizeof dir, "%s/build/test-obj", r->sender);
    (void)mkdir(dir, 0755);
    (void)snprintf(dir, sizeof dir, "%s/build/test-obj/epochs", r->sender);
    (void)mkdir(dir, 0755);
    (void)snprintf(out, 900, "%s/build/precheck-out", r->sender);
    (void)snprintf(dir, sizeof dir, "%s/build/bin/z23-lint", r->sender);
    if (!dlt_write(dir, DLT_PC_LINT, 0755))
        return false;
    (void)snprintf(dir, sizeof dir, "%s/Makefile", r->sender);
    if (!dlt_write(dir, "proof-compile-changed:\n\t@true\n", 0644))
        return false;
    (void)snprintf(fakebin, 900, "%s/build/fakebin", r->sender);
    if (mkdir(fakebin, 0755) != 0 && errno != EEXIST)
        return false;
    (void)snprintf(dir, sizeof dir, "%s/make", fakebin);
    if (!dlt_write(dir, DLT_PC_MAKE, 0755) || !fixture_env_save(path, "PATH") ||
        !fixture_path_prepend(fakebin)) {
        (void)fixture_env_restore(path);
        return false;
    }
    zcl_dev_land_precheck_test_force(true);
    return true;
}

static int dlt_precheck_make_stop_cases(const struct dlt_rig *rig)
{
    int failures = 0;
    struct dlt_call call;
    struct fixture_env path = {0};
    char fakebin[900], out[900];
    TEST("land.send: make stopping in a prerequisite names that target and "
         "its explaining line, not the gate's compile hint") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, DLT_PC_WARN "\n"
            "make: *** [Makefile:2680: tor-ready] Error 1\n", 0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        /* 181 bytes: the 191-byte wire room ends inside "provenance", so the
         * cut backs up to the boundary after "has a". */
        ASSERT_STR_EQ(call.reply.error.message,
            "precheck gate proof-compile-changed failed (exit 2); make stopped at "
            "tor-ready, not the gate: tor-ready: WARN (best-effort probe; judged by "
            "check-tor-provenance) vendor/tor has a...");
        ASSERT_STR_EQ(call.reply.error.evidence, DLT_PC_WARN "\n");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "gate")),
                      "proof-compile-changed");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "make_stopped_at")),
                      "tor-ready");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "make_stop_line")),
                      DLT_PC_WARN);
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "hint")),
                      "make stopped at tor-ready, not the gate");
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: make's own verdict on the gate keeps today's message") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, "proof-compile-changed: strict compile of 3 files\n"
                              "make: *** [Makefile:18625: proof-compile-changed] Error 1\n",
                         0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        ASSERT_STR_EQ(call.reply.error.message, DLT_PC_OWN_MSG);
        ASSERT_STR_EQ(call.reply.error.evidence,
                      "proof-compile-changed: strict compile of 3 files\n"
                      "make: *** [Makefile:18625: proof-compile-changed] Error 1\n");
        ASSERT(!json_get(&call.reply.data, "make_stopped_at"));
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "hint")),
                      "a changed C source fails the land proof bundle's strict compile "
                      "(-O1 -D_FORTIFY_SOURCE=2 -Werror); fix the diagnostic above; "
                      "reproduce: make proof-compile-changed");
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: a sub-make's verdict before the gate's own keeps today's "
         "message") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, "make[1]: *** [Makefile:5: compile-one] Error 1\n"
                              "make: *** [Makefile:18625: proof-compile-changed] Error 2\n",
                         0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        ASSERT_STR_EQ(call.reply.error.message, DLT_PC_OWN_MSG);
        ASSERT(!json_get(&call.reply.data, "make_stopped_at"));
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: a sub-make verdict names its target") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, "vendor-prepare: fetching archives\n"
                              "make[1]: *** [Makefile:42: vendor-prepare] Error 1\n",
                         0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        ASSERT_STR_EQ(call.reply.error.message,
            "precheck gate proof-compile-changed failed (exit 2); make stopped at "
            "vendor-prepare, not the gate: vendor-prepare: fetching archives");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "make_stopped_at")),
                      "vendor-prepare");
        ASSERT_STR_EQ(call.reply.error.evidence,
                      "vendor-prepare: fetching archives\n"
                      "make[1]: *** [Makefile:42: vendor-prepare] Error 1\n");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "make_stop_line")),
                      "vendor-prepare: fetching archives");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "hint")),
                      "make stopped at vendor-prepare, not the gate");
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: a gate output without a make verdict keeps today's message") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, "gate proof-compile-changed failed\n", 0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        ASSERT_STR_EQ(call.reply.error.message, DLT_PC_OWN_MSG);
        ASSERT_STR_EQ(call.reply.error.evidence, "gate proof-compile-changed failed\n");
        ASSERT(!json_get(&call.reply.data, "make_stopped_at"));
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: with two make verdicts the last one is make's") {
        ASSERT(dlt_pc_make_rig(rig, &path, fakebin, out));
        ASSERT(dlt_write(out, "first: oops\n"
                              "make[1]: *** [Makefile:5: sub-target] Error 1\n"
                              "second: the real one\n"
                              "make[2]: *** [Makefile:9: tor-ready] Error 1\n", 0644));
        dlt_send_x(&call, rig, "HEAD", NULL, true);
        ASSERT(dlt_refused(&call, "PRECHECK_FAILED"));
        ASSERT_STR_EQ(call.reply.error.message,
            "precheck gate proof-compile-changed failed (exit 2); make stopped at "
            "tor-ready, not the gate: second: the real one");
        ASSERT_STR_EQ(json_get_str(json_get(&call.reply.data, "make_stopped_at")),
                      "tor-ready");
        ASSERT_STR_EQ(call.reply.error.evidence,
                      "second: the real one\n"
                      "make[2]: *** [Makefile:9: tor-ready] Error 1\n");
        ASSERT(!strstr(call.reply.error.message, "sub-target"));
        dlt_end(&call);
        PASS();
    }
_test_next:
    /* The lane Makefile is tracked (the rig commits "all:"): put it back. */
    (void)DLT_GIT(NULL, 0, rig->sender, "checkout", "--quiet", "--", "Makefile");
    (void)fixture_env_restore(&path);
    zcl_dev_land_precheck_test_force(false);
    return failures;
}

static int dlt_ack_cases(const struct dlt_rig *rig)
{
    int failures = 0;
    struct dlt_call call;
    struct fixture_env saved_tmp = {0};
    char scratch[900], tip[80];
    TEST("land.send: invalid acknowledgments refuse and release bundle scratch") {
        int n = snprintf(scratch, sizeof(scratch), "%s/transport-tmp-XXXXXX", rig->base);
        ASSERT(n > 0 && (size_t)n < sizeof(scratch) && mkdtemp(scratch));
        ASSERT(fixture_env_save(&saved_tmp, "TMPDIR") && setenv("TMPDIR", scratch, 1) == 0);
        const char *modes[] = {"truncated", "overlong", "ack", "ack", "disconnect"};
        const char *tips[] = {"", "", "not-hex", rig->base_sha, ""};
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", modes[i], 1), 0);
            ASSERT_EQ(setenv("ZCL_DLT_ACK_TIP", tips[i], 1), 0);
            dlt_send(&call, rig, NULL);
            bool refused = dlt_refused(&call, i == 4 ? "SEND_REMOTE_REFUSED" : "SEND_RELAY_FAILED");
            dlt_end(&call);
            ASSERT(refused);
        }
        ASSERT(DLT_GIT(tip, sizeof(tip), rig->sender, "rev-parse", "HEAD") == 0);
        tip[strcspn(tip, "\n")] = 0;
        ASSERT(setenv("ZCL_DLT_ACK_TIP", tip, 1) == 0 && setenv("ZCL_DLT_RELAY_MODE", "ack", 1) == 0);
        dlt_send(&call, rig, NULL);
        bool passed = call.reply.status == ZCL_COMMAND_STATUS_PASSED;
        dlt_end(&call);
        ASSERT(passed && fixture_env_restore(&saved_tmp) && rmdir(scratch) == 0);
        PASS();
    }
_test_next:;
    (void)fixture_env_restore(&saved_tmp);
    (void)unsetenv("ZCL_DLT_ACK_TIP");
    return failures;
}

static int dlt_relay_cases(void)
{
    int failures = 0;
    struct dlt_rig rig;
    struct dlt_call call;
    char binary[900];
    if (!dlt_rig(&rig, "relay") || !dlt_commit(rig.sender, "relay.txt", "relay\n") ||
        !dlt_relay_transport(&rig, binary) || setenv("ZCL_LAND_REMOTE_XPORT", binary, 1)) {
        printf("native relay fixture setup FAILED\n");
        return 1;
    }
    TEST("land.send: serialized remote JSON refusal retains the actual compatibility error") {
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "json", 1), 0);
        dlt_send(&call, &rig, NULL);
        ASSERT(dlt_refused(&call, "SEND_REMOTE_REFUSED"));
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT(dlt_relay_refusal(&doc, exit_code));
        const struct json_value *facts = json_get(json_get(&doc, "error"), "facts");
        const struct json_value *remote = json_get(facts, "remote");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(remote, "error"), "code")), "COMMAND_COMPAT_ONLY");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(remote, "error"), "message")), "use z23-dev");
        json_free(&doc);
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: failed receiver retains the passing precheck observations") {
        char dir[900], lint[900], tip[100];
        ASSERT(DLT_GIT(tip, sizeof tip, rig.sender, "rev-parse", "HEAD") == 0);
        ASSERT(strlen(tip) >= 40);
        tip[40] = '\0';
        (void)snprintf(dir, sizeof dir, "%s/build", rig.sender);
        ASSERT(mkdir(dir, 0755) == 0);
        (void)snprintf(dir, sizeof dir, "%s/build/bin", rig.sender);
        ASSERT(mkdir(dir, 0755) == 0);
        (void)snprintf(lint, sizeof lint, "%s/build/bin/z23-lint", rig.sender);
        ASSERT(dlt_write(lint, DLT_PC_LINT, 0755));
        zcl_dev_land_precheck_test_force(true);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "json", 1), 0);
        dlt_send_pc(&call, &rig, NULL, NULL);
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT(dlt_relay_refusal(&doc, exit_code));
        const struct json_value *facts = json_get(json_get(&doc, "error"), "facts");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(json_get(facts, "remote"),
                                                    "error"), "code")),
                      "COMMAND_COMPAT_ONLY");
        const struct json_value *ran = json_get(facts, "precheck_ran");
        const struct json_value *timings = json_get(facts, "precheck_timings");
        ASSERT(ran && ran->type == JSON_ARR && json_size(ran) > 0);
        ASSERT(timings && timings->type == JSON_ARR && json_size(timings) == json_size(ran));
        json_free(&doc);
        dlt_end(&call);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "copy", 1), 0);
        dlt_send_pc(&call, &rig, NULL, NULL);
        json_init(&doc);
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&doc, "error"), "code")),
                      "SEND_COPY_FAILED");
        facts = json_get(json_get(&doc, "error"), "facts");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        ASSERT(json_get(facts, "precheck_ran"));
        ASSERT(json_get(facts, "precheck_timings"));
        json_free(&doc);
        dlt_end(&call);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "boundary", 1), 0);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_SIZE", "1516", 1), 0);
        dlt_send_pc(&call, &rig, NULL, NULL);
        json_init(&doc);
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        facts = json_get(json_get(&doc, "error"), "facts");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "commit")), tip);
        ASSERT_EQ(strlen(json_get_str(json_get(facts, "remote_output"))), 1516u);
        ASSERT(json_get_bool(json_get(facts, "precheck_details_omitted")));
        ASSERT(!json_get(facts, "precheck_timings"));
        json_free(&doc);
        dlt_end(&call);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "json", 1), 0);
        dlt_send_pc(&call, &rig, NULL, "skip");
        json_init(&doc);
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        facts = json_get(json_get(&doc, "error"), "facts");
        ASSERT(!json_get(facts, "precheck_ran"));
        ASSERT(!json_get(facts, "precheck_timings"));
        json_free(&doc);
        dlt_end(&call);
        zcl_dev_land_precheck_test_force(false);
        PASS();
    }
    failures += dlt_precheck_failure_cases(&rig);
    failures += dlt_timeout_wire_case(&rig);
    failures += dlt_precheck_make_stop_cases(&rig);
    TEST("land.send: serialized non-JSON refusal retains raw diagnostics") {
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "raw", 1), 0);
        dlt_send(&call, &rig, NULL);
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT(dlt_relay_refusal(&doc, exit_code));
        const struct json_value *facts = json_get(json_get(&doc, "error"), "facts");
        ASSERT_STR_EQ(json_get_str(json_get(facts, "remote_output")), "receiver failed\nuse z23-dev\n");
        json_free(&doc);
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: oversized mkdir reply reports unconfirmed nonce cleanup") {
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "mkdir", 1), 0); dlt_send(&call, &rig, NULL);
        ASSERT(dlt_refused(&call, "SEND_COPY_FAILED"));
        ASSERT(strstr(call.reply.error.next_action, "Remote bundle cleanup is unconfirmed") != NULL); dlt_end(&call);
        PASS();
    }
    TEST("land.send: serialized success still exposes data.remote") {
        char tip[100];
        ASSERT(DLT_GIT(tip, sizeof(tip), rig.sender, "rev-parse", "HEAD") == 0);
        tip[strcspn(tip, "\n")] = 0; ASSERT_EQ(setenv("ZCL_DLT_ACK_TIP", tip, 1), 0);
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "success", 1), 0);
        dlt_send(&call, &rig, NULL);
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT_EQ(exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&doc, "ok")));
        const struct json_value *remote = json_get(json_get(json_get(&doc, "data"), "remote"), "data");
        ASSERT_EQ(json_get_int(json_get(remote, "seq")), (int64_t)7); ASSERT_STR_EQ(json_get_str(json_get(remote, "tip")), tip);
        ASSERT(!json_get(&doc, "error"));
        json_free(&doc);
        dlt_end(&call);
        PASS();
    }
    failures += dlt_ack_cases(&rig);
    TEST("land.send: exact encoded diagnostic allowance fits; one byte more is explicitly omitted") {
        struct json_value empty = {0};
        json_set_object(&empty);
        ASSERT(json_push_kv_str(&empty, "remote_output", ""));
        size_t overhead = json_write(&empty, NULL, 0);
        json_free(&empty);
        ASSERT(overhead < ZCL_COMMAND_ERROR_BUDGET / 2);
        size_t bytes = ZCL_COMMAND_ERROR_BUDGET / 2 - overhead;
        ASSERT(dlt_relay_budget_control(&rig, "boundary", bytes, false));
        ASSERT(dlt_relay_budget_control(&rig, "boundary", bytes + 1, true));
        PASS();
    }
    TEST("land.send: oversized JSON, quote-heavy raw and expanded control bytes retain a bounded refusal") {
        ASSERT(dlt_relay_budget_control(&rig, "large-json", 4096, true));
        ASSERT(dlt_relay_budget_control(&rig, "large-raw", 4096, true));
        ASSERT(dlt_relay_budget_control(&rig, "controls", 256, true));
        PASS();
    }
    TEST("land.send: capture allocation failure refuses without invoking the receiver") {
        ASSERT_EQ(setenv("ZCL_DLT_RELAY_MODE", "success", 1), 0);
        zcl_alloc_fault_fail_next("dev_land_remote.reply");
        dlt_send(&call, &rig, NULL);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        ASSERT(dlt_refused(&call, "SEND_RELAY_FAILED"));
        struct json_value doc = {0};
        enum zcl_command_exit exit_code;
        ASSERT(dlt_relay_wire(&call, &doc, &exit_code));
        ASSERT_EQ(exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&doc, "error"), "code")), "SEND_RELAY_FAILED");
        ASSERT(!json_get(&doc, "data"));
        json_free(&doc);
        dlt_end(&call);
        PASS();
    }
    TEST("land.send: updated describe fits the unchanged cap with maximum latency widths") {
        ASSERT(dlt_relay_describe_fits());
        PASS();
    }
_test_next:;
    zcl_dev_land_precheck_test_force(false);
    zcl_alloc_fault_clear();
    (void)unsetenv("ZCL_DLT_RELAY_MODE");
    (void)unsetenv("ZCL_DLT_RELAY_SIZE");
    dlt_done(&rig);
    return failures;
}

static int dlt_single_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char one[64], two[64], out[4096], path[900], hex[ZSHA256_HEX_LEN];
    char copied[900], spec[256], *ref;
    if (!dlt_rig(&r, "single")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    ASSERT(dlt_commit(r.sender, "a.txt", "a\n"));
    ASSERT(dlt_commit(r.sender, "b.txt", "b\n"));
    ASSERT(DLT_GIT(one, sizeof(one), r.sender, "rev-parse", "HEAD~1") == 0);
    ASSERT(DLT_GIT(two, sizeof(two), r.sender, "rev-parse", "HEAD") == 0);
    one[strcspn(one, "\n")] = '\0';
    two[strcspn(two, "\n")] = '\0';
    (void)snprintf(copied, sizeof(copied), "%s/mac-%.12s.bundle", r.inbox, one);
    TEST("land.send --commit: the second commit of a mixed branch refuses "
         "SEND_NOT_SINGLE") {
        dlt_send_x(&c, &r, two, NULL, true);
        ASSERT(dlt_refused(&c, "SEND_NOT_SINGLE"));
        ASSERT(strstr(c.reply.error.message, "cherry-pick") != NULL);
        dlt_end(&c);
        ASSERT(access(r.log, F_OK) != 0);
        PASS();
    }
    TEST("land.send --commit: an unresolvable or dashed commit refuses "
         "SEND_BAD_ARGUMENT") {
        dlt_send_x(&c, &r, "no-such-commit", NULL, true);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_send_x(&c, &r, "-x", NULL, true);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.send --commit: the first commit sends alone, dirty tree and "
         "all") {
        char p[900];
        (void)snprintf(p, sizeof(p), "%s/base.txt", r.sender);
        ASSERT(dlt_write(p, "dirty\n", 0644));
        ASSERT(dlt_send_stub(&r, one)); dlt_send_x(&c, &r, one, NULL, true);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "ahead")), (int64_t)1);
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "commit")), one) == 0);
        ASSERT(json_get_bool(json_get(json_get(&c.reply.data, "remote"), "ok")));
        dlt_end(&c);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "checkout", "--quiet", "--",
                       "base.txt") == 0);
        ASSERT(access(copied, F_OK) == 0);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "bundle", "list-heads",
                       copied) == 0);
        ASSERT(strncmp(out, one, 40) == 0);
        ref = strchr(out, ' ');
        ASSERT(ref != NULL);
        ref++;
        ref[strcspn(ref, "\n")] = '\0';
        (void)snprintf(spec, sizeof(spec), "%s:refs/heads/one", ref);
        ASSERT(DLT_GIT(NULL, 0, r.queue, "fetch", "--quiet", copied, spec) == 0);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "rev-list", "--count",
                       "origin/main..refs/heads/one") == 0);
        ASSERT_STR_EQ(out, "1\n");
        PASS();
    }
    TEST("land.send --bundle_out: writes the bundle and its sha256 with no "
         "ssh or scp") {
        char b[900];
        (void)snprintf(b, sizeof(b), "%s/out.bundle", r.base);
        (void)remove(r.log);
        dlt_send_x(&c, &r, one, b, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(access(b, F_OK) == 0);
        ASSERT(access(r.log, F_OK) != 0);
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "bundle")), b) == 0);
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "commit")), one) == 0);
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "lane")), "mac") == 0);
        ASSERT(dlt_sha_file(b, hex));
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "bundle_sha256")),
                      hex) == 0);
        {
            /* the printed READY line stays as is; next_action names what
             * must be added before the intake leaf accepts it */
            const char *next = json_get_str(json_get(&c.reply.data, "next_action"));
            const char *ready = json_get_str(json_get(&c.reply.data, "ready"));
            ASSERT(next != NULL && ready != NULL);
            ASSERT(strstr(next, "fleet bundle offer") != NULL);
            ASSERT(strstr(next, "--file=") != NULL);
            ASSERT(strstr(next, "root=") != NULL);
            ASSERT(strstr(next, "size=") != NULL);
            ASSERT(strstr(next, "scope=fleet") != NULL);
            ASSERT(strstr(next, "room fleet") == NULL);
            ASSERT(strstr(next, hex) != NULL);
            ASSERT(strstr(ready, "bundle_sha256=") != NULL);
        }
        dlt_end(&c);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "bundle", "verify", b) == 0);
        ASSERT(DLT_GIT(out, sizeof(out), r.queue, "bundle", "list-heads", b) == 0);
        ASSERT(strncmp(out, one, 40) == 0);
        PASS();
    }
    TEST("land.send: no lane on branch lane/<x> sends as lane <x>; a branch "
         "that is no lane name refuses naming it") {
        char b[900];
        (void)snprintf(b, sizeof(b), "%s/derived.bundle", r.base);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "switch", "--quiet", "-c",
                       "lane/zed") == 0);
        dlt_begin(&c, "dev.land.send");
        (void)json_push_kv_str(&c.input, "commit", one);
        (void)json_push_kv_str(&c.input, "bundle_out", b);
        dlt_cd(r.sender);
        zcl_native_handle_dev_land_remote(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "lane")), "zed");
        dlt_end(&c);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "switch", "--quiet", "-c",
                       "Not_A_Lane") == 0);
        dlt_begin(&c, "dev.land.send");
        (void)json_push_kv_str(&c.input, "commit", one);
        (void)json_push_kv_str(&c.input, "bundle_out", b);
        dlt_cd(r.sender);
        zcl_native_handle_dev_land_remote(&c.request, &c.reply);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        ASSERT(strstr(c.reply.error.message, "Not_A_Lane") != NULL);
        ASSERT(strstr(c.reply.error.message, "--lane=<name>") != NULL);
        dlt_end(&c);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "switch", "--quiet", "-") == 0);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "branch", "--quiet", "-D",
                       "Not_A_Lane") == 0);
        PASS();
    }
    TEST("land.send --bundle_out: an existing path refuses SEND_BUNDLE_EXISTS") {
        (void)snprintf(path, sizeof(path), "%s/out.bundle", r.base);
        dlt_send_x(&c, &r, one, path, false);
        ASSERT(dlt_refused(&c, "SEND_BUNDLE_EXISTS"));
        dlt_end(&c);
        ASSERT(access(r.log, F_OK) != 0);
        PASS();
    }
    TEST("land.send: no host and no bundle_out refuses SEND_BAD_ARGUMENT, "
         "and a commit outside the revision characters refuses too") {
        dlt_send_x(&c, &r, NULL, NULL, false);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_send_x(&c, &r, "abc;def", NULL, true);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        ASSERT(access(r.log, F_OK) != 0);
        PASS();
    }
    TEST("land.send --commit: a commit already on origin/main refuses "
         "SEND_NOTHING_AHEAD") {
        ASSERT(DLT_GIT(NULL, 0, r.sender, "push", "--quiet", "origin",
                       "HEAD:refs/heads/landed") == 0);
        ASSERT(DLT_GIT(NULL, 0, r.origin, "update-ref", "refs/heads/main",
                       one) == 0);
        dlt_send_x(&c, &r, one, NULL, true);
        ASSERT(dlt_refused(&c, "SEND_NOTHING_AHEAD"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    zcl_dev_land_precheck_test_force(false);
    dlt_done(&r);
    return failures;
}

/* dev.land.send's offer manifest and dev.land.check_offer, on a fresh rig. */
static void dlt_check(struct dlt_call *c, const char *cwd, const char *bundle,
                      const char *offer, const char *repo)
{
    dlt_begin(c, "dev.land.check_offer");
    (void)json_push_kv_str(&c->input, "bundle", bundle);
    (void)json_push_kv_str(&c->input, "offer", offer);
    if (repo)
        (void)json_push_kv_str(&c->input, "repo", repo);
    dlt_cd(cwd);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static bool dlt_manifest(const char *path, const char *schema,
                         const char *commit, const char *base,
                         const char *sha, const char *lane)
{
    char body[600];
    (void)snprintf(body, sizeof(body),
                   "{\"schema\":\"%s\",\"commit\":\"%s\",\"base\":\"%s\","
                   "\"bundle_sha256\":\"%s\",\"lane\":\"%s\"}\n",
                   schema, commit, base, sha, lane);
    return dlt_write(path, body, 0644);
}

static void dlt_check_inline(struct dlt_call *c, const char *cwd,
                             const char *bundle, const char *body,
                             const char *leaf)
{
    struct json_value offer;
    json_init(&offer);
    (void)json_read(&offer, body, strlen(body));
    dlt_begin(c, leaf);
    (void)json_push_kv_str(&c->input, "bundle", bundle);
    (void)json_push_kv(&c->input, "offer", &offer);
    json_free(&offer);
    dlt_cd(cwd);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static int dlt_inline_offer_cases(const struct dlt_rig *r, const char *bundle,
                                  const char *tip, const char *sha)
{
    int failures = 0;
    struct dlt_call c;
    struct { const char *schema, *commit, *base, *sha, *lane, *code; } cases[] = {
        { "zcl.dev_land_offer.v1", tip, r->base_sha, sha, "mac", NULL },
        { "zcl.other.v1", tip, r->base_sha, sha, "mac", "OFFER_BAD_MANIFEST" },
        { "zcl.dev_land_offer.v1", "xyz", r->base_sha, sha, "mac", "OFFER_BAD_MANIFEST" },
        { "zcl.dev_land_offer.v1", tip, r->base_sha, sha, "../mac", "OFFER_BAD_MANIFEST" },
        { "zcl.dev_land_offer.v1", tip, r->base_sha,
          "0000000000000000000000000000000000000000000000000000000000000000",
          "mac", "OFFER_SHA_MISMATCH" },
        { "zcl.dev_land_offer.v1", r->base_sha, r->base_sha, sha, "mac", "OFFER_HEAD_MISMATCH" },
        { "zcl.dev_land_offer.v1", tip, tip, sha, "mac", "OFFER_BASE_MISMATCH" }
    };
    TEST("land.check_offer: structured manifests preserve all identity checks") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            char body[600];
            (void)snprintf(body, sizeof(body),
                "{\"schema\":\"%s\",\"commit\":\"%s\",\"base\":\"%s\","
                "\"bundle_sha256\":\"%s\",\"lane\":\"%s\"}",
                cases[i].schema, cases[i].commit, cases[i].base, cases[i].sha, cases[i].lane);
            dlt_check_inline(&c, r->queue, bundle, body, "dev.land.check_offer");
            bool accepted = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
            bool matches = cases[i].code ? dlt_refused(&c, cases[i].code) : accepted;
            if (accepted) matches = matches &&
                !strcmp(json_get_str(json_get(&c.reply.data, "commit")), tip) &&
                !strcmp(json_get_str(json_get(&c.reply.data, "base")), r->base_sha) &&
                !strcmp(json_get_str(json_get(&c.reply.data, "bundle_sha256")), sha);
            dlt_end(&c);
            ASSERT(matches);
        }
        char oversized[4600], padding[4096];
        memset(padding, 'x', sizeof(padding) - 1);
        padding[sizeof(padding) - 1] = 0;
        (void)snprintf(oversized, sizeof(oversized),
            "{\"schema\":\"zcl.dev_land_offer.v1\",\"commit\":\"%s\",\"base\":\"%s\","
            "\"bundle_sha256\":\"%s\",\"lane\":\"mac\",\"extra\":\"%s\"}",
            tip, r->base_sha, sha, padding);
        dlt_check_inline(&c, r->queue, bundle, oversized, "dev.land.check_offer");
        bool bounded = dlt_refused(&c, "OFFER_BAD_MANIFEST");
        dlt_end(&c);
        ASSERT(bounded);
        dlt_check_inline(&c, r->queue, bundle, "{}", "dev.land.check_offer");
        bool malformed = dlt_refused(&c, "OFFER_BAD_MANIFEST");
        dlt_end(&c);
        ASSERT(malformed);
        dlt_check_inline(&c, r->queue, bundle, "{}", "dev.land.attest_offer");
        bool file_only = dlt_refused(&c, "OFFER_BAD_ARGUMENT");
        dlt_end(&c);
        ASSERT(file_only);
        PASS();
    }
_test_next:
    return failures;
}

/* Copies src to dst with the last byte flipped. */
static bool dlt_flip(const char *src, const char *dst)
{
    static unsigned char blob[1 << 16];
    FILE *f = fopen(src, "rb");
    size_t n;
    bool ok;
    if (!f)
        return false;
    n = fread(blob, 1, sizeof(blob), f);
    ok = !ferror(f);
    ok = fclose(f) == 0 && ok && n > 0 && n < sizeof(blob);
    if (!ok)
        return false;
    blob[n - 1] ^= 0xff;
    f = fopen(dst, "wb");
    if (!f)
        return false;
    ok = fwrite(blob, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

static int dlt_stack_offer_case(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char bundle[900], offer[900], tip[64];
    if (!dlt_rig(&r, "stack-offer") ||
        !dlt_commit(r.sender, "a.txt", "a\n") ||
        !dlt_commit(r.sender, "b.txt", "b\n") ||
        DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") != 0) {
        printf("rig setup FAILED\n");
        return 1;
    }
    tip[strcspn(tip, "\n")] = '\0';
    (void)snprintf(bundle, sizeof(bundle), "%s/stack.bundle", r.base);
    (void)snprintf(offer, sizeof(offer), "%s/stack.bundle.offer.json", r.base);
    TEST("land.send: a stacked bundle offer names its actual prerequisite") {
        dlt_send_x(&c, &r, NULL, bundle, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "commit")), tip);
        dlt_end(&c);
        dlt_check(&c, r.queue, bundle, offer, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")), r.base_sha);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "commit")), tip);
        dlt_end(&c);
        PASS();
    }
_test_next:;
    dlt_done(&r);
    return failures;
}

static const char *const dlt_grant_state_keys[] = {
    "XDG_STATE_HOME",
#ifdef _WIN32
    "LOCALAPPDATA",
    "ZCL_STATE_ROOT",
#endif
};

static const char *const dlt_grant_env_keys[] = {
    "ZCL_CONTRIB_ACCEPT_APACHE_2_0", "ZCL_CONTRIB_NAME", "ZCL_CONTRIB_EMAIL",
};

struct dlt_grant_state {
    struct fixture_env saved[sizeof(dlt_grant_state_keys) / sizeof(dlt_grant_state_keys[0])];
    struct fixture_env grant_env[sizeof(dlt_grant_env_keys) / sizeof(dlt_grant_env_keys[0])];
    bool rig_started;
};

static bool dlt_grant_rig(struct dlt_rig *r, const char *tag, struct dlt_grant_state *state)
{
    for (size_t i = 0; i < sizeof(state->saved) / sizeof(state->saved[0]); ++i)
        if (!fixture_env_save(&state->saved[i], dlt_grant_state_keys[i]))
            return false;
    for (size_t i = 0; i < sizeof(state->grant_env) / sizeof(state->grant_env[0]); ++i)
        if (!fixture_env_save(&state->grant_env[i], dlt_grant_env_keys[i]) || unsetenv(dlt_grant_env_keys[i]) != 0)
            return false;
    state->rig_started = true;
    if (!dlt_rig(r, tag))
        return false;
    /* Windows resolves the known folder unless ZCL_STATE_ROOT overrides it. */
    for (size_t i = 0; i < sizeof(state->saved) / sizeof(state->saved[0]); ++i)
        if (setenv(dlt_grant_state_keys[i], r->state, 1) != 0)
            return false;
    return true;
}

static int dlt_grant_done(const struct dlt_rig *r, struct dlt_grant_state *state)
{
    int failures = 0;
    if (state->rig_started && r->cwd[0])
        dlt_done(r);
    for (size_t i = 0; i < sizeof(state->saved) / sizeof(state->saved[0]); ++i)
        if (!fixture_env_restore(&state->saved[i])) {
            printf("restoring %s FAILED\n", dlt_grant_state_keys[i]);
            ++failures;
        }
    for (size_t i = 0; i < sizeof(state->grant_env) / sizeof(state->grant_env[0]); ++i)
        if (!fixture_env_restore(&state->grant_env[i])) {
            printf("restoring %s FAILED\n", dlt_grant_env_keys[i]);
            ++failures;
        }
    return failures;
}

static int dlt_offer_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_grant_state state = {0};
    struct dlt_call c;
    char tip[64], b[900], o[900], bad[900], mo[900], bsha[ZSHA256_HEX_LEN];
    char text[1024];
    struct json_value doc;
    if (!dlt_grant_rig(&r, "offer", &state) || !dlt_commit(r.sender, "a.txt", "a\n") ||
        DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") != 0) {
        printf("rig setup FAILED\n");
        return 1 + dlt_grant_done(&r, &state);
    }
    tip[strcspn(tip, "\n")] = '\0';
    (void)snprintf(b, sizeof(b), "%s/o.bundle", r.base);
    (void)snprintf(o, sizeof(o), "%s/o.bundle.offer.json", r.base);
    (void)snprintf(bad, sizeof(bad), "%s/bad.bundle", r.base);
    (void)snprintf(mo, sizeof(mo), "%s/mo.offer.json", r.base);
    TEST("land.send --bundle_out: writes <bundle_out>.offer.json and reports "
         "it as data.offer") {
        dlt_send_x(&c, &r, tip, b, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "missing");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_hint")),
                      "Set ZCL_CONTRIB_ACCEPT_APACHE_2_0=1 or pass --accept_apache_2_0=true "
                      "(or run z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true) "
                      "to attach an Apache-2.0 + DCO grant");
        ASSERT(strcmp(json_get_str(json_get(&c.reply.data, "offer")), o) == 0);
        (void)snprintf(bsha, sizeof(bsha), "%s",
                       json_get_str(json_get(&c.reply.data, "bundle_sha256")));
        dlt_end(&c);
        ASSERT(dlt_slurp(o, text, sizeof(text)));
        json_init(&doc);
        ASSERT(json_read(&doc, text, strlen(text)));
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "schema")),
                      "zcl.dev_land_offer.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "commit")), tip);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "base")), r.base_sha);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "bundle_sha256")), bsha);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "lane")), "mac");
        json_free(&doc);
        PASS();
    }
    TEST("land.check_offer: a sent bundle and its manifest check ok") {
        dlt_check(&c, r.queue, b, o, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "missing");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "verdict")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "commit")), tip);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")),
                      r.base_sha);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "bundle_sha256")),
                      bsha);
        dlt_end(&c);
        dlt_check(&c, "/", b, o, r.queue);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        PASS();
    }

    failures += dlt_inline_offer_cases(&r, b, tip, bsha);
    TEST("land.check_offer: one flipped bundle byte refuses OFFER_SHA_MISMATCH") {
        ASSERT(dlt_flip(b, bad));
        dlt_check(&c, r.queue, bad, o, NULL);
        ASSERT(dlt_refused(&c, "OFFER_SHA_MISMATCH"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.check_offer: a manifest naming another commit refuses "
         "OFFER_HEAD_MISMATCH") {
        ASSERT(dlt_manifest(mo, "zcl.dev_land_offer.v1", r.base_sha,
                            r.base_sha, bsha, "mac"));
        dlt_check(&c, r.queue, b, mo, NULL);
        ASSERT(dlt_refused(&c, "OFFER_HEAD_MISMATCH"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.check_offer: a manifest naming another base refuses "
         "OFFER_BASE_MISMATCH") {
        ASSERT(dlt_manifest(mo, "zcl.dev_land_offer.v1", tip, tip, bsha,
                            "mac"));
        dlt_check(&c, r.queue, b, mo, NULL);
        ASSERT(dlt_refused(&c, "OFFER_BASE_MISMATCH"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.check_offer: a bad schema or malformed commit refuses "
         "OFFER_BAD_MANIFEST") {
        ASSERT(dlt_manifest(mo, "zcl.other.v1", tip, r.base_sha, bsha, "mac"));
        dlt_check(&c, r.queue, b, mo, NULL);
        ASSERT(dlt_refused(&c, "OFFER_BAD_MANIFEST"));
        dlt_end(&c);
        ASSERT(dlt_manifest(mo, "zcl.dev_land_offer.v1", "xyz", r.base_sha,
                            bsha, "mac"));
        dlt_check(&c, r.queue, b, mo, NULL);
        ASSERT(dlt_refused(&c, "OFFER_BAD_MANIFEST"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.send --bundle_out: the offer base is the commit's parent even "
         "when origin/main has moved past it") {
        char mb[900], mof[900];
        (void)snprintf(mb, sizeof(mb), "%s/m.bundle", r.base);
        (void)snprintf(mof, sizeof(mof), "%s/m.bundle.offer.json", r.base);
        ASSERT(dlt_commit(r.queue, "moved.txt", "moved\n"));
        ASSERT(DLT_GIT(NULL, 0, r.queue, "push", "--quiet", "origin",
                       "main") == 0);
        dlt_send_x(&c, &r, tip, mb, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        dlt_check(&c, r.queue, mb, mof, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")),
                      r.base_sha);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send --bundle_out: an existing .offer.json refuses "
         "SEND_OFFER_EXISTS and writes no bundle") {
        char nb[900], no[900];
        (void)snprintf(nb, sizeof(nb), "%s/n.bundle", r.base);
        (void)snprintf(no, sizeof(no), "%s/n.bundle.offer.json", r.base);
        ASSERT(dlt_write(no, "{}\n", 0644));
        dlt_send_x(&c, &r, tip, nb, false);
        ASSERT(dlt_refused(&c, "SEND_OFFER_EXISTS"));
        dlt_end(&c);
        ASSERT(access(nb, F_OK) != 0);
        PASS();
    }

_test_next:;
    return failures + dlt_grant_done(&r, &state);
}

static bool dlt_grant_under_state(const struct dlt_rig *r, const char *path)
{
    size_t n = strlen(r->state);
    return n > 0 && strncmp(path, r->state, n) == 0 && path[n] == '/';
}

static bool dlt_agree(const struct dlt_rig *r, char path[DLR_PATH], struct zcl_contrib_grant *grant)
{
    char root[DLR_PATH];
    if (!platform_state_root(root, sizeof(root)) ||
        !dlt_grant_under_state(r, root) ||
        !zcl_contrib_grant_default_path(path, DLR_PATH) ||
        !dlt_grant_under_state(r, path)) {
        printf("grant receipt path outside fixture state or unavailable FAILED\n");
        return false;
    }
    struct dlt_call c;
    dlt_begin(&c, "fleet.contrib.agree");
    bool ok = c.request.spec &&
              json_push_kv_str(&c.input, "name", "Pat Contributor") &&
              json_push_kv_str(&c.input, "email", "pat@example.test") &&
              json_push_kv_bool(&c.input, "accept_apache_2_0", true);
    if (ok) {
        c.request.spec->handler(&c.request, &c.reply);
        ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    }
    dlt_end(&c);
    return ok && !zcl_contrib_grant_read(path, grant, NULL, NULL);
}

static int dlt_grant_send_cases(const struct dlt_rig *r, const char *tip, const char *bundle,
                               const char *sidecar, const struct zcl_contrib_grant *grant)
{
    int failures = 0;
    struct dlt_call c;
    struct stat st;
    char collision[900], collision_sidecar[920], text[16];
    (void)snprintf(collision, sizeof(collision), "%s/collision.bundle", r->base);
    (void)snprintf(collision_sidecar, sizeof(collision_sidecar), "%s.grant.json", collision);
    TEST("land.send attaches a verified private Apache-2.0 grant without clobbering") {
        dlt_send_x(&c, r, tip, bundle, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "verified");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_file")), sidecar);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_sha256")), grant->grant_sha256);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "contributor_name")), grant->name);
        dlt_end(&c);
        ASSERT(stat(sidecar, &st) == 0 && (st.st_mode & 0777) == 0600);
        ASSERT(dlt_write(collision_sidecar, "retain me", 0600));
        dlt_send_x(&c, r, tip, collision, false);
        ASSERT(dlt_refused(&c, "SEND_GRANT_EXISTS"));
        dlt_end(&c);
        ASSERT(access(collision, F_OK) != 0);
        ASSERT(dlt_slurp(collision_sidecar, text, sizeof(text)));
        ASSERT_STR_EQ(text, "retain me");
        PASS();
    }
_test_next:;
    return failures;
}

static bool dlt_grant_check_at(const struct dlt_rig *r, const char *bundle,
                               const char *offer, bool verified)
{
    struct dlt_call c;
    dlt_begin(&c, "dev.land.check_offer");
    bool ok = zcl_dlr_check_offer_at(r->queue, bundle, offer, "dev.land.check_offer", &c.reply);
    bool matches = verified ?
        ok && strcmp(json_get_str(json_get(&c.reply.data, "license_grant")), "verified") == 0 :
        !ok && dlt_refused(&c, "OFFER_BAD_LICENSE_GRANT") &&
        strcmp(c.reply.error.message, "GRANT_BAD_SIGNATURE") == 0;
    dlt_end(&c);
    return matches;
}

static void dlt_send_auto_grant(struct dlt_call *c, const struct dlt_rig *r,
                                const char *bundle, bool explicit_flag)
{
    dlt_begin(c, "dev.land.send");
    (void)json_push_kv_str(&c->input, "lane", "mac");
    (void)json_push_kv_str(&c->input, "bundle_out", bundle);
    if (explicit_flag)
        (void)json_push_kv_bool(&c->input, "accept_apache_2_0", true);
    dlt_cd(r->sender);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static int dlt_auto_grant_case(bool explicit_flag)
{
    struct dlt_rig r;
    struct dlt_grant_state state = {0};
    struct dlt_call c = {0};
    struct zcl_contrib_grant grant;
    char bundle[900], retry[900], offer[920], sidecar[920], local[DLR_PATH];
    int failures = 0;
    TEST(explicit_flag ? "land.send auto-creates a grant with explicit acceptance and verifies offline" :
                         "land.send auto-creates a grant with environment acceptance and verifies offline") {
        ASSERT(dlt_grant_rig(&r, "auto-grant", &state));
        ASSERT(dlt_commit(r.sender, "grant.txt", "grant\n"));
        ASSERT(setenv("ZCL_CONTRIB_NAME", "Grant Fixture", 1) == 0);
        if (!explicit_flag)
            ASSERT(setenv("ZCL_CONTRIB_ACCEPT_APACHE_2_0", "1", 1) == 0);
        (void)snprintf(bundle, sizeof(bundle), "%s/auto.bundle", r.base);
        (void)snprintf(retry, sizeof(retry), "%s/reuse.bundle", r.base);
        (void)snprintf(offer, sizeof(offer), "%s.offer.json", bundle);
        (void)snprintf(sidecar, sizeof(sidecar), "%s.grant.json", bundle);
        dlt_send_auto_grant(&c, &r, bundle, explicit_flag);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "verified");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_file")), sidecar);
        ASSERT(json_get_bool(json_get(&c.reply.data, "license_grant_auto_created")));
        ASSERT(zcl_contrib_grant_default_path(local, sizeof(local)) && dlt_grant_under_state(&r, local));
        ASSERT(!zcl_contrib_grant_read(local, &grant, NULL, NULL));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_sha256")), grant.grant_sha256);
        ASSERT_STR_EQ(grant.name, "Grant Fixture");
        dlt_end(&c);

        ASSERT(unsetenv("ZCL_CONTRIB_ACCEPT_APACHE_2_0") == 0);
        dlt_send_auto_grant(&c, &r, retry, false);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "verified");
        ASSERT(!json_get_bool(json_get(&c.reply.data, "license_grant_auto_created")));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_sha256")), grant.grant_sha256);
        ASSERT(unlink(local) == 0);
        ASSERT(dlt_grant_check_at(&r, bundle, offer, true));
        PASS();
    }
_test_next:
    dlt_end(&c);
    return failures + dlt_grant_done(&r, &state);
}

static int dlt_grant_check_cases(const struct dlt_rig *r, const char *bundle, const char *offer,
                                const char *sidecar, const struct zcl_contrib_grant *grant)
{
    int failures = 0;
    struct dlt_call c;
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX + 1];
    TEST("land.check_offer verifies a grant offline and refuses a one-byte signature change") {
        dlt_check(&c, r->queue, bundle, offer, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant")), "verified");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license_grant_sha256")), grant->grant_sha256);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "contributor_name")), grant->name);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "contributor_email")), grant->email);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "contributor_pubkey")), grant->pubkey);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "license")), "Apache-2.0");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "dco_version")), "1.1");
        ASSERT(json_get_bool(json_get(&c.reply.data, "irrevocable")));
        dlt_end(&c);
        ASSERT(dlt_grant_check_at(r, bundle, offer, true));
        ASSERT(dlt_slurp(sidecar, raw, sizeof(raw)));
        char *sig = strstr(raw, "\"sig\"");
        ASSERT(sig && (sig = strchr(sig + sizeof("\"sig\"") - 1, '"')));
        ++sig;
        *sig = *sig == '0' ? '1' : '0';
        ASSERT(dlt_write(sidecar, raw, 0600));
        dlt_check(&c, r->queue, bundle, offer, NULL);
        ASSERT(dlt_refused(&c, "OFFER_BAD_LICENSE_GRANT"));
        ASSERT_STR_EQ(c.reply.error.message, "GRANT_BAD_SIGNATURE");
        dlt_end(&c);
        ASSERT(dlt_grant_check_at(r, bundle, offer, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dlt_corrupt_local_grant(const struct dlt_rig *r, const char *tip, const char *local)
{
    int failures = 0;
    struct dlt_call c;
    char bundle[900], offer[920], sidecar[920];
    (void)snprintf(bundle, sizeof(bundle), "%s/corrupt.bundle", r->base);
    (void)snprintf(offer, sizeof(offer), "%s.offer.json", bundle);
    (void)snprintf(sidecar, sizeof(sidecar), "%s.grant.json", bundle);
    TEST("land.send refuses a corrupt local grant before creating any outputs") {
        ASSERT(dlt_grant_under_state(r, local));
        ASSERT(dlt_write(local, "{", 0600));
        dlt_send_x(&c, r, tip, bundle, false);
        ASSERT(dlt_refused(&c, "SEND_BAD_LICENSE_GRANT"));
        ASSERT_STR_EQ(c.reply.error.message, "GRANT_BAD_JSON");
        dlt_end(&c);
        ASSERT(access(bundle, F_OK) != 0);
        ASSERT(access(offer, F_OK) != 0);
        ASSERT(access(sidecar, F_OK) != 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int dlt_grant_cases(void)
{
    struct dlt_rig r;
    struct dlt_grant_state state = {0};
    struct zcl_contrib_grant grant;
    char tip[64], bundle[900], offer[920], sidecar[920], local[DLR_PATH];
    if (!dlt_grant_rig(&r, "grant", &state)) {
        printf("grant rig setup FAILED\n");
        return 1 + dlt_grant_done(&r, &state);
    }
    int failures = 1;
    if (dlt_commit(r.sender, "grant.txt", "grant\n") &&
        DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") == 0 &&
        dlt_agree(&r, local, &grant)) {
        tip[strcspn(tip, "\n")] = '\0';
        (void)snprintf(bundle, sizeof(bundle), "%s/with-grant.bundle", r.base);
        (void)snprintf(offer, sizeof(offer), "%s.offer.json", bundle);
        (void)snprintf(sidecar, sizeof(sidecar), "%s.grant.json", bundle);
        failures = dlt_grant_send_cases(&r, tip, bundle, sidecar, &grant);
        if (!failures) {
            char original[ZCL_CONTRIB_GRANT_JSON_MAX + 1];
            char attached[ZCL_CONTRIB_GRANT_JSON_MAX + 1];
            if (dlt_slurp(local, original, sizeof(original)) &&
                dlt_slurp(sidecar, attached, sizeof(attached)) &&
                strcmp(original, attached) == 0 && unlink(local) == 0) {
                failures = dlt_grant_check_cases(&r, bundle, offer, sidecar, &grant);
                failures += dlt_corrupt_local_grant(&r, tip, local);
            } else {
                printf("grant sidecar copy or offline fixture setup FAILED\n");
                failures = 1;
            }
        }
    }
    return failures + dlt_grant_done(&r, &state);
}

/* A prerequisite whose header line is longer than the reader's 511-byte
 * chunk: the continuation chunk starts with '-' and must not count. */
static int dlt_prereq_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char subject[621], base[64], tip[64], caret[72], needle[64];
    char path[900], b[900], mo[900], bsha[ZSHA256_HEX_LEN], blob[4096];
    if (!dlt_rig(&r, "prereq")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    memset(subject, 'x', 620);
    subject[469] = '-';
    subject[620] = '\0';
    (void)snprintf(path, sizeof(path), "%s/long.txt", r.sender);
    ASSERT(dlt_write(path, "long\n", 0644) &&
           DLT_GIT(NULL, 0, r.sender, "add", "-A") == 0 &&
           DLT_GIT(NULL, 0, r.sender, "commit", "--quiet", "--no-verify",
                   "-m", subject) == 0);
    ASSERT(DLT_GIT(base, sizeof(base), r.sender, "rev-parse", "HEAD") == 0);
    base[strcspn(base, "\n")] = '\0';
    ASSERT(dlt_commit(r.sender, "tip.txt", "tip\n"));
    ASSERT(DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") == 0);
    tip[strcspn(tip, "\n")] = '\0';
    (void)snprintf(caret, sizeof(caret), "^%s", base);
    (void)snprintf(b, sizeof(b), "%s/prereq.bundle", r.base);
    (void)snprintf(mo, sizeof(mo), "%s/prereq.bundle.offer.json", r.base);
    ASSERT(DLT_GIT(NULL, 0, r.sender, "bundle", "create", "--quiet", b,
                   "HEAD", caret) == 0);
    /* The fixture: the prerequisite line is over 600 bytes and the byte
     * after the first 511 is the '-' that used to pass for a header. */
    (void)snprintf(needle, sizeof(needle), "-%s", base);
    ASSERT(dlt_slurp(b, blob, sizeof(blob)));
    ASSERT(strstr(blob, needle) != NULL && strstr(blob, needle)[511] == '-');
    ASSERT(dlt_sha_file(b, bsha));
    TEST("land.check_offer: a prerequisite over 600 bytes with '-' after "
         "the 511-byte read counts as one prerequisite") {
        ASSERT(dlt_manifest(mo, "zcl.dev_land_offer.v1", tip, base, bsha,
                            "mac"));
        dlt_check(&c, r.sender, b, mo, r.sender);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "verdict")), "ok");
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&r);
    return failures;
}

static int dlt_receipt_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char tip[64], b[900], o[900], rc[900], t1[900], t2[900], t3[900];
    char bad[900], mo[900], rc2[900], st2[900], bsha[ZSHA256_HEX_LEN];
    if (!dlt_rig(&r, "receipt") || !dlt_commit(r.sender, "a.txt", "a\n") ||
        DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") != 0) {
        printf("rig setup FAILED\n");
        return 1;
    }
    tip[strcspn(tip, "\n")] = '\0';
    (void)snprintf(b, sizeof(b), "%s/r.bundle", r.base);
    (void)snprintf(o, sizeof(o), "%s/r.bundle.offer.json", r.base);
    (void)snprintf(rc, sizeof(rc), "%s/r.receipt.json", r.base);
    (void)snprintf(t1, sizeof(t1), "%s/t1.receipt.json", r.base);
    (void)snprintf(t2, sizeof(t2), "%s/t2.receipt.json", r.base);
    (void)snprintf(t3, sizeof(t3), "%s/t3.receipt.json", r.base);
    (void)snprintf(bad, sizeof(bad), "%s/bad.bundle", r.base);
    (void)snprintf(mo, sizeof(mo), "%s/mo.offer.json", r.base);
    (void)snprintf(rc2, sizeof(rc2), "%s/other.receipt.json", r.base);
    (void)snprintf(st2, sizeof(st2), "%s/state2", r.base);
    dlt_send_x(&c, &r, tip, b, false);
    (void)snprintf(bsha, sizeof(bsha), "%s",
                   json_get_str(json_get(&c.reply.data, "bundle_sha256")));
    ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
    dlt_end(&c);
    TEST("land.attest_offer then verify_offer_receipt: a checked bundle gets "
         "a receipt that verifies ok, with and without --offer") {
        char text[1024];
        dlt_attest(&c, r.queue, b, o, rc);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "receipt")), rc);
        dlt_end(&c);
        ASSERT(dlt_slurp(rc, text, sizeof(text)));
        ASSERT(strstr(text, "zcl.dev_land_offer_receipt.v1") != NULL);
        ASSERT(strstr(text, "bundle_sha256,bundle_verify,head,base") != NULL);
        dlt_vfy(&c, rc, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "verdict")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "commit")), tip);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")),
                      r.base_sha);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "checks")),
                      "bundle_sha256,bundle_verify,head,base");
        ASSERT(strlen(json_get_str(json_get(&c.reply.data, "signer"))) == 64);
        dlt_end(&c);
        dlt_vfy(&c, rc, o);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        PASS();
    }
    TEST("land.attest_offer: an existing receipt_out refuses "
         "OFFER_RECEIPT_EXISTS") {
        dlt_attest(&c, r.queue, b, o, rc);
        ASSERT(dlt_refused(&c, "OFFER_RECEIPT_EXISTS"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.attest_offer: a tampered bundle refuses OFFER_SHA_MISMATCH "
         "and writes no receipt") {
        ASSERT(dlt_flip(b, bad));
        dlt_attest(&c, r.queue, bad, o, t3);
        ASSERT(dlt_refused(&c, "OFFER_SHA_MISMATCH"));
        dlt_end(&c);
        ASSERT(access(t3, F_OK) != 0);
        PASS();
    }
    TEST("land.verify_offer_receipt: one flipped signature digit refuses "
         "RECEIPT_SIGNATURE_INVALID") {
        ASSERT(dlt_tweak(rc, t1, "signature"));
        dlt_vfy(&c, t1, NULL);
        ASSERT(dlt_refused(&c, "RECEIPT_SIGNATURE_INVALID"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.verify_offer_receipt: a changed commit field refuses "
         "RECEIPT_SIGNATURE_INVALID") {
        ASSERT(dlt_tweak(rc, t2, "commit"));
        dlt_vfy(&c, t2, NULL);
        ASSERT(dlt_refused(&c, "RECEIPT_SIGNATURE_INVALID"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.verify_offer_receipt: a receipt that is not v1 refuses "
         "OFFER_RECEIPT_BAD") {
        ASSERT(dlt_write(t3, "{\"schema\":\"zcl.other.v1\"}\n", 0644));
        dlt_vfy(&c, t3, NULL);
        ASSERT(dlt_refused(&c, "OFFER_RECEIPT_BAD"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.verify_offer_receipt: another offer refuses "
         "RECEIPT_OFFER_MISMATCH") {
        ASSERT(dlt_manifest(mo, "zcl.dev_land_offer.v1", r.base_sha, r.base_sha,
                            bsha, "mac"));
        dlt_vfy(&c, rc, mo);
        ASSERT(dlt_refused(&c, "RECEIPT_OFFER_MISMATCH"));
        dlt_end(&c);
        PASS();
    }
    TEST("land.verify_offer_receipt: a receipt signed by a key outside the "
         "allowlist refuses RECEIPT_SIGNER_UNKNOWN") {
        ASSERT(mkdir(st2, 0700) == 0);
        (void)setenv("XDG_STATE_HOME", st2, 1);
        dlt_attest(&c, r.queue, b, o, rc2);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        (void)setenv("XDG_STATE_HOME", r.state, 1);
        dlt_vfy(&c, rc2, NULL);
        ASSERT(dlt_refused(&c, "RECEIPT_SIGNER_UNKNOWN"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&r);
    return failures;
}

/* dev.land.reverify_offer: a fixture repo whose commit splits one function
 * (tools/x.c) and deletes its baseline row, and a fake `dev cx check`
 * program (ZCL_LAND_REVERIFY_CX) that logs what it saw and answers pass or,
 * while cx.fail exists, fail. */
#define DLT_RV_BASELINE "tools/lint/cyclomatic_complexity_baseline.txt"
#define DLT_RV_CX                                                            \
    "#!/bin/sh\n"                                                            \
    "d=$(dirname \"$0\")\n"                                                  \
    "wt=${4#--worktree=}\n"                                                  \
    "ch=$(git -C \"$wt\" diff --cached --name-only | tr '\\n' ',')\n"        \
    "if [ -x \"$wt/build/bin/z23-lint\" ]; then l=yes; else l=no; fi\n"      \
    "echo \"$1 $2 $3 $5 $6 lint=$l changed=$ch cwd=$(pwd)\" > \"$d/cx.log\"\n" \
    "if [ -f \"$d/cx.fail\" ]; then\n"                                       \
    "  echo '{\"ok\":false,\"error\":{\"code\":\"CX_STILL_OVER\","            \
    "\"evidence\":\"big is still over 15\"}}'; exit 1\n"                     \
    "fi\n"                                                                   \
    "echo '{\"ok\":true,\"data\":{\"verdict\":\"pass\"}}'\n"

static void dlt_rv(struct dlt_call *c, const struct dlt_rig *r,
                   const char *bundle, const char *offer, const char *receipt)
{
    dlt_begin(c, "dev.land.reverify_offer");
    (void)json_push_kv_str(&c->input, "bundle", bundle);
    (void)json_push_kv_str(&c->input, "offer", offer);
    (void)json_push_kv_str(&c->input, "repo", r->queue);
    if (receipt)
        (void)json_push_kv_str(&c->input, "receipt_out", receipt);
    dlt_cd(r->queue);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

/* No scratch worktree, no refs/z23-reverify ref and an empty temp dir. */
static bool dlt_rv_clean(const struct dlt_rig *r, const char *tmp)
{
    char out[2048];
    struct dirent *e;
    DIR *d;
    int left = 0;
    if (DLT_GIT(out, sizeof(out), r->queue, "worktree", "list") != 0 ||
        (strchr(out, '\n') && strchr(out, '\n')[1]))
        return false;
    if (DLT_GIT(out, sizeof(out), r->queue, "for-each-ref",
                "refs/z23-reverify") != 0 ||
        out[0])
        return false;
    d = opendir(tmp);
    if (!d)
        return false;
    while ((e = readdir(d)) != NULL)
        left += strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
    (void)closedir(d);
    return left == 0;
}

/* Commits `body` as `file` on top of the fixture base (a branch of its own),
 * after writing the baseline text, and sends it as bundle+offer. */
static bool dlt_rv_offer(const struct dlt_rig *r, const char *branch,
                         const char *base, const char *const files[2],
                         const char *baseline, const char *bundle)
{
    struct dlt_call c;
    char p[1400], sha[64];
    bool ok;
    (void)snprintf(p, sizeof(p), "%s/" DLT_RV_BASELINE, r->sender);
    ok = DLT_GIT(NULL, 0, r->sender, "checkout", "--quiet", "-b", branch,
                 base) == 0 &&
         dlt_write(p, baseline, 0644);
    (void)snprintf(p, sizeof(p), "%s/%s", r->sender, files[1]);
    ok = ok && (!files[1][0] || dlt_write(p, "int z_changed(void){return 9;}\n",
                                          0644));
    ok = ok && dlt_commit(r->sender, files[0],
                          "int big(void){return 1;}\nint big_a(void){return "
                          "3;}\nint other(void){return 2;}\n") &&
         DLT_GIT(sha, sizeof(sha), r->sender, "rev-parse", "HEAD") == 0;
    if (!ok)
        return false;
    sha[strcspn(sha, "\n")] = '\0';
    dlt_send_x(&c, r, sha, bundle, false);
    ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    dlt_end(&c);
    return ok;
}

static bool dlt_rv_fixture(const struct dlt_rig *r, const char *base_x,
                           const char *baseline)
{
    char p[1400];
    const char *queue_files[][2] = {{"tools/y.c", "int zed(void){return 7;}\n"},
                                    {DLT_RV_BASELINE, baseline}};
    (void)snprintf(p, sizeof(p), "%s/tools/lint", r->queue);
    (void)mkdir(p, 0755);
    for (size_t i = 0; i < 2; i++) {
        (void)snprintf(p, sizeof(p), "%s/%s", r->queue, queue_files[i][0]);
        if (!dlt_write(p, queue_files[i][1], 0644))
            return false;
    }
    if (!dlt_commit(r->queue, "tools/x.c", base_x) ||
        DLT_GIT(NULL, 0, r->queue, "push", "--quiet", "origin", "main") != 0 ||
        DLT_GIT(NULL, 0, r->sender, "pull", "--quiet", "origin", "main") != 0)
        return false;
    /* built after the commit, so the lint copy is not part of the base */
    (void)snprintf(p, sizeof(p), "%s/build", r->queue);
    (void)mkdir(p, 0755);
    (void)snprintf(p, sizeof(p), "%s/build/bin", r->queue);
    (void)mkdir(p, 0755);
    (void)snprintf(p, sizeof(p), "%s/build/bin/z23-lint", r->queue);
    return dlt_write(p, "#!/bin/sh\nexit 0\n", 0755);
}

/* --check=verify: a C23 fake of the child launch, installed through
 * zcl_dlr_verify_seam_set() (no shell runner, no build macro). It records the
 * argv and what the scratch worktree holds (commits ahead of the base, files
 * changed, clean tree), then writes agent-verify's verdict file the way the
 * Makefile does, as g_rvf.mode says. The real timeout path is exercised by
 * delegating to the real spawn with a `sleep`. */
enum dlt_rvf_mode { RVF_PASS, RVF_FAIL, RVF_TIMEOUT, RVF_EMPTY, RVF_BASE,
                    RVF_LINTFAIL, RVF_LINTSILENT, RVF_PREPFAIL,
                    RVF_NOVERDICT };
static struct {
    enum dlt_rvf_mode mode;
    int calls;
    char base[64];
    char seen[1500];
    char log[4096]; /* every launch's argv, one line each */
    int first_ms;   /* the first launch's timeout */
} g_rvf;

static void dlt_rvf_verdict(const char *cwd, const char *groups,
                            const char *base, bool fail)
{
    char p[1200];
    FILE *f;
    (void)snprintf(p, sizeof(p), "%s/build", cwd);
    (void)mkdir(p, 0755);
    (void)snprintf(p, sizeof(p), "%s/build/scratch", cwd);
    (void)mkdir(p, 0755);
    (void)snprintf(p, sizeof(p), "%s/build/scratch/agent-verify.rc", cwd);
    f = fopen(p, "w");
    if (!f)
        return;
    (void)fprintf(f, "agent-verify: selection targeted groups=%s reason=plan "
                     "detail=none base=%s\n",
                  groups, base);
    for (int i = 0; fail && i < 400; i++)
        (void)fprintf(f, "agent-verify: filler-step-%03d rc=0\n", i);
    if (fail)
        (void)fputs("agent-verify: t-fast-exact rc=1\nSUITE VERDICT: FAIL 1 of "
                    "9\nagent-verify: FAILED (t-fast-exact)\n",
                    f);
    else
        (void)fputs("agent-verify: t-fast-exact rc=0\nagent-verify: OK\n", f);
    (void)fclose(f);
}

static bool dlt_rvf_has(const char *const argv[], const char *word)
{
    for (size_t i = 0; argv[i]; i++)
        if (strcmp(argv[i], word) == 0)
            return true;
    return false;
}

/* --check=gate's lint-preparation and lint launches (agent-verify keeps the
 * path below): true with `*rc` and the capture set when argv is one of them. */
static bool dlt_rvf_gate_step(const char *const argv[], char *buf, size_t cap,
                              int *rc)
{
    static const char *const prep[] = {"docs-capability-inventory", "dev-bin",
                                       "install-hooks", "lint-ready"};
    *rc = 0;
    (void)snprintf(buf, cap, "step ok\n");
    for (size_t i = 0; i < sizeof(prep) / sizeof(prep[0]); i++)
        if (dlt_rvf_has(argv, prep[i])) {
            *rc = g_rvf.mode == RVF_PREPFAIL && i == 1 ? 4 : 0;
            return true;
        }
    if (!dlt_rvf_has(argv, "lint"))
        return false;
    if (g_rvf.mode == RVF_LINTFAIL) {
        (void)snprintf(buf, cap, "check-a ok\nFAIL check-no-real-clock-test-"
                                 "deadline: sleep loop in t.c\nmore noise\n");
        *rc = 2;
    } else if (g_rvf.mode != RVF_LINTSILENT) {
        (void)snprintf(buf, cap, "check-a ok\nLINT: all checks passed\n");
    } else {
        (void)snprintf(buf, cap, "check-a ok\nexit-0 but no closing line\n");
    }
    return true;
}

static int dlt_rvf_spawn(const char *const argv[], const char *cwd, char *buf,
                         size_t cap, int timeout_ms, bool *timed_out)
{
    char names[512] = "", count[32] = "", dirty[256] = "", range[200];
    int rc;
    size_t used = 0;
    g_rvf.calls++;
    g_rvf.seen[0] = '\0';
    for (size_t i = 0; argv[i] && used < sizeof(g_rvf.seen) - 80; i++)
        used += (size_t)snprintf(g_rvf.seen + used, sizeof(g_rvf.seen) - used,
                                 "%s ", argv[i]);
    if (g_rvf.calls == 1)
        g_rvf.first_ms = timeout_ms;
    (void)snprintf(g_rvf.log + strlen(g_rvf.log),
                   sizeof(g_rvf.log) - strlen(g_rvf.log), "%s\n", g_rvf.seen);
    if (dlt_rvf_gate_step(argv, buf, cap, &rc)) {
        *timed_out = false;
        return rc;
    }
    (void)snprintf(range, sizeof(range), "%s..HEAD", g_rvf.base);
    (void)DLT_GIT(names, sizeof(names), cwd, "diff", "--name-only",
                  g_rvf.base, "HEAD");
    (void)DLT_GIT(count, sizeof(count), cwd, "rev-list", "--count", range);
    (void)DLT_GIT(dirty, sizeof(dirty), cwd, "status", "--porcelain");
    for (char *c = names; *c; c++)
        if (*c == '\n')
            *c = ',';
    count[strcspn(count, "\n")] = '\0';
    (void)snprintf(g_rvf.seen + used, sizeof(g_rvf.seen) - used,
                   "n=%s changed=%s dirty=%d", count, names,
                   dirty[0] ? 1 : 0);
    if (g_rvf.mode == RVF_TIMEOUT) {
        const char *sl[] = {"sleep", "60", NULL};
        return zcl_spawn_capture_merged_in_dir_observed(sl, cwd, buf, cap,
                                                        timeout_ms, timed_out);
    }
    *timed_out = false;
    /* the head of the capture is noise: only the verdict file has the end */
    (void)snprintf(buf, cap, "CAPTURE-HEAD-NOISE\n");
    switch (g_rvf.mode) {
    case RVF_FAIL:
        dlt_rvf_verdict(cwd, "2", g_rvf.base, true);
        return 3;
    case RVF_EMPTY:
        dlt_rvf_verdict(cwd, "0", g_rvf.base, false);
        return 0;
    case RVF_BASE:
        dlt_rvf_verdict(cwd, "2", "0000000000000000000000000000000000000000",
                        false);
        return 0;
    case RVF_NOVERDICT:
        return 0; /* exit 0 and no verdict file: not a pass */
    default:
        dlt_rvf_verdict(cwd, "2", g_rvf.base, false);
        return 0;
    }
}

/* zcl_dlr_verify_run on a scratch worktree of the sender detached at `base`,
 * given an offered commit that is not one plain commit: shape 0 two commits,
 * 1 a merge commit alone beyond base, 2 an empty commit (it cannot be
 * cherry-picked). True when it refused with `code` and never launched the
 * child. */
static bool dlt_rv_direct_commit(const char *wt, const char *base, int shape,
                                 char *sha, size_t cap)
{
    char tree[64], parent[64], prev[80];
    bool ok = true;
    (void)snprintf(prev, sizeof(prev), "%s~1", base);
    if (shape == 0)
        return dlt_commit(wt, "d1.txt", "1\n") &&
               dlt_commit(wt, "d2.txt", "2\n") &&
               DLT_GIT(sha, cap, wt, "rev-parse", "HEAD") == 0;
    if (shape == 2)
        return DLT_GIT(NULL, 0, wt, "commit", "--quiet", "--no-verify",
                       "--allow-empty", "-m", "empty") == 0 &&
               DLT_GIT(sha, cap, wt, "rev-parse", "HEAD") == 0;
    ok = DLT_GIT(tree, sizeof(tree), wt, "rev-parse", "HEAD^{tree}") == 0 &&
         DLT_GIT(parent, sizeof(parent), wt, "rev-parse", prev) == 0;
    tree[strcspn(tree, "\n")] = '\0';
    parent[strcspn(parent, "\n")] = '\0';
    return ok && DLT_GIT(sha, cap, wt, "commit-tree", tree, "-p", base, "-p",
                         parent, "-m", "merge") == 0;
}

static bool dlt_rv_direct(const struct dlt_rig *r, const char *base, int shape,
                          const char *code)
{
    char wt[900], sha[64] = "";
    struct dlt_call c;
    bool ok;
    (void)snprintf(wt, sizeof(wt), "%s/dwt%d", r->base, shape);
    ok = DLT_GIT(NULL, 0, r->sender, "worktree", "add", "--quiet", "--detach",
                 wt, base) == 0 &&
         dlt_rv_direct_commit(wt, base, shape, sha, sizeof(sha)) &&
         DLT_GIT(NULL, 0, wt, "reset", "--quiet", "--hard", base) == 0;
    sha[strcspn(sha, "\n")] = '\0';
    g_rvf.calls = 0;
    dlt_begin(&c, "dev.land.reverify_offer");
    ok = ok && !zcl_dlr_verify_run(wt, sha, 5, ZCL_DLR_CHECK_VERIFY,
                                   "dev.land.reverify_offer",
                                   &c.reply) &&
         dlt_refused(&c, code) && g_rvf.calls == 0;
    dlt_end(&c);
    (void)DLT_GIT(NULL, 0, r->sender, "worktree", "remove", "--force", wt);
    return ok;
}

static void dlt_rv_mode(struct dlt_call *c, const struct dlt_rig *r,
                        const char *bundle, const char *offer,
                        const char *receipt, const char *check,
                        int timeout_s)
{
    dlt_begin(c, "dev.land.reverify_offer");
    (void)json_push_kv_str(&c->input, "bundle", bundle);
    (void)json_push_kv_str(&c->input, "offer", offer);
    (void)json_push_kv_str(&c->input, "repo", r->queue);
    if (check)
        (void)json_push_kv_str(&c->input, "check", check);
    if (receipt)
        (void)json_push_kv_str(&c->input, "receipt_out", receipt);
    if (timeout_s)
        (void)json_push_kv_int(&c->input, "timeout_s", timeout_s);
    dlt_cd(r->queue);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}


/* One refused verify run: the code, that no receipt was written and that no
 * scratch worktree, ref or temp file is left. `calls` is how many times the
 * child launch ran (0 when the refusal comes before it). */
static bool dlt_rv_refused(struct dlt_call *c, const struct dlt_rig *r,
                           const char *tmp, const char *code, const char *rc,
                           int calls)
{
    bool ok = dlt_refused(c, code) && g_rvf.calls == calls &&
              access(rc, F_OK) != 0 && dlt_rv_clean(r, tmp);
    return ok;
}

/* b2/o2 is a commit touching two .c files: not a split, so --check=cx refuses
 * it and only the general mode takes it. */
static int dlt_rv_verify_cases(const struct dlt_rig *r, const char *tmp,
                               const char *base, const char *b2, const char *o2)
{
    int failures = 0;
    struct dlt_call c;
    char rail[900], absent[900], rc[900], rc2[900];
    char text[2048];
    const struct zcl_dlr_verify_seam seam = {rail, dlt_rvf_spawn};
    const struct zcl_dlr_verify_seam norail = {absent, dlt_rvf_spawn};
    (void)snprintf(rail, sizeof(rail), "%s/rail-stub", r->base);
    (void)snprintf(absent, sizeof(absent), "%s/no-such-rail", r->base);
    (void)snprintf(rc, sizeof(rc), "%s/rvv.receipt.json", r->base);
    (void)snprintf(rc2, sizeof(rc2), "%s/rvv2.receipt.json", r->base);
    (void)snprintf(g_rvf.base, sizeof(g_rvf.base), "%s", base);
    if (!dlt_write(rail, "stub\n", 0755)) {
        printf("verify rail stub setup FAILED\n");
        return 1;
    }
    zcl_dlr_verify_seam_set(&seam);
    /* --check=gate: the lint preparation, full lint with the cold per-TU
     * cache, then agent-verify, every launch through the rail with the
     * host's derived -jN. */
    char gjobs[16] = "-j1", pre[900], prefix[1600], lint[400], av[400];
    char want[sizeof(prefix) + sizeof(lint) + sizeof(av)];
    (void)platform_build_jobs_arg(gjobs);
    (void)snprintf(pre, sizeof(pre), "%s --wait --project z23 make %s", rail,
                   gjobs);
    (void)snprintf(prefix, sizeof(prefix),
                   "%s docs-capability-inventory \n%s dev-bin \n"
                   "%s install-hooks \n%s lint-ready \n",
                   pre, pre, pre, pre);
    (void)snprintf(lint, sizeof(lint),
                   "%s --wait --project z23 env ZCL_LINT_TU_CACHE=0 make %s "
                   "lint \n",
                   rail, gjobs);
    (void)snprintf(av, sizeof(av), "%s agent-verify ONLY=@changed AGENT_VERIFY_BASE=%s "
                   "PROOF_COMPILE_BASE=%s \n", pre, base, base);

    TEST("land.reverify_offer --check=verify: a non-split commit through the "
         "rail passes, signs a receipt, and ran as a real clean commit") {
        g_rvf.mode = RVF_PASS;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc, "verify", 0);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "check")), "verify");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "receipt")), rc);
        dlt_end(&c);
        ASSERT(g_rvf.calls == 1);
        ASSERT(dlt_slurp(rc, text, sizeof(text)));
        ASSERT(strstr(text, "bundle_sha256,bundle_verify,head,base,"
                            "agent_verify\"") != NULL);
        /* The child gets the host's parallel job count, as the land
         * qualify build does: serial, a re-verify took 38+ minutes. */
        char jobs[16] = "-j1";
        (void)platform_build_jobs_arg(jobs);
        (void)snprintf(want, sizeof(want),
                       "%s --wait --project z23 make %s agent-verify "
                       "ONLY=@changed AGENT_VERIFY_BASE=%s PROOF_COMPILE_BASE=%s "
                       "n=1 changed=" DLT_RV_BASELINE
                       ",tools/x.c,tools/y.c, dirty=0",
                       rail, jobs, base, base);
        ASSERT_STR_EQ(g_rvf.seen, want);
        dlt_vfy(&c, rc, o2);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "checks")),
                      "bundle_sha256,bundle_verify,head,base,agent_verify");
        dlt_end(&c);
        ASSERT(dlt_rv_clean(r, tmp));
        PASS();
    }
    TEST("land.reverify_offer --check=verify: not one plain commit refuses "
         "typed before the child: two commits REVERIFY_NOT_SINGLE, a merge "
         "REVERIFY_MERGE, an empty commit REVERIFY_APPLY") {
        ASSERT(dlt_rv_direct(r, base, 0, "REVERIFY_NOT_SINGLE"));
        ASSERT(dlt_rv_direct(r, base, 1, "REVERIFY_MERGE"));
        ASSERT(dlt_rv_direct(r, base, 2, "REVERIFY_APPLY"));
        PASS();
    }
    TEST("land.reverify_offer --check=verify: no admission rail refuses "
         "REVERIFY_NO_RAIL, runs nothing and leaves nothing") {
        zcl_dlr_verify_seam_set(&norail);
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 0);
        zcl_dlr_verify_seam_set(&seam);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_NO_RAIL", rc2, 0));
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=verify: a run that selected zero "
         "groups refuses REVERIFY_EMPTY_SELECTION, never a pass") {
        g_rvf.mode = RVF_EMPTY;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_EMPTY_SELECTION", rc2, 1));
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=verify: a selection against another "
         "base than the offered one refuses REVERIFY_SELECTION_BASE") {
        g_rvf.mode = RVF_BASE;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_SELECTION_BASE", rc2, 1));
        ASSERT(strstr(c.reply.error.evidence, "0000000000") != NULL);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=verify: exit 0 with no verdict file is "
         "not a pass: REVERIFY_VERIFY_FAILED") {
        g_rvf.mode = RVF_NOVERDICT;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_VERIFY_FAILED", rc2, 1));
        ASSERT(strstr(c.reply.error.evidence, "exit=0") != NULL);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=verify: a failing long run refuses "
         "REVERIFY_VERIFY_FAILED with the exit and the END of the run") {
        g_rvf.mode = RVF_FAIL;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_VERIFY_FAILED", rc2, 1));
        ASSERT(strstr(c.reply.error.evidence, "exit=3") != NULL);
        ASSERT(strstr(c.reply.error.evidence, "SUITE VERDICT: FAIL 1 of 9") !=
               NULL);
        ASSERT(strstr(c.reply.error.evidence,
                      "agent-verify: FAILED (t-fast-exact)") != NULL);
        ASSERT(strstr(c.reply.error.evidence, "CAPTURE-HEAD-NOISE") == NULL);
        ASSERT(strstr(c.reply.error.evidence, "filler-step-000") == NULL);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=verify: a child past timeout_s is "
         "killed and refuses REVERIFY_VERIFY_TIMEOUT, leaving nothing") {
        g_rvf.mode = RVF_TIMEOUT;
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", 1);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_VERIFY_TIMEOUT", rc2, 1));
        ASSERT(strstr(c.reply.error.evidence, "timeout_s=1") != NULL);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=gate: a pass runs exactly the prepare "
         "steps, then cold full lint, then agent-verify, all with the derived "
         "-jN, and signs the lint+agent_verify checks") {
        g_rvf.mode = RVF_PASS;
        g_rvf.calls = 0;
        g_rvf.log[0] = '\0';
        (void)unlink(rc); /* the verify case above signed one here */
        dlt_rv_mode(&c, r, b2, o2, rc, "gate", 0);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "check")), "gate");
        dlt_end(&c);
        ASSERT(g_rvf.calls == 6);
        ASSERT(g_rvf.first_ms == 7200 * 1000); /* the gate's own default */
        int want_n = snprintf(want, sizeof(want), "%s%s%s", prefix, lint, av);
        ASSERT(want_n > 0 && (size_t)want_n < sizeof(want));
        ASSERT_STR_EQ(g_rvf.log, want);
        ASSERT(dlt_slurp(rc, text, sizeof(text)));
        ASSERT(strstr(text, "bundle_sha256,bundle_verify,head,base,lint,"
                            "agent_verify\"") != NULL);
        dlt_vfy(&c, rc, o2);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "checks")),
                      "bundle_sha256,bundle_verify,head,base,lint,"
                      "agent_verify");
        dlt_end(&c);
        ASSERT(dlt_rv_clean(r, tmp));
        (void)unlink(rc);
        PASS();
    }
    TEST("land.reverify_offer --check=verify keeps its own default bound and "
         "argv: no prepare, no lint, 3600 s") {
        g_rvf.mode = RVF_PASS;
        g_rvf.calls = 0;
        g_rvf.log[0] = '\0';
        dlt_rv_mode(&c, r, b2, o2, NULL, "verify", 0);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        dlt_end(&c);
        ASSERT(g_rvf.calls == 1);
        ASSERT(g_rvf.first_ms == 3600 * 1000);
        ASSERT_STR_EQ(g_rvf.log, av);
        PASS();
    }
    TEST("land.reverify_offer --check=gate: a lint failure refuses "
         "REVERIFY_LINT_FAILED with the first FAIL line, and agent-verify "
         "never runs") {
        g_rvf.mode = RVF_LINTFAIL;
        g_rvf.calls = 0;
        g_rvf.log[0] = '\0';
        dlt_rv_mode(&c, r, b2, o2, rc2, "gate", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_LINT_FAILED", rc2, 5));
        ASSERT(strstr(c.reply.error.evidence, "exit=2") != NULL);
        ASSERT(strstr(c.reply.error.evidence,
                      "FAIL check-no-real-clock-test-deadline") != NULL);
        (void)snprintf(want, sizeof(want), "%s%s", prefix, lint);
        ASSERT_STR_EQ(g_rvf.log, want);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=gate: lint exiting 0 without its "
         "closing line is not a pass: REVERIFY_LINT_FAILED") {
        g_rvf.mode = RVF_LINTSILENT;
        g_rvf.calls = 0;
        g_rvf.log[0] = '\0';
        dlt_rv_mode(&c, r, b2, o2, rc2, "gate", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_LINT_FAILED", rc2, 5));
        ASSERT(strstr(c.reply.error.evidence, "no closing line") != NULL);
        (void)snprintf(want, sizeof(want), "%s%s", prefix, lint);
        ASSERT_STR_EQ(g_rvf.log, want);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=gate: a failing prepare step refuses "
         "REVERIFY_PREPARE_FAILED naming it; no later step runs") {
        g_rvf.mode = RVF_PREPFAIL;
        g_rvf.calls = 0;
        g_rvf.log[0] = '\0';
        dlt_rv_mode(&c, r, b2, o2, rc2, "gate", 0);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_PREPARE_FAILED", rc2, 2));
        ASSERT(strstr(c.reply.error.evidence, "step=dev-bin exit=4") != NULL);
        (void)snprintf(want, sizeof(want),
                       "%s docs-capability-inventory \n%s dev-bin \n",
                       pre, pre);
        ASSERT_STR_EQ(g_rvf.log, want);
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer --check=gate: no admission rail refuses "
         "REVERIFY_NO_RAIL before any step") {
        zcl_dlr_verify_seam_set(&norail);
        g_rvf.calls = 0;
        dlt_rv_mode(&c, r, b2, o2, rc2, "gate", 0);
        zcl_dlr_verify_seam_set(&seam);
        ASSERT(dlt_rv_refused(&c, r, tmp, "REVERIFY_NO_RAIL", rc2, 0));
        dlt_end(&c);
        PASS();
    }
    TEST("land.reverify_offer: --check=cx is unchanged and still refuses a "
         "non-split commit; an unknown check or bad timeout_s is refused") {
        dlt_rv_mode(&c, r, b2, o2, rc2, "cx", 0);
        ASSERT(dlt_refused(&c, "REVERIFY_NOT_A_SPLIT"));
        dlt_end(&c);
        dlt_rv_mode(&c, r, b2, o2, rc2, "bogus", 0);
        ASSERT(dlt_refused(&c, "OFFER_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_rv_mode(&c, r, b2, o2, rc2, "verify", -5);
        ASSERT(dlt_refused(&c, "OFFER_BAD_ARGUMENT"));
        dlt_end(&c);
        ASSERT(dlt_rv_clean(r, tmp));
        PASS();
    }
    TEST("land.reverify_offer: a check that is an integer or an empty string "
         "refuses OFFER_BAD_ARGUMENT naming input.check; it is never cx") {
        dlt_begin(&c, "dev.land.reverify_offer");
        (void)json_push_kv_str(&c.input, "bundle", b2);
        (void)json_push_kv_str(&c.input, "offer", o2);
        (void)json_push_kv_str(&c.input, "repo", r->queue);
        (void)json_push_kv_int(&c.input, "check", 5);
        dlt_cd(r->queue);
        zcl_native_handle_dev_land_remote(&c.request, &c.reply);
        ASSERT(dlt_refused(&c, "OFFER_BAD_ARGUMENT"));
        ASSERT(strstr(c.reply.error.evidence, "input.check") != NULL);
        dlt_end(&c);
        dlt_rv_mode(&c, r, b2, o2, rc2, "", 0);
        ASSERT(dlt_refused(&c, "OFFER_BAD_ARGUMENT"));
        ASSERT(strstr(c.reply.error.evidence, "input.check") != NULL);
        dlt_end(&c);
        ASSERT(dlt_rv_clean(r, tmp));
        PASS();
    }

_test_next:;
    zcl_dlr_verify_seam_set(NULL);
    return failures;
}

static int dlt_reverify_cases(void)
{
    static const char base_rows[] =
        "# baseline\ntools/x.c:big:20\ntools/x.c:other:18\ntools/y.c:zed:17\n";
    static const char split_rows[] =
        "# baseline\ntools/x.c:other:16\ntools/y.c:zed:17\n";
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char b1[900], o1[900], b2[900], o2[900], b3[900], o3[900], bad[900];
    char tmp[900], cx[900], fail[900], log[900], rc[900], rc2[900], text[2048];
    char base[64], saved[900] = "";
    const char *old = getenv("TMPDIR");
    const char *split[2] = {"tools/x.c", ""};
    const char *two[2] = {"tools/x.c", "tools/y.c"};
    if (old)
        (void)snprintf(saved, sizeof(saved), "%s", old);
    if (!dlt_rig(&r, "reverify") ||
        !dlt_rv_fixture(&r, "int big(void){return 1;}\nint other(void){return "
                            "2;}\n",
                        base_rows) ||
        DLT_GIT(base, sizeof(base), r.sender, "rev-parse", "HEAD") != 0) {
        printf("rig setup FAILED\n");
        return 1;
    }
    base[strcspn(base, "\n")] = '\0';
    (void)snprintf(tmp, sizeof(tmp), "%s/tmp", r.base);
    (void)snprintf(cx, sizeof(cx), "%s/cx.sh", r.base);
    (void)snprintf(fail, sizeof(fail), "%s/cx.fail", r.base);
    (void)snprintf(log, sizeof(log), "%s/cx.log", r.base);
    (void)snprintf(rc, sizeof(rc), "%s/rv.receipt.json", r.base);
    (void)snprintf(rc2, sizeof(rc2), "%s/rv2.receipt.json", r.base);
    (void)snprintf(bad, sizeof(bad), "%s/rv-bad.bundle", r.base);
    (void)snprintf(b1, sizeof(b1), "%s/rv1.bundle", r.base);
    (void)snprintf(o1, sizeof(o1), "%s/rv1.bundle.offer.json", r.base);
    (void)snprintf(b2, sizeof(b2), "%s/rv2.bundle", r.base);
    (void)snprintf(o2, sizeof(o2), "%s/rv2.bundle.offer.json", r.base);
    (void)snprintf(b3, sizeof(b3), "%s/rv3.bundle", r.base);
    (void)snprintf(o3, sizeof(o3), "%s/rv3.bundle.offer.json", r.base);
    (void)mkdir(tmp, 0700);
    (void)setenv("TMPDIR", tmp, 1);
    (void)setenv("ZCL_LAND_REVERIFY_CX", cx, 1);
    if (!dlt_write(cx, DLT_RV_CX, 0755) ||
        !dlt_rv_offer(&r, "split", base, split, split_rows, b1) ||
        !dlt_rv_offer(&r, "two", base, two, split_rows, b2) ||
        !dlt_rv_offer(&r, "norow", base, split, base_rows, b3)) {
        printf("offer setup FAILED\n");
        return 1;
    }
    TEST("land.reverify_offer: a split commit re-runs dev cx check on its "
         "base and replies ok with the unit; nothing is left behind") {
        dlt_rv(&c, &r, b1, o1, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "verdict")), "ok");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "file")),
                      "tools/x.c");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "functions")),
                      "big");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")), base);
        ASSERT(json_get(&c.reply.data, "receipt") == NULL);
        dlt_end(&c);
        ASSERT(dlt_slurp(log, text, sizeof(text)));
        ASSERT(strstr(text, "dev cx check --file=tools/x.c --functions=big "
                            "lint=yes changed=tools/x.c, cwd=") != NULL);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }
    TEST("land.reverify_offer --receipt_out: a pass signs a receipt with the "
         "five checks that verify_offer_receipt accepts") {
        dlt_rv(&c, &r, b1, o1, rc);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "receipt")), rc);
        dlt_end(&c);
        ASSERT(dlt_slurp(rc, text, sizeof(text)));
        ASSERT(strstr(text, "bundle_sha256,bundle_verify,head,base,cx_check") !=
               NULL);
        dlt_vfy(&c, rc, o1);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "checks")),
                      "bundle_sha256,bundle_verify,head,base,cx_check");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "verdict")), "ok");
        dlt_end(&c);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }
    TEST("land.reverify_offer: an existing receipt_out refuses "
         "OFFER_RECEIPT_EXISTS before any worktree is made") {
        dlt_rv(&c, &r, b1, o1, rc);
        ASSERT(dlt_refused(&c, "OFFER_RECEIPT_EXISTS"));
        dlt_end(&c);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }
    TEST("land.reverify_offer: a failing dev cx check refuses "
         "REVERIFY_CX_FAILED with the child's code, and writes no receipt") {
        ASSERT(dlt_write(fail, "x\n", 0644));
        dlt_rv(&c, &r, b1, o1, rc2);
        ASSERT(dlt_refused(&c, "REVERIFY_CX_FAILED"));
        ASSERT(strstr(c.reply.error.evidence, "exit=1") != NULL);
        ASSERT(strstr(c.reply.error.evidence, "CX_STILL_OVER") != NULL);
        ASSERT(strstr(c.reply.error.evidence, "big is still over 15") != NULL);
        dlt_end(&c);
        ASSERT(access(rc2, F_OK) != 0);
        ASSERT(dlt_rv_clean(&r, tmp));
        ASSERT(remove(fail) == 0);
        PASS();
    }
    TEST("land.reverify_offer: a commit touching two .c files refuses "
         "REVERIFY_NOT_A_SPLIT") {
        dlt_rv(&c, &r, b2, o2, rc2);
        ASSERT(dlt_refused(&c, "REVERIFY_NOT_A_SPLIT"));
        dlt_end(&c);
        ASSERT(access(rc2, F_OK) != 0);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }
    TEST("land.reverify_offer: a .c change that deletes no baseline row "
         "refuses REVERIFY_NOT_A_SPLIT") {
        dlt_rv(&c, &r, b3, o3, NULL);
        ASSERT(dlt_refused(&c, "REVERIFY_NOT_A_SPLIT"));
        dlt_end(&c);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }
    TEST("land.reverify_offer: a tampered bundle refuses with check_offer's "
         "OFFER_SHA_MISMATCH, runs no cx check and leaves nothing") {
        ASSERT(remove(log) == 0);
        ASSERT(dlt_flip(b1, bad));
        dlt_rv(&c, &r, bad, o1, rc2);
        ASSERT(dlt_refused(&c, "OFFER_SHA_MISMATCH"));
        dlt_end(&c);
        ASSERT(access(log, F_OK) != 0);
        ASSERT(access(rc2, F_OK) != 0);
        ASSERT(dlt_rv_clean(&r, tmp));
        PASS();
    }

_test_next:;
    failures += dlt_rv_verify_cases(&r, tmp, base, b2, o2);
    if (saved[0])
        (void)setenv("TMPDIR", saved, 1);
    else
        (void)unsetenv("TMPDIR");
    (void)unsetenv("ZCL_LAND_REVERIFY_CX");
    dlt_done(&r);
    return failures;
}

/* ── dev.land.send --offer: zero-SSH swarm offer + private scope=fleet READY ─ */

typedef void (*dlt_sub_fn)(const struct zcl_command_request *,
                           struct zcl_command_reply *);
extern void zcl_dev_land_remote_offer_hooks_for_test(dlt_sub_fn offer_fn,
                                                     dlt_sub_fn post_fn);

static struct {
    int offer_calls;
    int post_calls;
    bool fail_post;
    bool omit_peer;
    char post_kind[32];
    char post_scope[32];
    char post_agent[64];
    char post_text[1024];
    bool post_has_room;
} g_dlt_off;

static const char DLT_OFF_ROOT[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char DLT_OFF_PEER[] =
    "motlbjlm5gwxnvjn52d2kz4xijsuli5qm2h263zbqqxhcvtnrejqqead.onion";

static void dlt_stub_bundle_offer(const struct zcl_command_request *rq,
                                  struct zcl_command_reply *rp)
{
    const char *file = json_get_str(json_get(rq->input, "file"));
    char hex[65];
    struct stat st;
    g_dlt_off.offer_calls++;
    if (!file || stat(file, &st) != 0 || !dlt_sha_file(file, hex)) {
        zcl_command_reply_fail(rp, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "OFFER_BAD_FILE",
                               "offer", false, false, "unreadable bundle",
                               "fleet.bundle.offer");
        return;
    }
    (void)json_push_kv_str(&rp->data, "root", DLT_OFF_ROOT);
    (void)json_push_kv_str(&rp->data, "sha256", hex);
    (void)json_push_kv_int(&rp->data, "size", (int64_t)st.st_size);
    if (!g_dlt_off.omit_peer)
        (void)json_push_kv_str(&rp->data, "onion", DLT_OFF_PEER);
    (void)json_push_kv_bool(&rp->data, "pinned", true);
}

static void dlt_stub_board_post(const struct zcl_command_request *rq,
                                struct zcl_command_reply *rp)
{
    const char *k = json_get_str(json_get(rq->input, "kind"));
    const char *sc = json_get_str(json_get(rq->input, "scope"));
    const char *ag = json_get_str(json_get(rq->input, "agent"));
    const char *tx = json_get_str(json_get(rq->input, "text"));
    g_dlt_off.post_calls++;
    g_dlt_off.post_has_room = json_get(rq->input, "room") != NULL;
    (void)snprintf(g_dlt_off.post_kind, sizeof(g_dlt_off.post_kind), "%s", k ? k : "");
    (void)snprintf(g_dlt_off.post_scope, sizeof(g_dlt_off.post_scope), "%s", sc ? sc : "");
    (void)snprintf(g_dlt_off.post_agent, sizeof(g_dlt_off.post_agent), "%s", ag ? ag : "");
    (void)snprintf(g_dlt_off.post_text, sizeof(g_dlt_off.post_text), "%s", tx ? tx : "");
    if (g_dlt_off.fail_post) {
        zcl_command_reply_fail(rp, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_TRANSIENT, "BOARD_DOWN",
                               "post", true, false, "board temporarily offline",
                               "fleet.board.post");
        return;
    }
    (void)json_push_kv_str(&rp->data, "id",
                           "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
}

static void dlt_call_offer(struct dlt_call *c, const struct dlt_rig *r,
                           const char *commit, const char *out_path,
                           const char *host, const char *note)
{
    dlt_begin(c, "dev.land.send");
    (void)json_push_kv_bool(&c->input, "offer", true);
    (void)json_push_kv_str(&c->input, "lane", "mac");
    (void)json_push_kv_str(&c->input, "precheck", "skip");
    if (commit)
        (void)json_push_kv_str(&c->input, "commit", commit);
    if (out_path)
        (void)json_push_kv_str(&c->input, "bundle_out", out_path);
    if (host)
        (void)json_push_kv_str(&c->input, "host", host);
    if (note)
        (void)json_push_kv_str(&c->input, "note", note);
    dlt_cd(r->sender);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

/* Compare the whole advertisement to the durable manifest, including the
 * identities restored when a failed post reuses an existing bundle. */
static bool dlt_offer_ready_matches(const char *bundle, const char *note,
                                     bool peer)
{
    char path[960], text[2048], expected[1024];
    struct stat st;
    struct json_value doc;
    if (snprintf(path, sizeof(path), "%s.offer.json", bundle) >= (int)sizeof(path) ||
        !dlt_slurp(path, text, sizeof(text)) || stat(bundle, &st) != 0)
        return false;
    json_init(&doc);
    bool ok = json_read(&doc, text, strlen(text));
    const char *commit = json_get_str(json_get(&doc, "commit"));
    const char *base = json_get_str(json_get(&doc, "base"));
    const char *lane = json_get_str(json_get(&doc, "lane"));
    const char *sha = json_get_str(json_get(&doc, "bundle_sha256"));
    if (ok && commit && base && lane && sha) {
        int n = snprintf(expected, sizeof(expected),
            "READY root=%s sha256=%s size=%lld%s%s commit=%s base=%s lane=%s\nNote: %s [precheck skipped]",
            DLT_OFF_ROOT, sha, (long long)st.st_size,
            peer ? " peer=" : "", peer ? DLT_OFF_PEER : "",
            commit, base, lane, note);
        ok = n > 0 && (size_t)n < sizeof(expected) &&
             !strcmp(expected, g_dlt_off.post_text);
    } else {
        ok = false;
    }
    json_free(&doc);
    return ok;
}

static int dlt_send_offer_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    struct dlt_call c;
    char one[64], b1[900], b2[900], hex1[65], hex2[65];

    if (!dlt_rig(&r, "offer"))
        return 1;
    ASSERT(dlt_commit(r.sender, "offer_test.txt", "private offer\n"));
    ASSERT(DLT_GIT(one, sizeof(one), r.sender, "rev-parse", "HEAD") == 0);
    one[strcspn(one, "\n")] = '\0';
    zcl_dev_land_remote_offer_hooks_for_test(dlt_stub_bundle_offer,
                                             dlt_stub_board_post);

    TEST("land.send --offer: publishes private scope=fleet READY with zero SSH") {
        memset(&g_dlt_off, 0, sizeof(g_dlt_off));
        (void)snprintf(b1, sizeof(b1), "%s/priv.bundle", r.base);
        dlt_call_offer(&c, &r, one, b1, NULL, "review commit=abc base=bad lane=other");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(access(r.log, F_OK) != 0);
        ASSERT_EQ(g_dlt_off.offer_calls, 1);
        ASSERT_EQ(g_dlt_off.post_calls, 1);
        ASSERT_STR_EQ(g_dlt_off.post_kind, "offer");
        ASSERT_STR_EQ(g_dlt_off.post_scope, "fleet");
        ASSERT(!g_dlt_off.post_has_room);
        ASSERT_STR_EQ(g_dlt_off.post_agent, "mac");
        ASSERT(dlt_sha_file(b1, hex1));
        ASSERT(strncmp(g_dlt_off.post_text, "READY root=", 11) == 0);
        ASSERT(strstr(g_dlt_off.post_text, DLT_OFF_ROOT) != NULL);
        ASSERT(strstr(g_dlt_off.post_text, hex1) != NULL);
        ASSERT(strstr(g_dlt_off.post_text, DLT_OFF_PEER) != NULL);
        ASSERT(strstr(g_dlt_off.post_text, "review commit=abc base=bad lane=other") != NULL);
        ASSERT(dlt_offer_ready_matches(b1, "review commit=abc base=bad lane=other", true));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "scope")), "fleet");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "root")), DLT_OFF_ROOT);
        ASSERT(!json_get_bool(json_get(&c.reply.data, "reused_bundle")));
        dlt_end(&c);
        PASS();
    }
    TEST("land.send --offer: retry after board-post failure preserves exact bundle identity and uses zero SSH") {
        struct stat st1, st2;
        memset(&g_dlt_off, 0, sizeof(g_dlt_off));
        g_dlt_off.fail_post = true;
        g_dlt_off.omit_peer = true;
        (void)snprintf(b2, sizeof(b2), "%s/retry.bundle", r.base);
        dlt_call_offer(&c, &r, one, b2, NULL, "retry-note");
        ASSERT(dlt_refused(&c, "SEND_BOARD_POST_FAILED"));
        ASSERT(access(r.log, F_OK) != 0);
        ASSERT(stat(b2, &st1) == 0);
        ASSERT(dlt_sha_file(b2, hex1));
        const struct json_value *ff = json_get(&c.reply.data, "failure_facts");
        ASSERT(ff != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(ff, "bundle_sha256")), hex1);
        ASSERT_STR_EQ(json_get_str(json_get(ff, "root")), DLT_OFF_ROOT);
        ASSERT(dlt_offer_ready_matches(b2, "retry-note", false));
        ASSERT_STR_EQ(json_get_str(json_get(ff, "ready")), g_dlt_off.post_text);
        dlt_end(&c);
        /* Retry against the same bundle_out: exact inode + sha256 preserved. */
        g_dlt_off.fail_post = false;
        dlt_call_offer(&c, &r, one, b2, NULL, "retry-note");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(access(r.log, F_OK) != 0);
        ASSERT(stat(b2, &st2) == 0);
        ASSERT(dlt_sha_file(b2, hex2));
        ASSERT_EQ(st1.st_ino, st2.st_ino);
        ASSERT_STR_EQ(hex1, hex2);
        ASSERT(json_get_bool(json_get(&c.reply.data, "reused_bundle")));
        ASSERT_STR_EQ(g_dlt_off.post_scope, "fleet");
        ASSERT(!g_dlt_off.post_has_room);
        ASSERT(dlt_offer_ready_matches(b2, "retry-note", false));
        dlt_end(&c);
        /* Tampered existing bundle refuses SEND_BUNDLE_EXISTS without clobbering. */
        ASSERT(dlt_flip(b2, b2));
        ASSERT(dlt_sha_file(b2, hex1));
        dlt_call_offer(&c, &r, one, b2, NULL, NULL);
        ASSERT(dlt_refused(&c, "SEND_BUNDLE_EXISTS"));
        ASSERT(dlt_sha_file(b2, hex2));
        ASSERT_STR_EQ(hex1, hex2);
        dlt_end(&c);
        /* Paired bundle + manifest substitution: a valid bundle for a different
         * commit off the same base with a matching manifest bundle_sha256 must
         * still refuse SEND_BUNDLE_EXISTS because the bundle head != commit. */
        {
            char base_sha[64], offer_path[960], sub_manifest[512];
            ASSERT(DLT_GIT(base_sha, sizeof(base_sha), r.sender,
                           "rev-parse", "origin/main") == 0);
            base_sha[strcspn(base_sha, "\n")] = '\0';
            ASSERT(DLT_GIT(NULL, 0, r.sender, "checkout", "-q", "-b",
                           "alt-sub", "origin/main") == 0);
            ASSERT(dlt_commit(r.sender, "alt_sub.txt", "substituted\n"));
            ASSERT(DLT_GIT(NULL, 0, r.sender, "bundle", "create", b2,
                           "origin/main..HEAD") == 0);
            ASSERT(DLT_GIT(NULL, 0, r.sender, "checkout", "-q", "-") == 0);
            ASSERT(dlt_sha_file(b2, hex1));
            (void)snprintf(offer_path, sizeof(offer_path), "%s.offer.json", b2);
            (void)snprintf(sub_manifest, sizeof(sub_manifest),
                           "{\"schema\":\"zcl.dev_land_offer.v1\","
                           "\"commit\":\"%s\",\"base\":\"%s\","
                           "\"bundle_sha256\":\"%s\",\"lane\":\"mac\"}\n",
                           one, base_sha, hex1);
            ASSERT(dlt_write(offer_path, sub_manifest, 0644));
            dlt_call_offer(&c, &r, one, b2, NULL, NULL);
            ASSERT(dlt_refused(&c, "SEND_BUNDLE_EXISTS"));
            ASSERT(dlt_sha_file(b2, hex2));
            ASSERT_STR_EQ(hex1, hex2);
            dlt_end(&c);
        }
        PASS();
    }
    TEST("land.send --offer: rejects host and non-bool offer; default path works without bundle_out") {
        memset(&g_dlt_off, 0, sizeof(g_dlt_off));
        dlt_call_offer(&c, &r, one, NULL, "queue-host", NULL);
        ASSERT(dlt_refused(&c, "SEND_BAD_ARGUMENT"));
        dlt_end(&c);
        dlt_begin(&c, "dev.land.send");
        (void)json_push_kv_str(&c.input, "offer", "yes");
        (void)json_push_kv_str(&c.input, "lane", "mac");
        dlt_cd(r.sender);
        zcl_native_handle_dev_land_remote(&c.request, &c.reply);
        ASSERT(dlt_refused(&c, "BAD_INPUT"));
        dlt_end(&c);
        dlt_call_offer(&c, &r, one, NULL, NULL, NULL);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strstr(json_get_str(json_get(&c.reply.data, "bundle")),
                      ".cache/development-scratch/z23/land-out/mac-") != NULL);
        ASSERT(access(r.log, F_OK) != 0);
        dlt_end(&c);
        PASS();
    }
    TEST("land.send --offer: blocks git SSH transport via protocol.ssh.allow=never before invoking ssh") {
        char ssh_log[900], ssh_cmd[1024];
        (void)snprintf(ssh_log, sizeof(ssh_log), "%s/git-ssh-ran", r.base);
        (void)snprintf(ssh_cmd, sizeof(ssh_cmd), "sh -c 'echo ran >> \"%s\"; exit 1'", ssh_log);
        ASSERT(setenv("GIT_SSH_COMMAND", ssh_cmd, 1) == 0);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "remote", "set-url", "origin",
                       "git@example.invalid:z23/z23.git") == 0);
        dlt_call_offer(&c, &r, one, NULL, NULL, NULL);
        ASSERT(dlt_refused(&c, "SEND_FETCH_FAILED"));
        ASSERT(access(ssh_log, F_OK) != 0);
        dlt_end(&c);
        /* Also test HTTPS rewritten to SSH via insteadOf. */
        ASSERT(DLT_GIT(NULL, 0, r.sender, "remote", "set-url", "origin",
                       "https://example.invalid/z23/z23.git") == 0);
        ASSERT(DLT_GIT(NULL, 0, r.sender, "config",
                       "url.ssh://git@example.invalid/.insteadOf",
                       "https://example.invalid/") == 0);
        dlt_call_offer(&c, &r, one, NULL, NULL, NULL);
        ASSERT(dlt_refused(&c, "SEND_FETCH_FAILED"));
        ASSERT(access(ssh_log, F_OK) != 0);
        dlt_end(&c);
        (void)unsetenv("GIT_SSH_COMMAND");
        (void)DLT_GIT(NULL, 0, r.sender, "config", "--unset",
                      "url.ssh://git@example.invalid/.insteadOf");
        ASSERT(DLT_GIT(NULL, 0, r.sender, "remote", "set-url", "origin",
                       r.origin) == 0);
        PASS();
    }

_test_next:;
    (void)unsetenv("GIT_SSH_COMMAND");
    zcl_dev_land_remote_offer_hooks_for_test(NULL, NULL);
    dlt_done(&r);
    return failures;
}

int test_dev_land_remote(void);
int test_dev_land_remote(void)
{
    int failures = dlt_forecast_unknown_case() + dlt_receive_cases() + dlt_send_cases() + dlt_send_offer_cases() + dlt_relay_cases() + dlt_single_cases() +
                   dlt_stack_offer_case() + dlt_offer_cases() + dlt_grant_cases() +
                   dlt_auto_grant_case(false) + dlt_auto_grant_case(true) + dlt_prereq_cases() +
                   dlt_receipt_cases() +
                   dlt_reverify_cases() + dlq_remote_cases();
    if (failures == 0)
        printf("test_dev_land_remote: all passed\n");
    else
        printf("test_dev_land_remote: %d FAILED\n", failures);
    return failures;
}
