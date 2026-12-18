/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for dev.agent.ticketkey
 * (tools/command/native_devagent_ticketkey.c).
 *
 * The owning file->group map comes from the real tree, so no fixture
 * repository can stand in for it: this group runs against the real checkout
 * (cwd default) for group devagent_situation and checks this heuristic key's
 * closure membership, shape, determinism, tip sensitivity and refusal codes,
 * plus the storage of the ownership memo that makes repeated calls fast.
 *
 * It calls the bound handler DIRECTLY: dev.agent.ticketkey is a dev-lane
 * leaf and an in-process call is exactly what the CLI does after input
 * validation, so the input keys are additionally validated through the real
 * registry.
 */

#include "test/test_core.h"
#include "controllers/agent_impact_harness.h"
#include "base/safe_alloc.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"
#include "test_group_catalog.h"
#include "platform/os_proc.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#include <malloc.h>
#endif

#define DVT_PATH "dev.agent.ticketkey"
#define DVT_GROUP "devagent_situation"
#define DVT_TEST_FILE "tests/harness/src/test_devagent_situation.c"
#define DVT_IMPL_FILE "tools/command/native_devagent_situation.c"

/* ── one in-process invocation ─────────────────────────────────────────── */

struct dvt_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dvt_begin(struct dvt_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), DVT_PATH, NULL);
    zcl_command_reply_init(&c->reply, "zcl.agent_ticketkey.v1");
}

/* Validate through the REAL registry first, so a key the .def never declared
 * is caught here rather than passing in-process and failing from a shell. */
static bool dvt_run(struct dvt_call *c)
{
    char why[192];
    if (c->request.spec &&
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why,
                                             sizeof(why))) {
        printf("[input rejected: %s] ", why);
        return false;
    }
    zcl_native_handle_dev_agent_ticketkey(&c->request, &c->reply);
    return true;
}

static void dvt_end(struct dvt_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool dvt_ok(const struct dvt_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static const char *dvt_str(const struct dvt_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_STR && json_get_str(v) ? json_get_str(v) : "";
}

static int64_t dvt_int(const struct dvt_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool dvt_hex64(const char *s)
{
    if (!s || strlen(s) != 64)
        return false;
    return strspn(s, "0123456789abcdef") == 64;
}

static bool dvt_hex40(const char *s)
{
    if (!s || strlen(s) != 40)
        return false;
    return strspn(s, "0123456789abcdef") == 40;
}

/* One git argv in the process checkout (which is the default cwd). Never a
 * shell: zcl_spawn_capture execs git itself. */
static bool dvt_git(const char *const args[], char *out, size_t cap)
{
    const char *argv[16];
    size_t n = 0;
    size_t i;
    argv[n++] = "git";
    for (i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0]))
            return false;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    if (zcl_spawn_capture(argv, out, cap, 30000) != 0)
        return false;
    {
        size_t len = strlen(out);
        while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
            out[--len] = '\0';
    }
    return out[0] != '\0';
}

static bool dvt_files_contains(const struct dvt_call *c, const char *path)
{
    const struct json_value *v = json_get(&c->reply.data, "files");
    size_t i;
    if (!v || v->type != JSON_ARR)
        return false;
    for (i = 0; i < v->num_children; i++) {
        const char *s = json_get_str(&v->children[i]);
        if (s && strcmp(s, path) == 0)
            return true;
    }
    return false;
}

static bool dvt_files_sorted(const struct dvt_call *c)
{
    const struct json_value *v = json_get(&c->reply.data, "files");
    size_t i;
    if (!v || v->type != JSON_ARR || v->num_children == 0)
        return false;
    for (i = 1; i < v->num_children; i++) {
        const char *a = json_get_str(&v->children[i - 1]);
        const char *b = json_get_str(&v->children[i]);
        if (!a || !b || strcmp(a, b) >= 0)
            return false;
    }
    return true;
}

static bool dvt_fixture_write(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fwrite(text, 1, strlen(text), file) == strlen(text);
    return fclose(file) == 0 && ok;
}

static bool dvt_snapshot_dirs(void)
{
    const char *dirs[] = {"tools", "tests", "tests/harness", "tests/harness/src",
        "tools/lint", "tools/lint/lintc", "platform", "platform/modules",
        "platform/modules/platform", "platform/modules/platform/tests"};
    for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); i++)
        if (mkdir(dirs[i], 0700)) return false;
    return true;
}

static bool dvt_snapshot_fixture(void)
{
    if (!dvt_snapshot_dirs()) return false;
    if (!dvt_fixture_write("tools/ticket_snapshot_probe.c", "int probe(void){return 1;}\n") ||
        !dvt_fixture_write(DVT_TEST_FILE, "const char *probe = \"ticket_snapshot_probe\";\n") ||
        !dvt_fixture_write("platform/modules/platform/tests/windows_acceptance.mk", "# fixture\n"))
        return false;
    char output[2048];
    const char *init[] = {"git", "init", "-q", NULL};
    const char *add[] = {"git", "add", ".", NULL};
    const char *commit[] = {"git", "-c", "user.name=Fixture", "-c",
        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
        "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture", NULL};
    return zcl_spawn_capture(init, output, sizeof(output), 30000) == 0 &&
           zcl_spawn_capture(add, output, sizeof(output), 30000) == 0 &&
           zcl_spawn_capture(commit, output, sizeof(output), 30000) == 0;
}

static bool dvt_many_referrers(size_t wanted)
{
    size_t count = 0;
    for (size_t i = 0; i < zcl_test_group_catalog_count() && count < wanted; ++i) {
        const char *id = zcl_test_group_catalog_at(i);
        if (strncmp(id, "test_", 5) || strlen(id) < 27 || strlen(id) >= 63) continue;
        char path[256];
        if (snprintf(path, sizeof(path), "tests/harness/src/%s.c", id) >= (int)sizeof(path) ||
            !dvt_fixture_write(path, "const char *probe = \"ticket_snapshot_probe\";\n")) return false;
        count++;
    }
    return count == wanted;
}

static bool dvt_large_groups_target(char group[64], char early[64])
{
    struct agent_impact_snapshot *snapshot = agent_impact_snapshot_create();
    struct agent_impact_acc acc = {0};
    bool ok = snapshot && agent_impact_name_routes_snapshot("tools/ticket_snapshot_probe.c", &acc, snapshot);
    size_t bytes = 0;
    for (size_t i = 0; i < acc.groups_len; ++i) bytes += strlen(acc.groups[i]) + 1;
    if (ok && acc.groups_len && bytes - strlen(acc.groups[acc.groups_len - 1]) - 1 > 2080 && !acc.groups_lost) {
        (void)snprintf(group, 64, "%s", acc.groups[acc.groups_len - 1]);
        (void)snprintf(early, 64, "%s", acc.groups[0]);
    } else ok = false;
    printf("[joined fixture groups=%zu bytes=%zu limit=2080 lost=%d target=%s] ",
           acc.groups_len, bytes, acc.groups_lost, ok ? group : "none");
    agent_impact_snapshot_free(snapshot);
    return ok;
}

static bool dvt_large_commit(void)
{
    char output[2048];
    const char *add[] = {"git", "add", ".", NULL};
    const char *commit[] = {"git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture update", NULL};
    return zcl_spawn_capture(add, output, sizeof(output), 30000) == 0 &&
           zcl_spawn_capture(commit, output, sizeof(output), 30000) == 0;
}

static bool dvt_large_call(const char *group, char key[65], bool *member)
{
    struct dvt_call c;
    dvt_begin(&c);
    (void)json_push_kv_str(&c.input, "group", group);
    bool ok = dvt_run(&c) && dvt_ok(&c);
    *member = dvt_files_contains(&c, "tools/ticket_snapshot_probe.c");
    (void)snprintf(key, 65, "%s", dvt_str(&c, "key"));
    dvt_end(&c);
    return ok;
}

static bool dvt_large_groups_calls(const char *group, const char *early)
{
    char first[65] = {0}, repeat[65] = {0}, changed[65] = {0};
    char earlier_key[65] = {0};
    bool a = false, b = false, c = false, prior = false;
    bool x = dvt_large_call(group, first, &a);
    bool w = dvt_large_call(early, earlier_key, &prior);
    bool y = dvt_large_call(group, repeat, &b);
    bool edit = dvt_fixture_write("tools/ticket_snapshot_probe.c", "int probe(void){return 2;}\n") && dvt_large_commit();
    bool z = edit && dvt_large_call(group, changed, &c);
    printf("[joined calls=%d/%d/%d/%d membership=%d/%d/%d/%d same=%d changed=%d] ", x, w, y, z, a, prior, b, c,
           strcmp(first, repeat) == 0, strcmp(first, changed) != 0);
    return x && w && y && z && a && prior && b && c && strcmp(first, repeat) == 0 && strcmp(first, changed) != 0;
}

static bool dvt_large_groups_fixture(void)
{
    char saved[PATH_MAX], root[PATH_MAX], group[64] = {0}, early[64] = {0};
    if (!getcwd(saved, sizeof(saved))) return false;
    test_make_tmpdir(root, sizeof(root), "ticket_snapshot", "many_groups");
    bool ok = chdir(root) == 0 && dvt_snapshot_fixture() && dvt_many_referrers(120) &&
              dvt_large_commit() && dvt_large_groups_target(group, early);
    if (ok) ok = dvt_large_groups_calls(group, early);
    bool restored = chdir(saved) == 0;
    return restored && test_rm_rf_recursive(root) == 0 && ok;
}

static int dvt_large_groups_test(void)
{
    int failures = 0;
    TEST("ticketkey: late routed group retains probe and observes tip edits") {
        ASSERT(dvt_large_groups_fixture());
        PASS();
    } _test_next:;
    return failures;
}

static bool dvt_acc_has(const struct agent_impact_acc *acc, const char *group)
{
    for (size_t i = 0; i < acc->groups_len; ++i)
        if (!strcmp(acc->groups[i], group)) return true;
    return false;
}

static bool dvt_loss_groups(char retained[64], char omitted[64])
{
    struct agent_impact_snapshot *snapshot = agent_impact_snapshot_create();
    struct agent_impact_acc acc = {0};
    bool ok = snapshot && agent_impact_name_routes_snapshot("tools/ticket_snapshot_probe.c", &acc, snapshot);
    for (size_t i = 0; ok && i < zcl_test_group_catalog_count(); ++i) {
        const char *id = zcl_test_group_catalog_at(i);
        char path[256];
        if (strncmp(id, "test_", 5) || strlen(id) >= 63 ||
            snprintf(path, sizeof(path), "tests/harness/src/%s.c", id) >= (int)sizeof(path)) continue;
        if (access(path, F_OK) == 0 && !dvt_acc_has(&acc, id + 5)) {
            (void)snprintf(omitted, 64, "%s", id + 5);
            break;
        }
    }
    if (ok && acc.groups_len && acc.groups_lost && omitted[0])
        (void)snprintf(retained, 64, "%s", acc.groups[0]);
    else ok = false;
    printf("[loss fixture groups=%zu lost=%d retained=%s omitted=%s] ", acc.groups_len,
           acc.groups_lost, ok ? retained : "none", ok ? omitted : "none");
    agent_impact_snapshot_free(snapshot);
    return ok;
}

static bool dvt_loss_call(const char *group, bool *ok, bool *member,
                          bool *empty, char code[64])
{
    struct dvt_call c;
    dvt_begin(&c);
    (void)json_push_kv_str(&c.input, "group", group);
    bool ran = dvt_run(&c);
    *ok = dvt_ok(&c);
    *member = dvt_files_contains(&c, "tools/ticket_snapshot_probe.c");
    *empty = !json_get(&c.reply.data, "key") && !json_get(&c.reply.data, "files") &&
             !c.reply.error.mutated && !c.reply.error.retryable;
    (void)snprintf(code, 64, "%s", c.reply.error.code);
    dvt_end(&c);
    return ran;
}

static bool dvt_loss_refusal(const char *omitted)
{
    bool ok = false, member = false, empty = false;
    char code[64] = {0};
    bool ran = dvt_loss_call(omitted, &ok, &member, &empty, code);
    printf("[loss omitted ran=%d ok=%d member=%d empty=%d code=%s] ", ran, ok, member, empty, code);
    return ran && !ok && !member && empty && !strcmp(code, "ROUTING_INCOMPLETE");
}

static bool dvt_loss_calls(const char *retained, const char *omitted)
{
    bool ok = false, member = false, empty = false;
    char code[64] = {0};
    bool ran = dvt_loss_call(retained, &ok, &member, &empty, code);
    bool first = dvt_loss_refusal(omitted);
    bool repeat = dvt_loss_refusal(omitted);
    zcl_alloc_fault_fail_next("agent_impact_snapshot");
    bool fallback = dvt_loss_refusal(omitted);
    printf("[loss retained ran=%d ok=%d member=%d] ", ran, ok, member);
    return ran && ok && member && first && repeat && fallback;
}

static bool dvt_loss_fixture(void)
{
    char saved[PATH_MAX], root[PATH_MAX], retained[64] = {0}, omitted[64] = {0};
    if (!getcwd(saved, sizeof(saved))) return false;
    test_make_tmpdir(root, sizeof(root), "ticket_snapshot", "lost_groups");
    bool ok = chdir(root) == 0 && dvt_snapshot_fixture() && dvt_many_referrers(260) &&
              dvt_large_commit() && dvt_loss_groups(retained, omitted);
    if (ok) ok = dvt_loss_calls(retained, omitted);
    bool restored = chdir(saved) == 0;
    return restored && test_rm_rf_recursive(root) == 0 && ok;
}

static int dvt_loss_test(void)
{
    int failures = 0;
    TEST("ticketkey: lost routing groups cannot authorize an omitted group") {
        ASSERT(dvt_loss_fixture());
        PASS();
    } _test_next:;
    return failures;
}

static bool dvt_probe_membership(bool expected)
{
    struct dvt_call c;
    dvt_begin(&c);
    (void)json_push_kv_str(&c.input, "group", DVT_GROUP);
    bool ran = dvt_run(&c);
    bool actual = dvt_files_contains(&c, "tools/ticket_snapshot_probe.c");
    printf("[snapshot fixture expected=%d actual=%d handler_ok=%d] ",
           expected, actual, ran && dvt_ok(&c));
    bool ok = ran && dvt_ok(&c) && actual == expected;
    dvt_end(&c);
    return ok;
}

static bool dvt_snapshot_parity(const struct agent_impact_snapshot *snapshot)
{
    const char *paths[] = {DVT_TEST_FILE, "tools/ticket_snapshot_probe.c",
        "tools/plain.c", "tools/unknown.c", "core/unknown.c"};
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
        struct agent_impact_acc live = {0}, captured = {0};
        bool live_risk = false, captured_risk = false;
        const char *a = zcl_native_code_route_for_path(paths[i], &live, &live_risk);
        const char *b = zcl_native_code_route_snapshot(paths[i], &captured,
            &captured_risk, snapshot);
        if (strcmp(a, b) || live_risk != captured_risk ||
            live.groups_len != captured.groups_len ||
            live.shared_rule_hits != captured.shared_rule_hits ||
            live.groups_lost != captured.groups_lost) return false;
        for (size_t g = 0; g < live.groups_len; g++)
            if (strcmp(live.groups[g], captured.groups[g])) return false;
    }
    return true;
}

static bool dvt_snapshot_loss(const struct agent_impact_snapshot *snapshot)
{
    struct agent_impact_acc live = {0}, captured = {0};
    char group[32];
    for (size_t i = 0; i < ZCL_AGENT_IMPACT_MAX_GROUPS; i++) {
        (void)snprintf(group, sizeof(group), "fixture_%zu", i);
        agent_impact_add_group(&live, group);
        agent_impact_add_group(&captured, group);
    }
    bool a = agent_impact_apply_name_reference_routes("tools/ticket_snapshot_probe.c", &live);
    bool b = agent_impact_name_routes_snapshot("tools/ticket_snapshot_probe.c", &captured, snapshot);
    return a && b && live.groups_lost && captured.groups_lost &&
        live.groups_len == captured.groups_len &&
        live.shared_rule_hits == captured.shared_rule_hits;
}

static bool dvt_snapshot_budget_test(void)
{
    struct stat table, source;
    if (stat("platform/modules/platform/tests/windows_acceptance.mk", &table) ||
        stat(DVT_TEST_FILE, &source) || table.st_size < 0 || source.st_size < 0)
        return false;
    size_t bytes = (size_t)table.st_size + (size_t)source.st_size;
    struct agent_impact_snapshot *exact = agent_impact_snapshot_create_with_limit(bytes);
    struct agent_impact_snapshot *over = agent_impact_snapshot_create_with_limit(bytes - 1);
    struct agent_impact_snapshot *recovered = agent_impact_snapshot_create_with_limit(bytes);
    bool ok = exact && !over && recovered &&
        memcmp(agent_impact_snapshot_digest(exact), agent_impact_snapshot_digest(recovered), 32) == 0;
    agent_impact_snapshot_free(exact);
    agent_impact_snapshot_free(over);
    agent_impact_snapshot_free(recovered);
    return ok;
}

static bool dvt_snapshot_order_equal(const struct agent_impact_acc *live,
                                     const struct agent_impact_acc *captured)
{
    bool ok = live->groups_lost && captured->groups_lost &&
        live->shared_rule_hits == captured->shared_rule_hits &&
        live->groups_len == ZCL_AGENT_IMPACT_MAX_GROUPS && captured->groups_len == live->groups_len &&
        strcmp(live->groups[live->groups_len - 1], "devagent_situation") == 0 &&
        strcmp(live->groups[live->groups_len - 1], captured->groups[captured->groups_len - 1]) == 0;
    if (!ok) fprintf(stderr, "snapshot order: live=%s captured=%s live_hits=%zu captured_hits=%zu\n",
                     live->groups_len ? live->groups[live->groups_len - 1] : "none",
                     captured->groups_len ? captured->groups[captured->groups_len - 1] : "none",
                     live->shared_rule_hits, captured->shared_rule_hits);
    return ok;
}

static bool dvt_snapshot_order_test(void)
{
    const char *path = "tests/harness/src/test_fingerprint.c";
    if (!dvt_fixture_write(path, "const char *probe = \"ticket_snapshot_probe\";\n")) return false;
    struct agent_impact_snapshot *snapshot = agent_impact_snapshot_create();
    struct agent_impact_acc live = {0}, captured = {0};
    char group[32];
    for (size_t i = 0; i < ZCL_AGENT_IMPACT_MAX_GROUPS - 1; ++i) {
        (void)snprintf(group, sizeof(group), "fixture_%zu", i);
        agent_impact_add_group(&live, group);
        agent_impact_add_group(&captured, group);
    }
    bool a = agent_impact_apply_name_reference_routes("tools/ticket_snapshot_probe.c", &live);
    bool b = agent_impact_name_routes_snapshot("tools/ticket_snapshot_probe.c", &captured, snapshot);
    bool ok = snapshot && a && b && dvt_snapshot_order_equal(&live, &captured);
    agent_impact_snapshot_free(snapshot);
    return unlink(path) == 0 && ok;
}

static bool dvt_same_receipt(const struct dvt_call *a, const struct dvt_call *b)
{
    char x[16384], y[16384];
    const struct json_value *af = json_get(&a->reply.data, "files");
    const struct json_value *bf = json_get(&b->reply.data, "files");
    if (!af || !bf || af->type != JSON_ARR || bf->type != JSON_ARR) return false;
    size_t nx = json_write(af, x, sizeof(x));
    size_t ny = json_write(bf, y, sizeof(y));
    return dvt_ok(a) && dvt_ok(b) && nx < sizeof(x) && ny < sizeof(y) &&
        nx == ny && memcmp(x, y, nx) == 0 &&
        strcmp(dvt_str(a, "key"), dvt_str(b, "key")) == 0 &&
        strcmp(dvt_str(a, "epoch"), dvt_str(b, "epoch")) == 0;
}

static bool dvt_snapshot_fallback_parity(void)
{
    struct dvt_call a, b, c;
    dvt_begin(&a); dvt_begin(&b); dvt_begin(&c);
    (void)json_push_kv_str(&a.input, "group", DVT_GROUP);
    (void)json_push_kv_str(&b.input, "group", DVT_GROUP);
    (void)json_push_kv_str(&c.input, "group", DVT_GROUP);
    bool ok = dvt_run(&a);
    zcl_alloc_fault_fail_next("agent_impact_snapshot");
    ok = dvt_run(&b) && ok;
    ok = dvt_run(&c) && ok;
    ok = ok && dvt_same_receipt(&a, &b) && dvt_same_receipt(&a, &c);
    dvt_end(&a); dvt_end(&b); dvt_end(&c);
    return ok;
}

static bool dvt_snapshot_row_cap(void)
{
    char path[128];
    bool ok = true;
    for (size_t i = 0; i < 4095; i++) {
        (void)snprintf(path, sizeof(path), "tools/lint/lintc/snapshot_%zu.c", i);
        if (!dvt_fixture_write(path, "")) { ok = false; break; }
    }
    struct agent_impact_snapshot *full = agent_impact_snapshot_create();
    ok = ok && full != NULL;
    agent_impact_snapshot_free(full);
    ok = ok && dvt_fixture_write("tools/lint/lintc/snapshot_extra.c", "");
    struct agent_impact_snapshot *over = agent_impact_snapshot_create();
    ok = ok && over == NULL;
    agent_impact_snapshot_free(over);
    for (size_t i = 0; i < 4095; i++) {
        (void)snprintf(path, sizeof(path), "tools/lint/lintc/snapshot_%zu.c", i);
        if (unlink(path)) ok = false;
    }
    if (unlink("tools/lint/lintc/snapshot_extra.c")) ok = false;
    return ok;
}

static bool dvt_snapshot_table_test(void)
{
    const char *table = "platform/modules/platform/tests/windows_acceptance.mk";
    const char *path = "tests/harness/src/fixture_snapshot_bridge.c";
    if (!dvt_fixture_write(table, "ZCL_WINDOWS_ACCEPTANCE_FIX_SOURCES := tests/harness/src/fixture_snapshot_bridge.c\n")) return false;
    struct agent_impact_snapshot *old = agent_impact_snapshot_create();
    if (!old) return false;
    bool ok = dvt_snapshot_parity(old) && dvt_fixture_write(table, "# changed\n");
    struct agent_impact_snapshot *fresh = agent_impact_snapshot_create();
    struct agent_impact_acc a = {0}, b = {0};
    ok = ok && fresh && memcmp(agent_impact_snapshot_digest(old),
        agent_impact_snapshot_digest(fresh), 32) != 0;
    ok = ok && agent_impact_harness_routes_snapshot(path, &a, old) &&
        !agent_impact_harness_routes_snapshot(path, &b, fresh);
    agent_impact_snapshot_free(old);
    agent_impact_snapshot_free(fresh);
    return ok;
}

static bool dvt_snapshot_fallback_test(void)
{
    zcl_alloc_fault_fail_next("agent_impact_snapshot");
    struct agent_impact_snapshot *failed = agent_impact_snapshot_create();
    bool ok = failed == NULL;
    agent_impact_snapshot_free(failed);
    const char *table = "platform/modules/platform/tests/windows_acceptance.mk";
    ok = ok && unlink(table) == 0;
    failed = agent_impact_snapshot_create();
    ok = ok && failed == NULL && dvt_probe_membership(false);
    agent_impact_snapshot_free(failed);
    return ok && dvt_fixture_write(table, "# restored\n");
}

static bool dvt_snapshot_root_test(void)
{
    char first[PATH_MAX], second[PATH_MAX];
    if (!getcwd(first, sizeof(first))) return false;
    test_make_tmpdir(second, sizeof(second), "ticket_snapshot", "other");
    struct agent_impact_snapshot *old = agent_impact_snapshot_create();
    bool ok = old && chdir(second) == 0 && dvt_snapshot_fixture();
    struct agent_impact_snapshot *fresh = agent_impact_snapshot_create();
    ok = ok && fresh && memcmp(agent_impact_snapshot_digest(old),
        agent_impact_snapshot_digest(fresh), 32) != 0 && dvt_probe_membership(true);
    bool restored = chdir(first) == 0;
    agent_impact_snapshot_free(old);
    agent_impact_snapshot_free(fresh);
    return restored && test_rm_rf_recursive(second) == 0 && ok &&
        dvt_probe_membership(false);
}

static bool dvt_closure_files(void)
{
    return dvt_fixture_write(DVT_TEST_FILE,
        "#include \"local.h\"\n#include <ignored.h>\n") &&
        dvt_fixture_write("tests/harness/src/local.h", "#include \"nested.h\"\n") &&
        dvt_fixture_write("tests/harness/src/nested.h", "/* nested */\n") &&
        dvt_fixture_write("tests/harness/src/ignored.h", "/* angle */\n") &&
        dvt_fixture_write("tools/local.h", "/* duplicate */\n") &&
        dvt_fixture_write("Makefile", "CFLAGS = -Wall \\\n -Wextra\n");
}

static bool dvt_closure_commit(void)
{
    char output[2048];
    const char *add[] = {"git", "add", ".", NULL};
    const char *commit[] = {"git", "-c", "user.name=Fixture", "-c",
        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
        "-c", "core.hooksPath=/dev/null", "commit", "-qm", "closure", NULL};
    return zcl_spawn_capture(add, output, sizeof(output), 30000) == 0 &&
        zcl_spawn_capture(commit, output, sizeof(output), 30000) == 0;
}

static bool dvt_closure_members(const struct dvt_call *c)
{
    return dvt_files_contains(c, "tests/harness/src/local.h") &&
        dvt_files_contains(c, "tests/harness/src/nested.h") &&
        !dvt_files_contains(c, "tests/harness/src/ignored.h") &&
        !dvt_files_contains(c, "tools/local.h") && dvt_files_sorted(c);
}

static bool dvt_fixture_closure_epoch(void)
{
    char epoch[65], key[65];
    struct dvt_call a, b;
    bool ok = dvt_closure_files() && dvt_closure_commit();
    dvt_begin(&a);
    (void)json_push_kv_str(&a.input, "group", DVT_GROUP);
    ok = ok && dvt_run(&a) && dvt_ok(&a) && dvt_closure_members(&a);
    (void)snprintf(epoch, sizeof(epoch), "%s", dvt_str(&a, "epoch"));
    (void)snprintf(key, sizeof(key), "%s", dvt_str(&a, "key"));
    dvt_end(&a);
    ok = ok && dvt_fixture_write("Makefile", "CFLAGS = -Wall \\\n -Werror\n");
    dvt_begin(&b);
    (void)json_push_kv_str(&b.input, "group", DVT_GROUP);
    ok = ok && dvt_run(&b) && dvt_ok(&b) &&
        strcmp(epoch, dvt_str(&b, "epoch")) != 0 &&
        strcmp(key, dvt_str(&b, "key")) != 0;
    dvt_end(&b);
    return ok;
}

static bool dvt_snapshot_initial_checks(const struct agent_impact_snapshot *captured)
{
    return captured && dvt_snapshot_parity(captured) && dvt_snapshot_loss(captured) &&
        dvt_snapshot_budget_test() && dvt_snapshot_order_test() &&
        dvt_snapshot_fallback_parity() && dvt_snapshot_row_cap();
}

static int dvt_referrer_mutation_test(void)
{
    int failures = 0;
    TEST("ticketkey: referrer edits between calls invalidate ownership memo") {
        char saved[PATH_MAX], root[PATH_MAX];
        ASSERT(getcwd(saved, sizeof(saved)) != NULL);
        test_make_tmpdir(root, sizeof(root), "ticket_snapshot", "mutation");
        bool ok = chdir(root) == 0;
        ok = ok && dvt_snapshot_fixture();
        struct agent_impact_snapshot *captured = agent_impact_snapshot_create();
        ok = ok && dvt_snapshot_initial_checks(captured);
        ok = ok && dvt_probe_membership(true);
        ok = ok && dvt_fixture_write(DVT_TEST_FILE, "const char *probe = \"different_name\";\n");
        ok = ok && dvt_probe_membership(false);
        agent_impact_snapshot_free(captured);
        ok = ok && dvt_snapshot_table_test();
        ok = ok && dvt_snapshot_fallback_test();
        ok = ok && dvt_snapshot_root_test();
        ok = ok && dvt_fixture_closure_epoch();
        bool restored = chdir(saved) == 0;
        ASSERT(restored);
        ASSERT_EQ(test_rm_rf_recursive(root), 0);
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

/* ── memo storage ────────────────────────────────────────────────────────
 * The memo was a 128 KiB thread-local array: static TLS that every thread
 * of the image paid for at creation, ticket or no ticket, and more than a
 * 512 KiB handler thread can hold once the rest of the image joins it. The
 * leaf now keeps one thread-local pointer to a table that each thread opens
 * lazily and releases at exit. The cases below pin that. */

#define DVT_MEMO_LABEL "ticketkey_memo"
#define DVT_MEMO_TABLE_BYTES (128u * 1024u)
#define DVT_IMPL_SRC "tools/command/native_devagent_ticketkey.c"
#define DVT_IMPL_OBJ "tools/command/native_devagent_ticketkey.o"
/* A pointer is 8 bytes. The bound leaves room for a few scalars, never for
 * a table. */
#define DVT_TLS_MAX_BYTES 64u

/* Bytes the allocator holds for live allocations: arena chunks plus mmapped
 * chunks, since a 128 KiB table can land in either. 0 where this build
 * cannot say (a sanitizer replaces the allocator). */
#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
static size_t dvt_heap_in_use(void)
{
    struct mallinfo2 info = mallinfo2();
    return info.uordblks + info.hblkhd;
}
#else
static size_t dvt_heap_in_use(void)
{
    return 0;
}
#endif

/* A reply reduced to what the memo may never change — the key and the
 * closure — kept after the reply itself is gone. */
struct dvt_receipt {
    char key[65];
    char files[4096];
    size_t files_len;
};

static bool dvt_call_receipt(const char *group, struct dvt_receipt *out)
{
    struct dvt_call c;
    const struct json_value *files;
    bool ok;
    memset(out, 0, sizeof(*out));
    dvt_begin(&c);
    (void)json_push_kv_str(&c.input, "group", group);
    ok = dvt_run(&c) && dvt_ok(&c);
    files = json_get(&c.reply.data, "files");
    if (files)
        out->files_len = json_write(files, out->files, sizeof(out->files));
    (void)snprintf(out->key, sizeof(out->key), "%s", dvt_str(&c, "key"));
    dvt_end(&c);
    return ok && dvt_hex64(out->key) && out->files_len > 0 &&
           out->files_len < sizeof(out->files);
}

static bool dvt_receipt_eq(const struct dvt_receipt *a, const struct dvt_receipt *b)
{
    return a->files_len == b->files_len && strcmp(a->key, b->key) == 0 &&
           memcmp(a->files, b->files, a->files_len) == 0;
}

/* Whether the closure names path. */
static bool dvt_receipt_has(const struct dvt_receipt *r, const char *path)
{
    char quoted[512];
    (void)snprintf(quoted, sizeof(quoted), "\"%s\"", path);
    return strstr(r->files, quoted) != NULL;
}

/* One call with the Nth (1-based) memo allocation refused. The refusal must
 * land: the reply then comes from live routing alone and still repeats. */
static bool dvt_refused_receipt(unsigned nth, struct dvt_receipt *out)
{
    uint64_t before = zcl_alloc_failure_count();
    bool ok;
    zcl_alloc_fault_fail_nth(DVT_MEMO_LABEL, nth);
    ok = dvt_call_receipt(DVT_GROUP, out);
    zcl_alloc_fault_clear();
    return ok && zcl_alloc_failure_count() == before + 1;
}

struct dvt_thread_run {
    struct dvt_receipt receipt;
    size_t heap_before, heap_after;
    bool ok;
};

static void *dvt_thread_call(void *opaque)
{
    struct dvt_thread_run *run = opaque;
    run->heap_before = dvt_heap_in_use();
    run->ok = dvt_call_receipt(DVT_GROUP, &run->receipt);
    run->heap_after = dvt_heap_in_use();
    return NULL;
}

/* One call on a thread of its own, joined before returning, so that
 * thread's memo is both opened and released inside the call. */
static bool dvt_thread_receipt(struct dvt_thread_run *run)
{
    pthread_t thread;
    memset(run, 0, sizeof(*run));
    if (pthread_create(&thread, NULL, dvt_thread_call, run) != 0)
        return false;
    return pthread_join(thread, NULL) == 0 && run->ok;
}

/* With the table refused nothing can be cached, so ref is the unmemoized
 * answer. It must repeat while the table opens but one entry is refused (the
 * call that fills it), and once every path is a memo hit. */
static bool dvt_memo_refusals(struct dvt_receipt *ref)
{
    struct dvt_receipt refused, memoized;
    bool table = dvt_refused_receipt(1, ref);
    bool entry = table && dvt_refused_receipt(2, &refused) &&
                 dvt_receipt_eq(ref, &refused);
    bool hit = entry && dvt_call_receipt(DVT_GROUP, &memoized) &&
               dvt_receipt_eq(ref, &memoized);
    printf("[memo refused table=%d entry=%d, memo hit=%d] ", table, entry, hit);
    return hit;
}

/* A fresh thread keys the same ticket from a memo of its own. Its table is
 * opened inside the thread, so the heap grows by at least the table, and it
 * is gone once the thread has exited, so nothing of it is kept. A build
 * whose allocator cannot report (0) skips the two heap checks. */
static bool dvt_memo_thread_lifetime(const struct dvt_receipt *ref)
{
    struct dvt_thread_run warm, probe;
    size_t heap_before, heap_after;
    long long opened, kept;
    bool ok = dvt_thread_receipt(&warm) && dvt_receipt_eq(ref, &warm.receipt);
    heap_before = dvt_heap_in_use();
    ok = ok && dvt_thread_receipt(&probe) && dvt_receipt_eq(ref, &probe.receipt);
    heap_after = dvt_heap_in_use();
    opened = (long long)probe.heap_after - (long long)probe.heap_before;
    kept = (long long)heap_after - (long long)heap_before;
    printf("[memo fresh thread=%d, table opened %+lld, kept after exit %+lld] ",
           ok, opened, kept);
    return ok && (!probe.heap_before ||
        (opened >= (long long)DVT_MEMO_TABLE_BYTES &&
         kept < (long long)(DVT_MEMO_TABLE_BYTES / 2)));
}

/* A referrer edit moves the capture. The thread that held the stale memo
 * drops and rebinds it, and answers like a thread that never held it. */
static bool dvt_memo_rebind(const struct dvt_receipt *before)
{
    struct dvt_thread_run fresh;
    struct dvt_receipt rebound;
    static const char probe[] = "tools/ticket_snapshot_probe.c";
    bool ok = dvt_fixture_write(DVT_TEST_FILE, "const char *probe = \"different_name\";\n") &&
        dvt_thread_receipt(&fresh) && dvt_call_receipt(DVT_GROUP, &rebound) &&
        dvt_receipt_eq(&fresh.receipt, &rebound) && dvt_receipt_has(before, probe) &&
        !dvt_receipt_has(&rebound, probe);
    printf("[memo rebind=%d] ", ok);
    return ok;
}

static bool dvt_memo_storage_fixture(void)
{
    char saved[PATH_MAX], root[PATH_MAX];
    struct dvt_receipt ref;
    bool ok = getcwd(saved, sizeof(saved)) != NULL;
    test_make_tmpdir(root, sizeof(root), "ticket_snapshot", "memo_storage");
    ok = ok && chdir(root) == 0 && dvt_snapshot_fixture();
    ok = ok && dvt_memo_refusals(&ref);
    ok = ok && dvt_memo_thread_lifetime(&ref);
    ok = ok && dvt_memo_rebind(&ref);
    ok = chdir(saved) == 0 && test_rm_rf_recursive(root) == 0 && ok;
    return ok;
}

static int dvt_memo_storage_test(void)
{
    int failures = 0;
    TEST("ticketkey: the memo is lazy per thread, exact when refused and released at exit") {
        ASSERT(dvt_memo_storage_fixture());
        PASS();
    } _test_next:;
    return failures;
}

/* ── static TLS of the leaf ────────────────────────────────────────────── */

static bool dvt_idchar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

/* Index just past the comment or literal that opens at text[i], else 0. */
static size_t dvt_skip_enclosed(const char *text, size_t i)
{
    const char *p = text + i, *end, *q = p + 1;
    if (p[0] == '/' && p[1] == '*') {
        end = strstr(p + 2, "*/");
        return end ? (size_t)(end - text) + 2 : strlen(text);
    }
    if (p[0] == '/' && p[1] == '/') {
        end = strchr(p + 2, '\n');
        return end ? (size_t)(end - text) : strlen(text);
    }
    if (p[0] != '"' && p[0] != '\'')
        return 0;
    while (*q && *q != p[0]) {
        if (*q == '\\' && q[1])
            q++;
        q++;
    }
    return *q ? (size_t)(q - text) + 1 : strlen(text);
}

/* Occurrences of token in text outside comments and literals, each a whole
 * word. */
static size_t dvt_count_token(const char *text, const char *token)
{
    size_t n = strlen(text), tlen = strlen(token), i = 0, count = 0;
    while (i < n) {
        size_t skip = dvt_skip_enclosed(text, i);
        if (skip) {
            i = skip;
            continue;
        }
        if (i + tlen <= n && memcmp(text + i, token, tlen) == 0 &&
            !dvt_idchar(text[i + tlen]) && (i == 0 || !dvt_idchar(text[i - 1]))) {
            count++;
            i += tlen;
            continue;
        }
        i++;
    }
    return count;
}

/* The whole file in one buffer, NUL-terminated past *len, or NULL. */
static char *dvt_read_file(const char *path, size_t cap, size_t *len)
{
    FILE *file = fopen(path, "rb");
    char *buf = NULL;
    long size;
    *len = 0;
    if (!file)
        return NULL;
    size = fseek(file, 0, SEEK_END) == 0 ? ftell(file) : -1L;
    if (size > 0 && (size_t)size < cap && fseek(file, 0, SEEK_SET) == 0) {
        buf = zcl_malloc((size_t)size + 1, "ticketkey_file");
        if (buf && fread(buf, 1, (size_t)size, file) == (size_t)size) {
            buf[size] = '\0';
            *len = (size_t)size;
        } else if (buf) {
            free(buf);
            buf = NULL;
        }
    }
    (void)fclose(file);
    return buf;
}

/* An unsigned field of an ELF file, read in the file's byte order. */
static uint64_t dvt_elf_int(const unsigned char *b, size_t n, bool big)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | (big ? b[i] : b[n - 1 - i]);
    return v;
}

/* e_shoff, e_shentsize and e_shnum of an ELF32 or ELF64 file, false unless
 * the section table lies inside it. */
static bool dvt_elf_sections(const unsigned char *b, size_t n, bool is64,
                             bool big, uint64_t f[3])
{
    static const unsigned char offset[2][3] = {{0x20, 0x2e, 0x30}, {0x28, 0x3a, 0x3c}};
    for (int i = 0; i < 3; i++)
        f[i] = dvt_elf_int(b + offset[is64][i], i == 0 ? (is64 ? 8u : 4u) : 2u, big);
    return f[0] <= n && f[1] >= (is64 ? 64u : 40u) && f[2] > 0 &&
           f[2] <= (n - f[0]) / f[1];
}

/* Bytes of static thread-local storage (every SHF_TLS section) in an ELF
 * object, or SIZE_MAX when the file is not ELF or its header cannot be
 * trusted. */
static size_t dvt_elf_tls_bytes(const unsigned char *b, size_t n)
{
    bool is64, big;
    size_t total = 0;
    uint64_t f[3];
    if (n < 64 || memcmp(b, "\x7f" "ELF", 4) != 0)
        return SIZE_MAX;
    is64 = b[4] == 2;
    big = b[5] == 2;
    if ((!is64 && b[4] != 1) || (!big && b[5] != 1) ||
        !dvt_elf_sections(b, n, is64, big, f))
        return SIZE_MAX;
    for (uint64_t i = 0; i < f[2]; i++) {
        const unsigned char *section = b + f[0] + (size_t)i * (size_t)f[1];
        if (dvt_elf_int(section + 8, is64 ? 8u : 4u, big) & UINT64_C(0x400))
            total += dvt_elf_int(section + (is64 ? 0x20 : 0x14), is64 ? 8u : 4u, big);
    }
    return total;
}

static bool dvt_epoch_name_ok(const char *epoch, size_t len)
{
    return len > 0 && len <= 64 && strspn(epoch, "0123456789abcdef") == len;
}

/* The test binary sits at <checkout>/build/bin/<candidate>/epochs/<epoch>/
 * and keeps its objects at <checkout>/build/<objects>/epochs/<epoch>/. */
static const char *const dvt_epoch_roots[][2] = {
    {"test-fast", "test-obj"}, {"test-strict", "test-rel-obj"},
    {"test-asan", "test-asan-obj"}, {"test-tsan", "test-tsan-obj"},
};

static bool dvt_object_beside_exe(char *out, size_t cap)
{
    char exe[PATH_MAX];
    if (!os_proc_exe_path(exe, sizeof(exe)))
        return false;
    for (size_t i = 0; i < sizeof(dvt_epoch_roots) / sizeof(dvt_epoch_roots[0]); i++) {
        char marker[64];
        const char *at, *epoch, *slash;
        int n;
        (void)snprintf(marker, sizeof(marker), "/build/bin/%s/epochs/", dvt_epoch_roots[i][0]);
        at = strstr(exe, marker);
        epoch = at ? at + strlen(marker) : NULL;
        slash = epoch ? strchr(epoch, '/') : NULL;
        if (!slash || !dvt_epoch_name_ok(epoch, (size_t)(slash - epoch)))
            continue;
        n = snprintf(out, cap, "%.*s/build/%s/epochs/%.*s/" DVT_IMPL_OBJ,
                     (int)(at - exe), exe, dvt_epoch_roots[i][1],
                     (int)(slash - epoch), epoch);
        if (n > 0 && (size_t)n < cap)
            return true;
    }
    return false;
}

/* A runner copied out of that shape still runs in its checkout, where the
 * build names the current fast epoch. */
static bool dvt_object_current_epoch(char *out, size_t cap)
{
    char epoch[80];
    FILE *file = fopen("build/test-obj/.current-epoch", "rb");
    size_t len = 0;
    bool ok = file && fgets(epoch, sizeof(epoch), file) != NULL;
    if (file)
        (void)fclose(file);
    if (ok)
        len = strcspn(epoch, "\r\n");
    epoch[len] = '\0';
    return dvt_epoch_name_ok(epoch, len) &&
        snprintf(out, cap, "build/test-obj/epochs/%s/" DVT_IMPL_OBJ, epoch) < (int)cap;
}

/* Static TLS bytes of the compiled leaf object, SIZE_MAX when no object of
 * this build can be found or it is not an ELF file; found names the object. */
static size_t dvt_object_tls_bytes(char *found, size_t cap)
{
    char path[PATH_MAX];
    size_t len = 0, tls = SIZE_MAX;
    char *buf;
    found[0] = '\0';
    if (!dvt_object_beside_exe(path, sizeof(path)) &&
        !dvt_object_current_epoch(path, sizeof(path)))
        return SIZE_MAX;
    buf = dvt_read_file(path, 64u * 1024u * 1024u, &len);
    if (!buf)
        return SIZE_MAX;
    tls = dvt_elf_tls_bytes((const unsigned char *)buf, len);
    if (tls != SIZE_MAX)
        (void)snprintf(found, cap, "%s", path);
    free(buf);
    return tls;
}

static int dvt_static_tls_test(void)
{
    int failures = 0;
    TEST("ticketkey: the leaf keeps its static thread-local storage to one pointer") {
        char found[PATH_MAX];
        size_t len, tls, declared;
        char *source = dvt_read_file(DVT_IMPL_SRC, 1024u * 1024u, &len);
        ASSERT(source != NULL);
        declared = dvt_count_token(source, "_Thread_local");
        free(source);
        printf("[thread-local objects declared=%zu] ", declared);
        /* Every host: the source declares exactly one thread-local object. */
        ASSERT_EQ(declared, (size_t)1);
        /* ELF hosts: the compiled object holds at most a few scalars. */
        tls = dvt_object_tls_bytes(found, sizeof(found));
        if (tls == SIZE_MAX) {
            printf("[note: %s not found or not ELF; static TLS not measured] ",
                   DVT_IMPL_OBJ);
            PASS();
        } else {
            printf("[%s static TLS=%zu] ", found, tls);
            ASSERT(tls <= DVT_TLS_MAX_BYTES);
            PASS();
        }
    } _test_next:;
    return failures;
}

int test_devagent_ticketkey(void);
int test_devagent_ticketkey(void)
{
    /* Storage first: its refusal case needs a process that has not keyed a
     * ticket yet, so no memo table exists before it. */
    int failures = dvt_static_tls_test();
    if (failures) return failures;
    failures = dvt_memo_storage_test();
    if (failures) return failures;
    failures = dvt_loss_test();
    if (failures) return failures;
    failures = dvt_large_groups_test();
    if (failures) return failures;
    failures = dvt_referrer_mutation_test();

    TEST("ticketkey: current checkout fits the bounded snapshot") {
        struct agent_impact_snapshot *snapshot = agent_impact_snapshot_create();
        bool captured = snapshot != NULL;
        agent_impact_snapshot_free(snapshot);
        ASSERT(captured);
        PASS();
    }
    if (failures) return failures;

    TEST("ticketkey: the leaf is registered with group,cwd,tip keys") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), DVT_PATH, NULL);
        ASSERT(spec != NULL);
        ASSERT(spec->handler != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "group") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "cwd") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "tip") != NULL);
        PASS();
    }

    TEST("ticketkey: a missing group is BAD_INPUT") {
        struct dvt_call c;
        dvt_begin(&c);
        ASSERT(dvt_run(&c));
        ASSERT(!dvt_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "BAD_INPUT");
        dvt_end(&c);
        PASS();
    }

    TEST("ticketkey: an unknown group names UNKNOWN_GROUP") {
        struct dvt_call c;
        dvt_begin(&c);
        (void)json_push_kv_str(&c.input, "group", "no_such_group");
        ASSERT(dvt_run(&c));
        ASSERT(!dvt_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "UNKNOWN_GROUP");
        dvt_end(&c);
        PASS();
    }

    TEST("ticketkey: the real checkout keys devagent_situation") {
        struct dvt_call c;
        const struct json_value *files;
        char head[256];
        const char *tip_args[] = {"rev-parse", "HEAD", NULL};
        ASSERT(dvt_git(tip_args, head, sizeof(head)));
        ASSERT(dvt_hex40(head));
        dvt_begin(&c);
        (void)json_push_kv_str(&c.input, "group", DVT_GROUP);
        ASSERT(dvt_run(&c));
        ASSERT(dvt_ok(&c));
        ASSERT_STR_EQ(dvt_str(&c, "leaf"), DVT_PATH);
        ASSERT_STR_EQ(dvt_str(&c, "group"), DVT_GROUP);
        ASSERT_STR_EQ(dvt_str(&c, "tip"), head);
        ASSERT_STR_EQ(dvt_str(&c, "harness"), "ticketkey.v1");
        ASSERT(dvt_hex64(dvt_str(&c, "key")));
        ASSERT(dvt_hex64(dvt_str(&c, "epoch")));
        ASSERT(dvt_files_contains(&c, DVT_TEST_FILE));
        ASSERT(dvt_files_contains(&c, DVT_IMPL_FILE));
        ASSERT(dvt_files_sorted(&c));
        files = json_get(&c.reply.data, "files");
        ASSERT(files && files->type == JSON_ARR);
        ASSERT(dvt_int(&c, "files_count") == (int64_t)files->num_children);
        ASSERT(dvt_int(&c, "files_count") >= 2);
        ASSERT(dvt_int(&c, "elapsed_ms") >= 0);
        dvt_end(&c);
        PASS();
    }

    TEST("ticketkey: two calls give the same key") {
        struct dvt_call a;
        struct dvt_call b;
        char key_a[128];
        dvt_begin(&a);
        (void)json_push_kv_str(&a.input, "group", DVT_GROUP);
        ASSERT(dvt_run(&a));
        ASSERT(dvt_ok(&a));
        (void)snprintf(key_a, sizeof(key_a), "%s", dvt_str(&a, "key"));
        dvt_begin(&b);
        (void)json_push_kv_str(&b.input, "group", DVT_GROUP);
        ASSERT(dvt_run(&b));
        ASSERT(dvt_ok(&b));
        ASSERT_STR_EQ(dvt_str(&b, "key"), key_a);
        ASSERT_STR_EQ(dvt_str(&b, "epoch"), dvt_str(&a, "epoch"));
        dvt_end(&a);
        dvt_end(&b);
        PASS();
    }

    TEST("ticketkey: an older tip moves the key when the blob moved") {
        const char *prev_args[] = {"rev-parse", "HEAD~1", NULL};
        char prev[256];
        /* A shallow or single-commit checkout has no HEAD~1: that is a
         * property of the checkout, not of the leaf, so note and pass. */
        if (!dvt_git(prev_args, prev, sizeof(prev))) {
            printf("[note: no HEAD~1 in this checkout; tip comparison "
                   "skipped] ");
            PASS();
        } else {
            const char *blob_now_args[] = {"rev-parse",
                                           "HEAD:" DVT_IMPL_FILE, NULL};
            const char *blob_prev_args[] = {"rev-parse",
                                            "HEAD~1:" DVT_IMPL_FILE, NULL};
            char blob_now[256];
            char blob_prev[256];
            ASSERT(dvt_git(blob_now_args, blob_now, sizeof(blob_now)));
            if (!dvt_git(blob_prev_args, blob_prev, sizeof(blob_prev)) ||
                strcmp(blob_now, blob_prev) == 0) {
                printf("[note: " DVT_IMPL_FILE " unchanged at HEAD~1; "
                       "tip comparison skipped] ");
                PASS();
            } else {
                struct dvt_call now;
                struct dvt_call then;
                char key_now[128];
                dvt_begin(&now);
                (void)json_push_kv_str(&now.input, "group", DVT_GROUP);
                ASSERT(dvt_run(&now));
                ASSERT(dvt_ok(&now));
                (void)snprintf(key_now, sizeof(key_now), "%s",
                               dvt_str(&now, "key"));
                dvt_begin(&then);
                (void)json_push_kv_str(&then.input, "group", DVT_GROUP);
                (void)json_push_kv_str(&then.input, "tip", "HEAD~1");
                ASSERT(dvt_run(&then));
                ASSERT(dvt_ok(&then));
                ASSERT_STR_EQ(dvt_str(&then, "tip"), prev);
                if (strcmp(dvt_str(&then, "key"), key_now) == 0) {
                    printf("[note: key unchanged across a blob move — "
                           "FAIL] ");
                    ASSERT(0);
                }
                dvt_end(&now);
                dvt_end(&then);
                PASS();
            }
        }
    }

_test_next:;
    if (failures == 0)
        printf("test_devagent_ticketkey: all passed\n");
    else
        printf("test_devagent_ticketkey: %d FAILED\n", failures);
    return failures;
}
