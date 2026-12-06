/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: GPU-aware dev.fleet.job placement constraints and telemetry. */
#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_dev_fleet_job.h"
#include "command/native_dev_job.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "test/fixture_environment.h"
#include "util/spawn.h"

struct fjt_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static unsigned fjt_transport_calls;

static int fjt_transport(const char *const argv[], char *out, size_t cap,
                         int timeout_ms, bool *timed_out)
{
    (void)timeout_ms;
    ++fjt_transport_calls;
    *timed_out = false;
    if (strcmp(argv[6], "gpu24") || strcmp(argv[7], "/opt/z23-dev")) return -1;
    static const char response[] =
        "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,"
        "\"data\":{\"state\":\"started\",\"job_id\":\"job1\","
        "\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    snprintf(out, cap, "%s", response);
    return 0;
}

static bool fjt_begin(struct fjt_call *c, const char *input)
{
    json_init(&c->input);
    memset(&c->request, 0, sizeof c->request);
    zcl_command_reply_init(&c->reply, "zcl.dev_job.v1");
    if (!json_read(&c->input, input, strlen(input))) return false;
    c->request.input = &c->input;
    return true;
}

static void fjt_end(struct fjt_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static const struct json_value *fjt_rank(const struct fjt_call *c, size_t i)
{
    return json_at(json_get(&c->reply.data, "ranking"), i);
}

static const char *fjt_rank_str(const struct fjt_call *c, size_t i, const char *key)
{
    const char *s = json_get_str(json_get(fjt_rank(c, i), key));
    return s ? s : "";
}

static int64_t fjt_int(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool fjt_bool(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool fjt_error(const struct fjt_call *c, const char *code)
{
    return c->reply.status != ZCL_COMMAND_STATUS_PASSED &&
           !c->reply.error.mutated && !strcmp(c->reply.error.code, code);
}

static const char fjt_gpu_rows[] =
    "[{\"peer\":\"cpu-fast\",\"reachable\":true,\"spare_cores_centi\":1600},"
    "{\"peer\":\"gpu8\",\"host_alias\":\"gpu8\",\"slot\":\"/opt/z23-dev\","
    "\"reachable\":true,\"spare_cores_centi\":1200,\"gpu_count\":1,"
    "\"gpu_available\":true,\"gpu_vram_mb\":8192},"
    "{\"peer\":\"gpu24\",\"host_alias\":\"gpu24\",\"slot\":\"/opt/z23-dev\","
    "\"reachable\":true,\"spare_cores_centi\":800,\"gpu_count\":1,"
    "\"gpu_available\":true,\"gpu_vram_mb\":24576}]";

static const char fjt_no_gpu_rows[] =
    "[{\"peer\":\"cpu-fast\",\"reachable\":true,\"spare_cores_centi\":1600,"
    "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\",\"gpu_vram_mb\":null},"
    "{\"peer\":\"gpu8\",\"reachable\":true,\"spare_cores_centi\":1200,"
    "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\",\"gpu_vram_mb\":null},"
    "{\"peer\":\"gpu24\",\"reachable\":true,\"spare_cores_centi\":800,"
    "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\",\"gpu_vram_mb\":null}]";

static int fjt_require_gpu(void)
{
    int failures = 0;
    TEST("dev.fleet.job GPU placement: require_gpu skips faster CPU-only rows") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"require_gpu\":true,\"candidates\":"
            "[{\"peer\":\"cpu-fast\",\"reachable\":true,\"spare_cores_centi\":1600},"
            "{\"peer\":\"gpu\",\"reachable\":true,\"spare_cores_centi\":800,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":24576}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&c.reply.data, "selected"), "peer")), "gpu");
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 1);
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), "no_gpu");
        ASSERT(fjt_bool(fjt_rank(&c, 0), "gpu_available"));
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_count"), 1);
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_vram_mb"), 24576);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job GPU placement: auto start selects the GPU peer") {
        struct fjt_call c;
        fjt_transport_calls = 0;
        zcl_fleet_job_set_test_transport(fjt_transport);
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"start\",\"peer\":\"auto\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"require_gpu\":true,\"include_local\":true,\"candidates\":"
            "[{\"peer\":\"cpu-fast\",\"reachable\":true,\"spare_cores_centi\":1600,"
            "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\",\"gpu_vram_mb\":null},"
            "{\"peer\":\"gpu24\",\"slot\":\"/opt/z23-dev\",\"reachable\":true,\"source\":\"local\","
            "\"arch\":\"x86_64\",\"spare_cores_centi\":800,\"gpu_count\":1,"
            "\"gpu_available\":true,\"gpu_vendor\":\"nvidia\",\"gpu_vram_mb\":24576}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_transport_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "peer")), "gpu24");
        const struct json_value *placement = json_get(&c.reply.data, "placement");
        ASSERT_STR_EQ(json_get_str(json_get(placement, "selected_peer")), "gpu24");
        ASSERT_STR_EQ(json_get_str(json_get(placement, "arch")), "x86_64");
        ASSERT(fjt_bool(placement, "gpu_available"));
        ASSERT_EQ(fjt_int(placement, "gpu_count"), 1);
        ASSERT_EQ(fjt_int(placement, "gpu_vram_mb"), 24576);
        fjt_end(&c);
        zcl_fleet_job_set_test_transport(NULL);
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_vram_and_fail_closed(void)
{
    int failures = 0;
    TEST("dev.fleet.job GPU placement: min_vram_mb selects sufficient memory") {
        struct fjt_call c;
        char input[2048];
        ASSERT(snprintf(input, sizeof input,
            "{\"operation\":\"place\",\"min_vram_mb\":16000,\"candidates\":%s}",
            fjt_gpu_rows) > 0);
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&c.reply.data, "selected"), "peer")), "gpu24");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "peer"), "cpu-fast");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), "no_gpu");
        ASSERT_STR_EQ(fjt_rank_str(&c, 2, "peer"), "gpu8");
        ASSERT_STR_EQ(fjt_rank_str(&c, 2, "exclude_reason"), "insufficient_vram");
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job GPU placement: no qualifying row fails closed") {
        static const struct { const char *constraint, *first, *second, *third; } cases[] = {
            {"\"require_gpu\":true", "no_gpu", "no_gpu", "no_gpu"},
            {"\"min_vram_mb\":32768", "no_gpu", "insufficient_vram", "insufficient_vram"},
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
            struct fjt_call c;
            char input[2048];
            ASSERT(snprintf(input, sizeof input,
                "{\"operation\":\"place\",%s,\"candidates\":%s}",
                cases[i].constraint, i == 0 ? fjt_no_gpu_rows : fjt_gpu_rows) > 0);
            ASSERT(fjt_begin(&c, input));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
            ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 0);
            ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), cases[i].first);
            ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), cases[i].second);
            ASSERT_STR_EQ(fjt_rank_str(&c, 2, "exclude_reason"), cases[i].third);
            fjt_end(&c);
        }
        PASS();
    }

    TEST("dev.fleet.job GPU placement: unknown VRAM follows the constraint") {
        static const char row[] =
            "{\"peer\":\"gpu\",\"reachable\":true,\"spare_cores_centi\":800,"
            "\"gpu_count\":2,\"gpu_available\":true,\"gpu_vendor\":\"amd\","
            "\"gpu_vram_mb\":null}";
        struct fjt_call c;
        char input[1024];
        ASSERT(snprintf(input, sizeof input,
            "{\"operation\":\"place\",\"require_gpu\":true,\"candidates\":[%s]}", row) > 0);
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&c.reply.data, "selected"), "peer")), "gpu");
        ASSERT(fjt_bool(fjt_rank(&c, 0), "gpu_available"));
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_count"), 2);
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_vram_mb"), 0);
        fjt_end(&c);
        ASSERT(snprintf(input, sizeof input,
            "{\"operation\":\"place\",\"min_vram_mb\":1,\"candidates\":[%s]}", row) > 0);
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), "insufficient_vram");
        fjt_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_malformed(void)
{
    int failures = 0;
    TEST("dev.fleet.job GPU placement: malformed candidate telemetry is refused") {
        static const char *const fields[] = {
            "\"gpu_count\":-1", "\"gpu_count\":257", "\"gpu_count\":true",
            "\"gpu_available\":-1", "\"gpu_available\":257", "\"gpu_available\":\"yes\"",
            "\"gpu_available\":123", "\"gpu_available\":true",
            "\"gpu_count\":1,\"gpu_available\":false", "\"gpu_count\":0,\"gpu_available\":true",
            "\"gpu_vram_mb\":-1", "\"gpu_vram_mb\":16777217", "\"gpu_vram_mb\":\"8192\"",
            "\"gpu_vram_mb\":8192", "\"gpu_count\":0,\"gpu_vram_mb\":8192",
        };
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
            struct fjt_call c;
            char input[1024];
            ASSERT(snprintf(input, sizeof input,
                "{\"operation\":\"place\",\"candidates\":[{\"peer\":\"bad\","
                "\"reachable\":true,\"spare_cores_centi\":800,%s}]}", fields[i]) > 0);
            ASSERT(fjt_begin(&c, input));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "INVALID_CANDIDATES"));
            fjt_end(&c);
        }
        PASS();
    }

    TEST("dev.fleet.job placement: only the exact roster sentinel is special") {
        static const char *const candidates[] = {"bogus", "{}", ""};
        for (size_t i = 0; i < sizeof candidates / sizeof candidates[0]; ++i) {
            struct fjt_call c;
            char input[256];
            ASSERT(snprintf(input, sizeof input,
                "{\"operation\":\"place\",\"candidates\":\"%s\"}", candidates[i]) > 0);
            ASSERT(fjt_begin(&c, input));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "INVALID_CANDIDATES"));
            fjt_end(&c);
        }
        PASS();
    }

    TEST("dev.fleet.job GPU placement: invalid constraints are refused") {
        static const char *const constraints[] = {
            "\"require_gpu\":1", "\"require_gpu\":\"true\"",
            "\"min_vram_mb\":true", "\"min_vram_mb\":1.5",
            "\"min_vram_mb\":-1", "\"min_vram_mb\":1048577",
            "\"include_local\":1", "\"include_local\":\"true\"", "\"include_local\":null",
        };
        for (size_t i = 0; i < sizeof constraints / sizeof constraints[0]; ++i) {
            struct fjt_call c;
            char input[1024];
            ASSERT(snprintf(input, sizeof input,
                "{\"operation\":\"place\",%s,\"candidates\":[]}", constraints[i]) > 0);
            ASSERT(fjt_begin(&c, input));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "INVALID_INPUT"));
            fjt_end(&c);
        }
        PASS();
    }

    TEST("dev.fleet.job GPU placement: non-placement operations reject constraints") {
        static const char *const inputs[] = {
            "{\"operation\":\"wait\",\"job_id\":\"job1\",\"require_gpu\":false}",
            "{\"operation\":\"wait\",\"job_id\":\"job1\",\"min_vram_mb\":0}",
            "{\"operation\":\"wait\",\"peer\":\"auto\",\"job_id\":\"job1\",\"include_local\":false}",
            "{\"operation\":\"start\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"include_local\":true}",
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"include_local\":true}",
            "{\"operation\":\"start\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"require_gpu\":true}",
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"min_vram_mb\":1}",
        };
        for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; ++i) {
            struct fjt_call c;
            ASSERT(fjt_begin(&c, inputs[i]));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "INVALID_INPUT"));
            fjt_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_roster_local_place(void)
{
    int failures = 0;
    struct fjt_call c, live;
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "fleet.vitals.table", NULL);
    TEST("dev.fleet.job placement: opt-in ranks live local arch and GPU telemetry") {
        ASSERT(spec && spec->handler);
        ASSERT(fjt_begin(&live, "{\"machines\":\"roster\"}"));
        live.request.spec = spec;
        live.request.invoked_name = spec->path;
        spec->handler(&live.request, &live.reply);
        ASSERT(live.reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *row = json_at(json_get(&live.reply.data, "rows"), 0);
        const char *arch = json_get_str(json_get(row, "arch"));
        ASSERT(arch && *arch);
        ASSERT_STR_EQ(json_get_str(json_get(row, "source")), "local");
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":\"roster\",\"include_local\":true}"));
        ASSERT(json_push_kv_str(&c.input, "required_arch", arch));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_int(&c.reply.data, "candidate_count"), 1);
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 1);
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "peer"), json_get_str(json_get(row, "label")));
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "arch"), arch);
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_count"), fjt_int(row, "gpu_count"));
        ASSERT_EQ(fjt_bool(fjt_rank(&c, 0), "gpu_available"), fjt_bool(row, "gpu_available"));
        int64_t vram = fjt_int(row, "gpu_vram_mb");
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "gpu_vram_mb"), vram < 0 ? 0 : vram);
        fjt_end(&c);
        fjt_end(&live);
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_roster_local_constraints(void)
{
    int failures = 0;
    TEST("dev.fleet.job placement: the local row obeys GPU, VRAM and arch constraints") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":\"roster\",\"include_local\":true,"
            "\"require_gpu\":true}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT_EQ(fjt_int(&c.reply.data, "candidate_count"), 1);
        bool gpu = fjt_bool(fjt_rank(&c, 0), "gpu_available");
        int64_t vram = fjt_int(fjt_rank(&c, 0), "gpu_vram_mb");
        ASSERT(gpu ? c.reply.status == ZCL_COMMAND_STATUS_PASSED : fjt_error(&c, "NO_ELIGIBLE_PEER"));
        if (!gpu) ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), "no_gpu");
        fjt_end(&c);

        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":\"roster\",\"include_local\":true}"));
        int64_t min_vram = vram < 1048576 ? vram + 1 : 1048576;
        ASSERT(json_push_kv_int(&c.input, "min_vram_mb", min_vram));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        if (gpu && vram >= min_vram) {
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        } else {
            ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
            ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), gpu ? "insufficient_vram" : "no_gpu");
        }
        fjt_end(&c);

        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":\"roster\",\"include_local\":true,"
            "\"require_gpu\":true,\"required_arch\":\"fixture-arch-mismatch\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), "arch_mismatch");
        fjt_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static unsigned fjt_launch_calls;

static bool fjt_launch(const char *id)
{
    ++fjt_launch_calls;
    return zcl_dev_job_id_valid(id);
}

static bool fjt_fixture_head(const char *root, char head[128])
{
    const char *init[] = {"git", "init", "-q", NULL};
    const char *commit[] = {"git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                            "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty",
                            "-m", "fixture", NULL};
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    if (zcl_spawn_capture_in_dir_observed(init, root, head, 128, 15000, NULL) ||
        zcl_spawn_capture_in_dir_observed(commit, root, head, 128, 15000, NULL) ||
        zcl_spawn_capture_in_dir_observed(rev, root, head, 128, 15000, NULL)) return false;
    head[strcspn(head, "\r\n")] = '\0';
    return true;
}

static int fjt_roster_local_start(const char *root)
{
    int failures = 0;
    TEST("dev.fleet.job auto start: live local winner checks HEAD and launches locally") {
        char head[128];
        ASSERT(fjt_fixture_head(root, head));
        struct zcl_dev_job_hooks hooks = { .launch = fjt_launch, .primary_checkout = root };
        zcl_dev_job_set_hooks(&hooks);
        zcl_fleet_job_set_test_transport(fjt_transport);
        fjt_transport_calls = 0;
        fjt_launch_calls = 0;
        const char *input = "{\"operation\":\"start\",\"peer\":\"auto\",\"include_local\":true,"
                            "\"task\":\"lint\"}";
        struct fjt_call c;
        ASSERT(fjt_begin(&c, input));
        ASSERT(json_push_kv_str(&c.input, "cwd", root));
        ASSERT(json_push_kv_str(&c.input, "expected_head", "0000000000000000000000000000000000000000"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "SOURCE_MISMATCH"));
        ASSERT(!json_get(&c.reply.data, "placement"));
        ASSERT_EQ(fjt_launch_calls, 0);
        ASSERT_EQ(fjt_transport_calls, 0);
        fjt_end(&c);

        ASSERT(fjt_begin(&c, input));
        ASSERT(json_push_kv_str(&c.input, "cwd", root));
        ASSERT(json_push_kv_str(&c.input, "expected_head", head));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_launch_calls, 1);
        ASSERT_EQ(fjt_transport_calls, 0);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "preflight_head")), head);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "state")), "started");
        const struct json_value *placement = json_get(&c.reply.data, "placement");
        ASSERT(fjt_bool(placement, "auto_selected"));
        ASSERT_EQ(fjt_int(placement, "eligible_count"), 1);
        ASSERT_EQ(fjt_int(placement, "considered_count"), 1);
        ASSERT(json_get_str(json_get(placement, "selected_peer")));
        ASSERT(json_get_str(json_get(placement, "arch")));
        ASSERT(json_get_str(json_get(placement, "reason")));
        ASSERT(json_get(placement, "score"));
        fjt_end(&c);
        PASS();
    }
_test_next:;
    zcl_fleet_job_set_test_transport(NULL);
    zcl_dev_job_set_hooks(NULL);
    return failures;
}

static int fjt_roster_place(void)
{
    int failures = 0;
    char root[512];
    struct fixture_env home = {0}, xdg = {0}, state = {0};
    test_make_tmpdir(root, sizeof root, "fleet_job_roster", "empty");
    if (!root[0] || !fixture_env_save(&home, "HOME") ||
        !fixture_env_save(&xdg, "XDG_STATE_HOME") ||
        !fixture_env_save(&state, "ZCL_STATE_ROOT") ||
        setenv("HOME", root, 1) != 0 || setenv("XDG_STATE_HOME", root, 1) != 0 ||
        setenv("ZCL_STATE_ROOT", root, 1) != 0) {
        ++failures;
        goto _test_next;
    }
    TEST("dev.fleet.job placement: roster discovery is read-only on an empty local roster") {
        struct fjt_call c;
        fjt_transport_calls = 0;
        ASSERT(fjt_begin(&c, "{\"operation\":\"place\",\"candidates\":\"roster\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "candidates_source")), "roster");
        ASSERT_EQ(fjt_int(&c.reply.data, "candidate_count"), 0);
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 0);
        const struct json_value *selected = json_get(&c.reply.data, "selected");
        ASSERT(selected && selected->type == JSON_NULL);
        ASSERT_EQ(fjt_transport_calls, 0);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job placement: roster GPU constraints retain the no-eligible contract") {
        struct fjt_call c;
        fjt_transport_calls = 0;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":\"roster\","
            "\"require_gpu\":true,\"min_vram_mb\":16384,\"include_local\":false}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
        ASSERT(!c.reply.error.mutated);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "candidates_source")), "roster");
        ASSERT_EQ(fjt_int(&c.reply.data, "candidate_count"), 0);
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 0);
        ASSERT_EQ(fjt_transport_calls, 0);
        fjt_end(&c);
        PASS();
    }
_test_next:;
    if (!failures) {
        failures += fjt_roster_local_place();
        failures += fjt_roster_local_constraints();
        failures += fjt_roster_local_start(root);
    }
    bool restored = fixture_env_restore(&home);
    restored = fixture_env_restore(&xdg) && restored;
    restored = fixture_env_restore(&state) && restored;
    if (!restored) ++failures;
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

static int fjt_default_and_ties(void)
{
    int failures = 0;
    TEST("dev.fleet.job GPU placement: default CPU order is unchanged") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"candidates\":"
            "[{\"peer\":\"gpu\",\"reachable\":true,\"spare_cores_centi\":800,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":24576},"
            "{\"peer\":\"cpu\",\"reachable\":true,\"spare_cores_centi\":1200}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "peer"), "cpu");
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "score"), 1200);
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "peer"), "gpu");
        ASSERT_EQ(fjt_int(fjt_rank(&c, 1), "score"), 800);
        ASSERT(!json_get(fjt_rank(&c, 0), "gpu_available"));
        ASSERT(fjt_bool(fjt_rank(&c, 1), "gpu_available"));
        ASSERT_EQ(fjt_int(fjt_rank(&c, 1), "gpu_count"), 1);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job GPU placement: GPU ranking keeps deterministic ties") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"require_gpu\":true,\"candidates\":"
            "[{\"peer\":\"first\",\"reachable\":true,\"spare_cores_centi\":800,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":8192},"
            "{\"peer\":\"second\",\"reachable\":true,\"spare_cores_centi\":800,"
            "\"gpu_count\":2,\"gpu_available\":true,\"gpu_vram_mb\":24576}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "peer"), "first");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "peer"), "second");
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job GPU placement: registry admits both constraints") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.fleet.job", NULL);
        struct fjt_call c;
        char why[256];
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"require_gpu\":true,\"min_vram_mb\":16000,\"include_local\":true,"
            "\"candidates\":[{\"peer\":\"gpu\",\"reachable\":true,"
            "\"spare_cores_centi\":800,\"gpu_count\":1,\"gpu_available\":true,"
            "\"gpu_vram_mb\":24576}]}"));
        ASSERT(spec && zcl_command_registry_input_validate(spec, &c.input, why, sizeof why));
        fjt_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_arch_visibility(void)
{
    int failures = 0;
    TEST("dev.fleet.job placement: ranking and selected expose candidate arch") {
        struct fjt_call c;
        const struct json_value *selected;
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"place\",\"required_arch\":\"x86_64\",\"candidates\":["
            "{\"peer\":\"match\",\"arch\":\"x86_64\",\"reachable\":true,"
            "\"spare_cores_centi\":800},"
            "{\"peer\":\"mismatch\",\"arch\":\"aarch64\",\"reachable\":true,"
            "\"spare_cores_centi\":1600},"
            "{\"peer\":\"legacy\",\"reachable\":true,\"spare_cores_centi\":1200}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        selected = json_get(&c.reply.data, "selected");
        ASSERT_STR_EQ(json_get_str(json_get(selected, "arch")), "x86_64");
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "arch"), "x86_64");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "peer"), "mismatch");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "arch"), "aarch64");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), "arch_mismatch");
        ASSERT_STR_EQ(fjt_rank_str(&c, 2, "peer"), "legacy");
        ASSERT(!json_get(fjt_rank(&c, 2), "arch"));
        fjt_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static bool fjt_reject_remote(const char *op, const char *fields)
{
    char input[768];
    int n = snprintf(input, sizeof input, "{\"operation\":\"%s\",%s}", op, fields);
    struct fjt_call c;
    if (n < 0 || (size_t)n >= sizeof input || !fjt_begin(&c, input))
        return false;
    zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
    bool refused = fjt_error(&c, "INVALID_INPUT");
    fjt_end(&c);
    return refused;
}

static int fjt_remote_rejects_unsafe_words(void)
{
    int failures = 0;
    TEST("dev.fleet.job rejects unsafe remote words before invoking SSH") {
        static const char *const waits[] = {
            "\"peer\":\"-oProxyCommand\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"user@host\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"host..local\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"host;true\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"host\",\"peer_binary\":\"/opt/../z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"host\",\"peer_binary\":\"/opt/$(true)/z23-dev\",\"job_id\":\"job1\"",
            "\"peer\":\"host\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\\ntrue\"",
            "\"peer\":\"host\",\"peer_binary\":\"/opt/z23-dev\",\"job_id\":\"job1\",\"timeout_s\":231"
        };
        const char *prefix = "\"peer\":\"host\",\"peer_binary\":\"/opt/z23-dev\","
                             "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",";
        char start[512];
        fjt_transport_calls = 0;
        zcl_fleet_job_set_test_transport(fjt_transport);
        bool refused = true;
        for (size_t i = 0; i < sizeof waits / sizeof waits[0]; i++)
            refused &= fjt_reject_remote("wait", waits[i]);
        snprintf(start, sizeof start, "%s\"cwd\":\"/work/tree;true\",\"task\":\"build\"", prefix);
        refused &= fjt_reject_remote("start", start);
        snprintf(start, sizeof start, "%s\"cwd\":\"/work/tree\",\"task\":\"build;true\"", prefix);
        refused &= fjt_reject_remote("start", start);
        snprintf(start, sizeof start, "%s\"cwd\":\"/work/tree\",\"task\":\"test\","
                 "\"group\":\"dev_fleet_job;true\"", prefix);
        refused &= fjt_reject_remote("start", start);
        zcl_fleet_job_set_test_transport(NULL);
        ASSERT(refused);
        ASSERT_EQ(fjt_transport_calls, 0);
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_fleet_job(void);
int test_dev_fleet_job(void)
{
    int failures = 0;
    failures += fjt_require_gpu();
    failures += fjt_vram_and_fail_closed();
    failures += fjt_malformed();
    failures += fjt_roster_place();
    failures += fjt_default_and_ties();
    failures += fjt_arch_visibility();
    failures += fjt_remote_rejects_unsafe_words();
    if (!failures) printf("test_dev_fleet_job: all passed\n");
    else printf("test_dev_fleet_job: %d FAILED\n", failures);
    return failures;
}
