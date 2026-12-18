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

#define FJT_STALE \
    "{\"label\":\"dust\",\"source\":\"live\",\"reachable\":true,\"age_s\":120," \
    "\"host\":\"dust\",\"cpus\":64,\"load1_centi\":0,\"jobs_queued\":0," \
    "\"spare_cores_centi\":null,\"spare_rank\":null,\"gpu_count\":1," \
    "\"gpu_available\":true,\"gpu_vram_mb\":65536}"
#define FJT_UNKNOWN \
    "{\"label\":\"old\",\"source\":\"live\",\"reachable\":true,\"age_s\":0," \
    "\"host\":\"old\",\"cpus\":8,\"load1_centi\":null,\"jobs_queued\":null," \
    "\"spare_cores_centi\":null,\"spare_rank\":null}"
#define FJT_READY \
    "{\"label\":\"gpu24\",\"source\":\"live\",\"reachable\":true,\"age_s\":0," \
    "\"spare_cores_centi\":800,\"spare_rank\":1,\"jobs_queued\":2,\"rtt_ms\":10," \
    "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":24576}"

static int fjt_unranked_rows(void)
{
    int failures = 0;
    TEST("dev.fleet.job place: unranked vitals leave a measured peer available") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c, "{\"operation\":\"place\",\"candidates\":["
                         FJT_STALE "," FJT_READY "," FJT_UNKNOWN "]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_int(&c.reply.data, "candidate_count"), 3);
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 1);
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "peer"), "gpu24");
        ASSERT_EQ(fjt_int(fjt_rank(&c, 0), "score"), 598);
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), "stale");
        ASSERT_STR_EQ(fjt_rank_str(&c, 2, "exclude_reason"), "capacity_unknown");
        for (size_t i = 1; i <= 2; i++) {
            const struct json_value *row = fjt_rank(&c, i);
            const struct json_value *spare = json_get(row, "spare_cores_centi");
            ASSERT(spare && spare->type == JSON_NULL);
            ASSERT(!fjt_bool(row, "eligible") && !json_get(row, "score"));
        }
        fjt_end(&c);
        PASS();
    }
    TEST("dev.fleet.job place: no measured row gives no selection") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c, "{\"operation\":\"place\",\"candidates\":["
                         FJT_UNKNOWN "," FJT_STALE "]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_int(&c.reply.data, "eligible_count"), 0);
        const struct json_value *selected = json_get(&c.reply.data, "selected");
        ASSERT(selected && selected->type == JSON_NULL);
        fjt_end(&c);
        PASS();
    }
    TEST("dev.fleet.job place: a stale GPU cannot meet a VRAM requirement") {
        struct fjt_call c;
        ASSERT(fjt_begin(&c, "{\"operation\":\"place\",\"min_vram_mb\":32768,"
                         "\"candidates\":[" FJT_STALE "," FJT_READY "]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
        ASSERT_STR_EQ(fjt_rank_str(&c, 0, "exclude_reason"), "stale");
        ASSERT_STR_EQ(fjt_rank_str(&c, 1, "exclude_reason"), "insufficient_vram");
        fjt_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_unranked_auto(void)
{
    int failures = 0;
    TEST("dev.fleet.job auto: only a measured peer reaches the fake transport") {
        const char *rows[] = {FJT_STALE "," FJT_UNKNOWN, FJT_STALE "," FJT_READY};
        for (size_t i = 0; i < 2; i++) {
            struct fjt_call c;
            char input[2048];
            int n = snprintf(input, sizeof(input),
                "{\"operation\":\"start\",\"peer\":\"auto\",\"peer_binary\":\"/opt/z23-dev\","
                "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                "\"task\":\"build\",\"require_gpu\":true,\"candidates\":[%s]}", rows[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(input));
            ASSERT(fjt_begin(&c, input));
            fjt_transport_calls = 0;
            zcl_fleet_job_set_test_transport(fjt_transport);
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            zcl_fleet_job_set_test_transport(NULL);
            ASSERT_EQ(fjt_transport_calls, i);
            if (i == 0) {
                ASSERT(fjt_error(&c, "NO_ELIGIBLE_PEER"));
            } else {
                ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
                const struct json_value *p = json_get(&c.reply.data, "placement");
                ASSERT_STR_EQ(json_get_str(json_get(p, "selected_peer")), "gpu24");
                ASSERT_EQ(fjt_int(p, "eligible_count"), 1);
                ASSERT_EQ(fjt_int(p, "score"), 598);
            }
            fjt_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int fjt_unranked_malformed(void)
{
    int failures = 0;
    TEST("dev.fleet.job place: raw null capacity and contradictory rows still refuse") {
        static const char *const fields[] = {
            "\"peer\":\"raw\"",
            "\"peer\":\"raw\",\"source\":\"live\",\"age_s\":5,\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":5,\"spare_rank\":1",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":0,\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"cache\",\"age_s\":5,\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":-1,\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":\"5\",\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":5",
            "\"label\":\"x\",\"source\":\"live\",\"spare_rank\":null",
            "\"label\":\"x\",\"source\":\"live\",\"age_s\":5,\"spare_rank\":null,\"jobs_queued\":-1"
        };
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            struct fjt_call c;
            char input[2048];
            int n = snprintf(input, sizeof(input),
                "{\"operation\":\"place\",\"candidates\":[" FJT_READY ","
                "{\"reachable\":true,\"spare_cores_centi\":null,\"host\":\"x\","
                "\"cpus\":8,\"load1_centi\":100,%s}]}", fields[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(input));
            ASSERT(fjt_begin(&c, input));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            ASSERT(fjt_error(&c, "INVALID_CANDIDATES"));
            fjt_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

#undef FJT_READY
#undef FJT_UNKNOWN
#undef FJT_STALE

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

/* ── transport=tunnel: the zero-SSH dispatch lane ──────────────────────
 * The spawn seam sees the mesh terminal connect carrier argv (never ssh);
 * the route seam answers for peers that hold an active pairing. */

static unsigned fjt_tunnel_calls;
static unsigned fjt_route_calls;
static bool fjt_tunnel_ssh_seen;
static bool fjt_far_bundle_ok = true;
static bool fjt_far_bundle_absent;
static bool fjt_far_head_ok = true;
static const char fjt_tunnel_head[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char fjt_wrong_head[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char fjt_wrong_bundle[] =
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char fjt_sent_bundle[] =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

static bool fjt_tunnel_argv_ok(const char *const argv[])
{
    static const char *const exact[] = { "ops", "mesh", "terminal", "connect" };
    static const char *const prefs[] = { "--key_file=", "--route_input=", "--name=", "--exec=" };
    if (!argv[0] || !strcmp(argv[0], "ssh") || argv[9]) return false;
    for (size_t i = 0; i < 4; i++) {
        if (!argv[i + 1] || strcmp(argv[i + 1], exact[i])) return false;
        if (!argv[i + 5] || strncmp(argv[i + 5], prefs[i], strlen(prefs[i]))) return false;
    }
    return true;
}

static int fjt_tunnel_transport(const char *const argv[], char *out, size_t cap,
                                int timeout_ms, bool *timed_out)
{
    char sent[80] = "", bundle_json[96] = "";
    const char *exec, *at;
    (void)timeout_ms;
    *timed_out = false;
    ++fjt_tunnel_calls;
    if (argv[0] && !strcmp(argv[0], "ssh")) fjt_tunnel_ssh_seen = true;
    /* The carrier is the local product binary running mesh terminal
     * connect; the far command rides inside the --exec JSON word. */
    if (!fjt_tunnel_argv_ok(argv)) return -1;
    exec = argv[8] + 7;
    if (!strstr(exec, "\"dev\",\"fleet\",\"job\"")) return -1;
    if (strstr(exec, "\"--operation=cancel\"")) {
        if (!strstr(exec, "\"--job_id=job1\"")) return -1;
        snprintf(out, cap,
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,"
            "\"data\":{\"state\":\"cancelled\",\"job_id\":\"job1\","
            "\"cancelled\":true,\"already_finished\":false,\"rc\":-15}}");
        return 0;
    }
    at = strstr(exec, "--bundle_sha256=");
    if (at && strlen(at + 16) >= 64) {
        memcpy(sent, at + 16, 64);
        sent[64] = 0;
    }
    if (*sent && !fjt_far_bundle_absent)
        snprintf(bundle_json, sizeof bundle_json, ",\"bundle_sha256\":\"%s\"",
                 fjt_far_bundle_ok ? sent : fjt_wrong_bundle);
    snprintf(out, cap,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\",\"ok\":true,"
        "\"data\":{\"state\":\"started\",\"job_id\":\"job1\","
        "\"preflight_head\":\"%s\"%s}}",
        fjt_far_head_ok ? fjt_tunnel_head : fjt_wrong_head, bundle_json);
    return 0;
}

static bool fjt_tunnel_route(const char *peer, char *route_file, size_t cap)
{
    ++fjt_route_calls;
    if (strcmp(peer, "gpu24")) return false;
    snprintf(route_file, cap, "/work/pair/%s-e1/client.json", peer);
    return true;
}

static void fjt_tunnel_arm(void)
{
    fjt_tunnel_calls = 0;
    fjt_route_calls = 0;
    fjt_tunnel_ssh_seen = false;
    fjt_far_bundle_ok = true;
    fjt_far_bundle_absent = false;
    fjt_far_head_ok = true;
    zcl_fleet_job_set_test_transport(fjt_tunnel_transport);
    zcl_fleet_job_set_test_tunnel_route(fjt_tunnel_route);
}

static int fjt_tunnel_positive(void)
{
    int failures = 0;
    TEST("dev.fleet.job tunnel: auto start never invokes ssh and binds the receipt") {
        struct fjt_call c;
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"start\",\"peer\":\"auto\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"transport\":\"tunnel\",\"bundle_sha256\":\"cccccccccccccccccccccccccccccccc"
            "cccccccccccccccccccccccccccccccc\",\"task\":\"build\",\"candidates\":"
            "[{\"peer\":\"cpu-fast\",\"reachable\":true,\"spare_cores_centi\":1600},"
            "{\"peer\":\"gpu24\",\"host_alias\":\"gpu24\",\"slot\":\"/opt/z23-dev\","
            "\"reachable\":true,\"spare_cores_centi\":1800}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_tunnel_calls, 1);
        ASSERT_EQ(fjt_route_calls, 1);
        ASSERT(!fjt_tunnel_ssh_seen);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "peer")), "gpu24");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "peer_binary")), "/opt/z23-dev");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "transport")), "tunnel");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "task")), "build");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "preflight_head")), fjt_tunnel_head);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "bundle_sha256")), fjt_sent_bundle);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "state")), "started");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "job_id")), "job1");
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job tunnel: an explicit paired peer starts with the group bound") {
        struct fjt_call c;
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"transport\":\"tunnel\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"test\",\"group\":\"dev_job\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_tunnel_calls, 1);
        ASSERT_EQ(fjt_route_calls, 1);
        ASSERT(!fjt_tunnel_ssh_seen);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "transport")), "tunnel");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "task")), "test");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "group")), "dev_job");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "preflight_head")), fjt_tunnel_head);
        ASSERT(c.reply.next_count == 1);
        struct json_value next;
        json_init(&next);
        ASSERT(json_read(&next, c.reply.next[0].input_json, strlen(c.reply.next[0].input_json)));
        ASSERT_STR_EQ(json_get_str(json_get(&next, "peer")), "gpu24");
        ASSERT_STR_EQ(json_get_str(json_get(&next, "transport")), "tunnel");
        json_free(&next);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job tunnel: cancel dispatches over the tunnel without ssh") {
        struct fjt_call c;
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"cancel\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"transport\":\"tunnel\",\"job_id\":\"job1\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_tunnel_calls, 1);
        ASSERT_EQ(fjt_route_calls, 1);
        ASSERT(!fjt_tunnel_ssh_seen);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "transport")), "tunnel");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "state")), "cancelled");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "job_id")), "job1");
        ASSERT(json_get_bool(json_get(&c.reply.data, "cancelled")));
        fjt_end(&c);
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"cancel\",\"transport\":\"tunnel\",\"job_id\":\"job1\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        ASSERT_EQ(fjt_tunnel_calls, 0);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job ssh: the receipt records the ssh transport for telemetry") {
        struct fjt_call c;
        fjt_transport_calls = 0;
        zcl_fleet_job_set_test_transport(fjt_transport);
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"start\",\"peer\":\"auto\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"candidates\":"
            "[{\"peer\":\"gpu24\",\"host_alias\":\"gpu24\",\"slot\":\"/opt/z23-dev\","
            "\"reachable\":true,\"spare_cores_centi\":800}]}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_transport_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "peer")), "gpu24");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "transport")), "ssh");
        fjt_end(&c);
        zcl_fleet_job_set_test_transport(NULL);
        PASS();
    }
_test_next:;
    zcl_fleet_job_set_test_transport(NULL);
    zcl_fleet_job_set_test_tunnel_route(NULL);
    return failures;
}

static int fjt_tunnel_fail_closed(void)
{
    int failures = 0;
    TEST("dev.fleet.job tunnel: an unknown transport is refused fail-closed") {
        struct fjt_call c;
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"wait\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"job_id\":\"job1\",\"transport\":\"ftp\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "INVALID_TRANSPORT"));
        ASSERT_EQ(fjt_tunnel_calls, 0);
        ASSERT_EQ(fjt_route_calls, 0);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job tunnel: an unpaired peer refuses before any dispatch") {
        struct fjt_call c;
        fjt_tunnel_arm();
        ASSERT(fjt_begin(&c,
            "{\"operation\":\"start\",\"peer\":\"cpu-fast\",\"peer_binary\":\"/opt/z23-dev\","
            "\"transport\":\"tunnel\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\"}"));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "TUNNEL_PEER_UNPAIRED"));
        ASSERT_EQ(fjt_route_calls, 1);
        ASSERT_EQ(fjt_tunnel_calls, 0);
        ASSERT(!c.reply.next_count);
        fjt_end(&c);
        PASS();
    }

    TEST("dev.fleet.job tunnel: bundle and transport input discipline fails closed") {
        static const char *const inputs[] = {
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"cwd\":\"/work/tree\",\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"bundle_sha256\":\"cccccccccccccccccccccccccccccccc"
            "cccccccccccccccccccccccccccccccc\"}",
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"transport\":\"ssh\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"bundle_sha256\":\"cccccccccccccccccccccccccccccccc"
            "cccccccccccccccccccccccccccccccc\"}",
            "{\"operation\":\"wait\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"job_id\":\"job1\",\"transport\":\"tunnel\",\"bundle_sha256\":"
            "\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"}",
            "{\"operation\":\"place\",\"transport\":\"tunnel\",\"candidates\":\"roster\"}",
            "{\"operation\":\"start\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"bundle_sha256\":\"not-hex\"}",
            "{\"operation\":\"start\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"bundle_sha256\":"
            "\"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\"}"
        };
        fjt_tunnel_arm();
        bool refused = true;
        for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++) {
            struct fjt_call c;
            ASSERT(fjt_begin(&c, inputs[i]));
            zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
            refused &= fjt_error(&c, "INVALID_INPUT");
            fjt_end(&c);
        }
        ASSERT(refused);
        ASSERT_EQ(fjt_tunnel_calls, 0);
        PASS();
    }

    TEST("dev.fleet.job tunnel: a tampered receipt is refused fail-closed") {
        struct fjt_call c;
        static const char input[] =
            "{\"operation\":\"start\",\"peer\":\"gpu24\",\"peer_binary\":\"/opt/z23-dev\","
            "\"transport\":\"tunnel\",\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"task\":\"build\",\"bundle_sha256\":\"cccccccccccccccccccccccccccccccc"
            "cccccccccccccccccccccccccccccccc\"}";
        fjt_tunnel_arm();
        fjt_far_bundle_ok = false;
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c.reply.error.code, "PEER_OUTCOME_UNKNOWN");
        ASSERT(c.reply.error.mutated);
        fjt_end(&c);

        fjt_tunnel_arm();
        fjt_far_bundle_absent = true;
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c.reply.error.code, "PEER_OUTCOME_UNKNOWN");
        fjt_end(&c);

        fjt_tunnel_arm();
        fjt_far_head_ok = false;
        ASSERT(fjt_begin(&c, input));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c.reply.error.code, "PEER_OUTCOME_UNKNOWN");
        fjt_end(&c);
        ASSERT(!fjt_tunnel_ssh_seen);
        PASS();
    }
_test_next:;
    zcl_fleet_job_set_test_transport(NULL);
    zcl_fleet_job_set_test_tunnel_route(NULL);
    return failures;
}

static bool fjt_commit_more(const char *root, char head[128])
{
    const char *commit[] = {"git", "-c", "user.name=Fixture", "-c",
                            "user.email=fixture@example.invalid",
                            "-c", "commit.gpgsign=false", "commit", "-q",
                            "--allow-empty", "-m", "fixture2", NULL};
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    if (zcl_spawn_capture_in_dir_observed(commit, root, head, 128, 15000, NULL) ||
        zcl_spawn_capture_in_dir_observed(rev, root, head, 128, 15000, NULL)) return false;
    head[strcspn(head, "\r\n")] = '\0';
    return true;
}

static int fjt_local_bundle(const char *root)
{
    int failures = 0;
    TEST("dev.fleet.job bundle: a local start verifies the exact commit digest") {
        char head1[128], head2[128], digest1[65], digest2[65];
        struct zcl_dev_job_hooks hooks = { .launch = fjt_launch, .primary_checkout = root };
        ASSERT(fjt_fixture_head(root, head1));
        ASSERT(zcl_fleet_job_bundle_digest(root, head1, digest1));
        ASSERT(fjt_commit_more(root, head2));
        ASSERT(strcmp(head1, head2) != 0);
        ASSERT(zcl_fleet_job_bundle_digest(root, head2, digest2));
        ASSERT(strcmp(digest1, digest2) != 0);
        zcl_dev_job_set_hooks(&hooks);
        fjt_launch_calls = 0;

        struct fjt_call c;
        ASSERT(fjt_begin(&c, "{\"operation\":\"start\",\"task\":\"lint\"}"));
        ASSERT(json_push_kv_str(&c.input, "cwd", root));
        ASSERT(json_push_kv_str(&c.input, "expected_head", head2));
        ASSERT(json_push_kv_str(&c.input, "bundle_sha256", digest1));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(fjt_error(&c, "BUNDLE_MISMATCH"));
        ASSERT_EQ(fjt_launch_calls, 0);
        fjt_end(&c);

        ASSERT(fjt_begin(&c, "{\"operation\":\"start\",\"task\":\"lint\"}"));
        ASSERT(json_push_kv_str(&c.input, "cwd", root));
        ASSERT(json_push_kv_str(&c.input, "expected_head", head2));
        ASSERT(json_push_kv_str(&c.input, "bundle_sha256", digest2));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_launch_calls, 1);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "preflight_head")), head2);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "bundle_sha256")), digest2);
        fjt_end(&c);

        ASSERT(fjt_begin(&c, "{\"operation\":\"start\",\"task\":\"dev-bin\"}"));
        ASSERT(json_push_kv_str(&c.input, "cwd", root));
        ASSERT(json_push_kv_str(&c.input, "expected_head", head2));
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(fjt_launch_calls, 2);
        ASSERT(!json_get(&c.reply.data, "bundle_sha256"));
        fjt_end(&c);
        zcl_dev_job_set_hooks(NULL);
        PASS();
    }
_test_next:;
    zcl_dev_job_set_hooks(NULL);
    return failures;
}

static int fjt_tunnel_bundle_place(void)
{
    int failures = 0;
    char root[512];
    struct fixture_env home = {0}, xdg = {0}, state = {0};
    test_make_tmpdir(root, sizeof root, "fleet_job_bundle", "local");
    if (!root[0] || !fixture_env_save(&home, "HOME") ||
        !fixture_env_save(&xdg, "XDG_STATE_HOME") ||
        !fixture_env_save(&state, "ZCL_STATE_ROOT") ||
        setenv("HOME", root, 1) != 0 || setenv("XDG_STATE_HOME", root, 1) != 0 ||
        setenv("ZCL_STATE_ROOT", root, 1) != 0) {
        ++failures;
        goto _test_next;
    }
    failures += fjt_local_bundle(root);
_test_next:;
    {
        bool restored = fixture_env_restore(&home);
        restored = fixture_env_restore(&xdg) && restored;
        restored = fixture_env_restore(&state) && restored;
        if (!restored) ++failures;
    }
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

int test_dev_fleet_job(void);
int test_dev_fleet_job(void)
{
    int failures = 0;
    failures += fjt_unranked_rows();
    failures += fjt_unranked_auto();
    failures += fjt_unranked_malformed();
    failures += fjt_require_gpu();
    failures += fjt_vram_and_fail_closed();
    failures += fjt_malformed();
    failures += fjt_roster_place();
    failures += fjt_default_and_ties();
    failures += fjt_arch_visibility();
    failures += fjt_remote_rejects_unsafe_words();
    failures += fjt_tunnel_positive();
    failures += fjt_tunnel_fail_closed();
    failures += fjt_tunnel_bundle_place();
    if (!failures) printf("test_dev_fleet_job: all passed\n");
    else printf("test_dev_fleet_job: %d FAILED\n", failures);
    return failures;
}
