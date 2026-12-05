/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * fleet.link.route reads directlink_route_select. Omitted policy stays
 * onion_only. The leaf writes nothing and contacts no peer. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define ROUTE_OBS(transport, reachable, rtt, loss) \
    "{\"transport\":\"" transport "\",\"reachable\":" reachable \
    ",\"rtt_us\":" rtt ",\"loss_pct_x100\":" loss "}"

#define ROUTE_FAST_DIRECTS \
    ROUTE_OBS("direct_udp", "true", "1000", "0") "," \
    ROUTE_OBS("direct_tcp", "true", "1000", "0")

#define ROUTE_ONION ROUTE_OBS("onion", "true", "90000", "0")

static bool route_exec(const char *json, struct json_value *out)
{
    struct json_value input;
    const struct zcl_command_registry *registry = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(registry, "fleet.link.route", NULL);
    const struct zcl_command_context context = {
        .registry = registry,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    char wire[8192];
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_FAILED;
    size_t n;
    json_init(&input);
    json_init(out);
    if (!json || !spec || !json_read(&input, json, strlen(json))) {
        json_free(&input);
        return false;
    }
    n = zcl_command_registry_execute_json(
        registry, spec, &context, &input, false, spec->path, "normal",
        0, 0, NULL, wire, sizeof wire, &exit_code);
    json_free(&input);
    return n > 0 && n < sizeof wire && json_read(out, wire, n);
}

static bool route_refused(const char *json)
{
    struct json_value doc;
    const struct json_value *error;
    const struct json_value *mutated;
    bool ok = false;
    if (route_exec(json, &doc)) {
        error = json_get(&doc, "error");
        mutated = json_get(error, "mutated");
        ok = !json_get_bool(json_get(&doc, "ok")) && error &&
             strcmp(json_get_str(json_get(error, "code")), "INVALID_INPUT") == 0 &&
             mutated && mutated->type == JSON_BOOL && !json_get_bool(mutated);
    }
    if (!ok)
        printf("  refused check failed for %.180s\n", json ? json : "(null)");
    json_free(&doc);
    return ok;
}

static bool route_str_is(const struct json_value *obj, const char *key,
                         const char *expect)
{
    const struct json_value *value = json_get(obj, key);
    if (!expect)
        return value && value->type == JSON_NULL;
    return value && value->type == JSON_STR &&
           strcmp(json_get_str(value), expect) == 0;
}

static bool route_bool_is(const struct json_value *obj, const char *key,
                          bool expect)
{
    const struct json_value *value = json_get(obj, key);
    return value && value->type == JSON_BOOL && json_get_bool(value) == expect;
}

static bool route_i64_is(const struct json_value *obj, const char *key,
                         int64_t expect)
{
    const struct json_value *value = json_get(obj, key);
    return value && value->type == JSON_INT && json_get_int(value) == expect;
}

static bool route_check(const char *json, const char *selected, bool has_route,
                        const char *reason, const char *refusal, bool onion_only,
                        bool probe_due, const char *probe, int64_t next_ms)
{
    struct json_value doc;
    const struct json_value *data = NULL;
    bool ok = false;
    if (route_exec(json, &doc)) {
        data = json_get(&doc, "data");
        ok = json_get_bool(json_get(&doc, "ok")) && data &&
             route_str_is(data, "schema", "zcl.fleet_link_route.v1") &&
             route_str_is(data, "selected", selected) &&
             route_bool_is(data, "has_route", has_route) &&
             route_str_is(data, "reason", reason) &&
             route_str_is(data, "policy_refusal", refusal) &&
             route_bool_is(data, "onion_only_enforced", onion_only) &&
             route_bool_is(data, "probe_due", probe_due) &&
             route_str_is(data, "probe_transport", probe) &&
             route_i64_is(data, "next_probe_at_ms", next_ms);
    }
    if (!ok)
        printf("  route check failed for %.180s\n", json ? json : "(null)");
    json_free(&doc);
    return ok;
}

static int route_contract(void)
{
    int failures = 0;
    TEST_CASE("fleet.link.route is a ready read with the route handler") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "fleet.link.route", NULL);
        ASSERT(spec != NULL);
        ASSERT_EQ(spec->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(spec->risk, ZCL_COMMAND_RISK_READ);
        ASSERT(spec->handler == zcl_native_handle_fleet_link_route);
        ASSERT(spec->latency < ZCL_COMMAND_LATENCY_BACKGROUND);
        ASSERT_EQ(spec->required_capabilities, ZCL_COMMAND_CAP_NONE);
    } TEST_END
    return failures;
}

static int route_privacy(void)
{
    int failures = 0;
    TEST_CASE("fleet.link.route onion_only ignores faster direct samples") {
        ASSERT(route_check(
            "{\"samples\":[" ROUTE_FAST_DIRECTS "," ROUTE_ONION "]}",
            "onion", true, "policy_onion_only", "scope_off", true, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"onion_only\",\"scope\":\"inter_fleet\",\"samples\":["
            ROUTE_FAST_DIRECTS "," ROUTE_ONION "]}",
            "onion", true, "policy_onion_only", "scope_off", true, false, NULL, 0));
        ASSERT(route_check(
            "{\"samples\":[" ROUTE_FAST_DIRECTS "]}",
            NULL, false, "all_unreachable", "scope_off", true, false, NULL, 0));
    } TEST_END
    return failures;
}

static int route_ladder(void)
{
    int failures = 0;
    TEST_CASE("fleet.link.route ranks directs and fails over when udp is unhealthy") {
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":["
            ROUTE_FAST_DIRECTS ","
            ROUTE_OBS("relay", "true", "40000", "0") "," ROUTE_ONION "]}",
            "direct_udp", true, "selected_direct_udp", "allow", false, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"scope\":\"inter_fleet\",\"samples\":["
            ROUTE_FAST_DIRECTS "," ROUTE_ONION "]}",
            "direct_udp", true, "selected_direct_udp", "allow", false, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":["
            ROUTE_OBS("direct_udp", "true", "1000", "2000") ","
            ROUTE_OBS("direct_tcp", "true", "5000", "0") "," ROUTE_ONION "]}",
            "direct_tcp", true, "selected_direct_tcp", "allow", false, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"now_ms\":10000,\"samples\":["
            "{\"transport\":\"direct_udp\",\"reachable\":true,\"rtt_us\":1000,"
            "\"loss_pct_x100\":0,\"failures\":1},"
            ROUTE_OBS("direct_tcp", "true", "5000", "0") "," ROUTE_ONION "]}",
            "direct_tcp", true, "selected_direct_tcp", "allow", false, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":["
            ROUTE_OBS("direct_udp", "false", "1000", "0") ","
            ROUTE_OBS("direct_tcp", "false", "1000", "0") ","
            ROUTE_OBS("relay", "true", "40000", "0") "," ROUTE_ONION "]}",
            "relay", true, "fallback_relay", "allow", false, true, "direct_udp", 10000));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":[" ROUTE_ONION "]}",
            "onion", true, "fallback_onion", "allow", false, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"now_ms\":10000,\"samples\":["
            "{\"transport\":\"direct_udp\",\"reachable\":true,\"rtt_us\":1000,"
            "\"loss_pct_x100\":0,\"failures\":1}," ROUTE_ONION "]}",
            "onion", true, "fallback_onion", "allow", false, false, NULL, 11000));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":"
            "\"[{\\\"transport\\\":\\\"direct_udp\\\",\\\"reachable\\\":true,"
            "\\\"rtt_us\\\":1000,\\\"loss_pct_x100\\\":0}]\"}",
            "direct_udp", true, "selected_direct_udp", "allow", false, false, NULL, 0));
    } TEST_END
    return failures;
}

static int route_refusal(void)
{
    int failures = 0;
    TEST_CASE("fleet.link.route refuses direct when unpaired, joining, or down") {
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"paired\":false,\"samples\":["
            ROUTE_FAST_DIRECTS "," ROUTE_ONION "]}",
            "onion", true, "policy_onion_only", "not_paired", true, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"join_in_progress\":true,\"samples\":["
            ROUTE_FAST_DIRECTS "," ROUTE_ONION "]}",
            "onion", true, "policy_onion_only", "join_in_progress", true, false, NULL, 0));
        ASSERT(route_check(
            "{\"policy\":\"direct_allowed\",\"samples\":["
            ROUTE_OBS("direct_udp", "false", "1000", "0") ","
            ROUTE_OBS("direct_tcp", "false", "1000", "0") ","
            ROUTE_OBS("relay", "false", "1000", "0") ","
            ROUTE_OBS("onion", "false", "1000", "0") "]}",
            NULL, false, "all_unreachable", "allow", false, true, "direct_udp", 10000));
        ASSERT(route_check("{}", NULL, false, "all_unreachable",
                           "scope_off", true, false, NULL, 0));
        ASSERT(route_check("{\"samples\":[]}", NULL, false, "all_unreachable",
                           "scope_off", true, false, NULL, 0));
    } TEST_END
    return failures;
}

static int route_malformed(void)
{
    int failures = 0;
    static const char *const bad[] = {
        "{\"policy\":\"nope\"}",
        "{\"policy\":\"\"}",
        "{\"policy\":1}",
        "{\"policy\":null}",
        "{\"scope\":\"wide\"}",
        "{\"paired\":\"yes\"}",
        "{\"join_in_progress\":1}",
        "{\"now_ms\":0}",
        "{\"now_ms\":-5}",
        "{\"now_ms\":\"10000\"}",
        "{\"now_ms\":1.5}",
        "{\"peer\":\"abc\"}",
        "{\"policy\":\"onion_only\",\"policy\":\"direct_allowed\"}",
        "{\"samples\":{}}",
        "{\"samples\":null}",
        "{\"samples\":[1]}",
        "{\"samples\":\"not-json\"}",
        "{\"samples\":\"{}\"}",
        "{\"samples\":\"\"}",
        "{\"samples\":[{\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":0}]}",
        "{\"samples\":[{\"transport\":\"quic\",\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":0}]}",
        "{\"samples\":[{\"transport\":\"direct_udp\",\"reachable\":\"yes\",\"rtt_us\":1,\"loss_pct_x100\":0}]}",
        "{\"samples\":[{\"transport\":\"direct_udp\",\"reachable\":true,\"rtt_us\":-1,\"loss_pct_x100\":0}]}",
        "{\"samples\":[{\"transport\":\"direct_udp\",\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":10001}]}",
        "{\"samples\":[{\"transport\":\"onion\",\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":0,\"failures\":33}]}",
        "{\"samples\":[{\"transport\":\"onion\",\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":0,\"observed_at_ms\":10001}]}",
        "{\"samples\":[{\"transport\":\"onion\",\"reachable\":true,\"rtt_us\":1,\"loss_pct_x100\":0,\"extra\":1}]}",
    };
    TEST_CASE("fleet.link.route malformed input fails closed") {
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
            ASSERT(route_refused(bad[i]));
    } TEST_END
    return failures;
}

static bool route_too_many(char *buf, size_t cap)
{
    size_t n = 0;
    int wr = snprintf(buf, cap, "{\"samples\":[");
    if (wr < 0 || (size_t)wr >= cap)
        return false;
    n = (size_t)wr;
    for (int i = 0; i < 33; i++) {
        wr = snprintf(buf + n, cap - n,
                      "%s{\"transport\":\"onion\",\"reachable\":false,"
                      "\"rtt_us\":0,\"loss_pct_x100\":0}",
                      i ? "," : "");
        if (wr < 0 || (size_t)wr >= cap - n)
            return false;
        n += (size_t)wr;
    }
    wr = snprintf(buf + n, cap - n, "]}");
    return wr > 0 && (size_t)wr < cap - n;
}

static int route_bounds(void)
{
    int failures = 0;
    char buf[4096];
    TEST_CASE("fleet.link.route rejects more than 32 samples") {
        ASSERT(route_too_many(buf, sizeof buf));
        ASSERT(route_refused(buf));
    } TEST_END
    return failures;
}

int test_fleet_link(void)
{
    int failures = 0;
    failures += route_contract();
    failures += route_privacy();
    failures += route_ladder();
    failures += route_refusal();
    failures += route_malformed();
    failures += route_bounds();
    return failures;
}
