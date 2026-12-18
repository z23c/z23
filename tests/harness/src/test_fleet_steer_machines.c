/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: pure machine projection contracts; no fleet services or state. */
#include "command/native_fleet_steer_machines.h"
#include "command/native_command.h"
#include "config/cli_lane_defaults.h"
#include "controllers/rpc_client.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "crypto/ed25519.h"
#include "command/native_devagent_mail_projection.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include "test/test_core.h"
#include <sys/stat.h>
#include <unistd.h>
#endif

#define FM_CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "machine projection:%d: %s\n", __LINE__, #x); return 1; \
} } while (0)
#define FM_BOX_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define FM_BOX_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define FM_POST_A "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
#define FM_HISTORY_ROWS_FIRST \
    "{\"seq\":1,\"timestamp\":900,\"metric\":\"box.cores\",\"cadence_s\":86400,\"present\":true,\"value\":32}," \
    "{\"seq\":2,\"timestamp\":900,\"metric\":\"box.ram_total_mib\",\"cadence_s\":86400,\"present\":true,\"value\":65536}," \
    "{\"seq\":3,\"timestamp\":950,\"metric\":\"box.load1\",\"cadence_s\":300,\"present\":true,\"value\":125},"
#define FM_HISTORY_ROWS FM_HISTORY_ROWS_FIRST \
    "{\"seq\":4,\"timestamp\":990,\"metric\":\"box.ram_used_mib\",\"cadence_s\":300,\"present\":true,\"value\":16384}"

static struct json_value fm_parse(const char *text)
{
    struct json_value out = {0};
    if (!json_read(&out, text, strlen(text)))
        fprintf(stderr, "machine fixture: invalid JSON\n");
    return out;
}

static int fm_is(const struct json_value *row, const char *key, const char *text)
{
    const struct json_value *value = json_get(row, key);
    return value && value->type == JSON_STR &&
           strcmp(json_get_str(value), text) == 0;
}

static int fm_number(const struct json_value *row, const char *key, int64_t number)
{
    const struct json_value *value = json_get(row, key);
    return value && value->type == JSON_INT && json_get_int(value) == number;
}

static struct json_value fm_roster(bool second, bool duplicate_name)
{
    char text[2048];
    if (second)
        (void)snprintf(text, sizeof(text),
            "{\"total\":2,\"offset\":0,\"returned\":2,\"next_offset\":-1,"
            "\"truncated\":false,\"unverifiable\":0,\"machines\":["
            "{\"rows\":2,\"verified\":{\"name\":\"r1\",\"box_pubkey\":\"%s\"}},"
            "{\"rows\":1,\"verified\":{\"name\":\"%s\",\"box_pubkey\":\"%s\"}}]}",
            FM_BOX_A, duplicate_name ? "r1" : "r2", FM_BOX_B);
    else
        (void)snprintf(text, sizeof(text),
            "{\"total\":1,\"offset\":0,\"returned\":1,\"next_offset\":-1,"
            "\"truncated\":false,\"unverifiable\":0,\"machines\":["
            "{\"rows\":2,\"verified\":{\"name\":\"r1\",\"box_pubkey\":\"%s\"}}]}",
            FM_BOX_A);
    return fm_parse(text);
}

static struct json_value fm_history_last(const char *box, int64_t head, bool more,
                                         const char *verification, int64_t last_timestamp)
{
    char text[4096];
    (void)snprintf(text, sizeof(text),
        "{\"box\":\"%s\",\"found\":true,\"more\":%s,\"snapshot_head\":%lld,"
        "\"verification\":\"%s\",\"delegation\":\"not_evaluated\",\"rows\":[" FM_HISTORY_ROWS_FIRST
        "{\"seq\":4,\"timestamp\":%lld,\"metric\":\"box.ram_used_mib\",\"cadence_s\":300,\"present\":true,\"value\":16384}]}",
        box, more ? "true" : "false", (long long)head, verification,
        (long long)last_timestamp);
    return fm_parse(text);
}

static struct json_value fm_history(const char *box, int64_t head, bool more,
                                    const char *verification)
{
    return fm_history_last(box, head, more, verification, 990);
}

static struct json_value fm_history_array(const char *box, int64_t head,
                                          bool more, const char *verification)
{
    struct json_value history = fm_history(box, head, more, verification);
    struct json_value array = {0};
    json_set_array(&array);
    if (!json_push_back(&array, &history))
        fprintf(stderr, "machine fixture: history array allocation failed\n");
    json_free(&history);
    return array;
}

static struct json_value fm_workers(bool unbound)
{
    return fm_parse(unbound
        ? "[{\"name\":\"agent-a\",\"board_post\":\"" FM_POST_A "\",\"board_signer\":\"" FM_BOX_A "\","
          "\"current_ref\":\"task-a\",\"stage\":\"running\",\"state\":\"working\",\"last_seen_ts\":\"2026-11-19T20:00:00Z\","
          "\"workspace_head\":\"0123456789012345678901234567890123456789\",\"workspace_selector\":\"receiver\"},"
          "{\"name\":\"agent-b\",\"host\":\"r2\",\"current_ref\":\"task-b\",\"state\":\"working\"}]"
        : "[{\"name\":\"agent-a\",\"board_post\":\"" FM_POST_A "\",\"board_signer\":\"" FM_BOX_A "\","
          "\"current_ref\":\"task-a\",\"stage\":\"running\",\"state\":\"working\",\"last_seen_ts\":\"2026-11-19T20:00:00Z\","
          "\"workspace_head\":\"0123456789012345678901234567890123456789\",\"workspace_selector\":\"receiver\"}]");
}

static int fm_complete_case(void)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    char before[8192], after[8192];
    (void)json_write(&histories, before, sizeof(before));
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(view.complete);
    FM_CHECK(view.total == 1 && json_size(&view.rows) == 1);
    const struct json_value *machine = json_at(&view.rows, 0);
    FM_CHECK(fm_is(machine, "name", "r1"));
    FM_CHECK(fm_is(machine, "heartbeat_state", "LIVE"));
    FM_CHECK(fm_number(machine, "heartbeat_age_s", 10));
    FM_CHECK(fm_number(machine, "cpus", 32));
    FM_CHECK(fm_number(machine, "load1_centi", 125));
    FM_CHECK(fm_number(machine, "ram_used_mib", 16384));
    FM_CHECK(fm_number(machine, "ram_total_mib", 65536));
    FM_CHECK(fm_number(machine, "ram_avail_mib", 49152));
    FM_CHECK(fm_is(machine, "vitals_evidence", "signature_chain_only"));
    FM_CHECK(fm_is(machine, "vitals_delegation", "not_evaluated"));
    FM_CHECK(fm_is(machine, "agents_state", "BOUND"));
    const struct json_value *agents = json_get(machine, "agents");
    FM_CHECK(agents && json_size(agents) == 1);
    FM_CHECK(fm_is(json_at(agents, 0), "source", "signed_board_mail"));
    FM_CHECK(fm_is(json_at(agents, 0), "task_evidence", "worker_self_report"));
    FM_CHECK(fm_is(json_at(agents, 0), "current_ref", "task-a"));
    FM_CHECK(json_get(json_at(agents, 0), "host") == NULL);
    const struct json_value *cores = json_get(json_get(machine, "metrics"), "box.cores");
    FM_CHECK(fm_is(cores, "state", "FRESH"));
    FM_CHECK(fm_number(cores, "age_s", 100));
    struct json_value out = {0};
    json_set_object(&out);
    FM_CHECK(zcl_fmc_machines_emit(&view, &out));
    FM_CHECK(json_get_bool(json_get(&out, "machines_complete")));
    FM_CHECK(json_get_bool(json_get(&out, "machine_agents_complete")));
    FM_CHECK(fm_number(&out, "machine_agents_unbound_total", 0));
    (void)json_write(&histories, after, sizeof(after));
    FM_CHECK(strcmp(before, after) == 0);
    FM_CHECK(!zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                       true, 1000, -1));
    json_free(&out);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    zcl_fmc_machines_free(&view);
    return 0;
}

static int fm_multiple_machines_case(void)
{
    struct json_value roster = fm_roster(true, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value history_b = fm_history_last(FM_BOX_B, 4, false,
                                                   "signature_chain_only", 99);
    FM_CHECK(json_push_back(&histories, &history_b));
    json_free(&history_b);
    struct json_value workers = fm_workers(true);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(!view.complete && view.unbound_workers == 1);
    const struct json_value *a = json_at(&view.rows, 0);
    const struct json_value *b = json_at(&view.rows, 1);
    FM_CHECK(fm_is(a, "agents_state", "PARTIAL"));
    FM_CHECK(fm_is(b, "agents_state", "UNKNOWN"));
    FM_CHECK(fm_is(b, "heartbeat_state", "STALE"));
    FM_CHECK(fm_number(b, "heartbeat_age_s", 901));
    FM_CHECK(json_is_null(json_get(b, "cpus")));
    FM_CHECK(fm_is(json_get(json_get(b, "metrics"), "box.cores"), "state",
                   "UNKNOWN"));
    struct json_value out = {0};
    json_set_object(&out);
    FM_CHECK(zcl_fmc_machines_emit(&view, &out));
    FM_CHECK(fm_number(&out, "machine_agents_unbound_total", 1));
    FM_CHECK(!json_get_bool(json_get(&out, "machine_agents_complete")));
    json_free(&out);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    zcl_fmc_machines_free(&view);
    return 0;
}

static int fm_stale_future_case(void)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1901, 900));
    const struct json_value *machine = json_at(&view.rows, 0);
    FM_CHECK(fm_is(machine, "heartbeat_state", "STALE"));
    FM_CHECK(fm_number(machine, "cpus", 32));
    FM_CHECK(json_is_null(json_get(machine, "load1_centi")));
    FM_CHECK(json_is_null(json_get(machine, "ram_used_mib")));
    FM_CHECK(json_is_null(json_get(machine, "ram_avail_mib")));
    FM_CHECK(fm_is(json_get(json_get(machine, "metrics"), "box.load1"), "state", "STALE"));
    zcl_fmc_machines_free(&view);

    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 800, 900));
    machine = json_at(&view.rows, 0);
    FM_CHECK(fm_is(machine, "heartbeat_state", "UNKNOWN"));
    FM_CHECK(json_is_null(json_get(machine, "heartbeat_age_s")));
    FM_CHECK(json_is_null(json_get(machine, "cpus")));
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_incomplete_history_case(int64_t head, bool more,
                                      const char *verification, bool duplicate)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, head, more, verification);
    if (duplicate) {
        struct json_value other = fm_history(FM_BOX_A, 4, false, verification);
        FM_CHECK(json_push_back(&histories, &other));
        json_free(&other);
    }
    struct json_value workers = fm_workers(false);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    const struct json_value *machine = json_at(&view.rows, 0);
    FM_CHECK(!json_get_bool(json_get(machine, "history_complete")));
    FM_CHECK(json_get_bool(json_get(machine, "history_discrepancy")) == duplicate);
    FM_CHECK(fm_is(machine, "heartbeat_state", "UNKNOWN"));
    FM_CHECK(json_is_null(json_get(machine, "cpus")));
    FM_CHECK(json_is_null(json_get(machine, "ram_used_mib")));
    FM_CHECK(fm_is(machine, "vitals_evidence",
                   strcmp(verification, "signature_chain_only") == 0
                       ? "signature_chain_only" : "UNKNOWN"));
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_discrepancy_cases(void)
{
    FM_CHECK(fm_incomplete_history_case(5, false, "signature_chain_only", false) == 0);
    FM_CHECK(fm_incomplete_history_case(4, true, "signature_chain_only", false) == 0);
    FM_CHECK(fm_incomplete_history_case(4, false, "unverified", false) == 0);
    FM_CHECK(fm_incomplete_history_case(4, false, "signature_chain_only", true) == 0);

    struct json_value roster = fm_roster(true, true);
    struct json_value histories = {0}, workers = {0};
    json_set_array(&histories);
    json_set_array(&workers);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(json_get_bool(json_get(json_at(&view.rows, 0), "name_discrepancy")));
    FM_CHECK(json_get_bool(json_get(json_at(&view.rows, 1), "name_discrepancy")));
    FM_CHECK(fm_is(json_at(&view.rows, 0), "vitals_evidence", "UNKNOWN"));
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_agent_binding_cases(void)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      false, 1000, 900));
    FM_CHECK(fm_is(json_at(&view.rows, 0), "agents_state", "PARTIAL"));
    zcl_fmc_machines_free(&view);

    struct json_value unknown = fm_parse("[{\"name\":\"other\",\"board_post\":\"" FM_POST_A "\","
        "\"board_signer\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\"}]");
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &unknown,
                                      true, 1000, 900));
    FM_CHECK(view.unbound_workers == 1);
    FM_CHECK(fm_is(json_at(&view.rows, 0), "agents_state", "UNKNOWN"));
    zcl_fmc_machines_free(&view);

    struct json_value malformed = fm_parse("[{\"name\":\"local\",\"board_post\":\"bad\","
        "\"board_signer\":\"" FM_BOX_A "\"}]");
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &malformed,
                                      true, 1000, 900));
    FM_CHECK(view.unbound_workers == 1);
    zcl_fmc_machines_free(&view);
    json_free(&malformed);
    json_free(&unknown);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_duplicate_box_binding_case(void)
{
    struct json_value roster = fm_roster(true, false);
    const struct json_value *second = json_at(json_get(&roster, "machines"), 1);
    json_set_str((struct json_value *)json_get(json_get(second, "verified"),
                                              "box_pubkey"), FM_BOX_A);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(!view.complete && view.unbound_workers == 1);
    for (size_t i = 0; i < 2; i++) {
        const struct json_value *machine = json_at(&view.rows, i);
        FM_CHECK(json_get_bool(json_get(machine, "duplicate_box")));
        FM_CHECK(fm_is(machine, "agents_state", "UNKNOWN"));
        FM_CHECK(json_size(json_get(machine, "agents")) == 0);
    }
    struct json_value out = {0};
    json_set_object(&out);
    FM_CHECK(zcl_fmc_machines_emit(&view, &out));
    FM_CHECK(!json_get_bool(json_get(&out, "machine_agents_complete")));
    json_free(&out);
    json_free(&workers);
    json_init(&workers);
    json_set_array(&workers);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(view.unbound_workers == 0);
    FM_CHECK(fm_is(json_at(&view.rows, 0), "agents_state", "UNKNOWN"));
    json_init(&out);
    json_set_object(&out);
    FM_CHECK(zcl_fmc_machines_emit(&view, &out));
    FM_CHECK(!json_get_bool(json_get(&out, "machine_agents_complete")));
    json_free(&out);
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_bounded_roster_case(void)
{
    struct json_value roster = {0}, rows = {0}, histories = {0}, workers = {0};
    json_set_object(&roster);
    json_set_array(&rows);
    json_set_array(&histories);
    json_set_array(&workers);
    for (size_t i = 0; i < ZCL_FMC_MACHINE_CAP + 1u; i++) {
        char box[65], name[24];
        (void)snprintf(box, sizeof(box), "%064llx", (unsigned long long)i + 1u);
        (void)snprintf(name, sizeof(name), "box-%zu", i);
        struct json_value verified = {0}, source = {0};
        json_set_object(&verified);
        json_set_object(&source);
        FM_CHECK(json_push_kv_str(&verified, "name", name));
        FM_CHECK(json_push_kv_str(&verified, "box_pubkey", box));
        FM_CHECK(json_push_kv(&source, "verified", &verified));
        FM_CHECK(json_push_kv_int(&source, "rows", 1));
        FM_CHECK(json_push_back(&rows, &source));
        json_free(&source);
        json_free(&verified);
    }
    FM_CHECK(json_push_kv_int(&roster, "total", ZCL_FMC_MACHINE_CAP + 1u));
    FM_CHECK(json_push_kv_int(&roster, "offset", 0));
    FM_CHECK(json_push_kv_int(&roster, "returned", ZCL_FMC_MACHINE_CAP + 1u));
    FM_CHECK(json_push_kv_int(&roster, "next_offset", -1));
    FM_CHECK(json_push_kv_bool(&roster, "truncated", false));
    FM_CHECK(json_push_kv_int(&roster, "unverifiable", 0));
    FM_CHECK(json_push_kv(&roster, "machines", &rows));
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(view.truncated && !view.complete);
    FM_CHECK(view.total == ZCL_FMC_MACHINE_CAP + 1u);
    FM_CHECK(json_size(&view.rows) == ZCL_FMC_MACHINE_CAP);
    struct json_value out = {0};
    json_set_object(&out);
    FM_CHECK(zcl_fmc_machines_emit(&view, &out));
    FM_CHECK(fm_number(&out, "machines_total", ZCL_FMC_MACHINE_CAP + 1u));
    FM_CHECK(json_get_bool(json_get(&out, "machines_truncated")));
    FM_CHECK(!json_get_bool(json_get(&out, "machine_agents_complete")));
    json_free(&out);
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&rows);
    json_free(&roster);
    return 0;
}

static int fm_bad_roster_case(void)
{
    struct json_value roster = fm_parse("{\"machines\":{}}");
    struct json_value histories = {0}, workers = {0};
    json_set_array(&histories);
    json_set_array(&workers);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(!view.roster_ok && !view.complete && view.total == 0);
    FM_CHECK(json_size(&view.rows) == 0);
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_mutated_history_case(int kind)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    const struct json_value *history = json_at(&histories, 0);
    const struct json_value *rows = json_get(history, "rows");
    if (kind == 0)
        json_set_bool((struct json_value *)json_get(history, "found"), false);
    else if (kind == 1)
        json_set_str((struct json_value *)json_get(history, "delegation"),
                     "verified");
    else if (kind == 2)
        json_set_int((struct json_value *)json_get(json_at(rows, 3), "value"),
                     -1);
    else if (kind == 3)
        json_set_int((struct json_value *)json_get(json_at(rows, 3), "value"),
                     131072);
    else
        json_set_int((struct json_value *)json_get(json_at(rows, 1), "seq"), 1);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    const struct json_value *machine = json_at(&view.rows, 0);
    if (kind == 0 || kind == 4) {
        FM_CHECK(!json_get_bool(json_get(machine, "history_complete")));
        FM_CHECK(fm_is(machine, "heartbeat_state", "UNKNOWN"));
        FM_CHECK(json_is_null(json_get(machine, "cpus")));
    } else if (kind == 1) {
        FM_CHECK(fm_is(machine, "vitals_delegation", "UNKNOWN"));
    } else {
        FM_CHECK(!view.complete);
        FM_CHECK(json_is_null(json_get(machine, "ram_avail_mib")));
        if (kind == 2)
            FM_CHECK(json_is_null(json_get(machine, "ram_used_mib")));
    }
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}

static int fm_roster_review_case(bool missing_name)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value histories = fm_history_array(FM_BOX_A, 4, false,
                                                    "signature_chain_only");
    struct json_value workers = fm_workers(false);
    if (missing_name) {
        const struct json_value *source = json_at(json_get(&roster, "machines"), 0);
        json_set_str((struct json_value *)json_get(json_get(source, "verified"),
                                                  "name"), "");
    } else {
        json_set_int((struct json_value *)json_get(&roster, "total"), 2);
        json_set_int((struct json_value *)json_get(&roster, "next_offset"), 1);
        json_set_bool((struct json_value *)json_get(&roster, "truncated"), true);
    }
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project(&view, &roster, &histories, &workers,
                                      true, 1000, 900));
    FM_CHECK(!view.complete);
    if (!missing_name)
        FM_CHECK(!view.roster_ok);
    if (missing_name) {
        FM_CHECK(json_is_null(json_get(json_at(&view.rows, 0), "name")));
    } else {
        FM_CHECK(view.total == 2 && view.truncated);
        FM_CHECK(json_size(&view.rows) == 1);
        struct json_value out = {0};
        json_set_object(&out);
        FM_CHECK(zcl_fmc_machines_emit(&view, &out));
        FM_CHECK(fm_number(&out, "machines_total", 2));
        FM_CHECK(json_get_bool(json_get(&out, "machines_truncated")));
        json_free(&out);
    }
    zcl_fmc_machines_free(&view);
    json_free(&workers);
    json_free(&histories);
    json_free(&roster);
    return 0;
}


#if defined(ZCL_TESTING)
void zcl_fmc_carriage_read(struct json_value *out, int64_t deadline);
static int fm_carriage_calls, fm_carriage_mode;
static int64_t fm_carriage_delay_until;
static bool fm_carriage_target_ok;
static const char *fm_carriage_expected;
static int fm_carriage_expected_port;
static const char *fm_carriage_response(const char *method)
{
    return ((fm_carriage_mode == 4 && !strcmp(method, "fleet_board")) ||
                        (fm_carriage_mode == 5 && !strcmp(method, "dumpstate")))
        ? "{\"error\":{\"code\":-32098,\"message\":\"deadline\"}}"
        : fm_carriage_mode == 6 && !strcmp(method, "fleet_board")
        ? "{\"error\":{\"code\":-32097,\"message\":\"refused\"}}"
        : fm_carriage_mode == 1 && !strcmp(method, "fleet_board")
        ? "{\"ok\":true}"
        : fm_carriage_mode == 3 && !strcmp(method, "fleet_board")
        ? "{\"code\":-32097}"
        : !strcmp(method, "fleet_board")
        ? "{\"ok\":true,\"carriage\":{\"peers\":[],\"push_out\":{\"skipped\":{}}}}"
        : "{\"state\":{\"authenticated_dht\":{\"enabled\":true,\"observed\":true}}}";
}

static char *fm_carriage_hook(const char *method, const char *params)
{
    fm_carriage_calls++;
    fm_carriage_target_ok = fm_carriage_target_ok &&
        (fm_carriage_calls == 1
             ? !strcmp(method, "dumpstate") && !strcmp(params, "[\"machine_identity\"]")
             : !strcmp(method, "fleet_board") && strstr(params, "\"carriage_only\":true")) &&
        !strcmp(node_rpc_client_datadir(), fm_carriage_expected) &&
        node_rpc_client_port() == fm_carriage_expected_port;
    if ((fm_carriage_mode == 2 && !strcmp(method, "dumpstate")) ||
        ((fm_carriage_mode == 6 || fm_carriage_mode == 7) && !strcmp(method, "fleet_board")))
        while (platform_time_monotonic_ms() < fm_carriage_delay_until) { }
    const char *body = fm_carriage_response(method);
    size_t n = strlen(body) + 1; char *copy = malloc(n);
    if (copy) memcpy(copy, body, n);
    return copy;
}
static bool fm_identity_observed(const struct json_value *out)
{
    const struct json_value *dht = json_get(out, "dht");
    return json_get_bool(json_get(dht, "observed")) && json_get_bool(json_get(dht, "enabled"));
}

static bool fm_carriage_deadlines(struct json_value *out)
{
    json_free(out); json_init(out); fm_carriage_calls = 0; fm_carriage_mode = 4;
    zcl_fmc_carriage_read(out, platform_time_monotonic_ms() + 10000);
    bool board_deadline = fm_carriage_calls == 2 && fm_identity_observed(out) &&
        fm_is(out, "unavailable", "observation deadline exhausted");
    json_free(out); json_init(out); fm_carriage_calls = 0; fm_carriage_mode = 5;
    zcl_fmc_carriage_read(out, platform_time_monotonic_ms() + 10000);
    bool dht_deadline = fm_carriage_calls == 2 && !json_get(out, "dht") &&
        json_get(out, "peers") && fm_is(out, "unavailable", "observation deadline exhausted");
    json_free(out); json_init(out); fm_carriage_calls = 0; fm_carriage_mode = 6;
    fm_carriage_delay_until = platform_time_monotonic_ms() + 20;
    zcl_fmc_carriage_read(out, fm_carriage_delay_until);
    bool failed_then_late = fm_carriage_calls == 2 && fm_identity_observed(out) &&
        fm_is(out, "unavailable", "board status read failed");
    /* Completing the first read at the deadline leaves no budget for a second. */
    json_free(out); json_init(out); fm_carriage_calls = 0; fm_carriage_mode = 2;
    fm_carriage_delay_until = platform_time_monotonic_ms() + 20;
    zcl_fmc_carriage_read(out, fm_carriage_delay_until);
    bool identity_only = fm_carriage_calls == 1 && fm_identity_observed(out) &&
        !json_get(out, "peers") && fm_is(out, "unavailable", "observation deadline exhausted");
    return board_deadline && dht_deadline && failed_then_late && identity_only;
}

static bool fm_carriage_results(bool routed, bool explicit_ok, bool old_node,
                                bool refused, bool late_success, bool expired,
                                bool deadlines)
{
    return routed && explicit_ok && old_node && refused && late_success &&
           expired && deadlines;
}

static int fm_carriage_case(void)
{
    char saved[512], lane[512], release[512];
    (void)snprintf(saved, sizeof(saved), "%s", zcl_native_command_datadir());
    int saved_port = zcl_native_command_rpc_port();
    const char *home = getenv("HOME");
    FM_CHECK(home && zcl_cli_lane_default_datadir(lane, sizeof(lane), home));
    FM_CHECK(zcl_cli_release_default_datadir(release, sizeof(release), home));
    struct json_value out = {0};
    node_rpc_client_set_test_hook(fm_carriage_hook);
    fm_carriage_calls = 0; fm_carriage_target_ok = true;
    fm_carriage_expected = release; fm_carriage_expected_port = ZCL_CLI_RELEASE_RPC_PORT;
    zcl_native_bridge_bind_rpc(lane, ZCL_CLI_DEFAULT_RPC_PORT);
    zcl_fmc_carriage_read(&out, platform_time_monotonic_ms() + 10000);
    bool routed = fm_carriage_calls == 2 && fm_carriage_target_ok &&
        !json_get(&out, "unavailable") && !strcmp(node_rpc_client_datadir(), lane);
    json_free(&out); json_init(&out);
    fm_carriage_calls = 0; fm_carriage_target_ok = true;
    fm_carriage_expected = "/explicit-fixture"; fm_carriage_expected_port = 23456;
    zcl_native_bridge_bind_rpc(fm_carriage_expected, fm_carriage_expected_port);
    zcl_fmc_carriage_read(&out, platform_time_monotonic_ms() + 10000);
    bool explicit_ok = fm_carriage_calls == 2 && fm_carriage_target_ok &&
        !strcmp(node_rpc_client_datadir(), fm_carriage_expected);
    json_free(&out); json_init(&out); fm_carriage_calls = 0; fm_carriage_mode = 1;
    zcl_fmc_carriage_read(&out, platform_time_monotonic_ms() + 10000);
    bool old_node = fm_carriage_calls == 2 && fm_identity_observed(&out) &&
        fm_is(&out, "unavailable", "node status has no carriage object");
    json_free(&out); json_init(&out); fm_carriage_calls = 0; fm_carriage_mode = 3;
    zcl_fmc_carriage_read(&out, platform_time_monotonic_ms() + 10000);
    bool refused = fm_carriage_calls == 2 && fm_identity_observed(&out) &&
        fm_is(&out, "unavailable", "board status read failed");
    json_free(&out); json_init(&out); fm_carriage_calls = 0; fm_carriage_mode = 7;
    fm_carriage_delay_until = platform_time_monotonic_ms() + 20;
    zcl_fmc_carriage_read(&out, fm_carriage_delay_until);
    bool late_success = fm_carriage_calls == 2 && !json_get(&out, "unavailable");
    json_free(&out); json_init(&out); fm_carriage_calls = 0; fm_carriage_mode = 0;
    zcl_fmc_carriage_read(&out, 0);
    bool expired = fm_carriage_calls == 0 && fm_is(&out, "unavailable", "observation deadline exhausted");
    bool deadlines = fm_carriage_deadlines(&out) && fm_carriage_target_ok;
    json_free(&out); node_rpc_client_set_test_hook(NULL);
    zcl_native_bridge_bind_rpc(saved, saved_port);
    FM_CHECK(fm_carriage_results(routed, explicit_ok, old_node, refused,
                                  late_success, expired, deadlines));
    return 0;
}
#endif

extern bool zcl_fmc_board_post_verify(const struct json_value *item);
static void fm_hex(char *out, const uint8_t *bytes, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[bytes[i] >> 4];
        out[2 * i + 1] = digits[bytes[i] & 15];
    }
    out[2 * n] = 0;
}
static int fm_signed_post_case(void)
{
    uint8_t seed[32] = {7}, pk[32], sk[64];
    ed25519_keypair(pk, sk, seed);
    struct fleet_board_post post = {0};
    post.kind = FLEET_BOARD_KIND_CLAIM;
    post.scope = FLEET_BOARD_SCOPE_FLEET;
    post.created_at = 1000; post.ttl = 300;
    memcpy(post.agent, "fixture", 8);
    memcpy(post.text, "fixture claim", 14);
    post.text_len = 13;
    FM_CHECK(fleet_board_post_sign(&post, seed, pk) == FLEET_BOARD_OK);
    char id[65], ref[65], host[65], sig[129];
    fm_hex(id, post.id, 32); fm_hex(ref, post.ref, 32);
    fm_hex(host, post.host_pubkey, 32); fm_hex(sig, post.signature, 64);
    struct json_value row = {0}; json_set_object(&row);
    FM_CHECK(json_push_kv_str(&row, "id", id) && json_push_kv_str(&row, "ref", ref) &&
             json_push_kv_str(&row, "host", host) && json_push_kv_str(&row, "signature", sig) &&
             json_push_kv_str(&row, "kind", "claim") && json_push_kv_str(&row, "scope", "fleet") &&
             json_push_kv_str(&row, "agent", "fixture") && json_push_kv_str(&row, "text", "fixture claim") &&
             json_push_kv_int(&row, "text_len", 13) && json_push_kv_int(&row, "created_at", 1000) &&
             json_push_kv_int(&row, "ttl", 300));
    FM_CHECK(zcl_fmc_board_post_verify(&row));
    struct json_value *text = NULL;
    for (size_t i = 0; i < row.num_children; i++)
        if (!strcmp(row.keys[i], "text")) text = &row.children[i];
    FM_CHECK(text);
    json_set_str(text, "fixture fraud");
    FM_CHECK(!zcl_fmc_board_post_verify(&row));
    json_set_str(text, "fixture claim");
    FM_CHECK(zcl_fmc_board_post_verify(&row));
    for (size_t i = 0; i < row.num_children; i++)
        if (!strcmp(row.keys[i], "signature")) json_set_null(&row.children[i]);
    FM_CHECK(!zcl_fmc_board_post_verify(&row));
    json_free(&row);
    return 0;
}

#ifdef ZCL_TESTING
extern const char *zcl_fleet_steer_test_board_queue_state(bool board_answered);
extern long long zcl_fleet_steer_test_board_queue_answered(bool board_answered);
extern bool zcl_fleet_steer_test_stale_blocker(struct json_value *blockers);
extern bool zcl_fleet_steer_test_board_replies(const struct json_value *,
    const struct json_value *, const char *, bool (*)(const char *, char *, size_t),
    struct json_value *, bool *, bool *, bool *);
static char fm_reply_host[3][65];
static bool fm_reply_resolve(const char *host, char *name, size_t cap)
{
    static const char *names[] = {"r1", "r2", "r3"};
    for (size_t i = 0; i < 3; i++)
        if (!strcmp(host, fm_reply_host[i]) && strlen(names[i]) < cap) {
            memcpy(name, names[i], strlen(names[i]) + 1); return true;
        }
    return false;
}
static bool fm_reply_post_body(struct json_value *out, uint8_t kind, const struct fleet_board_post *p)
{
    return         json_push_kv_str(out, "kind", kind == FLEET_BOARD_KIND_NOTE ? "note" : "result") &&
        json_push_kv_str(out, "scope", "fleet") && json_push_kv_str(out, "agent", p->agent) &&
        json_push_kv_str(out, "receipt", p->receipt) && json_push_kv_str(out, "text", p->text) &&
        json_push_kv_int(out, "text_len", p->text_len) && json_push_kv_int(out, "created_at", (int64_t)p->created_at) &&
        json_push_kv_int(out, "ttl", p->ttl);
}

static bool fm_reply_post(struct json_value *out, int who, uint8_t kind,
                          const char *text, const uint8_t *ref, uint8_t id_out[32])
{
    uint8_t seed[32] = {0}, pk[32], sk[64]; seed[0] = (uint8_t)(who + 1);
    ed25519_keypair(pk, sk, seed);
    struct fleet_board_post p = {0};
    p.kind = kind; p.scope = FLEET_BOARD_SCOPE_FLEET; p.created_at = 1000 + (uint64_t)who;
    p.ttl = 300;
    snprintf(p.agent, sizeof(p.agent), "fixture-%d", who);
    snprintf(p.text, sizeof(p.text), "%s", text); p.text_len = (uint32_t)strlen(p.text);
    if (ref) memcpy(p.ref, ref, 32);
    if (!ref) memcpy(p.receipt, "z23.mail.v1", 12);
    if (fleet_board_post_sign(&p, seed, pk) != FLEET_BOARD_OK) return false;
    if (id_out) memcpy(id_out, p.id, 32);
    char id[65], parent[65], host[65], signature[129];
    fm_hex(id, p.id, 32); fm_hex(parent, p.ref, 32); fm_hex(host, p.host_pubkey, 32);
    fm_hex(signature, p.signature, 64); memcpy(fm_reply_host[who], host, 65);
    json_set_object(out);
    return json_push_kv_str(out, "id", id) && json_push_kv_str(out, "ref", parent) &&
        json_push_kv_str(out, "host", host) && json_push_kv_str(out, "signature", signature) &&
        fm_reply_post_body(out, kind, &p);
}
static int fm_board_reply_edges(struct json_value *posts, struct json_value *directive,
    const struct dev_mail_locator *loc, struct json_value *third, struct json_value *out,
    const uint8_t *id, bool *answered, bool *complete, bool *truncated)
{
    for (size_t i = 0; i < directive->num_children; i++)
        if (!strcmp(directive->keys[i], "row_sha3")) json_set_str(&directive->children[i], FM_BOX_A);
    FM_CHECK(zcl_fleet_steer_test_board_replies(posts, directive, "r1", fm_reply_resolve,
                                                out, answered, complete, truncated));
    FM_CHECK(!(*answered) && json_size(out) == 0);
    for (size_t i = 0; i < directive->num_children; i++)
        if (!strcmp(directive->keys[i], "row_sha3")) json_set_str(&directive->children[i], loc->sha3);
    char saved_host[65]; memcpy(saved_host, fm_reply_host[2], sizeof(saved_host));
    fm_reply_host[2][0] = 0;
    FM_CHECK(zcl_fleet_steer_test_board_replies(posts, directive, "r1", fm_reply_resolve,
                                                out, answered, complete, truncated));
    FM_CHECK(!(*complete) && (*answered) && json_size(out) == 1);
    memcpy(fm_reply_host[2], saved_host, sizeof(saved_host));
    for (int i = 0; i < 8; i++) {
        char reply_text[32]; struct json_value unique = {0};
        (void)snprintf(reply_text, sizeof(reply_text), "reply-%d", i);
        FM_CHECK(fm_reply_post(&unique, 1, FLEET_BOARD_KIND_RESULT, reply_text, id, NULL));
        FM_CHECK(json_push_back(posts, &unique));
        json_free(&unique);
    }
    FM_CHECK(zcl_fleet_steer_test_board_replies(posts, directive, "r1", fm_reply_resolve,
                                                out, answered, complete, truncated));
    FM_CHECK((*answered) && (*truncated) && json_size(out) == 8);
    for (size_t i = 0; i < third->num_children; i++)
        if (!strcmp(third->keys[i], "scope")) json_set_str(&third->children[i], "public");
    FM_CHECK(json_push_back(posts, third));
    FM_CHECK(zcl_fleet_steer_test_board_replies(posts, directive, "r1", fm_reply_resolve,
                                                out, answered, complete, truncated));
    FM_CHECK(!(*complete) && (*answered));
    return 0;
}

static int fm_board_reply_case(void)
{
    FM_CHECK(!strcmp(zcl_fleet_steer_test_board_queue_state(true), "overdue"));
    FM_CHECK(zcl_fleet_steer_test_board_queue_answered(true) == 1);
    FM_CHECK(zcl_fleet_steer_test_board_queue_answered(false) == 0);
    FM_CHECK(!strcmp(zcl_fleet_steer_test_board_queue_state(false), "overdue"));
    struct json_value blockers = {0}; json_set_array(&blockers);
    FM_CHECK(zcl_fleet_steer_test_stale_blocker(&blockers) && json_size(&blockers) > 0);
    json_free(&blockers);
    static const char raw[] = "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"r1\",\"to\":\"r2\",\"kind\":\"directive\",\"body\":\"test\",\"ref\":\"task\"}\n";
    char text[sizeof(raw)]; memcpy(text, raw, sizeof(raw)); text[sizeof(raw)-2] = 0;
    struct dev_mail_locator loc; struct json_value directive = {0};
    FM_CHECK(dvm_projection_parse(raw, strlen(raw), "outbox.jsonl", 0, &loc, &directive));
    struct json_value posts = {0}, parent = {0}, third = {0}, recipient = {0}, out = {0};
    json_set_array(&posts); uint8_t id[32];
    FM_CHECK(fm_reply_post(&parent, 0, FLEET_BOARD_KIND_NOTE, text, NULL, id));
    FM_CHECK(fm_reply_post(&third, 2, FLEET_BOARD_KIND_NOTE, "third", id, NULL));
    FM_CHECK(fm_reply_post(&recipient, 1, FLEET_BOARD_KIND_RESULT, "unable", id, NULL));
    FM_CHECK(json_push_back(&posts, &parent) && json_push_back(&posts, &third));
    bool answered = false, complete = false, truncated = false;
    FM_CHECK(zcl_fleet_steer_test_board_replies(&posts, &directive, "r1", fm_reply_resolve,
                                                &out, &answered, &complete, &truncated));
    FM_CHECK(complete && !answered && !truncated && json_size(&out) == 1);
    FM_CHECK(json_push_back(&posts, &recipient));
    FM_CHECK(zcl_fleet_steer_test_board_replies(&posts, &directive, "r1", fm_reply_resolve,
                                                &out, &answered, &complete, &truncated));
    FM_CHECK(complete && answered && !truncated && json_size(&out) == 2);
    FM_CHECK(json_push_back(&posts, &recipient));
    FM_CHECK(zcl_fleet_steer_test_board_replies(&posts, &directive, "r1", fm_reply_resolve,
                                                &out, &answered, &complete, &truncated));
    FM_CHECK(complete && answered && !truncated && json_size(&out) == 2);
    FM_CHECK(fm_board_reply_edges(&posts, &directive, &loc, &third, &out, id,
                                   &answered, &complete, &truncated) == 0);
    json_free(&out); json_free(&recipient); json_free(&third); json_free(&parent);
    json_free(&posts); json_free(&directive); return 0;
}
#endif

#if defined(ZCL_TESTING) && defined(__linux__)
extern bool zcl_fmc_retired_land_marker(const char *path);
static int fm_retired_marker_case(void)
{
    static const char marker[] = "RETIRED 2026-10-22: r2 runs no land queue. The single land queue is on r1; see ~/.local/state/z23/dev/land-archive-20261022/RETIRED.txt\n";
    char dir[PATH_MAX], path[sizeof(dir) + sizeof("/marker")], link[sizeof(dir) + sizeof("/link")];
    FM_CHECK(test_mkdtemp(dir, sizeof(dir), "fleet_retired_land"));
    (void)snprintf(path, sizeof(path), "%s/marker", dir);
    (void)snprintf(link, sizeof(link), "%s/link", dir);
    FILE *f = fopen(path, "wb"); FM_CHECK(f);
    FM_CHECK(fwrite(marker, 1, sizeof(marker) - 1, f) == sizeof(marker) - 1 && fclose(f) == 0);
    FM_CHECK(zcl_fmc_retired_land_marker(path));
    FM_CHECK(symlink(path, link) == 0 && !zcl_fmc_retired_land_marker(link));
    FM_CHECK(!zcl_fmc_retired_land_marker(dir));
    f = fopen(path, "ab"); FM_CHECK(f);
    FM_CHECK(fputc('x', f) != EOF && fclose(f) == 0 && !zcl_fmc_retired_land_marker(path));
    f = fopen(path, "wb"); FM_CHECK(f);
    FM_CHECK(fwrite(marker, 1, sizeof(marker) - 2, f) == sizeof(marker) - 2 && fclose(f) == 0 &&
             !zcl_fmc_retired_land_marker(path));
    f = fopen(path, "wb"); FM_CHECK(f);
    FM_CHECK(fwrite("different", 1, 9, f) == 9 && fclose(f) == 0 && !zcl_fmc_retired_land_marker(path));
    FM_CHECK(unlink(link) == 0 && unlink(path) == 0 && rmdir(dir) == 0);
    return 0;
}
#endif

static int fm_platform_roster(size_t count, struct json_value *roster)
{
    static const char *const systems[] = {"Linux", "Darwin", "Windows", "Linux"};
    static const char *const architectures[] = {"x86_64", "arm64", "x86_64", "aarch64"};
    struct json_value rows = {0};
    json_set_object(roster);
    json_set_array(&rows);
    for (size_t i = 0; i < count; i++) {
        char box[65], name[24], hostname[32];
        (void)snprintf(box, sizeof(box), "%064llx", (unsigned long long)i + 1u);
        (void)snprintf(name, sizeof(name), "box-%zu", i);
        (void)snprintf(hostname, sizeof(hostname), "host-%zu", i);
        struct json_value row = {0}, verified = {0}, reported = {0};
        json_set_object(&row); json_set_object(&verified); json_set_object(&reported);
        FM_CHECK(json_push_kv_str(&verified, "name", name));
        FM_CHECK(json_push_kv_str(&verified, "box_pubkey", box));
        FM_CHECK(json_push_kv_int(&verified, "enrolled_at", 1000 + (int64_t)i));
        FM_CHECK(json_push_kv_int(&verified, "relay_port", 22200 + (int64_t)i));
        FM_CHECK(json_push_kv_bool(&verified, "signing_key_present", true));
        FM_CHECK(json_push_kv_str(&reported, "hostname", hostname));
        FM_CHECK(json_push_kv_str(&reported, "os", systems[i % 4]));
        FM_CHECK(json_push_kv_str(&reported, "arch", architectures[i % 4]));
        FM_CHECK(json_push_kv_int(&reported, "cores", 4 + (int64_t)i));
        FM_CHECK(json_push_kv_int(&reported, "ram_mb", 8192 + (int64_t)i));
        FM_CHECK(json_push_kv_int(&reported, "disk_free_mb", 65536 + (int64_t)i));
        FM_CHECK(json_push_kv(&row, "verified", &verified));
        FM_CHECK(json_push_kv(&row, "self_reported", &reported));
        FM_CHECK(json_push_kv_int(&row, "rows", 1));
        FM_CHECK(json_push_back(&rows, &row));
        json_free(&reported); json_free(&verified); json_free(&row);
    }
    FM_CHECK(json_push_kv(roster, "machines", &rows));
    FM_CHECK(json_push_kv_int(roster, "total", (int64_t)count));
    FM_CHECK(json_push_kv_int(roster, "returned", (int64_t)count));
    FM_CHECK(json_push_kv_int(roster, "offset", 0));
    FM_CHECK(json_push_kv_int(roster, "next_offset", -1));
    FM_CHECK(json_push_kv_int(roster, "unverifiable", 0));
    FM_CHECK(json_push_kv_bool(roster, "truncated", false));
    json_free(&rows);
    return 0;
}

static int fm_platform_compact_case(size_t count)
{
    struct json_value roster = {0};
    FM_CHECK(fm_platform_roster(count, &roster) == 0);
    struct json_value ledger = fm_parse(
        "{\"vitals\":[],\"vitals_returned\":0,\"vitals_total\":0,"
        "\"vitals_truncated\":false,\"vitals_complete\":true,"
        "\"vitals_source\":\"verified_ledger_latest\","
        "\"vitals_verification\":\"signature_chain_only\"}");
    struct json_value workers = fm_parse("[]"), posts = fm_parse("[]");
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &ledger, &workers,
        true, &posts, true, NULL, 1000, 900));
    struct json_value compact = {0}; json_set_object(&compact);
    FM_CHECK(zcl_fmc_machines_emit_compact(&view, &compact, 8192));
    const struct json_value *summary = json_get(&compact, "machine_summary");
    const struct json_value *machines = json_get(summary, "machines");
    FM_CHECK(json_size(machines) == count);
    FM_CHECK(!json_get_bool(json_get(summary, "machines_partial")));
    FM_CHECK(json_get_bool(json_get(summary, "agents_complete")));
    FM_CHECK(fm_number(summary, "agents_unbound_total", 0));
    static const char *const systems[] = {"Linux", "Darwin", "Windows", "Linux"};
    static const char *const architectures[] = {"x86_64", "arm64", "x86_64", "aarch64"};
    for (size_t i = 0; i < count; i++) {
        const struct json_value *row = json_at(machines, i);
        const struct json_value *reported = json_get(row, "self_reported");
        FM_CHECK(reported && reported->type == JSON_OBJ);
        FM_CHECK(fm_is(reported, "os", systems[i % 4]));
        FM_CHECK(fm_is(reported, "arch", architectures[i % 4]));
        FM_CHECK(fm_number(reported, "cores", 4 + (int64_t)i));
        FM_CHECK(json_get(row, "verified") == NULL);
        FM_CHECK(json_get(reported, "box_pubkey") == NULL);
        FM_CHECK(!json_get_bool(json_get(row, "observations_omitted")));
    }
    json_free(&compact); zcl_fmc_machines_free(&view);
    json_free(&posts); json_free(&workers); json_free(&ledger); json_free(&roster);
    return 0;
}

static int fm_latest_workers_compact_case(void)
{
    struct json_value roster = fm_roster(false, false);
    struct json_value workers = fm_workers(true);
    struct json_value ledger = fm_parse(
        "{\"vitals\":[],\"vitals_returned\":0,\"vitals_total\":0,"
        "\"vitals_truncated\":false,\"vitals_complete\":true,"
        "\"vitals_source\":\"verified_ledger_latest\","
        "\"vitals_verification\":\"signature_chain_only\"}");
    struct json_value posts = fm_parse("[]");
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &ledger, &workers,
        true, &posts, true, NULL, 1000, 900));
    FM_CHECK(view.unbound_workers == 1);
    struct json_value compact = {0}; json_set_object(&compact);
    FM_CHECK(zcl_fmc_machines_emit_compact(&view, &compact, 8192));
    const struct json_value *row = json_at(json_get(json_get(&compact, "machine_summary"),
        "machines"), 0);
    const struct json_value *agents = json_get(row, "agents");
    FM_CHECK(json_size(agents) == 1);
    FM_CHECK(fm_is(json_at(agents, 0), "name", "agent-a"));
    FM_CHECK(fm_is(json_at(agents, 0), "state", "working"));
    FM_CHECK(fm_is(json_at(agents, 0), "stage", "running"));
    FM_CHECK(fm_is(json_at(agents, 0), "current_ref", "task-a"));
    FM_CHECK(fm_is(json_at(agents, 0), "last_seen_ts", "2026-11-19T20:00:00Z"));
    FM_CHECK(fm_is(row, "agents_state", "PARTIAL"));
    const struct json_value *summary = json_get(&compact, "machine_summary");
    FM_CHECK(fm_number(summary, "agents_unbound_total", 1));
    FM_CHECK(!json_get_bool(json_get(summary, "agents_complete")));
    FM_CHECK(json_get_bool(json_get(summary, "machines_partial")));
    json_free(&compact); zcl_fmc_machines_free(&view);
    json_free(&posts); json_free(&ledger); json_free(&workers); json_free(&roster);
    return 0;
}

static bool fm_test_resolve(const char *signer, char *name, size_t cap)
{
    if (strcmp(signer, FM_BOX_B) || cap < 3)
        return false;
    memcpy(name, "r1", 3);
    return true;
}

static int fm_latest_case(void)
{
    struct json_value roster = fm_roster(false, false);
    /* A worker signed by raw box_pubkey FM_BOX_A (not in fm_test_resolve) must
     * stay unbound when resolve != NULL; only FM_BOX_B resolves to r1. */
    struct json_value raw_box_workers = fm_parse(
        "[{\"name\":\"spoof-box\",\"state\":\"working\",\"stage\":\"running\","
        "\"current_ref\":\"task-s\",\"last_seen_ts\":\"2026-11-19T20:00:00Z\","
        "\"board_post\":\"" FM_POST_A "\",\"board_signer\":\"" FM_BOX_A "\"}]");
    struct json_value workers = fm_parse("[]");
    struct json_value ledger = fm_parse(
        "{\"vitals\":[{\"box\":\"" FM_BOX_B "\",\"metric\":\"box.load1\","
        "\"seq\":4,\"timestamp\":990,\"cadence_s\":300,\"present\":true,\"value\":25}],"
        "\"vitals_returned\":1,\"vitals_total\":1,\"vitals_truncated\":false,"
        "\"vitals_complete\":true,\"vitals_source\":\"verified_ledger_latest\","
        "\"vitals_verification\":\"signature_chain_only\"}");
    struct json_value posts = fm_parse(
        "[{\"id\":\"" FM_POST_A "\",\"host\":\"" FM_BOX_B "\","
        "\"kind\":\"claim\",\"created_at\":980,\"ref\":\"x\"}]");
    struct zcl_fmc_machines spoof_view;
    zcl_fmc_machines_init(&spoof_view);
    FM_CHECK(zcl_fmc_machines_project_latest(&spoof_view, &roster, &ledger,
        &raw_box_workers, true, &posts, true, fm_test_resolve, 1000, 900));
    FM_CHECK(spoof_view.unbound_workers == 1);
    FM_CHECK(json_size(json_get(json_at(&spoof_view.rows, 0), "agents")) == 0);
    zcl_fmc_machines_free(&spoof_view);
    json_free(&raw_box_workers);
    struct zcl_fmc_machines view;
    zcl_fmc_machines_init(&view);
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &ledger, &workers,
        true, &posts, true, fm_test_resolve, 1000, 900));
    FM_CHECK(view.latest_complete && view.board_complete);
    FM_CHECK(json_size(&view.latest_unbound) == 1 && json_size(&view.observations) == 1);
    FM_CHECK(fm_is(json_at(&view.observations, 0), "receiver", "r1"));
    FM_CHECK(fm_number(json_at(&view.observations, 0), "age_s", 20));
    FM_CHECK(fm_number(json_at(&view.latest_unbound, 0), "age_s", 10));
    struct json_value compact = {0}; json_set_object(&compact);
    FM_CHECK(zcl_fmc_machines_emit_compact(&view, &compact, 4096));
    const struct json_value *summary = json_get(&compact, "machine_summary");
    const struct json_value *machines = json_get(summary, "machines");
    FM_CHECK(json_size(machines) == 1 && json_size(json_get(json_at(machines, 0), "board")) == 1);
    FM_CHECK(json_get_bool(json_get(summary, "machines_partial")));
    json_free(&compact); json_set_object(&compact);
    FM_CHECK(zcl_fmc_machines_emit_compact(&view, &compact, 300));
    summary = json_get(&compact, "machine_summary");
    FM_CHECK(json_size(json_get(summary, "machines")) == 0 && json_get_bool(json_get(summary, "machines_partial")));
    json_free(&compact);
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &ledger, &workers,
        true, &posts, false, NULL, 1000, 900));
    FM_CHECK(!view.board_complete && json_size(&view.board_unbound) == 1);
    struct json_value bound = fm_parse(
        "{\"vitals\":[{\"box\":\"" FM_BOX_A "\",\"metric\":\"box.load1\",\"seq\":2,"
        "\"timestamp\":990,\"cadence_s\":300,\"present\":true,\"value\":-12}],"
        "\"vitals_returned\":1,\"vitals_total\":1,\"vitals_truncated\":false,"
        "\"vitals_complete\":true,\"vitals_source\":\"verified_ledger_latest\","
        "\"vitals_verification\":\"signature_chain_only\"}");
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &bound, &workers,
        true, &posts, true, fm_test_resolve, 1000, 900));
    FM_CHECK(view.latest_complete && json_size(&view.vitals_bound) == 1);
    FM_CHECK(fm_number(json_at(&view.vitals_bound, 0), "machine_index", 0));
    FM_CHECK(fm_number(json_at(&view.vitals_bound, 0), "value", -12));
    FM_CHECK(json_size(json_get(json_at(&view.rows, 0), "latest_vital_refs")) == 1);
    struct json_value invalid = fm_parse(
        "{\"vitals\":[{\"box\":\"" FM_BOX_A "\",\"metric\":\"box.load1\",\"seq\":0,"
        "\"timestamp\":990,\"cadence_s\":300,\"present\":true,\"value\":12}],"
        "\"vitals_returned\":1,\"vitals_total\":1,\"vitals_truncated\":false,"
        "\"vitals_complete\":true,\"vitals_source\":\"verified_ledger_latest\","
        "\"vitals_verification\":\"signature_chain_only\"}");
    FM_CHECK(zcl_fmc_machines_project_latest(&view, &roster, &invalid, &workers,
        true, &posts, true, fm_test_resolve, 1000, 900));
    FM_CHECK(!view.latest_complete && json_size(&view.vitals_bound) == 0 &&
             json_size(&view.latest_unbound) == 1);
    FM_CHECK(fm_is(json_at(&view.latest_unbound, 0), "verification", "UNKNOWN"));
    json_free(&bound); json_free(&invalid);
    zcl_fmc_machines_free(&view);
    json_free(&posts); json_free(&ledger); json_free(&workers); json_free(&roster);
    return 0;
}

int test_fleet_steer_machines(void)
{
    int failures = 0;
#if defined(ZCL_TESTING)
    failures += fm_carriage_case();
    failures += fm_board_reply_case();
#if defined(__linux__)
    failures += fm_retired_marker_case();
#endif
#endif
    failures += fm_latest_case();
    failures += fm_latest_workers_compact_case();
    failures += fm_platform_compact_case(4);
    failures += fm_platform_compact_case(8);
    failures += fm_signed_post_case();
    failures += fm_complete_case();
    failures += fm_multiple_machines_case();
    failures += fm_stale_future_case();
    failures += fm_discrepancy_cases();
    failures += fm_agent_binding_cases();
    failures += fm_duplicate_box_binding_case();
    failures += fm_bounded_roster_case();
    failures += fm_bad_roster_case();
    for (int kind = 0; kind < 5; kind++)
        failures += fm_mutated_history_case(kind);
    failures += fm_roster_review_case(false);
    failures += fm_roster_review_case(true);
    if (failures == 0)
        printf("fleet_steer_machines: all projection cases passed\n");
    return failures;
}
