/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: bounded machine projection from canonical fleet read replies. */

#include "command/native_fleet_steer_machines.h"
#include "fleet_enrol.h"
#include "base/hex.h"
#include "base/cleanse.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FM_UNKNOWN 0
#define FM_FRESH 1
#define FM_STALE 2
#define FM_METRIC_COUNT 4u

#define FM_PUT_NULL(object, key) do { \
    struct json_value fm_null_value = {0}; \
    json_set_null(&fm_null_value); \
    ok = json_push_kv((object), (key), &fm_null_value) && ok; \
    json_free(&fm_null_value); \
} while (0)

#define FM_PUT_INT(object, key, number) do { \
    int64_t fm_int_value = (int64_t)(number); \
    if (fm_int_value >= 0) \
        ok = json_push_kv_int((object), (key), fm_int_value) && ok; \
    else \
        FM_PUT_NULL((object), (key)); \
} while (0)

#define FM_PUT_TEXT(object, key, text) do { \
    const char *fm_text_value = (text); \
    if (fm_text_value && fm_text_value[0]) \
        ok = json_push_kv_str((object), (key), fm_text_value) && ok; \
    else \
        FM_PUT_NULL((object), (key)); \
} while (0)

struct fm_roster_entry {
    uint8_t box[FLEET_ENROL_PUBKEY_BYTES];
    char name[FLEET_ENROL_NAME_MAX + 1];
    struct fleet_box_facts facts;
    int64_t enrolled_at;
    uint16_t relay_port;
    bool signing_key_present;
    size_t rows;
};
struct fm_roster_collect {
    struct fm_roster_entry entries[FLEET_ENROL_ROSTER_MAX];
    size_t count;
    bool overflow;
};

static void fm_roster_visit(const struct fleet_machine *machine, void *user)
{
    struct fm_roster_collect *c = user;
    const uint8_t *box = machine->receipt.box_pubkey;
    size_t i;
    for (i = 0; i < c->count; i++)
        if (!memcmp(c->entries[i].box, box, FLEET_ENROL_PUBKEY_BYTES)) break;
    if (i == c->count) {
        if (i == FLEET_ENROL_ROSTER_MAX) { c->overflow = true; return; }
        memcpy(c->entries[i].box, box, FLEET_ENROL_PUBKEY_BYTES);
        c->count++;
        c->entries[i].enrolled_at = INT64_MIN;
    }
    struct fm_roster_entry *entry = &c->entries[i];
    entry->rows++;
    if (machine->enrolled_at > entry->enrolled_at) {
        static const uint8_t no_signer[FLEET_ENROL_PUBKEY_BYTES] = {0};
        entry->enrolled_at = machine->enrolled_at;
        entry->relay_port = machine->relay_port;
        entry->facts = machine->receipt.facts;
        entry->signing_key_present = memcmp(machine->receipt.signer_pubkey,
            no_signer, FLEET_ENROL_PUBKEY_BYTES) != 0;
        (void)snprintf(entry->name, sizeof(entry->name), "%s", machine->receipt.invite.name);
    }
}

static bool fm_roster_operator(uint8_t out[FLEET_ENROL_PUBKEY_BYTES])
{
    const char *why = NULL;
    bool joined = false, present = false;
    uint8_t seed[FLEET_ENROL_SEED_BYTES] = {0};
    if (!fleet_enrol_operator_read_existing(out, &joined, &why)) return false;
    if (joined) return true;
    bool ok = fleet_enrol_key_read_existing(seed, out, &present, &why) && present;
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

static bool fm_roster_render_facts(const struct fleet_box_facts *facts,
                                   struct json_value *row)
{
    bool ok = true;
    struct json_value reported = {0};
    json_set_object(&reported);
    ok = json_push_kv_str(&reported, "hostname", facts->hostname) && ok;
    ok = json_push_kv_str(&reported, "os", facts->os) && ok;
    ok = json_push_kv_str(&reported, "arch", facts->arch) && ok;
    ok = json_push_kv_int(&reported, "cores", (int64_t)facts->cores) && ok;
    ok = json_push_kv_int(&reported, "ram_mb", (int64_t)facts->ram_mb) && ok;
    ok = json_push_kv_int(&reported, "disk_free_mb", (int64_t)facts->disk_free_mb) && ok;
    ok = json_push_kv(row, "self_reported", &reported) && ok;
    json_free(&reported);
    return ok;
}

static bool fm_roster_render_row(const struct fm_roster_entry *e, struct json_value *rows)
{
    bool ok = true;
    char hex[FLEET_ENROL_PUBKEY_HEX]; zcl_hex_encode(e->box, sizeof(e->box), hex);
    struct json_value row = {0}, verified = {0};
    json_set_object(&row); json_set_object(&verified);
    ok = json_push_kv_str(&verified, "name", e->name) && ok;
    ok = json_push_kv_str(&verified, "box_pubkey", hex) && ok;
    ok = json_push_kv_int(&verified, "enrolled_at", e->enrolled_at) && ok;
    ok = json_push_kv_int(&verified, "relay_port", e->relay_port) && ok;
    ok = json_push_kv_bool(&verified, "signing_key_present", e->signing_key_present) && ok;
    ok = json_push_kv(&row, "verified", &verified) && ok;
    ok = fm_roster_render_facts(&e->facts, &row) && ok;
    ok = json_push_kv_int(&row, "rows", (int64_t)e->rows) && ok;
    ok = json_push_back(rows, &row) && ok;
    json_free(&verified); json_free(&row);
    return ok;
}

static bool fm_roster_render(const struct fm_roster_collect *c,
                             const struct fleet_roster_scan *scan,
                             struct json_value *out)
{
    bool ok = true;
    struct json_value rows = {0}; json_set_array(&rows);
    size_t shown = c->count < ZCL_FMC_MACHINE_CAP ? c->count : ZCL_FMC_MACHINE_CAP;
    for (size_t i = 0; i < shown; i++) {
        ok = fm_roster_render_row(&c->entries[i], &rows) && ok;
    }
    json_set_object(out);
    ok = json_push_kv(out, "machines", &rows) && ok;
    ok = json_push_kv_int(out, "total", (int64_t)c->count) && ok;
    ok = json_push_kv_int(out, "returned", (int64_t)shown) && ok;
    ok = json_push_kv_int(out, "offset", 0) && ok;
    ok = json_push_kv_int(out, "next_offset", (c->overflow || shown < c->count) ? (int64_t)shown : -1) && ok;
    ok = json_push_kv_int(out, "unverifiable", scan->unverifiable) && ok;
    ok = json_push_kv_bool(out, "truncated", c->overflow || shown < c->count) && ok;
    json_free(&rows);
    return ok;
}

bool zcl_fmc_roster_read_existing(struct json_value *out)
{
    if (!out) return false;
    uint8_t op[FLEET_ENROL_PUBKEY_BYTES];
    struct fleet_roster_scan scan = {0};
    struct fm_roster_collect c = {0};
    const char *why = NULL;
    if (!fm_roster_operator(op) || !fleet_roster_each_existing(op, fm_roster_visit, &c, &scan, &why))
        return false;
    return fm_roster_render(&c, &scan, out);
}

static const char *const fm_metric_names[FM_METRIC_COUNT] = {
    "box.load1", "box.cores", "box.ram_used_mib", "box.ram_total_mib"
};

struct fm_metric {
    int64_t seq;
    int64_t timestamp;
    int64_t value;
    int64_t cadence;
    bool seen;
    bool present;
};

struct fm_history {
    const struct json_value *reply;
    struct fm_metric metrics[FM_METRIC_COUNT];
    int64_t head;
    int64_t heartbeat_seq;
    int64_t heartbeat_timestamp;
    const char *delegation;
    const char *verification;
    bool available;
    bool discrepancy;
    bool usable;
};

static const struct json_value *fm_field(const struct json_value *object,
                                         const char *key,
                                         enum json_type type)
{
    const struct json_value *value = json_get(object, key);
    return value && value->type == type ? value : NULL;
}

static int64_t fm_number(const struct json_value *object, const char *key,
                         int64_t fallback)
{
    const struct json_value *value = fm_field(object, key, JSON_INT);
    return value ? json_get_int(value) : fallback;
}

static const char *fm_text(const struct json_value *object, const char *key)
{
    const struct json_value *value = fm_field(object, key, JSON_STR);
    return value ? json_get_str(value) : NULL;
}

static bool fm_boolean(const struct json_value *object, const char *key,
                       bool *present)
{
    const struct json_value *value = fm_field(object, key, JSON_BOOL);
    *present = value != NULL;
    return value && json_get_bool(value);
}

static bool fm_hex64(const char *text)
{
    if (!text || strlen(text) != 64)
        return false;
    for (size_t i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

static int64_t fm_age(long long now, int64_t timestamp)
{
    if (now < 0 || timestamp < 0 || (int64_t)now < timestamp)
        return -1;
    return (int64_t)now - timestamp;
}

static int fm_freshness(const struct fm_metric *metric, long long now,
                        long long window, int64_t *age)
{
    *age = metric->seen ? fm_age(now, metric->timestamp) : -1;
    if (!metric->seen || *age < 0)
        return FM_UNKNOWN;
    int64_t cadence = metric->cadence > 0 ? metric->cadence : 0;
    int64_t threshold = cadence > INT64_MAX / 2 ? INT64_MAX : 2 * cadence;
    if ((int64_t)window > threshold)
        threshold = (int64_t)window;
    return *age <= threshold ? FM_FRESH : FM_STALE;
}

static const char *fm_state_name(int state)
{
    if (state == FM_FRESH)
        return "FRESH";
    if (state == FM_STALE)
        return "STALE";
    return "UNKNOWN";
}

static int fm_metric_index(const char *name)
{
    for (size_t i = 0; i < FM_METRIC_COUNT; i++)
        if (name && strcmp(name, fm_metric_names[i]) == 0)
            return (int)i;
    return -1;
}

static void fm_history_reset(struct fm_history *history)
{
    memset(history, 0, sizeof(*history));
    history->head = -1;
    history->heartbeat_seq = -1;
    history->heartbeat_timestamp = -1;
    history->delegation = "UNKNOWN";
    history->verification = "UNKNOWN";
}

static bool fm_history_row(struct fm_history *history,
                           const struct json_value *row, int64_t *maximum)
{
    const struct json_value *seq_value = fm_field(row, "seq", JSON_INT);
    const struct json_value *time_value = fm_field(row, "timestamp", JSON_INT);
    const struct json_value *cadence_value = fm_field(row, "cadence_s", JSON_INT);
    const char *metric_name = fm_text(row, "metric");
    bool present = false, have_present = false;
    if (!seq_value || !time_value || !cadence_value || !metric_name)
        return false;
    present = fm_boolean(row, "present", &have_present);
    if (!have_present)
        return false;
    int64_t seq = json_get_int(seq_value);
    if (seq <= 0 || seq <= *maximum || seq > history->head)
        return false;
    if (present && !fm_field(row, "value", JSON_INT))
        return false;
    *maximum = seq;
    history->heartbeat_seq = seq;
    history->heartbeat_timestamp = json_get_int(time_value);
    int index = fm_metric_index(metric_name);
    if (index < 0)
        return true;
    struct fm_metric *metric = &history->metrics[index];
    metric->seen = true;
    metric->present = present;
    metric->seq = seq;
    metric->timestamp = json_get_int(time_value);
    metric->cadence = json_get_int(cadence_value);
    metric->value = present ? fm_number(row, "value", 0) : 0;
    return true;
}

static bool fm_history_provenance(struct fm_history *history)
{
    const struct json_value *reply = history->reply;
    const char *verification = fm_text(reply, "verification");
    const char *delegation = fm_text(reply, "delegation");
    history->head = fm_number(reply, "snapshot_head", -1);
    if (delegation && strcmp(delegation, "not_evaluated") == 0)
        history->delegation = delegation;
    if (!verification || strcmp(verification, "signature_chain_only") != 0)
        return false;
    history->verification = verification;
    return true;
}

static void fm_history_validate(struct fm_history *history)
{
    const struct json_value *reply = history->reply;
    const struct json_value *rows = fm_field(reply, "rows", JSON_ARR);
    bool more = fm_boolean(reply, "more", &(bool){0});
    bool found = fm_boolean(reply, "found", &(bool){0});
    bool have_more = fm_field(reply, "more", JSON_BOOL) != NULL;
    bool have_found = fm_field(reply, "found", JSON_BOOL) != NULL;
    if (!rows || !fm_history_provenance(history) || !have_more || more ||
        !have_found || !found || history->head < 0)
        return;
    int64_t maximum = 0;
    for (size_t i = 0; i < json_size(rows); i++)
        if (!fm_history_row(history, json_at(rows, i), &maximum))
            return;
    if (maximum != history->head)
        return;
    history->usable = true;
}

static bool fm_different_text(const char *left, const char *right)
{
    return (!left != !right) || (left && right && strcmp(left, right) != 0);
}

static void fm_history_merge(struct fm_history *history,
                             const struct json_value *candidate)
{
    const char *verification = fm_text(candidate, "verification");
    const char *delegation = fm_text(candidate, "delegation");
    if (history->available) {
        history->discrepancy = true;
        if (fm_different_text(verification,
                              fm_text(history->reply, "verification")) ||
            fm_different_text(delegation,
                              fm_text(history->reply, "delegation"))) {
            history->verification = "UNKNOWN";
            history->delegation = "UNKNOWN";
        }
        return;
    }
    history->available = true;
    history->reply = candidate;
    if (verification && strcmp(verification, "signature_chain_only") == 0)
        history->verification = verification;
    if (delegation && strcmp(delegation, "not_evaluated") == 0)
        history->delegation = delegation;
}

static void fm_history_for(struct fm_history *history,
                           const struct json_value *histories, const char *box)
{
    fm_history_reset(history);
    if (!histories || histories->type != JSON_ARR || !fm_hex64(box))
        return;
    for (size_t i = 0; i < json_size(histories); i++) {
        const struct json_value *candidate = json_at(histories, i);
        const char *candidate_box = fm_text(candidate, "box");
        if (candidate_box && strcmp(candidate_box, box) == 0)
            fm_history_merge(history, candidate);
    }
    if (history->available && !history->discrepancy)
        fm_history_validate(history);
}

static bool fm_emit_metric(struct json_value *object, const char *name,
                           const struct fm_metric *metric, long long now,
                           long long window, int *state, int64_t *current)
{
    bool ok = true;
    int64_t age = -1;
    *state = fm_freshness(metric, now, window, &age);
    *current = *state == FM_FRESH && metric->present ? metric->value : -1;
    struct json_value row = {0};
    json_set_object(&row);
    FM_PUT_INT(&row, "seq", metric->seen ? metric->seq : -1);
    FM_PUT_INT(&row, "timestamp", metric->seen ? metric->timestamp : -1);
    FM_PUT_INT(&row, "age_s", age);
    FM_PUT_INT(&row, "cadence_s", metric->seen ? metric->cadence : -1);
    ok = json_push_kv_str(&row, "state", fm_state_name(*state)) && ok;
    ok = json_push_kv_bool(&row, "present", metric->seen && metric->present) && ok;
    FM_PUT_INT(&row, "value", *current);
    ok = json_push_kv(object, name, &row) && ok;
    json_free(&row);
    return ok;
}

static bool fm_metric_complete(size_t index, int state, bool present,
                               int64_t value)
{
    if (state != FM_FRESH || !present || value < 0)
        return false;
    return index != 1 || value > 0;
}

static int64_t fm_ram_available(const int states[FM_METRIC_COUNT],
                                const int64_t values[FM_METRIC_COUNT])
{
    if (states[2] != FM_FRESH || states[3] != FM_FRESH || values[2] < 0 ||
        values[3] < values[2])
        return -1;
    return values[3] - values[2];
}

static bool fm_emit_vitals(struct json_value *machine,
                           const struct fm_history *history, long long now,
                           long long window, bool *all_fresh)
{
    bool ok = true;
    int states[FM_METRIC_COUNT];
    int64_t values[FM_METRIC_COUNT];
    struct json_value vitals = {0};
    json_set_object(&vitals);
    *all_fresh = history->usable;
    for (size_t i = 0; i < FM_METRIC_COUNT; i++) {
        struct fm_metric empty = {.seq = -1, .timestamp = -1};
        const struct fm_metric *metric = history->usable
                                             ? &history->metrics[i]
                                             : &empty;
        if (metric->seen && metric->timestamp > history->heartbeat_timestamp)
            metric = &empty;
        ok = fm_emit_metric(&vitals, fm_metric_names[i], metric, now, window,
                            &states[i], &values[i]) && ok;
        if (!fm_metric_complete(i, states[i], metric->present, values[i]))
            *all_fresh = false;
    }
    ok = json_push_kv(machine, "metrics", &vitals) && ok;
    json_free(&vitals);
    FM_PUT_INT(machine, "load1_centi", values[0]);
    FM_PUT_INT(machine, "cpus", values[1]);
    FM_PUT_INT(machine, "ram_used_mib", values[2]);
    FM_PUT_INT(machine, "ram_total_mib", values[3]);
    int64_t available = fm_ram_available(states, values);
    if (available < 0)
        *all_fresh = false;
    FM_PUT_INT(machine, "ram_avail_mib", available);
    return ok;
}

static const char *fm_worker_signer(const struct json_value *worker)
{
    const char *post = fm_text(worker, "board_post");
    const char *signer = fm_text(worker, "board_signer");
    return fm_hex64(post) && fm_hex64(signer) ? signer : NULL;
}

static size_t fm_roster_box_count(const struct json_value *roster_rows,
                                  const char *box)
{
    size_t matches = 0;
    for (size_t i = 0; roster_rows && i < json_size(roster_rows); i++) {
        const struct json_value *verified = fm_field(json_at(roster_rows, i),
                                                     "verified", JSON_OBJ);
        const char *candidate = fm_text(verified, "box_pubkey");
        if (box && candidate && strcmp(candidate, box) == 0)
            matches++;
    }
    return matches;
}

static bool fm_emit_agent(struct json_value *agents,
                          const struct json_value *worker)
{
    bool ok = true;
    struct json_value row = {0};
    json_set_object(&row);
    FM_PUT_TEXT(&row, "name", fm_text(worker, "name"));
    FM_PUT_TEXT(&row, "current_ref", fm_text(worker, "current_ref"));
    FM_PUT_TEXT(&row, "stage", fm_text(worker, "stage"));
    FM_PUT_TEXT(&row, "state", fm_text(worker, "state"));
    FM_PUT_TEXT(&row, "last_seen_ts", fm_text(worker, "last_seen_ts"));
    FM_PUT_TEXT(&row, "workspace_head", fm_text(worker, "workspace_head"));
    FM_PUT_TEXT(&row, "workspace_selector", fm_text(worker, "workspace_selector"));
    FM_PUT_TEXT(&row, "board_post", fm_text(worker, "board_post"));
    ok = json_push_kv_str(&row, "source", "signed_board_mail") && ok;
    ok = json_push_kv_str(&row, "task_evidence", "worker_self_report") && ok;
    ok = json_push_back(agents, &row) && ok;
    json_free(&row);
    return ok;
}

static bool fm_worker_matches(const struct json_value *worker, const char *box,
                              bool duplicate_box)
{
    const char *candidate = fm_worker_signer(worker);
    return !duplicate_box && candidate && box && strcmp(candidate, box) == 0;
}

static bool fm_emit_agents(struct json_value *machine,
                           const struct json_value *workers,
                           const char *box, bool duplicate_box, bool workers_complete,
                           size_t unbound_workers)
{
    bool ok = true;
    size_t bound = 0;
    struct json_value agents = {0};
    json_set_array(&agents);
    for (size_t i = 0; workers && workers->type == JSON_ARR &&
                       i < json_size(workers); i++) {
        const struct json_value *worker = json_at(workers, i);
        if (!fm_worker_matches(worker, box, duplicate_box))
            continue;
        bound++;
        ok = fm_emit_agent(&agents, worker) && ok;
    }
    ok = json_push_kv(machine, "agents", &agents) && ok;
    json_free(&agents);
    const char *state = !duplicate_box && workers_complete && unbound_workers == 0
                            ? "BOUND"
                            : (bound > 0 ? "PARTIAL" : "UNKNOWN");
    ok = json_push_kv_str(machine, "agents_state", state) && ok;
    ok = json_push_kv_int(machine, "agents_unbound_total",
                          (int64_t)unbound_workers) && ok;
    return ok;
}

static bool fm_same_box(const struct json_value *rows, size_t index,
                        const char *box)
{
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        if (i == index)
            continue;
        const struct json_value *verified = fm_field(json_at(rows, i),
                                                     "verified", JSON_OBJ);
        const char *candidate = fm_text(verified, "box_pubkey");
        if (candidate && box && strcmp(candidate, box) == 0)
            return true;
    }
    return false;
}

static bool fm_same_name(const struct json_value *rows, size_t index,
                         const char *name)
{
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        if (i == index)
            continue;
        const struct json_value *verified = fm_field(json_at(rows, i),
                                                     "verified", JSON_OBJ);
        const char *candidate = fm_text(verified, "name");
        if (candidate && name && strcmp(candidate, name) == 0)
            return true;
    }
    return false;
}

static bool fm_emit_roster(struct json_value *machine,
                           const struct json_value *source, const char *name,
                           const char *box, bool duplicate_box,
                           bool duplicate_name, const struct fm_history *history)
{
    bool ok = true;
    FM_PUT_TEXT(machine, "name", name);
    FM_PUT_TEXT(machine, "box_pubkey", box);
    const struct json_value *reported = fm_field(source, "self_reported", JSON_OBJ);
    if (reported)
        ok = json_push_kv(machine, "self_reported", reported) && ok;
    FM_PUT_INT(machine, "roster_rows", fm_number(source, "rows", -1));
    ok = json_push_kv_bool(machine, "duplicate_box", duplicate_box) && ok;
    ok = json_push_kv_bool(machine, "name_discrepancy", duplicate_name) && ok;
    ok = json_push_kv_str(machine, "roster_evidence",
                          "operator_signature_verified") && ok;
    ok = json_push_kv_str(machine, "vitals_evidence",
                          history->verification) && ok;
    FM_PUT_TEXT(machine, "vitals_delegation", history->delegation);
    FM_PUT_INT(machine, "history_snapshot_head", history->head);
    ok = json_push_kv_bool(machine, "history_complete", history->usable) && ok;
    ok = json_push_kv_bool(machine, "history_discrepancy",
                           history->discrepancy) && ok;
    return ok;
}

static int fm_emit_heartbeat(struct json_value *machine,
                             const struct fm_history *history, long long now,
                             long long window, bool *all_ok)
{
    bool ok = true;
    int state = FM_UNKNOWN;
    int64_t age = -1;
    if (history->usable && history->heartbeat_seq > 0) {
        struct fm_metric beat = {.seen = true,
                                 .timestamp = history->heartbeat_timestamp,
                                 .cadence = 0};
        state = fm_freshness(&beat, now, window, &age);
    }
    FM_PUT_INT(machine, "heartbeat_seq", history->heartbeat_seq);
    FM_PUT_INT(machine, "heartbeat_ts", history->heartbeat_timestamp);
    FM_PUT_INT(machine, "heartbeat_age_s", age);
    *all_ok = json_push_kv_str(machine, "heartbeat_state",
                               state == FM_FRESH
                                   ? "LIVE"
                                   : (state == FM_STALE ? "STALE" : "UNKNOWN")) &&
              ok && *all_ok;
    return state;
}

static bool fm_emit_machine(struct zcl_fmc_machines *view,
                            const struct json_value *roster_rows, size_t index,
                            const struct json_value *histories,
                            const struct json_value *workers, long long now,
                            long long window)
{
    bool ok = true;
    const struct json_value *source = json_at(roster_rows, index);
    const struct json_value *verified = fm_field(source, "verified", JSON_OBJ);
    if (!verified) {
        view->complete = false;
        return true;
    }
    const char *name = fm_text(verified, "name");
    const char *box = fm_text(verified, "box_pubkey");
    bool duplicate_box = fm_same_box(roster_rows, index, box);
    bool duplicate_name = fm_same_name(roster_rows, index, name);
    struct fm_history history;
    fm_history_for(&history, histories, box);
    if (!name || !name[0] || !fm_hex64(box) || !history.usable || duplicate_box ||
        duplicate_name)
        view->complete = false;

    struct json_value machine = {0};
    json_set_object(&machine);
    ok = fm_emit_roster(&machine, source, name, box, duplicate_box,
                        duplicate_name, &history) && ok;
    int heartbeat_state = fm_emit_heartbeat(&machine, &history, now, window, &ok);
    if (heartbeat_state != FM_FRESH)
        view->complete = false;

    bool all_fresh = false;
    ok = fm_emit_vitals(&machine, &history, now, window, &all_fresh) && ok;
    if (!all_fresh)
        view->complete = false;
    ok = fm_emit_agents(&machine, workers, box, duplicate_box, view->workers_complete,
                        view->unbound_workers) && ok;
    ok = json_push_back(&view->rows, &machine) && ok;
    json_free(&machine);
    return ok;
}

void zcl_fmc_machines_init(struct zcl_fmc_machines *view)
{
    memset(view, 0, sizeof(*view));
    json_init(&view->rows);
    json_set_array(&view->rows);
    json_init(&view->latest_unbound);
    json_set_array(&view->latest_unbound);
    json_init(&view->board_unbound);
    json_set_array(&view->board_unbound);
    json_init(&view->observations);
    json_set_array(&view->observations);
    json_init(&view->vitals_bound);
    json_set_array(&view->vitals_bound);
}

void zcl_fmc_machines_free(struct zcl_fmc_machines *view)
{
    json_free(&view->rows);
    json_free(&view->latest_unbound);
    json_free(&view->board_unbound);
    json_free(&view->observations);
    json_free(&view->vitals_bound);
    memset(view, 0, sizeof(*view));
}

struct fm_roster_page {
    const struct json_value *rows;
    size_t count;
    int64_t total;
    int64_t returned;
    int64_t offset;
    int64_t next_offset;
    int64_t unverifiable;
    bool have_truncated;
    bool truncated;
};

static bool fm_roster_whole(const struct fm_roster_page *page)
{
    return page->rows && page->total >= 0 &&
           (uint64_t)page->total == page->count && page->returned >= 0 &&
           (uint64_t)page->returned == page->count && page->offset == 0 &&
           page->next_offset == -1 && page->unverifiable == 0 &&
           page->have_truncated && !page->truncated;
}

static void fm_roster_state(struct zcl_fmc_machines *view,
                            const struct json_value *roster,
                            struct fm_roster_page *page)
{
    memset(page, 0, sizeof(*page));
    page->rows = fm_field(roster, "machines", JSON_ARR);
    page->count = page->rows ? json_size(page->rows) : 0;
    page->total = fm_number(roster, "total", -1);
    page->returned = fm_number(roster, "returned", -1);
    page->offset = fm_number(roster, "offset", -1);
    page->next_offset = fm_number(roster, "next_offset", -2);
    page->unverifiable = fm_number(roster, "unverifiable", -1);
    page->truncated = fm_boolean(roster, "truncated", &page->have_truncated);
    view->total = page->total >= 0 && (uint64_t)page->total >= page->count
                      ? (size_t)page->total
                      : page->count;
    view->roster_ok = fm_roster_whole(page);
    view->truncated = view->total > ZCL_FMC_MACHINE_CAP ||
                      (page->have_truncated && page->truncated) ||
                      view->total > page->count;
}

static void fm_count_unbound_workers(struct zcl_fmc_machines *view,
                                     const struct json_value *rows,
                                     const struct json_value *workers)
{
    if (!workers || workers->type != JSON_ARR) {
        view->unbound_workers = 1;
        return;
    }
    for (size_t i = 0; i < json_size(workers); i++) {
        const char *signer = fm_worker_signer(json_at(workers, i));
        if (!signer || fm_roster_box_count(rows, signer) != 1)
            view->unbound_workers++;
    }
}

bool zcl_fmc_machines_project(struct zcl_fmc_machines *view,
    const struct json_value *roster, const struct json_value *histories,
    const struct json_value *workers, bool workers_complete,
    long long now, long long heartbeat_window_s)
{
    if (!view || heartbeat_window_s < 0)
        return false;
    json_free(&view->rows);
    json_init(&view->rows);
    json_set_array(&view->rows);
    struct fm_roster_page page;
    fm_roster_state(view, roster, &page);
    view->unbound_workers = 0;
    view->workers_complete = workers_complete && workers &&
                             workers->type == JSON_ARR;
    view->complete = view->roster_ok && view->workers_complete &&
                     view->total > 0;
    if (view->truncated || !view->workers_complete)
        view->complete = false;
    fm_count_unbound_workers(view, page.rows, workers);
    if (view->unbound_workers > 0)
        view->complete = false;

    bool ok = true;
    size_t limit = page.count > ZCL_FMC_MACHINE_CAP ? ZCL_FMC_MACHINE_CAP
                                                    : page.count;
    for (size_t i = 0; page.rows && i < limit; i++)
        ok = fm_emit_machine(view, page.rows, i, histories, workers, now,
                             heartbeat_window_s) && ok;
    return ok;
}

static bool fm_unique_machine_boxes(const struct zcl_fmc_machines *view)
{
    for (size_t i = 0; i < json_size(&view->rows); i++)
        if (json_get_bool(json_get(json_at(&view->rows, i), "duplicate_box")))
            return false;
    return true;
}

static bool fm_agents_complete(const struct zcl_fmc_machines *view)
{
    return view->roster_ok && !view->truncated && fm_unique_machine_boxes(view) &&
           view->workers_complete && view->unbound_workers == 0;
}

static bool fm_emit_sources(const struct zcl_fmc_machines *view, struct json_value *data)
{
    bool ok = json_push_kv(data, "machines", &view->rows);
    ok = json_push_kv(data, "machine_unbound_vitals", &view->latest_unbound) && ok;
    ok = json_push_kv(data, "machine_unbound_board", &view->board_unbound) && ok;
    ok = json_push_kv(data, "machine_board_observations", &view->observations) && ok;
    ok = json_push_kv(data, "machine_vitals_observations", &view->vitals_bound) && ok;
    ok = json_push_kv_bool(data, "machine_vitals_source_complete", view->latest_complete) && ok;
    ok = json_push_kv_bool(data, "machine_board_source_complete", view->board_complete) && ok;
    return ok;
}

bool zcl_fmc_machines_emit(const struct zcl_fmc_machines *view,
    struct json_value *data)
{
    if (!view || !data || data->type != JSON_OBJ)
        return false;
    bool ok = fm_emit_sources(view, data);
    ok = json_push_kv_int(data, "machines_total", (int64_t)view->total) && ok;
    ok = json_push_kv_bool(data, "machines_truncated", view->truncated) && ok;
    ok = json_push_kv_bool(data, "machines_complete", view->complete) && ok;
    ok = json_push_kv_bool(data, "machine_agents_complete",
                           fm_agents_complete(view)) && ok;
    ok = json_push_kv_int(data, "machine_agents_unbound_total",
                          (int64_t)view->unbound_workers) && ok;
    ok = json_push_kv_str(data, "machines_reason",
        view->complete
            ? "verified roster, fresh signed vitals and board-bound workers"
            : "machine heartbeat, vitals or agent evidence is missing, stale, discrepant or unbound") && ok;
    return ok;
}


static int64_t fm_box_index(const struct zcl_fmc_machines *view, const char *box)
{
    int64_t found = -1;
    if (!view->roster_ok || !fm_hex64(box)) return -1;
    for (size_t i = 0; i < json_size(&view->rows); i++) {
        const struct json_value *machine = json_at(&view->rows, i);
        const char *key = fm_text(machine, "box_pubkey");
        if (key && !strcmp(key, box)) {
            if (found >= 0 || json_get_bool(json_get(machine, "duplicate_box"))) return -1;
            found = (int64_t)i;
        }
    }
    return found;
}

static bool fm_latest_valid(const struct json_value *row)
{
    bool have = false;
    bool present = fm_boolean(row, "present", &have);
    return fm_hex64(fm_text(row, "box")) && fm_text(row, "metric") &&
           fm_number(row, "seq", -1) > 0 && fm_number(row, "timestamp", -1) >= 0 &&
           fm_number(row, "cadence_s", -1) >= 0 && have &&
           (!present || fm_field(row, "value", JSON_INT));
}

static bool fm_latest_identity(struct json_value *row, const struct json_value *input, int64_t index, long long now)
{
    bool ok = true;
    FM_PUT_TEXT(row, "box", fm_text(input, "box"));
    FM_PUT_TEXT(row, "metric", fm_text(input, "metric"));
    FM_PUT_INT(row, "seq", fm_number(input, "seq", -1));
    FM_PUT_INT(row, "timestamp", fm_number(input, "timestamp", -1));
    FM_PUT_INT(row, "age_s", fm_age(now, fm_number(input, "timestamp", -1)));
    FM_PUT_INT(row, "cadence_s", fm_number(input, "cadence_s", -1));
    FM_PUT_INT(row, "machine_index", index);
    return ok;
}

static bool fm_latest_values(struct json_value *row, const struct json_value *input,
    bool valid, const char *delegation, long long now, long long window)
{
    bool ok = true;
    struct fm_metric metric = {.seen = valid, .timestamp = fm_number(input, "timestamp", -1),
                               .cadence = fm_number(input, "cadence_s", -1)};
    int64_t metric_age = -1;
    int state = fm_freshness(&metric, now, window, &metric_age);
    ok = json_push_kv_str(row, "state", fm_state_name(state)) && ok;
    bool hp = false, present = fm_boolean(input, "present", &hp);
    ok = json_push_kv_bool(row, "present", hp && present) && ok;
    if (valid && present)
        ok = json_push_kv(row, "value", json_get(input, "value")) && ok;
    else
        FM_PUT_NULL(row, "value");
    ok = json_push_kv_str(row, "verification", valid ? "signature_chain_only" : "UNKNOWN") && ok;
    ok = json_push_kv_str(row, "delegation", valid && delegation &&
                          !strcmp(delegation, "not_evaluated") ? delegation : "UNKNOWN") && ok;
    return ok;
}

static bool fm_latest_row(struct zcl_fmc_machines *view, const struct json_value *input,
                          bool trusted, const char *delegation, long long now, long long window)
{
    bool ok = true;
    bool valid = trusted && fm_latest_valid(input);
    if (!valid) view->latest_complete = false;
    int64_t index = valid ? fm_box_index(view, fm_text(input, "box")) : -1;
    struct json_value row = {0}; json_set_object(&row);
    ok = fm_latest_identity(&row, input, index, now) && ok;
    ok = fm_latest_values(&row, input, valid, delegation, now, window) && ok;
    ok = json_push_back(index >= 0 ? &view->vitals_bound : &view->latest_unbound, &row) && ok;
    json_free(&row);
    return ok;
}

static bool fm_latest_rows(struct zcl_fmc_machines *view,
                           const struct json_value *ledger, long long now, long long window)
{
    const struct json_value *rows = fm_field(ledger, "vitals", JSON_ARR);
    bool hc = false, ht = false;
    bool complete = fm_boolean(ledger, "vitals_complete", &hc);
    bool truncated = fm_boolean(ledger, "vitals_truncated", &ht);
    const char *source = fm_text(ledger, "vitals_source");
    const char *verification = fm_text(ledger, "vitals_verification");
    const char *delegation = fm_text(ledger, "vitals_delegation");
    int64_t returned = fm_number(ledger, "vitals_returned", -1);
    int64_t total = fm_number(ledger, "vitals_total", -1);
    bool trusted = rows && source && !strcmp(source, "verified_ledger_latest") &&
                   verification && !strcmp(verification, "signature_chain_only");
    view->latest_complete = trusted && hc && complete && ht && !truncated &&
        returned >= 0 && total == returned && (uint64_t)returned == json_size(rows);
    bool ok = true;
    for (size_t i = 0; rows && i < json_size(rows); i++)
        ok = fm_latest_row(view, json_at(rows, i), trusted, delegation, now, window) && ok;
    return ok;
}

static int64_t fm_receiver_index(const struct zcl_fmc_machines *view,
                                 const char *name)
{
    int64_t found = -1;
    if (!view->roster_ok || !name) return -1;
    for (size_t i = 0; i < json_size(&view->rows); i++) {
        const struct json_value *machine = json_at(&view->rows, i);
        const char *n = fm_text(machine, "name");
        if (n && !strcmp(n, name)) {
            if (found >= 0 || json_get_bool(json_get(machine, "duplicate_box")) ||
                json_get_bool(json_get(machine, "name_discrepancy"))) return -1;
            found = (int64_t)i;
        }
    }
    return found;
}

static bool fm_board_identity(struct json_value *row, const struct json_value *post,
    const char *kind, const char *host, int64_t index, const char *name, long long now)
{
    bool ok = true;
    FM_PUT_TEXT(row, "id", fm_text(post, "id"));
    FM_PUT_TEXT(row, "kind", kind);
    FM_PUT_TEXT(row, "host", host);
    FM_PUT_TEXT(row, "ref", fm_text(post, "ref"));
    FM_PUT_TEXT(row, "agent", fm_text(post, "agent"));
    FM_PUT_TEXT(row, "receiver", index >= 0 ? name : NULL);
    FM_PUT_INT(row, "machine_index", index);
    FM_PUT_INT(row, "age_s", fm_age(now, fm_number(post, "created_at", -1)));
    return ok;
}

static bool fm_board_valid(const struct json_value *post, const char *host)
{
    return fm_hex64(host) && fm_hex64(fm_text(post, "id")) &&
           fm_number(post, "created_at", -1) >= 0;
}

static bool fm_latest_board_row(struct zcl_fmc_machines *view, const struct json_value *post,
                                zcl_fmc_peer_resolver resolve, long long now)
{
    bool ok = true;
    const char *kind = fm_text(post, "kind"), *host = fm_text(post, "host");
    if (!kind || (strcmp(kind, "claim") && strcmp(kind, "offer"))) return true;
    bool valid = fm_board_valid(post, host);
    if (!valid) view->board_complete = false;
    char name[128] = {0};
    int64_t index = valid && resolve && resolve(host, name, sizeof(name))
                        ? fm_receiver_index(view, name) : -1;
    if (index < 0) view->board_complete = false;
    struct json_value row = {0}; json_set_object(&row);
    ok = fm_board_identity(&row, post, kind, host, index, name, now) && ok;
    ok = json_push_kv_str(&row, "source", valid ? "verified_signed_board_post" : "UNKNOWN") && ok;
    ok = json_push_back(index >= 0 ? &view->observations : &view->board_unbound, &row) && ok;
    json_free(&row);
    return ok;
}

static bool fm_latest_board(struct zcl_fmc_machines *view,
                            const struct json_value *posts,
                            zcl_fmc_peer_resolver resolve, long long now)
{
    bool ok = true;
    for (size_t i = 0; posts && posts->type == JSON_ARR && i < json_size(posts); i++)
        ok = fm_latest_board_row(view, json_at(posts, i), resolve, now) && ok;
    return ok;
}

static bool fm_machine_refs(struct zcl_fmc_machines *view)
{
    bool ok = true;
    for (size_t i = 0; i < json_size(&view->rows); i++) {
        struct json_value vitals = {0}, board = {0};
        json_set_array(&vitals); json_set_array(&board);
        const struct json_value *sources[] = {&view->vitals_bound, &view->observations};
        struct json_value *refs[] = {&vitals, &board};
        for (size_t k = 0; k < 2; k++) {
            for (size_t j = 0; j < json_size(sources[k]); j++) {
                if (fm_number(json_at(sources[k], j), "machine_index", -1) != (int64_t)i)
                    continue;
                struct json_value index = {0}; json_set_int(&index, (int64_t)j);
                ok = json_push_back(refs[k], &index) && ok;
                json_free(&index);
            }
        }
        struct json_value *machine = &view->rows.children[i];
        ok = json_push_kv(machine, "latest_vital_refs", &vitals) && ok;
        ok = json_push_kv(machine, "board_observation_refs", &board) && ok;
        json_free(&vitals); json_free(&board);
    }
    return ok;
}

static const char *fm_roster_name_box(const struct json_value *roster,
                                      const char *name)
{
    const struct json_value *rows = fm_field(roster, "machines", JSON_ARR);
    const char *box = NULL;
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        const struct json_value *verified = fm_field(json_at(rows, i), "verified", JSON_OBJ);
        if (!name || !fm_text(verified, "name") || strcmp(fm_text(verified, "name"), name))
            continue;
        if (box)
            return NULL;
        box = fm_text(verified, "box_pubkey");
    }
    return box;
}

static bool fm_workers_resolve(struct json_value *bound,
                               const struct json_value *roster,
                               const struct json_value *workers,
                               zcl_fmc_peer_resolver resolve)
{
    json_init(bound);
    if (!workers)
        return true;
    if (!json_copy_checked(bound, workers))
        return false;
    if (bound->type != JSON_ARR || !resolve)
        return true;
    for (size_t i = 0; i < json_size(bound); i++) {
        struct json_value *worker = &bound->children[i];
        const char *signer = fm_worker_signer(worker);
        if (!signer)
            continue;
        char name[128];
        const char *box = resolve(signer, name, sizeof(name))
                              ? fm_roster_name_box(roster, name)
                              : NULL;
        json_set_str((struct json_value *)json_get(worker, "board_signer"),
                     box ? box : "");
    }
    return true;
}

bool zcl_fmc_machines_project_latest(struct zcl_fmc_machines *view,
    const struct json_value *roster, const struct json_value *ledger,
    const struct json_value *workers, bool workers_complete,
    const struct json_value *board_items, bool board_complete,
    zcl_fmc_peer_resolver resolve, long long now, long long heartbeat_window_s)
{
    struct json_value bound = {0};
    bool resolved = fm_workers_resolve(&bound, roster, workers, resolve);
    bool ok = resolved && zcl_fmc_machines_project(view, roster, NULL, &bound,
                                  workers_complete, now, heartbeat_window_s);
    json_free(&bound);
    if (!ok) return false;
    json_set_array(&view->latest_unbound); json_set_array(&view->board_unbound);
    json_set_array(&view->observations); json_set_array(&view->vitals_bound);
    view->board_complete = view->roster_ok && board_complete && board_items &&
                           board_items->type == JSON_ARR;
    return fm_latest_rows(view, ledger, now, heartbeat_window_s) &&
           fm_latest_board(view, board_items, resolve, now) &&
           fm_machine_refs(view);
}

static bool fm_compact_refs(struct json_value *dest, const char *key,
                            const struct json_value *refs,
                            const struct json_value *source)
{
    struct json_value rows = {0}; json_set_array(&rows);
    bool ok = refs && refs->type == JSON_ARR;
    for (size_t i = 0; ok && i < json_size(refs); i++) {
        const struct json_value *index = json_at(refs, i);
        if (!index || index->type != JSON_INT || json_get_int(index) < 0 ||
            (uint64_t)json_get_int(index) >= json_size(source)) {
            ok = false; break;
        }
        ok = json_push_back(&rows, json_at(source, (size_t)json_get_int(index)));
    }
    ok = ok && json_push_kv(dest, key, &rows);
    json_free(&rows);
    return ok;
}

static bool fm_compact_agents(const struct json_value *source, struct json_value *out)
{
    static const char *const fields[] = {
        "name", "state", "stage", "current_ref", "last_seen_ts"
    };
    const struct json_value *source_agents = fm_field(source, "agents", JSON_ARR);
    struct json_value agents = {0};
    bool ok = source_agents != NULL;
    json_set_array(&agents);
    for (size_t i = 0; ok && i < json_size(source_agents); i++) {
        const struct json_value *source_agent = json_at(source_agents, i);
        struct json_value agent = {0};
        json_set_object(&agent);
        for (size_t k = 0; k < sizeof(fields) / sizeof(fields[0]); k++)
            FM_PUT_TEXT(&agent, fields[k], fm_text(source_agent, fields[k]));
        ok = json_push_back(&agents, &agent) && ok;
        json_free(&agent);
    }
    ok = json_push_kv(out, "agents", &agents) && ok;
    FM_PUT_TEXT(out, "agents_state", fm_text(source, "agents_state"));
    json_free(&agents);
    return ok;
}

static bool fm_compact_row(const struct zcl_fmc_machines *view, size_t index,
                           struct json_value *out)
{
    const struct json_value *source = json_at(&view->rows, index);
    const struct json_value *reported = fm_field(source, "self_reported", JSON_OBJ);
    bool ok = true;
    json_set_object(out);
    FM_PUT_TEXT(out, "name", fm_text(source, "name"));
    FM_PUT_TEXT(out, "box_pubkey", fm_text(source, "box_pubkey"));
    if (reported)
        ok = json_push_kv(out, "self_reported", reported) && ok;
    ok = fm_compact_agents(source, out) && ok;
    ok = fm_compact_refs(out, "vitals", json_get(source, "latest_vital_refs"),
                         &view->vitals_bound) && ok;
    ok = fm_compact_refs(out, "board", json_get(source, "board_observation_refs"),
                         &view->observations) && ok;
    return ok;
}

static bool fm_compact_metadata(const struct zcl_fmc_machines *view,
                                const struct json_value *unbound, struct json_value *out)
{
    return json_push_kv_bool(out, "vitals_source_complete", view->latest_complete) &&
           json_push_kv_bool(out, "board_source_complete", view->board_complete) &&
           json_push_kv_bool(out, "agents_complete", fm_agents_complete(view)) &&
           json_push_kv_int(out, "agents_unbound_total", (int64_t)view->unbound_workers) &&
           json_push_kv(out, "unbound_vitals", unbound) &&
           json_push_kv_int(out, "unbound_vitals_total", (int64_t)json_size(&view->latest_unbound)) &&
           json_push_kv_int(out, "unbound_board", (int64_t)json_size(&view->board_unbound)) &&
           json_push_kv_str(out, "source_locator", "z23 fleet ledger status;z23 fleet board list");
}

static bool fm_compact_envelope(const struct zcl_fmc_machines *view,
                                const struct json_value *rows, const struct json_value *unbound,
                                struct json_value *out)
{
    json_set_object(out);
    size_t count = json_size(rows);
    bool partial = !view->roster_ok || view->truncated || count < view->total ||
                   !fm_agents_complete(view) ||
                   !view->latest_complete || !view->board_complete ||
                   json_size(&view->latest_unbound) || json_size(&view->board_unbound);
    for (size_t i = 0; i < count; i++)
        if (json_get_bool(json_get(json_at(rows, i), "observations_omitted"))) partial = true;
    return json_push_kv(out, "machines", rows) &&
           json_push_kv_int(out, "machines_total", (int64_t)view->total) &&
           json_push_kv_bool(out, "machines_partial", partial) &&
           fm_compact_metadata(view, unbound, out);
}

static bool fm_compact_minimal(const struct zcl_fmc_machines *view, size_t index,
                               struct json_value *out)
{
    const struct json_value *source = json_at(&view->rows, index);
    bool ok = true;
    json_set_object(out);
    FM_PUT_TEXT(out, "name", fm_text(source, "name"));
    FM_PUT_TEXT(out, "box_pubkey", fm_text(source, "box_pubkey"));
    ok = json_push_kv_int(out, "vitals_total", (int64_t)json_size(json_get(source, "latest_vital_refs"))) && ok;
    ok = json_push_kv_int(out, "board_total", (int64_t)json_size(json_get(source, "board_observation_refs"))) && ok;
    ok = json_push_kv_bool(out, "observations_omitted", true) && ok;
    return ok;
}

static bool fm_compact_machine_rows(const struct zcl_fmc_machines *view, struct json_value *rows,
    struct json_value *unbound, struct json_value *envelope, size_t max_bytes)
{
    bool ok = true;
    for (size_t i = 0; i < json_size(&view->rows); i++) {
        struct json_value row = {0}, trial = {0};
        ok = fm_compact_row(view, i, &row) && json_copy_checked(&trial, rows) &&
             json_push_back(&trial, &row) && fm_compact_envelope(view, &trial, unbound, envelope);
        json_free(&row);
        if (!ok) { json_free(&trial); break; }
        if (json_write(envelope, NULL, 0) > max_bytes) {
            json_free(&trial); json_init(&trial);
            ok = fm_compact_minimal(view, i, &row) && json_copy_checked(&trial, rows) &&
                 json_push_back(&trial, &row) && fm_compact_envelope(view, &trial, unbound, envelope);
            json_free(&row);
            if (!ok) { json_free(&trial); break; }
            if (json_write(envelope, NULL, 0) > max_bytes) { json_free(&trial); break; }
        }
        json_free(rows); *rows = trial;
    }
    return ok;
}

static bool fm_compact_unbound_rows(const struct zcl_fmc_machines *view, struct json_value *rows,
    struct json_value *unbound, struct json_value *envelope, size_t max_bytes)
{
    bool ok = true;
    for (size_t i = 0; ok && i < json_size(&view->latest_unbound); i++) {
        struct json_value trial = {0};
        ok = json_copy_checked(&trial, unbound) &&
             json_push_back(&trial, json_at(&view->latest_unbound, i)) &&
             fm_compact_envelope(view, rows, &trial, envelope);
        if (!ok) { json_free(&trial); break; }
        if (json_write(envelope, NULL, 0) > max_bytes) { json_free(&trial); break; }
        json_free(unbound); *unbound = trial;
    }
    return ok;
}

bool zcl_fmc_machines_emit_compact(const struct zcl_fmc_machines *view,
    struct json_value *data, size_t max_bytes)
{
    if (!view || !data || data->type != JSON_OBJ) return false;
    struct json_value rows = {0}, unbound = {0}, envelope = {0};
    json_set_array(&rows); json_set_array(&unbound);
    bool ok = true;
    ok = fm_compact_machine_rows(view, &rows, &unbound, &envelope, max_bytes);
    if (ok) ok = fm_compact_unbound_rows(view, &rows, &unbound, &envelope, max_bytes);
    ok = ok && fm_compact_envelope(view, &rows, &unbound, &envelope) &&
         json_write(&envelope, NULL, 0) <= max_bytes &&
         json_push_kv(data, "machine_summary", &envelope);
    json_free(&envelope); json_free(&rows); json_free(&unbound);
    return ok;
}
