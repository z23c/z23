/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Result-envelope JSON helpers split out of command_registry.c under the
 * cyclomatic cap of 15. Envelope fields and next-command checks are
 * unchanged. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"

#include "services/agent_spend_policy.h"  // lib-layer-ok:agent-spend-policy-gate
#include "util/supervisor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

size_t command_registry_write_bounded_json(struct json_value *root, char *out,
                                           size_t out_size,
                                           size_t contract_budget)
{
    if (!root || !out || out_size == 0)
        return 0;
    size_t need = json_write(root, out, out_size);
    if (need >= out_size || need > contract_budget) {
        if (out_size)
            out[0] = 0;
        return 0;
    }
    return need;
}

bool command_registry_reply_add_describe_next(
    struct zcl_command_reply *reply, const struct zcl_command_spec *spec,
    const char *reason)
{
    if (!reply || !spec || !spec->path)
        return false;
    if (strcmp(spec->path, "discover.describe") == 0)
        return zcl_command_reply_add_next(
            reply, "discover.help", "{}",
            "list the available commands and choose one to inspect");
    char input[ZCL_COMMAND_MAX_PATH + 16];
    int n = snprintf(input, sizeof(input), "{\"path\":\"%s\"}", spec->path);
    return n > 0 && (size_t)n < sizeof(input) &&
           zcl_command_reply_add_next(reply, "discover.describe", input,
                                      reason);
}

const char *command_registry_wiki_effect(const struct zcl_command_spec *spec,
                                         const struct zcl_command_error *error)
{
    if (!spec || !spec->path || !error || strcmp(spec->path, "fleet.steer.wiki-write")) return NULL;
    static const struct { const char *state; const char *effect; } states[] = {
        {"committed", "committed"}, {"committed_receipt_unavailable", "committed"},
        {"retained_replay", "retained_replay"},
        {"retained_replay_receipt_unavailable", "retained_replay"},
        {"outcome_unknown", "unknown"}};
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++)
        if (!strcmp(error->current_state, states[i].state)) return states[i].effect;
    return NULL;
}

bool command_registry_effect_possible(const char *effect,
                                      const struct zcl_command_error *error)
{
    return effect ? strcmp(effect, "retained_replay") != 0 : error->mutated;
}

static bool push_error_required(struct json_value *object,
                                const struct zcl_command_error *error,
                                const char *effect)
{
    return json_push_kv_str(object, "code", error->code) &&
           json_push_kv_str(object, "error_code", error->code) &&
           json_push_kv_str(object, "message", error->message) &&
           json_push_kv_str(object, "phase", error->phase) &&
           json_push_kv_str(object, "current_state",
                            error->current_state[0] ? error->current_state
                                                    : "REQUEST_FAILED") &&
           json_push_kv_bool(object, "retryable", effect ? false : error->retryable) &&
           json_push_kv_bool(object, "human_action_required",
                             effect ? true : error->human_action_required) &&
           json_push_kv_str(object, "next_action",
                            effect ? "reconcile the same request_key; do not issue a new key" : error->next_action[0]
                                ? error->next_action
                                : "follow the first next command") &&
           json_push_kv_bool(object, "mutated", command_registry_effect_possible(effect, error));
}

static bool push_error_optional(struct json_value *object,
                                const struct zcl_command_error *error)
{
    bool ok = true;
    if (error->evidence[0])
        ok = ok && json_push_kv_str(object, "evidence", error->evidence);
    if (error->failure_id[0])
        ok = ok && json_push_kv_str(object, "failure_id", error->failure_id);
    return ok;
}

static bool error_effect_complete(const struct json_value *object,
    const struct zcl_command_error *error, const char *effect)
{
    if (!effect) return true;
    const char *state = json_get_str(json_get(object, "current_state"));
    const char *actual = json_get_str(json_get(object, "effect_outcome"));
    const char *action = json_get_str(json_get(object, "next_action"));
    const struct json_value *mutated = json_get(object, "mutated");
    return state && !strcmp(state, error->current_state) && actual && !strcmp(actual, effect) &&
        action && !strcmp(action, "reconcile the same request_key; do not issue a new key") &&
        mutated && mutated->type == JSON_BOOL &&
        json_get_bool(mutated) == command_registry_effect_possible(effect, error);
}

bool command_registry_push_error(struct json_value *root,
                                 const struct zcl_command_spec *spec,
                                 const struct zcl_command_error *error,
                                 const struct json_value *facts)
{
    /* Only explicit sanitized facts are exported. Ordinary partial handler
     * data remains private; malformed opt-in metadata refuses serialization. */
    if (facts && facts->type != JSON_OBJ) return false;
    struct json_value object, blockers;
    json_init(&object);
    json_init(&blockers);
    json_set_object(&object);
    json_set_array(&blockers);
    const char *effect = command_registry_wiki_effect(spec, error);
    bool ok = push_error_required(&object, error, effect) &&
              push_error_optional(&object, error) &&
              json_push_kv(&object, "blockers", &blockers);
    if (ok && effect) ok = json_push_kv_str(&object, "effect_outcome", effect);
    if (ok && facts) ok = json_push_kv(&object, "facts", facts);
    ok = ok && error_effect_complete(&object, error, effect) &&
        json_push_kv(root, "error", &object) &&
        error_effect_complete(json_get(root, "error"), error, effect);
    json_free(&blockers);
    json_free(&object);
    return ok;
}

/* app.customize has revision-bound source navigation rather than the generic
 * cursor spelling. Bind the exception to its real schema and returned data;
 * unrelated leaves retain the existing self-link rule. This validates a next
 * request, not execution authority or a comparison with the original input. */
static bool source_next_text(const struct json_value *input, const char *key,
    const struct json_value *data, const char *data_key)
{
    const struct json_value *a = json_get(input, key), *b = json_get(data, data_key);
    return a && b && a->type == JSON_STR && b->type == JSON_STR &&
        json_get_str(a)[0] && !strcmp(json_get_str(a), json_get_str(b));
}
static bool source_next_integer(const struct json_value *input, const char *key,
    const struct json_value *data, const char *data_key)
{
    const struct json_value *a = json_get(input, key), *b = json_get(data, data_key);
    return a && b && a->type == JSON_INT && b->type == JSON_INT &&
        a->val.i > 0 && a->val.i == b->val.i;
}
static bool source_next_file(const struct json_value *input, const struct json_value *data)
{
    const struct json_value *file = json_get(data, "file");
    if (file) {
        const struct json_value *complete = json_get(data, "complete");
        return complete && complete->type == JSON_BOOL && !json_get_bool(complete) &&
            source_next_text(input, "path", file, "path") &&
            source_next_integer(input, "offset", data, "next_offset");
    }
    /* Manifest -> listed file is a bounded navigation, including when this
     * manifest page is complete. It must start at zero, not invent a range. */
    if (json_get(input, "offset") || json_get(input, "page")) return false;
    const struct json_value *files = json_get(data, "files");
    if (!files || files->type != JSON_ARR) return false;
    for (size_t i = 0; i < json_size(files); ++i)
        if (source_next_text(input, "path", json_at(files, i), "path")) return true;
    return false;
}
static bool source_next_schema(const struct zcl_command_spec *spec)
{
    return !strcmp(spec->path, "app.customize") && spec->input_schema && spec->output_schema &&
        !strcmp(spec->input_schema, "zcl.app_customize.input.v1") &&
        !strcmp(spec->output_schema, "zcl.app_customize.v1");
}
static bool source_next_version(const struct json_value *input, const struct json_value *data)
{
    if (json_get(input, "source_version"))
        return source_next_text(input, "source_version", data, "source_version");
    /* An omitted pin means Keep. Never silently navigate from a draft back
     * to Keep; legacy replies without a separate source identity still work. */
    const struct json_value *source = json_get(data, "source_version");
    if (!source) return true;
    return source_next_text(data, "source_version", data, "version");
}
static bool source_search_coordinate(const struct json_value *input, const char *key,
    const struct json_value *data, const char *next_key)
{
    const struct json_value *a = json_get(input, key), *b = json_get(data, next_key);
    return a && b && a->type == JSON_INT && b->type == JSON_INT &&
        a->val.i >= 0 && a->val.i == b->val.i;
}
static bool source_search_advance(const struct json_value *input, const struct json_value *data)
{
    const struct json_value *page = json_get(data, "page"), *offset = json_get(data, "offset");
    if (!page || !offset || page->type != JSON_INT || offset->type != JSON_INT ||
        page->val.i < 0 || offset->val.i < 0) return false;
    int64_t next_page = json_get_int(json_get(input, "page"));
    int64_t next_offset = json_get_int(json_get(input, "offset"));
    return next_page > page->val.i || (next_page == page->val.i && next_offset > offset->val.i);
}
static bool source_search_path_advance(const struct json_value *input, const struct json_value *data)
{
    const struct json_value *offset = json_get(data, "offset");
    return offset && offset->type == JSON_INT && offset->val.i >= 0 &&
        source_search_coordinate(input, "offset", data, "next_offset") &&
        json_get_int(json_get(input, "offset")) > offset->val.i;
}
static bool source_next_path_search(const struct json_value *input, const struct json_value *data)
{
    const struct json_value *complete = json_get(data, "complete"), *matches = json_get(data, "matches");
    size_t keys = json_get(input, "source_version") ? 6u : 5u;
    return input->num_children == keys && source_next_text(input, "query", data, "query") &&
        source_next_text(input, "path", data, "path") && !json_get(input, "page") && !json_get(input, "limit") &&
        complete && complete->type == JSON_BOOL && !json_get_bool(complete) &&
        matches && matches->type == JSON_ARR && source_search_path_advance(input, data);
}
static bool source_next_search(const struct json_value *input, const struct json_value *data)
{
    if (json_get(data, "path")) return source_next_path_search(input, data);
    const struct json_value *complete = json_get(data, "complete"), *matches = json_get(data, "matches");
    size_t keys = json_get(input, "source_version") ? 6u : 5u;
    return input->num_children == keys && source_next_text(input, "query", data, "query") &&
        !json_get(input, "path") && !json_get(input, "limit") &&
        complete && complete->type == JSON_BOOL && !json_get_bool(complete) &&
        matches && matches->type == JSON_ARR &&
        source_search_coordinate(input, "page", data, "next_page") &&
        source_search_coordinate(input, "offset", data, "next_offset") &&
        source_search_advance(input, data);
}
static bool source_next_valid(const struct zcl_command_spec *spec,
    const struct json_value *input, const struct json_value *data)
{
    if (!source_next_schema(spec) || !source_next_version(input, data)) return false;
    if (!source_next_text(input, "name", data, "name") ||
        !source_next_integer(input, "expected_revision", data, "selection_revision")) return false;
    if (json_get(input, "query") || json_get(data, "query")) return source_next_search(input, data);
    if (json_get(input, "path")) return !json_get(input, "page") && source_next_file(input, data);
    const struct json_value *complete = json_get(data, "complete"), *files = json_get(data, "files");
    return !json_get(input, "offset") && files && files->type == JSON_ARR &&
        complete && complete->type == JSON_BOOL && !json_get_bool(complete) &&
        source_next_integer(input, "page", data, "next_page");
}

/* Supervisor pages carry a key rather than a generic cursor. Bind the
 * exception to this schema and to either the returned key or the first-page
 * instruction for a truncated full-tree reply. */
static bool supervisor_next_key(const char *key)
{
    const char *prefix = "supervisor.stalled.children.live.discovery.v1:";
    size_t n = strlen(prefix);
    if (strncmp(key, prefix, n) || !key[n] || (key[n] == '0' && key[n + 1])) return false;
    unsigned offset = 0;
    for (const char *p = key + n; *p; p++) {
        if (*p < '0' || *p > '9' || offset > SUPERVISOR_CAP) return false;
        offset = offset * 10u + (unsigned)(*p - '0');
        if (offset > SUPERVISOR_CAP) return false;
    }
    return true;
}
static bool supervisor_next_valid(const struct zcl_command_spec *spec,
                                  const struct json_value *input, const struct json_value *data)
{
    if (strcmp(spec->path, "ops.state") || !spec->input_schema || !spec->output_schema ||
        strcmp(spec->input_schema, "zcl.ops_state.input.v1") || strcmp(spec->output_schema, "zcl.ops_state.v1") ||
        input->num_children != 2 || strcmp(json_get_str(json_get(input, "subsystem")), "supervisor") ||
        strcmp(json_get_str(json_get(data, "subsystem")), "supervisor")) return false;
    const struct json_value *key = json_get(input, "key");
    if (!key || key->type != JSON_STR || !supervisor_next_key(json_get_str(key))) return false;
    const struct json_value *state = json_get(data, "state");
    if (state) return source_next_text(input, "key", state, "next_key");
    const struct json_value *page = json_get(data, "_page");
    return json_get_bool(json_get(page, "truncated")) &&
        !strcmp(json_get_str(key), "supervisor.stalled.children.live.discovery.v1:0");
}

/* A running Android job can be polled only with the job ID it returned. */
static bool android_job_next_valid(const struct zcl_command_spec *spec,
                                   const struct json_value *input,
                                   const struct json_value *data)
{
    if (!spec || strcmp(spec->path, "dev.android.status") != 0) return false;
    const struct json_value *state = json_get(data, "state");
    const struct json_value *observed = json_get(data, "job_id");
    const struct json_value *requested = json_get(input, "job_id");
    if (!state || state->type != JSON_STR || strcmp(json_get_str(state), "running") ||
        !observed || observed->type != JSON_STR || !requested || requested->type != JSON_STR) return false;
    const char *id = json_get_str(observed);
    return id[0] && strcmp(id, json_get_str(requested)) == 0;
}

static bool tasks_reload_reply_valid(const struct zcl_command_spec *spec,
    const struct zcl_command_reply *reply)
{
    return spec->input_schema && spec->output_schema &&
        !strcmp(spec->input_schema, "zcl.task_document.input.v1") &&
        !strcmp(spec->output_schema, "zcl.task_document.v1") &&
        reply->status == ZCL_COMMAND_STATUS_FAILED && !reply->error.mutated &&
        !strcmp(reply->error.code, "TASK_SAVE_FAILED") && !strcmp(reply->error.phase, "save");
}

/* A stale task save may reload only the exact document in its failure facts. */
static bool tasks_reload_next_valid(const struct zcl_command_spec *spec,
    const struct json_value *input, const struct zcl_command_reply *reply)
{
    if (!tasks_reload_reply_valid(spec, reply) || input->num_children != 3) return false;
    const struct json_value *action = json_get(input, "action");
    const struct json_value *facts = json_get(&reply->data, "failure_facts");
    const struct json_value *kind = json_get(facts, "kind");
    return action && action->type == JSON_STR && !strcmp(json_get_str(action), "list") &&
        facts && facts->type == JSON_OBJ && facts->num_children == 3 &&
        kind && kind->type == JSON_STR && !strcmp(json_get_str(kind), "task-stale-reload") &&
        source_next_text(input, "app", facts, "app") &&
        source_next_text(input, "datadir", facts, "datadir");
}

static bool ordinary_self_link_valid(const struct zcl_command_spec *spec,
    const struct json_value *input, const struct json_value *data)
{
    return json_get(input, "cursor") || json_get(input, "item_offset") ||
        json_get(input, "after") || source_next_valid(spec, input, data) ||
        supervisor_next_valid(spec, input, data) || android_job_next_valid(spec, input, data);
}

static bool fleet_job_next_transport_ok(const struct json_value *input,
                                        const struct json_value *data)
{
    const struct json_value *dtr = json_get(data, "transport");
    bool is_tunnel = dtr && dtr->type == JSON_STR && !strcmp(json_get_str(dtr), "tunnel");
    if (!is_tunnel) return input->num_children == 4;
    return input->num_children == 5 &&
           source_next_text(input, "transport", data, "transport");
}

/* A peer job may only wait on the exact live handle just observed. */
static bool fleet_job_next_valid(const struct json_value *input, const struct json_value *data)
{
    const struct json_value *state = json_get(data, "state");
    const struct json_value *op = json_get(input, "operation");
    if (!state || state->type != JSON_STR || !op || op->type != JSON_STR ||
        strcmp(json_get_str(op), "wait") || !fleet_job_next_transport_ok(input, data)) return false;
    const char *s = json_get_str(state);
    if (strcmp(s, "started") && strcmp(s, "attached") && strcmp(s, "running")) return false;
    return source_next_text(input, "job_id", data, "job_id") &&
           source_next_text(input, "peer", data, "peer") &&
           source_next_text(input, "peer_binary", data, "peer_binary");
}

static bool self_link_valid(const struct zcl_command_spec *spec,
                            const struct json_value *input, const struct json_value *data)
{
    if (!strcmp(spec->path, "dev.fleet.job")) return fleet_job_next_valid(input, data);
    return ordinary_self_link_valid(spec, input, data);
}

/* Opt-in compact envelope: Z23_OUTPUT=compact leaves the envelope with its
 * identity (schema, command, ok, status, request_id), data_schema, data and a
 * `next` of {command, input} only when there is something to run next. The
 * timing fields, an exempt authority block (a bounded agent session keeps its
 * block: it carries the spend debit) and an empty `next` are omitted. Any other
 * value, or none, leaves every byte of the default envelope as it was. */
static bool envelope_compact(void)
{
    const char *mode = getenv("Z23_OUTPUT");
    return mode && strcmp(mode, "compact") == 0;
}

static bool push_next_item_valid(const struct zcl_command_next *next,
                                 const struct zcl_command_registry *registry,
                                 const struct zcl_command_spec *current_spec,
                                 const struct zcl_command_reply *reply,
                                 struct json_value *input)
{
    const struct json_value *data = &reply->data;
    if (!json_read(input, next->input_json, strlen(next->input_json)) ||
        input->type != JSON_OBJ)
        return false;
    const struct zcl_command_spec *next_spec =
        zcl_command_registry_find(registry, next->command, NULL);
    char why[160] = {0};
    if (!next_spec || command_registry_is_branch(next_spec))
        return false;
    if (current_spec && !strcmp(current_spec->path, "app.tasks") &&
        !strcmp(next_spec->path, current_spec->path))
        return tasks_reload_next_valid(current_spec, input, reply) &&
            zcl_command_registry_input_validate(next_spec, input, why, sizeof(why));
    /* Generic self-links retain their established paging and source checks. */
    if (current_spec && !strcmp(next_spec->path, current_spec->path) &&
        !self_link_valid(current_spec, input, data)) return false;
    return zcl_command_registry_input_validate(next_spec, input, why,
                                               sizeof(why));
}

static bool push_next_item(struct json_value *array,
                           const struct zcl_command_next *next,
                           const struct zcl_command_registry *registry,
                           const struct zcl_command_spec *current_spec,
                           const struct zcl_command_reply *reply,
                           enum command_serialize_failure *failure)
{
    struct json_value item, input;
    json_init(&item);
    json_init(&input);
    json_set_object(&item);
    if (!push_next_item_valid(next, registry, current_spec, reply, &input)) {
        if (failure) *failure = COMMAND_SERIALIZE_NEXT;
        json_free(&input);
        json_free(&item);
        return false;
    }
    bool ok = json_push_kv_str(&item, "command", next->command) &&
              json_push_kv(&item, "input", &input) &&
              (envelope_compact() ||
               json_push_kv_str(&item, "reason", next->reason)) &&
              json_push_back(array, &item);
    json_free(&input);
    json_free(&item);
    return ok;
}

bool command_registry_push_next_array(
    struct json_value *root, const struct zcl_command_reply *reply,
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *current_spec,
    enum command_serialize_failure *failure)
{
    struct json_value array;
    json_init(&array);
    json_set_array(&array);
    bool ok = true;
    for (size_t i = 0; ok && i < reply->next_count; i++)
        ok = push_next_item(&array, &reply->next[i], registry, current_spec, reply, failure);
    ok = ok && ((envelope_compact() && reply->next_count == 0) ||
                json_push_kv(root, "next", &array));
    json_free(&array);
    return ok;
}

static bool serialize_envelope(struct json_value *root,
                               const struct zcl_command_spec *spec,
                               const struct zcl_command_reply *reply,
                               const char *request_id, int64_t elapsed_us,
                               bool successful)
{
    bool ok = json_push_kv_str(root, "schema", "zcl.result.v1") &&
              json_push_kv_str(root, "command", spec->path) &&
              json_push_kv_bool(root, "ok", successful) &&
              json_push_kv_str(root, "status",
                               zcl_command_status_name(reply->status)) &&
              json_push_kv_str(root, "request_id", request_id) &&
              (envelope_compact() ||
               json_push_kv_int(root, "elapsed_us",
                                elapsed_us < 0 ? 0 : elapsed_us));
    int64_t budget_ms = zcl_command_latency_budget_ms(spec->latency);
    int64_t elapsed_ms = elapsed_us < 0 ? 0 : elapsed_us / 1000;
    bool budget_exceeded = elapsed_us > budget_ms * 1000;
    if (envelope_compact())
        return ok;
    return ok && json_push_kv_int(root, "budget_ms", budget_ms) &&
           json_push_kv_int(root, "elapsed_ms", elapsed_ms) &&
           json_push_kv_bool(root, "budget_exceeded", budget_exceeded);
}

static bool authority_labels_complete(
    const struct json_value *auth, bool presented,
    const struct agent_spend_policy_decision *policy)
{
    const char *kind = json_get_str(json_get(auth, "policy"));
    const char *session = json_get_str(json_get(auth, "agent_session"));
    const char *expected = presented && policy && policy->evidence[0]
                               ? policy->evidence : "none (local operator)";
    return kind && session &&
           !strcmp(kind, presented ? "bounded" : "exempt") &&
           !strcmp(session, expected);
}

static bool authority_complete(const struct json_value *auth,
                               bool presented,
                               const struct agent_spend_policy_decision *policy)
{
    if (!authority_labels_complete(auth, presented, policy))
        return false;
    if (!presented || !policy)
        return true;
    const struct json_value *debit = json_get(auth, "debited_zat");
    if (!debit || debit->type != JSON_INT || debit->val.i != policy->debited_zat)
        return false;
    if (policy->debited_zat <= 0)
        return true;
    const struct json_value *remaining = json_get(auth, "window_remaining_zat");
    return remaining && remaining->type == JSON_INT &&
           remaining->val.i == policy->window_remaining_zat;
}

static bool serialize_authority(
    struct json_value *root, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy)
{
    struct json_value auth;
    json_init(&auth);
    json_set_object(&auth);
    bool ok = json_push_kv_str(&auth, "policy",
                              agent_session_presented ? "bounded" : "exempt") &&
        json_push_kv_str(
        &auth, "agent_session",
        (agent_session_presented && policy && policy->evidence[0])
            ? policy->evidence
            : "none (local operator)");
    if (agent_session_presented && policy) {
        ok = ok && json_push_kv_int(&auth, "debited_zat", policy->debited_zat);
        if (policy->debited_zat > 0)
            ok = ok && json_push_kv_int(&auth, "window_remaining_zat",
                                   policy->window_remaining_zat);
    }
    /* JSON copying can degrade a scalar on allocation failure while its
     * append returns true. Check both the prepared and published authority. */
    ok = ok && authority_complete(&auth, agent_session_presented, policy) &&
         json_push_kv(root, "authority", &auth) &&
         authority_complete(json_get(root, "authority"),
                            agent_session_presented, policy);
    json_free(&auth);
    return ok;
}

/* The authority block, except for a compact envelope of an exempt operator. */
static bool serialize_authority_block(
    struct json_value *root, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy)
{
    return (envelope_compact() && !agent_session_presented) ||
           serialize_authority(root, agent_session_presented, policy);
}

static bool serialize_body(struct json_value *root,
                           const struct zcl_command_registry *registry,
                           const struct zcl_command_spec *spec,
                           struct zcl_command_reply *reply, bool successful,
                           bool invoked_by_alias,
                           enum command_serialize_failure *failure)
{
    bool ok = true;
    if (invoked_by_alias)
        ok = ok && json_push_kv_str(root, "canonical_path", spec->path);
    if (successful) {
        ok = ok &&
             json_push_kv_str(root, "data_schema",
                              reply->data_schema ? reply->data_schema
                                                 : spec->output_schema) &&
             json_push_kv(root, "data", &reply->data);
    } else {
        ok = ok && command_registry_push_error(root, spec, &reply->error,
                                               json_get(&reply->data, "failure_facts"));
        if (reply->next_count == 0) {
            ok = ok && command_registry_reply_add_describe_next(
                reply, spec,
                "inspect this command's contract and availability");
        }
    }
    return ok &&
           command_registry_push_next_array(root, reply, registry, spec, failure);
}

/* Same serializer owners as the final envelope, with empty data and no next.
 * INT64_MAX reserves every possible elapsed integer width. Its true budget
 * flag is one byte shorter than false, so retain one extra byte as well. */
bool command_registry_success_data_budget(
    const struct zcl_command_spec *spec, bool invoked_by_alias,
    size_t budget_bytes, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy, size_t *usable)
{
    *usable = 0;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, spec->output_schema);
    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    bool ok = serialize_envelope(&root, spec, &reply,
        "local-ffffffffffffffff", INT64_MAX, true) &&
        serialize_authority_block(&root, agent_session_presented, policy) &&
        serialize_body(&root, NULL, spec, &reply, true, invoked_by_alias, NULL);
    if (ok) {
        size_t cap = spec->budget_bytes > 0
            ? (size_t)spec->budget_bytes : ZCL_COMMAND_RESULT_BUDGET;
        if (budget_bytes > 0 && budget_bytes < cap) cap = budget_bytes;
        /* Empty data contributes two bytes; replace those with the caller's
         * complete data value, keeping one byte for the boolean width. */
        size_t overhead = json_write(&root, NULL, 0) - 2 + 1;
        if (overhead < cap) *usable = cap - overhead;
    }
    json_free(&root);
    zcl_command_reply_free(&reply);
    return ok;
}

#ifdef ZCL_TESTING
bool zcl_command_registry_test_success_budget(
    const struct zcl_command_spec *spec, struct zcl_command_reply *reply,
    const struct zcl_command_budget_fixture *fixture, size_t *usable,
    char *wire, size_t wire_size, size_t *wire_bytes)
{
    struct agent_spend_policy_decision policy = {.allowed = true,
        .debited_zat = fixture->debited_zat,
        .window_remaining_zat = fixture->remaining_zat};
    *wire_bytes = 0;
    const char *evidence = fixture->authority_evidence ? fixture->authority_evidence : "";
    int n = snprintf(policy.evidence, sizeof(policy.evidence), "%s", evidence);
    if (n < 0 || (size_t)n >= sizeof(policy.evidence))
        return false;
    if (!command_registry_success_data_budget(spec, fixture->alias,
            fixture->budget_bytes, fixture->presented, &policy, usable))
        return false;
    *wire_bytes = command_registry_serialize_reply(NULL, spec, reply,
        fixture->alias, UINT64_MAX, fixture->elapsed_us, fixture->budget_bytes,
        fixture->presented, &policy, wire, wire_size, NULL);
    return true;
}
size_t zcl_command_registry_test_reply_wire(
    const struct zcl_command_registry *registry, const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, char *wire, size_t wire_size)
{
    return command_registry_serialize_reply(registry, spec, reply, false, 0, 0,
                                            ZCL_COMMAND_ERROR_BUDGET, false, NULL,
                                            wire, wire_size, NULL);
}
size_t zcl_command_registry_test_reply_wire_fixture(
    const struct zcl_command_registry *registry, const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, const struct zcl_command_budget_fixture *fixture,
    char *wire, size_t wire_size)
{
    struct agent_spend_policy_decision policy = {.allowed = true,
        .debited_zat = fixture->debited_zat,
        .window_remaining_zat = fixture->remaining_zat};
    const char *evidence = fixture->authority_evidence ? fixture->authority_evidence : "";
    int n = snprintf(policy.evidence, sizeof(policy.evidence), "%s", evidence);
    if (n < 0 || (size_t)n >= sizeof(policy.evidence)) return 0;
    return command_registry_serialize_reply(registry, spec, reply, fixture->alias,
        UINT64_MAX, fixture->elapsed_us, fixture->budget_bytes,
        fixture->presented, &policy, wire, wire_size, NULL);
}
#endif

size_t command_registry_serialize_reply(
    const struct zcl_command_registry *registry,
    const struct zcl_command_spec *spec, struct zcl_command_reply *reply,
    bool invoked_by_alias, uint64_t request_sequence, int64_t elapsed_us,
    size_t budget_bytes, bool agent_session_presented,
    const struct agent_spend_policy_decision *policy, char *out,
    size_t out_size, enum command_serialize_failure *failure)
{
    if (failure) *failure = COMMAND_SERIALIZE_ENVELOPE;
    char request_id[48];
    (void)snprintf(request_id, sizeof(request_id), "local-%016llx",
                   (unsigned long long)request_sequence);
    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    bool successful = reply->status == ZCL_COMMAND_STATUS_PASSED ||
                      reply->status == ZCL_COMMAND_STATUS_ACCEPTED;
    bool ok = serialize_envelope(&root, spec, reply, request_id, elapsed_us,
                                 successful) &&
              serialize_authority_block(&root, agent_session_presented, policy) &&
              serialize_body(&root, registry, spec, reply, successful,
                             invoked_by_alias, failure);
    size_t contract = successful ? (spec->budget_bytes > 0
                                        ? (size_t)spec->budget_bytes
                                        : ZCL_COMMAND_RESULT_BUDGET)
                                 : ZCL_COMMAND_ERROR_BUDGET;
    if (budget_bytes > 0 && budget_bytes < contract)
        contract = budget_bytes;
    size_t result = ok ? command_registry_write_bounded_json(&root, out,
                                                             out_size, contract)
                       : 0;
    if (ok && !result && failure) *failure = COMMAND_SERIALIZE_BUDGET;
    json_free(&root);
    return result;
}
