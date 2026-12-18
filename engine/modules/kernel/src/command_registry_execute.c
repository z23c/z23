/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Dispatch refuse/run chain for zcl_command_registry_execute_json(), split
 * so each arm stays under cyclomatic 15. Refusal codes and debit/release
 * behaviour are unchanged. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"

#include "services/agent_spend_policy.h"  // lib-layer-ok:agent-spend-policy-gate

#include <stdio.h>
#include <string.h>

static bool lane_allowed(const struct zcl_command_spec *spec,
                         const struct zcl_command_context *context)
{
    if (!spec || spec->allowed_lanes == 0)
        return false;
    if (spec->allowed_lanes & ZCL_COMMAND_LANE_LOCAL)
        return true;
    const char *lane = context ? context->operator_lane : NULL;
    if (!lane || !lane[0])
        return false;
    if (strcmp(lane, "dev") == 0)
        return (spec->allowed_lanes & ZCL_COMMAND_LANE_DEV) != 0;
    if (strcmp(lane, "canonical") == 0 || strcmp(lane, "live") == 0)
        return (spec->allowed_lanes & ZCL_COMMAND_LANE_CANONICAL) != 0;
    if (strcmp(lane, "soak") == 0)
        return (spec->allowed_lanes & ZCL_COMMAND_LANE_SOAK) != 0;
    if (strcmp(lane, "offline-copy") == 0)
        return (spec->allowed_lanes & ZCL_COMMAND_LANE_OFFLINE_COPY) != 0;
    return false;
}

static bool refuse_planned(const struct zcl_command_spec *spec,
                           struct zcl_command_reply *reply)
{
    if (spec->availability != ZCL_COMMAND_PLANNED)
        return false;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED, "COMMAND_PLANNED",
                           "dispatch", false, false,
                           "command is declared but not implemented",
                           spec->availability_reason);
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect availability and replacement");
    return true;
}

/* A leaf this binary has no handler for. Developer leaves name their
 * z23-dev command: the interactive CLI hands those to a z23-dev in the same
 * build directory (tools/command/native_command_handoff.c), so reaching this
 * refusal means no such binary was usable there (installs have none). Say what runs it, never that the
 * command is unfinished. */
static bool refuse_no_handler(const struct zcl_command_spec *spec,
                              zcl_command_handler_fn handler,
                              struct zcl_command_reply *reply)
{
    if (handler)
        return false;
    const bool dev = spec->compat_target &&
                     strncmp(spec->compat_target, "z23-dev ", 8) == 0;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED, "COMMAND_COMPAT_ONLY",
                           "dispatch", false, false,
                           dev ? "this command runs in the developer build"
                               : "this command is served by its compatibility target",
                           spec->compat_target);
    char hint[160];
    int n = dev ? snprintf(hint, sizeof(hint),
                           "run: %s (make z23-dev builds it in a checkout)",
                           spec->compat_target)
                : -1;
    (void)command_registry_reply_add_describe_next(
        reply, spec,
        n > 0 && (size_t)n < sizeof(hint) ? hint
                                          : "inspect the compatibility target");
    return true;
}

static bool refuse_lane(const struct zcl_command_spec *spec,
                        const struct zcl_command_context *context,
                        struct zcl_command_reply *reply)
{
    if (lane_allowed(spec, context))
        return false;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_DENIED, "LANE_DENIED", "authorize",
                           false, false, "command is not allowed in this lane",
                           context && context->operator_lane
                               ? context->operator_lane
                               : "unknown");
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect the declared lane scope");
    return true;
}

static bool refuse_authority(const struct zcl_command_spec *spec,
                             const struct zcl_command_context *context,
                             struct zcl_command_reply *reply)
{
    if (!context || spec->authority <= context->authority_ceiling)
        return false;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_DENIED, "AUTHORITY_DENIED",
                           "authorize", false, false,
                           "command authority exceeds the session ceiling",
                           zcl_command_authority_name(spec->authority));
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect the required authority");
    return true;
}

static bool refuse_capability(const struct zcl_command_spec *spec,
                              const struct zcl_command_context *context,
                              struct zcl_command_reply *reply)
{
    if (!context ||
        (spec->required_capabilities & ~context->granted_capabilities) == 0)
        return false;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_DENIED, "CAPABILITY_DENIED",
                           "authorize", false, false,
                           "required capability was not granted", spec->path);
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect required capabilities");
    return true;
}

/* Typed-input gate shared by every transport, so refuse_policy and every
 * handler can trust the schema bounds. Controls (view, max_items, cursor)
 * are declared keys, so the object the CLI validates passes unchanged. */
static bool refuse_invalid_input(const struct zcl_command_spec *spec,
                                 const struct json_value *input,
                                 struct zcl_command_reply *reply)
{
    /* A spec with no declared schema (hand-built fixture) has no typed
     * input to check; catalog specs always carry one. */
    if (!spec->input_schema)
        return false;
    char why[128];
    if (zcl_command_registry_input_validate(spec, input, why, sizeof(why)))
        return false;
    char detail[ZCL_COMMAND_MAX_PATH + 512];
    (void)zcl_command_registry_input_reject_detail(spec, why, detail,
                                                   sizeof(detail));
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT",
                           "normalize", false, false, detail, spec->path);
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect the input schema");
    return true;
}

static bool refuse_policy(const struct zcl_command_spec *spec,
                          const struct zcl_command_context *context,
                          const struct json_value *input,
                          struct zcl_command_reply *reply,
                          struct agent_spend_policy_decision *policy)
{
    const struct json_value *confirm_v = json_get(input, "confirm");
    const char *confirm_s = confirm_v && confirm_v->type == JSON_STR
                                ? json_get_str(confirm_v)
                                : NULL;
    bool committing =
        spec->confirmation != ZCL_COMMAND_CONFIRM_PLAN_COMMIT ||
        (confirm_v && json_get_bool(confirm_v)) ||
        (confirm_s && confirm_s[0]);
    agent_spend_policy_evaluate(context ? context->agent_session : NULL, spec,
                                input, committing, policy);
    if (policy->allowed)
        return false;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_DENIED,
                           policy->code[0] ? policy->code : "POLICY_DENIED",
                           "authorize", false, false,
                           policy->detail[0]
                               ? policy->detail
                               : "the agent session's spend policy "
                                 "refused this command",
                           policy->evidence);
    (void)command_registry_reply_add_describe_next(
        reply, spec, "inspect the session's spend policy");
    return true;
}

static void execute_handler(const struct zcl_command_spec *spec,
                            const struct zcl_command_context *context,
                            const struct json_value *input,
                            zcl_command_handler_fn handler,
                            bool invoked_by_alias, const char *invoked_name,
                            const char *view, size_t budget_bytes,
                            size_t max_items, const char *cursor,
                            struct zcl_command_reply *reply,
                            struct agent_spend_policy_decision *policy)
{
    struct zcl_command_request request = {
        .spec = spec,
        .context = context,
        .input = input,
        .view = view && view[0] ? view : "normal",
        .budget_bytes = budget_bytes,
        .max_items = max_items,
        .cursor = cursor,
        .invoked_by_alias = invoked_by_alias,
        .invoked_name = invoked_name,
        .agent_policy_settled = true,
    };
    bool presented = context && context->agent_session && context->agent_session[0];
    if (command_registry_success_data_budget(spec, invoked_by_alias,
            budget_bytes, presented, policy, &request.success_data_budget)) {
        request.success_data_budget_provided = true;
        handler(&request, reply);
    } else {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_INTERNAL, "RESPONSE_PROJECTION_FAILED", "prepare",
            false, false, "cannot measure the bounded response envelope", spec->path);
    }
    if ((policy->debited_zat > 0 || policy->intent_debit_managed) &&
        !reply->error.mutated) {
        agent_spend_policy_release(context ? context->agent_session : NULL,
                                   policy);
        policy->debited_zat = 0;
    }
}

void command_registry_execute_run(
    const struct zcl_command_spec *spec,
    const struct zcl_command_context *context, const struct json_value *input,
    zcl_command_handler_fn handler, bool invoked_by_alias,
    const char *invoked_name, const char *view, size_t budget_bytes,
    size_t max_items, const char *cursor, struct zcl_command_reply *reply,
    struct agent_spend_policy_decision *policy)
{
    if (refuse_planned(spec, reply) || refuse_no_handler(spec, handler, reply) ||
        refuse_lane(spec, context, reply) ||
        refuse_authority(spec, context, reply) ||
        refuse_capability(spec, context, reply) ||
        refuse_invalid_input(spec, input, reply) ||
        refuse_policy(spec, context, input, reply, policy))
        return;
    execute_handler(spec, context, input, handler, invoked_by_alias,
                    invoked_name, view, budget_bytes, max_items, cursor, reply,
                    policy);
}
