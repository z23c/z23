/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the pure command-input validator,
 * zcl_command_registry_input_validate(), in its own translation unit so the
 * HOT_FORK command-input capsule (engine/composition/hotfork_capsules.def)
 * compiles only the validation chain — this file plus its per-key rule
 * siblings command_registry_input_types.c,
 * command_registry_input_budget.c and command_registry_devagent_input.c —
 * and never the dispatcher shell (command_registry.c: latency ring, request
 * sequence, SHA-256 digest, execute). Deterministic and effect-free: it reads
 * the caller's spec and parsed JSON, writes only the caller's `why` buffer,
 * and owns no file-scope state. Behaviour is unchanged from its former home
 * in command_registry.c. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"
#include "session/fleet_board_proto.h"

#include <stdio.h>
#include <inttypes.h>
#include <string.h>

const char *command_registry_required_discovery_key(const char *path)
{
    if (strcmp(path, "fleet.contrib.verify") == 0)
        return "file";
    if (strcmp(path, "discover.search") == 0)
        return "query";
    if (strcmp(path, "discover.describe") == 0 ||
        strcmp(path, "discover.schema") == 0 ||
        strcmp(path, "discover.validate") == 0)
        return "path";
    return NULL;
}

bool command_registry_input_required_discovery(
    const struct zcl_command_spec *spec, const struct json_value *input,
    char *why, size_t why_size)
{
    const char *required_key = command_registry_required_discovery_key(spec->path);
    if (!required_key)
        return true;
    const char *value = json_get_str(json_get(input, required_key));
    if (value && value[0])
        return true;
    if (why)
        snprintf(why, why_size, "missing required input key '%s'",
                 required_key);
    return false;
}

static bool cr_board_inbox_failure(const char *key,
    const struct zcl_command_input_descriptor *d, char *why, size_t why_size)
{
    if (why && why_size)
        snprintf(why, why_size, "input key '%s' must be a whole number from %" PRId64 " to %" PRId64 "; choose a value in this range and try again",
                 key, d->minimum, d->maximum);
    return false;
}

static bool cr_input_failure(const struct zcl_command_spec *spec,
    const char *key, const struct json_value *value, char *why, size_t why_size)
{
    struct zcl_command_input_descriptor d = {0};
    if (command_registry_board_inbox_descriptor(spec, key, &d))
        return cr_board_inbox_failure(key, &d, why, why_size);
    if (!strcmp(spec->path, "app.edit") && !strcmp(key, "content")) {
        if (why && why_size) snprintf(why, why_size,
            "app.edit content must be a UTF-8 string of at most %u bytes (empty is allowed)",
            (unsigned)ZCL_COMMAND_APP_EDIT_CONTENT_MAX);
        return false;
    }
    if ((!strcmp(spec->path, "fleet.steer.wiki-write") ||
         !strcmp(spec->path, "fleet.wiki.write")) && !strcmp(key, "text")) {
        if (why && why_size) snprintf(why, why_size,
            "inline wiki text must be a nonempty UTF-8 string of at most %u bytes",
            (unsigned)FLEET_BOARD_WIKI_TEXT_MAX);
        return false;
    }
    if (!strcmp(spec->path, "fleet.invite") && !strcmp(key, "ttl_hours")) {
        if (why && why_size) snprintf(why, why_size,
            "invalid type or range for input key 'ttl_hours': expected a whole number of hours from 1 to 168");
        return false;
    }
    return command_registry_input_type_why(key, value, why, why_size);
}

bool zcl_command_registry_input_validate(const struct zcl_command_spec *spec,
                                         const struct json_value *input,
                                         char *why, size_t why_size)
{
    if (why && why_size)
        why[0] = 0;
    if (!spec || !input || input->type != JSON_OBJ) {
        if (why) snprintf(why, why_size, "input must be one JSON object");
        return false;
    }
    if (strcmp(spec->input_schema, "zcl.command.empty_input.v1") == 0 &&
        input->num_children != 0) {
        if (why) snprintf(why, why_size, "command accepts no input keys");
        return false;
    }
    for (size_t i = 0; i < input->num_children; i++) {
        const char *key = input->keys[i];
        if (!command_registry_input_key_declared(spec, input, i, why, why_size))
            return false;
        /* The pledge leaf orders consent before its typed field refusals. */
        if (!strcmp(spec->path, "fleet.contrib.agree"))
            continue;
        bool type_ok = false;
        if (!command_registry_input_value_type_ok(spec, key,
                                                  &input->children[i],
                                                  &type_ok) ||
            !type_ok)
            return cr_input_failure(spec, key, &input->children[i],
                                                   why, why_size);
    }
    return command_registry_input_required_discovery(spec, input, why,
                                                     why_size);
}

bool zcl_command_registry_input_key_is_boolean(
    const struct zcl_command_spec *spec, const char *key)
{
    if (!spec || !key)
        return false;
    struct json_value probe;
    json_init(&probe);
    json_set_object(&probe);
    bool type_ok = false;
    bool is_boolean = json_push_kv_bool(&probe, key, true) &&
                      command_registry_input_value_type_ok(
                          spec, key, &probe.children[0], &type_ok) &&
                      type_ok;
    json_free(&probe);
    return is_boolean;
}
