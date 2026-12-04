/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: lab.live. From one program to a current plugin in one call, by
 * composing the existing leaves in order: lab.promote (the cases on a fresh
 * sanitized build, a static release image that passes them again, a signed
 * interface 2 pack, and the source and cases exported for plugin.reproduce),
 * plugin.install of that manifest, plugin.switch to that generation and, when
 * stdin or args is given, one plugin.call of the result. Each stage is the
 * existing handler called in-process on a request built from the reply before
 * it, so every gate, signature check and confinement of those leaves still
 * decides. The first refusal ends the call and is reported under its stage
 * name (promote, install, switch or call) with the leaf's own code, message,
 * evidence and next action. The daemon is not contacted. */
#include "command/lab_priv.h"
#include "command/native_command.h"

#include "json/json.h"

#include <stdio.h>
#include <string.h>

/* Run one stage on `request` in its own reply. true: it passed and *step
 * holds its reply for the caller to read and release. false: *reply carries
 * the stage's own refusal (code, message, evidence and next action unchanged,
 * phase naming the stage, mutated admitting what the stages before it wrote)
 * and *step is released. */
static bool live_stage(const char *stage, zcl_command_handler_fn handler,
                       const struct zcl_command_request *request, bool mutated,
                       struct zcl_command_reply *reply,
                       struct zcl_command_reply *step)
{
    zcl_command_reply_init(step, NULL);
    handler(request, step);
    if (step->status == ZCL_COMMAND_STATUS_PASSED)
        return true;
    reply->status = step->status;
    reply->exit_code = step->exit_code;
    reply->error = step->error;
    reply->error.mutated = mutated || step->error.mutated;
    (void)snprintf(reply->error.phase, sizeof(reply->error.phase), "%s", stage);
    reply->next_count = 0;
    zcl_command_reply_free(step);
    return false;
}

/* A stage on a request object built from the reply before it, which is freed
 * on return. false from the builder is LAB_ALLOC under the stage name. */
static bool live_run(const char *stage, zcl_command_handler_fn handler,
                     bool built, struct json_value *input,
                     const struct zcl_command_request *outer, bool mutated,
                     struct zcl_command_reply *reply,
                     struct zcl_command_reply *step)
{
    struct zcl_command_request sub = { .input = input, .view = outer->view };
    bool ok = built && live_stage(stage, handler, &sub, mutated, reply, step);
    if (!built) {
        lab_fail(reply, "LAB_ALLOC", stage, "There was not enough memory to prepare the next step. Close unused apps, then try again.");
        reply->error.mutated = mutated;
    }
    json_free(input);
    return ok;
}

/* The non-empty string member of a stage reply, or NULL when absent. */
static const struct json_value *live_member(const struct zcl_command_reply *step,
                                            const char *key)
{
    const struct json_value *v = json_get(&step->data, key);
    return v && v->type == JSON_STR && json_get_str(v)[0] ? v : NULL;
}

/* Copy one member; false when it is missing. */
static bool live_push(struct json_value *out, const char *key,
                      const struct json_value *v)
{
    return v && json_push_kv(out, key, v);
}

/* A new input object holding one member; false when the member is missing. */
static bool live_object(struct json_value *out, const char *key,
                        const struct json_value *v)
{
    json_init(out);
    json_set_object(out);
    return live_push(out, key, v);
}

/* A new input object with the listed members of the caller's request. */
static bool live_forward(struct json_value *out, const struct json_value *input,
                         const char *const *keys, size_t n)
{
    json_init(out);
    json_set_object(out);
    for (size_t i = 0; i < n; i++) {
        const struct json_value *v = json_get(input, keys[i]);
        if (v && !json_push_kv(out, keys[i], v))
            return false;
    }
    return true;
}

/* A stage that passed but whose reply lacks a member this call needs: only a
 * failed allocation degrades a reply that way. */
static void live_unreadable(struct zcl_command_reply *reply, const char *stage,
                            const char *message)
{
    lab_fail(reply, "LAB_ALLOC", stage, message);
    reply->error.mutated = true;
}

/* The promote request: the caller's own members with include-source forced
 * on, so NAME.c and cases.json sit beside the pack for plugin.reproduce. */
static bool live_promote_input(struct json_value *out,
                               const struct json_value *input)
{
    static const char skip[] = "include-source";
    json_init(out);
    json_set_object(out);
    for (size_t i = 0; input && i < input->num_children; i++)
        if (input->keys[i] && strcmp(input->keys[i], skip) != 0 &&
            !json_push_kv(out, input->keys[i], &input->children[i]))
            return false;
    return json_push_kv_bool(out, "include-source", true);
}

/* Stage 2: that signed pack as a new generation. */
static bool live_install(const struct zcl_command_request *outer,
                         const struct json_value *manifest,
                         struct json_value *install,
                         struct zcl_command_reply *reply)
{
    struct zcl_command_reply step;
    struct json_value in;
    bool ok;
    if (!live_run("install", zcl_native_handle_plugin_install,
                  live_object(&in, "manifest", manifest), &in, outer, true,
                  reply, &step))
        return false;
    ok = live_object(install, "generation", live_member(&step, "generation"));
    zcl_command_reply_free(&step);
    if (!ok)
        live_unreadable(reply, "install", "the install reply names no generation");
    return ok;
}

/* Stage 3: make that generation current. */
static bool live_switch(const struct zcl_command_request *outer,
                        const struct json_value *name,
                        const struct json_value *install,
                        struct json_value *sw,
                        struct zcl_command_reply *reply)
{
    struct zcl_command_reply step;
    struct json_value in;
    bool ok;
    if (!live_run("switch", zcl_native_handle_plugin_switch,
                  live_object(&in, "name", name) &&
                      json_push_kv(&in, "generation", json_get(install, "generation")),
                  &in, outer, true, reply, &step))
        return false;
    ok = live_object(sw, "current", live_member(&step, "current"));
    zcl_command_reply_free(&step);
    if (!ok)
        live_unreadable(reply, "switch", "the switch reply names no current generation");
    return ok;
}

/* Stage 4: one run of the result, only when the caller sent input for it. */
static bool live_call(const struct zcl_command_request *request,
                      const struct json_value *name,
                      struct json_value *call,
                      struct zcl_command_reply *reply)
{
    static const char *const keys[] = { "stdin", "args", "timeout_ms" };
    struct zcl_command_reply step;
    struct json_value in;
    const struct json_value *run;
    bool ok;
    if (!live_run("call", zcl_native_handle_plugin_call,
                  live_forward(&in, request->input, keys, sizeof(keys) / sizeof(keys[0])) &&
                      json_push_kv(&in, "name", name),
                  &in, request, true, reply, &step))
        return false;
    run = json_get(&step.data, "run");
    ok = live_object(call, "stdout", json_get(run, "stdout")) &&
         live_push(call, "exit_code", json_get(run, "exit_code")) &&
         live_push(call, "sha3_512", json_get(&step.data, "sha3_512"));
    zcl_command_reply_free(&step);
    if (!ok)
        live_unreadable(reply, "call", "the call reply names no run");
    return ok;
}

/* One follow-up: `command` with {"key": value} as its input. */
static void live_next(struct zcl_command_reply *reply, const char *command,
                      const char *key, const struct json_value *value,
                      const char *reason)
{
    struct json_value in;
    char text[256];
    json_init(&in);
    json_set_object(&in);
    if (value && json_push_kv(&in, key, value) &&
        json_write(&in, text, sizeof text) < sizeof text)
        (void)zcl_command_reply_add_next(reply, command, text, reason);
    json_free(&in);
}

/* The receipt: each stage's own data under its name, then the follow-ups. */
static void live_receipt(struct zcl_command_reply *reply,
                         const struct zcl_command_reply *prom,
                         const struct json_value *install,
                         const struct json_value *sw,
                         const struct json_value *call,
                         const struct json_value *name,
                         const struct json_value *version)
{
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    if (json_push_kv_str(&out, "schema", "zcl.lab_live.v1") &&
        json_push_kv(&out, "promote", &prom->data) &&
        json_push_kv(&out, "install", install) &&
        json_push_kv(&out, "switch", sw) &&
        json_push_kv(&out, "call", call) &&
        live_push(&out, "name", name) &&
        live_push(&out, "version", version)) {
        json_free(&reply->data);
        reply->data = out;
        reply->error.mutated = true;
        /* What the owner may do next; neither repeats anything this call did. */
        live_next(reply, "plugin.call", "name", name, "Run the plugin's current version once.");
        live_next(reply, "plugin.status", "name", name, "See which plugin version is currently selected.");
        return;
    }
    json_free(&out);
    live_unreadable(reply, "serialize", "the receipt could not be built");
}

/* lab.promote's receipt, then the three plugin stages, as one reply. */
void zcl_native_handle_lab_live(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    struct zcl_command_reply prom;
    struct json_value in, install, sw, call;
    const struct json_value *input = request->input;
    const struct json_value *manifest, *name;
    bool call_requested = input && (json_get(input, "stdin") || json_get(input, "args"));

    /* 1. The gates: the cases on a fresh sanitized build, the release image
     *    that passes them again, the signed pack. Nothing is installed. */
    if (!live_run("promote", zcl_native_handle_lab_promote,
                  live_promote_input(&in, input), &in, request, false, reply, &prom))
        return;
    manifest = live_member(&prom, "manifest");
    name = live_member(&prom, "name");
    /* The install this receipt suggests is the next stage, run here. */
    prom.next_count = 0;
    memset(prom.next, 0, sizeof(prom.next));
    json_init(&install);
    json_init(&sw);
    json_init(&call);
    json_set_null(&call);
    if (!manifest || !name) {
        live_unreadable(reply, "promote", "the promote receipt names no pack");
        goto done;
    }

    /* 2. That signed pack as a new generation. The pack is on disk from here
     *    on, so every later refusal admits a mutation. */
    if (!live_install(request, manifest, &install, reply))
        goto done;

    /* 3. Make that generation current. */
    if (!live_switch(request, name, &install, &sw, reply))
        goto done;

    /* 4. One run of the result, only when the caller sent input for it. */
    if (call_requested && !live_call(request, name, &call, reply))
        goto done;

    live_receipt(reply, &prom, &install, &sw, &call, name,
                 json_get(&prom.data, "version"));
done:
    json_free(&install);
    json_free(&sw);
    json_free(&call);
    zcl_command_reply_free(&prom);
}
