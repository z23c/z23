/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Build the request body for one engine call.
 *
 * Deliberately boring. It composes a chat-completions document through the
 * in-tree JSON writer — which escapes for us — rather than by string
 * concatenation, because a prompt contains arbitrary source code, quotes, and
 * backslashes, and hand-built JSON is how a prompt ends up silently mangled.
 *
 * NOTHING SECRET GOES IN THE BODY. Authentication is an Authorization header
 * built by the transport from engine/engine_secret.h and never handed to this
 * file. That separation is why a receipt can safely carry the exact request
 * body that was sent.
 *
 * There is no response-schema field and there never will be. See the failure
 * catalogued as (a) in engine/engine.h: a forced schema lets a model satisfy
 * the contract on turn one and end the turn having written nothing. The
 * output contract is stated in band, in the prompt.
 */

#include "engine/engine_wire.h"
#include "engine/engine_utf8.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "json/json.h"

#include <stdlib.h>
#include <string.h>

static bool push_message(struct json_value *arr, const char *role,
                         const char *content)
{
    struct json_value msg;
    json_init(&msg);
    json_set_object(&msg);
    bool ok = json_push_kv_str(&msg, "role", role)
              && json_push_kv_str(&msg, "content", content)
              && json_push_back(arr, &msg);
    json_free(&msg);
    return ok;
}

static const char *select_request_model(const struct engine_call *call)
{
    return call->model && call->model[0]
               ? call->model
               : call->vendor->default_model;
}

enum {
    WRITE_REASONING_OK = 0,
    WRITE_REASONING_INVALID,
    WRITE_REASONING_UNSUPPORTED,
    WRITE_REASONING_FAILED
};

static int write_reasoning_effort(const struct engine_call *call,
                                  struct json_value *doc)
{
    if (!engine_reasoning_effort_valid(call->reasoning_effort))
        return WRITE_REASONING_INVALID;
    if (engine_reasoning_effort_explicit(call->reasoning_effort)) {
        if (!call->vendor->supports_reasoning_effort)
            return WRITE_REASONING_UNSUPPORTED;
        if (!json_push_kv_str(doc, "reasoning_effort",
                              call->reasoning_effort))
            return WRITE_REASONING_FAILED;
    }
    return WRITE_REASONING_OK;
}

static bool assemble_message_list(const struct engine_call *call,
                                  struct json_value *doc)
{
    struct json_value msgs;
    json_init(&msgs);
    json_set_array(&msgs);
    bool ok = true;
    if (call->system_prompt && call->system_prompt[0])
        ok = push_message(&msgs, "system", call->system_prompt);
    if (ok)
        ok = push_message(&msgs, "user", call->user_prompt);
    if (ok)
        ok = json_push_kv(doc, "messages", &msgs);
    json_free(&msgs);
    return ok;
}

static bool write_disabled_thinking(struct json_value *doc)
{
    /* GLM models spend the whole output budget on reasoning unless the
     * request disables it: against max_tokens 32768, glm-5.3-flash wrote
     * 127,536 bytes of reasoning_content and no answer, and the harness
     * refused the empty message. tools/engine_unit.c sets ZCL_ENGINE_NO_THINKING=1
     * per run for rows marked no_thinking; the resident node never dispatches. */
    const char *no_thinking = getenv("ZCL_ENGINE_NO_THINKING");
    if (no_thinking && strcmp(no_thinking, "1") == 0) {
        struct json_value thinking;
        json_init(&thinking);
        json_set_object(&thinking);
        const bool think_ok = json_push_kv_str(&thinking, "type", "disabled")
                              && json_push_kv(doc, "thinking", &thinking);
        json_free(&thinking);
        return think_ok;
    }
    return true;
}

static bool write_output_token_bound(struct json_value *doc, int tokens)
{
    if (tokens > 0)
        return json_push_kv_int(doc, "max_tokens", tokens);
    return true;
}

/* Compose the document. Split out so engine_request_alloc() stays short
 * enough to read in one screen and the ownership of `doc` stays in one
 * place. Returns false with `doc` still valid (the caller frees it). */
static bool build_doc(const struct engine_call *call, struct json_value *doc)
{
    const char *model = select_request_model(call);
    json_set_object(doc);
    if (!json_push_kv_str(doc, "model", model))
        LOG_FAIL("engine", "cannot record the model in the request");
    const int reasoning = write_reasoning_effort(call, doc);
    if (reasoning == WRITE_REASONING_INVALID)
        LOG_FAIL("engine", "The reasoning effort setting is not supported. Choose a supported effort level and try again.");
    if (reasoning == WRITE_REASONING_UNSUPPORTED)
        LOG_FAIL("engine", "Provider %s does not support a reasoning effort setting. Remove that setting and try again.",
                 call->vendor->id);
    if (reasoning == WRITE_REASONING_FAILED)
        LOG_FAIL("engine", "cannot record the reasoning effort");

    if (!assemble_message_list(call, doc))
        LOG_FAIL("engine", "cannot assemble the message list");

    /* Streaming is off because the transport reads one bounded response and
     * closes; a streamed body would arrive as server-sent events this
     * decoder does not speak, and quietly decoding half of one is exactly the
     * class of failure this module exists to refuse. */
    if (!json_push_kv_bool(doc, "stream", false))
        LOG_FAIL("engine", "cannot record the stream flag");

    if (!write_disabled_thinking(doc))
        LOG_FAIL("engine", "cannot record the thinking switch");

    if (!write_output_token_bound(doc, call->max_output_tokens))
        LOG_FAIL("engine", "cannot record the output-token bound");
    return true;
}

char *engine_request_alloc(const struct engine_call *call, size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    if (!call || !call->vendor || !call->user_prompt || !call->user_prompt[0])
        LOG_NULL("engine", "refusing a call with no vendor or no prompt");

    const size_t user_len = strlen(call->user_prompt);
    const size_t sys_len = call->system_prompt ? strlen(call->system_prompt) : 0;
    if (user_len > ENGINE_MAX_PROMPT_BYTES || sys_len > ENGINE_MAX_PROMPT_BYTES)
        LOG_NULL("engine",
                 "refusing a prompt over the %u-byte cap: system=%zu user=%zu",
                 (unsigned)ENGINE_MAX_PROMPT_BYTES, sys_len, user_len);

    struct json_value doc;
    json_init(&doc);
    if (!build_doc(call, &doc)) {
        json_free(&doc);
        return NULL;
    }

    const size_t need = json_write(&doc, NULL, 0);
    char *buf = zcl_malloc(need + 1, "engine_request");
    if (!buf) {
        json_free(&doc);
        LOG_NULL("engine", "cannot allocate a %zu-byte request body", need + 1);
    }
    const size_t wrote = json_write(&doc, buf, need + 1);
    json_free(&doc);
    if (wrote >= need + 1) {
        free(buf);
        LOG_NULL("engine", "request body did not fit its own sizing probe");
    }
    /* JSON escaping preserves high bytes. Repair malformed UTF-8 in the
     * serialized strings without changing the JSON structure or its size. */
    engine_utf8_sanitize(buf, wrote);
    if (out_len)
        *out_len = wrote;
    return buf;
}
