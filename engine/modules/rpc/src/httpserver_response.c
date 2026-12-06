/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * How a JSON-RPC reply is shaped and turned into bytes.
 *
 * Split out of httpserver.c because neither step touches a socket, a
 * thread, the admission queue or any credential: they take a json_value
 * and give back an envelope or a sized buffer. Keeping them in their own
 * translation unit means the two functions the regression test drives
 * have no module state behind them at all — production and the test run
 * the same code because there is nothing else it could run. */

#include "rpc/httpserver.h"

#include "json/json.h"
#include "support/cleanse.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

static void rpc_http_cleanse_json_strings(struct json_value *value)
{
    if (!value) return;
    if (value->type == JSON_STR && value->val.s)
        memory_cleanse(value->val.s, strlen(value->val.s) + 1);
    for (size_t i = 0; i < value->num_children; i++) {
        rpc_http_cleanse_json_strings(&value->children[i]);
        if (value->keys && value->keys[i])
            memory_cleanse(value->keys[i], strlen(value->keys[i]) + 1);
    }
}

static bool rpc_http_method_returns_key_material(const char *method)
{
    if (!method) return false;
    return strcmp(method, "dumpprivkey") == 0 ||
           strcmp(method, "z_exportkey") == 0 ||
           strcmp(method, "z_getrecoveryphrase") == 0 ||
           strcmp(method, "z_exportviewingkey") == 0;
}

/* Upper bound on a single serialized JSON-RPC response body. Generous
 * enough for the largest legitimate responses (gettxoutsetinfo, a full
 * listunspent / getrawmempool true) while bounding the one-shot
 * allocation an authenticated client can drive. A response that would
 * exceed this returns a proper RPC error envelope instead of a partial
 * or out-of-band send. */

bool rpc_http_test_build_response_envelope(bool rpc_ok,
                                           const char *method,
                                           struct json_value *rpc_result,
                                           const struct json_value *id,
                                           struct json_value *response)
{
    struct json_value null_err = {0};
    struct json_value null_res = {0};
    bool ok = true;

    if (!rpc_result || !id || !response)
        return false;

    json_init(response);
    json_set_object(response);

    if (rpc_ok) {
        ok = ok && json_push_kv(response, "result", rpc_result);
        json_set_null(&null_err);
        ok = ok && json_push_kv(response, "error", &null_err);
        json_free(&null_err);
    } else {
        json_set_null(&null_res);
        ok = ok && json_push_kv(response, "result", &null_res);
        json_free(&null_res);
        if (rpc_result->type == JSON_OBJ)
            ok = ok && json_push_kv_str(rpc_result, "method",
                                        method ? method : "");
        ok = ok && json_push_kv(response, "error", rpc_result);
    }

    ok = ok && json_push_kv(response, "id", id);
    return ok;
}

/* Two-pass serialization of a JSON-RPC response. json_write() returns
 * the FULL required length regardless of the buffer it is handed (it
 * only writes where pos < buflen, and a zero-length buffer is never
 * dereferenced), so we size first with a zero-length probe, reject
 * anything past RPC_HTTP_MAX_RESP_BYTES, then allocate exactly len+1
 * and write the body. This replaces the old fixed 4 MiB buffer whose
 * unclamped length was fed straight to write() — for a response larger
 * than the buffer that read (len - 4 MiB) bytes past the allocation and
 * shipped adjacent heap memory to the client (crash/DoS + info-leak).
 *
 * On success: *out_buf owns a heap buffer the caller must free(), and
 * *out_len is the exact body length to send. Returns false (with
 * *out_buf == NULL) on OOM or when the response exceeds the cap; the
 * caller sends a proper RPC error envelope instead.
 *
 * Exposed (non-static) so the regression test exercises the exact same
 * sizing path the HTTP response uses — same convention as
 * rpc_http_test_build_response_envelope above. */
bool rpc_http_test_serialize_response(const struct json_value *response,
                                      char **out_buf, size_t *out_len)
{
    if (!response || !out_buf || !out_len) {
        if (out_buf) *out_buf = NULL;
        if (out_len) *out_len = 0;
        return false;
    }
    *out_buf = NULL;
    *out_len = 0;

    /* Pass 1: size the body without writing (zero-length buffer). */
    size_t need = json_write(response, NULL, 0);
    if (need > RPC_HTTP_MAX_RESP_BYTES) {
        LOG_FAIL("rpc", "response too large: %zu > %zu bytes; request fewer items or a smaller result range", need,
                 RPC_HTTP_MAX_RESP_BYTES);
        return false;
    }

    char *buf = zcl_malloc(need + 1, "http_resp_buf");
    if (!buf) {
        LOG_FAIL("rpc", "response buffer alloc failed: %zu bytes; not enough memory to prepare the RPC reply. Reduce the result size or free memory before retrying", need + 1);
        return false;
    }

    /* Pass 2: write exactly into a buffer sized to hold the whole body.
     * json_write writes the NUL only when pos < buflen; need+1 guarantees
     * room for it, and the returned length is the body length to send. */
    size_t wrote = json_write(response, buf, need + 1);
    if (wrote != need) {
        /* Should be impossible (the two passes serialize the same value),
         * but never ship a length that disagrees with what we wrote. Free
         * before logging since LOG_FAIL returns. */
        free(buf);
        LOG_FAIL("rpc", "response size mismatch: sized %zu wrote %zu; the RPC reply could not be prepared safely. Retry the request and report this diagnostic if it persists", need,
                 wrote);
    }

    *out_buf = buf;
    *out_len = wrote;
    return true;
}

void rpc_http_retire_response_copies(const char *method,
                                     struct json_value *rpc_result,
                                     struct json_value *response,
                                     char *serialized, size_t serialized_size)
{
    if (!rpc_http_method_returns_key_material(method))
        return;
    rpc_http_cleanse_json_strings(rpc_result);
    rpc_http_cleanse_json_strings(response);
    if (serialized && serialized_size > 0)
        memory_cleanse(serialized, serialized_size);
}
