/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Agent REST contributor commands and private bundle staging. */
#include "config/boot_agent_rest.h"

#include "base/safe_alloc.h"
#include "platform/directory_compat.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/temp_directory.h"
#include "vcs/bundle_carry.h"
#include "zbase64/zbase64.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CONTRIB_SUBMIT "fleet.contrib.submit"

static bool contrib_tmpdir(const char *datadir, char directory[PLATFORM_TEMP_PATH_MAX])
{
    char root[PLATFORM_TEMP_PATH_MAX], canonical[PLATFORM_TEMP_PATH_MAX];
    if (!datadir || !*datadir)
        return platform_temp_directory_create("agent-contrib-", directory,
                                              PLATFORM_TEMP_PATH_MAX);
    if (!platform_directory_canonical_real(datadir, canonical, sizeof(canonical)))
        return false;
    int n = snprintf(root, sizeof(root), "%s/tmp", canonical);
    return n > 0 && (size_t)n < sizeof(root) &&
           platform_private_directory_ensure(root) &&
           platform_temp_directory_create_under(root, "agent-contrib-", directory,
                                                PLATFORM_TEMP_PATH_MAX);
}

static bool contrib_write(const char *path, const void *bytes, size_t len)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return false;
    bool ok = platform_private_file_write_at(&file, bytes, len, 0);
    /* The native command opens its own observation handle, including on Windows. */
    platform_private_file_close(&file);
    return ok;
}

static bool contrib_stage(const struct rpc_http_rest_request *req,
                          struct rpc_http_rest_response *resp,
                          struct json_value *input, const void *bytes, size_t len)
{
    char directory[PLATFORM_TEMP_PATH_MAX];
    char path[PLATFORM_TEMP_PATH_MAX + sizeof("/upload.bundle")];
    if (!contrib_tmpdir(req->datadir, directory))
        return boot_agent_rest_error(resp, 500, "BUNDLE_STAGE_FAILED",
                                     "Could not create a private staging directory.");
    snprintf(path, sizeof(path), "%s/upload.bundle", directory);
    bool staged = contrib_write(path, bytes, len) &&
                  json_push_kv_str(input, "bundle", path);
    bool ok = staged ? boot_agent_rest_run(req, resp, CONTRIB_SUBMIT, input) :
              boot_agent_rest_error(resp, 500, "BUNDLE_STAGE_FAILED",
                                    "Could not stage the uploaded bundle.");
    bool removed = platform_private_file_unlink_missing_ok(path);
    if (!platform_private_directory_remove_empty(directory) || !removed)
        fprintf(stderr, "[agent_rest] contribution upload cleanup failed\n");
    return ok;
}

static bool contrib_bad_bundle_size(struct rpc_http_rest_response *resp, size_t len)
{
    if (len == 0)
        return boot_agent_rest_error(resp, 400, "BAD_BUNDLE", "The bundle must not be empty.");
    return boot_agent_rest_error(resp, 413, "BUNDLE_TOO_LARGE", "The bundle exceeds 5 MiB.");
}

static bool contrib_copy_metadata(struct json_value *dest, const struct json_value *source)
{
    json_set_object(dest);
    for (size_t i = 0; i < source->num_children; ++i) {
        const char *key = source->keys[i];
        if (strcmp(key, "bundle_base64") && strcmp(key, "bundle") &&
            !json_push_kv(dest, key, &source->children[i]))
            return false;
    }
    return true;
}

static bool contrib_submit_base64(const struct rpc_http_rest_request *req,
                                  struct rpc_http_rest_response *resp,
                                  const struct json_value *input, const char *encoded)
{
    if (!encoded || !*encoded)
        return boot_agent_rest_error(resp, 400, "BAD_BUNDLE",
                                     "bundle_base64 must be a nonempty base64 string.");
    size_t encoded_len = strlen(encoded);
    if (encoded_len > zbase64_encode_len(VCS_BUNDLE_MAX_BYTES))
        return boot_agent_rest_error(resp, 413, "BUNDLE_TOO_LARGE", "The bundle exceeds 5 MiB.");
    size_t capacity = zbase64_decode_cap(encoded_len);
    uint8_t *bytes = zcl_malloc(capacity ? capacity : 1, "agent_rest.contrib_bundle");
    if (!bytes)
        return boot_agent_rest_error(resp, 500, "BUNDLE_STAGE_FAILED",
                                     "Could not allocate the bundle buffer.");
    struct json_value staged = {0};
    size_t len = 0;
    bool ok;
    if (!zbase64_decode(encoded, encoded_len, bytes, capacity, &len))
        ok = boot_agent_rest_error(resp, 400, "BAD_BUNDLE", "bundle_base64 is not valid base64.");
    else if (!len || len > VCS_BUNDLE_MAX_BYTES)
        ok = contrib_bad_bundle_size(resp, len);
    else if (!contrib_copy_metadata(&staged, input))
        ok = boot_agent_rest_error(resp, 500, "BUNDLE_STAGE_FAILED",
                                   "Could not copy the bundle metadata.");
    else
        ok = contrib_stage(req, resp, &staged, bytes, len);
    json_free(&staged);
    free(bytes);
    return ok;
}

static bool contrib_raw_metadata(const struct rpc_http_rest_request *req,
                                 const struct json_value *query, struct json_value *input)
{
    const char *fields[] = {"card", "ref", "summary", "room"};
    const char *defaults[] = {req->x_z23_card, NULL, req->x_z23_title, NULL};
    json_set_object(input);
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        const struct json_value *field = json_get(query, fields[i]);
        const char *value = field ? json_get_str(field) : defaults[i];
        if (value && *value && !json_push_kv_str(input, fields[i], value))
            return false;
    }
    const struct json_value *dry_run = json_get(query, "dry_run");
    if (!dry_run)
        return true;
    const char *value = json_get_str(dry_run);
    return json_push_kv_bool(input, "dry_run", !strcmp(value, "1") || !strcmp(value, "true"));
}

static bool contrib_valid_dry_run(const struct json_value *query)
{
    const struct json_value *v = json_get(query, "dry_run");
    const char *text = json_get_str(v);
    return !v || !strcmp(text, "1") || !strcmp(text, "0") ||
           !strcmp(text, "true") || !strcmp(text, "false");
}

static bool contrib_submit_raw(const struct rpc_http_rest_request *req,
                               struct rpc_http_rest_response *resp)
{
    if (!req->body_len || req->body_len > VCS_BUNDLE_MAX_BYTES)
        return contrib_bad_bundle_size(resp, req->body_len);
    struct json_value query = {0}, input = {0};
    bool ok;
    if (!boot_agent_rest_query(req->query, &query) || !contrib_valid_dry_run(&query))
        ok = boot_agent_rest_error(resp, 400, "BAD_QUERY", "Invalid bundle metadata query.");
    else if (!contrib_raw_metadata(req, &query, &input))
        ok = boot_agent_rest_error(resp, 500, "BUNDLE_STAGE_FAILED",
                                   "Could not copy the bundle metadata.");
    else
        ok = contrib_stage(req, resp, &input, req->body, req->body_len);
    json_free(&query);
    json_free(&input);
    return ok;
}

static bool contrib_is_raw(const char *type)
{
    static const char mime[] = "application/octet-stream";
    size_t len = sizeof(mime) - 1;
    if (!type || strncasecmp(type, mime, len) != 0)
        return false;
    type += len;
    type += strspn(type, " \t");
    return *type == '\0' || *type == ';';
}

static bool contrib_post(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp, bool submit)
{
    if (submit && contrib_is_raw(req->content_type))
        return contrib_submit_raw(req, resp);
    struct json_value input = {0};
    bool ok;
    if (!boot_agent_rest_body(req, &input))
        ok = boot_agent_rest_error(resp, 400, "BAD_JSON", "The request body must be a JSON object.");
    else {
        const struct json_value *encoded = submit ? json_get(&input, "bundle_base64") : NULL;
        if (req->principal == RPC_REST_PRINCIPAL_ZCAP &&
            (submit ? !encoded : json_get(&input, "out") != NULL))
            ok = boot_agent_rest_error(resp, 400, "LOCAL_PATH_DENIED",
                "Upload bundle bytes and use the default grant location");
        else if (encoded)
            ok = contrib_submit_base64(req, resp, &input, json_get_str(encoded));
        else
            ok = boot_agent_rest_run(req, resp, submit ? CONTRIB_SUBMIT : "fleet.contrib.agree",
                                     &input);
    }
    json_free(&input);
    return ok;
}

bool boot_agent_rest_contrib(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp)
{
    bool status = strcmp(req->path, "/api/v1/contrib/status") == 0;
    if (strcmp(req->method, status ? "GET" : "POST") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                     status ? "Use GET for contribution status." :
                                              "Use POST for contribution writes.");
    if (!status)
        return contrib_post(req, resp, strcmp(req->path, "/api/v1/contrib/submit") == 0);
    struct json_value input = {0};
    json_set_object(&input);
    return boot_agent_rest_run(req, resp, "fleet.contrib.status", &input);
}
