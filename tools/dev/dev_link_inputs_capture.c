/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Capture resolved rsp inputs inside an already-admitted native link. */
#include "dev_link_inputs.h"
#include "base/safe_alloc.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool lic_fail(char *why, size_t n, const char *message)
{
    if (why && n) (void)snprintf(why, n, "%s", message);
    return false;
}

static bool lic_join(char out[4096], const char *root, const char *relative)
{
    if (!root || !zcl_link_inputs_relative(relative)) return false;
    int n = snprintf(out, 4096, "%s/%s", root, relative);
    return n > 0 && n < 4096;
}

static bool lic_serialized(const struct json_value *doc, char **bytes, size_t *size)
{
    *size = json_write(doc, NULL, 0); *bytes = NULL;
    if (!*size || *size > ZCL_LINK_INPUTS_MAX_BYTES) return false;
    *bytes = zcl_malloc(*size + 1, "link input observation encoding");
    return *bytes && json_write(doc, *bytes, *size + 1) == *size;
}

static bool lic_write_pending(const char *root, const char *path,
                               const struct json_value *doc)
{
    char absolute[4096], *bytes = NULL; size_t size = 0;
    if (!lic_join(absolute, root, path) || !lic_serialized(doc, &bytes, &size)) {
        free(bytes); return false;
    }
    struct platform_private_file file; platform_private_file_init(&file);
    bool ok = platform_private_file_create(absolute, &file) &&
        platform_private_file_write_at(&file, bytes, size, 0) &&
        platform_private_file_flush(&file);
    platform_private_file_close(&file); free(bytes);
    return ok;
}

static bool lic_publish(const char *root, const char *pending,
                         const char *role, const struct json_value *doc)
{
    char directory[4096], leaf[256], destination[32], *bytes = NULL; size_t size = 0;
    const char *base = strrchr(pending, '/'); base = base ? base + 1 : pending;
    if (!lic_join(directory, root, ZCL_LINK_INPUTS_DIRECTORY) ||
        strlen(base) > 220 || !platform_private_directory_ensure(directory)) return false;
    (void)snprintf(leaf, sizeof(leaf), ".%s.stage", base);
    (void)snprintf(destination, sizeof(destination), "%s.json", role);
    if (!lic_serialized(doc, &bytes, &size)) { free(bytes); return false; }
    struct platform_private_staging staging; platform_private_staging_init(&staging);
    bool ok = platform_private_staging_create(&staging, directory, leaf) &&
        platform_private_file_write_at(&staging.file, bytes, size, 0) &&
        platform_private_file_flush(&staging.file) &&
        platform_private_staging_replace(&staging, destination);
    if (!ok) (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging); free(bytes);
    return ok;
}

static bool lic_session_field(struct json_value *doc, const char *key,
                               const char *value)
{
    if (!strcmp(key, "profile")) {
        if (!value[0] || strlen(value) > 64) return false;
    } else if (!zcl_link_inputs_hex64(value)) return false;
    if (json_get(doc, key)) return false;
    return json_push_kv_str(doc, key, value);
}

static bool lic_session_line(struct json_value *doc, const char *line,
                              size_t *found, unsigned *schema, unsigned *complete)
{
    static const char *keys[] = {"source_id", "mutation", "compiler_id", "epoch",
                                "profile", "flags_sha256"};
    if (!strncmp(line, "schema=", 7)) {
        (*schema)++; return !strcmp(line + 7, "zcl.build_epoch_session.v1");
    }
    if (!strncmp(line, "complete=", 9)) {
        (*complete)++; return !strcmp(line + 9, "1");
    }
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        size_t n = strlen(keys[i]);
        if (!strncmp(line, keys[i], n) && line[n] == '=') {
            (*found)++; return lic_session_field(doc, keys[i], line + n + 1);
        }
    }
    return true;
}

static bool lic_session(const struct zcl_link_inputs_capture *c, struct json_value *doc)
{
    char *bytes = NULL; size_t size = 0;
    if (!zcl_link_inputs_read(c->root, c->session, &bytes, &size)) return false;
    bool ok = !memchr(bytes, 0, size); size_t found = 0;
    unsigned schema = 0, complete = 0;
    for (char *line = bytes; ok && line && *line;) {
        char *next = strchr(line, '\n'); if (next) *next++ = 0;
        ok = lic_session_line(doc, line, &found, &schema, &complete);
        line = next;
    }
    free(bytes);
    if (!ok || found != 6 || schema != 1 || complete != 1) return false;
    return !strcmp(json_get_str(json_get(doc, "source_id")), c->source_id) &&
        !strcmp(json_get_str(json_get(doc, "mutation")), c->mutation);
}

static bool lic_source(const struct zcl_link_inputs_capture *c, const char *object,
                        struct json_value *paths)
{
    size_t prefix = strlen(c->object_root), length = strlen(object);
    if (length <= prefix + 3 || strncmp(object, c->object_root, prefix) ||
        object[prefix] != '/' || strcmp(object + length - 2, ".o")) return false;
    char source[4096];
    const char *suffix = object + prefix + 1;
    if (strlen(suffix) >= sizeof(source)) return false;
    memcpy(source, suffix, strlen(suffix) + 1);
    source[strlen(source) - 1] = 'c';
    struct platform_positioned_file file; platform_positioned_file_init(&file);
    bool ok = zcl_link_inputs_relative(source) &&
        platform_positioned_file_open_beneath(&file, c->root, source);
    platform_positioned_file_close(&file);
    if (!ok) return false;
    struct json_value path; json_init(&path); json_set_str(&path, source);
    ok = path.type == JSON_STR && json_push_back(paths, &path); json_free(&path);
    return ok;
}

static bool lic_rsp(const struct zcl_link_inputs_capture *c, char *bytes,
                      struct json_value *paths, size_t *unmapped)
{
    size_t count = 0;
    for (char *p = bytes; *p;) {
        while (*p && (unsigned char)*p <= 32) p++;
        if (!*p) break;
        char *word = p;
        while (*p && (unsigned char)*p > 32) p++;
        if (*p) *p++ = 0;
        if (++count > 32768) return false;
        if (!lic_source(c, word, paths)) (*unmapped)++;
    }
    return true;
}

static bool lic_inputs(const struct zcl_link_inputs_capture *c, struct json_value *doc)
{
    char *bytes = NULL; size_t size = 0;
    if (!zcl_link_inputs_relative(c->object_root) ||
        !zcl_link_inputs_read(c->root, c->response_file, &bytes, &size)) return false;
    struct json_value paths; json_init(&paths); json_set_array(&paths);
    size_t unmapped = 0;
    bool ok = !memchr(bytes, 0, size) && lic_rsp(c, bytes, &paths, &unmapped);
    for (size_t i = 0; ok && i < c->extra_count; ++i)
        if (!lic_source(c, c->extra_objects[i], &paths)) unmapped++;
    if (ok) ok = json_push_kv(doc, "source_paths", &paths) &&
        json_push_kv_int(doc, "unmapped_inputs", (int64_t)unmapped);
    json_free(&paths); free(bytes);
    return ok;
}

static bool lic_capture_valid(const struct zcl_link_inputs_capture *c)
{
    return c && c->extra_count <= 32768 && (!c->extra_count || c->extra_objects) &&
        zcl_link_inputs_role(c->role) && zcl_link_inputs_relative(c->target) &&
        strlen(c->target) <= 512 && zcl_link_inputs_hex64(c->source_id) &&
        zcl_link_inputs_hex64(c->mutation);
}

bool zcl_link_inputs_prepare(const struct zcl_link_inputs_capture *c,
                             char *why, size_t why_size)
{
    if (!lic_capture_valid(c))
        return lic_fail(why, why_size, "Invalid link observation identity. Check the role, target path, source ID, and mutation ID before retrying.");
    struct json_value doc; json_init(&doc); json_set_object(&doc);
    char digest[65]; struct platform_positioned_file_snapshot snapshot;
    bool ok = lic_session(c, &doc) && lic_inputs(c, &doc) &&
        zcl_link_inputs_hash_output(c->root, c->temporary_output, digest, &snapshot);
    if (ok) ok = json_push_kv_str(&doc, "schema", "zcl.link_inputs_observation.v1") &&
        json_push_kv_str(&doc, "target", c->target) &&
        json_push_kv_str(&doc, "role", c->role) &&
        json_push_kv_str(&doc, "output_sha256", digest) &&
        lic_write_pending(c->root, c->pending, &doc);
    json_free(&doc);
    return ok || lic_fail(why, why_size, "Could not record the prepared link inputs and output. Check the build session, input files, output file, and pending-file directory permissions, then retry the build.");
}

bool zcl_link_inputs_finalize(const char *root, const char *pending,
                              char *why, size_t why_size)
{
    struct json_value doc; json_init(&doc);
    bool ok = zcl_link_inputs_read_json(root, pending, &doc);
    const char *target = json_get_str(json_get(&doc, "target"));
    const char *role = json_get_str(json_get(&doc, "role"));
    const char *expected = json_get_str(json_get(&doc, "output_sha256"));
    char digest[65], stamp[129]; struct platform_positioned_file_snapshot snapshot;
    ok = ok && zcl_link_inputs_role(role) && zcl_link_inputs_hex64(expected) &&
        zcl_link_inputs_hash_output(root, target, digest, &snapshot);
    if (ok) ok = !strcmp(expected, digest);
    if (ok) {
        zcl_link_inputs_stamp(&snapshot, stamp);
        ok = json_push_kv_str(&doc, "output_stamp", stamp) &&
            lic_publish(root, pending, role, &doc);
    }
    json_free(&doc);
    return ok || lic_fail(why, why_size, "Could not verify or save the published link observation. Check the pending record, output file, and directory permissions, then retry the build.");
}

#ifdef ZCL_LINK_INPUTS_STANDALONE
int main(int argc, char **argv)
{
    char why[256] = {0}; bool ok = false;
    if (argc >= 12 && !strcmp(argv[1], "prepare")) {
        struct zcl_link_inputs_capture capture = {.root = argv[2], .pending = argv[3],
            .session = argv[4], .object_root = argv[5], .response_file = argv[6],
            .temporary_output = argv[7], .target = argv[8], .role = argv[9],
            .source_id = argv[10], .mutation = argv[11],
            .extra_objects = (const char *const *)(argv + 12), .extra_count = (size_t)(argc - 12)};
        ok = zcl_link_inputs_prepare(&capture, why, sizeof(why));
    } else if (argc == 4 && !strcmp(argv[1], "finalize"))
        ok = zcl_link_inputs_finalize(argv[2], argv[3], why, sizeof(why));
    else (void)snprintf(why, sizeof(why), "expected prepare or finalize link observation arguments");
    if (!ok) fprintf(stderr, "link-inputs: %s\n", why);
    return ok ? 0 : 1;
}
#endif
