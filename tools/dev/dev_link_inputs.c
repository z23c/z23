/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Read source-bound link observations without evaluating build code. */
#include "dev_link_inputs.h"
#include "base/safe_alloc.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool li_component(const char *part, size_t n)
{
    return n && !(n == 1 && part[0] == '.') &&
        !(n == 2 && part[0] == '.' && part[1] == '.');
}

static bool li_character(unsigned char c)
{
    return c >= 32 && c != 127 && c != '\\' && c != ':';
}

bool zcl_link_inputs_relative(const char *path)
{
    if (!path || !path[0] || path[0] == '/' || strlen(path) >= 4096) return false;
    const char *part = path;
    for (const char *p = path;; ++p) {
        if (*p && !li_character((unsigned char)*p)) return false;
        if (*p != '/' && *p) continue;
        size_t n = (size_t)(p - part);
        if (!li_component(part, n)) return false;
        if (!*p) return true;
        part = p + 1;
    }
}

bool zcl_link_inputs_hex64(const char *text)
{
    uint8_t bytes[32];
    return zcl_hex_decode_lower(text, bytes, sizeof(bytes));
}

bool zcl_link_inputs_role(const char *role)
{
    return role && (!strcmp(role, "release") || !strcmp(role, "wiki") ||
                    !strcmp(role, "dev"));
}

bool zcl_link_inputs_read(const char *root, const char *relative,
                          char **bytes, size_t *size)
{
    *bytes = NULL; *size = 0;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!zcl_link_inputs_relative(relative) ||
        !platform_positioned_file_open_beneath(&file, root, relative)) return false;
    bool ok = platform_positioned_file_snapshot(&file, &before);
    if (!ok) goto done;
    if (before.size > ZCL_LINK_INPUTS_MAX_BYTES) { ok = false; goto done; }
    *bytes = zcl_malloc((size_t)before.size + 1, "link input observation");
    if (!*bytes) { ok = false; goto done; }
    int64_t got = platform_positioned_file_read(&file, *bytes, (size_t)before.size, 0);
    ok = got >= 0 && (uint64_t)got == before.size &&
        platform_positioned_file_snapshot(&file, &after) &&
        platform_positioned_file_snapshot_equal(&before, &after);
    if (ok) { *size = (size_t)before.size; (*bytes)[*size] = 0; }
done:
    platform_positioned_file_close(&file);
    if (!ok) { free(*bytes); *bytes = NULL; }
    return ok;
}

bool zcl_link_inputs_read_json(const char *root, const char *relative,
                               struct json_value *doc)
{
    char *bytes = NULL; size_t size = 0;
    if (!zcl_link_inputs_read(root, relative, &bytes, &size)) return false;
    bool ok = !memchr(bytes, 0, size) && json_read(doc, bytes, size) &&
        doc->type == JSON_OBJ;
    free(bytes);
    return ok;
}

bool zcl_link_inputs_hash_output(const char *root, const char *relative,
    char digest[65], struct platform_positioned_file_snapshot *snapshot)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!zcl_link_inputs_relative(relative) ||
        !platform_positioned_file_open_beneath(&file, root, relative)) return false;
    bool ok = platform_positioned_file_snapshot(&file, &before);
    if (!ok) goto done;
    if (before.size > UINT64_C(2147483648)) { ok = false; goto done; }
    struct sha256_ctx hash; sha256_init(&hash);
    unsigned char buffer[65536], bytes[32];
    uint64_t offset = 0;
    while (ok && offset < before.size) {
        int64_t n = platform_positioned_file_read(&file, buffer, sizeof(buffer), offset);
        if (n <= 0) { ok = false; break; }
        sha256_write(&hash, buffer, (size_t)n); offset += (uint64_t)n;
    }
    ok = ok && offset == before.size && platform_positioned_file_snapshot(&file, &after) &&
        platform_positioned_file_snapshot_equal(&before, &after);
    if (ok) {
        sha256_finalize(&hash, bytes);
        zcl_hex_encode(bytes, sizeof(bytes), digest);
        *snapshot = after;
    }
done:
    platform_positioned_file_close(&file);
    return ok;
}

void zcl_link_inputs_stamp(const struct platform_positioned_file_snapshot *s,
                           char stamp[129])
{
    (void)snprintf(stamp, 129, "%016llx%016llx%016llx%016llx%016llx%016llx%016llx%016llx",
        (unsigned long long)s->size, (unsigned long long)s->modified_seconds,
        (unsigned long long)s->modified_nanoseconds, (unsigned long long)s->changed_seconds,
        (unsigned long long)s->changed_nanoseconds, (unsigned long long)s->volume,
        (unsigned long long)s->file_low, (unsigned long long)s->file_high);
}

static bool li_has_source(const struct json_value *doc, const char *source)
{
    const struct json_value *paths = json_get(doc, "source_paths");
    if (!paths || paths->type != JSON_ARR) return false;
    for (size_t i = 0; i < paths->num_children; ++i) {
        const char *path = json_get_str(&paths->children[i]);
        if (path && !strcmp(path, source)) return true;
    }
    return false;
}

static bool li_identity(const struct json_value *doc, const char *role)
{
    const char *schema = json_get_str(json_get(doc, "schema"));
    const char *kind = json_get_str(json_get(doc, "role"));
    const char *target = json_get_str(json_get(doc, "target"));
    const char *profile = json_get_str(json_get(doc, "profile"));
    if (!schema || strcmp(schema, "zcl.link_inputs_observation.v1") ||
        !kind || strcmp(kind, role) || !zcl_link_inputs_relative(target) || strlen(target) > 512 ||
        !profile || !profile[0] || strlen(profile) > 64) return false;
    return true;
}

static bool li_shape(const struct json_value *doc, const char *role)
{
    const struct json_value *paths = json_get(doc, "source_paths");
    const struct json_value *unmapped = json_get(doc, "unmapped_inputs");
    if (!li_identity(doc, role) || !paths || paths->type != JSON_ARR ||
        paths->num_children > 65536 || !unmapped || unmapped->type != JSON_INT ||
        json_get_int(unmapped) < 0) return false;
    static const char *keys[] = {"source_id", "mutation", "compiler_id", "epoch",
                                "flags_sha256", "output_sha256"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        if (!zcl_link_inputs_hex64(json_get_str(json_get(doc, keys[i])))) return false;
    return true;
}

/* This is a captured digest cache, not a fresh hash: use the portable handle
 * identity (including ctime), and reopen the pathname to reject replacement. */
static bool li_output_matches(const char *root, const struct json_value *doc)
{
    const char *target = json_get_str(json_get(doc, "target"));
    const char *expected = json_get_str(json_get(doc, "output_stamp"));
    if (!expected || strlen(expected) != 128) return false;
    for (unsigned pass = 0; pass < 2; ++pass) {
        struct platform_positioned_file file;
        struct platform_positioned_file_snapshot snapshot;
        platform_positioned_file_init(&file);
        if (!platform_positioned_file_open_beneath(&file, root, target)) return false;
        bool ok = platform_positioned_file_snapshot(&file, &snapshot);
        platform_positioned_file_close(&file);
        if (!ok) return false;
        char stamp[129]; zcl_link_inputs_stamp(&snapshot, stamp);
        if (strcmp(stamp, expected)) return false;
    }
    return true;
}

static bool li_positive(const struct json_value *doc, struct json_value *items)
{
    static const char *keys[] = {"role", "target", "profile", "source_id", "mutation",
        "compiler_id", "epoch", "flags_sha256", "output_sha256", "unmapped_inputs"};
    struct json_value item; json_init(&item); json_set_object(&item);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); ++i) {
        const struct json_value *value = json_get(doc, keys[i]);
        ok = value && json_push_kv(&item, keys[i], value);
    }
    if (ok) ok = json_push_kv_str(&item, "relation", "source_made_available_to_linker") &&
        json_push_kv_str(&item, "target_relation", "link_output_candidate") &&
        json_push_kv_str(&item, "output_validation", "captured_digest_unchanged_file_identity") &&
        json_push_kv_str(&item, "current_source", "unknown") && json_push_back(items, &item);
    json_free(&item);
    return ok;
}

static bool li_report(struct json_value *report, const char *source,
    const struct json_value *items, size_t unreadable, size_t malformed, size_t unusable)
{
    return json_push_kv_str(report, "path", source) &&
        json_push_kv_str(report, "status", items->num_children ? "observed" : "unknown") &&
        json_push_kv_bool(report, "coverage_complete", false) &&
        json_push_kv_str(report, "coverage", "Covers only the last successful normal release, wiki, and dev links; check current build evidence before relying on these observations.") &&
        json_push_kv_str(report, "archive_extraction", "Archive members were available to the linker; this report does not measure which members it extracted.") &&
        json_push_kv_str(report, "current_configuration", "unknown") &&
        json_push_kv_str(report, "evidence_authority", "local_unsigned_build_observation") &&
        json_push_kv_int(report, "unreadable_or_absent_observations", (int64_t)unreadable) &&
        json_push_kv_int(report, "malformed_observations", (int64_t)malformed) &&
        json_push_kv_int(report, "unusable_observations", (int64_t)unusable) &&
        json_push_kv(report, "consumers", items);
}

bool zcl_link_inputs_query(const char *root, const char *source,
                           struct json_value *report)
{
    static const char *roles[] = {"release", "wiki", "dev"};
    struct json_value items; json_init(&items); json_set_array(&items);
    size_t unreadable = 0, malformed = 0, unusable = 0;
    bool ok = zcl_link_inputs_relative(source) && strlen(source) <= 1024;
    for (size_t i = 0; ok && i < 3; ++i) {
        char path[128];
        (void)snprintf(path, sizeof(path), ZCL_LINK_INPUTS_DIRECTORY "/%s.json", roles[i]);
        struct json_value doc; json_init(&doc);
        char *bytes = NULL; size_t size = 0;
        if (!zcl_link_inputs_read(root, path, &bytes, &size)) unreadable++;
        else if (memchr(bytes, 0, size) || !json_read(&doc, bytes, size) ||
                 doc.type != JSON_OBJ) malformed++;
        else if (!li_shape(&doc, roles[i])) unusable++;
        else if (li_has_source(&doc, source)) {
            if (!li_output_matches(root, &doc)) unusable++;
            else ok = li_positive(&doc, &items);
        }
        json_free(&doc);
        free(bytes);
    }
    if (ok) ok = li_report(report, source, &items, unreadable, malformed, unusable);
    json_free(&items);
    return ok;
}
