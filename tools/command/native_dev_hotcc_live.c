/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Typed live C23 source, publication, and recovery commands. */
#include "native_command.h"
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
#define HOTCC_BLOCKED(name) \
    void zcl_native_handle_dev_hotcc_##name(const struct zcl_command_request *request, \
                                           struct zcl_command_reply *reply) \
    { \
        (void)request; \
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED, ZCL_COMMAND_EXIT_BLOCKED, \
            "DEV_BUILD_REQUIRED", "dispatch", false, false, \
            "live development requires a dev build", ""); \
    }
HOTCC_BLOCKED(inspect)
HOTCC_BLOCKED(submit)
HOTCC_BLOCKED(observe)
HOTCC_BLOCKED(revert)
#undef HOTCC_BLOCKED
#else
#include "native_dev_hotcc_live_io.h"
static void hotcc_fail(struct zcl_command_reply *reply, const char *code, const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
        code, "hotcc", false, reply->error.mutated, message, "");
}

static bool hotcc_lower_sha(const char *sha)
{
    return sha && strspn(sha, "0123456789abcdef") == 64 && sha[64] == '\0';
}

static void hotcc_source_reply(struct json_value *data, const char *text, size_t size,
    const char *sha)
{
    json_push_kv_int(data, "bytes", (int64_t)size);
    json_push_kv_int(data, "lines", (int64_t)hotcc_lines(text, size));
    json_push_kv_str(data, "sha3_256", sha);
}

void zcl_native_handle_dev_hotcc_inspect(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    struct hotcc_source s;
    const struct json_value *bound = json_get(in, "max_bytes");
    int64_t limit = bound ? json_get_int(bound) : HOTCC_TEXT;
    if (!hotcc_source_paths(in, &s) || (bound && bound->type != JSON_INT) ||
        limit < 1 || limit > HOTCC_TEXT) {
        hotcc_fail(reply, "HOTCC_INPUT_INVALID", "provide an allowlisted source and max_bytes from 1 to 32768");
        return;
    }
    struct hotcc_file source = {0}, backup = {0};
    enum hotcc_read_result exists = hotcc_read_source(reply, &s, s.leaf, (size_t)limit, &source);
    if (exists == HOTCC_UNREADABLE ||
        hotcc_read_source(reply, &s, s.backup, HOTCC_TEXT, &backup) == HOTCC_UNREADABLE) {
        hotcc_fail(reply, "HOTCC_SOURCE_INVALID", "source or backup is unreadable, unsafe or over its byte limit");
        return;
    }
    struct json_value *data = &reply->data;
    json_push_kv_str(data, "schema", "zcl.dev_hotcc_inspect.v1");
    json_push_kv_str(data, "source", s.relative);
    json_push_kv_bool(data, "exists", exists == HOTCC_READ);
    hotcc_source_reply(data, source.text, source.size, source.sha);
    json_push_kv_bool(data, "has_backup", backup.text != NULL);
    json_push_kv_str(data, "backup_sha3_256", backup.sha);
    json_push_kv_str(data, "content", source.text ? source.text : "");
}

/* Stage the replacement before checking freshness again. A committed
 * backup remains available even when a later check refuses publication. */
static bool hotcc_update_locked(struct zcl_command_reply *reply, struct hotcc_source *s,
    const struct hotcc_file *prior, const char *backup, const char *text, size_t size)
{
    struct platform_private_staging stage;
    if (hotcc_source_parent(s) != PLATFORM_DIRECTORY_PROBE_OK ||
        !hotcc_stage(&stage, s->parent, text, size)) {
        hotcc_fail(reply, "HOTCC_WRITE_FAILED", "could not stage the source replacement");
        return false;
    }
    const char *error = NULL;
    if (!hotcc_source_current(s, s->leaf, prior))
        error = "HOTCC_SOURCE_CONFLICT";
    else if (backup) {
        if (!hotcc_write(reply, s->parent, backup, prior->text, prior->size))
            error = "HOTCC_WRITE_FAILED";
        else {
            reply->error.mutated = true;
            if (!hotcc_source_current(s, s->leaf, prior))
                error = "HOTCC_SOURCE_CONFLICT";
        }
    }
    if (error) {
        hotcc_discard(&stage);
        hotcc_fail(reply, error, "could not save the backup or the source changed before publication");
        return false;
    }
    if (!hotcc_replace(reply, &stage, s->parent, s->leaf)) {
        hotcc_fail(reply, "HOTCC_WRITE_FAILED", "could not publish the staged source replacement");
        return false;
    }
    reply->error.mutated = true;
    return true;
}

static bool hotcc_update_source(struct zcl_command_reply *reply, struct hotcc_source *s,
    const struct hotcc_file *prior, const char *backup, const char *text, size_t size,
    const struct hotcc_file *restore)
{
    struct platform_private_file lock;
    if (!hotcc_lock_source(s, &lock)) {
        hotcc_fail(reply, "HOTCC_WRITE_FAILED", "could not acquire the source directory write lock");
        return false;
    }
    bool current = !restore || hotcc_source_current(s, s->backup, restore);
    if (!current)
        hotcc_fail(reply, "HOTCC_SOURCE_CONFLICT", "the source backup changed before restoration");
    bool ok = current && hotcc_update_locked(reply, s, prior, backup, text, size);
    platform_private_file_close(&lock);
    return ok;
}

static bool hotcc_submit_options(size_t size, const struct json_value *save,
    const struct json_value *expected)
{
    return size > 0 && size <= HOTCC_TEXT && (!save || save->type == JSON_BOOL) &&
           (!expected || hotcc_lower_sha(json_get_str(expected)));
}

void zcl_native_handle_dev_hotcc_submit(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    struct hotcc_source s;
    const char *content = hotcc_string(in, "content", "");
    size_t size = content ? strlen(content) : 0;
    const struct json_value *save = json_get(in, "save_backup");
    const struct json_value *expected = json_get(in, "expected_sha3");
    const char *want = json_get_str(expected);
    if (!hotcc_source_paths(in, &s) || !hotcc_submit_options(size, save, expected)) {
        hotcc_fail(reply, "HOTCC_INPUT_INVALID", "provide an allowlisted source, bounded content and valid backup options");
        return;
    }
    struct hotcc_file prior = {0};
    enum hotcc_read_result exists = hotcc_read_source(reply, &s, s.leaf, HOTCC_TEXT, &prior);
    if (expected && (exists != HOTCC_READ || strcmp(prior.sha, want) != 0)) {
        hotcc_fail(reply, "HOTCC_SOURCE_CONFLICT", "the current source could not be matched to expected_sha3");
        return;
    }
    if (exists == HOTCC_UNREADABLE) {
        hotcc_fail(reply, "HOTCC_SOURCE_INVALID", "current source is unreadable, unsafe or over its byte limit");
        return;
    }
    const char *backup = prior.text && (!save || json_get_bool(save)) ? s.backup : NULL;
    if (!hotcc_update_source(reply, &s, &prior, backup, content, size, NULL))
        return;
    char digest[65];
    hotcc_digest(content, size, digest);
    struct json_value *data = &reply->data;
    json_push_kv_str(data, "schema", "zcl.dev_hotcc_submit.v1");
    json_push_kv_str(data, "source", s.relative);
    hotcc_source_reply(data, content, size, digest);
    json_push_kv_str(data, "previous_sha3_256", prior.sha);
    json_push_kv_bool(data, "backup_saved", backup != NULL);
    json_push_kv_str(data, "backup_sha3_256", backup ? prior.sha : "");
}

struct hotcc_publication {
    char dir[HOTCC_PATH];
    const char *module;
    char pointer[80];
    char path[HOTCC_PUBLISHED_PATH];
    char sha[65];
    uint64_t generation;
};

static bool hotcc_publication_paths(struct hotcc_publication *p, const char *dir)
{
    static const char valid[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    if (!hotcc_directory_path(p->dir, dir) || !p->module || p->module[0] == '-')
        return false;
    size_t len = strspn(p->module, valid);
    if (!len || len > 63 || p->module[len])
        return false;
    snprintf(p->pointer, sizeof(p->pointer), "%s.live", p->module);
    return true;
}

static bool hotcc_u64(const char *text, uint64_t *value)
{
    if (text[0] < '1' || text[0] > '9')
        return false;
    uint64_t number = 0;
    for (; *text; text++) {
        unsigned digit = (unsigned char)*text - (unsigned)'0';
        if (digit > 9 || number > (UINT64_MAX - digit) / 10)
            return false;
        number = number * 10 + digit;
    }
    *value = number;
    return true;
}

static bool hotcc_pointer_line(const char **cursor, char *out, size_t cap)
{
    const char *start = *cursor;
    const char *end = strchr(start, '\n');
    if (!end || end == start)
        return false;
    size_t len = (size_t)(end - start);
    if (end[-1] == '\r')
        len--;
    if (!len || len >= cap)
        return false;
    memcpy(out, start, len);
    out[len] = '\0';
    *cursor = end + 1;
    return true;
}

static bool hotcc_parse_pointer(const char *text, struct hotcc_publication *p)
{
    char generation[32];
    return hotcc_pointer_line(&text, p->path, sizeof(p->path)) &&
           !platform_path_has_control_bytes(p->path) &&
           hotcc_pointer_line(&text, p->sha, sizeof(p->sha)) &&
           hotcc_pointer_line(&text, generation, sizeof(generation)) && !*text &&
           hotcc_lower_sha(p->sha) && hotcc_u64(generation, &p->generation);
}

static void hotcc_publication_reply(struct json_value *data, const struct hotcc_publication *p)
{
    /* The JSON codec stores signed integers. Preserve every digit above that range. */
    if (p->generation <= INT64_MAX)
        json_push_kv_int(data, "generation", (int64_t)p->generation);
    else {
        char generation[32];
        snprintf(generation, sizeof(generation), "%" PRIu64, p->generation);
        json_push_kv_str(data, "generation", generation);
    }
    json_push_kv_str(data, "published_path", p->path);
    json_push_kv_str(data, "image_sha3", p->sha);
}

static void hotcc_observe_status(struct zcl_command_reply *reply, const char *path)
{
    struct hotcc_file file = {0};
    struct json_value status = {0};
    bool present = hotcc_read_text(reply, path, NULL, NULL, HOTCC_STATUS, &file) == HOTCC_READ &&
                   json_read(&status, file.text, file.size) && status.type == JSON_OBJ;
    if (present)
        json_push_kv(&reply->data, "live_status", &status);
    json_push_kv_bool(&reply->data, "live_status_present", present);
    json_free(&status);
}

void zcl_native_handle_dev_hotcc_observe(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    struct hotcc_publication p = {
        .module = hotcc_string(in, "module", "flight_rules")
    };
    const char *dir = hotcc_string(in, "publish_dir", "build/hotcc-live");
    char live[HOTCC_PATH], status[HOTCC_PATH];
    const char *status_path = hotcc_string(in, "status_file", "");
    if (!hotcc_publication_paths(&p, dir) || !status_path ||
        (*status_path && !hotcc_path_ok(status_path)) ||
        !hotcc_fits(snprintf(live, sizeof(live), "%s/%s", p.dir, p.pointer), sizeof(live)) ||
        !hotcc_fits(snprintf(status, sizeof(status), "%s/%s.status.json", p.dir, p.module), sizeof(status))) {
        hotcc_fail(reply, "HOTCC_INPUT_INVALID", "provide a valid module and bounded publication and status paths");
        return;
    }
    struct hotcc_file file = {0};
    enum hotcc_read_result read = hotcc_read_text(reply, live, p.dir, p.pointer, HOTCC_POINTER - 1, &file);
    if (read == HOTCC_UNREADABLE || (read == HOTCC_READ && !hotcc_parse_pointer(file.text, &p))) {
        hotcc_fail(reply, "HOTCC_LIVE_POINTER_INVALID", "live pointer must contain exactly a path, lowercase SHA3 and positive generation");
        return;
    }
    struct json_value *data = &reply->data;
    json_push_kv_str(data, "schema", "zcl.dev_hotcc_observe.v1");
    json_push_kv_str(data, "publish_dir", dir);
    json_push_kv_str(data, "module", p.module);
    json_push_kv_bool(data, "live_present", read == HOTCC_READ);
    hotcc_publication_reply(data, &p);
    hotcc_observe_status(reply, *status_path ? status_path : status);
}

static bool hotcc_revert_stage(struct zcl_command_reply *reply, struct hotcc_publication *p,
    struct platform_private_staging *stage)
{
#if defined(_WIN32)
    static const char *const suffixes[] = {"dll", "so"};
#else
    static const char *const suffixes[] = {"so", "dll"};
#endif
    struct platform_positioned_file image;
    platform_positioned_file_init(&image);
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(*suffixes); i++) {
        bool ambiguous = false;
        if (!hotcc_find_gen_image(p->dir, p->module, p->generation, suffixes[i],
                                  p->path, &ambiguous)) {
            if (ambiguous) {
                hotcc_fail(reply, "HOTCC_GENERATION_AMBIGUOUS",
                           "multiple images match the requested module generation");
                return false;
            }
            continue;
        }
        if (!platform_positioned_file_open_beneath(&image, p->dir, p->path))
            continue;
        bool ok = hotcc_hash_image(&image, p->sha);
        platform_positioned_file_close(&image);
        char body[HOTCC_POINTER];
        int len = snprintf(body, sizeof(body), "%s\n%s\n%" PRIu64 "\n", p->path, p->sha, p->generation);
        if (ok && hotcc_fits(len, sizeof(body)) && hotcc_stage(stage, p->dir, body, (size_t)len))
            return true;
        hotcc_fail(reply, "HOTCC_WRITE_FAILED", "could not hash the generation or stage its live pointer");
        return false;
    }
    hotcc_fail(reply, "HOTCC_GENERATION_MISSING", "no regular image exists for the requested module generation");
    return false;
}

static bool hotcc_restore(struct zcl_command_reply *reply, struct hotcc_source *s,
    const struct hotcc_file *backup)
{
    struct hotcc_file prior = {0};
    if (hotcc_read_source(reply, s, s->leaf, HOTCC_TEXT, &prior) == HOTCC_UNREADABLE) {
        hotcc_fail(reply, "HOTCC_SOURCE_INVALID", "could not read the displaced source");
        return false;
    }
    if (prior.text && strcmp(prior.sha, backup->sha) == 0)
        return true; /* Preserve the existing last-failed bytes on repeat. */
    return hotcc_update_source(reply, s, &prior, prior.text ? s->failed : NULL,
                               backup->text, backup->size, backup);
}

static bool hotcc_revert_target(const struct json_value *in, struct hotcc_publication *p)
{
    const struct json_value *target = json_get(in, "target_generation");
    if (!target)
        return true;
    if (target->type != JSON_INT || json_get_int(target) <= 0)
        return false;
    p->generation = (uint64_t)json_get_int(target);
    return hotcc_publication_paths(p, hotcc_string(in, "publish_dir", NULL));
}

void zcl_native_handle_dev_hotcc_revert(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    struct hotcc_source s;
    struct hotcc_publication p = {
        .module = hotcc_string(in, "module", NULL)
    };
    if (!hotcc_source_paths(in, &s) || !hotcc_revert_target(in, &p)) {
        hotcc_fail(reply, "HOTCC_INPUT_INVALID", "provide an allowlisted source and, for a generation revert, a publish directory and module");
        return;
    }
    bool target = p.generation != 0;
    struct hotcc_file backup = {0};
    if (hotcc_read_source(reply, &s, s.backup, HOTCC_TEXT, &backup) == HOTCC_UNREADABLE ||
        (!backup.text && !target)) {
        hotcc_fail(reply, "HOTCC_BACKUP_MISSING", "no valid last-valid source backup is available");
        return;
    }
    struct platform_private_staging stage;
    if (target && !hotcc_revert_stage(reply, &p, &stage))
        return;
    if (backup.text && !hotcc_restore(reply, &s, &backup)) {
        if (target)
            hotcc_discard(&stage);
        return;
    }
    if (target && !hotcc_replace(reply, &stage, p.dir, p.pointer)) {
        hotcc_fail(reply, "HOTCC_WRITE_FAILED", "could not publish the reverted live pointer");
        return;
    }
    struct json_value *data = &reply->data;
    json_push_kv_str(data, "schema", "zcl.dev_hotcc_revert.v1");
    json_push_kv_bool(data, "reverted_source", backup.text != NULL);
    json_push_kv_str(data, "source", s.relative);
    json_push_kv_str(data, "source_sha3_256", backup.sha);
    json_push_kv_bool(data, "reverted_live_pointer", target);
    hotcc_publication_reply(data, &p);
}
#endif
