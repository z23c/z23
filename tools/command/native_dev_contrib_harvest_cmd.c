/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native command dev.fleet.contrib.harvest (alias contrib.harvest).
 * The scanner document carries keys the feeder rejects. This command projects
 * each card onto the feeder's card keys and stamps lease_ttl_s so the bytes
 * written to out load as --backlog_file. */
#include "command/native_command.h"
#include "command/native_dev_contrib_harvest.h"
#include "command/native_dev_contrib_harvest_cmd.h"
#include "command/native_dev_contrib_harvest_cmd_priv.h"

#include "platform/directory_compat.h"
#include "platform/private_file.h"

#include <stdbool.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static const char *const k_keep[] = {
    "card_id", "area", "difficulty", "est_tokens", "owned_paths",
    "test_group", "focus_ranges", "summary", "offload_ok", "priority"
};

struct hv_msg {
    const char *token;
    const char *message;
};

static const struct hv_msg k_msgs[] = {
    { "bad_repo", "repo_root must name an existing real directory." },
    { "bad_out", "out must be a regular file path outside repo_root." },
    { "bad_exclude", "exclude_file must be 64-lowercase-hex lines." },
    { "bad_max_cards", "max_cards must be an integer from 1 to 64." },
    { "bad_min_m", "min_complexity_m must be an integer from 2 to 100." },
    { "bad_max_m", "max_complexity_m must be an integer from 2 to 100." },
    { "bad_complexity", "min_complexity_m must not exceed max_complexity_m." },
    { "bad_max_loc", "max_file_loc must be an integer from 50 to 5000." },
    { "exclude_unreadable", "The exclude file could not be read." },
    { "exclude_too_large", "The exclude file is larger than 16384 bytes." },
    { "embedded_nul", "The exclude file contains an embedded NUL." },
    { "no_memory", "The harvest command could not build the backlog." },
    { "harvest_too_large", "The harvest command could not build the backlog." },
    { "write_failed", "The harvest command could not write the backlog file." }
};

static int hv_out_blocked(const char *path)
{
    struct platform_private_file file;
    if (platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_OK)
        return 1;
    platform_private_file_init(&file);
    if (platform_private_file_open_observation(path, &file)) {
        platform_private_file_close(&file);
        return 0;
    }
    platform_private_file_close(&file);
    if (platform_private_path_absent(path)) return 0;
    return 1;
}

static int hv_mode0600(struct platform_private_file *file)
{
#if !defined(_WIN32)
    int fd = (int)file->native;
    if (fd < 0) return 0;
    if (fchmod(fd, 0600) != 0) return 0;
#else
    (void)file;
#endif
    return 1;
}

static int hv_stage_open(struct platform_private_staging *st, const char *parent)
{
    static const char *const names[] = {
        ".z23hv0", ".z23hv1", ".z23hv2", ".z23hv3",
        ".z23hv4", ".z23hv5", ".z23hv6", ".z23hv7"
    };
    int i;
    for (i = 0; i < 8; i++) {
        platform_private_staging_init(st);
        if (platform_private_staging_create(st, parent, names[i])) return 1;
    }
    return 0;
}

static int hv_stage_store(struct platform_private_staging *st, const char *leaf,
                          const void *bytes, size_t n)
{
    int ok = 1;
    if (!platform_private_file_write_at(&st->file, bytes, n, 0)) ok = 0;
    if (ok && !platform_private_file_truncate(&st->file, n)) ok = 0;
    if (ok && !platform_private_file_flush(&st->file)) ok = 0;
    if (ok && !hv_mode0600(&st->file)) ok = 0;
    if (ok && !platform_private_staging_replace(st, leaf)) ok = 0;
    if (!ok && !platform_private_staging_retire(st)) ok = 0;
    platform_private_staging_close(st);
    return ok;
}

static const char *hv_last_sep(const char *path)
{
    const char *a = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    if (!a) return b;
    if (!b) return a;
    return a > b ? a : b;
}

static int hv_write_out(const char *out, const char *bytes, size_t n)
{
    char resolved[HV_PATH_MAX + 1];
    char parent[HV_PATH_MAX + 1];
    const char *leaf;
    struct platform_private_staging st;
    if (!bytes || n == 0) return 0;
    if (hv_out_blocked(out)) return 0;
    if (!platform_private_destination_resolve(out, resolved, sizeof resolved,
                                             parent, sizeof parent))
        return 0;
    leaf = hv_last_sep(resolved);
    if (!leaf || !leaf[1]) return 0;
    leaf++;
    if (hv_out_blocked(resolved)) return 0;
    if (!hv_stage_open(&st, parent)) return 0;
    return hv_stage_store(&st, leaf, bytes, n);
}

static int hv_copy_key(struct json_value *dst, const struct json_value *src,
                       const char *key)
{
    const struct json_value *v = json_get(src, key);
    if (!v) return 0;
    if (!json_push_kv(dst, key, v)) return 0;
    return 1;
}

static int hv_project_one(struct json_value *arr, const struct json_value *card)
{
    struct json_value obj;
    size_t i;
    int ok = 1;
    json_init(&obj);
    json_set_object(&obj);
    for (i = 0; i < sizeof k_keep / sizeof k_keep[0] && ok; i++) {
        if (!hv_copy_key(&obj, card, k_keep[i])) ok = 0;
    }
    if (ok && !json_push_kv_int(&obj, "lease_ttl_s", HV_LEASE_S)) ok = 0;
    if (ok && !json_push_back(arr, &obj)) ok = 0;
    json_free(&obj);
    return ok;
}

static int hv_project_cards(struct json_value *dst, const struct json_value *src)
{
    const struct json_value *cards = json_get(src, "cards");
    struct json_value arr;
    size_t i;
    int ok = 1;
    if (!cards || cards->type != JSON_ARR) return 0;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < cards->num_children && ok; i++) {
        if (!hv_project_one(&arr, &cards->children[i])) ok = 0;
    }
    if (ok && !json_push_kv_str(dst, "schema", "zcl.contrib_backlog.v1")) ok = 0;
    if (ok && !json_push_kv(dst, "cards", &arr)) ok = 0;
    json_free(&arr);
    return ok;
}

static int hv_project(const char *rich, char *text, size_t cap,
                      struct json_value *backlog)
{
    struct json_value src;
    size_t wrote;
    int ok;
    json_init(&src);
    json_set_object(backlog);
    if (!json_read(&src, rich, strlen(rich))) {
        json_free(&src);
        return 0;
    }
    ok = hv_project_cards(backlog, &src);
    json_free(&src);
    if (!ok) return 0;
    wrote = json_write(backlog, text, cap);
    if (wrote == 0 || wrote >= cap) return 0;
    return 1;
}

static int hv_build(struct zcl_command_reply *reply, const struct hv_in *in,
                    const char *const *ex, size_t exn, struct hv_doc *doc,
                    const char **why)
{
    struct zcl_harvest_options opts;
    struct zcl_harvest_card *cards;
    char *rich;
    size_t n;
    cards = zcl_reply_alloc(reply, sizeof *cards * HV_CARDS, "harvest_cards");
    rich = zcl_reply_alloc(reply, HV_JSON_MAX, "harvest_rich");
    doc->text = zcl_reply_alloc(reply, HV_JSON_MAX, "harvest_text");
    if (!cards || !rich || !doc->text) {
        *why = "no_memory";
        return 0;
    }
    memset(&opts, 0, sizeof opts);
    opts.repo_root = in->repo;
    opts.max_cards = (size_t)in->max_cards;
    opts.min_complexity_m = in->min_m;
    opts.max_complexity_m = in->max_m;
    opts.max_file_loc = in->max_loc;
    opts.exclude_fingerprints = ex;
    opts.exclude_count = exn;
    n = zcl_harvest_scan(&opts, cards, HV_CARDS);
    if (!zcl_harvest_format_backlog_json(cards, n, rich, HV_JSON_MAX)) {
        *why = "harvest_too_large";
        return 0;
    }
    json_init(&doc->backlog);
    if (!hv_project(rich, doc->text, HV_JSON_MAX, &doc->backlog)) {
        json_free(&doc->backlog);
        *why = "harvest_too_large";
        return 0;
    }
    doc->count = n;
    return 1;
}

static const char *hv_message(const char *token)
{
    size_t i;
    if (!token) return "The harvest command refused this request.";
    for (i = 0; i < sizeof k_msgs / sizeof k_msgs[0]; i++) {
        if (strcmp(k_msgs[i].token, token) == 0) return k_msgs[i].message;
    }
    return "The harvest command refused this request.";
}

static int hv_output_tok(const char *token)
{
    if (!token) return 0;
    if (strcmp(token, "no_memory") == 0) return 1;
    if (strcmp(token, "harvest_too_large") == 0) return 1;
    if (strcmp(token, "write_failed") == 0) return 1;
    return 0;
}

static void hv_fail(struct zcl_command_reply *reply, const char *token)
{
    const char *t = token;
    enum zcl_command_exit ex = ZCL_COMMAND_EXIT_INVALID;
    const char *code = "HARVEST_INPUT";
    if (!t) t = "bad_repo";
    if (hv_output_tok(t)) {
        ex = ZCL_COMMAND_EXIT_FAILED;
        code = "HARVEST_OUTPUT";
    }
    json_set_object(&reply->data);
    if (!json_push_kv_bool(&reply->data, "ok", false))
        json_set_object(&reply->data);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ex, code,
                           "harvest", false, false, hv_message(t), t);
}

static int hv_ok(struct zcl_command_reply *reply, const struct hv_in *in,
                 struct hv_doc *doc)
{
    const char *written = "";
    int ok = 1;
    if (in->out) written = in->out;
    json_set_object(&reply->data);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.contrib_harvest_cmd.v1"))
        ok = 0;
    if (ok && !json_push_kv_bool(&reply->data, "ok", true)) ok = 0;
    if (ok && !json_push_kv_str(&reply->data, "repo_root", in->repo)) ok = 0;
    if (ok && !json_push_kv_int(&reply->data, "cards_found", (int64_t)doc->count))
        ok = 0;
    if (ok && !json_push_kv_str(&reply->data, "written_path", written)) ok = 0;
    if (ok && !json_push_kv(&reply->data, "backlog", &doc->backlog)) ok = 0;
    json_free(&doc->backlog);
    if (!ok) return 0;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
    return 1;
}

static void hv_run(struct zcl_command_reply *reply, const struct json_value *input)
{
    struct hv_in in;
    struct hv_doc doc;
    const char *why = NULL;
    const char *fps[HV_EX_MAX];
    size_t exn = 0;
    if (!reply) return;
    memset(&doc, 0, sizeof doc);
    json_init(&doc.backlog);
    if (!hv_cmd_bind(&in, input, &why)) {
        hv_fail(reply, why);
        return;
    }
    if (!hv_cmd_excludes(reply, in.exclude, fps, &exn, &why)) {
        hv_fail(reply, why);
        return;
    }
    if (exn) {
        if (!hv_build(reply, &in, fps, exn, &doc, &why)) {
            json_free(&doc.backlog);
            hv_fail(reply, why);
            return;
        }
    } else if (!hv_build(reply, &in, NULL, 0, &doc, &why)) {
        json_free(&doc.backlog);
        hv_fail(reply, why);
        return;
    }
    if (in.out && !hv_write_out(in.out, doc.text, strlen(doc.text))) {
        json_free(&doc.backlog);
        hv_fail(reply, "write_failed");
        return;
    }
    if (!hv_ok(reply, &in, &doc)) hv_fail(reply, "harvest_too_large");
}

void zcl_native_handle_dev_fleet_contrib_harvest(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *input = NULL;
    if (request) input = request->input;
    hv_run(reply, input);
}
