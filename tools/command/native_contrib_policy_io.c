/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read and atomically replace the private volunteer policy file.
 *          Canonical node datadirs are never opened. */
#include "native_contrib_policy_io.h"
#include "native_contrib_cli_priv.h"

#include "json/json.h"
#include "platform/private_file.h"

enum { POL_PATH = 4096, POL_DOC = 2048 };

int zcl_contrib_policy_resolve_dir(const char *state_dir, char *dst, size_t cap,
                                   char *tok, size_t tcap)
{
    dst[0] = '\0';
    if (state_dir) {
        if (!ccl_store_path(dst, cap, state_dir)) {
            zcl_contrib_policy_tok(tok, tcap, "path");
            return 1;
        }
        return 0;
    }
    if (!ccl_state_dir(NULL, dst, cap)) dst[0] = '\0';
    return 0;
}

int zcl_contrib_policy_dir_gate(const char *dir, int allow_absent,
                                char *tok, size_t cap)
{
    int kind;
    if (!dir || !dir[0]) {
        if (allow_absent) return 0;
        zcl_contrib_policy_tok(tok, cap, "missing_dir");
        return 1;
    }
    kind = ccl_kind(dir);
    if (kind == CCL_KIND_ABSENT) {
        if (allow_absent) return 0;
        zcl_contrib_policy_tok(tok, cap, "missing_dir");
        return 1;
    }
    if (kind != CCL_KIND_DIR) {
        zcl_contrib_policy_tok(tok, cap, "symlink");
        return 1;
    }
    return 0;
}

int zcl_contrib_policy_read(const char *path, char *buf, size_t cap, size_t *n)
{
    struct platform_private_file file;
    uint64_t sz = 0;
    platform_private_file_init(&file);
    *n = 0;
    if (!platform_private_file_open_observation(path, &file)) return 0;
    if (!platform_private_file_size(&file, &sz) || sz == 0 || sz + 1 > cap ||
        !platform_private_file_read_at(&file, buf, (size_t)sz, 0)) {
        platform_private_file_close(&file);
        return 0;
    }
    platform_private_file_close(&file);
    buf[sz] = '\0';
    *n = (size_t)sz;
    return 1;
}

static int pol_replace(const char *dir, const char *bytes, size_t n, char *tok,
                       size_t cap)
{
    struct platform_private_staging staging;
    char dest[POL_PATH];
    int kind;
    if (!ccl_join(dest, sizeof dest, dir, "policy.json")) {
        zcl_contrib_policy_tok(tok, cap, "path");
        return 1;
    }
    kind = ccl_kind(dest);
    if (kind == CCL_KIND_BAD) {
        zcl_contrib_policy_tok(tok, cap, "symlink");
        return 1;
    }
    if (kind == CCL_KIND_DIR) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    platform_private_staging_init(&staging);
    if (!platform_private_staging_create(&staging, dir, ".policy.json.part")) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    if (!platform_private_file_write_at(&staging.file, bytes, n, 0) ||
        !platform_private_file_flush(&staging.file) ||
        !platform_private_staging_replace(&staging, "policy.json")) {
        (void)platform_private_staging_retire(&staging);
        platform_private_staging_close(&staging);
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    platform_private_staging_close(&staging);
    return 0;
}

int zcl_contrib_policy_load(const char *dir, struct zcl_contrib_policy_doc *doc,
                            int *absent, char *tok, size_t cap)
{
    char path[POL_PATH], buf[POL_DOC];
    size_t n = 0;
    int kind;
    *absent = 0;
    if (!dir || !dir[0] || !ccl_join(path, sizeof path, dir, "policy.json")) {
        *absent = 1;
        return 0;
    }
    kind = ccl_kind(path);
    if (kind == CCL_KIND_ABSENT) {
        *absent = 1;
        return 0;
    }
    if (kind != CCL_KIND_FILE) {
        zcl_contrib_policy_tok(tok, cap, "symlink");
        return 1;
    }
    if (!zcl_contrib_policy_read(path, buf, sizeof buf, &n) ||
        !zcl_contrib_policy_parse_doc(buf, n, doc, tok, cap) ||
        !zcl_contrib_policy_doc_check(doc, tok, cap)) {
        if (!tok[0]) zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return 0;
}

int zcl_contrib_policy_store(const char *dir,
                             const struct zcl_contrib_policy_doc *doc,
                             char *tok, size_t cap)
{
    char buf[POL_DOC];
    size_t n = 0;
    int kind = ccl_kind(dir);
    if (kind == CCL_KIND_ABSENT) {
        zcl_contrib_policy_tok(tok, cap, "missing_dir");
        return 1;
    }
    if (kind != CCL_KIND_DIR) {
        zcl_contrib_policy_tok(tok, cap, "symlink");
        return 1;
    }
    if (!zcl_contrib_policy_format_doc(doc, buf, sizeof buf, &n)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return pol_replace(dir, buf, n, tok, cap);
}

static int pol_emit_flags(struct json_value *d, const char *action,
                          const char *source, int dry, int wrote,
                          const struct zcl_contrib_policy_doc *doc)
{
    if (!json_push_kv_str(d, "schema", "zcl.fleet_contrib_policy.v1")) return 1;
    if (!json_push_kv_str(d, "action", action)) return 1;
    if (!json_push_kv_str(d, "source", source)) return 1;
    if (!json_push_kv_bool(d, "dry_run", dry != 0)) return 1;
    if (!json_push_kv_bool(d, "wrote", wrote != 0)) return 1;
    if (!json_push_kv_bool(d, "paused", doc->paused != 0)) return 1;
    return 0;
}

static int pol_emit_plan(struct json_value *d, const struct zcl_contrib_policy_doc *doc,
                         const char *summary)
{
    if (!json_push_kv_str(d, "preset", doc->preset)) return 1;
    if (!json_push_kv_str(d, "mission", doc->mission)) return 1;
    if (!json_push_kv_str(d, "deny", doc->deny)) return 1;
    if (!json_push_kv_str(d, "role_tier", doc->role_tier)) return 1;
    if (!json_push_kv_int(d, "role_mask", (int64_t)doc->role_mask)) return 1;
    if (!json_push_kv_int(d, "daily_token_budget", (int64_t)doc->daily_token_budget))
        return 1;
    if (!json_push_kv_int(d, "difficulty_mask", (int64_t)doc->difficulty_mask))
        return 1;
    if (!json_push_kv_str(d, "summary", summary)) return 1;
    if (!json_push_kv_str(d, "text", summary)) return 1;
    return 0;
}

static int pol_emit_areas(struct json_value *data, const uint16_t *w)
{
    struct json_value arr;
    size_t i;
    uint32_t sum = 0;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        struct json_value row;
        const char *name = zcl_contrib_policy_area_name((enum zcl_contrib_area)i);
        json_init(&row);
        json_set_object(&row);
        if (!name || !json_push_kv_str(&row, "area", name) ||
            !json_push_kv_int(&row, "weight_bps", w[i]) ||
            !json_push_back(&arr, &row)) {
            json_free(&row);
            json_free(&arr);
            return 1;
        }
        json_free(&row);
        sum += w[i];
    }
    if (!json_push_kv(data, "areas", &arr)) {
        json_free(&arr);
        return 1;
    }
    json_free(&arr);
    return json_push_kv_int(data, "weight_sum", (int64_t)sum) ? 0 : 1;
}

int zcl_contrib_policy_emit(struct zcl_command_reply *reply, const char *action,
                            const char *source, int dry, int wrote,
                            const struct zcl_contrib_policy_doc *doc,
                            const char *summary)
{
    struct json_value *d = &reply->data;
    if (pol_emit_flags(d, action, source, dry, wrote, doc)) return 1;
    if (pol_emit_plan(d, doc, summary)) return 1;
    return pol_emit_areas(d, doc->weights);
}

int zcl_contrib_policy_emit_cards(struct json_value *data,
                                  const struct zcl_contrib_policy_pick *picks,
                                  size_t n)
{
    struct json_value arr;
    size_t i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < n; i++) {
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        if (!json_push_kv_str(&row, "card_id", picks[i].card_id) ||
            !json_push_kv_str(&row, "area", picks[i].area) ||
            !json_push_kv_str(&row, "difficulty", picks[i].difficulty) ||
            !json_push_kv_int(&row, "roi_score", (int64_t)picks[i].roi_score) ||
            !json_push_kv_str(&row, "reason", picks[i].reason) ||
            !json_push_back(&arr, &row)) {
            json_free(&row);
            json_free(&arr);
            return 1;
        }
        json_free(&row);
    }
    if (!json_push_kv(data, "cards", &arr)) {
        json_free(&arr);
        return 1;
    }
    json_free(&arr);
    return json_push_kv_int(data, "card_count", (int64_t)n) ? 0 : 1;
}
