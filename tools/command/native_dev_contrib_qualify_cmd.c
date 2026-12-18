/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.fleet.contrib.qualify inspects one unified diff file for
 * volunteer scope and anti-gaming compliance without mutating state. */
#include "command/native_dev_contrib_qualify_cmd.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_qualify.h"

#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"

#include <stdint.h>
#include <string.h>

enum {
    QC_FILE_MAX = 1024 * 1024,
    QC_MAX_ADDED_CAP = 20000
};

static void qc_fail(struct zcl_command_reply *reply, const char *code,
                    const char *msg)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, false, msg, NULL);
}

static int qc_comp_safe(const char *s, size_t n)
{
    if (n == 2 && s[0] == '.' && s[1] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c >= 0x7f) return 0;
    }
    return 1;
}

static int qc_path_safe(const char *s, int allow_abs)
{
    size_t i = 0;
    size_t n;
    if (!s || s[0] == '\0') return 0;
    n = strlen(s);
    if (n >= ZCL_CONTRIB_QUAL_CMD_PATH_MAX) return 0;
    if (!allow_abs && (s[0] == '/' || s[0] == '\\')) return 0;
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '/' && s[i] != '\\') i++;
        if (!qc_comp_safe(s + start, i - start)) return 0;
        if (i < n) i++;
    }
    return 1;
}

static int qc_unknown_key(const struct json_value *in)
{
    if (!in || in->type != JSON_OBJ) return 1;
    for (size_t i = 0; i < in->num_children; i++) {
        const char *k = in->keys ? in->keys[i] : NULL;
        if (!k) return 1;
        if (strcmp(k, "diff_file") != 0 &&
            strcmp(k, "owned_paths") != 0 &&
            strcmp(k, "max_added_lines") != 0)
            return 1;
    }
    return 0;
}

static int qc_parse_owned_csv(const char *csv,
                              struct zcl_dev_contrib_qual_req *out)
{
    size_t len;
    char *p;
    if (!csv || csv[0] == '\0') return 0;
    len = strlen(csv);
    if (len >= sizeof out->owned_buf) return 0;
    memcpy(out->owned_buf, csv, len + 1);
    p = out->owned_buf;
    out->owned_count = 0;
    for (;;) {
        char *comma = strchr(p, ',');
        char *end = comma ? comma : p + strlen(p);
        while (p < end && *p == ' ') p++;
        while (end > p && end[-1] == ' ') end--;
        *end = '\0';
        if (p == end || !qc_path_safe(p, 0) ||
            out->owned_count >= ZCL_CONTRIB_QUAL_CMD_OWNED_MAX)
            return 0;
        out->owned_paths[out->owned_count++] = p;
        if (!comma) break;
        p = comma + 1;
    }
    return out->owned_count > 0 ? 1 : 0;
}

static int qc_bind_input(const struct json_value *in,
                         struct zcl_dev_contrib_qual_req *out)
{
    const struct json_value *v_diff;
    const struct json_value *v_owned;
    const struct json_value *v_cap;
    const char *diff_s;
    const char *owned_s;
    if (qc_unknown_key(in)) return 0;
    v_diff = json_get(in, "diff_file");
    v_owned = json_get(in, "owned_paths");
    v_cap = json_get(in, "max_added_lines");
    if (!v_diff || v_diff->type != JSON_STR) return 0;
    if (!v_owned || v_owned->type != JSON_STR) return 0;
    diff_s = json_get_str(v_diff);
    owned_s = json_get_str(v_owned);
    if (!qc_path_safe(diff_s, 1)) return 0;
    memcpy(out->diff_file, diff_s, strlen(diff_s) + 1);
    if (!qc_parse_owned_csv(owned_s, out)) return 0;
    out->max_added_lines = 0;
    if (v_cap) {
        int64_t cap_val = 0;
        if (v_cap->type != JSON_INT) return 0;
        cap_val = v_cap->val.i;
        if (cap_val < 1 || cap_val > QC_MAX_ADDED_CAP) return 0;
        out->max_added_lines = (size_t)cap_val;
    }
    return 1;
}

static int qc_read_diff(struct zcl_command_reply *reply, const char *path,
                        char **out_buf, size_t *out_len)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    *out_buf = NULL;
    *out_len = 0;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) {
        platform_private_file_close(&file);
        return 0;
    }
    if (!platform_private_file_size(&file, &size) ||
        size > (uint64_t)QC_FILE_MAX) {
        platform_private_file_close(&file);
        return 0;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 1, "contrib_qualify_diff");
    if (!buf) {
        platform_private_file_close(&file);
        return 0;
    }
    if (size > 0 &&
        !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        return 0;
    }
    platform_private_file_close(&file);
    buf[size] = '\0';
    *out_buf = buf;
    *out_len = (size_t)size;
    return 1;
}

static int qc_build_reply(struct zcl_command_reply *reply,
                          const struct zcl_dev_contrib_qual_req *req,
                          const struct zcl_dev_contrib_qual_report *report,
                          const char *diff_buf, size_t diff_len)
{
    uint8_t digest[32];
    char sha_hex[65];
    sha3_256((const uint8_t *)diff_buf, diff_len, digest);
    HexStr(digest, sizeof digest, false, sha_hex, sizeof sha_hex);
    if (!zcl_dev_contrib_qual_report_to_json(report, &reply->data))
        return 0;
    if (!json_push_kv_str(&reply->data, "diff_sha3_256", sha_hex))
        return 0;
    if (!json_push_kv_int(&reply->data, "diff_bytes", (int64_t)diff_len))
        return 0;
    if (!json_push_kv_int(&reply->data, "owned_paths_count",
                          (int64_t)req->owned_count))
        return 0;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    return 1;
}

void zcl_native_handle_dev_fleet_contrib_qualify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_dev_contrib_qual_req req;
    struct zcl_dev_contrib_qual_report report;
    char *diff_buf = NULL;
    size_t diff_len = 0;

    if (!reply) return;
    if (!request) {
        qc_fail(reply, "INVALID_INPUT", "The qualification request is missing.");
        return;
    }
    memset(&req, 0, sizeof req);
    if (!qc_bind_input(request->input, &req)) {
        qc_fail(reply, "INVALID_INPUT",
                "Invalid diff_file, owned_paths, or max_added_lines input.");
        return;
    }
    if (!qc_read_diff(reply, req.diff_file, &diff_buf, &diff_len)) {
        qc_fail(reply, "DIFF_UNREADABLE",
                "The diff file could not be opened as a bounded regular file.");
        return;
    }
    zcl_dev_contrib_inspect_diff(diff_buf, diff_len, req.owned_paths,
                                 req.owned_count, req.max_added_lines, &report);
    if (!qc_build_reply(reply, &req, &report, diff_buf, diff_len))
        qc_fail(reply, "INTERNAL_ERROR",
                "Failed to serialize the qualification report.");
}
