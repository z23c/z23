/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: validate dev.fleet.contrib.harvest inputs and load exclude fingerprints. */
#include "command/native_command.h"
#include "command/native_dev_contrib_harvest_cmd.h"
#include "command/native_dev_contrib_harvest_cmd_priv.h"

#include "platform/directory_compat.h"
#include "platform/private_file.h"

#include <string.h>

static int hv_ctrl(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (!p) return 1;
    while (*p) {
        if (*p < 0x20 || *p == 0x7f) return 1;
        p++;
    }
    return 0;
}

static int hv_bad_part(const char *s, size_t n)
{
    if (n == 0) return 1;
    if (n == 2 && s[0] == '.' && s[1] == '.') return 1;
    return 0;
}

static int hv_sep(char c)
{
    return c == '/' || c == '\\';
}

static int hv_dotdot(const char *s)
{
    const char *p = s;
    if (hv_sep(p[0])) p++;
    while (*p) {
        const char *e = p;
        while (*e && !hv_sep(*e)) e++;
        if (hv_bad_part(p, (size_t)(e - p))) return 1;
        if (!hv_sep(*e)) return 0;
        p = e + 1;
    }
    return 0;
}

static int hv_path_ok(const char *s)
{
    if (!s || !s[0] || strlen(s) > HV_PATH_MAX) return 0;
    if (hv_ctrl(s)) return 0;
    if (hv_dotdot(s)) return 0;
    return 1;
}

static const char *hv_bind_str(const struct json_value *v, int required,
                               const char **why, const char *bad)
{
    if (!v) {
        if (required) *why = bad;
        return NULL;
    }
    if (v->type != JSON_STR || !v->val.s || !hv_path_ok(v->val.s)) {
        *why = bad;
        return NULL;
    }
    return v->val.s;
}

static int hv_bind_int(const struct json_value *v, int lo, int hi, int def,
                       int *out, const char **why, const char *bad)
{
    if (!v) {
        *out = def;
        return 1;
    }
    if (v->type != JSON_INT || v->val.i < lo || v->val.i > hi) {
        *why = bad;
        return 0;
    }
    *out = (int)v->val.i;
    return 1;
}

static int hv_repo_ok(const char *path)
{
    return platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_OK;
}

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

static int hv_prefixed(const char *root, const char *path)
{
    size_t n = strlen(root);
    if (strncmp(path, root, n) != 0) return 0;
    if (n == 1 && hv_sep(root[0])) return 1;
    if (path[n] == '\0' || hv_sep(path[n])) return 1;
    return 0;
}

static int hv_out_inside(const char *repo, const char *out, const char **why)
{
    char canon[HV_PATH_MAX + 1];
    char resolved[HV_PATH_MAX + 1];
    char parent[HV_PATH_MAX + 1];
    if (!platform_directory_canonical_real(repo, canon, sizeof canon)) {
        *why = "bad_repo";
        return 0;
    }
    if (!platform_private_destination_resolve(out, resolved, sizeof resolved,
                                             parent, sizeof parent)) {
        *why = "bad_out";
        return 0;
    }
    if (hv_prefixed(canon, resolved)) {
        *why = "bad_out";
        return 0;
    }
    return 1;
}

static int hv_ranges(struct hv_in *in, const char **why)
{
    if (in->min_m > in->max_m) {
        *why = "bad_complexity";
        return 0;
    }
    if (!hv_repo_ok(in->repo)) {
        *why = "bad_repo";
        return 0;
    }
    if (!in->out) return 1;
    if (hv_out_blocked(in->out)) {
        *why = "bad_out";
        return 0;
    }
    return hv_out_inside(in->repo, in->out, why);
}

int hv_cmd_bind(struct hv_in *in, const struct json_value *input,
                const char **why)
{
    memset(in, 0, sizeof *in);
    in->repo = hv_bind_str(json_get(input, "repo_root"), 1, why, "bad_repo");
    if (*why || !in->repo) return 0;
    in->out = hv_bind_str(json_get(input, "out"), 0, why, "bad_out");
    if (*why) return 0;
    in->exclude = hv_bind_str(json_get(input, "exclude_file"), 0, why,
                              "bad_exclude");
    if (*why) return 0;
    if (!hv_bind_int(json_get(input, "max_cards"), 1, 64, 16, &in->max_cards,
                     why, "bad_max_cards"))
        return 0;
    if (!hv_bind_int(json_get(input, "min_complexity_m"), 2, 100, 13,
                     &in->min_m, why, "bad_min_m"))
        return 0;
    if (!hv_bind_int(json_get(input, "max_complexity_m"), 2, 100, 28,
                     &in->max_m, why, "bad_max_m"))
        return 0;
    if (!hv_bind_int(json_get(input, "max_file_loc"), 50, 5000, 700,
                     &in->max_loc, why, "bad_max_loc"))
        return 0;
    return hv_ranges(in, why);
}

/* Fail-closed repo validation shared with the feeder command: the exact
 * path-safety checks dev.fleet.contrib.harvest applies to repo_root. */
int zcl_dev_contrib_harvest_repo_path_ok(const char *repo)
{
    if (!hv_path_ok(repo)) return 0;
    return hv_repo_ok(repo);
}

static char *hv_read(struct zcl_command_reply *reply, const char *path,
                     size_t *len, const char **why)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    if (!path || !path[0] || strlen(path) > HV_PATH_MAX) {
        *why = "bad_exclude";
        return NULL;
    }
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file) ||
        !platform_private_file_size(&file, &size)) {
        platform_private_file_close(&file);
        *why = "exclude_unreadable";
        return NULL;
    }
    if (size > HV_EX_BYTES) {
        platform_private_file_close(&file);
        *why = "exclude_too_large";
        return NULL;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 2, "harvest_exclude");
    if (!buf) {
        platform_private_file_close(&file);
        *why = "no_memory";
        return NULL;
    }
    if (size > 0 &&
        !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        *why = "exclude_unreadable";
        return NULL;
    }
    platform_private_file_close(&file);
    if (size > 0 && memchr(buf, '\0', (size_t)size) != NULL) {
        *why = "embedded_nul";
        return NULL;
    }
    buf[size] = '\0';
    *len = (size_t)size;
    return buf;
}

static int hv_hex64(const char *s)
{
    size_t i;
    if (strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++) {
        char c = s[i];
        int dig = c >= '0' && c <= '9';
        int lo = c >= 'a' && c <= 'f';
        if (!dig && !lo) return 0;
    }
    return 1;
}

static int hv_one_fp(char *s, const char **fps, size_t *n, const char **why)
{
    size_t len = strlen(s);
    if (len && s[len - 1] == '\r') {
        s[len - 1] = '\0';
        len--;
    }
    if (len == 0) return 1;
    if (!hv_hex64(s)) {
        *why = "bad_exclude";
        return 0;
    }
    if (*n >= HV_EX_MAX) {
        *why = "bad_exclude";
        return 0;
    }
    fps[*n] = s;
    *n += 1;
    return 1;
}

static int hv_lines(char *buf, const char **fps, size_t *n, const char **why)
{
    char *p = buf;
    *n = 0;
    if (!p) {
        *why = "bad_exclude";
        return 0;
    }
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (!hv_one_fp(p, fps, n, why)) return 0;
        if (!nl) return 1;
        p = nl + 1;
    }
    return 1;
}

int hv_cmd_excludes(struct zcl_command_reply *reply, const char *path,
                    const char **fps, size_t *n, const char **why)
{
    char *buf;
    size_t len = 0;
    *n = 0;
    if (!path || !path[0]) return 1;
    buf = hv_read(reply, path, &len, why);
    if (!buf) return 0;
    return hv_lines(buf, fps, n, why);
}
