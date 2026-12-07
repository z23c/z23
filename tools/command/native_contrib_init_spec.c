/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse contrib init inputs and build a worker policy document. */
#include "native_contrib_init_priv.h"
#include "native_command.h"
#include "native_contrib_probe.h"

#include "base/hex.h"
#include "json/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const k_area_names[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

struct ci_glob_row {
    enum zcl_contrib_area area;
    const char *glob;
};

static const struct ci_glob_row k_glob_rows[] = {
    { ZCL_CONTRIB_AREA_CRYPTO_TESTS, "tests/**" },
    { ZCL_CONTRIB_AREA_CODECS_PARSERS, "platform/**" },
    { ZCL_CONTRIB_AREA_CODECS_PARSERS, "tools/**" },
    { ZCL_CONTRIB_AREA_COMMONS_PACKAGES, "contexts/commons/**" },
    { ZCL_CONTRIB_AREA_CLI_UX, "tools/**" },
    { ZCL_CONTRIB_AREA_REST_API, "tools/**" },
    { ZCL_CONTRIB_AREA_DOCS_CLAIMS, "docs/**" },
    { ZCL_CONTRIB_AREA_WIN32_PORTABILITY, "platform/**" },
    { ZCL_CONTRIB_AREA_REVIEW_AUDIT, "tests/**" },
    { ZCL_CONTRIB_AREA_REVIEW_AUDIT, "docs/**" },
};

static const char *const k_denied[] = {
    "core/**", "engine/reducer/**", "contexts/wallet/**", "Makefile",
    "tools/lint/**"
};

static_assert(sizeof k_area_names / sizeof k_area_names[0] ==
                  ZCL_CONTRIB_AREA_COUNT,
              "area names");

const char *zcl_contrib_init_area_name(enum zcl_contrib_area area)
{
    if ((unsigned)area >= ZCL_CONTRIB_AREA_COUNT) return NULL;
    return k_area_names[area];
}

static bool ci_handle(const char *text)
{
    static const char ok[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    size_t i, n;
    if (!text) return false;
    n = strlen(text);
    if (n < 1 || n > 32) return false;
    for (i = 0; i < n; i++)
        if (!strchr(ok, text[i])) return false;
    return true;
}

static bool ci_pin(const char *text, char *dst)
{
    uint8_t raw[32];
    if (!text || !zcl_hex_decode_lower(text, raw, 32)) return false;
    memcpy(dst, text, 65);
    return true;
}

static int ci_area_id(const char *text, size_t n)
{
    size_t i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        if (strlen(k_area_names[i]) == n && memcmp(k_area_names[i], text, n) == 0)
            return (int)i;
    return -1;
}

static bool ci_area_dup(const struct zcl_contrib_worker_policy *policy, int id)
{
    size_t i;
    for (i = 0; i < policy->allowed_area_count; i++)
        if ((int)policy->allowed_areas[i] == id) return true;
    return false;
}

static bool ci_areas(const char *spec, struct zcl_contrib_worker_policy *policy)
{
    size_t n, i = 0;
    if (!spec || !spec[0]) spec = "crypto-tests,codecs-parsers,docs-claims";
    n = strlen(spec);
    while (i < n) {
        size_t j = i;
        int id;
        while (j < n && spec[j] != ',') j++;
        if (j == i) return false;
        id = ci_area_id(spec + i, j - i);
        if (id < 0 || ci_area_dup(policy, id)) return false;
        if (policy->allowed_area_count >= ZCL_CONTRIB_AREAS_MAX) return false;
        policy->allowed_areas[policy->allowed_area_count++] =
            (enum zcl_contrib_area)id;
        if (j >= n) break;
        i = j + 1;
    }
    return policy->allowed_area_count > 0;
}

static bool ci_add_glob(struct zcl_contrib_worker_policy *policy, const char *glob)
{
    size_t i, n;
    if (policy->allowed_glob_count >= ZCL_CONTRIB_GLOBS_MAX) return false;
    n = strlen(glob);
    if (n >= sizeof policy->allowed_path_globs[0]) return false;
    for (i = 0; i < policy->allowed_glob_count; i++)
        if (strcmp(policy->allowed_path_globs[i], glob) == 0) return true;
    memcpy(policy->allowed_path_globs[policy->allowed_glob_count], glob, n + 1);
    policy->allowed_glob_count++;
    return true;
}

static bool ci_globs(struct zcl_contrib_worker_policy *policy)
{
    size_t a, i;
    for (a = 0; a < policy->allowed_area_count; a++) {
        for (i = 0; i < sizeof k_glob_rows / sizeof k_glob_rows[0]; i++) {
            if (k_glob_rows[i].area != policy->allowed_areas[a]) continue;
            if (!ci_add_glob(policy, k_glob_rows[i].glob)) return false;
        }
    }
    return policy->allowed_glob_count > 0;
}

static bool ci_denied(struct zcl_contrib_worker_policy *policy)
{
    size_t i;
    for (i = 0; i < sizeof k_denied / sizeof k_denied[0]; i++) {
        size_t n = strlen(k_denied[i]);
        if (n >= sizeof policy->denied_path_globs[0]) return false;
        memcpy(policy->denied_path_globs[i], k_denied[i], n + 1);
    }
    policy->denied_glob_count = i;
    return true;
}

static const char *const k_drivers[] = {
    "sol", "codex", "grok", "opencode", "claude", "agy", "ollama", "custom"
};

/* A static literal. preferred_driver dies with the probe frame. */
static const char *ci_canon_driver(const char *text)
{
    size_t i;
    if (!text || !text[0]) return NULL;
    for (i = 0; i < sizeof k_drivers / sizeof k_drivers[0]; i++)
        if (strcmp(k_drivers[i], text) == 0) return k_drivers[i];
    return NULL;
}

static bool ci_is_auto(const char *text)
{
    return !text || strcmp(text, "auto") == 0;
}

static enum zcl_contrib_exec ci_probe_mode(
    const struct zcl_contrib_probe_result *probe)
{
    if (probe->recommended_mode == ZCL_COMPUTE_LOCAL_VERIFY)
        return ZCL_CONTRIB_EXEC_FULL_LOCAL;
    return ZCL_CONTRIB_EXEC_OFFLOAD;
}

static const char *ci_probe_driver(const struct zcl_contrib_probe_result *probe)
{
    const char *canon = ci_canon_driver(probe->preferred_driver);
    return canon ? canon : "codex";
}

static bool ci_mode(const char *text,
                    const struct zcl_contrib_probe_result *probe,
                    enum zcl_contrib_exec *out)
{
    if (ci_is_auto(text)) {
        if (!probe) return false;
        *out = ci_probe_mode(probe);
        return true;
    }
    if (strcmp(text, "patch-only-offload") == 0) {
        *out = ZCL_CONTRIB_EXEC_OFFLOAD;
        return true;
    }
    if (strcmp(text, "full-local") == 0) {
        *out = ZCL_CONTRIB_EXEC_FULL_LOCAL;
        return true;
    }
    return false;
}

static bool ci_driver(const char *text,
                      const struct zcl_contrib_probe_result *probe,
                      const char **out)
{
    if (ci_is_auto(text)) {
        if (!probe) return false;
        *out = ci_probe_driver(probe);
        return true;
    }
    *out = ci_canon_driver(text);
    return *out != NULL;
}

static bool ci_i64(const struct json_value *value, int64_t lo, int64_t hi,
                   int64_t fallback, int64_t *out)
{
    if (!value) {
        *out = fallback;
        return true;
    }
    if (value->type != JSON_INT) return false;
    if (value->val.i < lo || value->val.i > hi) return false;
    *out = value->val.i;
    return true;
}

static bool ci_flag(const struct json_value *value, bool *out)
{
    if (!value) {
        *out = false;
        return true;
    }
    if (value->type != JSON_BOOL) return false;
    *out = value->val.b;
    return true;
}

static bool ci_str(const struct json_value *value, const char **out)
{
    if (!value || value->type != JSON_STR || !value->val.s || !value->val.s[0])
        return false;
    *out = value->val.s;
    return true;
}

static const char *ci_home(void)
{
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0]) home = getenv("USERPROFILE");
#endif
    if (!home || !home[0]) return NULL;
    return home;
}

static bool ci_default_out(char *dst, size_t cap)
{
    const char *home = ci_home();
    int n;
    if (!home) return false;
    n = snprintf(dst, cap, "%s/.config/z23/contrib-worker.json", home);
    return n > 0 && (size_t)n < cap;
}

static const char *ci_identity(const struct json_value *input,
                               struct zcl_contrib_init_spec *spec)
{
    const char *handle = NULL;
    const char *pin = NULL;
    if (!ci_str(json_get(input, "handle"), &handle) || !ci_handle(handle))
        return "BAD_HANDLE";
    if (!zcl_contrib_init_copy(spec->handle, sizeof spec->handle, handle))
        return "BAD_HANDLE";
    if (!ci_str(json_get(input, "pinned_maintainer"), &pin) ||
        !ci_pin(pin, spec->pin))
        return "BAD_PIN";
    return NULL;
}

static const char *ci_choices(const struct json_value *input,
                              struct zcl_contrib_init_spec *spec)
{
    const char *mode = NULL;
    const char *driver = NULL;
    struct zcl_contrib_probe_result probe;
    const struct zcl_contrib_probe_result *probed = NULL;
    const struct json_value *areas = json_get(input, "areas");
    const struct json_value *mode_v = json_get(input, "mode");
    const struct json_value *driver_v = json_get(input, "driver");
    spec->areas = NULL;
    if (areas && !ci_str(areas, &spec->areas)) return "BAD_AREA";
    if (mode_v && !ci_str(mode_v, &mode)) return "BAD_MODE";
    if (driver_v && !ci_str(driver_v, &driver)) return "BAD_DRIVER";
    if (ci_is_auto(mode) || ci_is_auto(driver)) {
        zcl_contrib_probe_host(&probe);
        probed = &probe;
    }
    if (!ci_mode(mode, probed, &spec->mode)) return "BAD_MODE";
    if (!ci_driver(driver, probed, &spec->driver)) return "BAD_DRIVER";
    return NULL;
}

static const char *ci_limits(const struct json_value *input,
                             struct zcl_contrib_init_spec *spec)
{
    if (!ci_i64(json_get(input, "max_concurrency"), 1, 4, 1, &spec->concurrency))
        return "BAD_CONCURRENCY";
    if (!ci_i64(json_get(input, "daily_jobs_max"), 1, 100, 24, &spec->daily))
        return "BAD_DAILY";
    if (!ci_i64(json_get(input, "max_tokens"), 1000, 500000, 45000, &spec->tokens))
        return "BAD_TOKENS";
    if (!ci_flag(json_get(input, "force"), &spec->force)) return "BAD_OUT";
    if (!ci_flag(json_get(input, "from_node"), &spec->from_node)) return "BAD_OUT";
    return NULL;
}

static const char *ci_opt_path(const struct json_value *input, const char *key,
                               char *dst, bool *present)
{
    const char *text = NULL;
    const struct json_value *value = json_get(input, key);
    if (value && !ci_str(value, &text)) return "BAD_OUT";
    *present = text != NULL;
    if (text && !zcl_contrib_init_copy(dst, ZCL_CONTRIB_INIT_PATH_CAP, text))
        return "BAD_OUT";
    return NULL;
}

static const char *ci_paths(const struct json_value *input,
                            struct zcl_contrib_init_spec *spec)
{
    const char *out = NULL;
    const char *code;
    const struct json_value *out_v = json_get(input, "out");
    if (out_v && !ci_str(out_v, &out)) return "BAD_OUT";
    if (!out) {
        if (!ci_default_out(spec->out, sizeof spec->out)) return "BAD_OUT";
    } else if (!zcl_contrib_init_copy(spec->out, sizeof spec->out, out))
        return "BAD_OUT";
    code = ci_opt_path(input, "systemd_unit_out", spec->unit, &spec->has_unit);
    if (code) return code;
    code = ci_opt_path(input, "systemd_timer_out", spec->timer, &spec->has_timer);
    if (code) return code;
    code = ci_opt_path(input, "launchd_plist_out", spec->plist, &spec->has_plist);
    if (code) return code;
    return ci_opt_path(input, "windows_task_xml_out", spec->wintask,
                       &spec->has_wintask);
}

const char *zcl_contrib_init_take(const struct zcl_command_request *request,
                                  struct zcl_contrib_init_spec *spec)
{
    const struct json_value *input =
        request && request->input ? request->input : NULL;
    const char *code;
    memset(spec, 0, sizeof *spec);
    if (!input || input->type != JSON_OBJ) return "BAD_HANDLE";
    code = ci_identity(input, spec);
    if (code) return code;
    code = ci_choices(input, spec);
    if (code) return code;
    code = ci_limits(input, spec);
    if (code) return code;
    return ci_paths(input, spec);
}

const char *zcl_contrib_init_fill(const struct zcl_contrib_init_spec *spec,
                                  struct zcl_contrib_worker_policy *policy)
{
    memset(policy, 0, sizeof *policy);
    if (!ci_areas(spec->areas, policy)) return "BAD_AREA";
    if (!ci_globs(policy) || !ci_denied(policy)) return "BAD_AREA";
    policy->execution_mode = spec->mode;
    policy->max_concurrency = (int)spec->concurrency;
    policy->max_est_tokens_per_job = spec->tokens;
    policy->max_walltime_s = 1800;
    policy->daily_jobs_max = spec->daily;
    policy->include_coauthored_email = false;
    memcpy(policy->handle, spec->handle, sizeof policy->handle);
    memcpy(policy->pinned_maintainers[0], spec->pin, 65);
    policy->pinned_count = 1;
    /* A zero mask admits no difficulty. A fresh policy admits S, M and L. */
    policy->allowed_difficulties = ZCL_CONTRIB_DIFF_BITS_ALL;
    return NULL;
}

bool zcl_contrib_init_text(const struct zcl_contrib_worker_policy *policy,
                           char *buf, size_t cap, size_t *out_n)
{
    struct json_value doc, back;
    struct zcl_contrib_worker_policy check;
    char err[64];
    size_t n;
    bool ok;
    json_init(&doc);
    if (!zcl_contrib_worker_policy_to_json(policy, &doc)) {
        json_free(&doc);
        return false;
    }
    n = json_write(&doc, buf, cap > 0 ? cap - 1 : 0);
    json_free(&doc);
    if (n == 0 || n + 1 >= cap) return false;
    buf[n++] = '\n';
    buf[n] = '\0';
    json_init(&back);
    ok = json_read(&back, buf, n) &&
         zcl_contrib_worker_policy_parse(&back, &check, err, sizeof err);
    json_free(&back);
    if (!ok) return false;
    *out_n = n;
    return true;
}

bool zcl_contrib_init_unit_text(const char *config, bool from_node, char *dst,
                                size_t cap, size_t *n_out)
{
    const char *mid = from_node
                          ? " --from_node=true"
                          : " --board_file=%h/.local/state/z23/contrib/board.json";
    int n;
    if (!config || !dst || !n_out || cap == 0) return false;
    /* %%h is systemd's %h. ${Z23_CONTRIB_PUBKEY} is one argument. */
    n = snprintf(dst, cap,
                 "[Unit]\n"
                 "Description=Z23 contributor autopilot\n"
                 "[Service]\n"
                 "Type=simple\n"
                 "ExecStart=/usr/bin/env z23 contrib autopilot"
                 " --config=%s%s"
                 " --repo_root=%%h/z23"
                 " --claimant_pubkey=${Z23_CONTRIB_PUBKEY}\n"
                 "Nice=15\n"
                 "IOSchedulingClass=idle\n"
                 "MemoryMax=4G\n"
                 "Restart=always\n"
                 "RestartSec=15\n"
                 "NoNewPrivileges=yes\n"
                 "PrivateTmp=yes\n"
                 "# Put Z23_CONTRIB_PUBKEY=<64-hex> in this file, mode 0600.\n"
                 "EnvironmentFile=-%%h/.config/z23/contrib-env\n"
                 "[Install]\n"
                 "WantedBy=default.target\n",
                 config, mid);
    if (n <= 0 || (size_t)n >= cap) return false;
    *n_out = (size_t)n;
    return true;
}
