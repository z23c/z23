/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.init writes a worker policy and optional units. */
#include "native_contrib_init.h"
#include "native_contrib_init_priv.h"
#include "native_command.h"

#include "json/json.h"

#include <stdio.h>
#include <string.h>

static bool ci_abs(const char *path)
{
    if (path[0] == '/') return true;
#ifdef _WIN32
    if (((path[0] >= 'A' && path[0] <= 'Z') ||
         (path[0] >= 'a' && path[0] <= 'z')) &&
        path[1] == ':' && (path[2] == '/' || path[2] == '\\'))
        return true;
#endif
    return false;
}

static bool ci_xml_delim(unsigned char c)
{
    return c == '<' || c == '>' || c == '&';
}

static bool ci_unit_token(const char *path)
{
    size_t i, n = strlen(path);
    if (!ci_abs(path)) return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)path[i];
        /* One shell token, and one XML text node when embedded in a plist. */
        if (c <= 0x20 || c == '"' || c == '\'' || c == '`' || c == '$' ||
            c == ';' || c == '|' || c == '\\' || ci_xml_delim(c))
            return false;
    }
    return true;
}

static const char *ci_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *back = strrchr(path, '\\');
    const char *sep = slash;
    if (!sep || (back && back > slash)) sep = back;
    return sep ? sep + 1 : path;
}

/* The timer's Unit= name: the written unit's basename when it ends in
 * .service, otherwise the standard autopilot name. */
static const char *ci_service_of(const char *unit, char *dst, size_t cap)
{
    const char *leaf;
    size_t n;
    if (!unit) return "z23-contrib-autopilot.service";
    leaf = ci_basename(unit);
    n = strlen(leaf);
    if (n <= 8 || strcmp(leaf + n - 8, ".service") != 0)
        return "z23-contrib-autopilot.service";
    if (!zcl_contrib_init_copy(dst, cap, leaf)) return NULL;
    return dst;
}

static bool ci_timer_text(const char *service, char *dst, size_t cap,
                          size_t *n_out)
{
    int n = snprintf(dst, cap,
                     "[Unit]\n"
                     "Description=Z23 Volunteer Compute Autopilot Timer\n"
                     "\n"
                     "[Timer]\n"
                     "OnBootSec=2m\n"
                     "OnUnitActiveSec=5m\n"
                     "RandomizedDelaySec=60s\n"
                     "Persistent=true\n"
                     "Unit=%s\n"
                     "\n"
                     "[Install]\n"
                     "WantedBy=timers.target\n",
                     service);
    if (n <= 0 || (size_t)n >= cap) return false;
    *n_out = (size_t)n;
    return true;
}

static const char *ci_resolve(const char *path, char *resolved, size_t cap)
{
    if (!zcl_contrib_init_resolve(path, resolved, cap)) return "BAD_OUT";
    return NULL;
}

static const char *ci_code_for_slot(int slot)
{
    if (slot > 0) return NULL;
    if (slot == 0) return "EXISTS";
    return "WRITE_FAILED";
}

static const char *ci_place(char *path, size_t cap, const void *raw, size_t n,
                            bool force)
{
    char resolved[ZCL_CONTRIB_INIT_PATH_CAP];
    bool occupied = false;
    if (!zcl_contrib_init_write(path, raw, n, force, &occupied, resolved,
                                sizeof resolved))
        return occupied ? "EXISTS" : "WRITE_FAILED";
    if (!zcl_contrib_init_copy(path, cap, resolved)) return "WRITE_FAILED";
    return NULL;
}

/* Resolve one optional output path, apply the same fail-closed token checks
 * as the policy output, keep it distinct from the policy and the other
 * outputs, and reserve its slot. A refusal here writes nothing. */
static const char *ci_stage_extra(const struct zcl_contrib_init_spec *spec,
                                  const char *src, const char *cfg,
                                  const char *const *peers, size_t peers_n,
                                  char *dst)
{
    size_t i;
    const char *code = ci_resolve(src, dst, ZCL_CONTRIB_INIT_PATH_CAP);
    if (code) return code;
    if (!ci_unit_token(cfg) || !ci_unit_token(dst)) return "BAD_OUT";
    if (strcmp(cfg, dst) == 0) return "BAD_OUT";
    for (i = 0; i < peers_n; i++)
        if (strcmp(peers[i], dst) == 0) return "BAD_OUT";
    return ci_code_for_slot(zcl_contrib_init_slot(dst, spec->force));
}

static const char *ci_stage_paths(const struct zcl_contrib_init_spec *spec,
                                  char *cfg, char *unit, char *timer,
                                  char *plist, char *wintask, char *policy)
{
    const char *code = ci_resolve(spec->out, cfg, ZCL_CONTRIB_INIT_PATH_CAP);
    const char *peers[3] = {NULL, NULL, NULL};
    size_t peers_n = 0;
    if (code) return code;
    if (spec->has_unit) {
        code = ci_stage_extra(spec, spec->unit, cfg, peers, peers_n, unit);
        if (code) return code;
        peers[peers_n++] = unit;
    }
    if (spec->has_timer) {
        code = ci_stage_extra(spec, spec->timer, cfg, peers, peers_n, timer);
        if (code) return code;
        peers[peers_n++] = timer;
    }
    if (spec->has_plist) {
        code = ci_stage_extra(spec, spec->plist, cfg, peers, peers_n, plist);
        if (code) return code;
        peers[peers_n++] = plist;
    }
    if (spec->has_wintask) {
        code = ci_stage_extra(spec, spec->wintask, cfg, peers, peers_n,
                              wintask);
        if (code) return code;
    }
    if (spec->has_plan)
        code = ci_stage_extra(spec, spec->policy_out, cfg, peers, peers_n, policy);
    if (code) return code;
    return ci_code_for_slot(zcl_contrib_init_slot(cfg, spec->force));
}

static const char *ci_write_plan(struct zcl_contrib_init_spec *spec, char *path)
{
    char body[2048];
    size_t pn = 0;
    const char *code;
    if (!spec->has_plan) return NULL;
    if (!zcl_contrib_init_policy_text(spec, body, sizeof body, &pn))
        return "WRITE_FAILED";
    code = ci_place(path, ZCL_CONTRIB_INIT_PATH_CAP, body, pn, spec->force);
    if (!code && !zcl_contrib_init_copy(spec->policy_out, sizeof spec->policy_out, path))
        code = "WRITE_FAILED";
    return code;
}

static const char *ci_write_unit(const struct zcl_contrib_init_spec *spec,
                                 const char *cfg, char *unit, char *unit_out,
                                 size_t unit_cap)
{
    char text[8192];
    size_t n = 0;
    const char *code;
    if (!ci_unit_token(cfg) ||
        !zcl_contrib_init_unit_text(cfg, spec->from_node, text, sizeof text, &n))
        return "BAD_OUT";
    code = ci_place(unit, ZCL_CONTRIB_INIT_PATH_CAP, text, n, spec->force);
    if (code) return code;
    if (!zcl_contrib_init_copy(unit_out, unit_cap, unit)) return "WRITE_FAILED";
    return NULL;
}

static const char *ci_write_timer(const struct zcl_contrib_init_spec *spec,
                                  const char *unit, char *timer,
                                  char *timer_out, size_t timer_cap)
{
    char text[ZCL_CONTRIB_INIT_PATH_CAP + 256];
    char service[ZCL_CONTRIB_INIT_PATH_CAP];
    size_t n = 0;
    const char *code, *service_name;
    service_name = ci_service_of(unit, service, sizeof service);
    if (!service_name) return "BAD_OUT";
    if (!ci_timer_text(service_name, text, sizeof text, &n)) return "BAD_OUT";
    code = ci_place(timer, ZCL_CONTRIB_INIT_PATH_CAP, text, n, spec->force);
    if (code) return code;
    if (!zcl_contrib_init_copy(timer_out, timer_cap, timer))
        return "WRITE_FAILED";
    return NULL;
}

/* One formatted XML extra (LaunchAgent plist, Windows task XML) through the
 * same fail-closed staging. */
typedef bool (*ci_text_fn)(const char *cfg, bool from_node, char *dst,
                           size_t cap, size_t *n_out);

static const char *ci_write_xml(const struct zcl_contrib_init_spec *spec,
                                const char *cfg, char *path, ci_text_fn text,
                                char *out, size_t cap)
{
    char buf[ZCL_CONTRIB_INIT_PATH_CAP + 2048];
    size_t n = 0;
    const char *code;
    if (!ci_unit_token(cfg) ||
        !text(cfg, spec->from_node, buf, sizeof buf, &n))
        return "BAD_OUT";
    code = ci_place(path, ZCL_CONTRIB_INIT_PATH_CAP, buf, n, spec->force);
    if (code) return code;
    if (!zcl_contrib_init_copy(out, cap, path)) return "WRITE_FAILED";
    return NULL;
}

static const char *ci_commit_extras(const struct zcl_contrib_init_spec *spec,
                                    const char *cfg, char *unit, char *timer,
                                    char *plist, char *wintask,
                                    char *unit_out, size_t unit_cap,
                                    char *timer_out, size_t timer_cap,
                                    char *plist_out, size_t plist_cap,
                                    char *wintask_out, size_t wintask_cap)
{
    const char *code = NULL;
    if (spec->has_unit) {
        code = ci_write_unit(spec, cfg, unit, unit_out, unit_cap);
        if (code) return code;
    }
    if (spec->has_timer) {
        code = ci_write_timer(spec, spec->has_unit ? unit : NULL, timer,
                              timer_out, timer_cap);
        if (code) return code;
    }
    if (spec->has_plist) {
        code = ci_write_xml(spec, cfg, plist, zcl_contrib_init_plist_text,
                            plist_out, plist_cap);
        if (code) return code;
    }
    if (spec->has_wintask) {
        code = ci_write_xml(spec, cfg, wintask, zcl_contrib_init_wintask_text,
                            wintask_out, wintask_cap);
        if (code) return code;
    }
    return NULL;
}

static const char *ci_commit(struct zcl_contrib_init_spec *spec,
                             const char *policy, size_t n, char *unit_out,
                             size_t unit_cap, char *timer_out,
                             size_t timer_cap, char *plist_out,
                             size_t plist_cap, char *wintask_out,
                             size_t wintask_cap)
{
    char cfg[ZCL_CONTRIB_INIT_PATH_CAP], unit[ZCL_CONTRIB_INIT_PATH_CAP];
    char timer[ZCL_CONTRIB_INIT_PATH_CAP], plist[ZCL_CONTRIB_INIT_PATH_CAP];
    char wintask[ZCL_CONTRIB_INIT_PATH_CAP], plan_path[ZCL_CONTRIB_INIT_PATH_CAP];
    const char *code = ci_stage_paths(spec, cfg, unit, timer, plist, wintask,
                                      plan_path);
    if (code) return code;
    code = ci_place(cfg, sizeof cfg, policy, n, spec->force);
    if (code) return code;
    if (!zcl_contrib_init_copy(spec->out, sizeof spec->out, cfg))
        return "WRITE_FAILED";
    unit_out[0] = '\0';
    timer_out[0] = '\0';
    plist_out[0] = '\0';
    wintask_out[0] = '\0';
    code = ci_commit_extras(spec, cfg, unit, timer, plist, wintask,
                            unit_out, unit_cap, timer_out, timer_cap,
                            plist_out, plist_cap, wintask_out, wintask_cap);
    if (code) return code;
    return ci_write_plan(spec, plan_path);
}

static const char *ci_mode_name(enum zcl_contrib_exec mode)
{
    if (mode == ZCL_CONTRIB_EXEC_OFFLOAD) return "patch-only-offload";
    if (mode == ZCL_CONTRIB_EXEC_FULL_LOCAL) return "full-local";
    return NULL;
}

static bool ci_push_str(struct json_value *arr, const char *text)
{
    struct json_value value;
    bool ok;
    json_init(&value);
    json_set_str(&value, text);
    ok = json_push_back(arr, &value);
    json_free(&value);
    return ok;
}

static bool ci_push_areas(struct json_value *data,
                          const struct zcl_contrib_worker_policy *policy)
{
    struct json_value arr;
    size_t i;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < policy->allowed_area_count; i++) {
        const char *name = zcl_contrib_init_area_name(policy->allowed_areas[i]);
        if (!name || !ci_push_str(&arr, name)) ok = false;
    }
    if (ok) ok = json_push_kv(data, "areas", &arr);
    json_free(&arr);
    return ok;
}

static bool ci_push_fmt(struct json_value *arr, const char *fmt, const char *arg)
{
    char line[ZCL_CONTRIB_INIT_PATH_CAP + 160];
    int n = snprintf(line, sizeof line, fmt, arg);
    if (n <= 0 || (size_t)n >= sizeof line) return false;
    return ci_push_str(arr, line);
}

static const char *ci_run_fmt(bool from_node)
{
    if (from_node)
        return "z23 contrib autopilot --config=%s"
               " --from_node=true --repo_root=."
               " --claimant_pubkey=<64-hex> --dry_run=true";
    return "z23 contrib autopilot --config=%s"
           " --board_file=<board.json> --repo_root=."
           " --claimant_pubkey=<64-hex> --dry_run=true";
}

static bool ci_steps(struct json_value *data, const char *config,
                     const char *unit, const char *timer, const char *plist,
                     const char *wintask, bool from_node)
{
    struct json_value arr;
    bool ok;
    json_init(&arr);
    json_set_array(&arr);
    ok = ci_push_fmt(&arr, ci_run_fmt(from_node), config);
    if (ok) ok = ci_push_str(&arr, "z23 contrib me");
    if (ok && unit[0])
        ok = ci_push_fmt(&arr,
                         "systemctl --user link %s && "
                         "systemctl --user enable --now "
                         "z23-contrib-autopilot.service",
                         unit);
    if (ok && timer[0])
        ok = ci_push_fmt(&arr,
                         "systemctl --user daemon-reload && "
                         "systemctl --user enable --now %s",
                         ci_basename(timer));
    if (ok && plist[0])
        ok = ci_push_fmt(&arr, "launchctl load -w %s", plist);
    if (ok && wintask[0])
        ok = ci_push_fmt(&arr,
                         "schtasks /Create /TN Z23ContribAutopilot /XML %s",
                         wintask);
    if (ok) ok = json_push_kv(data, "next_steps", &arr);
    json_free(&arr);
    return ok;
}

static bool ci_reply_identity(struct json_value *data,
                              const struct zcl_contrib_init_spec *spec,
                              const char *mode)
{
    if (!json_push_kv_str(data, "schema", "zcl.contrib_init.v1")) return false;
    if (!json_push_kv_str(data, "config_path", spec->out)) return false;
    if (!json_push_kv_str(data, "mode", mode)) return false;
    if (!json_push_kv_str(data, "driver", spec->driver)) return false;
    if (!json_push_kv_str(data, "handle", spec->handle)) return false;
    return true;
}

static bool ci_reply_paths(struct json_value *data, const char *unit,
                           const char *timer, const char *plist,
                           const char *wintask)
{
    if (!json_push_kv_str(data, "systemd_unit_path", unit)) return false;
    if (!json_push_kv_str(data, "systemd_timer_path", timer)) return false;
    if (!json_push_kv_str(data, "launchd_plist_path", plist)) return false;
    if (!json_push_kv_str(data, "windows_task_xml_path", wintask))
        return false;
    return true;
}

static bool ci_reply(struct zcl_command_reply *reply,
                     const struct zcl_contrib_init_spec *spec,
                     const struct zcl_contrib_worker_policy *policy,
                     const char *unit, const char *timer, const char *plist,
                     const char *wintask)
{
    struct json_value *data = &reply->data;
    const char *mode = ci_mode_name(spec->mode);
    if (!mode) return false;
    if (!ci_reply_identity(data, spec, mode)) return false;
    if (!ci_push_areas(data, policy)) return false;
    if (!json_push_kv_str(data, "pinned_maintainer", spec->pin)) return false;
    if (!ci_reply_paths(data, unit, timer, plist, wintask)) return false;
    if (!json_push_kv_bool(data, "from_node", spec->from_node)) return false;
    if (!zcl_contrib_init_reply_plan(data, spec)) return false;
    return ci_steps(data, spec->out, unit, timer, plist, wintask,
                    spec->from_node);
}

static const char *ci_msg(const char *code)
{
    static const struct {
        const char *code;
        const char *msg;
    } rows[] = {
        { "BAD_HANDLE", "handle must be 1..32 of A-Z a-z 0-9 . _ -" },
        { "BAD_PIN", "pinned_maintainer must be a 64-digit lowercase hex key" },
        { "BAD_AREA", "areas must be a comma list of the eight canonical names" },
        { "BAD_MODE", "mode must be auto, patch-only-offload, or full-local" },
        { "BAD_DRIVER",
          "driver must be auto, sol, codex, grok, opencode, claude, agy, "
          "ollama, or custom" },
        { "BAD_CONCURRENCY", "max_concurrency must be an integer from 1 to 4" },
        { "BAD_DAILY", "daily_jobs_max must be an integer from 1 to 100" },
        { "BAD_TOKENS", "max_tokens must be an integer from 1000 to 500000" },
        { "BAD_OUT", "out path is missing, unsafe, or not a single absolute token" },
        { "EXISTS", "refusing to overwrite an existing file without force" },
        { "WRITE_FAILED", "the worker policy could not be validated or written" },
    };
    size_t i;
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].code, code) == 0) return rows[i].msg;
    { const char *m = zcl_contrib_init_mission_msg(code); if (m) return m; }
    return "contributor init refused the request";
}

static void ci_fail(struct zcl_command_reply *reply, const char *code)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute", false,
                           false, ci_msg(code), code);
}

void zcl_native_handle_fleet_contrib_init(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_contrib_init_spec spec;
    struct zcl_contrib_worker_policy policy;
    char text[8192], unit[ZCL_CONTRIB_INIT_PATH_CAP];
    char timer[ZCL_CONTRIB_INIT_PATH_CAP], plist[ZCL_CONTRIB_INIT_PATH_CAP];
    char wintask[ZCL_CONTRIB_INIT_PATH_CAP];
    size_t n = 0;
    const char *code;
    if (!reply) return;
    code = zcl_contrib_init_take(request, &spec);
    if (!code) code = zcl_contrib_init_bind_mission(request, &spec);
    if (!code) code = zcl_contrib_init_fill(&spec, &policy);
    if (!code && !zcl_contrib_init_text(&policy, text, sizeof text, &n))
        code = "WRITE_FAILED";
    if (!code)
        code = ci_commit(&spec, text, n, unit, sizeof unit, timer, sizeof timer,
                         plist, sizeof plist, wintask, sizeof wintask);
    if (code) {
        ci_fail(reply, code);
        return;
    }
    if (!ci_reply(reply, &spec, &policy, unit, timer, plist, wintask))
        ci_fail(reply, "WRITE_FAILED");
}
