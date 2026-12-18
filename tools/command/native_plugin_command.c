/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: signed plugin store commands, confined resident plugins and
 * one-shot native or deterministic RV64 plugins. Chain host calls use only
 * the configured node's canonical read-only RPC authority. */

#include "base/safe_alloc.h"
#include "command/lab.h"
#include "command/lab_priv.h"
#include "command/native_command.h"
#include "native_plugin_common.h"
#include "native_plugin_host.h"

#include "json/json.h"
#include "platform/os_proc.h"
#include "platform/path_compat.h"
#include "util/path_util.h"
#include "platform/time_compat.h"
#include "plugin/plugin_pack.h"
#include "plugin/plugin_attest.h"
#include "plugin/plugin_run.h"
#include "plugin/plugin_store.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static void plg_refuse(struct zcl_command_reply *reply, enum plugin_status st,
                       const char *what, const char *evidence)
{
    char message[192];
    (void)snprintf(message, sizeof(message), "plugin %s refused: %s", what,
                   plugin_status_code(st));
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           st == PLUGIN_ERR_IO ? ZCL_COMMAND_EXIT_FAILED
                                               : ZCL_COMMAND_EXIT_INVALID,
                           plugin_status_code(st), what, false, false, message,
                           evidence ? evidence : "");
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", plugin_status_next_action(st));
    reply->error.human_action_required = true;
}

const char *plg_str(const struct zcl_command_request *request,
                    const char *key)
{
    const struct json_value *v = request->input ? json_get(request->input, key)
                                                : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

bool zcl_native_plugin_root(char *out, size_t cap)
{
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !*home) home = getenv("USERPROFILE");
#endif
    return platform_path_is_absolute(home) && zcl_path_join(out, cap, home, ".z23/plugins");
}

static bool plg_begin(const struct zcl_command_request *request,
                      struct zcl_command_reply *reply, const char *what,
                      char *root, size_t cap)
{
    if (!request || !reply)
        return false;
    if (!zcl_native_plugin_root(root, cap)) {
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, what, "Plugin store requires an absolute home directory and a path within the size limit. Check that your home directory setting is a full path and leaves room for /.z23/plugins.");
        return false;
    }
    return true;
}

static bool plg_capabilities_checked(struct json_value *obj, unsigned mask)
{
    struct json_value caps;
    bool ok = true;
    json_init(&caps);
    json_set_array(&caps);
    for (unsigned i = 0; ok && plugin_capability_name(i); i++) {
        if (mask & (1u << i)) {
            struct json_value s;
            json_init(&s);
            json_set_str(&s, plugin_capability_name(i));
            ok = s.type == JSON_STR && json_push_back(&caps, &s);
            json_free(&s);
        }
    }
    ok = ok && json_push_kv(obj, "capabilities", &caps);
    json_free(&caps);
    return ok;
}

void plg_push_capabilities(struct json_value *obj, unsigned mask)
{
    (void)plg_capabilities_checked(obj, mask);
}


/* Capabilities arrive as a JSON array of names or one comma-separated string. */
static bool plg_cap_csv(const char *csv, unsigned *mask)
{
    while (*csv) {
        size_t len = strcspn(csv, ",");
        if (len == 0 || !plugin_capability_add(csv, len, mask))
            return false;
        if (csv[len] == ',' && csv[len + 1] == '\0')
            return false;
        csv += len + (csv[len] == ',');
    }
    return true;
}

bool plg_capabilities(const struct zcl_command_request *request, unsigned *mask)
{
    const struct json_value *v = request->input ? json_get(request->input, "cap") : NULL;
    *mask = 0;
    if (!v || json_is_null(v))
        return true;
    if (v->type == JSON_STR)
        return plg_cap_csv(json_get_str(v), mask);
    if (v->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < json_size(v); i++) {
        const struct json_value *item = json_at(v, i);
        const char *s = item && item->type == JSON_STR ? json_get_str(item) : NULL;
        if (!s || !*s || !plugin_capability_add(s, strlen(s), mask))
            return false;
    }
    return true;
}

/* The follow-up input is built as JSON so any path stays one string value. */
static void plg_next_install(struct zcl_command_reply *reply, const char *manifest)
{
    struct json_value follow_up;
    json_init(&follow_up);
    json_set_object(&follow_up);
    if (json_push_kv_str(&follow_up, "manifest", manifest)) {
        size_t need = json_write(&follow_up, NULL, 0) + 1;
        char *text = zcl_malloc(need, "plugin.pack.next");
        if (text && json_write(&follow_up, text, need) < need)
            (void)zcl_command_reply_add_next(reply, "plugin.install", text,
                                             "install the packed plugin after adding its key as a publisher key");
        free(text);
    }
    json_free(&follow_up);
}

/* The interface version from a JSON integer or its decimal string; absent
 * means 1. false = not 1, 2 or 3. */
bool plg_interface(const struct zcl_command_request *request, int *out)
{
    const struct json_value *v = request->input ? json_get(request->input, "interface") : NULL;
    int64_t n = 1;
    if (v && v->type == JSON_INT)
        n = json_get_int(v);
    else if (v && v->type == JSON_STR)
        n = strcmp(json_get_str(v), "1") == 0 ? 1 :
            strcmp(json_get_str(v), "2") == 0 ? 2 :
            strcmp(json_get_str(v), "3") == 0 ? 3 : 0;
    else if (v && !json_is_null(v))
        n = 0;
    *out = (int)n;
    return n >= 1 && n <= 3;
}

static bool plg_pack_data(struct json_value *data, const struct plugin_pack_request *pack,
                          const struct plugin_pack_result *result)
{
    json_set_object(data);
    return json_push_kv_str(data, "schema", "zcl.plugin_pack.v1") &&
           json_push_kv_str(data, "name", pack->name) &&
           json_push_kv_str(data, "version", pack->version) &&
           json_push_kv_int(data, "interface_version", pack->interface_version) &&
           (pack->interface_version != 3 ||
            json_push_kv_str(data, "arch", PLUGIN_ARCH_RV64)) &&
           json_push_kv_str(data, "generation", result->generation) &&
           json_push_kv_str(data, "public_key", result->public_key) &&
           json_push_kv_str(data, "manifest", result->manifest_path) &&
           json_push_kv_str(data, "exe_sha3_512", result->exe_sha3) &&
           plg_capabilities_checked(data, pack->capabilities);
}


void zcl_native_handle_plugin_pack(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    struct plugin_pack_request pack = {0};
    struct plugin_pack_result result;
    if (!request || !reply)
        return;
    pack.exe_path = plg_str(request, "exe");
    pack.name = plg_str(request, "name");
    pack.version = plg_str(request, "version");
    pack.key_path = plg_str(request, "key");
    pack.out_dir = plg_str(request, "dir");
    if (!plg_interface(request, &pack.interface_version)) {
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "pack", "interface must be 1, 2 or 3");
        return;
    }
    if (!plg_capabilities(request, &pack.capabilities)) {
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "pack",
                   "cap must name distinct capabilities from the plugin vocabulary");
        return;
    }
    enum plugin_status st = plugin_pack(&pack, &result);
    if (st != PLUGIN_OK) {
        bool key_fault = st >= PLUGIN_ERR_KEY_MISSING && st <= PLUGIN_ERR_KEY_MALFORMED;
        plg_refuse(reply, st, "pack", key_fault ? pack.key_path : pack.exe_path);
        return;
    }
    if (!plg_pack_data(&reply->data, &pack, &result)) {
        json_free(&reply->data);
        json_init(&reply->data);
        plg_refuse(reply, PLUGIN_ERR_IO, "pack", result.manifest_path);
        reply->error.mutated = true;
        return;
    }
    reply->error.mutated = true;
    plg_next_install(reply, result.manifest_path);
}

void zcl_native_handle_plugin_keygen(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    char public_key[PLUGIN_HEX_PUBLIC_KEY + 1];
    if (!request || !reply)
        return;
    const char *key = plg_str(request, "key");
    enum plugin_status st = plugin_keygen(key, public_key);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "keygen", key);
        return;
    }
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_keygen.v1");
    (void)json_push_kv_str(&reply->data, "public_key", public_key);
    (void)json_push_kv_str(&reply->data, "key_file", key);
    reply->error.mutated = true;
    char input[128];
    (void)snprintf(input, sizeof(input), "{\"key\":\"%s\"}", public_key);
    (void)zcl_command_reply_add_next(reply, "plugin.publisher", input,
                                     "add this publisher key so z23 verifies its plugins before installing them");
}

void zcl_native_handle_plugin_publisher(const struct zcl_command_request *request,
                                    struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "publisher", root, sizeof(root)))
        return;
    const char *key = plg_str(request, "key");
    int already = 0;
    enum plugin_status st = plugin_store_add_key(root, key, &already);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "publisher", key ? key : "");
        return;
    }
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_publisher.v1");
    (void)json_push_kv_str(&reply->data, "public_key", key);
    (void)json_push_kv_bool(&reply->data, "already_listed", already != 0);
    reply->error.mutated = already == 0;
}

void zcl_native_handle_plugin_install(const struct zcl_command_request *request,
                                      struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "install", root, sizeof(root)))
        return;
    const char *path = plg_str(request, "manifest");
    struct plugin_manifest m;
    int present = 0;
    enum plugin_status st = plugin_store_install(root, path, &m, &present);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "install", path);
        return;
    }
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_install.v1");
    (void)json_push_kv_str(&reply->data, "name", m.name);
    (void)json_push_kv_str(&reply->data, "version", m.version);
    (void)json_push_kv_int(&reply->data, "interface_version", m.interface_version);
    if (m.interface_version == 3)
        (void)json_push_kv_str(&reply->data, "arch", m.arch);
    (void)json_push_kv_str(&reply->data, "generation", m.generation);
    (void)json_push_kv_bool(&reply->data, "already_present", present != 0);
    plg_push_capabilities(&reply->data, m.capabilities);
    reply->error.mutated = present == 0;
    char input[256];
    (void)snprintf(input, sizeof(input), "{\"name\":\"%s\",\"generation\":\"%s\"}",
                   m.name, m.generation);
    (void)zcl_command_reply_add_next(reply, "plugin.switch", input,
                                     "make this generation current");
}

static void plg_push_info(struct json_value *plugins, const struct plugin_info *info)
{
    struct json_value row, gens;
    json_init(&row);
    json_init(&gens);
    json_set_object(&row);
    json_set_array(&gens);
    (void)json_push_kv_str(&row, "name", info->name);
    (void)json_push_kv_str(&row, "current", info->current);
    (void)json_push_kv_str(&row, "last_good", info->last_good);
    (void)json_push_kv_str(&row, "current_state", plugin_slot_state_name(info->current_state));
    (void)json_push_kv_str(&row, "last_good_state",
                           plugin_slot_state_name(info->last_good_state));
    (void)json_push_kv_str(&row, "generations_state",
                           plugin_slot_state_name(info->generations_state));
    for (size_t g = 0; g < info->generation_count; g++) {
        struct json_value s;
        json_init(&s);
        json_set_str(&s, info->generations[g]);
        (void)json_push_back(&gens, &s);
        json_free(&s);
    }
    (void)json_push_kv(&row, "generations", &gens);
    (void)json_push_back(plugins, &row);
    json_free(&gens);
    json_free(&row);
}

void zcl_native_handle_plugin_list(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "list", root, sizeof(root)))
        return;
    struct plugin_info *infos = NULL;
    size_t count = 0;
    enum plugin_status st = plugin_store_list(root, &infos, &count);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "list", root);
        return;
    }
    struct json_value plugins;
    json_init(&plugins);
    json_set_array(&plugins);
    for (size_t i = 0; i < count; i++)
        plg_push_info(&plugins, &infos[i]);
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_list.v1");
    (void)json_push_kv_int(&reply->data, "count", (int64_t)count);
    (void)json_push_kv(&reply->data, "plugins", &plugins);
    json_free(&plugins);
    plugin_store_list_free(infos, count);
}

/* The first part of a plugin's stored state that could not be read, as
 * "generations unreadable" or "current corrupt"; false when every part read. A
 * missing link or directory is a fact (nothing set, nothing stored). */
static bool plg_state_fault(const struct plugin_info *info, char *out, size_t cap)
{
    static const char *const part[] = { "generations", "current", "last-good" };
    const enum plugin_slot_state state[] = { info->generations_state, info->current_state,
                                             info->last_good_state };
    for (size_t i = 0; i < 3; i++)
        if (state[i] == PLUGIN_SLOT_UNREADABLE || state[i] == PLUGIN_SLOT_CORRUPT) {
            (void)snprintf(out, cap, "%s: %s %s", info->name, part[i],
                           plugin_slot_state_name(state[i]));
            return true;
        }
    return false;
}

/* Read-only: one store scan, no signature verify, no executable hash. The
 * reply says so in "work" so an operator can see what the call cost. */
void zcl_native_handle_plugin_status(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "status", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    if (!name || !name[0]) {
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "status", "name is required");
        return;
    }
    struct plugin_info *infos = NULL;
    size_t count = 0;
    enum plugin_status st = plugin_store_list(root, &infos, &count);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "status", root);
        return;
    }
    const struct plugin_info *hit = NULL;
    for (size_t i = 0; i < count && !hit; i++)
        if (strcmp(infos[i].name, name) == 0)
            hit = &infos[i];
    if (!hit) {
        plg_refuse(reply, PLUGIN_ERR_NOT_INSTALLED, "status", name);
        plugin_store_list_free(infos, count);
        return;
    }
    char fault[PLUGIN_NAME_MAX + 64];
    if (plg_state_fault(hit, fault, sizeof(fault))) {
        plg_refuse(reply, PLUGIN_ERR_IO, "status", fault);
        plugin_store_list_free(infos, count);
        return;
    }
    struct json_value work;
    json_init(&work);
    json_set_object(&work);
    (void)json_push_kv_int(&work, "scanned", (int64_t)count);
    (void)json_push_kv_int(&work, "verified", 0);
    (void)json_push_kv_int(&work, "hashed", 0);
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_status.v1");
    (void)json_push_kv_str(&reply->data, "name", hit->name);
    (void)json_push_kv_str(&reply->data, "current", hit->current);
    (void)json_push_kv_str(&reply->data, "last_good", hit->last_good);
    (void)json_push_kv_int(&reply->data, "generations",
                           (int64_t)hit->generation_count);
    (void)json_push_kv_str(&reply->data, "current_state",
                           plugin_slot_state_name(hit->current_state));
    (void)json_push_kv_str(&reply->data, "last_good_state",
                           plugin_slot_state_name(hit->last_good_state));
    (void)json_push_kv_str(&reply->data, "generations_state",
                           plugin_slot_state_name(hit->generations_state));
    (void)json_push_kv(&reply->data, "work", &work);
    json_free(&work);
    plugin_store_list_free(infos, count);
}

static void plg_gate_refuse(struct zcl_command_reply *reply, enum plugin_status st,
                            const char *what, const struct plugin_gate_report *report)
{
    char evidence[320];
    (void)snprintf(evidence, sizeof(evidence), "line=%u %s", report->line, report->detail);
    plg_refuse(reply, st, what, evidence);
}

static bool plg_gate_push(struct json_value *data, const struct plugin_gate_report *report)
{
    struct json_value value;
    json_init(&value);
    json_set_object(&value);
    bool ok = json_push_kv_bool(&value, "required", report->required) &&
              json_push_kv_int(&value, "threshold", report->threshold) &&
              json_push_kv_int(&value, "builders_matched", report->builders_matched) &&
              json_push_kv(data, "attestation", &value);
    json_free(&value);
    return ok;
}

static void plg_response_failed(struct zcl_command_reply *reply, const char *what)
{
    json_free(&reply->data);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                           "PLUGIN_RESPONSE_ALLOC", what, false, true,
                           "The plugin operation completed, but there was not enough memory to prepare its reply. Check plugin status before repeating the operation.", "");
}

static enum plugin_attest_status plg_add_paths(const char *root, const char *name,
                                               const struct json_value *paths,
                                               const char *single, char path[4096],
                                               const char **source, size_t *added)
{
    size_t count = paths && paths->type == JSON_ARR ? json_size(paths) : single ? 1 : 0;
    if (!count || (paths && (paths->type != JSON_ARR || single)) ||
        count > PLUGIN_ATTEST_FILES_MAX) return PLUGIN_ATTEST_ARGUMENT;
    for (size_t i = 0; i < count; i++) {
        const struct json_value *item = paths ? json_at(paths, i) : NULL;
        *source = paths ? (item && item->type == JSON_STR ? json_get_str(item) : NULL) : single;
        enum plugin_attest_status st = plugin_store_attest_add(root, name, *source, path);
        if (st != PLUGIN_ATTEST_OK) return st;
        (*added)++;
    }
    return PLUGIN_ATTEST_OK;
}

void zcl_native_handle_plugin_attest_add(const struct zcl_command_request *request,
                                         struct zcl_command_reply *reply)
{
    char root[PATH_MAX], path[4096] = {0};
    if (!plg_begin(request, reply, "attest_add", root, sizeof(root))) return;
    const char *name = plg_str(request, "name");
    const struct json_value *paths = request->input ? json_get(request->input, "paths") : NULL;
    const char *single = plg_str(request, "path");
    const char *source = NULL;
    size_t added = 0;
    enum plugin_attest_status st = plg_add_paths(root, name, paths, single, path, &source, &added);
    if (st != PLUGIN_ATTEST_OK) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                               plugin_attest_status_code(st), "attest_add", false, added != 0 || path[0] != 0,
                               "plugin attest_add refused", source ? source : "");
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action), "%s",
                       plugin_attest_status_next_action(st));
        return;
    }
    json_set_object(&reply->data);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.plugin_attest_add.v1") ||
        !json_push_kv_str(&reply->data, "name", name) ||
        !json_push_kv_str(&reply->data, "attestation", path) ||
        !json_push_kv_int(&reply->data, "added", (int64_t)added)) {
        plg_response_failed(reply, "attest_add");
        return;
    }
    reply->error.mutated = true;
}

void zcl_native_handle_plugin_switch(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "switch", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    const char *token = plg_str(request, "generation");
    char generation[PLUGIN_HEX_SHA3_512 + 1];
    struct plugin_gate_report report;
    memset(&report, 0, sizeof(report));
    /* A version or a unique id prefix names the generation; switching is still this explicit call. */
    enum plugin_status st = plugin_store_resolve_generation(root, name, token, generation);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "switch", token);
        return;
    }
    st = plugin_store_switch_report(root, name, generation, &report);
    if (st != PLUGIN_OK) {
        plg_gate_refuse(reply, st, "switch", &report);
        return;
    }
    json_set_object(&reply->data);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.plugin_switch.v1") ||
        !json_push_kv_str(&reply->data, "name", name) ||
        !json_push_kv_str(&reply->data, "current", generation) ||
        !plg_gate_push(&reply->data, &report)) {
        plg_response_failed(reply, "switch");
        return;
    }
    reply->error.mutated = true;
}

void zcl_native_handle_plugin_rollback(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    char root[PATH_MAX], restored[PLUGIN_HEX_SHA3_512 + 1];
    if (!plg_begin(request, reply, "rollback", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    struct plugin_gate_report report;
    enum plugin_status st = plugin_store_rollback_report(root, name, restored, &report);
    if (st != PLUGIN_OK) {
        plg_gate_refuse(reply, st, "rollback", &report);
        return;
    }
    json_set_object(&reply->data);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.plugin_rollback.v1") ||
        !json_push_kv_str(&reply->data, "name", name) ||
        !json_push_kv_str(&reply->data, "current", restored) ||
        !plg_gate_push(&reply->data, &report)) {
        plg_response_failed(reply, "rollback");
        return;
    }
    reply->error.mutated = true;
}

void zcl_native_handle_plugin_uninstall(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "uninstall", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    const char *generation = plg_str(request, "generation");
    struct plugin_uninstall_report report;
    enum plugin_status st = plugin_store_uninstall(root, name, generation, &report);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "uninstall", name);
        return;
    }
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_uninstall.v1");
    (void)json_push_kv_str(&reply->data, "name", name);
    if (generation)
        (void)json_push_kv_str(&reply->data, "generation", generation);
    (void)json_push_kv_int(&reply->data, "generations_removed",
                           (int64_t)report.generations_removed);
    (void)json_push_kv_bool(&reply->data, "current_cleared", report.current_cleared);
    (void)json_push_kv_bool(&reply->data, "last_good_cleared", report.last_good_cleared);
    (void)json_push_kv_bool(&reply->data, "state_preserved", report.state_preserved);
    reply->error.mutated = true;
}

static volatile sig_atomic_t g_plg_stop;
static volatile sig_atomic_t g_plg_reload;

#if defined(_WIN32)
/* No confined plugin process exists here; plugin_run_open refuses first. */
struct plg_handlers {
    int unused;
};

static void plg_signals_install(struct plg_handlers *saved)
{
    (void)saved;
    g_plg_stop = 0;
    g_plg_reload = 0;
}

static void plg_signals_restore(const struct plg_handlers *saved)
{
    (void)saved;
}
#else
static void plg_on_stop(int sig)
{
    (void)sig;
    g_plg_stop = 1;
}

static void plg_on_reload(int sig)
{
    (void)sig;
    g_plg_reload = 1;
}

struct plg_handlers {
    struct sigaction term, intr, hup, chld;
};

static void plg_signals_install(struct plg_handlers *saved)
{
    struct sigaction stop = {.sa_handler = plg_on_stop};
    struct sigaction reload = {.sa_handler = plg_on_reload};
    sigemptyset(&stop.sa_mask);
    sigemptyset(&reload.sa_mask);
    g_plg_stop = 0;
    g_plg_reload = 0;
    sigaction(SIGTERM, &stop, &saved->term);
    sigaction(SIGINT, &stop, &saved->intr);
    sigaction(SIGHUP, &reload, &saved->hup);
    /* An ignored SIGCHLD would discard the plugin's exit status. */
    struct sigaction dfl = {.sa_handler = SIG_DFL};
    sigemptyset(&dfl.sa_mask);
    sigaction(SIGCHLD, &dfl, &saved->chld);
}

static void plg_signals_restore(const struct plg_handlers *saved)
{
    sigaction(SIGTERM, &saved->term, NULL);
    sigaction(SIGINT, &saved->intr, NULL);
    sigaction(SIGHUP, &saved->hup, NULL);
    sigaction(SIGCHLD, &saved->chld, NULL);
}
#endif

/* The run seconds, from a JSON integer or its decimal string; 0 means until
 * stopped. false = malformed. */
static bool plg_seconds(const struct zcl_command_request *request, uint32_t *out)
{
    const struct json_value *v = request->input ? json_get(request->input, "seconds") : NULL;
    int64_t n = 0;
    *out = 0;
    if (!v || json_is_null(v))
        return true;
    if (v->type == JSON_INT) {
        n = json_get_int(v);
    } else if (v->type == JSON_STR) {
        char *end = NULL;
        n = strtoll(json_get_str(v), &end, 10);
        if (!end || *end != '\0' || end == json_get_str(v))
            return false;
    } else {
        return false;
    }
    if (n < 0 || n > 86400)
        return false;
    *out = (uint32_t)n;
    return true;
}

static void plg_run_refuse_as(struct zcl_command_reply *reply, enum plugin_run_status st,
                           enum plugin_status store, const char *what, const char *name)
{
    if (st == PLUGIN_RUN_ERR_STORE) {
        plg_refuse(reply, store, what, name);
        return;
    }
    char message[192];
    (void)snprintf(message, sizeof(message), "plugin %s refused: %s", what,
                   plugin_run_status_code(st));
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                           plugin_run_status_code(st), what, false, false, message,
                           name ? name : "");
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action), "%s",
                   plugin_run_status_next_action(st));
    reply->error.human_action_required = true;
}

static void plg_run_refuse(struct zcl_command_reply *reply, enum plugin_run_status st,
                           enum plugin_status store, const char *name)
{
    plg_run_refuse_as(reply, st, store, "run", name);
}

static void plg_run_report(struct zcl_command_reply *reply, const char *name,
                           const struct plugin_run_info *info, bool stopped)
{
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_run.v1");
    (void)json_push_kv_str(&reply->data, "name", name);
    (void)json_push_kv_str(&reply->data, "generation", info->generation);
    (void)json_push_kv_bool(&reply->data, "stopped", stopped);
    (void)json_push_kv_int(&reply->data, "restarts", info->restarts);
    (void)json_push_kv_int(&reply->data, "pings_ok", (int64_t)info->pings_ok);
    (void)json_push_kv_bool(&reply->data, "fell_back", info->fell_back);
    (void)json_push_kv_str(&reply->data, "detail", info->detail);
    reply->error.mutated = info->fell_back;
}

/* A game asks for ui.panel, which plugin run never grants. Names that and the
 * installed path it can be run from; nothing is granted and nothing runs. */
static void plg_run_game_hint(struct zcl_command_reply *reply, const char *root, const char *name)
{
    struct plugin_manifest m;
    char exe[PATH_MAX];
    if (!name || plugin_store_current(root, name, &m, exe, sizeof(exe)) != PLUGIN_OK)
        return;
    for (unsigned bit = 0; plugin_capability_name(bit); bit++) {
        if (strcmp(plugin_capability_name(bit), "ui.panel") != 0 || !(m.capabilities & (1u << bit)))
            continue;
        (void)snprintf(reply->error.evidence, sizeof(reply->error.evidence), "%s", exe);
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "%s asks for ui.panel and plugin run grants no capability, so it does not run here; "
                       "it is a game: run it from its installed path %s", name, exe);
    }
}

void zcl_native_handle_plugin_run(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    uint32_t seconds = 0;
    if (!plg_begin(request, reply, "run", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    struct plugin_run_options options = {.root = root, .name = name, .log_to_stderr = true};
    struct plugin_run *run = NULL;
    enum plugin_status store = PLUGIN_OK;
    if (!plg_seconds(request, &seconds)) {
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "run", "seconds must be 0 to 86400");
        return;
    }
    struct plg_live_host live;
    bool live_open = plg_live_host_open(&live, zcl_native_command_datadir(), root, name);
    options.hostcall = live_open ? &live.handlers : NULL;
    enum plugin_run_status st = plugin_run_open(&options, &run, &store);
    if (st != PLUGIN_RUN_OK) {
        plg_run_refuse(reply, st, store, name);
        if (st == PLUGIN_RUN_ERR_CAPABILITY)
            plg_run_game_hint(reply, root, name);
        plg_live_host_close(&live);
        return;
    }
    uint64_t self = os_proc_current_pid();
    uint64_t token = 0;
    struct plugin_run_info started;
    plugin_run_info_get(run, &started);
    bool token_ok = os_proc_pid_start_token(self, &token);
    enum plugin_status rst = token_ok
        ? plugin_store_run_register(root, name, self, token, started.generation)
        : PLUGIN_ERR_IO;
    if (rst != PLUGIN_OK) {
        plg_refuse(reply, rst, "run",
                   token_ok ? name : "cannot establish this process start token");
        plugin_run_close(run);
        plg_live_host_close(&live);
        return;
    }
    struct plg_handlers saved;
    plg_signals_install(&saved);
    st = plugin_run_loop(run, &g_plg_stop, &g_plg_reload, seconds * 1000u);
    plg_signals_restore(&saved);
    struct plugin_run_info info;
    plugin_run_info_get(run, &info);
    plugin_run_close(run);
    plg_live_host_close(&live);
    (void)plugin_store_run_unregister(root, name, self);
    if (st != PLUGIN_RUN_OK) {
        bool named = st == PLUGIN_RUN_ERR_SPAWN || st == PLUGIN_RUN_ERR_CAPABILITY;
        plg_run_refuse(reply, named ? st : PLUGIN_RUN_ERR_FAILED, PLUGIN_OK, info.detail);
        return;
    }
    plg_run_report(reply, name, &info, true);
}

#if !defined(_WIN32)
/* True once pid is no longer running, within a 5s bound. */
static bool plg_stop_exited(uint64_t pid)
{
    for (int waited = 0; waited <= 5000; waited += 20) {
        if (os_proc_pid_liveness(pid) != OS_PROC_LIVENESS_RUNNING)
            return true;
        if (waited == 5000)
            return false;
        platform_sleep_ms(20);
    }
    return false;
}
#endif

void zcl_native_handle_plugin_stop(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    if (!plg_begin(request, reply, "stop", root, sizeof(root)))
        return;
    const char *name = plg_str(request, "name");
    struct plugin_run_registration reg;
    bool registered = false, live = false;
    enum plugin_status st =
        plugin_store_run_query(root, name, &reg, &registered, &live);
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "stop", name);
        return;
    }
    bool stopped = false;
    if (registered && live) {
#if defined(_WIN32)
        plg_refuse(reply, PLUGIN_ERR_BUSY, "stop",
                   "a supervisor is registered but stop signals are not available on this platform");
        return;
#else
        int kr = kill((pid_t)reg.pid, SIGTERM);
        if (kr != 0 && errno != ESRCH) {
            plg_refuse(reply, PLUGIN_ERR_IO, "stop", name);
            return;
        }
        if (kr == 0) {
            if (!plg_stop_exited(reg.pid)) {
                plg_refuse(reply, PLUGIN_ERR_BUSY, "stop",
                           "supervisor did not exit after SIGTERM");
                return;
            }
            stopped = true;
        }
#endif
    }
    if (registered)
        (void)plugin_store_run_unregister(root, name, reg.pid);
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "schema", "zcl.plugin_stop.v1");
    (void)json_push_kv_str(&reply->data, "name", name);
    (void)json_push_kv_bool(&reply->data, "stopped", stopped);
    if (registered) {
        (void)json_push_kv_int(&reply->data, "pid", (int64_t)reg.pid);
        (void)json_push_kv_str(&reply->data, "generation", reg.generation);
    }
    reply->error.mutated = registered || stopped;
}

/* plugin.call: native interface 2 and portable RV64 interface 3. */

struct plg_call_in {
    const char *name, *stdin_data;
    const char *args[LAB_ARGS_MAX];
    size_t n_args;
    uint32_t timeout_ms;
};

static bool plg_call_input(const struct zcl_command_request *request, struct plg_call_in *in)
{
    const struct json_value *a = request->input ? json_get(request->input, "args") : NULL;
    memset(in, 0, sizeof(*in));
    in->name = plg_str(request, "name");
    in->stdin_data = plg_str(request, "stdin");
    if (a && (a->type != JSON_ARR || a->num_children > LAB_ARGS_MAX))
        return false;
    for (size_t i = 0; a && i < a->num_children; i++) {
        if (a->children[i].type != JSON_STR)
            return false;
        in->args[in->n_args++] = json_get_str(&a->children[i]);
    }
    return in->name && lab_in_uint(request, "timeout_ms", LAB_TIMEOUT_DEFAULT_MS,
                                   LAB_TIMEOUT_MAX_MS, &in->timeout_ms) &&
           (!in->stdin_data || strlen(in->stdin_data) <= LAB_STDIN_MAX);
}

static void plg_call_report(struct zcl_command_reply *reply, const struct plugin_manifest *m,
                            const struct lab_proc *proc)
{
    struct json_value run;
    json_init(&run);
    json_set_object(&reply->data);
    if (!json_push_kv_str(&reply->data, "schema", "zcl.plugin_call.v1") ||
        !json_push_kv_str(&reply->data, "name", m->name) ||
        !json_push_kv_str(&reply->data, "version", m->version) ||
        !json_push_kv_str(&reply->data, "sha3_512", m->exe_sha3) ||
        !json_push_kv_str(&reply->data, "generation", m->generation) ||
        !json_push_kv_int(&reply->data, "elapsed_ms", proc->wall_us / 1000) ||
        !lab_json_run(&run, proc, true, NULL) || !json_push_kv(&reply->data, "run", &run))
        plg_run_refuse_as(reply, PLUGIN_RUN_ERR_FAILED, PLUGIN_OK, "call", m->name);
    json_free(&run);
}

#if defined(__linux__)
/* Run the verified native executable under the existing confined lab runner. */
static void plg_call_run(struct zcl_command_reply *reply, const struct plg_call_in *in,
                         const struct plugin_manifest *m, const char *exe)
{
    struct lab_dirs dirs;
    struct lab_proc proc;
    struct lab_inputs lab = {
        .stdin_data = in->stdin_data ? in->stdin_data : "",
        .stdin_len = in->stdin_data ? strlen(in->stdin_data) : 0,
        .args = in->args, .n_args = in->n_args,
        .timeout_ms = in->timeout_ms, .mem_mb = LAB_MEM_DEFAULT_MB,
    };
    if (lab_dirs_open_run(&dirs) != LAB_OK) {
        plg_refuse(reply, PLUGIN_ERR_IO, "call", "the lab state directory could not be prepared");
    } else if (!lab_confinement_available()) {
        plg_run_refuse_as(reply, PLUGIN_RUN_ERR_SANDBOX, PLUGIN_OK, "call", m->name);
    } else if (!lab_proc_init(&proc)) {
        plg_run_refuse_as(reply, PLUGIN_RUN_ERR_FAILED, PLUGIN_OK, "call", "allocation failed");
    } else {
        lab_run_binary(&dirs, exe, false, &lab, &proc);
        if (proc.launch == LAB_LAUNCHED)
            plg_call_report(reply, m, &proc);
        else
            plg_run_refuse_as(reply, proc.launch == LAB_LAUNCH_UNCONFINED
                                         ? PLUGIN_RUN_ERR_SANDBOX : PLUGIN_RUN_ERR_SPAWN,
                              PLUGIN_OK, "call", proc.detail);
        lab_proc_free(&proc);
    }
}
#endif

static void plg_rvuser_refuse(struct zcl_command_reply *reply,
                              enum plugin_rvuser_status st, const char *name)
{
    switch (st) {
    case PLUGIN_RVUSER_EXE_HASH:
        plg_refuse(reply, PLUGIN_ERR_EXE_HASH, "call", name);
        return;
    case PLUGIN_RVUSER_IO:
        plg_refuse(reply, PLUGIN_ERR_IO, "call", name);
        return;
    case PLUGIN_RVUSER_ARGUMENT:
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "call", name);
        return;
    default:
        plg_run_refuse_as(reply, PLUGIN_RUN_ERR_FAILED, PLUGIN_OK, "call",
                          plugin_rvuser_status_code(st));
    }
}

static struct lab_proc plg_rvuser_proc(const struct plugin_rvuser_result *result)
{
    const struct rvuser_result *vm = &result->vm;
    return (struct lab_proc){
        .launch = LAB_LAUNCHED,
        .exit_code = vm->stop == RVUSER_STOP_EXIT ? vm->exit_status : -1,
        .timed_out = vm->stop == RVUSER_STOP_WORK_BUDGET,
        .max_rss_kb = (int64_t)(result->limits.mem_bytes / 1024u),
        .out = result->out, .err = result->err,
        .out_len = result->out_len, .err_len = result->err_len,
        .out_cut = result->out_cut, .err_cut = result->err_cut,
    };
}

static bool plg_rvuser_metadata(struct zcl_command_reply *reply,
                                const struct plugin_rvuser_result *result)
{
    const struct rvuser_result *vm = &result->vm;
    return json_push_kv_str(&reply->data, "arch", PLUGIN_RVUSER_ARCH) &&
           json_push_kv_int(&reply->data, "interface_version", 3) &&
           json_push_kv_str(&reply->data, "stop", rvuser_stop_name(vm->stop)) &&
           json_push_kv_str(&reply->data, "stop_error", rvuser_error_name(vm->error)) &&
           json_push_kv_int(&reply->data, "instret", (int64_t)vm->instret) &&
           json_push_kv_int(&reply->data, "work", (int64_t)vm->work) &&
           json_push_kv_int(&reply->data, "syscalls", (int64_t)vm->syscalls) &&
           json_push_kv_int(&reply->data, "memory_bytes",
                            (int64_t)result->limits.mem_bytes) &&
           json_push_kv_int(&reply->data, "hostcalls", result->hostcalls);
}

static void plg_call_rvuser(struct zcl_command_reply *reply, const struct plg_call_in *in,
                            const struct plugin_manifest *m, const char *exe,
                            const char *root)
{
    struct plg_live_host live;
    (void)plg_live_host_open(&live, zcl_native_command_datadir(), root, m->name);
    struct plugin_rvuser_options options = {
        .name = m->name, .args = in->args, .arg_count = in->n_args,
        .stdin_data = (const uint8_t *)in->stdin_data,
        .stdin_len = in->stdin_data ? strlen(in->stdin_data) : 0,
        .capabilities = m->capabilities,
        .hostcall = plg_live_host_handlers(&live), .timeout_ms = in->timeout_ms,
    };
    struct plugin_rvuser_result result;
    enum plugin_rvuser_status st = plugin_rvuser_run_file(
        exe, m->exe_sha3, &options, &result);
    plg_live_host_close(&live);
    if (st != PLUGIN_RVUSER_OK) {
        plg_rvuser_refuse(reply, st, m->name);
    } else {
        struct lab_proc proc = plg_rvuser_proc(&result);
        plg_call_report(reply, m, &proc);
        if (reply->status == ZCL_COMMAND_STATUS_PASSED && !plg_rvuser_metadata(reply, &result))
            plg_response_failed(reply, "call");
    }
    plugin_rvuser_result_free(&result);
}

static void plg_call_native(struct zcl_command_reply *reply, const struct plg_call_in *in,
                            const struct plugin_manifest *m, const char *exe)
{
#if defined(__linux__)
    plg_call_run(reply, in, m, exe);
#else
    (void)in;
    (void)exe;
    plg_run_refuse_as(reply, PLUGIN_RUN_ERR_PLATFORM, PLUGIN_OK, "call", m->name);
#endif
}

static void plg_call_current(const char *root, const struct plg_call_in *in,
                             struct zcl_command_reply *reply)
{
    char exe[PATH_MAX];
    struct plugin_manifest m;
    enum plugin_status st = plugin_store_current(root, in->name, &m, exe, sizeof(exe));
    if (st == PLUGIN_OK && m.interface_version != 2 && m.interface_version != 3)
        st = PLUGIN_ERR_INTERFACE;
    if (st != PLUGIN_OK) {
        plg_refuse(reply, st, "call", in->name);
        return;
    }
    if (m.interface_version == 3)
        plg_call_rvuser(reply, in, &m, exe, root);
    else
        plg_call_native(reply, in, &m, exe);
}

void zcl_native_handle_plugin_call(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    char root[PATH_MAX];
    struct plg_call_in in;
    if (!plg_begin(request, reply, "call", root, sizeof(root)))
        return;
    if (!plg_call_input(request, &in))
        plg_refuse(reply, PLUGIN_ERR_ARGUMENT, "call",
                   "name is required; timeout_ms is 1..60000, args at most 32 strings, "
                   "stdin at most 65536 bytes");
    else
        plg_call_current(root, &in, reply);
}
