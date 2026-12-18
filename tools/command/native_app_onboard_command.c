/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: report app host capabilities and format local MCP setup. */

#include "command/app_build_make.h"
#include "command/native_command.h"
#include "platform/path_compat.h"
#include "zutf8/zutf8.h"

/* mcp serve accepts a datadir of at most 511 bytes. */
enum { ONBOARD_DIR_CAP = 512, ONBOARD_ARG_CAP = ONBOARD_DIR_CAP + 10 };

#if defined(_WIN32)
static const char onboard_os[] = "windows";
#elif defined(__APPLE__)
static const char onboard_os[] = "macos";
#elif defined(__ANDROID__)
static const char onboard_os[] = "android";
#elif defined(__linux__)
static const char onboard_os[] = "linux";
#elif defined(__FreeBSD__)
static const char onboard_os[] = "freebsd";
#else
static const char onboard_os[] = "unknown";
#endif

#if defined(__x86_64__) || defined(_M_X64)
static const char onboard_arch[] = "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
static const char onboard_arch[] = "aarch64";
#elif defined(__i386__) || defined(_M_IX86)
static const char onboard_arch[] = "x86";
#elif defined(__arm__) || defined(_M_ARM)
static const char onboard_arch[] = "arm";
#elif defined(__riscv) && __riscv_xlen == 64
static const char onboard_arch[] = "riscv64";
#else
static const char onboard_arch[] = "unknown";
#endif

static const char *onboard_home_suffix(const char *path)
{
    if (strcmp(path, "~") == 0 || strncmp(path, "~/", 2) == 0) return path + 1;
    if (strcmp(path, "$HOME") == 0 || strncmp(path, "$HOME/", 6) == 0) return path + 5;
    return NULL;
}

static bool onboard_path_text(const char *path)
{
    if (!zutf8_validate(path)) return false;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p)
        if (*p < 0x20 || *p == 0x7f) return false;
    return true;
}

static bool onboard_datadir(const struct json_value *input, char out[ONBOARD_DIR_CAP])
{
    const struct json_value *field = json_get(input, "datadir");
    const char *path = field ? json_get_str(field) : NULL;
    /* The outer CLI consumes target flags before native command dispatch. */
    if (!field && zcl_native_command_datadir_is_explicit())
        path = zcl_native_command_datadir();
#if defined(_WIN32)
    const char *home = getenv("USERPROFILE");
    const char *suffix = "/AppData/Local/z23-app-data";
#else
    const char *home = getenv("HOME");
    const char *suffix = "/.local/share/z23-app-data";
#endif
    if (field && field->type != JSON_STR) return false;
    const char *expanded = path ? onboard_home_suffix(path) : suffix;
    const char *base = expanded ? home : path;
    if (!platform_path_is_absolute(base)) return false;
    int n = snprintf(out, ONBOARD_DIR_CAP, "%s%s", base, expanded ? expanded : "");
    return n > 0 && n < ONBOARD_DIR_CAP && onboard_path_text(out);
}

static bool onboard_capability(struct json_value *caps, struct json_value *reasons,
                                const char *key, bool available, const char *reason)
{
    return json_push_kv_bool(caps, key, available) &&
        (available || json_push_kv_str(reasons, key, reason));
}

static bool onboard_host(struct json_value *data, bool mcp)
{
    const bool desktop = strcmp(onboard_os, "linux") == 0 || strcmp(onboard_os, "macos") == 0;
    struct json_value platform = {0}, caps = {0}, reasons = {0};
    json_set_object(&platform);
    json_set_object(&caps);
    json_set_object(&reasons);
    bool ok = json_push_kv_str(&platform, "os", onboard_os) &&
        json_push_kv_str(&platform, "arch", onboard_arch) &&
        json_push_kv(data, "platform", &platform) &&
        onboard_capability(&caps, &reasons, "play", desktop, "Desktop play requires Linux or macOS.") &&
        onboard_capability(&caps, &reasons, "confined_build", app_build_make_confinable(),
                           "CONFINEMENT_UNAVAILABLE: this host cannot confine a Makefile build.") &&
        onboard_capability(&caps, &reasons, "file_share", desktop,
                           "The native file sharing workflow requires Linux or macOS.") &&
        onboard_capability(&caps, &reasons, "link_share", desktop,
                           "The app link workflow requires Linux or macOS.") &&
        onboard_capability(&caps, &reasons, "mcp", mcp, "The MCP stdio adapter is unavailable on Windows.") &&
        json_push_kv(&caps, "refusal_reason", &reasons) &&
        json_push_kv(data, "capabilities", &caps);
    json_free(&reasons);
    json_free(&caps);
    json_free(&platform);
    return ok;
}

static bool onboard_push_string(struct json_value *array, const char *text)
{
    struct json_value item = {0};
    json_set_str(&item, text);
    bool ok = json_get_str(&item) && json_push_back(array, &item);
    json_free(&item);
    return ok;
}

static bool onboard_mcp(struct json_value *data, const char *dir)
{
    static const char claude_prefix[] = "claude mcp add --transport stdio z23_apps -- z23 mcp serve '";
    static const char toml_prefix[] =
        "[mcp_servers.z23_apps]\ncommand = \"z23\"\nargs = [\"mcp\", \"serve\", \"";
    char arg[ONBOARD_ARG_CAP];
    snprintf(arg, sizeof(arg), "--datadir=%s", dir);

    char claude[sizeof(claude_prefix) + 4 * sizeof(arg) + 1];
    char toml[sizeof(toml_prefix) + 2 * sizeof(arg) + 4];
    memcpy(claude, claude_prefix, sizeof(claude_prefix) - 1);
    memcpy(toml, toml_prefix, sizeof(toml_prefix) - 1);
    char *shell = claude + sizeof(claude_prefix) - 1;
    char *config = toml + sizeof(toml_prefix) - 1;
    for (const char *p = arg; *p; ++p) {
        if (*p == '\'') {
            memcpy(shell, "'\\''", 4);
            shell += 4;
        } else {
            *shell++ = *p;
        }
        if (*p == '"' || *p == '\\') *config++ = '\\';
        *config++ = *p;
    }
    memcpy(shell, "'", sizeof("'"));
    memcpy(config, "\"]\n", sizeof("\"]\n"));

    struct json_value setup = {0}, args = {0};
    json_set_object(&setup);
    json_set_array(&args);
    bool ok = onboard_push_string(&args, "mcp") && onboard_push_string(&args, "serve") &&
        onboard_push_string(&args, arg) &&
        json_push_kv_str(&setup, "command", "z23") && json_push_kv(&setup, "args", &args) &&
        json_push_kv_str(&setup, "claude_cmd", claude) &&
        json_push_kv_str(&setup, "codex_toml", toml) &&
        json_push_kv(data, "mcp_setup", &setup);
    json_free(&args);
    json_free(&setup);
    return ok;
}

static bool onboard_mcp_unavailable(struct json_value *data)
{
    const struct json_value unavailable = {0};
    return json_push_kv(data, "mcp_setup", &unavailable);
}

static bool onboard_journey(struct json_value *data)
{
    static const char *const steps[] = {
        "install_play", "create_copy", "ai_remix", "build_preview",
        "keep", "share_file", "receive",
    };
    struct json_value journey = {0}, consent = {0};
    json_set_array(&journey);
    json_set_object(&consent);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(steps) / sizeof(steps[0]); ++i)
        ok = onboard_push_string(&journey, steps[i]);
    ok = ok && json_push_kv(data, "journey", &journey) &&
        json_push_kv_bool(&consent, "receive_executes", false) &&
        json_push_kv_bool(&consent, "keep_is_explicit", true) &&
        json_push_kv_bool(&consent, "share_is_explicit", true) &&
        json_push_kv(data, "consent", &consent);
    json_free(&consent);
    json_free(&journey);
    return ok;
}

void zcl_native_handle_app_onboard(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    char dir[ONBOARD_DIR_CAP];
    if (!onboard_datadir(request->input, dir)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "APP_DATADIR_INVALID", "onboard", false, false,
            "Choose an absolute UTF-8 app datadir of at most 511 bytes without control characters.",
            NULL);
        return;
    }
    const bool mcp = strcmp(onboard_os, "windows") != 0;
    if (!onboard_host(&reply->data, mcp) ||
        !json_push_kv_str(&reply->data, "datadir", dir) ||
        !(mcp ? onboard_mcp(&reply->data, dir) : onboard_mcp_unavailable(&reply->data)) ||
        !onboard_journey(&reply->data))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "APP_ONBOARD_REPLY_FAILED", "onboard", false, false,
            "Could not assemble the app onboarding details.", NULL);
}
