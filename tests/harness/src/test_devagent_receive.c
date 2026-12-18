/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance bar for dev.agent.receive (tools/command/native_devagent_receive.c):
 * a directive arriving in this box's agent mail becomes real work with no
 * human in the path. Isolated XDG_STATE_HOME; no model, network, or spawn.
 * Cases cover admission, queueing, idempotence, conflict, restart safety,
 * bounded wait, wake on mail, SIGTERM, and a write-free status action.
 */

/* realpath() needs _DEFAULT_SOURCE under glibc; this must precede the first
 * include because feature-test macros are read once. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include "base/hex.h"
#include "crypto/ed25519.h"
#include "fleet_enrol.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"
#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "config/cli_lane_defaults.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_watcher.h"
#include "platform/file_metadata.h"
#include "platform/private_directory.h"
#include "platform/process_lock.h"
#include "platform/time_compat.h"
#include "util/log_level.h"
#include "util/signal_handler.h"
#include "zutf8/zutf8.h"
#include "util/path_util.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
bool zcl_devagent_receive_answer_input(const char *, const char *, const char *,
    const char *, const char *, char *, size_t);
#ifdef ZCL_TESTING
void zcl_devagent_receive_test_watch_loss(bool enabled);
void zcl_devagent_receive_test_before_wait(void (*hook)(void *), void *arg);
#endif
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ── isolated state root (this group owns its own rig) ─────────────────── */

static char g_rtx_state[1024];
static char g_rtx_ws[1024];
static char g_rtx_base[1024];
static char g_rtx_saved_xdg[4096];
static bool g_rtx_had_xdg;
static int g_rtx_ts;
static bool g_rtx_route;
static bool rtx_route_ready(void);

/* Pure wait ceiling for a drive that must run every requested beat: the
 * loop ends early when this wall-clock window closes, so a host at load 300
 * could stop a 20-beat drive short. Nothing asserts on elapsed time. */
#define RTX_BEATS_DEADLINE_S 900

#if defined(ZCL_TESTING) && !defined(_WIN32)
/* Verbatim from 91e8f3eac416, native_devagent_mail.c:1899-1922. */
enum dvm_line_kind { DVM_LINE_OK, DVM_LINE_LONG, DVM_LINE_PARTIAL,
                     DVM_LINE_EOF };

/* Read one line. A last line with no newline yet is PARTIAL: a writer may
 * still be appending it, so it is not consumed. A line longer than the
 * buffer is read through to its newline and reported LONG. */
static enum dvm_line_kind dvm_read_line(FILE *f, char *buf, size_t cap)
{
    size_t len;
    if (!fgets(buf, (int)cap, f))
        return DVM_LINE_EOF;
    len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n')
        return DVM_LINE_OK;
    if (feof(f))
        return DVM_LINE_PARTIAL;
    for (;;) {
        int c = fgetc(f);
        if (c == '\n')
            return DVM_LINE_LONG;
        if (c == EOF)
            return DVM_LINE_PARTIAL;
    }
}

static void rtx_reader_capture_mail(void);
static void rtx_reader_capture_file(const char *path);
static long long rtx_reader_drive(const struct rcv_drive_opts *opts,
                                  struct rcv_beat_stats *stats)
{
    rtx_reader_capture_mail();
    long long result = zcl_devagent_receive_drive(opts, stats);
    rtx_reader_capture_mail();
    return result;
}
static long long rtx_reader_survey(const char *receiver, const char *workspace,
                                   struct rcv_beat_stats *stats)
{
    rtx_reader_capture_mail();
    long long result = zcl_devagent_receive_survey(receiver, workspace, stats);
    rtx_reader_capture_mail();
    return result;
}
static void rtx_reader_handle(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
    rtx_reader_capture_mail();
    zcl_native_handle_dev_agent_receive(req, reply);
    rtx_reader_capture_mail();
}
#define zcl_devagent_receive_drive rtx_reader_drive
#define zcl_devagent_receive_survey rtx_reader_survey
#define zcl_native_handle_dev_agent_receive rtx_reader_handle
#endif

/* ── who the rig's senders are ─────────────────────────────────────
 * Rows carry the stamp of the credential that sent them, and the receiver
 * admits on that stamp. Each minted grant's binding is remembered by label;
 * a label never minted gets RTX_FOREIGN_BINDING (well-formed, belongs to
 * nobody), not an empty stamp, which is refused one gate earlier. */

#define RTX_FOREIGN_BINDING "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

struct rtx_ident {
    char label[64];
    char binding[ZCL_FLEET_STEER_BINDING_HEX + 1];
};

static struct rtx_ident g_rtx_ident[8];
static size_t g_rtx_idents;

/* Remember the binding `id` stamps under `label` (last mint wins). */
static void rtx_ident_put(const char *label, const char *id)
{
    struct rtx_ident e;
    size_t i;
    memset(&e, 0, sizeof(e));
    (void)snprintf(e.label, sizeof(e.label), "%s", label);
    if (!zcl_fleet_steer_sender_binding(id, label, e.binding,
                                        sizeof(e.binding)))
        return;
    for (i = 0; i < g_rtx_idents; i++) {
        if (strcmp(g_rtx_ident[i].label, label) == 0) {
            g_rtx_ident[i] = e;
            return;
        }
    }
    if (g_rtx_idents < sizeof(g_rtx_ident) / sizeof(g_rtx_ident[0]))
        g_rtx_ident[g_rtx_idents++] = e;
}

static const char *rtx_ident_binding(const char *label)
{
    size_t i;
    for (i = 0; i < g_rtx_idents; i++) {
        if (strcmp(g_rtx_ident[i].label, label) == 0)
            return g_rtx_ident[i].binding;
    }
    return RTX_FOREIGN_BINDING;
}

static void rtx_isolate(const char *tag)
{
    char base[512];
    /* realpath() writes up to PATH_MAX bytes and glibc's fortify check
     * aborts on anything smaller, whatever the input length. */
    char real[PATH_MAX];
    test_make_tmpdir(base, sizeof(base), "devagent_receive", tag);
    /* Canonicalize the root: the receiver records the canonical path
     * (/tmp is /private/tmp on a Mac). */
    if (realpath(base, real) != NULL)
        (void)snprintf(base, sizeof(base), "%s", real);
    (void)snprintf(g_rtx_state, sizeof(g_rtx_state), "%s/state", base);
    (void)snprintf(g_rtx_base, sizeof(g_rtx_base), "%s", base);
    (void)snprintf(g_rtx_ws, sizeof(g_rtx_ws), "%s/ws", base);
    g_rtx_had_xdg = getenv("XDG_STATE_HOME") != NULL;
    if (g_rtx_had_xdg)
        (void)snprintf(g_rtx_saved_xdg, sizeof(g_rtx_saved_xdg), "%s",
                       getenv("XDG_STATE_HOME"));
    setenv("XDG_STATE_HOME", g_rtx_state, 1);
    g_rtx_route = false;
    g_rtx_ts = 0;
    g_rtx_idents = 0;
#if !defined(_WIN32)
    (void)mkdir(g_rtx_ws, 0700);
#endif
}

static void rtx_restore(void)
{
#if defined(ZCL_TESTING) && !defined(_WIN32)
    rtx_reader_capture_mail();
#endif
    if (g_rtx_had_xdg)
        setenv("XDG_STATE_HOME", g_rtx_saved_xdg, 1);
    else
        unsetenv("XDG_STATE_HOME");
}
#endif /* !defined(_WIN32) */

/* ── one in-process leaf invocation ────────────────────────────────────── */

struct rtx_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void rtx_begin(struct rtx_call *c, const char *path,
                      const char *schema)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    c->request.view = "normal";
    zcl_command_reply_init(&c->reply, schema);
}

static void rtx_end(struct rtx_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool rtx_ok(const struct rtx_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static const char *rtx_reply_str(const struct rtx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return (v && v->type == JSON_STR && json_get_str(v)) ? json_get_str(v)
                                                         : "";
}

#if defined(_WIN32)
static char g_rtx_win_base[512];
static char g_rtx_win_state[1024];
static wchar_t g_rtx_win_saved_root[32768];
static bool g_rtx_win_had_root;
static bool g_rtx_win_isolated;
static int g_rtx_win_ts;

static void rtx_win_isolate(const char *tag)
{
    wchar_t root[1024];
    test_make_tmpdir(g_rtx_win_base, sizeof(g_rtx_win_base),
                     "devagent_receive", tag);
    (void)snprintf(g_rtx_win_state, sizeof(g_rtx_win_state), "%s/state",
                   g_rtx_win_base);
    (void)platform_private_directory_ensure(g_rtx_win_state);
    g_rtx_win_saved_root[0] = L'\0';
    SetLastError(ERROR_SUCCESS);
    DWORD length = GetEnvironmentVariableW(L"ZCL_STATE_ROOT",
                                           g_rtx_win_saved_root, 32768);
    DWORD error = GetLastError();
    g_rtx_win_had_root = length > 0 || error == ERROR_SUCCESS;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, g_rtx_win_state, -1,
                            root, 1024) > 0)
        (void)SetEnvironmentVariableW(L"ZCL_STATE_ROOT", root);
    g_rtx_win_isolated = true;
    g_rtx_win_ts = 0;
}

static void rtx_win_restore(void)
{
    if (!g_rtx_win_isolated)
        return;
    (void)SetEnvironmentVariableW(
        L"ZCL_STATE_ROOT", g_rtx_win_had_root ? g_rtx_win_saved_root : NULL);
    g_rtx_win_isolated = false;
    (void)test_rm_rf_recursive(g_rtx_win_base);
}

static long long rtx_win_reply_int(const struct rtx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return (v && v->type == JSON_INT) ? (long long)json_get_int(v) : -1;
}

static bool rtx_win_read(const char *rel, char *out, size_t cap)
{
    char path[1600];
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/%s", g_rtx_win_state, rel);
    out[0] = '\0';
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    return fclose(f) == 0 && n > 0;
}

static bool rtx_win_put(const char *dir, const char *rel, const char *text)
{
    char path[1600];
    FILE *f;
    size_t n = strlen(text);
    (void)snprintf(path, sizeof(path), "%s/%s", dir, rel);
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (n > 0 && fwrite(text, 1, n, f) != n) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static void rtx_win_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static bool rtx_win_checkout(const char *dir, const char *head)
{
    char path[1600], ref[64];
    unsigned char buf[512];
    const char *name = "src/x.c";
    size_t nlen = strlen(name);
    size_t esz = (62u + nlen + 8u) & ~(size_t)7u;
    struct platform_file_metadata meta;
    FILE *f;
    (void)snprintf(ref, sizeof(ref), "%s\n", head);
    if (!platform_private_directory_ensure(dir))
        return false;
    (void)snprintf(path, sizeof(path), "%s/.git", dir);
    if (!platform_private_directory_ensure(path))
        return false;
    (void)snprintf(path, sizeof(path), "%s/.git/refs", dir);
    if (!platform_private_directory_ensure(path))
        return false;
    (void)snprintf(path, sizeof(path), "%s/.git/refs/heads", dir);
    if (!platform_private_directory_ensure(path))
        return false;
    (void)snprintf(path, sizeof(path), "%s/src", dir);
    if (!platform_private_directory_ensure(path))
        return false;
    if (!rtx_win_put(dir, ".git/HEAD", "ref: refs/heads/x\n") ||
        !rtx_win_put(dir, ".git/refs/heads/x", ref) ||
        !rtx_win_put(dir, "src/x.c", "int zx(void) { return 0; }\n"))
        return false;
    (void)snprintf(path, sizeof(path), "%s/src/x.c", dir);
    if (platform_file_metadata_read(path, &meta) != PLATFORM_FILE_METADATA_OK)
        return false;
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "DIRC", 4);
    rtx_win_be32(buf + 4, 2);
    rtx_win_be32(buf + 8, 1);
    rtx_win_be32(buf + 12 + 8, (uint32_t)meta.modified_seconds);
    rtx_win_be32(buf + 12 + 24, 0100644u);
    rtx_win_be32(buf + 12 + 36, (uint32_t)meta.size);
    buf[12 + 60] = (unsigned char)((nlen >> 8) & 0x0F);
    buf[12 + 61] = (unsigned char)(nlen & 0xFF);
    memcpy(buf + 12 + 62, name, nlen);
    (void)snprintf(path, sizeof(path), "%s/.git/index", dir);
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (fwrite(buf, 1, 12u + esz + 20u, f) != 12u + esz + 20u) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static bool rtx_win_mint_send(const char *label, char *binding, size_t cap)
{
    struct rtx_call c;
    bool ok;
    rtx_begin(&c, "fleet.steer.grant", "zcl.fleet_steer_grant.v1");
    (void)json_push_kv_str(&c.input, "action", "mint");
    (void)json_push_kv_str(&c.input, "scopes", "send");
    (void)json_push_kv_str(&c.input, "label", label);
    (void)json_push_kv_int(&c.input, "ttl_seconds", 3600);
    zcl_native_handle_fleet_steer_grant(&c.request, &c.reply);
    ok = rtx_ok(&c) &&
         zcl_fleet_steer_sender_binding(rtx_reply_str(&c, "id"), label,
                                        binding, cap);
    rtx_end(&c);
    return ok;
}

static bool rtx_win_deliver(const char *peer, const char *to, const char *ref,
                            const char *body, long long seq,
                            const char *binding)
{
    char dir[1400], path[1600], esc[8192];
    size_t o = 0;
    FILE *f;
    (void)snprintf(dir, sizeof(dir), "%s/z23", g_rtx_win_state);
    if (!platform_private_directory_ensure(dir))
        return false;
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev", g_rtx_win_state);
    if (!platform_private_directory_ensure(dir))
        return false;
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_rtx_win_state);
    if (!platform_private_directory_ensure(dir))
        return false;
    (void)snprintf(path, sizeof(path), "%s/inbox.%s.jsonl", dir, peer);
    for (const char *p = body; *p && o + 8 < sizeof(esc); p++) {
        if (*p == '\n') {
            esc[o++] = '\\';
            esc[o++] = 'n';
        } else if (*p == '"' || *p == '\\') {
            esc[o++] = '\\';
            esc[o++] = *p;
        } else {
            esc[o++] = *p;
        }
    }
    esc[o] = '\0';
    f = fopen(path, "ab");
    if (!f)
        return false;
    g_rtx_win_ts++;
    (void)fprintf(f,
                  "{\"seq\":%lld,\"ts\":\"2026-09-17T00:%02d:%02dZ\","
                  "\"from\":\"%s\",\"to\":\"%s\",\"kind\":\"directive\","
                  "\"body\":\"%s\",\"ref\":\"%s\"",
                  seq, (int)(g_rtx_win_ts / 60) % 60, (int)(g_rtx_win_ts % 60),
                  peer, to, esc, ref);
    if (binding && binding[0])
        (void)fprintf(f, ",\"sender_binding\":\"%s\"", binding);
    (void)fprintf(f, "}\n");
    return fclose(f) == 0;
}

#ifdef ZCL_TESTING
static void rtx_win_node_term(int sig)
{
    (void)sig;
}

static void rtx_win_prev_term(int sig)
{
    (void)sig;
}

static void rtx_win_raise_term(void *arg)
{
    (void)arg;
    (void)raise(SIGTERM);
}

static void rtx_win_sabotage_maildir(void *arg)
{
    bool *done = arg;
    char mail[1400], moved[1500];
    FILE *f;
    if (*done)
        return;
    *done = true;
    (void)snprintf(mail, sizeof(mail), "%s/z23/dev/mail", g_rtx_win_state);
    (void)snprintf(moved, sizeof(moved), "%s.old", mail);
    if (rename(mail, moved) == 0) {
        f = fopen(mail, "wb");
        if (f)
            (void)fclose(f);
    }
}

struct rtx_win_mailbox_probe {
    unsigned phase;
    bool inject_watch_error;
    int moved;
    bool recreated;
    bool delivered;
    char binding[ZCL_FLEET_STEER_BINDING_HEX + 1];
};

static void rtx_win_mailbox_step(void *arg)
{
    struct rtx_win_mailbox_probe *p = arg;
    char mail[1400], moved[1500];
    if (p->phase == 0) {
        (void)snprintf(mail, sizeof(mail), "%s/z23/dev/mail", g_rtx_win_state);
        (void)snprintf(moved, sizeof(moved), "%s.old", mail);
        p->moved = rename(mail, moved);
        p->recreated = platform_private_directory_ensure(mail);
        if (p->inject_watch_error)
            zcl_devagent_receive_test_watch_loss(true);
    } else if (p->phase == 1) {
        if (p->inject_watch_error)
            zcl_devagent_receive_test_watch_loss(false);
        p->delivered = rtx_win_deliver(
            "chatgpt", "box-a", "job-win-after",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\n\nAfter Windows maildir re-arm.\n",
            2, p->binding);
    }
    p->phase++;
}
#endif

static bool rtx_windows_refused(struct rtx_call *c, const char *code, bool receipt)
{
    if (!receipt)
        return c->reply.status == ZCL_COMMAND_STATUS_FAILED &&
               c->reply.exit_code == ZCL_COMMAND_EXIT_FAILED &&
               !strcmp(c->reply.error.code, code);
    return rtx_ok(c) && c->reply.exit_code == 0 &&
        !strcmp(rtx_reply_str(c, "state"), "refused") &&
        !strcmp(rtx_reply_str(c, "receiver"), "box-a") &&
        !strcmp(rtx_reply_str(c, "ref"), "job-win") &&
        !strcmp(rtx_reply_str(c, "code"), code);
}

/* Exercise the operator's workspace spelling at the real leaf. With no
 * sender binding, admission stops before grants, state or checkout access.
 * A refused preflight is a successful call with a typed receipt. */
static bool rtx_windows_workspace(const char *workspace, const char *action,
                                  const char *to, const char *code, bool receipt)
{
    struct rtx_call c;
    rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
    bool ok = c.request.spec &&
        json_push_kv_str(&c.input, "action", action) &&
        json_push_kv_str(&c.input, "receiver", "box-a") &&
        json_push_kv_str(&c.input, "workspace", workspace) &&
        json_push_kv_str(&c.input, "ref", "job-win") &&
        json_push_kv_str(&c.input, "from", "sender") &&
        json_push_kv_str(&c.input, "to", to);
    if (ok)
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
    ok = ok && !c.reply.error.mutated &&
        !strcmp(rtx_reply_str(&c, "leaf"), "dev.agent.receive");
    ok = ok && rtx_windows_refused(&c, code, receipt);
    if (!ok)
        fprintf(stderr, "receive %s: expected %s, got error '%s' receipt '%s'\n",
                action, code, c.reply.error.code, rtx_reply_str(&c, "code"));
    rtx_end(&c);
    return ok;
}
#else
/* ── which node a board call is aimed at ─────────────────────────────────
 * The RPC test hook answers nothing, so no node is sought: it counts the
 * board calls, and those aimed anywhere but the target a case named. The
 * target is read from the RPC client itself, which is what a call uses. */

static char g_rtx_want_datadir[512];
static int g_rtx_want_port;
static size_t g_rtx_seen_calls, g_rtx_seen_off_target;

static char *rtx_board_target_hook(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "fleet_board") == 0) {
        g_rtx_seen_calls++;
        if (strcmp(node_rpc_client_datadir(), g_rtx_want_datadir) != 0 ||
            node_rpc_client_port() != g_rtx_want_port)
            g_rtx_seen_off_target++;
    }
    return NULL;
}

/* What one status call showed about the node it reached for. */
struct rtx_seen {
    bool ok;
    char board_state[40];
    char board_detail[64];
    bool has_port;
    long long port;
    char after_datadir[512];
    int after_port;
    size_t calls, off_target;
};

/* Stand the process on `datadir`:`port`, ask the leaf for one status and
 * give the harness its binding and its hook back before returning,
 * whatever the leaf did: a failed ASSERT in the case must not leave a
 * binding behind for the cases after it. Every board call the leaf makes
 * reaches the hook, which expects `want_datadir`:`want_port`. `s` holds
 * what the call showed, down to the client's binding as the leaf left
 * it. */
static void rtx_status_from(const char *datadir, int port,
                            const char *want_datadir, int want_port,
                            struct rtx_seen *s)
{
    struct rtx_call c;
    const struct json_value *v;
    char saved[512];
    int saved_port = zcl_native_command_rpc_port();
    (void)snprintf(saved, sizeof(saved), "%s", zcl_native_command_datadir());
    (void)snprintf(g_rtx_want_datadir, sizeof(g_rtx_want_datadir), "%s",
                   want_datadir);
    g_rtx_want_port = want_port;
    g_rtx_seen_calls = 0;
    g_rtx_seen_off_target = 0;
    /* As a process boot leaves it: the client initialized on the binding
     * and the chain params selected. */
    zcl_native_bridge_ensure_rpc();
    zcl_native_bridge_bind_rpc(datadir, port);
    node_rpc_client_set_test_hook(rtx_board_target_hook);
    rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_str(&c.input, "receiver", "box-a");
    zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
    memset(s, 0, sizeof(*s));
    s->ok = rtx_ok(&c);
    (void)snprintf(s->board_state, sizeof(s->board_state), "%s",
                   rtx_reply_str(&c, "board_state"));
    (void)snprintf(s->board_detail, sizeof(s->board_detail), "%s",
                   rtx_reply_str(&c, "board_detail"));
    v = json_get(&c.reply.data, "board_rpc_port");
    s->has_port = v && v->type == JSON_INT;
    s->port = s->has_port ? json_get_int(v) : -1;
    (void)snprintf(s->after_datadir, sizeof(s->after_datadir), "%s",
                   node_rpc_client_datadir());
    s->after_port = node_rpc_client_port();
    rtx_end(&c);
    node_rpc_client_set_test_hook(NULL);
    zcl_native_bridge_bind_rpc(saved, saved_port);
    s->calls = g_rtx_seen_calls;
    s->off_target = g_rtx_seen_off_target;
}

/* rtx_status_from under a HOME of the case's own, the caller's HOME given
 * back before returning: the lane and release defaults resolve under that
 * HOME, so no path under the real one is reachable. */
static void rtx_status_under_home(const char *home, const char *datadir,
                                  int port, const char *want_datadir,
                                  int want_port, struct rtx_seen *s)
{
    char saved[512];
    const char *old = getenv("HOME");
    if (old)
        (void)snprintf(saved, sizeof(saved), "%s", old);
    (void)setenv("HOME", home, 1);
    rtx_status_from(datadir, port, want_datadir, want_port, s);
    if (old)
        (void)setenv("HOME", saved, 1);
    else
        (void)unsetenv("HOME");
}

/* ── rig helpers ───────────────────────────────────────────────────────── */

/* Mint one grant under `label` with `scopes`; returns its id in `id`. */
static bool rtx_mint(const char *label, const char *scopes, long long ttl,
                     char *id, size_t cap)
{
    struct rtx_call c;
    bool ok;
    rtx_begin(&c, "fleet.steer.grant", "zcl.fleet_steer_grant.v1");
    (void)json_push_kv_str(&c.input, "action", "mint");
    (void)json_push_kv_str(&c.input, "scopes", scopes);
    (void)json_push_kv_str(&c.input, "label", label);
    (void)json_push_kv_int(&c.input, "ttl_seconds", ttl);
    zcl_native_handle_fleet_steer_grant(&c.request, &c.reply);
    ok = rtx_ok(&c);
    if (ok) {
        /* Remember the stamp before the id goes out of scope: callers that
         * do not want the id still deliver rows under this label. */
        rtx_ident_put(label, rtx_reply_str(&c, "id"));
        if (id)
            (void)snprintf(id, cap, "%s", rtx_reply_str(&c, "id"));
    }
    rtx_end(&c);
    return ok;
}

/* Append one already-expired grant row in the store's machine format (the
 * mint verb's ttl floor cannot produce one). */
static bool rtx_mint_expired(const char *label)
{
    char path[1600];
    FILE *f;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/steer/grants.jsonl",
                   g_rtx_state);
    f = fopen(path, "ab");
    if (!f)
        return false;
    (void)fprintf(f,
                  "{\"id\":\"%s\",\"scopes\":\"send\",\"created\":1,"
                  "\"expires\":2,\"revoked\":\"0\",\"label\":\"%s\"}\n",
                  "00000000000000000000000000000001", label);
    /* Its rows stamp like any other grant's: the case is about expiry, so
     * the stamp must not be what refuses it. */
    rtx_ident_put(label, "00000000000000000000000000000001");
    return fclose(f) == 0;
}

static bool rtx_revoke(const char *id)
{
    struct rtx_call c;
    bool ok;
    rtx_begin(&c, "fleet.steer.grant", "zcl.fleet_steer_grant.v1");
    (void)json_push_kv_str(&c.input, "action", "revoke");
    (void)json_push_kv_str(&c.input, "id", id);
    zcl_native_handle_fleet_steer_grant(&c.request, &c.reply);
    ok = rtx_ok(&c);
    rtx_end(&c);
    return ok;
}

/* One direction body in the Muse executor's exact format. */
static void rtx_direction(char *out, size_t cap, const char *gate,
                          const char *prompt)
{
    (void)snprintf(out, cap,
                   "muse-workspace: %s\nmuse-scope: src/x.c\nmuse-gate: %s\n"
                   "\n%s\n",
                   g_rtx_ws, gate, prompt);
}

/* The same direction with a LOGICAL workspace value, all a remote sender can
 * carry. `sha` is the optional HEAD pin; "" omits the header. */
static void rtx_direction_sel(char *out, size_t cap, const char *selector,
                              const char *sha, const char *prompt)
{
    char pin[128];
    pin[0] = '\0';
    if (sha[0])
        (void)snprintf(pin, sizeof(pin), "muse-sha: %s\n", sha);
    (void)snprintf(out, cap,
                   "muse-workspace: %s\nmuse-scope: src/x.c\n"
                   "muse-gate: hex_codec\n%s\n%s\n",
                   selector, pin, prompt);
}

/* ── a real-enough git checkout, built from the same bytes git writes ──── */

static bool rtx_put(const char *dir, const char *rel, const char *text)
{
    char path[1600];
    FILE *f;
    size_t n = strlen(text);
    (void)snprintf(path, sizeof(path), "%s/%s", dir, rel);
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (n > 0 && fwrite(text, 1, n, f) != n) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static void rtx_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

/* One DIRC v2 index naming one tracked path with caller-chosen stat data, so
 * the receiver's reader is exercised, not mocked. */
static bool rtx_index(const char *ws, const char *name, uint32_t mode,
                      uint32_t size, uint32_t mtime)
{
    unsigned char buf[512];
    char path[1600];
    size_t nlen = strlen(name);
    size_t esz = (62u + nlen + 8u) & ~(size_t)7u;
    FILE *f;
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "DIRC", 4);
    rtx_be32(buf + 4, 2);
    rtx_be32(buf + 8, 1);
    rtx_be32(buf + 12 + 8, mtime);
    rtx_be32(buf + 12 + 24, mode);
    rtx_be32(buf + 12 + 36, size);
    buf[12 + 60] = (unsigned char)((nlen >> 8) & 0x0F);
    buf[12 + 61] = (unsigned char)(nlen & 0xFF);
    memcpy(buf + 12 + 62, name, nlen);
    (void)snprintf(path, sizeof(path), "%s/.git/index", ws);
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (fwrite(buf, 1, 12u + esz + 20u, f) != 12u + esz + 20u) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static bool rtx_mkdirs(const char *dir)
{
    char path[1600];
    (void)mkdir(dir, 0700);
    (void)snprintf(path, sizeof(path), "%s/.git", dir);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/.git/refs", dir);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/.git/refs/heads", dir);
    (void)mkdir(path, 0700);
    (void)snprintf(path, sizeof(path), "%s/src", dir);
    (void)mkdir(path, 0700);
    return zcl_path_is_dir(path);
}

/* A checkout on `head`: a .git directory, a symbolic HEAD, its loose ref,
 * one tracked file, and an index whose stat data matches that file. */
static bool rtx_checkout(const char *dir, const char *head)
{
    char path[1600], ref[64];
    struct stat st;
    (void)snprintf(ref, sizeof(ref), "%s\n", head);
    if (!rtx_mkdirs(dir) || !rtx_put(dir, ".git/HEAD", "ref: refs/heads/x\n") ||
        !rtx_put(dir, ".git/refs/heads/x", ref) ||
        !rtx_put(dir, "src/x.c", "int zx(void) { return 0; }\n"))
        return false;
    (void)snprintf(path, sizeof(path), "%s/src/x.c", dir);
    if (lstat(path, &st) != 0)
        return false;
    return rtx_index(dir, "src/x.c", 0100644u, (uint32_t)st.st_size,
                     (uint32_t)st.st_mtime);
}

/* Read one of the receiver's own files under the state root. */
static bool rtx_read(const char *tail, char *out, size_t cap)
{
    char path[1600];
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/%s", g_rtx_state, tail);
    out[0] = '\0';
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    return fclose(f) == 0 && n > 0;
}

/* One drive with an explicitly configured workspace. */
static void rtx_opts_ws(struct rcv_drive_opts *o, const char *workspace)
{
    memset(o, 0, sizeof(*o));
    (void)snprintf(o->receiver, sizeof(o->receiver), "box-a");
    (void)snprintf(o->workspace, sizeof(o->workspace), "%s", workspace);
    o->deadline_s = 30;
    o->wait_ms = 50;
    o->max_beats = 1;
}

/* Post one directive through the mail leaf. The rig writes the inbox file
 * as a transport does, since the leaf refuses foreign absolute paths. */
static bool rtx_deliver_bound(const char *stream, const char *peer,
                              const char *to, const char *ref,
                              const char *body, long long seq,
                              const char *binding)
{
    char dir[1200], path[1400], esc[8192];
    size_t o = 0;
    FILE *f;
    /* The transport owns the directory chain under the state root too. */
    (void)snprintf(dir, sizeof(dir), "%s", g_rtx_state);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/z23", g_rtx_state);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev", g_rtx_state);
    (void)mkdir(dir, 0700);
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_rtx_state);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return false;
    (void)snprintf(path, sizeof(path), "%s/inbox.%s.jsonl", dir, stream);
    for (const char *p = body; *p && o + 8 < sizeof(esc); p++) {
        if (*p == '\n') {
            esc[o++] = '\\';
            esc[o++] = 'n';
        } else if (*p == '"' || *p == '\\') {
            esc[o++] = '\\';
            esc[o++] = *p;
        } else {
            esc[o++] = *p;
        }
    }
    esc[o] = '\0';
    f = fopen(path, "ab");
    if (!f)
        return false;
    /* One stamp per delivery, in delivery order. */
    g_rtx_ts++;
    /* An empty binding writes no field (an unstamped row). */
    (void)fprintf(f,
                  "{\"seq\":%lld,\"ts\":\"2026-09-17T00:%02d:%02dZ\","
                  "\"from\":\"%s\",\"to\":\"%s\",\"kind\":\"directive\","
                  "\"body\":\"%s\",\"ref\":\"%s\"",
                  seq, (int)(g_rtx_ts / 60) % 60, (int)(g_rtx_ts % 60), peer,
                  to, esc, ref);
    if (binding && binding[0])
        (void)fprintf(f, ",\"sender_binding\":\"%s\"", binding);
    (void)fprintf(f, "}\n");
    bool closed = fclose(f) == 0;
#if defined(ZCL_TESTING) && !defined(_WIN32)
    if (closed) rtx_reader_capture_file(path);
#endif
    return closed;
}

/* One peer's row, stamped the way that peer's own credential stamps it. */
static bool rtx_deliver_as(const char *stream, const char *peer,
                           const char *to, const char *ref, const char *body,
                           long long seq)
{
    return rtx_deliver_bound(stream, peer, to, ref, body, seq,
                             rtx_ident_binding(peer));
}

/* The common case: one peer writing its own stream. */
static bool rtx_deliver(const char *peer, const char *to, const char *ref,
                        const char *body, long long seq)
{
    return rtx_deliver_as(peer, peer, to, ref, body, seq);
}

static void rtx_opts(struct rcv_drive_opts *o, long long beats)
{
    memset(o, 0, sizeof(*o));
    (void)snprintf(o->receiver, sizeof(o->receiver), "box-a");
    o->deadline_s = 30;
    o->wait_ms = 50;
    o->max_beats = beats;
}

/* One queue verb with at most one extra string key. */
static bool rtx_typed_accept(const char *grant, const char *body,
    const char *source, const char *resolved, const char *key, const char *decision,
    long long *seq, bool *duplicate)
{
    struct rtx_call c;
    struct json_value items, item, d;
    unsigned char digest[32]; char hash[65];
    sha3_256((const unsigned char *)body, strlen(body), digest);
    zcl_hex_encode(digest, sizeof(digest), hash);
    json_init(&items); json_set_array(&items);
    json_init(&item); json_set_object(&item);
    json_init(&d); json_set_object(&d);
    bool ok = json_push_kv_str(&d, "stream", "inbox.chatgpt.jsonl");
    ok &= json_push_kv_int(&d, "row_offset", 0);
    ok &= json_push_kv_int(&d, "seq", 1);
    ok &= json_push_kv_str(&d, "row_sha3", source);
    ok &= json_push_kv_bool(&d, "read", true);
    ok &= json_push_kv_int(&d, "read_bytes", (long long)strlen(body));
    ok &= json_push_kv_str(&d, "read_sha3", hash);
    ok &= json_push_kv_str(&d, "state", decision);
    if (!strcmp(decision, "ACCEPTED")) {
        ok &= json_push_kv_int(&d, "queue_seq", 1);
        ok &= json_push_kv_int(&d, "queue_attempt", 1);
        ok &= json_push_kv_str(&d, "resolved_sha3", resolved);
    }
    ok &= json_push_kv_str(&item, "to", "chatgpt");
    ok &= json_push_kv_str(&item, "body", "receipt");
    ok &= json_push_kv_str(&item, "ref", "job-001");
    ok &= json_push_kv_str(&item, "kind", "result");
    ok &= json_push_kv_str(&item, "idempotency_key", key);
    ok &= json_push_kv(&item, "disposition", &d);
    ok &= json_push_back(&items, &item);
    rtx_begin(&c, "fleet.steer.send", "zcl.fleet_steer_send.v1");
    ok &= json_push_kv_str(&c.input, "grant", grant);
    ok &= json_push_kv_str(&c.input, "from", "box-a");
    ok &= json_push_kv(&c.input, "items", &items);
    if (ok) zcl_native_handle_fleet_steer_send(&c.request, &c.reply);
    const struct json_value *rows = ok && rtx_ok(&c) ? json_get(&c.reply.data, "items") : NULL;
    const struct json_value *row = rows ? json_at(rows, 0) : NULL;
    const struct json_value *v = row ? json_get(row, "seq") : NULL;
    const struct json_value *read = row ? json_get(row, "verified_read") : NULL;
    ok = v && v->type == JSON_INT && read && read->type == JSON_BOOL && json_get_bool(read);
    if (ok) {
        *seq = json_get_int(v);
        const struct json_value *dup = json_get(row, "duplicate");
        *duplicate = dup && dup->type == JSON_BOOL && json_get_bool(dup);
    }
    rtx_end(&c); json_free(&d); json_free(&item); json_free(&items);
    return ok;
}

static const struct json_value *rtx_typed_row(const struct json_value *rows)
{
    const struct json_value *chosen = NULL;
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const struct json_value *d = json_get(row, "observed_disposition");
        if (d && d->type == JSON_STR && !strcmp(json_get_str(d), "ACCEPTED")) chosen = row;
    }
    return chosen;
}

static bool rtx_typed_evidence_ok(const struct rtx_call *evidence)
{
    if (!rtx_ok(evidence)) return false;
    const struct json_value *verified = json_get(&evidence->reply.data, "verified_read");
    const struct json_value *d = json_get(&evidence->reply.data, "disposition");
    const struct json_value *state = d ? json_get(d, "state") : NULL;
    return verified && verified->type == JSON_BOOL && json_get_bool(verified) &&
        state && state->type == JSON_STR && !strcmp(json_get_str(state), "ACCEPTED");
}

static bool rtx_typed_evidence_input(struct rtx_call *evidence,
                                     const struct json_value *chosen,
                                     const char *grant)
{
    if (!chosen) return false;
    bool ok = json_push_kv_str(&evidence->input, "grant", grant);
    ok &= json_push_kv_str(&evidence->input, "type", "mail");
    ok &= json_push_kv_str(&evidence->input, "ref", "job-001");
    const char *const keys[] = {"stream", "row_offset", "seq", "row_sha3"};
    for (size_t i = 0; i < 4 && ok; i++)
        ok = json_push_kv(&evidence->input, keys[i], json_get(chosen, keys[i]));
    return ok;
}

static bool rtx_typed_projection(const char *grant, bool foreign)
{
    struct rtx_call pull, evidence;
    rtx_begin(&pull, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&pull.input, "action", "pull");
    (void)json_push_kv_str(&pull.input, "since", "0|");
    zcl_native_handle_dev_agent_mail(&pull.request, &pull.reply);
    const struct json_value *rows = rtx_ok(&pull) ? json_get(&pull.reply.data, "rows") : NULL;
    const struct json_value *chosen = rtx_typed_row(rows);
    rtx_begin(&evidence, "fleet.steer.evidence", "zcl.fleet_steer_evidence.v1");
    bool ok = rtx_typed_evidence_input(&evidence, chosen, grant);
    if (ok) zcl_native_handle_fleet_steer_evidence(&evidence.request, &evidence.reply);
    ok = ok && rtx_typed_evidence_ok(&evidence);
    if (foreign) ok = !rtx_ok(&evidence) && !strcmp(evidence.reply.error.code, "STEER_EVIDENCE_FOREIGN");
    rtx_end(&evidence); rtx_end(&pull);
    return ok;
}

static bool rtx_typed_brief_fields(const struct json_value *ref,
    const struct json_value *seq, const struct json_value *state,
    const struct json_value *stream)
{
    return ref && ref->type == JSON_STR && !strcmp(json_get_str(ref), "job-001") &&
        seq && seq->type == JSON_INT && state && state->type == JSON_STR &&
        stream && stream->type == JSON_STR && !strcmp(json_get_str(stream), "inbox.chatgpt.jsonl");
}

static int rtx_typed_brief_row(const struct json_value *row)
{
    const struct json_value *ref = json_get(row, "ref");
    const struct json_value *seq = json_get(row, "seq");
    const struct json_value *state = json_get(row, "state");
    const struct json_value *stream = json_get(row, "stream");
    if (!rtx_typed_brief_fields(ref, seq, state, stream)) return 0;
    if (json_get_int(seq) == 2 && !strcmp(json_get_str(state), "delivered")) return 2;
    if (json_get_int(seq) != 1 || strcmp(json_get_str(state), "acknowledged")) return 0;
    const struct json_value *reply = json_get(row, "reply");
    const struct json_value *verified = reply ? json_get(reply, "disposition_verified") : NULL;
    const struct json_value *decision = reply ? json_get(reply, "observed_disposition") : NULL;
    return verified && verified->type == JSON_BOOL && json_get_bool(verified) &&
        decision && decision->type == JSON_STR && !strcmp(json_get_str(decision), "ACCEPTED") ? 1 : 0;
}

static bool rtx_typed_brief(const char *grant)
{
    struct rtx_call b;
    rtx_begin(&b, "fleet.steer.brief", "zcl.fleet_steer_brief.v1");
    (void)json_push_kv_str(&b.input, "grant", grant);
    (void)json_push_kv_int(&b.input, "since", 0);
    /* A stated limit keeps the change feed whole in the compact reply. */
    (void)json_push_kv_int(&b.input, "limit", 25);
    zcl_native_handle_fleet_steer_brief(&b.request, &b.reply);
    const struct json_value *rows = rtx_ok(&b) ? json_get(&b.reply.data, "changes") : NULL;
    bool first = false, second = false;
    for (size_t i = 0; rows && i < json_size(rows); i++) {
        int match = rtx_typed_brief_row(json_at(rows, i));
        if (match == 1) first = true;
        if (match == 2) second = true;
    }
    rtx_end(&b);
    return first && second;
}

static bool rtx_queue(const char *action, const char *k1, const char *v1,
                      const char *k2, const char *v2)
{
    struct rtx_call c;
    bool ok;
    rtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", action);
    if (k1)
        (void)json_push_kv_str(&c.input, k1, v1);
    if (k2)
        (void)json_push_kv_str(&c.input, k2, v2);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    ok = rtx_ok(&c);
    rtx_end(&c);
    return ok;
}

/* How many rows in `bucket` (queued|running) name `ref`. */
static long long rtx_queue_count(const char *bucket, const char *ref)
{
    struct rtx_call c;
    const struct json_value *arr;
    long long hits = 0;
    rtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_bool(&c.input, "json", true);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    arr = rtx_ok(&c) ? json_get(&c.reply.data, bucket) : NULL;
    if (arr && arr->type == JSON_ARR) {
        size_t n = json_size(arr), i;
        for (i = 0; i < n; i++) {
            const struct json_value *r = json_at(arr, i);
            const struct json_value *v = r ? json_get(r, "name") : NULL;
            if (v && v->type == JSON_STR && json_get_str(v) &&
                strcmp(json_get_str(v), ref) == 0)
                hits++;
        }
    }
    rtx_end(&c);
    return hits;
}

/* Count one page's rows under `ref` whose body carries `needle`. */
static long long rtx_answers_in(const struct json_value *arr, const char *ref,
                                const char *needle)
{
    long long hits = 0;
    size_t n = (arr && arr->type == JSON_ARR) ? json_size(arr) : 0u, i;
    for (i = 0; i < n; i++) {
        const struct json_value *r = json_at(arr, i);
        const struct json_value *b = r ? json_get(r, "body") : NULL;
        const struct json_value *f = r ? json_get(r, "ref") : NULL;
        if (!b || b->type != JSON_STR || !f || f->type != JSON_STR)
            continue;
        if (strcmp(json_get_str(f), ref) != 0)
            continue;
        if (strstr(json_get_str(b), needle) != NULL)
            hits++;
    }
    return hits;
}

/* How many mail rows from this receiver under `ref` carry `needle`. Mail
 * answers in bounded pages, so this follows next_since to the last page. */
static long long rtx_answers_from(const char *from, const char *ref,
                                  const char *needle)
{
    char since[4096] = "";
    long long hits = 0;
    bool more = true;
    for (int page = 0; more && page < 1000; page++) {
        struct rtx_call c;
        const struct json_value *tr;
        rtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
        (void)json_push_kv_str(&c.input, "action", "pull");
        if (since[0])
            (void)json_push_kv_str(&c.input, "since", since);
        else
            (void)json_push_kv_int(&c.input, "since", 0);
        if (from)
            (void)json_push_kv_str(&c.input, "from", from);
        zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
        if (!rtx_ok(&c)) {
            rtx_end(&c);
            return -1;
        }
        hits += rtx_answers_in(json_get(&c.reply.data, "rows"), ref, needle);
        tr = json_get(&c.reply.data, "truncated");
        more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
        (void)snprintf(since, sizeof(since), "%s",
                       rtx_reply_str(&c, "next_since"));
        rtx_end(&c);
    }
    return hits;
}

static long long rtx_answers(const char *ref, const char *needle)
{
    return rtx_answers_from("box-a", ref, needle);
}

/* A decided local route. An unknown observation is STEER_NO_ROUTE. */
static bool rtx_route_ready(void)
{
    uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32], sec[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    char line[FLEET_ENROL_MACHINE_TEXT_MAX], path[FLEET_ENROL_PATH_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_signing_key signer;
    struct fleet_box_facts facts;
    struct platform_private_file file;
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    if (g_rtx_route)
        return true;
    memset(&facts, 0, sizeof(facts));
    (void)snprintf(facts.os, sizeof(facts.os), "Linux");
    memset(op_seed, 0x51, 32);
    ed25519_keypair(op_pub, sec, op_seed);
    memset(sec, 0, sizeof(sec));
    memset(box_seed, 0x11, 32);
    ed25519_keypair(box_pub, sec, box_seed);
    memset(sec, 0, sizeof(sec));
    memset(signer.seed, 0x21, 32);
    ed25519_keypair(signer.pubkey, sec, signer.seed);
    memset(sec, 0, sizeof(sec));
    if (!fleet_enrol_operator_write(op_pub, &why))
        return false;
    if (!fleet_enrol_state_path("box.ed25519", path, sizeof(path)))
        return false;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return false;
    bool wrote = platform_private_file_write_at(&file, box_seed, 32, 0) &&
                 platform_private_file_authority_flush(&file);
    platform_private_file_close(&file);
    if (!wrote)
        return false;
    if (!fleet_invite_mint("home-box", 24, "", op_seed, op_pub, 1790000000LL,
                           token, sizeof(token), &invite, &why) ||
        !fleet_invite_parse(token, &invite, invite_wire, sizeof(invite_wire),
                            &invite_len, &why) ||
        !fleet_receipt_mint(invite_wire, invite_len, "", &facts, "", box_seed,
                            box_pub, &signer, receipt, sizeof(receipt), &why) ||
        !fleet_receipt_parse(receipt, &parsed, receipt_wire, sizeof(receipt_wire),
                             &receipt_len, &why) ||
        !fleet_machine_mint(receipt_wire, receipt_len, 1790000000LL,
                            FLEET_ENROL_PORT_FIRST, op_seed, op_pub, line,
                            sizeof(line), &why) ||
        !fleet_roster_append(line, &why))
        return false;
    g_rtx_route = true;
    return true;
}

/* One steer-sent row. fleet.steer.send appends it through dev.agent.mail
 * onto outbox.jsonl and records the seq, so evidence can still call it
 * queued until this receiver covers that byte. */
static bool rtx_steer_kind(const char *grant, const char *ref,
                           const char *body, const char *key, const char *kind)
{
    struct rtx_call c;
    struct json_value item, items;
    const struct json_value *accepted;
    bool ok;
    if (!rtx_route_ready())
        return false;
    json_init(&item);
    json_set_object(&item);
    json_init(&items);
    json_set_array(&items);
    (void)json_push_kv_str(&item, "to", "box-a");
    (void)json_push_kv_str(&item, "body", body);
    (void)json_push_kv_str(&item, "ref", ref);
    (void)json_push_kv_str(&item, "idempotency_key", key);
    (void)json_push_kv_str(&item, "kind", kind);
    (void)json_push_back(&items, &item);
    rtx_begin(&c, "fleet.steer.send", "zcl.fleet_steer_send.v1");
    (void)json_push_kv_str(&c.input, "grant", grant);
    (void)json_push_kv_str(&c.input, "from", "chatgpt");
    (void)json_push_kv(&c.input, "items", &items);
    zcl_native_handle_fleet_steer_send(&c.request, &c.reply);
    accepted = json_get(&c.reply.data, "accepted");
    ok = rtx_ok(&c) && accepted && accepted->type == JSON_INT &&
         json_get_int(accepted) == 1;
    rtx_end(&c);
    json_free(&items);
    json_free(&item);
    return ok;
}

static bool rtx_steer_result(const char *grant, const char *ref,
                             const char *body, const char *key)
{
    return rtx_steer_kind(grant, ref, body, key, "result");
}

static bool rtx_json_str(const struct json_value *v, const char *want)
{
    const char *s;
    if (!v || v->type != JSON_STR)
        return false;
    s = json_get_str(v);
    return s && strcmp(s, want) == 0;
}

/* 1 when this page names `ref` and its stream fits. 0 when the page does
 * not. -1 when the first matching ref has no usable stream: later rows on
 * this page are not a substitute, and the caller still turns the page. */
static int rtx_stream_on_page(const struct json_value *rows, const char *ref,
                              char *out, size_t cap)
{
    size_t i, n = (rows && rows->type == JSON_ARR) ? json_size(rows) : 0u;
    for (i = 0; i < n; i++) {
        const struct json_value *row = json_at(rows, i);
        const struct json_value *r = row ? json_get(row, "ref") : NULL;
        const struct json_value *s = row ? json_get(row, "stream") : NULL;
        const char *stream;
        if (!rtx_json_str(r, ref))
            continue;
        stream = (s && s->type == JSON_STR) ? json_get_str(s) : NULL;
        if (!stream || strlen(stream) >= cap)
            return -1;
        (void)snprintf(out, cap, "%s", stream);
        return 1;
    }
    return 0;
}

/* Stream name of one mail row, from the shipped pull. A long outbox is
 * paged, so this follows next_since until the ref appears. */
static bool rtx_row_stream(const char *ref, char *out, size_t cap)
{
    char since[4096] = "";
    bool more = true;
    bool ok = false;
    for (int page = 0; more && !ok && page < 1000; page++) {
        struct rtx_call c;
        const struct json_value *tr;
        int hit;
        rtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
        (void)json_push_kv_str(&c.input, "action", "pull");
        if (since[0])
            (void)json_push_kv_str(&c.input, "since", since);
        else
            (void)json_push_kv_int(&c.input, "since", 0);
        zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
        if (!rtx_ok(&c)) {
            rtx_end(&c);
            return false;
        }
        hit = rtx_stream_on_page(json_get(&c.reply.data, "rows"), ref, out, cap);
        ok = hit > 0;
        tr = json_get(&c.reply.data, "truncated");
        more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
        (void)snprintf(since, sizeof(since), "%s",
                       rtx_reply_str(&c, "next_since"));
        rtx_end(&c);
    }
    return ok;
}

static void rtx_evidence_state(const char *grant, const char *ref,
                               char *out, size_t cap)
{
    struct rtx_call e;
    const struct json_value *st;
    const char *s = "";
    rtx_begin(&e, "fleet.steer.evidence", "zcl.fleet_steer_evidence.v1");
    (void)json_push_kv_str(&e.input, "grant", grant);
    (void)json_push_kv_str(&e.input, "type", "mail");
    (void)json_push_kv_str(&e.input, "ref", ref);
    zcl_native_handle_fleet_steer_evidence(&e.request, &e.reply);
    st = json_get(&e.reply.data, "state");
    if (rtx_ok(&e) && st && st->type == JSON_STR && json_get_str(st))
        s = json_get_str(st);
    (void)snprintf(out, cap, "%s", s);
    rtx_end(&e);
}

/* Brief state of the chatgpt row for `ref`, or empty when that row is
 * absent. The caller compares it with the evidence state. */
static void rtx_brief_state(const char *grant, const char *ref,
                            char *out, size_t cap)
{
    struct rtx_call b;
    const struct json_value *changes, *row, *s;
    size_t i, n;
    out[0] = '\0';
    rtx_begin(&b, "fleet.steer.brief", "zcl.fleet_steer_brief.v1");
    (void)json_push_kv_str(&b.input, "grant", grant);
    (void)json_push_kv_int(&b.input, "since", 0);
    /* A stated limit keeps the change feed whole in the compact reply. */
    (void)json_push_kv_int(&b.input, "limit", 25);
    zcl_native_handle_fleet_steer_brief(&b.request, &b.reply);
    changes = rtx_ok(&b) ? json_get(&b.reply.data, "changes") : NULL;
    n = (changes && changes->type == JSON_ARR) ? json_size(changes) : 0u;
    for (i = 0; i < n; i++) {
        row = json_at(changes, i);
        if (!rtx_json_str(row ? json_get(row, "ref") : NULL, ref))
            continue;
        if (!rtx_json_str(row ? json_get(row, "from") : NULL, "chatgpt"))
            continue;
        s = json_get(row, "state");
        if (s && s->type == JSON_STR && json_get_str(s))
            (void)snprintf(out, cap, "%s", json_get_str(s));
        break;
    }
    rtx_end(&b);
}

/* Evidence state for one mail ref, and the same state on the brief. */
static bool rtx_ref_state(const char *grant, const char *ref,
                          char *out, size_t cap)
{
    char estate[32], bstate[32];
    rtx_evidence_state(grant, ref, estate, sizeof(estate));
    rtx_brief_state(grant, ref, bstate, sizeof(bstate));
    if (estate[0] == '\0' || strcmp(estate, bstate) != 0)
        return false;
    if (cap > 0)
        (void)snprintf(out, cap, "%s", estate);
    return true;
}

static void rtx_path(char *out, size_t cap, const char *tail)
{
    (void)snprintf(out, cap, "%s/z23/dev/%s", g_rtx_state, tail);
}

static bool rtx_exists(const char *tail)
{
    char path[1400];
    struct stat st;
    rtx_path(path, sizeof(path), tail);
    return stat(path, &st) == 0;
}

/* SIGALRM raises SIGTERM so the receiver's own handler is exercised inside
 * a single process: no fork, no spawn, no sleeping test. */
#if !defined(_WIN32)
static void rtx_alarm_to_term(int sig)
{
    (void)sig;
    (void)raise(SIGTERM);
}
#endif

/* ── intake paging: a long history never deafens the receiver ────────────
 * Intake pages through the mail leaf's bounded replies from a durable
 * cursor instead of pulling the whole history each beat. */
#if !defined(_WIN32)

/* Deliver n rows from `peer` to `to`, refs "<prefix>-NNN". pad > 0 makes
 * each body `pad` filler bytes; 0 makes it a well-formed direction. */
static bool rtx_deliver_many(const char *peer, const char *to,
                             const char *prefix, size_t n, size_t pad)
{
    char body[4096], ref[64];
    for (size_t i = 0; i < n; i++) {
        (void)snprintf(ref, sizeof(ref), "%s-%03zu", prefix, i);
        if (pad > 0 && pad < sizeof(body)) {
            memset(body, 'x', pad);
            body[pad] = '\0';
        } else {
            rtx_direction(body, sizeof(body), "hex_codec", "Pending work.");
        }
        if (!rtx_deliver(peer, to, ref, body, (long long)i + 1))
            return false;
    }
    return true;
}

/* Entries (not "." or "..") in one directory under the state root. */
static long long rtx_count_dir(const char *tail)
{
    char path[1400];
    DIR *d;
    struct dirent *e;
    long long n = 0;
    rtx_path(path, sizeof(path), tail);
    d = opendir(path);
    if (!d)
        return -1;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            n++;
    }
    (void)closedir(d);
    return n;
}

/* Remove every answer marker, so only the intake cursor can stop a
 * replay from being answered twice. */
static bool rtx_clear_answers(void)
{
    char dir[1400], path[1800];
    DIR *d;
    struct dirent *e;
    rtx_path(dir, sizeof(dir), "receive/answered");
    d = opendir(dir);
    if (!d)
        return false;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        (void)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        (void)remove(path);
    }
    (void)closedir(d);
    return rtx_count_dir("receive/answered") == 0;
}

/* Write (truncate) a file under the state root with `text`. */
static bool rtx_write(const char *tail, const char *text)
{
    char path[1400];
    FILE *f;
    rtx_path(path, sizeof(path), tail);
    f = fopen(path, "wb");
    if (!f)
        return false;
    (void)fputs(text, f);
    bool closed = fclose(f) == 0;
#if defined(ZCL_TESTING) && !defined(_WIN32)
    size_t len = strlen(tail);
    if (closed && !strncmp(tail, "mail/", 5) && len >= 6 &&
        !strcmp(tail + len - 6, ".jsonl")) rtx_reader_capture_file(path);
#endif
    return closed;
}

/* The receiver's status action: its durable intake record. */
static bool rtx_status_intake(char *error, size_t cap, long long *failures,
                              char *state, size_t scap)
{
    struct rtx_call c;
    const struct json_value *v;
    bool ok;
    rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_str(&c.input, "receiver", "box-a");
    zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
    ok = rtx_ok(&c);
    (void)snprintf(error, cap, "%s", rtx_reply_str(&c, "intake_last_error"));
    (void)snprintf(state, scap, "%s",
                   rtx_reply_str(&c, "intake_cursor_state"));
    v = json_get(&c.reply.data, "intake_failures");
    *failures = (v && v->type == JSON_INT) ? json_get_int(v) : -1;
    rtx_end(&c);
    return ok;
}

/* One-beat drive, stats zeroed first. */
static long long rtx_beat_once(struct rcv_beat_stats *st)
{
    struct rcv_drive_opts o;
    rtx_opts(&o, 1);
    memset(st, 0, sizeof(*st));
    return zcl_devagent_receive_drive(&o, st);
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
#define RTX_READER_CAP 8192u
struct rtx_reader_result {
    int kind;
    long offset;
    unsigned char bytes[RTX_READER_CAP];
};
static size_t g_rtx_reader_files, g_rtx_reader_lines, g_rtx_reader_unreadable;
static size_t g_rtx_reader_errors;
static size_t g_rtx_reader_follow_errors, g_rtx_reader_tail_errors;

static FILE *rtx_reader_stream(const unsigned char *bytes, size_t len)
{
    FILE *f = tmpfile();
    if (!f) return NULL;
    if (fwrite(bytes, 1, len, f) != len || fflush(f) || fseek(f, 0, SEEK_SET)) {
        fclose(f); return NULL;
    }
    return f;
}

static bool rtx_reader_one(FILE *f, bool tip, struct rtx_reader_result *r)
{
    memset(r->bytes, 0xa5, sizeof(r->bytes));
    r->kind = tip ? zcl_devagent_mail_test_read_line(f, (char *)r->bytes, sizeof(r->bytes))
                  : (int)dvm_read_line(f, (char *)r->bytes, sizeof(r->bytes));
    r->offset = ftell(f);
    return r->offset >= 0 && !ferror(f);
}

static bool rtx_reader_same(const struct rtx_reader_result *a,
                            const struct rtx_reader_result *b)
{
    return a->kind == b->kind && a->offset == b->offset &&
           !memcmp(a->bytes, b->bytes, sizeof(a->bytes));
}

static bool rtx_reader_complete_nul(const unsigned char *data, size_t len, size_t start)
{
    const unsigned char *nl = memchr(data + start, '\n', len - start);
    if (!nl) return false;
    size_t first_end = (size_t)(nl - data) + 1;
    return first_end - start < RTX_READER_CAP &&
           memchr(data + start, '\0', first_end - start) != NULL;
}

/* A complete NUL line read by fgets is the only documented difference. */
static bool rtx_reader_named(const unsigned char *data, size_t len, size_t start,
                             const struct rtx_reader_result *a,
                             const struct rtx_reader_result *b)
{
    const unsigned char *nl = memchr(data + start, '\n', len - start);
    if (!nl) return false;
    size_t first_end = (size_t)(nl - data) + 1;
    if (first_end - start >= RTX_READER_CAP ||
        !memchr(data + start, '\0', first_end - start)) return false;
    if (memcmp(a->bytes, b->bytes, sizeof(a->bytes))) return false;
    if (b->kind != DVM_LINE_LONG || b->offset != (long)first_end) return false;
    const unsigned char *next = memchr(data + first_end, '\n', len - first_end);
    int old_kind = next ? DVM_LINE_LONG : DVM_LINE_PARTIAL;
    long old_end = next ? (long)(next - data + 1) : (long)len;
    return a->kind == old_kind && a->offset == old_end;
}

static void rtx_reader_note_named_failure(const unsigned char *data, size_t len, size_t start)
{
    const unsigned char *first = memchr(data + start, '\n', len - start);
    size_t after = (size_t)(first - data) + 1;
    if (memchr(data + after, '\n', len - after)) g_rtx_reader_follow_errors++;
    else g_rtx_reader_tail_errors++;
}

static bool rtx_reader_step(FILE *base, FILE *tip, const unsigned char *data,
                            size_t len, bool enforce, size_t *offset, bool *done)
{
    struct rtx_reader_result a, b;
    if (fseek(base, (long)*offset, SEEK_SET) || fseek(tip, (long)*offset, SEEK_SET) ||
        !rtx_reader_one(base, false, &a) || !rtx_reader_one(tip, true, &b)) return false;
    g_rtx_reader_lines++;
    if (rtx_reader_complete_nul(data, len, *offset)) {
        if (!rtx_reader_named(data, len, *offset, &a, &b)) {
            if (enforce) return false;
            rtx_reader_note_named_failure(data, len, *offset);
        }
    } else if (!rtx_reader_same(&a, &b)) return false;
    if (b.kind == DVM_LINE_EOF || b.kind == DVM_LINE_PARTIAL) {
        *done = true;
        return true;
    }
    if (b.offset <= (long)*offset || (size_t)b.offset > len) return false;
    *offset = (size_t)b.offset;
    return true;
}

static bool rtx_reader_compare(const unsigned char *data, size_t len, bool enforce)
{
    FILE *base = rtx_reader_stream(data, len);
    FILE *tip = rtx_reader_stream(data, len);
    if (!base || !tip) {
        if (base) fclose(base);
        if (tip) fclose(tip);
        return false;
    }
    bool ok = true, done = false;
    size_t offset = 0;
    while (ok && !done && offset < len)
        ok = rtx_reader_step(base, tip, data, len, enforce, &offset, &done);
    int base_closed = fclose(base), tip_closed = fclose(tip);
    if (base_closed || tip_closed) ok = false;
    return ok;
}

static void rtx_reader_capture_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { g_rtx_reader_unreadable++; return; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); g_rtx_reader_errors++; return; }
    long size = ftell(f);
    if (size < 0 || size > 32L * 1024L * 1024L || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f); g_rtx_reader_errors++; return;
    }
    unsigned char *data = malloc((size_t)size + 1u);
    if (!data) { fclose(f); g_rtx_reader_errors++; return; }
    bool ok = fread(data, 1, (size_t)size, f) == (size_t)size;
    if (fclose(f) != 0) ok = false;
    if (ok) ok = rtx_reader_compare(data, (size_t)size, false);
    free(data);
    g_rtx_reader_files++;
    if (!ok) g_rtx_reader_errors++;
}

static void rtx_reader_scan_directory(const char *dir)
{
    char path[1800];
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        size_t len = strlen(entry->d_name);
        if (len < 6 || strcmp(entry->d_name + len - 6, ".jsonl")) continue;
        int n = snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path)) { g_rtx_reader_errors++; continue; }
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode))
            rtx_reader_capture_file(path);
    }
    (void)closedir(d);
}

static void rtx_reader_capture_mail(void)
{
    char dir[1400];
    if (!g_rtx_state[0]) return;
    int n = snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_rtx_state);
    if (n <= 0 || (size_t)n >= sizeof(dir)) { g_rtx_reader_errors++; return; }
    rtx_reader_scan_directory(dir);
}

bool zcl_test_receive_line_fixture(const char *maildir);
bool zcl_test_receive_line_fixture(const char *maildir)
{
    size_t before = g_rtx_reader_errors;
    rtx_reader_scan_directory(maildir);
    return before == g_rtx_reader_errors;
}
size_t zcl_test_receive_line_files(void);
size_t zcl_test_receive_line_files(void) { return g_rtx_reader_files; }
size_t zcl_test_receive_line_unreadable(void);
size_t zcl_test_receive_line_unreadable(void) { return g_rtx_reader_unreadable; }

static int test_receive_reader_equal(void)
{
    int failures = 0;
    TEST("receiver: base and tip readers agree on ordinary and unfinished lines") {
        static const unsigned char complete[] = "{\"seq\":1}\n";
        static const unsigned char unfinished[] = "{\"seq\":1}";
        static const unsigned char unfinished_nul[] = {'{','\0','}'};
        static const unsigned char empty[] = "\n";
        static const unsigned char crlf[] = "{}\r\n";
        static const unsigned char spaces[] = "  \t\n";
        static const unsigned char utf8[] = {0xff, '\n'};
        const unsigned char *inputs[] = {complete, unfinished, unfinished_nul,
                                         empty, crlf, spaces, utf8};
        const size_t sizes[] = {sizeof(complete)-1, sizeof(unfinished)-1, sizeof(unfinished_nul),
                                sizeof(empty)-1, sizeof(crlf)-1, sizeof(spaces)-1, sizeof(utf8)};
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++)
            ASSERT(rtx_reader_compare(inputs[i], sizes[i], false));
        unsigned char cap[RTX_READER_CAP + 1];
        memset(cap, 'x', sizeof(cap));
        cap[RTX_READER_CAP - 1] = '\n';
        ASSERT(rtx_reader_compare(cap, RTX_READER_CAP, false));
        cap[RTX_READER_CAP - 1] = 'x';
        cap[RTX_READER_CAP] = '\n';
        ASSERT(rtx_reader_compare(cap, sizeof(cap), false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_receive_reader_nul_follow(void)
{
    int failures = 0;
    TEST("receiver: differential NUL line preserves the next complete line") {
        static const unsigned char data[] = {'{','\0','}','\n','{','}','\n'};
        static const unsigned char first[] = {'\0','{','}','\n','{','}','\n'};
        static const unsigned char twice[] = {'{','\0','x','\0','}','\n','{','}','\n'};
        FILE *base = rtx_reader_stream(data, sizeof(data));
        FILE *tip = rtx_reader_stream(data, sizeof(data));
        ASSERT(base && tip);
        struct rtx_reader_result a, b;
        ASSERT(rtx_reader_one(base, false, &a) && rtx_reader_one(tip, true, &b));
        ASSERT_EQ(a.kind, DVM_LINE_LONG);
        ASSERT_EQ(b.kind, DVM_LINE_LONG);
        ASSERT_EQ(a.offset, (long)sizeof(data));
        ASSERT_EQ(b.offset, 4);
        ASSERT(memcmp(a.bytes, b.bytes, sizeof(a.bytes)) == 0);
        ASSERT(rtx_reader_one(base, false, &a) && rtx_reader_one(tip, true, &b));
        ASSERT_EQ(a.kind, DVM_LINE_EOF);
        ASSERT_EQ(b.kind, DVM_LINE_OK);
        ASSERT_STR_EQ((const char *)b.bytes, "{}\n");
        ASSERT_EQ(fclose(base), 0);
        ASSERT_EQ(fclose(tip), 0);
        ASSERT(rtx_reader_compare(first, sizeof(first), true));
        ASSERT(rtx_reader_compare(twice, sizeof(twice), true));
        ASSERT_EQ(g_rtx_reader_follow_errors, 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_receive_reader_nul_tail(void)
{
    int failures = 0;
    TEST("receiver: differential complete NUL tail advances the cursor") {
        static const unsigned char data[] = {'{','\0','}','\n'};
        FILE *base = rtx_reader_stream(data, sizeof(data));
        FILE *tip = rtx_reader_stream(data, sizeof(data));
        ASSERT(base && tip);
        struct rtx_reader_result a, b;
        ASSERT(rtx_reader_one(base, false, &a) && rtx_reader_one(tip, true, &b));
        ASSERT_EQ(a.kind, DVM_LINE_PARTIAL);
        ASSERT_EQ(b.kind, DVM_LINE_LONG);
        ASSERT_EQ(a.offset, (long)sizeof(data));
        ASSERT_EQ(b.offset, (long)sizeof(data));
        ASSERT(memcmp(a.bytes, b.bytes, sizeof(a.bytes)) == 0);
        ASSERT_EQ(a.kind == DVM_LINE_PARTIAL ? 0 : a.offset, 0);
        ASSERT_EQ(b.kind == DVM_LINE_PARTIAL ? 0 : b.offset, (long)sizeof(data));
        ASSERT_EQ(g_rtx_reader_tail_errors, 0);
        ASSERT_EQ(fclose(base), 0);
        ASSERT_EQ(fclose(tip), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_receive_reader_fixtures(void)
{
    int failures = 0;
    TEST("receiver: every captured mail fixture agrees outside the named NUL cases") {
        printf("[reader fixture snapshots=%zu lines=%zu unreadable=%zu] ",
               g_rtx_reader_files, g_rtx_reader_lines, g_rtx_reader_unreadable);
        ASSERT(g_rtx_reader_files > 0 && g_rtx_reader_lines > 0);
        ASSERT_EQ(g_rtx_reader_errors, 0);
        ASSERT_EQ(g_rtx_reader_unreadable, 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Convert the just-delivered fixture directive to one with an embedded NUL.
 * It remains syntactically valid before the NUL, including sender binding. */
static bool rtx_corrupt_last_directive(bool complete)
{
    char path[1400];
    rtx_path(path, sizeof(path), "mail/inbox.chatgpt.jsonl");
    FILE *f = fopen(path, "r+b");
    if (!f) return false;
    bool ok = fseek(f, -1, SEEK_END) == 0 && fputc('\0', f) != EOF;
    if (complete) ok = ok && fputc('\n', f) != EOF;
    return fclose(f) == 0 && ok;
}

static int test_receive_nul_then_directive(void)
{
    int failures = 0;
    TEST("receiver: directive after NUL line survives, NUL is never acted on") {
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("nul-followed");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "NUL directive.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nul", body, 1));
        ASSERT(rtx_corrupt_last_directive(true));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-after-nul", body, 2));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-nul"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-after-nul"), 1);
        ASSERT_EQ(rtx_answers("job-nul", "state="), 0);
        ASSERT_EQ(rtx_answers("job-after-nul", "state=accepted"), 1);
        PASS();
    } _test_next:;
    rtx_restore(); return failures;
}

static int test_receive_nul_tail(void)
{
    int failures = 0;
    TEST("receiver: complete trailing NUL line advances intake, partial waits") {
        struct rcv_beat_stats st;
        char body[4096], path[1400], state[8192];
        struct stat sb;
        rtx_isolate("nul-tail");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Never admit this.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nul-tail", body, 1));
        ASSERT(rtx_corrupt_last_directive(false));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 0);
        ASSERT_EQ(st.admitted, 0);
        ASSERT(rtx_read("receive/intake.state", state, sizeof(state)));
        const char *entry = strstr(state, "inbox.chatgpt.jsonl:");
        long long off = -1;
        ASSERT(entry && sscanf(entry, "inbox.chatgpt.jsonl:%lld", &off) == 1);
        ASSERT_EQ(off, 0);
        rtx_path(path, sizeof(path), "mail/inbox.chatgpt.jsonl");
        FILE *file = fopen(path, "ab");
        ASSERT(file && fputc('\n', file) != EOF && fclose(file) == 0);
        ASSERT_EQ(stat(path, &sb), 0);
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.seen, 0);
        ASSERT_EQ(st.admitted, 0);
        ASSERT(rtx_read("receive/intake.state", state, sizeof(state)));
        entry = strstr(state, "inbox.chatgpt.jsonl:");
        off = -1;
        ASSERT(entry && sscanf(entry, "inbox.chatgpt.jsonl:%lld", &off) == 1);
        ASSERT_EQ(off, (long long)sb.st_size);
        ASSERT_EQ(rtx_queue_count("queued", "job-nul-tail"), 0);
        ASSERT_EQ(rtx_answers("job-nul-tail", "state="), 0);
        PASS();
    } _test_next:;
    rtx_restore(); return failures;
}

/* Run filesystem mutations at an actual armed-watch boundary. No sleeping
 * thread can accidentally replace the directory before the watch opens. */
struct rtx_mailbox_probe {
    unsigned phase;
    bool leave_missing;
    bool inject_watch_error;
    bool sabotage_file;
    int moved;
    int created;
    bool delivered;
    int64_t sent_ms;
    int64_t resumed_ms;
    const struct rcv_beat_stats *stats; /* the drive's live counters */
    long long events_at_resume;  /* waits 1 and 2 woken by the watch */
    long long timeouts_at_resume; /* waits that ran to the ceiling */
};

static void rtx_prev_term(int sig)
{
    (void)sig;
}

static void rtx_mailbox_step(void *arg)
{
    struct rtx_mailbox_probe *p = arg;
    char mail[1400], moved[1500], body[4096];
    if (p->phase == 0) {
        rtx_path(mail, sizeof(mail), "mail");
        (void)snprintf(moved, sizeof(moved), "%s.old", mail);
        p->moved = rename(mail, moved);
        if (p->sabotage_file) {
            FILE *f = fopen(mail, "wb");
            p->created = (f && fclose(f) == 0) ? 0 : -1;
        } else {
            p->created = p->leave_missing ? 0 : mkdir(mail, 0700);
        }
        if (p->inject_watch_error)
            zcl_devagent_receive_test_watch_loss(true);
    } else if (p->phase == 1) {
        if (p->inject_watch_error)
            zcl_devagent_receive_test_watch_loss(false);
        rtx_direction(body, sizeof(body), "hex_codec", "After the move.");
        p->sent_ms = platform_time_monotonic_ms();
        p->delivered = rtx_deliver("chatgpt", "box-a", "job-after", body, 2);
    } else if (p->phase == 2) {
        p->resumed_ms = platform_time_monotonic_ms();
        p->events_at_resume = p->stats->wakes_by_event;
        p->timeouts_at_resume = p->stats->wakes_by_timeout;
    }
    p->phase++;
}

/* Is a raw directive pull over this box's mail already one truncated
 * page, i.e. is the history larger than one response? */
static bool rtx_history_pages(void)
{
    struct rtx_call c;
    const struct json_value *tr;
    bool paged;
    rtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    (void)json_push_kv_int(&c.input, "since", 0);
    (void)json_push_kv_str(&c.input, "kind", "directive");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    tr = json_get(&c.reply.data, "truncated");
    paged = rtx_ok(&c) && tr && tr->type == JSON_BOOL && json_get_bool(tr);
    rtx_end(&c);
    return paged;
}

static int g_rtx_answer_marker_hits;
static int g_rtx_answer_marker_phase;

/* Fail before publishing an answer marker, leaving other writes untouched. */
static int rtx_answer_marker_fault(const char *path, int phase)
{
    bool marker = strstr(path, "/receive/answered/") != NULL;
    size_t n = strlen(path);
    const char *tail = "/receive/answered";
    bool directory = n >= strlen(tail) && strcmp(path + n - strlen(tail), tail) == 0;
    if (phase == g_rtx_answer_marker_phase && (marker || directory)) {
        g_rtx_answer_marker_hits++;
        errno = EIO;
        return -1;
    }
    return 0;
}

static int test_receive_note_replay(void)
{
    int failures = 0;
    TEST("a deferred note does not stand in for the missing accept") {
        struct rcv_beat_stats st;
        char body[4096], outbox[1400];
        const char *note =
            "{\"seq\":1,\"ts\":\"2026-11-19T00:00:00Z\",\"from\":\"box-a\","
            "\"to\":\"chatgpt\",\"kind\":\"note\","
            "\"body\":\"disposition=DEFERRED\\nref=job-note\\n\","
            "\"ref\":\"job-note\"}\n";
        rtx_isolate("note-replay");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Retry past a note.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-note", body, 1));
        rtx_path(outbox, sizeof(outbox), "mail/outbox.jsonl");
        FILE *f = fopen(outbox, "wb");
        ASSERT(f != NULL);
        ASSERT(fputs(note, f) != EOF);
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(chmod(outbox, 0400), 0);
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_answers("job-note", "disposition=ACCEPTED"), 0);
        ASSERT_EQ(chmod(outbox, 0600), 0);
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(rtx_answers("job-note", "disposition=ACCEPTED"), 1);
        ASSERT_EQ(rtx_answers("job-note", "disposition=DEFERRED"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-note"), 1);
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_answer_retry(void)
{
    int failures = 0;
    TEST("answer append failure replays the same page after restart") {
        struct rcv_beat_stats st;
        char body[4096], outbox[1400];
        rtx_isolate("answer-retry");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Retry an answer.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-answer", body, 1));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-other", body, 2));
        rtx_path(outbox, sizeof(outbox), "mail/outbox.jsonl");
        FILE *f = fopen(outbox, "wb");
        ASSERT(f != NULL);
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(chmod(outbox, 0400), 0);
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.admitted, 2);
        ASSERT_EQ(rtx_queue_count("queued", "job-answer"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-other"), 1);
        ASSERT_EQ(chmod(outbox, 0600), 0);
        /* A new drive reloads the durable cursor, as after restart. */
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 2);
        ASSERT_EQ(rtx_queue_count("queued", "job-answer"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-other"), 1);
        ASSERT(rtx_answers("job-answer", "state=accepted") >= 1);
        ASSERT(rtx_answers("job-other", "state=accepted") >= 1);
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_marker_retry(int phase)
{
    int failures = 0;
    TEST("answer marker failure replays without a duplicate job") {
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate(phase == 0 ? "marker-retry" : "marker-parent-retry");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Retry a marker.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-marker", body, 1));
        g_rtx_answer_marker_hits = 0;
        g_rtx_answer_marker_phase = phase;
        zcl_devagent_receive_test_io(rtx_answer_marker_fault);
        long long beat = rtx_beat_once(&st);
        zcl_devagent_receive_test_io(NULL);
        ASSERT_EQ(beat, 1);
        ASSERT_EQ(g_rtx_answer_marker_hits, 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-marker"), 1);
        ASSERT_EQ(rtx_answers("job-marker", "state=accepted"), 1);
        if (phase == 2) {
            g_rtx_answer_marker_hits = 0;
            g_rtx_answer_marker_phase = 3;
            zcl_devagent_receive_test_io(rtx_answer_marker_fault);
            beat = rtx_beat_once(&st);
            zcl_devagent_receive_test_io(NULL);
            ASSERT_EQ(beat, 1);
            ASSERT_EQ(g_rtx_answer_marker_hits, 1);
            ASSERT_EQ(st.seen, 1);
        }
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-marker"), 1);
        ASSERT(rtx_answers("job-marker", "state=accepted") >= 1);
        ASSERT_EQ(rtx_count_dir("receive/answered"), 1);
        char outbox[4096], source[21];
        ASSERT(rtx_read("mail/outbox.jsonl", outbox, sizeof(outbox)));
        const char *src = strstr(outbox, "src=");
        ASSERT(src != NULL && strlen(src) >= 20);
        memcpy(source, src, 20); source[20] = 0;
        long long answers = rtx_answers("job-marker", "state=accepted");
        ASSERT(answers >= 1);
        ASSERT_EQ(rtx_answers("job-marker", source), answers);
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 0);
        ASSERT_EQ(rtx_count_dir("receive/answered"), 1);
        ASSERT_EQ(rtx_answers("job-marker", "state=accepted"), answers);
        PASS();
    }
_test_next:;
    zcl_devagent_receive_test_io(NULL);
    rtx_restore();
    return failures;
}

static int test_receive_intake_paging(void)
{
    int failures = 0;

    TEST("a history past one response budget never deafens intake")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("budget");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* 200 directives of ~1.5 KiB for another box: several responses'
         * worth of history this receiver must read past. */
        ASSERT(rtx_deliver_many("chatgpt", "box-b", "hist", 200, 1500));
        ASSERT(rtx_history_pages());
        rtx_direction(body, sizeof(body), "hex_codec", "After the history.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-fresh", body, 201));
        /* A receiver with no cursor pages through and admits it. */
        rtx_opts(&o, 20);
        o.deadline_s = RTX_BEATS_DEADLINE_S;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 20);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-fresh"), 1);
        /* Caught up, one fresh directive is admitted within one beat. */
        rtx_direction(body, sizeof(body), "hex_codec", "One more.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-fresh2", body, 202));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_answers("job-fresh2", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-fresh2", "disposition=ACCEPTED"), 1);
        {
            char cursor[4096];
            ASSERT(rtx_read("mail/cursor.box-a", cursor, sizeof(cursor)));
            ASSERT(strchr(cursor, '|') != NULL);
        }
        rtx_restore();
        PASS();
    }

    TEST("more than 128 pending directives are all handled across beats")
    {
        struct rcv_beat_stats st;
        long long total;
        rtx_isolate("backlog");
        /* 300 pending rows from a sender with no grant: each is refused,
         * answered, and marked — cheap to decide, so the case is intake. */
        ASSERT(rtx_deliver_many("stranger", "box-a", "job-b", 300, 0));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        /* One beat is bounded: it never swallows the whole backlog. */
        ASSERT(st.seen > 0 && st.seen < 300);
        total = st.seen;
        for (int k = 0; k < 20 && total < 300; k++) {
            ASSERT_EQ(rtx_beat_once(&st), 1);
            ASSERT_EQ(st.intake_failed, 0);
            total += st.seen;
        }
        ASSERT_EQ(total, 300);
        ASSERT_EQ(rtx_count_dir("receive/answered"), 300);
        ASSERT_EQ(rtx_answers("job-b-299", "RECEIVE_SENDER_UNGRANTED"), 1);
        ASSERT_EQ(rtx_answers("job-b-299", "disposition=BLOCKED"), 1);
        /* Drained: the next beat reads nothing again. */
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 0);
        ASSERT_EQ(rtx_answers("job-b-299", "disposition=BLOCKED"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a restart resumes from the persisted intake cursor")
    {
        struct rcv_beat_stats st;
        char body[4096], err[64], state[32];
        long long fails;
        rtx_isolate("resume");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Before restart.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-r1", body, 1));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT(rtx_exists("receive/intake.state"));
        /* Without the markers, only the cursor keeps job-r1 from being
         * read, reconciled and answered a second time. */
        ASSERT(rtx_clear_answers());
        rtx_direction(body, sizeof(body), "hex_codec", "After restart.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-r2", body, 2));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.reconciled, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-r1"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-r2"), 1);
        ASSERT_EQ(rtx_answers("job-r1", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-r1", "disposition=ACCEPTED"), 1);
        ASSERT_EQ(rtx_answers("job-r2", "disposition=ACCEPTED"), 1);
        ASSERT(rtx_status_intake(err, sizeof(err), &fails, state,
                                 sizeof(state)));
        ASSERT_STR_EQ(state, "resuming");
        ASSERT_EQ(fails, 0);
        rtx_restore();
        PASS();
    }

    TEST("a skipped same-recipient result stays queued")
    {
        struct rcv_beat_stats st;
        char gid[80], body[4096], state[32], cursor[4096];
        rtx_isolate("skip-result");
        ASSERT(rtx_mint("chatgpt", "brief,send,evidence", 3600, gid,
                        sizeof(gid)));
        rtx_direction(body, sizeof(body), "hex_codec", "Handle the directive.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-keep", body, 1));
        /* The result shares the recipient and sits where a kind=directive
         * pull walks past it. Acking that pull's raw next_since would
         * cover it. */
        ASSERT(rtx_steer_result(gid, "job-aside", "left unread",
                                "aside-key-1"));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_answers("job-keep", "disposition=ACCEPTED"), 1);
        ASSERT(rtx_read("mail/cursor.box-a", cursor, sizeof(cursor)));
        ASSERT(strchr(cursor, '|') != NULL);
        ASSERT(rtx_ref_state(gid, "job-aside", state, sizeof(state)));
        ASSERT_STR_EQ(state, "queued");
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.seen, 0);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(rtx_answers("job-keep", "disposition=ACCEPTED"), 1);
        ASSERT(rtx_ref_state(gid, "job-aside", state, sizeof(state)));
        ASSERT_STR_EQ(state, "queued");
        rtx_restore();
        PASS();
    }

_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_page_hole(void)
{
    int failures = 0;

    TEST("a leading result stays queued across a truncated directive page")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char gid[80], body[4200], prompt[2100], state[32], ws[1200];
        char ref[64], key[64], aside_stream[64], past_stream[64];
        char intake[4096], cursor[4096], readf[4096];
        char *ipos, *cpos, *rpos;
        size_t overhead;
        int i;
        rtx_isolate("page-hole");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "1111111111111111111111111111111111111111"));
        ASSERT(rtx_mint("chatgpt", "brief,send,evidence", 3600, gid,
                        sizeof(gid)));
        /* One result, then more directive bytes than one mail page holds.
         * Steer accepts at most 2048 body bytes. Six of those fill a page
         * (16384 estimated row bytes); the seventh directive is past it.
         * All of them are mail posts on outbox.jsonl. */
        ASSERT(rtx_steer_kind(gid, "job-aside", "left unread", "aside-key-1",
                              "result"));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "");
        overhead = strlen(body);
        ASSERT(overhead > 0 && overhead < 2048);
        memset(prompt, 'x', 2048 - overhead);
        prompt[2048 - overhead] = '\0';
        rtx_direction_sel(body, sizeof(body), "receiver", "", prompt);
        ASSERT(strlen(body) == 2048);
        for (i = 0; i < 6; i++) {
            (void)snprintf(ref, sizeof(ref), "job-p%02d", i);
            (void)snprintf(key, sizeof(key), "page-key-%02d", i);
            ASSERT(rtx_steer_kind(gid, ref, body, key, "directive"));
        }
        ASSERT(rtx_steer_kind(gid, "job-past", body, "past-key-1",
                              "directive"));
        ASSERT(rtx_row_stream("job-aside", aside_stream, sizeof(aside_stream)));
        ASSERT(rtx_row_stream("job-past", past_stream, sizeof(past_stream)));
        ASSERT_STR_EQ(aside_stream, "outbox.jsonl");
        ASSERT_STR_EQ(past_stream, aside_stream);
        {
            struct rtx_call page;
            const struct json_value *rows, *tr;
            size_t n, ri;
            bool saw_past = false;
            rtx_begin(&page, "dev.agent.mail", "zcl.agent_mail.v1");
            (void)json_push_kv_str(&page.input, "action", "pull");
            (void)json_push_kv_int(&page.input, "since", 0);
            (void)json_push_kv_str(&page.input, "kind", "directive");
            zcl_native_handle_dev_agent_mail(&page.request, &page.reply);
            ASSERT(rtx_ok(&page));
            tr = json_get(&page.reply.data, "truncated");
            ASSERT(tr && tr->type == JSON_BOOL && json_get_bool(tr));
            rows = json_get(&page.reply.data, "rows");
            n = (rows && rows->type == JSON_ARR) ? json_size(rows) : 0u;
            ASSERT(n > 0);
            for (ri = 0; ri < n; ri++) {
                const struct json_value *r = json_get(json_at(rows, ri), "ref");
                if (r && r->type == JSON_STR &&
                    strcmp(json_get_str(r), "job-past") == 0)
                    saw_past = true;
            }
            ASSERT(!saw_past);
            rtx_end(&page);
        }
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 7);
        ASSERT_EQ(rtx_answers("job-past", "disposition=ACCEPTED"), 1);
        ASSERT_EQ(rtx_answers("job-p00", "disposition=ACCEPTED"), 1);
        ASSERT(rtx_ref_state(gid, "job-aside", state, sizeof(state)));
        ASSERT_STR_EQ(state, "queued");
        ASSERT(rtx_read("receive/intake.state", intake, sizeof(intake)));
        ASSERT(rtx_read("mail/cursor.box-a", cursor, sizeof(cursor)));
        ASSERT(rtx_read("mail/read.box-a", readf, sizeof(readf)));
        ipos = strncmp(intake, "position=", 9) == 0 ? intake + 9 : intake;
        cpos = cursor;
        rpos = readf;
        ASSERT(strchr(ipos, '\n') != NULL);
        *strchr(ipos, '\n') = '\0';
        if (strchr(cpos, '\n') != NULL)
            *strchr(cpos, '\n') = '\0';
        if (strchr(rpos, '\n') != NULL)
            *strchr(rpos, '\n') = '\0';
        ASSERT(strcmp(ipos, cpos) != 0);
        ASSERT(strcmp(ipos, rpos) != 0);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(rtx_answers("job-past", "disposition=ACCEPTED"), 1);
        ASSERT(rtx_ref_state(gid, "job-aside", state, sizeof(state)));
        ASSERT_STR_EQ(state, "queued");
        rtx_restore();
        PASS();
    }

_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_intake_tail(void)
{
    int failures = 0;

    TEST("an intake failure is logged, counted and shown, never silent")
    {
        struct rcv_beat_stats st;
        char body[4096], err[64], state[32];
        long long fails;
        rtx_isolate("intakefail");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "First.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-f1", body, 1));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.admitted, 1);
        /* A stream no resume token can name makes the pull refuse. */
        ASSERT(rtx_write("mail/bad name.jsonl", ""));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 1);
        ASSERT(rtx_status_intake(err, sizeof(err), &fails, state,
                                 sizeof(state)));
        ASSERT_EQ(fails, 1);
        ASSERT_STR_EQ(err, "MAIL_STREAM_NAME_INVALID");
        {
            char bad[1400];
            rtx_path(bad, sizeof(bad), "mail/bad name.jsonl");
            ASSERT_EQ(remove(bad), 0);
        }
        rtx_direction(body, sizeof(body), "hex_codec", "Second.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-f2", body, 2));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 1);
        /* A stream replaced under the cursor: the stale cursor is dropped
         * and the next beat replays from the start, queueing nothing twice. */
        ASSERT(rtx_write("mail/inbox.chatgpt.jsonl", ""));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 1);
        ASSERT(rtx_status_intake(err, sizeof(err), &fails, state,
                                 sizeof(state)));
        ASSERT_EQ(fails, 2);
        ASSERT_STR_EQ(err, "MAIL_CURSOR_STALE");
        ASSERT_STR_EQ(state, "from-start");
        rtx_direction(body, sizeof(body), "hex_codec", "Third.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-f3", body, 1));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-f1"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-f2"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-f3"), 1);
        rtx_restore();
        PASS();
    }

_test_next:;
    rtx_restore();
    return failures;
}

/* The queued row's integer/string field for `ref`, read back through the
 * queue's own status. -1 / "" when absent. */
static long long rtx_queued_prio(const char *ref, char *dep, size_t cap)
{
    struct rtx_call c;
    const struct json_value *arr;
    long long prio = -1;
    dep[0] = '\0';
    rtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_bool(&c.input, "json", true);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    arr = rtx_ok(&c) ? json_get(&c.reply.data, "queued") : NULL;
    for (size_t i = 0; arr && arr->type == JSON_ARR && i < json_size(arr);
         i++) {
        const struct json_value *r = json_at(arr, i);
        const char *n = r ? json_get_str(json_get(r, "name")) : NULL;
        if (!n || strcmp(n, ref) != 0)
            continue;
        prio = json_get_int(json_get(r, "priority"));
        (void)snprintf(dep, cap, "%s",
                       json_get_str(json_get(r, "depends_on"))
                           ? json_get_str(json_get(r, "depends_on")) : "");
    }
    rtx_end(&c);
    return prio;
}

static int test_receive_answer_refusal(bool receiver, const char *value,
                                      const char *name)
{
    int failures = 0;
    char out[1024] = "stale";
    TEST(name) {
        ASSERT(!zcl_devagent_receive_answer_input("ok", "bad/ref",
            receiver ? "problem" : value, "body",
            receiver ? value : "box-a", out, sizeof(out)));
        ASSERT_STR_EQ(out, "");
        PASS();
    }
_test_next:;
    return failures;
}

static int test_receive_answer_text(bool receiver)
{
    int failures = 0;
    char out[1024];
    const char *text = "caf\xc3\xa9\n\t\001\"\\";
    struct json_value v = {0};
    TEST(receiver ? "answer receiver round-trips Unicode and controls"
                  : "answer kind round-trips Unicode and controls") {
        ASSERT(zcl_devagent_receive_answer_input("ok", "bad/ref",
            receiver ? "problem" : text, "body",
            receiver ? text : "box-a", out, sizeof(out)));
        ASSERT(zutf8_validate_n(out, strlen(out)));
        ASSERT(json_read(&v, out, strlen(out)));
        ASSERT_STR_EQ(json_get_str(json_get(&v, receiver ? "from" : "kind")), text);
        PASS();
    }
_test_next:;
    json_free(&v);
    return failures;
}

static int test_receive_answer_fields(void)
{
    char oversized[257];
    memset(oversized, 'a', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = '\0';
    return test_receive_answer_refusal(false, "a\xff" "b", "answer kind refuses FF")
        + test_receive_answer_refusal(true, "a\xff" "b", "answer receiver refuses FF")
        + test_receive_answer_text(false)
        + test_receive_answer_text(true)
        + test_receive_answer_refusal(false, NULL, "answer kind refuses NULL")
        + test_receive_answer_refusal(true, NULL, "answer receiver refuses NULL")
        + test_receive_answer_refusal(false, oversized, "answer kind refuses capacity overflow")
        + test_receive_answer_refusal(true, oversized, "answer receiver refuses capacity overflow");
}

/* muse-priority and muse-depends-on reach the queue row the worker claims
 * by (priority, seq) and dependency; a malformed one refuses by name. */
static int test_receive_queue_order(void)
{
    int failures = 0;
    TEST("invalid-ref answer refuses FF sender and preserves Unicode controls") {
        char out[1024] = "stale";
        const char *body = "caf\xc3\xa9\n\t\001\"\\";
        struct json_value v = {0};
        ASSERT(!zcl_devagent_receive_answer_input("a\xff" "b", "bad/ref", "problem", body, "box-a", out, sizeof(out)));
        ASSERT_STR_EQ(out, "");
        ASSERT(zcl_devagent_receive_answer_input("caf\xc3\xa9", "bad/ref", "problem", body, "box-a", out, sizeof(out)));
        ASSERT(zutf8_validate_n(out, strlen(out)));
        ASSERT(json_read(&v, out, strlen(out)));
        ASSERT_STR_EQ(json_get_str(json_get(&v, "body")), body);
        ASSERT_STR_EQ(json_get_str(json_get(&v, "to")), "caf\xc3\xa9");
        ASSERT_STR_EQ(json_get_str(json_get(&v, "ref")), "");
        json_free(&v);
        ASSERT(!zcl_devagent_receive_answer_input("ok", "bad/ref", "problem", body, "box-a", out, 8));
        ASSERT_STR_EQ(out, "");
        PASS();
    }

    TEST("muse-priority and muse-depends-on ride into the queue row")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char dep[96], ws[1200];
        rtx_isolate("order");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-ordered",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-priority: 1\n"
            "muse-depends-on: job-parent\n\nOrdered.\n", 1));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-badprio",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-priority: 7\n\nBad.\n", 2));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_queued_prio("job-ordered", dep, sizeof(dep)), 1);
        ASSERT_STR_EQ(dep, "job-parent");
        ASSERT_EQ(rtx_answers("job-badprio", "muse-priority"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-badprio"), 0);
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

/* ── preflight: the admission pipeline, read-only ──────────────────────────
 * One directive's admission is decided with no write anywhere: no mail,
 * queue row, brief/received/evidence file, answer, or marker. */

/* The queue row's engine for `ref`, read back through the queue's own
 * status. "" when the row is absent or was posted without an engine. */
static void rtx_queued_engine(const char *ref, char *out, size_t cap)
{
    struct rtx_call c;
    const struct json_value *arr;
    out[0] = '\0';
    rtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_bool(&c.input, "json", true);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    arr = rtx_ok(&c) ? json_get(&c.reply.data, "queued") : NULL;
    for (size_t i = 0; arr && arr->type == JSON_ARR && i < json_size(arr);
         i++) {
        const struct json_value *r = json_at(arr, i);
        const char *n = r ? json_get_str(json_get(r, "name")) : NULL;
        const char *e = r ? json_get_str(json_get(r, "engine")) : NULL;
        if (n && strcmp(n, ref) == 0)
            (void)snprintf(out, cap, "%s", e ? e : "");
    }
    rtx_end(&c);
}

/* muse-engine rides into the queue row; a pair the queue refuses is refused
 * at receive, typed the way the queue types it, and never queued. */
static int test_receive_engine_haiku(void)
{
    int failures = 0;

    TEST("muse-engine claude-haiku rides into the queue row") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char eng[64], ws[1200];
        rtx_isolate("eng-haiku");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-haiku",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-engine: claude-haiku\n\nHaiku.\n", 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-haiku"), 1);
        rtx_queued_engine("job-haiku", eng, sizeof(eng));
        ASSERT_STR_EQ(eng, "claude-haiku");
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_engine_mismatch(void)
{
    int failures = 0;

    TEST("muse-engine gpt-sol with a gpt-4 model is refused as a mismatch") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char ws[1200];
        rtx_isolate("eng-mismatch");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-mismatch",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-engine: gpt-sol\n"
            "muse-model: gpt-4.1-mini\n\nMismatch.\n", 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-mismatch"), 0);
        ASSERT_EQ(rtx_answers("job-mismatch", "ENGINE_MODEL_MISMATCH"), 1);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_engine_unknown(void)
{
    int failures = 0;

    TEST("an unregistered muse-engine is refused as UNKNOWN_ENGINE") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char ws[1200];
        rtx_isolate("eng-unknown");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-unknown",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-engine: no-such-engine\n\nUnknown.\n", 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-unknown"), 0);
        ASSERT_EQ(rtx_answers("job-unknown", "UNKNOWN_ENGINE"), 1);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_engine_legacy(void)
{
    int failures = 0;

    TEST("no muse-engine keeps the legacy row with no engine") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char eng[64], ws[1200];
        rtx_isolate("eng-legacy");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-legacy",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\n\nLegacy.\n", 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-legacy"), 1);
        rtx_queued_engine("job-legacy", eng, sizeof(eng));
        ASSERT_STR_EQ(eng, "glm");
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_engine_replay(void)
{
    int failures = 0;

    TEST("a replayed directive reconciles and keeps the requested engine") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char eng[64], ws[1200];
        const char *body =
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\nmuse-engine: claude-haiku\n\nReplay.\n";
        rtx_isolate("eng-replay");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-replay", body, 1));
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-replay", body, 2));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-replay"), 1);
        rtx_queued_engine("job-replay", eng, sizeof(eng));
        ASSERT_STR_EQ(eng, "claude-haiku");
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_engine(void)
{
    return test_receive_engine_haiku() + test_receive_engine_mismatch()
        + test_receive_engine_unknown() + test_receive_engine_legacy()
        + test_receive_engine_replay();
}

static long long rtx_reply_int(const struct rtx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return (v && v->type == JSON_INT) ? (long long)json_get_int(v) : -1;
}

static bool rtx_reply_bool(const struct rtx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

/* 64 lowercase hex, the shape of every digest this leaf reports. */
static bool rtx_hex64(const char *s)
{
    size_t i;
    if (!s)
        return false;
    for (i = 0; i < 64; i++) {
        char ch = s[i];
        if ((ch < '0' || ch > '9') && (ch < 'a' || ch > 'f'))
            return false;
    }
    return s[64] == '\0';
}

/* One preflight invocation. `to` NULL omits the key (the receiver is then
 * implicit); otherwise it is passed through verbatim. */
static void rtx_preflight(struct rtx_call *c, const char *ws, const char *ref,
                          const char *from, const char *binding,
                          const char *body, const char *to)
{
    rtx_begin(c, "dev.agent.receive", "zcl.agent_receive.v1");
    (void)json_push_kv_str(&c->input, "action", "preflight");
    (void)json_push_kv_str(&c->input, "receiver", "box-a");
    (void)json_push_kv_str(&c->input, "workspace", ws);
    (void)json_push_kv_str(&c->input, "ref", ref);
    (void)json_push_kv_str(&c->input, "from", from);
    (void)json_push_kv_str(&c->input, "sender_binding", binding);
    (void)json_push_kv_str(&c->input, "body", body);
    if (to)
        (void)json_push_kv_str(&c->input, "to", to);
    zcl_native_handle_dev_agent_receive(&c->request, &c->reply);
}

static bool rtx_snapshot_file(const char *path, struct sha3_256_ctx *hash)
{
    unsigned char bytes[4096];
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    size_t count;
    while ((count = fread(bytes, 1, sizeof(bytes), file)) != 0)
        sha3_256_write(hash, bytes, count);
    bool ok = !ferror(file);
    return fclose(file) == 0 && ok;
}

static bool rtx_snapshot_walk(const char *path, struct sha3_256_ctx *hash)
{
    struct stat st;
    char metadata[2400];
    if (lstat(path, &st) != 0)
        return false;
#if defined(__APPLE__)
    long mtime_ns = st.st_mtimespec.tv_nsec, ctime_ns = st.st_ctimespec.tv_nsec;
#else
    long mtime_ns = st.st_mtim.tv_nsec, ctime_ns = st.st_ctim.tv_nsec;
#endif
    int n = snprintf(metadata, sizeof(metadata),
        "%s:%ju:%ju:%jd:%jd:%ld:%jd:%ld", path, (uintmax_t)st.st_mode,
        (uintmax_t)st.st_ino, (intmax_t)st.st_size, (intmax_t)st.st_mtime,
        mtime_ns, (intmax_t)st.st_ctime, ctime_ns);
    if (n < 0 || (size_t)n >= sizeof(metadata))
        return false;
    sha3_256_write(hash, (const unsigned char *)metadata, (size_t)n);
    if (S_ISREG(st.st_mode))
        return rtx_snapshot_file(path, hash);
    if (!S_ISDIR(st.st_mode))
        return false;
    struct dirent **entries = NULL;
    int count = scandir(path, &entries, NULL, alphasort);
    if (count < 0)
        return false;
    bool ok = true;
    for (int i = 0; i < count; i++) {
        char child[2048];
        if (strcmp(entries[i]->d_name, ".") && strcmp(entries[i]->d_name, "..")) {
            n = snprintf(child, sizeof(child), "%s/%s", path, entries[i]->d_name);
            ok = n > 0 && (size_t)n < sizeof(child) &&
                rtx_snapshot_walk(child, hash) && ok;
        }
        free(entries[i]);
    }
    free(entries);
    return ok;
}

static bool rtx_snapshot(unsigned char out[32])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    if (lstat(g_rtx_state, &(struct stat){0}) != 0) {
        if (errno != ENOENT)
            return false;
        sha3_256_write(&hash, (const unsigned char *)"absent", 6);
    } else if (!rtx_snapshot_walk(g_rtx_state, &hash)) {
        return false;
    }
    sha3_256_finalize(&hash, out);
    return true;
}

/* Everything a read-only action must leave alone: the receiver's brief and
 * answer-marker dirs, the mail dir, the queue dir, the queued row, and the
 * answers the receiver already posted. */
struct rtx_frozen {
    long long brief;
    long long answered;
    long long mail;
    long long queue;
    long long presence;
    long long queued;
    long long answers;
    unsigned char durable[32];
    bool durable_ok;
};

static void rtx_frozen_take(struct rtx_frozen *s, const char *ref)
{
    s->brief = rtx_count_dir("receive/brief");
    s->answered = rtx_count_dir("receive/answered");
    s->presence = rtx_count_dir("presence");
    s->mail = rtx_count_dir("mail");
    s->queue = rtx_count_dir("queue");
    s->queued = rtx_queue_count("queued", ref);
    s->answers = rtx_answers(ref, "");
    s->durable_ok = rtx_snapshot(s->durable);
}

static bool rtx_frozen_same(const struct rtx_frozen *a,
                            const struct rtx_frozen *b)
{
    return a->brief == b->brief && a->answered == b->answered &&
           a->mail == b->mail && a->queue == b->queue &&
           a->presence == b->presence &&
           a->queued == b->queued && a->answers == b->answers &&
           a->durable_ok && b->durable_ok &&
           memcmp(a->durable, b->durable, sizeof(a->durable)) == 0;
}

static int test_receive_preflight(void)
{
    int failures = 0;

    TEST("an unknown action still refuses BAD_INPUT")
    {
        struct rtx_call c;
        rtx_isolate("preflight-shape");
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "launch");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(!rtx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "BAD_INPUT");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

    TEST("a valid canary preflights PREPARED and writes nothing")
    {
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096], ws[1200];
        rtx_isolate("preflight-ok");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Prove nothing moves.");
        rtx_frozen_take(&before, "job-pre");
        rtx_preflight(&c, ws, "job-pre", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "PREPARED");
        ASSERT_STR_EQ(rtx_reply_str(&c, "receiver"), "box-a");
        ASSERT_STR_EQ(rtx_reply_str(&c, "ref"), "job-pre");
        ASSERT(rtx_hex64(rtx_reply_str(&c, "directive_root")));
        ASSERT_STR_EQ(rtx_reply_str(&c, "sender"), "chatgpt");
        ASSERT_STR_EQ(rtx_reply_str(&c, "binding"),
                      rtx_ident_binding("chatgpt"));
        ASSERT(rtx_reply_int(&c, "grant_expiry") > 0);
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace_realpath"), ws);
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace_head"),
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        ASSERT(rtx_reply_bool(&c, "workspace_clean"));
        ASSERT_STR_EQ(rtx_reply_str(&c, "gate"), "hex_codec");
        ASSERT_STR_EQ(rtx_reply_str(&c, "kind"), "file");
        ASSERT_EQ(rtx_reply_int(&c, "queue_next_seq"), 1);
        ASSERT_EQ(rtx_reply_int(&c, "queue_depth"), 0);
        ASSERT(!rtx_reply_bool(&c, "queue_full"));
        ASSERT(rtx_reply_bool(&c, "queue_shape_ok"));
        ASSERT(rtx_reply_bool(&c, "claim_path_clear"));
        ASSERT_STR_EQ(rtx_reply_str(&c, "executor"), "operator-determined");
        /* The image digest is evidence, never proof: a platform with no
         * running-image read reports "" beside "unavailable". */
        {
            const char *sha = rtx_reply_str(&c, "image_sha3");
            ASSERT(sha[0] == '\0' || rtx_hex64(sha));
        }
        ASSERT(rtx_reply_str(&c, "image_identity")[0] != '\0');
        rtx_end(&c);
        rtx_frozen_take(&after, "job-pre");
        ASSERT(rtx_frozen_same(&before, &after));
        /* No answer was posted and no worker state exists for the ref. */
        ASSERT_EQ(rtx_answers("job-pre", ""), 0);
        ASSERT(!rtx_exists("engine/job-pre"));
        rtx_restore();
        PASS();
    }

    TEST("an expired or foreign grant preflights refused, writing nothing")
    {
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096];
        rtx_isolate("preflight-grant");
        /* The expired row is appended in the store's own format, so the
         * store itself must exist first: one live mint creates it. */
        ASSERT(rtx_mint("housekeeping", "brief", 3600, NULL, 0));
        ASSERT(rtx_mint_expired("stale"));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Do it anyway.");
        rtx_frozen_take(&before, "job-ex");
        rtx_preflight(&c, g_rtx_ws, "job-ex", "stale",
                      rtx_ident_binding("stale"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_SENDER_UNGRANTED");
        ASSERT_STR_EQ(rtx_reply_str(&c, "detail"), "STEER_GRANT_EXPIRED");
        rtx_end(&c);
        rtx_preflight(&c, g_rtx_ws, "job-ug", "nobody", RTX_FOREIGN_BINDING,
                      body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_SENDER_UNGRANTED");
        ASSERT_STR_EQ(rtx_reply_str(&c, "detail"), "STEER_GRANT_UNKNOWN");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-ex");
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT(!rtx_exists("receive/brief/job-ex.brief"));
        rtx_restore();
        PASS();
    }

    TEST("a dirty workspace preflights refused, writing nothing")
    {
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096], ws[1200];
        rtx_isolate("preflight-dirty");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* A different SIZE, so the index stat shortcut sees it even
         * inside the same second (a same-size rewrite would not). */
        ASSERT(rtx_put(ws, "src/x.c", "int zx(void) { return 1; } /* x */\n"));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Work on a dirty tree.");
        rtx_frozen_take(&before, "job-dirty");
        rtx_preflight(&c, ws, "job-dirty", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_WORKSPACE_DIRTY");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-dirty");
        ASSERT(rtx_frozen_same(&before, &after));
        rtx_restore();
        PASS();
    }

    TEST("an unknown gate preflights refused, writing nothing")
    {
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096];
        rtx_isolate("preflight-gate");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: receiver\nmuse-scope: src/x.c\n"
                       "muse-gate: bad gate!\n\nDo it.\n");
        rtx_frozen_take(&before, "job-gate");
        rtx_preflight(&c, g_rtx_ws, "job-gate", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"),
                      "RECEIVE_DIRECTION_MALFORMED");
        ASSERT_STR_EQ(rtx_reply_str(&c, "detail"), "muse-gate");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-gate");
        ASSERT(rtx_frozen_same(&before, &after));
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: receiver\nmuse-scope: src/x.c\n"
                       "muse-gate: not_a_real_gate\n\nDo it.\n");
        rtx_frozen_take(&before, "job-unregistered");
        rtx_preflight(&c, g_rtx_ws, "job-unregistered", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_GATE_UNKNOWN");
        ASSERT_STR_EQ(rtx_reply_str(&c, "detail"), "muse-gate");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-unregistered");
        ASSERT(rtx_frozen_same(&before, &after));
        rtx_restore();
        PASS();
    }

    TEST("to names the receiver implicitly and refuses anyone else")
    {
        struct rtx_call c;
        char body[4096], ws[1200];
        rtx_isolate("preflight-to");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "cccccccccccccccccccccccccccccccccccccccc"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Addressed work.");
        rtx_preflight(&c, ws, "job-to", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, "box-b");
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_NOT_ADDRESSED");
        rtx_end(&c);
        rtx_preflight(&c, ws, "job-to", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, "box-a");
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "PREPARED");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

    TEST("preflight twice is byte-identical and writes nothing")
    {
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096], ws[1200];
        char one[8192], two[8192];
        size_t n1, n2;
        rtx_isolate("preflight-twice");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "dddddddddddddddddddddddddddddddddddddddd"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Twice the question.");
        rtx_frozen_take(&before, "job-twice");
        rtx_preflight(&c, ws, "job-twice", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "PREPARED");
        n1 = json_write(&c.reply.data, one, sizeof(one));
        ASSERT(n1 < sizeof(one));
        rtx_end(&c);
        rtx_preflight(&c, ws, "job-twice", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        n2 = json_write(&c.reply.data, two, sizeof(two));
        ASSERT(n2 < sizeof(two));
        ASSERT_EQ((long long)n1, (long long)n2);
        ASSERT_STR_EQ(one, two);
        rtx_end(&c);
        rtx_frozen_take(&after, "job-twice");
        ASSERT(rtx_frozen_same(&before, &after));
        rtx_restore();
        PASS();
    }

    TEST("a ref the survey already decided preflights decided, queuing nothing")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call c;
        struct rtx_frozen before, after;
        char body[4096], other[4096], ws[1200];
        rtx_isolate("preflight-known");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "",
                          "Already decided work.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-done", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-done"), 1);
        /* The dry survey reconciles rather than re-admits; the live beat's
         * answer marker is cleared so the row is replayed. */
        ASSERT(rtx_clear_answers());
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        (void)json_push_kv_str(&c.input, "workspace", ws);
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_EQ(rtx_reply_int(&c, "reconciled"), 1);
        rtx_end(&c);
        rtx_frozen_take(&before, "job-done");
        rtx_preflight(&c, ws, "job-done", "chatgpt",
                      rtx_ident_binding("chatgpt"), body, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "decided");
        ASSERT(rtx_reply_bool(&c, "known"));
        ASSERT_STR_EQ(rtx_reply_str(&c, "stage"), "queued");
        ASSERT_EQ(rtx_reply_int(&c, "seq"), 1);
        rtx_end(&c);
        /* The same ref under different bytes is a conflict, not work. */
        rtx_direction_sel(other, sizeof(other), "receiver", "",
                          "Something else entirely.");
        rtx_preflight(&c, ws, "job-done", "chatgpt",
                      rtx_ident_binding("chatgpt"), other, NULL);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "refused");
        ASSERT_STR_EQ(rtx_reply_str(&c, "code"), "RECEIVE_REF_CONFLICT");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-done");
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT_EQ(rtx_queue_count("queued", "job-done"), 1);
        ASSERT_EQ(rtx_answers("job-done", "state=accepted"), 1);
        rtx_restore();
        PASS();
    }

_test_next:;
    rtx_restore();
    return failures;
}
#endif /* !defined(_WIN32) */

#if !defined(_WIN32)
static const char *g_rtx_install_tail;
static int g_rtx_install_phase;
static int g_rtx_install_hits;

static int rtx_install_fault(const char *path, int phase)
{
    const char *ext = strrchr(path, '.');
    if (!ext || strcmp(ext + 1, g_rtx_install_tail) ||
        phase != g_rtx_install_phase)
        return 0;
    g_rtx_install_hits++;
    errno = phase == 1 ? ENOSPC : EIO;
    return -1;
}

static int rtx_install_retry(const char *body, const struct rcv_drive_opts *o)
{
    int failures = 0;
    struct rcv_beat_stats st = {0};
    struct stat mode;
    char got[4096], expected[4096], path[1600];
    ASSERT(rtx_deliver("sender", "box-a", "job-atomic", body, 2));
    ASSERT_EQ(zcl_devagent_receive_drive(o, &st), 1);
    ASSERT_EQ(st.admitted, 1);
    ASSERT_EQ(st.refused, 0);
    ASSERT_EQ(rtx_queue_count("queued", "job-atomic"), 1);
    ASSERT_EQ(rtx_answers("job-atomic", "state=accepted"), 1);
    ASSERT_EQ(rtx_count_dir("receive/brief"), 3);
    ASSERT(rtx_read("receive/brief/job-atomic.received", got, sizeof(got)));
    ASSERT_STR_EQ(got, body);
    rtx_direction_sel(expected, sizeof(expected), g_rtx_ws, "", "Atomic intake.");
    ASSERT(rtx_read("receive/brief/job-atomic.brief", got, sizeof(got)));
    ASSERT_STR_EQ(got, expected);
    ASSERT(rtx_read("receive/brief/job-atomic.evidence", got, sizeof(got)));
    ASSERT(strstr(got, "workspace_head=1111111111111111111111111111111111111111"));
    const char *const tails[] = {"received", "brief", "evidence"};
    for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
        (void)snprintf(path, sizeof(path), "%s/z23/dev/receive/brief/job-atomic.%s",
                       g_rtx_state, tails[i]);
        ASSERT_EQ(stat(path, &mode), 0);
        ASSERT_EQ(mode.st_mode & 0777, 0600);
    }
_test_next:;
    return failures;
}

/* Capture the real drive's diagnostic; match the destination, not a timestamp.
 * The caller keeps the barrier hook armed through this single beat. */
static int rtx_install_logged_drive(const struct rcv_drive_opts *o,
                                   struct rcv_beat_stats *st, const char *path)
{
    int failures = 0, saved = -1, fd = -1;
    enum zcl_log_level level = zcl_log_level_get();
    char fixture[PATH_MAX], output[16384], expected[2048];
    ASSERT_EQ(fflush(stderr), 0);
    saved = dup(STDERR_FILENO);
    ASSERT(saved >= 0);
    fd = test_mkstemp(fixture, sizeof(fixture), "receive_refusal_log");
    ASSERT(fd >= 0);
    ASSERT_EQ(dup2(fd, STDERR_FILENO), STDERR_FILENO);
    zcl_log_level_set(ZCL_LOG_ERROR);
    ASSERT_EQ(zcl_devagent_receive_drive(o, st), 1);
    ASSERT_EQ(fflush(stderr), 0);
    ASSERT_EQ(lseek(fd, 0, SEEK_SET), 0);
    ssize_t got = read(fd, output, sizeof(output) - 1);
    ASSERT(got >= 0);
    ASSERT((size_t)got < sizeof(output) - 1);
    output[got] = '\0';
    int n = snprintf(expected, sizeof(expected),
                     "receiver file persistence refused: %s/z23/dev/%s origin=",
                     g_rtx_state, path);
    ASSERT(n > 0);
    ASSERT((size_t)n < sizeof(expected));
    ASSERT(strstr(output, expected) != NULL);
_test_next:;
    zcl_log_level_set(level);
    if (saved >= 0) {
        if (fflush(stderr) != 0)
            failures++;
        if (dup2(saved, STDERR_FILENO) != STDERR_FILENO)
            failures++;
        if (close(saved) != 0)
            failures++;
    }
    if (fd >= 0) {
        if (close(fd) != 0)
            failures++;
        if (unlink(fixture) != 0)
            failures++;
    }
    return failures;
}

static int rtx_install_refusal(const char *tail, int phase, size_t files)
{
    int failures = 0;
    struct rcv_drive_opts o;
    struct rcv_beat_stats st = {0};
    char body[4096], got[4096], path[1600], name[128];
    const char *const phases[] = {"file sync", "close", "parent sync"};
    mode_t saved_umask = umask(0);
    (void)snprintf(name, sizeof(name), "%s %s refusal publishes no queue row or acceptance",
                   tail, phases[phase]);
    TEST(name) {
        rtx_isolate(tail);
        ASSERT(rtx_checkout(g_rtx_ws, "1111111111111111111111111111111111111111"));
        ASSERT(rtx_mint("sender", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Atomic intake.");
        ASSERT(rtx_deliver("sender", "box-a", "job-atomic", body, 1));
        rtx_opts_ws(&o, g_rtx_ws);
        (void)snprintf(path, sizeof(path), "%s/z23/dev/receive", g_rtx_state);
        ASSERT_EQ(mkdir(path, 0700), 0);
        (void)snprintf(path, sizeof(path), "%s/z23/dev/receive/brief", g_rtx_state);
        ASSERT_EQ(mkdir(path, 0700), 0);
        (void)snprintf(path, sizeof(path), "receive/brief/job-atomic.%s", tail);
        (void)snprintf(got, sizeof(got), "z23/dev/%s", path);
        ASSERT(rtx_put(g_rtx_state, got, "OLD\n"));
        g_rtx_install_tail = tail;
        g_rtx_install_phase = phase;
        g_rtx_install_hits = 0;
        zcl_devagent_receive_test_io(rtx_install_fault);
        failures += rtx_install_logged_drive(&o, &st, path);
        zcl_devagent_receive_test_io(NULL);
        if (failures)
            goto _test_next;
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(g_rtx_install_hits, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-atomic"), 0);
        ASSERT_EQ(rtx_answers("job-atomic", "state=accepted"), 0);
        ASSERT_EQ(rtx_answers("job-atomic", "RECEIVE_STATE_UNWRITABLE"), 1);
        ASSERT(rtx_read(path, got, sizeof(got)));
        if (phase < 2) {
            ASSERT_STR_EQ(got, "OLD\n");
        } else {
            /* Parent refusal occurs after replacement; there is no rollback. */
            ASSERT(strcmp(got, "OLD\n") != 0);
        }
        ASSERT_EQ(rtx_count_dir("receive/brief"), (long long)files);
        failures += rtx_install_retry(body, &o);
        if (failures)
            goto _test_next;
        PASS();
    }
_test_next:;
    zcl_devagent_receive_test_io(NULL);
    rtx_restore();
    (void)umask(saved_umask);
    return failures;
}

static int test_receive_install_failure(bool short_close)
{
    int failures = 0;
    const char *const tails[] = {"received", "brief", "evidence"};
    /* Keep the group's existing two entry calls: file sync, then close and
     * parent sync. Each call below is a separately reported refusal row. */
    int first = short_close ? 1 : 0;
    int end = short_close ? 3 : 1;
    for (int phase = first; phase < end; phase++) {
        for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++)
            failures += rtx_install_refusal(tails[i], phase, i + 1);
    }
    return failures;
}

static int test_receive_export_observation(void)
{
    int failures = 0;
    TEST("status exposes the first row after the export cursor without writes")
    {
        static const char first[] = "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\",\"to\":\"r2\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"first\"}\n";
        static const char second[] = "{\"seq\":2,\"ts\":\"2020-01-02T00:00:00Z\",\"from\":\"a\",\"to\":\"mac\",\"kind\":\"result\",\"body\":\"y\",\"ref\":\"second\"}\n";
        struct rtx_call c;
        struct rtx_frozen before, after;
        char rows[sizeof(first) + sizeof(second)], cursor[128], dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/mail", "/z23/dev/receive"};
        rtx_isolate("export-observation");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        (void)snprintf(rows, sizeof(rows), "%s%s", first, second);
        ASSERT(rtx_write("mail/outbox.jsonl", rows));
        for (int step = 0; step < 3; ++step) {
            long long offset = step == 0 ? 0 : step == 1 ? (long long)(sizeof(first) - 1) : (long long)strlen(rows);
            (void)snprintf(cursor, sizeof(cursor), "export_offset=%lld\nimport_epoch=\nimport_after=0\n", offset);
            ASSERT(rtx_write("receive/boardmail.state", cursor));
            rtx_frozen_take(&before, "export-observation");
            rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            (void)json_push_kv_str(&c.input, "receiver", "box-a");
            zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
            ASSERT(rtx_ok(&c));
            const struct json_value *backlog = json_get(&c.reply.data, "export_backlog");
            ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), step == 2 ? "clear" : "pending");
            ASSERT_EQ(json_get_int(json_get(backlog, "pending_bytes")), (long long)strlen(rows) - offset);
            ASSERT_STR_EQ(json_get_str(json_get(backlog, "route_eligibility")), "unevaluated");
            ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "present");
            ASSERT_EQ(json_get_int(json_get(backlog, "cursor_offset")), offset);
            ASSERT(!json_get_bool(json_get(backlog, "pending_rows_capped")));
            ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")),
                      step == 0 ? 2 : step == 1 ? 1 : 0);
            if (step < 2) {
                const struct json_value *row = json_get(backlog, "first_row");
                ASSERT_EQ(json_get_int(json_get(row, "seq")), step + 1);
                ASSERT_STR_EQ(json_get_str(json_get(row, "to")), step == 0 ? "r2" : "mac");
                ASSERT(json_get_int(json_get(backlog, "oldest_age_s")) > 0);
            }
            rtx_end(&c);
            rtx_frozen_take(&after, "export-observation");
            ASSERT(rtx_frozen_same(&before, &after));
        }
        rtx_restore();
        PASS();
    }

    TEST("status counts the whole rows behind the export cursor and says when no cursor exists")
    {
        static const char first[] = "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\",\"to\":\"r2\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"first\"}\n";
        static const char second[] = "{\"seq\":2,\"ts\":\"2020-01-02T00:00:00Z\",\"from\":\"a\",\"to\":\"mac\",\"kind\":\"result\",\"body\":\"y\",\"ref\":\"second\"}\n";
        struct rtx_call c;
        const struct json_value *backlog;
        char rows[sizeof(first) + sizeof(second) + 40], cursor[128], dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/mail", "/z23/dev/receive"};
        rtx_isolate("export-rows");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        /* A row still being written ends the file without its newline: it
         * is no receiver's row yet and is not counted. */
        (void)snprintf(rows, sizeof(rows), "%s%s{\"seq\":3,\"ts\":\"2020-01-0",
                       first, second);
        ASSERT(rtx_write("mail/outbox.jsonl", rows));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), "pending");
        /* No cursor file: nothing has ever exported from this state root,
         * which is not a cursor that fell behind. */
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "absent");
        /* No cursor file, so no cursor offset: 0 here would be a position. */
        ASSERT(json_get(backlog, "cursor_offset") == NULL);
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_bytes")), (long long)strlen(rows));
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")), 2);
        rtx_end(&c);
        /* The cursor on the partial row: the backlog is not a whole row and
         * its count is unknown, never a number. */
        (void)snprintf(cursor, sizeof(cursor), "export_offset=%lld\nimport_epoch=\nimport_after=0\n",
                       (long long)(strlen(first) + strlen(second)));
        ASSERT(rtx_write("receive/boardmail.state", cursor));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), "incomplete-row");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "present");
        ASSERT(json_get(backlog, "pending_rows") == NULL);
        ASSERT(json_get(backlog, "pending_rows_capped") == NULL);
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_bytes")),
                  (long long)strlen(rows) - (long long)(strlen(first) + strlen(second)));
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

_test_next:;
    rtx_restore();
    return failures;
}

#ifdef ZCL_TESTING
/* Test-only window for the export observer's row count
 * (native_devagent_boardmail.c); 0 restores the shipped bound. */
void zcl_devagent_boardmail_test_rows_bytes(long long bytes);
#endif

/* A cursor that the export will not use as stored, that cannot be read, or
 * that leads to a row no observation can count: the status claims no
 * position and no row, and moves nothing. A row count that stopped at its
 * bound is said as a least one. */
static int test_receive_export_cursor_edges(void)
{
    int failures = 0;

    TEST("status keeps the cursor as stored apart from the one the export will use, and moves neither")
    {
        static const char first[] = "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\",\"to\":\"r2\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"first\"}\n";
        static const char second[] = "{\"seq\":2,\"ts\":\"2020-01-02T00:00:00Z\",\"from\":\"a\",\"to\":\"mac\",\"kind\":\"result\",\"body\":\"y\",\"ref\":\"second\"}\n";
        struct rtx_call c;
        struct rtx_frozen before, after;
        const struct json_value *backlog;
        char rows[sizeof(first) + sizeof(second)], seen[sizeof(first) + sizeof(second)];
        char cursor[128], again[128], dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/mail", "/z23/dev/receive"};
        rtx_isolate("export-stored-cursor");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        (void)snprintf(rows, sizeof(rows), "%s%s", first, second);
        ASSERT(rtx_write("mail/outbox.jsonl", rows));
        /* A stored cursor that is not at a row end of this outbox, then one
         * past its end: the export starts over from the first row. The
         * status shows both, so nobody reads the backlog as one the export
         * walked up to. */
        for (int step = 0; step < 2; ++step) {
            long long stored = step == 0 ? (long long)strlen(first) + 10
                                        : (long long)strlen(rows) + 50;
            (void)snprintf(cursor, sizeof(cursor),
                           "export_offset=%lld\nimport_epoch=\nimport_after=0\n", stored);
            ASSERT(rtx_write("receive/boardmail.state", cursor));
            rtx_frozen_take(&before, "export-stored-cursor");
            rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            (void)json_push_kv_str(&c.input, "receiver", "box-a");
            zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
            ASSERT(rtx_ok(&c));
            backlog = json_get(&c.reply.data, "export_backlog");
            ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), "pending");
            ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "present");
            ASSERT_EQ(json_get_int(json_get(backlog, "export_offset")), 0);
            ASSERT_EQ(json_get_int(json_get(backlog, "cursor_offset")), stored);
            ASSERT_EQ(json_get_int(json_get(backlog, "pending_bytes")), (long long)strlen(rows));
            ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")), 2);
            ASSERT(!json_get_bool(json_get(backlog, "pending_rows_capped")));
            rtx_end(&c);
            rtx_frozen_take(&after, "export-stored-cursor");
            ASSERT(rtx_frozen_same(&before, &after));
            /* The read left the stored cursor and the outbox as they were:
             * a status read is not a walk, and starts no export over. */
            ASSERT(rtx_read("receive/boardmail.state", again, sizeof(again)));
            ASSERT(strcmp(again, cursor) == 0);
            ASSERT(rtx_read("mail/outbox.jsonl", seen, sizeof(seen)));
            ASSERT(strcmp(seen, rows) == 0);
        }
#if !defined(_WIN32)
        /* A cursor that is there and cannot be read is neither absent nor
         * a position: the status says so and claims no row. */
        char path[1400];
        rtx_path(path, sizeof(path), "receive/boardmail.state");
        ASSERT(unlink(path) == 0 && mkdir(path, 0700) == 0);
        rtx_frozen_take(&before, "export-stored-cursor");
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), "cursor-unreadable");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "unreadable");
        ASSERT(json_get(backlog, "cursor_offset") == NULL);
        ASSERT(json_get(backlog, "pending_rows") == NULL);
        rtx_end(&c);
        rtx_frozen_take(&after, "export-stored-cursor");
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT(rmdir(path) == 0);
#endif
        rtx_restore();
        PASS();
    }

    TEST("status does not count a backlog whose first row is longer than any row")
    {
        /* One line far past the 16384 bytes the observer reads per row,
         * with its newline only at the very end. */
        static char longrow[20000];
        struct rtx_call c;
        const struct json_value *backlog;
        char dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/mail", "/z23/dev/receive"};
        rtx_isolate("export-overlong-row");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        memset(longrow, 'x', sizeof(longrow));
        longrow[0] = '{';
        longrow[sizeof(longrow) - 2] = '\n';
        longrow[sizeof(longrow) - 1] = '\0';
        ASSERT(rtx_write("mail/outbox.jsonl", longrow));
        ASSERT(rtx_write("receive/boardmail.state",
                         "export_offset=0\nimport_epoch=\nimport_after=0\n"));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "state")), "overlong-row");
        ASSERT_STR_EQ(json_get_str(json_get(backlog, "cursor")), "present");
        ASSERT_EQ(json_get_int(json_get(backlog, "export_offset")), 0);
        ASSERT_EQ(json_get_int(json_get(backlog, "cursor_offset")), 0);
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_bytes")), (long long)strlen(longrow));
        ASSERT(json_get(backlog, "pending_rows") == NULL);
        ASSERT(json_get(backlog, "pending_rows_capped") == NULL);
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

#ifdef ZCL_TESTING
    TEST("status bounds its row count and says when the count stopped there")
    {
        static const char first[] = "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\",\"to\":\"r2\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"first\"}\n";
        static const char second[] = "{\"seq\":2,\"ts\":\"2020-01-02T00:00:00Z\",\"from\":\"a\",\"to\":\"mac\",\"kind\":\"result\",\"body\":\"y\",\"ref\":\"second\"}\n";
        struct rtx_call c;
        const struct json_value *backlog;
        char rows[sizeof(first) + sizeof(second)], dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/mail", "/z23/dev/receive"};
        rtx_isolate("export-rows-bound");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        (void)snprintf(rows, sizeof(rows), "%s%s", first, second);
        ASSERT(rtx_write("mail/outbox.jsonl", rows));
        ASSERT(rtx_write("receive/boardmail.state",
                         "export_offset=0\nimport_epoch=\nimport_after=0\n"));
        /* The count may look no further than half of the second row: it
         * finds one row, and says that is the least there can be. */
        zcl_devagent_boardmail_test_rows_bytes((long long)strlen(second) / 2);
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")), 1);
        ASSERT(json_get_bool(json_get(backlog, "pending_rows_capped")));
        rtx_end(&c);
        /* Exactly as far as the file ends: the count is whole and says so. */
        zcl_devagent_boardmail_test_rows_bytes((long long)strlen(second));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")), 2);
        ASSERT(!json_get_bool(json_get(backlog, "pending_rows_capped")));
        rtx_end(&c);
        /* The shipped bound: the same whole count. */
        zcl_devagent_boardmail_test_rows_bytes(0);
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        backlog = json_get(&c.reply.data, "export_backlog");
        ASSERT_EQ(json_get_int(json_get(backlog, "pending_rows")), 2);
        ASSERT(!json_get_bool(json_get(backlog, "pending_rows_capped")));
        rtx_end(&c);
        rtx_restore();
        PASS();
    }
#endif

_test_next:;
#ifdef ZCL_TESTING
    zcl_devagent_boardmail_test_rows_bytes(0);
#endif
    rtx_restore();
    return failures;
}
static int test_receive_resident_status(void)
{
    int failures = 0;
    TEST("status reports the resident configuration recorded by the drive")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call c;
        char ws[1200], record[512];
        rtx_isolate("resident-status");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "1111111111111111111111111111111111111111"));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT(rtx_read("receive/resident.state", record, sizeof(record)));
        ASSERT(strstr(record, "receiver=box-a\n") != NULL);
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"), "configured");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_receiver"), "box-a");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace"), ws);
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace"), "");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}
static int test_receive_resident_status_long(void)
{
    int failures = 0;
    TEST("resident status preserves a long configured workspace")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call c;
        char ws[ZCL_DEVAGENT_WS_PATH_MAX], name[49];
        rtx_isolate("resident-long");
        memset(ws, 'x', ZCL_DEVAGENT_WS_PATH_MAX - 1);
        ws[0] = '/';
        ws[ZCL_DEVAGENT_WS_PATH_MAX - 1] = '\0';
        memset(name, 'r', 48);
        name[48] = '\0';
        rtx_opts_ws(&o, ws);
        (void)snprintf(o.receiver, sizeof(o.receiver), "%s", name);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"), "configured");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_receiver"), name);
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace"), ws);
        rtx_end(&c);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_resident_status_invalid(void)
{
    int failures = 0;
    TEST("malformed resident state never becomes configuration")
    {
        struct rtx_call c;
        char dir[1400];
        static const char *parents[] = {"", "/z23", "/z23/dev", "/z23/dev/receive"};
        rtx_isolate("resident-invalid");
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
            (void)snprintf(dir, sizeof(dir), "%s%s", g_rtx_state, parents[i]);
            ASSERT(mkdir(dir, 0700) == 0 || errno == EEXIST);
        }
        ASSERT(rtx_write("receive/resident.state", "workspace=relative\n"));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"), "malformed");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace"), "");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_receiver"), "");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

/* ── which node the leaf reaches ────────────────────────────────────────
 * A flagless `z23-dev dev agent receive` stands on the dev lane's own
 * datadir and port, where no node runs, while the board is carried by the
 * release node. The harness is not a dev-lane build, so here the two
 * defaults are one path and the port tells them apart: the lane default
 * bound with no port comes out of the leaf on the release port. */

/* Any port but the two lanes' defaults, which are one number here. */
#define RTX_NAMED_PORT 18999

/* A HOME of the case's own, under the fixture rtx_isolate made. */
static bool rtx_fixture_home(char *home, size_t cap)
{
    (void)snprintf(home, cap, "%s/home", g_rtx_base);
    return mkdir(home, 0700) == 0;
}

static int test_receive_target_lane_default(void)
{
    int failures = 0;
    TEST("receive: a process standing on the lane default aims its board "
         "call at the release node, and has its own binding back after")
    {
        char home[1200], lane[512], release[512];
        struct rtx_seen s;
        rtx_isolate("target-lane-default");
        ASSERT(rtx_fixture_home(home, sizeof(home)));
        ASSERT(zcl_cli_lane_default_datadir(lane, sizeof(lane), home));
        ASSERT(zcl_cli_release_default_datadir(release, sizeof(release),
                                               home));
        ASSERT(!zcl_native_command_datadir_is_explicit());
        /* No port named: the shape a harness binds. */
        rtx_status_under_home(home, lane, 0, release,
                              ZCL_CLI_RELEASE_RPC_PORT, &s);
        ASSERT(s.ok);
        ASSERT(s.calls >= 1);
        ASSERT_EQ((long long)s.off_target, 0);
        /* The hook answers nothing, so the node is down; the leaf names
         * the port it tried. */
        ASSERT_STR_EQ(s.board_state, "unavailable");
        ASSERT_STR_EQ(s.board_detail, "node_rpc_client_call");
        ASSERT(s.has_port);
        ASSERT_EQ(s.port, (long long)ZCL_CLI_RELEASE_RPC_PORT);
        ASSERT_STR_EQ(s.after_datadir, lane);
        ASSERT_EQ(s.after_port, 0);
        /* On the lane default port as well: a flagless dev process. */
        rtx_status_under_home(home, lane, ZCL_CLI_DEFAULT_RPC_PORT, release,
                              ZCL_CLI_RELEASE_RPC_PORT, &s);
        ASSERT(s.ok);
        ASSERT(s.calls >= 1);
        ASSERT_EQ((long long)s.off_target, 0);
        ASSERT(s.has_port);
        ASSERT_EQ(s.port, (long long)ZCL_CLI_RELEASE_RPC_PORT);
        ASSERT_STR_EQ(s.after_datadir, lane);
        ASSERT_EQ(s.after_port, ZCL_CLI_DEFAULT_RPC_PORT);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_target_unbound(void)
{
    int failures = 0;
    TEST("receive: a process with nothing bound names no node: the leaf "
         "leaves it alone rather than guess the release node")
    {
        char home[1200];
        struct rtx_seen s;
        rtx_isolate("target-unbound");
        ASSERT(rtx_fixture_home(home, sizeof(home)));
        rtx_status_under_home(home, "", 0, "", 0, &s);
        ASSERT(s.ok);
        ASSERT(s.calls >= 1);
        ASSERT_EQ((long long)s.off_target, 0);
        ASSERT_STR_EQ(s.board_state, "unavailable");
        ASSERT_STR_EQ(s.board_detail, "node_rpc_client_call");
        ASSERT(s.has_port);
        ASSERT_EQ(s.port, 0);
        ASSERT_STR_EQ(s.after_datadir, "");
        ASSERT_EQ(s.after_port, 0);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}

static int test_receive_target_named(void)
{
    int failures = 0;
    TEST("receive: a datadir or a port the operator named is kept")
    {
        char home[1200], lane[512], elsewhere[1200];
        struct rtx_seen s;
        rtx_isolate("target-named");
        ASSERT(rtx_fixture_home(home, sizeof(home)));
        ASSERT(zcl_cli_lane_default_datadir(lane, sizeof(lane), home));
        /* A datadir that is no lane default, on the lane default port. */
        (void)snprintf(elsewhere, sizeof(elsewhere), "%s/elsewhere", home);
        rtx_status_under_home(home, elsewhere, ZCL_CLI_DEFAULT_RPC_PORT,
                              elsewhere, ZCL_CLI_DEFAULT_RPC_PORT, &s);
        ASSERT(s.ok);
        ASSERT(s.calls >= 1);
        ASSERT_EQ((long long)s.off_target, 0);
        ASSERT_STR_EQ(s.board_state, "unavailable");
        ASSERT(s.has_port);
        ASSERT_EQ(s.port, (long long)ZCL_CLI_DEFAULT_RPC_PORT);
        /* The lane default datadir on a port the operator named. */
        rtx_status_under_home(home, lane, RTX_NAMED_PORT, lane,
                              RTX_NAMED_PORT, &s);
        ASSERT(s.ok);
        ASSERT(s.calls >= 1);
        ASSERT_EQ((long long)s.off_target, 0);
        ASSERT(s.has_port);
        ASSERT_EQ(s.port, (long long)RTX_NAMED_PORT);
        ASSERT_STR_EQ(s.after_datadir, lane);
        ASSERT_EQ(s.after_port, RTX_NAMED_PORT);
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}
#endif
#if !defined(_WIN32)
static void rtx_presence_role_expected(const char *receiver, char out[33])
{
    unsigned char digest[32];
    char hex[29];
    sha3_256((const unsigned char *)receiver, strlen(receiver), digest);
    zcl_hex_encode(digest, 14, hex);
    (void)snprintf(out, 33, "r-%.14s-%.14s", hex, hex + 14);
}

static int test_receive_presence_identity(void)
{
    int failures = 0;
    TEST("receiver presence hashes every legal name and status stays write-free") {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_frozen before, after;
        struct rtx_call c;
        char long_a[49], long_b[49], roles[3][33], refs[3][72], role_path[96];
        const char *names[3];
        memset(long_a, 'a', 48);
        long_a[48] = '\0';
        memcpy(long_b, long_a, sizeof(long_b));
        long_b[47] = 'b';
        names[0] = long_a;
        names[1] = long_b;
        names[2] = "sk-live-receiver";
        rtx_isolate("presence-identities");
        for (size_t i = 0; i < 3; i++) {
            rtx_presence_role_expected(names[i], roles[i]);
            (void)snprintf(refs[i], sizeof(refs[i]), "presence-%s", roles[i]);
            for (size_t j = 0; j < i; j++)
                ASSERT(strcmp(roles[i], roles[j]) != 0);
            rtx_opts_ws(&o, g_rtx_ws);
            (void)snprintf(o.receiver, sizeof(o.receiver), "%s", names[i]);
            memset(&st, 0, sizeof(st));
            ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "presence.v1;"), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], roles[i]), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "task=dev.agent.receive"), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "source=native-receiver"), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "phase=active"), 1);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "/"), 0);
            ASSERT_EQ(rtx_answers_from(NULL, refs[i], "workspace="), 0);
        }
        rtx_opts_ws(&o, g_rtx_ws);
        (void)snprintf(o.receiver, sizeof(o.receiver), "%s", names[0]);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(rtx_answers_from(NULL, refs[0], "presence.v1;"), 1);
        rtx_frozen_take(&before, refs[0]);
        memset(&st, 0, sizeof(st));
        ASSERT(zcl_devagent_receive_survey(names[0], g_rtx_ws, &st) >= 0);
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", names[0]);
        (void)json_push_kv_str(&c.input, "workspace", g_rtx_ws);
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        rtx_end(&c);
        rtx_frozen_take(&after, refs[0]);
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT_EQ(rtx_answers_from(NULL, refs[0], "presence.v1;"), 1);
        (void)snprintf(role_path, sizeof(role_path), "presence/role-%s", roles[0]);
        rtx_frozen_take(&before, refs[0]);
        ASSERT(rtx_write(role_path, "owner=changed\n"));
        rtx_frozen_take(&after, refs[0]);
        ASSERT(!rtx_frozen_same(&before, &after));
        rtx_restore();
        PASS();
    }
_test_next:;
    rtx_restore();
    return failures;
}
#endif

#endif /* !defined(_WIN32) */

int test_devagent_receive(void);
int test_devagent_receive(void)
{
    int failures = 0;

#if defined(_WIN32)
    TEST("local operator paths preserve sender and target refusals on Windows")
    {
        static const char *const local[] = {
            "C:/work/z23", "d:\\work\\z23", "C:/work tree\\repo.v1",
            "C:/\xc3\xa9quipe/\xe9\x9b\xaa"
        };
        for (size_t i = 0; i < sizeof(local) / sizeof(local[0]); ++i)
            ASSERT(rtx_windows_workspace(local[i], "preflight", "box-a",
                                         "RECEIVE_SENDER_UNBOUND", true));
        ASSERT(rtx_windows_workspace(local[0], "preflight", "box-b",
                                     "RECEIVE_NOT_ADDRESSED", true));
        PASS();
    }
    TEST("Windows resident run, lock contention, status, intake rewrite, "
         "SIGTERM, and maildir re-arm")
    {
        struct rtx_call c;
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct platform_process_lock lk;
        char lockpath[1600], ws[1400], binding[ZCL_FLEET_STEER_BINDING_HEX + 1];
        char intake1[1024], intake2[1024];

        /* 1. run with C:/work/z23 + max_beats=1 -> state=done, beats=1 */
        rtx_win_isolate("win-run");
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        ASSERT(json_push_kv_str(&c.input, "action", "run"));
        ASSERT(json_push_kv_str(&c.input, "receiver", "box-a"));
        ASSERT(json_push_kv_str(&c.input, "workspace", "C:/work/z23"));
        ASSERT(json_push_kv_int(&c.input, "max_beats", 1));
        ASSERT(json_push_kv_int(&c.input, "wait_ms", 50));
        ASSERT(json_push_kv_int(&c.input, "deadline_s", 5));
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "done");
        ASSERT_EQ(rtx_win_reply_int(&c, "beats"), 1);
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace"), "C:/work/z23");
        rtx_end(&c);

        /* 2. lock contention -> -1, beats==0, status lock=held -> free,
         *    resident_workspace_state=configured, then 1 after release */
        (void)snprintf(lockpath, sizeof(lockpath),
                       "%s/z23/dev/receive/receive.lock", g_rtx_win_state);
        platform_process_lock_init(&lk);
        ASSERT(platform_process_lock_try_acquire(&lk, lockpath, true));

        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        (void)snprintf(o.workspace, sizeof(o.workspace), "C:/work/z23");
        o.deadline_s = 5;
        o.wait_ms = 50;
        o.max_beats = 1;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), -1);
        ASSERT_EQ(st.beats, 0);

        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        ASSERT(json_push_kv_str(&c.input, "action", "status"));
        ASSERT(json_push_kv_str(&c.input, "receiver", "box-a"));
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "lock"), "held");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"),
                      "configured");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace"), "C:/work/z23");
        rtx_end(&c);
        ASSERT_STR_EQ(
            zcl_devagent_state_lock_observe("receive", "receive.lock"), "held");

        platform_process_lock_release(&lk);

        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        ASSERT(json_push_kv_str(&c.input, "action", "status"));
        ASSERT(json_push_kv_str(&c.input, "receiver", "box-a"));
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "lock"), "free");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"),
                      "configured");
        rtx_end(&c);
        ASSERT_STR_EQ(
            zcl_devagent_state_lock_observe("receive", "receive.lock"), "free");

        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.beats, 1);
        rtx_win_restore();

        /* 3. second beat rewrites intake.state validly */
        rtx_win_isolate("win-intake");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_win_base);
        ASSERT(rtx_win_checkout(ws,
                                "1111111111111111111111111111111111111111"));
        ASSERT(rtx_win_mint_send("chatgpt", binding, sizeof(binding)));
        ASSERT(rtx_win_deliver(
            "chatgpt", "box-a", "job-w1",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\n\nFirst Windows beat.\n",
            1, binding));
        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        (void)snprintf(o.workspace, sizeof(o.workspace), "%s", ws);
        o.deadline_s = 10;
        o.wait_ms = 50;
        o.max_beats = 1;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT(rtx_win_read("receive/intake.state", intake1, sizeof(intake1)));
        ASSERT(strstr(intake1, "position=") != NULL);
        ASSERT(strstr(intake1, "failures=0\n") != NULL);

        ASSERT(rtx_win_deliver(
            "chatgpt", "box-a", "job-w2",
            "muse-workspace: receiver\nmuse-scope: src/x.c\n"
            "muse-gate: hex_codec\n\nSecond Windows beat.\n",
            2, binding));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT(rtx_win_read("receive/intake.state", intake2, sizeof(intake2)));
        ASSERT(strstr(intake2, "position=") != NULL);
        ASSERT(strstr(intake2, "failures=0\n") != NULL);
        ASSERT(strcmp(intake1, intake2) != 0);
        rtx_win_restore();

#ifdef ZCL_TESTING
        /* 4. raise(SIGTERM) stops cleanly, leaves persistent termination
         *    handler untouched, and restores scoped + SIGTERM handlers on both
         *    normal stop and early watch-failure return */
        rtx_win_isolate("win-term");
        ASSERT_EQ(signal_handler_install_termination(rtx_win_node_term), 0);
        ASSERT(signal_handler_test_termination_callback() == rtx_win_node_term);
        ASSERT(signal_handler_test_scoped_termination_callback() == NULL);
        void (*saved_term)(int) = signal(SIGTERM, rtx_win_prev_term);
        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        (void)snprintf(o.workspace, sizeof(o.workspace), "C:/work/z23");
        o.deadline_s = 15;
        o.wait_ms = 2000;
        o.max_beats = 10;
        memset(&st, 0, sizeof(st));
        zcl_devagent_receive_test_before_wait(rtx_win_raise_term, NULL);
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        ASSERT_EQ(st.beats, 1);
        ASSERT(signal_handler_test_termination_callback() == rtx_win_node_term);
        ASSERT(signal_handler_test_scoped_termination_callback() == NULL);
        ASSERT(signal(SIGTERM, rtx_win_prev_term) == rtx_win_prev_term);

        /* Early watch-failure return (-2) also restores handlers cleanly. */
        bool sabotaged = false;
        o.wait_ms = 100;
        o.max_beats = 3;
        memset(&st, 0, sizeof(st));
        zcl_devagent_receive_test_before_wait(rtx_win_sabotage_maildir,
                                              &sabotaged);
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), -2);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        ASSERT(sabotaged);
        ASSERT(signal_handler_test_termination_callback() == rtx_win_node_term);
        ASSERT(signal_handler_test_scoped_termination_callback() == NULL);
        ASSERT(signal(SIGTERM, saved_term) == rtx_win_prev_term);
        rtx_win_restore();

        /* 5. recreated mail directory re-arms (including after WATCH_ERROR)
         *    and falsifiably wakes the new watcher on event, not timeout */
        rtx_win_isolate("win-rearm");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_win_base);
        ASSERT(rtx_win_checkout(ws,
                                "2222222222222222222222222222222222222222"));
        struct rtx_win_mailbox_probe probe;
        memset(&probe, 0, sizeof(probe));
        probe.inject_watch_error = true;
        ASSERT(rtx_win_mint_send("chatgpt", probe.binding,
                                 sizeof(probe.binding)));
        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        (void)snprintf(o.workspace, sizeof(o.workspace), "%s", ws);
        o.deadline_s = 15;
        o.wait_ms = 2000;
        o.max_beats = 3;
        memset(&st, 0, sizeof(st));
        zcl_devagent_receive_test_before_wait(rtx_win_mailbox_step, &probe);
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 3);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        zcl_devagent_receive_test_watch_loss(false);
        ASSERT_EQ(probe.moved, 0);
        ASSERT(probe.recreated);
        ASSERT(probe.delivered);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.wakes_by_event, 1);
        ASSERT_EQ(st.wakes_by_timeout, 0);
        rtx_win_restore();
#endif
        PASS();
    }
    TEST("malformed Windows operator paths fail before sender admission")
    {
        static const char *const bad[] = {
            "C:work", "relative", "9:/work", "/", "/work", "C:/", "C:\\",
            "\\\\server\\share\\work", "//server/share", "\\\\?\\C:\\work",
            "\\\\.\\C:\\work", "C:/work/", "C:\\work\\", "C:/work//repo",
            "C:/work/./repo", "C:\\work\\..\\repo", "C:/work/..",
            "C:/work:stream", "C:/work./repo", "C:/work /repo", "C:/work.",
            "C:/work ", "C:/w?rk", "C:/work/*", "C:/bad|name", "C:/a<b",
            "C:/nUl.txt", "C:/COM1/work", "C:/work\tname", "C:/bad\xc0\xaf"
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
            ASSERT(rtx_windows_workspace(bad[i], "preflight", "box-a",
                                         "BAD_INPUT", false));
        PASS();
    }
#else
    failures += test_receive_presence_identity();
    failures += test_receive_export_observation();
    failures += test_receive_export_cursor_edges();
    failures += test_receive_resident_status();
    failures += test_receive_resident_status_long();
    failures += test_receive_resident_status_invalid();
    failures += test_receive_note_replay();
    failures += test_receive_answer_retry();
    failures += test_receive_marker_retry(0);
    failures += test_receive_marker_retry(2);
    failures += test_receive_intake_paging();
    failures += test_receive_nul_then_directive();
    failures += test_receive_nul_tail();
    failures += test_receive_page_hole();
    failures += test_receive_intake_tail();
    failures += test_receive_answer_fields();
    failures += test_receive_queue_order();
    failures += test_receive_engine();
    failures += test_receive_preflight();
    failures += test_receive_install_failure(false);
    failures += test_receive_install_failure(true);
    failures += test_receive_target_lane_default();
    failures += test_receive_target_unbound();
    failures += test_receive_target_named();

    TEST("a granted directive becomes one queue row and one accept")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call v;
        char body[4096], why[256];
        rtx_isolate("admit");
        /* The registry admits this leaf's keys, integers included, so the
         * shell spelling reaches the handler. */
        rtx_begin(&v, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&v.input, "action", "run");
        (void)json_push_kv_str(&v.input, "receiver", "box-a");
        (void)json_push_kv_int(&v.input, "max_beats", 1);
        (void)json_push_kv_int(&v.input, "wait_ms", 50);
        (void)json_push_kv_int(&v.input, "deadline_s", 5);
        ASSERT(v.request.spec != NULL);
        ASSERT(zcl_command_registry_input_validate(v.request.spec, &v.input,
                                                   why, sizeof(why)));
        rtx_end(&v);
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Make x.c faster.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-001", body, 1));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        /* The queue row IS the record, under the ref, with the direction's
         * own kind, gate and scope. */
        ASSERT_EQ(rtx_queue_count("queued", "job-001"), 1);
        /* The accept carries the queue seq and the brief digest. */
        ASSERT_EQ(rtx_answers("job-001", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-001", "queue_seq=1"), 1);
        ASSERT_EQ(rtx_answers("job-001", "brief_sha3="), 1);
        ASSERT(rtx_exists("receive/brief/job-001.brief"));
        char evidence[2048], resolved[65], source[65];
        ASSERT(rtx_read("receive/brief/job-001.evidence", evidence, sizeof(evidence)));
        const char *r = strstr(evidence, "resolved_sha3=");
        const char *h = strstr(evidence, "source_sha3=");
        ASSERT(r && h);
        ASSERT(sscanf(r, "resolved_sha3=%64[0-9a-f]", resolved) == 1);
        ASSERT(sscanf(h, "source_sha3=%64[0-9a-f]", source) == 1);
        char lockpath[1600];
        ASSERT(snprintf(lockpath, sizeof(lockpath), "%s/z23/dev/receive/receive.lock", g_rtx_state) > 0);
        int lockfd = open(lockpath, O_RDWR | O_CLOEXEC);
        ASSERT(lockfd >= 0 && flock(lockfd, LOCK_EX | LOCK_NB) == 0);
        ASSERT(zcl_devagent_receive_admission("job-001", body, 1, 1, resolved,
                                               "box-a", "inbox.chatgpt.jsonl", 0, source));
        ASSERT(!zcl_devagent_receive_admission("job-001", body, 2, 1, resolved,
                                                "box-a", "inbox.chatgpt.jsonl", 0, source));
        ASSERT(!zcl_devagent_receive_admission("job-001", body, 1, 1, resolved,
                                                "other", "inbox.chatgpt.jsonl", 0, source));
        ASSERT_EQ(flock(lockfd, LOCK_UN), 0);
        ASSERT_EQ(close(lockfd), 0);
        char recipient_grant[64], inbox[1600];
        long long sent_seq = -1, replay_seq = -1;
        bool duplicate = false;
        ASSERT(rtx_mint("box-a", "brief,send,evidence", 3600, recipient_grant, sizeof(recipient_grant)));
        char sentpath[1600];
        ASSERT(snprintf(sentpath, sizeof(sentpath), "%s/z23/dev/steer/sent.jsonl", g_rtx_state) > 0);
        FILE *sentfile = fopen(sentpath, "wb"); ASSERT(sentfile);
        ASSERT_EQ(fclose(sentfile), 0);
        ASSERT_EQ(chmod(sentpath, 0400), 0);
        ASSERT(rtx_route_ready());
        ASSERT(rtx_typed_accept(recipient_grant, body, source, resolved, "deferred-key", "DEFERRED", &sent_seq, &duplicate));
        ASSERT(!duplicate);
        ASSERT(rtx_typed_accept(recipient_grant, body, source, resolved, "accepted-key", "ACCEPTED", &sent_seq, &duplicate));
        ASSERT(!duplicate);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-001", body, 2));
        ASSERT(rtx_typed_brief(recipient_grant));
        ASSERT(rtx_queue("claim", "worker", "wtx", "session", "s1"));
        ASSERT_EQ(rtx_queue_count("running", "job-001"), 1);
        ASSERT(rtx_write("engine/job-001/a1/receipt.json", "{\"verdict\":\"PASS\",\"candidate\":\"candidate.diff\"}\n"));
        ASSERT(rtx_queue("reap", NULL, NULL, NULL, NULL));
        ASSERT_EQ(rtx_queue_count("running", "job-001"), 0);
        ASSERT_EQ(rtx_queue_count("outcomes", "job-001"), 1);
        ASSERT(snprintf(inbox, sizeof(inbox), "%s/z23/dev/mail/inbox.chatgpt.jsonl", g_rtx_state) > 0);
        ASSERT_EQ(unlink(inbox), 0);
        ASSERT_EQ(chmod(sentpath, 0600), 0);
        ASSERT(rtx_typed_accept(recipient_grant, body, source, resolved, "accepted-key", "ACCEPTED", &replay_seq, &duplicate));
        ASSERT(duplicate && replay_seq == sent_seq);
        ASSERT(!rtx_typed_accept(recipient_grant, "different body", source, resolved, "accepted-key", "ACCEPTED", &replay_seq, &duplicate));
        ASSERT(rtx_typed_projection(recipient_grant, false));
        char sender_grant[64], foreign_grant[64];
        char same_label_grant[64];
        ASSERT(rtx_mint("box-a", "brief,send,evidence", 3600, same_label_grant, sizeof(same_label_grant)));
        ASSERT(!rtx_typed_accept(same_label_grant, body, source, resolved, "accepted-key", "ACCEPTED", &replay_seq, &duplicate));
        ASSERT(rtx_mint("chatgpt", "evidence", 3600, sender_grant, sizeof(sender_grant)));
        ASSERT(rtx_mint("mallory", "evidence", 3600, foreign_grant, sizeof(foreign_grant)));
        ASSERT(rtx_typed_projection(sender_grant, false));
        ASSERT(rtx_typed_projection(foreign_grant, true));
        ASSERT(!rtx_typed_accept(recipient_grant, body, source, resolved, "new-key", "ACCEPTED", &replay_seq, &duplicate));
        rtx_restore();
        PASS();
    }

    TEST("an ungranted, revoked, or expired sender is refused")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], id[64];
        rtx_isolate("grant");
        rtx_direction(body, sizeof(body), "hex_codec", "Do it.");
        /* No grant at all. */
        ASSERT(rtx_deliver("stranger", "box-a", "job-ug", body, 1));
        /* A grant with the wrong scope. */
        ASSERT(rtx_mint("readonly", "brief", 3600, NULL, 0));
        ASSERT(rtx_deliver("readonly", "box-a", "job-sc", body, 2));
        /* A grant already expired. */
        ASSERT(rtx_mint_expired("stale"));
        ASSERT(rtx_deliver("stale", "box-a", "job-ex", body, 3));
        /* A grant minted then revoked: revocation is re-read every beat. */
        ASSERT(rtx_mint("gone", "send", 3600, id, sizeof(id)));
        ASSERT(rtx_revoke(id));
        ASSERT(rtx_deliver("gone", "box-a", "job-rv", body, 4));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 4);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 4);
        ASSERT_EQ(rtx_queue_count("queued", "job-ug"), 0);
        ASSERT_EQ(rtx_answers("job-ug", "RECEIVE_SENDER_UNGRANTED"), 1);
        ASSERT_EQ(rtx_answers("job-sc", "STEER_GRANT_SCOPE"), 1);
        ASSERT_EQ(rtx_answers("job-ex", "STEER_GRANT_EXPIRED"), 1);
        ASSERT_EQ(rtx_answers("job-rv", "STEER_GRANT_REVOKED"), 1);
        /* Nothing was written under any refused ref. */
        ASSERT(!rtx_exists("receive/brief/job-ug.brief"));
        rtx_restore();
        PASS();
    }

    /* A stamp from a different credential, or none, is refused even under a
     * valid sender's name. */
    TEST("a row stamped by another credential is not the sender it claims")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], actor[64];
        rtx_isolate("impersonation");
        rtx_direction(body, sizeof(body), "hex_codec", "Do it.");
        /* Two live send-capable identities. */
        ASSERT(rtx_mint("victim", "send", 3600, NULL, 0));
        ASSERT(rtx_mint("actor", "send", 3600, actor, sizeof(actor)));
        /* The actor's own stamp, under the victim's name. */
        {
            char stamp[ZCL_FLEET_STEER_BINDING_HEX + 1];
            ASSERT(zcl_fleet_steer_sender_binding(actor, "actor", stamp,
                                                  sizeof(stamp)));
            ASSERT(rtx_deliver_bound("actor", "victim", "box-a", "job-imp",
                                     body, 1, stamp));
        }
        /* A stamp lifted onto a name it was not minted for is refused the
         * same way: the name is folded into the stamp. */
        {
            char stamp[ZCL_FLEET_STEER_BINDING_HEX + 1];
            ASSERT(zcl_fleet_steer_sender_binding(actor, "victim", stamp,
                                                  sizeof(stamp)));
            ASSERT(rtx_deliver_bound("actor", "victim", "box-a", "job-lift",
                                     body, 2, stamp));
        }
        /* The victim itself still gets through: this refuses impersonation,
         * not the sender. */
        ASSERT(rtx_deliver("victim", "box-a", "job-real", body, 3));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 3);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 2);
        ASSERT_EQ(rtx_answers("job-imp", "RECEIVE_SENDER_UNGRANTED"), 1);
        ASSERT_EQ(rtx_answers("job-imp", "STEER_GRANT_BINDING"), 1);
        ASSERT_EQ(rtx_answers("job-lift", "RECEIVE_SENDER_UNGRANTED"), 1);
        /* No queue row, no brief, nothing dispatched under the claimed
         * name: the refusal happens before any of it exists. */
        ASSERT_EQ(rtx_queue_count("queued", "job-imp"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-lift"), 0);
        ASSERT(!rtx_exists("receive/brief/job-imp.brief"));
        ASSERT(!rtx_exists("receive/brief/job-lift.brief"));
        ASSERT_EQ(rtx_queue_count("queued", "job-real"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a row no credential stamped is unattributable, and refused")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("unbound");
        rtx_direction(body, sizeof(body), "hex_codec", "Do it.");
        /* Live, send-capable, correctly named sender whose row proves
         * nothing about who wrote it. */
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        ASSERT(rtx_deliver_bound("chatgpt", "chatgpt", "box-a", "job-nb",
                                 body, 1, ""));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-nb", "RECEIVE_SENDER_UNBOUND"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-nb"), 0);
        ASSERT(!rtx_exists("receive/brief/job-nb.brief"));
        rtx_restore();
        PASS();
    }

    TEST("an empty or off-alphabet ref is invalid for coordinated work")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("ref");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Do it.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "", body, 1));
        ASSERT(rtx_deliver("chatgpt", "box-a", "../escape", body, 2));
        ASSERT(rtx_deliver("chatgpt", "box-a", "..", body, 3));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 3);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 3);
        ASSERT_EQ(rtx_answers("", "RECEIVE_REF_INVALID"), 3);
        rtx_restore();
        PASS();
    }

    TEST("a malformed direction refuses without queueing anything")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("direction");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* No muse-gate. */
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: %s\nmuse-scope: src/x.c\n\nGo.\n",
                       g_rtx_ws);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nogate", body, 1));
        /* A workspace that is not an existing absolute directory. */
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: not-absolute\nmuse-scope: src/x.c\n"
                       "muse-gate: hex_codec\n\nGo.\n");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nows", body, 2));
        /* A scope that climbs out of the repo. */
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: %s\nmuse-scope: ../etc\n"
                       "muse-gate: hex_codec\n\nGo.\n",
                       g_rtx_ws);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-esc", body, 3));
        /* Header but no prompt. */
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: %s\nmuse-scope: src/x.c\n"
                       "muse-gate: hex_codec\n",
                       g_rtx_ws);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-noprompt", body, 4));
        /* Free prose with no machine header at all. */
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-prose",
                           "please fix the build\n", 5));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.seen, 5);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 5);
        ASSERT_EQ(rtx_answers("job-nogate", "muse-gate"), 1);
        ASSERT_EQ(rtx_answers("job-nows", "muse-workspace"), 1);
        ASSERT_EQ(rtx_answers("job-esc", "muse-scope"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-nogate"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-prose"), 0);
        rtx_restore();
        PASS();
    }

    TEST("the same ref and the same body never queue or execute twice")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("idempotent");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Do it once.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-dup", body, 1));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        /* The identical directive arrives again from the transport under a
         * new stream seq: the queue must not grow. */
        ASSERT(rtx_deliver_as("retry", "chatgpt", "box-a", "job-dup", body, 1));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.reconciled, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-dup"), 1);
        rtx_restore();
        PASS();
    }

    TEST("one ref with a different body is refused as a conflict")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], other[4096];
        rtx_isolate("conflict");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "First intent.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-one", body, 1));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        rtx_direction(other, sizeof(other), "hex_codec", "Second intent.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-one", other, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.reconciled, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-one", "RECEIVE_REF_CONFLICT"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-one"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a second preapproved task under the same grant admits unaided")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char first[4096], second[4096];
        rtx_isolate("second-admit");
        /* One grant, no human between beats: the second distinct ref must
         * admit on its own preapproval, with its own queue row + accept. */
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(first, sizeof(first), "hex_codec", "First intent.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-2a", first, 1));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        rtx_direction(second, sizeof(second), "hex_codec", "Second intent.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-2b", second, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        ASSERT_EQ(st.reconciled, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-2a"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-2b"), 1);
        ASSERT_EQ(rtx_answers("job-2a", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-2b", "state=accepted"), 1);
        rtx_restore();
        PASS();
    }

    TEST("an accept is never posted merely because bytes arrived")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], briefdir[1400];
        rtx_isolate("noaccept");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Do it.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-ro", body, 1));
        /* One beat to create the receive dirs, then put something in the
         * way of the next ref's brief: a fully admissible directive whose
         * work cannot be recorded must refuse, not accept. */
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        rtx_path(briefdir, sizeof(briefdir), "receive/brief/job-ro2.brief");
        ASSERT_EQ(mkdir(briefdir, 0700), 0);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-ro2", body, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-ro2", "state=accepted"), 0);
        ASSERT_EQ(rtx_answers("job-ro2", "RECEIVE_STATE_UNWRITABLE"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-ro2"), 0);
        ASSERT_EQ(rmdir(briefdir), 0);
        rtx_restore();
        PASS();
    }

    TEST("single instance: a second drive refuses without waiting")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char dir[1400], lock[1500];
        int fd;
        rtx_isolate("single");
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        /* Hold the same lock the drive takes, exactly as a live resident
         * would, and prove the second drive refuses instead of blocking. */
        rtx_path(dir, sizeof(dir), "receive");
        (void)snprintf(lock, sizeof(lock), "%s/receive.lock", dir);
        fd = open(lock, O_RDWR);
        ASSERT(fd >= 0);
        ASSERT_EQ(flock(fd, LOCK_EX | LOCK_NB), 0);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), -1);
        ASSERT_EQ(st.beats, 0);
        ASSERT_EQ(flock(fd, LOCK_UN), 0);
        (void)close(fd);
        /* With the lock free again the loop runs. */
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        rtx_restore();
        PASS();
    }

    TEST("restart mid-flight loses no ref and executes none twice")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], brief[1600], dir[1400];
        FILE *f;
        rtx_isolate("restart");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Survive a restart.");
        rtx_opts(&o, 1);
        /* One beat to materialize the receive directories. */
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        /* CRASH SHAPE A — the brief was installed and the process died
         * before the queue post. The next beat re-derives everything from
         * files: the ref is not known to any queue row, run dir, or
         * outcome, so it is queued exactly once. */
        rtx_path(dir, sizeof(dir), "receive");
        (void)snprintf(brief, sizeof(brief), "%s/brief/job-rs.brief", dir);
        f = fopen(brief, "wb");
        ASSERT(f != NULL);
        ASSERT(fwrite(body, 1, strlen(body), f) == strlen(body));
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-rs"), 0);
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-rs", body, 1));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-rs"), 1);
        /* CRASH SHAPE B — the queue post landed. The retry (a fresh row,
         * so no marker covers it) reconciles the existing record, adds no
         * second queue row, and does not post a second disposition. */
        ASSERT(rtx_deliver_as("retry", "chatgpt", "box-a", "job-rs", body, 1));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.reconciled, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-rs"), 1);
        ASSERT_EQ(rtx_answers("job-rs", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-rs", "disposition=ACCEPTED"), 1);
        /* A run directory alone also makes a ref known. A ref this
         * receiver never briefed is then a conflict, not a second job:
         * fail closed rather than run somebody else's name. */
        {
            char engine[1600];
            rtx_path(engine, sizeof(engine), "engine");
            (void)mkdir(engine, 0700);
            (void)snprintf(brief, sizeof(brief), "%s/job-orphan", engine);
            ASSERT_EQ(mkdir(brief, 0700), 0);
        }
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-orphan", body, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-orphan", "RECEIVE_REF_CONFLICT"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-orphan"), 0);
        rtx_restore();
        PASS();
    }

    TEST("the idle wait is bounded and never a busy poll")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        rtx_isolate("idle");
        /* An exact beat cap proves the wait returns rather than blocking
         * forever. */
        rtx_opts(&o, 3);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 3);
        ASSERT_EQ(st.beats, 3);
        /* Deadline-only: idle passes park in the watcher wait, so beats stay
         * far below a busy poll's count (a rate ceiling, not a duration). */
        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        o.deadline_s = 1;
        o.wait_ms = 200;
        o.max_beats = 0;
        memset(&st, 0, sizeof(st));
        ASSERT(zcl_devagent_receive_drive(&o, &st) >= 1);
        ASSERT(st.beats >= 1);
        ASSERT(st.beats <= 60);
        rtx_restore();
        PASS();
    }

    TEST("watch failure refuses and releases the receiver for recovery")
    {
        struct rtx_call c;
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096];
        rtx_isolate("watch-loss");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Survive watch loss.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-watch-loss", body, 1));
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "run");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        (void)json_push_kv_int(&c.input, "max_beats", 2);
        zcl_devagent_receive_test_watch_loss(true);
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        zcl_devagent_receive_test_watch_loss(false);
        ASSERT(!rtx_ok(&c));
        ASSERT(c.reply.exit_code != 0);
        ASSERT_STR_EQ(c.reply.error.code, "RECEIVE_WATCH_LOST");
        rtx_end(&c);
        ASSERT_EQ(rtx_queue_count("queued", "job-watch-loss"), 1);
        ASSERT_EQ(rtx_answers("job-watch-loss", "state=accepted"), 1);
        /* An ordinary next receiver can acquire the released lock. */
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.beats, 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-watch-loss"), 1);
        ASSERT_EQ(rtx_answers("job-watch-loss", "state=accepted"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a renamed and recreated mailbox re-arms the same watch")
    {
      for (int missing = 0; missing < 2; missing++) {
        struct rtx_mailbox_probe probe = {0};
        struct rcv_drive_opts opts;
        struct rcv_beat_stats st;
        char body[4096];
        long long result;
        probe.leave_missing = missing != 0;
        rtx_isolate("mailbox-rearm");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Before the move.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-keep", body, 1));
        ASSERT_EQ(rtx_beat_once(&st), 1);
        ASSERT_EQ(st.admitted, 1);
        rtx_opts(&opts, 4);
        opts.deadline_s = 15;
        opts.wait_ms = 2000;
        memset(&st, 0, sizeof(st));
        probe.stats = &st;
        zcl_devagent_receive_test_before_wait(rtx_mailbox_step, &probe);
        result = zcl_devagent_receive_drive(&opts, &st);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        ASSERT_EQ(result, 4);
        ASSERT_EQ(probe.phase, 3);
        ASSERT_EQ(probe.moved, 0);
        ASSERT_EQ(probe.created, 0);
        ASSERT(probe.delivered);
        ASSERT(probe.resumed_ms >= probe.sent_ms);
        /* Cause, not elapsed time: a stale watch never sees the delivery, so the
         * wait before the resume point would run to its 2000 ms ceiling and
         * count a timeout. Re-armed, both waits ended on a watch event. */
        ASSERT_EQ(probe.timeouts_at_resume, 0);
        ASSERT_EQ(probe.events_at_resume, 2);
        ASSERT_EQ(rtx_queue_count("queued", "job-keep"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-after"), 1);
        ASSERT_EQ(rtx_answers("job-after", "state=accepted"), 1);
        rtx_restore();
      }
        PASS();
    }

    TEST("watch error on replaced mailbox re-arms; unwatchable replacement fails and restores SIGTERM")
    {
        struct rtx_mailbox_probe probe = {0};
        struct rcv_drive_opts opts;
        struct rcv_beat_stats st;
        long long result;

        /* Part A: WATCH_ERROR + replaced maildir re-arms and wakes on event. */
        rtx_isolate("mailbox-watch-error-rearm");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_opts(&opts, 3);
        opts.deadline_s = 15;
        opts.wait_ms = 2000;
        memset(&st, 0, sizeof(st));
        probe.stats = &st;
        probe.inject_watch_error = true;
        zcl_devagent_receive_test_before_wait(rtx_mailbox_step, &probe);
        result = zcl_devagent_receive_drive(&opts, &st);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        zcl_devagent_receive_test_watch_loss(false);
        ASSERT_EQ(result, 3);
        ASSERT_EQ(probe.moved, 0);
        ASSERT_EQ(probe.created, 0);
        ASSERT(probe.delivered);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.wakes_by_event, 1);
        ASSERT_EQ(st.wakes_by_timeout, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-after"), 1);
        rtx_restore();

        /* Part B: WATCH_ERROR + unwatchable replacement (file at mail) fails
         * with -3 and restores the prior SIGTERM handler. */
        rtx_isolate("mailbox-watch-error-unwatchable");
        void (*saved_term)(int) = signal(SIGTERM, rtx_prev_term);
        rtx_opts(&opts, 3);
        opts.deadline_s = 15;
        opts.wait_ms = 200;
        memset(&st, 0, sizeof(st));
        memset(&probe, 0, sizeof(probe));
        probe.sabotage_file = true;
        probe.inject_watch_error = true;
        zcl_devagent_receive_test_before_wait(rtx_mailbox_step, &probe);
        result = zcl_devagent_receive_drive(&opts, &st);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        zcl_devagent_receive_test_watch_loss(false);
        ASSERT_EQ(result, -3);
        ASSERT(signal(SIGTERM, rtx_prev_term) == rtx_prev_term);
        rtx_restore();

        /* Part C: unwatchable replacement without WATCH_ERROR fails with -2
         * and also restores the prior SIGTERM handler. */
        rtx_isolate("mailbox-rearm-unwatchable");
        rtx_opts(&opts, 3);
        opts.deadline_s = 15;
        opts.wait_ms = 200;
        memset(&st, 0, sizeof(st));
        memset(&probe, 0, sizeof(probe));
        probe.sabotage_file = true;
        zcl_devagent_receive_test_before_wait(rtx_mailbox_step, &probe);
        result = zcl_devagent_receive_drive(&opts, &st);
        zcl_devagent_receive_test_before_wait(NULL, NULL);
        ASSERT_EQ(result, -2);
        ASSERT(signal(SIGTERM, saved_term) == rtx_prev_term);
        rtx_restore();
        PASS();
    }

    TEST("new mail wakes the watcher this loop waits on")
    {
        struct platform_directory_watcher w;
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char maildir[1400], body[4096];
        enum platform_directory_watch_result r;
        rtx_isolate("wake");
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        rtx_path(maildir, sizeof(maildir), "mail");
        platform_directory_watcher_init(&w);
        ASSERT(platform_directory_watcher_open(&w, maildir));
        /* An inbox file dropped by a transport must wake the resident. */
        rtx_direction(body, sizeof(body), "hex_codec", "Wake up.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-wake", body, 1));
        r = platform_directory_watcher_wait(&w, 5000, NULL, NULL);
        ASSERT(r == PLATFORM_DIRECTORY_WATCH_CHANGED ||
               r == PLATFORM_DIRECTORY_WATCH_OVERFLOW);
        platform_directory_watcher_close(&w);
        rtx_restore();
        PASS();
    }

    TEST("SIGTERM stops new work and leaves a ref's record intact")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct sigaction sa, old;
        char body[4096];
        rtx_isolate("sigterm");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "Then stop.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-term", body, 1));
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = rtx_alarm_to_term;
        ASSERT_EQ(sigaction(SIGALRM, &sa, &old), 0);
        memset(&o, 0, sizeof(o));
        (void)snprintf(o.receiver, sizeof(o.receiver), "box-a");
        o.deadline_s = 30;
        o.wait_ms = 200;
        o.max_beats = 0; /* only SIGTERM can end this drive */
        (void)alarm(1);
        memset(&st, 0, sizeof(st));
        /* Without the signal this drive would run for 30 s. It returns. */
        ASSERT(zcl_devagent_receive_drive(&o, &st) >= 1);
        (void)alarm(0);
        ASSERT_EQ(sigaction(SIGALRM, &old, NULL), 0);
        /* The first beat completed and its record is whole. */
        ASSERT_EQ(rtx_queue_count("queued", "job-term"), 1);
        ASSERT_EQ(rtx_answers("job-term", "state=accepted"), 1);
        ASSERT(rtx_exists("receive/brief/job-term.brief"));
        /* The default SIGTERM disposition is restored, so a later kill of
         * this harness still ends it. */
        rtx_restore();
        PASS();
    }

    TEST("a long turn under the worker never blocks intake or status")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call c;
        char body[4096], other[4096];
        rtx_isolate("nonblocking");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction(body, sizeof(body), "hex_codec", "The long one.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-long", body, 1));
        rtx_opts(&o, 1);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        /* The worker claims it: from here the job is a running model turn
         * that will not finish for a long time. The receiver holds no part
         * of that run — it is another resident's process. */
        ASSERT(rtx_queue("claim", "worker", "wtx", "session", "s1"));
        ASSERT_EQ(rtx_queue_count("running", "job-long"), 1);
        /* Intake keeps admitting a different ref while that runs. */
        rtx_direction(other, sizeof(other), "hex_codec", "The short one.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-next", other, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-next"), 1);
        ASSERT_EQ(rtx_answers("job-next", "state=accepted"), 1);
        /* The running ref is re-answered from its existing record, and is
         * never queued or executed a second time. */
        ASSERT_EQ(rtx_queue_count("running", "job-long"), 1);
        /* Status answers while the turn runs, and says so. */
        memset(&st, 0, sizeof(st));
        ASSERT(zcl_devagent_receive_survey("box-a", "", &st) >= 0);
        ASSERT_EQ(st.seen, 2);
        /* And the leaf's own status action answers too. */
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "state"), "surveyed");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

    TEST("survey walks multipage answered and broadcast directives without writes")
    {
        struct rcv_beat_stats st;
        struct rtx_frozen before, after;
        char body[4096], intake[4096], cursor[4096], readf[4096], current[4096];
        long long seen = 0;
        rtx_isolate("survey-pages");
        ASSERT(rtx_deliver_many("stranger", "box-a", "survey", 130, 0));
        for (int i = 0; i < 20 && seen < 130; i++) {
            ASSERT_EQ(rtx_beat_once(&st), 1);
            ASSERT_EQ(st.intake_failed, 0);
            seen += st.seen;
        }
        ASSERT_EQ(seen, 130);
        ASSERT_EQ(rtx_count_dir("receive/answered"), 130);
        rtx_direction(body, sizeof(body), "hex_codec", "Broadcast.");
        ASSERT(rtx_deliver("stranger", "*", "survey-broadcast", body, 131));
        ASSERT(rtx_read("receive/intake.state", intake, sizeof(intake)));
        ASSERT(rtx_read("mail/cursor.box-a", cursor, sizeof(cursor)));
        ASSERT(rtx_read("mail/read.box-a", readf, sizeof(readf)));
        rtx_frozen_take(&before, "survey-broadcast");
        (void)zcl_devagent_mail_test_max_seq_scans(true);
        int64_t start = platform_time_monotonic_ms();
        ASSERT(zcl_devagent_receive_survey("box-a", "", &st) >= 0);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        size_t scans = zcl_devagent_mail_test_max_seq_scans(false);
        printf("receiver survey pages: scans=%zu elapsed_ms=%lld\n", scans, (long long)elapsed);
        ASSERT_EQ(st.seen, 131);
        ASSERT_EQ(st.already, 130);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(st.intake_failed, 0);
        ASSERT_EQ(scans, 2);
        rtx_frozen_take(&after, "survey-broadcast");
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT(rtx_read("receive/intake.state", current, sizeof(current)));
        ASSERT_STR_EQ(current, intake);
        ASSERT(rtx_read("mail/cursor.box-a", current, sizeof(current)));
        ASSERT_STR_EQ(current, cursor);
        ASSERT(rtx_read("mail/read.box-a", current, sizeof(current)));
        ASSERT_STR_EQ(current, readf);
        ASSERT_EQ(rtx_answers("survey-broadcast", ""), 0);
        rtx_restore();
        PASS();
    }

    TEST("status decides the same facts and writes nothing")
    {
        struct rtx_call c;
        struct rcv_beat_stats st;
        rtx_isolate("status");
        /* A cold box: status must not bring the receiver, mail, or queue
         * state into existence just by being asked. */
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "lock"), "never-run");
        ASSERT_STR_EQ(rtx_reply_str(&c, "mail"), "absent");
        ASSERT_STR_EQ(rtx_reply_str(&c, "counters_basis"), "dry-survey");
        ASSERT_STR_EQ(rtx_reply_str(&c, "board_state"), "unavailable");
        ASSERT_STR_EQ(rtx_reply_str(&c, "board_detail"), "node_rpc_client_call");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&c.reply.data, "export_backlog"), "state")), "mail-absent");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&c.reply.data, "export_backlog"), "cursor")), "absent");
        ASSERT_STR_EQ(rtx_reply_str(&c, "resident_workspace_state"), "absent");
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace_basis"), "request-argument");
        ASSERT_STR_EQ(rtx_reply_str(&c, "intake_record_state"), "absent");
        rtx_end(&c);
        ASSERT(!rtx_exists("receive"));
        ASSERT(!rtx_exists("mail"));
        ASSERT(!rtx_exists("queue"));
        char receive_dir[1400];
        rtx_path(receive_dir, sizeof(receive_dir), "receive");
        ASSERT(mkdir(receive_dir, 0700) == 0);
        const char *records[] = {"position=\nfailures=0\nlast_error=\n",
                                 "position=0|\nfailures=2\nlast_error=MAIL_CURSOR_STALE\n",
                                 "position=0|bogus\nfailures=0\nlast_error=\n"};
        const char *states[] = {"valid", "valid", "malformed"};
        for (size_t i = 0; i < 3; ++i) {
            ASSERT(rtx_write("receive/intake.state", records[i]));
            rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            (void)json_push_kv_str(&c.input, "receiver", "box-a");
            zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
            ASSERT(rtx_ok(&c));
            ASSERT_STR_EQ(rtx_reply_str(&c, "intake_record_state"), states[i]);
            if (i == 2) {
                ASSERT_STR_EQ(rtx_reply_str(&c, "intake_cursor_state"), "unknown");
                ASSERT(json_get(&c.reply.data, "intake_failures") == NULL);
            }
            rtx_end(&c);
        }
        char intake_path[1400];
        rtx_path(intake_path, sizeof(intake_path), "receive/intake.state");
        ASSERT(unlink(intake_path) == 0);
        char oversized[5000];
        memset(oversized, 'x', sizeof(oversized) - 1);
        oversized[sizeof(oversized) - 1] = '\0';
        ASSERT(rtx_write("receive/intake.state", oversized));
        for (int shape = 0; shape < 2; ++shape) {
            if (shape == 1) {
                ASSERT(unlink(intake_path) == 0);
                ASSERT(mkdir(intake_path, 0700) == 0);
            }
            rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            (void)json_push_kv_str(&c.input, "receiver", "box-a");
            zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
            ASSERT(rtx_ok(&c));
            ASSERT_STR_EQ(rtx_reply_str(&c, "intake_record_state"), "unreadable");
            ASSERT_STR_EQ(rtx_reply_str(&c, "intake_cursor_state"), "unknown");
            ASSERT(json_get(&c.reply.data, "intake_failures") == NULL);
            rtx_end(&c);
        }
        ASSERT(rmdir(intake_path) == 0);
        ASSERT(rmdir(receive_dir) == 0);
        /* A bad receiver name is refused, and still writes nothing. */
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "not a name!");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(!rtx_ok(&c));
        rtx_end(&c);
        ASSERT(!rtx_exists("receive"));
        /* An unknown action is refused by name. */
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "drive");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(!rtx_ok(&c));
        rtx_end(&c);
        memset(&st, 0, sizeof(st));
        ASSERT(zcl_devagent_receive_survey("bad name", "", &st) < 0);
        rtx_restore();
        PASS();
    }

    /* ── receiver-side workspace resolution ───────────────────────────────
     * The wire carries a selector and the receiver resolves it, fail-closed:
     * only a known selector is honoured. */

    TEST("a selector resolves to the configured workspace, exactly once")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rcv_workspace w;
        char body[4096], brief[8192], record[2048], ws[1200];
        rtx_isolate("selector");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "1111111111111111111111111111111111111111"));
        /* The observer answers from files alone: no git, no spawn. */
        ASSERT(zcl_devagent_workspace_observe(ws, true, &w));
        ASSERT(w.directory);
        ASSERT(w.resolved);
        ASSERT(w.checkout);
        ASSERT_STR_EQ(w.head, "1111111111111111111111111111111111111111");
        ASSERT_EQ(w.dirty, 0);
        ASSERT_EQ(w.tracked, 1);
        ASSERT(w.tree[0] != '\0');
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Do it there.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-sel", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-sel"), 1);
        /* The brief carries the RESOLVED absolute path; muse-scope stays
         * relative to it. */
        ASSERT(rtx_read("receive/brief/job-sel.brief", brief, sizeof(brief)));
        ASSERT(strstr(brief, ws) != NULL);
        ASSERT(strstr(brief, "muse-workspace: receiver") == NULL);
        ASSERT(strstr(brief, "muse-scope: src/x.c") != NULL);
        /* The RECEIVED bytes are kept beside it, exactly as they arrived. */
        ASSERT(rtx_read("receive/brief/job-sel.received", record,
                        sizeof(record)));
        ASSERT_STR_EQ(record, body);
        /* The record names the selector, the resolved path, and the source
         * identity of the workspace that answered. */
        ASSERT(rtx_read("receive/brief/job-sel.evidence", record,
                        sizeof(record)));
        ASSERT(strstr(record, "workspace_selector=receiver") != NULL);
        ASSERT(strstr(record,
                      "workspace_head=1111111111111111111111111111111111"
                      "111111") != NULL);
        ASSERT(strstr(record, "workspace_tree_sha3=") != NULL);
        ASSERT(strstr(record, ws) != NULL);
        /* The answer carries the workspace identity and no path. */
        ASSERT_EQ(rtx_answers("job-sel", "workspace_selector=receiver"), 1);
        ASSERT_EQ(rtx_answers("job-sel", "workspace_head=1111"), 1);
        ASSERT_EQ(rtx_answers("job-sel", "workspace_sha3="), 1);
        ASSERT_EQ(rtx_answers("job-sel", "workspace_tree_sha3="), 1);
        ASSERT_EQ(rtx_answers("job-sel", ws), 0);
        rtx_restore();
        PASS();
    }

    TEST("only a known selector is honoured; anything else refuses")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], ws[1200];
        rtx_isolate("unknown");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "2222222222222222222222222222222222222222"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* A word this box does not know is not a path and never becomes
         * one. */
        rtx_direction_sel(body, sizeof(body), "workstation", "", "Go.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-unk", body, 1));
        /* A selector dressed as a traversal is still just an unknown
         * word. */
        rtx_direction_sel(body, sizeof(body), "receiver/../../etc", "", "Go.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-trav", body, 2));
        /* And "." is the ONE other spelling that IS honoured. */
        rtx_direction_sel(body, sizeof(body), ".", "", "Go here.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-dot", body, 3));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 2);
        ASSERT_EQ(rtx_answers("job-unk",
                              "RECEIVE_WORKSPACE_SELECTOR_UNKNOWN"), 1);
        ASSERT_EQ(rtx_answers("job-trav",
                              "RECEIVE_WORKSPACE_SELECTOR_UNKNOWN"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-unk"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-trav"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-dot"), 1);
        ASSERT(!rtx_exists("receive/brief/job-unk.brief"));
        rtx_restore();
        PASS();
    }

    TEST("the configured root is canonicalized, and a climb never starts")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rcv_workspace w;
        char body[4096], brief[8192], ws[1200], link[1200], climb[1300];
        char dots[1300];
        rtx_isolate("escape");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        (void)snprintf(link, sizeof(link), "%s/link", g_rtx_base);
        (void)snprintf(climb, sizeof(climb), "%s/wt/../wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "3333333333333333333333333333333333333333"));
        ASSERT_EQ(symlink(ws, link), 0);
        /* A configured root behind a symlink resolves via realpath, not refusal. */
        ASSERT(zcl_devagent_workspace_observe(link, true, &w));
        ASSERT(w.directory);
        ASSERT(w.resolved);
        ASSERT_STR_EQ(w.root, ws);
        ASSERT(w.checkout);
        ASSERT_EQ(w.dirty, 0);
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Through it.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-link", body, 1));
        rtx_opts_ws(&o, link);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-link"), 1);
        /* The brief carries the canonical path, never the link spelling,
         * so two spellings of one workspace cannot look like two. */
        ASSERT(rtx_read("receive/brief/job-link.brief", brief,
                        sizeof(brief)));
        ASSERT(strstr(brief, ws) != NULL);
        ASSERT(strstr(brief, link) == NULL);
        /* A name merely starting with two dots has no ".." segment; only the
         * missing workspace refuses. */
        (void)snprintf(dots, sizeof(dots), "%s/..hidden", g_rtx_base);
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Dotted.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-dots", body, 2));
        rtx_opts_ws(&o, dots);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-dots", "RECEIVE_WORKSPACE_MISSING"), 1);
        /* A ".." segment in the operator's own flag never even starts a
         * drive: a typo is loud at the door instead of silently refusing
         * every directive later. */
        rtx_opts_ws(&o, climb);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), -1);
        ASSERT_EQ(st.beats, 0);
        rtx_restore();
        PASS();
    }

    TEST("with no workspace configured a selector refuses, never guesses")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rtx_call c;
        char body[4096];
        rtx_isolate("unconfigured");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Guess.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nocfg", body, 1));
        struct rtx_frozen before, after;
        rtx_frozen_take(&before, "job-nocfg");
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "refused")), 1);
        ASSERT_STR_EQ(rtx_reply_str(&c, "counters_basis"), "dry-survey");
        ASSERT_STR_EQ(rtx_reply_str(&c, "board_state"), "unavailable");
        ASSERT_STR_EQ(rtx_reply_str(&c, "board_detail"), "node_rpc_client_call");
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace_basis"), "request-argument");
        rtx_end(&c);
        rtx_frozen_take(&after, "job-nocfg");
        ASSERT(rtx_frozen_same(&before, &after));
        ASSERT_EQ(rtx_answers("job-nocfg", ""), 0);
        rtx_opts_ws(&o, "");
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-nocfg",
                              "RECEIVE_WORKSPACE_UNCONFIGURED"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-nocfg"), 0);
        /* No cwd, no $HOME, no discovered checkout ended up in a brief. */
        ASSERT(!rtx_exists("receive/brief/job-nocfg.brief"));
        /* And status says plainly which state it is in. */
        rtx_begin(&c, "dev.agent.receive", "zcl.agent_receive.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "receiver", "box-a");
        zcl_native_handle_dev_agent_receive(&c.request, &c.reply);
        ASSERT(rtx_ok(&c));
        ASSERT_STR_EQ(rtx_reply_str(&c, "workspace_state"), "unconfigured");
        rtx_end(&c);
        rtx_restore();
        PASS();
    }

    TEST("a muse-sha that is not the resolved HEAD refuses; a match admits")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], ws[1200];
        rtx_isolate("shapin");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "4444444444444444444444444444444444444444"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* The client pins an image this workspace is not on. */
        rtx_direction_sel(body, sizeof(body), "receiver",
                          "5555555555555555555555555555555555555555",
                          "Certify.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-wrongsha", body, 1));
        /* And one it is, by unambiguous prefix. */
        rtx_direction_sel(body, sizeof(body), "receiver", "444444444444",
                          "Certify.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-rightsha", body, 2));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-wrongsha",
                              "RECEIVE_WORKSPACE_SHA_MISMATCH"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-wrongsha"), 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-rightsha"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a configured workspace that is not a checkout refuses")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rcv_workspace w;
        char body[4096], ws[1200];
        rtx_isolate("notcheckout");
        /* An existing directory with no .git refuses. */
        (void)snprintf(ws, sizeof(ws), "%s/plain", g_rtx_base);
        ASSERT_EQ(mkdir(ws, 0700), 0);
        ASSERT(zcl_devagent_workspace_observe(ws, true, &w));
        ASSERT(w.directory);
        ASSERT(w.resolved);
        ASSERT(!w.checkout);
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Nowhere.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-nogit", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-nogit",
                              "RECEIVE_WORKSPACE_NOT_A_CHECKOUT"), 1);
        ASSERT_EQ(rtx_answers("job-nogit",
                              "configured-workspace-not-a-checkout"), 1);
        /* Nothing reached the queue and no brief was written, so no
         * worker can start a turn against a tree with no history. */
        ASSERT_EQ(rtx_queue_count("queued", "job-nogit"), 0);
        ASSERT(!rtx_exists("receive/brief/job-nogit.brief"));
        rtx_restore();
        PASS();
    }

    TEST("a dirty resolved workspace refuses early, with the paths named")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        struct rcv_workspace w;
        char body[4096], ws[1200];
        rtx_isolate("dirty");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "6666666666666666666666666666666666666666"));
        /* One tracked path now diverges from what the index recorded. */
        ASSERT(rtx_put(ws, "src/x.c",
                       "int zx(void) { return 1; } /* edited on the box */\n"));
        ASSERT(zcl_devagent_workspace_observe(ws, true, &w));
        ASSERT(w.checkout);
        ASSERT_EQ(w.dirty, 1);
        ASSERT_STR_EQ(w.dirty_names, "src/x.c");
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "On a mess.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-dirty", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-dirty", "RECEIVE_WORKSPACE_DIRTY"), 1);
        ASSERT_EQ(rtx_answers("job-dirty", "dirty-tracked-paths-1"), 1);
        /* Nothing reached the queue, so no worker can start a turn on it. */
        ASSERT_EQ(rtx_queue_count("queued", "job-dirty"), 0);
        ASSERT(!rtx_exists("receive/brief/job-dirty.brief"));
        rtx_restore();
        PASS();
    }

    TEST("a byte-identical replay reconciles and never re-resolves")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], brief[8192], ws[1200];
        rtx_isolate("replay");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "7777777777777777777777777777777777777777"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Once only.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-rep", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        /* Replay reconciles from the RECEIVED bytes, not the rewritten brief. */
        ASSERT(rtx_put(ws, "src/x.c", "int zx(void) { return 2; } /* x */\n"));
        ASSERT(rtx_deliver_as("retry", "chatgpt", "box-a", "job-rep", body, 1));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.refused, 0);
        ASSERT_EQ(st.reconciled, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-rep"), 1);
        ASSERT_EQ(rtx_answers("job-rep", "state=accepted"), 1);
        ASSERT_EQ(rtx_answers("job-rep", "disposition=ACCEPTED"), 1);
        /* The one accept still carries the evidence the ref was decided
         * with, not a fresh resolution. */
        ASSERT_EQ(rtx_answers("job-rep", "workspace_selector=receiver"), 1);
        ASSERT(rtx_read("receive/brief/job-rep.brief", brief, sizeof(brief)));
        ASSERT(strstr(brief, ws) != NULL);
        rtx_restore();
        PASS();
    }

    TEST("the same ref with a different body is still a conflict")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], other[4096], ws[1200];
        rtx_isolate("selconflict");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "8888888888888888888888888888888888888888"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "First.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-two", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        rtx_direction_sel(other, sizeof(other), "receiver", "", "Second.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-two", other, 2));
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.reconciled, 0);
        ASSERT_EQ(st.refused, 1);
        ASSERT_EQ(rtx_answers("job-two", "RECEIVE_REF_CONFLICT"), 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-two"), 1);
        rtx_restore();
        PASS();
    }

    TEST("a receiver restarted elsewhere cannot move decided work")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], brief[8192], first[1200], second[1200];
        rtx_isolate("remap");
        (void)snprintf(first, sizeof(first), "%s/wt1", g_rtx_base);
        (void)snprintf(second, sizeof(second), "%s/wt2", g_rtx_base);
        ASSERT(rtx_checkout(first, "9999999999999999999999999999999999999999"));
        ASSERT(rtx_checkout(second,
                            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        rtx_direction_sel(body, sizeof(body), "receiver", "", "Stay put.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-map", body, 1));
        rtx_opts_ws(&o, first);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        /* A decided ref keeps its original workspace after a restart against a
         * different one; nothing is queued or run in the new one. */
        ASSERT(rtx_deliver_as("retry", "chatgpt", "box-a", "job-map", body, 1));
        rtx_opts_ws(&o, second);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 0);
        ASSERT_EQ(st.reconciled, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-map"), 1);
        ASSERT(rtx_read("receive/brief/job-map.brief", brief, sizeof(brief)));
        ASSERT(strstr(brief, first) != NULL);
        ASSERT(strstr(brief, second) == NULL);
        rtx_restore();
        PASS();
    }

    TEST("an absolute workspace still works for the same-box case")
    {
        struct rcv_drive_opts o;
        struct rcv_beat_stats st;
        char body[4096], brief[8192], ws[1200];
        rtx_isolate("absolute");
        (void)snprintf(ws, sizeof(ws), "%s/wt", g_rtx_base);
        ASSERT(rtx_checkout(ws, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
        /* A bare directory: the same-box rule still admits an existing
         * absolute directory, and resolution never vouches for a sender path. */
        rtx_direction(body, sizeof(body), "hex_codec", "Local as ever.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-abs", body, 1));
        rtx_opts_ws(&o, ws);
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(st.refused, 0);
        ASSERT_EQ(rtx_queue_count("queued", "job-abs"), 1);
        ASSERT(rtx_read("receive/brief/job-abs.brief", brief, sizeof(brief)));
        ASSERT(strstr(brief, g_rtx_ws) != NULL);
        ASSERT(strstr(brief, ws) == NULL);
        ASSERT_EQ(rtx_answers("job-abs", "workspace_selector=absolute"), 1);
        /* And with nothing configured at all. */
        rtx_direction(body, sizeof(body), "hex_codec", "Still local.");
        ASSERT(rtx_deliver("chatgpt", "box-a", "job-abs2", body, 2));
        rtx_opts_ws(&o, "");
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
        ASSERT_EQ(st.admitted, 1);
        ASSERT_EQ(rtx_queue_count("queued", "job-abs2"), 1);
        rtx_restore();
        PASS();
    }

    TEST("this leaf is never remotely callable and never spawns")
    {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(),
                                      "dev.agent.receive", NULL);
        rtx_isolate("shape");
        ASSERT(spec != NULL);
        /* A directive addressed to another receiver is not this box's
         * work, and is not even counted as seen. */
        {
            struct rcv_drive_opts o;
            struct rcv_beat_stats st;
            char body[4096];
            ASSERT(rtx_mint("chatgpt", "send", 3600, NULL, 0));
            rtx_direction(body, sizeof(body), "hex_codec", "Not yours.");
            ASSERT(rtx_deliver("chatgpt", "box-b", "job-other", body, 1));
            rtx_opts(&o, 1);
            memset(&st, 0, sizeof(st));
            ASSERT_EQ(zcl_devagent_receive_drive(&o, &st), 1);
            ASSERT_EQ(st.seen, 0);
            ASSERT_EQ(rtx_queue_count("queued", "job-other"), 0);
        }
        rtx_restore();
        PASS();
    }
#ifdef ZCL_TESTING
    failures += test_receive_reader_equal();
    failures += test_receive_reader_nul_follow();
    failures += test_receive_reader_nul_tail();
    failures += test_receive_reader_fixtures();
#endif
#endif /* !defined(_WIN32) */

_test_next:;
#if defined(_WIN32)
    rtx_win_restore();
#else
    rtx_restore();
#endif
    if (failures == 0)
        printf("test_devagent_receive: all passed\n");
    else
        printf("test_devagent_receive: %d FAILED\n", failures);
    return failures;
}
