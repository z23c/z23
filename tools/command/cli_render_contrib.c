/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human ASCII rendering for fleet contrib agree, status, verify, submit, watch and stats.
 * Canonical JSON is unchanged. Unrecognized shapes and short buffers return 0.
 */

#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "json/json.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static const char contrib_title[] =
    "Z23 Contributor Apache-2.0 & DCO Agreement";
static const char contrib_license[] =
    "Apache-2.0 (DCO 1.1, irrevocable; SLH-DSA-SHAKE-128s)";
static const char contrib_accept[] =
    "z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true";

struct contrib_buf {
    char *p;
    size_t cap;
    size_t len;
    bool overflow;
};

static void contrib_printf(struct contrib_buf *b, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (!b || !fmt || b->overflow)
        return;
    if (b->len >= b->cap) {
        b->overflow = true;
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) {
        b->overflow = true;
        if (b->len < b->cap)
            b->p[b->len] = '\0';
        return;
    }
    b->len += (size_t)n;
}

static void contrib_clean(char *out, size_t cap, const char *s)
{
    size_t n = 0;
    if (cap == 0u)
        return;
    for (; s && *s && n + 1 < cap; ++s) {
        unsigned char c = (unsigned char)*s;
        out[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    out[n] = '\0';
}

static const char *contrib_str(const struct json_value *obj, const char *key)
{
    return json_get_str(json_get(obj, key));
}

static const struct json_value *contrib_obj(const struct json_value *obj,
                                            const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return (v && v->type == JSON_OBJ) ? v : NULL;
}

static char contrib_vis(unsigned char c)
{
    return (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
}

/* A copy-paste grant id is ':' plus hex. Keep that hex whole when it fits. */
static bool contrib_hex_run(const char *p, size_t room)
{
    size_t n = 0;
    while (p[n] && p[n] != ' ') {
        char c = p[n];
        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        if (!hex)
            return false;
        ++n;
    }
    return n >= 8u && n <= room;
}

static size_t contrib_colon_hex(const char *p, size_t room)
{
    size_t i;
    size_t colon = 0;
    for (i = 0; i < room; ++i)
        if (p[i] == ':')
            colon = i + 1u;
    if (colon != 0u && contrib_hex_run(p + colon, room))
        return colon;
    return room;
}

/* Space wins. A spaceless License-Grant schema:hash breaks after ':' so the
 * id is not sliced mid-token. Anything else splits at room. */
static size_t contrib_break(const char *p, size_t room)
{
    size_t n = strlen(p);
    size_t i;
    size_t space = 0;
    bool saw = false;
    if (n <= room)
        return n;
    if (p[room] == ' ')
        return room;
    for (i = 0; i < room; ++i) {
        if (p[i] == ' ') {
            space = i;
            saw = true;
        }
    }
    if (saw && space > 0u)
        return space;
    return contrib_colon_hex(p, room);
}

static void contrib_emit_line(struct contrib_buf *b, const char *lead,
                              const char *p, size_t take)
{
    char vis[96];
    size_t off = 0;
    contrib_printf(b, "%s", lead);
    while (off < take) {
        size_t n = 0;
        while (off < take && n + 1u < sizeof(vis))
            vis[n++] = contrib_vis((unsigned char)p[off++]);
        vis[n] = '\0';
        contrib_printf(b, "%s", vis);
    }
    contrib_printf(b, "\n");
}

/* Sanitize each byte as it is emitted. No intermediate buffer, so a receipt
 * path is never clipped before the caller-supplied output cap. */
static void contrib_wrap(struct contrib_buf *b, size_t width,
                         const char *prefix, const char *cont,
                         const char *text)
{
    const char *p;
    bool first = true;
    if (!text || !text[0])
        return;
    p = text;
    do {
        const char *lead = first ? prefix : cont;
        size_t lead_len;
        size_t room;
        size_t take;
        if (!lead)
            lead = "";
        lead_len = strlen(lead);
        room = width > lead_len ? width - lead_len : 1u;
        take = contrib_break(p, room);
        if (take == 0u)
            break;
        contrib_emit_line(b, lead, p, take);
        first = false;
        p += take;
        while (*p == ' ')
            ++p;
    } while (*p);
}

static void contrib_field(struct contrib_buf *b, size_t width,
                          const char *label, const char *value)
{
    char lead[32];
    if (!value || !value[0])
        return;
    snprintf(lead, sizeof(lead), "%-9s ", label);
    contrib_wrap(b, width, lead, "          ", value);
}

static void contrib_title_line(struct contrib_buf *b, size_t width,
                               const char *suffix)
{
    char head[192];
    if (suffix && suffix[0])
        snprintf(head, sizeof(head), "%s: %s", contrib_title, suffix);
    else
        snprintf(head, sizeof(head), "%s", contrib_title);
    contrib_wrap(b, width, NULL, NULL, head);
}

static void contrib_credit(char *out, size_t cap, const struct json_value *data)
{
    char name[160];
    char email[180];
    if (cap == 0u)
        return;
    contrib_clean(name, sizeof(name), contrib_str(data, "name"));
    contrib_clean(email, sizeof(email), contrib_str(data, "email"));
    if (name[0] && email[0])
        snprintf(out, cap, "%s <%s>", name, email);
    else if (email[0])
        snprintf(out, cap, "<%s>", email);
    else
        snprintf(out, cap, "%s", name);
}

static void contrib_grant_id(char *out, size_t cap, const char *hex)
{
    char clean[80];
    size_t n;
    if (cap == 0u)
        return;
    contrib_clean(clean, sizeof(clean), hex);
    n = strlen(clean);
    if (n > 16u)
        n = 16;
    if (n >= cap)
        n = cap - 1;
    memcpy(out, clean, n);
    out[n] = '\0';
}

/* Optional GitHub attribution from the JSON result: the handle and the
 * ready-to-use Co-authored-by trailer. */
static void contrib_github_fields(struct contrib_buf *b, size_t width,
                                  const struct json_value *data)
{
    char handle[44], shown[46], trailer[300];
    contrib_clean(handle, sizeof(handle), contrib_str(data, "github"));
    if (handle[0]) {
        (void)snprintf(shown, sizeof(shown), "@%s", handle);
        contrib_field(b, width, "github:", shown);
    }
    contrib_clean(trailer, sizeof(trailer), contrib_str(data, "co_authored_by_trailer"));
    if (trailer[0])
        contrib_wrap(b, width, "co_authored_by: ", "                ", trailer);
}

/* Separate rows. A joined " / " lets a short email end a 40-column line on
 * "License-Grant:" and wrap "Apache-2.0". The grant phrase then always
 * starts at column 10, on its own line. */
static void contrib_trailers(struct contrib_buf *b, size_t width,
                             const struct json_value *data)
{
    char sign[300];
    char lic[220];
    contrib_clean(sign, sizeof(sign), contrib_str(data, "signed_off_by"));
    contrib_clean(lic, sizeof(lic), contrib_str(data, "license_grant_trailer"));
    if (sign[0])
        contrib_field(b, width, "Trailers:", sign);
    if (lic[0])
        contrib_wrap(b, width, sign[0] ? "          " : "Trailers: ",
                     "          ", lic);
}

static const char *contrib_next_text(const struct json_value *src)
{
    const char *next = contrib_str(src, "next_command");
    return next[0] ? next : contrib_accept;
}

static const char contrib_auto_name[] = "ZCL_CONTRIB_ACCEPT_APACHE_2_0";
static const char contrib_auto_export[] = "export ZCL_CONTRIB_ACCEPT_APACHE_2_0=1";
static const char contrib_github_hint[] =
    "Optional: --github=<handle> with --email=<ID+user@users.noreply.github.com> "
    "adds GitHub contribution-graph credit.";

static void contrib_auto_hint(struct contrib_buf *b, size_t width)
{
    if (width >= 48u) {
        contrib_field(b, width, "auto:", contrib_auto_export);
        return;
    }
    contrib_printf(b, "auto:     export\n%s=1\n", contrib_auto_name);
}

static void contrib_auto_mode(struct contrib_buf *b, size_t width)
{
    if (width >= 56u) {
        contrib_field(b, width, "Mode:", "auto-created via ZCL_CONTRIB_ACCEPT_APACHE_2_0");
        return;
    }
    contrib_field(b, width, "Mode:", "auto-created via");
    contrib_printf(b, "%s\n", contrib_auto_name);
}

static void contrib_consent(struct contrib_buf *b, size_t width,
                            const struct json_value *facts)
{
    contrib_title_line(b, width, NULL);
    contrib_printf(b, "\n");
    contrib_wrap(b, width, NULL, NULL, contrib_str(facts, "pledge"));
    contrib_printf(b, "\n");
    contrib_wrap(b, width, NULL, NULL, contrib_next_text(facts));
    contrib_wrap(b, width, NULL, NULL, contrib_github_hint);
    contrib_auto_hint(b, width);
    contrib_printf(b, "\n");
    contrib_wrap(b, width, NULL, NULL, "Nothing was written yet.");
}

static void contrib_pending(struct contrib_buf *b, size_t width,
                            const struct json_value *data)
{
    contrib_title_line(b, width, "NOT YET AGREED");
    contrib_wrap(b, width, NULL, NULL, contrib_str(data, "pledge"));
    contrib_wrap(b, width, "next: ", "      ", contrib_next_text(data));
    contrib_wrap(b, width, NULL, NULL, contrib_github_hint);
    contrib_auto_hint(b, width);
}

static void contrib_success(struct contrib_buf *b, size_t width,
                            const struct json_value *data, const char *state)
{
    char credit[320];
    char grant[24];
    contrib_title_line(b, width, state);
    contrib_printf(b, "\n");
    contrib_field(b, width, "License:", contrib_license);
    if (json_get_bool(json_get(data, "auto_created")))
        contrib_auto_mode(b, width);
    contrib_credit(credit, sizeof(credit), data);
    contrib_field(b, width, "Credit:", credit);
    contrib_github_fields(b, width, data);
    contrib_grant_id(grant, sizeof(grant), contrib_str(data, "grant_sha256"));
    contrib_field(b, width, "Grant ID:", grant);
    contrib_field(b, width, "Receipt:", contrib_str(data, "receipt_path"));
    contrib_trailers(b, width, data);
    contrib_field(b, width, "Board:", contrib_str(data, "board_post_line"));
}

static void contrib_fail(struct contrib_buf *b, size_t width,
                         const struct json_value *root)
{
    const struct json_value *err = json_get(root, "error");
    char code[64];
    char suffix[80];
    char reason[256];
    contrib_clean(code, sizeof(code), contrib_str(err, "code"));
    contrib_clean(reason, sizeof(reason), contrib_str(err, "message"));
    if (!code[0])
        snprintf(code, sizeof(code), "UNKNOWN");
    snprintf(suffix, sizeof(suffix), "FAILED (%s)", code);
    contrib_title_line(b, width, suffix);
    if (reason[0])
        contrib_wrap(b, width, NULL, NULL, reason);
}

static bool contrib_passed(const struct json_value *root)
{
    const struct json_value *ok = json_get(root, "ok");
    return !ok || ok->type != JSON_BOOL || json_get_bool(ok);
}

static bool contrib_agree_required(const struct json_value *root)
{
    return strcmp(contrib_str(json_get(root, "error"), "code"),
                  "AGREE_REQUIRED") == 0;
}

static const struct json_value *contrib_facts(const struct json_value *root)
{
    const struct json_value *facts = contrib_obj(json_get(root, "error"), "facts");
    if (facts)
        return facts;
    facts = contrib_obj(json_get(root, "data"), "failure_facts");
    return facts ? facts : contrib_obj(root, "data");
}

static int contrib_which(const char *path)
{
    if (!path)
        return 0;
    if (strcmp(path, "fleet.contrib.agree") == 0)
        return 1;
    if (strcmp(path, "fleet.contrib.status") == 0)
        return 2;
    if (strcmp(path, "fleet.contrib.verify") == 0)
        return 3;
    if (!strcmp(path, "fleet.contrib.submit") || !strcmp(path, "contrib.submit"))
        return 4;
    if (!strcmp(path, "fleet.contrib.watch") || !strcmp(path, "contrib.watch"))
        return 5;
    if (!strcmp(path, "fleet.contrib.stats") || !strcmp(path, "contrib.stats"))
        return 6;
    return 0;
}

static void contrib_error_body(struct contrib_buf *b, size_t width, int which,
                               const struct json_value *root)
{
    if (which == 1 && contrib_agree_required(root))
        contrib_consent(b, width, contrib_facts(root));
    else if (which == 3)
        contrib_fail(b, width, root);
}

static void contrib_submission_card(struct contrib_buf *b, size_t width,
                                     const struct json_value *data)
{
    char bytes[32];
    snprintf(bytes, sizeof(bytes), "%lld bytes",
             (long long)json_get_int(json_get(data, "bundle_bytes")));
    contrib_title_line(b, width, json_get_bool(json_get(data, "dry_run")) ? "PREVIEW" : "SUBMITTED");
    contrib_field(b, width, "Transport:", contrib_str(data, "transport"));
    contrib_field(b, width, "Bundle:", bytes);
    contrib_field(b, width, "SHA256:", contrib_str(data, "bundle_sha256"));
    contrib_field(b, width, "Grant ID:", contrib_str(data, "grant_id"));
    contrib_field(b, width, "Credit:", contrib_str(data, "credit"));
    contrib_field(b, width, "Post:", contrib_str(data, "post_id"));
    contrib_field(b, width, "Next:", contrib_str(data, "next"));
}

static void contrib_watch_card(struct contrib_buf *b, size_t width,
                                const struct json_value *data)
{
    char matches[32];
    snprintf(matches, sizeof(matches), "%lld",
             (long long)json_get_int(json_get(data, "matches")));
    contrib_title_line(b, width, "WATCH");
    contrib_field(b, width, "State:", contrib_str(data, "state"));
    contrib_field(b, width, "Room:", contrib_str(data, "room"));
    contrib_field(b, width, "Ref:", contrib_str(data, "ref"));
    contrib_field(b, width, "Matches:", matches);
    contrib_field(b, width, "Latest:", contrib_str(json_get(data, "latest_reply"), "text"));
    contrib_field(b, width, "Next:", contrib_str(data, "next"));
}

static void contrib_stats_verify(struct contrib_buf *b,
                                 const struct json_value *data)
{
    char line[512];
    struct zcl_cli_render_env env;
    size_t n;
    memset(&env, 0, sizeof env);
    env.human = true;
    n = zcl_cli_render_contrib_ux(data, "fleet.contrib.stats", &env, line,
                                  sizeof line);
    if (n > 0)
        contrib_printf(b, "%s", line);
}

static void contrib_stats_card(struct contrib_buf *b,
                               const struct json_value *data)
{
    const char *screen = json_get_str(json_get(data, "screen"));
    contrib_printf(b, "LEADERBOARD\nContributors: %lld\n",
                   (long long)json_get_int(json_get(data, "total_contributors")));
    if (screen)
        contrib_printf(b, "%s", screen);
    contrib_stats_verify(b, data);
}

static void contrib_ok_body(struct contrib_buf *b, size_t width, int which,
                            const struct json_value *data)
{
    if (which == 6) {
        contrib_stats_card(b, data);
        return;
    }
    if (which == 4) {
        contrib_submission_card(b, width, data);
        return;
    }
    if (which == 5) {
        contrib_watch_card(b, width, data);
        return;
    }
    if (which == 2 && !json_get_bool(json_get(data, "agreed"))) {
        contrib_pending(b, width, data);
        return;
    }
    if (which == 3) {
        if (json_get_bool(json_get(data, "verified")))
            contrib_success(b, width, data, "VERIFIED");
        return;
    }
    if (json_get_bool(json_get(data, "agreed")))
        contrib_success(b, width, data, "AGREED");
}

static void contrib_body(struct contrib_buf *b, size_t width, int which,
                         const struct json_value *root)
{
    const struct json_value *data;
    if (!contrib_passed(root)) {
        contrib_error_body(b, width, which, root);
        return;
    }
    data = contrib_obj(root, "data");
    if (data)
        contrib_ok_body(b, width, which, data);
}

static size_t contrib_cols(const struct zcl_cli_render_env *env)
{
    return env->width > 0 ? (size_t)env->width : 40;
}

size_t zcl_cli_render_contrib(const struct json_value *root,
                              const char *command_path,
                              const struct zcl_cli_render_env *env,
                              char *out, size_t cap)
{
    struct contrib_buf b;
    int which = contrib_which(command_path);
    if (!which)
        return zcl_cli_render_contrib_ux(root, command_path, env, out, cap);
    if (!root || !env || !env->human || !out || cap < 2)
        return 0;
    b.p = out;
    b.cap = cap;
    b.len = 0;
    b.overflow = false;
    out[0] = '\0';
    contrib_body(&b, contrib_cols(env), which, root);
    if (b.overflow || b.len == 0)
        return 0;
    return b.len;
}
