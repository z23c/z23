/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: pure-ASCII human cards for zcl.contrib_probe.v1,
 * zcl.contrib_me.v1, zcl.contrib_init.v1, zcl.contrib_next.v1,
 * zcl.contrib_pause.v1, zcl.contrib_resume.v1, zcl.contrib_autopilot.v1,
 * zcl.contrib_card.v1 (the card string, newlines kept) and, when
 * verified, zcl.contrib_stats.v1.
 * Untrusted strings are filtered to printable ASCII so a JSON field cannot
 * inject an ESC sequence. A short buffer or unknown schema returns 0.
 */

#include "command/cli_render.h"
#include "command/cli_render_contrib_ux.h"
#include "command/cli_render_contrib_ux_extra.h"
#include "json/json.h"

#include <stdint.h>
#include <string.h>

static size_t ux_refuse(char *out, size_t cap)
{
    if (out && cap > 0)
        out[0] = '\0';
    return 0;
}

void zcl_cli_ux_san(struct buf *b, const char *s, int keep_nl)
{
    if (!s)
        return;
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '\n' && keep_nl) {
            buf_printf(b, "\n");
            continue;
        }
        if (c == '\r')
            continue;
        buf_printf(b, "%c", (c >= 0x20 && c <= 0x7e) ? (char)c : '?');
    }
}

#define ux_san zcl_cli_ux_san

static const char *ux_yn(const struct json_value *o, const char *key)
{
    if (json_get_bool(json_get(o, key)))
        return "yes";
    return "no";
}

static void ux_strings(struct buf *b, const struct json_value *arr)
{
    size_t i;
    if (!arr || arr->type != JSON_ARR)
        return;
    for (i = 0; i < arr->num_children; i++) {
        if (i)
            buf_printf(b, ", ");
        ux_san(b, json_get_str(json_at(arr, i)), 0);
    }
}

static void ux_list(struct buf *b, const struct json_value *v)
{
    if (v && v->type == JSON_STR) {
        ux_san(b, json_get_str(v), 0);
        return;
    }
    ux_strings(b, v);
}

static void ux_kv(struct buf *b, const char *label, const char *key,
                  const struct json_value *d)
{
    buf_printf(b, "%s", label);
    ux_san(b, json_get_str(json_get(d, key)), 0);
    buf_printf(b, "\n");
}

static void ux_probe_host(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Host: ");
    ux_san(b, json_get_str(json_get(d, "os")), 0);
    buf_printf(b, "/");
    ux_san(b, json_get_str(json_get(d, "arch")), 0);
    buf_printf(b, " | %lld cores | %lld/%lld MB RAM | %lld GB free\n",
               (long long)json_get_int(json_get(d, "cpu_logical_cores")),
               (long long)json_get_int(json_get(d, "ram_avail_mb")),
               (long long)json_get_int(json_get(d, "ram_total_mb")),
               (long long)json_get_int(json_get(d, "disk_free_gb")));
}

static void ux_probe_tools(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Tools: C23=%s  git=%s  make=%s  Mode=",
               ux_yn(d, "c23_compiler_ok"), ux_yn(d, "git_ok"),
               ux_yn(d, "make_ok"));
    ux_san(b, json_get_str(json_get(d, "recommended_mode")), 0);
    buf_printf(b, "\n");
}

static const char *ux_drv_status(const struct json_value *d)
{
    if (!json_get_bool(json_get(d, "installed")))
        return "[not installed]";
    if (!json_get_bool(json_get(d, "auth_ready")))
        return "[AUTH NEEDED]";
    return "[READY]";
}

static const char *ux_drv_auth(const struct json_value *d)
{
    const char *auth = json_get_str(json_get(d, "auth_source"));
    if (auth[0])
        return auth;
    return json_get_bool(json_get(d, "auth_ready")) ? "yes" : "no";
}

static void ux_driver_row(struct buf *b, const struct json_value *d,
                          const char *preferred)
{
    const char *id = json_get_str(json_get(d, "id"));
    ux_san(b, id, 0);
    if (preferred[0] && strcmp(preferred, id) == 0)
        buf_printf(b, "*");
    buf_printf(b, " | %s | ", ux_drv_status(d));
    ux_san(b, ux_drv_auth(d), 0);
    buf_printf(b, " | ");
    ux_san(b, json_get_str(json_get(d, "version")), 0);
    buf_printf(b, "\n");
}

static void ux_drivers(struct buf *b, const struct json_value *d)
{
    const struct json_value *arr = json_get(d, "drivers");
    const char *pref = json_get_str(json_get(d, "preferred_driver"));
    size_t i;
    buf_printf(b, "Driver | Status | Auth | Version\n");
    if (!arr || arr->type != JSON_ARR)
        return;
    for (i = 0; i < arr->num_children; i++)
        ux_driver_row(b, json_at(arr, i), pref);
}

static void ux_probe(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Z23 Volunteer Host & AI Readiness\n");
    ux_probe_host(b, d);
    ux_probe_tools(b, d);
    ux_drivers(b, d);
    buf_printf(b,
               "Next: z23 contrib init --handle=<name> "
               "--pinned_maintainer=<key>\n");
}

static void ux_me_pause(struct buf *b, const struct json_value *d)
{
    if (!json_get_bool(json_get(d, "paused")))
        return;
    buf_printf(b, "Status: PAUSED (");
    ux_san(b, json_get_str(json_get(d, "pause_reason")), 0);
    buf_printf(b, ")\n");
}

static void ux_me_cool(struct buf *b, const struct json_value *d)
{
    const struct json_value *b_obj = json_get(d, "budget");
    const struct json_value *src = d;
    const struct json_value *cd;
    const char *why;
    int64_t n;
    if (b_obj && b_obj->type == JSON_OBJ)
        src = b_obj;
    cd = json_get(src, "cooldown_s");
    if (!cd)
        return;
    n = json_get_int(cd);
    if (n <= 0)
        return;
    why = json_get_str(json_get(src, "reason"));
    buf_printf(b, "Budget: cooldown %llds", (long long)n);
    if (why[0]) {
        buf_printf(b, " (");
        ux_san(b, why, 0);
        buf_printf(b, ")");
    }
    if (json_get_bool(json_get(src, "engage_circuit_breaker")))
        buf_printf(b, " [circuit breaker]");
    buf_printf(b, "\n");
}

static void ux_me_card(struct buf *b, const char *card)
{
    if (!card[0])
        return;
    ux_san(b, card, 1);
    if (card[strlen(card) - 1] != '\n')
        buf_printf(b, "\n");
}

static void ux_me(struct buf *b, const struct json_value *d)
{
    ux_me_card(b, json_get_str(json_get(d, "scorecard_ascii")));
    ux_me_pause(b, d);
    ux_me_cool(b, d);
    zcl_cli_ux_render_me_live(b, d);
    zcl_cli_ux_render_me_drivers(b, d);
    buf_printf(b,
               "Tip: z23 contrib pause | z23 contrib resume | "
               "z23 contrib stats\n");
}

static void ux_init_service(struct buf *b, const struct json_value *d)
{
    if (json_get_str(json_get(d, "systemd_unit_path"))[0])
        ux_kv(b, "Service: ", "systemd_unit_path", d);
    if (json_get_str(json_get(d, "systemd_timer_path"))[0])
        ux_kv(b, "Timer: ", "systemd_timer_path", d);
    if (json_get_str(json_get(d, "launchd_plist_path"))[0])
        ux_kv(b, "Launchd: ", "launchd_plist_path", d);
}

static void ux_init(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Z23 Volunteer Policy Ready\n");
    ux_kv(b, "Handle: ", "handle", d);
    ux_kv(b, "Mode: ", "mode", d);
    ux_kv(b, "Driver: ", "driver", d);
    ux_kv(b, "Policy: ", "config_path", d);
    ux_init_service(b, d);
    zcl_cli_ux_render_init_host(b, d);
    buf_printf(b, "Areas: ");
    ux_list(b, json_get(d, "areas"));
    buf_printf(b, "\n");
    zcl_cli_ux_render_init_next(b, d);
}

static int ux_has_text(const struct json_value *v)
{
    if (!v)
        return 0;
    if (v->type == JSON_STR)
        return json_get_str(v)[0] != '\0';
    if (v->type == JSON_ARR)
        return v->num_children > 0;
    return 0;
}

static int ux_picked(const struct json_value *d)
{
    if (json_get_bool(json_get(d, "found")))
        return 1;
    if (json_get_bool(json_get(d, "selected")))
        return 1;
    if (json_get_str(json_get(d, "card_id"))[0])
        return 1;
    return 0;
}

static void ux_next_focus(struct buf *b, const struct json_value *d)
{
    const struct json_value *focus = json_get(d, "focus_ranges");
    if (!ux_has_text(focus))
        return;
    buf_printf(b, "Focus Ranges: ");
    ux_list(b, focus);
    buf_printf(b, "\n");
}

static void ux_next_hit(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Card: ");
    ux_san(b, json_get_str(json_get(d, "card_id")), 0);
    buf_printf(b, " [");
    ux_san(b, json_get_str(json_get(d, "area")), 0);
    buf_printf(b, ", ");
    ux_san(b, json_get_str(json_get(d, "difficulty")), 0);
    buf_printf(b, ", ~%lld tok]\nSummary: ",
               (long long)json_get_int(json_get(d, "est_tokens")));
    ux_san(b, json_get_str(json_get(d, "summary")), 0);
    buf_printf(b, "\nTest Group: ");
    ux_san(b, json_get_str(json_get(d, "test_group")), 0);
    buf_printf(b, "\nOwned Paths: ");
    ux_list(b, json_get(d, "owned_paths"));
    buf_printf(b, "\n");
    ux_next_focus(b, d);
}

static void ux_next_miss(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "No matching volunteer card right now (");
    ux_san(b, json_get_str(json_get(d, "reason")), 0);
    buf_printf(b, ").\n");
}

static void ux_next(struct buf *b, const struct json_value *d)
{
    if (!ux_picked(d)) {
        ux_next_miss(b, d);
        return;
    }
    ux_next_hit(b, d);
}

static const char *ux_pause_mode(const struct json_value *d)
{
    const char *mode = json_get_str(json_get(d, "mode"));
    if (strcmp(mode, "immediate") == 0)
        return "immediate";
    if (strcmp(mode, "drain") == 0)
        return "drain";
    if (json_get_bool(json_get(d, "immediate")))
        return "immediate";
    return "drain";
}

static void ux_pause(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Z23 Volunteer Autopilot PAUSED (%s) - reason: ",
               ux_pause_mode(d));
    ux_san(b, json_get_str(json_get(d, "reason")), 0);
    buf_printf(b, "\nSentinel: ");
    ux_san(b, json_get_str(json_get(d, "pause_path")), 0);
    buf_printf(b, "\nResume: z23 contrib resume\n");
}

static void ux_resume(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Z23 Volunteer Autopilot RESUMED\nSentinel cleared: ");
    ux_san(b, json_get_str(json_get(d, "pause_path")), 0);
    buf_printf(b, "\n");
}

static void ux_stats_verify(struct buf *b, const struct json_value *d)
{
    int64_t failed = json_get_int(json_get(d, "verify_failed"));
    int64_t passed = json_get_int(json_get(d, "verify_passed"));
    int64_t checked = json_get_int(json_get(d, "verify_checked"));
    if (!json_get_bool(json_get(d, "verified")))
        return;
    buf_printf(b, "Verification: ");
    if (failed > 0)
        buf_printf(b, "[MISMATCH: %lld failed] ", (long long)failed);
    else {
        buf_printf(b, "[VERIFIED ON ");
        ux_san(b, json_get_str(json_get(d, "verify_ref")), 0);
        buf_printf(b, "] ");
    }
    buf_printf(b, "%lld/%lld landed verdicts matched git ancestry & trailers\n",
               (long long)passed, (long long)checked);
}

static int ux_kind(const char *schema)
{
    if (!schema)
        return 0;
    if (strcmp(schema, "zcl.contrib_probe.v1") == 0)
        return 1;
    if (strcmp(schema, "zcl.contrib_me.v1") == 0)
        return 2;
    if (strcmp(schema, "zcl.contrib_init.v1") == 0)
        return 3;
    if (strcmp(schema, "zcl.contrib_next.v1") == 0)
        return 4;
    if (strcmp(schema, "zcl.contrib_pause.v1") == 0)
        return 5;
    if (strcmp(schema, "zcl.contrib_resume.v1") == 0)
        return 6;
    if (strcmp(schema, "zcl.contrib_stats.v1") == 0)
        return 7;
    if (strcmp(schema, "zcl.contrib_autopilot.v1") == 0)
        return 8;
    if (strcmp(schema, "zcl.contrib_card.v1") == 0)
        return 9;
    return 0;
}

static void ux_render(struct buf *b, int kind, const struct json_value *doc)
{
    if (kind == 1)
        ux_probe(b, doc);
    else if (kind == 2)
        ux_me(b, doc);
    else if (kind == 3)
        ux_init(b, doc);
    else if (kind == 4)
        ux_next(b, doc);
    else if (kind == 5)
        ux_pause(b, doc);
    else if (kind == 6)
        ux_resume(b, doc);
    else if (kind == 7)
        ux_stats_verify(b, doc);
    else if (kind == 8)
        zcl_cli_ux_render_autopilot(b, doc);
    else if (kind == 9)
        ux_me_card(b, json_get_str(json_get(doc, "card")));
}

static const struct json_value *ux_doc(const struct json_value *root,
                                       const char **schema)
{
    const char *top = json_get_str(json_get(root, "schema"));
    const struct json_value *data;
    if (strncmp(top, "zcl.contrib_", 12) == 0) {
        *schema = top;
        return root;
    }
    data = json_get(root, "data");
    if (data && data->type == JSON_OBJ) {
        const char *inner = json_get_str(json_get(data, "schema"));
        if (strncmp(inner, "zcl.contrib_", 12) == 0) {
            *schema = inner;
            return data;
        }
    }
    *schema = top;
    return NULL;
}

size_t zcl_cli_render_contrib_ux(const struct json_value *root,
                                 const char *command_path,
                                 const struct zcl_cli_render_env *env,
                                 char *out, size_t cap)
{
    struct buf b;
    const struct json_value *doc;
    const char *schema = NULL;
    int kind;
    (void)command_path;
    if (!env || !env->human || !root || !out || cap == 0)
        return ux_refuse(out, cap);
    doc = ux_doc(root, &schema);
    kind = ux_kind(schema);
    if (!doc || !kind)
        return ux_refuse(out, cap);
    b.p = out;
    b.cap = cap;
    b.len = 0;
    b.overflow = false;
    out[0] = '\0';
    ux_render(&b, kind, doc);
    if (b.overflow || b.len == 0)
        return ux_refuse(out, cap);
    return b.len;
}
