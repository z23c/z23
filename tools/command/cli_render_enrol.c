/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Present fleet enrollment handoffs and machine rosters. */

#include "cli_render.h"
#include "json/json.h"

#include <inttypes.h>

static bool enrol_printable(unsigned char c)
{
    return c >= ' ' && c <= '~';
}

static void enrol_text(struct buf *b, const char *s)
{
    for (; *s && !b->overflow; s++)
        buf_printf(b, "%c", enrol_printable((unsigned char)*s) ? *s : '?');
}

static const char *enrol_string(const struct json_value *obj, const char *key)
{
    const char *s = json_get_str(json_get(obj, key));
    return s && *s ? s : "-";
}

static const char *enrol_yes(const struct json_value *obj, const char *key)
{
    return json_get_bool(json_get(obj, key)) ? "yes" : "no";
}

static void enrol_field(struct buf *b, const char *label,
                        const struct json_value *obj, const char *key)
{
    buf_printf(b, "%s", label);
    enrol_text(b, enrol_string(obj, key));
    buf_printf(b, "\n");
}

static void enrol_optional(struct buf *b, const char *label,
                           const struct json_value *obj, const char *key)
{
    if (json_get_str(json_get(obj, key)))
        enrol_field(b, label, obj, key);
}

static bool enrol_block(unsigned char c)
{
    return c == 0x80 || c == 0x84 || c == 0x88;
}

static bool enrol_qr_safe(const unsigned char *qr)
{
    while (*qr) {
        if (enrol_printable(*qr) || *qr == '\n')
            qr++;
        else if (qr[0] == 0xe2 && qr[1] == 0x96 && enrol_block(qr[2]))
            qr += 3;
        else
            return false;
    }
    return true;
}

static void enrol_qr(struct buf *b, const struct json_value *data)
{
    const char *qr = json_get_str(json_get(data, "qr_ascii"));
    if (qr && *qr && enrol_qr_safe((const unsigned char *)qr))
        buf_printf(b, "\n%s%s", qr, qr[strlen(qr) - 1] == '\n' ? "" : "\n");
}

static void enrol_render_invite(struct buf *b,
                                const struct json_value *data,
                                const struct zcl_cli_render_env *env)
{
    (void)env;
    enrol_field(b, "Fleet invite: ", data, "name");
    enrol_field(b, "Operator: ", data, "operator_pubkey");
    enrol_field(b, "Anchor: ", json_get(data, "operator_anchor"), "state");
    buf_printf(b, "Expires: %" PRId64 "\n\nPaste on ",
                json_get_int(json_get(data, "expires_at")));
    enrol_text(b, enrol_string(data, "name"));
    buf_printf(b, " (after cloning & building z23):\n");
    enrol_field(b, "  ", data, "join_command");
    enrol_qr(b, data);
}

static void enrol_render_join(struct buf *b,
                              const struct json_value *data,
                              const struct zcl_cli_render_env *env)
{
    (void)env;
    const struct json_value *host = json_get(data, "self_reported");
    enrol_field(b, "Fleet join receipt: ", data, "name");
    enrol_field(b, "Box key: ", data, "box_pubkey");
    buf_printf(b, "Host: ");
    enrol_text(b, enrol_string(host, "hostname"));
    buf_printf(b, " (");
    enrol_text(b, enrol_string(host, "os"));
    buf_printf(b, " ");
    enrol_text(b, enrol_string(host, "arch"));
    buf_printf(b, ", %" PRId64 " cores, %" PRId64 " MB RAM)\n",
                json_get_int(json_get(host, "cores")),
                json_get_int(json_get(host, "ram_mb")));
    enrol_field(b, "Signing: ", data, "signing_key");
    buf_printf(b, "Bridge: %s\n\nPaste on manager:\n",
                enrol_yes(data, "bridge_key_present"));
    enrol_field(b, "  ", data, "admit_command");
    enrol_field(b, "Next: ", data, "next_step");
    enrol_qr(b, data);
}

static void enrol_render_admit(struct buf *b,
                               const struct json_value *data,
                               const struct zcl_cli_render_env *env)
{
    (void)env;
    enrol_field(b, json_get_bool(json_get(data, "re_enrolled")) ?
                "Machine re-enrolled: " : "Machine admitted: ", data, "name");
    enrol_field(b, "Box key: ", data, "box_pubkey");
    buf_printf(b, "Relay port: %" PRId64 "\n",
                json_get_int(json_get(data, "relay_port")));
    enrol_field(b, "Onion: ", data, "self_reported_onion");
    buf_printf(b, "Roles: worker=%s, signer=%s\n",
                enrol_yes(data, "worker_role_granted"),
                enrol_yes(data, "signing_key_role_granted"));
    if (!json_get_bool(json_get(data, "worker_role_granted")))
        enrol_optional(b, "  Worker: ", data, "worker_role_why");
    if (!json_get_bool(json_get(data, "signing_key_role_granted")))
        enrol_optional(b, "  Signer: ", data, "signing_key_why");
    enrol_field(b, "SSH bridge: ", data, "bridge");
    enrol_optional(b, "  ", data, "machine_line");
    enrol_optional(b, "Warning: ", data, "replay_guard_warning");
    buf_printf(b, "Next: z23 fleet machines\n");
}

static void enrol_cell(struct buf *b, const char *s, size_t width)
{
    size_t i = 0;
    for (; i < width && s[i]; i++)
        buf_printf(b, "%c", enrol_printable((unsigned char)s[i]) ? s[i] : '?');
    buf_printf(b, "%*s", (int)(width - i + 2), "");
}

static void enrol_machine_row(struct buf *b, const struct json_value *row)
{
    const struct json_value *verified = json_get(row, "verified");
    const struct json_value *host = json_get(row, "self_reported");
    enrol_cell(b, enrol_string(verified, "name"), 20);
    buf_printf(b, "%-5" PRId64 "  %c%c     ",
                json_get_int(json_get(verified, "relay_port")),
                json_get_bool(json_get(verified, "signing_key_present")) ? 'S' : '-',
                json_get_bool(json_get(verified, "bridge_key_present")) ? 'B' : '-');
    enrol_cell(b, enrol_string(host, "hostname"), 16);
    enrol_cell(b, enrol_string(host, "os"), 10);
    enrol_field(b, "", host, "onion");
}

static void enrol_render_machines(struct buf *b,
                                  const struct json_value *data,
                                  const struct zcl_cli_render_env *env)
{
    int64_t total = json_get_int(json_get(data, "total"));
    buf_printf(b, "Fleet machines (%" PRId64 ")\nOperator: ", total);
    enrol_text(b, enrol_string(data, "operator_pubkey"));
    buf_printf(b, " (role: %s)\n",
                json_get_bool(json_get(data, "joined")) ? "joined" : "manager");
    if (total == 0) {
        buf_printf(b, "  No machines enrolled yet.\n"
                       "  next: z23 fleet invite --name <box>\n");
        return;
    }
    const struct json_value *rows = json_get(data, "machines");
    size_t count = json_size(rows);
    size_t shown = count < env->max_rows ? count : env->max_rows;
    buf_printf(b, "%-20s  %-5s  %-5s  %-16s  %-10s  %s\n",
                "NAME", "RELAY", "ROLES", "HOST", "OS", "ONION");
    for (size_t i = 0; i < shown && !b->overflow; i++)
        enrol_machine_row(b, json_at(rows, i));
    if (shown < count)
        buf_printf(b, "  ... (%zu more, --json for full)\n", count - shown);
    if (json_get_bool(json_get(data, "truncated")))
        buf_printf(b, "Next: z23 fleet machines --offset %" PRId64 "\n",
                    json_get_int(json_get(data, "next_offset")));
}

size_t zcl_cli_render_enrol(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap)
{
    static const struct {
        const char *path;
        const char *schema;
        void (*render)(struct buf *, const struct json_value *,
                       const struct zcl_cli_render_env *);
    } cards[] = {
        {"fleet.invite", "zcl.fleet.invite.v1", enrol_render_invite},
        {"fleet.join", "zcl.fleet.join.v1", enrol_render_join},
        {"fleet.admit", "zcl.fleet.admit.v1", enrol_render_admit},
        {"fleet.machines", "zcl.fleet.machines.v1", enrol_render_machines},
    };
    if (!root || !command_path || !env || !env->human || !out || !cap)
        return 0;
    const struct json_value *data = json_get(root, "data");
    const char *schema = json_get_str(json_get(data, "schema"));
    if (!schema || !json_get_bool(json_get(root, "ok")))
        return 0;
    for (size_t i = 0; i < sizeof(cards) / sizeof(cards[0]); i++) {
        if (strcmp(command_path, cards[i].path) || strcmp(schema, cards[i].schema))
            continue;
        struct buf b = {.p = out, .cap = cap};
        cards[i].render(&b, data, env);
        return b.overflow ? 0 : b.len;
    }
    return 0;
}
