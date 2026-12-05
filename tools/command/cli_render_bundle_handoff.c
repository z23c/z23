/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: Render volunteer bundle submission and pickup in human ASCII.
 */

#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define HANDOFF_INDENT "          "
#define HANDOFF_PAD 10u

struct handoff_screen {
    char *out;
    size_t cap;
    size_t len;
    size_t width;
    bool failed;
};

static void handoff_write(struct handoff_screen *s, const char *text, size_t n)
{
    if (s->failed)
        return;
    if (n >= s->cap - s->len) {
        s->failed = true;
        return;
    }
    memcpy(s->out + s->len, text, n);
    s->len += n;
    s->out[s->len] = '\0';
}

static void handoff_put(struct handoff_screen *s, const char *text)
{
    handoff_write(s, text, strlen(text));
}

static const char *handoff_text(const struct json_value *data, const char *key,
                                struct handoff_screen *s)
{
    const struct json_value *value = json_get(data, key);
    const char *text = json_get_str(value);
    if (!value)
        return NULL;
    if (!text) {
        s->failed = true;
        return NULL;
    }
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p < 0x20u || *p > 0x7eu) {
            s->failed = true;
            return NULL;
        }
    }
    return *text ? text : NULL;
}

static int64_t handoff_count(const struct json_value *data, const char *key,
                             struct handoff_screen *s)
{
    const struct json_value *value = json_get(data, key);
    if (!value)
        return -1;
    if (value->type == JSON_INT && json_get_int(value) >= 0)
        return json_get_int(value);
    s->failed = true;
    return -1;
}

static void handoff_number(struct handoff_screen *s, int64_t number)
{
    char digits[32];
    int n = snprintf(digits, sizeof(digits), "%" PRId64, number);
    if (n < 0 || (size_t)n >= sizeof(digits)) {
        s->failed = true;
        return;
    }
    handoff_write(s, digits, (size_t)n);
}

static void handoff_label(struct handoff_screen *s, const char *label)
{
    size_t len = strlen(label);
    handoff_write(s, label, len);
    handoff_write(s, HANDOFF_INDENT, HANDOFF_PAD - len);
}

static void handoff_field(struct handoff_screen *s, const char *label,
                          const char *value)
{
    if (!value)
        return;
    handoff_label(s, label);
    handoff_put(s, value);
    handoff_put(s, "\n");
}

static void handoff_prose(struct handoff_screen *s, const char *label,
                          const char *text)
{
    size_t col = HANDOFF_PAD;
    if (!text)
        return;
    handoff_label(s, label);
    while (*text && !s->failed) {
        text += strspn(text, " ");
        size_t n = strcspn(text, " ");
        if (!n)
            break;
        if (col > HANDOFF_PAD && (col >= s->width || n >= s->width - col)) {
            handoff_put(s, "\n" HANDOFF_INDENT);
            col = HANDOFF_PAD;
        }
        if (col > HANDOFF_PAD) {
            handoff_put(s, " ");
            ++col;
        }
        handoff_write(s, text, n);
        col += n;
        text += n;
    }
    handoff_put(s, "\n");
}

static void handoff_size(struct handoff_screen *s, const struct json_value *data)
{
    int64_t size = handoff_count(data, "size", s);
    if (size < 0)
        return;
    handoff_label(s, "Size:");
    handoff_number(s, size);
    handoff_put(s, " bytes\n");
}

static void handoff_verified(struct handoff_screen *s,
                             const struct json_value *data)
{
    const struct json_value *created = json_get(data, "license_grant_auto_created");
    if (created && created->type != JSON_BOOL) {
        s->failed = true;
        return;
    }
    if (json_get_bool(created)) {
        handoff_field(s, "License:", "VERIFIED (auto-created)");
        return;
    }
    const char *hash = handoff_text(data, "license_grant_sha256", s);
    if (!hash)
        hash = handoff_text(data, "grant_sha256", s);
    if (!hash || strlen(hash) < 16u) {
        s->failed = true;
        return;
    }
    handoff_label(s, "License:");
    handoff_put(s, "VERIFIED (");
    handoff_put(s, hash);
    handoff_put(s, ")\n");
}

static void handoff_license(struct handoff_screen *s,
                            const struct json_value *data)
{
    const char *grant = handoff_text(data, "license_grant", s);
    if (!grant)
        return;
    if (strcmp(grant, "verified") == 0) {
        handoff_verified(s, data);
        return;
    }
    if (strcmp(grant, "missing") != 0) {
        s->failed = true;
        return;
    }
    const char *hint = handoff_text(data, "license_grant_hint", s);
    handoff_field(s, "License:", "MISSING");
    handoff_prose(s, "Hint:", hint ? hint : "Run z23 fleet contrib agree to attach a grant.");
}

static void handoff_send(struct handoff_screen *s, const struct json_value *data)
{
    const char *path = handoff_text(data, "bundle", s);
    const char *sha = handoff_text(data, "bundle_sha256", s);
    if (!path || !sha)
        return;
    handoff_put(s, "Z23 Patch Bundle Ready\n");
    handoff_field(s, "Lane:", handoff_text(data, "lane", s));
    handoff_field(s, "Commit:", handoff_text(data, "commit", s));
    handoff_field(s, "Bundle:", path);
    handoff_field(s, "SHA256:", sha);
    handoff_field(s, "Offer:", handoff_text(data, "offer", s));
    handoff_license(s, data);
    handoff_field(s, "READY:", handoff_text(data, "ready", s));
    handoff_field(s, "Next:", handoff_text(data, "next_action", s));
}

static void handoff_offer(struct handoff_screen *s, const struct json_value *data)
{
    const char *root = handoff_text(data, "root", s);
    int64_t announced = handoff_count(data, "announced", s);
    if (!root || strspn(root, "0123456789abcdefABCDEF") != 64u || root[64])
        return;
    handoff_put(s, "Z23 Bundle Offered\n");
    handoff_field(s, "Root:", root);
    handoff_size(s, data);
    handoff_field(s, "SHA256:", handoff_text(data, "sha256", s));
    if (announced >= 0) {
        handoff_label(s, "Announced:");
        handoff_put(s, " ");
        handoff_number(s, announced);
        handoff_put(s, announced ? " (peers notified)\n"
                                 : " (local only -- retry if needed)\n");
    }
    /* Keep the command copyable even when the terminal is narrow. */
    handoff_label(s, "Next:");
    handoff_put(s, "z23 zcode package peers --root=");
    handoff_put(s, root);
    handoff_put(s, "\n");
}

static void handoff_source(struct handoff_screen *s, const struct json_value *data)
{
    const char *source = handoff_text(data, "source", s);
    if (!source)
        return;
    if (strcmp(source, "swarm") == 0) {
        handoff_field(s, "Source:", source);
        return;
    }
    const char *post = handoff_text(data, "post_id", s);
    if (strcmp(source, "board_post") != 0 || !post) {
        s->failed = true;
        return;
    }
    handoff_label(s, "Source:");
    handoff_put(s, "board_post (");
    handoff_put(s, post);
    handoff_put(s, ")\n");
}

static void handoff_fetch(struct handoff_screen *s, const struct json_value *data)
{
    const char *path = handoff_text(data, "out", s);
    const char *sha = handoff_text(data, "sha256", s);
    if (!path && !sha)
        return;
    if (!path)
        path = handoff_text(data, "path", s);
    handoff_put(s, "Z23 Bundle Fetched\n");
    handoff_field(s, "File:", path);
    handoff_size(s, data);
    handoff_field(s, "SHA256:", sha);
    handoff_source(s, data);
}

static void handoff_last_pickup(struct handoff_screen *s,
                                 const struct json_value *data)
{
    const char *peer = handoff_text(data, "last_served_peer", s);
    const struct json_value *time = json_get(data, "last_served_at");
    const char *at = NULL;
    int64_t timestamp = -1;
    int64_t bytes = handoff_count(data, "last_served_bytes", s);
    if (time && time->type == JSON_INT)
        timestamp = handoff_count(data, "last_served_at", s);
    else
        at = handoff_text(data, "last_served_at", s);
    if (!peer || (!at && timestamp < 0) || bytes < 0) {
        s->failed = true;
        return;
    }
    handoff_label(s, "Last by:");
    handoff_put(s, peer);
    handoff_put(s, " at ");
    if (at)
        handoff_put(s, at);
    else
        handoff_number(s, timestamp);
    handoff_put(s, " (");
    handoff_number(s, bytes);
    handoff_put(s, " bytes)\n");
}

static void handoff_pickup(struct handoff_screen *s, const struct json_value *data)
{
    int64_t served = handoff_count(data, "served_count", s);
    if (served < 0)
        return;
    handoff_put(s, "Z23 Bundle Pickup Status\n");
    if (served == 0) {
        handoff_field(s, "Status:", "WAITING FOR PICKUP (served_count=0)");
        return;
    }
    handoff_label(s, "Status:");
    handoff_put(s, "SERVED (");
    handoff_number(s, served);
    handoff_put(s, "x, full bundle serialized)\n");
    handoff_last_pickup(s, data);
}

typedef void (*handoff_render_fn)(struct handoff_screen *, const struct json_value *);

static handoff_render_fn handoff_lookup(const char *path)
{
    static const struct {
        const char *path;
        handoff_render_fn render;
    } commands[] = {
        {"dev.land.send", handoff_send},
        {"fleet.bundle.offer", handoff_offer},
        {"fleet.bundle.fetch", handoff_fetch},
        {"zcode.package.peers", handoff_pickup},
    };
    for (size_t i = 0; path && i < sizeof(commands) / sizeof(commands[0]); ++i)
        if (strcmp(path, commands[i].path) == 0)
            return commands[i].render;
    return NULL;
}

bool zcl_cli_is_bundle_handoff(const char *command_path)
{
    return handoff_lookup(command_path) != NULL;
}

size_t zcl_cli_render_bundle_handoff(const struct json_value *root,
                                     const char *command_path,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap)
{
    handoff_render_fn render = handoff_lookup(command_path);
    if (!render || !env || !env->human || !out || cap == 0)
        return 0;
    if (!json_get_bool(json_get(root, "ok")))
        return 0;
    const struct json_value *data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;
    struct handoff_screen s = {
        .out = out, .cap = cap, .width = env->width > 0 ? (size_t)env->width : 40u,
    };
    render(&s, data);
    return s.failed ? 0 : s.len;
}
