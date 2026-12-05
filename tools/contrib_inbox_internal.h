/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: shared types and calls for the contributor inbox pass.
 */
#ifndef Z23_CONTRIB_INBOX_INTERNAL_H
#define Z23_CONTRIB_INBOX_INTERNAL_H

#include "contrib_inbox_process.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;

enum {
    CI_PATH = 1024,
    CI_NAME = 160,
    CI_TEXT = 1200,      /* post text kept in the thread, as the bridge cut it */
    CI_ANSWER = 360,     /* the longest answer the filter lets out: prefix +
                          * answer fit the 480-byte preview a node's public
                          * board page shows whole (BS_TEXT_LEAD in
                          * board_site_controller.c), so a reader without a
                          * node never meets a clipped reply */
    CI_SITE_LEAD = 480,
    CI_REPLY = 64 << 10, /* the largest model reply read at all */
    CI_LIST = 1 << 20,   /* the largest board list read */
    CI_BUF = 1 << 20,    /* capture buffer for one child's output */
    CI_CTX = 128 << 10,  /* the thread the model reads */
    CI_POST_LIMIT = 50,
    CI_PER_PASS = 4,
    CI_DAY_CAP = 20,
    CI_SHORT_MS = 600 * 1000
};

/* X(id, flag, default). "~/" expands to $HOME. */
#define CI_OPTS(X)                                                           \
    X(STATE, "--state-dir", "~/.local/state/z23-contrib")                    \
    X(Z23, "--z23", "~/development/z23/main/build/bin/z23")                  \
    X(ENGINE_UNIT, "--engine-unit",                                          \
      "~/development/z23/main/build/bin/z23-engine-unit")                    \
    X(MAIN, "--main", "~/development/z23/main")                              \
    X(RESPONDER, "--responder", "~/development/lanes/z23/contrib-responder") \
    X(HAIKU_LOCK, "--haiku-lock", "~/.local/state/z23-haiku-oneshot.lock")   \
    X(GIT, "--git", "git")                                                   \
    X(ENVP, "--env", "env")                                                  \
    X(ENGINE, "--engine", "claude-haiku")                                    \
    X(FIXTURE_LIST, "--fixture-list", "")                                    \
    X(FIXTURE_REPLY, "--fixture-reply", "")                                  \
    X(TELEGRAM_GROUP, "--telegram-group", "")                                \
    X(ENGINE_TIMEOUT_S, "--engine-timeout-s", "900")                           \
    X(PASS_TIMEOUT_S, "--pass-timeout-s", "1200")

enum ci_opt {
#define X(id, flag, dflt) CI_O_##id,
    CI_OPTS(X)
#undef X
        CI_O_COUNT
};

struct ci {
    struct ci_process_budget budget;
    char opt[CI_O_COUNT][CI_PATH];
    bool dry;
    int64_t telegram_group, telegram_bot, telegram_update, telegram_message, telegram_next;
    char events[CI_PATH], seen[CI_PATH], escalate[CI_PATH], units[CI_PATH];
    char run_lock[CI_PATH], post_json[CI_PATH];
    bool io_fail; /* a ledger append failed: finish this post, then exit 1 */
    char *buf; /* one child's output, CI_BUF bytes */
    char *list; /* the board list reply, CI_LIST bytes */
    char *ctx;  /* the thread the model reads, CI_CTX bytes */
};

static inline const char *O(const struct ci *t, enum ci_opt o) { return t->opt[o]; }

/* Ledgers, responder checkout, and the answer filter (tools/contrib_inbox.c). */
__attribute__((format(printf, 3, 4))) bool ci_fmt(char *out, size_t cap, const char *f, ...);
bool ci_stamp(char *out, size_t cap);
bool ci_write(const char *path, const char *data, size_t len, const char *mode);
bool ci_append(const char *path, const char *data, size_t len);
bool ci_mkdir(const char *path);
void ci_say(struct ci *t, const char *f, ...);
int ci_lock_file(const char *path);
bool ci_budget_ready(const struct ci *t);
bool ci_ok_field(const struct json_value *root);
bool ci_reply_ok(const char *raw);
bool ci_read_file(const char *path, char *dst, size_t cap, size_t *len);
const char *ci_str(const struct json_value *v, const char *key);
bool ci_ours(const char *host, const char *agent);
bool ci_hex_id(const char *s);
bool ci_seen(struct ci *t, const char *id);
bool ci_mark_seen(struct ci *t, const char *id);
bool ci_take_call(const struct ci *t);
bool ci_clean(struct ci *t, const char *dir);
bool ci_responder_ready(struct ci *t);
bool ci_revert(struct ci *t);
bool ci_unsafe(const char *ans, size_t len, const char *ctx);
bool ci_marker(const char *s, size_t len, const char *prefix, const char **rest, size_t *rlen);
bool ci_marker_not_last(const char *s, size_t len);
char *ci_read_reply(const char *path, size_t *len);

/* One board crawl or one reliable batch (tools/contrib_inbox_pass.c). */
int ci_pass(struct ci *t);
int ci_telegram_pass(struct ci *t);

#endif
