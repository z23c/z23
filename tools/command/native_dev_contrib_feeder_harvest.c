/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: harvest a repo in-process and hand the feeder a projected
 * backlog, so refreshing the live feed is one native command with no
 * intermediate backlog file. */
#include "command/native_command.h"
#include "command/native_dev_contrib_feeder_harvest.h"
#include "command/native_dev_contrib_harvest.h"
#include "command/native_dev_contrib_harvest_cmd.h"

#include <string.h>

/* FH_CARDS matches FEED_CARDS_MAX and the CLI max_harvest ceiling.
 * Sixty-four cards filled to every zcl_harvest_card field are about 99 KiB
 * unescaped and about 175 KiB when every string byte is a two-character
 * JSON escape. 256 KiB holds both the rich scanner document and the
 * projected feeder document so a full pass does not truncate. */
enum { FH_JSON_MAX = 262144, FH_CARDS = 64 };

static void fh_why(const char **why, const char *token)
{
    if (why) *why = token;
}

char *zcl_dev_contrib_feeder_harvest_text(struct zcl_command_reply *reply,
                                          const char *repo, int max_cards,
                                          size_t *len, int *count,
                                          const char **why)
{
    struct zcl_harvest_options opts;
    struct zcl_harvest_card *cards;
    char *rich;
    char *text;
    size_t n;
    if (len) *len = 0;
    if (count) *count = 0;
    if (!reply || !repo || !repo[0]) {
        fh_why(why, "bad_harvest");
        return NULL;
    }
    if (!zcl_dev_contrib_harvest_repo_path_ok(repo)) {
        fh_why(why, "bad_harvest");
        return NULL;
    }
    cards = zcl_reply_alloc(reply, sizeof *cards * FH_CARDS,
                            "feeder_harvest_cards");
    rich = zcl_reply_alloc(reply, FH_JSON_MAX, "feeder_harvest_rich");
    text = zcl_reply_alloc(reply, FH_JSON_MAX, "feeder_harvest_text");
    if (!cards || !rich || !text) {
        fh_why(why, "no_memory");
        return NULL;
    }
    memset(&opts, 0, sizeof opts);
    opts.repo_root = repo;
    opts.max_cards = (size_t)max_cards;
    n = zcl_harvest_scan(&opts, cards, FH_CARDS);
    if (!zcl_harvest_format_backlog_json(cards, n, rich, FH_JSON_MAX)) {
        fh_why(why, "harvest_too_large");
        return NULL;
    }
    if (!zcl_harvest_project_backlog(rich, text, FH_JSON_MAX, NULL)) {
        fh_why(why, "harvest_too_large");
        return NULL;
    }
    if (len) *len = strlen(text);
    if (count) *count = (int)n;
    return text;
}
