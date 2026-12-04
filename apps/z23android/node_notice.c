/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "node_notice.h"
#include <string.h>

bool zapp_node_notice_due(struct zapp_node_notice *n, const char *line, int64_t now, char *text, size_t cap)
{
    const char *chosen = line && line[0] ? line : ZAPP_NOTICE_NEUTRAL;
    if (!n || !text || !cap) return false;
    if (n->posted && (!strcmp(n->text, chosen) || now < n->posted_at ||
        (uint64_t)now - (uint64_t)n->posted_at < ZAPP_NOTICE_INTERVAL_SECS)) return false;
    size_t length = strlen(chosen);
    if (length >= cap || length >= sizeof(n->text)) return false;
    memmove(text, chosen, length + 1);
    memmove(n->text, text, length + 1);
    n->posted = true;
    n->posted_at = now;
    return true;
}

struct zapp_worker_step zapp_worker_step_for(bool hidden, unsigned visible_secs)
{
    struct zapp_worker_step step = {visible_secs, true};
    if (hidden) {
        step.wait_secs = ZAPP_NOTICE_INTERVAL_SECS;
        step.observe_fleet = false;
    }
    return step;
}
