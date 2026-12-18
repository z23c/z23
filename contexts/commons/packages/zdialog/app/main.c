/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdialog/zdialog.h"

#include <inttypes.h>
#include <stdio.h>

static const struct zdlg_node nodes[] = {
    {1, 10, 100, 0, 2}, {64, 20, 200, 2, 2}, {7, 30, 300, 4, 0}
};

static const struct zdlg_choice choices[] = {
    {1, 1, 101, {}, {0, ZDLG_EFF_SET, 5}, true},
    {2, 64, 102, {0, ZDLG_CMP_GE, 3}, {0, ZDLG_EFF_ADD, -3}, false},
    {3, 64, 201, {}, {1, ZDLG_EFF_ADD, 1}, true},
    {64, 0, 202, {1, ZDLG_CMP_GE, 1}, {}, false}
};

static const struct zdlg_graph story = {nodes, 3, choices, 4, 1};

static bool play(struct zdlg_session *s, bool show)
{
    const uint32_t transcript[] = {1, 2, 3, 64};
    const char *lines[] = {"Collect five gold", "Pay three at the gate",
                           "Help the guard", "Enter the city"};
    if (!zdlg_session_start(s, &story))
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t next;
        if (!zdlg_choose(s, &story, transcript[i], &next))
            return false;
        if (show)
            printf("%s (gold %" PRId64 ", reputation %" PRId64 ")\n",
                   lines[i], s->vars[0], s->vars[1]);
    }
    return s->finished;
}

int main(void)
{
    uint32_t orphans[64], count;
    struct zdlg_session first, replay;
    if (!zdlg_audit_reachable(&story, orphans, 64, &count) || count != 1)
        return 1;
    printf("Unreachable node %" PRIu32 "\n", orphans[0]);
    if (!play(&first, true) || !play(&replay, false))
        return 1;
    uint64_t digest = zdlg_session_digest(&first);
    printf("Replay digest %016" PRIx64 "\n", digest);
    return digest != zdlg_session_digest(&replay);
}
