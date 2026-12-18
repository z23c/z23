/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: exact round-trip and failed migration preservation acceptance. */
#include "ztasks/ztasks.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"ztasks test line %d: %s\n",__LINE__,#x); return false; } } while (0)
static bool refuses_loss(void) {
    struct ta_state saved={.revision=9,.last_write=12,.count=1,
        .tasks={{.id=3,.title="Keep my edits"}}};
    unsigned char wire[TA_PAYLOAD],before[TA_PAYLOAD],after[TA_PAYLOAD]; uint32_t size,n,m;
    CHECK(ta_state_encode(&saved,wire,&size)); CHECK(ta_state_encode(&saved,before,&n));
    wire[24+12+15]=1; /* Nonzero bytes after the title's terminator. */
    CHECK(!ta_state_decode(wire,size,&saved));
    CHECK(ta_state_encode(&saved,after,&m)); CHECK(n==m && memcmp(before,after,n)==0);
    wire[0]=2; CHECK(!ta_state_decode(wire,size,&saved));
    CHECK(ta_state_encode(&saved,after,&m)); CHECK(n==m && memcmp(before,after,n)==0);
    return true;
}
static bool round_trip(void) {
    struct ta_state a={.revision=7,.last_write=8,.count=2,
        .tasks={{.id=1,.title="Buy milk"},{.id=2,.done=1,.title="Book dentist"}}},b={0};
    unsigned char wire[TA_PAYLOAD],other[TA_PAYLOAD]; uint32_t n,m;
    CHECK(ta_state_encode(&a,wire,&n)); CHECK(ta_state_decode(wire,n,&b));
    CHECK(ta_state_encode(&b,other,&m)); CHECK(n==m && memcmp(wire,other,n)==0);
    a.tasks[1].id=1; CHECK(!ta_state_encode(&a,wire,&n));
    return true;
}
static bool changes(void)
{
    struct ta_state state = {.count = 1, .tasks = {{.id = 2, .title = "Existing"}}};
    CHECK(ta_add(&state, "Review draft") && state.tasks[1].id == 3);
    CHECK(ta_toggle(&state, 3) && state.tasks[1].done == 1);
    CHECK(ta_toggle(&state, 3) && state.tasks[1].done == 0);
    CHECK(state.revision == 3 && state.last_write == 3);
    CHECK(!ta_toggle(&state, 9) && !ta_add(&state, " "));
    CHECK(state.count == 2 && state.revision == 3 && state.last_write == 3);
    struct ta_state reopened;
    unsigned char bytes[TA_PAYLOAD];
    uint32_t size;
    CHECK(ta_state_encode(&state, bytes, &size) && ta_state_decode(bytes, size, &reopened));
    CHECK(reopened.tasks[1].id == 3 && reopened.tasks[1].done == 0 &&
          strcmp(reopened.tasks[1].title, "Review draft") == 0);
    return true;
}

static bool refuses_capacity_and_overflow(void)
{
    struct ta_state full = {0};
    for (unsigned i = 0; i < TA_MAX_TASKS; ++i) CHECK(ta_add(&full, "Item"));
    CHECK(!ta_add(&full, "Extra") && full.count == TA_MAX_TASKS && full.revision == TA_MAX_TASKS);
    struct ta_state state = {.count = 2, .last_write = 3,
        .tasks = {{.id = 2, .title = "Existing"}, {.id = 3, .title = "Review draft"}}};
    state.revision = UINT64_MAX;
    CHECK(!ta_add(&state, "Overflow") && !ta_toggle(&state, 3) && state.last_write == 3);
    state.revision = 3;
    state.last_write = UINT64_MAX;
    CHECK(!ta_add(&state, "Overflow") && !ta_toggle(&state, 3));
    CHECK(state.count == 2 && state.revision == 3 && state.tasks[1].done == 0);
    return true;
}
int main(void) {
    if (ta_title_valid(NULL) || ta_title_valid("") || ta_title_valid("   ") || ta_title_valid("bad\nline")) return 1;
    if (!round_trip() || !refuses_loss() || !changes() || !refuses_capacity_and_overflow()) return 1;
    puts("ztasks PASS: exact reload; empty title, duplicate ID and lossy schema refused; prior state retained");
    return 0;
}
