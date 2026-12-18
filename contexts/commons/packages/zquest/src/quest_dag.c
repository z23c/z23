/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zqst_internal.h"

static bool has(const uint64_t set[2], uint32_t i)
{
    return (set[i / 64] >> (i % 64)) & 1;
}

static void put(uint64_t set[2], uint32_t i)
{
    set[i / 64] |= UINT64_C(1) << (i % 64);
}

bool zqst_quests_sane(const zqst_quests *log)
{
    if (!log || log->count > ZQST_QUESTS)
        return false;
    for (uint32_t i = 0; i < log->count; ++i)
        if (log->quest[i].steps > ZQST_STEPS)
            return false;
    return true;
}

static bool exists(const zqst_quests *log, uint32_t quest)
{
    return zqst_quests_sane(log) && quest < log->count;
}

static bool satisfied(const zqst_quests *log, const zqst_quest *q)
{
    for (uint32_t i = 0; i < log->count; ++i)
        if (has(q->prerequisites, i) && log->quest[i].status != ZQST_COMPLETED)
            return false;
    return true;
}

/* Only unstarted quests move between LOCKED and AVAILABLE. */
static void refresh(zqst_quests *log)
{
    for (uint32_t i = 0; i < log->count; ++i) {
        zqst_quest *q = &log->quest[i];
        if (q->status == ZQST_LOCKED || q->status == ZQST_AVAILABLE)
            q->status = satisfied(log, q) ? ZQST_AVAILABLE : ZQST_LOCKED;
    }
}

/* True when quest is start itself or one of its transitive prerequisites. */
static bool depends_on(const zqst_quests *log, uint32_t start, uint32_t quest)
{
    uint64_t seen[2] = {0, 0};
    put(seen, start);
    bool grew = true;
    while (grew) {
        grew = false;
        for (uint32_t i = 0; i < log->count; ++i) {
            if (!has(seen, i))
                continue;
            for (uint32_t w = 0; w < 2; ++w) {
                uint64_t next = seen[w] | log->quest[i].prerequisites[w];
                grew = grew || next != seen[w];
                seen[w] = next;
            }
        }
    }
    return has(seen, quest);
}

bool zqst_quest_add(zqst_quests *log, const uint32_t *required, uint32_t steps,
                    uint32_t *id)
{
    if (!zqst_quests_sane(log) || log->count == ZQST_QUESTS || !required ||
        !id || !steps || steps > ZQST_STEPS)
        return false;
    zqst_quest q = {.steps = steps, .status = ZQST_AVAILABLE};
    for (uint32_t i = 0; i < steps; ++i) {
        if (!required[i])
            return false;
        q.required[i] = required[i];
    }
    *id = log->count;
    log->quest[log->count++] = q;
    return true;
}

bool zqst_quest_require(zqst_quests *log, uint32_t quest, uint32_t prerequisite)
{
    if (!exists(log, quest) || prerequisite >= log->count)
        return false;
    zqst_quest *q = &log->quest[quest];
    if (q->status > ZQST_AVAILABLE || has(q->prerequisites, prerequisite) ||
        depends_on(log, prerequisite, quest))
        return false;
    put(q->prerequisites, prerequisite);
    refresh(log);
    return true;
}

bool zqst_quest_start(zqst_quests *log, uint32_t quest)
{
    if (!exists(log, quest) || log->quest[quest].status != ZQST_AVAILABLE ||
        !satisfied(log, &log->quest[quest]))
        return false;
    log->quest[quest].status = ZQST_ACTIVE;
    return true;
}

static bool finished(const zqst_quest *q)
{
    for (uint32_t i = 0; i < q->steps; ++i)
        if (q->progress[i] < q->required[i])
            return false;
    return true;
}

bool zqst_quest_progress(zqst_quests *log, uint32_t quest, uint32_t step,
                         uint32_t amount)
{
    if (!exists(log, quest) || !amount)
        return false;
    zqst_quest *q = &log->quest[quest];
    if (q->status != ZQST_ACTIVE || step >= q->steps ||
        q->progress[step] >= q->required[step])
        return false;
    uint32_t room = q->required[step] - q->progress[step];
    q->progress[step] += amount < room ? amount : room;
    if (finished(q)) {
        q->status = ZQST_COMPLETED;
        refresh(log);
    }
    return true;
}

bool zqst_quest_fail(zqst_quests *log, uint32_t quest)
{
    if (!exists(log, quest) || log->quest[quest].status != ZQST_ACTIVE)
        return false;
    log->quest[quest].status = ZQST_FAILED;
    return true;
}
