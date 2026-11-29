/* purpose: reuse a recent, independently fetched remote observation safely.
 * Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_dev_land_observation.h"
#include "platform/time_compat.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

struct dl_observation {
    char target[65], tip[65], source[65];
    int64_t when_ms;
};

static pthread_mutex_t g_observation_lock = PTHREAD_MUTEX_INITIALIZER;
static struct dl_observation g_observation;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static unsigned g_observations;
#endif

void dl_observation_remember(const struct dl_row *row, const char *tip,
                             const char *source)
{
    int64_t now = platform_time_monotonic_ms();
    if (!row || !dl_sha_ok(tip) || !dl_sha_ok(source) ||
        strlen(row->publication_target) != 64 || now <= 0)
        return;
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return;
    (void)snprintf(g_observation.target, sizeof(g_observation.target), "%s",
                   row->publication_target);
    (void)snprintf(g_observation.tip, sizeof(g_observation.tip), "%s", tip);
    (void)snprintf(g_observation.source, sizeof(g_observation.source), "%s",
                   source);
    g_observation.when_ms = now;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    g_observations++;
#endif
    (void)pthread_mutex_unlock(&g_observation_lock);
}

static bool dl_observation_fresh(const struct dl_observation *o)
{
    int64_t now = platform_time_monotonic_ms();
    return o->when_ms > 0 && now >= o->when_ms &&
           now - o->when_ms < DL_OBSERVATION_REUSE_MS;
}

static bool dl_observation_snapshot(struct dl_observation *out)
{
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return false;
    *out = g_observation;
    (void)pthread_mutex_unlock(&g_observation_lock);
    return dl_observation_fresh(out);
}

static bool dl_observation_ancestor(const char *wt, const char *base,
                                    const char *tip)
{
    const char *args[] = { "--no-replace-objects", "merge-base",
                           "--is-ancestor", base, tip, NULL };
    char out[512];
    return dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 0;
}

static bool dl_observation_tree(const char *wt, const char *tip,
                                const char *source)
{
    char rev[96], out[128];
    if (snprintf(rev, sizeof(rev), "%s^{tree}", tip) >= (int)sizeof(rev))
        return false;
    const char *args[] = { "--no-replace-objects", "rev-parse", "--verify",
                           rev, NULL };
    if (dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return strcmp(out, source) == 0;
}

bool dl_observation_take(const struct dl_dirs *d, const struct dl_row *row,
                         char tip[65], char source[65])
{
    struct dl_observation o;
    if (!d || !row || !tip || !source || !dl_observation_snapshot(&o) ||
        strcmp(o.target, row->publication_target) != 0 ||
        !dl_sha_ok(row->base) || !dl_sha_ok(row->local) ||
        !dl_sha_ok(o.tip) || !dl_sha_ok(o.source) ||
        !dl_observation_ancestor(d->wt, row->base, row->local) ||
        !dl_observation_ancestor(d->wt, row->local, o.tip) ||
        !dl_observation_tree(d->wt, o.tip, o.source) ||
        !dl_observation_fresh(&o))
        return false;
    (void)snprintf(tip, 65, "%s", o.tip);
    (void)snprintf(source, 65, "%s", o.source);
    return true;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
void dl_observation_test_clear(void)
{
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return;
    memset(&g_observation, 0, sizeof(g_observation));
    (void)pthread_mutex_unlock(&g_observation_lock);
}

void dl_observation_test_expire(void)
{
    int64_t now = platform_time_monotonic_ms();
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return;
    g_observation.when_ms = now > DL_OBSERVATION_REUSE_MS
                                ? now - DL_OBSERVATION_REUSE_MS : 0;
    (void)pthread_mutex_unlock(&g_observation_lock);
}

unsigned dl_observation_test_count(void)
{
    unsigned count = 0;
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return 0;
    count = g_observations;
    (void)pthread_mutex_unlock(&g_observation_lock);
    return count;
}
#endif
