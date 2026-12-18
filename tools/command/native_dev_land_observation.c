/* purpose: reuse a recent, independently fetched remote observation safely.
 * Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_dev_land_observation.h"
#include "platform/time_compat.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

/* A full git object id (a commit or a tree) is exactly 40 lowercase hex
 * digits, a signed landing intent digest exactly 64: never uppercase, a
 * prefix or a longer string. Either fits its buffer with a terminator. */
#define DL_OBSERVATION_OID_LEN    40u
#define DL_OBSERVATION_TARGET_LEN 64u
#define DL_OBSERVATION_CAP        65u

struct dl_observation {
    char target[DL_OBSERVATION_CAP], tip[DL_OBSERVATION_CAP],
        source[DL_OBSERVATION_CAP];
    int64_t when_ms;
};

static pthread_mutex_t g_observation_lock = PTHREAD_MUTEX_INITIALIZER;
static struct dl_observation g_observation;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static unsigned g_observations;
static unsigned g_observation_unshallows;
#endif

/* The first `len` bytes of `s` are lowercase hex digits. Uppercase, a
 * control byte, a separator or a sign is refused; nothing past `len` is
 * read. */
static bool dl_observation_digits(const char *s, size_t len)
{
    if (!s)
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

/* Exactly `len` lowercase hex digits and then a terminator: a full id, not
 * a prefix and not a longer string. Reads at most len + 1 bytes, so a short
 * or unterminated array is refused and never overrun. */
static bool dl_observation_hex(const char *s, size_t len)
{
    return s && dl_observation_digits(s, len) && s[len] == '\0';
}

/* Equality over exactly `len` bytes. Every byte is folded into the verdict,
 * so the time taken does not depend on where the two first differ. The
 * accumulator is volatile so no optimizer can collapse the loop into a
 * compare that stops at the first difference. Both sides are already
 * validated to `len`, which is what keeps a fixed-length compare exact. */
static bool dl_observation_eq(const char *a, const char *b, size_t len)
{
    volatile unsigned difference = 0;
    for (size_t i = 0; i < len; i++)
        difference |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return difference == 0;
}

/* Copy one validated digest into `dst`. A negative count or any truncation
 * is a failure the caller must not arm or export: never a cut-off value. */
static bool dl_observation_copy(char *dst, size_t cap, const char *src)
{
    int n = snprintf(dst, cap, "%s", src);
    return n > 0 && (size_t)n < cap;
}

void dl_observation_remember(const struct dl_row *row, const char *tip,
                             const char *source)
{
    int64_t now = platform_time_monotonic_ms();
    /* Everything is validated before the shared state is touched, so a
     * refused input arms nothing at all. */
    if (!row || now <= 0 ||
        !dl_observation_hex(tip, DL_OBSERVATION_OID_LEN) ||
        !dl_observation_hex(source, DL_OBSERVATION_OID_LEN) ||
        !dl_observation_hex(row->publication_target,
                            DL_OBSERVATION_TARGET_LEN))
        return;
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return;
    /* The timestamp is what makes the state an observation, and it is
     * written last: a copy that failed or was cut off leaves the state
     * unarmed rather than holding half of two observations. */
    if (dl_observation_copy(g_observation.target, sizeof(g_observation.target),
                            row->publication_target) &&
        dl_observation_copy(g_observation.tip, sizeof(g_observation.tip), tip) &&
        dl_observation_copy(g_observation.source, sizeof(g_observation.source),
                            source)) {
        g_observation.when_ms = now;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
        g_observations++;
#endif
    } else {
        g_observation.when_ms = 0;
    }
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

/* `base` and `tip` are validated full ids, so git can never read either as
 * an option. */
static bool dl_observation_ancestor(const char *wt, const char *base,
                                    const char *tip)
{
    const char *args[] = { "--no-replace-objects", "merge-base",
                           "--is-ancestor", base, tip, NULL };
    char out[512];
    return dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 0;
}

/* `out` is git's whole answer to one rev: exactly the remembered digest,
 * then either nothing or one line end. A prefix of an id, a longer id, or
 * a second line of output is not that answer. */
static bool dl_observation_line_eq(const char *out, const char *want)
{
    size_t rest = DL_OBSERVATION_OID_LEN;
    if (!dl_observation_digits(out, rest))
        return false;
    /* Each step reads a byte the step before proved to be inside the
     * string: a non-terminator at `rest` makes rest + 1 readable. */
    if (out[rest] == '\r')
        rest++;
    if (out[rest] == '\n')
        rest++;
    return out[rest] == '\0' && dl_observation_eq(out, want, DL_OBSERVATION_OID_LEN);
}

static bool dl_observation_tree(const char *wt, const char *tip,
                                const char *source)
{
    char rev[96], out[128];
    const char *args[] = { "--no-replace-objects", "rev-parse", "--verify",
                           rev, NULL };
    int n = snprintf(rev, sizeof(rev), "%s^{tree}", tip);
    if (n < 0 || n >= (int)sizeof(rev) ||
        dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    return dl_observation_line_eq(out, source);
}

/* The observation was armed for exactly this row's signed landing intent,
 * and the row and the observation each name full object ids. */
static bool dl_observation_for_row(const struct dl_observation *o,
                                   const struct dl_row *row)
{
    return dl_observation_hex(o->target, DL_OBSERVATION_TARGET_LEN) &&
           dl_observation_hex(row->publication_target,
                               DL_OBSERVATION_TARGET_LEN) &&
           dl_observation_eq(o->target, row->publication_target,
                             DL_OBSERVATION_TARGET_LEN) &&
           dl_observation_hex(row->base, DL_OBSERVATION_OID_LEN) &&
           dl_observation_hex(row->local, DL_OBSERVATION_OID_LEN) &&
           dl_observation_hex(o->tip, DL_OBSERVATION_OID_LEN) &&
           dl_observation_hex(o->source, DL_OBSERVATION_OID_LEN);
}

/* Through git alone, after dl_observation_for_row accepted every id: the
 * candidate descends from its base, the observed tip descends from the
 * candidate, and that tip carries the remembered tree. */
static bool dl_observation_confirmed(const char *wt, const struct dl_row *row,
                                     const struct dl_observation *o)
{
    return dl_observation_ancestor(wt, row->base, row->local) &&
           dl_observation_ancestor(wt, row->local, o->tip) &&
           dl_observation_tree(wt, o->tip, o->source);
}

bool dl_observation_take(const struct dl_dirs *d, const struct dl_row *row,
                         char tip[DL_OBSERVATION_CAP],
                         char source[DL_OBSERVATION_CAP])
{
    struct dl_observation o;
    /* A refusal exports nothing: what the caller held is cleared first, so
     * no stale or cut-off observation outlives it. Without a worktree to
     * ask, nothing can be confirmed either. */
    if (tip)
        tip[0] = '\0';
    if (source)
        source[0] = '\0';
    if (!tip || !source)
        return false;
    if (!d || !d->wt[0] || !row || !dl_observation_snapshot(&o) ||
        !dl_observation_for_row(&o, row) ||
        !dl_observation_confirmed(d->wt, row, &o) || !dl_observation_fresh(&o))
        return false;
    if (!dl_observation_copy(tip, DL_OBSERVATION_CAP, o.tip) ||
        !dl_observation_copy(source, DL_OBSERVATION_CAP, o.source)) {
        tip[0] = '\0';
        source[0] = '\0';
        return false;
    }
    return true;
}

static void dl_observation_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static bool dl_observation_rev_oid(const char *scratch, const char *rev,
                                   char out[DL_OBSERVATION_CAP])
{
    char buf[128];
    const char *args[] = { "--no-replace-objects", "rev-parse", "--verify",
                           rev, NULL };
    if (dl_git(scratch, args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_observation_trim(buf);
    return dl_observation_hex(buf, DL_OBSERVATION_OID_LEN) &&
           dl_observation_copy(out, DL_OBSERVATION_CAP, buf);
}

static bool dl_observation_is_shallow(const char *scratch)
{
    char buf[32];
    const char *args[] = { "rev-parse", "--is-shallow-repository", NULL };
    if (dl_git(scratch, args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_observation_trim(buf);
    return strcmp(buf, "true") == 0;
}

static bool dl_observation_trees_and_fsck(const char *scratch,
                                          const struct dl_row *row,
                                          const char *tip,
                                          char source[DL_OBSERVATION_CAP])
{
    char head_rev[96], tip_rev[96], head_tree[DL_OBSERVATION_CAP];
    char tip_tree[DL_OBSERVATION_CAP], output[2048];
    const char *fsck[] = { "--no-replace-objects", "fsck", "--strict",
                           "--no-reflogs", NULL };
    int nh = snprintf(head_rev, sizeof(head_rev), "%s^{tree}", row->local);
    int nt = snprintf(tip_rev, sizeof(tip_rev), "%s^{tree}", tip);
    if (nh < 0 || nh >= (int)sizeof(head_rev) ||
        nt < 0 || nt >= (int)sizeof(tip_rev))
        return false;
    if (!dl_observation_rev_oid(scratch, head_rev, head_tree) ||
        !dl_observation_rev_oid(scratch, tip_rev, tip_tree) ||
        dl_git(scratch, fsck, output, sizeof(output), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    if (!dl_observation_eq(head_tree, row->tree, DL_OBSERVATION_OID_LEN))
        return false;
    return dl_observation_copy(source, DL_OBSERVATION_CAP, tip_tree);
}

static bool dl_observation_ancestry_ok(const char *scratch,
                                       const struct dl_row *row,
                                       const char *tip)
{
    return dl_observation_ancestor(scratch, row->base, row->local) &&
           dl_observation_ancestor(scratch, row->local, tip);
}

static void dl_observation_note_unshallow(void)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    if (pthread_mutex_lock(&g_observation_lock) == 0) {
        g_observation_unshallows++;
        (void)pthread_mutex_unlock(&g_observation_lock);
    }
#endif
}

static bool dl_observation_fetch_tip(const char *scratch, const char *locator,
                                     bool *tried_shallow,
                                     char tip[DL_OBSERVATION_CAP])
{
    char output[2048];
    const char *shallow[] = { "fetch", "--quiet", "--no-tags", "--depth=32",
                              "--refmap=", "--", locator, "refs/heads/main", NULL };
    const char *full[] = { "fetch", "--quiet", "--no-tags", "--refmap=",
                           "--", locator, "refs/heads/main", NULL };
    *tried_shallow = dl_git(scratch, shallow, output, sizeof(output),
                            DL_GIT_TIMEOUT_MS) == 0;
    if (!*tried_shallow &&
        dl_git(scratch, full, output, sizeof(output), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    return dl_observation_rev_oid(scratch, "FETCH_HEAD", tip);
}

static bool dl_observation_ensure_ancestry(const char *scratch,
                                           const char *locator,
                                           bool tried_shallow,
                                           const struct dl_row *row,
                                           char tip[DL_OBSERVATION_CAP])
{
    if (dl_observation_ancestry_ok(scratch, row, tip))
        return true;
    if (!tried_shallow || !dl_observation_is_shallow(scratch))
        return false;
    char output[2048];
    const char *unshallow[] = { "fetch", "--quiet", "--no-tags", "--unshallow",
                                "--refmap=", "--", locator, "refs/heads/main", NULL };
    dl_observation_note_unshallow();
    return dl_git(scratch, unshallow, output, sizeof(output),
                  DL_GIT_TIMEOUT_MS) == 0 &&
           dl_observation_rev_oid(scratch, "FETCH_HEAD", tip) &&
           dl_observation_ancestry_ok(scratch, row, tip);
}

static bool dl_observation_fetch_args_ok(const char *scratch,
                                         const char *locator,
                                         const struct dl_row *row,
                                         const char *tip,
                                         const char *source)
{
    return scratch && scratch[0] && locator && locator[0] &&
           locator[0] != '-' && row && tip && source &&
           dl_observation_hex(row->base, DL_OBSERVATION_OID_LEN) &&
           dl_observation_hex(row->local, DL_OBSERVATION_OID_LEN) &&
           dl_observation_hex(row->tree, DL_OBSERVATION_OID_LEN);
}

bool dl_observation_fetch_check(const char *scratch, const char *locator,
                                const struct dl_row *row,
                                char tip[DL_OBSERVATION_CAP],
                                char source[DL_OBSERVATION_CAP])
{
    bool tried_shallow = false;
    if (tip) tip[0] = '\0';
    if (source) source[0] = '\0';
    if (!dl_observation_fetch_args_ok(scratch, locator, row, tip, source))
        return false;
    bool ok = dl_observation_fetch_tip(scratch, locator, &tried_shallow, tip) &&
              dl_observation_ensure_ancestry(scratch, locator, tried_shallow,
                                             row, tip) &&
              dl_observation_trees_and_fsck(scratch, row, tip, source);
    if (!ok) {
        tip[0] = '\0';
        source[0] = '\0';
    }
    return ok;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
void dl_observation_test_clear(void)
{
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return;
    memset(&g_observation, 0, sizeof(g_observation));
    g_observation_unshallows = 0;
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

unsigned dl_observation_test_unshallow_count(void)
{
    unsigned count = 0;
    if (pthread_mutex_lock(&g_observation_lock) != 0)
        return 0;
    count = g_observation_unshallows;
    (void)pthread_mutex_unlock(&g_observation_lock);
    return count;
}
#endif
