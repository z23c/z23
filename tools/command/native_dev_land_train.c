/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: opt-in land trains for dev.land: one exact proof covers up to
 *          ZCL_LAND_TRAIN_WIDTH queued rows stacked onto the head row's tip.
 *
 * ── LAND TRAINS ───────────────────────────────────────────────────────────
 *
 * A canonical decimal ZCL_LAND_TRAIN_WIDTH in 2..DL_TRAIN_MAX enables
 * trains. New trains with bisection enabled take at most DL_CULPRIT_MAX
 * rows. An intact persisted split cohort still prepares as a unit.
 *
 * WHAT. With width N, dl_train_prepare_first() runs after the head rebase,
 * before its solo lint and dependencies. Up to N-1 joinable queued rows are
 * then stacked onto it in pick order, each rebased on the previous by the
 * ordinary dl_rebase(). A member that conflicts, or whose commits carry an
 * identity the push would refuse, is skipped: it stays queued, untouched,
 * and the train continues with the rest. Any other failure stops the
 * stacking. Lint-land and the proof dependencies run on the
 * stacked tip. A red lint-land whose failure names files only some members
 * changed drops exactly those members (train_solo, so each proves alone and
 * fails with its own cause) and lints the rest once more; a named head
 * proves alone while the others stay queued. Any other red lint-land
 * binary-searches the stack to isolate the first lint-red member within a
 * bounded probe budget (DL_TRAIN_LINT_PROBE_MAX), skips it untouched/queued,
 * restacks the surviving rows onto the intact prefix (or head) and retries
 * them together so one bad member (including the first) does not collapse
 * clean rows behind it; a cohort from a red train is never cut. If no
 * surviving stack passes, any verified green prefix still rides, or the
 * head's own commit is checked out again and proved alone. The STACKED TIP is
 * then bound as the head's proof pair and
 * every member's local, base, tree and proof_intent become that pair in one
 * queue rewrite, before the head persists it. Each member keeps its own
 * stacked commit in train_commit, which its outcome row then names.
 *
 * JOINABLE. A queued, unheld row on its first attempt with no predecessor,
 * no fence peer, no proof intent, no signature, no push in flight and no
 * train_solo mark. Held and cancelled rows are never stacked: the bind is
 * all or nothing and refuses a member that is no longer exactly the row
 * that was stacked.
 *
 * NEVER UNPROVEN. A row is published only inside the exact tree that
 * passed the proof: members carry the head's stacked tip as their own
 * local, and land through the existing reconcile path (a fresh fetch and a
 * check that this local is contained in origin main), never by a push of
 * their own. dl_train_gate() (inside dl_push_allowed) is a strict no-op for
 * a row that heads no formed train (an empty train_commit: width unset, or
 * a head that proves alone). For a head that does, it requires every bound
 * row to be live and unchanged and, once the head is signed, seals each
 * with its own bundle and signed intent: its own seq, the head's target and
 * proof digest. A composition that changed requeues the head to prove
 * alone; a pair that may already have been sent stays put, fail closed.
 *
 * RED TRAIN. A failed stacked proof says nothing about any one member, so
 * nobody fails with it. An atomic queue rewrite splits the exact cohort into
 * bounded subgroups, each of which must prepare and prove its own pair.
 * Every released row retains train_solo for older drivers; a valid complete
 * subgroup permits this driver to form its next train. A singleton proves
 * alone. ZCL_LAND_TRAIN_BISECT=0 retains the legacy all-solo fallback.
 *
 * FENCES, HOLDS, CANCELS. A bound member cannot be cancelled or held until
 * its head's pair has landed and it records its own landing
 * (TRAIN_MEMBER_BOUND, dl_train_refuse_bound). A stale binding that no
 * live row and no landed outcome holds is cleared on the row's own turn by
 * dl_train_rebase(). Fenced rows and rows with a predecessor never join.
 *
 * STATUS. status lists each bound queued row's train_intent and
 * train_commit, and the in-flight row's bounded train_members and total
 * train_member_count. */

#include "command/native_dev_land_internal.h"
#include "dev_land_spec_runner.h"

#include "base/safe_alloc.h"
#include "base/hex.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "json/json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(ZCL_TESTING)
#include <unistd.h>
#endif

#define DL_TRAIN_LINT_RETRY_MS (15 * 60 * 1000)
#define DL_TRAIN_LINT_PROBE_MAX 6u
#define DL_TRAIN_SKIP_MAX 2u
struct dl_train_group {
    size_t n;
    long long seq[DL_TRAIN_MAX];
    char tip[DL_TRAIN_MAX][41];
};

static const char *dl_group_entry(const char *s, struct dl_train_group *g)
{
    if (*s < '1' || *s > '9') return NULL;
    char *end = NULL;
    errno = 0;
    long long seq = strtoll(s, &end, 10);
    if (errno || seq < 1 || !end || *end++ != '=') return NULL;
    for (size_t i = 0; i < g->n; i++) if (g->seq[i] == seq) return NULL;
    if (strspn(end, "0123456789abcdef") != 40) return NULL;
    g->seq[g->n] = seq;
    memcpy(g->tip[g->n], end, 40);
    g->tip[g->n++][40] = '\0';
    return end + 40;
}

/* A descriptor is an authority, never a hint: accept only canonical bytes. */
static bool dl_train_group_parse(const char *s, struct dl_train_group *g)
{
    memset(g, 0, sizeof(*g));
    if (strncmp(s, "1:", 2) != 0) return false;
    s += 2;
    if (strspn(s, "0123456789abcdef") != 64) return false;
    s += 64;
    if (*s++ != ':') return false;
    while (*s) {
        s = dl_group_entry(s, g);
        if (!s) return false;
        if (!*s) break;
        if (g->n == DL_TRAIN_MAX || *s++ != ',' || !*s) return false;
    }
    return !*s && g->n >= 2;
}

bool dl_train_group_valid(const struct dl_row *r)
{
    if (!r->train_group[0]) return true;
    struct dl_train_group g;
    if (!r->train_solo || !dl_train_group_parse(r->train_group, &g)) return false;
    for (size_t i = 0; i < g.n; i++)
        if (g.seq[i] == r->seq && strcmp(g.tip[i], r->tip) == 0) return true;
    return false;
}

static bool dl_train_bisect(void)
{
    const char *mode = getenv("ZCL_LAND_TRAIN_BISECT");
    return !mode || strcmp(mode, "0") != 0;
}

size_t dl_train_width_limit(size_t width)
{
    return width > DL_CULPRIT_MAX && dl_train_bisect() ? DL_CULPRIT_MAX : width;
}

size_t dl_train_width(void)
{
    size_t width = dl_train_width_parse(getenv("ZCL_LAND_TRAIN_WIDTH"));
    return dl_train_width_limit(width ? width : 1);
}

/* A row that may head a train or ride in one. */
bool dl_train_fresh(const struct dl_row *r)
{
    return (r->train_group[0] || (r->attempt == 1 && !r->train_solo)) && !r->predecessor_seq &&
           !r->fence_peer && !r->publication_hold;
}

/* The head of a formed train. dl_train_prepare_first() sets train_commit and
 * the stacked proof_intent on the head row together, and dl_start_proof
 * persists them in one row write, so a row whose train_commit is empty
 * carries no train: no member is bound to its pair. A plain row (width
 * unset, or nothing joinable) therefore never pays a queue or outcome read
 * for the train, and is refused for none of its reasons. */
bool dl_train_formed(const struct dl_row *row)
{
    return row->proof_intent[0] && row->train_commit[0];
}

bool dl_train_joinable(const struct dl_row *r, const struct dl_row *head)
{
    return r->seq != head->seq && strcmp(r->train_group, head->train_group) == 0 && strcmp(r->state, "queued") == 0 &&
           strcmp(r->phase, "parked") != 0 &&
           dl_train_fresh(r) && !r->proof_intent[0] &&
           !r->publication_signature[0] && !r->pushed[0] &&
           !r->push_diagnostic_pending;
}

/* ── binding: is a queued row bound to a live train? ───────────────────── */

/* A queued row whose proof_intent is set was stacked into a train. That
 * binding is live while the head holds the same intent in flight, and
 * after the head landed until the member records its own landing. */
struct dl_train_landed_scan {
    const struct dl_row *member;
    bool found;
};

static bool dl_train_landed_visit(const struct dl_row *row, void *context)
{
    struct dl_train_landed_scan *s = context;
    if (row->seq != s->member->seq && strcmp(row->state, "landed") == 0 &&
        strcmp(row->proof_intent, s->member->proof_intent) == 0)
        s->found = true;
    return true;
}

/* Fail closed: an unreadable outcome history counts as bound. */
static bool dl_train_bound_live(const struct dl_dirs *d,
                                const struct dl_row *rows, size_t n,
                                const struct dl_row *member)
{
    char path[4096 + 32];
    struct dl_train_landed_scan scan = { member, false };
    if (member->train_group[0] && strcmp(member->state, "inflight") == 0 &&
        dl_train_formed(member)) return true;
    if (strcmp(member->state, "queued") != 0 || !member->proof_intent[0])
        return false;
    for (size_t i = 0; i < n; i++)
        if (rows[i].seq != member->seq &&
            strcmp(rows[i].state, "inflight") == 0 &&
            strcmp(rows[i].proof_intent, member->proof_intent) == 0)
            return true;
    if (snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >=
        (int)sizeof(path))
        return true;
    return !dl_history_read(path, dl_train_landed_visit, &scan, NULL, 0) ||
           scan.found;
}

bool dl_train_refuse_bound(const struct dl_dirs *d, const struct dl_row *rows,
                           size_t n, const struct dl_row *member,
                           const char *stage, struct zcl_command_reply *reply)
{
    char evidence[256];
    if (!dl_train_bound_live(d, rows, n, member))
        return false;
    (void)snprintf(evidence, sizeof(evidence), "seq=%lld train_intent=%.120s",
                   member->seq, member->proof_intent);
    dl_fail(reply, "TRAIN_MEMBER_BOUND", stage,
            "this row rides in a train whose head is in flight or landed; "
            "the next step records it", evidence);
    (void)json_push_kv_int(&reply->data, "seq", member->seq);
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", "z23 dev land step");
    return true;
}

/* Clear a train binding the row's head no longer holds before the row's
 * own rebase: nothing downstream may read a pair this row did not prepare. */
void dl_train_reset_pair(struct dl_row *row)
{
    row->tree[0] = '\0';
    row->proof_intent[0] = '\0';
    row->train_commit[0] = '\0';
    dl_publication_clear(row);
}

int dl_train_rebase(const struct dl_dirs *d, struct dl_row *row,
                    const char *observed_main, char *why, size_t why_cap)
{
    dl_train_reset_pair(row);
    return dl_rebase(d, row, observed_main, why, why_cap);
}

/* ── queue edits ───────────────────────────────────────────────────────── */

bool dl_progress_merge(struct dl_row *progress, const struct dl_row *durable)
{
    if (progress->seq != durable->seq ||
        progress->attempt != durable->attempt ||
        progress->started != durable->started ||
        strcmp(progress->tip, durable->tip) != 0 ||
        strcmp(durable->state, "inflight") != 0 ||
        (strcmp(durable->phase, "rebase") != 0 &&
         strcmp(durable->phase, "prebuild") != 0))
        return false;
    char detail[sizeof(progress->detail)];
    memcpy(detail, progress->detail, sizeof(detail));
    *progress = *durable;
    memcpy(progress->detail, detail, sizeof(detail));
    (void)snprintf(progress->phase, sizeof(progress->phase), "prebuild");
    return true;
}

bool dl_commit_merge_durable(struct dl_row *row, const struct dl_row *durable,
                              bool progress)
{
    if (progress && !dl_progress_merge(row, durable))
        return false;
    /* Hold/release, reprioritize, and solo invalidation are durable queue
     * edits. A stale step must not undo them after a subgroup bind has refused. */
    row->publication_hold = durable->publication_hold;
    if (durable->priority_seq >= 1 && durable->priority_seq <= row->seq)
        row->priority_seq = durable->priority_seq;
    if (durable->train_solo && !durable->train_group[0]) {
        row->train_solo = 1;
        row->train_group[0] = '\0';
    }
    return true;
}

/* Run `edit` over the live rows under queue.lock: it returns -1 to refuse,
 * 0 when nothing changed, 1 to rewrite the queue with its edits. */
bool dl_rows_edit(const struct dl_dirs *d,
                  int (*edit)(struct dl_row *, size_t, void *),
                  void *context)
{
    struct dl_row *rows = NULL;
    size_t n = 0;
    char qpath[4096 + 32];
    int rc = -1;
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath))
        return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (dl_load_rows(qpath, &rows, &n, NULL, 0))
        rc = edit(rows, n, context);
    bool ok = rc == 0 || (rc > 0 && dl_rewrite_rows(d->land, qpath, rows, n));
    free(rows);
    dl_unlock(lock);
    return ok;
}

struct dl_train_unbind {
    const char *intent;
    long long head;
    bool solo;
    const char *red_main;
    size_t count;
};

static int dl_train_unbind_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_train_unbind *u = context;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == u->head || strcmp(rows[i].state, "queued") != 0 ||
            strcmp(rows[i].proof_intent, u->intent) != 0)
            continue;
        rows[i].local[0] = '\0';
        rows[i].base[0] = '\0';
        dl_train_reset_pair(&rows[i]);
        rows[i].train_solo = u->solo ? 1 : rows[i].train_solo;
        if (u->solo) rows[i].train_group[0] = '\0';
        if (u->red_main && u->red_main[0])
            (void)snprintf(rows[i].red_main, sizeof(rows[i].red_main), "%s",
                           u->red_main);
        u->count++;
    }
    return u->count ? 1 : 0;
}

static void dl_train_unbind_mark(const struct dl_dirs *d, const char *intent,
                                 long long head, bool solo, const char *red_main)
{
    struct dl_train_unbind u = { intent, head, solo, red_main, 0 };
    if (intent[0])
        (void)dl_rows_edit(d, dl_train_unbind_edit, &u);
}

/* Release the queued rows bound to `intent`, never the head itself. */
void dl_train_unbind(const struct dl_dirs *d, const char *intent,
                     long long head, bool solo)
{
    dl_train_unbind_mark(d, intent, head, solo, NULL);
}

static int dl_train_count_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_train_unbind *u = context;
    for (size_t i = 0; i < n; i++)
        u->count += rows[i].seq != u->head &&
                    strcmp(rows[i].state, "queued") == 0 &&
                    strcmp(rows[i].proof_intent, u->intent) == 0;
    return 0;
}

static size_t dl_train_bound_width(const struct dl_dirs *d, const struct dl_row *row)
{
    struct dl_train_unbind u = { row->proof_intent, row->seq, false, NULL, 0 };
    return dl_train_formed(row) && dl_rows_edit(d, dl_train_count_edit, &u) &&
           u.count > 0 ? u.count + 1 : 0;
}

static void dl_train_log_red(const struct dl_row *row, size_t width)
{
    char line[80];
    (void)snprintf(line, sizeof(line), "train: train_width=%zu result=red\n", width);
    dl_log(row, line);
}

/* A hold/cancel releases the entire unbound subgroup to conservative solo. */
void dl_train_forget_group(struct dl_row *rows, size_t n, const struct dl_row *hit)
{
    char group[sizeof(hit->train_group)];
    (void)snprintf(group, sizeof(group), "%s", hit->train_group);
    if (!group[0]) return;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].train_group, group) != 0) continue;
        rows[i].train_solo = 1;
        rows[i].train_group[0] = '\0';
    }
}
/* ── red train: back to singles ────────────────────────────────────────── */
struct dl_split_edit {
    const struct dl_row *head;
    struct dl_row result;
    struct dl_group_member members[DL_CULPRIT_MAX];
    bool suspect[DL_CULPRIT_MAX];
    size_t planned, first, count;
    bool updated;
};

static bool dl_split_descriptor(char *out, size_t cap, const char *intent,
                                struct dl_row **members, size_t n, unsigned half)
{
    struct sha3_256_ctx ctx;
    unsigned char digest[32];
    char hex[65];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)intent, strlen(intent));
    unsigned char tag = (unsigned char)half;
    sha3_256_write(&ctx, &tag, 1);
    sha3_256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    int k = snprintf(out, cap, "1:%s:", hex);
    if (k < 0 || (size_t)k >= cap) return false;
    size_t used = (size_t)k;
    for (size_t i = 0; i < n; i++) {
        k = snprintf(out + used, cap - used, "%s%lld=%s", i ? "," : "",
                     members[i]->seq, members[i]->tip);
        if (k < 0 || (size_t)k >= cap - used) return false;
        used += (size_t)k;
    }
    return true;
}

static bool dl_split_unpublished(const struct dl_row *r)
{
    return !r->publication_target[0] && !r->publication_proof[0] &&
           !r->publication_bundle[0] && !r->publication_signer[0] && !r->publication_signature[0] &&
           !r->remote_tip[0] && !r->remote_source[0] && !r->remote_signer[0] &&
           !r->remote_signature[0] && !r->pushed[0] && !r->push_diagnostic_pending;
}

static bool dl_split_member_ok(const struct dl_row *r, const struct dl_row *head)
{
    return (r->seq == head->seq || strcmp(r->state, "queued") == 0) &&
           strcmp(r->proof_intent, head->proof_intent) == 0 &&
           strcmp(r->train_group, head->train_group) == 0 && dl_sha_ok(r->train_commit) &&
           strcmp(r->local, head->local) == 0 && strcmp(r->base, head->base) == 0 &&
           strcmp(r->tree, head->tree) == 0 &&
           (!r->publication_hold || r->seq == head->seq) && !r->fence_peer &&
           dl_split_unpublished(r) && strcmp(r->phase, "push") != 0;
}

static void dl_split_clear(struct dl_row *r, const char *group)
{
    r->train_solo = 1;
    (void)snprintf(r->train_group, sizeof(r->train_group), "%s", group);
    r->local[0] = '\0'; r->base[0] = '\0';
    dl_train_reset_pair(r);
    r->producer_recovered = 0;
    (void)snprintf(r->state, sizeof(r->state), "queued");
    (void)snprintf(r->phase, sizeof(r->phase), "rebase");
}

/* A repeated split must contain precisely the earlier replicated cohort. */
static bool dl_split_matches_group(const struct dl_row *head,
                                   struct dl_row **members, size_t count)
{
    if (!head->train_group[0]) return true;
    struct dl_train_group group;
    if (!dl_train_group_parse(head->train_group, &group) || group.n != count) return false;
    for (size_t i = 0; i < count; i++)
        if (members[i]->seq != group.seq[i] || strcmp(members[i]->tip, group.tip[i]) ||
            strcmp(members[i]->train_group, head->train_group)) return false;
    return true;
}
/* Capture the exact bound cohort before changing any row. */
static int dl_split_collect(struct dl_row *rows, size_t n, const struct dl_row *head,
                            struct dl_row **members)
{
    size_t count = 0;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq != head->seq && strcmp(rows[i].proof_intent, head->proof_intent)) continue;
        if (count == DL_TRAIN_MAX || !dl_split_member_ok(&rows[i], head)) return -1;
        members[count++] = &rows[i];
    }
    return (int)count;
}

static void dl_split_order(struct dl_row **members, size_t count)
{
    for (size_t i = 0; i < count; i++)
        for (size_t j = i + 1; j < count; j++)
            if (dl_queued_precedes(members[j], members[i])) {
                struct dl_row *tmp = members[i]; members[i] = members[j]; members[j] = tmp;
            }
}

/* Snapshot under the queue lock; planning itself must not hold the lock. */
static int dl_split_snapshot(struct dl_row *rows, size_t n, void *context)
{
    struct dl_split_edit *e = context;
    struct dl_row *members[DL_TRAIN_MAX];
    int collected = dl_split_collect(rows, n, e->head, members);
    if (collected < 2)
        return -1;
    size_t count = (size_t)collected;
    /* Large cohorts bypass the bounded advisory planner and halve exactly. */
    if (count > DL_CULPRIT_MAX)
        return 0;
    dl_split_order(members, count);
    if (members[0]->seq != e->head->seq ||
        strcmp(members[0]->tip, e->head->tip) ||
        !dl_split_matches_group(e->head, members, count))
        return -1;
    for (size_t i = 0; i < count; i++) {
        e->members[i].seq = members[i]->seq;
        (void)snprintf(e->members[i].commit, sizeof(e->members[i].commit),
                       "%s", members[i]->train_commit);
        (void)snprintf(e->members[i].tip, sizeof(e->members[i].tip),
                       "%s", members[i]->tip);
    }
    e->planned = count;
    return 0;
}

static size_t dl_split_group_order(struct dl_split_edit *e,
                                   struct dl_row **members, size_t count)
{
    size_t order[DL_CULPRIT_MAX];
    struct dl_row *sorted[DL_CULPRIT_MAX];
    if (count > DL_CULPRIT_MAX || e->planned != count)
        return 0;
    for (size_t i = 0; i < count; i++)
        if (members[i]->seq != e->members[i].seq ||
            strcmp(members[i]->train_commit, e->members[i].commit) ||
            strcmp(members[i]->tip, e->members[i].tip))
            return 0;
    size_t first = dl_group_partition(count, 1, e->suspect, order);
    if (!first)
        return 0;
    for (size_t i = 0; i < count; i++)
        sorted[i] = members[order[i]];
    memcpy(members, sorted, count * sizeof(*members));
    return first;
}

static int dl_split_edit_rows(struct dl_row *rows, size_t n, void *context)
{
    struct dl_split_edit *e = context;
    struct dl_row *members[DL_TRAIN_MAX];
    int collected = dl_split_collect(rows, n, e->head, members);
    if (collected < 2) return -1;
    size_t count = (size_t)collected;
    dl_split_order(members, count);
    if (members[0]->seq != e->head->seq || strcmp(members[0]->tip, e->head->tip) ||
        !dl_split_matches_group(e->head, members, count)) return -1;
    struct dl_row *head = members[0];
    size_t first = dl_split_group_order(e, members, count);
    e->first = first;
    e->count = count;
    if (!first) first = (count + 1) / 2;
    char group[2][DL_TRAIN_GROUP_CAP] = {{0}};
    if ((first > 1 && !dl_split_descriptor(group[0], sizeof(group[0]), e->head->proof_intent, members, first, 0)) ||
        (count - first > 1 && !dl_split_descriptor(group[1], sizeof(group[1]), e->head->proof_intent, members + first, count - first, 1))) return -1;
#if defined(ZCL_TESTING)
    if (getenv("ZCL_LAND_TEST_DIE_BEFORE_TRAIN_SPLIT")) _exit(85);
#endif
    for (size_t i = 0; i < count; i++) dl_split_clear(members[i], group[i >= first]);
    e->result = *head;
    e->updated = true;
    return 1;
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
bool dl_group_test_split(struct dl_row *rows, size_t n, const bool suspect[])
{
    if (n < 2 || n > DL_CULPRIT_MAX)
        return false;
    struct dl_split_edit e = { .head = &rows[0], .planned = n };
    for (size_t i = 0; i < n; i++) {
        e.members[i].seq = rows[i].seq;
        (void)snprintf(e.members[i].commit, sizeof(e.members[i].commit),
                       "%s", rows[i].train_commit);
        (void)snprintf(e.members[i].tip, sizeof(e.members[i].tip), "%s", rows[i].tip);
        e.suspect[i] = suspect[i];
    }
    return dl_split_edit_rows(rows, n, &e) == 1;
}
#endif

static bool dl_train_split(const struct dl_dirs *d, struct dl_row *row,
                           char groups[][128], size_t count, struct zcl_command_reply *reply)
{
    struct dl_split_edit edit = { .head = row };
    if (count && dl_rows_edit(d, dl_split_snapshot, &edit) && edit.planned)
        (void)dl_group_select(d->wt, row->base, edit.members, edit.planned,
                              groups, count, edit.suspect, row);
    if (!dl_rows_edit(d, dl_split_edit_rows, &edit) || !edit.updated) {
        dl_fail(reply, "TRAIN_SPLIT_FAILED", "proof", "cannot atomically split the exact train", "queue changed or is unreadable");
        return false;
    }
#if defined(ZCL_TESTING)
    if (getenv("ZCL_LAND_TEST_DIE_AFTER_TRAIN_SPLIT")) _exit(84);
#endif
    *row = edit.result;
    if (edit.first) {
        char line[96];
        (void)snprintf(line, sizeof(line), "train: group culprit split %zu+%zu\n",
                       edit.first, edit.count - edit.first);
        dl_log(row, line);
    }
    dl_step_reply(reply, row, "rebased");
    return true;
}

/* Requeue the head in place to prove alone, then release its members, all
 * marked train_solo: in that order, so no crash leaves the train pair live
 * without them. When `red_main` is set, stamp it on the head and released
 * members so clearing the red-main episode restores train eligibility. */
static void dl_train_requeue(const struct dl_dirs *d, struct dl_row *row,
                             const char *red_main, const char *why,
                             struct zcl_command_reply *reply)
{
    char intent[176];
    (void)snprintf(intent, sizeof(intent), "%s", row->proof_intent);
    dl_log(row, "train: ");
    dl_log(row, why);
    dl_log(row, "; every member proves alone next\n");
    row->train_solo = 1;
    row->train_group[0] = '\0';
    if (red_main && red_main[0])
        (void)snprintf(row->red_main, sizeof(row->red_main), "%s", red_main);
    dl_train_reset_pair(row);
    (void)snprintf(row->state, sizeof(row->state), "queued");
    (void)snprintf(row->phase, sizeof(row->phase), "rebase");
    (void)snprintf(row->dimension, sizeof(row->dimension), "train");
    (void)snprintf(row->detail, sizeof(row->detail),
                   "train %.900s; seq=%lld proves alone next", why, row->seq);
    row->producer_recovered = 0;
    dl_log_path(d, row);
    if (!dl_commit_or_report(d, row, false, reply, "rebased"))
        return;
    dl_step_reply(reply, row, "rebased");
    dl_train_unbind_mark(d, intent, row->seq, true, red_main);
}

/* A failed train proof is no verdict on any member: split the cohort or
 * use the legacy all-solo fallback when bisection is disabled. */
bool dl_train_fallback(const struct dl_dirs *d, struct dl_row *row,
                       const char *detail, struct zcl_command_reply *reply, bool confirmed)
{
    char why[640];
    size_t width = dl_train_bound_width(d, row);
    if (!width)
        return false;
    if (confirmed) dl_train_log_red(row, width);
    char groups[DL_GROUP_MAX][128] = {{0}};
    size_t count = confirmed ? dl_train_failure_evidence(d, row, detail, groups) : 0;
    (void)snprintf(why, sizeof(why), "proof failed: %.600s", detail);
    if (!confirmed || !dl_train_bisect()) dl_train_requeue(d, row, NULL, why, reply);
    else (void)dl_train_split(d, row, groups, count, reply);
    return true;
}

/* When main is red on the same group, release members to prove alone and
 * stamp the red-main mark so clearing the episode restores train_solo=0. */
bool dl_train_release_solo(const struct dl_dirs *d, struct dl_row *row,
                           const char *red_main, const char *detail,
                           struct zcl_command_reply *reply)
{
    char why[640];
    size_t width = dl_train_bound_width(d, row);
    if (!width)
        return false;
    dl_train_log_red(row, width);
    (void)dl_train_failure_evidence(d, row, NULL, NULL);
    (void)snprintf(why, sizeof(why),
                   "failed only a group main itself is red on, so it is not "
                   "bisected: %.540s", detail);
    dl_train_requeue(d, row, red_main, why, reply);
    return true;
}

/* ── stacking ──────────────────────────────────────────────────────────── */

bool dl_train_checkout(const struct dl_dirs *d, const char *commit)
{
    const char *args[] = { "checkout", "--quiet", "--force", "--detach",
                           commit, NULL };
    return dl_sha_ok(commit) &&
           dl_git(d->wt, args, NULL, 0, DL_GIT_TIMEOUT_MS) == 0;
}

/* Rebase one queued row onto the stacked tip: 1 stacked, 0 skipped (it
 * stays queued, untouched), -1 stop stacking. */
static int dl_train_add(const struct dl_dirs *d, const struct dl_row *head,
                        struct dl_train *t, const struct dl_row *next,
                        dl_rebase_fn rebase)
{
    char why[512], line[800];
    struct dl_row m = *next, range = *head;
    (void)snprintf(m.log_path, sizeof(m.log_path), "%s", head->log_path);
    int rc = rebase(d, &m, t->tip, why, sizeof(why));
    if (rc > 0) {
        (void)snprintf(range.base, sizeof(range.base), "%s", t->tip);
        (void)snprintf(range.local, sizeof(range.local), "%s", m.local);
        if (!dl_push_identity_ok(d, &range)) {
            rc = 0;
            (void)snprintf(why, sizeof(why), "%s",
                           "a commit identity differs from user.email");
        }
    }
    (void)snprintf(line, sizeof(line), "train: seq=%lld %s%.600s\n",
                   next->seq, rc > 0 ? "stacked as " : rc == 0
                       ? "skipped and left queued: " : "stopped the train: ",
                   rc > 0 ? m.local : why);
    dl_log(head, line);
    if (rc <= 0)
        return rc;
    t->m[t->n] = *next;
    /* The member's own rebase may have re-derived the core seal. */
    (void)snprintf(t->m[t->n].seal_old_root, sizeof(m.seal_old_root), "%s",
                   m.seal_old_root);
    (void)snprintf(t->m[t->n].seal_new_root, sizeof(m.seal_new_root), "%s",
                   m.seal_new_root);
    (void)snprintf(t->commit[t->n], sizeof(t->commit[0]), "%s", m.local);
    t->n++;
    (void)snprintf(t->tip, sizeof(t->tip), "%s", m.local);
    return 1;
}

/* The joinable row that lands first after `after`, in pick order. */
static const struct dl_row *dl_train_next(const struct dl_row *rows, size_t n,
                                          const struct dl_row *head,
                                          const struct dl_row *after)
{
    const struct dl_row *best = NULL;
    for (size_t i = 0; i < n; i++)
        if (dl_train_joinable(&rows[i], head) &&
            dl_queued_precedes(after, &rows[i]) &&
            dl_queued_precedes(&rows[i], best))
            best = &rows[i];
    return best;
}

/* Verify every listed peer is still the exact unbound row before stacking. */
static bool dl_train_group_intact(const struct dl_row *head,
                                  const struct dl_row *rows, size_t n)
{
    if (!head->train_group[0]) return true;
    struct dl_train_group g;
    if (!dl_train_group_parse(head->train_group, &g)) return false;
    for (size_t i = 0; i < g.n; i++) {
        const struct dl_row *found = NULL;
        for (size_t j = 0; j < n; j++) {
            if (rows[j].seq != g.seq[i]) continue;
            if (found) return false;
            found = &rows[j];
        }
        if (!found || strcmp(found->tip, g.tip[i]) ||
            strcmp(found->train_group, head->train_group)) return false;
        if (found->seq != head->seq && !dl_train_joinable(found, head)) return false;
    }
    return g.seq[0] == head->seq;
}
/* Stack from the caller's snapshot. True means a rebase may have moved HEAD. */
bool dl_train_stack_rows(const struct dl_dirs *d,
                         const struct dl_row *head, struct dl_train *t,
                         const struct dl_row *rows, size_t n,
                         size_t width, dl_rebase_fn rebase)
{
    struct dl_train_group group;
    bool loaded = true, touched = false;
    (void)snprintf(t->tip, sizeof(t->tip), "%s", head->local);
    if (width > DL_TRAIN_MAX) return false;
    if (head->train_group[0]) {
        loaded = dl_train_group_parse(head->train_group, &group) &&
                 dl_train_group_intact(head, rows, n);
        if (loaded) width = group.n;
    }
    const struct dl_row *after = head, *next;
    while (loaded && t->n + 1 < width &&
           (next = dl_train_next(rows, n, head, after)) != NULL) {
        after = next;
        touched = true;
        if (dl_train_add(d, head, t, next, rebase) < 0)
            break;
    }
    if (loaded && head->train_group[0] && t->n + 1 != width) t->n = 0;
    return touched;
}

/* Stack up to width-1 joinable rows onto the prepared head. Returns true
 * when any rebase ran, i.e. the worktree no longer holds the head. */
static bool dl_train_stack(const struct dl_dirs *d, const struct dl_row *head,
                           struct dl_train *t)
{
    struct dl_row *rows = NULL;
    size_t n = 0;
    char qpath[4096 + 32];
    bool touched = false;
    (void)snprintf(t->tip, sizeof(t->tip), "%s", head->local);
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath))
        return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    bool loaded = dl_load_rows(qpath, &rows, &n, NULL, 0);
    dl_unlock(lock);
    if (loaded)
        touched = dl_train_stack_rows(d, head, t, rows, n, dl_train_width(),
                                      dl_rebase);
    free(rows);
    return touched;
}

#if defined(ZCL_TESTING)
/* The proof stub skips lint-land; a test names a path whose presence in the
 * stacked tree stands for a lint gate that refuses it. */
static bool dl_train_test_lint_red(const struct dl_dirs *d, const char *tip)
{
    const char *path = getenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH");
    char spec[256];
    if (!path || snprintf(spec, sizeof(spec), "%s:%s", tip, path) >= (int)sizeof(spec))
        return false;
    const char *args[] = { "cat-file", "-e", spec, NULL };
    return dl_git(d->wt, args, NULL, 0, DL_GIT_TIMEOUT_MS) == 0;
}
#endif

enum dl_train_prep { DL_TRAIN_PREP_OK, DL_TRAIN_PREP_LINT_RED, DL_TRAIN_PREP_SOLO, DL_TRAIN_PREP_STOP };

#if defined(ZCL_TESTING)
static _Thread_local unsigned g_dl_train_observation_count;
static _Thread_local unsigned g_dl_train_preparations;
unsigned zcl_dev_land_train_preparations(void);
unsigned zcl_dev_land_train_preparations(void) { return g_dl_train_preparations; }
static _Thread_local const char *g_dl_train_test_observation;
unsigned zcl_dev_land_train_observation_count(void);
void zcl_dev_land_train_observation_for_test(const char *observation);
unsigned zcl_dev_land_train_observation_count(void) { return g_dl_train_observation_count; }
void zcl_dev_land_train_observation_for_test(const char *observation) { g_dl_train_test_observation = observation; }
#endif

/* LINT_RED only for a verdict on the tree: a loaded host or a lint run that
 * never reported is no reason to try a smaller stack. */
static enum dl_train_prep dl_train_lint(const struct dl_dirs *d,
                                        struct dl_row *head,
                                        struct dl_row *probe)
{
    probe->dimension[0] = '\0';
#if defined(ZCL_TESTING)
    if (dl_train_test_lint_red(d, probe->local))
        return DL_TRAIN_PREP_LINT_RED;
    const char *observation = g_dl_train_test_observation;
    if (observation && (!strcmp(observation, "preparation_cancelled") ||
                        !strcmp(observation, "preparation_observation") ||
                        !strcmp(observation, "host_load"))) {
        ++g_dl_train_observation_count;
        (void)snprintf(probe->dimension, sizeof(probe->dimension), "%s", observation);
        (void)snprintf(probe->detail, sizeof(probe->detail), "fixture preparation observation");
    } else
#endif
    if ((dl_stubbed()
#if defined(ZCL_TESTING)
         && !dl_lint_helper_enabled_for_test()
#endif
        ) || dl_lint_candidate(d, head, probe) == 0)
        return DL_TRAIN_PREP_OK;
    if (!strcmp(probe->dimension, "preparation_cancelled") ||
        !strcmp(probe->dimension, "preparation_observation")) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "%s", probe->dimension);
        (void)snprintf(head->detail, sizeof(head->detail), "%s", probe->detail);
    }
    if (strcmp(probe->dimension, "lint") != 0) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "%s", probe->dimension[0] ? probe->dimension : "train_lint");
        (void)snprintf(head->detail, sizeof(head->detail), "%s", probe->detail[0] ? probe->detail : "stacked lint did not complete");
    }
    return strcmp(probe->dimension, "lint") == 0 ? DL_TRAIN_PREP_LINT_RED
                                                 : DL_TRAIN_PREP_STOP;
}

/* Lint-land and the proof dependencies again, on the stacked tip. A scratch
 * row keeps the head's own detail and dimension untouched. Nothing here
 * rewrites a commit: the stacked tip is exactly the members as submitted. */
#if defined(ZCL_TESTING) && !defined(_WIN32)
static _Thread_local void (*dl_prepare_test_hook)(void);
void zcl_dev_land_train_prepare_hook_for_test(void (*hook)(void))
{
    dl_prepare_test_hook = hook;
}
#endif

static enum dl_train_prep dl_train_probe_lint(const struct dl_dirs *d,
                                              struct dl_row *head,
                                              struct dl_train *t,
                                              const char *tip)
{
    struct dl_row probe = *head;
#if defined(ZCL_TESTING)
    ++g_dl_train_preparations;
#endif
    (void)snprintf(probe.local, sizeof(probe.local), "%s", tip);
    probe.detail[0] = '\0';
#if defined(ZCL_TESTING) && !defined(_WIN32)
    if (dl_prepare_test_hook) dl_prepare_test_hook();
#endif
    enum dl_train_prep lint = dl_train_lint(d, head, &probe);
    (void)snprintf(t->red, sizeof(t->red), "%s",
                   lint == DL_TRAIN_PREP_LINT_RED ? probe.detail : "");
    if (lint != DL_TRAIN_PREP_OK)
        dl_log(head, "train: lint-land failed on the stacked tip\n");
    return lint;
}

static enum dl_train_prep dl_train_checkout_lint(const struct dl_dirs *d,
                                                 struct dl_row *head,
                                                 struct dl_train *t,
                                                 const char *tip)
{
    if (!dl_train_checkout(d, tip)) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "train_checkout");
        (void)snprintf(head->detail, sizeof(head->detail),
                       "cannot check out the stacked candidate");
        return DL_TRAIN_PREP_STOP;
    }
    return dl_train_probe_lint(d, head, t, tip);
}

static enum dl_train_prep dl_train_prepare_deps(const struct dl_dirs *d,
                                                struct dl_row *head,
                                                const struct dl_train *t)
{
    char why[512] = { 0 };
    struct dl_row probe = *head;
    if (!dl_train_checkout(d, t->tip)) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "train_checkout");
        (void)snprintf(head->detail, sizeof(head->detail),
                       "cannot check out the stacked candidate");
        return DL_TRAIN_PREP_STOP;
    }
    (void)snprintf(probe.local, sizeof(probe.local), "%s", t->tip);
    probe.detail[0] = '\0';
    if (!dl_wt_proof_deps_ensure(d, head, &probe, dl_stubbed(), why,
                                 sizeof(why))) {
        dl_log(head, "train: proof dependencies failed on the stacked tip\n");
        return !strcmp(head->dimension, "preparation_persist")
                   ? DL_TRAIN_PREP_STOP
                   : DL_TRAIN_PREP_SOLO;
    }
    return DL_TRAIN_PREP_OK;
}

/* ── red lint: drop only the members it names ────────────────────────── */

struct dl_train_drop {
    const struct dl_train *t;
    const struct dl_culprit *c;
    size_t marked;
};

/* Release each named member to prove alone, with the gate and path that
 * named it on the row itself (what status and the ledger show). A row that
 * is no longer the queued row that was stacked is left to its owner. */
static int dl_train_drop_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_train_drop *u = context;
    for (size_t j = 0; j < u->t->n; j++) {
        if (!u->c->hit[j + 1])
            continue;
        for (size_t i = 0; i < n; i++) {
            if (rows[i].seq != u->t->m[j].seq ||
                strcmp(rows[i].state, "queued") != 0 ||
                strcmp(rows[i].tip, u->t->m[j].tip) != 0)
                continue;
            rows[i].train_solo = 1;
            (void)snprintf(rows[i].dimension, sizeof(rows[i].dimension), "train");
            (void)snprintf(rows[i].detail, sizeof(rows[i].detail),
                           "dropped from the train: lint gate %.63s names %.95s; "
                           "proves alone next", u->c->gate, u->c->path[j + 1]);
            u->marked++;
        }
    }
    return u->marked ? 1 : 0;
}

/* Mark the named members and say so on the head's log, one line each. */
static bool dl_train_drop_mark(const struct dl_dirs *d, const struct dl_row *head,
                               const struct dl_train *t,
                               const struct dl_culprit *c, size_t named)
{
    struct dl_train_drop u = { t, c, 0 };
    char line[400];
    if (named > (size_t)c->hit[0] &&
        (!dl_rows_edit(d, dl_train_drop_edit, &u) || u.marked == 0))
        return false;
    for (size_t i = 0; i <= t->n; i++) {
        if (!c->hit[i])
            continue;
        (void)snprintf(line, sizeof(line),
                       "train: seq=%lld %s: lint gate %.63s names %.95s; "
                       "it proves alone next\n",
                       i ? t->m[i - 1].seq : head->seq,
                       i ? "dropped" : "the head is named", c->gate, c->path[i]);
        dl_log(head, line);
    }
    return true;
}

/* Drop every member with drop[j], keeping the leading untouched prefix in
 * place and rebasing the remaining suffix onto its tip (or head->local). */
static bool dl_train_restack_mask(const struct dl_dirs *d,
                                  const struct dl_row *head,
                                  struct dl_train *t,
                                  const bool drop[DL_TRAIN_MAX - 1])
{
    size_t orig_n = t->n;
    size_t first = 0;
    while (first < orig_n && !drop[first])
        first++;
    t->n = first;
    (void)snprintf(t->tip, sizeof(t->tip), "%s",
                   first ? t->commit[first - 1] : head->local);
    if (!dl_train_checkout(d, t->tip))
        return false;
    for (size_t i = first + 1; i < orig_n; i++) {
        if (drop[i])
            continue;
        t->m[i].seal_old_root[0] = '\0';
        t->m[i].seal_new_root[0] = '\0';
        if (dl_train_add(d, head, t, &t->m[i], dl_rebase) < 0)
            break;
    }
    return true;
}

enum dl_cull { DL_CULL_NONE, DL_CULL_RESTACKED, DL_CULL_HEAD, DL_CULL_STOP };

/* A red stacked lint that names members with confidence: drop exactly those
 * within the linted prefix `scope` and restack all surviving rows.
 * NONE: the failure does not say, bisect/skip instead. HEAD: the head is
 * named; it proves alone while every other row stays queued to lead the next
 * train. RESTACKED: the survivors are stacked again for another lint. */
static enum dl_cull dl_train_cull(const struct dl_dirs *d, struct dl_row *head,
                                  struct dl_train *t, size_t scope)
{
    if (scope == 0 || scope >= DL_CULPRIT_MAX)
        return DL_CULL_NONE;
    const char *from[DL_CULPRIT_MAX], *to[DL_CULPRIT_MAX];
    struct dl_culprit c;
    from[0] = head->base;
    to[0] = head->local;
    for (size_t j = 0; j < scope; j++) {
        from[j + 1] = j ? t->commit[j - 1] : head->local;
        to[j + 1] = t->commit[j];
    }
    size_t named = dl_train_culprits(d->wt, t->red, from, to, scope + 1, &c);
    if (named == 0)
        return DL_CULL_NONE;
    size_t saved_n = t->n;
    t->n = scope;
    bool marked = dl_train_drop_mark(d, head, t, &c, named);
    t->n = saved_n;
    if (!marked)
        return DL_CULL_NONE;
    if (c.hit[0])
        return DL_CULL_HEAD;
    bool drop[DL_TRAIN_MAX - 1] = { false };
    for (size_t j = 0; j < scope; j++)
        drop[j] = c.hit[j + 1];
    return dl_train_restack_mask(d, head, t, drop) ? DL_CULL_RESTACKED
                                                   : DL_CULL_STOP;
}

struct dl_train_probe_budget {
    int64_t stop_at;
    unsigned probes;
    unsigned skips;
    bool culled;
    bool head_green;
};

static bool dl_train_budget_left(const struct dl_train_probe_budget *b)
{
    return b->probes < DL_TRAIN_LINT_PROBE_MAX &&
           platform_time_monotonic_ms() < b->stop_at;
}

static bool dl_train_can_skip(const struct dl_train *t,
                              const struct dl_train_probe_budget *b,
                              size_t green, bool isolated)
{
    return isolated && green + 1 < t->n && dl_train_budget_left(b) &&
           b->skips < DL_TRAIN_SKIP_MAX;
}

static enum dl_cull dl_train_try_cull(const struct dl_dirs *d,
                                      struct dl_row *head, struct dl_train *t,
                                      size_t scope,
                                      struct dl_train_probe_budget *b)
{
    if (b->culled)
        return DL_CULL_NONE;
    enum dl_cull cull = dl_train_cull(d, head, t, scope);
    if (cull == DL_CULL_STOP) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "train_checkout");
        (void)snprintf(head->detail, sizeof(head->detail),
                       "cannot check out the stacked candidate");
    }
    if (cull == DL_CULL_RESTACKED)
        b->culled = true;
    return cull;
}

static enum dl_train_prep dl_train_keep_prefix(const struct dl_dirs *d,
                                               struct dl_row *head,
                                               struct dl_train *t,
                                               size_t keep)
{
    if (keep == 0)
        return DL_TRAIN_PREP_LINT_RED;
    t->n = keep;
    (void)snprintf(t->tip, sizeof(t->tip), "%s", t->commit[keep - 1]);
    return dl_train_prepare_deps(d, head, t);
}

static bool dl_train_verify_head_green(const struct dl_dirs *d,
                                       struct dl_row *head, struct dl_train *t,
                                       struct dl_train_probe_budget *b,
                                       enum dl_train_prep *out)
{
    if (b->head_green)
        return true;
    if (!dl_train_budget_left(b)) {
        *out = DL_TRAIN_PREP_LINT_RED;
        return false;
    }
    b->probes++;
    enum dl_train_prep prep = dl_train_checkout_lint(d, head, t, head->local);
    if (prep != DL_TRAIN_PREP_OK) {
        *out = prep;
        return false;
    }
    b->head_green = true;
    if (!dl_train_budget_left(b)) {
        *out = DL_TRAIN_PREP_LINT_RED;
        return false;
    }
    return true;
}

static bool dl_train_skip_one(const struct dl_dirs *d,
                              const struct dl_row *head, struct dl_train *t,
                              size_t bad)
{
    char line[160];
    bool drop[DL_TRAIN_MAX - 1] = { false };
    (void)snprintf(line, sizeof(line),
                   "train: skipping lint-red seq=%lld (left queued) and "
                   "retrying the remaining %zu members\n",
                   t->m[bad].seq, t->n - 1);
    dl_log(head, line);
    drop[bad] = true;
    return dl_train_restack_mask(d, head, t, drop);
}

/* Binary-search [lo, t->n) for the first lint-red member index `lo` using
 * already-stacked commits (zero rebases). Sets *isolated when lo + 1 == hi,
 * and *cull_restacked if dl_train_cull already dropped named rows. */
static enum dl_train_prep dl_train_bisect_bad(const struct dl_dirs *d,
                                              struct dl_row *head,
                                              struct dl_train *t,
                                              struct dl_train_probe_budget *b,
                                              size_t *lo_io, bool *isolated,
                                              bool *cull_restacked)
{
    size_t lo = *lo_io, hi = t->n;
    *isolated = false;
    *cull_restacked = false;
    while (lo + 1 < hi && dl_train_budget_left(b)) {
        char line[128];
        size_t mid = lo + (hi - lo) / 2;
        (void)snprintf(line, sizeof(line),
                       "train: trying again with the first %zu members\n", mid);
        dl_log(head, line);
        b->probes++;
        enum dl_train_prep prep =
            dl_train_checkout_lint(d, head, t, t->commit[mid - 1]);
        if (prep == DL_TRAIN_PREP_OK) {
            lo = mid;
            continue;
        }
        if (prep != DL_TRAIN_PREP_LINT_RED)
            return prep;
        enum dl_cull cull = dl_train_budget_left(b)
                                ? dl_train_try_cull(d, head, t, mid, b)
                                : DL_CULL_NONE;
        if (cull == DL_CULL_HEAD)
            return DL_TRAIN_PREP_SOLO;
        if (cull == DL_CULL_STOP)
            return DL_TRAIN_PREP_STOP;
        if (cull == DL_CULL_RESTACKED) {
            *cull_restacked = true;
            *lo_io = lo;
            return DL_TRAIN_PREP_LINT_RED;
        }
        hi = mid;
    }
    *lo_io = lo;
    *isolated = lo + 1 == hi;
    return DL_TRAIN_PREP_LINT_RED;
}

static bool dl_train_recover_red(const struct dl_dirs *d, struct dl_row *head,
                                 struct dl_train *t,
                                 struct dl_train_probe_budget *b,
                                 size_t *green, enum dl_train_prep *out)
{
    enum dl_cull cull = dl_train_try_cull(d, head, t, t->n, b);
    if (cull == DL_CULL_HEAD || cull == DL_CULL_STOP) {
        *out = cull == DL_CULL_HEAD ? DL_TRAIN_PREP_SOLO : DL_TRAIN_PREP_STOP;
        return false;
    }
    if (cull == DL_CULL_RESTACKED) {
        *green = 0;
        return true;
    }
    bool isolated = false, cull_restacked = false;
    enum dl_train_prep prep =
        dl_train_bisect_bad(d, head, t, b, green, &isolated, &cull_restacked);
    if (prep != DL_TRAIN_PREP_LINT_RED) {
        *out = prep;
        return false;
    }
    if (cull_restacked) {
        b->skips++;
        *green = 0;
        return true;
    }
    if (!dl_train_can_skip(t, b, *green, isolated)) {
        *out = dl_train_keep_prefix(d, head, t, *green);
        return false;
    }
    if (*green == 0 && !dl_train_verify_head_green(d, head, t, b, out))
        return false;
    if (!dl_train_skip_one(d, head, t, *green)) {
        (void)snprintf(head->dimension, sizeof(head->dimension), "train_checkout");
        (void)snprintf(head->detail, sizeof(head->detail),
                       "cannot check out the stacked candidate");
        *out = DL_TRAIN_PREP_STOP;
        return false;
    }
    b->skips++;
    if (t->n == *green) {
        *out = dl_train_keep_prefix(d, head, t, *green);
        return false;
    }
    return true;
}

/* Prepare the stack. A red lint-land that names members with confidence
 * drops exactly those (dl_train_cull) and lints the rest once more; any other
 * red binary-searches to isolate the failing member within a bounded probe
 * budget (DL_TRAIN_LINT_PROBE_MAX), skips it untouched/queued, and retries
 * the surviving rows together so one bad member (even the first) cannot
 * collapse clean rows behind it. Proof dependencies run once on the final
 * passing tip; a member left out was never written and stays queued, unbound
 * and unmarked. A split cohort names its exact rows, so it is prepared whole
 * or not at all. No retry starts once DL_TRAIN_LINT_RETRY_MS have gone. */
static enum dl_train_prep dl_train_prepare_stack(const struct dl_dirs *d,
                                                 struct dl_row *head,
                                                 struct dl_train *t)
{
    struct dl_train_probe_budget b = {
        .stop_at = platform_time_monotonic_ms() + DL_TRAIN_LINT_RETRY_MS,
    };
    size_t green = 0;
    while (t->n > 0) {
        if (!dl_train_budget_left(&b))
            return dl_train_keep_prefix(d, head, t, green);
        b.probes++;
        enum dl_train_prep prep = dl_train_checkout_lint(d, head, t, t->tip);
        if (prep == DL_TRAIN_PREP_OK)
            return dl_train_prepare_deps(d, head, t);
        if (prep != DL_TRAIN_PREP_LINT_RED || head->train_group[0])
            return prep;
        if (!dl_train_budget_left(&b))
            return dl_train_keep_prefix(d, head, t, green);
        if (!dl_train_recover_red(d, head, t, &b, &green, &prep))
            return prep;
    }
    return DL_TRAIN_PREP_LINT_RED;
}

struct dl_train_bind {
    const struct dl_row *head;
    const struct dl_train *t;
    bool rejected;
};

/* The ROOTs the member's stacking rebase recorded, or none. */
static void dl_train_bind_seal(struct dl_row *row, const struct dl_row *m)
{
    (void)snprintf(row->seal_old_root, sizeof(row->seal_old_root), "%s",
                   m->seal_old_root);
    (void)snprintf(row->seal_new_root, sizeof(row->seal_new_root), "%s",
                   m->seal_new_root);
}

/* All or nothing: every member must still be the row that was stacked;
 * its commits are already in the tip, so none can be dropped alone. */
static int dl_train_bind_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_train_bind *b = context;
    size_t bound = 0;
    bool head_seen = false;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq != b->head->seq) continue;
        if (strcmp(rows[i].state, "inflight") || strcmp(rows[i].tip, b->head->tip) ||
            rows[i].attempt != b->head->attempt) return -1;
        head_seen = true;
        break;
    }
    if (!head_seen) return -1;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == b->head->seq) {
            if (strcmp(rows[i].train_group, b->head->train_group)) { b->rejected = true; return -1; }
        }
        for (size_t j = 0; j < b->t->n; j++) {
            if (rows[i].seq != b->t->m[j].seq)
                continue;
            if (!dl_train_joinable(&rows[i], b->head) ||
                strcmp(rows[i].tip, b->t->m[j].tip) != 0)
                { b->rejected = true; return -1; }
            (void)snprintf(rows[i].local, sizeof(rows[i].local), "%s",
                           b->head->local);
            (void)snprintf(rows[i].base, sizeof(rows[i].base), "%s",
                           b->head->base);
            (void)snprintf(rows[i].tree, sizeof(rows[i].tree), "%s",
                           b->head->tree);
            (void)snprintf(rows[i].proof_intent, sizeof(rows[i].proof_intent),
                           "%s", b->head->proof_intent);
            (void)snprintf(rows[i].train_commit,
                           sizeof(rows[i].train_commit), "%s",
                           b->t->commit[j]);
            rows[i].train_width = (long long)b->t->n + 1;
            dl_train_bind_seal(&rows[i], &b->t->m[j]);
            bound++;
        }
    }
    if (bound != b->t->n) { b->rejected = true; return -1; }
    return 1;
}

static void dl_train_log_bound(const struct dl_row *row,
                               const struct dl_train *t)
{
    char line[128 + (DL_TRAIN_MAX - 1) * (1 + DL_TRAIN_SEQ_DIGITS)];
    int written = snprintf(line, sizeof(line), "train: seq=%lld heads %zu rows "
                           "at %.40s:", row->seq, t->n + 1, row->local);
    if (written < 0 || (size_t)written >= sizeof(line)) return;
    size_t used = (size_t)written;
    for (size_t j = 0; j < t->n; j++) {
        written = snprintf(line + used, sizeof(line) - used, " %lld", t->m[j].seq);
        if (written < 0 || (size_t)written >= sizeof(line) - used) return;
        used += (size_t)written;
    }
    dl_log(row, line);
    dl_log(row, "\n");
}

/* Stack, prepare and bind a train on the head's prepared tip. True when the
 * row now carries the stacked pair and every member is bound to it. */
static enum dl_train_prep dl_train_form(const struct dl_dirs *d, struct dl_row *row,
                                        struct dl_train *t, bool *touched)
{
    *touched = dl_train_stack(d, row, t);
    enum dl_train_prep prep = dl_train_prepare_stack(d, row, t);
    if (prep != DL_TRAIN_PREP_OK) return prep;
    struct dl_train_bind b = { row, t, false };
    (void)snprintf(row->local, sizeof(row->local), "%s", t->tip);
    if (!dl_proof_intent_bind(d, row)) {
        (void)snprintf(row->dimension, sizeof(row->dimension), "train_bind");
        (void)snprintf(row->detail, sizeof(row->detail), "cannot bind the prepared train to unchanged queue members");
        return DL_TRAIN_PREP_STOP;
    }
    if (!dl_rows_edit(d, dl_train_bind_edit, &b)) {
        if (b.rejected) return DL_TRAIN_PREP_SOLO;
        (void)snprintf(row->dimension, sizeof(row->dimension), "train_bind");
        (void)snprintf(row->detail, sizeof(row->detail), "cannot bind the prepared train to unchanged queue members");
        return DL_TRAIN_PREP_STOP;
    }
#if defined(ZCL_TESTING)
    /* Hard death between the members' bind rewrite and the head's own
     * persist: the one window where members hold a pair no durable head
     * holds. */
    if (getenv("ZCL_LAND_TEST_DIE_AFTER_TRAIN_BIND"))
        _exit(83);
#endif
    dl_train_log_bound(row, t);
    return DL_TRAIN_PREP_OK;
}

int dl_train_prepare_first(const struct dl_dirs *d, struct dl_row *row,
                           size_t *members)
{
    char solo[80];
    struct dl_row original = *row;
    bool touched = false;
    *members = 0;
    if (dl_train_width() < 2 || !dl_train_fresh(row))
        return 0;
    struct dl_train *t = zcl_calloc(1, sizeof(*t), "dev.land.train");
    if (!t)
        return 0;
    (void)snprintf(solo, sizeof(solo), "%s", row->local);
    enum dl_train_prep prep = dl_train_form(d, row, t, &touched);
    *members = prep == DL_TRAIN_PREP_OK ? t->n : 0;
    free(t);
    if (!strcmp(row->dimension, "preparation_persist") ||
        !strcmp(row->dimension, "preparation_cancelled") ||
        !strcmp(row->dimension, "preparation_observation"))
        return -1;
    if (prep == DL_TRAIN_PREP_STOP) return -1;
    if (prep == DL_TRAIN_PREP_OK) {
        (void)snprintf(row->train_commit, sizeof(row->train_commit), "%s", solo);
        return 1;
    }
    if (touched && !dl_train_checkout(d, solo)) {
        (void)snprintf(row->dimension, sizeof(row->dimension), "train_checkout");
        (void)snprintf(row->detail, sizeof(row->detail), "cannot restore the head checkout for solo preparation");
        return -1;
    }
    *row = original;
    return 0;
}

/* ── the publication gate ──────────────────────────────────────────────── */

/* A bound member still exactly as the train bound it. */
static bool dl_train_member_intact(const struct dl_row *m,
                                   const struct dl_row *head)
{
    return strcmp(m->state, "queued") == 0 && dl_train_fresh(m) &&
           strcmp(m->train_group, head->train_group) == 0 &&
           strcmp(m->local, head->local) == 0 &&
           strcmp(m->base, head->base) == 0 &&
           strcmp(m->tree, head->tree) == 0 && !m->pushed[0] &&
           !m->push_diagnostic_pending && dl_sha_ok(m->train_commit);
}

struct dl_train_view {
    const struct dl_row *head;
    struct dl_train *t;
    bool broken;
};

static int dl_train_view_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_train_view *v = context;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == v->head->seq ||
            strcmp(rows[i].proof_intent, v->head->proof_intent) != 0)
            continue;
        if (!dl_train_member_intact(&rows[i], v->head) ||
            v->t->n >= DL_TRAIN_MAX - 1)
            v->broken = true;
        else
            v->t->m[v->t->n++] = rows[i];
    }
    return 0;
}

/* A terminal row of another candidate carrying the head's pair: a member
 * left the train. The same tip settled earlier under another seq (a
 * resubmission whose rebase was a no-op) is the head's own history. */
static bool dl_train_outcome_visit(const struct dl_row *row, void *context)
{
    struct dl_train_view *v = context;
    if (row->seq != v->head->seq && strcmp(row->tip, v->head->tip) != 0 &&
        strcmp(row->proof_intent, v->head->proof_intent) == 0)
        v->broken = true;
    return true;
}

static bool dl_train_view_read(const struct dl_dirs *d,
                               struct dl_train_view *v)
{
    char path[4096 + 32];
    return dl_rows_edit(d, dl_train_view_edit, v) &&
           snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) <
               (int)sizeof(path) &&
           dl_history_read(path, dl_train_outcome_visit, v, NULL, 0);
}

static void dl_train_copy_seal(struct dl_row *to, const struct dl_row *from)
{
    (void)snprintf(to->publication_target, sizeof(to->publication_target),
                   "%s", from->publication_target);
    (void)snprintf(to->publication_proof, sizeof(to->publication_proof),
                   "%s", from->publication_proof);
    (void)snprintf(to->publication_bundle, sizeof(to->publication_bundle),
                   "%s", from->publication_bundle);
    (void)snprintf(to->publication_signer, sizeof(to->publication_signer),
                   "%s", from->publication_signer);
    (void)snprintf(to->publication_signature,
                   sizeof(to->publication_signature), "%s",
                   from->publication_signature);
}

/* Persist every member's seal in one rewrite; a member that changed since
 * it was read refuses the whole rewrite. */
static int dl_train_seal_edit(struct dl_row *rows, size_t n, void *context)
{
    const struct dl_train_view *v = context;
    size_t sealed = 0;
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < v->t->n; j++) {
            const struct dl_row *m = &v->t->m[j];
            if (rows[i].seq != m->seq)
                continue;
            if (!dl_train_member_intact(&rows[i], v->head) ||
                strcmp(rows[i].proof_intent, m->proof_intent) != 0 ||
                (rows[i].publication_signature[0] &&
                 strcmp(rows[i].publication_signature,
                        m->publication_signature) != 0))
                return -1;
            dl_train_copy_seal(&rows[i], m);
            sealed++;
        }
    }
    return sealed == v->t->n ? 1 : -1;
}

static bool dl_train_seal(const struct dl_dirs *d, struct dl_train_view *v)
{
    for (size_t j = 0; j < v->t->n; j++)
        if (!dl_train_seal_member(d, v->head, &v->t->m[j]))
            return false;
    return dl_rows_edit(d, dl_train_seal_edit, v);
}

/* A train whose composition changed is never published. Before any send
 * the head is requeued to prove alone; a pair that may already have been
 * sent stays put, fail closed, for the operator. */
static void dl_train_broken(const struct dl_dirs *d, struct dl_row *row,
                            struct zcl_command_reply *reply)
{
    if (strcmp(row->phase, "push") != 0 && !row->push_diagnostic_pending) {
        dl_train_requeue(d, row, NULL, "composition changed before publication",
                         reply);
        return;
    }
    dl_fail(reply, "TRAIN_COMPOSITION_BROKEN", "publication",
            "a row bound to this train changed; the pair is never published",
            row->proof_intent);
}

bool dl_train_gate(const struct dl_dirs *d, struct dl_row *row,
                   struct zcl_command_reply *reply)
{
    /* Strict no-op for a row that heads no formed train: nothing is read,
     * nothing can be refused or requeued here. */
    if (!dl_train_formed(row))
        return true;
    struct dl_train *t = zcl_calloc(1, sizeof(*t), "dev.land.train.gate");
    struct dl_train_view v = { row, t, false };
    bool read = t && dl_train_view_read(d, &v);
    bool ok = read && !v.broken &&
              (!t->n || !row->publication_signature[0] || dl_train_seal(d, &v));
    if (!read)
        dl_fail(reply, "QUEUE_READ_FAILED", "publication",
                "cannot read the rows bound to this pair; publication refused",
                "queue.jsonl or outcomes.jsonl");
    else if (v.broken)
        dl_train_broken(d, row, reply);
    else if (!ok)
        dl_fail(reply, "PUBLICATION_INTENT_INVALID", "push_intent",
                "cannot seal every train member under its own landing intent",
                row->proof_intent);
    free(t);
    return ok;
}

/* ── status ────────────────────────────────────────────────────────────── */

void dl_train_status(struct json_value *inflight, const struct dl_row *rows,
                     size_t n)
{
    const struct dl_row *head = NULL;
    enum { TRAIN_STATUS_MEMBERS_MAX = 64 };
    struct json_value members = {0}, item = {0};
    size_t count = 0;
    bool ok = true;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].state, "inflight") == 0) {
            head = &rows[i];
            break;
        }
    }
    if (!head || !head->proof_intent[0])
        return;
    json_set_array(&members);
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq == head->seq || strcmp(rows[i].state, "queued") != 0 ||
            strcmp(rows[i].proof_intent, head->proof_intent) != 0)
            continue;
        if (count++ >= TRAIN_STATUS_MEMBERS_MAX || !ok)
            continue;
        json_set_int(&item, rows[i].seq);
        ok = json_push_back(&members, &item);
    }
    if (count)
        ok = json_push_kv_int(inflight, "train_member_count", (int64_t)count) &&
             ok && json_push_kv(inflight, "train_members", &members);
    if (!ok)
        fprintf(stderr, "dev.land.status: cannot encode train members for row %lld\n",
                head->seq);
    json_free(&members);
}
