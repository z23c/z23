/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_telemetry_watch — `ops.telemetry.watch`, the resumable change feed.
 *
 * THE ONE THING THIS GROUP EXISTS TO PROVE. Three outcomes must be different
 * shapes to a reader who has only the reply:
 *
 *   a quiet period    count 0, gap false, dropped_count 0
 *   a missed window   count >= 1 (NEVER empty), gap true, dropped_count > 0
 *   a restarted feed  epoch_changed true
 *
 * An agent that cannot tell the first two apart will confidently report
 * "nothing changed" about a node that changed everything, so the overrun case
 * below is asserted hardest and is additionally asserted AGAINST the quiet
 * case field by field — proving they differ, not merely that each looks
 * plausible on its own.
 *
 * It also proves the bound. An over-budget reply is written by the kernel as
 * an EMPTY document, so the batch size is computed from a static worst-case
 * record size before anything is encoded. That premise is only worth having if
 * someone has measured it, so the last case drives the REAL handler with a
 * ring full of maximum-width records and measures the document it produced.
 *
 * ISOLATION. The sampler calls sync_dump_state_fill(), which resolves
 * progress_store_db() and therefore whatever datadir this process has. A test
 * without SetDataDir would read the operator's RUNNING node and pass for the
 * wrong reason — that has happened in this repository. The datadir is pinned
 * to a hermetic per-pid temp directory for the whole group.
 */

#include "test/test_core.h"

#include "command/native_command.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "services/telemetry_watch_service.h"
#include "util/telemetry_render.h"
#include "util/telemetry_snapshots.h"
#include "util/telemetry_watch.h"
#include "util/util.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <time.h>

/* One label-free assertion per line, same reason as test_telemetry_sync:
 * these checks are numerous and independent, and are more useful reported one
 * by one than collapsed behind a single TEST() label. */
#define TW_CHECK(name, cond) \
    do { \
        printf("%s... ", (name)); \
        if (cond) { printf("OK\n"); } \
        else { printf("FAIL (%s)\n", #cond); failures++; } \
    } while (0)

/* Publish `n` synthetic records. Used where a REAL change cannot be forced:
 * advancing a reducer cursor needs the whole ladder standing up, and the stage
 * headers expose readers with no setter. What is under test here is the ring's
 * sequencing and gap arithmetic, which is indifferent to where a record came
 * from — the sampler's own end of it is covered by the first two cases. */
static void tw_publish_synthetic(size_t n, const char *field)
{
    for (size_t i = 0; i < n; i++) {
        struct telemetry_watch_record rec;
        memset(&rec, 0, sizeof rec);
        rec.captured_at = 1700000000 + (int64_t)i;
        snprintf(rec.canonical_path, sizeof rec.canonical_path,
                 "ops.telemetry.sync.summary");
        snprintf(rec.changed_fields[0], sizeof rec.changed_fields[0], "%s",
                 field);
        rec.changed_count = 1;
        rec.changed_total = 1;
        rec.health = TELEMETRY_HEALTH_OK;
        (void)telemetry_watch_publish(&rec);
    }
}

/* A record at every declared maximum: the widest thing the encoder can ever be
 * handed, so the static per-record byte estimate is exercised at its bound
 * rather than on a typical record that would fit whatever the estimate said. */
static void tw_publish_widest(size_t n)
{
    for (size_t i = 0; i < n; i++) {
        struct telemetry_watch_record rec;
        memset(&rec, 0, sizeof rec);
        rec.captured_at = 9999999999LL;
        memset(rec.canonical_path, 'p', TELEMETRY_WATCH_PATH_MAX - 1);
        for (uint32_t f = 0; f < TELEMETRY_WATCH_FIELDS_MAX; f++)
            memset(rec.changed_fields[f], 'f', TELEMETRY_WATCH_FIELD_MAX - 1);
        rec.changed_count = TELEMETRY_WATCH_FIELDS_MAX;
        rec.changed_total = 4294967295u;
        rec.changed_truncated = true;
        rec.health = TELEMETRY_HEALTH_UNHEALTHY;
        (void)telemetry_watch_publish(&rec);
    }
}

/* ── 1: --since=0 answers with the current batch and a sequence ───────── */

static int check_since_zero_returns_a_batch(void)
{
    int failures = 0;
    telemetry_watch_restart();
    telemetry_watch_service_reset_baseline();

    size_t published = telemetry_watch_service_sample_once();
    TW_CHECK("[watch] the first sample of a fresh feed publishes a baseline "
             "record — from a cursor of 0 every field IS new",
             published == 1);
    TW_CHECK("[watch] publishing assigned sequence 1",
             telemetry_watch_last_sequence() == 1);

    struct telemetry_watch_batch b;
    TW_CHECK("[watch] read(since=0) succeeds",
             telemetry_watch_read(0, 0, TELEMETRY_WATCH_BATCH_MAX, &b));
    TW_CHECK("[watch] --since=0 returns the batch", b.count == 1);
    TW_CHECK("[watch] the record carries the sequence to resume from",
             b.count == 1 && b.records[0].sequence == 1 && b.next_since == 1);
    TW_CHECK("[watch] the record names the leaf a reader should open",
             b.count == 1 &&
             strcmp(b.records[0].canonical_path,
                    "ops.telemetry.sync.summary") == 0);
    TW_CHECK("[watch] the baseline record names changed fields and counts "
             "every one it found",
             b.count == 1 && b.records[0].changed_count > 0 &&
             b.records[0].changed_total >= b.records[0].changed_count);
    TW_CHECK("[watch] a batch delivered in full is not a gap",
             !b.gap && b.dropped_count == 0 && !b.more);
    TW_CHECK("[watch] the batch carries the feed's epoch",
             b.epoch != 0 && b.epoch == telemetry_watch_epoch());
    return failures;
}

/* ── 2: resuming returns ONLY what came after ─────────────────────────── */

static int check_resume_returns_only_subsequent(void)
{
    int failures = 0;
    telemetry_watch_restart();
    telemetry_watch_service_reset_baseline();
    (void)telemetry_watch_service_sample_once(); /* sequence 1 */

    /* An immediate second sample of an unchanged node must publish NOTHING.
     * This is "emits only changes": the snapshot-meta clock moved and is
     * deliberately not diffed, so a tick that observed no node change is
     * silent rather than a false event. */
    size_t again = telemetry_watch_service_sample_once();
    TW_CHECK("[watch] a second sample of an unchanged node publishes nothing",
             again == 0);

    struct telemetry_watch_batch b;
    (void)telemetry_watch_read(1, telemetry_watch_epoch(),
                               TELEMETRY_WATCH_BATCH_MAX, &b);
    TW_CHECK("[watch] resuming at the last seen sequence returns nothing new",
             b.count == 0 && b.next_since == 1);

    tw_publish_synthetic(2, "body_fetch_cursor");
    (void)telemetry_watch_read(1, telemetry_watch_epoch(),
                               TELEMETRY_WATCH_BATCH_MAX, &b);
    TW_CHECK("[watch] a resume returns ONLY the records after the cursor",
             b.count == 2);
    TW_CHECK("[watch] the already-seen record is not replayed",
             b.count == 2 && b.records[0].sequence == 2 &&
             b.records[1].sequence == 3);
    TW_CHECK("[watch] the resume cursor advances to the last record delivered",
             b.next_since == 3 && !b.more);
    TW_CHECK("[watch] a complete resume is not a gap",
             !b.gap && b.dropped_count == 0);

    /* A bounded batch says so rather than looking like the end of the feed. */
    (void)telemetry_watch_read(1, telemetry_watch_epoch(), 1, &b);
    TW_CHECK("[watch] a capped batch reports more records are waiting",
             b.count == 1 && b.more && b.next_since == 2);
    return failures;
}

/* ── 3: THE ONE THAT MATTERS — an overrun ring reports the gap ─────────
 * Asserted hardest, and asserted against the quiet case, because a missed
 * window that looks like a quiet period silently corrupts an agent's model of
 * the node. */

static bool tw_interval_is(const struct telemetry_watch_batch *b,
                          uint64_t from, uint64_t until)
{
    return b->lost_from == from && b->lost_until == until &&
           b->lost_until - b->lost_from == b->dropped_count;
}

static int check_overrun_ring_reports_the_gap(void)
{
    int failures = 0;
    const size_t overrun = 10;
    telemetry_watch_restart();
    tw_publish_synthetic(TELEMETRY_WATCH_RING_CAP + overrun, "hstar");

    struct telemetry_watch_batch gapped;
    (void)telemetry_watch_read(0, telemetry_watch_epoch(),
                               TELEMETRY_WATCH_BATCH_MAX, &gapped);

    TW_CHECK("[watch] a resume that fell behind the ring returns a NON-EMPTY "
             "batch — an empty one would read as 'nothing changed'",
             gapped.count > 0);
    TW_CHECK("[watch] the gap is flagged", gapped.gap);
    TW_CHECK("[watch] dropped_count states exactly how many records were lost",
             gapped.dropped_count == overrun);
    TW_CHECK("[watch] the lost interval is [1, oldest still held)",
             tw_interval_is(&gapped, 1, gapped.oldest_sequence));
    TW_CHECK("[watch] the batch resumes at the OLDEST record still held, not "
             "at the caller's dead cursor",
             gapped.count > 0 &&
             gapped.records[0].sequence == overrun + 1 &&
             gapped.oldest_sequence == overrun + 1);
    TW_CHECK("[watch] the loss is stamped on the first record too, so a reader "
             "consuming records one at a time still sees it",
             gapped.count > 0 && gapped.records[0].dropped_count == overrun);
    TW_CHECK("[watch] only the first record carries the loss",
             gapped.count < 2 || gapped.records[1].dropped_count == 0);
    TW_CHECK("[watch] the gapped batch names its reason",
             gapped.reason &&
             strcmp(gapped.reason, "resume_fell_behind_the_ring") == 0);

    /* ── and now the quiet period, on the SAME feed ── */
    struct telemetry_watch_batch quiet;
    (void)telemetry_watch_read(telemetry_watch_last_sequence(),
                               telemetry_watch_epoch(),
                               TELEMETRY_WATCH_BATCH_MAX, &quiet);
    TW_CHECK("[watch] a quiet period returns an empty batch", quiet.count == 0);
    TW_CHECK("[watch] a quiet period is not a gap and drops nothing",
             !quiet.gap && quiet.dropped_count == 0);
    TW_CHECK("[watch] a quiet period names an empty lost interval",
             tw_interval_is(&quiet, 0, 0));
    TW_CHECK("[watch] a quiet period names its own, different reason",
             quiet.reason &&
             strcmp(quiet.reason,
                    "no_change_recorded_after_this_sequence") == 0);

    /* The point of the whole group, stated as one assertion: the two cases
     * differ on every signal a reader could key off. */
    TW_CHECK("[watch] a missed window and a quiet period are DISTINGUISHABLE "
             "on gap, on dropped_count, on record count and on reason",
             gapped.gap != quiet.gap &&
             gapped.dropped_count != quiet.dropped_count &&
             (gapped.count > 0) != (quiet.count > 0) &&
             strcmp(gapped.reason, quiet.reason) != 0);

    /* A cursor past the newest record is a third thing again, and must not be
     * silently rounded into either of the two above. */
    struct telemetry_watch_batch ahead;
    (void)telemetry_watch_read(telemetry_watch_last_sequence() + 500,
                               telemetry_watch_epoch(),
                               TELEMETRY_WATCH_BATCH_MAX, &ahead);
    TW_CHECK("[watch] a cursor ahead of the feed is flagged, not treated as "
             "quiet",
             ahead.since_ahead && ahead.count == 0 && !ahead.gap);
    return failures;
}

/* ── 4: the epoch changes across a restart ────────────────────────────── */

static int check_epoch_changes_across_restart(void)
{
    int failures = 0;
    telemetry_watch_restart();
    tw_publish_synthetic(3, "tip_finalize_cursor");
    uint64_t before = telemetry_watch_epoch();
    uint64_t seq_before = telemetry_watch_last_sequence();

    telemetry_watch_restart(); /* what a process restart does to the feed */
    uint64_t after = telemetry_watch_epoch();

    TW_CHECK("[watch] the epoch changes across a restart — without it a feed "
             "whose sequence went back to 0 is indistinguishable from a stall",
             before != 0 && after != 0 && before != after);
    TW_CHECK("[watch] the sequence restarts, which is exactly why the epoch "
             "has to move",
             seq_before == 3 && telemetry_watch_last_sequence() == 0);

    /* Resuming with the dead epoch's cursor must be REFUSED as a resume and
     * reported, not quietly served out of the new feed. */
    tw_publish_synthetic(2, "hstar");
    struct telemetry_watch_batch b;
    (void)telemetry_watch_read(seq_before, before,
                               TELEMETRY_WATCH_BATCH_MAX, &b);
    TW_CHECK("[watch] a cursor from a previous epoch is flagged",
             b.epoch_changed && b.epoch == after);
    TW_CHECK("[watch] and is restarted from the oldest held record rather "
             "than applied to sequences it was never about",
             b.count == 2 && b.records[0].sequence == 1);
    TW_CHECK("[watch] a caller that sends no epoch is told it was not checked "
             "(the read cannot invent the answer)",
             telemetry_watch_read(0, 0, TELEMETRY_WATCH_BATCH_MAX, &b) &&
             !b.epoch_changed);
    return failures;
}

/* ── 5: the diff emits CHANGES, not samples ───────────────────────────── */

static int check_diff_ignores_the_sample_clock(void)
{
    int failures = 0;
    struct sync_snapshot a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);

    TELEMETRY_SET_I64(&a, collected_unix, 1700000000,
                      TELEMETRY_SRC_IN_PROCESS);
    TELEMETRY_SET_I64(&b, collected_unix, 1700000001,
                      TELEMETRY_SRC_IN_PROCESS);
    TELEMETRY_SET_I64(&a, hstar, 500, TELEMETRY_SRC_CACHED_PUBLICATION);
    TELEMETRY_SET_I64(&b, hstar, 500, TELEMETRY_SRC_CACHED_PUBLICATION);

    struct telemetry_watch_record rec;
    memset(&rec, 0, sizeof rec);
    TW_CHECK("[watch] two samples that differ only in the snapshot-meta clock "
             "are NOT a change — otherwise every tick is a false event",
             telemetry_watch_diff(&g_sync_schema, &a, &b, &rec) == 0);

    TELEMETRY_SET_I64(&b, hstar, 501, TELEMETRY_SRC_CACHED_PUBLICATION);
    TW_CHECK("[watch] a moved value IS a change, named by the field table's "
             "own key",
             telemetry_watch_diff(&g_sync_schema, &a, &b, &rec) == 1 &&
             rec.changed_count == 1 &&
             strcmp(rec.changed_fields[0], "hstar") == 0);

    /* Presence, not just value: "this stopped being readable" is a change an
     * operator must see, and comparing the stale bytes behind it would hide
     * it completely. */
    memcpy(&b, &a, sizeof b);
    TELEMETRY_UNAVAILABLE_LEAF(&b, hstar, "progress_store_busy");
    TW_CHECK("[watch] a leaf that became UNREADABLE is a change",
             telemetry_watch_diff(&g_sync_schema, &a, &b, &rec) == 1 &&
             strcmp(rec.changed_fields[0], "hstar") == 0);

    /* Two unreadable samples in a row are not an event. */
    struct sync_snapshot c;
    memcpy(&c, &b, sizeof c);
    TW_CHECK("[watch] two consecutive unreadable samples are not a change",
             telemetry_watch_diff(&g_sync_schema, &b, &c, &rec) == 0);
    return failures;
}

static int check_diff_missing_table(struct telemetry_domain_schema *schema,
                                    const void *a, const void *b,
                                    struct telemetry_watch_record *rec)
{
    int failures = 0;
    struct telemetry_leaf *leaf = (struct telemetry_leaf *)schema->leaves;
    leaf->value_off = 0;
    leaf->meta_off = 1;
    TW_CHECK("[watch] a misaligned metadata offset is skipped",
             telemetry_watch_diff(schema, a, b, rec) == 0 && rec->changed_truncated);
    schema->leaves = NULL;
    TW_CHECK("[watch] a missing leaf table is reported",
             telemetry_watch_diff(schema, a, b, rec) == 0 && rec->changed_truncated);
    schema->leaves = leaf;
    schema->leaf_count = SIZE_MAX;
    TW_CHECK("[watch] an overflowing descriptor count is refused before walking",
             telemetry_watch_diff(schema, a, b, rec) == 0 && rec->changed_truncated);
    return failures;
}

static int check_diff_invalid_descriptors(void)
{
    int failures = 0;
    struct tw_snapshot { int64_t value; struct telemetry_leaf_meta meta; };
    struct tw_snapshot a = {.meta.presence = TELEMETRY_PRESENT};
    struct tw_snapshot b = {.value = 1, .meta.presence = TELEMETRY_PRESENT};
    char key[TELEMETRY_WATCH_FIELD_MAX + 1];
    memset(key, 'k', sizeof key - 1);
    key[sizeof key - 1] = '\0';
    struct telemetry_leaf leaf = {
        .group = "values", .key = key, .ctype = TLC_I64,
        .value_off = offsetof(struct tw_snapshot, value),
        .meta_off = offsetof(struct tw_snapshot, meta),
    };
    struct telemetry_domain_schema schema = {
        .snapshot_size = sizeof a, .leaves = &leaf, .leaf_count = 1,
    };
    struct telemetry_watch_record rec = {0};
    TW_CHECK("[watch] a shortened key reports truncation",
             telemetry_watch_diff(&schema, &a, &b, &rec) == 1 &&
             rec.changed_count == 1 && rec.changed_truncated &&
             strlen(rec.changed_fields[0]) == TELEMETRY_WATCH_FIELD_MAX - 1);
    leaf.key = NULL;
    TW_CHECK("[watch] a missing key is skipped and reported",
             telemetry_watch_diff(&schema, &a, &b, &rec) == 0 && rec.changed_truncated);
    leaf.key = "value";
    leaf.group = "";
    TW_CHECK("[watch] an empty group is skipped and reported",
             telemetry_watch_diff(&schema, &a, &b, &rec) == 0 && rec.changed_truncated);
    leaf.group = "values";
    leaf.value_off = SIZE_MAX;
    TW_CHECK("[watch] an overflowing value offset is skipped",
             telemetry_watch_diff(&schema, &a, &b, &rec) == 0 && rec.changed_truncated);
    failures += check_diff_missing_table(&schema, &a, &b, &rec);
    return failures;
}

static int check_maximum_cursor(void)
{
    int failures = 0;
    telemetry_watch_restart();
    struct telemetry_watch_batch batch;
    TW_CHECK("[watch] maximum cursor is safely reported ahead",
             telemetry_watch_read(UINT64_MAX, 0, 1, &batch) &&
             batch.since_ahead && batch.count == 0 && !batch.gap);
    return failures;
}

/* ── 6: the batch is bounded BEFORE it is built ───────────────────────── */

/* Drive the real leaf and measure what it produced. An over-budget reply is
 * written by the kernel as an EMPTY document, so a batch that does not fit
 * costs the caller the entire answer — the pre-bound is the only thing
 * standing between a wide feed and that outcome, and a bound nobody has
 * measured is a guess. */
static int check_reply_fits_its_budget(void)
{
    int failures = 0;
    telemetry_watch_restart();
    tw_publish_widest(TELEMETRY_WATCH_RING_CAP + 5);

    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_int(&input, "since", 0);

    struct zcl_command_request request = {
        .input = &input, .view = "normal",
        .invoked_name = "ops.telemetry.watch",
    };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.telemetry.change.v1");
    zcl_native_handle_telemetry_watch(&request, &reply);

    size_t bytes = json_write(&reply.data, NULL, 0);
    printf("  widest-record reply: %zu bytes of a %u byte list budget\n",
           bytes, (unsigned)ZCL_COMMAND_LIST_BUDGET);
    TW_CHECK("[watch] a reply built from maximum-width records still fits the "
             "list budget with envelope headroom",
             bytes > 0 && bytes + 1024u <= (size_t)ZCL_COMMAND_LIST_BUDGET);

    const struct json_value *records = json_get(&reply.data, "records");
    TW_CHECK("[watch] the handler returned a non-empty batch", records &&
             records->num_children > 0);
    TW_CHECK("[watch] and reported the gap the widest-record overrun created",
             json_get_bool(json_get(&reply.data, "gap")) &&
             json_get_int(json_get(&reply.data, "dropped_count")) > 0);
    TW_CHECK("[watch] the reply names the lost interval, and its length is "
             "the dropped count",
             json_get_int(json_get(&reply.data, "lost_from")) >= 1 &&
             json_get_int(json_get(&reply.data, "lost_until")) >
                 json_get_int(json_get(&reply.data, "lost_from")) &&
             json_get_int(json_get(&reply.data, "lost_until")) -
                     json_get_int(json_get(&reply.data, "lost_from")) ==
                 json_get_int(json_get(&reply.data, "dropped_count")));
    TW_CHECK("[watch] the reply states the pre-computed record cap it used",
             json_get_int(json_get(&reply.data, "batch_max_records")) >= 1);
    TW_CHECK("[watch] the reply carries a ready-to-run resume that is DATA, "
             "not a next[] step back into itself",
             json_get_str(json_get(&reply.data, "resume_invocation")) != NULL);
    for (size_t i = 0; i < reply.next_count; i++) {
        TW_CHECK("[watch] no next[] step points back at watch itself",
                 strcmp(reply.next[i].command, "ops.telemetry.watch") != 0);
    }
    TW_CHECK("[watch] the reply states which domains the feed does NOT cover",
             json_get(json_get(&reply.data, "coverage"), "unsampled") != NULL);

    zcl_command_reply_free(&reply);
    json_free(&input);
    return failures;
}

/* ── 7: the declared coverage is complete and self-consistent ─────────── */

static int check_coverage_is_declared(void)
{
    int failures = 0;
    size_t n = telemetry_watch_service_source_count();
    TW_CHECK("[watch] every registered telemetry domain has a source row — a "
             "domain missing from the table is an invisible coverage hole",
             n == telemetry_domain_count());

    size_t sampled = 0, unsampled = 0;
    bool metaverse_declared_node_free = false;
    for (size_t i = 0; i < n; i++) {
        const char *domain = NULL, *path = NULL, *why = NULL;
        if (!telemetry_watch_service_source_at(i, &domain, &path, &why))
            continue;
        TW_CHECK("[watch] a source row names a registered domain",
                 telemetry_domain_find(domain) != NULL);
        TW_CHECK("[watch] a source row always names a leaf to read",
                 path && path[0]);
        if (why) {
            unsampled++;
            TW_CHECK("[watch] an unsampled domain states why", why[0] != '\0');
            if (strcmp(domain, "metaverse") == 0)
                metaverse_declared_node_free =
                    strstr(why, "node_free") != NULL ||
                    strstr(why, "directory_scoped") != NULL;
        } else {
            sampled++;
        }
    }
    TW_CHECK("[watch] exactly the domains with a real provider are sampled — "
             "today that is `sync` alone",
             sampled == 1);
    TW_CHECK("[watch] every other domain is declared unsampled, not omitted",
             unsampled == n - 1);
    TW_CHECK("[watch] metaverse is declared node-free rather than pending a "
             "provider — its data is directory-scoped, so a change feed for it "
             "would be inventing state",
             metaverse_declared_node_free);
    return failures;
}

static pthread_mutex_t tw_sample_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t tw_sample_cv = PTHREAD_COND_INITIALIZER;
static unsigned tw_provider_calls;
static bool tw_provider_entered, tw_provider_release;
static _Atomic bool tw_reset_done;
struct tw_sample_call { bool tick, done, follow_reset; size_t published, fresh; };

static bool tw_blocked_provider(void *snapshot)
{
    pthread_mutex_lock(&tw_sample_mu);
    if (++tw_provider_calls == 1) {
        tw_provider_entered = true;
        pthread_cond_broadcast(&tw_sample_cv);
        while (!tw_provider_release) pthread_cond_wait(&tw_sample_cv, &tw_sample_mu);
    }
    pthread_mutex_unlock(&tw_sample_mu);
    struct sync_snapshot *s = snapshot;
    TELEMETRY_SET_I64(s, hstar, 501, TELEMETRY_SRC_CACHED_PUBLICATION);
    TELEMETRY_SET_I64(s, body_fetch_cursor, 500, TELEMETRY_SRC_CACHED_PUBLICATION);
    return true;
}

static void *tw_sample_call(void *arg)
{
    struct tw_sample_call *call = arg;
    if (call->tick) telemetry_watch_service_test_tick();
    else call->published = telemetry_watch_service_sample_once();
    if (call->follow_reset) {
        while (!atomic_load_explicit(&tw_reset_done, memory_order_relaxed)) sched_yield();
        call->fresh = telemetry_watch_service_sample_once();
    }
    pthread_mutex_lock(&tw_sample_mu);
    call->done = true;
    pthread_cond_broadcast(&tw_sample_cv);
    pthread_mutex_unlock(&tw_sample_mu);
    return NULL;
}

static bool tw_complete_diff(const struct telemetry_watch_batch *b)
{
    return b->count == 1 && b->records[0].changed_count == 2 &&
           b->records[0].changed_total == 2 &&
           strcmp(b->records[0].changed_fields[0], "hstar") == 0 &&
           strcmp(b->records[0].changed_fields[1], "body_fetch_cursor") == 0;
}

static int check_sampling_ownership(unsigned mode)
{
    int failures = 0;
    telemetry_watch_restart();
    telemetry_watch_service_reset_baseline();
    tw_provider_calls = 0;
    tw_provider_entered = tw_provider_release = false;
    telemetry_watch_service_test_provider(tw_blocked_provider);
    struct tw_sample_call first = {.tick = mode == 2}, second = {.tick = mode == 1};
    pthread_t a, b;
    int started = pthread_create(&a, NULL, tw_sample_call, &first);
    TW_CHECK("[watch] owner thread starts", started == 0);
    if (started != 0) { telemetry_watch_service_test_provider(NULL); return failures; }
    pthread_mutex_lock(&tw_sample_mu);
    while (!tw_provider_entered) pthread_cond_wait(&tw_sample_cv, &tw_sample_mu);
    pthread_mutex_unlock(&tw_sample_mu);
    if (mode == 3) telemetry_watch_service_reset_baseline();
    started = pthread_create(&b, NULL, tw_sample_call, &second);
    TW_CHECK("[watch] competing thread starts", started == 0);
    struct timespec deadline = {0};
    TW_CHECK("[watch] watchdog clock is available", timespec_get(&deadline, TIME_UTC) == TIME_UTC);
    deadline.tv_sec += 5; /* watchdog only; completion BEFORE release is the oracle */
    pthread_mutex_lock(&tw_sample_mu);
    while (started == 0 && !second.done) {
        if (pthread_cond_timedwait(&tw_sample_cv, &tw_sample_mu, &deadline) != 0) break;
    }
    bool prompt = second.done;
    unsigned calls = tw_provider_calls;
    uint64_t sequence = telemetry_watch_last_sequence();
    tw_provider_release = true;
    pthread_cond_broadcast(&tw_sample_cv);
    pthread_mutex_unlock(&tw_sample_mu);
    TW_CHECK("[watch] owner thread joins", pthread_join(a, NULL) == 0);
    if (started == 0) TW_CHECK("[watch] competing thread joins", pthread_join(b, NULL) == 0);
    TW_CHECK("[watch] busy sampler returns before provider release", prompt);
    TW_CHECK("[watch] busy sampler never invokes provider or publishes", calls == 1 && sequence == 0);
    TW_CHECK("[watch] owner publishes its diff", first.tick || first.published == 1);
    struct telemetry_watch_batch batch = {0};
    (void)telemetry_watch_read(0, 0, TELEMETRY_WATCH_BATCH_MAX, &batch);
    TW_CHECK("[watch] one complete diff is published", tw_complete_diff(&batch));
    if (mode == 3) TW_CHECK("[watch] busy reset defers a fresh baseline",
                            telemetry_watch_service_sample_once() == 1);
    TW_CHECK("[watch] unchanged sample is silent", telemetry_watch_service_sample_once() == 0);
    uint64_t cursor = telemetry_watch_last_sequence();
    telemetry_watch_service_reset_baseline();
    TW_CHECK("[watch] reset publishes a fresh baseline", telemetry_watch_service_sample_once() == 1);
    (void)telemetry_watch_read(cursor, 0, TELEMETRY_WATCH_BATCH_MAX, &batch);
    TW_CHECK("[watch] reset publishes both baseline fields", tw_complete_diff(&batch));
    telemetry_watch_service_test_provider(NULL);
    return failures;
}

static void *tw_reset_call(void *unused)
{
    (void)unused;
    telemetry_watch_service_reset_baseline();
    atomic_store_explicit(&tw_reset_done, true, memory_order_relaxed);
    return NULL;
}

static int check_cross_thread_reset(void)
{
    int failures = 0;
    telemetry_watch_restart();
    telemetry_watch_service_reset_baseline();
    tw_provider_calls = 0;
    tw_provider_entered = tw_provider_release = false;
    atomic_store_explicit(&tw_reset_done, false, memory_order_relaxed);
    telemetry_watch_service_test_provider(tw_blocked_provider);
    struct tw_sample_call call = {.follow_reset = true};
    pthread_t sampler, resetter;
    int started = pthread_create(&sampler, NULL, tw_sample_call, &call);
    TW_CHECK("[watch] cross-thread sampler starts", started == 0);
    if (started != 0) { telemetry_watch_service_test_provider(NULL); return failures; }
    pthread_mutex_lock(&tw_sample_mu);
    while (!tw_provider_entered) pthread_cond_wait(&tw_sample_cv, &tw_sample_mu);
    pthread_mutex_unlock(&tw_sample_mu);
    started = pthread_create(&resetter, NULL, tw_reset_call, NULL);
    TW_CHECK("[watch] separate reset thread starts", started == 0);
    if (started != 0) atomic_store_explicit(&tw_reset_done, true, memory_order_relaxed);
    while (!atomic_load_explicit(&tw_reset_done, memory_order_relaxed)) sched_yield();
    pthread_mutex_lock(&tw_sample_mu);
    tw_provider_release = true;
    pthread_cond_broadcast(&tw_sample_cv);
    pthread_mutex_unlock(&tw_sample_mu);
    TW_CHECK("[watch] cross-thread sampler joins", pthread_join(sampler, NULL) == 0);
    if (started == 0) TW_CHECK("[watch] reset thread joins after sampling", pthread_join(resetter, NULL) == 0);
    TW_CHECK("[watch] next completed sample applies cross-thread reset", call.published == 1 && call.fresh == 1);
    struct telemetry_watch_batch batch = {0};
    (void)telemetry_watch_read(1, 0, TELEMETRY_WATCH_BATCH_MAX, &batch);
    TW_CHECK("[watch] cross-thread reset publishes a complete baseline", tw_complete_diff(&batch));
    telemetry_watch_service_test_provider(NULL);
    return failures;
}

int test_telemetry_watch(void)
{
    printf("\n=== telemetry watch (change feed) tests ===\n");
    int failures = 0;

    /* Hermetic datadir for the whole group. The sampler reaches
     * sync_dump_state_fill() -> progress_store_db(); a test that let that
     * resolve the operator's live node would pass by reading a running node's
     * state. See the file header. */
    char datadir[256];
    test_make_tmpdir(datadir, sizeof(datadir), "telemetry_watch", "datadir");
    SetDataDir(datadir);

    failures += check_since_zero_returns_a_batch();
    failures += check_resume_returns_only_subsequent();
    failures += check_overrun_ring_reports_the_gap();
    failures += check_epoch_changes_across_restart();
    failures += check_diff_ignores_the_sample_clock();
    failures += check_diff_invalid_descriptors();
    failures += check_maximum_cursor();
    failures += check_reply_fits_its_budget();
    failures += check_coverage_is_declared();
    for (unsigned mode = 0; mode < 4; mode++) failures += check_sampling_ownership(mode);
    failures += check_cross_thread_reset();

    test_cleanup_tmpdir(datadir);
    printf("=== telemetry_watch: %d failures ===\n", failures);
    return failures;
}
