/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_zcode_policy — the ZCODE local P2P ratio + anti-spam policy
 * (slice 11: contexts/commons/modules/vcs/package_policy.*, contexts/commons/modules/vcs/package_service.*, the
 * publish-frequency checkpoint in the zcode.package.publish.commit
 * handler, and the zcode seed status|ratio / zcode storage status
 * handlers in tools/command/native_zcode_seed_command.c).
 *
 * Coverage (adversarial first):
 *   1. Sybil upload loop: two keys uploading to each other — the ratio
 *      is LOCAL per key, there is no global ZCODE mint for bandwidth
 *      (the book never writes the reward ledger; bandwidth alone with
 *      zero earned score NEVER leaves the new-user tier), named.
 *   2. Repeated fake downloads: the same request id replayed earns no
 *      credit (duplicate-request-replay) and the offence is named;
 *      unverified / unsolicited / announcement / invalid-chunk /
 *      incomplete-staging bytes earn nothing, explicitly.
 *   3. The free allowance: a zero-score new user downloads public
 *      packages and publishes once per week; the allowance is a
 *      per-window rate limit, never a permanent denial.
 *   4. Publish frequency: the 2nd publish in one ISO week is rejected
 *      naming publish-frequency-limit — at the pure decision AND through
 *      the commit command (PUBLISH_FREQUENCY_LIMIT); the earned-
 *      contributor tier raises the allowance; the next ISO week resets.
 *   5. Pin allowance by tier against a REAL store's PINS pool usage.
 *   6. Offence accounting accumulates per kind and names kinds.
 *   7. Tier transitions at the exact thresholds (score gate first, then
 *      upload volume, then ratio >= 1).
 *   8. Determinism: replaying the durable wires reproduces the book
 *      exactly; corrupt / id-mismatched wires are skipped and counted.
 *   9. The event bound: a book at VCS_SERVICE_MAX_EVENTS refuses the
 *      next credit / publish / offence / no-credit fact with its typed
 *      FULL result and writes nothing; a directory past the bound keeps
 *      the smallest event ids — the same set on every load — and says
 *      so (truncated).
 *
 * Handlers run in-process on ./test-tmp datadirs; CHAIN_MAIN is pinned so
 * the chain-id and reward rules are deterministic. */

#include "test/test_core.h"

#include "command/native_command.h"

#include "chain/chainparams.h"
#include "core/uint256.h"
#include "json/json.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "keys/pubkey.h"
#include "vcs/package_accept.h"
#include "vcs/package_manifest.h"
#include "vcs/package_policy.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "vcs/package_reward.h"
#include "vcs/service_receipt.h"

#include <secp256k1.h>
#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/sha3.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ZPY_CHECK(name, expr) do {                                     \
    if (expr) { printf("  zcode_policy: %s... OK\n", (name)); }        \
    else { printf("  zcode_policy: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* ── small fixtures (the test_zcode_rank / test_zcode_publish pattern) ── */

static void zpy_hex_enc(const uint8_t *in, size_t len, char *out)
{
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i]     = hexd[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = hexd[in[i] & 0xf];
    }
    out[2 * len] = '\0';
}

static bool zpy_mkdir_p(const char *path)
{
    char buf[4400];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static bool zpy_rm_rf(const char *path)
{
    char normalized[768];
    struct stat st;
    /* A path that is already absent counts as removed. On POSIX hosts the
     * probe uses lstat on the normalized name, which does not follow the
     * final component. Where lstat is an alias of stat (Windows) that does
     * not hold, and this branch is not tested there. */
    if (test_cleanup_path(path, normalized) &&
        lstat(normalized, &st) != 0 && errno == ENOENT)
        return true;
    return test_rm_rf_recursive(path) == 0;
}

static void zpy_root(uint8_t seed, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(seed + i);
    if (out[0] == 0)
        out[0] = 1;
}

static void zpy_pub(uint8_t seed, uint8_t out[33])
{
    out[0] = 0x02;
    for (size_t i = 1; i < 33; i++)
        out[i] = (uint8_t)(seed + i);
}

/* ── 1. the local ratio (pure) ──────────────────────────────────────── */

static int t_ratio(void)
{
    int failures = 0;
    ZPY_CHECK("ratio: zero downloads divides by 1",
              vcs_policy_ratio_milli(0, 0) == 0 &&
              vcs_policy_ratio_milli(500, 0) == 500000);
    ZPY_CHECK("ratio: exact milli",
              vcs_policy_ratio_milli(1000, 1000) == 1000 &&
              vcs_policy_ratio_milli(1500, 1000) == 1500 &&
              vcs_policy_ratio_milli(1, 3) == 333 &&
              vcs_policy_ratio_milli(1, 1000000) == 0);
    ZPY_CHECK("ratio: saturates instead of wrapping",
              vcs_policy_ratio_milli(UINT64_MAX, 1) == UINT64_MAX &&
              vcs_policy_ratio_milli(UINT64_MAX / 1000 + 1, 1) ==
                  UINT64_MAX);
    ZPY_CHECK("ratio: only verified bytes move it",
              vcs_policy_ratio_milli(2048, 1024) == 2000);
    return failures;
}

/* ── 2. tier resolution + the no-global-mint property ───────────────── */

static int t_tiers(void)
{
    int failures = 0;
    ZPY_CHECK("tiers: zero facts is a new user",
              vcs_policy_tier_for(0, 0, 0) == VCS_POLICY_TIER_NEW_USER);
    ZPY_CHECK("tiers: one point below the contributor threshold",
              vcs_policy_tier_for(VCS_POLICY_TIER_CONTRIBUTOR_MIN_SCORE - 1,
                                  UINT64_C(1) << 40, 0) ==
                  VCS_POLICY_TIER_NEW_USER);
    ZPY_CHECK("tiers: the threshold makes a contributor",
              vcs_policy_tier_for(VCS_POLICY_TIER_CONTRIBUTOR_MIN_SCORE,
                                  0, 0) == VCS_POLICY_TIER_EARNED_CONTRIBUTOR);

    /* THE SYBIL PROPERTY: bandwidth alone buys nothing. Any amount of
     * verified upload with zero earned score is still a new user — two
     * Sybil nodes uploading to each other never mint service priority. */
    ZPY_CHECK("tiers: huge upload + zero score stays new-user (no "
              "global mint for bandwidth)",
              vcs_policy_tier_for(0, UINT64_C(1) << 40, 0) ==
                  VCS_POLICY_TIER_NEW_USER &&
              vcs_policy_tier_for(VCS_POLICY_TIER_CONTRIBUTOR_MIN_SCORE - 1,
                                  UINT64_MAX / 2, 1) ==
                  VCS_POLICY_TIER_NEW_USER);

    /* Seeder needs ALL THREE: the score, the upload volume, ratio >= 1. */
    ZPY_CHECK("tiers: seeder needs the score",
              vcs_policy_tier_for(VCS_POLICY_TIER_SEEDER_MIN_SCORE - 1,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES,
                                  1) == VCS_POLICY_TIER_EARNED_CONTRIBUTOR);
    ZPY_CHECK("tiers: seeder needs the upload volume",
              vcs_policy_tier_for(VCS_POLICY_TIER_SEEDER_MIN_SCORE,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES - 1,
                                  0) == VCS_POLICY_TIER_EARNED_CONTRIBUTOR);
    ZPY_CHECK("tiers: seeder needs ratio >= 1",
              vcs_policy_tier_for(VCS_POLICY_TIER_SEEDER_MIN_SCORE,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES * 2)
                  == VCS_POLICY_TIER_EARNED_CONTRIBUTOR);
    ZPY_CHECK("tiers: the full threshold set makes a seeder",
              vcs_policy_tier_for(VCS_POLICY_TIER_SEEDER_MIN_SCORE,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES,
                                  VCS_POLICY_TIER_SEEDER_MIN_UPLOAD_BYTES)
                  == VCS_POLICY_TIER_VERIFIED_SEEDER);
    ZPY_CHECK("tiers: strings",
              strcmp(vcs_policy_tier_string(VCS_POLICY_TIER_NEW_USER),
                     "new-user") == 0 &&
              strcmp(vcs_policy_tier_string(
                         VCS_POLICY_TIER_EARNED_CONTRIBUTOR),
                     "earned-contributor") == 0 &&
              strcmp(vcs_policy_tier_string(VCS_POLICY_TIER_VERIFIED_SEEDER),
                     "verified-seeder") == 0 &&
              strcmp(vcs_policy_tier_string(VCS_POLICY_TIER_COUNT),
                     "unknown") == 0);
    return failures;
}

/* ── 3. the pure decisions + window arithmetic ──────────────────────── */

static int zpyd_week_and_publish(void)
{
    int failures = 0;

    /* ISO week arithmetic: day 20000 is 2024-10-04, a Friday; its week
     * starts Monday 19996. Day 20007 starts the NEXT week (20003). */
    ZPY_CHECK("week: Friday's week starts the prior Monday",
              vcs_policy_week_start(20000) == 19996 &&
              vcs_policy_week_start(19996) == 19996 &&
              vcs_policy_week_start(20002) == 19996 &&
              vcs_policy_week_start(20003) == 20003 &&
              vcs_policy_week_start(0) == -3); /* 1970-01-01 Thursday */

    /* Publish frequency: the free allowance is 1/week for a new user. */
    struct vcs_policy_decision d = vcs_policy_check_publish(
        VCS_POLICY_TIER_NEW_USER, 0);
    ZPY_CHECK("publish: a new user's first publish is allowed",
              d.allow && d.rule == NULL);
    d = vcs_policy_check_publish(VCS_POLICY_TIER_NEW_USER, 1);
    ZPY_CHECK("publish: the 2nd in a week names publish-frequency-limit",
              !d.allow &&
              strcmp(d.rule, VCS_POLICY_RULE_PUBLISH_FREQUENCY) == 0 &&
              strcmp(d.rule, "publish-frequency-limit") == 0);
    ZPY_CHECK("publish: contributor 4/week, seeder 16/week",
              vcs_policy_check_publish(VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                                       3).allow &&
              !vcs_policy_check_publish(VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                                        4).allow &&
              vcs_policy_check_publish(VCS_POLICY_TIER_VERIFIED_SEEDER,
                                       15).allow &&
              !vcs_policy_check_publish(VCS_POLICY_TIER_VERIFIED_SEEDER,
                                         16).allow);
    return failures;
}

static int zpyd_download(void)
{
    int failures = 0;
    struct vcs_policy_decision d;

    /* Download allowance: the FREE allowance always exists for a
     * zero-score user; exhausting it is a per-window rate limit. */
    d = vcs_policy_check_download(VCS_POLICY_TIER_NEW_USER, 0, 1024);
    ZPY_CHECK("download: the free allowance admits a zero-score user",
              d.allow);
    d = vcs_policy_check_download(VCS_POLICY_TIER_NEW_USER, 0,
                                  VCS_POLICY_FREE_WEEKLY_DOWNLOAD_BYTES);
    ZPY_CHECK("download: the whole free allowance is admissible",
              d.allow);
    d = vcs_policy_check_download(VCS_POLICY_TIER_NEW_USER, 0,
                                  VCS_POLICY_FREE_WEEKLY_DOWNLOAD_BYTES + 1);
    ZPY_CHECK("download: past the free allowance names the rule",
              !d.allow &&
              strcmp(d.rule, "download-allowance-exhausted") == 0);
    d = vcs_policy_check_download(VCS_POLICY_TIER_NEW_USER,
                                  VCS_POLICY_FREE_WEEKLY_DOWNLOAD_BYTES - 1,
                                  2);
    ZPY_CHECK("download: the boundary is exact",
              !d.allow &&
              vcs_policy_check_download(VCS_POLICY_TIER_NEW_USER,
                                         VCS_POLICY_FREE_WEEKLY_DOWNLOAD_BYTES - 1,
                                         1).allow);
    return failures;
}

static int zpyd_concurrent_and_priority(void)
{
    int failures = 0;

    /* Concurrent downloads / queue priority. */
    ZPY_CHECK("concurrent: per-tier limits",
              vcs_policy_check_concurrent_downloads(VCS_POLICY_TIER_NEW_USER,
                                                    0).allow &&
              !vcs_policy_check_concurrent_downloads(
                  VCS_POLICY_TIER_NEW_USER, 1).allow &&
              vcs_policy_check_concurrent_downloads(
                  VCS_POLICY_TIER_EARNED_CONTRIBUTOR, 3).allow &&
              !vcs_policy_check_concurrent_downloads(
                  VCS_POLICY_TIER_EARNED_CONTRIBUTOR, 4).allow &&
              !vcs_policy_check_concurrent_downloads(
                  VCS_POLICY_TIER_VERIFIED_SEEDER, 8).allow);
    ZPY_CHECK("priority: strictly ordered by tier",
              vcs_policy_queue_priority(VCS_POLICY_TIER_NEW_USER) <
                  vcs_policy_queue_priority(
                      VCS_POLICY_TIER_EARNED_CONTRIBUTOR) &&
              vcs_policy_queue_priority(VCS_POLICY_TIER_EARNED_CONTRIBUTOR) <
                   vcs_policy_queue_priority(VCS_POLICY_TIER_VERIFIED_SEEDER));
    return failures;
}

static int zpyd_pin(void)
{
    int failures = 0;
    struct vcs_policy_decision d;

    /* Pin allowance: new users have none — pins are earned. */
    d = vcs_policy_check_pin(VCS_POLICY_TIER_NEW_USER, 0, 1);
    ZPY_CHECK("pin: a new user has no pin allowance",
              !d.allow &&
              strcmp(d.rule, "pin-allowance-exceeded") == 0);
    ZPY_CHECK("pin: contributor allowance is exact",
              vcs_policy_check_pin(VCS_POLICY_TIER_EARNED_CONTRIBUTOR, 0,
                                   UINT64_C(256) * 1024u * 1024u).allow &&
              !vcs_policy_check_pin(VCS_POLICY_TIER_EARNED_CONTRIBUTOR, 0,
                                    UINT64_C(256) * 1024u * 1024u + 1).allow &&
              !vcs_policy_check_pin(VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                                    UINT64_C(256) * 1024u * 1024u, 1).allow &&
              vcs_policy_check_pin(VCS_POLICY_TIER_VERIFIED_SEEDER, 0,
                                   UINT64_C(1) << 30).allow);
    return failures;
}

static int zpyd_announce_and_burst(void)
{
    int failures = 0;

    /* Announce rate / request burst. */
    ZPY_CHECK("announce: the new-user serving-set inventory bound is exact",
              vcs_policy_check_announce(VCS_POLICY_TIER_NEW_USER, 0).allow &&
              vcs_policy_check_announce(VCS_POLICY_TIER_NEW_USER,
                                        VCS_POLICY_FREE_ANNOUNCE_PER_HOUR - 1)
                  .allow &&
              !vcs_policy_check_announce(VCS_POLICY_TIER_NEW_USER,
                                         VCS_POLICY_FREE_ANNOUNCE_PER_HOUR)
                   .allow &&
              strcmp(vcs_policy_check_announce(
                         VCS_POLICY_TIER_NEW_USER,
                         VCS_POLICY_FREE_ANNOUNCE_PER_HOUR)
                         .rule,
                     "announce-rate-limit") == 0 &&
              vcs_policy_check_announce(
                  VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                  VCS_POLICY_FREE_ANNOUNCE_PER_HOUR - 1)
                  .allow &&
              !vcs_policy_check_announce(
                  VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                  VCS_POLICY_FREE_ANNOUNCE_PER_HOUR)
                   .allow);
    ZPY_CHECK("burst: the request burst allowance is exact",
              vcs_policy_check_request_burst(VCS_POLICY_TIER_NEW_USER,
                                             VCS_POLICY_FREE_REQUEST_BURST_PER_WINDOW - 1u).allow &&
              !vcs_policy_check_request_burst(VCS_POLICY_TIER_NEW_USER,
                                              VCS_POLICY_FREE_REQUEST_BURST_PER_WINDOW).allow &&
              strcmp(vcs_policy_check_request_burst(
                         VCS_POLICY_TIER_NEW_USER,
                         VCS_POLICY_FREE_REQUEST_BURST_PER_WINDOW).rule,
                     "request-burst-limit") == 0);
    return failures;
}

static int zpyd_verifier(void)
{
    int failures = 0;
    struct vcs_policy_decision d;

    /* Verifier eligibility: self-verification first, then the score
     * floor, then the approved-key allowlist — each a named rule. */
    d = vcs_policy_check_verifier(UINT64_MAX, true, true);
    ZPY_CHECK("verifier: self-verification is named first",
              !d.allow && strcmp(d.rule, "self-verification") == 0);
    d = vcs_policy_check_verifier(VCS_POLICY_VERIFIER_MIN_SCORE - 1, true,
                                  false);
    ZPY_CHECK("verifier: below the score floor",
              !d.allow && strcmp(d.rule, "verifier-score-too-low") == 0);
    d = vcs_policy_check_verifier(VCS_POLICY_VERIFIER_MIN_SCORE, false,
                                  false);
    ZPY_CHECK("verifier: not an approved key",
              !d.allow && strcmp(d.rule, "verifier-not-approved") == 0);
    ZPY_CHECK("verifier: the full set passes",
              vcs_policy_check_verifier(VCS_POLICY_VERIFIER_MIN_SCORE, true,
                                        false).allow);
    return failures;
}

static int zpyd_frozen_names(void)
{
    int failures = 0;

    /* The frozen never-credit + offence name lists. */
    ZPY_CHECK("no-credit: the six frozen names",
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_ANNOUNCEMENT),
                     "announcement-bytes") == 0 &&
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_UNVERIFIED),
                     "unverified-bytes") == 0 &&
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_DUPLICATE_REQUEST),
                     "duplicate-request-replay") == 0 &&
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_UNREQUESTED),
                     "unrequested-bytes") == 0 &&
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_INVALID_CHUNK),
                     "invalid-chunk") == 0 &&
              strcmp(vcs_policy_no_credit_string(
                         VCS_POLICY_NO_CREDIT_INCOMPLETE_STAGING),
                     "incomplete-staging") == 0 &&
              VCS_POLICY_NO_CREDIT_COUNT == 6);
    ZPY_CHECK("offences: the five frozen names",
              strcmp(vcs_policy_offence_string(
                         VCS_POLICY_OFFENCE_DUPLICATE_REQUEST),
                     "duplicate-request") == 0 &&
              strcmp(vcs_policy_offence_string(
                         VCS_POLICY_OFFENCE_UNREQUESTED_BYTES),
                     "unrequested-bytes") == 0 &&
              strcmp(vcs_policy_offence_string(
                         VCS_POLICY_OFFENCE_INVALID_CHUNK),
                     "invalid-chunk") == 0 &&
              strcmp(vcs_policy_offence_string(
                         VCS_POLICY_OFFENCE_ANNOUNCE_FLOOD),
                     "announce-flood") == 0 &&
              strcmp(vcs_policy_offence_string(
                         VCS_POLICY_OFFENCE_REQUEST_FLOOD),
                     "request-flood") == 0 &&
              VCS_POLICY_OFFENCE_COUNT == 5);
    return failures;
}

static int t_decisions(void)
{
    int failures = 0;
    failures += zpyd_week_and_publish();
    failures += zpyd_download();
    failures += zpyd_concurrent_and_priority();
    failures += zpyd_pin();
    failures += zpyd_announce_and_burst();
    failures += zpyd_verifier();
    failures += zpyd_frozen_names();
    return failures;
}

/* ── 4. the service book (adversarial: Sybil loops, replays, no-credit) ── */

/* Serialize a key's totals + the book-wide totals (for rebuild equality). */
static void zpy_book_dump(const struct vcs_service_book *book,
                          const uint8_t key[33], int64_t day, char *out,
                          size_t out_size)
{
    struct vcs_service_key_totals kt;
    (void)vcs_service_key_totals(book, key, day, &kt);
    struct vcs_service_book_totals bt;
    vcs_service_book_totals(book, &bt);
    size_t off = 0;
    off += (size_t)snprintf(
        out + off, out_size - off,
        "present=%d;up=%llu;down=%llu;dtw=%llu;ratio=%llu;pubs=%u;ptw=%u;"
        "offtot=%u;ncbytes=%llu;keys=%zu;events=%zu;bup=%llu;bdown=%llu;",
        (int)kt.present, (unsigned long long)kt.verified_bytes_uploaded,
        (unsigned long long)kt.verified_bytes_downloaded,
        (unsigned long long)kt.downloaded_this_week,
        (unsigned long long)kt.ratio_milli, kt.publish_events,
        kt.publishes_this_week, kt.offence_total,
        (unsigned long long)kt.no_credit_bytes,
        vcs_service_book_key_count(book),
        vcs_service_book_event_count(book),
        (unsigned long long)bt.verified_bytes_uploaded,
        (unsigned long long)bt.verified_bytes_downloaded);
    for (size_t i = 0; i < VCS_POLICY_OFFENCE_COUNT; i++)
        off += (size_t)snprintf(out + off, out_size - off, "o%zu=%u;", i,
                                kt.offences[i]);
    for (size_t i = 0; i < VCS_POLICY_NO_CREDIT_COUNT; i++)
        off += (size_t)snprintf(out + off, out_size - off, "n%zu=%llu;", i,
                                (unsigned long long)kt.no_credit_events[i]);
}

struct zpy_book_fx {
    char zcode_dir[4400];
    uint8_t key_a[33], key_b[33];
    uint8_t req1[32], req2[32], req3[32];
    uint8_t rel1[32], rel2[32];
};

/* Verified upload credits once; the exact redelivery is a dedup
 * DUPLICATE; a REPLAYED request id (different bytes or day) earns
 * nothing and names duplicate-request-replay. */
static int zpy_book_credit(struct zpy_book_fx *fx,
                           struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("book: verified upload credits",
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 1048576,
                                        20000) == VCS_SERVICE_CREDIT_OK);
    ZPY_CHECK("book: exact redelivery is an idempotent duplicate",
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 1048576,
                                        20000) == VCS_SERVICE_CREDIT_DUPLICATE);
    ZPY_CHECK("book: replayed request id earns nothing (named)",
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 2097152,
                                        20001) ==
                  VCS_SERVICE_CREDIT_REPLAYED_REQUEST &&
              strcmp(vcs_service_credit_result_string(
                         VCS_SERVICE_CREDIT_REPLAYED_REQUEST),
                     "duplicate-request-replay") == 0);
    ZPY_CHECK("book: totals readable",
              vcs_service_key_totals(book, fx->key_a, 20000, &kt));
    ZPY_CHECK("book: only the first delivery counted",
              kt.present && kt.verified_bytes_uploaded == 1048576 &&
              kt.verified_bytes_downloaded == 0 &&
              kt.ratio_milli == 1048576000);
    return failures;
}

/* The replay is then a NAMED offence that accumulates per kind. */
static int zpy_book_offences(struct zpy_book_fx *fx,
                             struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("book: the duplicate-request offence records",
              vcs_service_record_offence(book, fx->key_a,
                                         VCS_POLICY_OFFENCE_DUPLICATE_REQUEST,
                                         20001) == VCS_SERVICE_RECORD_OK);
    ZPY_CHECK("book: offence kinds accumulate separately",
              vcs_service_record_offence(book, fx->key_a,
                                         VCS_POLICY_OFFENCE_INVALID_CHUNK,
                                         20001) == VCS_SERVICE_RECORD_OK &&
              vcs_service_record_offence(book, fx->key_a,
                                         VCS_POLICY_OFFENCE_INVALID_CHUNK,
                                         20001) == VCS_SERVICE_RECORD_OK);
    ZPY_CHECK("book: offence totals name kinds",
              vcs_service_key_totals(book, fx->key_a, 20000, &kt) &&
              kt.offences[VCS_POLICY_OFFENCE_DUPLICATE_REQUEST] == 1 &&
              kt.offences[VCS_POLICY_OFFENCE_INVALID_CHUNK] == 2 &&
              kt.offences[VCS_POLICY_OFFENCE_UNREQUESTED_BYTES] == 0 &&
              kt.offence_total == 3);
    return failures;
}

/* What NEVER earns credit: announcements, unverified bytes, unrequested
 * bytes, invalid chunks, incomplete staging — recorded as no-credit
 * facts; neither side of the ratio moves. */
static int zpy_book_no_credit(struct zpy_book_fx *fx,
                              struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("book: no-credit facts record",
              vcs_service_record_no_credit(
                  book, fx->key_a, VCS_POLICY_NO_CREDIT_ANNOUNCEMENT, 512,
                  20001) == VCS_SERVICE_RECORD_OK &&
              vcs_service_record_no_credit(
                  book, fx->key_a, VCS_POLICY_NO_CREDIT_UNVERIFIED, 65536,
                  20001) == VCS_SERVICE_RECORD_OK &&
              vcs_service_record_no_credit(
                  book, fx->key_a, VCS_POLICY_NO_CREDIT_UNREQUESTED, 999,
                  20001) == VCS_SERVICE_RECORD_OK &&
              vcs_service_record_no_credit(
                  book, fx->key_a, VCS_POLICY_NO_CREDIT_INVALID_CHUNK, 4096,
                  20001) == VCS_SERVICE_RECORD_OK &&
              vcs_service_record_no_credit(
                  book, fx->key_a, VCS_POLICY_NO_CREDIT_INCOMPLETE_STAGING,
                  12345, 20001) == VCS_SERVICE_RECORD_OK);
    ZPY_CHECK("book: no-credit never moves the ratio",
              vcs_service_key_totals(book, fx->key_a, 20000, &kt) &&
              kt.verified_bytes_uploaded == 1048576 &&
              kt.verified_bytes_downloaded == 0 &&
              kt.no_credit_events[VCS_POLICY_NO_CREDIT_ANNOUNCEMENT] == 1 &&
              kt.no_credit_events[VCS_POLICY_NO_CREDIT_UNVERIFIED] == 1 &&
              kt.no_credit_events[VCS_POLICY_NO_CREDIT_UNREQUESTED] == 1 &&
              kt.no_credit_events[VCS_POLICY_NO_CREDIT_INVALID_CHUNK] == 1 &&
              kt.no_credit_events[VCS_POLICY_NO_CREDIT_INCOMPLETE_STAGING] ==
                  1 &&
              kt.no_credit_bytes == 512 + 65536 + 999 + 4096 + 12345);
    return failures;
}

/* Bad inputs are rejected without logging-or-crashing; then the SYBIL
 * UPLOAD LOOP: key B "uploads to" key A and vice versa. On this node's
 * book each key's facts are LOCAL: both can hold verified-upload credit
 * (this node verifiably served them), but (a) the book wrote NOTHING to
 * the reward ledger (no global mint), and (b) with zero earned score
 * both stay new-user tier. */
static int zpy_book_sybil(struct zpy_book_fx *fx,
                          struct vcs_service_book *book)
{
    int failures = 0;
    ZPY_CHECK("book: bad inputs rejected",
              vcs_service_credit_upload(book, fx->key_a, fx->req2, 0,
                                        20000) ==
                  VCS_SERVICE_CREDIT_BAD_INPUT &&
              vcs_service_record_offence(book, fx->key_a,
                                         VCS_POLICY_OFFENCE_COUNT, 20000) ==
                  VCS_SERVICE_RECORD_BAD_INPUT);
    ZPY_CHECK("book: the Sybil pair's mutual uploads are local facts",
              vcs_service_credit_upload(book, fx->key_b, fx->req2, 1048576,
                                        20000) == VCS_SERVICE_CREDIT_OK &&
              vcs_service_credit_download(book, fx->key_b, fx->req3, 1048576,
                                          20000) == VCS_SERVICE_CREDIT_OK);
    struct vcs_service_book_totals bt;
    vcs_service_book_totals(book, &bt);
    ZPY_CHECK("book: book-wide totals are plain service facts",
              bt.verified_bytes_uploaded == 2 * 1048576 &&
              bt.verified_bytes_downloaded == 1048576);
    {
        struct vcs_reward_ledger *ledger =
            vcs_reward_ledger_load(fx->zcode_dir);
        ZPY_CHECK("book: NO global mint — the reward ledger is untouched",
                  ledger != NULL &&
                  vcs_reward_ledger_entry_count(ledger) == 0 &&
                  vcs_reward_ledger_fact_count(ledger) == 0);
        vcs_reward_ledger_free(ledger);
    }
    struct vcs_service_key_totals kb;
    ZPY_CHECK("book: Sybil key with zero score stays new-user",
              vcs_service_key_totals(book, fx->key_b, 20000, &kb) &&
              vcs_policy_tier_for(0, kb.verified_bytes_uploaded,
                                  kb.verified_bytes_downloaded) ==
                  VCS_POLICY_TIER_NEW_USER);
    return failures;
}

/* Publish events: dedup by release id (republishing the same package
 * earns no second event); the ISO-week count is exact. */
static int zpy_book_publishes(struct zpy_book_fx *fx,
                              struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("book: publish records",
              vcs_service_record_publish(book, fx->key_a, fx->rel1, 20000) ==
                  VCS_SERVICE_RECORD_OK);
    ZPY_CHECK("book: republishing the same package is a dedup duplicate",
              vcs_service_record_publish(book, fx->key_a, fx->rel1, 20001) ==
                  VCS_SERVICE_RECORD_DUPLICATE);
    ZPY_CHECK("book: a distinct release in the same week counts",
              vcs_service_record_publish(book, fx->key_a, fx->rel2, 20001) ==
                  VCS_SERVICE_RECORD_OK &&
              vcs_service_key_totals(book, fx->key_a, 20000, &kt) &&
              kt.publish_events == 2 && kt.publishes_this_week == 2 &&
              vcs_service_key_totals(book, fx->key_a, 20003, &kt) &&
              kt.publishes_this_week == 0); /* the next ISO week */
    return failures;
}

/* Weekly download windows: downloads in week W and W+1 land in
 * separate buckets. */
static int zpy_book_windows(struct zpy_book_fx *fx,
                            struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("book: downloads credit per request id",
              vcs_service_credit_download(book, fx->key_a, fx->req2, 1000,
                                          20000) == VCS_SERVICE_CREDIT_OK &&
              vcs_service_credit_download(book, fx->key_a, fx->req3, 2000,
                                          20007) == VCS_SERVICE_CREDIT_OK);
    ZPY_CHECK("book: the weekly download window is exact",
              vcs_service_key_totals(book, fx->key_a, 20000, &kt) &&
              kt.downloaded_this_week == 1000 &&
              vcs_service_key_totals(book, fx->key_a, 20007, &kt) &&
              kt.downloaded_this_week == 2000 &&
              kt.verified_bytes_downloaded == 3000);
    return failures;
}

/* Determinism: a reload from the durable wires reproduces the book
 * EXACTLY, and redelivery after the reload is still a dedup no-op.
 * Returns the reloaded book (NULL on failure). */
static struct vcs_service_book *zpy_book_reload(struct zpy_book_fx *fx,
                                                struct vcs_service_book *book,
                                                size_t events_before,
                                                int *fail_out)
{
    int failures = 0;
    char dump_before[1024];
    zpy_book_dump(book, fx->key_a, 20000, dump_before, sizeof(dump_before));
    vcs_service_book_free(book);
    book = vcs_service_book_load(fx->zcode_dir);
    ZPY_CHECK("book: reload succeeds", book != NULL);
    if (!book) {
        if (fail_out) *fail_out += failures + 1;
        return NULL;
    }
    char dump_after[1024];
    zpy_book_dump(book, fx->key_a, 20000, dump_after, sizeof(dump_after));
    ZPY_CHECK("book: the replayed book is byte-identical",
              strcmp(dump_before, dump_after) == 0 &&
              vcs_service_book_event_count(book) == events_before);
    ZPY_CHECK("book: redelivery after reload is an idempotent duplicate",
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 1048576,
                                        20000) == VCS_SERVICE_CREDIT_DUPLICATE);
    ZPY_CHECK("book: request replay after reload earns nothing",
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 1048576,
                                        20002) ==
                  VCS_SERVICE_CREDIT_REPLAYED_REQUEST);
    ZPY_CHECK("book: publish redelivery after reload is deduped",
              vcs_service_record_publish(book, fx->key_a, fx->rel1, 20002) ==
                  VCS_SERVICE_RECORD_DUPLICATE);
    if (fail_out) *fail_out += failures;
    return book;
}

/* Plant a junk wire under a 64-char hex-looking name and confirm it is
 * counted corrupt on the way through. The two literal junk names are
 * exactly 64 characters — the same length as a real event's SHA3-256
 * hex id — but never a real id themselves (a real hash landing on 64
 * repeated 'a's or 'b's is a 1-in-16^64 event). Keep them as named
 * constants so the "which file is real" logic below can compare by
 * EXACT name instead of a "starts with 'a'/'b'" heuristic — a real
 * hash id is built from 16 possible hex digits per position, so
 * roughly 1 in 8 real ids legitimately starts with 'a' or 'b', and
 * treating those as junk was a second, compounding bug (see below). */
static const char zpy_junk_name_a[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char zpy_junk_name_b[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

static int zpy_book_plant_junk(const char *zcode_dir, const char *evdir,
                               char *junk_path, size_t junk_path_size)
{
    int failures = 0;
    ZPY_CHECK("book: events dir exists",
              zpy_mkdir_p((char *)evdir));
    snprintf(junk_path, junk_path_size, "%s/%s", evdir, zpy_junk_name_a);
    uint8_t junk[VCS_SERVICE_WIRE_BYTES];
    memset(junk, 0x5a, sizeof(junk));
    FILE *jf = fopen(junk_path, "wb");
    ZPY_CHECK("book: junk wire planted",
              jf && fwrite(junk, 1, sizeof(junk), jf) == sizeof(junk) &&
              fclose(jf) == 0);
    /* A valid-grammar wire whose content id != its filename. */
    struct vcs_service_book *tmp = vcs_service_book_load(zcode_dir);
    ZPY_CHECK("book: junk wire counted corrupt on the way",
              tmp != NULL && vcs_service_book_corrupt_count(tmp) == 1);
    vcs_service_book_free(tmp);
    return failures;
}

/* Snapshot every real event filename already on disk BEFORE planting
 * the new one below. readdir() enumeration order is NOT creation
 * order — ext4's htree directory index hashes names with a
 * per-filesystem random seed set at mkfs time, so "the last 64-char
 * match seen while iterating" is whichever pre-existing event that
 * filesystem's hash happens to enumerate last, not necessarily the
 * file this block is about to write. By this point in t_book() there
 * are already ~15 other real event files on disk (key_a's upload,
 * offences, no-credit facts, the Sybil pair's events, publishes,
 * downloads), so that host-dependent pick was never guaranteed to be
 * the intended one — it could rename away a DIFFERENT, already-counted
 * real event instead, silently dropping it from the book's totals
 * depending on the filesystem's hash seed. Find the newly planted file
 * by set difference instead, which is correct regardless of
 * enumeration order.
 *
 * Only the two EXACT junk_name_a/junk_name_b strings are excluded
 * — not "any name starting with 'a' or 'b'". A real event id is a
 * SHA3-256 hex digest: any of its 16 hex digits is equally likely
 * in the first position, so roughly 1 in 8 genuine ids legitimately
 * start with 'a' or 'b'. An earlier revision of this fix filtered
 * by first character and silently misclassified those genuine ids
 * as junk, which broke the very set-difference it was trying to
 * make reliable. */
static size_t zpy_book_snapshot_names(const char *evdir,
                                      const char *junk_name_a,
                                      const char *junk_name_b,
                                      char before_names[][65],
                                      size_t max_names)
{
    size_t before_count = 0;
    DIR *ed0 = opendir(evdir);
    struct dirent *ent0;
    while (ed0 && (ent0 = readdir(ed0)) != NULL &&
           before_count < max_names) {
        if (strlen(ent0->d_name) == 64 &&
            strcmp(ent0->d_name, junk_name_a) != 0 &&
            strcmp(ent0->d_name, junk_name_b) != 0) {
            snprintf(before_names[before_count], 65, "%s",
                     ent0->d_name);
            before_count++;
        }
    }
    if (ed0)
        closedir(ed0);
    return before_count;
}

/* Find the one NEW event filename (by set difference against the
 * snapshot) — deterministic regardless of enumeration order. */
static void zpy_book_find_new_event(const char *evdir,
                                    const char *junk_name_a,
                                    const char *junk_name_b,
                                    const char before_names[][65],
                                    size_t before_count,
                                    char *real_path, size_t real_path_size)
{
    real_path[0] = '\0';
    DIR *ed = opendir(evdir);
    struct dirent *ent;
    while (ed && (ent = readdir(ed)) != NULL) {
        if (strlen(ent->d_name) != 64 ||
            strcmp(ent->d_name, junk_name_a) == 0 ||
            strcmp(ent->d_name, junk_name_b) == 0)
            continue;
        bool was_before = false;
        for (size_t i = 0; i < before_count; i++) {
            if (strcmp(before_names[i], ent->d_name) == 0) {
                was_before = true;
                break;
            }
        }
        if (!was_before) {
            snprintf(real_path, real_path_size, "%s/%s", evdir,
                     ent->d_name);
            break;
        }
    }
    if (ed)
        closedir(ed);
}

/* Record a real event, then RENAME its file to a wrong name. */
static int zpy_book_plant_mismatch(const char *zcode_dir,
                                   const char *evdir,
                                   const char *junk_path)
{
    int failures = 0;
    enum { ZPY_MAX_EVENT_NAMES = 4096 };
    static char before_names[ZPY_MAX_EVENT_NAMES][65];
    size_t before_count = zpy_book_snapshot_names(
        evdir, zpy_junk_name_a, zpy_junk_name_b, before_names,
        ZPY_MAX_EVENT_NAMES);

    uint8_t other_key[33], other_req[32];
    zpy_pub(0x77, other_key);
    zpy_root(0x78, other_req);
    struct vcs_service_book *plant = vcs_service_book_load(zcode_dir);
    ZPY_CHECK("book: plant event",
              vcs_service_credit_upload(plant, other_key, other_req,
                                        42, 20000) ==
                  VCS_SERVICE_CREDIT_OK);
    vcs_service_book_free(plant);
    char real_path[4400];
    zpy_book_find_new_event(evdir, zpy_junk_name_a, zpy_junk_name_b,
                            before_names, before_count,
                            real_path, sizeof(real_path));
    ZPY_CHECK("book: real event file found", real_path[0] != '\0');
    ZPY_CHECK("book: id-mismatch planted",
              rename(real_path, junk_path) == 0);
    return failures;
}

/* Corrupt wires are skipped and counted: garbage bytes under a hex
 * name, and a valid wire under the WRONG (id-mismatched) name. Frees
 * the passed book; the caller must not touch it afterwards. */
static int zpy_book_corrupt(struct zpy_book_fx *fx,
                            struct vcs_service_book *book,
                            size_t events_before)
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    const char *zcode_dir = fx->zcode_dir;
    vcs_service_book_free(book);
    {
        char evdir[4400];
        snprintf(evdir, sizeof(evdir), "%s/service/events", zcode_dir);
        char junk_path[4400];
        failures += zpy_book_plant_junk(zcode_dir, evdir,
                                        junk_path, sizeof(junk_path));
        snprintf(junk_path, sizeof(junk_path), "%s/%s", evdir,
                 zpy_junk_name_b);
        failures += zpy_book_plant_mismatch(zcode_dir, evdir, junk_path);
    }
    book = vcs_service_book_load(zcode_dir);
    ZPY_CHECK("book: corrupt wires skipped and counted, facts intact",
              book != NULL && vcs_service_book_corrupt_count(book) == 2 &&
              vcs_service_key_totals(book, fx->key_a, 20000, &kt) &&
              kt.verified_bytes_uploaded == 1048576 &&
              vcs_service_book_event_count(book) == events_before);
    vcs_service_book_free(book);
    return failures;
}

static int zpy_book_blocked_history(const struct zpy_book_fx *fx,
                                    size_t events_before)
{
    int failures = 0;
    char events[4400], saved[4400];
    snprintf(events, sizeof(events), "%s/service/events", fx->zcode_dir);
    snprintf(saved, sizeof(saved), "%s/service/events.saved", fx->zcode_dir);
    bool prepared = events_before > 0 && rename(events, saved) == 0;
    FILE *blocker = prepared ? fopen(events, "wb") : NULL;
    prepared = blocker != NULL && fclose(blocker) == 0;
    struct vcs_service_book *book =
        prepared ? vcs_service_book_load(fx->zcode_dir) : NULL;
    ZPY_CHECK("book: blocked event history refuses instead of resetting facts",
              prepared && book == NULL);
    vcs_service_book_free(book);
    return failures;
}

static int t_book(void)
{
    int failures = 0;
    struct zpy_book_fx fx;
    snprintf(fx.zcode_dir, sizeof(fx.zcode_dir),
             "test-tmp/zpy_book_%ld/zcode", (long)getpid());
    zpy_rm_rf(fx.zcode_dir);
    ZPY_CHECK("book: datadir created", zpy_mkdir_p(fx.zcode_dir));

    zpy_pub(0x51, fx.key_a);
    zpy_pub(0x52, fx.key_b);
    zpy_root(0x61, fx.req1);
    zpy_root(0x62, fx.req2);
    zpy_root(0x63, fx.req3);
    zpy_root(0x71, fx.rel1);
    zpy_root(0x72, fx.rel2);

    struct vcs_service_book *book = vcs_service_book_load(fx.zcode_dir);
    ZPY_CHECK("book: an empty book loads", book != NULL);
    if (!book)
        return failures + 1;

    failures += zpy_book_credit(&fx, book);
    failures += zpy_book_offences(&fx, book);
    failures += zpy_book_no_credit(&fx, book);
    failures += zpy_book_sybil(&fx, book);
    failures += zpy_book_publishes(&fx, book);
    failures += zpy_book_windows(&fx, book);

    size_t events_before = vcs_service_book_event_count(book);
    book = zpy_book_reload(&fx, book, events_before, &failures);
    if (!book)
        return failures + 1;

    failures += zpy_book_corrupt(&fx, book, events_before);
    failures += zpy_book_blocked_history(&fx, events_before);
    zpy_rm_rf(fx.zcode_dir);
    return failures;
}

static int zpy_book_check_linked_event(const char *zcode,
                                        const char *outside,
                                        const char *event)
{
    int failures = 0;
    struct vcs_service_book *book = vcs_service_book_load(zcode);
    ZPY_CHECK("book: linked event cannot import external credit",
              book && vcs_service_book_event_count(book) == 0 &&
              vcs_service_book_corrupt_count(book) == 1);
    vcs_service_book_free(book);
    bool restored = unlink(event) == 0 && rename(outside, event) == 0;
    book = restored ? vcs_service_book_load(zcode) : NULL;
    ZPY_CHECK("book: same real event still replays",
              book && vcs_service_book_event_count(book) == 1);
    vcs_service_book_free(book);
    return failures;
}

static int t_book_linked_event(void)
{
    int failures = 0;
    char zcode[4400], events[4400], outside[4400], event[4400] = {0};
    snprintf(zcode, sizeof(zcode), "test-tmp/zpy_link_%ld/zcode",
             (long)getpid());
    zpy_rm_rf(zcode);
    bool ready = zpy_mkdir_p(zcode);
    uint8_t key[33], request[32];
    zpy_pub(0x79, key);
    zpy_root(0x7a, request);
    struct vcs_service_book *book = ready ? vcs_service_book_load(zcode) : NULL;
    ready = book && vcs_service_credit_upload(book, key, request, 42, 20000)
                        == VCS_SERVICE_CREDIT_OK &&
            vcs_service_book_event_count(book) == 1;
    vcs_service_book_free(book);
    snprintf(events, sizeof(events), "%s/service/events", zcode);
    snprintf(outside, sizeof(outside), "%s/outside-event", zcode);
    DIR *dir = ready ? opendir(events) : NULL;
    struct dirent *ent;
    while (dir && (ent = readdir(dir)) != NULL) {
        if (strlen(ent->d_name) == 64) {
            snprintf(event, sizeof(event), "%s/%s", events, ent->d_name);
            break;
        }
    }
    if (dir)
        closedir(dir);
    ready = ready && event[0] && rename(event, outside) == 0 &&
            symlink("../../outside-event", event) == 0;
    ZPY_CHECK("book: valid event linked under its real ID is prepared", ready);
    if (ready)
        failures += zpy_book_check_linked_event(zcode, outside, event);
    zpy_rm_rf(zcode);
    return failures;
}

/* ── 9. the event bound ──────────────────────────────────────────────── *
 * The bound cases need VCS_SERVICE_MAX_EVENTS valid wires. Going through
 * the API would cost one temp + fsync + rename and one sorted-array
 * shift per event; the loader replays ascending, so a directory written
 * directly is both faster and the thing under test. This is the header's
 * frozen 96-byte wire and its domain-separated content id, written by
 * hand — which also pins the wire format: a change to either breaks
 * here, loudly. */

static void zpy_wire_put64(uint8_t *p, uint64_t v)
{
    for (size_t i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* kind 1 (upload: subject, bytes) or kind 4 (offence: sub, seq). */
static void zpy_wire_event(int kind, const uint8_t key[33], uint8_t sub,
                           const uint8_t subject[32], uint64_t bytes,
                           uint32_t seq, uint8_t wire[VCS_SERVICE_WIRE_BYTES])
{
    memset(wire, 0, VCS_SERVICE_WIRE_BYTES);
    memcpy(wire, "ZSV1", 4);
    wire[4] = (uint8_t)kind;
    wire[5] = sub;
    memcpy(wire + 8, key, 33);
    if (subject)
        memcpy(wire + 41, subject, 32);
    zpy_wire_put64(wire + 73, bytes);
    zpy_wire_put64(wire + 81, 20000); /* the civil day */
    for (size_t i = 0; i < 4; i++)
        wire[89 + i] = (uint8_t)(seq >> (8 * i));
}

static void zpy_wire_id(const uint8_t wire[VCS_SERVICE_WIRE_BYTES],
                        uint8_t id[32])
{
    static const uint8_t domain[] = "zcl.zcode_service_event.v1";
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    sha3_256_write(&c, domain, sizeof(domain) - 1u);
    sha3_256_write(&c, wire, VCS_SERVICE_WIRE_BYTES);
    sha3_256_finalize(&c, id);
}

static bool zpy_wire_store(const char *events, const uint8_t id[32],
                           const uint8_t wire[VCS_SERVICE_WIRE_BYTES])
{
    char hex[65], path[4400];
    zpy_hex_enc(id, 32, hex);
    snprintf(path, sizeof(path), "%s/%s", events, hex);
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(wire, 1, VCS_SERVICE_WIRE_BYTES, f) ==
                  VCS_SERVICE_WIRE_BYTES &&
              fclose(f) == 0;
    return ok;
}

/* Hex64 names under the events directory (what the loader will see). */
static size_t zpy_events_count(const char *events)
{
    DIR *dir = opendir(events);
    if (!dir)
        return 0;
    size_t n = 0;
    const struct dirent *ent;
    while ((ent = readdir(dir)) != NULL)
        if (strlen(ent->d_name) == 64)
            n++;
    closedir(dir);
    return n;
}

/* Redirect stderr to a scratch file for `fn`, then hand back what landed
 * in it (the ndc_capture_stderr pattern). False when the plumbing failed:
 * callers treat that as a FAIL, the captured text is what is under test. */
static bool zpy_capture_stderr(void (*fn)(void), char *out, size_t out_len)
{
    if (out && out_len > 0)
        out[0] = '\0';
    char path[256];
    snprintf(path, sizeof(path), "./test-tmp/zpy_bound_stderr_%d.log",
             (int)getpid());
    fflush(stderr);
    int saved_fd = dup(STDERR_FILENO);
    FILE *capf = (saved_fd >= 0) ? fopen(path, "w+") : NULL;
    if (!capf) {
        if (saved_fd >= 0)
            close(saved_fd);
        return false;
    }
    dup2(fileno(capf), STDERR_FILENO);
    fn();
    fflush(stderr);
    dup2(saved_fd, STDERR_FILENO);
    close(saved_fd);
    if (out && out_len > 0) {
        long sz = ftell(capf);
        if (sz > 0) {
            rewind(capf);
            size_t want = (size_t)sz < out_len - 1 ? (size_t)sz : out_len - 1;
            size_t got = fread(out, 1, want, capf);
            out[got] = '\0';
        }
    }
    fclose(capf);
    unlink(path);
    return true;
}

static size_t zpy_count(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *p = strstr(hay, needle); p;
         p = strstr(p + 1, needle))
        n++;
    return n;
}

/* Write `count` offence wires for `key` straight into the events
 * directory (seq = running counter keeps the wires, so the ids, apart).
 * With drop_00 any wire whose id starts with 0x00 is skipped, so a
 * 0x00-prefixed set written beside it is guaranteed to sort first. */
static bool zpy_fill_offences(const char *events, const uint8_t key[33],
                              size_t count, bool drop_00)
{
    size_t written = 0;
    for (uint32_t seq = 0; written < count; seq++) {
        uint8_t wire[VCS_SERVICE_WIRE_BYTES], id[32];
        zpy_wire_event(4, key, 0, NULL, 0, seq, wire);
        zpy_wire_id(wire, id);
        if (drop_00 && id[0] == 0x00)
            continue;
        if (!zpy_wire_store(events, id, wire))
            return false;
        written++;
    }
    return true;
}

static struct vcs_service_book *zpy_bound_book;
static const struct zpy_book_fx *zpy_bound_fx;
static enum vcs_service_credit_result zpy_bound_cr[4];
static enum vcs_service_record_result zpy_bound_rr[4];

/* Every kind of new fact against a book at the bound, plus the two
 * no-op paths that must still win over the bound: a retry of a refused
 * credit (FULL again, never REPLAYED_REQUEST) and the exact redelivery
 * of a known event (DUPLICATE). */
static void zpy_bound_refuse_run(void)
{
    const struct zpy_book_fx *fx = zpy_bound_fx;
    struct vcs_service_book *b = zpy_bound_book;
    zpy_bound_cr[0] = vcs_service_credit_upload(b, fx->key_b, fx->req1,
                                                4096, 20000);
    zpy_bound_cr[1] = vcs_service_credit_download(b, fx->key_b, fx->req2,
                                                  4096, 20000);
    zpy_bound_cr[2] = vcs_service_credit_upload(b, fx->key_b, fx->req1,
                                                4096, 20000);
    zpy_bound_cr[3] = vcs_service_credit_upload(b, fx->key_a, fx->req1,
                                                4096, 20000);
    zpy_bound_rr[0] = vcs_service_record_publish(b, fx->key_b, fx->rel1,
                                                 20000);
    zpy_bound_rr[1] = vcs_service_record_offence(
        b, fx->key_b, VCS_POLICY_OFFENCE_UNREQUESTED_BYTES, 20000);
    zpy_bound_rr[2] = vcs_service_record_no_credit(
        b, fx->key_b, VCS_POLICY_NO_CREDIT_UNVERIFIED, 10, 20000);
    zpy_bound_rr[3] = vcs_service_record_offence(
        b, fx->key_a, VCS_POLICY_OFFENCE_UNREQUESTED_BYTES, 20000);
}

/* Keys, ids and bound-1 offence wires for key A, written directly. */
static bool zpy_bound_prepare(struct zpy_book_fx *fx, char *events,
                              size_t events_size)
{
    snprintf(fx->zcode_dir, sizeof(fx->zcode_dir),
             "test-tmp/zpy_bound_%ld/zcode", (long)getpid());
    zpy_rm_rf(fx->zcode_dir);
    zpy_pub(0x81, fx->key_a);
    zpy_pub(0x82, fx->key_b);
    zpy_root(0x91, fx->req1);
    zpy_root(0x92, fx->req2);
    zpy_root(0x93, fx->req3);
    zpy_root(0xa1, fx->rel1);
    snprintf(events, events_size, "%s/service/events", fx->zcode_dir);
    return zpy_mkdir_p(events) &&
           zpy_fill_offences(events, fx->key_a, VCS_SERVICE_MAX_EVENTS - 1,
                             true);
}

/* Load, then spend the last free event slot through the API, so the dedup
 * path has a real redelivery to find on the full book. NULL unless the
 * book ends up at the bound, complete. */
static struct vcs_service_book *zpy_bound_book_at_bound(
    const struct zpy_book_fx *fx)
{
    struct vcs_service_book *book = vcs_service_book_load(fx->zcode_dir);
    bool ok = book && vcs_service_book_event_count(book) ==
                         VCS_SERVICE_MAX_EVENTS - 1 &&
              !vcs_service_book_truncated(book) &&
              vcs_service_credit_upload(book, fx->key_a, fx->req1, 4096,
                                        20000) == VCS_SERVICE_CREDIT_OK &&
              vcs_service_book_event_count(book) == VCS_SERVICE_MAX_EVENTS &&
              !vcs_service_book_truncated(book);
    if (!ok) {
        vcs_service_book_free(book);
        return NULL;
    }
    return book;
}

static int zpy_bound_result_checks(bool captured)
{
    int failures = 0;
    ZPY_CHECK("bound: credit upload / download / retry refuse FULL",
              captured && zpy_bound_cr[0] == VCS_SERVICE_CREDIT_FULL &&
                  zpy_bound_cr[1] == VCS_SERVICE_CREDIT_FULL &&
                  zpy_bound_cr[2] == VCS_SERVICE_CREDIT_FULL);
    ZPY_CHECK("bound: exact redelivery on a full book is still DUPLICATE",
              captured && zpy_bound_cr[3] == VCS_SERVICE_CREDIT_DUPLICATE);
    ZPY_CHECK("bound: publish / offence / no-credit refuse FULL",
              captured && zpy_bound_rr[0] == VCS_SERVICE_RECORD_FULL &&
                  zpy_bound_rr[1] == VCS_SERVICE_RECORD_FULL &&
                  zpy_bound_rr[2] == VCS_SERVICE_RECORD_FULL &&
                  zpy_bound_rr[3] == VCS_SERVICE_RECORD_FULL);
    return failures;
}

static int zpy_bound_trace_checks(bool captured, const char *log,
                                  const struct vcs_service_book *book,
                                  const char *events)
{
    int failures = 0;
    ZPY_CHECK("bound: the transition is logged once, no per-event error",
              captured &&
                  zpy_count(log, "service book full: event bound") == 1 &&
                  strstr(log, "event bound reached (") == NULL &&
                  strstr(log, "event id bound reached") == NULL);
    ZPY_CHECK("bound: nothing written, nothing inserted",
              book && zpy_events_count(events) == VCS_SERVICE_MAX_EVENTS &&
                  vcs_service_book_event_count(book) ==
                      VCS_SERVICE_MAX_EVENTS &&
                  vcs_service_book_key_count(book) == 1 &&
                  vcs_service_book_truncated(book));
    return failures;
}

static int zpy_bound_refuse_checks(const struct zpy_book_fx *fx,
                                   struct vcs_service_book *book,
                                   const char *events)
{
    char log[8192];
    zpy_bound_book = book;
    zpy_bound_fx = fx;
    bool captured = zpy_capture_stderr(zpy_bound_refuse_run, log,
                                       sizeof(log));
    int failures = zpy_bound_result_checks(captured);
    failures += zpy_bound_trace_checks(captured, log, book, events);
    return failures;
}

/* The directory itself is exactly at the bound: a fresh load sees a
 * complete book. Full is what the writer says, not the disk. */
static int zpy_bound_reload_checks(const struct zpy_book_fx *fx,
                                   const char *events)
{
    int failures = 0;
    struct vcs_service_book *book = vcs_service_book_load(fx->zcode_dir);
    ZPY_CHECK("bound: a reload of the untouched directory is complete",
              book && vcs_service_book_event_count(book) ==
                          VCS_SERVICE_MAX_EVENTS &&
                  !vcs_service_book_truncated(book) &&
                  zpy_events_count(events) == VCS_SERVICE_MAX_EVENTS);
    vcs_service_book_free(book);
    return failures;
}

static int t_book_bound(void)
{
    int failures = 0;
    struct zpy_book_fx fx;
    char events[4400];
    bool ready = zpy_bound_prepare(&fx, events, sizeof(events));
    ZPY_CHECK("bound: bound-1 wires prepared", ready);
    struct vcs_service_book *book =
        ready ? zpy_bound_book_at_bound(&fx) : NULL;
    ZPY_CHECK("bound: a book at the bound is complete, not truncated",
              book != NULL);
    if (book)
        failures += zpy_bound_refuse_checks(&fx, book, events);
    vcs_service_book_free(book);
    failures += zpy_bound_reload_checks(&fx, events);
    zpy_rm_rf(fx.zcode_dir);
    return failures;
}

/* `count` upload wires for `key`, brute-forced to ids starting with
 * 0x00: the smallest names in any directory that holds them, so which
 * wires survive an over-bound load is known before the load runs. */
static bool zpy_fill_uploads_first(const char *events, const uint8_t key[33],
                                   size_t count)
{
    size_t written = 0;
    for (uint32_t nonce = 0; written < count; nonce++) {
        uint8_t subject[32], wire[VCS_SERVICE_WIRE_BYTES], id[32];
        memset(subject, 0, sizeof(subject));
        zpy_wire_put64(subject, 0x5a5a0000u + nonce);
        zpy_wire_event(1, key, 0, subject, 1000 + written, 0, wire);
        zpy_wire_id(wire, id);
        if (id[0] != 0x00)
            continue;
        if (!zpy_wire_store(events, id, wire))
            return false;
        written++;
    }
    return true;
}

static struct vcs_service_book *zpy_over_book;
static const char *zpy_over_dir;

static void zpy_over_load_run(void)
{
    zpy_over_book = vcs_service_book_load(zpy_over_dir);
}

#define ZPY_OVER_EXTRA 5u /* wires past the bound, all with 0x00 ids */

static bool zpy_over_prepare(struct zpy_book_fx *fx, char *events,
                             size_t events_size)
{
    snprintf(fx->zcode_dir, sizeof(fx->zcode_dir),
             "test-tmp/zpy_bover_%ld/zcode", (long)getpid());
    zpy_rm_rf(fx->zcode_dir);
    zpy_pub(0xb1, fx->key_a);
    zpy_pub(0xb2, fx->key_b);
    snprintf(events, events_size, "%s/service/events", fx->zcode_dir);
    return zpy_mkdir_p(events) &&
           zpy_fill_offences(events, fx->key_a, VCS_SERVICE_MAX_EVENTS,
                             true) &&
           zpy_fill_uploads_first(events, fx->key_b, ZPY_OVER_EXTRA);
}

static int zpy_over_log_check(bool captured, const char *log)
{
    char line[160];
    snprintf(line, sizeof(line),
             "service book past its event bound %u: %zu event wires on disk, "
             "%zu loaded",
             VCS_SERVICE_MAX_EVENTS,
             (size_t)VCS_SERVICE_MAX_EVENTS + ZPY_OVER_EXTRA,
             (size_t)VCS_SERVICE_MAX_EVENTS);
    int failures = 0;
    ZPY_CHECK("bound over: one warning naming both counts",
              captured &&
                  zpy_count(log, "service book past its event bound") == 1 &&
                  strstr(log, line) != NULL);
    return failures;
}

/* The first (captured) load: exactly the bound, the known kept set. */
static int zpy_over_first_load_checks(const struct zpy_book_fx *fx,
                                      char dump_a[1024], char dump_b[1024],
                                      bool *captured)
{
    int failures = 0;
    char log[8192];
    zpy_over_dir = fx->zcode_dir;
    *captured = zpy_capture_stderr(zpy_over_load_run, log, sizeof(log));
    struct vcs_service_book *book = zpy_over_book;
    ZPY_CHECK("bound over: loads exactly the bound and says truncated",
              *captured && book &&
                  vcs_service_book_event_count(book) ==
                      VCS_SERVICE_MAX_EVENTS &&
                  vcs_service_book_truncated(book) &&
                  vcs_service_book_key_count(book) == 2);
    struct vcs_service_key_totals ka, kb;
    bool totals =
        book && vcs_service_key_totals(book, fx->key_a, 20000, &ka) &&
        vcs_service_key_totals(book, fx->key_b, 20000, &kb);
    ZPY_CHECK("bound over: the kept set is the smallest event ids",
              totals && ka.offence_total ==
                            VCS_SERVICE_MAX_EVENTS - ZPY_OVER_EXTRA &&
                  kb.verified_bytes_uploaded ==
                      1000 + 1001 + 1002 + 1003 + 1004);
    failures += zpy_over_log_check(*captured, log);
    if (book) {
        zpy_book_dump(book, fx->key_a, 20000, dump_a, 1024);
        zpy_book_dump(book, fx->key_b, 20000, dump_b, 1024);
    }
    vcs_service_book_free(book);
    return failures;
}

/* The second load runs uncaptured (its own single warning is expected on
 * the test's stderr) and must land on the same set, without writing. */
static int zpy_over_second_load_checks(const struct zpy_book_fx *fx,
                                       const char *events,
                                       const char *dump_a0,
                                       const char *dump_b0)
{
    int failures = 0;
    char dump_a[1024] = {0}, dump_b[1024] = {0};
    struct vcs_service_book *book = vcs_service_book_load(fx->zcode_dir);
    ZPY_CHECK("bound over: a second load keeps the same count, writes nothing",
              book && vcs_service_book_event_count(book) ==
                          VCS_SERVICE_MAX_EVENTS &&
                  vcs_service_book_truncated(book) &&
                  zpy_events_count(events) ==
                      VCS_SERVICE_MAX_EVENTS + ZPY_OVER_EXTRA);
    if (book) {
        zpy_book_dump(book, fx->key_a, 20000, dump_a, sizeof(dump_a));
        zpy_book_dump(book, fx->key_b, 20000, dump_b, sizeof(dump_b));
    }
    ZPY_CHECK("bound over: both keys' totals are identical across loads",
              dump_a0[0] != '\0' && dump_b0[0] != '\0' &&
                  strcmp(dump_a0, dump_a) == 0 &&
                  strcmp(dump_b0, dump_b) == 0);
    vcs_service_book_free(book);
    return failures;
}

static int zpy_over_status_checks(void); /* below, after zpy_cmd_init */

static int t_book_bound_over(void)
{
    int failures = 0;
    struct zpy_book_fx fx;
    char events[4400], dump_a[1024] = {0}, dump_b[1024] = {0};
    bool ready = zpy_over_prepare(&fx, events, sizeof(events));
    ZPY_CHECK("bound over: bound+k wires prepared",
              ready && zpy_events_count(events) ==
                           VCS_SERVICE_MAX_EVENTS + ZPY_OVER_EXTRA);
    bool captured = false;
    if (ready) {
        failures += zpy_over_first_load_checks(&fx, dump_a, dump_b,
                                               &captured);
        failures += zpy_over_status_checks();
    }
    failures += zpy_over_second_load_checks(&fx, events, dump_a, dump_b);
    zpy_rm_rf(fx.zcode_dir);
    return failures;
}


/* ── 5. the typed commands over fixture datadirs ────────────────────── */

struct zpy_cmd {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void zpy_cmd_init(struct zpy_cmd *c, const char *datadir)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    zcl_command_reply_init(&c->reply, "zcl.zcode_policy_test.v1");
    if (datadir)
        (void)json_push_kv_str(&c->input, "datadir", datadir);
}

static void zpy_cmd_free(struct zpy_cmd *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

/* The real status leaf against the over-bound directory that
 * t_book_bound_over leaves in place: the book block names the count, the
 * bound and the truncation. */
static int zpy_over_status_checks(void)
{
    int failures = 0;
    char datadir[4400], reply[4096];
    struct zpy_cmd c;
    snprintf(datadir, sizeof(datadir), "test-tmp/zpy_bover_%ld",
             (long)getpid());
    zpy_cmd_init(&c, datadir);
    zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
    const struct json_value *book = json_get(&c.reply.data, "book");
    if (book && json_write(book, reply, sizeof(reply)) > 0)
        printf("  zcode_policy: bound over: status book block %s\n", reply);
    ZPY_CHECK("bound over: zcode seed status names events, events_max and "
              "truncated",
              book &&
                  json_get_int(json_get(book, "events")) ==
                      (int64_t)VCS_SERVICE_MAX_EVENTS &&
                  json_get_int(json_get(book, "events_max")) ==
                      (int64_t)VCS_SERVICE_MAX_EVENTS &&
                  json_get_bool(json_get(book, "truncated")));
    zpy_cmd_free(&c);
    return failures;
}

/* Reward-ledger helpers (the test_zcode_rank pattern). */
static void zpy_facts(uint8_t seed, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(0xf0 - seed - i);
    if (out[0] == 0)
        out[0] = 0xaa;
}

static enum vcs_reward_enqueue_error zpy_auto(
    struct vcs_reward_ledger *l, uint8_t root_seed,
    const uint8_t contributor[33], enum vcs_reward_category cat,
    uint32_t points, uint8_t facts_seed, uint8_t id_out[32])
{
    uint8_t root[32], facts[32];
    zpy_root(root_seed, root);
    zpy_facts(facts_seed, facts);
    return vcs_reward_enqueue_auto(l, root, contributor, cat, points,
                                   facts, id_out);
}

static enum vcs_reward_commit_error zpy_settle(struct vcs_reward_ledger *l,
                                               int64_t day)
{
    struct vcs_reward_plan plan;
    if (!vcs_reward_plan_build(l, day, &plan))
        return VCS_REWARD_COMMIT_IO;
    uint8_t plan_id[32];
    memcpy(plan_id, plan.plan_id, 32);
    enum vcs_reward_plan_persist_error perr =
        vcs_reward_plan_persist(l, &plan);
    vcs_reward_plan_free(&plan);
    if (perr != VCS_REWARD_PLAN_PERSIST_OK &&
        perr != VCS_REWARD_PLAN_PERSIST_DUPLICATE)
        return VCS_REWARD_COMMIT_IO;
    struct vcs_reward_commit_result result;
    char detail[256];
    return vcs_reward_commit(l, plan_id, &result, detail, sizeof(detail));
}

/* One active key: verified up/down, one publish in the day-20000
 * week, one invalid-chunk offence, one no-credit fact; 150 settled
 * points make it an earned contributor. */
static int zpyc_fixture(const char *zcode_dir,
                        const uint8_t key[33])
{
    int failures = 0;
    uint8_t req1[32], req2[32], rel[32];
    zpy_root(0x31, req1);
    zpy_root(0x32, req2);
    zpy_root(0x33, rel);
    {
        struct vcs_service_book *book = vcs_service_book_load(zcode_dir);
        ZPY_CHECK("commands: book fixture",
                  book &&
                  vcs_service_credit_upload(book, key, req1, 3145728,
                                            20000) == VCS_SERVICE_CREDIT_OK &&
                  vcs_service_credit_download(book, key, req2, 1048576,
                                              20000) == VCS_SERVICE_CREDIT_OK &&
                  vcs_service_record_publish(book, key, rel, 20000) ==
                      VCS_SERVICE_RECORD_OK &&
                  vcs_service_record_offence(
                      book, key, VCS_POLICY_OFFENCE_INVALID_CHUNK,
                      20000) == VCS_SERVICE_RECORD_OK &&
                  vcs_service_record_no_credit(
                      book, key, VCS_POLICY_NO_CREDIT_ANNOUNCEMENT, 128,
                      20000) == VCS_SERVICE_RECORD_OK);
        vcs_service_book_free(book);
        struct vcs_reward_ledger *l = vcs_reward_ledger_load(zcode_dir);
        uint8_t id[32];
        ZPY_CHECK("commands: reward fixture settles",
                  l &&
                  zpy_auto(l, 0x41, key, VCS_REWARD_CATEGORY_NEW_PACKAGE,
                           150, 0x42, id) == VCS_REWARD_ENQUEUE_OK &&
                  zpy_settle(l, 20000) == VCS_REWARD_COMMIT_OK);
        vcs_reward_ledger_free(l);
    }
    return failures;
}

/* zcode seed status: the row resolves the tier from earned score +
 * the local ratio, with usage against allowances. */
static int zpyc_seed_status_row(const char *datadir)
{
    int failures = 0;
    struct zpy_cmd c;
    zpy_cmd_init(&c, datadir);
    (void)json_push_kv_int(&c.input, "day", 20000);
    zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    const struct json_value *r0 = rows ? json_at(rows, 0) : NULL;
    ZPY_CHECK("seed status: one row rendered",
              json_get_int(json_get(&c.reply.data, "rendered")) == 1 &&
              r0 != NULL);
    ZPY_CHECK("seed status: facts + tier resolved",
              r0 &&
              json_get_int(json_get(r0, "verified_bytes_uploaded")) ==
                  3145728 &&
              json_get_int(json_get(r0, "verified_bytes_downloaded")) ==
                  1048576 &&
              json_get_int(json_get(r0, "ratio_milli")) == 3000 &&
              json_get_int(json_get(r0, "earned_score")) == 150 &&
              strcmp(json_get_str(json_get(r0, "tier")),
                     "earned-contributor") == 0);
    zpy_cmd_free(&c);
    return failures;
}

/* Usage vs allowances, and the book totals, in the same reply. */
static int zpyc_seed_status_usage(const char *datadir)
{
    int failures = 0;
    struct zpy_cmd c;
    zpy_cmd_init(&c, datadir);
    (void)json_push_kv_int(&c.input, "day", 20000);
    zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
    const struct json_value *rows = json_get(&c.reply.data, "rows");
    const struct json_value *r0 = rows ? json_at(rows, 0) : NULL;
    const struct json_value *usage =
        r0 ? json_get(r0, "usage") : NULL;
    const struct json_value *allow =
        r0 ? json_get(r0, "allowances") : NULL;
    ZPY_CHECK("seed status: usage vs allowances",
              usage && allow &&
              json_get_int(json_get(usage, "publishes_this_week")) ==
                  1 &&
              json_get_int(json_get(usage, "offence_total")) == 1 &&
              json_get_int(json_get(allow, "publish_per_week")) == 4 &&
              json_get_int(json_get(allow, "pin_allowance_bytes")) ==
                  (int64_t)(UINT64_C(256) * 1024u * 1024u));
    const struct json_value *bookj = json_get(&c.reply.data, "book");
    ZPY_CHECK("seed status: book totals",
              bookj &&
              json_get_int(json_get(bookj, "keys")) == 1 &&
              json_get_int(json_get(bookj, "corrupt_wires")) == 0 &&
              json_get_int(json_get(bookj, "no_credit_bytes")) == 128);
    zpy_cmd_free(&c);
    return failures;
}


/* The policy table, the never-credit list, and the locality note are
 * explicit in the same reply. */
static int zpyc_seed_status_policy(const char *datadir)
{
    int failures = 0;
    struct zpy_cmd c;
    zpy_cmd_init(&c, datadir);
    (void)json_push_kv_int(&c.input, "day", 20000);
    zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
    const struct json_value *table =
        json_get(&c.reply.data, "policy_table");
    const struct json_value *thresholds =
        table ? json_get(table, "thresholds") : NULL;
    ZPY_CHECK("seed status: the policy table is explicit",
              thresholds &&
              json_get_int(json_get(thresholds,
                                    "earned_contributor_min_score")) ==
                  100 &&
              json_get_int(json_get(&c.reply.data, "week_start")) ==
                  19996);
    const struct json_value *nc =
        json_get(&c.reply.data, "never_earns_credit");
    ZPY_CHECK("seed status: the never-credit list is explicit",
              nc && json_at(nc, 5) != NULL && json_at(nc, 6) == NULL);
    ZPY_CHECK("seed status: the locality note names no-global-mint",
              strstr(json_get_str(
                         json_get(&c.reply.data, "locality_note")),
                     "no global ZCODE mint") != NULL);
    zpy_cmd_free(&c);
    return failures;
}

static int zpyc_seed_status_main(const char *datadir, const uint8_t key[33])
{
    (void)key;
    int failures = 0;
    failures += zpyc_seed_status_row(datadir);
    failures += zpyc_seed_status_usage(datadir);
    failures += zpyc_seed_status_policy(datadir);
    return failures;
}

/* The pubkey filter adds the per-kind breakdowns; a bad key names the
 * input failure. */
static int zpyc_seed_status_filtered(const char *datadir,
                                     const uint8_t key[33])
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpy_cmd_init(&c, datadir);
        char hex[67];
        zpy_hex_enc(key, 33, hex);
        (void)json_push_kv_str(&c.input, "pubkey", hex);
        (void)json_push_kv_int(&c.input, "day", 20000);
        zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
        const struct json_value *rows = json_get(&c.reply.data, "rows");
        const struct json_value *r0 = rows ? json_at(rows, 0) : NULL;
        const struct json_value *offs =
            r0 ? json_get(r0, "offences_by_kind") : NULL;
        const struct json_value *ncs =
            r0 ? json_get(r0, "no_credit_events_by_kind") : NULL;
        ZPY_CHECK("seed status: filtered detail names kinds",
                  json_get_bool(json_get(&c.reply.data, "key_known")) &&
                  offs &&
                  json_get_int(json_get(offs, "invalid-chunk")) == 1 &&
                  json_get_int(json_get(offs, "duplicate-request")) == 0 &&
                  ncs &&
                  json_get_int(json_get(ncs, "announcement-bytes")) == 1);
        zpy_cmd_free(&c);
    }
    {
        struct zpy_cmd c;
        zpy_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "pubkey", "zz");
        zcl_native_handle_zcode_seed_status(&c.request, &c.reply);
        ZPY_CHECK("seed status: BAD_PUBKEY names the input failure",
                  strcmp(c.reply.error.code, "BAD_PUBKEY") == 0);
        zpy_cmd_free(&c);
    }
    return failures;
}

/* zcode seed ratio: the computation is stated explicitly. */
static int zpyc_seed_ratio(const char *datadir)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpy_cmd_init(&c, datadir);
        zcl_native_handle_zcode_seed_ratio(&c.request, &c.reply);
        const struct json_value *rows = json_get(&c.reply.data, "rows");
        const struct json_value *r0 = rows ? json_at(rows, 0) : NULL;
        ZPY_CHECK("seed ratio: rows + explicit computation",
                  r0 &&
                  json_get_int(json_get(r0, "ratio_milli")) == 3000 &&
                  json_get_int(json_get(r0, "no_credit_bytes")) == 128 &&
                  json_get_bool(json_get(&c.reply.data, "verified_only")) &&
                  strstr(json_get_str(json_get(&c.reply.data,
                                               "computed_as")),
                         "verified_bytes_uploaded * 1000") != NULL &&
                  json_get(&c.reply.data, "never_earns_credit") != NULL &&
                  strstr(json_get_str(json_get(&c.reply.data,
                                               "locality_note")),
                         "no global ZCODE mint") != NULL);
        zpy_cmd_free(&c);
    }
    return failures;
}

static int t_seed_commands(void)
{
    int failures = 0;
    char datadir[4400], zcode_dir[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zpy_cmd_%ld",
             (long)getpid());
    snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", datadir);
    zpy_rm_rf(datadir);
    ZPY_CHECK("commands: datadir created", zpy_mkdir_p(zcode_dir));

    uint8_t key[33];
    zpy_pub(0x61, key);
    failures += zpyc_fixture(zcode_dir, key);
    failures += zpyc_seed_status_main(datadir, key);
    failures += zpyc_seed_status_filtered(datadir, key);
    failures += zpyc_seed_ratio(datadir);
    zpy_rm_rf(datadir);
    return failures;
}


/* ── 6. storage status + the pin allowance against a REAL store ─────── */

/* Write <dir>/<path> content and add it to the manifest with the real
 * chunk hash (the test_zcode_publish pattern). */
static bool zpy_add_file(struct vcs_package_manifest *m, const char *dir,
                         const char *path, const char *content)
{
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", dir, path);
    const char *slash = strrchr(path, '/');
    if (slash) {
        char parent[1024];
        snprintf(parent, sizeof(parent), "%s/%.*s", dir,
                 (int)(slash - path), path);
        (void)mkdir(parent, 0700); /* EEXIST is fine */
    }
    FILE *f = fopen(full, "wb");
    if (!f)
        return false;
    size_t len = strlen(content);
    bool wrote = fwrite(content, 1, len, f) == len;
    fclose(f);
    if (!wrote)
        return false;
    uint8_t hash[32];
    if (!vcs_package_chunk_hash((const uint8_t *)content, len, hash))
        return false;
    return vcs_package_manifest_add(m, path, VCS_PACKAGE_MODE_FILE, len,
                                    hash, 1);
}

/* No store: honest zero view without creating one. */
static int zpys_absent_store(const char *datadir)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpy_cmd_init(&c, datadir);
        zcl_native_handle_zcode_storage_status(&c.request, &c.reply);
        const struct json_value *pools = json_get(&c.reply.data, "pools");
        const struct json_value *pins =
            pools ? json_get(pools, "pins") : NULL;
        const struct json_value *view =
            json_get(&c.reply.data, "policy_view");
        const struct json_value *tiers =
            view ? json_get(view, "tiers") : NULL;
        const struct json_value *nu =
            tiers ? json_get(tiers, "new-user") : NULL;
        ZPY_CHECK("storage: absent store reports honestly",
                  !json_get_bool(json_get(&c.reply.data,
                                          "store_present")) &&
                  pins &&
                  json_get_int(json_get(pins, "budget_bytes")) ==
                      2147483648LL /* 10 GiB * 2/10 */ &&
                  json_get_int(json_get(pins, "used_bytes")) == 0 &&
                  nu &&
                  json_get_int(json_get(nu, "pin_allowance_bytes")) == 0);
        zpy_cmd_free(&c);
        struct stat st;
        char zcode_dir[4400];
        snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", datadir);
        ZPY_CHECK("storage: the read did not create a store",
                  stat(zcode_dir, &st) != 0);
    }
    return failures;
}

/* A real store with one pinned package: the PINS pool usage feeds
 * the policy view, and the pure pin gate composes with it. */
static int zpys_store_fixture(const char *datadir,
                              struct vcs_package_manifest *m,
                              uint8_t **wire, uint64_t *pins_used)
{
    int failures = 0;
    char pkgdir[4400];
    snprintf(pkgdir, sizeof(pkgdir), "%s/pkg", datadir);
    vcs_package_manifest_init(m);
    ZPY_CHECK("storage: package fixture builds",
              zpy_mkdir_p(pkgdir) &&
              zpy_add_file(m, pkgdir, "LICENSE",
                           "MIT License\n\nPermission is hereby granted.\n") &&
              zpy_add_file(m, pkgdir, "src/ring.c",
                           "int ring_push(void) { return 0; }\n"));
    size_t wire_len = 0;
    uint8_t root[32];
    ZPY_CHECK("storage: manifest serializes",
              vcs_package_manifest_serialize(m, wire, &wire_len) &&
              vcs_package_manifest_root(m, root));
    struct vcs_package_store *store =
        vcs_package_store_open(datadir,
                               VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    ZPY_CHECK("storage: store opens", store != NULL);
    uint8_t stored_root[32];
    ZPY_CHECK("storage: manifest admitted",
              store &&
              vcs_package_store_put_manifest(store, *wire, wire_len,
                                             stored_root) ==
                  VCS_PACKAGE_STORE_OK &&
              memcmp(stored_root, root, 32) == 0);
    bool chunks_ok = true;
    for (size_t i = 0; store && i < m->count; i++) {
        const struct vcs_package_file *f = &m->files[i];
        char full[1024];
        snprintf(full, sizeof(full), "%s/%s", pkgdir, f->path);
        FILE *ff = fopen(full, "rb");
        if (!ff) {
            chunks_ok = false;
            break;
        }
        uint8_t buf[256];
        size_t len = fread(buf, 1, sizeof(buf), ff);
        fclose(ff);
        if (vcs_package_store_put_chunk(store, root, f->path, 0, buf,
                                        len) != VCS_PACKAGE_STORE_OK)
            chunks_ok = false;
    }
    ZPY_CHECK("storage: chunks admitted (package complete)", chunks_ok);
    ZPY_CHECK("storage: operator pin succeeds",
              store &&
              vcs_package_store_pin(store, root, true) ==
                  VCS_PACKAGE_STORE_OK);
    *pins_used =
        store ? vcs_package_store_pool_usage(store,
                                             VCS_PACKAGE_STORE_POOL_PINS)
              : 0;
    ZPY_CHECK("storage: the PINS pool carries the package bytes",
              *pins_used > 0);
    if (store)
        vcs_package_store_close(store);
    return failures;
}

/* The pin-allowance gate against the REAL pool usage: a new user is
 * denied naming the rule; a contributor pins within the allowance. */
static int zpys_pin_gate(uint64_t pins_used)
{
    int failures = 0;
    struct vcs_policy_decision d =
        vcs_policy_check_pin(VCS_POLICY_TIER_NEW_USER, pins_used, 1);
    ZPY_CHECK("storage: a new user's pin request names the rule",
              !d.allow &&
              strcmp(d.rule, "pin-allowance-exceeded") == 0);
    ZPY_CHECK("storage: contributor pin within the allowance is allowed",
              vcs_policy_check_pin(VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                                   pins_used, 1024).allow &&
              !vcs_policy_check_pin(VCS_POLICY_TIER_EARNED_CONTRIBUTOR,
                                    pins_used,
                                    UINT64_C(256) * 1024u * 1024u).allow);
    return failures;
}

/* The live command view carries the real PINS pool usage. */
static int zpys_live_view(const char *datadir, uint64_t pins_used)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpy_cmd_init(&c, datadir);
        zcl_native_handle_zcode_storage_status(&c.request, &c.reply);
        const struct json_value *pools = json_get(&c.reply.data, "pools");
        const struct json_value *pins =
            pools ? json_get(pools, "pins") : NULL;
        const struct json_value *view =
            json_get(&c.reply.data, "policy_view");
        ZPY_CHECK("storage: live pool usage in the policy view",
                  json_get_bool(json_get(&c.reply.data,
                                         "store_present")) &&
                  pins &&
                  json_get_int(json_get(pins, "used_bytes")) ==
                      (int64_t)pins_used &&
                  view &&
                  json_get_int(json_get(view, "pins_pool_used_bytes")) ==
                      (int64_t)pins_used);
        zpy_cmd_free(&c);
    }
    return failures;
}

static int t_storage_commands(void)
{
    int failures = 0;

    char datadir[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zpy_store_%ld",
             (long)getpid());
    zpy_rm_rf(datadir);
    ZPY_CHECK("storage: datadir created", zpy_mkdir_p(datadir));

    failures += zpys_absent_store(datadir);
    struct vcs_package_manifest m;
    uint8_t *wire = NULL;
    uint64_t pins_used = 0;
    failures += zpys_store_fixture(datadir, &m, &wire, &pins_used);
    failures += zpys_pin_gate(pins_used);
    failures += zpys_live_view(datadir, pins_used);
    free(wire);
    vcs_package_manifest_free(&m);
    zpy_rm_rf(datadir);
    return failures;
}

/* ── 7. the publish-frequency gate through the commit command ─────────
 * Full signed-release fixtures (the test_zcode_publish pattern). */

static bool zpyf_keypair(uint8_t seed, struct privkey *sk,
                         struct pubkey *pk)
{
    memset(sk->vch, seed, 32);
    sk->fValid = true;
    sk->fCompressed = true;
    return privkey_get_pubkey(sk, pk) &&
           pk->size == COMPRESSED_PUBLIC_KEY_SIZE;
}

static bool zpyf_sign(struct vcs_package_release *r, struct privkey *sk)
{
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(r, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 hash;
    memcpy(hash.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(sk, &hash, compact))
        return false;
    memcpy(r->signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    return true;
}

static bool zpyf_t1_reward(char *out, size_t out_size)
{
    const struct chain_params *params = chain_params_get();
    if (!params)
        return false;
    size_t pubkey_len = 0;
    size_t script_len = 0;
    const unsigned char *pubkey_prefix =
        chain_params_base58_prefix(params, B58_PUBKEY_ADDRESS, &pubkey_len);
    const unsigned char *script_prefix =
        chain_params_base58_prefix(params, B58_SCRIPT_ADDRESS, &script_len);
    if (!pubkey_prefix || !script_prefix)
        return false;
    struct tx_destination dest;
    dest.type = DEST_KEY_ID;
    memset(dest.id.key.id.data, 0x33, 20);
    return encode_destination(&dest, pubkey_prefix, pubkey_len,
                              script_prefix, script_len, out, out_size);
}

static char *zpyf_hex(const uint8_t *data, size_t len)
{
    static const char hexd[] = "0123456789abcdef";
    char *out = malloc(2 * len + 1);
    if (!out)
        return NULL;
    for (size_t i = 0; i < len; i++) {
        out[2 * i]     = hexd[(data[i] >> 4) & 0xf];
        out[2 * i + 1] = hexd[data[i] & 0xf];
    }
    out[2 * len] = '\0';
    return out;
}

struct zpyf_pkg {
    struct vcs_package_manifest manifest;
    uint8_t *wire;
    size_t wire_len;
    uint8_t root[32];
    char *manifest_hex;  /* malloc */
    char *recipe_hex;    /* malloc */
    uint8_t *recipe_wire; /* malloc: the local publication takes raw wires */
    size_t recipe_wire_len;
    uint8_t recipe_root[32];
};

static void zpyf_pkg_free(struct zpyf_pkg *p)
{
    vcs_package_manifest_free(&p->manifest);
    free(p->wire);
    free(p->manifest_hex);
    free(p->recipe_hex);
    free(p->recipe_wire);
    p->wire = NULL;
    p->manifest_hex = NULL;
    p->recipe_hex = NULL;
    p->recipe_wire = NULL;
}

/* A valid package variant (LICENSE + include/zpy.h + src/zpy.c; the
 * variant byte changes the source, hence the root) with its declarative
 * recipe (slice 5: the envelope commits its root). */
static bool zpyf_make_pkg(struct zpyf_pkg *p, const char *dir,
                          unsigned variant)
{
    memset(p, 0, sizeof(*p));
    vcs_package_manifest_init(&p->manifest);
    (void)zpy_mkdir_p(dir);
    char src[160];
    snprintf(src, sizeof(src),
             "#include \"zpy.h\"\nint zpy_push(void) { return %u; }\n",
             variant);
    if (!zpy_add_file(&p->manifest, dir, "LICENSE",
                      "MIT License\n\nPermission is hereby granted.\n") ||
        !zpy_add_file(&p->manifest, dir, "include/zpy.h",
                      "#pragma once\nstruct zpy { unsigned head, tail; };\n") ||
        !zpy_add_file(&p->manifest, dir, "src/zpy.c", src))
        return false;
    if (!vcs_package_manifest_serialize(&p->manifest, &p->wire,
                                        &p->wire_len) ||
        !vcs_package_manifest_root(&p->manifest, p->root))
        return false;
    p->manifest_hex = zpyf_hex(p->wire, p->wire_len);
    if (!p->manifest_hex)
        return false;

    struct vcs_package_recipe r;
    vcs_package_recipe_init(&r);
    bool ok = vcs_package_recipe_add_header(&r, "include/zpy.h", NULL) &&
              vcs_package_recipe_add_include_dir(&r, "include", NULL) &&
              vcs_package_recipe_add_source(&r, "src/zpy.c", NULL) &&
              vcs_package_recipe_add_define(&r, "ZCL_FIXTURE=1", NULL) &&
              vcs_package_recipe_add_library(&r, VCS_PACKAGE_RECIPE_LIB_LIBC,
                                             NULL);
    vcs_package_recipe_set_test_limits(&r, 0, 60,
                                       UINT64_C(64) * 1024u * 1024u);
    uint8_t *rwire = NULL;
    size_t rwire_len = 0;
    if (ok)
        ok = vcs_package_recipe_root(&r, p->recipe_root) ==
                 VCS_PACKAGE_RECIPE_OK &&
             vcs_package_recipe_serialize(&r, &rwire, &rwire_len) ==
                 VCS_PACKAGE_RECIPE_OK;
    vcs_package_recipe_free(&r);
    if (!ok) {
        free(rwire);
        return false;
    }
    p->recipe_hex = zpyf_hex(rwire, rwire_len);
    p->recipe_wire = rwire;
    p->recipe_wire_len = rwire_len;
    return p->recipe_hex != NULL;
}

static bool zpyf_release(struct vcs_package_release *r, uint8_t key_seed,
                         uint64_t sequence, const char *name,
                         const struct zpyf_pkg *pkg)
{
    memset(r, 0, sizeof(*r));
    struct privkey sk;
    struct pubkey pk;
    if (!zpyf_keypair(key_seed, &sk, &pk))
        return false;
    r->schema_version = VCS_PACKAGE_RELEASE_VERSION;
    snprintf(r->name, sizeof(r->name), "%s", name);
    snprintf(r->semver, sizeof(r->semver), "1.0.0");
    memcpy(r->package_root, pkg->root, 32);
    r->has_parent = false;
    memcpy(r->publisher_pubkey, pk.vch, COMPRESSED_PUBLIC_KEY_SIZE);
    r->publisher_sequence = sequence;
    if (!zpyf_t1_reward(r->reward_address, sizeof(r->reward_address)))
        return false;
    snprintf(r->license, sizeof(r->license), "MIT");
    memcpy(r->recipe_root, pkg->recipe_root, 32);
    r->has_znam = false;
    if (!vcs_package_accept_chain_id(r->chain_id, sizeof(r->chain_id)))
        return false;
    return zpyf_sign(r, &sk);
}

/* Run zcode.package.publish.commit for one candidate at one day. The
 * release hex is malloc'd; the caller frees it. */
static void zpyf_command(struct zpy_cmd *c, const char *datadir,
                         const struct zpyf_pkg *pkg,
                         const struct vcs_package_release *release,
                         const char *pkgdir, int64_t day,
                         zcl_command_handler_fn handler)
{
    uint8_t *rwire = NULL;
    size_t rwire_len = 0;
    char *release_hex = NULL;
    if (vcs_package_release_serialize(release, &rwire, &rwire_len) == VCS_PACKAGE_RELEASE_OK)
        release_hex = zpyf_hex(rwire, rwire_len);
    free(rwire);
    zpy_cmd_init(c, datadir);
    if (release_hex) (void)json_push_kv_str(&c->input, "release_hex", release_hex);
    (void)json_push_kv_str(&c->input, "manifest_hex", pkg->manifest_hex);
    (void)json_push_kv_str(&c->input, "recipe_hex", pkg->recipe_hex);
    (void)json_push_kv_str(&c->input, "dir", pkgdir);
    (void)json_push_kv_int(&c->input, "day", day);
    handler(&c->request, &c->reply);
    free(release_hex);
}

#define zpyf_commit(c, d, p, r, dir, day) \
    zpyf_command(c, d, p, r, dir, day, zcl_native_handle_zcode_package_publish_commit)
#define zpyf_plan(c, d, p, r, dir, day) \
    zpyf_command(c, d, p, r, dir, day, zcl_native_handle_zcode_package_publish_plan)

struct zpyf_gate {
    uint8_t key_seed;
    char datadir[4400];
    char zcode_dir[4400];
    char pkg1[4400], pkg2[4400], pkg3[4400], pkg4[4400], pkg5[4400],
        pkg6[4400];
    uint8_t pub[33];
    struct zpyf_pkg p1, p2, p3, p4, p5, p6;
    struct vcs_package_release r1, r2, r3, r4, r5, r6;
};

static int zpyf_gate_setup(struct zpyf_gate *g)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    snprintf(g->datadir, sizeof(g->datadir), "test-tmp/zpy_gate_%ld",
             (long)getpid());
    snprintf(g->zcode_dir, sizeof(g->zcode_dir), "%s/zcode", g->datadir);
    zpy_rm_rf(g->datadir);
    ZPY_CHECK("gate: datadir created", zpy_mkdir_p(g->zcode_dir));

    g->key_seed = 0x41;
    {
        struct privkey sk;
        struct pubkey pk;
        ZPY_CHECK("gate: publisher key derives",
                  zpyf_keypair(g->key_seed, &sk, &pk));
        memcpy(g->pub, pk.vch, 33);
    }
    return failures;
}

static int zpyf_bad_day(const char *datadir)
{
    int failures = 0;
    const zcl_command_handler_fn handlers[] = {
        zcl_native_handle_zcode_package_publish_plan,
        zcl_native_handle_zcode_package_publish_commit,
    };
    for (size_t h = 0; h < sizeof(handlers) / sizeof(handlers[0]); h++) {
        for (int kind = 0; kind < 2; kind++) {
            struct zpy_cmd c;
            struct json_value value;
            zpy_cmd_init(&c, datadir);
            json_init(&value);
            if (kind == 0) json_set_null(&value);
            else json_set_bool(&value, true);
            (void)json_push_kv(&c.input, "day", &value);
            handlers[h](&c.request, &c.reply);
            ZPY_CHECK("gate: malformed day is refused before mutation",
                      strcmp(c.reply.error.code, "INVALID_DAY") == 0 &&
                      !c.reply.error.mutated);
            json_free(&value);
            zpy_cmd_free(&c);
        }
    }
    return failures;
}

/* A new user's FIRST publish in the week commits; the reply carries
 * the policy block (tier new-user, 1 publish this week). */
static int zpyf_gate_first_publish(struct zpyf_gate *g)
{
    int failures = 0;
    snprintf(g->pkg1, sizeof(g->pkg1), "%s/pkg1", g->datadir);
    failures += zpyf_bad_day(g->datadir);
    ZPY_CHECK("gate: candidate 1 builds",
              zpyf_make_pkg(&g->p1, g->pkg1, 1) &&
              zpyf_release(&g->r1, g->key_seed, 1, "zpy/ring1", &g->p1));
    {
        struct zpy_cmd c;
        zpyf_plan(&c, g->datadir, &g->p1, &g->r1, g->pkg1, 20000);
        ZPY_CHECK("gate: first plan is ready without consuming quota",
                  json_get_bool(json_get(&c.reply.data, "valid")) &&
                  json_get_bool(json_get(&c.reply.data, "ready_to_commit")) &&
                  !c.reply.error.mutated);
        zpy_cmd_free(&c);
    }
    {
        struct zpy_cmd c;
        zpyf_commit(&c, g->datadir, &g->p1, &g->r1, g->pkg1, 20000);
        const struct json_value *pol = json_get(&c.reply.data, "policy");
        ZPY_CHECK("gate: the first publish commits",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "committed") == 0 && c.reply.error.mutated);
        ZPY_CHECK("gate: the policy block reports the new-user tier",
                  pol &&
                  strcmp(json_get_str(json_get(pol, "tier")),
                         "new-user") == 0 &&
                  json_get_int(json_get(pol, "publishes_this_week")) == 1 &&
                  json_get_int(json_get(pol, "publish_per_week")) == 1 &&
                  json_get_bool(json_get(pol, "policy_recorded")));
        zpy_cmd_free(&c);
    }
    return failures;
}

/* Idempotent recommit of the SAME release: acceptance classifies
 * DUPLICATE, the gate is skipped, and the result stays "duplicate"
 * even though the week's allowance is now exhausted. */
static int zpyf_gate_duplicate(struct zpyf_gate *g)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpyf_plan(&c, g->datadir, &g->p1, &g->r1, g->pkg1, 20000);
        ZPY_CHECK("gate: duplicate plan skips quota",
                  json_get_bool(json_get(&c.reply.data, "valid")) &&
                  json_get_bool(json_get(&c.reply.data, "ready_to_commit")) &&
                  !json_get(&c.reply.data, "policy_code"));
        zpy_cmd_free(&c);
    }
    {
        struct zpy_cmd c;
        zpyf_commit(&c, g->datadir, &g->p1, &g->r1, g->pkg1, 20000);
        ZPY_CHECK("gate: recommit stays an idempotent duplicate (gate "
                  "skipped)",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "duplicate") == 0 && !c.reply.error.mutated);
        zpy_cmd_free(&c);
    }
    return failures;
}

/* The SECOND distinct publish in the same ISO week is rejected
 * naming the exact rule (the free allowance is 1/week). */
static int zpyf_gate_second_rejected(struct zpyf_gate *g)
{
    int failures = 0;
    snprintf(g->pkg2, sizeof(g->pkg2), "%s/pkg2", g->datadir);
    ZPY_CHECK("gate: candidate 2 builds",
              zpyf_make_pkg(&g->p2, g->pkg2, 2) &&
              zpyf_release(&g->r2, g->key_seed, 2, "zpy/ring2", &g->p2));
    {
        struct zpy_cmd c;
        zpyf_plan(&c, g->datadir, &g->p2, &g->r2, g->pkg2, 20001);
        const char *code = json_get_str(json_get(&c.reply.data, "policy_code"));
        const char *evidence = json_get_str(json_get(&c.reply.data, "policy_evidence"));
        ZPY_CHECK("gate: second plan remains valid but names quota refusal",
                  json_get_bool(json_get(&c.reply.data, "valid")) &&
                  !json_get_bool(json_get(&c.reply.data, "ready_to_commit")) &&
                  json_get_str(json_get(&c.reply.data, "plan_token")) &&
                  code && strcmp(code, "PUBLISH_FREQUENCY_LIMIT") == 0 &&
                  evidence && strstr(evidence, "publish-frequency-limit") &&
                  !c.reply.error.mutated);
        zpy_cmd_free(&c);
    }
    {
        struct zpy_cmd c;
        zpyf_commit(&c, g->datadir, &g->p2, &g->r2, g->pkg2, 20001);
        ZPY_CHECK("gate: the 2nd publish in a week names the rule",
                  strcmp(c.reply.error.code, "PUBLISH_FREQUENCY_LIMIT") ==
                      0 &&
                  strstr(c.reply.error.evidence,
                         "publish-frequency-limit") != NULL &&
                  strstr(c.reply.error.evidence, "new-user") != NULL);
        zpy_cmd_free(&c);
    }
    return failures;
}

/* The NEXT ISO week allows the same candidate (a rate limit, never
 * a permanent denial). */
static int zpyf_gate_next_week(struct zpyf_gate *g)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpyf_plan(&c, g->datadir, &g->p2, &g->r2, g->pkg2, 20007);
        ZPY_CHECK("gate: next week plan is ready",
                  json_get_bool(json_get(&c.reply.data, "valid")) &&
                  json_get_bool(json_get(&c.reply.data, "ready_to_commit")) &&
                  !c.reply.error.mutated);
        zpy_cmd_free(&c);
    }
    {
        struct zpy_cmd c;
        zpyf_commit(&c, g->datadir, &g->p2, &g->r2, g->pkg2, 20007);
        ZPY_CHECK("gate: the next ISO week publishes the same candidate",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "committed") == 0);
        zpy_cmd_free(&c);
    }
    return failures;
}

/* Earn 100 settled points → the tier becomes earned-contributor
 * (4 publishes/week) — the tier transition moves the gate. */
static int zpyf_gate_reward_settle(struct zpyf_gate *g)
{
    int failures = 0;
    {
        struct vcs_reward_ledger *l =
            vcs_reward_ledger_load(g->zcode_dir);
        uint8_t id[32];
        ZPY_CHECK("gate: the publisher's reward settles",
                  l &&
                  zpy_auto(l, 0x44, g->pub,
                           VCS_REWARD_CATEGORY_NEW_PACKAGE,
                           100, 0x45, id) == VCS_REWARD_ENQUEUE_OK &&
                  zpy_settle(l, 19990) == VCS_REWARD_COMMIT_OK);
        vcs_reward_ledger_free(l);
    }
    return failures;
}

static int zpyf_gate_build_3_6(struct zpyf_gate *g)
{
    int failures = 0;
    snprintf(g->pkg3, sizeof(g->pkg3), "%s/pkg3", g->datadir);
    snprintf(g->pkg4, sizeof(g->pkg4), "%s/pkg4", g->datadir);
    snprintf(g->pkg5, sizeof(g->pkg5), "%s/pkg5", g->datadir);
    snprintf(g->pkg6, sizeof(g->pkg6), "%s/pkg6", g->datadir);
    ZPY_CHECK("gate: candidates 3-6 build",
              zpyf_make_pkg(&g->p3, g->pkg3, 3) &&
              zpyf_release(&g->r3, g->key_seed, 3, "zpy/ring3", &g->p3) &&
              zpyf_make_pkg(&g->p4, g->pkg4, 4) &&
              zpyf_release(&g->r4, g->key_seed, 4, "zpy/ring4", &g->p4) &&
              zpyf_make_pkg(&g->p5, g->pkg5, 5) &&
              zpyf_release(&g->r5, g->key_seed, 5, "zpy/ring5", &g->p5) &&
              zpyf_make_pkg(&g->p6, g->pkg6, 6) &&
              zpyf_release(&g->r6, g->key_seed, 6, "zpy/ring6", &g->p6));
    return failures;
}

static int zpyf_gate_contributor_week(struct zpyf_gate *g)
{
    int failures = 0;
    {
        struct zpy_cmd c;
        zpyf_commit(&c, g->datadir, &g->p3, &g->r3, g->pkg3, 20007);
        const struct json_value *pol = json_get(&c.reply.data, "policy");
        ZPY_CHECK("gate: contributor tier publishes #2 of the week",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "committed") == 0 && pol &&
                  strcmp(json_get_str(json_get(pol, "tier")),
                         "earned-contributor") == 0 &&
                  json_get_int(json_get(pol, "publish_per_week")) == 4);
        zpy_cmd_free(&c);
        zpyf_commit(&c, g->datadir, &g->p4, &g->r4, g->pkg4, 20008);
        ZPY_CHECK("gate: contributor tier publishes #3",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "committed") == 0);
        zpy_cmd_free(&c);
        zpyf_commit(&c, g->datadir, &g->p5, &g->r5, g->pkg5, 20009);
        ZPY_CHECK("gate: contributor tier publishes #4 (the allowance)",
                  strcmp(json_get_str(json_get(&c.reply.data, "result")),
                         "committed") == 0);
        zpy_cmd_free(&c);
        zpyf_commit(&c, g->datadir, &g->p6, &g->r6, g->pkg6, 20009);
        ZPY_CHECK("gate: #5 in the week names the rule at the "
                  "contributor tier",
                  strcmp(c.reply.error.code, "PUBLISH_FREQUENCY_LIMIT") ==
                      0 &&
                  strstr(c.reply.error.evidence,
                         "publish-frequency-limit") != NULL &&
                  strstr(c.reply.error.evidence,
                         "earned-contributor") != NULL &&
                  strstr(c.reply.error.evidence, "allowance=4") != NULL);
        zpy_cmd_free(&c);
    }
    return failures;
}

/* The persisted facts agree: the service book holds exactly the 5
 * published events (r1..r5), never the rejected r6. */
static int zpyf_gate_persisted(struct zpyf_gate *g)
{
    int failures = 0;
    {
        struct vcs_service_book *book =
            vcs_service_book_load(g->zcode_dir);
        struct vcs_service_key_totals kt;
        ZPY_CHECK("gate: the service book holds exactly the published "
                  "events",
                  book &&
                  vcs_service_key_totals(book, g->pub, 20009, &kt) &&
                  kt.publish_events == 5 && kt.publishes_this_week == 4 &&
                  vcs_service_key_totals(book, g->pub, 20000, &kt) &&
                  kt.publishes_this_week == 1);
        vcs_service_book_free(book);
    }
    return failures;
}

static int t_publish_gate(void)
{
    int failures = 0;
    struct zpyf_gate g;
    memset(&g, 0, sizeof(g));
    failures += zpyf_gate_setup(&g);
    failures += zpyf_gate_first_publish(&g);
    failures += zpyf_gate_duplicate(&g);
    failures += zpyf_gate_second_rejected(&g);
    failures += zpyf_gate_next_week(&g);
    failures += zpyf_gate_reward_settle(&g);
    failures += zpyf_gate_build_3_6(&g);
    failures += zpyf_gate_contributor_week(&g);
    failures += zpyf_gate_persisted(&g);
    zpyf_pkg_free(&g.p1);
    zpyf_pkg_free(&g.p2);
    zpyf_pkg_free(&g.p3);
    zpyf_pkg_free(&g.p4);
    zpyf_pkg_free(&g.p5);
    zpyf_pkg_free(&g.p6);
    zpy_rm_rf(g.datadir);
    return failures;
}

/* ── 7b. the owner's own local step is not throttled by the week ──────
 * app.seed and bundle.sign publish through the local composition with
 * owner_local set in C. That skips only the weekly allowance check: the
 * publish is still recorded, so a later unflagged publish in the same
 * week is still refused, and no input key can set the flag. */

/* Monday, Wednesday and Friday of one ISO week (day 20101 is a Monday). */
#define ZPYF_MON 20101
#define ZPYF_WED 20103
#define ZPYF_FRI 20105

/* Run the local composition (the app.seed / bundle.sign path) for one
 * candidate at one pinned day, flagged or not. */
static void zpyf_local(struct zpy_cmd *c, const char *datadir,
                       const struct zpyf_pkg *pkg,
                       const struct vcs_package_release *release,
                       const char *pkgdir, int64_t day, bool owner_local)
{
    uint8_t *rwire = NULL;
    size_t rwire_len = 0;
    zpy_cmd_init(c, datadir);
    if (vcs_package_release_serialize(release, &rwire, &rwire_len) !=
        VCS_PACKAGE_RELEASE_OK)
        rwire_len = 0; /* the composition refuses an empty release wire */
    const struct zcl_native_local_publication p = {
        .datadir = datadir, .source_directory = pkgdir,
        .release_wire = rwire, .release_wire_len = rwire_len,
        .manifest_wire = pkg->wire, .manifest_wire_len = pkg->wire_len,
        .recipe_wire = pkg->recipe_wire,
        .recipe_wire_len = pkg->recipe_wire_len,
        .has_day = true, .day = day, .owner_local = owner_local,
    };
    zcl_native_zcode_local_publication_commit(&p, &c->reply);
    free(rwire);
}

static bool zpyf_committed(const struct zpy_cmd *c)
{
    const char *r = json_get_str(json_get(&c->reply.data, "result"));
    if (c->reply.status != ZCL_COMMAND_STATUS_PASSED)
        printf("  [commit refused %s: %s (%s)]\n", c->reply.error.code,
               c->reply.error.message, c->reply.error.evidence);
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED && r &&
           strcmp(r, "committed") == 0;
}

static bool zpyf_week_limited(const struct zpy_cmd *c)
{
    return strcmp(c->reply.error.code, "PUBLISH_FREQUENCY_LIMIT") == 0 &&
           strstr(c->reply.error.evidence, "allowance=1") != NULL &&
           !c->reply.error.mutated;
}

struct zpyf_owner {
    uint8_t pub[33];
    char datadir[4400], zcode_dir[4400];
    char pkg[3][4400];
    struct zpyf_pkg p[3];
    struct vcs_package_release r[3];
};

static int zpyf_owner_setup(struct zpyf_owner *o)
{
    int failures = 0;
    struct privkey sk;
    struct pubkey pk;
    chain_params_select(CHAIN_MAIN);
    snprintf(o->datadir, sizeof(o->datadir), "test-tmp/zpy_owner_%ld",
             (long)getpid());
    snprintf(o->zcode_dir, sizeof(o->zcode_dir), "%s/zcode", o->datadir);
    zpy_rm_rf(o->datadir);
    ZPY_CHECK("owner: datadir created", zpy_mkdir_p(o->zcode_dir));
    ZPY_CHECK("owner: publisher key derives", zpyf_keypair(0x51, &sk, &pk));
    memcpy(o->pub, pk.vch, 33);
    bool built = true;
    for (unsigned i = 0; i < 3; i++) {
        char name[32];
        snprintf(o->pkg[i], sizeof(o->pkg[i]), "%s/pkg%u", o->datadir, i + 1);
        snprintf(name, sizeof(name), "zpy/owner%u", i + 1);
        built = built && zpyf_make_pkg(&o->p[i], o->pkg[i], 10 + i) &&
                zpyf_release(&o->r[i], 0x51, i + 1, name, &o->p[i]);
    }
    ZPY_CHECK("owner: three candidates from one key build", built);
    return failures;
}

/* #1 unflagged and #2 flagged commit in one ISO week; #2 is recorded. */
static int zpyf_owner_flagged_passes(struct zpyf_owner *o)
{
    int failures = 0;
    struct zpy_cmd c;
    zpyf_local(&c, o->datadir, &o->p[0], &o->r[0], o->pkg[0], ZPYF_MON,
               false);
    ZPY_CHECK("owner: the first (unflagged) publish of the week commits",
              zpyf_committed(&c));
    zpy_cmd_free(&c);
    zpyf_local(&c, o->datadir, &o->p[1], &o->r[1], o->pkg[1], ZPYF_WED,
               true);
    const struct json_value *pol = json_get(&c.reply.data, "policy");
    ZPY_CHECK("owner: a flagged 2nd publish in the same week commits",
              zpyf_committed(&c));
    ZPY_CHECK("owner: the flagged publish is recorded (2 this week, "
              "allowance still 1)",
              pol &&
              strcmp(json_get_str(json_get(pol, "tier")), "new-user") == 0 &&
              json_get_int(json_get(pol, "publishes_this_week")) == 2 &&
              json_get_int(json_get(pol, "publish_per_week")) == 1 &&
              json_get_bool(json_get(pol, "policy_recorded")));
    zpy_cmd_free(&c);
    return failures;
}

/* #3 unflagged, by the local composition and by the JSON leaf with an
 * "owner_local" key, is refused; the book holds exactly #1 and #2. */
static int zpyf_owner_unflagged_refused(struct zpyf_owner *o)
{
    int failures = 0;
    struct zpy_cmd c;
    zpyf_local(&c, o->datadir, &o->p[2], &o->r[2], o->pkg[2], ZPYF_FRI,
               false);
    ZPY_CHECK("owner: an unflagged 3rd publish that week is still refused",
              zpyf_week_limited(&c) &&
              strstr(c.reply.error.evidence, "publishes_this_week=2") !=
                  NULL);
    zpy_cmd_free(&c);
    zpyf_commit(&c, o->datadir, &o->p[2], &o->r[2], o->pkg[2], ZPYF_FRI);
    zcl_command_reply_free(&c.reply);
    zcl_command_reply_init(&c.reply, "zcl.zcode_policy_test.v1");
    (void)json_push_kv_bool(&c.input, "owner_local", true);
    zcl_native_handle_zcode_package_publish_commit(&c.request, &c.reply);
    ZPY_CHECK("owner: no input key sets the flag (owner_local:true in the "
              "commit input is still refused)",
              zpyf_week_limited(&c));
    zpy_cmd_free(&c);
    struct vcs_service_book *book = vcs_service_book_load(o->zcode_dir);
    struct vcs_service_key_totals kt;
    ZPY_CHECK("owner: the book holds both admitted publishes, not the "
              "refused one",
              book && vcs_service_key_totals(book, o->pub, ZPYF_FRI, &kt) &&
              kt.publish_events == 2 && kt.publishes_this_week == 2);
    vcs_service_book_free(book);
    ZPY_CHECK("owner: the new-user weekly allowance is unchanged (1)",
              VCS_POLICY_FREE_PUBLISH_PER_WEEK == 1u &&
              vcs_policy_limits_for(VCS_POLICY_TIER_NEW_USER)
                      ->publish_per_week == 1u);
    return failures;
}

static int t_publish_gate_owner_local(void)
{
    int failures = 0;
    struct zpyf_owner o;
    memset(&o, 0, sizeof(o));
    failures += zpyf_owner_setup(&o);
    if (!failures)
        failures += zpyf_owner_flagged_passes(&o);
    if (!failures)
        failures += zpyf_owner_unflagged_refused(&o);
    for (unsigned i = 0; i < 3; i++)
        zpyf_pkg_free(&o.p[i]);
    zpy_rm_rf(o.datadir);
    return failures;
}

/* ── service_receipt: dual-signed verified-byte codec ──────────────── */

/* Fill a receipt with deterministic fields and both parties' pubkeys. */
static void zpyr_fill(struct vcs_service_receipt *r, secp256k1_context *ctx,
                      const uint8_t up_secret[32],
                      const uint8_t down_secret[32])
{
    memset(r, 0, sizeof(*r));
    size_t pub_len = 33;
    secp256k1_pubkey parsed;
    if (secp256k1_ec_pubkey_create(ctx, &parsed, up_secret) == 1)
        (void)secp256k1_ec_pubkey_serialize(ctx, r->uploader_pubkey,
                                            &pub_len, &parsed,
                                            SECP256K1_EC_COMPRESSED);
    pub_len = 33;
    if (secp256k1_ec_pubkey_create(ctx, &parsed, down_secret) == 1)
        (void)secp256k1_ec_pubkey_serialize(ctx, r->downloader_pubkey,
                                            &pub_len, &parsed,
                                            SECP256K1_EC_COMPRESSED);
    for (size_t i = 0; i < VCS_SERVICE_RECEIPT_ROOT_BYTES; i++)
        r->package_root[i] = (uint8_t)(i * 5 + 1);
    r->verified_bytes = 1048576;
    r->day_start = 20600;
    r->day_end = 20606;
    for (size_t i = 0; i < VCS_SERVICE_RECEIPT_NONCE_BYTES; i++)
        r->session_nonce[i] = (uint8_t)(0xA0 ^ i);
}

/* Deterministic id: same fields, same id; any field drift moves it. */
static bool zpyr_id_is_field_bound(struct vcs_service_receipt *r)
{
    uint8_t id_a[32], id_b[32];
    vcs_service_receipt_id(r, id_a);
    vcs_service_receipt_id(r, id_b);
    bool ok = memcmp(id_a, id_b, 32) == 0;
    uint64_t saved = r->verified_bytes;
    r->verified_bytes = saved + 1;
    vcs_service_receipt_id(r, id_b);
    ok = ok && memcmp(id_a, id_b, 32) != 0;
    r->verified_bytes = saved;
    vcs_service_receipt_id(r, id_b);
    ok = ok && memcmp(id_a, id_b, 32) == 0;
    return ok;
}

/* Round-trip verify, plus swapped-signature and tampered-body refusals. */
static bool zpyr_roundtrip(struct vcs_service_receipt *r,
                           secp256k1_context *ctx,
                           const uint8_t up_secret[32],
                           const uint8_t down_secret[32],
                           uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES])
{
    bool ok = VCS_SERVICE_RECEIPT_WIRE_BYTES == 286 &&
              vcs_service_receipt_sign(r, VCS_SERVICE_RECEIPT_UPLOADER, ctx,
                                       up_secret) ==
                  VCS_SERVICE_RECEIPT_OK &&
              vcs_service_receipt_sign(r, VCS_SERVICE_RECEIPT_DOWNLOADER,
                                       ctx, down_secret) ==
                  VCS_SERVICE_RECEIPT_OK &&
              vcs_service_receipt_serialize(r, wire,
                                            VCS_SERVICE_RECEIPT_WIRE_BYTES) ==
                  VCS_SERVICE_RECEIPT_OK;
    if (!ok)
        return false;

    struct vcs_service_receipt back;
    struct vcs_service_receipt swapped = *r;
    struct vcs_service_receipt tampered = *r;
    ok = vcs_service_receipt_verify(wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                    &back) == VCS_SERVICE_RECEIPT_OK &&
         back.verified_bytes == 1048576 &&
         back.day_start == 20600 &&
         back.day_end == 20606 &&
         memcmp(back.uploader_pubkey, r->uploader_pubkey, 33) == 0;

    /* Swapped signatures must not verify: each key attests the id
     * for its own role only. */
    memcpy(swapped.uploader_signature, r->downloader_signature, 64);
    memcpy(swapped.downloader_signature, r->uploader_signature, 64);
    uint8_t sw[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    ok = ok && vcs_service_receipt_serialize(&swapped, sw,
                                             sizeof(sw)) ==
                    VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_verify(sw, sizeof(sw), NULL) ==
             VCS_SERVICE_RECEIPT_ERR_SIG_VERIFY;

    /* Any tampered body byte breaks both signatures. */
    tampered.package_root[7] ^= 0x01;
    uint8_t tm[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    ok = ok && vcs_service_receipt_serialize(&tampered, tm,
                                             sizeof(tm)) ==
                    VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_verify(tm, sizeof(tm), NULL) ==
             VCS_SERVICE_RECEIPT_ERR_SIG_VERIFY;
    return ok;
}

/* Grammar refusals: equal keys, zero bytes, inverted window, all-zero
 * nonce, wrong length, wrong magic — each names its rule. */
static int zpyr_grammar_refusals(struct vcs_service_receipt *r,
                                 const uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES])
{
    int failures = 0;
    struct vcs_service_receipt back;
    struct vcs_service_receipt bad = *r;
    uint8_t bw[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    memcpy(bad.downloader_pubkey, bad.uploader_pubkey, 33);
    bool ok = vcs_service_receipt_serialize(&bad, bw, sizeof(bw)) ==
                  VCS_SERVICE_RECEIPT_OK &&
              vcs_service_receipt_parse(bw, sizeof(bw), &back) ==
                  VCS_SERVICE_RECEIPT_ERR_PUBKEY;
    ZPY_CHECK("grammar: equal keys refused", ok);

    bad = *r;
    bad.verified_bytes = 0;
    ok = vcs_service_receipt_serialize(&bad, bw, sizeof(bw)) ==
             VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_parse(bw, sizeof(bw), &back) ==
             VCS_SERVICE_RECEIPT_ERR_ARGS;
    ZPY_CHECK("grammar: zero verified_bytes refused", ok);

    bad = *r;
    bad.day_start = 20607;
    bad.day_end = 20606;
    ok = vcs_service_receipt_serialize(&bad, bw, sizeof(bw)) ==
             VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_parse(bw, sizeof(bw), &back) ==
             VCS_SERVICE_RECEIPT_ERR_ARGS;
    ZPY_CHECK("grammar: inverted day window refused", ok);

    bad = *r;
    ok = vcs_service_receipt_serialize(&bad, bw, sizeof(bw)) ==
         VCS_SERVICE_RECEIPT_OK;
    memset(bw + 4 + 33 + 33 + 32 + 8 + 8 + 8, 0, 32);
    ok = ok && vcs_service_receipt_parse(bw, sizeof(bw), &back) ==
                 VCS_SERVICE_RECEIPT_ERR_ARGS;
    ZPY_CHECK("grammar: all-zero nonce refused", ok);

    ok = vcs_service_receipt_parse(wire, VCS_SERVICE_RECEIPT_WIRE_BYTES - 1,
                                   &back) ==
         VCS_SERVICE_RECEIPT_ERR_WIRE;
    {
        uint8_t magic[VCS_SERVICE_RECEIPT_WIRE_BYTES];
        memcpy(magic, wire, sizeof(magic));
        magic[0] = 'X';
        ok = ok && vcs_service_receipt_parse(magic, sizeof(magic),
                                             &back) ==
                    VCS_SERVICE_RECEIPT_ERR_WIRE;
    }
    ZPY_CHECK("grammar: wrong length / wrong magic refused", ok);
    return failures;
}

/* S382: allocation-free FIPS 205 service attestation regressions. */
struct zpq_fixture {
    struct vcs_service_receipt_pq receipt;
    uint8_t pk[48], sk[96];
    uint8_t wire[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES + 1];
    size_t wire_len;
};

static bool zpq_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; ++i)
        out[i] = (uint8_t)(i * 7 + 19);
    return true;
}

static bool zpq_fixture_init(struct zpq_fixture *f)
{
    memset(f, 0, sizeof *f);
    if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, zpq_random, NULL,
                          f->pk, sizeof f->pk, f->sk, sizeof f->sk) != ZCL_SLHDSA_OK)
        return false;
    struct vcs_service_receipt_pq *r = &f->receipt;
    memset(r->request_root, 0x11, 32);
    memset(r->response_root, 0x22, 32);
    memcpy(r->provider_pk, f->pk, 48);
    memset(r->client_pk, 0x33, 48);
    r->fulfilled_at_unix = UINT64_C(0x0102030405060708);
    r->bytes_served = UINT64_C(0x1112131415161718);
    r->elapsed_ms = UINT64_C(0x2122232425262728);
    r->service_flags = VCS_SERVICE_RECEIPT_PQ_CAP_MASK;
    memcpy(r->service_kind, "build.shake-192s_v1", 19);
    return vcs_service_receipt_pq_sign(r, f->pk, f->sk, f->wire,
                                       sizeof f->wire, &f->wire_len);
}

static int zpq_roundtrip(const struct zpq_fixture *f)
{
    int failures = 0;
    struct vcs_service_receipt_pq r = {0};
    ZPY_CHECK("PQ receipt: exact size and canonical header",
        f->wire_len == 16450 && !memcmp(f->wire, "ZSP1\1\1", 6));
    ZPY_CHECK("PQ receipt: fixed little endian integer bytes",
        !memcmp(f->wire + 166, "\10\7\6\5\4\3\2\1", 8) &&
        f->wire[174] == 0x18 && f->wire[182] == 0x28 && f->wire[190] == 15);
    ZPY_CHECK("PQ receipt: pinned roundtrip",
        vcs_service_receipt_pq_verify(f->wire, f->wire_len, f->pk, &r));
    ZPY_CHECK("PQ receipt: both roots and both keys survive",
        !memcmp(r.request_root, f->receipt.request_root, 32) &&
        !memcmp(r.response_root, f->receipt.response_root, 32) &&
        !memcmp(r.provider_pk, f->pk, 48) &&
        !memcmp(r.client_pk, f->receipt.client_pk, 48));
    ZPY_CHECK("PQ receipt: all scalars and kind survive",
        r.fulfilled_at_unix == f->receipt.fulfilled_at_unix &&
        r.bytes_served == f->receipt.bytes_served &&
        r.elapsed_ms == f->receipt.elapsed_ms && r.service_flags == 15 &&
        !memcmp(r.service_kind, f->receipt.service_kind, 32));
    ZPY_CHECK("PQ receipt: unpinned and optional output",
        vcs_service_receipt_pq_verify(f->wire, f->wire_len, NULL, NULL));
    return failures;
}

static bool zpq_verify_refused(const uint8_t *wire, size_t len, const uint8_t *pin)
{
    struct vcs_service_receipt_pq out, saved;
    memset(&out, 0xa5, sizeof out);
    memcpy(&saved, &out, sizeof out);
    bool refused = !vcs_service_receipt_pq_verify(wire, len, pin, &out);
    return refused && !memcmp(&out, &saved, sizeof out);
}

static int zpq_wire_refusals(const struct zpq_fixture *f)
{
    int failures = 0;
    uint8_t wire[sizeof f->wire];
    /* One mutation in every bound field, framing component and signature. */
    static const size_t offsets[] = {
        0, 4, 5, 6, 38, 70, 118, 166, 174, 182, 190, 194,
        VCS_SERVICE_RECEIPT_PQ_BODY_BYTES, VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES - 1
    };
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        memcpy(wire, f->wire, sizeof wire);
        wire[offsets[i]] ^= 1;
        ZPY_CHECK("PQ receipt: tamper rejected without output writes",
            zpq_verify_refused(wire, f->wire_len, NULL));
    }
    ZPY_CHECK("PQ receipt: truncation", zpq_verify_refused(f->wire, f->wire_len - 1, NULL));
    ZPY_CHECK("PQ receipt: trailing bytes", zpq_verify_refused(f->wire, f->wire_len + 1, NULL));
    ZPY_CHECK("PQ receipt: empty and NULL wire", zpq_verify_refused(NULL, 0, NULL));
    ZPY_CHECK("PQ receipt: wrong provider pin", zpq_verify_refused(f->wire, f->wire_len, f->receipt.client_pk));
    return failures;
}

static bool zpq_sign_refused(const struct zpq_fixture *f,
                             const struct vcs_service_receipt_pq *r,
                             const uint8_t *pk, const uint8_t *sk)
{
    uint8_t out[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES + 8], saved[sizeof out];
    size_t out_len = 77;
    memset(out, 0x5a, sizeof out);
    memcpy(saved, out, sizeof out);
    bool refused = !vcs_service_receipt_pq_sign(r, pk, sk, out, sizeof out, &out_len);
    (void)f;
    return refused && out_len == 77 && !memcmp(out, saved, sizeof out);
}

static int zpq_field_refusals(const struct zpq_fixture *f)
{
    int failures = 0;
    struct vcs_service_receipt_pq r;
    /* Zero all four required byte fields, one at a time. */
    static const size_t offsets[] = {
        offsetof(struct vcs_service_receipt_pq, request_root),
        offsetof(struct vcs_service_receipt_pq, response_root),
        offsetof(struct vcs_service_receipt_pq, provider_pk),
        offsetof(struct vcs_service_receipt_pq, client_pk)
    };
    static const size_t sizes[] = {32, 32, 48, 48};
    for (size_t i = 0; i < 4; ++i) {
        r = f->receipt;
        memset((uint8_t *)&r + offsets[i], 0, sizes[i]);
        ZPY_CHECK("PQ receipt: zero root/key sign refusal preserves outputs",
            zpq_sign_refused(f, &r, f->pk, f->sk));
    }
    r = f->receipt;
    memcpy(r.client_pk, r.provider_pk, 48);
    ZPY_CHECK("PQ receipt: self receipt refused", zpq_sign_refused(f, &r, f->pk, f->sk));
    r = f->receipt; r.bytes_served = 0;
    ZPY_CHECK("PQ receipt: zero bytes refused", zpq_sign_refused(f, &r, f->pk, f->sk));
    r = f->receipt; r.service_flags = 16;
    ZPY_CHECK("PQ receipt: unknown service flag refused", zpq_sign_refused(f, &r, f->pk, f->sk));
    ZPY_CHECK("PQ receipt: provider key mismatch", zpq_sign_refused(f, &f->receipt, f->receipt.client_pk, f->sk));
    return failures;
}

static int zpq_kind_refusals(const struct zpq_fixture *f)
{
    int failures = 0;
    struct vcs_service_receipt_pq r;
    static const char *const bad[] = {"", "Build", "build/remote", "build space", "build:remote", "\x80"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        r = f->receipt;
        memset(r.service_kind, 0, sizeof r.service_kind);
        memcpy(r.service_kind, bad[i], strlen(bad[i]));
        ZPY_CHECK("PQ receipt: noncanonical service kind", zpq_sign_refused(f, &r, f->pk, f->sk));
    }
    r = f->receipt; memset(r.service_kind, 'a', sizeof r.service_kind);
    ZPY_CHECK("PQ receipt: unterminated kind", zpq_sign_refused(f, &r, f->pk, f->sk));
    r = f->receipt; r.service_kind[31] = 'x';
    ZPY_CHECK("PQ receipt: nonzero kind padding", zpq_sign_refused(f, &r, f->pk, f->sk));
    return failures;
}

static int zpq_key_refusals(const struct zpq_fixture *f)
{
    int failures = 0;
    uint8_t bad_sk[96];
    memcpy(bad_sk, f->sk, sizeof bad_sk); bad_sk[48] ^= 1;
    ZPY_CHECK("PQ receipt: secret public suffix mismatch", zpq_sign_refused(f, &f->receipt, f->pk, bad_sk));
    memcpy(bad_sk, f->sk, sizeof bad_sk); bad_sk[0] ^= 1;
    ZPY_CHECK("PQ receipt: corrupt secret seed fails self verification", zpq_sign_refused(f, &f->receipt, f->pk, bad_sk));
    memory_cleanse(bad_sk, sizeof bad_sk);
    ZPY_CHECK("PQ receipt: null receipt", zpq_sign_refused(f, NULL, f->pk, f->sk));
    ZPY_CHECK("PQ receipt: null pk", zpq_sign_refused(f, &f->receipt, NULL, f->sk));
    ZPY_CHECK("PQ receipt: null sk", zpq_sign_refused(f, &f->receipt, f->pk, NULL));
    uint8_t out[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES], saved[sizeof out];
    size_t len = 91;
    memset(out, 0x55, sizeof out); memcpy(saved, out, sizeof out);
    ZPY_CHECK("PQ receipt: short output capacity",
        !vcs_service_receipt_pq_sign(&f->receipt, f->pk, f->sk, out, sizeof out - 1, &len));
    ZPY_CHECK("PQ receipt: short capacity preserves output", len == 91 && !memcmp(out, saved, sizeof out));
    ZPY_CHECK("PQ receipt: null output length",
        !vcs_service_receipt_pq_sign(&f->receipt, f->pk, f->sk, out, sizeof out, NULL));
    return failures;
}

/* Full-sized aligned unions keep every alias probe within its backing object. */
union zpq_buffer {
    max_align_t alignment;
    struct vcs_service_receipt_pq receipt;
    size_t length;
    uint8_t bytes[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES + 512];
};

static int zpq_sign_aliases(const struct zpq_fixture *f)
{
    int failures = 0;
    union zpq_buffer b[5], saved[5];
    for (size_t a = 0; a < 5; ++a) {
        for (size_t c = a + 1; c < 5; ++c) {
            memset(b, 0x5a, sizeof b);
            b[0].receipt = f->receipt;
            memcpy(b[1].bytes, f->pk, 48); memcpy(b[2].bytes, f->sk, 96);
            b[4].length = 91; memcpy(saved, b, sizeof b);
            void *p[] = {&b[0], &b[1], &b[2], &b[3], &b[4]};
            p[c] = p[a];
            ZPY_CHECK("PQ receipt: every sign buffer pair disjoint",
                !vcs_service_receipt_pq_sign(p[0], p[1], p[2], p[3],
                                             sizeof b[3].bytes, p[4]));
            ZPY_CHECK("PQ receipt: alias failure preserves all buffers", !memcmp(b, saved, sizeof b));
        }
    }
    memory_cleanse(b, sizeof b); memory_cleanse(saved, sizeof saved);
    return failures;
}

static int zpq_capacity_aliases(const struct zpq_fixture *f)
{
    int failures = 0;
    union zpq_buffer b, saved;
    memset(&b, 0x5a, sizeof b);
    size_t len = 91;
    uint8_t *tail = b.bytes + VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES;
    memcpy(tail, f->sk, 96); memcpy(&saved, &b, sizeof b);
    ZPY_CHECK("PQ receipt: full capacity overlaps secret beyond wire",
        !vcs_service_receipt_pq_sign(&f->receipt, f->pk, tail, b.bytes, sizeof b.bytes, &len));
    ZPY_CHECK("PQ receipt: capacity overlap preserves outputs", len == 91 && !memcmp(&b, &saved, sizeof b));
    ZPY_CHECK("PQ receipt: overflowing capacity refused",
        !vcs_service_receipt_pq_sign(&f->receipt, f->pk, f->sk, b.bytes, SIZE_MAX, &len));
    ZPY_CHECK("PQ receipt: overflow preserves outputs", len == 91 && !memcmp(&b, &saved, sizeof b));
    ZPY_CHECK("PQ receipt: partial input overlap refused",
        !vcs_service_receipt_pq_sign(&f->receipt, b.bytes, b.bytes + 16,
                                     saved.bytes, sizeof saved.bytes, &len));
    memory_cleanse(&b, sizeof b); memory_cleanse(&saved, sizeof saved);
    return failures;
}

static int zpq_verify_aliases(const struct zpq_fixture *f)
{
    int failures = 0;
    union zpq_buffer b[3], saved[3];
    for (size_t a = 0; a < 3; ++a) {
        for (size_t c = a + 1; c < 3; ++c) {
            memset(b, 0x5a, sizeof b);
            memcpy(b[0].bytes, f->wire, f->wire_len); memcpy(b[1].bytes, f->pk, 48);
            memcpy(saved, b, sizeof b);
            void *p[] = {&b[0], &b[1], &b[2]}; p[c] = p[a];
            ZPY_CHECK("PQ receipt: every verify buffer pair disjoint",
                !vcs_service_receipt_pq_verify(p[0], f->wire_len, p[1], p[2]));
            ZPY_CHECK("PQ receipt: verify alias preserves buffers", !memcmp(b, saved, sizeof b));
        }
    }
    return failures;
}

static int zpq_valid_input_aliases(const struct zpq_fixture *f)
{
    int failures = 0;
    uint8_t out[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES], saved[sizeof out];
    size_t len = 91;
    memset(out, 0x5a, sizeof out); memcpy(saved, out, sizeof out);
    /* These aliases otherwise satisfy every key and field validation. */
    ZPY_CHECK("PQ receipt: embedded provider key input alias refused",
        !vcs_service_receipt_pq_sign(&f->receipt, f->receipt.provider_pk,
                                     f->sk, out, sizeof out, &len));
    ZPY_CHECK("PQ receipt: valid secret suffix/public key alias refused",
        !vcs_service_receipt_pq_sign(&f->receipt, f->sk + 48,
                                     f->sk, out, sizeof out, &len));
    ZPY_CHECK("PQ receipt: valid aliases preserve outputs",
        len == 91 && !memcmp(out, saved, sizeof out));
    ZPY_CHECK("PQ receipt: embedded wire pin alias refused",
        zpq_verify_refused(f->wire, f->wire_len, f->wire + 70));
    return failures;
}

static int zpq_domain_and_grammar(const struct zpq_fixture *f)
{
    int failures = 0;
    uint8_t wire[sizeof f->wire]; size_t sig_len = 0;
    memcpy(wire, f->wire, sizeof wire);
    ZPY_CHECK("PQ receipt: cross-domain signature generated",
        zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.commons.service_receipt.pq.v2", wire, VCS_SERVICE_RECEIPT_PQ_BODY_BYTES,
            f->sk, 96, wire + VCS_SERVICE_RECEIPT_PQ_BODY_BYTES,
            VCS_SERVICE_RECEIPT_PQ_SIG_BYTES, &sig_len));
    ZPY_CHECK("PQ receipt: cross-domain replay refused", zpq_verify_refused(wire, f->wire_len, NULL));
    /* Valid signature over malformed padding must still fail grammar. */
    memcpy(wire, f->wire, sizeof wire); wire[225] = 'x';
    ZPY_CHECK("PQ receipt: noncanonical signed body generated",
        zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_SERVICE_RECEIPT_PQ_DOMAIN, wire, VCS_SERVICE_RECEIPT_PQ_BODY_BYTES,
            f->sk, 96, wire + VCS_SERVICE_RECEIPT_PQ_BODY_BYTES,
            VCS_SERVICE_RECEIPT_PQ_SIG_BYTES, &sig_len));
    ZPY_CHECK("PQ receipt: signed nonzero padding rejected", zpq_verify_refused(wire, f->wire_len, NULL));
    return failures;
}

static int zpq_matches(const struct zpq_fixture *f)
{
    int failures = 0;
    struct vcs_service_receipt_pq r = {0};
    ZPY_CHECK("PQ receipt: matching uses verified output",
        vcs_service_receipt_pq_verify(f->wire, f->wire_len, f->pk, &r));
    ZPY_CHECK("PQ receipt: request and client match", vcs_service_receipt_pq_matches_request(&r, r.request_root, r.client_pk));
    ZPY_CHECK("PQ receipt: wrong request", !vcs_service_receipt_pq_matches_request(&r, r.response_root, r.client_pk));
    ZPY_CHECK("PQ receipt: wrong client", !vcs_service_receipt_pq_matches_request(&r, r.request_root, r.provider_pk));
    ZPY_CHECK("PQ receipt: NULL receipt predicate", !vcs_service_receipt_pq_matches_request(NULL, r.request_root, r.client_pk));
    ZPY_CHECK("PQ receipt: NULL root predicate", !vcs_service_receipt_pq_matches_request(&r, NULL, r.client_pk));
    ZPY_CHECK("PQ receipt: NULL client predicate", !vcs_service_receipt_pq_matches_request(&r, r.request_root, NULL));
    return failures;
}

static int zpq_boundaries(const struct zpq_fixture *f)
{
    int failures = 0;
    struct vcs_service_receipt_pq r = f->receipt, back = {0};
    uint8_t wire[VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES + 1];
    size_t len = 0;
    memcpy(r.response_root, r.request_root, 32);
    r.fulfilled_at_unix = 0; r.elapsed_ms = 0;
    r.bytes_served = UINT64_MAX; r.service_flags = 0;
    memset(r.service_kind, 'a', 31); r.service_kind[31] = '\0';
    memset(wire, 0xa5, sizeof wire);
    ZPY_CHECK("PQ receipt: equal roots, zero time/flags, maximal bytes/kind",
        vcs_service_receipt_pq_sign(&r, f->pk, f->sk, wire, sizeof wire, &len));
    ZPY_CHECK("PQ receipt: success writes only canonical length",
        len == VCS_SERVICE_RECEIPT_PQ_WIRE_BYTES && wire[len] == 0xa5);
    ZPY_CHECK("PQ receipt: boundary receipt verifies",
        vcs_service_receipt_pq_verify(wire, len, f->pk, &back));
    ZPY_CHECK("PQ receipt: boundary scalars preserved",
        back.bytes_served == UINT64_MAX && back.elapsed_ms == 0 &&
        back.fulfilled_at_unix == 0 && back.service_flags == 0);
    return failures;
}

static int t_service_receipt_pq(void)
{
    int failures = 0;
    struct zpq_fixture f;
    bool ready = zpq_fixture_init(&f);
    ZPY_CHECK("PQ receipt: FIPS 205 SHAKE-192s fixture", ready);
    if (ready) {
        failures += zpq_roundtrip(&f);
        failures += zpq_wire_refusals(&f);
        failures += zpq_field_refusals(&f);
        failures += zpq_kind_refusals(&f);
        failures += zpq_key_refusals(&f);
        failures += zpq_sign_aliases(&f);
        failures += zpq_capacity_aliases(&f);
        failures += zpq_verify_aliases(&f);
        failures += zpq_valid_input_aliases(&f);
        failures += zpq_domain_and_grammar(&f);
        failures += zpq_matches(&f);
        failures += zpq_boundaries(&f);
    }
    memory_cleanse(f.sk, sizeof f.sk);
    return failures;
}

static int t_service_receipt(void)
{
    int failures = 0;
    bool ok;
    secp256k1_context *ctx = secp256k1_context_create(
        SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    uint8_t up_secret[32] = {0};
    uint8_t down_secret[32] = {0};
    up_secret[31] = 0x21;
    down_secret[31] = 0x22;

    struct vcs_service_receipt r;
    zpyr_fill(&r, ctx, up_secret, down_secret);
    ZPY_CHECK("receipt id is field-bound",
              zpyr_id_is_field_bound(&r));

    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    ok = zpyr_roundtrip(&r, ctx, up_secret, down_secret, wire);
    ZPY_CHECK("round-trip verify + swap/tamper refusals", ok);

    /* Grammar refusals name their rule. */
    failures += zpyr_grammar_refusals(&r, wire);

    secp256k1_context_destroy(ctx);
    return failures;
}

/* Build a dual-signed receipt fixture plus a stranger pubkey.
 * Returns the signed wire and keys; ok is false if signing failed. */
static bool zpya_fixture(secp256k1_context *ctx, struct vcs_service_receipt *r,
                         uint8_t up_secret[32], uint8_t down_secret[32],
                         uint8_t other_pub[33],
                         uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES])
{
    memset(up_secret, 0, 32);
    memset(down_secret, 0, 32);
    up_secret[31] = 0x31;
    down_secret[31] = 0x32;
    uint8_t other_secret[32] = {0};
    other_secret[31] = 0x33;

    memset(r, 0, sizeof(*r));
    size_t pub_len = 33;
    secp256k1_pubkey parsed;
    bool ok = secp256k1_ec_pubkey_create(ctx, &parsed, up_secret) == 1 &&
              secp256k1_ec_pubkey_serialize(ctx, r->uploader_pubkey, &pub_len,
                                            &parsed,
                                            SECP256K1_EC_COMPRESSED) == 1 &&
              secp256k1_ec_pubkey_create(ctx, &parsed, down_secret) == 1 &&
              secp256k1_ec_pubkey_serialize(ctx, r->downloader_pubkey,
                                            &pub_len, &parsed,
                                            SECP256K1_EC_COMPRESSED) == 1;
    pub_len = 33;
    ok = ok && secp256k1_ec_pubkey_create(ctx, &parsed, other_secret) == 1 &&
         secp256k1_ec_pubkey_serialize(ctx, other_pub, &pub_len, &parsed,
                                       SECP256K1_EC_COMPRESSED) == 1;
    for (size_t i = 0; i < VCS_SERVICE_RECEIPT_ROOT_BYTES; i++)
        r->package_root[i] = (uint8_t)(i + 3);
    r->verified_bytes = 4096;
    r->day_start = 20600;
    r->day_end = 20606;
    for (size_t i = 0; i < VCS_SERVICE_RECEIPT_NONCE_BYTES; i++)
        r->session_nonce[i] = (uint8_t)(0x5A ^ i);
    ok = ok && vcs_service_receipt_sign(r, VCS_SERVICE_RECEIPT_UPLOADER, ctx,
                                        up_secret) == VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_sign(r, VCS_SERVICE_RECEIPT_DOWNLOADER, ctx,
                                  down_secret) == VCS_SERVICE_RECEIPT_OK &&
         vcs_service_receipt_serialize(r, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES) ==
             VCS_SERVICE_RECEIPT_OK;
    return ok;
}

/* Acceptance: each party credits its counterpart, replays dedup, a
 * stranger is not-party, the window bounds are exact, tampered wires
 * are unverified, and the refusals name their rules. */
static int zpya_accept_checks(struct vcs_service_book *book,
                              const uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES],
                              const struct vcs_service_receipt *r,
                              const uint8_t other_pub[33])
{
    int failures = 0;
    struct vcs_service_key_totals kt;
    ZPY_CHECK("receipt-accept: downloader credits upload counterpart",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              r->downloader_pubkey, 20603) ==
                  VCS_SERVICE_CREDIT_OK);
    memset(&kt, 0, sizeof(kt));
    bool ok = vcs_service_key_totals(book, r->uploader_pubkey, 20603, &kt) &&
              kt.present && kt.verified_bytes_downloaded == 4096 &&
              kt.verified_bytes_uploaded == 0;
    ZPY_CHECK("receipt-accept: downloader book records received bytes", ok);

    ZPY_CHECK("receipt-accept: exact replay is duplicate",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              r->downloader_pubkey, 20603) ==
                  VCS_SERVICE_CREDIT_DUPLICATE);

    ZPY_CHECK("receipt-accept: uploader credits download counterpart",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              r->uploader_pubkey, 20603) ==
                  VCS_SERVICE_CREDIT_OK);
    memset(&kt, 0, sizeof(kt));
    ok = vcs_service_key_totals(book, r->downloader_pubkey, 20603, &kt) &&
         kt.present && kt.verified_bytes_uploaded == 4096 &&
         kt.verified_bytes_downloaded == 0;
    ZPY_CHECK("receipt-accept: uploader book records served bytes", ok);

    ZPY_CHECK("receipt-accept: stranger is not-party",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              other_pub, 20603) ==
                  VCS_SERVICE_CREDIT_NOT_PARTY);
    ZPY_CHECK("receipt-accept: day before window refused",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              r->downloader_pubkey, 20599) ==
                  VCS_SERVICE_CREDIT_WINDOW);
    ZPY_CHECK("receipt-accept: day after window refused",
              vcs_service_book_accept_receipt(book, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES,
                                              r->downloader_pubkey, 20607) ==
                  VCS_SERVICE_CREDIT_WINDOW);

    uint8_t bad[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    memcpy(bad, wire, sizeof(bad));
    bad[20] ^= 0x01;
    ZPY_CHECK("receipt-accept: tampered wire unverified",
              vcs_service_book_accept_receipt(book, bad, sizeof(bad),
                                              r->downloader_pubkey, 20603) ==
                  VCS_SERVICE_CREDIT_UNVERIFIED);
    ZPY_CHECK("receipt-accept: named refusals",
              strcmp(vcs_service_credit_result_string(
                         VCS_SERVICE_CREDIT_NOT_PARTY),
                     "not-party") == 0 &&
                  strcmp(vcs_service_credit_result_string(
                             VCS_SERVICE_CREDIT_WINDOW),
                         "outside-window") == 0 &&
                  strcmp(vcs_service_credit_result_string(
                             VCS_SERVICE_CREDIT_UNVERIFIED),
                         "unverified-receipt") == 0);
    return failures;
}

static int t_receipt_accept(void)
{
    int failures = 0;
    char zcode_dir[4400];
    snprintf(zcode_dir, sizeof(zcode_dir),
             "test-tmp/zpy_receipt_%ld/zcode", (long)getpid());
    zpy_rm_rf(zcode_dir);
    ZPY_CHECK("receipt-accept: datadir created", zpy_mkdir_p(zcode_dir));

    secp256k1_context *ctx = secp256k1_context_create(
        SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    uint8_t up_secret[32], down_secret[32], other_pub[33];
    struct vcs_service_receipt r;
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    bool ok = zpya_fixture(ctx, &r, up_secret, down_secret, other_pub,
                           wire);
    ZPY_CHECK("receipt-accept: signed wire", ok);

    struct vcs_service_book *book = vcs_service_book_load(zcode_dir);
    ZPY_CHECK("receipt-accept: book loads", book != NULL);
    if (!book) {
        secp256k1_context_destroy(ctx);
        return failures + 1;
    }

    failures += zpya_accept_checks(book, wire, &r, other_pub);

    vcs_service_book_free(book);
    secp256k1_context_destroy(ctx);
    zpy_rm_rf(zcode_dir);
    return failures;
}

#if !defined(_WIN32)
/* Controls for zpy_rm_rf. Each case builds <base>/target/keep and the symbolic
 * link <base>/link -> target (a relative sibling name, so the link can only
 * resolve to the directory the case just created), runs the remover on the
 * link, and requires the link gone with the directory and the sentinel
 * content intact. The trailing-separator case passes "<base>/link/". The
 * case cleanup unlinks the link first, then removes the sentinel and the
 * two directories with non-recursive calls. */
static const char zpy_nofollow_text[] = "keep-me";

static bool zpy_nofollow_fixture(const char *target, const char *keep,
                                 const char *link)
{
    if (mkdir(target, 0700) != 0)
        return false;
    FILE *f = fopen(keep, "wb");
    if (!f)
        return false;
    size_t want = sizeof(zpy_nofollow_text) - 1;
    bool wrote = fwrite(zpy_nofollow_text, 1, want, f) == want;
    if (fclose(f) != 0 || !wrote)
        return false;
    return symlink("target", link) == 0;
}

static bool zpy_nofollow_text_intact(const char *keep)
{
    char buf[32];
    FILE *f = fopen(keep, "rb");
    if (!f)
        return false;
    size_t got = fread(buf, 1, sizeof(buf), f);
    bool read_ok = ferror(f) == 0;
    bool closed = fclose(f) == 0;
    size_t want = sizeof(zpy_nofollow_text) - 1;
    return read_ok && closed && got == want &&
           memcmp(buf, zpy_nofollow_text, want) == 0;
}

static bool zpy_nofollow_cleanup(const char *base, const char *target,
                                 const char *keep, const char *link)
{
    struct stat st;
    bool ok = true;
    if (lstat(link, &st) == 0 && unlink(link) != 0)
        ok = false;
    if (unlink(keep) != 0)
        ok = false;
    if (rmdir(target) != 0)
        ok = false;
    if (rmdir(base) != 0)
        ok = false;
    return ok;
}

static bool zpy_nofollow_run(bool trailing_sep)
{
    char base[512], target[640], keep[704], link[640], arg[648];
    test_make_tmpdir(base, sizeof(base), "zcode_policy",
                     trailing_sep ? "nofollow_slash" : "nofollow_link");
    snprintf(target, sizeof(target), "%s/target", base);
    snprintf(keep, sizeof(keep), "%s/keep", target);
    snprintf(link, sizeof(link), "%s/link", base);
    snprintf(arg, sizeof(arg), trailing_sep ? "%s/" : "%s", link);

    bool linked = zpy_nofollow_fixture(target, keep, link);
    bool removed = false;
    if (linked)
        removed = zpy_rm_rf(arg);

    struct stat st;
    bool link_gone = lstat(link, &st) != 0 && errno == ENOENT;
    bool kept = zpy_nofollow_text_intact(keep);
    bool target_kept = stat(target, &st) == 0 && S_ISDIR(st.st_mode);
    bool clean = zpy_nofollow_cleanup(base, target, keep, link);

    bool ok = linked & removed & link_gone & kept & target_kept & clean;
    if (!ok)
        printf("  zcode_policy: nofollow (%s) linked=%d removed=%d link_gone=%d "
               "kept=%d target_kept=%d clean=%d\n",
               trailing_sep ? "trailing separator" : "plain link", linked,
               removed, link_gone, kept, target_kept, clean);
    return ok;
}

static int zpy_nofollow_plain_link(void)
{
    int failures = 0;
    ZPY_CHECK("remover unlinks a symbolic link and keeps its target",
          zpy_nofollow_run(false));
    return failures;
}

static int zpy_nofollow_trailing_sep(void)
{
    int failures = 0;
    ZPY_CHECK("remover keeps the target of a symbolic link named with a trailing separator",
          zpy_nofollow_run(true));
    return failures;
}
#endif /* !_WIN32 */

int test_zcode_policy(void)
{
    printf("\n=== zcode_policy: local P2P ratio + anti-spam policy ===\n");
    int failures = 0;
    failures += t_ratio();
    failures += t_tiers();
    failures += t_decisions();
    failures += t_book();
    failures += t_book_linked_event();
    failures += t_book_bound();
    failures += t_book_bound_over();
    failures += t_seed_commands();
    failures += t_service_receipt();
    failures += t_service_receipt_pq();
    failures += t_receipt_accept();
    failures += t_storage_commands();
    failures += t_publish_gate();
    failures += t_publish_gate_owner_local();
#if !defined(_WIN32)
    failures += zpy_nofollow_plain_link();
    failures += zpy_nofollow_trailing_sep();
#endif
    printf("=== zcode_policy complete: %d failure(s) ===\n", failures);
    return failures;
}
