/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_auto_reindex — implementation. See header for the contract.
 *
 * Crash-only recovery primitive: a bounded, fsync-durable on-disk request that
 * the next boot consumes to rebuild derived state via -reindex-chainstate
 * (rewind to the consistent reindex target + replay from blocks/). Top-level
 * file <datadir>/auto_reindex_request holding
 * "<anchor_height> <count> <reason>", NEVER part of any derived-state wipe set
 * so the attempt budget survives every rebuild tier and a crash mid-rebuild.
 *
 * FORMAT COMPATIBILITY: a request written before the reason class existed has
 * only two fields. It still parses, and reads back as
 * BOOT_AUTO_REINDEX_REASON_UNSPECIFIED — the class that keeps the historical
 * coins-best stale-clear behaviour. An upgrade therefore never turns an
 * in-flight request into an unclearable one.
 */

#include "storage/boot_auto_reindex.h"
#include "base/serialize_le.h"
#include "platform/os_proc.h"
#include "platform/directory_compat.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"

#include "util/log_macros.h"

#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static _Atomic uint32_t g_ar_stage_seq;

static bool ar_integer(const char **cursor, int32_t *out)
{
    const char *start = *cursor + strspn(*cursor, " \t\r\n\v\f");
    char *end;
    errno = 0;
    long value = strtol(start, &end, 10);
    if (end == start || errno == ERANGE || value < INT32_MIN ||
        value > INT32_MAX || (*end && !strchr(" \t\r\n\v\f", *end)))
        return false;
    *out = (int32_t)value;
    *cursor = end;
    return true;
}

static bool ar_parse(const char *raw, int32_t *anchor, int *count, int *reason)
{
    int32_t a, c, r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    if (!ar_integer(&raw, &a) || !ar_integer(&raw, &c))
        return false;
    raw += strspn(raw, " \t\r\n\v\f");
    if (*raw && !ar_integer(&raw, &r))
        return false;
    if (raw[strspn(raw, " \t\r\n\v\f")] != '\0')
        return false;
    *anchor = a;
    *count = c;
    *reason = r;
    return true;
}

static bool ep_signature(const char **cursor, uint64_t *sig)
{
    const char *raw = *cursor;
    raw += strspn(raw, " \t\r\n\v\f");
    if (*raw < '0' || *raw > '9')
        return false;
    char *end;
    errno = 0;
    unsigned long long value = strtoull(raw, &end, 10);
    if (errno == ERANGE || value == 0 || value > UINT64_MAX ||
        !*end || !strchr(" \t\r\n\v\f", *end))
        return false;
    *sig = (uint64_t)value;
    *cursor = end;
    return true;
}

static bool ep_parse(const char *raw, uint64_t *sig, int *attempts)
{
    uint64_t value;
    if (!ep_signature(&raw, &value))
        return false;
    int32_t a;
    if (!ar_integer(&raw, &a) || a <= 0 ||
        raw[strspn(raw, " \t\r\n\v\f")] != '\0')
        return false;
    *sig = value;
    *attempts = a;
    return true;
}

/* ── Test-harness containment ─────────────────────────────────────────────
 * The test runners export ZCL_TEST_HARNESS=1 and
 * ZCL_TEST_CANONICAL_DATADIR=<the operator's real default datadir> and swap
 * HOME for a private one. This request file is consumed by the NEXT boot of
 * whatever node owns the datadir, so a test that reaches the canonical
 * datadir through any fallback (the 2026-10-22 "0 1 0" request armed under a
 * running node) plants a rebuild the operator never asked for. Every writer
 * below therefore refuses, fail-closed, when the harness variable is set and
 * the datadir resolves to (or under) the canonical one. With the variables
 * absent — production — nothing here changes. */

static void ar_resolve(const char *path, char *out, size_t n)
{
    snprintf(out, n, "%s", path);
    char real[PATH_MAX];
    if (platform_directory_canonical_real(path, real, sizeof(real))) {
        snprintf(out, n, "%s", real);
    } else {
        /* A datadir that does not exist yet: resolve its parent. */
        char parent[PATH_MAX];
        const char *slash = strrchr(path, '/');
        if (slash && slash != path &&
            (size_t)(slash - path) < sizeof(parent)) {
            memcpy(parent, path, (size_t)(slash - path));
            parent[slash - path] = '\0';
            if (platform_directory_canonical_real(parent, real, sizeof(real)))
                snprintf(out, n, "%s%s", real, slash);
        }
    }
    size_t len = strlen(out);
    while (len > 1 && (out[len - 1] == '/' || out[len - 1] == '\\'))
        out[--len] = '\0';
}

static bool ar_under_canonical(const char *datadir)
{
    const char *h = getenv("ZCL_TEST_HARNESS");
    const char *canon = getenv("ZCL_TEST_CANONICAL_DATADIR");
    if (!h || !h[0] || strcmp(h, "0") == 0 || !canon || !canon[0])
        return false;
    char want[PATH_MAX], have[PATH_MAX];
    ar_resolve(canon, want, sizeof(want));
    ar_resolve(datadir, have, sizeof(have));
    size_t wl = strlen(want);
    return strncmp(have, want, wl) == 0 &&
           (have[wl] == '\0' || have[wl] == '/' || have[wl] == '\\');
}

static bool ar_write_refused(const char *op, const char *datadir)
{
    if (!ar_under_canonical(datadir))
        return false;
    LOG_ERROR("boot_auto_reindex",
              "error=TEST_CANONICAL_DATADIR_WRITE_REFUSED op=%s datadir=%s: "
              "a test process (ZCL_TEST_HARNESS) tried to write the "
              "operator's canonical datadir; refusing — pin the test's "
              "datadir with SetDataDir() under a temp dir",
              op, datadir);
    return true;
}

static void ar_path(const char *datadir, char *out, size_t n)
{
    snprintf(out, n, "%s/auto_reindex_request", datadir);
}

static bool reason_is_known(int reason)
{
    return reason == BOOT_AUTO_REINDEX_REASON_UNSPECIFIED ||
           reason == BOOT_AUTO_REINDEX_REASON_INDEX_INTEGRITY;
}

const char *boot_auto_reindex_reason_name(int reason)
{
    switch (reason) {
    case BOOT_AUTO_REINDEX_REASON_INDEX_INTEGRITY:
        return "index_integrity";
    case BOOT_AUTO_REINDEX_REASON_UNSPECIFIED:
        return "unspecified";
    default:
        /* An unknown class from a NEWER binary that wrote this datadir. Name it
         * rather than silently rendering it as "unspecified", which would tell
         * the reader the opposite of the truth. */
        return "unrecognised";
    }
}

/* Read the on-disk (anchor, count, reason). Returns true iff a well-formed
 * request was read. A legacy 2-field request reads back with
 * *reason = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED. On any read/parse miss,
 * *anchor=0, *count=0 and *reason=UNSPECIFIED. */
static bool ar_read(const char *path, int32_t *anchor, int *count, int *reason)
{
    *anchor = 0;
    *count = 0;
    *reason = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &before) ||
        before.size == 0 || before.size >= 64) {
        platform_positioned_file_close(&file);
        return false;
    }
    char buf[64];
    int64_t got = platform_positioned_file_read(
        &file, buf, (size_t)before.size, 0);
    /* Field-wise, never memcmp: the snapshot struct has alignment padding
     * whose bytes are undefined, so a whole-object compare reports the SAME
     * unchanged file as changed and silently loses the budget count. */
    bool ok = got == (int64_t)before.size &&
              platform_positioned_file_snapshot(&file, &after) &&
              platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (ok && !memchr(buf, '\0', (size_t)before.size)) {
        buf[before.size] = '\0';
        /* Two fields is the legacy request; three carries the reason class.
         * Accept both — refusing the legacy shape would silently drop an
         * in-flight budget across the upgrade and re-arm the loop this module
         * exists to bound. */
        ok = ar_parse(buf, anchor, count, reason);
    } else { ok = false; }
    if (!ok) {
        *anchor = 0;
        *count = 0;
        *reason = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    }
    return ok;
}

/* fsync-durable staged replace of `path` with `buf`. Shared by the request
 * file and the repair-episode ledger — both are top-level sentinels that must
 * survive a crash mid-rebuild, so they get one write path, not two. */
static bool ar_durable_write(const char *datadir, const char *path,
                             const char *buf, size_t len)
{
    char staging[640];
    int staged_len = snprintf(
        staging, sizeof(staging), "%s.%llu-%u.tmp", path,
        (unsigned long long)os_proc_current_pid(),
        (unsigned)atomic_fetch_add(&g_ar_stage_seq, 1));
    if (staged_len < 0 || (size_t)staged_len >= sizeof(staging))
        return false;
    struct platform_private_file file;
    struct platform_private_file_identity identity;
    platform_private_file_init(&file);
    bool created = platform_private_file_create(staging, &file);
    bool identified = created &&
                      platform_private_file_identity(&file, &identity);
    bool ok = identified &&
              platform_private_file_write_at(&file, buf, len, 0) &&
              platform_private_file_truncate(&file, (uint64_t)len) &&
              platform_private_file_flush(&file) &&
              platform_private_file_replace(&file, staging, path) &&
              platform_private_parent_flush(datadir);
    if (!ok) {
        if (identified)
            (void)platform_private_file_retire_if_identity(
                &file, staging, &identity);
        platform_private_file_close(&file);
        fprintf(stderr,  // obs-ok:storage-primitive-error
                "[boot] boot_auto_reindex: could not save the recovery record to %s; check free disk space and data directory permissions\n", path);
        return false;
    }
    platform_private_file_close(&file);
    return true;
}

/* fsync-durable write of "<anchor> <count> <reason>\n". Returns true on
 * success. */
static bool ar_write(const char *datadir, const char *path,
                     int32_t anchor, int count, int reason)
{
    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%d %d %d\n", (int)anchor, count,
                       reason);
    if (len < 0 || len >= (int)sizeof(buf))
        return false;
    return ar_durable_write(datadir, path, buf, (size_t)len);
}

int boot_auto_reindex_request(const char *datadir, int32_t anchor, int reason)
{
    if (!datadir)
        return 0;
    if (ar_write_refused("request", datadir))
        return 0;
    if (!reason_is_known(reason))
        reason = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;

    char path[512];
    ar_path(datadir, path, sizeof(path));

    int32_t cur_anchor = 0;
    int cur_count = 0;
    int cur_reason = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    ar_read(path, &cur_anchor, &cur_count, &cur_reason);

    /* TERMINAL already written: the budget was exhausted at a stable anchor and
     * the operator was paged. Do NOT re-arm a fresh count — that is exactly the
     * unbounded crash-loop. The caller must stay-up-degraded, not exit/reindex. */
    if (cur_count == BOOT_AUTO_REINDEX_TERMINAL)
        return BOOT_AUTO_REINDEX_TERMINAL;

    /* Budget keys on the MINIMUM anchor seen this episode, NOT exact equality.
     * A partial replay can leave a different tip every boot; keying on exact
     * equality would reset count=1 each time and never hit the cap. Folding the
     * anchor down to the episode minimum keeps the count monotonically climbing
     * toward the cap even as the tip moves. A strictly HIGHER first anchor (the
     * old episode cleared, a genuinely new wedge) starts a fresh episode at 1. */
    int32_t new_anchor;
    int new_count;
    int new_reason;
    if (cur_count > 0) {
        new_anchor = (anchor < cur_anchor) ? anchor : cur_anchor;
        new_count = cur_count + 1;
        /* Reason escalates and never demotes within an episode: one boot that
         * saw block-index mismatches is enough to keep the whole episode out of
         * the coins-best stale-clear, even if a later boot re-arms with a
         * weaker class. Demotion would hand the clear path back its veto. */
        new_reason = (reason > cur_reason) ? reason : cur_reason;
    } else {
        new_anchor = anchor;
        new_count = 1;
        new_reason = reason;
    }

    if (!ar_write(datadir, path, new_anchor, new_count, new_reason))
        return 0;
    /* Attribution: a cross-boot sentinel armed with no trace in any log left
     * the canonical rhett2 node's 2026-10-20 09:09 arming (anchor=0 count=1
     * reason=unspecified) unattributable — no subsystem logged, no driver was
     * active, and the file's own staged-replace name (which embeds the pid)
     * is unlinked on success. One line here names the writing process for
     * every arming site, present and future, in the stream that process
     * actually owns (service journal, CLI stderr, test output). */
    fprintf(stderr,  // obs-ok:storage-primitive-error
            "[boot] boot_auto_reindex: armed request anchor=%d count=%d "
            "reason=%s pid=%lld\n",
            (int)new_anchor, new_count,
            boot_auto_reindex_reason_name(new_reason),
            (long long)os_proc_current_pid());
    return new_count;
}

bool boot_auto_reindex_mark_terminal(const char *datadir, int32_t anchor)
{
    if (!datadir)
        return false;
    if (ar_write_refused("mark_terminal", datadir))
        return false;
    char path[512];
    ar_path(datadir, path, sizeof(path));
    /* The terminal marker preserves the recorded reason class so an operator
     * (and `boot_auto_reindex_reason_of`) can still see WHY the budget was
     * spent after the node parks. */
    int32_t a = 0;
    int c = 0;
    int r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    ar_read(path, &a, &c, &r);
    bool marked = ar_write(datadir, path, anchor, BOOT_AUTO_REINDEX_TERMINAL, r);
    if (marked)
        fprintf(stderr,  // obs-ok:storage-primitive-error
                "[boot] boot_auto_reindex: terminal marker written anchor=%d "
                "reason=%s pid=%lld\n",
                (int)anchor, boot_auto_reindex_reason_name(r),
                (long long)os_proc_current_pid());
    return marked;
}

bool boot_auto_reindex_is_terminal(const char *datadir)
{
    if (!datadir)
        return false;
    char path[512];
    ar_path(datadir, path, sizeof(path));
    int32_t a = 0;
    int c = 0;
    int r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    if (!ar_read(path, &a, &c, &r))
        return false;
    return c == BOOT_AUTO_REINDEX_TERMINAL;
}

bool boot_auto_reindex_pending(const char *datadir)
{
    if (!datadir)
        return false;
    char path[512];
    ar_path(datadir, path, sizeof(path));
    if (platform_private_path_absent(path))
        return false;
    /* A terminal marker is present-but-not-pending: the budget is spent, so the
     * next boot must NOT consume it as a reindex request. */
    int32_t a = 0;
    int c = 0;
    int r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    if (ar_read(path, &a, &c, &r) && c == BOOT_AUTO_REINDEX_TERMINAL)
        return false;
    return true;
}

bool boot_auto_reindex_status(const char *datadir, int32_t *anchor,
                              int *count)
{
    if (anchor)
        *anchor = 0;
    if (count)
        *count = 0;
    if (!datadir)
        return false;

    char path[512];
    ar_path(datadir, path, sizeof(path));
    int32_t a = 0;
    int c = 0;
    int r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    if (!ar_read(path, &a, &c, &r))
        return false;
    if (anchor)
        *anchor = a;
    if (count)
        *count = c;
    return true;
}

int boot_auto_reindex_reason_of(const char *datadir)
{
    if (!datadir)
        return BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    char path[512];
    ar_path(datadir, path, sizeof(path));
    int32_t a = 0;
    int c = 0;
    int r = BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    if (!ar_read(path, &a, &c, &r))
        return BOOT_AUTO_REINDEX_REASON_UNSPECIFIED;
    return r;
}

void boot_auto_reindex_clear(const char *datadir)
{
    if (!datadir)
        return;
    if (ar_write_refused("clear", datadir))
        return;
    char path[512];
    ar_path(datadir, path, sizeof(path));
    if (platform_private_path_absent(path))
        return;
    struct platform_private_file file;
    struct platform_private_file_identity identity;
    platform_private_file_init(&file);
    if (platform_private_file_open_locked(path, &file) &&
        platform_private_file_identity(&file, &identity) &&
        platform_private_file_retire_if_identity(&file, path, &identity))
        (void)platform_private_parent_flush(datadir);
    platform_private_file_close(&file);
}

/* ── Repair-episode ledger ───────────────────────────────────────────────
 * Contract + why the attempt count cannot live in the request file:
 * storage/boot_auto_reindex.h. */

static void ep_path(const char *datadir, char *out, size_t n)
{
    snprintf(out, n, "%s/boot_repair_episode", datadir);
}

uint64_t boot_repair_episode_signature(int tip_h, int zero_nbits,
                                       int mismatches, int first_mismatch_h)
{
    /* FNV-1a over the four measured fields. The point is only that an
     * IDENTICAL finding hashes identically and a materially different one
     * (the damage moved, or partly healed) does not — never collision
     * resistance against an adversary: nothing here is attacker-chosen, and
     * the worst a collision could do is retire an episode one boot early. */
    uint64_t h = 1469598103934665603ULL;
    const int fields[4] = { tip_h, zero_nbits, mismatches, first_mismatch_h };
    for (size_t i = 0; i < 4; i++) {
        uint8_t buf[4];
        zcl_write_u32_le(buf, (uint32_t)fields[i]);
        for (int b = 0; b < 4; b++) {
            h ^= (uint64_t)buf[b];
            h *= 1099511628211ULL;
        }
    }
    /* Never zero: an absent ledger reads back as 0, and the two must not be
     * confusable. */
    return h ? h : 1ULL;
}

/* Read "<signature> <attempts>". Returns true iff a well-formed record was
 * read; on any miss *sig=0 and *attempts=0. Mirrors ar_read's torn-read guard
 * (snapshot before and after, compared field-wise). */
static bool ep_read(const char *path, uint64_t *sig, int *attempts)
{
    *sig = 0;
    *attempts = 0;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &before) ||
        before.size == 0 || before.size >= 64) {
        platform_positioned_file_close(&file);
        return false;
    }
    char buf[64];
    int64_t got = platform_positioned_file_read(
        &file, buf, (size_t)before.size, 0);
    bool ok = got == (int64_t)before.size &&
              platform_positioned_file_snapshot(&file, &after) &&
              platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (ok && !memchr(buf, '\0', (size_t)before.size)) {
        buf[before.size] = '\0';
        ok = ep_parse(buf, sig, attempts);
    } else { ok = false; }
    if (!ok) {
        *sig = 0;
        *attempts = 0;
    }
    return ok;
}

int boot_repair_episode_note(const char *datadir, uint64_t signature)
{
    if (!datadir || !datadir[0] || signature == 0)
        return 0;
    if (ar_write_refused("episode_note", datadir))
        return 0;

    char path[512];
    ep_path(datadir, path, sizeof(path));

    uint64_t cur_sig = 0;
    int cur_attempts = 0;
    (void)ep_read(path, &cur_sig, &cur_attempts);

    /* A DIFFERENT finding is a different episode: the datadir changed under
     * us (the damage moved, healed partly, or a new fault replaced it), so the
     * allowance starts over. Only the IDENTICAL finding climbs — that is the
     * one a further restart provably cannot improve. */
    int attempts = (cur_sig == signature && cur_attempts > 0)
                       ? cur_attempts + 1
                       : 1;

    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%llu %d\n",
                       (unsigned long long)signature, attempts);
    if (len < 0 || len >= (int)sizeof(buf))
        return 0;
    if (!ar_durable_write(datadir, path, buf, (size_t)len))
        return 0;
    return attempts;
}

bool boot_repair_episode_status(const char *datadir, uint64_t *signature,
                                int *attempts)
{
    if (signature)
        *signature = 0;
    if (attempts)
        *attempts = 0;
    if (!datadir || !datadir[0])
        return false;
    char path[512];
    ep_path(datadir, path, sizeof(path));
    uint64_t s = 0;
    int a = 0;
    if (!ep_read(path, &s, &a))
        return false;
    if (signature)
        *signature = s;
    if (attempts)
        *attempts = a;
    return true;
}

void boot_repair_episode_clear(const char *datadir)
{
    if (!datadir || !datadir[0])
        return;
    if (ar_write_refused("episode_clear", datadir))
        return;
    char path[512];
    ep_path(datadir, path, sizeof(path));
    if (platform_private_path_absent(path))
        return;
    struct platform_private_file file;
    struct platform_private_file_identity identity;
    platform_private_file_init(&file);
    if (platform_private_file_open_locked(path, &file) &&
        platform_private_file_identity(&file, &identity) &&
        platform_private_file_retire_if_identity(&file, path, &identity))
        (void)platform_private_parent_flush(datadir);
    platform_private_file_close(&file);
}
