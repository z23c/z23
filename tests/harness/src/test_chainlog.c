/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_chainlog — the engine/modules/chainlog gate.
 *
 * The module makes one claim: nothing in a log's history can be changed
 * without the change showing. Most cases corrupt a log on purpose and require
 * the right refusal, by name and sequence number.
 *
 *  1. A RESTART IS INVISIBLE TO THE CHAIN. Five records written in one
 *     session and five written across five open/close cycles produce the
 *     same head. If they did not, a node's history would depend on when it
 *     was restarted and no two nodes could ever agree.
 *
 *  2. A LOG IS BOUND TO ITS STREAM. The stream id is hashed into the header,
 *     the header seeds the chain, so the same records under a different
 *     stream give a different head and frames cannot be lifted between logs.
 *
 *  3. AN EDIT IS NAMED, NOT JUST DETECTED. Flipping one bit of one payload
 *     must refuse with BROKEN_CHAIN and report the sequence number of the
 *     first frame that does not verify — and must report the records before
 *     it as good, because a localised break is what makes the log useful
 *     rather than merely alarming.
 *
 *  4. TORN IS NOT TAMPERED. An interrupted append leaves an uncommitted tail
 *     and must be recovered silently-but-reported. A committed frame that
 *     does not verify must refuse and must NOT be truncated: discarding it
 *     would destroy the evidence that something was altered. The two cases
 *     are exercised side by side because confusing them is the whole risk.
 *
 *  5. verify() NEVER WRITES. The file size is captured before and after. An
 *     auditor that repairs what it is auditing is not an auditor.
 *
 *  6. EVERY SINGLE BIT IS LOAD-BEARING. The last case flips every bit of a
 *     complete log file in turn and requires that each flip is noticed —
 *     the same discipline node_character_wire.c is held to. A bit nobody
 *     notices is a bit an attacker can use.
 */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "base/log_macros.h"
#include "platform/private_file.h"
#if !defined(_WIN32)
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <stdio.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* Compile the real module with local I/O interception, without global hooks. */
static unsigned cl_fault_at, cl_io_calls;
static bool cl_injection_ok;
static unsigned cl_open_fault;
static bool cl_fault_size(struct platform_private_file *f, uint64_t *n)
{
    if (cl_open_fault == 1) { cl_open_fault = 0; return false; }
    return platform_private_file_size(f, n);
}
static bool cl_fault_truncate(struct platform_private_file *f, uint64_t n)
{
    if (cl_open_fault == 3) { cl_open_fault = 0; return false; }
    return platform_private_file_truncate(f, n);
}
static char cl_diagnostic[512];
static void cl_capture_log(enum zcl_log_level level, const char *fmt, ...)
    ZCL_PRINTF_LIKE(2, 3);
static void cl_capture_log(enum zcl_log_level level, const char *fmt, ...)
{
    (void)level;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(cl_diagnostic, sizeof cl_diagnostic, fmt, ap);
    va_end(ap);
}
static bool cl_fault_write(struct platform_private_file *f, const void *p, size_t n, uint64_t at)
{
    if (++cl_io_calls == cl_fault_at) {
        cl_injection_ok = platform_private_file_write_at(f, p, n / 2, at);
        return false;
    }
    return platform_private_file_write_at(f, p, n, at);
}
static bool cl_fault_flush(struct platform_private_file *f)
{
    if (++cl_io_calls == cl_fault_at) return false;
    return platform_private_file_flush(f);
}
#define zcl_chainlog_status_label cl_local_status_label
#define zcl_chainlog_open cl_local_open
#define zcl_chainlog_open_readonly cl_local_open_readonly
#define zcl_chainlog_close cl_local_close
#define zcl_chainlog_append cl_local_append
#define zcl_chainlog_read cl_local_read
#define zcl_chainlog_count cl_local_count
#define zcl_chainlog_head cl_local_head
#define zcl_chainlog_verify cl_local_verify
#include "chainlog/chainlog.h"
/* Apply read faults only to the prefix returned to this fixture. */
static enum { CL_READ_NORMAL, CL_READ_FAIL, CL_READ_OVERSIZE, CL_READ_SHORTEN } cl_read_fault;
static bool cl_fault_read(struct platform_private_file *f, void *p, size_t n,
                          uint64_t at)
{
    if (cl_open_fault == 2) { cl_open_fault = 0; return false; }
    if (cl_read_fault == CL_READ_FAIL && n == ZCL_CHAINLOG_PREFIX_BYTES)
        return false;
    if (!platform_private_file_read_at(f, p, n, at))
        return false;
    if (cl_read_fault == CL_READ_OVERSIZE && n == ZCL_CHAINLOG_PREFIX_BYTES)
        memset((uint8_t *)p + 12, 0xff, 4);
    if (cl_read_fault == CL_READ_SHORTEN && n == ZCL_CHAINLOG_PREFIX_BYTES)
        ((uint8_t *)p)[15] = 7;
    return true;
}
#define platform_private_file_size cl_fault_size
#define platform_private_file_truncate cl_fault_truncate
#define platform_private_file_read_at cl_fault_read
#define platform_private_file_write_at cl_fault_write
#define platform_private_file_flush cl_fault_flush
#define zcl_log_emit_at cl_capture_log
#include "../../../engine/modules/chainlog/src/chainlog.c"
#undef zcl_log_emit_at
#undef platform_private_file_size
#undef platform_private_file_truncate
#undef platform_private_file_read_at
#undef platform_private_file_write_at
#undef platform_private_file_flush

#define CL_CHECK(name, expr)                                          \
    do {                                                              \
        const bool cl_ok_ = (expr);                                   \
        if (!cl_ok_) failures++;                                      \
        printf("chainlog: %s %s\n", cl_ok_ ? "OK  " : "FAIL", (name)); \
    } while (0)

static const uint8_t k_stream_a[32] = {
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
    0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
    0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
};
static bool open_diagnostic(const char *path, bool readonly, const char *stage, const char *action)
{
    return strstr(cl_diagnostic, path) && strstr(cl_diagnostic, readonly ? "mode=readonly" : "mode=writable") &&
        strstr(cl_diagnostic, stage) && strstr(cl_diagnostic, "failed;") && strstr(cl_diagnostic, action);
}
static const uint8_t k_stream_b[32] = {
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
    0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
    0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7,
    0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
};

/* Three short records, used by nearly every case so the expected sequence
 * numbers below can be read off directly. */
static const char *const k_body[] = { "alpha", "beta", "gamma" };
#define BODY_N (sizeof k_body / sizeof k_body[0])

/* ── file helpers ──────────────────────────────────────────────────── */

static long file_size(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long n = ftell(f);
    fclose(f);
    return n;
}

static uint8_t *file_slurp(const char *path, size_t *len)
{
    long n = file_size(path);
    if (n <= 0)
        return NULL;
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    uint8_t *buf = zcl_malloc((size_t)n, "test_chainlog_slurp");
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

static bool file_spill(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(buf, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

/* Flip one bit of a file in place. */
static bool file_flip_bit(const char *path, size_t bit)
{
    size_t len = 0;
    uint8_t *buf = file_slurp(path, &len);
    if (!buf || bit / 8 >= len) {
        free(buf);
        return false;
    }
    buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    bool ok = file_spill(path, buf, len);
    free(buf);
    return ok;
}

static bool file_shorten(const char *path, size_t drop)
{
    size_t len = 0;
    uint8_t *buf = file_slurp(path, &len);
    if (!buf || drop >= len) {
        free(buf);
        return false;
    }
    bool ok = file_spill(path, buf, len - drop);
    free(buf);
    return ok;
}

/* Write `count` records of k_body into a fresh log; returns the head. */
static bool build_log(const char *path, const uint8_t stream[32], size_t count,
                      uint8_t head[32])
{
    struct zcl_chainlog_report rep;
    struct zcl_chainlog *log = zcl_chainlog_open(path, stream, &rep);
    if (!log)
        return false;
    bool ok = true;
    for (size_t i = 0; i < count && ok; i++) {
        const char *b = k_body[i % BODY_N];
        ok = zcl_chainlog_append(log, (uint32_t)(i + 1), b, strlen(b), NULL,
                                 NULL) == ZCL_CHAINLOG_OK;
    }
    if (ok && head)
        ok = zcl_chainlog_head(log, head);
    zcl_chainlog_close(log);
    return ok;
}

/* ── 1. round trip, and a restart the chain cannot see ─────────────── */

/* Append every record of k_body to an open log, requiring each append to
 * come back with its dense sequence number. */
static bool append_body_records(struct zcl_chainlog *log)
{
    uint64_t seq = 0;
    bool appended = true;
    for (size_t i = 0; i < BODY_N; i++)
        appended = appended &&
                   zcl_chainlog_append(log, (uint32_t)(i + 1), k_body[i],
                                       strlen(k_body[i]), &seq, NULL) ==
                       ZCL_CHAINLOG_OK &&
                   seq == (uint64_t)(i + 1);
    return appended;
}

/* Read every record back through the API that re-verifies on the way. */
static bool read_back_body_records(struct zcl_chainlog *log)
{
    bool read_ok = true;
    for (size_t i = 0; i < BODY_N; i++) {
        char buf[64] = { 0 };
        size_t len = 0;
        uint32_t kind = 0;
        read_ok = read_ok &&
                  zcl_chainlog_read(log, (uint64_t)(i + 1), &kind, buf,
                                    sizeof buf, &len) == ZCL_CHAINLOG_OK &&
                  kind == (uint32_t)(i + 1) && len == strlen(k_body[i]) &&
                  memcmp(buf, k_body[i], len) == 0;
    }
    return read_ok;
}

static int case_roundtrip(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "rt");
    char path[640];
    snprintf(path, sizeof path, "%s/one.chainlog", dir);

    struct zcl_chainlog_report rep;
    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("a new log opens", log != NULL);
    CL_CHECK("and starts empty",
             rep.status == ZCL_CHAINLOG_OK && rep.records == 0 &&
                 rep.torn_bytes == 0);
    if (!log) {
        test_cleanup_tmpdir(dir);
        return failures;
    }

    bool appended = append_body_records(log);
    CL_CHECK("three records append with dense sequence numbers", appended);
    CL_CHECK("the count agrees", zcl_chainlog_count(log) == BODY_N);

    uint8_t head_live[32] = { 0 };
    CL_CHECK("a head is available", zcl_chainlog_head(log, head_live));

    bool read_ok = read_back_body_records(log);
    CL_CHECK("every record reads back with its kind and payload", read_ok);
    zcl_chainlog_close(log);

    /* Reopen: the head must be the same value, recomputed from the file. */
    struct zcl_chainlog_report rep2;
    struct zcl_chainlog *again = zcl_chainlog_open(path, k_stream_a, &rep2);
    CL_CHECK("it reopens", again != NULL);
    CL_CHECK("with nothing torn and every record accepted",
             rep2.status == ZCL_CHAINLOG_OK && rep2.records == BODY_N &&
                 rep2.torn_bytes == 0);
    CL_CHECK("and recomputes the identical head",
             memcmp(rep2.head, head_live, 32) == 0);

    if (again) {
        uint64_t next = 0;
        CL_CHECK("appending after a reopen continues the sequence",
                 zcl_chainlog_append(again, 9, "delta", 5, &next, NULL) ==
                         ZCL_CHAINLOG_OK &&
                     next == BODY_N + 1);
        zcl_chainlog_close(again);
    }

    /* verify() agrees with open(), from the outside, without a handle. */
    struct zcl_chainlog_report rep3;
    CL_CHECK("verify walks the same log",
             zcl_chainlog_verify(path, k_stream_a, &rep3) == ZCL_CHAINLOG_OK &&
                 rep3.records == BODY_N + 1);

    test_cleanup_tmpdir(dir);
    return failures;
}

static int case_restart_invisible(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "restart");
    char one[640], many[640];
    snprintf(one, sizeof one, "%s/one_session.chainlog", dir);
    snprintf(many, sizeof many, "%s/five_sessions.chainlog", dir);

    uint8_t head_one[32] = { 0 };
    CL_CHECK("five records in one session", build_log(one, k_stream_a, 5,
                                                      head_one));

    /* The same five, one open/close per record. */
    bool ok = true;
    uint8_t head_many[32] = { 0 };
    for (size_t i = 0; i < 5 && ok; i++) {
        struct zcl_chainlog_report rep;
        struct zcl_chainlog *log = zcl_chainlog_open(many, k_stream_a, &rep);
        if (!log) {
            ok = false;
            break;
        }
        const char *b = k_body[i % BODY_N];
        ok = zcl_chainlog_append(log, (uint32_t)(i + 1), b, strlen(b), NULL,
                                 NULL) == ZCL_CHAINLOG_OK &&
             zcl_chainlog_head(log, head_many);
        zcl_chainlog_close(log);
    }
    CL_CHECK("five records across five sessions", ok);
    CL_CHECK("a restart is invisible to the chain",
             memcmp(head_one, head_many, 32) == 0);
    size_t la = 0, lb = 0;
    uint8_t *ba = file_slurp(one, &la);
    uint8_t *bb = file_slurp(many, &lb);
    CL_CHECK("and the two files are byte-identical",
             ba && bb && la == lb && la > 0 && memcmp(ba, bb, la) == 0);
    free(ba);
    free(bb);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 2. the log is bound to its stream ─────────────────────────────── */

static int case_stream_binding(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "stream");
    char a[640], b[640];
    snprintf(a, sizeof a, "%s/a.chainlog", dir);
    snprintf(b, sizeof b, "%s/b.chainlog", dir);

    uint8_t head_a[32] = { 0 }, head_b[32] = { 0 };
    CL_CHECK("a log builds under stream A", build_log(a, k_stream_a, 3, head_a));
    CL_CHECK("the same records build under stream B",
             build_log(b, k_stream_b, 3, head_b));
    CL_CHECK("identical records under different streams differ",
             memcmp(head_a, head_b, 32) != 0);

    struct zcl_chainlog_report rep;
    struct zcl_chainlog *wrong = zcl_chainlog_open(a, k_stream_b, &rep);
    CL_CHECK("opening a log as the wrong stream refuses", wrong == NULL);
    CL_CHECK("and says which way it is wrong",
             rep.status == ZCL_CHAINLOG_STREAM_MISMATCH);
    zcl_chainlog_close(wrong);

    CL_CHECK("verify refuses the wrong stream too",
             zcl_chainlog_verify(a, k_stream_b, &rep) ==
                 ZCL_CHAINLOG_STREAM_MISMATCH);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 3. an edit is named ───────────────────────────────────────────── */

static int case_tampered_record(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "tamper");
    char path[640];
    snprintf(path, sizeof path, "%s/edited.chainlog", dir);

    CL_CHECK("a three-record log builds", build_log(path, k_stream_a, 3, NULL));
    long before = file_size(path);

    /* Frame 2's payload starts after the header and one whole frame:
     *   header 64 + (16 + 5 + 32 + 16) for "alpha" = 133, then 16 of prefix. */
    const size_t frame2_payload = 64u + (16u + 5u + 32u + 16u) + 16u;
    CL_CHECK("one bit of the middle record is flipped",
             file_flip_bit(path, frame2_payload * 8 + 3));

    struct zcl_chainlog_report rep;
    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("the log refuses to open", log == NULL);
    CL_CHECK("naming a broken chain",
             rep.status == ZCL_CHAINLOG_BROKEN_CHAIN);
    CL_CHECK("at exactly the edited record", rep.first_bad_seq == 2);
    CL_CHECK("with the records before it still counted as good",
             rep.records == 1);
    CL_CHECK("and nothing was truncated to make it pass",
             file_size(path) == before);
    zcl_chainlog_close(log);

    struct zcl_chainlog_report vrep;
    CL_CHECK("verify reaches the same verdict",
             zcl_chainlog_verify(path, k_stream_a, &vrep) ==
                     ZCL_CHAINLOG_BROKEN_CHAIN &&
                 vrep.first_bad_seq == 2);
    CL_CHECK("and verify left the file exactly as it found it",
             file_size(path) == before);

    test_cleanup_tmpdir(dir);
    return failures;
}

static int case_tampered_header(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "hdr");
    char empty[640], full[640];
    snprintf(empty, sizeof empty, "%s/empty.chainlog", dir);
    snprintf(full, sizeof full, "%s/full.chainlog", dir);

    /* An EMPTY log has no frames to break, so only the header's own digest
     * can catch an edit. That is exactly why the digest is there. */
    CL_CHECK("an empty log is created", build_log(empty, k_stream_a, 0, NULL));
    CL_CHECK("a bit of its stream id is flipped", file_flip_bit(empty, 16 * 8));
    struct zcl_chainlog_report rep;
    CL_CHECK("an empty log still notices a header edit",
             zcl_chainlog_open(empty, k_stream_a, &rep) == NULL &&
                 rep.status == ZCL_CHAINLOG_FORMAT);

    /* The reserved word is checked, not ignored. */
    CL_CHECK("a populated log builds", build_log(full, k_stream_a, 2, NULL));
    CL_CHECK("a bit of the reserved word is set", file_flip_bit(full, 12 * 8));
    CL_CHECK("a set reserved bit refuses rather than being skipped",
             zcl_chainlog_open(full, k_stream_a, &rep) == NULL &&
                 rep.status == ZCL_CHAINLOG_FORMAT);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 4. torn is not tampered ───────────────────────────────────────── */

static int case_torn_tail(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "torn");
    char path[640];
    snprintf(path, sizeof path, "%s/torn.chainlog", dir);

    CL_CHECK("a three-record log builds", build_log(path, k_stream_a, 3, NULL));
    uint8_t head2[32] = { 0 };
    {   /* the head after two records, for comparison below */
        char two[640];
        snprintf(two, sizeof two, "%s/two.chainlog", dir);
        CL_CHECK("a two-record log builds for comparison",
                 build_log(two, k_stream_a, 2, head2));
    }

    /* Cut the last frame in half: an append interrupted in phase 1. What
     * open() discards is the whole INCOMPLETE FRAME REMAINDER, not the
     * number of bytes removed here — the surviving half was never
     * committed either. */
    const size_t last_frame = 16u + 5u + 32u + 16u; /* "gamma" */
    const size_t cut = last_frame / 2;
    const size_t torn = last_frame - cut;
    CL_CHECK("the last frame is cut short", file_shorten(path, cut));
    long torn_size = file_size(path);

    /* verify() reports it and must not repair it. */
    struct zcl_chainlog_report vrep;
    CL_CHECK("verify accepts the committed part",
             zcl_chainlog_verify(path, k_stream_a, &vrep) == ZCL_CHAINLOG_OK);
    CL_CHECK("reports two good records and a torn tail",
             vrep.records == 2 && vrep.torn_bytes == torn);
    CL_CHECK("and changed nothing", file_size(path) == torn_size);

    /* open() recovers: the uncommitted bytes go, the history stays. */
    struct zcl_chainlog_report rep;
    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("open recovers the log", log != NULL);
    CL_CHECK("keeping the two committed records",
             rep.status == ZCL_CHAINLOG_OK && rep.records == 2);
    CL_CHECK("and saying how much it discarded",
             rep.torn_bytes == torn);
    CL_CHECK("the recovered head is the head after two records",
             memcmp(rep.head, head2, 32) == 0);
    CL_CHECK("the file actually shrank",
             file_size(path) == torn_size - (long)torn);

    if (log) {
        uint64_t seq = 0;
        CL_CHECK("and appending resumes at the right sequence number",
                 zcl_chainlog_append(log, 7, "resumed", 7, &seq, NULL) ==
                         ZCL_CHAINLOG_OK &&
                     seq == 3);
        zcl_chainlog_close(log);
    }

    test_cleanup_tmpdir(dir);
    return failures;
}

static int case_uncommitted_gap(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "gap");
    char path[640];
    snprintf(path, sizeof path, "%s/gap.chainlog", dir);

    CL_CHECK("a three-record log builds", build_log(path, k_stream_a, 3, NULL));
    long before = file_size(path);

    /* Break the FIRST frame's commit sentinel. No crash can produce this —
     * a later frame is committed and an earlier one is not — so it must
     * refuse rather than truncate two good records away. */
    const size_t sentinel1 = 64u + 16u + 5u + 32u;
    CL_CHECK("a bit of the first commit sentinel is flipped",
             file_flip_bit(path, sentinel1 * 8 + 1));

    struct zcl_chainlog_report rep;
    CL_CHECK("the log refuses to open",
             zcl_chainlog_open(path, k_stream_a, &rep) == NULL);
    CL_CHECK("naming an uncommitted frame with history after it",
             rep.status == ZCL_CHAINLOG_UNCOMMITTED_GAP);
    CL_CHECK("at the first record", rep.first_bad_seq == 1);
    CL_CHECK("and it refused instead of truncating",
             file_size(path) == before);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 5. every bit is load-bearing ──────────────────────────────────── */

static int case_bit_sweep(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "sweep");
    char golden[640], work[640];
    snprintf(golden, sizeof golden, "%s/golden.chainlog", dir);
    snprintf(work, sizeof work, "%s/work.chainlog", dir);

    uint8_t head[32] = { 0 };
    CL_CHECK("a two-record log builds", build_log(golden, k_stream_a, 2, head));

    size_t len = 0;
    uint8_t *pristine = file_slurp(golden, &len);
    CL_CHECK("its bytes are readable", pristine != NULL && len > 0);
    if (!pristine) {
        test_cleanup_tmpdir(dir);
        return failures;
    }

    size_t missed = 0;
    size_t first_missed_bit = 0;
    for (size_t bit = 0; bit < len * 8; bit++) {
        if (!file_spill(work, pristine, len) || !file_flip_bit(work, bit)) {
            missed++;
            continue;
        }
        struct zcl_chainlog_report rep;
        struct zcl_chainlog *log = zcl_chainlog_open(work, k_stream_a, &rep);
        /* Noticed means: refused outright, or opened with a different story
         * than the pristine log told — fewer records, a discarded tail, or a
         * different head. A flip that changes none of those is a flip
         * nobody would ever see. */
        bool noticed = (log == NULL) || rep.records != 2 ||
                       rep.torn_bytes != 0 || memcmp(rep.head, head, 32) != 0;
        if (!noticed) {
            if (missed == 0)
                first_missed_bit = bit;
            missed++;
        }
        zcl_chainlog_close(log);
    }
    free(pristine);

    if (missed)
        printf("chainlog: first unnoticed bit was %zu of %zu\n",
               first_missed_bit, len * 8);
    CL_CHECK("every single bit of the file is noticed when flipped",
             missed == 0);

    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 6. the surface refuses nonsense ───────────────────────────────── */

static int check_read_arguments(struct zcl_chainlog *log)
{
    int failures = 0;
    size_t got = 777;
    char small[4];
    CL_CHECK("record zero does not exist",
             zcl_chainlog_read(log, 0, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_ARGUMENT && got == 0);
    got = 777;
    CL_CHECK("a record past the end is NOT_FOUND",
             zcl_chainlog_read(log, 99, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_NOT_FOUND && got == 0);
    got = 777;
    CL_CHECK("a NULL log refuses with zero length",
             zcl_chainlog_read(NULL, 2, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_ARGUMENT && got == 0);
    CL_CHECK("a NULL length refuses",
             zcl_chainlog_read(log, 2, NULL, small, sizeof small, NULL) ==
                 ZCL_CHAINLOG_ARGUMENT);
    return failures;
}

static int check_read_prefix_refusals(struct zcl_chainlog *log)
{
    int failures = 0;
    size_t got = 777;
    char small[4];
    cl_read_fault = CL_READ_FAIL;
    CL_CHECK("a failed prefix read reports zero length",
             zcl_chainlog_read(log, 2, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_IO && got == 0);
    cl_read_fault = CL_READ_OVERSIZE;
    got = 777;
    CL_CHECK("a refused prefix length reports zero length",
             zcl_chainlog_read(log, 2, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_FORMAT && got == 0);
    cl_read_fault = CL_READ_SHORTEN;
    got = 777;
    CL_CHECK("a broken frame never publishes its unverified decoded length",
             zcl_chainlog_read(log, 2, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_BROKEN_CHAIN && got == 0);
    cl_read_fault = CL_READ_NORMAL;
    char full[8] = {0};
    got = 777;
    CL_CHECK("a valid read retains its true size and bytes",
             zcl_chainlog_read(log, 2, NULL, full, sizeof full, &got) ==
                 ZCL_CHAINLOG_OK);
    CL_CHECK("a valid read reports eight bytes", got == 8);
    CL_CHECK("a valid read copies the record", memcmp(full, "abcdefgh", sizeof full) == 0);
    return failures;
}

static int case_surface(void)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "surface");
    char path[640];
    snprintf(path, sizeof path, "%s/surface.chainlog", dir);

    struct zcl_chainlog_report rep;
    CL_CHECK("a NULL path refuses",
             zcl_chainlog_open(NULL, k_stream_a, &rep) == NULL &&
                 rep.status == ZCL_CHAINLOG_ARGUMENT);
    CL_CHECK("a NULL stream refuses",
             zcl_chainlog_open(path, NULL, &rep) == NULL &&
                 rep.status == ZCL_CHAINLOG_ARGUMENT);
    CL_CHECK("open without a report refuses",
             zcl_chainlog_open(path, k_stream_a, NULL) == NULL);
    CL_CHECK("verify without a report refuses",
             zcl_chainlog_verify(path, k_stream_a, NULL) ==
                 ZCL_CHAINLOG_ARGUMENT);
    CL_CHECK("a NULL log has no records", zcl_chainlog_count(NULL) == 0);
    CL_CHECK("a NULL log has no head", !zcl_chainlog_head(NULL, NULL));
    CL_CHECK("appending to nothing refuses",
             zcl_chainlog_append(NULL, 1, "x", 1, NULL, NULL) ==
                 ZCL_CHAINLOG_ARGUMENT);
    zcl_chainlog_close(NULL); /* must not crash */

    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("a log opens", log != NULL);
    if (!log) {
        test_cleanup_tmpdir(dir);
        return failures;
    }

    CL_CHECK("a payload over the ceiling refuses, it is not split",
             zcl_chainlog_append(log, 1, "x", ZCL_CHAINLOG_PAYLOAD_MAX + 1,
                                 NULL, NULL) == ZCL_CHAINLOG_ARGUMENT);
    CL_CHECK("a length with no payload refuses",
             zcl_chainlog_append(log, 1, NULL, 4, NULL, NULL) ==
                 ZCL_CHAINLOG_ARGUMENT);
    CL_CHECK("a refused append left the log empty",
             zcl_chainlog_count(log) == 0);

    uint64_t seq = 0;
    CL_CHECK("an empty payload is a legal record",
             zcl_chainlog_append(log, 5, NULL, 0, &seq, NULL) ==
                     ZCL_CHAINLOG_OK &&
                 seq == 1);
    CL_CHECK("a real record follows it",
             zcl_chainlog_append(log, 6, "abcdefgh", 8, &seq, NULL) ==
                     ZCL_CHAINLOG_OK &&
                 seq == 2);

    size_t got = 0;
    char small[4];
    CL_CHECK("a buffer too small is refused, not silently cut",
             zcl_chainlog_read(log, 2, NULL, small, sizeof small, &got) ==
                 ZCL_CHAINLOG_TRUNCATED);
    CL_CHECK("and it says how much room the record needs", got == 8);
    failures += check_read_arguments(log);
    failures += check_read_prefix_refusals(log);
    got = 777;
    CL_CHECK("an empty record reads back as empty",
             zcl_chainlog_read(log, 1, NULL, small, sizeof small, &got) ==
                     ZCL_CHAINLOG_OK &&
                 got == 0);

    CL_CHECK("every status names itself",
             strcmp(zcl_chainlog_status_label(ZCL_CHAINLOG_OK), "OK") == 0 &&
                 strcmp(zcl_chainlog_status_label(ZCL_CHAINLOG_BROKEN_CHAIN),
                        "BROKEN_CHAIN") == 0 &&
                 strcmp(zcl_chainlog_status_label(
                            (enum zcl_chainlog_status)77),
                        "UNKNOWN_STATUS") == 0);

    zcl_chainlog_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool busy_observation_diagnostic(const char *path)
{
    struct zcl_chainlog_report report;
    cl_diagnostic[0] = '\0';
    struct zcl_chainlog *log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
    bool refused = !log && report.status == ZCL_CHAINLOG_IO &&
        open_diagnostic(path, true, "open observation", "check path/access or writer, then retry");
    zcl_chainlog_close(log);
    return refused;
}

static int case_observation_lock(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "chainlog", "observation_lock");
    (void)snprintf(path, sizeof(path), "%s/log", dir);
    struct zcl_chainlog_report report;
#if !defined(_WIN32)
    char invalid[320];
    (void)snprintf(invalid, sizeof(invalid), "%s/pipe", dir);
    struct platform_private_file refused;
    platform_private_file_init(&refused);
    CL_CHECK("FIFO fixture", mkfifo(invalid, 0600) == 0);
    CL_CHECK("non-regular observation refuses without waiting",
        !platform_private_file_open_observation(invalid, &refused));
    platform_private_file_close(&refused);
    CL_CHECK("remove FIFO fixture", unlink(invalid) == 0);
    CL_CHECK("symlink fixture", symlink("log", invalid) == 0);
    CL_CHECK("observation refuses symlink",
        !platform_private_file_open_observation(invalid, &refused));
    platform_private_file_close(&refused);
    CL_CHECK("remove symlink fixture", unlink(invalid) == 0);
#endif
    CL_CHECK("lock fixture", build_log(path, k_stream_a, 1, NULL));
    struct platform_private_file held;
    platform_private_file_init(&held);
    CL_CHECK("exclusive writer held", platform_private_file_open_locked_wait(path, &held));
#if !defined(_WIN32)
    pid_t child = fork();
    if (child == 0) {
        alarm(2);
        _exit(busy_observation_diagnostic(path) ? 0 : 1);
    }
    int status = 0;
    CL_CHECK("observer refuses before writer releases",
        child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
#else
    CL_CHECK("observer refuses held writer with diagnostic", busy_observation_diagnostic(path));
#endif
    uint64_t size = 0;
    CL_CHECK("writer fixture size", platform_private_file_size(&held, &size));
    CL_CHECK("partial append under writer lock",
        platform_private_file_write_at(&held, "torn", 4, size) &&
        platform_private_file_flush(&held));
    struct zcl_chainlog *log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
    CL_CHECK("partial writer still unavailable", !log && report.status == ZCL_CHAINLOG_IO);
    zcl_chainlog_close(log);
    platform_private_file_close(&held);
#if !defined(_WIN32)
    CL_CHECK("unprivileged observation identity", geteuid() != 0);
    CL_CHECK("read-access fixture mode", chmod(path, 0400) == 0);
#endif
    log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
    CL_CHECK("read-only access preserves torn tail",
        log && report.records == 1 && report.torn_bytes == 4 && file_size(path) == (long)(size + 4));
    CL_CHECK("observation rejects append", zcl_chainlog_append(log, 1, "x", 1, NULL, NULL) == ZCL_CHAINLOG_ARGUMENT);
    zcl_chainlog_close(log);
#if !defined(_WIN32)
    CL_CHECK("restore fixture write access", chmod(path, 0600) == 0);
#endif
    log = zcl_chainlog_open(path, k_stream_a, &report);
    CL_CHECK("writer recovery unchanged", log && report.torn_bytes == 4 && file_size(path) == (long)size);
    zcl_chainlog_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int case_readonly(const char *fail_label, char dir[256])
{
    int failures = 0;
    char path[320];
    test_make_tmpdir(dir, 256, "chainlog", "readonly");
    (void)snprintf(path, sizeof(path), "%s/log", dir);
    struct zcl_chainlog_report report;
    struct zcl_chainlog *log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
    CL_CHECK("readonly open does not create", !log && file_size(path) < 0);
    zcl_chainlog_close(log);
    CL_CHECK("writer creates fixture", build_log(path, k_stream_a, 1, NULL));
    if (fail_label) zcl_alloc_fault_fail_next(fail_label);
    size_t original_len = 0;
    uint8_t *original = file_slurp(path, &original_len);
    if (!original) goto allocation_failed;
    uint8_t *torn = zcl_malloc(original_len + 4, "chainlog_readonly_test");
    if (!torn) { free(original); goto allocation_failed; }
    memcpy(torn, original, original_len);
    memcpy(torn + original_len, "torn", 4);
    CL_CHECK("fixture tail written", file_spill(path, torn, original_len + 4));
    log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
    CL_CHECK("readonly reports committed prefix and torn tail",
        log && report.records == 1 && report.torn_bytes == 4);
    CL_CHECK("readonly cannot append", zcl_chainlog_append(log, 1, "x", 1,
        NULL, NULL) == ZCL_CHAINLOG_ARGUMENT);
    zcl_chainlog_close(log);
    size_t after_len = 0;
    uint8_t *after = file_slurp(path, &after_len);
    CL_CHECK("readonly keeps every tail byte", after && after_len == original_len + 4 &&
        memcmp(after, torn, original_len + 4) == 0);
    free(after); free(torn); free(original);
    log = zcl_chainlog_open(path, k_stream_a, &report);
    CL_CHECK("writer recovery still removes tail", log && report.torn_bytes == 4 &&
        file_size(path) == (long)original_len);
    zcl_chainlog_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
allocation_failed:
    test_cleanup_tmpdir(dir);
    return failures + 1;
}

static int case_readonly_cleanup(void)
{
    int failures = 0;
    const char *const labels[] = {
        "test_chainlog_slurp", "chainlog_readonly_test"
    };
    char dir[256];
    struct stat st;
    for (size_t i = 0; i < sizeof labels / sizeof labels[0]; ++i) {
        int result = case_readonly(labels[i], dir);
        bool injected = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        CL_CHECK(labels[i], result == 1 && injected);
        errno = 0;
        CL_CHECK("allocation failure removes readonly fixture",
            stat(dir, &st) == -1 && errno == ENOENT);
        /* Also remove the fixture when exercising the restored defect. */
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

int test_chainlog(void);
static bool append_snapshot(const char *path, uint8_t buf[256], long *size)
{
    *size = file_size(path);
    if (*size <= 0 || *size > 256) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool ok = fread(buf, 1, (size_t)*size, f) == (size_t)*size;
    return fclose(f) == 0 && ok;
}

static bool sequence_refusal(const struct zcl_chainlog_report *rep, const uint8_t seed[32])
{
    return rep->status == ZCL_CHAINLOG_SEQUENCE && rep->first_bad_seq == 2 &&
        rep->records == 0 && rep->torn_bytes == 0 && memcmp(rep->head, seed, 32) == 0;
}

static bool sequence_bytes_match(const char *path, const uint8_t before[256], long size)
{
    uint8_t after[256];
    long after_size = 0;
    return append_snapshot(path, after, &after_size) && after_size == size &&
        memcmp(before, after, (size_t)size) == 0;
}

static int case_dense_sequence(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "sequence");
    (void)snprintf(path, sizeof path, "%s/log", dir);
    uint8_t before[256], seed[32];
    long size = 0;
    bool built = build_log(path, k_stream_a, 1, NULL);
    CL_CHECK("sequence fixture built", built);
    if (!built) goto cleanup;
    struct zcl_chainlog_report rep;
    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("normal sequence one accepted", log && rep.status == ZCL_CHAINLOG_OK &&
        rep.records == 1 && rep.first_bad_seq == 0 && rep.torn_bytes == 0);
    zcl_chainlog_close(log);
    bool saved = append_snapshot(path, before, &size);
    CL_CHECK("single alpha frame snapshot", saved && size == 133);
    if (!saved || size != 133) goto cleanup;
    /* Keep the existing frame layout and commit sentinel; only seq changes.
     * Rehash independently so the hash check cannot mask the sequence check. */
    zcl_write_u64_be(before + 64 + 4, 2);
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, before, 64);
    sha3_256_finalize(&hash, seed);
    sha3_256_init(&hash);
    sha3_256_write(&hash, seed, sizeof seed);
    sha3_256_write(&hash, before + 64, 16 + 5);
    sha3_256_finalize(&hash, before + 64 + 16 + 5);
    bool written = file_spill(path, before, (size_t)size);
    CL_CHECK("hash-valid sequence two fixture written", written);
    if (!written) goto cleanup;
    log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("hash-valid sequence gap refuses open", !log && sequence_refusal(&rep, seed));
    zcl_chainlog_close(log);
    CL_CHECK("sequence refusal preserves every byte", sequence_bytes_match(path, before, size));
    enum zcl_chainlog_status status = zcl_chainlog_verify(path, k_stream_a, &rep);
    CL_CHECK("hash-valid sequence gap refuses verify", status == ZCL_CHAINLOG_SEQUENCE &&
        sequence_refusal(&rep, seed));
    CL_CHECK("sequence audit preserves every byte", sequence_bytes_match(path, before, size));
cleanup:
    test_cleanup_tmpdir(dir);
    return failures;
}

static int failed_append_retry(struct zcl_chainlog *log, const char *path)
{
    int failures = 0;
    uint8_t before[256], after[256], head[32], out[32], untouched[32];
    long size = 0, after_size = 0;
    bool saved = append_snapshot(path, before, &size);
    CL_CHECK("failed append snapshot", saved);
    unsigned calls = cl_io_calls;
    uint64_t seq = 99;
    memset(out, 0xCC, sizeof out); memcpy(untouched, out, sizeof out);
    cl_diagnostic[0] = '\0';
    CL_CHECK("failed append retry refuses", zcl_chainlog_append(log, 2, NULL, 0, &seq, out) == ZCL_CHAINLOG_IO);
    CL_CHECK("retry diagnostic names operation, inputs and recovery",
        strstr(cl_diagnostic, "append refused after failed write:") &&
        strstr(cl_diagnostic, "kind=2 len=0 seq=1;") &&
        strstr(cl_diagnostic, "close and reopen"));
    CL_CHECK("retry performs no I/O", cl_io_calls == calls);
    CL_CHECK("retry outputs unchanged", seq == 99 && memcmp(out, untouched, 32) == 0);
    bool same = append_snapshot(path, after, &after_size);
    CL_CHECK("retry bytes unchanged", saved && same && after_size == size && memcmp(before, after, (size_t)size) == 0);
    CL_CHECK("failed append RAM unchanged", zcl_chainlog_count(log) == 0 && zcl_chainlog_head(log, head) && memcmp(head, log->seed, 32) == 0);
    return failures;
}

static int case_failed_append(void)
{
    int failures = 0;
    for (unsigned step = 1; step <= 6; ++step) {
        char dir[256], path[320];
        test_make_tmpdir(dir, sizeof dir, "chainlog", "failed_append");
        (void)snprintf(path, sizeof path, "%s/log", dir);
        struct zcl_chainlog_report rep;
        struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
        CL_CHECK("failed append fixture", log != NULL);
        if (log) {
            uint8_t payload[100]; memset(payload, 0x41, sizeof payload);
            uint64_t seq = 99;
            uint8_t out[32], untouched[32];
            memset(out, 0xCC, sizeof out); memcpy(untouched, out, sizeof out);
            cl_io_calls = 0; cl_fault_at = step; cl_injection_ok = true;
            cl_diagnostic[0] = '\0';
            CL_CHECK("injected append fails", zcl_chainlog_append(log, 1, payload, sizeof payload, &seq, out) == ZCL_CHAINLOG_IO);
            CL_CHECK("first failure outputs unchanged", seq == 99 && memcmp(out, untouched, 32) == 0);
            CL_CHECK("first failure diagnostic names operation, inputs and recovery",
                strstr(cl_diagnostic, "append frame write/flush failed:") &&
                strstr(cl_diagnostic, "kind=1 len=100 seq=1;") &&
                strstr(cl_diagnostic, "close and reopen"));
            cl_fault_at = 0;
            CL_CHECK("partial write injection completed", cl_injection_ok);
            failures += failed_append_retry(log, path);
            zcl_chainlog_close(log);
            log = zcl_chainlog_open(path, k_stream_a, &rep);
            const uint64_t torn[] = {0, 8, 66, 132, 148, 156, 0};
            CL_CHECK("reopen resolves uncertain append", log && rep.records == (step == 6 ? 1u : 0u) && rep.torn_bytes == torn[step]);
            CL_CHECK("reopen preserves committed bytes", file_size(path) == (step == 6 ? 228 : 64));
            zcl_chainlog_close(log);
        }
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static bool open_fixture(const char *path, unsigned fixture)
{
    uint8_t bytes[256] = {0};
    long size = 0;
    if (fixture == 0 || fixture == 4) return true;
    if (fixture == 2) return file_spill(path, bytes, 0);
    if (!build_log(path, k_stream_a, 1, NULL)) return false;
    if (fixture != 3) return true;
    if (!append_snapshot(path, bytes, &size) || size > (long)sizeof bytes - 4) return false;
    memcpy(bytes + size, "torn", 4);
    return file_spill(path, bytes, (size_t)size + 4);
}
struct open_diagnostic_row {
    const char *stage, *allocation, *action;
    unsigned fault, io;
    bool readonly;
    unsigned fixture;
};

static int check_recovery_bytes(const char *path, const uint8_t before[256],
                                long size, bool truncate_failed)
{
    int failures = 0;
    uint8_t after[256];
    long after_size = 0;
    bool read = append_snapshot(path, after, &after_size);
    CL_CHECK("recovery failure keeps expected bytes", read && size >= 4 &&
        after_size == (truncate_failed ? size : size - 4) &&
        memcmp(before, after, (size_t)after_size) == 0);
    if (!truncate_failed) {
        struct zcl_chainlog_report report;
        struct zcl_chainlog *log = zcl_chainlog_open_readonly(path, k_stream_a, &report);
        char body[128]; size_t got = 0; uint32_t kind = 0;
        bool valid = log && report.records == 1 && report.torn_bytes == 0 &&
            zcl_chainlog_read(log, 1, &kind, body, sizeof body, &got) == ZCL_CHAINLOG_OK &&
            kind == 1 && got == strlen(k_body[0]) && memcmp(body, k_body[0], got) == 0;
        CL_CHECK("recovery flush refusal preserves readable committed record", valid);
        zcl_chainlog_close(log);
    }
    return failures;
}

static int check_open_refusal(const char *path, const struct open_diagnostic_row *row)
{
    int failures = 0;
    struct zcl_chainlog_report rep;
    uint8_t before[256]; long before_size = 0;
    bool saved = row->fixture != 3 || append_snapshot(path, before, &before_size);
    CL_CHECK("recovery fixture snapshot", saved);
    memset(&rep, 0xA5, sizeof rep);
    cl_diagnostic[0] = '\0';
    cl_open_fault = row->fault;
    cl_fault_at = row->io;
    cl_io_calls = 0;
    cl_injection_ok = true;
    if (row->allocation) zcl_alloc_fault_fail_next(row->allocation);
    struct zcl_chainlog *log = row->readonly
        ? zcl_chainlog_open_readonly(path, k_stream_a, &rep)
        : zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("open refusal status", !log && rep.status == ZCL_CHAINLOG_IO);
    CL_CHECK(row->stage, open_diagnostic(path, row->readonly, row->stage, row->action));
    CL_CHECK("open fault reached", cl_open_fault == 0 && cl_injection_ok &&
        cl_io_calls == row->io && zcl_alloc_fault_armed_label() == NULL);
    CL_CHECK("open refusal report", rep.records == (row->fixture == 3) &&
        rep.torn_bytes == 4u * (row->fixture == 3));
    CL_CHECK("open refusal has no bad sequence", rep.first_bad_seq == 0);
    cl_open_fault = cl_fault_at = 0;
    zcl_alloc_fault_clear();
    zcl_chainlog_close(log);
    if (row->fixture == 3 && saved)
        failures += check_recovery_bytes(path, before, before_size, row->fault == 3);
    if (row->fixture == 0)
        CL_CHECK("absent observation stays absent", file_size(path) < 0);
    return failures;
}

static int case_open_diagnostics(void)
{
    int failures = 0;
    const struct open_diagnostic_row rows[] = {
        {"chainlog allocation", "chainlog", "free memory, then retry", 0, 0, false, 1},
        {"scratch allocation", "chainlog_scratch", "free memory, then retry", 0, 0, true, 1},
        {"open observation", NULL, "check path/access or writer, then retry", 0, 0, true, 0},
        {"open writer", NULL, "check path/access or writer, then retry", 0, 0, false, 4},
        {"size", NULL, "preserve file, check access, then reopen", 1, 0, false, 1},
        {"header read", NULL, "preserve file, check access, then reopen", 2, 0, true, 1},
        {"header write", NULL, "preserve file, check storage, then reopen", 0, 1, false, 2},
        {"header flush", NULL, "preserve file, check storage, then reopen", 0, 2, false, 2},
        {"recovery truncate", NULL, "preserve file, check storage, then reopen", 3, 0, false, 3},
        {"recovery flush", NULL, "preserve file, check storage, then reopen", 0, 1, false, 3},
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
        char dir[256], path[320];
        test_make_tmpdir(dir, sizeof dir, "chainlog", "open_diagnostics");
        (void)snprintf(path, sizeof path, rows[i].fixture == 4 ? "%s" : "%s/missing", dir);
        bool ready = open_fixture(path, rows[i].fixture);
        CL_CHECK("open diagnostic fixture", ready);
        if (ready) failures += check_open_refusal(path, &rows[i]);
        if (rows[i].fixture == 4) {
            struct stat info;
            CL_CHECK("writer refusal preserves directory", stat(path, &info) == 0 && S_ISDIR(info.st_mode));
        }
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int case_zero_crash_tail(size_t tail, bool corrupt)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof dir, "chainlog", "zero_tail");
    (void)snprintf(path, sizeof path, "%s/log", dir);
    uint8_t head[32];
    CL_CHECK("zero tail fixture", build_log(path, k_stream_a, 1, head));
    long committed = file_size(path);
    struct platform_private_file f;
    platform_private_file_init(&f);
    uint8_t *zeros = zcl_calloc(tail, 1, "test_zero_tail");
    if (!zeros) { test_cleanup_tmpdir(dir); return failures + 1; }
    zeros[tail - 1] = corrupt ? 1 : 0;
    CL_CHECK("zero tail written", platform_private_file_open_locked_wait(path, &f) &&
        platform_private_file_write_at(&f, zeros, tail, (uint64_t)committed) &&
        platform_private_file_flush(&f));
    platform_private_file_close(&f);
    free(zeros);
    struct zcl_chainlog_report rep;
    enum zcl_chainlog_status want = corrupt ? ZCL_CHAINLOG_UNCOMMITTED_GAP : ZCL_CHAINLOG_OK;
    CL_CHECK("zero tail audit verdict", zcl_chainlog_verify(path, k_stream_a, &rep) == want);
    CL_CHECK("zero tail audit preserves suffix", file_size(path) == committed + (long)tail);
    struct zcl_chainlog *log = zcl_chainlog_open(path, k_stream_a, &rep);
    CL_CHECK("zero tail reopen verdict", rep.status == want);
    if (!corrupt) {
        CL_CHECK("zero tail recovered", log != NULL);
        CL_CHECK("zero tail fully reported", rep.torn_bytes == tail);
        CL_CHECK("committed history retained", rep.records == 1);
        CL_CHECK("committed head retained", memcmp(rep.head, head, sizeof head) == 0);
        CL_CHECK("zero tail discarded", file_size(path) == committed);
        uint64_t seq = 0;
        CL_CHECK("append resumes after zero tail", zcl_chainlog_append(log, 2, "x", 1,
            &seq, NULL) == ZCL_CHAINLOG_OK && seq == 2);
    } else {
        CL_CHECK("nonzero suffix refuses open", log == NULL);
        CL_CHECK("nonzero suffix preserves evidence", file_size(path) == committed + (long)tail);
    }
    zcl_chainlog_close(log);
    test_cleanup_tmpdir(dir);
    return failures;
}

int test_chainlog(void)
{
    int failures = 0;
    failures += case_dense_sequence();
    failures += case_zero_crash_tail(65, false);
    failures += case_zero_crash_tail(ZCL_CHAINLOG_PAYLOAD_MAX + 65u, false);
    failures += case_zero_crash_tail(65, true);
    failures += case_zero_crash_tail(ZCL_CHAINLOG_PAYLOAD_MAX + 65u, true);
    failures += case_open_diagnostics();
    failures += case_failed_append();
    failures += case_observation_lock();
    char readonly_dir[256];
    failures += case_readonly(NULL, readonly_dir);
    failures += case_readonly_cleanup();
    failures += case_roundtrip();
    failures += case_restart_invisible();
    failures += case_stream_binding();
    failures += case_tampered_record();
    failures += case_tampered_header();
    failures += case_torn_tail();
    failures += case_uncommitted_gap();
    failures += case_bit_sweep();
    failures += case_surface();
    printf("chainlog: %d failure(s)\n", failures);
    return failures;
}
