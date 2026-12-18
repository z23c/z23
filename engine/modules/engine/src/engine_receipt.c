/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The record shape, the chain rule, and why this file is not the binary
 * chainlog are all in engine/engine_receipt.h. Read that first.
 *
 * This file is the one place in engine/modules/engine that touches a file
 * descriptor. Everything else in the module is a pure function of its
 * arguments, and that property is worth naming rather than losing quietly:
 * the append here opens one path the caller named, reads its tail, and
 * appends one line. Its head pin uses a flushed sibling stage and replacement;
 * it follows no environment variable and creates no other state authority.
 */

#include "engine/engine_receipt.h"
#include "engine/engine.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "json/json.h"
#include "sha3/sha3.h"
#include "zutf8/zutf8.h"
#include "platform/file_sync.h"
#include "platform/private_file.h"
#include <stdatomic.h>
#if defined(_WIN32)
#include "platform/windows_path.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#endif

/* POSIX descriptors use close-on-exec. Windows uses _O_NOINHERIT and binary
 * mode in receipt_open(), because text translation would change hashed bytes. */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

static int receipt_open(const char *path, int flags, int mode)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) {
        errno = EINVAL;
        return -1;
    }
    return _wopen(wide, flags | _O_BINARY | _O_NOINHERIT, mode);
#else
    return open(path, flags | O_CLOEXEC, mode);
#endif
}

static const char *or_empty(const char *s)
{
    return s ? s : "";
}

/* A string field the record must actually carry: non-NULL and non-empty. */
static bool str_present(const char *s)
{
    return s && s[0];
}

static bool receipt_effort_ok(const char *effort)
{
    return str_present(effort) && engine_reasoning_effort_valid(effort);
}

/* The only invocation-list shape that is refused is a non-empty list with a
 * NULL pointer, so anything else is accepted here. */
static bool receipt_invocations_ok(const struct engine_receipt *r)
{
    return r->invocations_count == 0 || r->invocations != NULL;
}

static bool receipt_cost_ok(const struct engine_receipt *r)
{
    return r->cost_known ? r->cost_micro_usd <= (uint64_t)INT64_MAX
                         : r->cost_micro_usd == 0;
}

static bool push_nullable_string(struct json_value *doc, const char *key,
                                 const char *value)
{
    if (value && value[0])
        return json_push_kv_str(doc, key, value);
    struct json_value null_value;
    json_init(&null_value);
    json_set_null(&null_value);
    bool ok = json_push_kv(doc, key, &null_value);
    json_free(&null_value);
    return ok;
}

static void sha3_hex(const char *data, size_t len, char out[65])
{
    uint8_t digest[32];
    zcl_sha3_256((const unsigned char *)data, len, digest);
    zcl_hex_encode(digest, 32, out);
    out[64] = '\0';
}

/* A whole-file lock covers the tail-read and single append write, so two units
 * cannot both hash the same last line. Closing the descriptor also drops it. */
#if defined(_WIN32)
static int ledger_lock(int fd, bool exclusive)
{
    intptr_t raw = _get_osfhandle(fd);
    if (raw == -1) {
        errno = EBADF;
        return -1;
    }
    OVERLAPPED overlap;
    memset(&overlap, 0, sizeof(overlap));
    DWORD flags = LOCKFILE_FAIL_IMMEDIATELY |
                  (exclusive ? LOCKFILE_EXCLUSIVE_LOCK : 0);
    for (;;) {
        if (LockFileEx((HANDLE)raw, flags, 0, MAXDWORD, MAXDWORD, &overlap))
            return 0;
        DWORD error = GetLastError();
        if (error == ERROR_LOCK_VIOLATION) {
            Sleep(10);
            continue;
        }
        errno = error == ERROR_INVALID_HANDLE ? EBADF
              : error == ERROR_ACCESS_DENIED ? EACCES : EIO;
        return -1;
    }
}

static int ledger_unlock(int fd)
{
    intptr_t raw = _get_osfhandle(fd);
    if (raw == -1) {
        errno = EBADF;
        return -1;
    }
    OVERLAPPED overlap;
    memset(&overlap, 0, sizeof(overlap));
    if (!UnlockFileEx((HANDLE)raw, 0, MAXDWORD, MAXDWORD, &overlap)) {
        DWORD error = GetLastError();
        errno = error == ERROR_INVALID_HANDLE ? EBADF
              : error == ERROR_ACCESS_DENIED ? EACCES : EIO;
        return -1;
    }
    return 0;
}
#else
static int ledger_lock(int fd, bool exclusive)
{
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = exclusive ? F_WRLCK : F_RDLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    int rc;
    do {
        rc = fcntl(fd, F_SETLKW, &fl);
    } while (rc != 0 && errno == EINTR);
    return rc;
}

static int ledger_unlock(int fd)
{
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_UNLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    return fcntl(fd, F_SETLK, &fl);
}
#endif

static bool head_path_of(const char *path, char *out, size_t cap)
{
    const size_t n = strlen(path);
    const size_t suffix = sizeof(ENGINE_RECEIPT_HEAD_SUFFIX) - 1u;
    if (n + suffix + 1u > cap)
        return false;
    memcpy(out, path, n);
    memcpy(out + n, ENGINE_RECEIPT_HEAD_SUFFIX, suffix + 1u);
    return true;
}

/* Write `path`.head as one 64-hex line. Called while the ledger fd is held
 * exclusive, so a concurrent append cannot publish a different pin first. */
static bool receipt_replace_pin(const char *stage, const char *head)
{
#if defined(_WIN32)
    wchar_t from[32768], to[32768];
    return platform_windows_wide_path(stage, from)
        && platform_windows_wide_path(head, to)
        && MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
#else
    return rename(stage, head) == 0;
#endif
}

static bool write_head_pin(const char *path, const char *sha3_hex)
{
    char hpath[4096], resolved[4096], parent[4096], stage[4096];
    if (!head_path_of(path, hpath, sizeof(hpath)))
        LOG_FAIL("engine_receipt", "head path for %s is too long", path);
    if (!platform_private_destination_resolve(hpath, resolved, sizeof(resolved),
                                              parent, sizeof(parent)))
        LOG_FAIL("engine_receipt", "cannot locate the receipt verification folder for %s; check that the folder exists and is accessible", path);
    static atomic_ulong sequence;
    const int n = snprintf(stage, sizeof(stage), "%s/.receipt-pin.%ld.%lu.tmp", parent,
                          (long)getpid(), atomic_fetch_add(&sequence, 1));
    if (n < 0 || (size_t)n >= sizeof(stage))
        LOG_FAIL("engine_receipt", "the temporary receipt verification path for %s is too long; use a shorter folder path", path);
    const int fd = receipt_open(stage, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0)
        LOG_FAIL("engine_receipt", "cannot write the head pin for %s", path);
    char buf[65];
    memcpy(buf, sha3_hex, 64);
    buf[64] = '\n';
    const ssize_t wrote = write(fd, buf, 65);
    const bool flushed = wrote == 65 && platform_file_sync(fd) == 0;
    const int closed = close(fd);
    if (!flushed || closed != 0 || !receipt_replace_pin(stage, resolved)) {
        (void)platform_private_file_unlink_missing_ok(stage);
        LOG_FAIL("engine_receipt", "cannot publish complete head pin for %s", path);
    }
    if (!platform_private_parent_flush(parent))
        LOG_FAIL("engine_receipt", "cannot flush head parent for %s", path);
    return true;
}

/* 1 = pin read, 0 = no such file, -1 = unreadable or malformed. */
static int read_head_pin(const char *path, char out[65])
{
    out[0] = '\0';
    char hpath[4096];
    if (!head_path_of(path, hpath, sizeof(hpath)))
        LOG_ERR("engine_receipt", "head path for %s is too long", path);
    const int fd = receipt_open(hpath, O_RDONLY, 0);
    if (fd < 0) {
        if (errno == ENOENT)
            return 0;
        LOG_ERR("engine_receipt", "cannot read the head pin for %s", path);
    }
    char buf[66];
    const ssize_t n = read(fd, buf, sizeof(buf));
    (void)close(fd);
    if (n != 65 || buf[64] != '\n')
        LOG_ERR("engine_receipt",
                "the head pin for %s is not a 64-hex line", path);
    for (int i = 0; i < 64; i++) {
        const char c = buf[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            LOG_ERR("engine_receipt",
                    "the head pin for %s is not lowercase hex", path);
    }
    memcpy(out, buf, 64);
    out[64] = '\0';
    return 1;
}

static void close_locked(int fd, const char *path)
{
    if (ledger_unlock(fd) != 0)
        LOG_WARN("engine_receipt", "cannot unlock %s: %s", path,
                 strerror(errno));
    if (close(fd) != 0)
        LOG_WARN("engine_receipt", "cannot close %s: %s", path,
                 strerror(errno));
}

/* Read the last complete line of the already-open, already-locked ledger
 * into `line`, without its newline.
 *
 * A file whose final byte is not a newline has a torn tail: some earlier
 * append did not finish. That is refused rather than repaired, because the
 * two available repairs — hashing the partial line, or dropping it — both
 * produce a chain that verifies over a history that is not what happened.
 *
 * Returns 1 with `line` filled, 0 when the file is empty (a genesis append),
 * and -1 on a refusal. */
static int read_last_line_fd(int fd, const char *path, char *line, size_t cap)
{
    line[0] = '\0';
    struct stat st;
    if (fstat(fd, &st) != 0)
        LOG_ERR("engine_receipt", "cannot size %s", path);
    if (st.st_size < 0)
        LOG_ERR("engine_receipt", "cannot size %s", path);
    if (st.st_size == 0)
        return 0;
    /* One line is bounded, so the tail we must look at is bounded too. */
    const size_t window = (size_t)st.st_size < cap ? (size_t)st.st_size : cap;
    if (lseek(fd, st.st_size - (off_t)window, SEEK_SET) == (off_t)-1)
        LOG_ERR("engine_receipt", "cannot seek the tail of %s", path);
    char *buf = line;
    const ssize_t got = read(fd, buf, window);
    if (got < 0 || (size_t)got != window)
        LOG_ERR("engine_receipt", "short read of the tail of %s", path);
    if (buf[got - 1] != '\n')
        LOG_ERR("engine_receipt",
                "refusing to append to %s: its last line has no newline, so a "
                "previous append did not finish and the chain cannot be "
                "continued honestly", path);
    /* Drop the trailing newline, then find the start of that final line. */
    size_t end = (size_t)got - 1;
    size_t start = 0;
    for (size_t i = end; i > 0; i--) {
        if (buf[i - 1] == '\n') {
            start = i;
            break;
        }
    }
    if (start == 0 && (size_t)st.st_size > window)
        LOG_ERR("engine_receipt",
                "refusing %s: its last line is longer than the %zu-byte cap",
                path, cap);
    const size_t n = end - start;
    memmove(line, buf + start, n);
    line[n] = '\0';
    return 1;
}

/* SHA3-256("zcl.engine_unit.id.v1\0" || task || "\0" || engine || "\0" || ts)
 * — see the header for why a same-second repeat is deliberately the same id. */
static void unit_id_of(const char *task_sha3, const char *engine, int64_t ts,
                       char out[65])
{
    char ts_dec[32];
    (void)snprintf(ts_dec, sizeof(ts_dec), "%lld", (long long)ts);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    static const char k_domain[] = "zcl.engine_unit.id.v1";
    sha3_256_write(&ctx, (const unsigned char *)k_domain, sizeof(k_domain));
    sha3_256_write(&ctx, (const unsigned char *)or_empty(task_sha3),
                   strlen(or_empty(task_sha3)) + 1u);
    sha3_256_write(&ctx, (const unsigned char *)or_empty(engine),
                   strlen(or_empty(engine)) + 1u);
    sha3_256_write(&ctx, (const unsigned char *)ts_dec, strlen(ts_dec));
    uint8_t digest[32];
    sha3_256_finalize(&ctx, digest);
    zcl_hex_encode(digest, 32, out);
    out[64] = '\0';
}

/* Running totals over the invocation array. A `known` flag goes false the
 * moment a value is negative or the sum would overflow, and that field is
 * then written as ENGINE_RECEIPT_UNREPORTED instead of a wrong number. */
struct build_line_totals {
    int64_t prompt;
    int64_t completion;
    int64_t cache_read;
    int64_t cache_creation;
    int64_t reasoning;
    int64_t reported;
    int64_t invocation_elapsed;
    bool    known[6];
    bool    invocation_elapsed_known;
};

/* `known ? value : ENGINE_RECEIPT_UNREPORTED`, spelled once. Both arms are
 * plain reads, so evaluating them eagerly cannot change what is written. */
static int64_t token_or_unreported(bool known, int64_t value)
{
    return known ? value : ENGINE_RECEIPT_UNREPORTED;
}

static bool build_rules_array(const struct engine_receipt *r,
                              struct json_value *rules)
{
    bool ok = true;
    for (size_t i = 0; ok && i < r->rules_count; i++) {
        struct json_value s;
        json_init(&s);
        json_set_str(&s, or_empty(r->rules_shown ? r->rules_shown[i] : NULL));
        ok = json_push_back(rules, &s);
        json_free(&s);
    }
    return ok;
}

static bool build_outcome_object(const struct engine_receipt *r,
                                 struct json_value *outcome)
{
    return json_push_kv_bool(outcome, "applied", r->outcome.applied)
        && json_push_kv_int(outcome, "groups_ran", r->outcome.groups_ran)
        && json_push_kv_int(outcome, "groups_failed",
                            r->outcome.groups_failed)
        && json_push_kv_bool(outcome, "gate_pass", r->outcome.gate_pass)
        && json_push_kv_int(outcome, "retries", r->outcome.retries)
        && json_push_kv_int(outcome, "lines_changed",
                            r->outcome.lines_changed)
        && json_push_kv_int(outcome, "lint_rc", r->outcome.lint_rc);
}

static bool build_invocation_fields(const struct engine_receipt_invocation *in,
                                    struct json_value *item)
{
    return json_push_kv_int(item, "ordinal", in->ordinal)
        && json_push_kv_str(item, "phase", or_empty(in->phase))
        && json_push_kv_str(item, "result", or_empty(in->result))
        && json_push_kv_int(item, "elapsed_ms", in->elapsed_ms)
        && json_push_kv_int(item, "http_status", in->http_status)
        && push_nullable_string(item, "resolved_model", in->resolved_model)
        && json_push_kv_int(item, "prompt_tokens", in->prompt_tokens)
        && json_push_kv_int(item, "completion_tokens", in->completion_tokens)
        && json_push_kv_int(item, "cache_read_input_tokens",
                            in->cache_read_input_tokens)
        && json_push_kv_int(item, "cache_creation_input_tokens",
                            in->cache_creation_input_tokens)
        && json_push_kv_int(item, "reasoning_tokens", in->reasoning_tokens)
        && json_push_kv_int(item, "total_tokens", in->total_tokens);
}

static bool build_invocation_item(const struct engine_receipt_invocation *in,
                                  struct json_value *invocations)
{
    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    const bool ok = build_invocation_fields(in, &item)
        && json_push_back(invocations, &item);
    json_free(&item);
    return ok;
}

/* The caller has already initialised *t (all fields known, sums zero), the
 * totals initialised right before this loop. */
static bool build_invocations_and_totals(const struct engine_receipt *r,
                                         struct json_value *invocations,
                                         struct build_line_totals *t)
{
    bool ok = true;
    for (size_t i = 0; ok && i < r->invocations_count; i++) {
        const struct engine_receipt_invocation *in = &r->invocations[i];
        ok = build_invocation_item(in, invocations);

#define ADD_TOTAL(index, field, total) do {                                \
    const int64_t value = in->field;                                       \
    if (value < 0 || total > INT64_MAX - value)                            \
        t->known[index] = false;                                           \
    else if (t->known[index])                                              \
        total += value;                                                     \
} while (0)
        ADD_TOTAL(0, prompt_tokens, t->prompt);
        ADD_TOTAL(1, completion_tokens, t->completion);
        ADD_TOTAL(2, cache_read_input_tokens, t->cache_read);
        ADD_TOTAL(3, cache_creation_input_tokens, t->cache_creation);
        ADD_TOTAL(4, reasoning_tokens, t->reasoning);
        ADD_TOTAL(5, total_tokens, t->reported);
#undef ADD_TOTAL
        if (in->elapsed_ms < 0 ||
            t->invocation_elapsed > INT64_MAX - in->elapsed_ms)
            t->invocation_elapsed_known = false;
        else if (t->invocation_elapsed_known)
            t->invocation_elapsed += in->elapsed_ms;
    }
    if (r->invocations_count == 0 || r->invocation_totals_ambiguous) {
        for (size_t i = 0; i < 6; i++)
            t->known[i] = false;
    }
    if (r->invocations_count == 0)
        t->invocation_elapsed_known = false;
    return ok;
}

static bool build_doc_identity_fields(struct json_value *doc,
                                      const struct engine_receipt *r,
                                      const char *prev_sha3,
                                      const char *unit_id,
                                      struct json_value *rules)
{
    return json_push_kv_str(doc, "schema", ENGINE_RECEIPT_SCHEMA)
        && json_push_kv_str(doc, "prev_sha3", prev_sha3)
        && json_push_kv_str(doc, "unit_id", unit_id)
        && push_nullable_string(doc, "attempt_id", r->attempt_id)
        && json_push_kv_int(doc, "ts", r->ts)
        && json_push_kv_str(doc, "engine", or_empty(r->engine))
        /* Retain the v1 reader's grouping key while making requested and
         * provider-reported identities independently observable. */
        && json_push_kv_str(doc, "model", or_empty(r->requested_model))
        && json_push_kv_str(doc, "requested_model",
                            or_empty(r->requested_model))
        && push_nullable_string(doc, "resolved_model", r->resolved_model)
        && json_push_kv_str(doc, "reasoning_effort",
                            or_empty(r->reasoning_effort))
        && json_push_kv_str(doc, "kind", or_empty(r->kind))
        && json_push_kv_str(doc, "template_sha3", or_empty(r->template_sha3))
        && json_push_kv(doc, "rules_shown", rules);
}

static bool build_doc_scope_and_token_fields(struct json_value *doc,
                                             const struct engine_receipt *r)
{
    const bool known = !r->invocation_totals_ambiguous;
    return json_push_kv_str(doc, "task_sha3", or_empty(r->task_sha3))
        && json_push_kv_str(doc, "group", or_empty(r->group))
        && json_push_kv_str(doc, "accounting_scope", "terminal_dispatch")
        && json_push_kv_str(doc, "usage_scope",
                            known ? "terminal_dispatch"
                                  : "non_additive_observation")
        && json_push_kv_int(doc, "prompt_tokens",
                            token_or_unreported(known, r->prompt_tokens))
        && json_push_kv_int(doc, "completion_tokens",
                            token_or_unreported(known, r->completion_tokens))
        && json_push_kv_int(doc, "cache_read_input_tokens",
                            token_or_unreported(known,
                                                r->cache_read_input_tokens))
        && json_push_kv_int(doc, "cache_creation_input_tokens",
                            token_or_unreported(
                                known, r->cache_creation_input_tokens))
        && json_push_kv_int(doc, "reasoning_tokens",
                            token_or_unreported(known, r->reasoning_tokens))
        && json_push_kv_int(doc, "total_tokens",
                            token_or_unreported(known, r->total_tokens));
}

static bool build_doc_totals(struct json_value *doc,
                             const struct engine_receipt *r,
                             struct json_value *invocations,
                             const struct build_line_totals *t)
{
    return json_push_kv_int(doc, "turns", r->turns)
        && json_push_kv(doc, "invocations", invocations)
        && json_push_kv_int(doc, "total_prompt_tokens",
                            token_or_unreported(t->known[0], t->prompt))
        && json_push_kv_int(doc, "total_completion_tokens",
                            token_or_unreported(t->known[1], t->completion))
        && json_push_kv_int(doc, "total_cache_read_input_tokens",
                            token_or_unreported(t->known[2], t->cache_read))
        && json_push_kv_int(doc, "total_cache_creation_input_tokens",
                            token_or_unreported(t->known[3],
                                                t->cache_creation))
        && json_push_kv_int(doc, "total_reasoning_tokens",
                            token_or_unreported(t->known[4], t->reasoning))
        && json_push_kv_int(doc, "total_reported_tokens",
                            token_or_unreported(t->known[5], t->reported))
        && json_push_kv_int(doc, "total_invocation_elapsed_ms",
                            token_or_unreported(t->invocation_elapsed_known,
                                                t->invocation_elapsed));
}

static bool build_doc_timing_and_outcome(struct json_value *doc,
                                         const struct engine_receipt *r,
                                         struct json_value *outcome)
{
    return json_push_kv_int(doc, "cumulative_proof_ms",
                            r->cumulative_proof_ms)
        && json_push_kv_int(doc, "unit_elapsed_ms", r->unit_elapsed_ms)
        && json_push_kv_int(doc, "dispatch_ms", r->dispatch_ms)
        && json_push_kv_int(doc, "proof_ms", r->proof_ms)
        && json_push_kv_int(doc, "wall_ms", r->wall_ms)
        && json_push_kv_int(doc, "http_status", r->http_status)
        && json_push_kv(doc, "outcome", outcome)
        && json_push_kv_str(doc, "worktree_head", or_empty(r->worktree_head))
        && (!r->cost_known ||
            json_push_kv_int(doc, "cost_micro_usd", (int64_t)r->cost_micro_usd));
}

static bool build_doc(struct json_value *doc, const struct engine_receipt *r,
                      const char *prev_sha3, const char *unit_id,
                      struct json_value *rules,
                      struct json_value *invocations,
                      struct json_value *outcome,
                      const struct build_line_totals *t)
{
    return build_doc_identity_fields(doc, r, prev_sha3, unit_id, rules)
        && build_doc_scope_and_token_fields(doc, r)
        && build_doc_totals(doc, r, invocations, t)
        && build_doc_timing_and_outcome(doc, r, outcome);
}

static bool build_line(const struct engine_receipt *r, const char *prev_sha3,
                       char *out, size_t cap, size_t *out_len)
{
    *out_len = 0;
    char unit_id[65];
    unit_id_of(r->task_sha3, r->engine, r->ts, unit_id);

    struct json_value rules;
    json_init(&rules);
    json_set_array(&rules);
    struct json_value outcome;
    json_init(&outcome);
    json_set_object(&outcome);
    struct json_value invocations;
    json_init(&invocations);
    json_set_array(&invocations);
    struct json_value doc;
    json_init(&doc);
    json_set_object(&doc);
    struct build_line_totals totals = {
        .known = { true, true, true, true, true, true },
        .invocation_elapsed_known = true,
    };

    /* One left-to-right && chain: a phase that fails skips every
     * phase after it, including the invocations loop. */
    const bool ok = build_rules_array(r, &rules)
        && build_outcome_object(r, &outcome)
        && build_invocations_and_totals(r, &invocations, &totals)
        && build_doc(&doc, r, prev_sha3, unit_id, &rules, &invocations,
                     &outcome, &totals);
    json_free(&rules);
    json_free(&outcome);
    json_free(&invocations);
    if (!ok) {
        json_free(&doc);
        LOG_FAIL("engine_receipt", "cannot assemble the receipt document");
    }
    const size_t n = json_write(&doc, out, cap);
    json_free(&doc);
    if (n >= cap)
        LOG_FAIL("engine_receipt",
                 "refusing a %zu-byte receipt line: over the %u-byte cap. A "
                 "truncated line would break every link after it and read as "
                 "tampering", n, (unsigned)ENGINE_RECEIPT_LINE_MAX);
    if (!zutf8_validate_n(out, n))
        LOG_FAIL("engine_receipt", "receipt text is not valid UTF-8");
    *out_len = n;
    return true;
}

bool engine_receipt_fits(const struct engine_receipt *r)
{
    if (!r || !str_present(r->engine) || !str_present(r->requested_model) ||
        r->rules_count > ENGINE_RECEIPT_RULES_MAX ||
        r->invocations_count > ENGINE_RECEIPT_INVOCATIONS_MAX ||
        !receipt_invocations_ok(r) || !receipt_effort_ok(r->reasoning_effort) ||
        !receipt_cost_ok(r))
        return false;
    if (!engine_receipt_attempt_id_valid(r->attempt_id))
        LOG_FAIL("engine_receipt", "invalid owner attempt id");
    static const char zero[65] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    char line[ENGINE_RECEIPT_LINE_MAX + 1u];
    size_t len = 0;
    return build_line(r, zero, line, ENGINE_RECEIPT_LINE_MAX, &len);
}

/* Everything engine_receipt_append does once it holds the exclusive lock on
 * `fd`: read the tail, hash it, build the line, write it, pin the head. It
 * owns the close of the locked fd on every path, exactly as the inline code
 * it replaces did. */
static bool receipt_append_locked(int fd, const char *path,
                                  const struct engine_receipt *r,
                                  char *out_line_sha3)
{
    char last[ENGINE_RECEIPT_LINE_MAX + 2u];
    const int have = read_last_line_fd(fd, path, last,
                                       ENGINE_RECEIPT_LINE_MAX + 1u);
    if (have < 0) {
        close_locked(fd, path);
        return false;
    }

    char prev[65];
    if (have == 1) {
        sha3_hex(last, strlen(last), prev);
    } else {
        /* Genesis. 64 zeros, never an empty string: a reader that cannot
         * tell "first record" from "field missing" cannot tell a new file
         * from a spliced one. */
        memset(prev, '0', 64);
        prev[64] = '\0';
    }

    char line[ENGINE_RECEIPT_LINE_MAX + 2u];
    size_t len = 0;
    if (!build_line(r, prev, line, ENGINE_RECEIPT_LINE_MAX, &len)) {
        close_locked(fd, path);
        return false;
    }

    line[len] = '\n';
    const ssize_t wrote = write(fd, line, len + 1u);
    if (wrote != (ssize_t)(len + 1u)) {
        close_locked(fd, path);
        LOG_FAIL("engine_receipt", "short write appending to %s", path);
    }

    char hex[65];
    sha3_hex(line, len, hex);
    if (!write_head_pin(path, hex)) {
        close_locked(fd, path);
        return false;
    }
    close_locked(fd, path);
    if (out_line_sha3)
        memcpy(out_line_sha3, hex, 65);
    return true;
}

bool engine_receipt_append(const char *path, const struct engine_receipt *r,
                           char *out_line_sha3)
{
    if (out_line_sha3)
        out_line_sha3[0] = '\0';
    if (!str_present(path) || !r)
        LOG_FAIL("engine_receipt", "refusing an append with no path or record");
    if (!str_present(r->engine))
        LOG_FAIL("engine_receipt",
                 "refusing a receipt with no engine id: a cost nobody can "
                 "attribute is not a measurement");
    if (!str_present(r->requested_model))
        LOG_FAIL("engine_receipt", "refusing a receipt with no requested model");
    if (r->rules_count > ENGINE_RECEIPT_RULES_MAX)
        LOG_FAIL("engine_receipt",
                 "refusing %zu rule ids: over the cap of %u", r->rules_count,
                 (unsigned)ENGINE_RECEIPT_RULES_MAX);
    if (r->invocations_count > ENGINE_RECEIPT_INVOCATIONS_MAX)
        LOG_FAIL("engine_receipt",
                 "refusing %zu invocations: over the complete-record cap of %u",
                 r->invocations_count,
                 (unsigned)ENGINE_RECEIPT_INVOCATIONS_MAX);
    if (!receipt_invocations_ok(r))
        LOG_FAIL("engine_receipt", "refusing a non-empty NULL invocation list");
    if (!receipt_effort_ok(r->reasoning_effort))
        LOG_FAIL("engine_receipt", "refusing an invalid reasoning effort");
    if (!receipt_cost_ok(r))
        LOG_FAIL("engine_receipt", "refusing an invalid cost_micro_usd observation");

    if (!engine_receipt_attempt_id_valid(r->attempt_id))
        LOG_FAIL("engine_receipt", "invalid owner attempt id");

    /* O_RDWR because this same fd must read the tail; O_APPEND so the one
     * write(2) cannot overwrite earlier records even if the lock is lost.
     * The lock then makes the tail-read and that write one critical section. */
    const int fd = receipt_open(path, O_RDWR | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
        LOG_FAIL("engine_receipt", "cannot open %s for append", path);
    if (ledger_lock(fd, true) != 0) {
        (void)close(fd);
        LOG_FAIL("engine_receipt", "cannot lock %s for append", path);
    }

    return receipt_append_locked(fd, path, r, out_line_sha3);
}

/* No chainlog. A leftover head pin means the records were deleted. */
static bool verify_orphan_head_pin(const char *path,
                                   struct engine_receipt_chain_report *report)
{
    char pinned[65];
    const int have_pin = read_head_pin(path, pinned);
    if (have_pin != 0) {
        report->first_bad_line = 1;
        (void)snprintf(report->why, sizeof(report->why),
                       have_pin < 0
                           ? "the head pin for a missing chainlog is unreadable"
                           : "the chainlog is gone but its head pin remains");
        return false;
    }
    return true;              /* no file is an empty chain, not a broken one */
}

struct attempt_lookup {
    const char *id, *kind, *review_head;
    unsigned hits;
    struct engine_attempt_ref ref;
    bool project_usage;
    struct engine_attempt_usage usage;
};

static const char *receipt_text(const struct json_value *doc, const char *key)
{
    const struct json_value *value = json_get(doc, key);
    return value && value->type == JSON_STR ? json_get_str(value) : "";
}

static struct engine_attempt_usage unknown_attempt_usage(void)
{
    return (struct engine_attempt_usage){
        .prompt_tokens = -1, .completion_tokens = -1,
        .cache_read_input_tokens = -1, .cache_creation_input_tokens = -1,
        .reasoning_tokens = -1, .total_reported_tokens = -1,
        .cost_known = false, .cost_micro_usd = 0,
        .wall_ms = -1,
    };
}

/* Count matching keys without letting an earlier duplicate hide a conflicting
 * attempt. The legacy reference lookup keeps its historical parsing rules. */
static size_t receipt_key_count(const struct json_value *doc, const char *key)
{
    size_t count = 0;
    for (size_t i = 0; i < doc->num_children; i++)
        count += strcmp(doc->keys[i], key) == 0;
    return count;
}

/* Parse optional cost_micro_usd. Absent is valid (UNKNOWN, never 0).
 * Present must appear once as a non-negative integer; malformed fails closed. */
static bool receipt_cost_parse(const struct json_value *doc, bool *known,
                               uint64_t *cost_micro_usd)
{
    *known = false;
    *cost_micro_usd = 0;
    const size_t count = receipt_key_count(doc, "cost_micro_usd");
    if (count == 0)
        return true;
    if (count != 1)
        return false;
    const struct json_value *v = json_get(doc, "cost_micro_usd");
    if (!v || v->type != JSON_INT)
        return false;
    const int64_t raw = json_get_int(v);
    if (raw < 0)
        return false;
    *known = true;
    *cost_micro_usd = (uint64_t)raw;
    return true;
}

static void copy_resolved_model(const struct json_value *doc, char out[96])
{
    out[0] = '\0';
    if (receipt_key_count(doc, "resolved_model") != 1)
        return;
    const struct json_value *v = json_get(doc, "resolved_model");
    if (!v || v->type != JSON_STR)
        return;
    const char *s = json_get_str(v);
    const size_t n = strlen(s);
    if (n < 96u)
        memcpy(out, s, n + 1u);
}

static bool ambiguous_attempt_id(const struct json_value *doc, const char *id)
{
    if (receipt_key_count(doc, "attempt_id") <= 1) return false;
    for (size_t i = 0; i < doc->num_children; i++)
        if (!strcmp(doc->keys[i], "attempt_id") && doc->children[i].type == JSON_STR &&
            !strcmp(json_get_str(&doc->children[i]), id)) return true;
    return false;
}

static bool ambiguous_identity(const struct json_value *doc)
{
    return receipt_key_count(doc, "schema") != 1 || receipt_key_count(doc, "kind") != 1 ||
           receipt_key_count(doc, "task_sha3") != 1 || receipt_key_count(doc, "worktree_head") > 1;
}

static int64_t checked_usage_counter(const struct json_value *doc, const char *key)
{
    const struct json_value *v = json_get(doc, key);
    return receipt_key_count(doc, key) == 1 && v && v->type == JSON_INT && json_get_int(v) >= 0 ? json_get_int(v) : -1;
}

static struct engine_attempt_usage read_attempt_usage(const struct json_value *doc,
                                                      const char *id)
{
    struct engine_attempt_usage u = unknown_attempt_usage();
    memcpy(u.attempt_id, id, 65);
    copy_resolved_model(doc, u.resolved_model);
    u.wall_ms = checked_usage_counter(doc, "wall_ms");
    if (receipt_key_count(doc, "usage_scope") != 1 || strcmp(receipt_text(doc, "usage_scope"), "terminal_dispatch") != 0)
        return u;
    u.prompt_tokens = checked_usage_counter(doc, "total_prompt_tokens");
    u.completion_tokens = checked_usage_counter(doc, "total_completion_tokens");
    u.cache_read_input_tokens = checked_usage_counter(doc, "total_cache_read_input_tokens");
    u.cache_creation_input_tokens = checked_usage_counter(doc, "total_cache_creation_input_tokens");
    u.reasoning_tokens = checked_usage_counter(doc, "total_reasoning_tokens");
    u.total_reported_tokens = checked_usage_counter(doc, "total_reported_tokens");
    (void)receipt_cost_parse(doc, &u.cost_known, &u.cost_micro_usd);
    return u;
}

static void match_attempt(struct attempt_lookup *lookup, const struct json_value *doc,
                          const char *hash)
{
    if (lookup && lookup->project_usage && ambiguous_attempt_id(doc, lookup->id)) {
        lookup->hits = 2;
        return;
    }
    if (!lookup || strcmp(receipt_text(doc, "attempt_id"), lookup->id)) return;
    if (lookup->hits < 2) lookup->hits++;
    if (lookup->project_usage && ambiguous_identity(doc)) return;
    const char *task = receipt_text(doc, "task_sha3");
    if (strcmp(receipt_text(doc, "schema"), ENGINE_RECEIPT_SCHEMA) ||
        strcmp(receipt_text(doc, "kind"), lookup->kind) ||
        !engine_receipt_attempt_id_valid(task)) return;
    if (lookup->review_head && strcmp(receipt_text(doc, "worktree_head"), lookup->review_head))
        return;
    memcpy(lookup->ref.task_sha3, task, 65);
    memcpy(lookup->ref.receipt_sha3, hash, 65);
    if (lookup->project_usage) lookup->usage = read_attempt_usage(doc, lookup->id);
}

/* One chainlog line: newline-terminated, a JSON object, and carrying the
 * prev_sha3 the previous line hashed to. Returns false with the report's
 * first_bad_line/why filled the first time a line does not hold, and
 * otherwise advances `expect` and the record count. */
static bool verify_chain_line(char *line, uint64_t lineno, char *expect,
                              struct engine_receipt_chain_report *report,
                              struct attempt_lookup *lookup)
{
    size_t n = strlen(line);
    if (n == 0 || line[n - 1] != '\n') {
        report->first_bad_line = lineno;
        (void)snprintf(report->why, sizeof(report->why),
                       "line %llu has no newline: an append did not finish",
                       (unsigned long long)lineno);
        return false;
    }
    line[--n] = '\0';

    struct json_value doc;
    json_init(&doc);
    if (!json_read(&doc, line, n) || doc.type != JSON_OBJ) {
        json_free(&doc);
        report->first_bad_line = lineno;
        (void)snprintf(report->why, sizeof(report->why),
                       "line %llu is not a JSON object",
                       (unsigned long long)lineno);
        return false;
    }
    const struct json_value *pv = json_get(&doc, "prev_sha3");
    const char *ps = (pv && pv->type == JSON_STR) ? json_get_str(pv) : NULL;
    const bool linked = ps && strcmp(ps, expect) == 0;
    if (!linked) {
        json_free(&doc);
        report->first_bad_line = lineno;
        (void)snprintf(report->why, sizeof(report->why),
                       "line %llu carries the wrong prev_sha3: an earlier "
                       "line was edited, removed, or reordered",
                       (unsigned long long)lineno);
        return false;
    }
    bool cost_known = false;
    uint64_t cost_micro_usd = 0;
    if (!receipt_cost_parse(&doc, &cost_known, &cost_micro_usd)) {
        json_free(&doc);
        report->first_bad_line = lineno;
        (void)snprintf(report->why, sizeof(report->why),
                       "line %llu carries a malformed or negative cost_micro_usd",
                       (unsigned long long)lineno);
        return false;
    }
    sha3_hex(line, n, expect);
    match_attempt(lookup, &doc, expect);
    json_free(&doc);
    (void)snprintf(report->head_sha3, sizeof(report->head_sha3), "%s", expect);
    report->records++;
    return true;
}

/* The pinned head must agree with the last line actually read. Runs only
 * after every line verified. */
static bool verify_pinned_head(const char *path,
                               struct engine_receipt_chain_report *report)
{
    bool ok = true;
    char pinned[65];
    const int have_pin = read_head_pin(path, pinned);
    if (have_pin < 0) {
        report->first_bad_line = report->records ? report->records : 1;
        (void)snprintf(report->why, sizeof(report->why),
                       "the head pin for %s is unreadable", path);
        ok = false;
    } else if (report->records == 0) {
        if (have_pin == 1) {
            report->first_bad_line = 1;
            (void)snprintf(report->why, sizeof(report->why),
                           "an empty chain still has a head pin: the "
                           "records were removed");
            ok = false;
        }
    } else if (have_pin == 0) {
        report->first_bad_line = report->records;
        (void)snprintf(report->why, sizeof(report->why),
                       "the chain has no pinned head, so a rewritten last "
                       "line would not be visible");
        ok = false;
    } else if (strcmp(pinned, report->head_sha3) != 0) {
        report->first_bad_line = report->records;
        (void)snprintf(report->why, sizeof(report->why),
                       "the last line does not match the pinned head: "
                       "the tail was rewritten");
        ok = false;
    }
    return ok;
}

static bool verify_chain(const char *path, struct engine_receipt_chain_report *report,
                         struct attempt_lookup *lookup)
{
    if (!report)
        LOG_FAIL("engine_receipt", "verify needs a report to fill");
    memset(report, 0, sizeof(*report));
    memset(report->head_sha3, '0', 64);
    report->head_sha3[64] = '\0';
    if (!str_present(path))
        LOG_FAIL("engine_receipt", "verify needs a path");

    const int fd = receipt_open(path, O_RDONLY, 0);
    if (fd < 0) {
        if (errno != ENOENT)
            LOG_FAIL("engine_receipt", "cannot open %s to verify", path);
        return verify_orphan_head_pin(path, report);
    }
    if (ledger_lock(fd, false) != 0) {
        (void)close(fd);
        LOG_FAIL("engine_receipt", "cannot lock %s to verify", path);
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close_locked(fd, path);
        LOG_FAIL("engine_receipt", "cannot read %s to verify", path);
    }

    char expect[65];
    memset(expect, '0', 64);
    expect[64] = '\0';

    char line[ENGINE_RECEIPT_LINE_MAX + 2u];
    uint64_t lineno = 0;
    bool ok = true;
    while (ok && fgets(line, (int)sizeof(line), f)) {
        lineno++;
        ok = verify_chain_line(line, lineno, expect, report, lookup);
    }
    if (ok && ferror(f)) {
        report->first_bad_line = lineno + 1u;
        (void)snprintf(report->why, sizeof(report->why),
                       "a read of %s failed after line %llu", path,
                       (unsigned long long)lineno);
        ok = false;
    }

    if (ok)
        ok = verify_pinned_head(path, report);

    if (ledger_unlock(fd) != 0)
        LOG_WARN("engine_receipt", "cannot unlock %s after verify: %s", path,
                 strerror(errno));
    if (fclose(f) != 0)
        LOG_WARN("engine_receipt", "cannot close %s after verify: %s", path,
                 strerror(errno));
    return ok;
}

bool engine_receipt_verify_chain(const char *path, struct engine_receipt_chain_report *report)
{
    return verify_chain(path, report, NULL);
}

bool engine_receipt_find_attempt(const char *path, const char *id, const char *kind,
                                 const char *review_head, struct engine_attempt_ref *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!id || !engine_receipt_attempt_id_valid(id) || !kind) return false;
    struct engine_receipt_chain_report report;
    struct attempt_lookup lookup = { .id = id, .kind = kind, .review_head = review_head };
    if (!verify_chain(path, &report, &lookup) || lookup.hits != 1 ||
        !lookup.ref.receipt_sha3[0]) return false;
    *out = lookup.ref;
    return true;
}
static const char *attempt_stage(const char *role)
{
    if (!role) return NULL;
    if (strcmp(role, "write") == 0) return "eu";
    if (strcmp(role, "repair") == 0) return "eu2";
    if (strcmp(role, "review") == 0) return "review-eu";
    return NULL;
}

static bool same_attempt_reference(const struct engine_attempt_ref *expected,
                                   const struct engine_attempt_ref *resolved)
{
    return resolved->receipt_sha3[0] &&
           !memcmp(expected->task_sha3, resolved->task_sha3, sizeof(expected->task_sha3)) &&
           !memcmp(expected->receipt_sha3, resolved->receipt_sha3, sizeof(expected->receipt_sha3));
}

static bool attempt_identifiers_valid(const char *id, const char *tip)
{
    uint8_t commit[20];
    return id && engine_receipt_attempt_id_valid(id) && tip && zcl_hex_decode_lower(tip, commit, sizeof(commit));
}

bool engine_receipt_attempt_usage(const char *unit_dir, const char *role,
                                  const char *id, const char *offered_tip,
                                  const struct engine_attempt_ref *expected,
                                  struct engine_attempt_usage *out)
{
    if (!out) return false;
    *out = unknown_attempt_usage();
    const char *stage = attempt_stage(role);
    if (!unit_dir || !*unit_dir || !stage || !expected ||
        !attempt_identifiers_valid(id, offered_tip)) return false;

    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/%s/%s", unit_dir, stage, ENGINE_RECEIPT_FILENAME);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    bool review = strcmp(role, "review") == 0;
    struct attempt_lookup lookup = {
        .id = id, .kind = review ? "review" : "build",
        .review_head = review ? offered_tip : NULL, .project_usage = true
    };
    struct engine_receipt_chain_report report;
    if (!verify_chain(path, &report, &lookup) || lookup.hits != 1 ||
        !same_attempt_reference(expected, &lookup.ref))
        return false;
    *out = lookup.usage;
    return true;
}
