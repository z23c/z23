/* Copyright 2026 Rhett Creighton
 *
 * purpose: Per-call MCP telemetry: the JSONL writer `z23 mcp serve` hooks
 *          once per handled request, and the reader behind
 *          `ops telemetry mcp summary|calls`. */

#ifndef ZCL_TOOLS_MCP_TELEMETRY_H
#define ZCL_TOOLS_MCP_TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A day's records live at <datadir>/mcp/telemetry/<YYYY-MM-DD>.jsonl, one
 * JSON object per line, in the order the server handled them:
 *
 *   {"ts":"2026-12-01T10:11:12Z","session":"ses_1","method":"tools/call",
 *    "tool":"z23_run","ok":false,"is_error":true,"elapsed_us":1830,
 *    "reply_bytes":412,"budget_bytes":16384,"truncated":false,
 *    "refusal":"READ_REFUSED_WALLET_DATA"}
 *
 * ts is ISO-8601 UTC at second precision (the node-log shape). session is
 * the server's ZCL_AGENT_SESSION, "" when none. tool appears for tools/call
 * only. Optional code_sub names a recognized z23_code request, including
 * failed requests. Never record arbitrary arguments or input paths.
 * ok is false for a JSON-RPC error or a tools/call result with
 * isError:true; is_error is that tool-level flag. budget_bytes is the text
 * budget the call was held to (0 for other methods) and truncated says the
 * cap cut the text. refusal is the typed code the server refused by,
 * present only for a policy or budget refusal. */
#define MCP_TELEMETRY_DIR "mcp/telemetry"
#define MCP_TELEMETRY_KEEP_DAYS 14
#define MCP_TELEMETRY_CALLS_DEFAULT 50
#define MCP_TELEMETRY_CALLS_MAX 500
/* ZCL_MCP_TELEMETRY=0 turns writing off; reading is never affected. */
#define MCP_TELEMETRY_ENV "ZCL_MCP_TELEMETRY"
#define MCP_TELEMETRY_UNPARSED "(unparsed)"
/* Per-key maps in the summary hold at most this many distinct names; the
 * rest fold into "(other)" so one reply always fits its budget. */
#define MCP_TELEMETRY_KEYS_MAX 24
#define MCP_TELEMETRY_KEY_MAX 32

/* ── writer: the server side ─────────────────────────────────────────
 * One process-local writer. attach() names the server's resolved datadir;
 * record() appends one line per handled request. The writer makes
 * <datadir>/mcp/telemetry but never the datadir: a server started on a
 * datadir that does not exist yet records nothing and leaves it absent,
 * which is not a failure. A telemetry failure never
 * fails the call and never logs per call: it counts into writer_failures
 * (mirrored best effort into <dir>/writer_failures so a later summary can
 * read it) and the first one logs once. */

void mcp_telemetry_attach(const char *datadir);

/* Stash what only the server knows before dispatch returns: the typed
 * refusal code (NULL when the authority admitted the call) and the text
 * budget a tools/call reply is held to (0 otherwise). The next record()
 * consumes it. */
void mcp_telemetry_note(const char *refusal_code, size_t budget_bytes);

/* Append one record derived from the request frame and the reply frame
 * (both exactly as sent, without the newline); started_us is a
 * platform_time_monotonic_us() reading taken when the frame arrived.
 * frame is NULL when the server could not read the request as a frame (over
 * the size limit, or holding a raw NUL): the record then carries method
 * MCP_TELEMETRY_UNPARSED, and a -32600 reply to no frame is the typed
 * FRAME_TOO_LARGE budget refusal. Removes day files older than
 * MCP_TELEMETRY_KEEP_DAYS whenever it opens a day. */
void mcp_telemetry_record(const char *frame, size_t frame_len,
                          const char *reply, size_t reply_len,
                          int64_t started_us);

/* This process's failed writes so far. */
unsigned mcp_telemetry_writer_failures(void);

/* ── reader: shared by the `ops telemetry mcp` leaves ─────────────── */

/* Format <datadir>/mcp/telemetry into out; false when it does not fit. */
bool mcp_telemetry_dir(const char *datadir, char *out, size_t cap);

/* True for a YYYY-MM-DD day from 1970-01-01 to 9999-12-31. */
bool mcp_telemetry_day_valid(const char *day);
/* The YYYY-MM-DD of a unix time in UTC; out holds 11 bytes. */
void mcp_telemetry_day_of(int64_t unix_seconds, char out[11]);
/* Days since 1970-01-01 for a valid day, else -1. */
long mcp_telemetry_day_number(const char *day);
/* The inverse: the YYYY-MM-DD of a day number; out holds 11 bytes. */
bool mcp_telemetry_day_from_number(long n, char out[11]);

/* Index zero is absent (including old records and unrecognized labels). */
#define MCP_TELEMETRY_CODE_SLOTS 11
extern const char *const mcp_telemetry_code_names[MCP_TELEMETRY_CODE_SLOTS];

struct mcp_telemetry_record {
    char ts[24];
    char session[128];
    char method[64];
    char tool[64];
    char refusal[64];
    bool ok, is_error, truncated;
    bool has_tool, has_refusal;
    unsigned code_sub;
    int64_t elapsed_us, reply_bytes, budget_bytes;
    long line; /* 1-based line in its day file */
};

/* Parse one record line (a JSON object as the writer emits it). False when
 * the line is not such an object; *out is then left alone. */
bool mcp_telemetry_parse(const char *line, size_t len,
                         struct mcp_telemetry_record *out);

/* Stream one day's file oldest line first. The callback returns false to
 * stop. *lines counts every line, *unreadable the ones that did not parse.
 * Returns false only when the file exists and cannot be read; an absent
 * file, a symlink or one that is not a regular file is an empty day. */
bool mcp_telemetry_scan_day(const char *dir, const char *day,
                            bool (*on_record)(const struct mcp_telemetry_record *,
                                              const char *line, size_t len,
                                              void *ctx),
                            void *ctx, long *lines, long *unreadable);

/* The summary tally over a range of days. Feed records in any order. */
struct mcp_telemetry_key_count {
    char key[MCP_TELEMETRY_KEY_MAX];
    long count;
};
struct mcp_telemetry_cost {
    int64_t calls, errors, elapsed_us, reply_bytes;
};
struct mcp_telemetry_tally {
    struct mcp_telemetry_cost code_subs[MCP_TELEMETRY_CODE_SLOTS];
    long calls, errors, refusals, truncations, unreadable, days;
    int64_t reply_bytes_total, reply_bytes_max;
    int64_t *elapsed; /* one per record, for the percentiles */
    size_t elapsed_n, elapsed_cap;
    struct mcp_telemetry_key_count tools[MCP_TELEMETRY_KEYS_MAX];
    struct mcp_telemetry_key_count methods[MCP_TELEMETRY_KEYS_MAX];
    struct mcp_telemetry_key_count refusal_codes[MCP_TELEMETRY_KEYS_MAX];
    size_t tools_n, methods_n, refusal_codes_n;
    long tools_other, methods_other, refusal_codes_other;
    bool oom;
};

/* Zero a tally. tally_free() releases its percentiles array. */
void mcp_telemetry_tally_init(struct mcp_telemetry_tally *t);
void mcp_telemetry_tally_feed(struct mcp_telemetry_tally *t,
                              const struct mcp_telemetry_record *r);
void mcp_telemetry_tally_free(struct mcp_telemetry_tally *t);

/* Nearest-rank percentiles of elapsed_us over the fed records: p[0] = p50,
 * p[1] = p95, p[2] = max. False (and p untouched) when nothing was fed. */
bool mcp_telemetry_tally_elapsed(const struct mcp_telemetry_tally *t,
                                 int64_t p[3]);

/* Fold one day into a tally (records and unreadable lines). False when the
 * file exists and cannot be read. */
bool mcp_telemetry_tally_day(struct mcp_telemetry_tally *t, const char *dir,
                             const char *day);

/* The writer's mirrored failure count for this directory: the number in
 * <dir>/writer_failures, or 0 when there is none to read (absent, a symlink,
 * not a regular file). */
long mcp_telemetry_stored_writer_failures(const char *dir);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_TOOLS_MCP_TELEMETRY_H */
