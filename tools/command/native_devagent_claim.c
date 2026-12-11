/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.agent.claim — record this worktree's exclusive interest in a
 *          set of files as one ledger line beside the shared object store, so
 *          two lanes on one checkout cannot silently edit the same file.
 *
 * ── CONTRACT (this file is the whole implementation) ──────────────────────
 *
 * WHY. Several agents work one Z23 checkout at once through linked
 * worktrees. They share an object store, a stash stack and a filesystem; the
 * only thing they do not share is a record of who is editing what. This is
 * that record, and it lives where every worktree can see it.
 *
 * INPUT (zcl.agent_claim_input.v1)
 *   cwd      optional string. Directory to run Git in. Default: the process
 *            working directory.
 *   story    string, non-empty. What the claim is FOR. May be omitted only
 *            when release is true.
 *            A story string may encode {"title":"...", "lifecycle":{...}}.
 *            Renew with the same task_id to add worker or review observations.
 *   files    array of path strings, non-empty unless release is true. Each
 *            path is relative to the worktree root and is normalized
 *            lexically (empty and "." segments collapse, ".." resolves)
 *            before any compare or record, so `a/../x`, `./x` and `x/` all
 *            name `x`. A path that is empty, absolute, not a string, or
 *            climbs above the root is refused: ok=false, status
 *            "CLAIM_PATH_REFUSED", with a message naming the path.
 *            May be omitted only when release is true; supplied files must
 *            still be an array, but release ignores its contents.
 *   exclusive_owner optional 32 lowercase hex coordination ID, not authentication.
 *            It permits empty files, and guards this worktree row from other
 *            owners. A matching ID renews or releases it; release compares
 *            even expired rows. A missing row releases idempotently.
 *   release  optional bool, default false.
 *   retire_worktree optional exact ASCII absolute path. Archive one legacy
 *            row only after its owner is missing and unregistered. Files must
 *            be empty; release cannot be combined. No lease is retired.
 *
 * LEDGER. <git_common_dir>/z23-agent-claims.jsonl — resolve the directory
 * with `git rev-parse --git-common-dir` so every linked worktree on one
 * checkout writes the SAME file. One JSON object per line, newline
 * terminated, appended in claim order:
 *
 *   {"ts":"<ISO-8601 UTC>","worktree":"<toplevel>","branch":"<branch>",
 *    "story":"<story>","files":["<path>", ...]}
 *
 *   ts        ISO-8601 UTC, e.g. 2026-09-04T18:22:07Z
 *   worktree  `git rev-parse --show-toplevel`
 *   branch    `git rev-parse --abbrev-ref HEAD`, "" when detached
 *
 * SEMANTICS. New claims are 15-minute leases. Repeating the same claim from
 * the same worktree renews it. Expired leases are ignored for overlap and
 * removed by the next successful claim. Rows without a valid expires_unix
 * are legacy claims and remain live until their owner releases them or an
 * explicit orphan retirement independently verifies their missing owner.
 *   - A claim whose files intersect a live claim from a DIFFERENT worktree is
 *     refused: ok=false, status "CLAIM_OVERLAP", plus
 *     conflicts:[{file, worktree, story, claimed_at, branch}], one entry per
 *     offending file, plus ledger location. Missing historical metadata is
 *     empty; age alone never reclaims a legacy claim.
 *     Nothing is written on overlap refusal.
 *   - An unguarded claim from the SAME worktree REPLACES its own unguarded line, so
 *     re-claiming is idempotent and never overlaps itself.
 *   - Unguarded release=true removes unguarded lines whose worktree is this one and reports
 *     released (count). `files` may be empty and `story` is not required to
 *     match anything. A compact expired record with no files preserves
 *     task identity and initial claim time until that task is reacquired.
 *   - The rewrite must be whole-file: read every line, drop the ones being
 *     replaced or released, append the new line, write the file back. A
 *     ledger that cannot be read whole is ok=false "CLAIM_LEDGER_UNREADABLE"
 *     and one past DVC_LEDGER_MAX_ROWS rows is "CLAIM_LEDGER_TOO_LARGE";
 *     neither is ever rewritten from a partial read.
 *
 * OUTPUT (zcl.agent_claim.v1) on ok=true
 *   leaf     "dev.agent.claim"
 *   claimed  array of the file paths now claimed by this worktree (empty on
 *            a release)
 *   ledger   absolute path of the ledger file
 *   live     number of live claim lines in the ledger after the write
 *   expires_unix Unix expiry of a new claim; renew before this time
 *   expired_reclaimed number of expired foreign rows removed by a claim
 *   released number of lines removed, present on a release
 *
 * FAILURE. A missing or empty `story`, or an empty `files` when release is
 * false, is ok=false, status "BAD_INPUT", with a message naming which one.
 * Any Git invocation that does not exit 0 is ok=false, status "GIT_FAILED",
 * with a message naming the failing argv.
 *
 * PROCESS RULE. Run Git through the bounded platform host-tool capture.
 * popen(), system() and a shell command string are forbidden and gated.
 *
 * Implement this file only; the test tests/harness/src/test_devagent_claim.c
 * is the acceptance bar and must not be edited.
 */

#include "command/native_command.h"
#include "command/native_submit_claim_guard.h"
#include "native_dev_land_internal.h"
#include "base/safe_alloc.h"
#include "base/utc_tm.h"
#include "crypto/sha256.h"

#include "json/json.h"
#include "zutf8/zutf8.h"
#include "platform/clock.h"
#include "platform/file_stream.h"
#include "platform/path_compat.h"
#include "platform/process_lifecycle.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/time_compat.h"
#include "util/file_io.h"
#include "util/path_util.h"
#include "util/spawn.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif
#ifndef _WIN32
#include <sys/stat.h>
#endif

#define DVC_LEAF "dev.agent.claim"
#define DVC_LEDGER_NAME "z23-agent-claims.jsonl"
#define DVC_LINE_CAP 8192
#define DVC_PATH_CAP 1024
#define DVC_LEDGER_MAX_ROWS 4096
#define DVC_LEDGER_MAX_BYTES ((size_t)DVC_LEDGER_MAX_ROWS * DVC_LINE_CAP)
#define DVC_LEASE_SECONDS 900

/* ── git via the only allowed rail ──────────────────────────────────────── */

#ifdef _WIN32
static int dvc_windows_git_capture(const char **argv, char *out, size_t cap)
{
    const char *image = getenv("ZCL_DEV_GIT_EXE");
    if (!image || !image[0]) image = "C:/msys64/usr/bin/git.exe";
    static const char *const env[] = {
        "GIT_CONFIG_NOSYSTEM=1", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=",
        "GIT_TERMINAL_PROMPT=0", "LANG=C", "LC_ALL=C", NULL,
    };
    argv[0] = image;
    struct platform_process_options options = { .image = image, .argv = argv, .env = env };
    struct platform_process_capture_result observed = {0};
    return platform_path_is_absolute(image) &&
        platform_process_capture_stdout(&options, out, cap, 30000, &observed) &&
        !observed.timed_out && !observed.output_truncated && observed.exit_code == 0 ? 0 : -1;
}
#endif
static bool dvc_git(const char *cwd, const char *const args[],
                    char *out, size_t cap, char *why, size_t whycap)
{
    const char *argv[24];
    size_t n = 0;
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = cwd;
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0]))
            return false;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    out[0] = '\0';
    int rc;
#ifdef _WIN32
    rc = dvc_windows_git_capture(argv, out, cap);
#else
    rc = zcl_spawn_capture(argv, out, cap, 30000);
#endif
    if (rc != 0) {
        size_t used = 0;
        for (size_t i = 0; argv[i] && used + 2 < whycap; i++)
            used += (size_t)snprintf(why + used, whycap - used, "%s%s",
                                     i ? " " : "", argv[i]);
        return false;
    }
    /* Trim the trailing newline git appends. */
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = '\0';
    return true;
}

/* ── tiny JSON string escape (paths and stories are trusted-ish, but the
 *    ledger is a machine-readable format; escape the mandatory pair) ────── */

static bool dvc_json_escape(const char *in, char *out, size_t cap)
{
    if (cap == 0) return false;
    out[0] = '\0';
    if (!zutf8_validate_n(in, strlen(in)))
        return false;
    size_t used = 0;
    for (const char *p = in; *p; p++) {
        char tmp[8];
        const char *rep = NULL;
        if (*p == '"' || *p == '\\') {
            tmp[0] = '\\';
            tmp[1] = *p;
            tmp[2] = '\0';
            rep = tmp;
        } else if ((unsigned char)*p < 0x20) {
            (void)snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)*p);
            rep = tmp;
        } else {
            tmp[0] = *p;
            tmp[1] = '\0';
            rep = tmp;
        }
        size_t rl = strlen(rep);
        if (used + rl + 1 > cap)
            return false;
        memcpy(out + used, rep, rl);
        used += rl;
    }
    out[used] = '\0';
    return true;
}

/* Extract the string value of `"key":"..."` from one ledger line. */
static bool dvc_line_str(const char *line, const char *key,
                         char *out, size_t cap)
{
    char pat[64];
    (void)snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(line, pat);
    if (!p)
        return false;
    p += strlen(pat);
    size_t used = 0;
    while (*p && *p != '"') {
        if (used + 2 > cap)
            return false;
        if (*p == '\\' && p[1]) {
            out[used++] = p[1];
            p += 2;
        } else {
            out[used++] = *p++;
        }
    }
    out[used] = '\0';
    return true;
}

/* ── path normalization ─────────────────────────────────────────────────── */

/* Drop the last segment of the `used`-byte normalized prefix in `out`. */
static size_t dvc_path_pop(const char *out, size_t used)
{
    while (used > 0 && out[used - 1] != '/')
        used--;
    return used > 0 ? used - 1 : 0;
}

/* Fold one segment of `len` bytes into the normalized prefix: skip empty
 * and ".", pop on "..", append anything else. NULL, or why it failed. */
#ifdef _WIN32
static bool dvc_windows_fixed_device(const char *seg, size_t stem)
{
    return stem == 3 && (!memcmp(seg, "con", 3) || !memcmp(seg, "prn", 3) ||
                         !memcmp(seg, "aux", 3) || !memcmp(seg, "nul", 3));
}
static bool dvc_windows_numbered_device(const char *seg, size_t stem)
{
    if (stem != 4 && stem != 5) return false;
    if (memcmp(seg, "com", 3) && memcmp(seg, "lpt", 3)) return false;
    if (stem == 4) return seg[3] >= '1' && seg[3] <= '9';
    return (unsigned char)seg[3] == 0xc2 &&
        ((unsigned char)seg[4] == 0xb9 || (unsigned char)seg[4] == 0xb2 ||
         (unsigned char)seg[4] == 0xb3);
}
static bool dvc_windows_segment_safe(const char *seg, size_t len)
{
    if (!len || seg[len - 1] == '.' || seg[len - 1] == ' ') return false;
    size_t stem = 0;
    while (stem < len && seg[stem] != '.') stem++;
    return !dvc_windows_fixed_device(seg, stem) &&
           !dvc_windows_numbered_device(seg, stem);
}
#endif
static const char *dvc_path_step(char *out, size_t *used, size_t cap,
                                 const char *seg, size_t len)
{
    bool dot = len == 1 && seg[0] == '.';
    bool dotdot = len == 2 && seg[0] == '.' && seg[1] == '.';
    if (len == 0 || dot)
        return NULL;
#ifdef _WIN32
    if (!dotdot && !dvc_windows_segment_safe(seg, len))
        return "has an unsafe Windows segment";
#endif
    if (dotdot && *used == 0)
        return "escapes the worktree root";
    if (dotdot) {
        *used = dvc_path_pop(out, *used);
        return NULL;
    }
    if (*used + len + 2 > cap)
        return "is too long";
    if (*used > 0)
        out[(*used)++] = '/';
    memcpy(out + *used, seg, len);
    *used += len;
    return NULL;
}

/* Lexically normalize one claim path into `out`: collapse empty and "."
 * segments and resolve ".." against the worktree root, so every spelling of
 * one file compares equal. Returns NULL on success, or why the path names no
 * file inside this worktree (empty, absolute, escaping the root, too long). */
#ifdef _WIN32
static bool dvc_windows_char_safe(unsigned char c)
{
    return c >= 0x20 && !strchr(":*?\"<>|~", c);
}
static const char *dvc_windows_path_prepare(const char *in, char out[DVC_PATH_CAP])
{
    size_t len = strlen(in);
    if (!zutf8_validate_n(in, len)) return "is invalid UTF-8";
    if (len >= DVC_PATH_CAP) return "is too long";
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\\') c = '/';
        if (!dvc_windows_char_safe(c)) return "has an unsafe Windows spelling";
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        out[i] = (char)c;
    }
    out[len] = '\0';
    return NULL;
}
#endif
static const char *dvc_path_normalize(const char *in, char *out, size_t cap)
{
    if (!in || !in[0])
        return "is empty";
#ifdef _WIN32
    char win_path[DVC_PATH_CAP];
    const char *why = dvc_windows_path_prepare(in, win_path);
    if (why) return why;
    in = win_path;
#endif
    if (in[0] == '/')
        return "is absolute";
    size_t used = 0;
    for (const char *p = in; *p;) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        const char *why = dvc_path_step(out, &used, cap, p, len);
        if (why)
            return why;
        p += slash ? len + 1 : len;
    }
    out[used] = '\0';
    return used > 0 ? NULL : "names no file";
}

/* Does the files array on this ledger line contain `path`? Recorded paths
 * are normalized before the compare, so a row written before normalization
 * existed still matches every spelling of its file. */
#ifdef _WIN32
static bool dvc_windows_path_equal(const char *a, const char *b)
{
    wchar_t wa[DVC_PATH_CAP], wb[DVC_PATH_CAP];
    int na = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, a, -1, wa, DVC_PATH_CAP);
    int nb = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, b, -1, wb, DVC_PATH_CAP);
    if (!na || !nb) return true; /* uncomparable legacy path conflicts */
    int comparison = CompareStringOrdinal(wa, -1, wb, -1, TRUE);
    return comparison == 0 || comparison == CSTR_EQUAL;
}
#endif
/* Unreadable stored paths cannot authorize a second writer. */
static bool dvc_files_have_path(const struct json_value *files, const char *path)
{
    if (!files || files->type != JSON_ARR) return true;
    for (size_t i = 0; i < files->num_children; i++) {
        const struct json_value *value = &files->children[i];
        const char *item = value->type == JSON_STR ? json_get_str(value) : NULL;
        char norm[DVC_PATH_CAP];
        if (!item || strlen(item) >= DVC_PATH_CAP ||
            dvc_path_normalize(item, norm, sizeof(norm))) return true;
#ifdef _WIN32
        if (dvc_windows_path_equal(norm, path))
#else
        if (strcmp(norm, path) == 0)
#endif
            return true;
    }
    return false;
}

static bool dvc_line_has_file(const char *line, const char *path)
{
    struct json_value row;
    json_init(&row);
    bool conflict = true;
    size_t len = strlen(line);
    if (zutf8_validate_n(line, len) && json_read(&row, line, len) &&
        row.type == JSON_OBJ) {
        size_t keys = 0;
        const struct json_value *files = NULL;
        for (size_t i = 0; i < row.num_children; i++) {
            if (strcmp(row.keys[i], "files") == 0) {
                keys++;
                files = &row.children[i];
            }
        }
        if (keys == 1) conflict = dvc_files_have_path(files, path);
    }
    json_free(&row);
    return conflict;
}

/* ── input accessors ────────────────────────────────────────────────────── */

static const char *dvc_cwd(const struct zcl_command_request *request)
{
    if (!request || !request->input)
        return ".";
    const struct json_value *v = json_get(request->input, "cwd");
    if (v && v->type == JSON_STR && json_get_str(v) && json_get_str(v)[0])
        return json_get_str(v);
    return ".";
}

static bool dvc_escape_claim(const char *story, const char *worktree,
                             const char *branch, char escaped_story[1024],
                             char escaped_worktree[PATH_MAX + 8],
                             char escaped_branch[512])
{
    return dvc_json_escape(story, escaped_story, 1024) &&
           dvc_json_escape(worktree, escaped_worktree, PATH_MAX + 8) &&
           dvc_json_escape(branch, escaped_branch, 512);
}

static void dvc_fail(struct zcl_command_reply *reply, const char *code,
                     const char *phase, const char *message,
                     const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, phase, false, false,
                           message, evidence);
}

/* Normalize every requested path into `norm`, refusing the first one that
 * names no file inside the worktree. Runs before any compare or record. */
static bool dvc_normalize_files(const struct json_value *filesv,
                                struct json_value *norm,
                                struct zcl_command_reply *reply)
{
    for (size_t j = 0; j < filesv->num_children; j++) {
        const struct json_value *fv = &filesv->children[j];
        const char *path = fv->type == JSON_STR ? json_get_str(fv) : NULL;
        char out[DVC_PATH_CAP];
        const char *why = path ? dvc_path_normalize(path, out, sizeof(out))
                               : "is not a string";
        if (why) {
            char msg[192];
            (void)snprintf(msg, sizeof(msg), "claim path \"%s\" %s",
                           path ? path : "", why);
            dvc_fail(reply, "CLAIM_PATH_REFUSED", "validate", msg,
                     "claim paths are relative to the worktree root");
            return false;
        }
        struct json_value item;
        json_init(&item);
        json_set_str(&item, out);
        bool pushed = json_push_back(norm, &item);
        json_free(&item);
        if (!pushed) {
            dvc_fail(reply, "BAD_INPUT", "validate",
                     "cannot hold the normalized claim paths",
                     "input.files");
            return false;
        }
    }
    return true;
}

/* ── git facts ──────────────────────────────────────────────────────────── */

struct dvc_facts {
    const struct json_value *observations;
    char toplevel[PATH_MAX];
    char branch[256];
    char ledger[PATH_MAX + 64];
};

static bool dvc_git_step(const char *cwd, const char *const args[],
                         char *out, size_t cap, const char *message,
                         struct zcl_command_reply *reply)
{
    char why[512];
    why[0] = '\0';
    if (dvc_git(cwd, args, out, cap, why, sizeof(why)))
        return true;
    dvc_fail(reply, "GIT_FAILED", "git", message, why);
    return false;
}

#ifdef _WIN32
/* Git returns relative paths where possible. Resolve them against -C
 * without guessing mappings for MSYS root paths. */
static bool dvc_windows_git_join(const char *cwd, const char *raw,
                                 char *joined, size_t cap)
{
    if (!raw || !raw[0]) return false;
    bool absolute = platform_path_is_absolute(raw);
    if (!absolute && (raw[0] == '/' || raw[0] == '\\' ||
                      (raw[0] && raw[1] == ':'))) return false;
    int n = absolute ? snprintf(joined, cap, "%s", raw) :
        snprintf(joined, cap, "%s/%s", cwd, raw);
    return n >= 0 && (size_t)n < cap;
}
static bool dvc_windows_git_path(const char *cwd, const char *raw,
                                 char *out, size_t cap)
{
    if (cap > INT_MAX) return false;
    char joined[PATH_MAX];
    if (!dvc_windows_git_join(cwd, raw, joined, sizeof(joined))) return false;
    wchar_t input[PATH_MAX], full[PATH_MAX];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, joined, -1,
                             input, PATH_MAX)) return false;
    DWORD size = GetFullPathNameW(input, PATH_MAX, full, NULL);
    if (!size || size >= PATH_MAX) return false;
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, full, -1,
                             out, (int)cap, NULL, NULL)) return false;
    return platform_path_is_absolute(out);
}
#endif
static bool dvc_git_facts(const char *cwd, struct dvc_facts *facts,
                          struct zcl_command_reply *reply)
{
#ifdef _WIN32
    static const char *const common_args[] = {"rev-parse", "--path-format=relative", "--git-common-dir", NULL};
    static const char *const top_args[] = {"rev-parse", "--path-format=relative", "--show-toplevel", NULL};
#else
    static const char *const common_args[] = {"rev-parse",
                                              "--git-common-dir", NULL};
    static const char *const top_args[] = {"rev-parse", "--show-toplevel",
                                           NULL};
#endif
    static const char *const branch_args[] = {"rev-parse", "--abbrev-ref",
                                              "HEAD", NULL};
    char common[PATH_MAX];
#ifdef _WIN32
    char top[PATH_MAX];
#else
    char *top = facts->toplevel;
#endif
    if (!dvc_git_step(cwd, common_args, common, sizeof(common),
                      "git rev-parse --git-common-dir failed", reply) ||
        !dvc_git_step(cwd, top_args, top,
                      sizeof(facts->toplevel),
                      "git rev-parse --show-toplevel failed", reply) ||
        !dvc_git_step(cwd, branch_args, facts->branch,
                      sizeof(facts->branch),
                      "git rev-parse --abbrev-ref HEAD failed", reply))
        return false;
    if (strcmp(facts->branch, "HEAD") == 0)
        facts->branch[0] = '\0';
#ifdef _WIN32
    char resolved_common[PATH_MAX];
    if (!dvc_windows_git_path(cwd, common, resolved_common, sizeof(resolved_common)) ||
        !dvc_windows_git_path(cwd, top, facts->toplevel, sizeof(facts->toplevel))) {
        dvc_fail(reply, "GIT_FAILED", "git", "unsupported Git directory path", common);
        return false;
    }
#endif
    int n;
#ifdef _WIN32
    n = snprintf(facts->ledger, sizeof(facts->ledger), "%s/%s", resolved_common,
                 DVC_LEDGER_NAME);
#else
    if (platform_path_is_absolute(common))
        n = snprintf(facts->ledger, sizeof(facts->ledger), "%s/%s", common,
                       DVC_LEDGER_NAME);
    else
        n = snprintf(facts->ledger, sizeof(facts->ledger), "%s/%s/%s", cwd,
                       common, DVC_LEDGER_NAME);
#endif
    if (n < 0 || (size_t)n >= sizeof(facts->ledger)) {
        dvc_fail(reply, "GIT_FAILED", "git", "claim ledger path is too long", common);
        return false;
    }
    return true;
}

/* ── the ledger: read whole or refuse, never a partial rewrite ─────────── */

struct dvc_ledger {
    char *text;   /* the whole file, split in place at newlines */
    char **lines; /* non-empty lines, pointing into text */
    size_t n;
};

static void dvc_ledger_free(struct dvc_ledger *lg)
{
    free(lg->lines);
    free(lg->text);
    memset(lg, 0, sizeof(*lg));
}

/* Split the loaded text into non-empty lines, trimming each "\r\n". */
static bool dvc_ledger_split(struct dvc_ledger *lg, size_t len)
{
    size_t rows = 1;
    for (size_t i = 0; i < len; i++)
        rows += lg->text[i] == '\n';
    lg->lines = zcl_calloc(rows, sizeof(*lg->lines), "dvc_ledger_lines");
    if (!lg->lines)
        return false;
    for (char *p = lg->text; p && *p;) {
        char *nl = strchr(p, '\n');
        if (nl)
            *nl = '\0';
        size_t l = strlen(p);
        while (l > 0 && p[l - 1] == '\r')
            p[--l] = '\0';
        if (l > 0)
            lg->lines[lg->n++] = p;
        p = nl ? nl + 1 : NULL;
    }
    return true;
}

/* Load every ledger line. A missing ledger is an empty one. A ledger that
 * cannot be read whole, or holds more rows than the cap, is refused by name
 * so no claim or release can rewrite a truncated copy of it. */
static bool dvc_ledger_load(const char *path, struct dvc_ledger *lg,
                            bool strict, struct zcl_command_reply *reply)
{
    memset(lg, 0, sizeof(*lg));
#ifdef _WIN32
    FILE *probe = platform_file_stream_open_read(path);
#else
    FILE *probe = fopen(path, "rb");
#endif
    if (!probe) {
#ifdef _WIN32
        if (platform_private_path_absent(path))
#else
        if (errno == ENOENT)
#endif
            return true;
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "ledger",
                 "the claim ledger could not be opened for reading", path);
        return false;
    }
    (void)fclose(probe);
    size_t len = 0;
    if (!zcl_read_whole_file_text(path, DVC_LEDGER_MAX_BYTES, &lg->text, &len,
                                  DVC_LEAF) ||
        (strict && len && (lg->text[len - 1] != 10 || memchr(lg->text, 0, len) != NULL)) ||
        !dvc_ledger_split(lg, len)) {
        dvc_ledger_free(lg);
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "ledger",
                 "the claim ledger could not be read whole", path);
        return false;
    }
    if (lg->n > DVC_LEDGER_MAX_ROWS) {
        dvc_ledger_free(lg);
        dvc_fail(reply, "CLAIM_LEDGER_TOO_LARGE", "ledger",
                 "the claim ledger holds more rows than it may rewrite; "
                 "release stale claims by hand",
                 path);
        return false;
    }
    return true;
}

/* Owner identity grants skip/delete authority, so only an unambiguous root
 * string qualifies. Do not resolve another worktree's path on the filesystem. */
static bool dvc_line_owner(const char *line, char *out, size_t cap)
{
    struct json_value row;
    json_init(&row);
    size_t len = strlen(line), keys = 0;
    const char *owner = NULL;
    bool valid = false;
    if (zutf8_validate_n(line, len) && json_read(&row, line, len) &&
        row.type == JSON_OBJ) {
        for (size_t i = 0; i < row.num_children; i++) {
            if (strcmp(row.keys[i], "worktree") == 0) {
                keys++;
                const struct json_value *value = &row.children[i];
                owner = value->type == JSON_STR ? json_get_str(value) : NULL;
            }
        }
        if (keys == 1 && owner && platform_path_is_absolute(owner)) {
            size_t owner_len = strlen(owner);
            valid = owner_len < cap;
            if (valid) memcpy(out, owner, owner_len + 1);
        }
    }
    json_free(&row);
    return valid;
}

static bool dvc_line_is_ours(const char *line, const char *toplevel)
{
    char wt[PATH_MAX];
    return dvc_line_owner(line, wt, sizeof(wt)) &&
           strcmp(wt, toplevel) == 0;
}

/* Only a unique root member can grant expiry authority; nested metadata and
 * ambiguous or unreadable rows retain their owner. */
static long long dvc_root_expiry(const char *line)
{
    struct json_value row;
    json_init(&row);
    size_t len = strlen(line), keys = 0;
    long long expiry = 0;
    if (zutf8_validate_n(line, len) && json_read(&row, line, len) &&
        row.type == JSON_OBJ) {
        for (size_t i = 0; i < row.num_children; i++) {
            if (strcmp(row.keys[i], "expires_unix") == 0) {
                keys++;
                const struct json_value *value = &row.children[i];
                expiry = value->type == JSON_INT ? json_get_int(value) : 0;
            }
        }
    }
    json_free(&row);
    return keys == 1 && expiry > 0 ? expiry : 0;
}

/* Old rows and malformed expiry fields remain live: guessing that an owned
 * worktree is idle would permit an overlapping writer. New rows are short
 * leases; the owner renews by repeating the same claim before expiry. */
static bool dvc_line_expired(const char *line, long long now)
{
    long long root_expiry = dvc_root_expiry(line);
    if (root_expiry == 0)
        return false;
    char *end = NULL;
    const char *key = "\"expires_unix\":";
    const char *p = strstr(line, key);
    long long expiry;
    if (!p)
        return false;
    p += strlen(key);
    /* A lease is authority to drop another writer's row. Accept only the
     * positive JSON integer spelling we emit, not strtoll's +, whitespace,
     * or leading-zero extensions. Ambiguous rows keep their owner. */
    if (*p < '1' || *p > '9')
        return false;
    errno = 0;
    expiry = strtoll(p, &end, 10);
    return errno == 0 && end != p && expiry == root_expiry &&
           (*end == ',' || *end == '}') && !strstr(end, key) && expiry <= now;
}

static bool dvc_stage_open(const char *path, char *tmp, size_t cap,
                           struct platform_private_file *file)
{
    uint64_t nonce = 0;
    if (!rng_fill((uint8_t *)&nonce, sizeof(nonce)))
        return false;
    int n = snprintf(tmp, cap, "%s.claim-%016llx", path,
                      (unsigned long long)nonce);
    return n > 0 && (size_t)n < cap &&
           platform_private_file_create(tmp, file);
}

static bool dvc_stage_line(struct platform_private_file *file,
                           const char *line, uint64_t *offset)
{
    size_t len = strlen(line);
    if (!platform_private_file_write_at(file, line, len, *offset) ||
        !platform_private_file_write_at(file, "\n", 1, *offset + len))
        return false;
    *offset += len + 1;
    return true;
}

/* Released records carry no paths or owner guard. Keep them expired even
 * for readers that do not understand the historical identity. */
static bool dvc_released(const char *line)
{
    static const char prefix[] = "{\"expires_unix\":1,\"files\":[],\"retired_claim\":";
    return !strncmp(line, prefix, sizeof(prefix)-1) && dvc_line_expired(line, 1);
}

static bool dvc_stage_identity(struct platform_private_file *file, uint64_t *offset,
                               const char *wt, const struct json_value *life)
{
    struct json_value row = {0}, paths = {0}, identity = {0};
    char line[DVC_LINE_CAP];
    json_set_object(&row);
    json_set_object(&identity);
    json_set_array(&paths);
    bool ok = json_push_kv(&identity, "task_id", json_get(life, "task_id")) &&
        json_push_kv_str(&identity, "claim_source_id", json_get_str(json_get(life, "claim_source_id"))) &&
        json_push_kv(&identity, "claim_started_unix_us", json_get(life, "claim_started_unix_us")) &&
        json_push_kv_int(&row, "expires_unix", 1) && json_push_kv(&row, "files", &paths) &&
        json_push_kv(&row, "retired_claim", &identity) && json_push_kv_str(&row, "worktree", wt) &&
        json_write(&row, line, sizeof(line)) < sizeof(line) && dvc_stage_line(file, line, offset);
    json_free(&identity);
    json_free(&paths);
    json_free(&row);
    return ok;
}

static bool dvc_restored(const char *line, const char *toplevel, const struct json_value *life)
{
    if (!dvc_line_is_ours(line, toplevel)) return false;
    struct json_value row = {0};
    bool parsed = json_read(&row, line, strlen(line));
    const struct json_value *old = json_get(&row, "retired_claim");
    bool match = parsed && !strcmp(json_get_str(json_get(old, "task_id")),
                                   json_get_str(json_get(life, "task_id")));
    json_free(&row);
    return match;
}

/* Releases append identities in retirement order. Only a net insertion needs space. */
static size_t dvc_eviction(const struct dvc_ledger *lg, const char *wt,
                           const struct json_value *life, long long now)
{
    size_t oldest = lg->n;
    if (lg->n < DVC_LEDGER_MAX_ROWS) return oldest;
    for (size_t i = 0; i < lg->n; i++) {
        const char *line = lg->lines[i];
        if (dvc_released(line)) {
            if (dvc_restored(line, wt, life)) return lg->n;
            if (oldest == lg->n) oldest = i;
        } else if (dvc_line_is_ours(line, wt) || dvc_line_expired(line, now)) {
            return lg->n;
        }
    }
    return oldest;
}

static bool dvc_stage_existing(struct platform_private_file *file, uint64_t *offset,
                               const struct dvc_ledger *lg, const char *toplevel,
                               const char *newline, const struct json_value *life,
                               long long now, size_t *kept, size_t *released, size_t *expired)
{
    bool ok = true;
    size_t retired = 0;
    size_t evict = newline ? dvc_eviction(lg, toplevel, life, now) : lg->n;
    for (size_t i = 0; ok && i < lg->n; i++) {
        if (dvc_released(lg->lines[i])) {
            if (i == evict) continue;
            if (!newline || !dvc_restored(lg->lines[i], toplevel, life)) {
                ok = dvc_stage_line(file, lg->lines[i], offset);
                retired++;
            }
            continue;
        }
        if (dvc_line_is_ours(lg->lines[i], toplevel)) {
            (*released)++;
            continue;
        }
        if (newline && dvc_line_expired(lg->lines[i], now)) {
            (*expired)++;
            continue;
        }
        ok = dvc_stage_line(file, lg->lines[i], offset);
        (*kept)++;
    }
    return ok && (!newline || *kept + retired < DVC_LEDGER_MAX_ROWS);
}

/* Stage the whole replacement beside the ledger. Failed writes never
 * truncate the previous claims; only the complete staged file replaces it. */
static bool dvc_ledger_write(const char *path, const struct dvc_ledger *lg,
                             const char *toplevel, const char *newline,
                             long long now, size_t *kept, size_t *released,
                             size_t *expired,
                             struct zcl_command_reply *reply)
{
    *kept = 0;
    *released = 0;
    *expired = 0;
    struct platform_private_file file;
    platform_private_file_init(&file);
    char tmp[PATH_MAX + 64];
    bool created = dvc_stage_open(path, tmp, sizeof(tmp), &file);
    bool ok = created;
    uint64_t offset = 0;
    const struct json_value *life = json_get(&reply->data, "lifecycle");
    if (ok) ok = dvc_stage_existing(&file, &offset, lg, toplevel, newline, life,
                                    now, kept, released, expired);
    if (ok && newline)
        ok = dvc_stage_line(&file, newline, &offset);
    else if (ok && *released && json_get(life, "claim_started_unix_us"))
        ok = dvc_stage_identity(&file, &offset, toplevel, life);
    if (ok)
        ok = platform_private_file_replace(&file, tmp, path);
    if (!ok && created)
        (void)platform_private_file_retire(&file, tmp);
    platform_private_file_close(&file);
    if (!ok) {
        char why[PATH_MAX + 32];
        (void)snprintf(why, sizeof(why), "cannot write %s", path);
        dvc_fail(reply, "GIT_FAILED", "ledger",
                 "failed to rewrite the claim ledger", why);
    }
    return ok;
}

/* ── release ────────────────────────────────────────────────────────────── */

/* Optional operator/worker observations only. Never consult these fields for
 * lease ownership, expiry or admission. An omitted counter is not a zero. */
static const char *const dvc_observations[] = {
    "task_id", "claim_source_id", "candidate_id", "previous_attempt_id",
    "reviewed_candidate_id", "context_elapsed_us", "context_bytes",
    "inference_elapsed_us", "input_tokens", "cached_input_tokens",
    "output_tokens", "review_started_unix_us", "review_elapsed_us"
};

static void dvc_observe(struct json_value *out, const struct json_value *input)
{
    for (size_t i = 0; i < sizeof(dvc_observations)/sizeof(*dvc_observations); i++) {
        const char *key = dvc_observations[i];
        const struct json_value *v = json_get(input, key);
        if (!v || json_get(out, key)) continue;
        if (i < 5) {
            const char *s = json_get_str(v);
            if (!*s || strlen(s) > 1024) continue;
        } else if (v->type != JSON_INT || json_get_int(v) < 0) continue;
        (void)json_push_kv(out, key, v);
    }
}

static bool dvc_restore_identity(const char *line, const struct json_value *old,
                                 const char *wanted, long long now_ms, struct json_value *out)
{
    const char *task = json_get_str(json_get(old, "task_id"));
    if (!*task) return true;
    if (*wanted && strcmp(wanted, task))
        return !now_ms || dvc_line_expired(line, now_ms / 1000);
    const struct json_value *start = json_get(old, "claim_started_unix_us");
    if (!start || start->type != JSON_INT || json_get_int(start) <= 0) return true;
    dvc_observe(out, old);
    struct json_value *source = json_get_mut(out, "claim_source_id");
    if (source && json_get(old, "claim_source_id"))
        json_set_str(source, json_get_str(json_get(old, "claim_source_id")));
    return json_push_kv(out, "claim_started_unix_us", start);
}

static bool dvc_find_identity(const struct dvc_ledger *lg, const char *wt,
                              const char *wanted, bool released, long long now_ms,
                              struct json_value *out)
{
    for (size_t i = 0; i < lg->n; i++) {
        const char *line = lg->lines[i];
        if (dvc_released(line) != released || !dvc_line_is_ours(line, wt)) continue;
        struct json_value row = {0};
        bool parsed = json_read(&row, line, strlen(line));
        const struct json_value *old = json_get(&row, released ? "retired_claim" : "lifecycle");
        bool ok = parsed && dvc_restore_identity(line, old, wanted, now_ms, out);
        json_free(&row);
        if (!ok || json_get(out, "claim_started_unix_us")) return ok;
    }
    return true;
}

static bool dvc_snapshot(const struct dvc_ledger *lg, const struct dvc_facts *facts,
                         const char *story, long long now_ms, struct json_value *out)
{
    json_set_object(out);
    dvc_observe(out, facts->observations);
    const char *id = json_get_str(json_get(out, "task_id"));
    if (json_get(facts->observations, "task_id") && !*id) return false;
    /* Resolve active ownership before consulting released task history. */
    if (!dvc_find_identity(lg, facts->toplevel, id, false, now_ms, out)) return false;
    if (!story || json_get(out, "claim_started_unix_us")) return true;
    if (!dvc_find_identity(lg, facts->toplevel, *id ? id : story, true, 0, out)) return false;
    if (json_get(out, "claim_started_unix_us")) return true;
    if (!*id) (void)json_push_kv_str(out, "task_id", story);
    if (!json_get(out, "claim_source_id"))
        (void)json_push_kv_str(out, "claim_source_id", facts->branch);
    return json_push_kv_int(out, "claim_started_unix_us", now_ms * 1000);
}

static bool dvc_receipt(const struct dvc_ledger *lg, const struct dvc_facts *facts,
                        const char *story, long long now_ms, char *line,
                        struct zcl_command_reply *reply)
{
    struct json_value life = {0};
    if (!dvc_snapshot(lg, facts, story, now_ms, &life)) {
        json_free(&life);
        dvc_fail(reply, "CLAIM_TASK_CONFLICT", "claim",
                 "invalid or conflicting task_id", "use a valid task_id and release before changing tasks");
        return false;
    }
    bool ok = true;
    if (life.num_children) {
        if (line) {
            size_t used = strlen(line) - 1;
            const char member[] = ",\"lifecycle\":";
            size_t n = json_write(&life, NULL, 0);
            ok = n <= 1800 && used + sizeof(member) + n + 1 <= DVC_LINE_CAP;
            if (ok) {
                memcpy(line + used, member, sizeof(member)-1);
                used += sizeof(member)-1;
                (void)json_write(&life, line + used, n + 1);
                memcpy(line + used + n, "}", 2);
            }
        }
        if (ok) (void)json_push_kv(&reply->data, "lifecycle", &life);
    }
    json_free(&life);
    return ok;
}

static void dvc_release(const struct dvc_facts *facts,
                        const struct dvc_ledger *lg,
                        struct zcl_command_reply *reply)
{
    size_t kept = 0, released = 0, expired = 0;
    (void)dvc_receipt(lg, facts, NULL, 0, NULL, reply);
    if (!dvc_ledger_write(facts->ledger, lg, facts->toplevel, NULL, 0, &kept,
                          &released, &expired, reply))
        return;
    (void)json_push_kv_str(&reply->data, "leaf", DVC_LEAF);
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    (void)json_push_kv(&reply->data, "claimed", &arr);
    json_free(&arr);
    (void)json_push_kv_str(&reply->data, "ledger", facts->ledger);
    (void)json_push_kv_int(&reply->data, "live", (long long)kept);
    (void)json_push_kv_int(&reply->data, "released", (long long)released);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* Explicit retirement is separate from expiry. A missing registered checkout,
 * an inaccessible path, and every lease-bearing row retain their authority. */
static bool dvc_orphan_path_valid(const char *path)
{
    if (!path || path[0] != '/' || !path[1] || strlen(path) >= PATH_MAX)
        return false;
    char normalized[PATH_MAX];
    if (dvc_path_normalize(path + 1, normalized, sizeof(normalized)) ||
        strcmp(normalized, path + 1) != 0)
        return false;
    for (const char *p = path; *p; p++) {
        if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x80 || *p == '\\')
            return false;
    }
    return true;
}

static int dvc_orphan_registry_relation(const char *path, const char *target)
{
    char resolved[PATH_MAX], parent[PATH_MAX];
    if (!dvc_orphan_path_valid(path) ||
        !platform_private_path_resolve(path, resolved, sizeof(resolved),
                                        parent, sizeof(parent)))
        return -1;
    const unsigned char *a = (const unsigned char *)resolved;
    const unsigned char *b = (const unsigned char *)target;
    for (; *a && *b; a++, b++) {
        unsigned char left = *a >= 'A' && *a <= 'Z' ? (unsigned char)(*a + 32) : *a;
        unsigned char right = *b >= 'A' && *b <= 'Z' ? (unsigned char)(*b + 32) : *b;
        if (left != right)
            return 0;
    }
    return *a == *b ? 1 : 0;
}

static bool dvc_orphan_absent(const char *target,
                               struct zcl_command_reply *reply)
{
#ifdef _WIN32
    dvc_fail(reply, "CLAIM_ORPHAN_UNAVAILABLE", "retire",
             "orphan retirement has not qualified Windows path absence",
             target);
    return false;
#else
    struct stat st;
    if (lstat(target, &st) != 0 && errno == ENOENT)
        return true;
    dvc_fail(reply, "CLAIM_OWNER_NOT_ABSENT", "retire",
             "the owner path exists or its absence cannot be verified",
             target);
    return false;
#endif
}

static bool dvc_orphan_unregistered(const struct dvc_facts *facts,
                                     const char *target,
                                     struct zcl_command_reply *reply)
{
    const char *argv[] = {"git", "-C", facts->toplevel, "worktree", "list",
                           "--porcelain", "-z", NULL};
    char *list = zcl_malloc(65536, "claim_retirement_worktrees");
    if (!list) {
        dvc_fail(reply, "CLAIM_REGISTRY_UNAVAILABLE", "retire",
                 "cannot allocate the exact worktree registry capture", target);
        return false;
    }
    struct zcl_spawn_binary_observation observation;
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, list, 65536, 30000, &observation);
    bool ok = result.ok;
    size_t count = 0;
    for (size_t pos = 0; ok && pos < observation.output_len;) {
        const char *end = memchr(list + pos, '\0', observation.output_len - pos);
        if (!end) { ok = false; break; }
        if (strncmp(list + pos, "worktree ", 9) == 0) {
            count++;
            int relation = dvc_orphan_registry_relation(list + pos + 9, target);
            if (relation < 0) { ok = false; break; }
            if (relation > 0) {
                dvc_fail(reply, "CLAIM_OWNER_REGISTERED", "retire",
                         "registered worktrees retain their claims even when missing",
                         target);
                free(list);
                return false;
            }
        }
        pos = (size_t)(end - list) + 1;
    }
    free(list);
    if (ok && count > 0)
        return true;
    dvc_fail(reply, "CLAIM_REGISTRY_UNAVAILABLE", "retire",
             "the complete worktree registry could not be independently observed",
             target);
    return false;
}

static bool dvc_json_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static bool dvc_json_digits(const char *bytes, size_t len, size_t *pos)
{
    size_t start = *pos;
    while (*pos < len && dvc_json_digit((unsigned char)bytes[*pos]))
        (*pos)++;
    return *pos != start;
}

/* Supplement the shared reader's permissive numeric conversion with the
 * JSON number grammar. No conversion or range guess grants authority. */
static bool dvc_json_exponent(const char *bytes, size_t len, size_t *pos)
{
    if (*pos == len || (bytes[*pos] != 'e' && bytes[*pos] != 'E'))
        return true;
    (*pos)++;
    if (*pos < len && (bytes[*pos] == '+' || bytes[*pos] == '-'))
        (*pos)++;
    return dvc_json_digits(bytes, len, pos);
}

static bool dvc_json_number(const char *bytes, size_t len, size_t *pos)
{
    if (bytes[*pos] == '-')
        (*pos)++;
    if (*pos >= len)
        return false;
    if (bytes[*pos] == '0')
        (*pos)++;
    else if (!dvc_json_digits(bytes, len, pos))
        return false;
    if (*pos < len && bytes[*pos] == '.') {
        (*pos)++;
        if (!dvc_json_digits(bytes, len, pos))
            return false;
    }
    return dvc_json_exponent(bytes, len, pos) &&
        (*pos == len || strchr(",]} \t\r\n", bytes[*pos]) != NULL);
}

static bool dvc_json_string(const char *bytes, size_t len, size_t *pos)
{
    (*pos)++;
    while (*pos < len) {
        unsigned char c = (unsigned char)bytes[(*pos)++];
        if (c == '"')
            return true;
        if (c < 0x20)
            return false;
        if (c == '\\') {
            if (*pos == len || !bytes[*pos] ||
                !strchr("\"\\/bfnrt", bytes[(*pos)++]))
                return false;
        }
    }
    return false;
}

/* Validate raw bytes before C-string key/owner comparisons. Unicode escapes
 * are conservatively refused because the shared reader substitutes them. */
static bool dvc_json_lexical(const char *bytes, size_t len)
{
    for (size_t pos = 0; pos < len;) {
        unsigned char c = (unsigned char)bytes[pos];
        if (c == '"') {
            if (!dvc_json_string(bytes, len, &pos))
                return false;
        } else if (c == '-' || dvc_json_digit(c)) {
            if (!dvc_json_number(bytes, len, &pos))
                return false;
        } else {
            if (c == 0 || (c < 0x20 && !strchr(" \t\r\n", c)))
                return false;
            pos++;
        }
    }
    return true;
}

/* Read the row as JSON rather than guessing an escaped path. Ambiguous keys,
 * Unicode substitution and malformed rows never authorize removal. */
static bool dvc_orphan_row(const char *bytes, size_t len, const char *target,
                            bool *selected)
{
    struct json_value row;
    json_init(&row);
    *selected = false;
    if (!dvc_json_lexical(bytes, len) ||
        !json_read(&row, bytes, len) || row.type != JSON_OBJ) {
        json_free(&row);
        return false;
    }
    size_t owner_keys = 0;
    const char *owner = NULL;
    for (size_t i = 0; i < row.num_children; i++) {
        if (strcmp(row.keys[i], "worktree") == 0) {
            owner_keys++;
            owner = json_get_str(&row.children[i]);
        }
    }
    bool ok = owner_keys == 1 && owner;
    if (ok && strcmp(owner, target) == 0) {
        /* No expiry spelling, including malformed expiry, may be retired. */
        ok = json_get(&row, "expires_unix") == NULL;
        *selected = ok;
    }
    json_free(&row);
    return ok;
}

struct dvc_retirement {
    struct platform_private_file ledger;
    struct platform_private_file evidence;
    char ledger_stage[PATH_MAX + 64];
    char evidence_path[PATH_MAX + 64];
    uint64_t kept_bytes;
    uint64_t retired_bytes;
    size_t retired;
    struct sha256_ctx hash;
};

static bool dvc_orphan_stage(const struct dvc_facts *facts,
                              struct dvc_retirement *stage)
{
    char evidence_base[PATH_MAX + 64];
    memset(stage, 0, sizeof(*stage));
    platform_private_file_init(&stage->ledger);
    platform_private_file_init(&stage->evidence);
    sha256_init(&stage->hash);
    int n = snprintf(evidence_base, sizeof(evidence_base), "%s.retired",
                       facts->ledger);
    return n > 0 && (size_t)n < sizeof(evidence_base) &&
        dvc_stage_open(facts->ledger, stage->ledger_stage,
                        sizeof(stage->ledger_stage), &stage->ledger) &&
        dvc_stage_open(evidence_base, stage->evidence_path,
                        sizeof(stage->evidence_path), &stage->evidence);
}

static void dvc_orphan_close(struct dvc_retirement *stage, bool committed)
{
    if (!committed && stage->ledger_stage[0])
        (void)platform_private_file_retire(&stage->ledger, stage->ledger_stage);
    if (!committed && stage->evidence_path[0])
        (void)platform_private_file_retire(&stage->evidence, stage->evidence_path);
    platform_private_file_close(&stage->ledger);
    platform_private_file_close(&stage->evidence);
}

static bool dvc_orphan_copy_row(struct dvc_retirement *stage,
                                 const char *bytes, size_t len,
                                 const char *target)
{
    bool selected = false;
    /* Native claim rows never encode Unicode paths. The JSON reader replaces
     * Unicode escapes, so retain the whole ledger on any ambiguous encoding. */
    for (size_t i = 0; i + 1 < len; i++)
        if (bytes[i] == '\\' && bytes[i + 1] == 'u')
            return false;
    size_t whitespace = 0;
    while (whitespace < len && (bytes[whitespace] == ' ' ||
           bytes[whitespace] == '\t' || bytes[whitespace] == '\r' ||
           bytes[whitespace] == '\n'))
        whitespace++;
    if (whitespace != len && !dvc_orphan_row(bytes, len, target, &selected))
        return false;
    struct platform_private_file *file = selected ? &stage->evidence : &stage->ledger;
    uint64_t *offset = selected ? &stage->retired_bytes : &stage->kept_bytes;
    if (!platform_private_file_write_at(file, bytes, len, *offset))
        return false;
    *offset += len;
    if (selected) {
        stage->retired++;
        sha256_write(&stage->hash, (const unsigned char *)bytes, len);
    }
    return true;
}

static bool dvc_orphan_copy(struct dvc_retirement *stage, const char *raw,
                             size_t len, const char *target)
{
    for (size_t pos = 0; pos < len;) {
        const char *end = memchr(raw + pos, '\n', len - pos);
        size_t bytes = end ? (size_t)(end - raw - pos) + 1 : len - pos;
        if (bytes > DVC_LINE_CAP ||
            !dvc_orphan_copy_row(stage, raw + pos, bytes, target))
            return false;
        pos += bytes;
    }
    return stage->retired == 1;
}

static bool dvc_orphan_unchanged(const char *path, const char *before, size_t len)
{
    char *after = NULL;
    size_t size = 0;
    bool ok = zcl_read_whole_file_text(path, DVC_LEDGER_MAX_BYTES,
                                       &after, &size, DVC_LEAF);
    ok = ok && size == len && memcmp(before, after, len) == 0;
    free(after);
    return ok;
}

static bool dvc_orphan_parent_flush(const struct dvc_facts *facts)
{
    char parent[PATH_MAX + 64];
    (void)snprintf(parent, sizeof(parent), "%s", facts->ledger);
    char *slash = strrchr(parent, '/');
    if (!slash)
        return false;
    *slash = '\0';
    return platform_private_parent_flush(parent);
}

static void dvc_orphan_result(const struct dvc_facts *facts,
                                const struct dvc_ledger *lg,
                                const char *target,
                                struct dvc_retirement *stage,
                                struct zcl_command_reply *reply)
{
    unsigned char digest[32];
    char hex[65];
    sha256_finalize(&stage->hash, digest);
    for (size_t i = 0; i < sizeof(digest); i++)
        (void)snprintf(hex + i * 2, 3, "%02x", digest[i]);
    (void)json_push_kv_str(&reply->data, "leaf", DVC_LEAF);
    (void)json_push_kv_str(&reply->data, "ledger", facts->ledger);
    (void)json_push_kv_str(&reply->data, "retired_worktree", target);
    (void)json_push_kv_int(&reply->data, "retired", (long long)stage->retired);
    (void)json_push_kv_int(&reply->data, "live", (long long)(lg->n - stage->retired));
    (void)json_push_kv_str(&reply->data, "evidence_path", stage->evidence_path);
    (void)json_push_kv_str(&reply->data, "evidence_sha256", hex);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static bool dvc_orphan_target_valid(const char *target,
                                     struct zcl_command_reply *reply)
{
    char resolved[PATH_MAX], parent[PATH_MAX];
    bool valid = dvc_orphan_path_valid(target);
#ifdef _WIN32
    valid = valid && platform_private_path_resolve(target, resolved, sizeof(resolved),
                                                   parent, sizeof(parent)) &&
        strcmp(resolved, target) == 0;
#else
    if (valid) {
        char probe[PATH_MAX];
        int n = snprintf(probe, sizeof(probe), "%s", target);
        valid = n > 0 && (size_t)n < sizeof(probe);
        while (valid) {
            struct stat st;
            if (lstat(probe, &st) == 0) {
                if (strcmp(probe, "/") == 0) {
                    valid = true;
                    break;
                }
                valid = (!S_ISLNK(st.st_mode) || strcmp(probe, target) == 0) &&
                    platform_private_path_resolve(probe, resolved, sizeof(resolved),
                                                  parent, sizeof(parent)) &&
                    strcmp(resolved, probe) == 0;
                break;
            }
            if (errno != ENOENT) {
                valid = false;
                break;
            }
            char *slash = strrchr(probe, '/');
            if (!slash) {
                valid = false;
                break;
            }
            if (slash == probe) probe[1] = '\0';
            else *slash = '\0';
        }
    }
#endif
    if (!valid) {
        dvc_fail(reply, "CLAIM_ORPHAN_PATH_REFUSED", "retire",
                 "retire_worktree requires an exact ASCII path with a canonical existing ancestor",
                 target);
        return false;
    }
    return true;
}

static bool dvc_orphan_commit(const struct dvc_facts *facts,
                               const struct dvc_ledger *lg, const char *target,
                               struct dvc_retirement *stage,
                               const char *raw, size_t len,
                               struct zcl_command_reply *reply)
{
    if (!dvc_orphan_absent(target, reply) ||
        !dvc_orphan_unregistered(facts, target, reply))
        return false;
    if (!platform_private_file_flush(&stage->evidence) ||
        !dvc_orphan_parent_flush(facts) ||
        !dvc_orphan_unchanged(facts->ledger, raw, len) ||
        !platform_private_file_replace(&stage->ledger, stage->ledger_stage,
                                        facts->ledger)) {
        dvc_fail(reply, "CLAIM_RETIREMENT_WRITE_FAILED", "retire",
                 "the archived retirement could not replace the claim ledger",
                 facts->ledger);
        return false;
    }
    if (dvc_orphan_parent_flush(facts)) {
        dvc_orphan_result(facts, lg, target, stage, reply);
    } else {
        dvc_fail(reply, "CLAIM_RETIREMENT_WRITE_FAILED", "retire",
                 "retirement applied but its persistence barrier failed",
                 stage->evidence_path);
        reply->error.mutated = true;
    }
    return true; /* preserve evidence after replacement, including barrier failure */
}

static void dvc_retire_orphan(const struct dvc_facts *facts,
                               const struct dvc_ledger *lg, const char *target,
                               struct zcl_command_reply *reply)
{
    if (!dvc_orphan_target_valid(target, reply))
        return;
    if (!dvc_orphan_absent(target, reply) ||
        !dvc_orphan_unregistered(facts, target, reply))
        return;
    char *raw = NULL;
    size_t len = 0;
    if (!zcl_read_whole_file_text(facts->ledger, DVC_LEDGER_MAX_BYTES,
                                  &raw, &len, DVC_LEAF)) {
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "retire",
                 "cannot preserve the complete original claim bytes", facts->ledger);
        return;
    }
    struct dvc_retirement stage;
    bool committed = false;
    bool ok = dvc_orphan_stage(facts, &stage) &&
        dvc_orphan_copy(&stage, raw, len, target);
    if (!ok) {
        dvc_fail(reply, "CLAIM_ORPHAN_REFUSED", "retire",
                 "no unambiguous legacy-only owner rows can be durably archived",
                 target);
    } else {
        committed = dvc_orphan_commit(facts, lg, target, &stage, raw, len, reply);
    }
    dvc_orphan_close(&stage, committed);
    free(raw);
}

/* ── claim ──────────────────────────────────────────────────────────────── */

/* Append one conflict entry per requested file that this foreign line
 * already holds. */
static size_t dvc_line_conflicts(const char *line, const char *wt,
                                 const struct json_value *norm,
                                 struct json_value *conflicts)
{
    char lstory[512];
    char claimed_at[40] = "";
    char branch[256] = "";
    lstory[0] = '\0';
    (void)dvc_line_str(line, "story", lstory, sizeof(lstory));
    if (!dvc_line_str(line, "ts", claimed_at, sizeof(claimed_at)))
        claimed_at[0] = '\0';
    if (!dvc_line_str(line, "branch", branch, sizeof(branch)))
        branch[0] = '\0';
    size_t n = 0;
    for (size_t j = 0; j < norm->num_children; j++) {
        const char *path = json_get_str(&norm->children[j]);
        if (!path || !dvc_line_has_file(line, path))
            continue;
        struct json_value entry;
        json_init(&entry);
        json_set_object(&entry);
        (void)json_push_kv_str(&entry, "file", path);
        (void)json_push_kv_str(&entry, "worktree", wt);
        (void)json_push_kv_str(&entry, "story", lstory);
        (void)json_push_kv_str(&entry, "claimed_at", claimed_at);
        (void)json_push_kv_str(&entry, "branch", branch);
        (void)json_push_back(conflicts, &entry);
        json_free(&entry);
        n++;
    }
    return n;
}

static const char *dvc_evidence_present(const char *text)
{
    return text && text[0] ? text : "UNKNOWN";
}

static void dvc_evidence_field(const char *text, char *out, size_t cap)
{
    text = dvc_evidence_present(text);
    size_t n = strlen(text);
    if (n >= cap)
        n = cap - 1;
    while (n > 0 && ((unsigned char)text[n] & 0xc0) == 0x80)
        n--;
    memcpy(out, text, n);
    out[n] = '\0';
}

static const char *dvc_evidence_value(const struct json_value *row,
                                      const char *key)
{
    const struct json_value *value = json_get(row, key);
    return value && value->type == JSON_STR ? json_get_str(value) : NULL;
}

static void dvc_overlap_evidence(const struct json_value *conflicts,
                                 char out[256])
{
    const struct json_value *first = json_at(conflicts, 0);
    if (!first) {
        (void)snprintf(out, 256, "conflict metadata unavailable; refusal preserved");
        return;
    }
    const char *file_value = dvc_evidence_present(dvc_evidence_value(first, "file"));
    const char *worktree_value = dvc_evidence_present(dvc_evidence_value(first, "worktree"));
    const char *story_value = dvc_evidence_present(dvc_evidence_value(first, "story"));
    int written = snprintf(out, 256,
                           "file=%s worktree=%s story=%s; bounded conflicts in error.facts",
                           file_value, worktree_value, story_value);
    if (written >= 0 && written < 256)
        return;
    char file[49], worktree[81], story[41];
    dvc_evidence_field(file_value, file, sizeof(file));
    dvc_evidence_field(worktree_value, worktree, sizeof(worktree));
    dvc_evidence_field(story_value, story, sizeof(story));
    (void)snprintf(out, 256, "file=%s worktree=%s story=%s; bounded conflicts in error.facts",
                   file, worktree, story);
}

/* Export only bounded conflict facts through the failure envelope. */
static void dvc_overlap_facts(struct zcl_command_reply *reply,
                              const struct json_value *conflicts)
{
    struct json_value facts, rows;
    json_init(&facts);
    json_init(&rows);
    json_set_object(&facts);
    json_set_array(&rows);
    size_t bytes = 2, kept = 0;
    for (size_t i = 0; i < conflicts->num_children; i++) {
        const struct json_value *row = json_at(conflicts, i);
        size_t n = json_write(row, NULL, 0);
        if (!n || n > 1024 || bytes + n + 1 > 1024) continue;
        if (!json_push_back(&rows, row)) continue;
        bytes += n + 1;
        kept++;
    }
    if (json_push_kv(&facts, "conflicts", &rows) &&
        json_push_kv_int(&facts, "conflicts_omitted",
                         (int64_t)(conflicts->num_children - kept)))
        (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&rows);
    json_free(&facts);
}

/* Refuse when any requested file is live in another worktree's line. */
static bool dvc_check_overlap(const struct dvc_facts *facts,
                              const struct dvc_ledger *lg,
                              const struct json_value *norm,
                              long long now,
                              struct zcl_command_reply *reply)
{
    struct json_value conflicts;
    json_init(&conflicts);
    json_set_array(&conflicts);
    size_t nconf = 0;
    for (size_t i = 0; i < lg->n; i++) {
        char wt[PATH_MAX];
        if (!dvc_line_owner(lg->lines[i], wt, sizeof(wt))) {
            json_free(&conflicts);
            dvc_fail(reply, "CLAIM_OVERLAP", "claim",
                     "the claim ledger has an invalid or ambiguous worktree owner",
                     facts->ledger);
            return false;
        }
        if (strcmp(wt, facts->toplevel) == 0 ||
            dvc_line_expired(lg->lines[i], now))
            continue;
        nconf += dvc_line_conflicts(lg->lines[i], wt, norm, &conflicts);
    }
    if (nconf > 0) {
        char evidence[256];
        dvc_overlap_evidence(&conflicts, evidence);
        (void)json_push_kv(&reply->data, "conflicts", &conflicts);
        dvc_overlap_facts(reply, &conflicts);
        (void)json_push_kv_str(&reply->data, "ledger", facts->ledger);
        dvc_fail(reply, "CLAIM_OVERLAP", "claim",
                 "files already claimed by another worktree", evidence);
        (void)snprintf(reply->error.next_action,
                       sizeof(reply->error.next_action),
                       "Coordinate with the named claim owner through dev.agent.mail; "
                       "retry this claim after an authorized release or a "
                       "recorded lease expiry. Legacy claims require release.");
    }
    json_free(&conflicts);
    return nconf == 0;
}

/* A duplicate, malformed, or non-string owner must never become unguarded. */
static bool dvc_exclusive_field(const struct json_value *row, const char **id)
{
    size_t count = 0;
    *id = NULL;
    if (!row || row->type != JSON_OBJ) return false;
    for (size_t i = 0; i < row->num_children; i++) {
        if (strcmp(row->keys[i], "exclusive_owner")) continue;
        count++;
        *id = row->children[i].type == JSON_STR ? json_get_str(&row->children[i]) : NULL;
    }
    return count == 0 || (count == 1 && zcl_is_lower_hex(*id, 32));
}

struct dvc_exclusive_scan {
    const struct dvc_facts *facts;
    const char *id, *retire;
    bool release;
    long long now;
    size_t own_guarded;
};

static bool dvc_exclusive_conflict(struct zcl_command_reply *reply,
                                   const char *held, const struct json_value *row)
{
    char evidence[256];
    const char *story = json_get_str(json_get(row, "story"));
    (void)snprintf(evidence, sizeof(evidence), "owner=%s story=%s",
                   held ? held : "ordinary", story ? story : "unknown");
    dvc_fail(reply, "CLAIM_OWNER_CONFLICT", "claim",
             "worktree claim belongs to another owner", evidence);
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "Coordinate with the named claim holder before retrying.");
    return false;
}

static bool dvc_exclusive_owner_row(const char *line, const char *wt,
                                    const char *held, const struct json_value *row,
                                    struct dvc_exclusive_scan *s,
                                    struct zcl_command_reply *reply)
{
    bool own = strcmp(wt, s->facts->toplevel) == 0;
    bool relevant = s->release || !dvc_line_expired(line, s->now);
    if (own && held) s->own_guarded++;
    bool conflict = (s->retire && held && strcmp(wt, s->retire) == 0) ||
        (own && relevant && ((s->id && (!held || strcmp(s->id, held))) ||
                             (!s->id && held)));
    return !conflict || dvc_exclusive_conflict(reply, held, row);
}

static bool dvc_exclusive_row(const char *line, struct dvc_exclusive_scan *s,
                              struct zcl_command_reply *reply)
{
    struct json_value row;
    json_init(&row);
    const char *held = NULL;
    char wt[PATH_MAX];
    bool parsed = zutf8_validate_n(line, strlen(line)) &&
                  json_read(&row, line, strlen(line)) && row.type == JSON_OBJ;
    bool metadata = parsed && dvc_exclusive_field(&row, &held);
    bool owner = dvc_line_owner(line, wt, sizeof(wt));
    bool suspect = strstr(line, "exclusive_owner") != NULL;
    bool ok = true;
    if ((parsed && !metadata) || (!parsed && suspect) ||
        (!owner && (held || s->id))) {
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "claim",
                 "claim owner metadata is malformed or ambiguous", s->facts->ledger);
        ok = false;
    } else if (owner && (held || !dvc_released(line))) {
        ok = dvc_exclusive_owner_row(line, wt, held, &row, s, reply);
    }
    json_free(&row);
    return ok;
}

/* Called with the ledger lock held, before any rewrite, including retirement. */
static bool dvc_exclusive_check(const struct dvc_facts *facts,
                                const struct dvc_ledger *lg, const char *id,
                                bool release, const char *retire, long long now,
                                struct zcl_command_reply *reply)
{
    struct dvc_exclusive_scan s = {facts, id, retire, release, now, 0};
    for (size_t i = 0; i < lg->n; i++)
        if (!dvc_exclusive_row(lg->lines[i], &s, reply)) return false;
    if (s.own_guarded > 1) {
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "claim",
                 "multiple guarded rows have the same worktree owner", facts->ledger);
        return false;
    }
    return true;
}


static bool dvc_now_iso(char *ts, size_t cap)
{
    time_t now = (time_t)(clock_now_wall_ms() / 1000);
    struct tm tm_utc;
    return zcl_utc_tm(now, &tm_utc) &&
           strftime(ts, cap, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) != 0;
}

/* Render this worktree's ledger line; false when it does not fit. */
static bool dvc_build_line(const char *ts, long long expires_unix,
                           const char *story,
                           const struct dvc_facts *facts,
                           const struct json_value *norm, const char *exclusive_owner, char *line,
                           size_t cap)
{
    char esc_story[1024], esc_wt[PATH_MAX + 8], esc_br[512];
    if (!dvc_escape_claim(story, facts->toplevel, facts->branch, esc_story,
                          esc_wt, esc_br))
        return false;
    int w = snprintf(line, cap,
                     "{\"ts\":\"%s\",\"expires_unix\":%lld,\"worktree\":\"%s\",\"branch\":\"%s\","
                     "\"story\":\"%s\",\"files\":[",
                     ts, expires_unix, esc_wt, esc_br, esc_story);
    if (w < 0 || (size_t)w >= cap)
        return false;
    size_t used = (size_t)w;
    for (size_t j = 0; j < norm->num_children; j++) {
        char esc_path[DVC_PATH_CAP * 2];
        if (!dvc_json_escape(json_get_str(&norm->children[j]), esc_path,
                             sizeof(esc_path)))
            return false;
        w = snprintf(line + used, cap - used, "%s\"%s\"", j ? "," : "",
                     esc_path);
        if (w < 0 || (size_t)w >= cap - used)
            return false;
        used += (size_t)w;
    }
    w = exclusive_owner
        ? snprintf(line + used, cap - used, "],\"exclusive_owner\":\"%s\"}", exclusive_owner)
        : snprintf(line + used, cap - used, "]}");
    return w >= 0 && (size_t)w < cap - used;
}

static void dvc_claim(const struct dvc_facts *facts,
                      const struct dvc_ledger *lg, const char *story,
                      const struct json_value *norm, const char *exclusive_owner,
                      struct zcl_command_reply *reply)
{
    uint64_t now_ms = clock_now_wall_ms();
    if (now_ms / 1000 > (uint64_t)(LLONG_MAX - DVC_LEASE_SECONDS)) {
        dvc_fail(reply, "CLOCK_UNAVAILABLE", "claim",
                 "cannot bound the claim lease against the wall clock",
                 "retry after the local clock is available");
        return;
    }
    long long now = (long long)(now_ms / 1000);
    long long expires_unix = now + DVC_LEASE_SECONDS;
    if (!dvc_check_overlap(facts, lg, norm, now, reply))
        return; /* nothing is written on refusal */
    char ts[40];
    if (!dvc_now_iso(ts, sizeof(ts))) {
        dvc_fail(reply, "CLOCK_UNAVAILABLE", "claim",
                 "cannot format the current UTC timestamp",
                 "retry after the local clock is available");
        return;
    }
    char newline[DVC_LINE_CAP];
    if (!dvc_build_line(ts, expires_unix, story, facts, norm, exclusive_owner, newline,
                        sizeof(newline)) ||
        !dvc_receipt(lg, facts, story, (long long)now_ms, newline, reply)) {
        if (reply->error.code[0]) return;
        dvc_fail(reply, "BAD_INPUT", "escape",
                 "claim text is invalid UTF-8 or exceeds the ledger budget",
                 "use valid UTF-8 within the ledger line budget");
        return;
    }
    size_t kept = 0, replaced = 0, expired = 0;
    if (!dvc_ledger_write(facts->ledger, lg, facts->toplevel, newline, now,
                          &kept, &replaced, &expired, reply))
        return;
    if (exclusive_owner) (void)json_push_kv_str(&reply->data, "exclusive_owner", exclusive_owner);
    (void)json_push_kv_str(&reply->data, "leaf", DVC_LEAF);
    (void)json_push_kv(&reply->data, "claimed", norm);
    (void)json_push_kv_str(&reply->data, "ledger", facts->ledger);
    (void)json_push_kv_int(&reply->data, "live", (long long)kept + 1);
    (void)json_push_kv_int(&reply->data, "expires_unix", expires_unix);
    (void)json_push_kv_int(&reply->data, "expired_reclaimed", (long long)expired);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static bool dvc_lock(const char *ledger, struct platform_private_file *lock,
                      struct zcl_command_reply *reply)
{
    char path[PATH_MAX + 16];
    int n = snprintf(path, sizeof(path), "%s.lock", ledger);
    if (n > 0 && (size_t)n < sizeof(path) &&
        platform_private_file_open_locked_create(path, lock))
        return true;
    dvc_fail(reply, "CLAIM_LOCK_UNAVAILABLE", "ledger",
             "cannot acquire the claim ledger lock", ledger);
    (void)snprintf(reply->error.next_action,
                   sizeof(reply->error.next_action),
                   "Retry the whole claim or release after the current writer "
                   "finishes; if this persists, inspect lock-file access. "
                   "Do not remove a live lock file.");
    return false;
}

static void dvc_run(const char *cwd, const char *story, bool release,
                    const struct json_value *observations,
                    const char *retire, const char *exclusive_owner,
                    const struct json_value *norm,
                    struct zcl_command_reply *reply)
{
    struct dvc_facts facts;
    struct dvc_ledger lg;
    if (!dvc_git_facts(cwd, &facts, reply))
        return;
    facts.observations = release ? NULL : observations;
    struct platform_private_file lock;
    platform_private_file_init(&lock);
    if (dvc_lock(facts.ledger, &lock, reply) &&
        dvc_ledger_load(facts.ledger, &lg, false, reply)) {
        if (!dvc_exclusive_check(&facts, &lg, exclusive_owner, release, retire,
                                 (long long)(clock_now_wall_ms() / 1000), reply)) {
            dvc_ledger_free(&lg);
            platform_private_file_close(&lock);
            return;
        }
        if (retire)
            dvc_retire_orphan(&facts, &lg, retire, reply);
        else if (release)
            dvc_release(&facts, &lg, reply);
        else
            dvc_claim(&facts, &lg, story, norm, exclusive_owner, reply);
        dvc_ledger_free(&lg);
    }
    /* Persistent sidecar: unlinking it would split the lock identity. */
    platform_private_file_close(&lock);
}

/* The registry accepts a string for story. A worker can encode its title
 * and observations together in that string. Ordinary text stays verbatim. */
static const struct json_value *dvc_story_observations(const char **story, struct json_value *doc)
{
    const char *text = *story;
    if (!text || *text != '{' || !json_read(doc, text, strlen(text))) return NULL;
    const struct json_value *life = json_get(doc, "lifecycle");
    const char *title = json_get_str(json_get(doc, "title"));
    if (!life || life->type != JSON_OBJ || !*title) return NULL;
    *story = title;
    return life;
}


/* Acquisition/retirement require story and files. Release may omit them,
 * but supplied fields retain their validation before any ledger write. */
static bool
dvc_validate(const struct json_value *input, bool allow_empty, bool release,
             const char **story, const struct json_value **files,
             struct zcl_command_reply *reply)
{
    const struct json_value *storyv = json_get(input, "story");
    *story = storyv && storyv->type == JSON_STR ? json_get_str(storyv) : NULL;
    if ((!storyv && !release) || (storyv && (!*story || !(*story)[0]))) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "story is required and must be non-empty",
                 "input.story missing or empty");
        return false;
    }
    const struct json_value *filesv = json_get(input, "files");
    if ((!filesv && !release) || (filesv && filesv->type != JSON_ARR)) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "files is required and must be an array",
                 "input.files missing or wrong type");
        return false;
    }
    if (!allow_empty && filesv->num_children == 0) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "files must be non-empty unless release is true",
                 "input.files was empty");
        return false;
    }
    *files = filesv;
    return true;
}

static bool dvc_retire_input(const struct json_value *input, bool release,
                              const char **retire,
                              struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(input, "retire_worktree");
    *retire = value ? json_get_str(value) : NULL;
    if (value && (!*retire || !(*retire)[0] || release)) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "retire_worktree must be a non-empty path and cannot combine with release",
                 "input.retire_worktree");
        return false;
    }
    return true;
}

static bool dvc_input_owner(const struct json_value *input, const char *retire,
                            const char **owner, struct zcl_command_reply *reply)
{
    if (dvc_exclusive_field(input, owner) && !(retire && *owner)) return true;
    dvc_fail(reply, "BAD_INPUT", "validate",
             "exclusive_owner must be 32 lowercase hex characters and cannot retire",
             "input.exclusive_owner");
    return false;
}

static bool dvc_release_requested(const struct json_value *input)
{
    const struct json_value *v = json_get(input, "release");
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

void zcl_native_handle_dev_agent_claim(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    if (!request || !request->input) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "dev.agent.claim requires an input document",
                 "request.input was missing");
        return;
    }
    const bool release = dvc_release_requested(request->input);
    const char *retire = NULL;
    if (!dvc_retire_input(request->input, release, &retire, reply))
        return;
    const char *exclusive_owner = NULL;
    if (!dvc_input_owner(request->input, retire, &exclusive_owner, reply))
        return;
    const char *story = NULL;
    const struct json_value *filesv = NULL;
    if (!dvc_validate(request->input, release || retire || exclusive_owner, release, &story,
                      &filesv, reply))
        return;
    if (retire && filesv->num_children != 0) {
        dvc_fail(reply, "BAD_INPUT", "validate",
                 "retire_worktree cannot combine retirement with a file claim",
                 "input.files must be empty for retirement");
        return;
    }

    /* Normalize before any compare or record; a release ignores files. */
    struct json_value norm;
    json_init(&norm);
    json_set_array(&norm);
    if (release || retire || dvc_normalize_files(filesv, &norm, reply)) {
        struct json_value doc = {0};
        const struct json_value *life = dvc_story_observations(&story, &doc);
        dvc_run(dvc_cwd(request), story, release, life, retire, exclusive_owner, &norm, reply);
        json_free(&doc);
    }
    json_free(&norm);
}

/* Submit checks use the same ledger and sidecar lock as claim acquisition.
 * Git and path capture happen before the lock; the caller keeps the lock
 * through the queue append. */
struct zcl_submit_claim_guard {
    struct json_value lifecycle;
    struct dvc_facts facts;
    struct json_value paths;
    struct platform_private_file lock;
};

#ifdef _WIN32
static bool dvc_submit_observe(const char *const argv[], char *bytes, size_t cap,
                               size_t *length, int *exit_code)
{
    const char *image = getenv("ZCL_DEV_GIT_EXE");
    if (!image || !image[0]) image = "C:/msys64/usr/bin/git.exe";
    const char *args[32];
    size_t i = 0;
    for (; argv[i] && i + 1 < sizeof(args) / sizeof(args[0]); i++) args[i] = argv[i];
    if (argv[i] || !platform_path_is_absolute(image)) return false;
    args[i] = NULL;
    args[0] = image;
    static const char *const env[] = {
        "GIT_CONFIG_NOSYSTEM=1", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=",
        "GIT_TERMINAL_PROMPT=0", "LANG=C", "LC_ALL=C", NULL,
    };
    struct platform_process_options opts = { .image = image, .argv = args, .env = env };
    struct platform_process_capture_result result = {0};
    struct platform_process_evidence evidence = {0};
    bool ok = platform_process_capture_evidence(&opts, bytes, cap, 30000, &result, &evidence) &&
        !result.timed_out && !result.output_truncated && evidence.stdout_complete &&
        evidence.stdout_observed < cap && result.exit_code <= INT_MAX;
    if (ok) { *length = (size_t)evidence.stdout_observed; *exit_code = (int)result.exit_code; }
    return ok;
}
#else
static bool dvc_submit_observe(const char *const argv[], char *bytes, size_t cap,
                               size_t *length, int *exit_code)
{
    struct zcl_spawn_binary_observation o = {0};
    struct zcl_result result = zcl_spawn_capture_binary(argv, bytes, cap, 30000, &o);
    bool ok = result.ok && o.eof && o.exit_observed && !o.overflow && !o.timed_out;
    if (ok) { *length = o.output_len; *exit_code = o.exit_code; }
    return ok;
}
#endif

bool zcl_submit_git_capture(const char *const argv[], char *bytes,
                            size_t cap, size_t *length)
{
    int exit_code = -1;
    return dvc_submit_observe(argv, bytes, cap, length, &exit_code) && exit_code == 0;
}
static bool dvc_submit_facts(const char *cwd, const char *top, const char *common,
                             struct dvc_facts *facts, struct zcl_command_reply *reply)
{
    char resolved_common[PATH_MAX];
#ifdef _WIN32
    bool ok = dvc_windows_git_path(cwd, top, facts->toplevel, sizeof(facts->toplevel)) &&
              dvc_windows_git_path(cwd, common, resolved_common, sizeof(resolved_common));
#else
    int top_size = snprintf(facts->toplevel, sizeof(facts->toplevel), "%s", top);
    int common_size = platform_path_is_absolute(common)
        ? snprintf(resolved_common, sizeof(resolved_common), "%s", common)
        : snprintf(resolved_common, sizeof(resolved_common), "%s/%s", cwd, common);
    bool ok = platform_path_is_absolute(top) && top_size > 0 &&
              (size_t)top_size < sizeof(facts->toplevel) && common_size > 0 &&
              (size_t)common_size < sizeof(resolved_common);
#endif
    int n = ok ? snprintf(facts->ledger, sizeof(facts->ledger), "%s/%s", resolved_common,
                          DVC_LEDGER_NAME) : -1;
    if (n < 0 || (size_t)n >= sizeof(facts->ledger)) {
        dvc_fail(reply, "GIT_FAILED", "submit", "cannot resolve claim ledger identity", "invalid Git directory facts");
        return false;
    }
    return true;
}

static bool dvc_submit_unrelated(const char *const args[])
{
    char out[80];
#ifdef _WIN32
    size_t length = 0;
    int exit_code = -1;
    return dvc_submit_observe(args, out, sizeof(out), &length, &exit_code) &&
           exit_code == 1;
#else
    bool timed_out = false;
    int rc = zcl_spawn_capture_observed(args, out, sizeof(out), 30000, &timed_out);
    return rc == 1 && !timed_out;
#endif
}

static bool dvc_submit_parse_paths(struct json_value *paths, char *bytes, size_t length)
{
    for (size_t pos = 0; pos < length;) {
        char *end = memchr(bytes + pos, 0, length - pos);
        if (!end || end == bytes + pos) return false;
        char normalized[DVC_PATH_CAP];
        if (!zutf8_validate_n(bytes + pos, (size_t)(end - bytes - pos)) ||
            dvc_path_normalize(bytes + pos, normalized, sizeof(normalized))) return false;
        struct json_value item;
        json_init(&item);
        json_set_str(&item, normalized);
        bool ok = item.type == JSON_STR && json_push_back(paths, &item);
        json_free(&item);
        if (!ok) return false;
        pos = (size_t)(end - bytes) + 1;
    }
    return true;
}

struct zcl_submit_claim_guard *zcl_submit_claim_prepare(
    const char *worktree, const char *top, const char *common, const char *tip,
    struct zcl_command_reply *reply)
{
    struct zcl_submit_claim_guard *g = zcl_calloc(1, sizeof(*g), "submit_claim_guard");
    if (!g) {
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "submit", "cannot allocate claim guard", "allocation failed");
        return NULL;
    }
    json_init(&g->paths);
    json_set_array(&g->paths);
    platform_private_file_init(&g->lock);
    if (!dvc_submit_facts(worktree, top, common, &g->facts, reply)) goto fail;
    enum { CAP = 8 * 1024 * 1024 };
    char *bytes = zcl_malloc(CAP, "submit_claim_paths");
    if (!bytes) {
        dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "submit", "cannot allocate changed paths", "allocation failed");
        goto fail;
    }
    char range[96];
    if (snprintf(range, sizeof(range), "origin/main...%s", tip) >= (int)sizeof(range)) {
        free(bytes);
        dvc_fail(reply, "GIT_FAILED", "submit", "candidate range is too long", "invalid tip");
        goto fail;
    }
    const char *argv[] = {"git", "-C", g->facts.toplevel, "diff", "--name-only", "-z",
        "--no-renames", "--no-relative", "--no-ext-diff", "--no-textconv", range, "--", NULL};
    size_t length = 0;
    bool ok = zcl_submit_git_capture(argv, bytes, CAP, &length);
    if (!ok) {
        const char *args[] = { "git", "-C", g->facts.toplevel, "merge-base", "origin/main", tip, NULL };
        bool unrelated = dvc_submit_unrelated(args);
        free(bytes);
        if (unrelated)
            dvc_fail(reply, "TIP_UNRELATED", "submit", "that commit shares no history with origin/main",
                     "git merge-base found no common ancestor");
        else
            dvc_fail(reply, "GIT_FAILED", "submit", "cannot capture complete candidate paths",
                     "git diff failed or exceeded its bound");
        goto fail;
    }
    ok = dvc_submit_parse_paths(&g->paths, bytes, length);
    free(bytes);
    if (!ok) {
        dvc_fail(reply, "GIT_FAILED", "submit", "cannot capture complete candidate paths", "git diff failed or path is invalid");
        goto fail;
    }
    return g;
fail:
    json_free(&g->paths);
    json_free(&g->lifecycle);
    platform_private_file_close(&g->lock);
    free(g);
    return NULL;
}

/* A submit may race another short claim or enqueue transaction. Retry only
 * observed lock contention, with an independent attempt and elapsed bound. */
static bool dvc_submit_lock_wait(const char *path, struct platform_private_file *lock)
{
    enum { DVC_SUBMIT_LOCK_TRIES = 250, DVC_SUBMIT_LOCK_MS = 20 };
    int64_t start = clock_now_monotonic_raw_us();
    bool observed_free = false;
    for (unsigned i = 0; i < DVC_SUBMIT_LOCK_TRIES; i++) {
        if (platform_private_file_open_locked_create(path, lock)) return true;
        struct platform_private_file probe;
        platform_private_file_init(&probe);
        enum platform_observation_result result = platform_private_file_observe(path, &probe);
        platform_private_file_close(&probe);
        if (result == PLATFORM_OBSERVATION_ERROR) return false;
        if (result == PLATFORM_OBSERVATION_OK) {
            if (observed_free) return false;
            observed_free = true;
            continue;
        }
        observed_free = false;
        int64_t now = clock_now_monotonic_raw_us();
        if (now < start || now - start >= 5000000) return false;
        platform_sleep_ms(DVC_SUBMIT_LOCK_MS); /* real-clock: bounded claim lock contention */
    }
    return false;
}

bool zcl_submit_claim_lock(struct zcl_submit_claim_guard *g,
                           struct zcl_command_reply *reply)
{
    char path[PATH_MAX + 16];
    int n = snprintf(path, sizeof(path), "%s.lock", g->facts.ledger);
    if (n > 0 && (size_t)n < sizeof(path) && dvc_submit_lock_wait(path, &g->lock))
        return true;
    dvc_fail(reply, "CLAIM_LOCK_UNAVAILABLE", "submit",
             "cannot acquire the claim ledger lock", g->facts.ledger);
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "Retry submit after the claim writer finishes; inspect access if it persists.");
    return false;
}

static bool dvc_submit_paths_valid(const struct json_value *files)
{
    for (size_t i = 0; i < files->num_children; i++) {
        const struct json_value *item = &files->children[i];
        const char *path = item->type == JSON_STR ? json_get_str(item) : NULL;
        char normalized[DVC_PATH_CAP];
        if (!path || dvc_path_normalize(path, normalized, sizeof(normalized)))
            return false;
    }
    return true;
}

static bool dvc_submit_row_valid(const char *line)
{
    struct json_value row;
    json_init(&row);
    size_t len = strlen(line), count = 0;
    const char *exclusive_owner = NULL;
    char owner[PATH_MAX];
    bool ok = dvc_line_owner(line, owner, sizeof(owner)) &&
        zutf8_validate_n(line, len) && json_read(&row, line, len) && row.type == JSON_OBJ;
    const struct json_value *files = NULL;
    for (size_t i = 0; ok && i < row.num_children; i++) {
        if (strcmp(row.keys[i], "files") == 0) { files = &row.children[i]; count++; }
    }
    ok = ok && dvc_exclusive_field(&row, &exclusive_owner) && count == 1 && files &&
        files->type == JSON_ARR && (files->num_children > 0 || exclusive_owner || dvc_released(line));
    if (ok) ok = dvc_submit_paths_valid(files);
    json_free(&row);
    return ok;
}
bool zcl_submit_claim_check(struct zcl_submit_claim_guard *g,
                            struct zcl_command_reply *reply)
{
    struct dvc_ledger lg;
    if (!dvc_ledger_load(g->facts.ledger, &lg, true, reply)) return false;
    for (size_t i = 0; i < lg.n; i++) {
        if (!dvc_submit_row_valid(lg.lines[i])) {
            dvc_ledger_free(&lg);
            dvc_fail(reply, "CLAIM_LEDGER_UNREADABLE", "submit", "claim ledger row is malformed", g->facts.ledger);
            return false;
        }
    }
    long long now = (long long)(clock_now_wall_ms() / 1000);
    json_free(&g->lifecycle);
    dvc_snapshot(&lg, &g->facts, NULL, 0, &g->lifecycle);
    bool ok = dvc_exclusive_check(&g->facts, &lg, NULL, false, NULL, now, reply) &&
        dvc_check_overlap(&g->facts, &lg, &g->paths, now, reply);
    dvc_ledger_free(&lg);
    if (!ok && strcmp(reply->error.code, "CLAIM_OVERLAP") == 0) {
        (void)snprintf(reply->error.phase, sizeof(reply->error.phase), "%s", "submit");
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
            "Coordinate with the named claim owner, then retry submit after release or lease expiry.");
    }
    return ok;
}

void zcl_submit_claim_free(struct zcl_submit_claim_guard *g)
{
    if (!g) return;
    platform_private_file_close(&g->lock);
    json_free(&g->paths);
    json_free(&g->lifecycle);
    free(g);
}

const struct json_value *dl_claim_snapshot(const struct zcl_submit_claim_guard *guard)
{
    return &guard->lifecycle;
}
