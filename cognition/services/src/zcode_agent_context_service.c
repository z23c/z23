/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Capture immutable code-index context into the existing ZCODE CAS. */

#include "services/zcode_agent_context_service.h"

#include "base/hex.h"
#include "codeindex/codeindex.h"
#include "codeindex/codeindex_merkle.h"
#include "crypto/sha3.h"
#include "platform/positioned_file.h"
#include "util/safe_alloc.h"
#include "vcs/package_manifest.h"
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_agent_context.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZAC_CAPTURE_READ_MAX (4u * 1024u * 1024u)

enum zac_role {
    ZAC_ROLE_DEF = 0,
    ZAC_ROLE_DECL = 1,
    ZAC_ROLE_CALLER = 2,
    ZAC_ROLE_INCLUDE = 3,
};

struct zac_path {
    char path[VCS_ZCODE_AGENT_CONTEXT_PATH_MAX + 1u];
    uint32_t line;
    uint8_t role;
    size_t wanted_bytes;
    size_t alloc_bytes;
    uint64_t byte_offset;
    struct platform_positioned_file_snapshot snapshot;
};

static bool zac_source_root(const char *workspace, uint8_t out[32])
{
    return vcs_tree_capture_path(workspace, out) == VCS_OK;
}

static int zac_path_cmp(const void *a, const void *b)
{
    const struct zac_path *pa = a, *pb = b;
    return strcmp(pa->path, pb->path);
}

static bool zac_add_path(struct zac_path *paths, size_t *count,
                         const char *path, int line, uint8_t role)
{
    if (!path || !path[0] || !vcs_package_path_valid(path) ||
        strlen(path) > VCS_ZCODE_AGENT_CONTEXT_PATH_MAX)
        return true;
    for (size_t i = 0; i < *count; i++) {
        if (strcmp(paths[i].path, path) == 0) {
            if (paths[i].line <= 1 && line > 1) paths[i].line = (uint32_t)line;
            if (role < paths[i].role) paths[i].role = role;
            return true;
        }
    }
    if (*count >= VCS_ZCODE_AGENT_CONTEXT_MAX_FILES) return false;
    (void)snprintf(paths[*count].path, sizeof(paths[*count].path), "%s", path);
    paths[*count].line = line > 0 ? (uint32_t)line : 1u;
    paths[*count].role = role;
    (*count)++;
    return true;
}

static bool zac_select_paths(struct codeindex *ci, const struct ci_symbol *sym,
                             struct zac_path *paths, size_t *count,
                             bool *truncated)
{
    *count = 0; *truncated = false;
    if (!zac_add_path(paths, count, sym->def_path, sym->def_line,
                      ZAC_ROLE_DEF) ||
        !zac_add_path(paths, count, sym->decl_path, sym->decl_line,
                      ZAC_ROLE_DECL))
        *truncated = true;
    struct ci_ref refs[7];
    int n = codeindex_callers_for_symbol(ci, sym, refs, 7);
    if (n < 0) return false;
    for (int i = 0; i < n; i++)
        if (!zac_add_path(paths, count, refs[i].ref_file, refs[i].ref_line,
                          ZAC_ROLE_CALLER))
            *truncated = true;
    char includes[7][256];
    const char *primary = sym->def_path[0] ? sym->def_path : sym->decl_path;
    n = primary[0] ? codeindex_includes_of_file(ci, primary, includes, 7) : 0;
    if (n < 0) return false;
    for (int i = 0; i < n; i++)
        if (!zac_add_path(paths, count, includes[i], 1, ZAC_ROLE_INCLUDE))
            *truncated = true;
    qsort(paths, *count, sizeof(paths[0]), zac_path_cmp);
    return *count > 0;
}

static bool zac_read_all(const struct platform_positioned_file *file,
                         uint8_t *bytes, size_t len, uint64_t offset)
{
    size_t off = 0;
    while (off < len) {
        int64_t got = platform_positioned_file_read(
            file, bytes + off, len - off, offset + off);
        if (got <= 0) return false;
        off += (size_t)got;
    }
    return true;
}

static bool zac_snapshot_equal(
    const struct platform_positioned_file_snapshot *a,
    const struct platform_positioned_file_snapshot *b)
{
    return a->size == b->size &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds &&
           a->volume == b->volume && a->file_low == b->file_low &&
           a->file_high == b->file_high;
}

static size_t zac_line_offset(const uint8_t *bytes, size_t len, uint32_t line)
{
    if (line <= 1) return 0;
    uint32_t at_line = 1;
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] == '\n' && ++at_line == line) return i + 1u;
    }
    return 0;
}

static uint32_t zac_line_at(const uint8_t *bytes, size_t offset)
{
    uint32_t line = 1;
    for (size_t i = 0; i < offset; i++)
        if (bytes[i] == '\n') line++;
    return line;
}

static bool zac_open_nonempty_source(
    struct platform_positioned_file *file, const char *workspace,
    const char *path, struct platform_positioned_file_snapshot *before)
{
    platform_positioned_file_init(file);
    bool ready = platform_positioned_file_open_beneath(file, workspace, path) &&
        platform_positioned_file_snapshot(file, before) && before->size != 0;
    if (!ready)
        platform_positioned_file_close(file);
    return ready;
}

static uint8_t *zac_read_inspect_prefix(
    const struct platform_positioned_file *file, size_t inspect_len)
{
    uint8_t *inspect = zcl_malloc(inspect_len, "zcode.context.inspect");
    if (!inspect || !zac_read_all(file, inspect, inspect_len, 0)) {
        free(inspect);
        return NULL;
    }
    return inspect;
}

enum zac_lex_mode {
    ZAC_LEX_CODE = 0,
    ZAC_LEX_LINE_COMMENT,
    ZAC_LEX_BLOCK_COMMENT,
    ZAC_LEX_STR,
    ZAC_LEX_CHAR,
};

static size_t zac_lex_in_lit(const uint8_t *buf, size_t len, size_t i,
                             enum zac_lex_mode *mode)
{
    uint8_t c = buf[i];
    if (c == '\\' && i + 1u < len) return 2u;
    uint8_t quote = (*mode == ZAC_LEX_STR) ? '"' : '\'';
    if (c == quote) *mode = ZAC_LEX_CODE;
    return 1u;
}

static size_t zac_lex_from_code(uint8_t c, uint8_t next,
                                enum zac_lex_mode *mode)
{
    if (c == '/' && next == '/') { *mode = ZAC_LEX_LINE_COMMENT; return 2u; }
    if (c == '/' && next == '*') { *mode = ZAC_LEX_BLOCK_COMMENT; return 2u; }
    if (c == '"') { *mode = ZAC_LEX_STR; return 1u; }
    if (c == '\'') { *mode = ZAC_LEX_CHAR; return 1u; }
    return 0u;
}

static size_t zac_lex_advance(const uint8_t *buf, size_t len, size_t i,
                              enum zac_lex_mode *mode)
{
    uint8_t c = buf[i];
    uint8_t next = (i + 1u < len) ? buf[i + 1u] : 0;
    if (*mode == ZAC_LEX_LINE_COMMENT) {
        if (c == '\n') *mode = ZAC_LEX_CODE;
        return 1u;
    }
    if (*mode == ZAC_LEX_BLOCK_COMMENT) {
        if (c == '*' && next == '/') { *mode = ZAC_LEX_CODE; return 2u; }
        return 1u;
    }
    if (*mode == ZAC_LEX_STR || *mode == ZAC_LEX_CHAR)
        return zac_lex_in_lit(buf, len, i, mode);
    return zac_lex_from_code(c, next, mode);
}

/* Locate the exclusive byte offset right past the closing line of a C23
 * definition starting at `start` (ignoring braces inside comments/literals).
 * Returns false for declarations/prototypes or unclosed definitions. */
static bool zac_find_def_end(const uint8_t *buf, size_t len, size_t start,
                             size_t *end_out)
{
    *end_out = start;
    enum zac_lex_mode mode = ZAC_LEX_CODE;
    uint32_t depth = 0;
    bool saw_brace = false;
    for (size_t i = start; i < len;) {
        size_t skip = zac_lex_advance(buf, len, i, &mode);
        if (skip > 0u) { i += skip; continue; }
        uint8_t c = buf[i++];
        if (c == ';' && !saw_brace) return false;
        if (c == '{') { depth++; saw_brace = true; continue; }
        if (c == '}') {
            if (depth == 0u) return false;
            if (--depth == 0u && saw_brace) {
                while (i < len && buf[i] != '\n') i++;
                if (i < len && buf[i] == '\n') i++;
                *end_out = i;
                return true;
            }
        }
    }
    return false;
}

static size_t zac_snap_line_start(const uint8_t *inspect, size_t inspect_len,
                                  size_t start)
{
    if (start == 0u) return 0u;
    while (start < inspect_len && inspect[start - 1u] != '\n') start++;
    return start < inspect_len ? start : 0u;
}

static size_t zac_excerpt_start(const uint8_t *inspect, size_t inspect_len,
                                uint32_t line, uint8_t role,
                                uint64_t file_size, size_t take)
{
    size_t target = zac_line_offset(inspect, inspect_len, line);
    size_t start = 0;
    size_t def_end = 0;
    if (role == ZAC_ROLE_DEF &&
        zac_find_def_end(inspect, inspect_len, target, &def_end) &&
        def_end > target) {
        size_t def_len = def_end - target;
        if (def_len <= take) {
            size_t lead = (take - def_len) / 2u;
            if (lead > take / 4u) lead = take / 4u;
            start = target > lead ? target - lead : 0u;
            start = zac_snap_line_start(inspect, inspect_len, start);
            if (start > target) start = target;
        } else {
            start = target;
        }
    } else {
        start = target > take / 4u ? target - take / 4u : 0u;
        start = zac_snap_line_start(inspect, inspect_len, start);
    }
    if ((uint64_t)start + take > file_size)
        start = (size_t)file_size - take;
    return start;
}

static bool zac_read_stable_excerpt(
    struct platform_positioned_file *file,
    const struct platform_positioned_file_snapshot *before,
    struct vcs_zcode_agent_context_entry_v1 *entry, size_t take, size_t start)
{
    struct platform_positioned_file_snapshot after;
    entry->content = zcl_malloc(take, "zcode.context.excerpt");
    bool stable = entry->content &&
        zac_read_all(file, entry->content, take, start) &&
        platform_positioned_file_snapshot(file, &after) &&
        zac_snapshot_equal(before, &after);
    platform_positioned_file_close(file);
    return stable;
}

static bool zac_capture_file(
    const char *workspace, struct zac_path *selected,
    struct vcs_zcode_agent_context_entry_v1 *entry, size_t byte_budget,
    bool *truncated)
{
    size_t selected_path_len = strlen(selected->path);
    if (selected_path_len >= sizeof(entry->path))
        return false;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    bool opened = zac_open_nonempty_source(
        &file, workspace, selected->path, &before);
    if (!opened)
        return false;
    size_t cap = byte_budget < VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX
        ? byte_budget : VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX;
    if (cap == 0) { platform_positioned_file_close(&file); return false; }
    size_t inspect_len = before.size < ZAC_CAPTURE_READ_MAX
        ? (size_t)before.size : ZAC_CAPTURE_READ_MAX;
    uint8_t *inspect = zac_read_inspect_prefix(&file, inspect_len);
    if (!inspect) { platform_positioned_file_close(&file); return false; }
    size_t take = before.size < cap ? (size_t)before.size : cap;
    size_t start = zac_excerpt_start(inspect, inspect_len, selected->line,
                                     selected->role, before.size, take);
    bool excerpt_stable = zac_read_stable_excerpt(
        &file, &before, entry, take, start);
    if (!excerpt_stable) {
        free(inspect); free(entry->content); return false;
    }
    memcpy(entry->path, selected->path, selected_path_len + 1);
    entry->start_line = zac_line_at(inspect, start);
    entry->full_file_bytes = before.size;
    entry->content_len = take;
    sha3_256(entry->content, take, entry->content_root);
    selected->byte_offset = start;
    selected->snapshot = before;
    if (take != before.size) *truncated = true;
    free(inspect);
    return true;
}

static bool zac_reread_matches(
    const char *workspace, const struct zac_path *selected,
    const struct vcs_zcode_agent_context_entry_v1 *entry)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snapshot;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open_beneath(
            &file, workspace, selected->path) ||
        !platform_positioned_file_snapshot(&file, &snapshot) ||
        !zac_snapshot_equal(&snapshot, &selected->snapshot)) {
        platform_positioned_file_close(&file);
        return false;
    }
    uint8_t *check = zcl_malloc(entry->content_len, "zcode.context.reread");
    if (!check) { platform_positioned_file_close(&file); return false; }
    bool matches = zac_read_all(&file, check, entry->content_len,
                                selected->byte_offset) &&
                   platform_positioned_file_snapshot(&file, &snapshot) &&
                   zac_snapshot_equal(&snapshot, &selected->snapshot) &&
                   memcmp(check, entry->content, entry->content_len) == 0;
    platform_positioned_file_close(&file);
    free(check);
    return matches;
}

static struct zcl_result zac_capture_inputs(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const uint8_t task_root[32], const char *query,
    struct zcode_agent_context_status *out, uint8_t source_root_before[32])
{
    if (!workspace || !task || !task_root || !query || !query[0] || !out ||
        strlen(query) > VCS_ZCODE_AGENT_CONTEXT_QUERY_MAX)
        return ZCL_ERR(-1, "agent context requires workspace, task, and bounded symbol");
    memset(out, 0, sizeof(*out));
    if (!zac_source_root(workspace, source_root_before))
        return ZCL_ERR(-1, "Could not read the current source snapshot; check that the workspace is readable and try again.");
    if (memcmp(source_root_before, task->source_root, 32) != 0)
        return ZCL_ERR(-1, "The source has changed since this task was planned; replan the task using the current source and try again.");
    return ZCL_OK;
}

static bool zac_stat_wanted(const char *workspace, struct zac_path *paths,
                            size_t path_count)
{
    for (size_t i = 0; i < path_count; i++) {
        struct platform_positioned_file file;
        struct platform_positioned_file_snapshot before;
        if (!zac_open_nonempty_source(&file, workspace, paths[i].path, &before))
            return false; // raw-return-ok:caller-returns-zcl-err
        platform_positioned_file_close(&file);
        paths[i].wanted_bytes = before.size < VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX
            ? (size_t)before.size : VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX;
        paths[i].alloc_bytes = 0;
    }
    return true;
}

static size_t zac_tier_cap(const struct zac_path *p, size_t cap_each)
{
    return p->wanted_bytes < cap_each ? p->wanted_bytes : cap_each;
}

static bool zac_in_tier(const struct zac_path *p, uint8_t role_min,
                        uint8_t role_max)
{
    return p->role >= role_min && p->role <= role_max;
}

static size_t zac_count_needing(const struct zac_path *paths, size_t path_count,
                                uint8_t role_min, uint8_t role_max,
                                size_t cap_each)
{
    size_t need = 0;
    for (size_t i = 0; i < path_count; i++) {
        if (zac_in_tier(&paths[i], role_min, role_max) &&
            paths[i].alloc_bytes < zac_tier_cap(&paths[i], cap_each))
            need++;
    }
    return need;
}

static size_t zac_waterfill_pass(struct zac_path *paths, size_t path_count,
                                 uint8_t role_min, uint8_t role_max,
                                 size_t cap_each, size_t rem, size_t need)
{
    size_t share = rem / need;
    size_t extra = rem % need;
    size_t spent = 0;
    for (size_t i = 0; i < path_count; i++) {
        if (!zac_in_tier(&paths[i], role_min, role_max))
            continue;
        size_t cap = zac_tier_cap(&paths[i], cap_each);
        if (paths[i].alloc_bytes >= cap)
            continue;
        size_t give = share;
        if (extra > 0) {
            give++;
            extra--;
        }
        size_t room = cap - paths[i].alloc_bytes;
        if (give > room) give = room;
        paths[i].alloc_bytes += give;
        spent += give;
    }
    return spent;
}

static void zac_waterfill_tier(struct zac_path *paths, size_t path_count,
                               uint8_t role_min, uint8_t role_max,
                               size_t cap_each, size_t *rem)
{
    while (*rem > 0) {
        size_t need = zac_count_needing(paths, path_count, role_min, role_max,
                                        cap_each);
        if (need == 0)
            return;
        size_t spent = zac_waterfill_pass(paths, path_count, role_min, role_max,
                                          cap_each, *rem, need);
        if (spent == 0)
            return;
        *rem -= spent;
    }
}

static void zac_allocate_budgets(struct zac_path *paths, size_t path_count,
                                 size_t budget)
{
    size_t rem = budget;
    size_t floor = (budget / 4u) / path_count;
    if (floor == 0)
        floor = 1u;
    for (size_t i = 0; i < path_count; i++) {
        size_t base = paths[i].wanted_bytes < floor ? paths[i].wanted_bytes : floor;
        paths[i].alloc_bytes = base;
        rem -= base;
    }
    size_t def_cap = (budget / 100u) * 60u + ((budget % 100u) * 60u) / 100u;
    if (def_cap < floor)
        def_cap = floor;
    zac_waterfill_tier(paths, path_count, ZAC_ROLE_DEF, ZAC_ROLE_DEF, def_cap, &rem);
    zac_waterfill_tier(paths, path_count, ZAC_ROLE_DECL, ZAC_ROLE_DECL,
                       VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX, &rem);
    zac_waterfill_tier(paths, path_count, ZAC_ROLE_CALLER, ZAC_ROLE_CALLER,
                       VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX, &rem);
    zac_waterfill_tier(paths, path_count, ZAC_ROLE_INCLUDE, ZAC_ROLE_INCLUDE,
                       VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX, &rem);
    /* Reclaim any unused surplus across all roles so no budget is stranded. */
    zac_waterfill_tier(paths, path_count, ZAC_ROLE_DEF, ZAC_ROLE_INCLUDE,
                       VCS_ZCODE_AGENT_CONTEXT_EXCERPT_MAX, &rem);
}

static struct zcl_result zac_capture_files(const char *workspace,
    const struct vcs_zcode_task_v1 *task, const char *query,
    struct zac_path *paths, size_t path_count,
    struct vcs_zcode_agent_context_v1 *context, bool *truncated)
{
    size_t overhead = VCS_ZCODE_AGENT_CONTEXT_FIXED_BYTES + strlen(query) +
        path_count * (VCS_ZCODE_AGENT_CONTEXT_ENTRY_FIXED_BYTES +
                      VCS_ZCODE_AGENT_CONTEXT_PATH_MAX);
    size_t budget = task->max_context_bytes > overhead
        ? (size_t)task->max_context_bytes - overhead : 0;
    if (budget < path_count)
        return ZCL_ERR(-1,
            "max_context_bytes=%llu leaves no source excerpt after overhead=%zu; "
            "replan with a larger context budget; no context stored",
            (unsigned long long)task->max_context_bytes, overhead);
    if (!zac_stat_wanted(workspace, paths, path_count))
        return ZCL_ERR(-1, "selected source file changed or could not be read");
    zac_allocate_budgets(paths, path_count, budget);
    for (size_t i = 0; i < path_count; i++) {
        if (!zac_capture_file(workspace, &paths[i], &context->files[i],
                              paths[i].alloc_bytes, truncated))
            return ZCL_ERR(-1, "selected source file changed or could not be read");
        context->file_count++;
    }
    return ZCL_OK;
}

static bool zac_capture_stable(const char *workspace,
    const struct ci_merkle_node *before_root, const struct zac_path *paths,
    const struct vcs_zcode_agent_context_v1 *context)
{
    struct ci_merkle *after = ci_merkle_build_cold(workspace, NULL);
    struct ci_merkle_node after_root;
    bool stable = after && ci_merkle_root(after, &after_root) &&
        memcmp(before_root->digest.bytes, after_root.digest.bytes, 32) == 0;
    for (size_t i = 0; stable && i < context->file_count; i++)
        stable = zac_reread_matches(workspace, &paths[i], &context->files[i]);
    ci_merkle_free(after);
    return stable;
}

static struct zcl_result zac_capture_store(const char *workspace,
    const struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_agent_context_v1 *context,
    bool require_complete, bool truncated,
    struct zcode_agent_context_status *out)
{
    if (require_complete && truncated)
        return ZCL_ERR(-1, "complete context exceeds task budget; no context stored");
    if (truncated) context->flags |= VCS_ZCODE_AGENT_CONTEXT_TRUNCATED;
    uint8_t *wire = NULL; size_t wire_len = 0; uint8_t root[32];
    enum vcs_zcode_agent_context_result encoded =
        vcs_zcode_agent_context_serialize(
            context, (size_t)task->max_context_bytes, &wire, &wire_len);
    if (encoded == VCS_ZCODE_AGENT_CONTEXT_OK)
        encoded = vcs_zcode_agent_context_root(
            context, (size_t)task->max_context_bytes, root);
    if (encoded != VCS_ZCODE_AGENT_CONTEXT_OK ||
        !vcs_object_store_init(workspace) ||
        !vcs_object_put_addressed(workspace, root, wire, wire_len)) {
        free(wire);
        return ZCL_ERR(-1, "canonical agent context could not enter CAS");
    }
    uint8_t *checked_wire = NULL; size_t checked_len = 0;
    struct vcs_zcode_agent_context_v1 checked;
    bool verified = vcs_object_load_raw(
            workspace, root, &checked_wire, &checked_len) == 0 &&
        checked_len == wire_len && memcmp(checked_wire, wire, wire_len) == 0 &&
        vcs_zcode_agent_context_parse(
            checked_wire, checked_len, (size_t)task->max_context_bytes,
            &checked) == VCS_ZCODE_AGENT_CONTEXT_OK;
    if (verified) vcs_zcode_agent_context_free(&checked);
    free(checked_wire); free(wire);
    if (!verified)
        return ZCL_ERR(-1, "agent context CAS readback verification failed");
    zcl_hex_encode(root, 32, out->context_root_sha3);
    zcl_hex_encode(context->source_tree_root, 32, out->source_tree_root_sha3);
    out->file_count = context->file_count;
    out->wire_bytes = wire_len;
    for (size_t i = 0; i < context->file_count; i++)
        out->excerpt_bytes += context->files[i].content_len;
    return ZCL_OK;
}

static struct zcl_result zac_capture(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const uint8_t task_root[32], const char *query,
    bool require_complete, struct zcode_agent_context_status *out)
{
    uint8_t source_root_before[32];
    struct zcl_result result = zac_capture_inputs(workspace, task, task_root,
        query, out, source_root_before);
    if (!result.ok) return result;
    struct codeindex *ci = codeindex_open(workspace);
    if (!ci) return ZCL_ERR(-1, "code index could not open for agent context");
    struct ci_symbol sym = {0}; bool found = false;
    if (strchr(query, ':'))
        (void)codeindex_symbol_by_id(ci, query, &sym, &found);
    else
        (void)codeindex_symbol(ci, query, &sym, &found);
    if (!found) {
        codeindex_close(ci);
        return ZCL_ERR(-1, "context symbol is not an exact indexed symbol");
    }
    struct ci_merkle_cost cost = {0};
    struct ci_merkle *before = ci_merkle_build_cold(workspace, &cost);
    struct ci_merkle_node before_root;
    if (!before || !ci_merkle_root(before, &before_root)) {
        ci_merkle_free(before); codeindex_close(ci);
        return ZCL_ERR(-1, "source tree identity could not be captured");
    }
    struct zac_path paths[VCS_ZCODE_AGENT_CONTEXT_MAX_FILES] = {0};
    size_t path_count = 0; bool truncated = false;
    if (!zac_select_paths(ci, &sym, paths, &path_count, &truncated)) {
        ci_merkle_free(before); codeindex_close(ci);
        return ZCL_ERR(-1, "code index could not select a source context");
    }
    struct vcs_zcode_agent_context_v1 context;
    vcs_zcode_agent_context_init(&context);
    memcpy(context.task_root, task_root, 32);
    memcpy(context.source_root, task->source_root, 32);
    memcpy(context.goal_root, task->goal_root, 32);
    memcpy(context.source_tree_root, before_root.digest.bytes, 32);
    (void)snprintf(context.query, sizeof(context.query), "%s", query);
    result = zac_capture_files(workspace, task, query, paths, path_count,
        &context, &truncated);
    if (!result.ok) {
        vcs_zcode_agent_context_free(&context);
        ci_merkle_free(before); codeindex_close(ci);
        return result;
    }
    bool stable = zac_capture_stable(workspace, &before_root, paths, &context);
    ci_merkle_free(before);
    codeindex_close(ci);
    uint8_t source_root_after[32];
    stable = stable && zac_source_root(workspace, source_root_after) &&
        memcmp(source_root_before, source_root_after, 32) == 0;
    if (!stable) {
        vcs_zcode_agent_context_free(&context);
        return ZCL_ERR(-1, "source changed during agent context capture");
    }
    result = zac_capture_store(workspace, task, &context,
        require_complete, truncated, out);
    if (result.ok) {
        (void)snprintf(out->resolved_symbol, sizeof(out->resolved_symbol), "%s",
                       sym.name);
        out->truncated = truncated;
    }
    vcs_zcode_agent_context_free(&context);
    return result;
}

struct zcl_result zcode_agent_context_capture(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const uint8_t task_root[32], const char *query,
    struct zcode_agent_context_status *out)
{
    return zac_capture(workspace, task, task_root, query, false, out);
}

struct zcl_result zcode_agent_context_capture_complete(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const uint8_t task_root[32], const char *query,
    struct zcode_agent_context_status *out)
{
    return zac_capture(workspace, task, task_root, query, true, out);
}
