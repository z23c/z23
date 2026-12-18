/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The code.group, code.file, code.sym, code.refs, code.find, code.impact,
 * code.merkle, code.territory and code.kpi handlers: the `code` command
 * family's structural and scorecard leaves. Split out of
 * native_code_command.c (the family's shared helpers, routing link, and
 * dispatch join) so each sibling file stays under the single-family line
 * ceiling; see native_code_priv.h for the interface this file shares with
 * its siblings.
 */

#include "command/native_command.h"
#include "command/native_code_priv.h"

#include "codeindex/codeindex.h"
#include "codeindex/codeindex_build.h"
#include "codeindex/codeindex_docs.h"
#include "codeindex/codeindex_merkle.h"
#include "config/command_catalog.h"
#include "config/command_handler_index.h"
#include "controllers/agent_impact_rules.h"
#include "base/hex.h"
#include "json/json.h"
#include "kpi/kpi.h"
#include "territory/territory.h"
#include "test_group_catalog.h"
#include "util/safe_alloc.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* code.group with no arg: the top buckets (direct children of "root", plus
 * root). */
static void code_group_render_top(struct codeindex *ci,
                                  const struct ci_group *groups, int ng,
                                  struct zcl_command_reply *reply)
{
    struct json_value list, lines;
    json_init(&list);  json_set_array(&list);
    json_init(&lines); json_set_array(&lines);
    int shown = 0;
    for (int i = 0; i < ng; i++) {
        const char *p = groups[i].parent;
        bool top = (p[0] == '\0') || strcmp(p, "root") == 0;
        if (!top) continue;
        if (shown >= CODE_SUBGROUP_CAP) break;
        char purpose[80];
        code_trunc(purpose, sizeof(purpose), groups[i].purpose, 64);
        int fc = codeindex_count_files_in_group(ci, groups[i].path, true);
        if (fc < 0) fc = 0;
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "path", groups[i].path);
        (void)json_push_kv_str(&o, "kind", groups[i].kind);
        (void)json_push_kv_int(&o, "file_count", fc);
        (void)json_push_kv_str(&o, "purpose", purpose);
        code_push_obj(&list, &o);
        char line[176];
        (void)snprintf(line, sizeof(line), "%s (%d files)%s%s", groups[i].path,
                       fc, purpose[0] ? " — " : "", purpose);
        code_push_line(&lines, line);
        shown++;
    }
    (void)json_push_kv_str(&reply->data, "scope", "top");
    (void)json_push_kv(&reply->data, "groups", &list);
    (void)json_push_kv(&reply->data, "lines", &lines);
    (void)json_push_kv_int(&reply->data, "count", shown);
    char summary[128];
    (void)snprintf(summary, sizeof(summary),
                   "%d top source groups; run `code group <path>` to descend",
                   shown);
    (void)json_push_kv_str(&reply->data, "summary", summary);
    json_free(&list); json_free(&lines);
}

/* code.group with an arg, one assembly pass: `arg`'s immediate subgroups
 * (purposes included only when `with_purpose`), then its files. Shared by
 * the full and the purpose-shrunk retry in code_group_render_arg below. */
static int code_group_fill_one_pass(struct codeindex *ci,
                                    const struct ci_group *groups, int ng,
                                    const char *arg, bool with_purpose,
                                    struct ci_file *files, int nf,
                                    struct json_value *list,
                                    struct json_value *farr,
                                    struct json_value *lines)
{
    int nsub = 0;
    for (int i = 0; i < ng && nsub < CODE_SUBGROUP_CAP; i++) {
        if (strcmp(groups[i].parent, arg) != 0) continue;
        int fc = codeindex_count_files_in_group(ci, groups[i].path, true);
        if (fc < 0) fc = 0;
        char purpose[80];
        purpose[0] = '\0';
        if (with_purpose)
            code_trunc(purpose, sizeof(purpose), groups[i].purpose, 64);
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "path", groups[i].path);
        (void)json_push_kv_str(&o, "kind", groups[i].kind);
        (void)json_push_kv_int(&o, "file_count", fc);
        if (with_purpose)
            (void)json_push_kv_str(&o, "purpose", purpose);
        code_push_obj(list, &o);
        char sline[176];
        (void)snprintf(sline, sizeof(sline), "%s (%d files)%s%s",
                       groups[i].path, fc, purpose[0] ? " — " : "",
                       purpose);
        code_push_line(lines, sline);
        nsub++;
    }
    for (int i = 0; i < nf; i++) {
        char purpose[72];
        code_trunc(purpose, sizeof(purpose), files[i].purpose, 55);
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "path", files[i].path);
        (void)json_push_kv_str(&o, "purpose", purpose);
        code_push_obj(farr, &o);
        char line[200];
        (void)snprintf(line, sizeof(line), "%s%s%s", files[i].path,
                       purpose[0] ? " — " : "", purpose);
        code_push_line(lines, line);
    }
    return nsub;
}

/* Whether the three assembled JSON parts for code.group's arg branch fit
 * inside the reply envelope, with ~900 bytes reserved for the scalar fields
 * pushed after them; json_write overflow counts as the full scratch. */
static bool code_group_arg_fits_budget(const struct json_value *list,
                                       const struct json_value *farr,
                                       const struct json_value *lines)
{
    char scratch[ZCL_COMMAND_RESULT_BUDGET + 1];
    size_t used = 0;
    const struct json_value *parts[] = { list, farr, lines };
    for (size_t p = 0; p < sizeof(parts) / sizeof(parts[0]); p++) {
        size_t n = json_write(parts[p], scratch, sizeof(scratch));
        used += (n == 0 || n >= sizeof(scratch)) ? sizeof(scratch) : n;
    }
    return used <= ZCL_COMMAND_RESULT_BUDGET - 900;
}

/* code.group with an arg: that group's immediate subgroups, then its files.
 * Subgroup purposes mirror the top-bucket branch above, but a LARGE group
 * (lib: 34 modules x ~64-char purposes, emitted twice — JSON field + text
 * line) cannot fit the kernel's 4096-byte ZCL_COMMAND_RESULT_BUDGET.
 * Assemble WITH purposes first, measure, and rebuild without them when the
 * reply would overflow: a purpose-less listing (the pre-purpose output)
 * beats a RESPONSE_BUDGET_EXCEEDED error. */
/* Assemble code.group's arg-branch subgroups/files/lines, retrying without
 * purposes if the with-purpose pass would overflow the reply budget (see
 * code_group_render_arg's header comment). Returns the subgroup count. */
static int code_group_assemble_with_retry(
    struct codeindex *ci, const struct ci_group *groups, int ng,
    const char *arg, struct ci_file *files, int nf, struct json_value *list,
    struct json_value *farr, struct json_value *lines)
{
    int nsub = 0;
    for (bool with_purpose = true;; with_purpose = false) {
        json_free(list);  json_init(list);  json_set_array(list);
        json_free(lines); json_init(lines); json_set_array(lines);
        json_free(farr);  json_init(farr);  json_set_array(farr);
        nsub = code_group_fill_one_pass(ci, groups, ng, arg, with_purpose,
                                        files, nf, list, farr, lines);
        if (!with_purpose) break;
        if (code_group_arg_fits_budget(list, farr, lines))
            break;
    }
    return nsub;
}

static void code_group_render_arg(struct codeindex *ci,
                                  const struct ci_group *groups, int ng,
                                  const char *arg,
                                  struct zcl_command_reply *reply)
{
    static struct ci_file files[CODE_FILE_CAP + 1];
    int nf = codeindex_files_in_group(ci, arg, files, CODE_FILE_CAP + 1);
    if (nf < 0) nf = 0;
    bool files_trunc = nf > CODE_FILE_CAP;
    if (files_trunc) nf = CODE_FILE_CAP;

    struct json_value list, farr, lines;
    json_init(&list);  json_set_array(&list);
    json_init(&farr);  json_set_array(&farr);
    json_init(&lines); json_set_array(&lines);

    int nsub = code_group_assemble_with_retry(ci, groups, ng, arg, files, nf,
                                              &list, &farr, &lines);

    (void)json_push_kv_str(&reply->data, "scope", "group");
    (void)json_push_kv_str(&reply->data, "group", arg);
    (void)json_push_kv(&reply->data, "subgroups", &list);
    (void)json_push_kv(&reply->data, "files", &farr);
    (void)json_push_kv(&reply->data, "lines", &lines);
    (void)json_push_kv_int(&reply->data, "subgroup_count", nsub);
    (void)json_push_kv_int(&reply->data, "file_count", nf);
    (void)json_push_kv_bool(&reply->data, "files_truncated", files_trunc);
    if (nsub == 0 && nf == 0)
        (void)json_push_kv_bool(&reply->data, "found", false);
    char summary[160];
    (void)snprintf(summary, sizeof(summary),
                   "group %s: %d subgroup(s), %d file(s)%s", arg, nsub, nf,
                   files_trunc ? " (more not shown)" : "");
    (void)json_push_kv_str(&reply->data, "summary", summary);

    json_free(&list); json_free(&farr); json_free(&lines);
}

/* ── code.group ─────────────────────────────────────────────────────────── */
void zcl_native_handle_code_group(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    struct codeindex *ci = code_open_source_view(request, reply);
    if (!ci) return;

    const char *arg = code_str(request, "group");

    static struct ci_group groups[512];
    int ng = codeindex_groups(ci, groups, (int)(sizeof(groups) / sizeof(groups[0])));
    if (ng < 0) ng = 0;

    if (!arg)
        code_group_render_top(ci, groups, ng, reply);
    else
        code_group_render_arg(ci, groups, ng, arg, reply);

    codeindex_close(ci);
}

/* ── code.file ──────────────────────────────────────────────────────────── */
/* D4: `"includes":[]` had exactly one meaning here — "this file includes
 * nothing" — and it was WRONG for every header in the tree. The edges come
 * from compiler depfiles keyed on the translation unit, so a header (or a
 * .def registry) can never appear on the left of one; a file whose entire
 * body is `#include "base/safe_alloc.h"` rendered include_count 0 with
 * includes_truncated false, and any proof graph built on that inherited the
 * lie. There was an honest flag for "the cap fired" and none for "the graph
 * cannot answer" — so add one, and use the SAME word the impact closure and
 * the result cache use for an absent graph. */
static const char *code_file_includes_status(struct codeindex *ci,
                                             const char *path, bool inc_trunc)
{
    if (inc_trunc) return "closure-truncated";
    if (!codeindex_path_is_translation_unit(path))
        return "not-a-translation-unit";
    int64_t edges = codeindex_include_edge_count(ci);
    return edges == 0 ? "no-include-graph" : "complete";
}

/* code.file's `symbols` array: the structured (machine-readable) form. The
 * redundant per-symbol human `lines` string is dropped so a large file's
 * reply fits the 4096-byte result budget; `signature` carries the
 * human-readable content. */
static void code_file_render_symbols(const struct ci_symbol *syms, int ns,
                                     const char *path,
                                     struct json_value *sarr)
{
    for (int i = 0; i < ns; i++) {
        char sig[72];
        code_trunc(sig, sizeof(sig), syms[i].signature, 60);
        int line = syms[i].def_path[0] && strcmp(syms[i].def_path, path) == 0
                       ? syms[i].def_line : syms[i].decl_line;
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "name", syms[i].name);
        char kind[2] = { syms[i].kind, '\0' };
        (void)json_push_kv_str(&o, "kind", kind);
        (void)json_push_kv_int(&o, "line", line);
        (void)json_push_kv_str(&o, "signature", sig);
        if (syms[i].partial)
            (void)json_push_kv_bool(&o, "partial", true);
        code_push_obj(sarr, &o);
    }
}

/* code.file's data collection: the file row (may be not-found), its symbols
 * (capped/truncation-flagged), and its includes (capped/truncation-flagged).
 * `syms` and `incs` must each hold at least CODE_SYM_CAP+1 / CODE_INC_CAP+1
 * entries. */
static void code_file_collect(struct codeindex *ci, const char *path,
                              struct ci_file *finfo, bool *ffound,
                              struct ci_symbol *syms, int *ns,
                              bool *syms_trunc, char incs[][256], int *ni,
                              bool *inc_trunc)
{
    *ffound = false;
    (void)codeindex_file(ci, path, finfo, ffound);

    *ns = codeindex_symbols_in_file(ci, path, syms, CODE_SYM_CAP + 1);
    if (*ns < 0) *ns = 0;
    *syms_trunc = *ns > CODE_SYM_CAP;
    if (*syms_trunc) *ns = CODE_SYM_CAP;

    *ni = codeindex_includes_of_file(ci, path, incs, CODE_INC_CAP + 1);
    if (*ni < 0) *ni = 0;
    *inc_trunc = *ni > CODE_INC_CAP;
    if (*inc_trunc) *ni = CODE_INC_CAP;
}

/* Unlike the legacy purpose (which also infers prose), the DAG card only
 * reports an explicit marker in the leading comments. */
static bool code_dag_marker(char *line, char *end, char out[CI_FILE_PURPOSE_MAX])
{
    line += strspn(line, " *\t");
    if (end - line < 8 || (strncmp(line, "Purpose:", 8) && strncmp(line, "purpose:", 8)))
        return false;
    line += 8;
    line += strspn(line, " \t");
    while (end > line && isspace((unsigned char)end[-1])) end--;
    *end = '\0';
    code_trunc(out, CI_FILE_PURPOSE_MAX, line, CI_FILE_PURPOSE_MAX - 4);
    return true;
}

static void code_dag_purpose(char *src, char out[CI_FILE_PURPOSE_MAX])
{
    bool block = false;
    while (src && *src) {
        src += strspn(src, " \t\r\n");
        if (!block) {
            block = strncmp(src, "/*", 2) == 0;
            if (!block && strncmp(src, "//", 2) != 0) return;
            src += 2;
        }
        char *end = src + strcspn(src, "\n");
        char *close = block ? strstr(src, "*/") : NULL;
        if (close && close <= end) {
            block = false;
            end = close;
        }
        if (code_dag_marker(src, end, out)) return;
        src = end + (end == close ? 2 : 0);
    }
}

static bool code_dag_identity(struct zcl_command_reply *reply, const char *root,
                              const char *path, struct json_value *card)
{
    char hex[65] = "", purpose[CI_FILE_PURPOSE_MAX] = "";
    struct ci_merkle_leaf leaf;
    bool found = false;
    if (path && ci_merkle_hash_changed_leaf(root, path, &leaf, &found) && found) {
        ci_merkle_hex(&leaf.digest, hex);
        char full[4096];
        int n = snprintf(full, sizeof(full), "%s/%s", root, path);
        if (n > 0 && (size_t)n < sizeof(full)) {
            size_t len;
            char *src = code_read_source_file(&reply->scratch, full, 8u * 1024u * 1024u, &len);
            if (src && len > 8192) src[8192] = '\0';
            code_dag_purpose(src, purpose);
        }
    }
    return json_push_kv_str(card, "purpose", purpose) &&
           json_push_kv_str(card, "sha3_leaf", hex);
}

static int code_dag_fan_out(struct codeindex *ci, const char *path, int shown)
{
    char page[CODE_INC_CAP][256];
    int n = shown;
    while (n == CODE_INC_CAP) {
        n = codeindex_includes_of_file_page(ci, path, shown, page, CODE_INC_CAP);
        if (n < 0) return -1;
        shown += n;
    }
    return shown;
}

static bool code_dag_render_impact(struct json_value *card, const char *path,
                                   const char files[][256], int count,
                                   bool truncated, int64_t groups)
{
    struct json_value list, blast;
    json_init(&list); json_set_array(&list);
    json_init(&blast); json_set_object(&blast);
    int fan = 0;
    for (int i = 0; i < count; i++) {
        if (strcmp(files[i], path) == 0) continue;
        if (++fan <= CODE_FILE_CAP) code_push_line(&list, files[i]);
    }
    const char *tier = fan == 0 ? "leaf" : fan < 10 ? "module" : "hub";
    bool ok = json_push_kv_int(card, "fan_in", fan) &&
              json_push_kv_bool(card, "fan_in_complete", !truncated) &&
              json_push_kv(card, "downstream_files", &list) &&
              json_push_kv_bool(card, "downstream_truncated", truncated || fan > CODE_FILE_CAP) &&
              json_push_kv_str(card, "dag_tier", tier) &&
              json_push_kv_int(&blast, "downstream_files", fan) &&
              json_push_kv_int(&blast, "test_groups", groups) &&
              json_push_kv(card, "blast_radius", &blast);
    json_free(&blast);
    json_free(&list);
    return ok;
}

static bool code_dag_impact(struct codeindex *ci, const char *path,
                            struct zcl_command_reply *reply, struct json_value *card)
{
    char changed[1][256];
    int cap = codeindex_file_count(ci);
    if (cap < 0 || strlen(path) >= sizeof(changed[0])) return false;
    if (cap < CI_IMPACT_CLOSURE_MAX_FILES) cap++;
    else cap = CI_IMPACT_CLOSURE_MAX_FILES;
    char (*files)[256] = zcl_reply_alloc(reply, (size_t)cap * sizeof(*files), "code.file.dag");
    if (!files) return false;
    (void)snprintf(changed[0], sizeof(changed[0]), "%s", path);
    bool truncated = false;
    /* Exhaust the deduplicated frontier under the engine's file/symbol caps.
     * The default depth stops at eight levels without flagging truncation. */
    int count = codeindex_impact_closure(ci, changed, 1, INT_MAX, files, cap, &truncated);
    if (count < 1) return false;
    int64_t groups = json_get_int(json_get(&reply->data, "test_groups_retained_count"));
    return code_dag_render_impact(card, path, files, count, truncated, groups);
}

static void code_file_dag(struct codeindex *ci, const char *root, const char *path,
                          bool indexed, const struct json_value *incs,
                          struct zcl_command_reply *reply)
{
    struct json_value card;
    json_init(&card); json_set_object(&card);
    int total = code_dag_fan_out(ci, path, (int)incs->num_children);
    bool ok = total >= 0 && code_dag_identity(reply, root, indexed ? path : NULL, &card) &&
              json_push_kv_int(&card, "fan_out", total) &&
              json_push_kv(&card, "upstream_files", incs) &&
              code_dag_impact(ci, path, reply, &card) &&
              json_push_kv(&reply->data, "file_dag", &card);
    json_free(&card);
    if (!ok)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "FILE_DAG_FAILED",
                               "dispatch", true, false,
                               "cannot build file dependency card", path);
}

void zcl_native_handle_code_file(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    const char *path = code_str(request, "path");
    if (!path) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_PATH",
                               "normalize", false, false,
                               "code file requires a repo-relative path", "");
        return;
    }
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    struct ci_file finfo;
    bool ffound;
    static struct ci_symbol syms[CODE_SYM_CAP + 1];
    int ns;
    bool syms_trunc;
    static char incs[CODE_INC_CAP + 1][256];
    int ni;
    bool inc_trunc;
    code_file_collect(ci, path, &finfo, &ffound, syms, &ns, &syms_trunc, incs,
                      &ni, &inc_trunc);

    const char *inc_status = code_file_includes_status(ci, path, inc_trunc);

    (void)json_push_kv_str(&reply->data, "path", path);
    (void)json_push_kv_str(&reply->data, "group", ffound ? finfo.group : "");
    if (ffound)
        (void)json_push_kv_str(&reply->data, "purpose", finfo.purpose);
    (void)json_push_kv_bool(&reply->data, "found",
                            ffound || ns > 0 || ni > 0);

    /* code.file emits ONLY the structured `symbols` array (the machine-readable
     * form); the redundant per-symbol human `lines` string is dropped so a large
     * file's reply fits the 4096-byte result budget. `signature` carries the
     * human-readable content; the CLI can render lines from the structured rows. */
    struct json_value sarr, iarr;
    json_init(&sarr);  json_set_array(&sarr);
    json_init(&iarr);  json_set_array(&iarr);

    code_file_render_symbols(syms, ns, path, &sarr);
    for (int i = 0; i < ni; i++)
        code_push_line(&iarr, incs[i]);

    (void)json_push_kv(&reply->data, "symbols", &sarr);
    (void)json_push_kv(&reply->data, "includes", &iarr);
    (void)json_push_kv_int(&reply->data, "symbol_count", ns);
    (void)json_push_kv_int(&reply->data, "include_count", ni);
    (void)json_push_kv_bool(&reply->data, "symbols_truncated", syms_trunc);
    (void)json_push_kv_bool(&reply->data, "includes_truncated", inc_trunc);
    (void)json_push_kv_str(&reply->data, "includes_status", inc_status);
    bool inc_complete = strcmp(inc_status, "complete") == 0;
    (void)json_push_kv_bool(&reply->data, "includes_complete", inc_complete);
    char summary[176];
    (void)snprintf(summary, sizeof(summary),
                   "%s: %d symbol(s)%s, %d include(s)%s", path, ns,
                   syms_trunc ? "+" : "",
                   ni, inc_complete ? "" : " (INCOMPLETE)");
    (void)json_push_kv_str(&reply->data, "summary", summary);

    /* The routing link: which focused test group a change to THIS file routes
     * to (mirrors `dev test plan` / code.tests). Lets an editor jump from a
     * file to its proof group in one call. */
    char route_storage[ZCL_AGENT_IMPACT_GROUP_MAX];
    (void)code_emit_route(request, reply, path, NULL, route_storage);
    if (json_get_bool_or(request->input, "dag", false))
        code_file_dag(ci, zcl_native_source_root(request), path, ffound, &iarr, reply);

    json_free(&sarr); json_free(&iarr);
    codeindex_close(ci);
}

/* ── code.sym ───────────────────────────────────────────────────────────── */
/* code.sym's other_defs: same-named definitions elsewhere (overloads/statics
 * in multiple files), excluding the primary. Returns the count rendered. */
static int code_sym_other_defs(struct codeindex *ci, const char *name,
                               const struct ci_symbol *s,
                               struct json_value *others)
{
    static struct ci_symbol hits[CODE_OTHER_DEF_CAP + 4];
    int nh = codeindex_find(ci, name, hits, (int)(sizeof(hits) / sizeof(hits[0])));
    if (nh < 0) nh = 0;
    int shown = 0;
    for (int i = 0; i < nh && shown < CODE_OTHER_DEF_CAP; i++) {
        if (strcmp(hits[i].name, name) != 0) continue;              /* exact only */
        if (hits[i].def_path[0] == '\0') continue;                  /* bare decl */
        if (hits[i].def_line == s->def_line &&
            strcmp(hits[i].def_path, s->def_path) == 0) continue;   /* the primary */
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "def_path", hits[i].def_path);
        (void)json_push_kv_int(&o, "def_line", hits[i].def_line);
        code_push_obj(others, &o);
        shown++;
    }
    return shown;
}

void zcl_native_handle_code_sym(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    const char *name = code_str(request, "name");
    if (!name) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_NAME",
                               "normalize", false, false,
                               "code sym requires a symbol name", "");
        return;
    }
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    struct ci_symbol s;
    bool found = false;
    (void)codeindex_symbol(ci, name, &s, &found);
    if (!found) {
        (void)json_push_kv_str(&reply->data, "name", name);
        (void)json_push_kv_bool(&reply->data, "found", false);
        char summary[160];
        (void)snprintf(summary, sizeof(summary),
                       "no indexed symbol named '%s'; try `code find %s`",
                       name, name);
        (void)json_push_kv_str(&reply->data, "summary", summary);
        codeindex_close(ci);
        return;
    }

    char sig[320], doc[224];
    code_trunc(sig, sizeof(sig), s.signature, 300);
    code_trunc(doc, sizeof(doc), s.doc, 200);
    char kind[2] = { s.kind, '\0' };

    (void)json_push_kv_bool(&reply->data, "found", true);
    (void)json_push_kv_str(&reply->data, "name", s.name);
    (void)json_push_kv_str(&reply->data, "kind", kind);
    (void)json_push_kv_str(&reply->data, "def_path", s.def_path);
    (void)json_push_kv_int(&reply->data, "def_line", s.def_line);
    (void)json_push_kv_str(&reply->data, "decl_path", s.decl_path);
    (void)json_push_kv_int(&reply->data, "decl_line", s.decl_line);
    (void)json_push_kv_str(&reply->data, "signature", sig);
    (void)json_push_kv_str(&reply->data, "doc", doc);
    (void)json_push_kv_str(&reply->data, "guard", s.guard);
    (void)json_push_kv_str(&reply->data, "group", s.group);
    if (s.partial)
        (void)json_push_kv_bool(&reply->data, "partial", true);

    /* The ~150-token rendered card as the human one-liner block. */
    char card[600];
    int cn = codeindex_render_card(ci, name, card, sizeof(card));
    if (cn > 0)
        (void)json_push_kv_str(&reply->data, "card", card);

    /* Other same-named definitions (overloads/statics in multiple files). */
    struct json_value others;
    json_init(&others); json_set_array(&others);
    int shown = code_sym_other_defs(ci, name, &s, &others);
    if (shown > 0)
        (void)json_push_kv(&reply->data, "other_defs", &others);
    json_free(&others);

    char summary[224];
    (void)snprintf(summary, sizeof(summary), "%s [%s] %s:%d", s.name, kind,
                   s.def_path[0] ? s.def_path : s.decl_path,
                   s.def_path[0] ? s.def_line : s.decl_line);
    (void)json_push_kv_str(&reply->data, "summary", summary);

    codeindex_close(ci);
}

/* ── code.body ──────────────────────────────────────────────────────────── */
/* One function's source: from its definition line through the closing brace
 * of its body, read from the checkout. Text is capped at CODE_BODY_TEXT_MAX
 * bytes and CODE_BODY_LINES_MAX lines and cut at a line boundary when either
 * cap fires (truncated=true). The brace scan skips comments, string and char
 * literals, and C23 digit separators, so braces inside them never count. */
#define CODE_BODY_TEXT_MAX  16384
#define CODE_BODY_LINES_MAX 400
#define CODE_BODY_FILE_MAX  (8u * 1024u * 1024u)

enum code_body_mode {
    CB_CODE,
    CB_LINE_COMMENT,
    CB_BLOCK_COMMENT,
    CB_STRING,
    CB_CHAR,
};

enum code_body_verdict { CB_OPEN, CB_DONE, CB_DECL };

struct code_body_scan {
    enum code_body_mode mode;
    int depth;
    bool opened;
    bool escaped;
    char prev; /* last code byte: `1'000` is a digit separator, not a char */
};

struct code_body_span {
    char text[CODE_BODY_TEXT_MAX + 1];
    size_t bytes;
    int lines;
    bool truncated;
};

static size_t code_body_in_comment(struct code_body_scan *st, const char *p,
                                   size_t left)
{
    if (st->mode == CB_LINE_COMMENT) {
        if (p[0] == '\n') st->mode = CB_CODE;
        return 1;
    }
    if (left >= 2 && p[0] == '*' && p[1] == '/') {
        st->mode = CB_CODE;
        return 2;
    }
    return 1;
}

static void code_body_in_literal(struct code_body_scan *st, const char *p)
{
    char quote = st->mode == CB_STRING ? '"' : '\'';
    if (st->escaped)
        st->escaped = false;
    else if (p[0] == '\\')
        st->escaped = true;
    else if (p[0] == quote || p[0] == '\n')
        st->mode = CB_CODE;
}

static size_t code_body_open_token(struct code_body_scan *st, const char *p,
                                   size_t left)
{
    if (p[0] == '/' && left >= 2 && p[1] == '/') {
        st->mode = CB_LINE_COMMENT;
        return 2;
    }
    if (p[0] == '/' && left >= 2 && p[1] == '*') {
        st->mode = CB_BLOCK_COMMENT;
        return 2;
    }
    if (p[0] == '"')
        st->mode = CB_STRING;
    else if (p[0] == '\'' && !isalnum((unsigned char)st->prev))
        st->mode = CB_CHAR;
    return 1;
}

static enum code_body_verdict code_body_brace(struct code_body_scan *st,
                                              char c)
{
    if (c == '{') {
        st->depth++;
        st->opened = true;
        return CB_OPEN;
    }
    if (c == '}' && st->opened)
        return --st->depth == 0 ? CB_DONE : CB_OPEN;
    if (c == ';' && !st->opened)
        return CB_DECL;
    return CB_OPEN;
}

/* Consume one token at `p` (at most `left` bytes); sets *v when the token is
 * the body's closing brace or a `;` before any `{` (a declaration). */
static size_t code_body_step(struct code_body_scan *st, const char *p,
                             size_t left, enum code_body_verdict *v)
{
    *v = CB_OPEN;
    if (st->mode == CB_LINE_COMMENT || st->mode == CB_BLOCK_COMMENT)
        return code_body_in_comment(st, p, left);
    if (st->mode == CB_STRING || st->mode == CB_CHAR) {
        code_body_in_literal(st, p);
        return 1;
    }
    size_t n = code_body_open_token(st, p, left);
    if (st->mode == CB_CODE && n == 1)
        *v = code_body_brace(st, p[0]);
    st->prev = p[n - 1];
    return n;
}

/* The offset of the `}` closing the definition whose text starts at `start`.
 * False when the text is a declaration or never closes. */
static bool code_body_find_end(const char *text, size_t len, size_t start,
                               size_t *end)
{
    struct code_body_scan st;
    memset(&st, 0, sizeof(st));
    size_t i = start;
    while (i < len) {
        enum code_body_verdict v;
        size_t n = code_body_step(&st, text + i, len - i, &v);
        if (v == CB_DONE) {
            *end = i;
            return true;
        }
        if (v == CB_DECL)
            return false;
        i += n;
    }
    return false;
}

/* Byte offset of the first byte of 1-based `line`; false past the last line. */
static bool code_body_line_start(const char *text, size_t len, int line,
                                 size_t *off)
{
    if (line < 1) return false;
    size_t i = 0;
    for (int cur = 1; cur < line; cur++) {
        while (i < len && text[i] != '\n') i++;
        if (i >= len) return false;
        i++;
    }
    *off = i;
    return true;
}

/* The byte extent of the definition that starts on 1-based `def_line` of
 * `text`: [*start, *end] where *end is the offset of the closing `}`. False
 * when the line does not exist, the text there is a declaration, or no
 * closing brace follows. Shared with code.packet so both agree on where a
 * body ends. */
bool code_source_extent(const char *text, size_t len, int def_line,
                        size_t *start, size_t *end)
{
    return code_body_line_start(text, len, def_line, start) &&
           code_body_find_end(text, len, *start, end);
}

/* Copy whole lines from `start` through the line holding `end` into `out`,
 * stopping before either cap; out->truncated records a stop before `end`. */
static void code_body_span_fill(const char *text, size_t len, size_t start,
                                size_t end, struct code_body_span *out)
{
    out->bytes = 0;
    out->lines = 0;
    out->truncated = false;
    size_t i = start;
    while (i <= end && i < len) {
        size_t e = i;
        while (e < len && text[e] != '\n') e++;
        size_t take = e - i;
        size_t sep = out->lines > 0 ? 1 : 0;
        if (out->lines >= CODE_BODY_LINES_MAX ||
            out->bytes + sep + take > CODE_BODY_TEXT_MAX) {
            out->truncated = true;
            break;
        }
        if (sep) out->text[out->bytes++] = '\n';
        memcpy(out->text + out->bytes, text + i, take);
        out->bytes += take;
        out->lines++;
        i = e + 1;
    }
    out->text[out->bytes] = '\0';
}

/* Resolve NAME to its indexed definition, or fail the reply with a typed
 * error: unknown name, declaration-only symbol, or a non-function kind. */
static bool code_body_selector(const struct zcl_command_request *request,
                               const char **file, int *line,
                               struct zcl_command_reply *reply)
{
    const struct json_value *f = json_get(request->input, "file");
    const struct json_value *l = json_get(request->input, "line");
    *file = NULL; *line = 0;
    if (!f && !l) return true;
    const char *path = json_get_str(f);
    if (!f || !l || !path || !path[0] || strlen(path) > 255 ||
        l->type != JSON_INT || json_get_int(l) < 1 || json_get_int(l) > INT_MAX) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_INVALID, "BAD_DEFINITION_SELECTOR", "normalize",
            false, false, "file and positive integer line must be supplied together",
            "file,line");
        return false;
    }
    *file = path; *line = (int)json_get_int(l);
    return true;
}

static bool code_body_id_matches(const char *name, const struct ci_symbol *s)
{
    if (!strchr(name, ':')) return true;
    char canonical[400];
    return codeindex_symbol_record_id(s, canonical, sizeof(canonical)) >= 0 &&
        !strcmp(canonical, name);
}

static bool code_body_exact(struct codeindex *ci, const char *name,
                            const char *file, int line, struct ci_symbol *s,
                            struct zcl_command_reply *reply)
{
    bool found = false;
    if (!codeindex_symbol_at(ci, file, line, s, &found)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "DEFINITION_LOOKUP_UNAVAILABLE", "resolve",
            true, false, "exact definition lookup is unavailable", name);
        return false;
    }
    const char *plain = strrchr(name, ':');
    plain = plain ? plain + 1 : name;
    if (found && s->def_line == line && !strcmp(s->def_path, file) &&
        !strcmp(s->name, plain) && code_body_id_matches(name, s)) return true;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
        ZCL_COMMAND_EXIT_INVALID, "DEFINITION_NOT_FOUND", "resolve", false,
        false, "no indexed definition matches name, file and line", name);
    return false;
}

static bool code_body_resolve(struct codeindex *ci, const char *name,
                              const char *file, int line,
                              struct ci_symbol *s,
                              struct zcl_command_reply *reply)
{
    bool found = false;
    if (file) {
        if (!code_body_exact(ci, name, file, line, s, reply)) return false;
        found = true;
    } else if (strchr(name, ':')) {
        (void)codeindex_symbol_by_id(ci, name, s, &found);
        char canonical[400];
        if (found &&
            (codeindex_symbol_record_id(s, canonical, sizeof(canonical)) < 0 ||
             strcmp(canonical, name) != 0))
            found = false;
    } else {
        (void)codeindex_symbol(ci, name, s, &found);
    }
    if (!found) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "SYMBOL_NOT_FOUND",
                               "resolve", false, false,
                               "no indexed symbol with this name", name);
        return false;
    }
    if (s->kind != 'T' && s->kind != 't') {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "NOT_A_FUNCTION",
                               "resolve", false, false,
                               "the name is not an indexed function", name);
        return false;
    }
    if (s->def_path[0] == '\0' || s->def_line < 1) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "NO_DEFINITION",
                               "resolve", false, false,
                               "the function has only a declaration", name);
        return false;
    }
    return true;
}

static void code_body_fail(struct zcl_command_reply *reply, const char *code,
                           const char *message, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, "read", true, false,
                           message, evidence);
}

/* Read the definition's file from the checkout and fill the reply with its
 * bounded span. */
static void code_body_reply(const char *root, const struct ci_symbol *s,
                            struct zcl_command_reply *reply)
{
    char path[4096];
    int pn = snprintf(path, sizeof(path), "%s/%s", root, s->def_path);
    size_t len = 0;
    char *src = NULL;
    if (pn <= 0 || (size_t)pn >= sizeof(path) ||
        !(src = code_read_source_file(&reply->scratch, path, CODE_BODY_FILE_MAX, &len))) {
        code_body_fail(reply, "SOURCE_UNREADABLE",
                       "the definition's file could not be read from the "
                       "checkout", s->def_path);
        return;
    }
    size_t start = 0, end = 0;
    if (!code_body_line_start(src, len, s->def_line, &start) ||
        !code_body_find_end(src, len, start, &end)) {
        code_body_fail(reply, "NO_BODY",
                       "no closing brace follows the indexed definition; the "
                       "index may be stale", s->def_path);
        return;
    }
    struct code_body_span span;
    code_body_span_fill(src, len, start, end, &span);

    int end_line = s->def_line + span.lines - 1;
    (void)json_push_kv_str(&reply->data, "name", s->name);
    (void)json_push_kv_str(&reply->data, "file", s->def_path);
    (void)json_push_kv_int(&reply->data, "start_line", s->def_line);
    (void)json_push_kv_int(&reply->data, "end_line", end_line);
    (void)json_push_kv_int(&reply->data, "bytes", (int64_t)span.bytes);
    (void)json_push_kv_bool(&reply->data, "truncated", span.truncated);
    (void)json_push_kv_str(&reply->data, "text", span.text);
    char summary[224];
    (void)snprintf(summary, sizeof(summary), "%s %s:%d-%d (%d line(s))%s",
                   s->name, s->def_path, s->def_line, end_line, span.lines,
                   span.truncated ? " truncated" : "");
    (void)json_push_kv_str(&reply->data, "summary", summary);
}

void zcl_native_handle_code_body(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    const char *name = code_str(request, "name");
    if (!name) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_NAME",
                               "normalize", false, false,
                               "code body requires a symbol name", "");
        return;
    }
    const char *file;
    int line;
    if (!code_body_selector(request, &file, &line, reply)) return;
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    struct ci_symbol s;
    if (code_body_resolve(ci, name, file, line, &s, reply))
        code_body_reply(zcl_native_source_root(request), &s, reply);
    codeindex_close(ci);
}

/* Optional bounded "limit" input: clamp to [1, max], default `def`. */
static int code_limit(const struct zcl_command_request *request, int def, int max)
{
    const struct json_value *v = json_get(request->input, "limit");
    if (!v) return def;
    long n = (long)json_get_int(v);
    if (n < 1) n = 1;
    if (n > max) n = max;
    return (int)n;
}

/* ── code.refs ──────────────────────────────────────────────────────────── */
static bool code_refs_append(struct json_value *rows, struct json_value *lines,
                             const struct ci_ref *ref)
{
    struct json_value row = {0}, text = {0};
    json_set_object(&row);
    char location[300];
    (void)snprintf(location, sizeof(location), "%s:%d", ref->ref_file, ref->ref_line);
    json_set_str(&text, location);
    bool ok = text.type == JSON_STR &&
        json_push_kv_str(&row, "file", ref->ref_file) &&
        json_push_kv_int(&row, "line", ref->ref_line) &&
        (!ref->enclosing[0] || json_push_kv_str(&row, "enclosing", ref->enclosing)) &&
        json_push_back(rows, &row) && json_push_back(lines, &text);
    json_free(&row);
    json_free(&text);
    return ok;
}

static bool code_refs_page(struct json_value *data, const char *name,
                           const struct ci_ref *refs, int count, int found, int limit)
{
    struct json_value rows = {0}, lines = {0};
    json_set_array(&rows);
    json_set_array(&lines);
    bool ok = true;
    for (int i = 0; i < count && ok; i++)
        ok = code_refs_append(&rows, &lines, &refs[i]);
    bool budget_cut = count < found && count < limit;
    char summary[160];
    const char *suffix = budget_cut ? " (response byte budget reached)" :
                         count < found ? " (more not shown; raise --limit)" : "";
    (void)snprintf(summary, sizeof(summary), "%d reference(s) to %s%s", count, name, suffix);
    json_set_object(data);
    ok = ok && json_push_kv_str(data, "name", name) &&
        json_push_kv(data, "refs", &rows) && json_push_kv(data, "lines", &lines) &&
        json_push_kv_int(data, "count", count) && json_push_kv_int(data, "limit", limit) &&
        json_push_kv_bool(data, "truncated", count < found) &&
        (!budget_cut || json_push_kv_bool(data, "truncated_by_budget", true)) &&
        json_push_kv_str(data, "summary", summary);
    json_free(&rows);
    json_free(&lines);
    return ok;
}

void zcl_native_handle_code_refs(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    const char *name = code_str(request, "name");
    if (!name) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_NAME",
                               "normalize", false, false,
                               "code refs requires a symbol name", "");
        return;
    }
    int limit = code_limit(request, CODE_REFS_DEFAULT, CODE_REFS_MAX);
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    /* Fetch one extra to detect (and report) overflow past the cap. */
    int want = limit + 1;
    struct ci_ref *refs = zcl_reply_alloc(reply, (size_t)want * sizeof(*refs), "code.refs");
    if (!refs) {
        codeindex_close(ci);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                               "OUT_OF_MEMORY", "allocate", true, false,
                               "could not allocate reference rows", "code.refs");
        return;
    }
    int nr = codeindex_refs(ci, name, refs, want);
    if (nr < 0) {
        codeindex_close(ci);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                               "REFERENCE_QUERY_FAILED", "query", true, false,
                               "could not read references from the code index", "code.refs");
        return;
    }
    /* Prefer the full page. At most CODE_REFS_MAX rows can require fitting
     * to the envelope, including JSON escaping and the legacy lines array. */
    size_t budget = request->success_data_budget_provided ?
        request->success_data_budget : ZCL_COMMAND_LIST_BUDGET;
    for (int count = nr < limit ? nr : limit; count >= 0; count--) {
        if (!code_refs_page(&reply->data, name, refs, count, nr, limit)) {
            zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
                                   "OUT_OF_MEMORY", "serialize", true, false,
                                   "could not serialize the reference page", "code.refs");
            break;
        }
        if (json_write(&reply->data, NULL, 0) <= budget) break;
    }
    codeindex_close(ci);
}

/* ── code.find ──────────────────────────────────────────────────────────── */
/* code.find's matches[]/lines[] render pass over the `nh` hits already
 * fetched (and capped) by the caller. */
static void code_find_render_hits(const struct ci_symbol *hits, int nh,
                                  struct json_value *arr,
                                  struct json_value *lines)
{
    for (int i = 0; i < nh; i++) {
        char sig[64];
        code_trunc(sig, sizeof(sig), hits[i].signature, 52);
        const char *p = hits[i].def_path[0] ? hits[i].def_path : hits[i].decl_path;
        int line = hits[i].def_path[0] ? hits[i].def_line : hits[i].decl_line;
        char kind[2] = { hits[i].kind, '\0' };
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "name", hits[i].name);
        (void)json_push_kv_str(&o, "kind", kind);
        (void)json_push_kv_str(&o, "def_path", p);
        (void)json_push_kv_int(&o, "def_line", line);
        (void)json_push_kv_str(&o, "signature", sig);
        code_push_obj(arr, &o);
        char l[200];
        (void)snprintf(l, sizeof(l), "%s  %s:%d", hits[i].name, p, line);
        code_push_line(lines, l);
    }
}

/* Keep the normal full freshness check and its process-local watch across
 * repeated probes. A probe must never repair the store it measures. */
static int code_find_query(const struct zcl_command_request *request,
                           struct zcl_command_reply *reply, const char *text,
                           struct ci_symbol *hits, int want)
{
    bool probe = json_get_bool_or(request->input, "no_rebuild", false);
    const char *root = zcl_native_source_root(request);
    struct codeindex *ci = probe ? codeindex_open_existing(root) : code_open(request, reply);
    if (!ci && !probe) return -1;
    bool stale = true;
    int nh = -1;
    if (!probe || (ci && codeindex_is_stale(ci, &stale) && !stale))
        nh = codeindex_find(ci, text, hits, want);
    codeindex_close(ci);
    if (nh >= 0) return nh;
    if (!probe) return 0;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INTERNAL, "CODEINDEX_STALE",
                           "open", true, false,
                           "No current, readable code index. Retry code.find without "
                           "no_rebuild or wait for the index owner to refresh it.", root);
    return -1;
}

void zcl_native_handle_code_find(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    const char *text = code_str(request, "text");
    if (!text) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_TEXT",
                               "normalize", false, false,
                               "code find requires search text", "");
        return;
    }
    int limit = code_limit(request, CODE_FIND_DEFAULT, CODE_FIND_MAX);
    static struct ci_symbol hits[CODE_FIND_MAX + 1];
    int want = limit + 1;
    if (want > CODE_FIND_MAX + 1) want = CODE_FIND_MAX + 1;
    int nh = code_find_query(request, reply, text, hits, want);
    if (nh < 0) return;
    bool truncated = nh > limit;
    if (truncated) nh = limit;

    struct json_value arr, lines;
    json_init(&arr);   json_set_array(&arr);
    json_init(&lines); json_set_array(&lines);
    code_find_render_hits(hits, nh, &arr, &lines);

    (void)json_push_kv_str(&reply->data, "query", text);
    (void)json_push_kv(&reply->data, "matches", &arr);
    (void)json_push_kv(&reply->data, "lines", &lines);
    (void)json_push_kv_int(&reply->data, "count", nh);
    (void)json_push_kv_int(&reply->data, "limit", limit);
    (void)json_push_kv_bool(&reply->data, "truncated", truncated);
    char summary[160];
    (void)snprintf(summary, sizeof(summary), "%d match(es) for '%s'%s", nh, text,
                   truncated ? " (more not shown; raise --limit)" : "");
    (void)json_push_kv_str(&reply->data, "summary", summary);

    json_free(&arr); json_free(&lines);
}

/* ── code.impact ────────────────────────────────────────────────────────── */
/* The blast-radius leaf: given one changed FILE, the reverse-dependency
 * closure — every file that transitively depends on it, so an agent can SEE
 * "what breaks if I touch this" before editing. Entirely reuses the existing
 * engine: codeindex_impact_closure (cognition/modules/codeindex/src/codeindex_impact.c) for
 * the file->symbol->reverse-caller walk, and the SAME
 * agent_impact_apply_shared_rules() resolver code.tests/devloop_plan.c use
 * (via code_emit_route) for the downstream focused test groups — no graph
 * walk is reimplemented here.
 *
 * `impacted_files`/`count`/`truncated` mirror the engine's own cap+truncated
 * contract directly (CODE_IMPACT_CAP is the query cap, not a second display
 * cap over a larger true answer): a capped, truncated=true result means "at
 * least this many, more exist" — the same fail-safe meaning documented on
 * codeindex_impact_closure itself. `direct_includes` (this file's own
 * in-tree #include fan-out) and `direct_callers` (call sites directly
 * referencing a symbol this file defines, summed over its symbol table) are
 * cheap depth-1 numbers for a quick glance, distinct from the full closure. */
/* code.impact's INCLUDE dimension — the half of the blast radius the
 * call-graph closure structurally cannot see. `impacted_files` is a
 * CALL-graph answer, so a macro-only header, an enum, a typedef, or an
 * X-macro registry comes back with a blast radius of exactly itself even
 * though every translation unit that reads it recompiles. These are the
 * files the compiler proves read `path`, taken from its own depfiles.
 * Reported as a separate array on purpose: unioning them into
 * `impacted_files` would hide which graph answered, and the two have
 * different completeness conditions. Returns the true count (`*nd_listed`
 * carries the rendered, capped count). */
static int code_impact_emit_dependents(struct codeindex *ci, const char *path,
                                       struct zcl_command_reply *reply,
                                       int *nd_listed,
                                       enum codeindex_include_dim *idim)
{
    static char dependents[CODE_IMPACT_CAP][256];
    *idim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
    int nd = codeindex_reverse_includes(ci, path, dependents, CODE_IMPACT_CAP,
                                        idim);
    if (nd < 0) nd = 0;
    *nd_listed = nd < CODE_IMPACT_INCDEP_LIST_CAP
                     ? nd : CODE_IMPACT_INCDEP_LIST_CAP;
    struct json_value darr;
    json_init(&darr); json_set_array(&darr);
    for (int i = 0; i < *nd_listed; i++) code_push_line(&darr, dependents[i]);
    (void)json_push_kv(&reply->data, "include_dependents", &darr);
    (void)json_push_kv_int(&reply->data, "include_dependents_listed",
                           *nd_listed);
    (void)json_push_kv_int(&reply->data, "include_dependent_count", nd);
    (void)json_push_kv_str(&reply->data, "include_dimension",
                           codeindex_include_dim_label(*idim));
    json_free(&darr);
    return nd;
}

/* code.impact's direct_callers: call sites directly referencing a symbol
 * DEFINED in this file, summed over its symbol table
 * (codeindex_symbols_in_file + codeindex_callers per symbol) — the depth-1
 * fan-out the closure walk would expand from first, reported before that
 * expansion. */
static int code_impact_direct_callers(struct codeindex *ci, const char *path)
{
    static struct ci_symbol syms[CODE_IMPACT_SYM_CAP];
    int nsym = codeindex_symbols_in_file(ci, path, syms, CODE_IMPACT_SYM_CAP);
    if (nsym < 0) nsym = 0;
    static struct ci_ref callerbuf[CODE_IMPACT_REF_CAP];
    int direct_callers = 0;
    for (int i = 0; i < nsym; i++) {
        /* C tags occupy a separate namespace and cannot name a call. */
        if (syms[i].kind == 'S' || syms[i].kind == 'E')
            continue;
        int nc = codeindex_callers(ci, syms[i].name, callerbuf,
                                   CODE_IMPACT_REF_CAP);
        if (nc > 0) direct_callers += nc;
    }
    return direct_callers;
}

void zcl_native_handle_code_impact(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    const char *path = code_str(request, "path");
    if (!path) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_PATH",
                               "normalize", false, false,
                               "code impact requires a repo-relative path", "");
        return;
    }
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    char changed[1][256];
    memset(changed[0], 0, sizeof(changed[0]));
    (void)snprintf(changed[0], sizeof(changed[0]), "%s", path);

    static char impacted[CODE_IMPACT_CAP][256];
    bool truncated = false;
    int n = codeindex_impact_closure_capped(ci, changed, 1, 0, impacted,
                                            CODE_IMPACT_CAP, &truncated, NULL);
    if (n < 0) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "CLOSURE_FAILED",
                               "dispatch", true, false,
                               "impact closure traversal failed", path);
        codeindex_close(ci);
        return;
    }

    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    for (int i = 0; i < n; i++) code_push_line(&arr, impacted[i]);
    (void)json_push_kv_str(&reply->data, "path", path);
    (void)json_push_kv(&reply->data, "impacted_files", &arr);
    (void)json_push_kv_int(&reply->data, "count", n);
    (void)json_push_kv_bool(&reply->data, "truncated", truncated);
    json_free(&arr);

    int nd_listed = 0;
    enum codeindex_include_dim idim;
    int nd = code_impact_emit_dependents(ci, path, reply, &nd_listed, &idim);
    char cause[CODEINDEX_INCLUDE_UNSAFE_CAUSE_MAX] = {0};
    (void)codeindex_include_query_unsafe_cause(ci, path, cause, sizeof cause);
    if (!json_push_kv_str(&reply->data, "include_unsafe_cause", cause)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY",
                               "dispatch", true, false,
                               "cannot report include graph cause", path);
        codeindex_close(ci);
        return;
    }

    /* direct_includes: this file's own forward in-tree #include fan-out
     * (codeindex_includes_of_file) — a quick depth-1 number, not the closure. */
    static char incs[CODE_IMPACT_INC_CAP][256];
    int ninc = codeindex_includes_of_file(ci, path, incs, CODE_IMPACT_INC_CAP);
    if (ninc < 0) ninc = 0;
    (void)json_push_kv_int(&reply->data, "direct_includes", ninc);

    int direct_callers = code_impact_direct_callers(ci, path);
    (void)json_push_kv_int(&reply->data, "direct_callers", direct_callers);

    /* test_groups + route + consensus_risk + matched — the SAME shared-rule
     * resolver code.tests/code.room/devloop_plan.c use, so a blast-radius
     * check and a test plan never disagree on what a change to `path` routes
     * to downstream. */
    bool crisk = false;
    char route_storage[ZCL_AGENT_IMPACT_GROUP_MAX];
    const char *route = code_emit_route(request, reply, path, &crisk, route_storage);

    char summary[256];
    (void)snprintf(summary, sizeof(summary),
                   "%s: %d impacted file(s)%s via calls, %d via includes (%s%s), "
                   "%d direct include(s), %d direct caller(s), routes to "
                   "`%s`%s",
                   path, n, truncated ? " (capped; more exist)" : "",
                   nd, codeindex_include_dim_label(idim),
                   nd_listed < nd ? "; list abridged" : "", ninc,
                   direct_callers, route,
                   crisk ? " (consensus surface)" : "");
    (void)json_push_kv_str(&reply->data, "summary", summary);

    codeindex_close(ci);
}

/* ── code.merkle ────────────────────────────────────────────────────────── */
/* The identity leaf: one 32-byte SHA3 answer to "what does this checkout
 * contain", and one 32-byte answer per directory to "did anything under here
 * change since I last looked". Backed by cognition/modules/codeindex/src/codeindex_merkle.c,
 * whose snapshot makes a repeat call re-read only the files whose stat cache key
 * moved — so this is cheap enough to call between edits, and the `build` object
 * reports exactly what the call cost (files_read, bytes_read, nodes_hashed).
 *
 * Deliberately does NOT open the symbol index: the Merkle pass is independent of
 * it and must not drag a full index rebuild behind a digest question. */
/* code.merkle's request resolution: absent/""/"." = the whole tree, else a
 * directory subtree, else one file's leaf. An unresolvable path reports
 * found=false rather than failing — the same contract code.impact uses for
 * a path outside the indexed set. */
static void code_merkle_resolve(struct ci_merkle *m, const char *want,
                                bool is_root, struct ci_merkle_node *node,
                                struct ci_merkle_leaf *leaf, const char **kind,
                                bool *found, bool *is_file)
{
    *kind = "tree";
    *found = true;
    *is_file = false;
    if (is_root) return;
    bool dir_found = false, file_found = false;
    (void)ci_merkle_node(m, want, node, &dir_found);
    if (dir_found) {
        *kind = "dir";
    } else if (ci_merkle_leaf(m, want, leaf, &file_found) && file_found) {
        *kind = "file";
        *is_file = true;
    } else {
        *kind = "absent";
        *found = false;
    }
}

/* code.merkle's children[]: direct subdirectory subtree roots (16-hex
 * prefixes — enough to compare, cheap enough to list), so an agent descends
 * to the changed subtree in a few steps instead of rescanning the tree. */
static void code_merkle_render_children(struct ci_merkle *m, bool is_root,
                                        const char *want,
                                        struct zcl_command_reply *reply)
{
    static struct ci_merkle_node kids[CODE_MERKLE_CHILD_CAP];
    int nkids = ci_merkle_child_dirs(m, is_root ? "" : want, kids,
                                    CODE_MERKLE_CHILD_CAP);
    if (nkids < 0) nkids = 0;
    int shown = nkids > CODE_MERKLE_CHILD_CAP ? CODE_MERKLE_CHILD_CAP : nkids;
    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    for (int i = 0; i < shown; i++) {
        char kh[65];
        ci_merkle_hex(&kids[i].digest, kh);
        kh[16] = '\0';
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "path", kids[i].path);
        (void)json_push_kv_str(&o, "digest", kh);
        (void)json_push_kv_int(&o, "file_count",
                               (int64_t)kids[i].file_count);
        (void)json_push_kv_int(&o, "total_bytes",
                               (int64_t)kids[i].total_bytes);
        code_push_obj(&arr, &o);
    }
    (void)json_push_kv(&reply->data, "children", &arr);
    (void)json_push_kv_int(&reply->data, "children_total", nkids);
    (void)json_push_kv_bool(&reply->data, "children_truncated",
                            nkids > shown);
    json_free(&arr);
}

/* code.merkle's `build` object: what this call cost — the incrementality
 * report, not a claim about it. */
static void code_merkle_emit_build_cost(struct zcl_command_reply *reply,
                                        const struct ci_merkle_cost *cost)
{
    struct json_value build;
    json_init(&build); json_set_object(&build);
    (void)json_push_kv_int(&build, "files_total", (int64_t)cost->files_total);
    (void)json_push_kv_int(&build, "files_read", (int64_t)cost->files_read);
    (void)json_push_kv_int(&build, "leaves_reused",
                           (int64_t)cost->leaves_reused);
    (void)json_push_kv_int(&build, "bytes_read", (int64_t)cost->bytes_read);
    (void)json_push_kv_int(&build, "nodes_total", (int64_t)cost->nodes_total);
    (void)json_push_kv_int(&build, "nodes_hashed", (int64_t)cost->nodes_hashed);
    (void)json_push_kv_int(&build, "nodes_reused", (int64_t)cost->nodes_reused);
    (void)json_push_kv_bool(&build, "snapshot_used", cost->snapshot_used);
    (void)json_push_kv_bool(&build, "snapshot_saved", cost->snapshot_saved);
    (void)json_push_kv_bool(&build, "inventory_changed",
                            cost->inventory_changed);
    (void)json_push_kv_bool(&build, "full_rescan", cost->full_rescan);
    (void)json_push_kv(&reply->data, "build", &build);
    json_free(&build);
}

/* code.merkle's summary line: one of three shapes depending on whether the
 * path resolved at all, and if so whether it is a file or a subtree. */
static void code_merkle_compose_summary(
    char summary[288], bool found, bool is_file, bool is_root,
    const char *want, const char *hex, const char *tree_hex,
    const struct ci_merkle_node *node, const struct ci_merkle_leaf *leaf,
    const struct ci_merkle_node *tree, const struct ci_merkle_cost *cost)
{
    if (!found) {
        (void)snprintf(summary, 288,
                       "'%s' is not an indexed source file or directory; tree "
                       "root %.16s covers %u file(s)",
                       want, tree_hex, (unsigned)tree->file_count);
    } else if (is_file) {
        (void)snprintf(summary, 288,
                       "leaf %s = %.16s (%llu bytes); tree root %.16s; re-read "
                       "%u/%u file(s) this call",
                       leaf->path, hex, (unsigned long long)leaf->size,
                       tree_hex, (unsigned)cost->files_read,
                       (unsigned)cost->files_total);
    } else {
        (void)snprintf(summary, 288,
                       "%s subtree %.16s over %u file(s)/%llu bytes; tree root "
                       "%.16s; re-read %u/%u file(s), hashed %u/%u node(s)",
                       is_root ? "whole-tree" : want, hex,
                       (unsigned)node->file_count,
                       (unsigned long long)node->total_bytes, tree_hex,
                       (unsigned)cost->files_read, (unsigned)cost->files_total,
                       (unsigned)cost->nodes_hashed,
                       (unsigned)cost->nodes_total);
    }
}

void zcl_native_handle_code_merkle(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    const char *path = code_str(request, "path");
    const char *root = zcl_native_source_root(request);

    struct ci_merkle_cost cost;
    memset(&cost, 0, sizeof(cost));
    struct ci_merkle *m = ci_merkle_refresh(root, &cost);
    if (!m) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "MERKLE_BUILD",
                               "dispatch", true, false,
                               "could not build the source-tree Merkle root",
                               root);
        return;
    }

    struct ci_merkle_node tree;
    if (!ci_merkle_root(m, &tree)) {
        ci_merkle_free(m);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "MERKLE_NO_ROOT",
                               "dispatch", true, false,
                               "the source-tree Merkle tree has no root node",
                               root);
        return;
    }

    /* Resolve the request: absent/""/"." = the whole tree, else a directory
     * subtree, else one file's leaf. An unresolvable path reports found=false
     * rather than failing — the same contract code.impact uses for a path
     * outside the indexed set. */
    const char *want = path ? path : "";
    bool is_root = !path || !path[0] || strcmp(path, ".") == 0 ||
                   strcmp(path, "/") == 0;
    struct ci_merkle_node node = tree;
    struct ci_merkle_leaf leaf;
    memset(&leaf, 0, sizeof(leaf));
    const char *kind;
    bool found, is_file;
    code_merkle_resolve(m, want, is_root, &node, &leaf, &kind, &found,
                        &is_file);

    char hex[65] = "";
    if (found) ci_merkle_hex(is_file ? &leaf.digest : &node.digest, hex);
    char tree_hex[65];
    ci_merkle_hex(&tree.digest, tree_hex);

    (void)json_push_kv_str(&reply->data, "path", is_root ? "" : want);
    (void)json_push_kv_str(&reply->data, "kind", kind);
    (void)json_push_kv_bool(&reply->data, "found", found);
    (void)json_push_kv_str(&reply->data, "digest", hex);
    if (is_file) {
        (void)json_push_kv_int(&reply->data, "size_bytes", (int64_t)leaf.size);
    } else if (found) {
        (void)json_push_kv_int(&reply->data, "file_count",
                               (int64_t)node.file_count);
        (void)json_push_kv_int(&reply->data, "dir_count",
                               (int64_t)node.dir_count);
        (void)json_push_kv_int(&reply->data, "direct_children",
                               (int64_t)node.direct_children);
        (void)json_push_kv_int(&reply->data, "total_bytes",
                               (int64_t)node.total_bytes);
    }

    /* Direct subdirectory subtree roots (16-hex prefixes — enough to compare,
     * cheap enough to list), so an agent descends to the changed subtree in a
     * few steps instead of rescanning the tree. */
    if (found && !is_file)
        code_merkle_render_children(m, is_root, want, reply);

    /* Every answer carries the whole-tree identity, so a subtree digest is
     * always attributable to one tree state. */
    (void)json_push_kv_str(&reply->data, "tree_root", tree_hex);
    (void)json_push_kv_int(&reply->data, "tree_files",
                           (int64_t)tree.file_count);
    (void)json_push_kv_int(&reply->data, "tree_bytes",
                           (int64_t)tree.total_bytes);

    code_merkle_emit_build_cost(reply, &cost);

    char summary[288];
    code_merkle_compose_summary(summary, found, is_file, is_root, want, hex,
                                tree_hex, &node, &leaf, &tree, &cost);
    (void)json_push_kv_str(&reply->data, "summary", summary);

    ci_merkle_free(m);
}

/* ── code.territory ─────────────────────────────────────────────────────
 *
 * The management view of one module: what it owns, what it is for, what
 * PROVES it, what it depends on, and where it is weak — all generated, none
 * of it remembered. Every list this leaf prints is derived at call time from
 * engine/composition/lib_module_order.def (through the code index's group rows), the tree
 * itself, and the registered test catalog. No table in this repository has to
 * be updated when a file, a symbol, or a test group is added; such a table is
 * exactly the thing that would go stale.
 *
 * ── The two proof numbers ──
 * ROUTED and REACHED are different facts and are never added together:
 *   routed_groups — the shared-rule router `code tests` uses: change this
 *                   file, run that group. A routing answer; it says nothing
 *                   about whether the group executes the file.
 *   reached/…     — a call-graph closure from every registered group entry
 *                   point. A symbol here is actually CALLED by a test.
 * A symbol can be linked into a test binary and never called, which is why a
 * territory can be fully routed and still be almost entirely unreached.
 *
 * ── Three buckets, and the refusal ──
 * reached + unreached + unknown == public_symbols, always. `unknown` is not a
 * rounding bucket: it is the walk declining to answer, either because the
 * closure was bounded or because the symbol's only references sit at file
 * scope (a dispatch-table row, which a source call graph structurally cannot
 * follow). Folding it into either neighbour is how a tool starts lying.
 *
 * The two facts lib/ may not reach up for arrive as ports (territory.h): the
 * registered catalog lives in tools/dev and the router in app/controllers.
 * This handler already owns both, so it supplies them.
 */

const char *code_territory_entry_at(size_t index, void *user)
{
    (void)user;
    return zcl_test_group_catalog_at(index);
}

/* The router port: the SAME shared-rule resolver behind `code tests`. A
 * consensus surface is reported as routed to consensus_parity even when no
 * path rule matched, because that is what the router actually returns; a path
 * that matches no rule at all returns zero, which is the "no test group at
 * all" signal the scorecard's weak section reports. */
size_t code_territory_route(const char *path,
                                   char (*out)[TERRITORY_GROUP_MAX],
                                   size_t cap, void *user)
{
    const char *root = *(const char *const *)user;
    struct agent_impact_acc acc = {0};
    bool crisk = zcl_native_code_collect_at(root, path, &acc, false);
    size_t n = 0;
    if (crisk && n < cap)
        (void)snprintf(out[n++], TERRITORY_GROUP_MAX, "%s", "consensus_parity");
    for (size_t i = 0; i < acc.groups_len && n < cap; i++) {
        bool dup = false;
        for (size_t j = 0; j < n; j++)
            if (strcmp(out[j], acc.groups[i]) == 0) { dup = true; break; }
        if (!dup)
            (void)snprintf(out[n++], TERRITORY_GROUP_MAX, "%s", acc.groups[i]);
    }
    return n;
}

/* The no-arg form: every territory the index declares, with its direct file
 * count. Derived from the group rows, which are themselves the X-macro paste
 * of engine/composition/lib_module_order.def plus the app shapes.
 *
 * ONE array, not the usual structured-plus-`lines` pair. There are ~64
 * territories, and rendering each twice puts the menu over the 4096-byte
 * ordinary-result ceiling that the registry latency contract measures every
 * READY code.* leaf against with an empty input. The structured rows carry
 * the same two facts the text lines would, so the duplicate is what gets
 * dropped rather than the leaf's budget being raised around it. */
static void code_territory_render_list(struct codeindex *ci,
                                       struct zcl_command_reply *reply)
{
    static char names[CODE_TERRITORY_LIST_CAP][TERRITORY_NAME_MAX];
    int n = territory_list(ci, names, CODE_TERRITORY_LIST_CAP);
    if (n < 0) n = 0;

    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    int total = 0;
    for (int i = 0; i < n; i++) {
        int fc = codeindex_count_files_in_group(ci, names[i], false);
        if (fc < 0) fc = 0;
        total += fc;
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "name", names[i]);
        (void)json_push_kv_int(&o, "files", fc);
        code_push_obj(&arr, &o);
    }
    (void)json_push_kv_str(&reply->data, "scope", "list");
    (void)json_push_kv(&reply->data, "territories", &arr);
    (void)json_push_kv_int(&reply->data, "count", n);
    (void)json_push_kv_int(&reply->data, "files", total);
    char summary[160];
    (void)snprintf(summary, sizeof(summary),
                   "%d territories owning %d files; run "
                   "`code territory <name>` for one scorecard", n, total);
    (void)json_push_kv_str(&reply->data, "summary", summary);
    json_free(&arr);
}

/* code.territory's `owns`/`routed_groups`/`reach`/`cost` block: what the
 * territory has, and how the scorecard's own numbers were obtained. */
static void code_territory_emit_owns_and_proof(
    struct zcl_command_reply *reply, const struct territory_report *r,
    const struct territory_reach_set *rs)
{
    struct json_value owns;
    json_init(&owns); json_set_object(&owns);
    (void)json_push_kv_int(&owns, "files", r->file_count);
    (void)json_push_kv_int(&owns, "headers", r->header_count);
    (void)json_push_kv_int(&owns, "sources", r->source_count);
    (void)json_push_kv_int(&owns, "bytes", r->bytes);
    (void)json_push_kv_bool(&owns, "truncated", r->files_truncated);
    (void)json_push_kv(&reply->data, "owns", &owns);
    json_free(&owns);

    struct json_value groups;
    json_init(&groups); json_set_array(&groups);
    for (int i = 0; i < r->group_count && i < CODE_TERRITORY_GROUP_CAP; i++) {
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "group", r->groups[i].name);
        (void)json_push_kv_int(&o, "files", r->groups[i].files);
        code_push_obj(&groups, &o);
    }
    (void)json_push_kv(&reply->data, "routed_groups", &groups);
    json_free(&groups);
    (void)json_push_kv_int(&reply->data, "routed_group_count", r->group_count);
    (void)json_push_kv_int(&reply->data, "files_unrouted", r->files_unrouted);

    (void)json_push_kv_int(&reply->data, "public_symbols", r->public_symbols);
    (void)json_push_kv_int(&reply->data, "reached", r->reached);
    (void)json_push_kv_int(&reply->data, "unreached", r->unreached);
    (void)json_push_kv_int(&reply->data, "unknown", r->unknown);
    (void)json_push_kv_int(&reply->data, "public_types", r->public_types);
    (void)json_push_kv_int(&reply->data, "public_macros", r->public_macros);
    (void)json_push_kv_int(&reply->data, "headers_without_functions",
                           r->headers_without_functions);
    (void)json_push_kv_int(&reply->data, "headers_extern_c",
                           r->headers_extern_c);
    (void)json_push_kv_bool(&reply->data, "symbols_truncated",
                            r->symbols_truncated);

    struct json_value reach;
    json_init(&reach); json_set_object(&reach);
    (void)json_push_kv_str(&reach, "source",
                           rs ? (r->reach.from_cache ? "memo" : "walk")
                              : "unavailable");
    (void)json_push_kv_int(&reach, "entry_points", (int64_t)r->reach.seeds);
    (void)json_push_kv_int(&reach, "closure_symbols", (int64_t)r->reach.symbols);
    (void)json_push_kv_int(&reach, "walk_steps", (int64_t)r->reach.steps);
    (void)json_push_kv_int(&reach, "walk_us", (int64_t)r->reach.build_us);
    (void)json_push_kv_bool(&reach, "truncated", r->reach.truncated);
    (void)json_push_kv(&reply->data, "reach", &reach);
    json_free(&reach);

    struct json_value cost;
    json_init(&cost); json_set_object(&cost);
    (void)json_push_kv_int(&cost, "owns_us", (int64_t)r->owns_us);
    (void)json_push_kv_int(&cost, "routed_us", (int64_t)r->routed_us);
    (void)json_push_kv_int(&cost, "symbols_us", (int64_t)r->symbols_us);
    (void)json_push_kv_int(&cost, "deps_us", (int64_t)r->deps_us);
    (void)json_push_kv_int(&cost, "index_lookups", (int64_t)r->index_lookups);
    (void)json_push_kv(&reply->data, "cost", &cost);
    json_free(&cost);
}

/* code.territory's `depends_on`/`depended_on_by` block. */
static void code_territory_emit_deps(struct zcl_command_reply *reply,
                                     const struct territory_report *r)
{
    struct json_value dout, din;
    json_init(&dout); json_set_array(&dout);
    json_init(&din);  json_set_array(&din);
    for (int i = 0; i < r->deps_out_count && i < CODE_TERRITORY_DEP_CAP; i++) {
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "name", r->deps_out[i].name);
        (void)json_push_kv_int(&o, "edges", r->deps_out[i].edges);
        code_push_obj(&dout, &o);
    }
    for (int i = 0; i < r->deps_in_count && i < CODE_TERRITORY_DEP_CAP; i++) {
        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "name", r->deps_in[i].name);
        (void)json_push_kv_int(&o, "edges", r->deps_in[i].edges);
        code_push_obj(&din, &o);
    }
    (void)json_push_kv(&reply->data, "depends_on", &dout);
    (void)json_push_kv(&reply->data, "depended_on_by", &din);
    json_free(&dout); json_free(&din);
    (void)json_push_kv_int(&reply->data, "depends_on_count", r->deps_out_count);
    (void)json_push_kv_int(&reply->data, "depended_on_by_count",
                           r->deps_in_count);
    (void)json_push_kv_str(&reply->data, "deps_dimension",
                           !r->deps_available ? "no-include-graph"
                           : r->deps_truncated ? "closure-truncated"
                                               : "complete");
}

/* code.territory's `unreached_symbols`/`unknown_symbols`/`unrouted_files`
 * block: where the territory is weak. */
static void code_territory_emit_weak_symbols(struct zcl_command_reply *reply,
                                             const struct territory_report *r)
{
    struct json_value weak_syms, weak_unknown;
    json_init(&weak_syms);    json_set_array(&weak_syms);
    json_init(&weak_unknown); json_set_array(&weak_unknown);
    int shown_u = 0, shown_k = 0;
    for (int i = 0; i < r->public_symbols; i++) {
        if (r->symbols[i].verdict == TERRITORY_UNREACHED &&
            shown_u < CODE_TERRITORY_WEAK_CAP) {
            code_push_line(&weak_syms, r->symbols[i].name);
            shown_u++;
        } else if (r->symbols[i].verdict == TERRITORY_UNKNOWN &&
                   shown_k < CODE_TERRITORY_UNKNOWN_CAP) {
            char line[192];
            (void)snprintf(line, sizeof(line), "%s (%s)", r->symbols[i].name,
                           territory_reach_reason_label(r->symbols[i].reason));
            code_push_line(&weak_unknown, line);
            shown_k++;
        }
    }
    (void)json_push_kv(&reply->data, "unreached_symbols", &weak_syms);
    (void)json_push_kv(&reply->data, "unknown_symbols", &weak_unknown);
    json_free(&weak_syms); json_free(&weak_unknown);
}

static void code_territory_emit_weak_files(struct zcl_command_reply *reply,
                                           const struct territory_report *r)
{
    struct json_value weak_files;
    json_init(&weak_files); json_set_array(&weak_files);
    int shown_f = 0;
    for (int i = 0; i < r->file_count && shown_f < CODE_TERRITORY_FILE_CAP; i++)
        if (!r->files[i].routed) {
            code_push_line(&weak_files, r->files[i].path);
            shown_f++;
        }
    (void)json_push_kv(&reply->data, "unrouted_files", &weak_files);
    json_free(&weak_files);
}

static void code_territory_emit_weak(struct zcl_command_reply *reply,
                                     const struct territory_report *r)
{
    code_territory_emit_weak_symbols(reply, r);
    code_territory_emit_weak_files(reply, r);
}

/* code.territory's one-line summary. */
static void code_territory_compose_summary(char summary[544],
                                           const struct territory_report *r)
{
    (void)snprintf(summary, 544,
                   "%s: %d files (%d headers, %d sources, %lld bytes); routed "
                   "to %d group(s), %d file(s) routed to none; %d public "
                   "functions = %d reached + %d unreached + %d unknown "
                   "(%d header(s) contributed none, %d of those are extern "
                   "\"C\" and invisible to the index); depends on %d "
                   "territor(y/ies), %d depend on it",
                   r->name, r->file_count, r->header_count, r->source_count,
                   (long long)r->bytes, r->group_count, r->files_unrouted,
                   r->public_symbols, r->reached, r->unreached, r->unknown,
                   r->headers_without_functions, r->headers_extern_c,
                   r->deps_out_count, r->deps_in_count);
}

void zcl_native_handle_code_territory(const struct zcl_command_request *request,
                                      struct zcl_command_reply *reply)
{
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    const char *name = code_str(request, "name");
    if (!name) {
        code_territory_render_list(ci, reply);
        codeindex_close(ci);
        return;
    }

    const char *root = zcl_native_source_root(request);
    struct territory_proof_source src = {
        .at = code_territory_entry_at,
        .count = zcl_test_group_catalog_count(),
        .user = NULL,
    };
    struct territory_reach_stats rstats = {0};
    struct territory_reach_set *rs =
        territory_reach_open(ci, root, &src, &rstats);
    struct territory_router router = { .route = code_territory_route,
                                       .user = &root };
    struct territory_report *r =
        territory_scorecard(ci, root, name, rs, &router);
    if (!r) {
        territory_reach_free(rs);
        codeindex_close(ci);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "TERRITORY_SCORECARD",
                               "dispatch", true, false,
                               "could not build the territory scorecard", name);
        return;
    }
    r->reach = rstats;

    (void)json_push_kv_str(&reply->data, "scope", "territory");
    (void)json_push_kv_str(&reply->data, "territory", r->name);
    (void)json_push_kv_bool(&reply->data, "found", r->found);
    (void)json_push_kv_str(&reply->data, "kind", r->kind);
    char purpose[136];
    code_trunc(purpose, sizeof(purpose), r->purpose, 128);
    (void)json_push_kv_str(&reply->data, "purpose", purpose);

    code_territory_emit_owns_and_proof(reply, r, rs);
    code_territory_emit_deps(reply, r);
    code_territory_emit_weak(reply, r);

    char summary[544];
    code_territory_compose_summary(summary, r);
    (void)json_push_kv_str(&reply->data, "summary", summary);

    territory_report_free(r);
    territory_reach_free(rs);
    codeindex_close(ci);
}

/* ── code.kpi ────────────────────────────────────────────────────────────
 *
 * The build's own numbers, recorded rather than remembered. Every metric here
 * already existed somewhere in the checkout; what did not exist was a record
 * of what it was LAST time, so "did that get better?" was answered from memory
 * or not at all.
 *
 * THE ONLY code.* LEAF THAT CAN WRITE, and only when asked: `record=true`
 * appends one canonical frame (always the whole metric set, whatever `group`
 * shows) to <root>/.codeindex/kpi.chainlog — the same directory the code index
 * already uses for local derived state, and one git does not track. The
 * default `record=false` opens the ledger read-only, so the same run compares
 * against the newest frame and appends nothing; the registry row classes the
 * leaf MUTATE because that is its maximum effect, not its default.
 *
 * 0 AND "I COULD NOT LOOK" ARE DIFFERENT FACTS. A metric whose artifact is
 * missing or unparsable renders state "unavailable", value null and verdict
 * "unavailable" — never 0. A recorded run still writes its frame, because the
 * unavailability is itself what is being recorded, and the summary names how
 * many were unavailable so a short answer is never read as a clean one.
 *
 * `previous` is the most recent PRIOR frame, read before the append. With no
 * prior frame the verdict is no_baseline, never unchanged: "equal to nothing"
 * is not a measurement.
 *
 * IT GRANTS NOTHING. A frame is a measurement, never an approval, never a
 * gate, never permission to land anything.
 */

/* The `*_pct` metrics are hundredths of a percent; say so on the row. */
static bool code_kpi_is_pct(const char *id)
{
    size_t n = strlen(id);
    return n > 4 && strcmp(id + n - 4, "_pct") == 0;
}

/* code.kpi's `metrics[]` array: one row per metric in the `show` groups,
 * comparing this frame against the most recent prior frame (if any). Returns
 * how many rows and the improved/regressed/unavailable tallies the summary
 * line needs. */
static size_t code_kpi_render_metrics(
    struct json_value *arr, const struct kpi_metric_def *defs, size_t ndefs,
    uint32_t show, const struct kpi_frame *frame,
    const struct kpi_ledger_result *led, int *improved, int *regressed,
    int *unavailable)
{
    size_t rows = 0;
    *improved = 0;
    *regressed = 0;
    *unavailable = 0;
    for (size_t i = 0; i < ndefs; i++) {
        const struct kpi_entry *cur = kpi_frame_find(frame, defs[i].id);
        if (!cur || !(kpi_metric_group(defs[i].id) & show)) continue;
        rows++;
        const struct kpi_entry *prev =
            led->have_previous ? kpi_frame_find(&led->previous, defs[i].id)
                               : NULL;
        enum kpi_verdict v = kpi_verdict_of(defs[i].direction, prev, cur);
        if (v == KPI_VERDICT_IMPROVED) (*improved)++;
        else if (v == KPI_VERDICT_REGRESSED) (*regressed)++;
        if (cur->state != KPI_STATE_PRESENT) (*unavailable)++;

        struct json_value o;
        json_init(&o); json_set_object(&o);
        (void)json_push_kv_str(&o, "id", defs[i].id);
        (void)json_push_kv_str(&o, "state", kpi_state_label(cur->state));
        if (cur->state == KPI_STATE_PRESENT)
            (void)json_push_kv_int(&o, "value", (int64_t)cur->value);
        if (prev && prev->state == KPI_STATE_PRESENT) {
            (void)json_push_kv_int(&o, "previous", (int64_t)prev->value);
            if (cur->state == KPI_STATE_PRESENT)
                (void)json_push_kv_int(&o, "delta",
                                       (int64_t)cur->value -
                                           (int64_t)prev->value);
        }
        (void)json_push_kv_str(&o, "direction",
                               kpi_direction_label(defs[i].direction));
        (void)json_push_kv_str(&o, "verdict", kpi_verdict_label(v));
        if (code_kpi_is_pct(defs[i].id))
            (void)json_push_kv_str(&o, "unit", "hundredths_of_percent");
        (void)json_push_kv_str(&o, "drill", defs[i].drill);
        code_push_obj(arr, &o);
    }
    return rows;
}

/* code.kpi's one-line summary: which frame this is (or that nothing was
 * recorded), and against what prior frame (if any) the improved/regressed/
 * unavailable tallies were computed. */
static void code_kpi_compose_summary(char summary[320],
                                     const struct kpi_ledger_result *led,
                                     bool recorded, size_t shown, int improved,
                                     int regressed, int unavailable)
{
    const char *head = recorded ? "" : "not recorded: ";
    if (!led->have_previous && recorded)
        (void)snprintf(summary, 320,
                       "frame %llu is the first: %zu shown, %d unavailable",
                       (unsigned long long)led->seq, shown, unavailable);
    else if (!led->have_previous)
        (void)snprintf(summary, 320,
                       "%sno prior frame; %zu shown, %d unavailable", head,
                       shown, unavailable);
    else if (recorded)
        (void)snprintf(summary, 320,
                       "frame %llu vs %llu: %d improved, %d regressed, "
                       "%d unavailable",
                       (unsigned long long)led->seq,
                       (unsigned long long)led->prior_records, improved,
                       regressed, unavailable);
    else
        (void)snprintf(summary, 320,
                       "%svs frame %llu: %d improved, %d regressed, "
                       "%d unavailable",
                       head, (unsigned long long)led->prior_records, improved,
                       regressed, unavailable);
}

/* The `group` and `record` inputs. An absent or non-object input is the
 * defaults (all groups, read-only); a bad group name is refused. */
static bool code_kpi_inputs(const struct zcl_command_request *request,
                            struct zcl_command_reply *reply, uint32_t *show,
                            bool *record)
{
    const struct json_value *in = request->input;
    bool object = in && in->type == JSON_OBJ;
    const char *group = object ? json_get_str(json_get(in, "group")) : NULL;
    *record = object && json_get_bool_or(in, "record", false);
    if (kpi_group_parse(group, show))
        return true;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, "BAD_CODE_KPI_GROUP",
                           "validate", false, false,
                           "group must be one of cmd, code, docs, all",
                           group ? group : "");
    return false;
}

/* The ledger step: append when recording, otherwise observe read-only. A
 * ledger that refuses is reported as a refusal by the chainlog's own status
 * name; rendering the metrics anyway while quietly dropping the frame would
 * leave a reader believing a history exists that does not. */
static bool code_kpi_ledger(struct zcl_command_reply *reply, const char *root,
                            bool record, const struct kpi_frame *frame,
                            struct kpi_ledger_result *led)
{
    char ledger[1024];
    int wrote_path = snprintf(ledger, sizeof ledger, "%s/.codeindex/kpi.chainlog",
                              root);
    if (wrote_path < 0 || (size_t)wrote_path >= sizeof ledger) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "KPI_LEDGER_PATH",
                               "dispatch", true, false,
                               "the source root is too long to hold a ledger "
                               "path", root);
        return false;
    }
    bool ok = record ? kpi_ledger_record(ledger, frame, led)
                     : kpi_ledger_peek(ledger, led);
    if (!ok)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL,
                               record ? "KPI_LEDGER_APPEND" : "KPI_LEDGER_READ",
                               "dispatch", true, false,
                               zcl_chainlog_status_label(led->status), ledger);
    return ok;
}

void zcl_native_handle_code_kpi(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    uint32_t show = KPI_GROUP_ALL;
    bool record = false;
    if (!code_kpi_inputs(request, reply, &show, &record)) return;

    const char *root = zcl_native_source_root(request);
    struct codeindex *ci = code_open(request, reply);
    if (!ci) return;

    /* A recorded frame always holds every metric: a partial frame would make
     * the next run's deltas compare against a subset. */
    struct kpi_frame frame;
    kpi_collect_masked(root, ci, record ? KPI_GROUP_ALL : show, &frame);
    codeindex_close(ci);

    struct kpi_ledger_result led;
    if (!code_kpi_ledger(reply, root, record, &frame, &led)) return;

    size_t ndefs = 0;
    const struct kpi_metric_def *defs = kpi_metric_defs(&ndefs);

    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    int improved, regressed, unavailable;
    size_t shown = code_kpi_render_metrics(&arr, defs, ndefs, show, &frame,
                                           &led, &improved, &regressed,
                                           &unavailable);

    char root_hex[65];
    zcl_hex_encode(frame.source_root_sha3, 32, root_hex);

    (void)json_push_kv_str(&reply->data, "scope", "kpi");
    (void)json_push_kv(&reply->data, "metrics", &arr);
    (void)json_push_kv_int(&reply->data, "count", (int64_t)shown);
    (void)json_push_kv_bool(&reply->data, "recorded", record);
    if (record)
        (void)json_push_kv_int(&reply->data, "seq", (int64_t)led.seq);
    (void)json_push_kv_int(&reply->data, "prior_frames",
                           (int64_t)led.prior_records);
    (void)json_push_kv_str(&reply->data, "source_root_sha3", root_hex);
    (void)json_push_kv_str(&reply->data, "ledger", ".codeindex/kpi.chainlog");
    json_free(&arr);

    char summary[320];
    code_kpi_compose_summary(summary, &led, record, shown, improved, regressed,
                             unavailable);
    (void)json_push_kv_str(&reply->data, "summary", summary);
}
