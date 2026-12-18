/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * code.packet rendering: the packet name, the size class, the exact gate
 * command lines, the lint traps a packet's paths trigger, and the markdown
 * document in PACKET_TEMPLATE field order. Pure string work over the facts
 * the gatherers already hold; it reads nothing and decides nothing about the
 * tree. See native_code_packet_priv.h. */

#include "command/native_code_packet_priv.h"
#include "test_group_catalog.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* "fix the download hold" -> "fix-the-download-hold": at most six words and
 * forty characters of [a-z0-9], so one goal always names one packet. */
void pk_slug(const char *goal, char *out, size_t cap)
{
    size_t n = 0;
    int words = 0;
    bool in_word = false;
    for (const char *p = goal; *p && words <= 6 && n + 2 < cap && n < 40; p++) {
        if (isalnum((unsigned char)*p)) {
            if (!in_word && ++words > 6)
                break;
            in_word = true;
            out[n++] = (char)tolower((unsigned char)*p);
        } else if (in_word) {
            in_word = false;
            out[n++] = '-';
        }
    }
    while (n > 0 && out[n - 1] == '-') n--;
    if (n == 0) {
        (void)snprintf(out, cap, "packet");
        return;
    }
    out[n] = '\0';
}

const char *pk_size_class(int max_dependents)
{
    if (max_dependents <= 10) return "S";
    if (max_dependents <= 100) return "M";
    return "L";
}

struct pk_gate_csv {
    char *out;
    size_t cap;
    size_t used;
    bool compact;
};

/* A shard can also be the primary of another plan. */
static bool pk_gate_contains(const char *csv, const char *id)
{
    size_t n = strlen(id);
    while (*csv) {
        size_t len = strcspn(csv, ",");
        if (len == n && memcmp(csv, id, n) == 0) return true;
        csv += len;
        if (*csv) csv++;
    }
    return false;
}

/* Both targets resolve ONLY as exact execution IDs. Shorten after family
 * expansion, and only when the catalog recovers the same member. */
static bool pk_gate_member(const char *id, void *opaque)
{
    struct pk_gate_csv *csv = opaque;
    char full[ZCL_TEST_GROUP_FULL_MAX];
    if (csv->compact &&
        (!strncmp(id, "test_", 5) || !strncmp(id, "spec_", 5)) &&
        zcl_test_group_resolve_exact(id + 5, full) && !strcmp(id, full))
        id += 5;
    if (pk_gate_contains(csv->out, id)) return true;
    int n = snprintf(csv->out + csv->used, csv->cap - csv->used,
                     "%s%s", csv->used ? "," : "", id);
    if (n < 0 || (size_t)n >= csv->cap - csv->used) return false;
    csv->used += (size_t)n;
    return true;
}

static bool pk_focused_gate(const struct pk_facts *f, char *out, bool compact)
{
    int prefix = snprintf(out, PK_GATE_LEN, "devbuild --wait make -j8 %s ONLY=",
                          f->auto_seed ? "agent-verify" : "t-fast-exact");
    if (prefix < 0 || prefix >= PK_GATE_LEN) return false;
    struct pk_gate_csv csv = {out + prefix, PK_GATE_LEN - (size_t)prefix, 0, compact};
    for (int i = 0; i < f->ngroup; i++) {
        if (!zcl_test_group_family_expand(f->group[i].plan, pk_gate_member, &csv))
            return false;
    }
    return csv.used > 0;
}

static bool pk_needs_preflight(const struct pk_facts *f)
{
    for (int i = 0; i < f->nroute; i++) {
        const char *path = f->route[i].file;
        size_t len = strlen(path);
        if (strncmp(path, "tools/command/", 14) == 0 ||
            strncmp(path, "engine/", 7) == 0 ||
            (len > 2 && strcmp(path + len - 2, ".c") == 0) ||
            (len > 4 && strcmp(path + len - 4, ".def") == 0)) {
            return true;
        }
    }
    return false;
}

size_t pk_gate_lines(const struct pk_facts *f, char (*out)[PK_GATE_LEN])
{
    size_t n = 0;
    bool preflight = pk_needs_preflight(f);
    bool verify = false;
    if (f->ngroup > 0) {
        verify = !pk_focused_gate(f, out[n], false) &&
                 !pk_focused_gate(f, out[n], true);
        if (verify)
            (void)snprintf(out[n], PK_GATE_LEN,
                           "devbuild --wait make -j8 agent-verify ONLY=@changed");
        n++;
    }
    if (preflight || !verify)
        (void)snprintf(out[n++], PK_GATE_LEN, "devbuild --wait make %s%s",
                       preflight ? (verify ? "lint-preflight" : "lint-fast-preflight")
                                 : "lint-fast",
                       preflight ? " # conservative for C sources" : "");
    if (verify || !f->ngroup || f->group_inventory_truncated ||
        f->dependencies_incomplete || f->test_guidance_incomplete)
        (void)snprintf(out[n++], PK_GATE_LEN, "devbuild --wait make test-parallel");
    return n;
}

size_t pk_trap_lines(unsigned mask, char (*out)[PK_TRAP_LEN])
{
    static const struct {
        unsigned bit;
        const char *text;
    } k_traps[] = {
        { PK_TRAP_TESTS,
          "tests: never assert wall-clock time (check-no-wallclock-assertion); "
          "a new test must fail with the fix reverted and pass with it." },
        { PK_TRAP_COMMAND,
          "tools/command: a new unit needs a module_capabilities.def row, an "
          "agent_impact_rules.def row and cyclomatic complexity <= 15 per "
          "function; a new leaf needs no remote_command_classes.def row: no row is "
          "NEVER, and only a permit takes one." },
        { PK_TRAP_DEF,
          "a .def edit changes generated docs: run docs-capability-inventory "
          "and fix-doc-counts, then commit what changed." },
        { PK_TRAP_DOCS,
          "docs: no operator paths (check-no-operator-paths) and no inline "
          "paths the doc gate cannot resolve (check-doc-inline-paths)." },
        { PK_TRAP_CORE,
          "core/ is sealed: a core/ edit is a consensus change and is out of "
          "scope for a packet builder." },
        { PK_TRAP_ARM,
          "an excerpt carries #if/#ifdef arms: keep one definition per "
          "function per translation unit and put the #ifdef inside the body "
          "(check-arm-symbol-single)." },
    };
    size_t n = 0;
    for (size_t i = 0; i < sizeof(k_traps) / sizeof(k_traps[0]); i++)
        if ((mask & k_traps[i].bit) != 0)
            (void)snprintf(out[n++], PK_TRAP_LEN, "%s", k_traps[i].text);
    (void)snprintf(out[n++], PK_TRAP_LEN,
                   "Stage only intended owned paths before index-based gates. Run all listed "
                   "focused groups. If the task requires agent-verify, commit first "
                   "and run devbuild --wait make -j8 agent-verify ONLY=@changed.");
    return n;
}

static void pk_md_route(struct pk_sb *sb, const struct pk_facts *f)
{
    if (f->nroute == 0)
        pk_sb_add(sb, "ROUTE:   (no files selected; add repository-relative paths to files)\n");
    for (int i = 0; i < f->nroute; i++)
        pk_sb_add(sb, "%s%s -> %s%s\n", i ? "         " : "ROUTE:   ",
                  f->route[i].file, f->route[i].route,
                  f->route[i].consensus_risk
                      ? "  [consensus surface: heaviest proof]" : "");
}

static void pk_md_acceptance(struct pk_sb *sb, const struct pk_facts *f)
{
    pk_sb_add(sb, "ACCEPTANCE:\n  Listed registered groups (catalog "
                  "tools/dev/test_group_catalog.def):\n");
    if (f->test_guidance_incomplete || f->dependencies_incomplete)
        pk_sb_add(sb, "  Test guidance is incomplete. Run the full test suite after focused checks.\n");
    if (f->ngroup == 0)
        pk_sb_add(sb, "    (no test groups found; review the route above and choose focused checks before editing)\n");
    for (int i = 0; i < f->ngroup; i++) {
        pk_sb_add(sb, "    %-40s", f->group[i].id);
        if (f->group[i].catalog_line > 0)
            pk_sb_add(sb, " line:%d", f->group[i].catalog_line);
        else
            pk_sb_add(sb, " catalog row: not found; check the catalog listed above");
        if (strcmp(f->group[i].need, "none") != 0)
            pk_sb_add(sb, "   host: %s", f->group[i].need);
        pk_sb_add(sb, "\n");
    }
    pk_sb_add(sb,
        "  Red then green: a new or changed test must fail with the fix "
        "reverted and pass with it; say how you showed it.\n"
        "  Lint-fast: run `make lint-fast` while iterating; native landing "
        "runs full lint on the committed candidate.\n"
        "  Performance: state a measured number for any hot path you touch; "
        "never assert wall-clock time in a test.\n"
        "  Presentation: operator-facing text is plain, aligned and free of "
        "host names, addresses and absolute paths.\n"
        "  Final gates (commit first for @changed; use devbuild --wait):\n");
    char gates[PK_GATES][PK_GATE_LEN];
    size_t ng = pk_gate_lines(f, gates);
    for (size_t i = 0; i < ng; i++)
        pk_sb_add(sb, "    %s\n", gates[i]);
}

void pk_md_document(struct pk_sb *doc, const struct pk_input *in,
                    const struct pk_facts *f, const struct pk_sb *files,
                    const struct pk_sb *keep, const struct pk_sb *authority,
                    const struct pk_sb *notes)
{
    pk_sb_add(doc, "# PACKET %s\n", f->name);
    pk_md_route(doc, f);
    pk_sb_add(doc, "BASE:    %s  source_root_sha3=%s  dep_root_sha3=%s\n",
              f->head[0] ? f->head : "HEAD-unavailable", f->source_hex,
              f->dep_hex);
    pk_sb_add(doc,
              "SIZE:    %s  (%d file(s), %d symbol(s), %d excerpt line(s); "
              "most dependents of one file: %d; S <= 10, M <= 100, else L)\n",
              pk_size_class(f->max_dependents), f->ntouch, in->nsym,
              f->excerpt_lines, f->max_dependents);
    pk_sb_add(doc, "GOAL:    %s\n\n", in->goal);
    pk_sb_add(doc, "FILES AND EXACT EXCERPTS:\n");
    pk_sb_raw(doc, files->p ? files->p : "", files->len);
    pk_sb_add(doc, "\nCHANGE:\n  %s\n\n",
              in->change && in->change[0] ? in->change : "(no change described; add change to explain the intended edit)");
    pk_sb_add(doc, "KEEP UNCHANGED:\n");
    pk_sb_raw(doc, keep->p ? keep->p : "", keep->len);
    pk_sb_add(doc, "\n");
    pk_md_acceptance(doc, f);
    pk_sb_add(doc, "\nAUTHORITY:\n");
    pk_sb_raw(doc, authority->p ? authority->p : "", authority->len);
    pk_sb_add(doc, "\nPACKER NOTES:\n");
    pk_sb_raw(doc, notes->p ? notes->p : "", notes->len);
}

static bool pk_parse_bool_flag(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply,
                               const char *key, const char *code,
                               const char *msg, bool *out)
{
    const struct json_value *value = json_get(request->input, key);
    if (value && value->type != JSON_BOOL) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, code, "normalize",
                               false, false, msg, key);
        return false;
    }
    *out = value && json_get_bool(value);
    return true;
}

bool pk_parse_mode(const struct zcl_command_request *request,
                   struct zcl_command_reply *reply, struct pk_input *in)
{
    /* Structured data is the default; include_markdown renders one document in
     * place of keep_unchanged/packer_notes; compact emits a <4 KiB structured
     * packet omitting prose fields and defaulting max_lines to 24. */
    if (!pk_parse_bool_flag(request, reply, "include_markdown",
                            "BAD_INCLUDE_MARKDOWN",
                            "include_markdown must be a boolean",
                            &in->include_markdown))
        return false;
    if (!pk_parse_bool_flag(request, reply, "compact", "BAD_COMPACT",
                            "compact must be a boolean", &in->compact))
        return false;
    if (in->compact && in->include_markdown) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_COMPACT_MODE",
                               "normalize", false, false,
                               "compact cannot be combined with include_markdown",
                               "compact");
        return false;
    }
    if (in->compact && !json_get(request->input, "max_lines"))
        in->max_lines = PK_LINES_COMPACT_DEFAULT;
    return true;
}

size_t pk_effective_budget(const struct pk_input *in, size_t cap)
{
    if (in->auto_seed && cap > PK_AUTO_REPLY_CAP)
        cap = PK_AUTO_REPLY_CAP;
    if (in->compact && cap > PK_COMPACT_REPLY_CAP)
        cap = PK_COMPACT_REPLY_CAP;
    return cap;
}

bool pk_emit_flags(const struct pk_facts *f, bool compact,
                   struct json_value *out)
{
    if (!json_push_kv_bool(out, "test_guidance_incomplete",
                           f->test_guidance_incomplete) ||
        !json_push_kv_bool(out, "dependencies_incomplete",
                           f->dependencies_incomplete) ||
        !json_push_kv_bool(out, "group_inventory_truncated",
                           f->group_inventory_truncated))
        return false;
    if (!compact &&
        (f->dependencies_incomplete || f->test_guidance_incomplete || !f->ngroup) &&
        !json_push_kv_str(out, "verification_advisory",
                          "Incomplete dependency or test mapping. Run the full test-parallel suite."))
        return false;
    return true;
}

static bool pk_push_str_item(struct json_value *arr, const char *text)
{
    struct json_value value;
    json_init(&value);
    json_set_str(&value, text);
    bool ok = value.type == JSON_STR && json_push_back(arr, &value);
    json_free(&value);
    return ok;
}

static bool pk_emit_traps_array(unsigned traps_mask, struct json_value *out)
{
    struct json_value traps;
    json_init(&traps);
    json_set_array(&traps);
    char t[PK_TRAPS][PK_TRAP_LEN];
    size_t nt = pk_trap_lines(traps_mask, t);
    bool ok = true;
    for (size_t i = 0; i < nt && ok; i++)
        ok = pk_push_str_item(&traps, t[i]);
    ok = ok && json_push_kv(out, "traps", &traps);
    json_free(&traps);
    return ok;
}

bool pk_emit_gates_traps(const struct pk_facts *f, unsigned traps_mask,
                         bool compact, struct json_value *out)
{
    struct json_value gates;
    json_init(&gates);
    json_set_array(&gates);
    char g[PK_GATES][PK_GATE_LEN];
    size_t ng = pk_gate_lines(f, g);
    bool ok = true;
    for (size_t i = 0; i < ng && ok; i++)
        ok = pk_push_str_item(&gates, g[i]);
    ok = ok && json_push_kv(out, "gates", &gates);
    json_free(&gates);
    if (!ok)
        return false;
    return compact ? json_push_kv_bool(out, "compact", true)
                   : pk_emit_traps_array(traps_mask, out);
}

bool pk_emit_format_tail(const struct pk_input *in, struct json_value *out,
                         const struct pk_sb *doc, const struct pk_sb *keep,
                         const struct pk_sb *notes)
{
    if (in->include_markdown)
        return json_push_kv_str(out, "markdown", doc->p ? doc->p : "");
    if (in->compact)
        return true;
    return json_push_kv_str(out, "keep_unchanged", keep->p ? keep->p : "") &&
           json_push_kv_str(out, "packer_notes", notes->p ? notes->p : "");
}
